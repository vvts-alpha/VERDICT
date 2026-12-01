import { stageToolCatalog, TOOL_LOADER } from "./tool-catalog.js";
import { boundedToolText } from "./tool-output.js";
import { createProviderHeaders } from "@veritas/llm";
// Provider-agnostic agentic tool-calling loop for the pilot stages, against an OpenAI-compatible
// /chat/completions endpoint (OpenCodeGo, OpenAI, Ollama, vLLM, LiteLLM, …). This is the non-Anthropic
// alternative to the Claude Agent SDK's query(): same veritas tools, same per-stage allowlist, same
// stop-on-done-flag semantics — but no `claude` subprocess, so a run can be driven entirely by OpenCodeGo.
//
// Containment (the "locked toolbox" trust bet) is preserved structurally: only the stage's allowed tools are
// offered to the model, and the dispatcher refuses any call to a name outside the allowlist — so prompt
// injection cannot reach Bash/Task/etc. (they are never in the tool list, and an invented name is rejected).

import { z } from "zod";
import { chatCompletionsUrl, extractJson, type FetchLike } from "@veritas/llm";
import { AgentContext, ContextBudgetError, isContextLimitError, type ChatMessage, type ContextUsage, type ToolCall } from "./agent-context.js";
export type { FetchLike } from "@veritas/llm";

/** MCP-style tool result (what the veritas tool handlers return: { content: [{ type:"text", text }] }). */
export interface ToolResult {
    content?: Array<{ type?: string; text?: string }>;
    isError?: boolean;
}

/** The subset of an SDK tool definition this loop needs. buildTools(session) is structurally assignable. */
export interface PilotToolDef {
    name: string;
    description: string;
    /** ZodRawShape (e.g. { url: z.string() }); wrapped with z.object() to emit JSON Schema for the model. */
    inputSchema: Record<string, unknown>;
    handler: (args: Record<string, unknown>, extra?: unknown) => Promise<ToolResult>;
}

export interface OpenAiLoopParams {
    baseURL: string;
    apiKey?: string;
    model: string;
    /** Full system prompt for this stage (no Claude-Code preset — AGENT_PREAMBLE is prepended). */
    system: string;
    /** The stage's initial user instruction (the "goal"). */
    goal: string;
    tools: PilotToolDef[];
    /** Allowlist by bare tool name — only these are offered + accepted (locked toolbox). */
    allowed: readonly string[];
    /** Optional initial schema set; remaining stage-authorized tools load explicitly on demand. */
    initialTools?: readonly string[];
    maxTurns: number;
    /** Total input + output capacity of this stage's model; defaults to 256,000 tokens. */
    contextWindowTokens?: number;
    onContext?: (usage: ContextUsage) => void;
    /** Small, credential-free snapshot of durable progress to accompany a history summary. */
    contextCheckpoint?: () => string;
    timeoutMs?: number;
    onText?: (t: string) => void;
    onToolUse?: (name: string, input: unknown) => void;
    /** Called with each response's usage (real per-call spend, context re-billed each turn).
     *  usage carries the provider's prompt/completion split when the endpoint reports it. */
    onTokens?: (delta: number, usage?: { inputTokens?: number; outputTokens?: number; cacheReadTokens?: number; cacheCreationTokens?: number }) => void;
    /** Stop after the current turn when this returns true (a done tool set its session flag). */
    shouldStop: () => boolean;
    /** Injectable fetch (tests). Defaults to global fetch. */
    fetchImpl?: FetchLike;
    /** Extra HTTP headers. */
    headers?: Record<string, string>;
    /**
     * Tool transport. "native" = OpenAI function-calling (tools param + tool_calls). "text" = a ReAct-style protocol
     * where the model returns a {"tool","args"} JSON object in plain content (works on ANY chat endpoint, no function-
     * calling capability needed). "auto" (default) tries native, then falls back to text if the endpoint rejects the
     * tools param or the model ignores it (returns no tool_calls without doing any work).
     */
    mode?: "native" | "text" | "auto";
}

export interface OpenAiLoopResult {
    turns: number;
    stopped: "shouldStop" | "no_tool_calls" | "max_turns" | "error";
    error?: string;
    /** Context could not be recovered; preserve unfinished work and pause instead of advancing the stage. */
    contextFailure?: boolean;
}

const AGENT_PREAMBLE =
    "You are an autonomous web/API security testing agent. Accomplish the stage goal by CALLING the provided tools — " +
    "do not describe what you would do, actually call the tools. Only the tools listed are available; there is no shell, " +
    "file system, or web access beyond them. When the goal for this stage is complete, call the stage's done/record tool " +
    "(e.g. survey_done / screen_done / record_finding / record_methodology). Keep any prose brief, and keep each response SMALL: " +
    "split large payloads (methodology plans, check batches, bulk findings) into several small tool calls instead of one giant call — " +
    "an oversized reply is truncated and loses work.\n\n";


interface ChatResponse {
    choices?: Array<{ message?: { content?: unknown; tool_calls?: ToolCall[]; reasoning_content?: unknown }; finish_reason?: string }>;
    usage?: {
        total_tokens?: number;
        prompt_tokens?: number;
        completion_tokens?: number;
        prompt_cache_hit_tokens?: number;   // DeepSeek-style
        prompt_cache_miss_tokens?: number;
        prompt_tokens_details?: { cached_tokens?: number }; // OpenAI-style
    };
    error?: { message?: string } | string;
}

/** Coerce a chat message's content (string, null, or a [{type:'text',text}] parts array) to a display string. */
function contentToString(content: unknown): string {
    if (typeof content === "string") return content;
    if (Array.isArray(content)) {
        return content
            .map((c) => (c && typeof c === "object" && typeof (c as { text?: unknown }).text === "string" ? (c as { text: string }).text : ""))
            .join("");
    }
    return "";
}

/** Tool-call arguments arrive as a JSON string (spec) OR, on some endpoints, an already-parsed object. Accept both. */
function parseToolArgs(raw: unknown): Record<string, unknown> {
    if (raw && typeof raw === "object") return raw as Record<string, unknown>;
    if (typeof raw === "string" && raw.trim()) {
        try {
            const v = JSON.parse(raw) as unknown;
            return v && typeof v === "object" ? (v as Record<string, unknown>) : {};
        } catch {
            return {};
        }
    }
    return {};
}

/** Convert a ZodRawShape to a JSON Schema object suitable for an OpenAI function's `parameters`. */
export function toolParametersSchema(inputSchema: Record<string, unknown>): Record<string, unknown> {
    const obj = z.object(inputSchema as z.ZodRawShape);
    const schema = z.toJSONSchema(obj, { target: "draft-07", reused: "inline", io: "input" }) as Record<string, unknown>;
    delete schema.$schema; // OpenAI wants a bare parameters object
    if (schema.type !== "object") throw new Error("Tool input schema must be an object");
    return schema;
}

function textOf(r: ToolResult): string {
    const t = (r.content ?? [])
        .map((c) => c.text ?? "")
        .filter(Boolean)
        .join("\n");
    const body = t || "(no output)";
    return boundedToolText(body);
}

// Some compatible models require the newer completion-limit spelling. Remember an explicit server rejection
// for the duration of this stage so summaries and subsequent turns use the same bounded transport.
const completionLimitFields = new WeakMap<OpenAiLoopParams, "max_tokens" | "max_completion_tokens">();

/** POST one /chat/completions request with a small retry on 429/5xx. Throws on a terminal failure. `tools` omitted (text mode) = a plain chat call. */
async function chatCompletion(
    p: OpenAiLoopParams,
    messages: ChatMessage[],
    tools?: Array<{ type: "function"; function: { name: string; description: string; parameters: Record<string, unknown> } }>,
    maxTokens?: number,
): Promise<ChatResponse> {
    const doFetch: FetchLike = p.fetchImpl ?? (fetch as FetchLike);
    const url = chatCompletionsUrl(p.baseURL);
    // DeepSeek thinking-mode upstreams REQUIRE reasoning_content on every tool-call assistant turn; relayed through
    // OpenCode Go this surfaces intermittently (strict vs lenient upstream channels). Occasionally the model itself
    // emits a tool-call turn with zero reasoning (reasoning_tokens:0) — replaying it bare makes EVERY later request
    // 400 with "reasoning_content in the thinking mode must be passed back". Inject a placeholder so the invariant
    // holds by construction; other providers ignore the unknown field.
    const patched = messages.map((m) =>
        m.role === "assistant" && Array.isArray(m.tool_calls) && m.tool_calls.length > 0 && !m.reasoning_content
            ? { ...m, reasoning_content: "(reasoning not emitted)" }
            : m);
    let lastErr = "";
    for (let attempt = 0; attempt < 3; attempt++) {
        if (p.shouldStop()) throw new Error("Stage stopped before model request");
        const limitField = completionLimitFields.get(p) ?? "max_tokens";
        const body = JSON.stringify({ model: p.model, messages: patched, ...(maxTokens ? { [limitField]: maxTokens } : {}), ...(tools && tools.length ? { tools, tool_choice: "auto" } : {}) });
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), p.timeoutMs ?? 180_000);
        try {
            const res = await doFetch(url, {
                method: "POST",
                headers: {
                    "content-type": "application/json",
                    ...(p.apiKey ? { authorization: `Bearer ${p.apiKey}` } : {}),
                    ...(p.headers ?? {}),
                },
                body,
                signal: ac.signal,
            });
            if (res.status === 429 || res.status >= 500) {
                lastErr = `HTTP ${res.status}`;
                await new Promise((r) => setTimeout(r, 800 * (attempt + 1)));
                continue;
            }
            if (!res.ok) {
                const t = await res.text().catch(() => "");
                if (isContextLimitError(t)) throw new ContextBudgetError(t.slice(0, 300));
                if (res.status === 400 && maxTokens && limitField === "max_tokens" && /max_tokens/i.test(t) && /max_completion_tokens/i.test(t)) {
                    completionLimitFields.set(p, "max_completion_tokens");
                    lastErr = "Endpoint requires max_completion_tokens";
                    continue;
                }
                // Transient-looking 4xx (proxy/routing flakiness, strict-channel reasoning validation that another
                // channel accepts, provider-side overload): retrying the SAME body on a different upstream channel
                // genuinely succeeds — these are not deterministic request errors. Deterministic 4xx (bad schema,
                // auth) still throw immediately.
                if (/upstream|reasoning_content|overload|temporar|try again|rate.?limit|busy|unavailable/i.test(t)) {
                    lastErr = `HTTP ${res.status}: ${t.slice(0, 120)}`;
                    await new Promise((r) => setTimeout(r, 800 * (attempt + 1)));
                    continue;
                }
                throw new Error(`chat/completions ${res.status}: ${t.slice(0, 300)}`);
            }
            const response = (await res.json()) as ChatResponse;
            if (response.error && isContextLimitError(JSON.stringify(response.error))) throw new ContextBudgetError(JSON.stringify(response.error).slice(0, 300));
            const tokens = response.usage?.total_tokens ?? (response.usage ? (response.usage.prompt_tokens ?? 0) + (response.usage.completion_tokens ?? 0) : 0);
            if (tokens > 0) {
                const cacheRead = response.usage?.prompt_cache_hit_tokens ?? response.usage?.prompt_tokens_details?.cached_tokens;
                p.onTokens?.(tokens, response.usage
                    ? { inputTokens: response.usage.prompt_tokens, outputTokens: response.usage.completion_tokens, cacheReadTokens: cacheRead }
                    : undefined);
            }
            return response;
        } catch (e) {
            if (e instanceof ContextBudgetError) throw e;
            if (ac.signal.aborted) {
                lastErr = `timeout after ${p.timeoutMs ?? 180_000}ms`;
            } else {
                lastErr = String(e instanceof Error ? e.message : e);
                if (attempt >= 2) throw e instanceof Error ? e : new Error(lastErr);
            }
        } finally {
            clearTimeout(timer);
        }
    }
    throw new Error(`chat/completions failed after retries: ${lastErr}`);
}

function createContext(p: OpenAiLoopParams, tools?: unknown): AgentContext {
    return new AgentContext({
        windowTokens: p.contextWindowTokens, tools, onUsage: p.onContext, onText: p.onText, checkpoint: p.contextCheckpoint,
        summarize: async (messages, maxTokens) => {
            // Thinking-mode upstreams can spend the whole completion budget on reasoning_content and return
            // EMPTY content (finish_reason=length). That is a successful HTTP response, so chatCompletion
            // does not retry it — retry here with an escalating directness nudge before giving up.
            for (let attempt = 0; attempt < 3; attempt++) {
                const request: ChatMessage[] = attempt === 0 ? messages : [...messages, { role: "user", content:
                    "Your previous reply contained no handoff text. Respond with ONLY the handoff summary itself: " +
                    "concise factual prose covering the goal, progress, evidence references, and next steps. " +
                    "Do not analyze or deliberate at length — write the handoff directly." }];
                const response = await chatCompletion(p, request, undefined, maxTokens);
                const choice = response.choices?.[0];
                if (response.error || !choice || choice.message?.tool_calls?.length) {
                    throw new Error("The model could not complete the history summary.");
                }
                // A length-truncated handoff is still a usable summary — the caller bounds it to size.
                const text = contentToString(choice.message?.content).trim();
                if (text) return text;
            }
            return "";
        },
    });
}

/** Retry a context rejection once after compaction; never replay any already-executed tool handlers. */
async function managedCompletion(p: OpenAiLoopParams, context: AgentContext, messages: ChatMessage[], tools?: Parameters<typeof chatCompletion>[2]): Promise<ChatResponse> {
    await context.prepare(messages);
    for (let attempt = 0; ; attempt++) {
        try {
            const response = await chatCompletion(p, messages, tools, context.reservedTokens);
            context.observe(messages, response.usage?.prompt_tokens);
            return response;
        } catch (e) {
            if (!(e instanceof ContextBudgetError) || attempt > 0) throw e;
            await context.prepare(messages, true);
        }
    }
}

type ToolMap = Map<string, PilotToolDef>;
/** A tool action parsed from a text-mode model reply. */
interface AgentAction {
    tool?: string;
    name?: string;
    args?: unknown;
    arguments?: unknown;
}

/** Dispatch one tool call: allowlist check (locked toolbox) → zod-validate args → run handler → result text. */
async function dispatchTool(byName: ToolMap, name: string, args: Record<string, unknown>, onToolUse?: (n: string, i: unknown) => void): Promise<string> {
    onToolUse?.(name, args);
    const toolDef = byName.get(name);
    if (!toolDef) return `ERROR: tool "${name}" is not available in this stage${byName.has(TOOL_LOADER) ? `; if listed in ${TOOL_LOADER}, load its definition first` : ""}`; // never dispatched — locked toolbox
    const parsed = z.object(toolDef.inputSchema as z.ZodRawShape).safeParse(args);
    if (!parsed.success) {
        return `ERROR: invalid arguments for ${name}: ${parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ").slice(0, 240)}`;
    }
    try {
        return textOf(await toolDef.handler(parsed.data as Record<string, unknown>, {}));
    } catch (e) {
        return `ERROR: ${String(e instanceof Error ? e.message : e).slice(0, 300)}`;
    }
}

/** Native OpenAI function-calling loop. Returns the turn count + how many tool calls the model actually made (0 = the endpoint ignored the tools param). */
async function runNativeMode(p: OpenAiLoopParams, byName: ToolMap): Promise<OpenAiLoopResult & { toolCalls: number }> {
    const schemaOf = (t: PilotToolDef) => ({
        type: "function" as const,
        function: { name: t.name, description: t.description, parameters: toolParametersSchema(t.inputSchema) },
    });
    const oaTools = [...byName.values()].map(schemaOf);
    const messages: ChatMessage[] = [
        { role: "system", content: AGENT_PREAMBLE + p.system },
        { role: "user", content: p.goal },
    ];
    const context = createContext(p, oaTools);
    let turns = 0;
    let toolCallCount = 0;
    let consecutiveLength = 0;
    for (let iter = 0; iter < p.maxTurns; iter++) {
        if (p.shouldStop()) return { turns, stopped: "shouldStop", toolCalls: toolCallCount };
        let resp: ChatResponse;
        try {
            // The loader only appends definitions. Keep the same array so context accounting sees the live catalog.
            if (oaTools.length !== byName.size) {
                const loaded = new Set(oaTools.map((t) => t.function.name));
                oaTools.push(...[...byName.values()].filter((t) => !loaded.has(t.name)).map(schemaOf));
            }
            resp = await managedCompletion(p, context, messages, oaTools);
        } catch (e) {
            return { turns, stopped: "error", error: String(e instanceof Error ? e.message : e).slice(0, 200), toolCalls: toolCallCount, ...(e instanceof ContextBudgetError ? { contextFailure: true } : {}) };
        }
        if (resp.error) {
            const em = typeof resp.error === "string" ? resp.error : resp.error.message ?? "unknown";
            return { turns, stopped: "error", error: `endpoint error: ${em.slice(0, 200)}`, toolCalls: toolCallCount };
        }
        if (resp.choices?.[0]?.finish_reason === "length") {
            // Output cap hit mid-response — not a run-killer. Keep whatever was emitted (complete
            // tool_calls still dispatch; a truncated call surfaces as a normal invalid-args tool
            // error the model can see) and push it to split the work smaller next turn. Most length
            // hits are one giant record_methodologies / compose_check payload that chunks fine.
            consecutiveLength += 1;
            const msg = resp.choices?.[0]?.message ?? {};
            const partialCalls = (msg.tool_calls ?? []).map((tc, i) => ({ ...tc, id: tc.id ?? `call_${iter}_${i}` }));
            messages.push({
                role: "assistant",
                content: (msg.content as unknown) ?? null,
                ...(partialCalls.length ? { tool_calls: partialCalls } : {}),
                ...(msg.reasoning_content !== undefined ? { reasoning_content: msg.reasoning_content } : {}),
            });
            const partialText = contentToString(msg.content).trim();
            if (partialText) p.onText?.(`[truncated] ${partialText.slice(0, 400)}`);
            let dispatched = 0;
            for (const tc of partialCalls) {
                if (p.shouldStop()) return { turns, stopped: "shouldStop", toolCalls: toolCallCount };
                toolCallCount += 1;
                dispatched += 1;
                const text = await dispatchTool(byName, tc.function?.name ?? "", parseToolArgs(tc.function?.arguments), p.onToolUse);
                messages.push({ role: "tool", tool_call_id: tc.id, content: text });
            }
            if (dispatched > 0) consecutiveLength = 0; // progress was made — reset the stall counter
            messages.push({
                role: "user",
                content: `Your last response was truncated at the output limit (${consecutiveLength}x in a row${dispatched ? `, ${dispatched} tool call(s) still ran` : " before any tool call"}). Emit SHORTER responses — split large tool arguments into several small calls (a few plan/check entries per call) — and continue the stage.`,
            });
            if (dispatched === 0 && consecutiveLength >= 3)
                return { turns, stopped: "error", error: "Model response exceeded the reserved output budget 3x with no usable tool call — stage cannot make progress.", contextFailure: true, toolCalls: toolCallCount };
            continue;
        }
        consecutiveLength = 0;
        const msg = resp.choices?.[0]?.message ?? {};
        const toolCalls = (msg.tool_calls ?? []).map((tc, i) => ({ ...tc, id: tc.id ?? `call_${iter}_${i}` }));
        messages.push({
            role: "assistant",
            content: (msg.content as unknown) ?? null,
            ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
            // Reasoning-model providers (e.g. DeepSeek thinking) reject follow-up requests that drop reasoning_content — echo it back verbatim.
            ...(msg.reasoning_content !== undefined ? { reasoning_content: msg.reasoning_content } : {}),
        });
        const assistantText = contentToString(msg.content).trim();
        if (assistantText) {
            turns += 1;
            p.onText?.(assistantText);
        }
        if (toolCalls.length === 0) return { turns, stopped: "no_tool_calls", toolCalls: toolCallCount };
        for (const tc of toolCalls) {
            if (p.shouldStop()) return { turns, stopped: "shouldStop", toolCalls: toolCallCount };
            toolCallCount += 1;
            const text = await dispatchTool(byName, tc.function?.name ?? "", parseToolArgs(tc.function?.arguments), p.onToolUse);
            messages.push({ role: "tool", tool_call_id: tc.id, content: text });
        }
        if (p.shouldStop()) return { turns, stopped: "shouldStop", toolCalls: toolCallCount };
    }
    return { turns, stopped: "max_turns", toolCalls: toolCallCount };
}

const TEXT_MODE_INSTRUCTIONS = (spec: string): string =>
    "You do NOT have native tool calling here. To use a tool, reply with ONLY a single JSON object and nothing else:\n" +
    '  {"tool": "<tool_name>", "args": { <arguments> }}\n' +
    'When the stage goal is complete, call the stage\'s done/record tool the same way. If there is genuinely nothing left to do, reply {"tool": "stop"}.\n' +
    "After each tool call you will be shown its result and prompted again. Available tools:\n" +
    spec +
    "\n";

/** Text (ReAct) loop: the model emits a {\"tool\",\"args\"} JSON object in plain content. Works on any chat endpoint. */
async function runTextMode(p: OpenAiLoopParams, byName: ToolMap): Promise<OpenAiLoopResult> {
    const spec = () => [...byName.values()]
        .map((t) => {
            const props = (toolParametersSchema(t.inputSchema).properties as Record<string, unknown>) ?? {};
            return `- ${t.name}: ${t.description}\n    args: ${JSON.stringify(props)}`;
        })
        .join("\n");
    const messages: ChatMessage[] = [
        { role: "system", content: AGENT_PREAMBLE + TEXT_MODE_INSTRUCTIONS(spec()) + p.system },
        { role: "user", content: p.goal },
    ];
    const context = createContext(p);
    let turns = 0;
    let consecutiveLength = 0;
    for (let iter = 0; iter < p.maxTurns; iter++) {
        if (p.shouldStop()) return { turns, stopped: "shouldStop" };
        let resp: ChatResponse;
        try {
            // Loaded definitions remain in the immutable instruction head across history summaries.
            messages[0]!.content = AGENT_PREAMBLE + TEXT_MODE_INSTRUCTIONS(spec()) + p.system;
            resp = await managedCompletion(p, context, messages); // no tools param — plain chat
        } catch (e) {
            return { turns, stopped: "error", error: String(e instanceof Error ? e.message : e).slice(0, 200), ...(e instanceof ContextBudgetError ? { contextFailure: true } : {}) };
        }
        if (resp.error) {
            const em = typeof resp.error === "string" ? resp.error : resp.error.message ?? "unknown";
            return { turns, stopped: "error", error: `endpoint error: ${em.slice(0, 200)}` };
        }
        if (resp.choices?.[0]?.finish_reason === "length") {
            // Same recovery as native mode — the emitted text stays in history and a COMPLETE tool
            // action that arrived before the cut still runs; a truncated JSON just gets the nudge.
            consecutiveLength += 1;
            const msg = resp.choices?.[0]?.message;
            const content = contentToString(msg?.content).trim();
            messages.push({ role: "assistant", content, ...(msg?.reasoning_content !== undefined ? { reasoning_content: msg.reasoning_content } : {}) });
            if (content) p.onText?.(`[truncated] ${content.slice(0, 400)}`);
            let action: AgentAction | null = null;
            try {
                const j = extractJson(content);
                if (j && typeof j === "object") action = j as AgentAction;
            } catch { /* truncated JSON — nothing salvageable */ }
            const toolName = action?.tool ?? action?.name;
            let dispatched = 0;
            if (toolName && toolName !== "stop" && toolName !== "final" && toolName !== "done") {
                const args = ((action?.args ?? action?.arguments) as Record<string, unknown>) ?? {};
                const result = await dispatchTool(byName, toolName, args, p.onToolUse);
                dispatched = 1;
                consecutiveLength = 0;
                messages.push({
                    role: "user",
                    content: `Tool ${toolName} returned (your reply was then truncated):\n${result}\n\nKeep each reply SHORT — one small tool call per response — and continue.`,
                });
            } else {
                messages.push({
                    role: "user",
                    content: `Your last response was truncated at the output limit (${consecutiveLength}x in a row). Emit a SHORTER reply — put only a small portion of the work in each {"tool":...} JSON object — and continue.`,
                });
            }
            if (dispatched === 0 && consecutiveLength >= 3)
                return { turns, stopped: "error", error: "Model response exceeded the reserved output budget 3x with no usable tool call — stage cannot make progress.", contextFailure: true };
            continue;
        }
        consecutiveLength = 0;
        const msg = resp.choices?.[0]?.message;
        const content = contentToString(msg?.content).trim();
        messages.push({ role: "assistant", content, ...(msg?.reasoning_content !== undefined ? { reasoning_content: msg.reasoning_content } : {}) });
        // Parse a {tool,args} action from the content (extractJson tolerates fences / surrounding prose).
        let action: AgentAction | null = null;
        try {
            const j = extractJson(content);
            if (j && typeof j === "object") action = j as AgentAction;
        } catch {
            /* no JSON → treat as a final answer */
        }
        const toolName = action?.tool ?? action?.name;
        if (!toolName || toolName === "stop" || toolName === "final" || toolName === "done") {
            if (content) {
                turns += 1;
                p.onText?.(content);
            }
            return { turns, stopped: "no_tool_calls" };
        }
        turns += 1;
        if (p.shouldStop()) return { turns, stopped: "shouldStop" };
        const args = ((action?.args ?? action?.arguments) as Record<string, unknown>) ?? {};
        const result = await dispatchTool(byName, toolName, args, p.onToolUse);
        messages.push({ role: "user", content: `Tool ${toolName} returned:\n${result}\n\nCall the next tool as a JSON object, or reply {"tool":"stop"} if the goal is done.` });
        if (p.shouldStop()) return { turns, stopped: "shouldStop" };
    }
    return { turns, stopped: "max_turns" };
}

/**
 * Run one pilot stage as a tool-calling loop against an OpenAI-compatible endpoint. Mirrors runStage's query()
 * semantics: execute tool calls against the veritas handlers, stop when shouldStop() (a done tool fired), the model
 * stops, or maxTurns is reached. mode "auto" (default) uses native function-calling and falls back to a text (ReAct)
 * protocol if the endpoint rejects the tools param or the model never uses it — so a model without native tool
 * support (but able to emit JSON) still drives the pilot. Returns the assistant text-turn count for the turn budget.
 */
export async function runOpenAiAgentLoop(p: OpenAiLoopParams): Promise<OpenAiLoopResult> {
    p = { ...p, headers: { ...createProviderHeaders(p.baseURL), ...p.headers } };
    const byName: ToolMap = stageToolCatalog(p.tools, p.allowed, p.initialTools);
    const mode = p.mode ?? "auto";

    if (mode === "text") return runTextMode(p, byName);

    const res = await runNativeMode(p, byName);
    if (mode === "native") {
        const { toolCalls: _drop, ...rest } = res;
        return rest;
    }
    // auto: fall back to text if the endpoint rejected the tools param, or the model ignored tools (did no work).
    const rejectedTools = res.stopped === "error" && !res.contextFailure && res.toolCalls === 0 && /tool|function|400|404|not support|unsupport|invalid/i.test(res.error ?? "");
    const ignoredTools = res.stopped === "no_tool_calls" && res.toolCalls === 0;
    if (rejectedTools || ignoredTools) {
        p.onText?.("(native tool-calling unavailable on this endpoint — using the text tool protocol)");
        return runTextMode(p, byName);
    }
    const { toolCalls: _drop, ...rest } = res;
    return rest;
}
