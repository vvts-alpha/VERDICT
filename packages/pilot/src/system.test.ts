import { test } from "node:test";
import assert from "node:assert/strict";
import { DIAGNOSE_PROMPT, operatorContextBlock, outputLanguageBlock, resolveOutputLanguage } from "./system.js";

// operatorContextBlock carries operator-supplied target FACTS into a stage's system prompt. The safety-critical
// property is that it is ADDITIVE and clearly fenced as facts-not-overrides — it must never read as license to
// disable the evidence-discipline / scope / safety rules the stage prompt already sets.

test("operatorContextBlock: includes the operator text verbatim (trimmed)", () => {
    const block = operatorContextBlock("  auth is a JWT in the X-Auth header  ");
    assert.match(block, /auth is a JWT in the X-Auth header/);
    // trimmed: no leading/trailing whitespace bleed from the operator input into the block body
    assert.ok(!block.includes("  auth is a JWT"));
});

test("operatorContextBlock: labels the text as facts that do NOT override the rules", () => {
    const block = operatorContextBlock("tenant id = last path segment");
    assert.match(block, /OPERATOR CONTEXT/);
    // must state it does not override safety/scope/evidence discipline (containment stays intact)
    assert.match(block, /do NOT override/i);
    assert.match(block, /evidence-discipline/i);
});

test("operatorContextBlock: is appended AFTER the stage prompt (additive, never a replacement)", () => {
    // Simulate the runStage composition: `${p.system}\n\n${operatorContextBlock(ctx)}`. The stage's own rules
    // (here a stand-in SAFETY line) must remain and precede the operator context.
    const stagePrompt = "STAGE RULES: confirm every finding with a negative control + >=2 positive replays.";
    const composed = `${stagePrompt}\n\n${operatorContextBlock("API is GraphQL at /graphql")}`;
    assert.ok(composed.startsWith(stagePrompt), "stage rules must come first");
    assert.ok(composed.indexOf("STAGE RULES") < composed.indexOf("OPERATOR CONTEXT"), "operator context must be appended after the stage rules");
    assert.match(composed, /GraphQL at \/graphql/);
});

// outputLanguageBlock carries the launch-time output-language choice into every stage's system prompt. It must
// govern PROSE only — the structural tokens that dedup keys, categoryOfFinding, and the app-wide signatures
// parse (the [category] tag, endpoints, payloads, quoted evidence) have to stay verbatim.

test("resolveOutputLanguage: resolves codes and native spellings to a canonical name, unknown passes through", () => {
    assert.equal(resolveOutputLanguage("ja"), "Japanese");
    assert.equal(resolveOutputLanguage(" 日本語 "), "Japanese");
    assert.equal(resolveOutputLanguage("English"), "English");
    assert.equal(resolveOutputLanguage("Valyrian"), "Valyrian");
});

test("outputLanguageBlock: instructs prose in the language while keeping structural tokens verbatim", () => {
    const block = outputLanguageBlock("ja");
    assert.match(block, /in Japanese/);
    assert.match(block, /VERBATIM/);
    assert.match(block, /\[category\]/); // the tag must be named as an exception — categoryOfFinding parses it
    assert.match(block, /CLASS NAMES/); // plan/coverage class names — coarseClass binds them literally
});

test("outputLanguageBlock: composes additively with the stage prompt (same choke point as operatorContextBlock)", () => {
    // Mirrors the runStage composition: [p.system, operatorContextBlock?, outputLanguageBlock?].join("\n\n").
    const stagePrompt = "STAGE RULES: confirm every finding with a negative control + >=2 positive replays.";
    const composed = [stagePrompt, operatorContextBlock("tenant id = last segment"), outputLanguageBlock("ja")].join("\n\n");
    assert.ok(composed.startsWith(stagePrompt), "stage rules must come first");
    assert.ok(composed.indexOf("OPERATOR CONTEXT") < composed.indexOf("OUTPUT LANGUAGE"), "language block appends after operator context");
});

// DIAGNOSE_PROMPT is replayed on every turn of every screen diagnosis — it is the largest fixed token cost of the
// run. Its per-technique operational detail lives in the tool schemas (the single authoritative source, deferred
// via load_assessment_tools); the prompt keeps only the non-deferrable discipline plus a compressed probe-selection
// index. These tests guard both ends: the prompt must stay small, and the discipline/trigger rules must not be
// silently dropped in a future edit.

test("DIAGNOSE_PROMPT: stays within the size budget (fixed per-turn cost)", () => {
    // Was 35.6k chars before the technique docs moved to tool schemas. Budget guards against re-inflation.
    assert.ok(DIAGNOSE_PROMPT.length < 22_000, `DIAGNOSE_PROMPT re-inflated to ${DIAGNOSE_PROMPT.length} chars — operational detail belongs in tool schemas, not the prompt`);
});

test("DIAGNOSE_PROMPT: keeps the non-deferrable evidence/verdict discipline", () => {
    for (const marker of [
        "NEGATIVE CONTROL", "POSITIVE REPLAYS", // evidence discipline core
        "verify_access", "not_bypass", // auth-bypass hard gate
        "screen_done", "coverage_status", // coverage contract
        "SEVERITY RUBRIC", "effectMarker", "SUSPECTED", "HIGH-HARM",
    ]) {
        assert.ok(DIAGNOSE_PROMPT.includes(marker), `DIAGNOSE_PROMPT lost required discipline marker: ${marker}`);
    }
});

test("DIAGNOSE_PROMPT: keeps the cross-probe trigger rules (not owned by any single tool schema)", () => {
    const p = DIAGNOSE_PROMPT;
    // escaped-but-reflected input is still an SSTI candidate — the probe_xss result must trigger probe_ssti
    assert.match(p, /escaped[\s\S]{0,120}probe_ssti|probe_ssti[\s\S]{0,200}escaped/i);
    // Mongo-ish backends ignore SQL payloads — a sqli-clean means nothing without probe_nosql
    assert.match(p, /Mongo[\s\S]{0,200}probe_nosql|probe_nosql[\s\S]{0,200}Mongo/i);
    // SPA/client-rendered reflection needs browser-execution confirmation
    assert.match(p, /SPA|client-rendered[\s\S]{0,200}probe_dom_xss|probe_dom_xss/);
    // persisted input must be tested at the render sink
    assert.match(p, /PERSISTED[\s\S]{0,200}probe_stored_xss/);
    // blind sinks go out-of-band
    assert.match(p, /probe_oob/);
    // intended-catalog FP rules survive compression
    assert.match(p, /PEOPLE-PICKER/);
    assert.match(p, /STORE \/ DEALER LOCATOR|DEALER LOCATOR/);
});

test("DIAGNOSE_PROMPT: names every probe family so the loader can be driven from the plan", () => {
    for (const tool of [
        "probe_params", "probe_xss", "probe_dom_xss", "probe_stored_xss", "probe_traversal", "probe_cmdi",
        "probe_sqli", "probe_nosql", "probe_ssti", "probe_idor", "probe_authz", "probe_csrf", "probe_cors",
        "probe_graphql", "probe_proto", "probe_redirect", "probe_upload", "probe_ssrf", "probe_oob",
        "analyze_session", "probe_jwt", "probe_user_enum", "probe_reset_poison", "probe_secrets",
        "probe_headers", "probe_logic", "probe_race", "compose_check",
    ]) {
        assert.ok(DIAGNOSE_PROMPT.includes(tool), `DIAGNOSE_PROMPT no longer names ${tool} — the model cannot know to load it`);
    }
});
