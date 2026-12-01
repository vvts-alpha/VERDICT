import { test } from "node:test";
import assert from "node:assert/strict";
import { mutationFromRecord, effectiveCreds } from "./mutations.js";
import { sessionRefOf } from "./checks.js";
import type { PilotSession } from "./tools.js";
import type { EvidenceRecord } from "@veritas/scanner";
import type { StateEvent } from "@veritas/core";

function session(over: Partial<PilotSession> = {}): PilotSession {
    return {
        currentRole: "user-1",
        boundRole: "user-1",
        currentCookie: "",
        currentBearer: "jwt-user1",
        currentScreenId: "s-1",
        roleCreds: new Map([
            ["user-1", { username: "user-1@juice-sh.op", password: "user-1pass" }],
            ["admin", { username: "admin@juice-sh.op", password: "admin123" }],
        ]),
        ...over,
    } as unknown as PilotSession;
}

function rec(input: { method?: string; url: string; body?: string; headers?: Record<string, string>; status?: number }): EvidenceRecord {
    return {
        id: "ev-1",
        screenId: "s-1",
        validator: "v",
        kind: "positive_replay",
        note: "",
        recordedAt: "",
        request: { method: input.method ?? "GET", url: input.url, headers: input.headers ?? {}, body: input.body ?? null },
        response: { status: input.status ?? 200, headers: {}, body: "" },
    } as unknown as EvidenceRecord;
}

const ownHeaders = { authorization: "Bearer jwt-user1" };

test("password-change canonicalizes the new value onto the password field", () => {
    const m = mutationFromRecord(session(), rec({
        url: "http://t/rest/user/change-password?new=Rotated123&repeat=Rotated123",
        headers: ownHeaders,
    }));
    assert.ok(m);
    assert.equal(m.fields.password, "Rotated123", "the new password is findable under the canonical key");
    assert.equal(m.action, "password-change");
});

test("POST body newPassword/repeatNewPassword keys are captured and canonicalized", () => {
    const m = mutationFromRecord(session(), rec({
        method: "POST",
        url: "http://t/rest/user/change-password",
        body: JSON.stringify({ currentPassword: "old", newPassword: "Rotated456", repeatNewPassword: "Rotated456" }),
        headers: ownHeaders,
    }));
    assert.ok(m);
    assert.equal(m.fields.password, "Rotated456");
});

test("own-session password change is attributed to the acting role's username", () => {
    const s = session();
    assert.equal(sessionRefOf(ownHeaders), sessionRefOf({ authorization: "Bearer jwt-user1" }));
    const m = mutationFromRecord(s, rec({
        url: "http://t/rest/user/change-password?new=Rotated123&repeat=Rotated123",
        headers: ownHeaders,
    }));
    assert.ok(m);
    assert.equal(m.subject, "user-1@juice-sh.op", "the rotation lands on the account that actually owns it");
});

test("a password change fired with a foreign (stolen/SQLi) token is NOT attributed to the worker role", () => {
    const m = mutationFromRecord(session(), rec({
        url: "http://t/rest/user/change-password?new=Rotated123&repeat=Rotated123",
        headers: { authorization: "Bearer sqli-admin-token" },
    }));
    assert.ok(m);
    assert.notEqual(m.subject, "user-1@juice-sh.op", "must not rewrite the worker role's credential with someone else's rotation");
});

test("explicit email subject wins over inference (cross-account change)", () => {
    const m = mutationFromRecord(session(), rec({
        url: "http://t/rest/user/change-password?new=Cross1&repeat=Cross1&email=admin@juice-sh.op",
        headers: ownHeaders,
    }));
    assert.ok(m);
    assert.equal(m.subject, "admin@juice-sh.op");
});

test("end-to-end: effectiveCreds recovers a rotated password from the ledger", () => {
    const s = session();
    const m = mutationFromRecord(s, rec({
        url: "http://t/rest/user/change-password?new=Rotated789&repeat=Rotated789",
        headers: ownHeaders,
    }));
    assert.ok(m);
    const events: StateEvent[] = [{ type: "mutation_recorded", payload: { mutation: m } } as unknown as StateEvent];
    const out = effectiveCreds(events, { username: "user-1@juice-sh.op", password: "user-1pass" });
    assert.equal(out.password, "Rotated789", "re-login uses the ledger's latest password");
    const other = effectiveCreds(events, { username: "admin@juice-sh.op", password: "admin123" });
    assert.equal(other.password, "admin123", "other roles are untouched");
});
