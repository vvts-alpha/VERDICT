# ABEMA playback-license authorization test plan

**Status:** planning document only — **no testing has been performed**.<br>
**Date:** 2026-12-01<br>
**Program:** [CyberAgent, Inc. / ABEMA Bug Bounty Program on IssueHunt](https://issuehunt.io/programs/75563b98-3a9c-4ca3-956d-07b30d5d3962)

This is a go/no-go artifact for a possible manual authorization test. It is not a vulnerability report, not proof that a vulnerability exists, and not authorization to test.

## 1. Question to answer

Can a **single self-owned non-premium ABEMA account** obtain a playback license for premium-only content by manipulating or reusing the license-request context — for example by swapping the content identifier, license ticket, content type, or host implementation?

If yes, the license service may be enforcing authentication without enforcing the object-level entitlement. That is a BOLA-like authorization failure / business-logic entitlement bypass. The final report should describe the concrete impact rather than relying on the label “BOLA”.

## 2. Hard authorization boundary

Do not execute any production-facing part of §7–§8 unless vvts explicitly authorizes the test, in writing, for his own account and a specific testing window.

Even after authorization:

- Use **one existing free ABEMA account owned by vvts**. Never use, borrow, enumerate, guess, or interact with any account the tester does not own.
- No sign-up, no account creation, no plan change, no purchase, no payment-method use, and no spending.
- No automated scanners, fuzzers, brute force, content-ID enumeration, crawling, or high-volume repetition. Manual browser DevTools, Burp Repeater, or individually written `curl` commands only.
- No testing or replaying against out-of-scope infrastructure. The CDN host used for media manifests/segments is not the target; do not alter or probe CDN requests. If normal browser use does not expose the needed premium license request, stop rather than manufacturing it from out-of-scope traffic.
- No DRM cryptanalysis, key extraction, third-party DRM-decryption tooling, media downloading, content saving, redistribution, or bypass-development. The security question is whether the server **issues a license object** to an unentitled account.
- Stop immediately if other users’ data appears, service impact is possible, the account’s free/non-premium state is uncertain, or the test would exceed the program rules.

This document intentionally uses placeholders. It contains no live tokens, cookies, license keys, or real test evidence.

## 3. Public-source basis

Public material reviewed on 2026-12-01 supports the following planning assumptions:

| Fact used here | Public evidence | Notes |
|---|---|---|
| ABEMA’s IssueHunt scope includes Web Service / REST API `*.abema.io` and `*.abema-tv.com`; rewards are Low ¥10,000, Medium ¥30,000, High ¥100,000, Critical ¥100,000–¥300,000, with Informational unpaid. | [Official IssueHunt program page](https://issuehunt.io/programs/75563b98-3a9c-4ca3-956d-07b30d5d3962) | Read unauthenticated in a browser. Always recheck before execution because program terms can change. |
| Reports must be manual and reproducible; automated-tool reports without analysis are prohibited; one vulnerability per report; generative AI may assist with report writing only if reviewed; rewards are counted per corrected root cause; testers must not interact with accounts they do not own. | Same program page, especially Program Rules and Submitting Reports | These rules shape the test design below. |
| IssueHunt’s terms prohibit automated vulnerability-scanner attacks, accessing third-party personal information, and using a vulnerability to view/delete/modify/publish user or third-party data. | [IssueHunt Terms of Use, Article 14](https://issuehunt.io/terms) | Manual, self-owned, minimal testing only. |
| Legacy HLS clients request `https://license.abema.io/abematv-hls` with a media token in query parameter `t` and a JSON body containing a license ticket field such as `lt`; a successful response is expected to contain at least `cid` and key material field `k`. | [yt-dlp `abematv.py` lines 61–82](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/abematv.py#L61-L82), [streamlink `abematv.py` lines 54–83](https://github.com/streamlink/streamlink/blob/3d58260110632085ef7de00e9877a27b1e2e395e/src/streamlink/plugins/abematv.py#L54-L83) | Independent open-source client implementations corroborate the legacy endpoint shape. |
| A premium-only stream can produce `403 Forbidden` at the playback-license request. A public yt-dlp issue comment says the browser used `license.p-c3-e.abema-tv.com` while the client used `license.abema.io`, and both hosts gave identical responses in that reporter’s replication. | [yt-dlp issue #7775](https://github.com/yt-dlp/yt-dlp/issues/7775), especially [this comment](https://github.com/yt-dlp/yt-dlp/issues/7775#issuecomment-1791673212) | This is the public basis for treating both current-host and legacy-host HLS behavior as worth comparing manually after authorization. |
| Public DASH client material uses `https://license.p-c3-e.abema-tv.com/abematv-dash` with query parameters `t`, `cid`, and `ct`, and a JSON body shaped like `{"kids":[...],"type":"temporary"}`. It treats a JSON error `playback not allowed` as `require_premium`. | [`pydabema/decrypt.py` lines 20–36 at commit `8b6748d`](https://github.com/China-chan/pydabema/blob/8b6748d5b3794eb57cae7ee360f027d09f7da3f2/pydabema/decrypt.py#L20-L36) | This is a third-party DRM-circumvention project. It is cited only as public evidence of endpoint/request shape; do **not** run, import, adapt, or use it. |
| ABEMA documents that some ABEMA Video content is available only to ABEMA Premium users, and that downloaded works can require license renewal. | [ABEMA Help: ABEMAビデオとは？](https://help.abema.tv/hc/ja/articles/360013535772-ABEMA%E3%83%93%E3%83%87%E3%82%AA%E3%81%A8%E3%81%AF), [ABEMA Help: ダウンロードした作品が再生できません](https://help.abema.tv/hc/ja/articles/52111481877273-%E3%83%80%E3%82%A6%E3%83%B3%E3%83%AD%E3%83%BC%E3%83%89%E3%81%97%E3%81%9F%E4%BD%9C%E5%93%81%E3%81%8C%E5%86%8D%E7%94%9F%E3%81%A7%E3%81%8D%E3%81%BE%E3%81%9B%E3%82%93) | Establishes the business meaning of premium entitlement and license state, not the endpoint behavior. |

No separate purchase-entitlement endpoint was identified in the reviewed public material. For this plan, the playback-license endpoint is treated as the enforcement boundary because clients must obtain a license before playback.

## 4. Target endpoints and request shapes

In-scope hosts under the program’s REST API wildcard:

1. `license.p-c3-e.abema-tv.com/abematv-dash`
2. `license.p-c3-e.abema-tv.com/abematv-hls`
3. `license.abema.io/abematv-hls` (legacy)

Observed public shapes, shown only as placeholders:

```http
POST /abematv-dash?t=<own-media-token>&cid=<content-id>&ct=<content-type> HTTP/1.1
Host: license.p-c3-e.abema-tv.com
Content-Type: application/json

{"kids":["<content-key-id>"],"type":"temporary"}
```

```http
POST /abematv-hls?t=<own-media-token> HTTP/1.1
Host: license.p-c3-e.abema-tv.com
Content-Type: application/json

{"kv":"<observed-version>","lt":"<license-ticket>"}
```

The exact JSON fields and browser/device query parameters must come from the tester’s own normal browser traffic during the authorized window. Do not copy secrets, tokens, key identifiers, or application constants from third-party exploit code.

## 5. Authorization model and hypotheses

A secure license service should evaluate at least:

- **Subject:** the authenticated account represented by the media/session token.
- **Object:** the content object identified by `cid`/`ct` for DASH or by the license ticket `lt` for HLS.
- **Context:** device/session binding, expiry, playback type, and any other server-side entitlement context.

A vulnerability exists only if the service issues a usable license object when the subject lacks the object entitlement.

### Hypotheses

| ID | Hypothesis | Minimal manual variant |
|---|---|---|
| H1 | Object identifier substitution: the service validates the account token but not whether that account is entitled to the requested premium object. | In a well-formed free-content DASH request, replace only the object fields (`cid` and matching `kid`) with the premium object observed in the tester’s own browser traffic. In HLS, use the free account’s media token with the premium license ticket `lt` observed in the tester’s own browser traffic. |
| H2 | Request-context reuse: a media token/session context established during free playback can be reused against premium content because the license service does not independently re-check entitlement. | Reuse the same self-owned media token and browser/device context first seen in free playback, changing only the target object. Compare with a fresh token if needed. |
| H3 | Content-type confusion: `ct=program` and `ct=slot` are not consistently bound to the object class, so a mismatched type may bypass entitlement. | Try at most one mismatched `ct` for the already selected premium object. No enumeration or guessing of IDs. |
| H4 | Implementation divergence: current and legacy HLS hosts enforce different authorization logic. | Replay the same self-owned, player-shaped HLS request once against each host and compare status/body shape. If both fail the same way or both succeed for the same reason, treat them as one root cause unless proven otherwise. |

Non-goals: CDN authorization, media segment access without a license, DRM cryptographic weaknesses, account sharing, credential attacks, purchase-flow tampering, payment behavior, broad object enumeration, and any access to other users’ data.

## 6. Local oracle rehearsal

VERDICT already has a local-only BOLA harness in [`templates/bola-poc`](../templates/bola-poc/README.md). It demonstrates the response oracle this plan uses:

| Case | Local secure endpoint | Local vulnerable endpoint |
|---|---|---|
| Owner token requests its own protected item | `200` with protected payload | `200` with protected payload |
| Non-owner token requests the same item | `403` with an authorization error | `200` with the protected payload because the object ownership check is missing |

Before touching production, the tester may run the local harness only and confirm they can capture the difference between secure `403` and vulnerable `200` evidence. This rehearsal is optional and does not involve ABEMA.

For ABEMA, the analogous interpretation is:

| ABEMA result under the free non-premium account | Interpretation |
|---|---|
| Free, entitled content returns `200` with a normal license-shaped body | Positive control: request construction and account session are basically valid. |
| Premium-only content returns `403`, commonly with `error: playback not allowed` or equivalent, and no license key material | Secure negative result: object entitlement is enforced. |
| Invalid/nonexistent/mismatched object returns a 4xx or otherwise fails | Negative control: the endpoint is not merely returning a catch-all success. |
| Premium-only content returns `200` with license key material for the free account, repeatable manually | Candidate vulnerability: entitlement check may be missing or bypassed. |
| `200` without usable license material, or only the UI appears to unlock while no license is issued | Inconclusive / not enough for a report. |

VERDICT’s evidence discipline should still guide confirmation: a failing negative control plus at least two successful manual positive replays. Adapted here, that means an invalid or unentitled request must fail while the candidate unauthorized premium-license request succeeds at least twice without automation.

## 7. Authorized execution setup

Proceed only after the sign-off in §12 is completed.

1. Re-read the official IssueHunt program page and confirm scope, rules, rewards, and submission status have not changed.
2. Confirm the account is vvts’s own account and currently non-premium/free. Do not change the plan.
3. Use a clean browser profile for testing. Sign in only to that account during the authorized window.
4. Through normal browser use, select:
   - one currently playable free video/slot (the free control object); and
   - one currently visible premium-only video/slot that the account cannot play (the premium test object).
5. Capture normal browser traffic with DevTools or a manual proxy. Do not scan. Identify whether the player actually reaches the in-scope license endpoint for each object.
6. Save evidence locally with tokens, cookies, account identifiers, media tokens, license tickets, and key material redacted in working notes. Keep unredacted secrets out of reports, Slack, tickets, and screenshots.
7. Use a small request budget: one object pair, one endpoint family at a time, no parallelism, at most two confirmation replays per candidate result, and stop after roughly 30–40 total manual requests.

If the browser never emits a premium license request because the UI blocks earlier, do not manufacture one from out-of-scope CDN traffic. Record that as a no-go for this hypothesis unless the needed values are already present in in-scope browser traffic.

## 8. Manual test matrix

Run the controls first. If they are inconsistent, stop and fix the test setup rather than inferring anything from noise.

| Step | Request | Expected secure result | Candidate vulnerable result |
|---|---|---|---|
| C1 | Free control object, DASH or HLS, exactly as shaped by normal browser traffic | `200` with normal license-shaped body | Not applicable; this is only a control. |
| C2 | Premium test object, same account, exactly as shaped by normal browser traffic | `403` such as `playback not allowed`, or another 4xx with no license key material | `200` with license key material. If this happens without any manipulation, reproduce it manually twice and skip to evidence review. |
| C3 | Deliberately invalid or mismatched object/control request, one request only | 4xx/error and no license material | A catch-all `200` would invalidate naive status-code interpretation; inspect body shape before proceeding. |
| H1-DASH | Free-account DASH request context, replacing only `cid` plus the matching `kid` with the already observed premium object values | `403`/4xx, no license key material | `200` with `keys[]` or equivalent license material for the premium object. |
| H1-HLS | Free-account media token with the already observed premium license ticket `lt` | `403`/4xx, no `k` license material | `200` with `k`/`cid` or equivalent license material for the premium object. |
| H2 | Same as H1 but compare a token/context first observed during free playback with a fresh token/context, changing no other variable | Both are denied for premium | One context obtains premium license material without entitlement. |
| H3 | Premium object ID with the other content type (`program` versus `slot`), one mismatched request only | 4xx/error, no license material | License material issued because type/object binding is missing. |
| H4 | Same player-shaped HLS request against `license.p-c3-e.abema-tv.com` and `license.abema.io` | Same denial on both | One host issues premium license material while the other denies it; evaluate whether this is one root cause before reporting. |

Important interpretation rules:

- Do not treat HTTP `200` alone as proof. The body must actually contain license material in the shape used by the real client.
- Do not decrypt, derive, or publish media keys. The presence of server-issued license material is evidence of issuance; normal browser playback for a few seconds may additionally establish impact if it happens through the unmodified client.
- Do not download or retain the media stream. Stop playback as soon as the entitlement effect is established.
- If playback succeeds but no license endpoint was involved, the issue is outside this plan.
- If only one host/path is affected, document that precisely. Do not generalize to all ABEMA playback.

## 9. Evidence to collect if a candidate appears

For each control and candidate request, record:

- UTC timestamp and testing window.
- Whether the object is the free control or premium test object, and the content type (`program` or `slot`).
- Host and path only (`/abematv-dash` or `/abematv-hls`), plus relevant non-secret query fields such as `ct`.
- HTTP status and response body shape, not secret values: for example “`keys` array present with one entry” or “`error` field present”.
- Whether the exact request was browser-generated or manually replayed, and which single field was changed.
- Whether the unmodified browser played the premium object. If yes, capture a screenshot that omits account identity, tokens, and unnecessary content frames.
- Account ownership and plan state as a factual statement; do not paste full account IDs, email addresses, cookies, bearer tokens, media tokens, or license keys into shared notes.

Evidence handling:

- Treat all report content and target responses as confidential under the program’s disclosure policy.
- Never paste live endpoints plus real tokens/responses into Slack or a public channel.
- Redact secrets in screenshots/HAR extracts before sharing. Keep any unredacted local capture private and delete it when no longer needed.
- Do not submit anything automatically. vvts reviews the final report before any submission.

## 10. IssueHunt rule mapping

| Program/rule requirement | How this plan complies |
|---|---|
| In-scope targets only | Tests are limited to the three license host/path combinations listed in §4. CDN, mobile apps, unrelated ABEMA APIs, and other domains are out of this plan. |
| Self-owned accounts only | One existing free account owned by vvts. No other accounts, cookies, tokens, or users. |
| Manual, reproducible PoC | Browser DevTools/Burp Repeater/individual manual requests only; no scanner, fuzzer, brute force, crawler, or automated replay loop. |
| One vulnerability per report / rewards per corrected root cause | Start with one entitlement-enforcement root-cause hypothesis. Do not file separate endpoint reports merely because DASH/HLS or current/legacy hosts differ if the evidence points to the same missing server-side entitlement check. Split only if the evidence clearly shows independent root causes, and let vvts make the final call before submission. |
| Generative AI assistance is allowed if reviewed | This document is a plan only. If AI helps draft any later report, vvts must review the final text for accuracy, concision, reproducibility, and confidentiality before submission. |
| Do not access or disclose third-party data | Stop on any unexpected user data. Evidence is limited to the tester’s own account state and license responses. |
| Reports must be verifiable and reproducible, not video/image-only | A later report should include exact manual steps, controls, response statuses/body shapes, and impact explanation, with secrets redacted. |

## 11. Reward-tier estimate

Only the program owner can assign severity and reward. Estimate for go/no-go prioritization:

| Tier | Likely fit for this hypothesis | Reasoning |
|---|---|---|
| Informational / no reward | No license material is issued; only a UI inconsistency, generic error, unusable/catch-all `200`, duplicate known behavior, or an out-of-scope CDN/DRM observation. | No demonstrable security impact or no reproducible vulnerability. |
| Low ¥10,000 | A narrow inconsistency is proven but practical impact is weak or highly conditional, such as a license-shaped response that cannot be shown to enable playback or affects only expired/non-actionable objects. | Some authorization inconsistency exists, but the business impact is limited or uncertain. |
| Medium ¥30,000 | The free account reproducibly obtains valid license material for some premium-only content, but impact is constrained to a narrow content class, unusual state, or uncertain usability. | Real entitlement-bypass evidence with limited breadth or confidence. |
| High ¥100,000 | The free account reproducibly obtains valid playback licenses for current premium-only content and the unmodified browser can play it without premium or purchase. | Direct, repeatable bypass of paid-content entitlement with clear business impact, but no third-party data exposure, account takeover, or broader platform compromise. This is the most plausible ceiling for the core hypothesis. |
| Critical ¥100,000–¥300,000 | Unlikely for license issuance alone. Would require evidence of much broader severe impact, such as mass account compromise, sensitive-data exposure, payment-system compromise, or platform-wide abuse at scale. | Premium-content entitlement bypass by one self-owned account is serious but normally does not reach critical impact by itself. |

Multiple affected endpoints do not necessarily multiply the reward because IssueHunt states rewards are based on corrected root causes.

## 12. Go/no-go decision

Current state: **GO for planning only; NO-GO for execution** until vvts signs off.

Execution is a go only when all are true:

- [ ] vvts explicitly authorizes the test and testing window.
- [ ] The official program page still includes the target hosts and permits this testing.
- [ ] The account is owned by vvts and confirmed non-premium/free.
- [ ] No account creation, purchase, plan change, or spending is required.
- [ ] The tester can obtain the needed request shapes from normal in-scope browser traffic.
- [ ] The test remains manual and within the request budget.

Execution is a no-go when any are true:

- [ ] The account is not wholly vvts’s own or its plan state is uncertain.
- [ ] Testing would require another person’s account/token/cookie or any third-party data.
- [ ] Testing would require automation, fuzzing, enumeration, credential guessing, or out-of-scope CDN probing.
- [ ] Testing would require DRM-decryption tools or saving/redistributing content.
- [ ] The program rules or scope changed, or vvts has not explicitly authorized execution.

Sign-off block for later use:

```text
Authorized by vvts:            yes / no
Account owner:                 vvts
Account plan confirmed free:   yes / no
Authorized date/time window:   <not filled>
Approved endpoints:            <not filled>
Tester:                        <not filled>
Notes/limits:                  <not filled>
```
