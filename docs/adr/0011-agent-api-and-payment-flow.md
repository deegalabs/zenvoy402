# ADR-0011: Agent API over a local socket and the pay_and_fetch flow

- **Status:** Accepted. ADR-0018 (Proposed) would scope the "operator CLI commands requiring the passphrase" clause; the agent API's method list is unaffected.
- **Date:** 2026-11-11

**Amendment 2026-11-20 (ADR-0029, Proposed):** every error also carries `retryable` and `owner_action`, booleans fixed by the code, its fixed message and whether a txid is attached; the codes are listed once in `crates/zenvoyd/agent-error-codes.json`. See [ADR-0029](0029-agent-api-error-contract.md).

**Amendment 2026-11-20 (ADR-0029 amendment, issue #116):** a response over the 10 MiB limit is `response_too_large` (not retryable, for the operator; with the txid after payment, which stays pending), no longer `fetch_failed`.

## Context

ADR-0006 chose a local API as the primary interface (no MITM proxy) with the daemon itself performing the HTTPS request. ADR-0003 forbids any agent-reachable path to secrets or policy. Issue #5 required a single owner for the wallet before agents can issue concurrent requests. The sibling-project review (Phase 2.5) asked for two-tier errors and a read-only budget check.

## Decision

**Transport.** Newline-delimited JSON over a Unix domain socket `<data-dir>/zenvoyd.sock` (mode 0600, inside the 0700 data dir) or, on Windows, a named pipe `\\.\pipe\zenvoyd-<network>` that rejects remote clients. No TCP listener. Requests are capped at 1 MiB; a stale socket is replaced only if the path is a socket.

**Methods** (full schema in [docs/API.md](../API.md)):
- `pay_and_fetch {url, method?, headers?, body_base64?}` → `{status, content_type, body_base64, payment|null}`
- `check {url, pay_to, amount_zats}` → `{allowed, code?}` — dry run, reserves nothing
- `status` → `{paused, synced, chain_tip, spendable_notes}`

There is deliberately **no** method to unlock, change policy, pause/resume, export keys, or pay an arbitrary address: those exist only as operator CLI commands requiring the passphrase.

**Flow** (`crates/zenvoyd/src/flow.rs`): https only → fetch → if 402, parse `PAYMENT-REQUIRED` (x402 v2) → select a Zcash `exact` option under the strict client profile (docs/spec/x402-zcash-client.md) → **guard evaluates and reserves** (payee pin, price caps, budgets, rate limit, kill switch) → wallet pays (memo `x402:v1:nonce=…` when the merchant uses memo binding) → commit → retry with `PAYMENT-SIGNATURE` every 5 s while the merchant answers 402, until a 2xx or `min(maxTimeoutSeconds, --max-wait)` (amended 2026-11-18 below).
- Agent-supplied `PAYMENT-SIGNATURE` / `X-PAYMENT` headers are stripped; hop-by-hop headers are dropped; redirects are not followed; responses are capped at 10 MiB with a 30 s timeout.
- **Idempotency:** a broadcast-but-unaccepted payment is cached by method + URL + payee + price (see the 2026-11-18 amendment below); repeating the call reuses the txid instead of paying again. The entry is dropped once the merchant accepts.
- A wallet failure releases the reservation; a successful broadcast commits it.

**Errors.** The agent receives `{code, message, txid?}` with stable coarse codes (`invalid_request`, `unsupported_challenge`, `no_compatible_option`, `merchant_not_allowed`, `payee_mismatch`, `price_not_allowed`, `rate_limited`, `budget_exhausted`, `paused`, `payment_failed`, `not_accepted`, `fetch_failed`, `unavailable`). Caps, amounts left, balances and parser details go only to operator logs. `txid` is included whenever money already moved.

**Single wallet owner.** One task owns the `Wallet` and the seed; payments, status and the periodic sync/note-split round are serialized through an mpsc channel. Proving runs in `block_in_place`.

## Alternatives rejected

- HTTP on loopback TCP: reachable by any local user/process and by browsers (DNS rebinding); a socket file gets OS permission checks for free.
- gRPC / HTTP over the socket: heavier dependency surface for three methods; JSON lines are trivially implementable in any agent language.
- Returning the challenge to the agent to pay itself (cronos-shield's MCP pattern): moves the spend decision into the untrusted process.

## Security and privacy trade-offs

- Today the socket is owned by the daemon's user (0600); separating agent and daemon OS users (Phase 4) means granting the agent's group connect permission only — never read access to the data dir.
- Payments are serialized at build time (~1.8 s each with a warm key); concurrency across confirmations still comes from note splitting.
- `check` answers may change before a real payment; it is advisory.

## Consequences

Paid end-to-end against a merchant needs a seller that issues x402 v2 challenges over HTTPS and verifies by trial decryption — built in Phase 4 (mock merchant). Phase 3 evidence: 14 x402 profile tests, 10 offline flow tests (including payee swap, inflated price, header injection, double-pay on retry, wallet failure), IPC framing test, and a live testnet session (status, check allowed/denied, free fetch passthrough, http refusal).

## Amendment 2026-11-18: host check before any request, pending payments by request, uncertain outcomes (issues #29, #57, #22)

Three rules of the flow change; the wire format and the agent methods do not. The agent API gains no field; its behaviour changes in the ways listed under "What changes for the agent".

1. **The guard speaks first.** "The guard runs before any network access" was true of payments only: the flow fetched the agent's URL, method, headers and body before any guard call. Now `Flow::pay_and_fetch` calls `Guard::host_allowed(host)` after parsing the URL and before the first request. It answers from state alone and writes nothing (no reservation, no ledger entry, so an agent cannot grow the ledger with it): the kill switch must be off, the host must be a valid name that is not an address literal (a dotted quad, a shortened or numeric form such as `127.1` or `2130706433`, or any name whose last label is all digits or a `0x` number), and the normalized name must be in `policy.domains`. The refusal carries the guard's coarse code (`paused`, `merchant_not_allowed`, `invalid_request`). `Guard::evaluate` still decides every payment after the challenge is known, and the same address-literal rule applies there.
2. **A pending payment is found by the request, not by the challenge or the price.** The cache of payments broadcast but not yet accepted is keyed by method, URL and payee. Neither the challenge bytes nor the price are part of the key because a merchant may change them with every challenge (the demo merchant issues a fresh memo-binding nonce each time; a merchant that quotes in another currency may change the amount), which made every retry a new payment. The guard still approves any new payment against the price of the challenge in front of it. The proof built for the paid challenge (with its own amount) is stored and sent again unchanged, so the merchant sees the transaction it was paid with; the fresh challenge is still parsed and must still select a valid option (a challenge the client would refuse today is refused even when a payment is pending). One lock per key is held from the lookup until the entry is written, so two overlapping identical calls cannot both pay; a call that arrives after another completed has nothing to reuse and is a new purchase. The body is not part of the key; the daemon sends GET and POST only.
3. **What completes a call.** Only a 2xx answer to the paid request completes it and clears the pending entry. A 402 is retried until the deadline (GET and HEAD) as before; any other status (3xx, 4xx, 5xx) returns `not_accepted` with the txid and keeps the entry, so the same request later reuses the payment. A request other than GET or HEAD is sent with the payment at most twice, so a POST is not delivered once per retry interval.
4. **An uncertain outcome carries its txid.** `PayError::MaybeSent` and `SpendError::MaybeSent` carry the transaction id when the broadcast failed after the transaction existed (`None` when the wallet task stopped and the id is unknown). The agent receives `payment_failed` with that `txid`, the flow remembers it as a pending payment, and the reservation stays open and counting until reconciled, as before.

### What changes for the agent

- A request to a host outside the allowlist, or while payments are paused, now fails with `merchant_not_allowed` / `paused` instead of being fetched (free fetches of listed hosts are unchanged).
- A non-2xx answer to the paid request is `not_accepted` with the `txid`, not a success.
- `payment_failed` can carry a `txid` when the outcome was uncertain.

### Trade-offs and what is not done

- Pending payments live in memory. A daemon restart, or the entry's expiry (`maxTimeoutSeconds` plus the retry window), forgets them, and a retry then pays again, within the budgets. Persisting them needs a place for the request URL; it is left open.
- The pre-check names hosts, not addresses: it does not resolve DNS, so a listed name that resolves to a loopback, private or link-local address is not refused here. The reference unit does not set `IPAddressDeny=`. Both remain open.
- The reuse after an uncertain outcome sends a proof for a transaction the network may never have seen; the merchant then answers 402 until the deadline and the call ends with `not_accepted`.

## Amendment 2026-11-18: bounded denials and stored resources, `check` bound to a challenge (issue #30)

1. **Denials cannot grow the ledger without bound.** `Guard::evaluate` still records a denied intent, now under three limits: a host that is not in the policy is written as the fixed label `<unlisted>` (its name is the agent's text); each (host, code) is written at most once per minute, as before; and at most 20 denials are written per minute in all. Denials the cap holds back are counted in memory and written as `suppressed` on the next denial that is recorded (an optional field of the `denied` entry; lines without it keep their bytes and MAC). A reservation stores at most 256 bytes of the resource (path and query), cut on a character boundary.
2. **`check` answers about challenges, not about numbers.** `check` took any payee and amount and returned the guard's verdict, which let a caller find the per-domain cap and the remaining budget by bisection. The guard now remembers the (host, payee, amount) of the challenges real merchants made (64 at most, ten minutes, memory only; written by `pay_and_fetch` after the host check) and `check` returns the verdict only for those; any other input gets `{"allowed": false, "code": "no_challenge"}`, listed host or not. The method name, parameters and SDK signatures are unchanged; `no_challenge` is a new code of `check` alone.

Trade-offs. The ledger does not show which denied hosts were attempted beyond the allowlist's own names and the count (the operator's log still has the clipped name). A suppressed count is lost if the daemon stops before another denial is recorded. `check` is less useful as a planning tool: it can only confirm a payment the agent is already being asked for, and the verdict for a challenge a colluding listed merchant crafts still shows the cap at that amount (the same information `pay_and_fetch` returns for it). The ledger is not rotated or checkpointed here (issue #80): it still grows, at a bounded rate (at most 20 denial lines a minute plus one `payee_mismatch` line per listed domain, plus reservations at the payment rate). A payee swap (`payee_mismatch`) is not subject to the global cap, because the (host, code) rule already allows at most one such line per listed host per minute and it is the evidence of a hostile merchant. Downgrade: a daemon from before this amendment refuses a ledger that holds a `denied` line with `suppressed` (an unknown field; it fails closed with an integrity error and needs `ledger reset`); a ledger without such a line opens in both directions. `check`'s usefulness after this change is tracked in #79.

## Amendment 2026-11-19: two statements corrected

Nothing in the flow changes; two sentences above no longer match the code.

1. The "Idempotency" item under **Flow** says a pending payment is cached by "method + URL + payee + price". Since point 2 of the first 2026-11-18 amendment ("host check before any request, pending payments by request, uncertain outcomes") the price is not part of the key: a pending payment is found by method, URL and payee.
2. Point 2 of that same amendment ends "the daemon sends GET and POST only". Over clearnet the daemon sends GET, POST, PUT, DELETE and HEAD (`crates/zenvoyd/src/http.rs`); only the Tor fetcher limits a request to GET or POST (I-092).

The memo-binding rules a merchant must follow for the proof the flow sends (a nonce kept valid when a newer challenge is issued, values checked from what was issued with the nonce) are now numbered in [docs/spec/x402-zcash-client.md](../spec/x402-zcash-client.md) §3.2 and §3.3; section 4 there describes the retry behaviour of this ADR.

## Amendment 2026-11-20: a pending payment is found by the request body too

A pending payment is found by method, URL, payee and request body. The key holds a SHA-256 digest of the body, so an entry's size does not depend on the body; no body and an empty body have the same digest (both send zero body bytes), whatever the method. A request with the same method, URL and payee and another body gets its own payment decision from the guard and is never sent the pending proof; the proof is sent again only with the body that received the paid challenge. This replaces "The body is not part of the key" in point 2 of the first 2026-11-18 amendment and the key named in point 1 of the 2026-11-19 amendment. MaybeSent handling, the one lock per key and "only a 2xx answer completes a call" are unchanged (I-053, I-141). Trade-off: an agent that sends the same request with a body that differs in bytes only (field order, whitespace) is asked for a new payment, within the budgets; the daemon does not normalize bodies. Request headers are not part of the key: a retry with the same method, URL, payee and body and other headers reuses the pending payment and is sent with the retry's own headers (residual in docs/threat-model.md).

## Amendment 2026-11-20: a terminal refusal ends the retries (issue #97)

Until now every 402 to the paid request was retried every 5 s until the deadline, so a proof the merchant had refused for good (seen in the gate 2 run: CipherPay answering `payment-replayed`) cost the agent the whole wait before `not_accepted`. The flow now tells the two apart, by the rule in docs/spec/x402-zcash-client.md section 4: a 402 whose `PAYMENT-REQUIRED` `error`, or whose JSON problem body `type` (last path segment), names a code of the profile's fixed terminal set (`payment-replayed`; the x402 v2 `invalid_payload`, `invalid_network`, `invalid_scheme`, `unsupported_scheme`, `invalid_x402_version`, `invalid_payment_requirements`) ends the call at once with `not_accepted`, the txid, and a fixed message for the category (replayed or invalid). The pending entry is not removed: while the daemon remembers the payment (in memory, until `maxTimeoutSeconds` plus the retry window, or a restart), the same request presents the same proof again and is not paid again; once the entry has expired, a retry is a new purchase decided by the guard, as for any pending payment (I-053, #74). Every other 402 is "not yet", as before. Only a 402 is examined: any other status, whatever it carries, is handled as before (a 2xx is the content).

Chosen: a closed list of codes, matched exactly (the whole text or the part before a `:`, case and `_`/`-` folded). Rejected: (a) treating any 402 that carries an `error` as terminal, because CipherPay and the demo merchant both put an error on the "not confirmed yet" answer (CipherPay's `payment-invalid` covers both a wrong payment and an unconfirmed one); (b) substring or keyword matching on merchant text, which turns lookalikes and prose into decisions; (c) dropping the pending payment on a terminal refusal, which would let the next identical request pay again for something the merchant may have already settled (a replay answer can follow a settle whose response was lost). Keeping it only delays that: the entry's normal expiry has the same effect later, and a refusal that is known to be final makes that expiry certain to end without acceptance.

Security trade-off. The merchant's text is untrusted. It decides only how soon the call ends, never whether money moves: a lie in either direction (a false terminal code, or a false "not yet") costs the agent time, not funds, because the pending entry and the guard are untouched, and the agent never sees the merchant's words (no prompt injection through the error message). The flow fails toward retrying: an unknown code, a code over 64 bytes, a body over 16 KiB, or a header or body that does not parse is "not yet". Residual: an agent that repeats the request after the entry has expired pays again, within the caps and budgets (the residual of docs/threat-model.md, #74; a longer-lived marker for refused payments would close it and is not done here); of two identical calls in flight that share one payment, the one the merchant answers with a replay is told that the request is not paid again while the daemon remembers the payment, but the other call's 2xx has already cleared the entry, so its next retry is a new purchase; a wrong payment that a merchant reports without one of the listed codes (no Zcash mismatch code exists) still waits for the deadline; a merchant that answers `payment-replayed` to a proof it never consumed turns a pending payment into a dispute the operator settles with the txid.

## Amendment 2026-11-20: no body on GET or HEAD (issue #108)

The clearnet fetcher sent a body on a GET; the Tor fetcher's GET path cannot carry one and dropped it. The pending key holds the body's digest, so over Tor the key described bytes that were never sent. A GET or HEAD (method compared without case) with a non-empty body is now refused at the agent API with `invalid_request` ("a GET or HEAD request cannot carry a body"), before the host check and before any request or payment; an empty body is no body. Both fetchers apply the same rule as a backstop (`http::request_body`): a non-empty body on GET or HEAD is an error, never dropped, and an empty one is sent as no body, so a clearnet GET carries no `content-length`, as over Tor.

Chosen: refuse. Rejected: sending the body on both paths, because the Tor client's GET has no body parameter (the change would mean building the request by hand) and RFC 9110 gives a GET body no meaning, so merchants and intermediaries treat it inconsistently; and dropping it silently, because the key and the wire would disagree. Trade-off: an agent that relied on a GET body over clearnet now gets `invalid_request`; no money moves either way.

## Amendment 2026-11-20: how the pending key compares URLs (issue #109)

The pending key held the URL as the agent gave it, so `https://API.example.com/r` and `https://api.example.com/r`, which the guard treats as the same merchant and which send the same request, were two requests: the second paid again, within the budgets. The key now holds the URL normalised by one rule, written in docs/spec/x402-zcash-client.md section 4: the host as the guard's `normalize_host` returns it (lower case, one trailing dot removed), the path and query byte for byte, an empty path as `/`, no fragment (neither fetcher sends one). Ports need no rule: the guard refuses any port, `:443` included, before the key is computed. The key's first line is now a format label, `zenvoy-pending-v2`; pending payments are held in memory only, so no entry written under the old format exists in a daemon running the new one.

Chosen: normalise the host exactly as the guard does and nothing else. Rejected: (a) full RFC 3986 normalisation of path and query (percent-decoding unreserved characters, dot segments, parameter order), because the merchant decides what a path means; two spellings the daemon folded together could be two resources, and the proof of one would be presented for the other; (b) keeping the URL as given, which pays again for a spelling the guard already treats as the same merchant. Trade-off: a byte-level difference in path or query is a new payment decision, within the caps and budgets (the side the flow errs on everywhere: a new decision by the guard, never a proof sent for another request). The daemon hands the agent's spelling to the HTTP client, which over clearnet normalises it before sending (the `url` crate behind reqwest, among others, resolves dot segments such as `/x/../` and `%2e`, drops tabs, newlines and trailing spaces, percent-encodes spaces, quotes and non-ASCII, and reads `\` as `/`), so the request line on the wire can be the same for path or query spellings the key keeps apart: those pay again, within the caps and budgets. The host on the wire may still differ from the key's: over clearnet by a trailing dot; over Tor also by letter case, since the Tor client keeps the agent's spelling of the host (read in the dependency, not observed). A merchant that answers `api.example.com.` (or `API.example.com` over Tor) differently from `api.example.com` gets the reused proof with the retry's spelling.
