# ADR-0029: Agent API error contract: `retryable`, `owner_action` and one shared list of codes

- **Status:** Proposed
- **Date:** 2026-11-20
- **Amends:** [ADR-0011](0011-agent-api-and-payment-flow.md) (the "Errors" paragraph: the error object gains two fields)
- **Related:** [ADR-0010](0010-guard-policy-and-ledger.md) (coarse denial codes), issue #36, issue #113, PR #112 (terminal 402 refusals)

## Context

Issue #36: an agent that gets an error from `pay_and_fetch` cannot tell whether to wait and retry, to change its request, or to stop and involve the operator. `payment_failed` covers both "nothing was sent, try again later" and "the outcome is unknown and a retry may pay again". After PR #112, `not_accepted` covers both "the merchant has not accepted yet, retry and the payment is reused" and "the merchant refused the proof for good (replayed or invalid), do not retry"; only the message tells them apart, and the SDKs and the MCP adapter told the agent to retry in every case (#113). The error codes were also written down three times (daemon, Python SDK, TypeScript SDK) with nothing keeping them equal; the SDKs still listed `internal_limit`, which only the guard's internal-operation path (`authorize_internal`, note splits) returns and the agent API never sends.

The issue also says "policy refusals all carry the same sentence". That part is deliberate: ADR-0010 and ADR-0011 keep the caps, budgets, pins and allowlist out of the agent's reach, and the fixed sentence is one of the ways they do so. The issue's other two items were already done on `main` when this ADR was written: `status` returns `api_version` and `network` (commit e055afe), and the MCP adapter returns paid bodies whole, binary as an embedded resource blob, with tests (`sdk/mcp/server.test.ts`, "long paid text arrives whole", "paid binary arrives byte-identical").

## Decision

1. **Two booleans on every error.** The error object is `{code, message, retryable, owner_action, txid?}`.
   - `retryable`: retrying the same request later can succeed with nobody changing anything. With a `txid`, a retry reuses the payment only while the daemon remembers it (the challenge's `maxTimeoutSeconds` plus its retry window, 120 s by default; forgotten on a restart); after that a retry is a new payment, within the operator's budgets. Retry soon, not on a long backoff.
   - `owner_action`: the operator has to act, or at least look, before the request can succeed.
   Both may be true ("it may clear by itself; if it persists, the operator looks"). The fields are added, nothing is removed or renamed, so `api_version` stays `"1"` and a client that predates them works unchanged.
2. **The booleans follow from what the agent already sees.** Each code has one default pair (`crates/zenvoyd/src/errors.rs`). Only two codes have other cases, and each case has its own fixed message the agent already receives:
   - `not_accepted`: not yet, or an error status (true, false); refused for good as replayed or invalid (false, true).
   - `payment_failed`: not sent (true, true); uncertain with a known txid, which a retry reuses (true, false); uncertain without a txid, so a retry is a new payment decision (false, true); a proof that could not be built from the txid (false, true).
   The pair is therefore a function of (code, message, txid present). Policy refusals keep one sentence per stage and get the pair of their code, whichever rule of that code refused. The table is in docs/API.md.
3. **One list of codes.** `crates/zenvoyd/agent-error-codes.json` lists every code, the SDK error class it maps to, every pair the daemon sends for it (with the condition), and a `fallback` pair. Three test suites compare their own table with it: the daemon (`errors::tests`, which also checks that every code the guard can give the agent is listed), Python (`ErrorContractTests`) and TypeScript (`client.test.ts`). The SDKs hold a copy in code (no file to ship or read at run time); a test fails when the copy and the file differ. The file sits under `crates/` rather than `docs/spec/` because the CI path filter (`.github/ci/classify.sh`) runs no test for a change under `docs/`, and a path under `crates/` runs both the Rust and the SDK jobs. `internal_limit` is dropped from the SDKs.
4. **SDKs.** `ZenvoyError` exposes `retryable` and `owner_action` (`ownerAction` in TypeScript). The daemon's values win. A daemon that predates them, or sends a value that is not a boolean, gets the code's `fallback`; for `not_accepted` the fallback reads the message: both refusal messages contain "will not accept it" and the "not yet" messages do not. An unknown code is treated as not retryable and needing the operator. `NotAccepted` adds `refused_for_good` / `refusedForGood`. An SDK also raises `unavailable` itself: on a connect failure, nothing was sent, (true, true); once a `pay_and_fetch` request has been written, any local failure (closed connection, timeout, unreadable or oversized answer) is (false, true) with a fixed message saying a payment may have been made, because the daemon may have paid and, after a restart, forgets the pending payment. This case is listed in the shared file as SDK-only (security review ZV-36-1). The `payment_failed` fallback is the cautious pair (false, true), because an older daemon's message alone does not tell a retry that reuses the payment from one that may pay again.
5. **MCP adapter.** An error result is the error code and message plus one fixed sentence chosen from the two booleans (retry later; retry and tell the operator if it persists; do not retry, only the operator can change it; change the request), with a txid-specific sentence when money moved: a `not_accepted` refused for good says not to retry and to have the operator reconcile the txid. `structuredContent` is `{error: {code, retryable, ownerAction, txid}}`.

## Alternatives rejected

- **A `reason` or `rule` field naming the refusing rule** (per-call cap, per-resource price, global or per-domain budget). It would tell the agent which limit it hit, the information ADR-0010 keeps in the operator's log; an agent could then probe for the cheaper path around a cap. Rejected.
- **A `retry_after` in seconds.** For `budget_exhausted` and `rate_limited` it would reveal when the window frees, which is the spend history and the cap. A boolean says "later" without saying when.
- **Separate codes for the `not_accepted` and `payment_failed` cases** (`refused`, `maybe_sent`). Older SDKs map unknown codes to the base error and would lose the `NotAccepted` class and the txid handling, so this breaks an older SDK; the booleans are additive.
- **SDKs read the JSON file at run time.** The Python package and the TypeScript source would have to ship and locate it; a copy checked by the tests gives the same single source without that.
- **Distinguishing `payment_failed` causes further** (insufficient funds, unconfirmed notes, fee above the ceiling). The fee ceiling is operator policy and the funds are the balance, both hidden from the agent. They stay in one case (true, true).

## Security and privacy trade-offs

What the agent learns: nothing it did not already know. The booleans are fixed per (code, message, txid present), all of which it already receives; a test asserts that the policy refusals of a flow carry their code's default pair and one shared sentence (`flow::tests::policy_refusals_carry_only_what_their_code_says`). It still cannot learn a cap, a budget, the remaining room, the pinned payee, the allowlist beyond the host it asked for, the balance, or the wallet's failure cause.

What changes for an attacker: a hijacked agent gets clearer advice on when to stop, which reduces pointless retries; the advice creates no payment path: a late retry, after the daemon has forgotten the payment, is a new purchase decided by the guard within the caps and budgets, as before (#74). A merchant on the allowlist chooses between the two fixed pairs of `not_accepted` by the code it returns (and can shorten how long a retry reuses the payment with a small `maxTimeoutSeconds`), but cannot put text into the error: the terminal category comes from the closed code list of PR #112 and the merchant's text is never echoed. A daemon that lies is out of scope (it holds the keys).

Residual: the SDK fallback for `not_accepted` against an older daemon matches a fixed phrase of the daemon's own message; a daemon whose messages change without the fields would fall back to "not yet". The daemon sends the fields, so this concerns only mixed old-daemon/new-SDK setups, and "not yet" is the old behaviour.

## Consequences

- A new code, or a new case of an existing code, needs an entry in `crates/zenvoyd/agent-error-codes.json`, in `errors.rs`, in both SDK tables and in docs/API.md; the tests fail until the four agree.
- `check` results are unchanged: they carry a code from the same list and no booleans.
- If a later version needs to remove a code or change what a pair means, that is an `api_version` bump.

## Amendment 2026-11-20: `response_too_large` (issue #116)

A response over the fetchers' 10 MiB limit was `fetch_failed` with "the merchant could not be reached" and (true, false): after payment a retry reused the payment and met the same limit, so the advice was wrong twice. It now has its own code, `response_too_large`, with one case (false, true), for the paid answer (txid attached, the payment stays pending) and for the first answer of a call (no txid; the message says this call paid nothing, since a payment an earlier call made for the same request may be pending); each has its own fixed message. The fetchers report the limit as a distinct value (`flow::FetchError::TooLarge`; over Tor, the body reader returns it instead of an error), so the flow never has to read error text. `money_moved` is "maybe" and the fallback is (false, true), so the cautious-fallback rule of point 4 now pins two codes; the SDKs map it to `MerchantError`.

Chosen: a new code. Rejected: (a) a second case of `fetch_failed`, because the cautious-fallback rule would then make the `fetch_failed` fallback (false, true) and an older daemon's transient network failures would read as "do not retry"; (b) changing only the message, which leaves the pair wrong. An older SDK that does not know the code gets the base error class with the daemon's own booleans, and treats a code it does not know as (false, true) when the booleans are absent, which is the right pair here.

The limit stays a daemon constant, not an operator setting, in this change: it bounds the memory a hostile allowlisted merchant can make the daemon hold per call (16 connections at once), and the response is returned whole on one agent API line. Raising it is a separate decision with its own memory bound; it is left to an issue. Trade-off: a merchant that serves a paid resource over 10 MiB cannot be used, and its payment is a matter for the operator to reconcile with the txid.

## Amendment 2026-11-20: `no_challenge` removed with `check` (issue #79)

`check` is removed and replaced by `pay_and_fetch` with `dry_run` (ADR-0011 amendment of the same date). `no_challenge`, a result code of `check` alone that never appeared in an error, is removed from `crates/zenvoyd/agent-error-codes.json`, from both SDK tables and from docs/API.md; the `check_only` SDK class and the test branches that skipped it go with it. The consequence "`check` results are unchanged" now reads: a dry run's `verdict.code` carries a code from the same list and no booleans, because it is part of a result, not an error. No code is added, and no pair changes. A code is removed without an `api_version` bump only because no release existed (docs/API.md, "Versioning"); from the first release on, removing a code is a version bump, as the consequences above say.
