# ADR-0011: Agent API over a local socket and the pay_and_fetch flow

- **Status:** Accepted. ADR-0018 (Proposed) would scope the "operator CLI commands requiring the passphrase" clause; the agent API's method list is unaffected.
- **Date:** 2026-11-11

## Context

ADR-0006 chose a local API as the primary interface (no MITM proxy) with the daemon itself performing the HTTPS request. ADR-0003 forbids any agent-reachable path to secrets or policy. Issue #5 required a single owner for the wallet before agents can issue concurrent requests. The sibling-project review (Phase 2.5) asked for two-tier errors and a read-only budget check.

## Decision

**Transport.** Newline-delimited JSON over a Unix domain socket `<data-dir>/zenvoyd.sock` (mode 0600, inside the 0700 data dir) or, on Windows, a named pipe `\\.\pipe\zenvoyd-<network>` that rejects remote clients. No TCP listener. Requests are capped at 1 MiB; a stale socket is replaced only if the path is a socket.

**Methods** (full schema in [docs/API.md](../API.md)):
- `pay_and_fetch {url, method?, headers?, body_base64?}` → `{status, content_type, body_base64, payment|null}`
- `check {url, pay_to, amount_zats}` → `{allowed, code?}` — dry run, reserves nothing
- `status` → `{paused, synced, chain_tip, spendable_notes}`

There is deliberately **no** method to unlock, change policy, pause/resume, export keys, or pay an arbitrary address: those exist only as operator CLI commands requiring the passphrase.

**Flow** (`crates/zenvoyd/src/flow.rs`): https only → fetch → if 402, parse `PAYMENT-REQUIRED` (x402 v2) → select a Zcash `exact` option under the strict client profile (docs/spec/x402-zcash-client.md) → **guard evaluates and reserves** (payee pin, price caps, budgets, rate limit, kill switch) → wallet pays (memo `x402:v1:nonce=…` when the merchant uses memo binding) → commit → retry with `PAYMENT-SIGNATURE` every 5 s until a non-402 or `min(maxTimeoutSeconds, --max-wait)`.
- Agent-supplied `PAYMENT-SIGNATURE` / `X-PAYMENT` headers are stripped; hop-by-hop headers are dropped; redirects are not followed; responses are capped at 10 MiB with a 30 s timeout.
- **Idempotency:** a broadcast-but-unaccepted payment is cached by URL + exact challenge option; repeating the call reuses the txid instead of paying again. The entry is dropped once the merchant accepts.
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
