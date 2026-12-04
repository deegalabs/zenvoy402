# ADR-0010: Guard — operator policy and HMAC-chained spend ledger

- **Status:** Accepted
- **Date:** 2026-11-10

**Amendment 2026-11-11 (Phase 2.5):** added an operator **kill switch** (`pause` / `resume` ledger events; while paused every payment and internal operation is denied; survives restarts; `zenvoyd pause|resume` require the passphrase) and **policy-change audit** (`policy_loaded` entries carry the policy file's SHA-256 whenever it changes). Adopted from the `emergency_pause` of stellar-402-spendguard (DeegaLabs, unversioned; read 2026-11-11). Invariants I-021 and I-023.

**Amendment 2026-11-13:** the wallet cross-check named below as a future item and as "planned" is implemented (commit `102d53e`, issue #8, invariant I-034). Budgets use max(ledger, wallet-observed outgoing payments of the last 24 h) (the per-minute rate limit counts the ledger only), and `Guard::decide` refuses every spend with a ledger denial until the wallet-observed spends are loaded. The evaluation order is now: kill switch → HTTPS → host → allowlist → payee pin → non-zero → per-call cap → per-resource price cap → cross-check loaded → rate limit → domain budget → global budget (`crates/zenvoy-guard/src/lib.rs`, `Guard::decide`). The decision above is otherwise unchanged.
**Amendment 2026-11-17:** budgets count the price plus a per-transaction fee ceiling (`max_fee_zats`), note splits carry a ceiling that counts against the budget, and ledger `reserve`/`internal` entries store that ceiling in their own optional field. Decision, ledger reading of earlier entries and limits: ADR-0019.
**Amendment 2026-11-20:** time is also held to the wallet's chain view: the guard's clock never runs more than 2 h ahead of the time of the newest block the wallet has scanned, and while the time a decision would take (the clock, or the ledger's last entry) is more than 2 h from it on either side every payment and internal operation is refused (`unavailable`). The cross-check gate includes the chain view. Decision and limits: [ADR-0031](0031-clock-floor-from-the-wallet-chain-view.md) (I-161). The clamp to the ledger's last timestamp below is unchanged.
**Amendment 2026-11-30 (#183):** the policy may carry an optional `expires_at` (a TOML date-time with the `Z` suffix only; absent means no expiry). From that second on, compared with the guard's decision time of ADR-0031, every payment and internal operation is refused with the new denial `policy_expired` (an ordinary throttled `Denied` row, nothing reserved), and the pre-network host check refuses a listed host the same way (an unlisted host is still `merchant_not_allowed`; it records nothing). That check has no clock-state refusal, so it compares the expiry with the latest time the guard knows (the clock, the newest chain view it has loaded, kept when the chain view is forgotten, and the ledger's last entry): a clock set back or a chain view that stopped moving cannot reopen fetches, and disagreeing clocks can only stop them earlier. The rule has one owner, `Policy::expiry_at`. An expiry more than 5 years ahead of the start clock is a policy error, also for the operator commands that open the guard (`pause`, `resume`, `ledger verify`); a past one starts the daemon in the refused state with one warning. After the expiry, the daemon's rounds keep syncing but skip the note split before asking the guard, and log that once (#189), reading the expiry at the same latest known time as the check before any fetch, so a chain view past the expiry that stops agent calls (until a restart with an honest newest block) is also in the operator's log. `policy-check` reads the raw clock and is advisory: its answer can differ from the daemon's by up to the 2 h tolerance. The evaluation order is now: kill switch → HTTPS → host → allowlist → payee pin → non-zero → per-call cap → per-resource price cap → cross-check and chain view loaded, clock within the tolerance → policy expiry → rate limit → domain budget → global budget. For ADR-0018 rule 7, an earlier expiry (or a new one) is a tightening and a later or removed one a loosening. Invariant I-198.

## Context

The wallets reviewed on 2026-11-10 (Zipher and Kage, unversioned; research note) enforce limits with env-var policies and plain files the agent can edit or delete (deleting Kage's ledger or Zipher's `audit.sqlite` resets the daily cap). Threat model A2–A5 require: policy immutable from the agent side, budgets that survive tampering, payee pinning, and every spend path going through one decision point.

## Decision

**Policy** (`policy.toml`, crate `zenvoy-guard`):
- Global: `max_per_call_zats`, `daily_budget_zats` (rolling 24 h), `max_payments_per_minute`, `max_internal_per_day`.
- Per domain: `pay_to` (the only address it may be paid at), `max_price_zats`, optional `daily_budget_zats`. Unlisted domains are denied; the default policy written by `zenvoyd init` allowlists nothing.
- Loaded once at start; no runtime mutation API. Rejected if group/world-writable, if fields are unknown (`deny_unknown_fields`), if caps are inconsistent, or if the network does not match.
- Hosts must be ASCII (punycode for IDNs — blocks homographs), lowercased, no ports; URLs with userinfo are rejected.

**Evaluation order** (first failure wins; see the 2026-11-13 amendment for the kill switch and the cross-check gate added later): HTTPS → host → allowlist → payee pin → non-zero → per-call cap → per-resource price cap → rate limit → domain budget → global budget. The guard runs **before** any network access or transaction build.

**Ledger** (`ledger.jsonl`): append-only JSON lines (`genesis`, `reserve`, `commit`, `release`, `internal`), each with `mac = HMAC-SHA256(key, prev_mac ‖ canonical(seq, event))`, key = HMAC-SHA256(seed, `"zenvoy402/ledger-mac/v1"`). Every append is fsynced. On open the whole chain is verified.
- Approval appends `reserve` first; the amount counts until `release` (unsettled reservations count — crash safety).
- Missing ledger → refuse to pay. Edited, reordered, inserted, or forged entries (including a fresh ledger made with another seed) → refuse to pay.
- Only `zenvoyd ledger reset --confirm-budget-reset` plus the passphrase creates a new ledger (old one moved aside). The order of operations, the carried kill switch, the format number and `ledger repair` for a cut-short last line are in ADR-0021.
- Time is clamped to the ledger's last timestamp, so moving the clock back cannot reopen a budget.
- Internal self-transfers (note splits) also need a guard decision and are capped per 24 h (fee-drain bound).

## Alternatives rejected

- Policy via env vars / CLI flags: the agent controls its environment.
- Signed policy file: adds key management without adding protection beyond OS file ownership (ADR-0003); revisit if remote policy management is ever needed.
- SQLite ledger: more surface, and deletion still needs the same fail-closed rule.
- Budget derived only from the chain: correct but slow and blind to pending/reserved spends; kept as a future cross-check (issue).

## Security and privacy trade-offs

- **Tail truncation**: an attacker who can write the ledger file can drop trailing entries and keep a valid chain, under-counting recent spends. Mitigations: OS ownership of the data dir (Phase 4), and a planned cross-check against the wallet's outgoing transactions (tracked in an issue). Deleting the whole file is a DoS, never a budget reset.
- An attacker with the seed can forge the ledger — but with the seed they can spend directly; out of scope.
- Denial messages are explicit for the operator; the agent-facing API (Phase 3) should return coarser reasons.

## Consequences

32 unit tests (policy, ledger tamper cases, every denial, rolling windows, restart, clock rollback, payment-loop cut-off) and 9 process-level fail-closed tests. Testnet run 2026-11-10: two allowed payments broadcast, payee swap / unlisted domain / budget overrun denied, ledger verified.
