# ADR-0004: Wallet library — librustzcash client crates

- **Status:** Accepted (Phase 0 passed — see [phase0 results](../research/2026-11-10-phase0-results.md))
- **Date:** 2026-11-10

**Note 2026-11-13:** the ~4 s figure included a one-time proving-key build of ≈ 2.1 s; the per-payment proof is ≈ 1.7 s ([results/1794400688-prove-i7-8750H-wsl2.json](../../results/1794400688-prove-i7-8750H-wsl2.json), [results/README.md](../../results/README.md)). The headings "Decision (proposed)" and "Alternatives rejected (provisionally)" were shortened to "Decision" and "Alternatives rejected" because Phase 0 passed and the status is Accepted; the text under them is unchanged.

**Phase 0 outcome (2026-11-10):** `zcash_client_backend` 0.25.0 / `zcash_client_sqlite` 0.23.0 completed Ironwood→Ironwood spends with memos on testnet post-NU7 (5 mined txids), recipient-side memo decryption works, proving ≈ 4.0 s median on an i7-8750H (fresh process, includes the one-time key build). Spending keys are passed in at spend time (`SpendingKeys::from_unified_spending_key`), not stored in the wallet DB — compatible with ADR-0003 (the DB holds viewing keys only).

## Context

Candidates: librustzcash `zcash_client_backend` + `zcash_client_sqlite` (reference light-client stack; 0.24/0.22 released 2026-08-19 with Ironwood scanning; used by Kage and Zipher as read on 2026-11-10), or zingolib (unversioned; no current comparison found). Open librustzcash issues (#2617, #2630) show Ironwood spend paths are not fully covered by the shared test suite.

## Decision

Use `zcash_client_backend` + `zcash_client_sqlite`, pinned exact versions, behind a `zenvoy-wallet` abstraction so the rest of the code does not depend on library types. Accept only after Phase 0 proves an Ironwood→Ironwood spend with memo on testnet and records proving/latency numbers.

## Alternatives rejected

- zingolib: Ironwood status unverified (as of 2026-11-10); re-evaluate only if Phase 0 fails.
- Zakura forks (used by Zipher as read on 2026-11-10): fork dependency adds supply-chain and maintenance risk.
- Zallet RPC: alpha as of 2026-11-10 (research note), and would add an external process holding keys.

## Security and privacy trade-offs

Upstream reference stack; pinning plus `cargo deny`/`cargo audit` limits supply-chain drift. Must verify where the library expects spending keys (passed at spend time vs stored) to keep ADR-0003 invariants.

## Consequences

Phase 0 outcome updates this ADR's status.
