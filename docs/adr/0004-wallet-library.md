# ADR-0004: Wallet library — librustzcash client crates

- **Status:** Proposed (pending Phase 0 spike)
- **Date:** 2026-11-10

## Context

Candidates: librustzcash `zcash_client_backend` + `zcash_client_sqlite` (reference light-client stack; 0.24/0.22 released 2026-08-19 with Ironwood scanning; used by Kage and Zipher), or zingolib (no current comparison found; historically unstable API). Open librustzcash issues (#2617, #2630) show Ironwood spend paths are not fully covered by the shared test suite.

## Decision (proposed)

Use `zcash_client_backend` + `zcash_client_sqlite`, pinned exact versions, behind a `zenvoy-wallet` abstraction so the rest of the code does not depend on library types. Accept only after Phase 0 proves an Ironwood→Ironwood spend with memo on testnet and records proving/latency numbers.

## Alternatives rejected (provisionally)

- zingolib: unverified Ironwood status and API churn; re-evaluate only if Phase 0 fails.
- Zakura forks (used by Zipher/CipherPay): fork dependency adds supply-chain and maintenance risk.
- Zallet RPC: alpha, and would add an external process holding keys.

## Security and privacy trade-offs

Upstream reference stack gets the most review; pinning plus `cargo deny`/`cargo audit` limits supply-chain drift. Must verify where the library expects spending keys (passed at spend time vs stored) to keep ADR-0003 invariants.

## Consequences

Phase 0 outcome updates this ADR's status.
