# ADR-0001: Target the Ironwood shielded pool

- **Status:** Accepted
- **Date:** 2026-11-10

## Context

The original plan targeted Orchard. NU6.3 (Ironwood) activated 2026-07-28 at block 3,428,143 after an Orchard circuit soundness flaw; Orchard is now exit-only (ZIP 258). Ironwood reuses the Orchard protocol and Halo 2 with a patched circuit and its own note commitment tree, nullifier set and balance.

## Decision

All payments are built as Ironwood→Ironwood transactions to Unified Addresses. Orchard is supported only as a migration source (Orchard → Ironwood), never as a payment output. Sapling and transparent outputs are refused.

## Alternatives rejected

- Orchard: cannot receive new outputs.
- Sapling: older, separate privacy set, no reason to choose it for new work.
- Transparent: defeats the product's purpose.

## Security and privacy trade-offs

Ironwood's anonymity set is young (started 2026-07-28), smaller than Orchard's was; accept it — it is the only live shielded pool for new notes. Library maturity for Ironwood spends is the main risk (see ADR-0004, Phase 0).

## Consequences

Docs and code must say Ironwood, not Orchard. Address examples use `u1…` (testnet `utest1…`), never `zs1…`.
