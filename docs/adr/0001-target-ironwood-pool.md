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

## Amendment 2026-12-08: spends are funded from Ironwood notes only (issue #219)

Before this amendment the decision above constrained outputs only: input selection used the library default, which permits every shielded pool, so a wallet holding Orchard notes could fund a payment from them, and the change of an Orchard-funded spend returned to Orchard (zcash_client_backend 0.25.0 `src/fees/common.rs:173-232`; a fixture test reproduced it on 2026-12-08). Every proposal (payments and note splits) now restricts input selection to the Ironwood pool (`SpendPolicy::shielded_pools([Ironwood])`, in `Wallet::propose`, one place). A wallet whose Ironwood notes cannot cover a spend refuses it (fail closed, `WalletError::FundsOutsideIronwood` when value sits in Orchard or Sapling notes, no amounts in the message), and `zenvoyd status` warns the operator; the agent's status is unchanged (ADR-0011).

What this does and does not do: the wallet spends and re-funds only Ironwood (version 3) notes, which are quantum recoverable under ZIP 2005; the recovery protocol is not deployed. Recoverability covers funds, not privacy. It does not stop anyone sending the wallet an Orchard or Sapling note, and it does not move such notes. "Orchard as a migration source" above stays a goal without a command: moving one pool into another needs the library's send-max path, publishes the moved amount on chain, and can exceed the fee ceiling, so it is left to a follow-up issue with its own ADR.

Rejected: sweeping inside `split`, which also runs unattended in every daemon round (a pool crossing that publishes an amount must be asked for by the operator); leaving selection at the library default and only warning (a hijacked agent's payments could then spend non-Ironwood notes the operator meant to keep aside).
