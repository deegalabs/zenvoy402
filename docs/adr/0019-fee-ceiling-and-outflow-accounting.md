# ADR-0019: Fee ceiling and outflow accounting

- **Status:** Accepted
- **Date:** 2026-11-17

## Context

The budgets of ADR-0010 were written against prices. What leaves the wallet for one payment is the price plus the network fee, and a note split (ADR-0009) moves value to the wallet's own address but still pays a fee. A limit that counts only prices lets the real outflow exceed the configured budget by the sum of the fees, and a split had no per-transaction bound at all (only a count per 24 h). Issue #28.

Facts this decision rests on (checked in the pinned sources, 2026-11-17):

- ZIP 317 fee in the pinned crates (`zcash_primitives` 0.31.0, `transaction/fees/zip317.rs`): `fee = 5000 zats × max(2, logical actions)`; Orchard/Ironwood contribute `max(spends, outputs)` actions per bundle. A one-input, two-output payment costs 10,000 zats.
- The fee rule is height-independent in the pinned crates: `FeeRule::fee_required` receives the target height as `_target_height` and ignores it (`zip317.rs`); `zcash_client_backend` 0.25.0 (`fees.rs`) only delegates to it. A change of the fee rule on the network side near block 3,590,000 is UNVERIFIED: no primary source was consulted for this ADR. If the network required more than the crate computes, the transaction would be rejected or stay unmined; it would not spend above the ceiling. If a later crate bump raises the computed fee, the wallet refuses (below).

## Decision

1. **A fee ceiling per transaction**, the policy key `max_fee_zats` (validated to `1..=daily_budget_zats`; default 25,000 when the key is absent).
2. **Payments.** Every approval counts `price + max_fee_zats` against the global budget, against the domain budget when one is set, and in the ledger. The per-call and per-resource caps still bound the price; the most one payment can take out of the wallet is `max_per_call_zats + max_fee_zats`.
3. **Note splits.** `authorize_internal` takes the fee ceiling of the split (`1..=max_fee_zats`), counts it against the global budget (denying with the daily-budget denial when it does not fit), and records it in the `internal` entry. Like a payment, it is refused until the wallet cross-check is loaded.
4. **The wallet enforces the same number.** `Wallet::build_payment` and `Wallet::build_split` take the ceiling as a mandatory argument; the proposal's fee (sum over its steps) is compared with it before the spending key is derived or anything is proven, and a proposal above it fails with `FeeAboveCeiling`. The reservation carries the ceiling (`Reservation::fee_ceiling_zats`) and the flow hands exactly that value to the payer; the split paths pass the value they gave to `authorize_internal`.
5. **The wallet cross-check keeps value and fee apart.** `ObservedSpend { amount_zats, fee_zats }`: usage counts `value + fee`, reconciliation can compare each part with its own counterpart. A payment whose fee the wallet did not record counts the policy ceiling, never zero.
6. **Refresh window.** The cross-check is refreshed every 15 s. The guard stores the ledger position the wallet view was taken at (`observation_marker`, taken before the wallet is read) and budgets use `max(ledger, wallet view + reservations and internal entries written after that position)`. Without this, a wallet view ahead of the ledger hid new reservations until the next refresh.

### Ledger fields and how earlier entries are read

`reserve` keeps `amount_zats` as the **price** (its meaning before this ADR) and gains an optional `fee_ceiling_zats`; `internal` gains the same optional field. Both are written only when present (`skip_serializing_if`), so an entry written by the previous version re-serializes to the same bytes and its HMAC still verifies. A new entry always carries the field.

An entry without the field is read as `amount_zats + the policy's current max_fee_zats` (an `internal` entry without it as the current ceiling). It is never read as price only, so the first 24 h after an upgrade count earlier payments at least as high as the wallet will show them (value plus a fee not above the ceiling). An entry with the field keeps its own ceiling when the operator later changes `max_fee_zats`. A binary from before this ADR refuses a ledger that contains the new field (`deny_unknown_fields`): downgrading fails closed instead of reading it with the wrong meaning.

Consequences for a consumer that settles reservations against the wallet: price compares with the wallet's value, `fee_ceiling_zats` bounds the wallet's fee. No consumer has to subtract anything from `amount_zats`.

### The default ceiling and its arithmetic

The daemon builds payments and splits with `NoteSplit(4, 1_000_000)`: the change is divided so that four notes of at least 1,000,000 zats exist. A transaction that does so has one payment output plus four change outputs, i.e. 5 outputs from one input: `max(1, 5) = 5` actions, `5 × 5,000 = 25,000` zats. That is the largest fee of a transaction of the standard shape, so the default is 25,000 (the previous interim default of 20,000 refused it). Transactions that need more actions (six or more inputs from a fragmented wallet, or a larger split) cost 30,000 or more and are refused with `FeeAboveCeiling` until the operator raises the ceiling; in steady state (four notes kept) a payment has two actions and costs 10,000. A ceiling below 25,000 also makes the automatic split fail with the same error, which is logged and consumes one of the day's internal authorisations.

Against the default budget of 1,000,000 zats and a price of 50,000 the guard admits `1,000,000 / (50,000 + 25,000) = 13` payments per 24 h.

### Migration

- A `policy.toml` without `max_fee_zats` gets 25,000. If the daily budget is below that, the file no longer loads and the error says that the key is missing, names the default and asks for an explicit value; `zenvoyd policy-check` prints the effective ceiling.
- A policy whose budget only fits a few payments admits fewer: payments per day are `budget / (price + ceiling)` (for example a 300,000 budget with price 50,000 and ceiling 25,000: 4).
- The ledger needs no migration; see above.

## Alternatives rejected

- **Count the actual fee after the fact.** The decision happens before the transaction exists, and the fee is known only after the proposal. Counting afterwards cannot refuse a payment that would exceed the budget.
- **A fixed constant fee (10,000).** Wrong for transactions with more actions; the guard would under-count exactly those.
- **The ceiling only in the wallet.** The budget would not include the fee, and the guard (the single decision point, invariant 4) would not know what it authorised.
- **Store price plus ceiling in the existing `amount_zats`.** Two quantities in one field: a consumer comparing it with the wallet's value could never match, and entries from the previous version would mean something else. A separate optional field keeps old entries valid.
- **A separate `max_split_fee_zats`.** One more key to keep consistent; a split is a transaction like any other and the same ceiling serves.
- **Trueing up the reservation to the real fee at `commit`.** Would need a new event type and trusts a number measured after the fact; deferred.

## Security and privacy trade-offs

- The configured budget bounds what leaves the wallet, to the zat, provided each transaction's real fee is at most the ceiling, which the wallet enforces before signing.
- **Budget under-use.** The ceiling is reserved even when the real fee is lower and is never trued up, so each payment uses `ceiling − real fee` more budget than it spends (25,000 − 10,000 = 15,000 for a two-action payment at the default). Micropayments are affected most: with price 1,000 the default admits 38 payments per day (1,000,000 / 26,000) where counting prices alone admitted 1,000.
- **Remaining limits.**
  - A transaction with several external outputs repeats its fee on each in the cross-check (over-count, the safe direction); the daemon builds one external output per transaction.
  - Fees of note splits are counted from the ledger only: the wallet cross-check reads external outputs, and a split pays its own address. A ledger whose tail was removed forgets them. `internal` entries are never released, so a split that fails to build still counts (bounded by `max_internal_per_day`).
  - A reservation written before the wallet view and not yet visible in it is covered by the ledger's own total; with the wallet view ahead of the ledger it counts from the refresh after the wallet shows its transaction (at most 15 s).
  - The `send` command passes the reservation's ceiling to the wallet like the flow does; that call has no automated test of its own.
  - The ceiling bounds the fee the crate computes. It does not bound a fee the network might require beyond the pinned rule (see Context).
- Error messages: the typed error carries the fee and the ceiling; it reaches the operator's log and the ledger's release reason, not the agent.

## Consequences

- ADR-0010 is amended by a pointer; its evaluation order is unchanged. The cross-check amendment of 2026-11-13 still holds, with the larger-of rule extended as in decision 6.
- Invariants I-095 to I-101 in `docs/INVARIANTS.md`.
- The reservation-settling work (PRs #25 and #27 and the token branch) compares a reservation with the wallet's spends by amount. After rebasing onto this change the price (`Reserve.amount_zats`) compares with `ObservedSpend.amount_zats` exactly as before; it needs a `fee_zats` in every `ObservedSpend` it builds, the new optional field in every `Event::Reserve` literal, the ceiling in its `Reservation` (private fields there: a `fee_ceiling_zats()` accessor), and the expected totals of its tests to include the ceiling. The sync in its service code should take the observation marker before reading the wallet.
- Follow-up: a request struct for payments (`to`, `zats`, `memo`, ceiling) instead of loose arguments.
- Revisit when the fee rule changes in the crates or on the network, and if the under-use of budget by micropayments matters to operators (a true-up event would resolve it).
