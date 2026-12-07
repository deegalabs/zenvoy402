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
6. **Refresh window.** The cross-check is refreshed every 15 s. The guard stores the ledger position the wallet view was taken at (`observation_marker`, taken before the wallet is read) and budgets use `max(ledger, wallet view + the entries below)`, where the entries added on top of the view are: reservations written after that position, reservations that were still open at that position (their payment may be queued behind the wallet read), and every note-split (`internal`) entry of the window, whatever its position. The wallet view lists payments to others only and never a split, so adding the splits to it counts nothing twice. Without this, a wallet view ahead of the ledger hid new reservations until the next refresh, and hid every split fee as soon as the view exceeded the ledger.
7. **A split that fails to build gives its ceiling back.** `authorize_internal` returns the entry's id; when the build step fails (no transaction exists, nothing can leave the wallet) the caller releases it with `release_internal`, as a failed payment releases its reservation. The attempt still counts toward `max_internal_per_day`. Once a transaction exists and is being broadcast the outcome can be ambiguous and the authorization stays.

### Ledger fields and how earlier entries are read

`reserve` keeps `amount_zats` as the **price** (its meaning before this ADR) and gains an optional `fee_ceiling_zats`; `internal` gains the same optional field. Both are written only when present (`skip_serializing_if`), so an entry written by the previous version re-serializes to the same bytes and its HMAC still verifies. A new entry always carries the field.

An entry without the field is read as `amount_zats + the policy's current max_fee_zats` (an `internal` entry without it as the current ceiling). It is never read as price only, so the first 24 h after an upgrade count earlier payments at least as high as the wallet will show them (value plus a fee not above the ceiling). An entry with the field keeps its own ceiling when the operator later changes `max_fee_zats`. A binary from before this ADR refuses a ledger that contains the new field (`deny_unknown_fields`): downgrading fails closed instead of reading it with the wrong meaning.

Consequences for a consumer that settles reservations against the wallet: price compares with the wallet's value, `fee_ceiling_zats` bounds the wallet's fee. No consumer has to subtract anything from `amount_zats`.

### The default ceiling and its arithmetic

The daemon builds payments and splits with `NoteSplit(4, 1_000_000)`: the change is divided so that four notes of at least 1,000,000 zats exist. A transaction that does so has one payment output plus four change outputs, i.e. 5 outputs from one input: `max(1, 5) = 5` actions, `5 × 5,000 = 25,000` zats. That is the largest fee of a transaction of the standard shape, so the default is 25,000 (the previous interim default of 20,000 refused it). Transactions that need more actions (six or more inputs from a fragmented wallet, or a larger split) cost 30,000 or more and are refused with `FeeAboveCeiling` until the operator raises the ceiling; in steady state (four notes kept) a payment has two actions and costs 10,000. A ceiling below 25,000 also makes the automatic split fail with the same error, which is logged and uses one of the day's internal attempts (its budget is given back, decision 7).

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

- The configured budget bounds what leaves the wallet, provided each transaction's real fee is at most the ceiling, which the wallet enforces before signing, and provided the ledger and the wallet view are both intact. It is a bound, not an exact figure: the ceiling is reserved, the real fee is lower (see budget under-use).
- **Budget under-use.** The ceiling is reserved even when the real fee is lower and is never trued up, so each payment uses `ceiling − real fee` more budget than it spends (25,000 − 10,000 = 15,000 for a two-action payment at the default). Micropayments are affected most: with price 1,000 the default admits 38 payments per day (1,000,000 / 26,000) where counting prices alone admitted 1,000.
- **Remaining limits.**
  - A transaction with several external outputs repeats its fee on each in the cross-check (over-count, the safe direction); the daemon builds one external output per transaction.
  - Fees of note splits are counted from the ledger only: the wallet cross-check reads external outputs, and a split pays its own address. A ledger whose tail was removed (or reset) forgets the splits it no longer holds; the entries that remain are always counted. A split that was broadcast and whose fee was counted stays counted for 24 h; one that failed to build is released.
  - A split attempt that fails still counts toward `max_internal_per_day` (a persistent failure uses the day's attempts, not its budget).
  - A reservation open when the view was taken is counted on top of it until it is settled; if the wallet already shows its transaction, that one payment is counted twice for that time (the safe direction). A stale open reservation (a crash) does so until it ages out of the window or the startup reconciliation settles it (it commits when the wallet shows its payment, releases only when the wallet proves none was built).
  - Entries written by the previous version as `internal` without the field read as the current ceiling; if the operator lowers the ceiling at the upgrade, earlier splits whose real fee was above it are under-counted for 24 h.
  - The `send` command shares the flow's reserve, pay, settle function (`flow::reserve_pay_settle`), so its ceiling and settlement are covered by that function's tests; the `OneShotPayer` that connects for it is not exercised against a live wallet in tests.
  - The ceiling bounds the fee the crate computes. It does not bound a fee the network might require beyond the pinned rule (see Context).
- Error messages: the typed error carries the fee and the ceiling; it reaches the operator's log and the ledger's release reason, not the agent.

## Consequences

- ADR-0010 is amended by a pointer; its evaluation order is unchanged. The cross-check amendment of 2026-11-13 still holds, with the larger-of rule extended as in decision 6.
- Invariants I-095 to I-104 in `docs/INVARIANTS.md`.
- **The reservation-settling stack is integrated** (2026-11-18; PRs #25 and #27 and the token branch, issues #22 and #33, merged onto this change as one branch). It compares a reservation with the wallet's spends by amount. The price (`Reserve.amount_zats`) compares with `ObservedSpend.amount_zats` exactly as before; every `ObservedSpend` it builds carries a `fee_zats`, every `Reservation` carries its ceiling (private fields, read through `fee_ceiling_zats()`), and the expected totals of its tests include the ceiling. What the integration settled, each with a test (I-105 to I-107 in `docs/INVARIANTS.md`):
  - **One mapping.** The conversion from a wallet record to the guard's view is `zenvoyd::service::observed_spend`: `amount_zats` is the value alone, `fee_zats` the recorded fee or the policy ceiling when none is recorded, and the txid. The budget cross-check and the reconciliation window (`wallet_window`) both call it; the fee is never put into `amount_zats` and a missing fee is never zero.
  - **The fee never excludes a match.** Reconciliation matches a reservation to a wallet payment by payee, price and time. It does not compare the fee with the ceiling: fewer matches would mean more released reservations that were paid. The deciding test: an interrupted reservation of 50,000 and a wallet payment with value 50,000, a non-zero fee and the same txid is committed, not released.
  - **Payment reservations only.** Reconciliation and shutdown settle `Reserve` entries. A note split's `internal` entry has no commit and is settled by its build step alone (decision 7); no rule of the form "every entry without a commit is stale" may be written. There is one definition of an open reservation in the guard (`open_reserves`), used by the observation marker, by `open_reservations` and by the settlement checks.
  - **One reserve, pay, settle path.** `flow::reserve_pay_settle` reserves price plus ceiling, hands the payer the reservation's ceiling, and maps the outcome: an error before a transaction exists, `FeeAboveCeiling` included, is `NotSent` (the reservation is released); a failure at or after broadcast, or a wallet task that stopped mid-payment, is `MaybeSent` (the reservation stays open and counting until reconciled). The sync of the guard's view takes the observation marker, which carries the open reservations, before it reads the wallet.
  - **Splits.** The daemon's round and the operator command both run through `authorize_build_and_send_split`: the guard authorizes the ceiling first, the build step receives the same ceiling for the wallet, and only a failure of the build step releases it. A broadcast never happens inside the build step, and a failed broadcast never releases.
  - **No rebroadcast without a decision.** Signed transactions sit in the wallet database from the build step on. Releasing a reservation or a split ceiling assumes that a stored transaction the daemon was not handed back is never sent. Any future code that re-sends stored or unmined transactions must go through a new guard decision first; `no_unguarded_broadcast` fails when a broadcast call site is added.
  - `OUTGOING_SQL` keeps the fee and the txid columns in both variants of the query (`Expired::Exclude` for budgets, `Expired::Include` for reconciliation).
- Follow-up: a request struct for payments (`to`, `zats`, `memo`, ceiling) instead of loose arguments.
- Revisit when the fee rule changes in the crates or on the network, and if the under-use of budget by micropayments matters to operators (a true-up event would resolve it).

## Amendment 2026-11-18: uncertain outcomes carry the txid; stale reservations are released automatically (issues #22, #29)

- `PayError::MaybeSent` carries the transaction id when the broadcast failed (the id is known before the transaction is handed to the network); the agent flow returns it and remembers it (ADR-0011 amendment of the same date). The reservation keeps counting, as decided above. The classification itself is a function with an injectable sender (`service::transmit`) and has a test: every failure of the broadcast is `MaybeSent`.
- **Auto-release is the chosen behaviour.** At startup the reconciliation commits a stale reservation the wallet shows a payment for, and releases one only when the wallet shows none, given the data it holds: the wallet has an account, holds every committed txid, and the wallet window covers the reservation's time with the 2 h slack for block times. This is not a proof. A wallet database recreated from the seed after the reservation can hold the account but not the outgoing output of a payment that was in flight, so such a release is also accepted for now (the AUDIT limit on recreated databases); a later change should leave a reservation open (`unverifiable`) when the account was created after the reservation. The alternative, never releasing automatically (a stale reservation leaves the window by itself after 24 h, or the operator releases it), was rejected because a crash would otherwise hold part of the budget for a day with no action available to the operator, and because a release is bounded by the three conditions above. The costs accepted: a release rests on data the wallet received from lightwalletd (block times and heights), which the wallet does not verify, and on the database being the one the payments were built in. The trust is stated, not removed. Committing by reconciliation does not depend on it in the unsafe direction. This is a recorded choice, not a proven bound; revisit it when the wallet verifies the headers it scans, or if operators prefer the stricter rule.

## Amendment 2026-11-20: a release also needs the wallet database recorded before the reservation (issue #75)

The later change named in the amendment of 2026-11-18 is made, as [ADR-0032](0032-wallet-database-record-for-reservation-release.md) decides. The daemon records in the ledger which wallet database it uses (the database's own random account id, not derived from the seed), and a stale reservation is released only when the last such record written before the reservation names the database read at startup. A database recreated after the reservation, from the seed or otherwise, therefore leaves it open (`unverifiable`). A missing or non-matching record withholds the release and never stops the daemon; commits are not gated. The wallet birthday is not used: it is too coarse (ADR-0015). What remains: a copy of the same database restored from a backup taken before the reservation carries the same identity, and a release still rests on block times and heights from lightwalletd, as stated above. The rest of the amendment of 2026-11-18 stands.

## Amendment 2026-12-06: the fee follows ZIP 2009 at the target height (issue #197)

The Context above says the fee rule is height-independent and a network-side change near block 3,590,000 is UNVERIFIED. That is settled: ZIP 2009 lowers the marginal fee to 1,000 zats per logical action from 3,590,000 on Mainnet and 4,465,026 on Testnet, and the wallet now prices by the proposal's target height ([ADR-0038](0038-zip2009-fee-at-the-target-height.md)). Above those heights a one-input, two-output payment costs 2,000 zats and the 5-action shape of the default ceiling costs 5,000. The ceiling, its default of 25,000 and every decision above are unchanged; the arithmetic of "The default ceiling" now holds as an upper bound (the fee before the reduction height), and budget under-use per payment grows accordingly (25,000 − 2,000 = 23,000 for a two-action payment at the default).
