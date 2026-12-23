# ADR-0038: Pay the ZIP 2009 fee at the target height, before librustzcash releases it

- **Status:** Accepted
- **Date:** 2026-12-06

**Amendment 2026-12-19 (#243, #197):** the removal plan is carried out with the NU8 crate set (`zcash_primitives` 0.32.1, `zcash_client_backend` 0.26.0, `zcash_client_sqlite` 0.24.0, which contain 9435e486). `fee.rs` is deleted, `propose` uses `StandardFeeRule::Zip317` with `fees::zip317::MultiOutputChangeStrategy` (the same type as `fees::standard`'s), and the `non-standard-fees` feature is dropped. The height-equality check is deleted: upstream's rule prices at the proposal's own target height. The wallet still refuses to propose without a chain tip (`WalletError::NotSynced`, test `a_wallet_without_a_chain_tip_refuses_to_propose`). The fee-value tests pass unchanged. Both known limits below are resolved upstream: note selection uses the marginal fee at the target height (`wallet/common.rs`, `zip317::marginal_fee`; test `a_note_between_the_two_marginal_fees_is_selectable_above_the_fee_reduction_height`), and `canonical_crossing_fee` takes the target height (`fees.rs`). The sections below describe the state before the bump.

## Context

ZIP 2009 (ZIP 317 Revision 2) lowers the ZIP 317 marginal fee from 5,000 to 1,000 zatoshis per
logical action. The other wallet parameters do not change: grace actions 2, P2PKH input size 150,
P2PKH output size 34. The change of `weight_ratio_cap` from 4 to 10 applies to block templates
(nodes) only. `FEE_REDUCTION_HEIGHT` is 3,590,000 on Mainnet and 4,465,026 on Testnet, the Testnet
NU7 height. The ZIP says that for a wallet, "the height that determines whether it applies is the
height of the block in which the transaction is expected to be mined". Its privacy section says
wallets SHOULD switch at the activation height, not when a release ships. Source: zcash/zips
`zips/zip-2009.md`, last commit 5c2b8b4e (2026-10-21), status Proposed; read 2026-12-06.

Testnet passed 4,465,026 when NU7 activated there. That Mainnet passed 3,590,000 (around
2026-11-19 by the 25 s block target from NU7) is UNVERIFIED here: no tip read is recorded. Until this change, every Zenvoy transaction paid five times the fee the ZIP sets (10,000
zats for a 2-action payment instead of 2,000).

librustzcash implements the rule on `main` in commit 9435e486 (2026-11-20):
`zip317::marginal_fee(params, target_height)` returns 1,000 when the target height is at or above
the reduction height, and 5,000 otherwise. Regtest uses the NU7 activation height. The backend's
`Zip317FeeRule::marginal_fee` gains a height argument and drives the change strategies' dust
threshold. No release carries the change. On crates.io, `zcash_primitives` 0.31.1 (2026-11-12)
predates it and `zcash_client_backend` is at 0.25.0 (2026-10-21); checked 2026-12-06. Our pins
(`zcash_primitives` 0.31.0, `zcash_client_backend` 0.25.0) price every height at 5,000:
`zip317::FeeRule::fee_required` ignores the target height it receives.

The network accepts the lower fee. Zebra 7.2.0, which runs on testnet.zec.rocks and zec.rocks
(probed 2026-12-04), relays transactions that pay at least 400 zats per logical action (at least
800 per transaction), and its `getstandardfee` recommends 1,000 (v7.2.0 release notes,
2026-12-01; we read the notes, not the code). A mined testnet transaction at the new fee had not been observed at the time of
writing; see Consequences for the payment made since.

## Decision

1. **A wallet-local fee rule**, `Zip2009FeeRule` in `crates/zenvoy-wallet/src/fee.rs`.
   - Its schedule `marginal_fee_at(params, target_height)` mirrors upstream's `zip317::marginal_fee`
     line for line: the same constants, the same inclusive boundary (`h <= target_height`) and the
     same regtest arm (which our `NetworkKind` never selects).
   - The ZIP 317 formula is not reimplemented. The rule holds two `zip317::FeeRule` values built
     with `FeeRule::non_standard` (marginal 5,000 and 1,000; the other three parameters are the
     crate's own constants). `fee_required` delegates to the one that the schedule selects at the
     target height the builder passes. This needs the additive `non-standard-fees` feature of
     `zcash_primitives`, which adds no crate.
2. **The target height, never the clock.** The rule's only input is the target height that
   librustzcash uses for the proposal and the build: chain tip + 1, from
   `get_target_and_anchor_heights`. `create_proposed_transactions` hands the proposal's fee rule to
   the builder, which prices it again at `proposal.min_target_height()`, so the proposal and the
   built transaction use the same height.
3. **One height per proposal.** The pinned `Zip317FeeRule::marginal_fee()` takes no height, and the
   change strategy reads it for the dust threshold. The rule is therefore created for one proposal,
   at that proposal's target height, and carries the marginal fee for that height.
   `build_proposal` refuses a proposal whose fee rule was created for another height than
   `proposal.min_target_height()`. This check sits next to the `max_fee_zats` check, before any key
   is derived. As a result the fee, the dust threshold and the builder cannot use two different
   heights.
4. **Fail closed.** Without a chain tip (no target height) `propose` returns `NotSynced`, and a
   database error also refuses. The wallet never guesses a height.
5. **The fee ceiling is unchanged.** `max_fee_zats` and its check before proving stay as in
   ADR-0019. `DEFAULT_MAX_FEE_ZATS` stays 25,000. Above the reduction height, the 5-action shape
   it was sized for costs 5,000, so the default now leaves headroom.

## Alternatives rejected

- **Wait for the librustzcash release.** This was the first recommendation. The maintainer rejected it on
  2026-12-04: mainnet already pays five times the fee, and the fee marks every Zenvoy transaction.
  The release date is unknown.
- **One fixed `non_standard` rule per proposal, without a custom type.** It works for one height,
  but `fee_required` would ignore the height that the builder passes. The binding between the rule
  and the height would then rest on the caller, not on the type. The dependency cost is the same.
- **Reimplementing the ZIP 317 formula** without the feature. It duplicates consensus-adjacent
  arithmetic that `zcash_primitives` already has and tests.
- **A git dependency on librustzcash `main`, or a `[patch]` with a vendored copy.** That means an
  unreleased tree, supply-chain and audit cost, and a fork to maintain.
- **Switching by date or by wall clock.** ZIP 2009 says target height, and so does upstream.

## Security and privacy trade-offs

- **The agent cannot raise the fee, and neither can a hostile lightwalletd beyond the old rule.**
  The only input is the chain tip, which the wallet learns from lightwalletd. A lying server can
  select 5,000 or 1,000 per action, and nothing else. Both values are bounded by `max_fee_zats`,
  which the guard accounted for before the wallet runs (ADR-0019). If a server reports a tip below
  the reduction height, the wallet pays the old fee: it overpays, which is the safe direction.
  If a server reports a tip above the real one, the wallet pays 1,000 per action at a height where
  the network asks 5,000. Both heights have passed on both networks, so this case does not apply
  now. Before activation it would only have meant an unmined transaction, never a spend above the
  ceiling.
- **Fee fingerprint.** A wallet that keeps paying 5,000 per action after the reduction height is
  distinguishable on chain from wallets that follow the ZIP, and so is one that switches at an odd
  moment. Switching at the activation height, by target height, is what the ZIP asks for to keep
  wallets in one set. We have not measured the mainnet fee distribution, so we do not claim that
  Zenvoy transactions are now indistinguishable. We claim only that they follow the rule that the
  ZIP and upstream librustzcash follow.
- **Known limits until the bump:**
  - **Note selection.** `zcash_client_sqlite` 0.23.0 hardwires a 5,000-zat floor when it selects
    notes (wallet/common.rs). Notes of 1,001 to 5,000 zats, which upstream will treat as
    economic, stay unselectable for now. The fee and the dust threshold match upstream; note
    selection does not.
  - **Orchard to Ironwood crossings.** `zcash_client_backend` 0.25.0 recognises a canonical
    crossing (ZIP 318) by comparing the step's fee with `canonical_crossing_fee`, which always asks
    the standard rule (15,000 zats). Under our rule such a step costs 3,000, so it is never
    recognised as canonical and the wallet makes an ordinary crossing instead
    (`data_api/wallet.rs`, around lines 834-838 and 994). It costs privacy, not money, and
    only for a wallet that still holds Orchard notes from before NU6.3; a wallet that
    `zenvoyd init` creates now holds none.
  - **The warning on `FeeRule::non_standard`.** `zcash_primitives` 0.31.0 warns that a marginal
    fee below 5,000 "might cause transactions built with it to fail". The 0.31.0 builder sets no
    minimum fee of its own, so the warning is about the network. The network rule above (Zebra
    7.2.0 relays from 400 zats per action) answers it, and the testnet payment in Consequences
    confirms it.
  - **A sync between reading the tip and proposing.** In `zenvoyd run` the service task owns the
    wallet, so no sync runs between the two. The height-equality check (decision 3) makes this an
    enforced property, not an assumption.

## Consequences

- **Removal plan.** When we bump to a librustzcash release that contains 9435e486:
  - delete `fee.rs`;
  - return `propose` to `StandardFeeRule::Zip317` and `fees::standard::MultiOutputChangeStrategy`;
  - drop the `non-standard-fees` feature;
  - delete the height-equality check if the upstream trait carries the height.
  Keep the fee-value tests (`a_two_action_payment_above_the_fee_reduction_height_pays_the_zip2009_fee`
  and its siblings, which run through `propose` at controlled tips) unchanged, as regression tests
  that the bump changes no fee. Add a selection test: a note of 1,001 to 5,000 zats becomes
  selectable after the bump (the note-selection limit above). Tracked in #197.
- **Testnet evidence.** On 2026-12-06, with the maintainer's OK, a guard-checked `zenvoyd send` from
  this branch paid a 2,000-zat fee for a 2-action payment, mined at testnet height 4,704,402
  (txid `16c3ce37…1352`). The same wallet's 4-way note split paid 5,000 for 5 actions, mined at
  4,704,396. Both are in docs/PROOF.md. This is one payment on testnet through
  testnet.zec.rocks; it does not show mainnet acceptance.
- ADR-0019 gets a dated amendment, and its arithmetic stays valid as an upper bound. ADR-0009
  gets a pointer.
- Budgets reserve `max_fee_zats` per payment and never true it up (ADR-0019). The real fee is now
  lower, so budget under-use per payment grows (25,000 − 2,000 = 23,000 for a 2-action payment at
  the default). An operator who wants more payments per day can lower `max_fee_zats`. Note that a
  ceiling below 5,000 refuses the 4-way automatic split above the reduction height.
