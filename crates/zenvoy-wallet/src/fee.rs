//! The ZIP 317 fee rule with the Revision 2 schedule of ZIP 2009 (#197, ADR-0038).
//!
//! From the fee reduction height, ZIP 2009 lowers the ZIP 317 marginal fee from 5,000 to 1,000
//! zatoshis per logical action; nothing else in the wallet's fee formula changes. A wallet decides
//! by the height of the block in which the transaction is expected to be mined (its target
//! height), never by the clock.
//!
//! librustzcash implements this upstream (commit 9435e486, `zip317::marginal_fee`), but no release
//! contains it yet: the pinned `zcash_primitives` 0.31.0 prices every height at 5,000. This module
//! mirrors that schedule line for line and delegates the formula itself to `zcash_primitives`
//! (`zip317::FeeRule::non_standard`). It is removed when we bump to a release that contains the
//! upstream change; see ADR-0038 for the removal plan.

use zcash_client_backend::{data_api::wallet::TargetHeight, fees::zip317::Zip317FeeRule};
use zcash_primitives::transaction::fees::{
    transparent::InputSize,
    zip317::{self, FeeError},
    FeeRule,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

/// The ZIP 317 marginal fee before Revision 2, in zatoshis per logical action.
const ZIP317_MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(5_000);

/// The marginal fee from Revision 2 on (ZIP 2009).
const REVISION_2_MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(1_000);

/// `FEE_REDUCTION_HEIGHT` on Mainnet (ZIP 2009).
const MAINNET_FEE_REDUCTION_HEIGHT: BlockHeight = BlockHeight::from_u32(3_590_000);

/// `FEE_REDUCTION_HEIGHT` on Testnet (ZIP 2009); the Testnet NU7 activation height.
const TESTNET_FEE_REDUCTION_HEIGHT: BlockHeight = BlockHeight::from_u32(4_465_026);

/// The height from which Revision 2 applies on the network `params` describes, or `None` if it
/// never applies there. Same arms as upstream, including regtest (NU7 activation), which our
/// `NetworkKind` never selects.
fn revision_2_height<P: Parameters>(params: &P) -> Option<BlockHeight> {
    match params.network_type() {
        NetworkType::Main => Some(MAINNET_FEE_REDUCTION_HEIGHT),
        NetworkType::Test => Some(TESTNET_FEE_REDUCTION_HEIGHT),
        NetworkType::Regtest => params.activation_height(NetworkUpgrade::Nu7),
    }
}

/// The ZIP 317 marginal fee, in zatoshis per logical action, for a transaction expected to be
/// mined at `target_height`: 1,000 from the fee reduction height (inclusive), 5,000 below it.
pub(crate) fn marginal_fee_at<P: Parameters>(params: &P, target_height: BlockHeight) -> Zatoshis {
    if revision_2_height(params).is_some_and(|h| h <= target_height) {
        REVISION_2_MARGINAL_FEE
    } else {
        ZIP317_MARGINAL_FEE
    }
}

/// A ZIP 317 fee rule whose marginal fee follows the ZIP 2009 schedule at the target height the
/// transaction builder passes in.
///
/// It is created for one proposal, at that proposal's target height: the change strategy's dust
/// threshold reads the marginal fee without a height (the pinned `Zip317FeeRule` trait has no
/// height argument), so the rule carries the marginal fee at the height it was created for, and
/// the wallet refuses to build a proposal whose target height differs from it.
#[derive(Clone, Debug)]
pub(crate) struct Zip2009FeeRule {
    before: zip317::FeeRule,
    revision_2: zip317::FeeRule,
    target_height: BlockHeight,
    marginal_fee: Zatoshis,
}

impl Zip2009FeeRule {
    /// The rule for a transaction expected to be mined at `target_height` on `params`. Fails only
    /// if `zcash_primitives` refuses the ZIP 317 sizes, which are its own constants.
    pub(crate) fn new<P: Parameters>(params: &P, target_height: BlockHeight) -> Option<Self> {
        Some(Self {
            before: zip317::FeeRule::non_standard(
                ZIP317_MARGINAL_FEE,
                zip317::GRACE_ACTIONS,
                zip317::P2PKH_STANDARD_INPUT_SIZE,
                zip317::P2PKH_STANDARD_OUTPUT_SIZE,
            )?,
            revision_2: zip317::FeeRule::non_standard(
                REVISION_2_MARGINAL_FEE,
                zip317::GRACE_ACTIONS,
                zip317::P2PKH_STANDARD_INPUT_SIZE,
                zip317::P2PKH_STANDARD_OUTPUT_SIZE,
            )?,
            target_height,
            marginal_fee: marginal_fee_at(params, target_height),
        })
    }

    /// The target height this rule was created for.
    pub(crate) fn target_height(&self) -> TargetHeight {
        TargetHeight::from(self.target_height)
    }
}

impl FeeRule for Zip2009FeeRule {
    type Error = FeeError;

    fn fee_required<P: Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
        transparent_input_sizes: impl IntoIterator<Item = InputSize>,
        transparent_output_sizes: impl IntoIterator<Item = usize>,
        sapling_input_count: usize,
        sapling_output_count: usize,
        orchard_action_count: usize,
        ironwood_action_count: usize,
    ) -> Result<Zatoshis, Self::Error> {
        let rule = if marginal_fee_at(params, target_height) == REVISION_2_MARGINAL_FEE {
            &self.revision_2
        } else {
            &self.before
        };
        rule.fee_required(
            params,
            target_height,
            transparent_input_sizes,
            transparent_output_sizes,
            sapling_input_count,
            sapling_output_count,
            orchard_action_count,
            ironwood_action_count,
        )
    }
}

impl Zip317FeeRule for Zip2009FeeRule {
    fn marginal_fee(&self) -> Zatoshis {
        self.marginal_fee
    }

    fn grace_actions(&self) -> usize {
        zip317::GRACE_ACTIONS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_protocol::consensus::{MainNetwork, TestNetwork};

    fn h(n: u32) -> BlockHeight {
        BlockHeight::from_u32(n)
    }

    /// The schedule equals upstream's `zip317::marginal_fee` (9435e486): same constants, the
    /// boundary inclusive, on both networks.
    #[test]
    fn the_marginal_fee_follows_the_zip2009_schedule() {
        let m = |p: &dyn Fn(BlockHeight) -> Zatoshis, n| p(h(n)).into_u64();
        let main = |t| marginal_fee_at(&MainNetwork, t);
        let test = |t| marginal_fee_at(&TestNetwork, t);
        assert_eq!(m(&main, 1), 5_000);
        assert_eq!(m(&main, 3_589_999), 5_000);
        assert_eq!(m(&main, 3_590_000), 1_000);
        assert_eq!(m(&main, 3_590_001), 1_000);
        assert_eq!(m(&test, 4_465_025), 5_000);
        assert_eq!(m(&test, 4_465_026), 1_000);
        assert_eq!(m(&test, u32::MAX), 1_000);
    }

    /// A regtest network whose NU7 activates at `nu7`.
    #[derive(Clone, Copy)]
    struct Regtest {
        nu7: Option<BlockHeight>,
    }

    impl Parameters for Regtest {
        fn network_type(&self) -> NetworkType {
            NetworkType::Regtest
        }
        fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
            match nu {
                NetworkUpgrade::Nu7 => self.nu7,
                _ => Some(h(1)),
            }
        }
    }

    /// On regtest the schedule follows NU7 activation, as upstream; without NU7 it never applies.
    #[test]
    fn on_regtest_the_schedule_follows_nu7_activation() {
        let at = |nu7, t| marginal_fee_at(&Regtest { nu7 }, h(t)).into_u64();
        assert_eq!(at(Some(h(100)), 99), 5_000);
        assert_eq!(at(Some(h(100)), 100), 1_000);
        assert_eq!(at(None, u32::MAX), 5_000);
    }

    /// The rule prices by the height the builder passes, and its dust-threshold marginal fee is
    /// the one at the height it was created for.
    #[test]
    fn the_rule_prices_at_the_height_it_is_given() {
        let fee = |rule: &Zip2009FeeRule, t| {
            rule.fee_required(&MainNetwork, h(t), [], [], 0, 0, 0, 2)
                .unwrap()
                .into_u64()
        };
        let rule = Zip2009FeeRule::new(&MainNetwork, h(3_590_000)).unwrap();
        assert_eq!(rule.marginal_fee().into_u64(), 1_000);
        assert_eq!(rule.grace_actions(), 2);
        assert_eq!(fee(&rule, 3_590_000), 2_000);
        assert_eq!(fee(&rule, 3_589_999), 10_000);
        // One action still pays the two grace actions.
        assert_eq!(
            rule.fee_required(&MainNetwork, h(3_590_000), [], [], 0, 0, 0, 1)
                .unwrap()
                .into_u64(),
            2_000
        );
        let before = Zip2009FeeRule::new(&MainNetwork, h(3_589_999)).unwrap();
        assert_eq!(before.marginal_fee().into_u64(), 5_000);
        assert_eq!(before.target_height(), TargetHeight::from(h(3_589_999)));
    }
}
