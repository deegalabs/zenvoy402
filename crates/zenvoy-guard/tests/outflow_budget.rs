//! The configured budget bounds what leaves the wallet, not only the prices paid (I-095).
#![allow(clippy::unwrap_used)]

use zenvoy_guard::{
    Denial, Event, Guard, Ledger, LedgerKey, ObservedSpend, Policy, SpendIntent,
    DEFAULT_MAX_FEE_ZATS, LEDGER_FILE,
};

const PAY_TO: &str = "utest1merchant";
const T0: u64 = 1_800_000_000;
/// The smallest network fee of any payment (ZIP 317: 5,000 zats times at least 2 actions).
const MIN_FEE: u64 = 10_000;

fn guard(extra: &str) -> (tempfile::TempDir, Guard) {
    let policy = Policy::from_toml(
        &format!(
            "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 1000\n{extra}\n\
             [domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 1000\n"
        ),
        "testnet",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key = LedgerKey::derive(&[3u8; 64]).unwrap();
    let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
    (dir, Guard::new(policy, ledger).with_observed_spends(vec![]))
}

fn intent(amount: u64) -> SpendIntent<'static> {
    SpendIntent {
        https: true,
        host: "api.example.com",
        resource: "/r",
        pay_to: PAY_TO,
        amount_zats: amount,
    }
}

#[test]
fn approved_payments_never_outspend_the_budget_once_fees_are_counted() {
    let (_d, mut g) = guard("");
    let mut approved = 0u64;
    for i in 0..200 {
        let now = T0 + i;
        if let Ok(r) = g.evaluate(&intent(1), now) {
            g.commit(r, "t", now).unwrap();
            approved += 1;
        }
    }
    assert!(approved > 0);
    assert!(
        approved * (1 + MIN_FEE) <= 1_000_000,
        "{approved} approvals would leave the wallet by more than the budget"
    );
    assert!(g.usage(T0 + 200).total <= 1_000_000);
}

#[test]
fn a_payment_whose_price_plus_fee_ceiling_exceeds_the_budget_left_is_denied() {
    let (_d, mut g) = guard("max_fee_zats = 30000\n");
    // 1,000,000 budget, 31,000 per payment at the ceiling: 32 fit, the 33rd does not.
    let mut approved = 0;
    for i in 0..40 {
        if g.evaluate(&intent(1000), T0 + i).is_ok() {
            approved += 1;
        }
    }
    assert_eq!(approved, 32);
}

#[test]
fn the_fee_ceiling_is_validated_and_has_a_default() {
    let policy = |extra: &str| {
        Policy::from_toml(
            &format!(
                "network = \"testnet\"\nmax_per_call_zats = 100\ndaily_budget_zats = 1000\n\
                 max_payments_per_minute = 1\n{extra}"
            ),
            "testnet",
        )
    };
    assert!(policy("max_fee_zats = 999\n").is_ok());
    assert!(policy("max_fee_zats = 0\n").is_err());
    assert!(policy("max_fee_zats = 1000\n").is_ok());
    assert!(policy("max_fee_zats = 1001\n").is_err());
    assert_eq!(policy("max_fee_zats = 5\n").unwrap().max_fee_zats, 5);
    assert_eq!(
        Policy::from_toml(&Policy::default_toml("testnet"), "testnet")
            .unwrap()
            .max_fee_zats,
        DEFAULT_MAX_FEE_ZATS
    );
    assert_eq!(DEFAULT_MAX_FEE_ZATS, 25_000);
}

#[test]
fn a_policy_without_the_key_and_a_small_budget_names_the_key_and_the_default() {
    // The upgrade path: a policy file from before `max_fee_zats` existed.
    let err = Policy::from_toml(
        "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 10000\n\
         max_payments_per_minute = 1\n",
        "testnet",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("max_fee_zats is missing"), "{err}");
    assert!(err.contains("default of 25000"), "{err}");
    // With the key present the message is the plain range error.
    let err = Policy::from_toml(
        "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 10000\n\
         max_payments_per_minute = 1\nmax_fee_zats = 10001\n",
        "testnet",
    )
    .unwrap_err()
    .to_string();
    assert!(!err.contains("missing"), "{err}");
    // A budget that fits the default loads with the default.
    let p = Policy::from_toml(
        "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 25000\n\
         max_payments_per_minute = 1\n",
        "testnet",
    )
    .unwrap();
    assert_eq!(p.max_fee_zats, 25_000);
}

#[test]
fn note_split_fees_count_against_the_daily_budget() {
    let (_d, mut g) = guard("max_fee_zats = 25000\nmax_internal_per_day = 24\n");
    g.authorize_internal("split", 25_000, T0).unwrap();
    g.authorize_internal("split", 25_000, T0 + 1).unwrap();
    assert_eq!(g.usage(T0 + 2).total, 2 * 25_000);
    // Splits take budget away from payments: 950,000 left, 36 payments of 26,000 fit
    // (price 1000 + ceiling 25,000).
    let mut approved = 0;
    for i in 0..60 {
        if g.evaluate(&intent(1000), T0 + 10 + i).is_ok() {
            approved += 1;
        }
    }
    assert_eq!(approved, 36);
}

#[test]
fn a_note_split_is_denied_when_its_ceiling_does_not_fit_the_budget_left() {
    let (_d, mut g) = guard("max_fee_zats = 25000\nmax_internal_per_day = 100\n");
    let mut granted = 0;
    for i in 0..100 {
        if g.authorize_internal("split", 25_000, T0 + i).is_ok() {
            granted += 1;
        }
    }
    // 1,000,000 / 25,000 = 40, then the budget is full.
    assert_eq!(granted, 40);
    assert_eq!(
        g.authorize_internal("split", 25_000, T0 + 200),
        Err(Denial::ExceedsDailyBudget)
    );
    assert_eq!(
        g.evaluate(&intent(1), T0 + 201),
        Err(Denial::ExceedsDailyBudget)
    );
}

#[test]
fn the_ceiling_of_a_note_split_must_be_within_the_policy_ceiling() {
    let (_d, mut g) = guard("max_fee_zats = 25000\n");
    assert_eq!(
        g.authorize_internal("split", 0, T0),
        Err(Denial::InvalidFeeCeiling)
    );
    assert_eq!(
        g.authorize_internal("split", 25_001, T0),
        Err(Denial::InvalidFeeCeiling)
    );
    assert!(g.authorize_internal("split", 25_000, T0).is_ok());
}

#[test]
fn a_note_split_is_refused_until_the_wallet_cross_check_is_loaded() {
    let (_d, mut g) = guard("");
    g.clear_observed_spends();
    assert!(g.authorize_internal("split", 25_000, T0).is_err());
    g.set_observed_spends(vec![]);
    assert!(g.authorize_internal("split", 25_000, T0).is_ok());
}

/// The per-domain budget compares like with like: price plus ceiling, to the zat.
#[test]
fn the_domain_budget_counts_the_fee_ceiling_of_the_candidate_payment() {
    let policy = |domain_budget: u64| {
        Policy::from_toml(
            &format!(
                "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 1000000\n\
                 max_payments_per_minute = 1000\nmax_fee_zats = 25000\n\
                 [domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 1000\n\
                 daily_budget_zats = {domain_budget}\n"
            ),
            "testnet",
        )
        .unwrap()
    };
    let fresh = |p: Policy| {
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        (dir, Guard::new(p, ledger).with_observed_spends(vec![]))
    };
    // price 1000 + ceiling 25,000 = 26,000
    let (_d, mut g) = fresh(policy(25_999));
    assert!(matches!(
        g.evaluate(&intent(1000), T0),
        Err(Denial::ExceedsDomainBudget { .. })
    ));
    let (_d, mut g) = fresh(policy(26_000));
    assert!(g.evaluate(&intent(1000), T0).is_ok());
    assert!(matches!(
        g.evaluate(&intent(1), T0 + 1),
        Err(Denial::ExceedsDomainBudget { .. })
    ));
}

const OLD_RESERVE: &str = r#""kind":"reserve","id":1,"ts":1800000001,"host":"api.example.com","pay_to":"utest1merchant","amount_zats":1000,"resource":"/r""#;

/// How entries written before the fee ceiling had its own field are read: the price as
/// written, and the policy's current ceiling in place of the missing one.
#[test]
fn reservations_written_before_the_fee_field_count_with_the_current_ceiling() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(LEDGER_FILE);
    let key = || LedgerKey::derive(&[3u8; 64]).unwrap();
    {
        let mut ledger = Ledger::create(&path, key(), T0).unwrap();
        // The shape the previous version wrote: no `fee_ceiling_zats` key at all.
        ledger
            .append(Event::Reserve {
                id: 1,
                ts: T0 + 1,
                host: "api.example.com".into(),
                pay_to: PAY_TO.into(),
                amount_zats: 1000,
                resource: "/r".into(),
                fee_ceiling_zats: None,
            })
            .unwrap();
        ledger
            .append(Event::Internal {
                id: 2,
                ts: T0 + 2,
                purpose: "split".into(),
                fee_ceiling_zats: None,
            })
            .unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(OLD_RESERVE), "old line shape changed: {text}");
    assert!(!text.contains("fee_ceiling"), "{text}");

    // A fresh open verifies the chain (the MAC of an old line is unchanged) and counts the
    // reservation at 1000 + the current 25,000, the split at 25,000.
    let ledger = Ledger::open(&path, key()).unwrap();
    let policy = Policy::from_toml(
        &format!(
            "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 1000\nmax_fee_zats = 25000\n\
             [domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 1000\n"
        ),
        "testnet",
    )
    .unwrap();
    let g = Guard::new(policy, ledger).with_observed_spends(vec![]);
    let u = g.usage(T0 + 10);
    assert_eq!(u.total, 26_000 + 25_000);
    assert_eq!(u.per_host, vec![("api.example.com".to_string(), 26_000)]);
}

#[test]
fn a_new_reservation_keeps_its_own_ceiling_when_the_policy_changes_later() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(LEDGER_FILE);
    let key = || LedgerKey::derive(&[3u8; 64]).unwrap();
    let policy = |fee: u64| {
        Policy::from_toml(
            &format!(
                "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 1000000\n\
                 max_payments_per_minute = 1000\nmax_fee_zats = {fee}\n\
                 [domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 1000\n"
            ),
            "testnet",
        )
        .unwrap()
    };
    {
        let mut g = Guard::new(policy(30_000), Ledger::create(&path, key(), T0).unwrap())
            .with_observed_spends(vec![]);
        let r = g.evaluate(&intent(1000), T0 + 1).unwrap();
        assert_eq!((r.amount_zats, r.fee_ceiling_zats), (1000, 30_000));
    }
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains(r#""amount_zats":1000,"resource":"/r","fee_ceiling_zats":30000"#));
    // The operator lowers the ceiling: the stored reservation still counts what it reserved.
    let g =
        Guard::new(policy(5_000), Ledger::open(&path, key()).unwrap()).with_observed_spends(vec![]);
    assert_eq!(g.usage(T0 + 2).total, 31_000);
}

fn spend(ts: u64, value: u64, fee: u64) -> ObservedSpend {
    ObservedSpend {
        ts,
        pay_to: PAY_TO.into(),
        amount_zats: value,
        fee_zats: fee,
    }
}

#[test]
fn the_wallet_view_counts_value_and_fee() {
    let (_d, mut g) = guard("max_fee_zats = 25000\n");
    g.set_observed_spends(vec![spend(T0, 1000, 10_000), spend(T0, 1000, 15_000)]);
    let u = g.usage(T0 + 1);
    assert_eq!((u.wallet_total, u.total), (27_000, 27_000));
}

/// A wallet view that is ahead of the ledger (entries from before the upgrade, a reset, a
/// released reservation whose transaction exists) must not hide reservations made after the
/// view was loaded: the next refresh is up to 15 s away.
#[test]
fn reservations_after_the_wallet_view_are_counted_on_top_of_it() {
    let (_d, mut g) = guard("max_fee_zats = 25000\n");
    g.set_observed_spends(vec![spend(T0, 400_000, 100_000)]);
    // 500,000 in the view; 500,000 left at 26,000 per payment: 19 fit.
    let mut approved = 0;
    for i in 0..60 {
        if g.evaluate(&intent(1000), T0 + 1 + i).is_ok() {
            approved += 1;
        }
    }
    assert_eq!(approved, 19);
    assert!(g.usage(T0 + 100).total <= 1_000_000);
}

#[test]
fn a_reservation_already_in_the_wallet_view_is_not_counted_twice() {
    let (_d, mut g) = guard("max_fee_zats = 25000\n");
    let r = g.evaluate(&intent(1000), T0 + 1).unwrap();
    g.commit(r, "tx", T0 + 1).unwrap();
    g.set_observed_spends(vec![spend(T0 + 2, 1000, 10_000)]);
    // View 11,000, ledger 26,000: the larger, not the sum.
    assert_eq!(g.usage(T0 + 3).total, 26_000);
}

#[test]
fn a_reservation_made_while_the_wallet_was_read_is_not_hidden_by_the_view() {
    let (_d, mut g) = guard("max_fee_zats = 25000\n");
    let marker = g.observation_marker();
    // The wallet is read next; a payment is reserved before the view is installed.
    let _r = g.evaluate(&intent(1000), T0 + 1).unwrap();
    g.set_observed_spends_since(vec![spend(T0, 500_000, 25_000)], marker);
    assert_eq!(g.usage(T0 + 2).total, 525_000 + 26_000);
}
