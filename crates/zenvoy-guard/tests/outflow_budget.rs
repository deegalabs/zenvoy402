//! The configured budget bounds what leaves the wallet, not only the prices paid (I-095).
#![allow(clippy::unwrap_used)]

use zenvoy_guard::{Guard, Ledger, LedgerKey, Policy, SpendIntent, LEDGER_FILE};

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
        20_000
    );
}
