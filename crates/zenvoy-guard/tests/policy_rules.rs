//! Deterministic boundaries for the policy rules (ADR-0010) and the host rule. Pinned so an
//! off-by-one in either direction fails here regardless of random generation.
#![allow(clippy::unwrap_used)]

use zenvoy_guard::{normalize_host, Policy, PolicyError};

/// The fee ceiling is not under test in this file. 100 equals `max_per_call_zats`, so it is
/// always within `daily_budget_zats` wherever the policy is otherwise valid (a ceiling of 1
/// would hide a fee-sized arithmetic error). The ceiling's own bounds are in `outflow_budget.rs`
/// and `policy_properties.rs`.
fn policy(global_daily: u64, dom_budget: Option<u64>, extra: &str) -> String {
    let budget = dom_budget.map_or(String::new(), |b| format!("daily_budget_zats = {b}\n"));
    format!(
        "network = \"testnet\"\nmax_per_call_zats = 100\ndaily_budget_zats = {global_daily}\n\
         max_payments_per_minute = 1\nmax_fee_zats = 100\n[domains.\"a.com\"]\npay_to = \"utest1abc\"\n\
         max_price_zats = 100\n{budget}{extra}"
    )
}

fn invalid(text: &str) -> bool {
    matches!(
        Policy::from_toml(text, "testnet"),
        Err(PolicyError::Invalid(_))
    )
}

#[test]
fn domain_daily_budget_must_not_exceed_the_global_one() {
    assert!(Policy::from_toml(&policy(1000, Some(1000), ""), "testnet").is_ok());
    assert!(Policy::from_toml(&policy(1000, Some(1), ""), "testnet").is_ok());
    assert!(Policy::from_toml(&policy(1000, None, ""), "testnet").is_ok());
    assert!(invalid(&policy(1000, Some(1001), "")));
    assert!(invalid(&policy(1000, Some(0), "")));
}

#[test]
fn domain_price_must_be_within_the_per_call_cap() {
    let with_price = |p: u64| {
        policy(1000, None, "").replace("max_price_zats = 100", &format!("max_price_zats = {p}"))
    };
    assert!(Policy::from_toml(&with_price(100), "testnet").is_ok());
    assert!(invalid(&with_price(101)));
    assert!(invalid(&with_price(0)));
}

#[test]
fn unknown_domain_field_is_refused() {
    assert!(Policy::from_toml(&policy(1000, None, "max_price_zat = 1\n"), "testnet").is_err());
}

#[test]
fn non_canonical_domain_keys_are_refused() {
    for key in [
        "A.com",
        "a.com.",
        "a.com:443",
        "a_b.com",
        "-a.com",
        "a..com",
        ".a.com",
    ] {
        let text = policy(1000, None, "").replace("\"a.com\"", &format!("\"{key}\""));
        assert!(invalid(&text), "{key:?}");
    }
}

#[test]
fn pay_to_must_be_non_empty_without_surrounding_whitespace() {
    for bad in ["", " utest1abc", "utest1abc "] {
        let text = policy(1000, None, "").replace("utest1abc", bad);
        assert!(invalid(&text), "{bad:?}");
    }
}

#[test]
fn host_normalization_boundaries() {
    let label = |n: usize| "a".repeat(n);
    // Accepted
    assert_eq!(
        normalize_host(&format!("{}.com", label(63))),
        Some(format!("{}.com", label(63)))
    );
    assert_eq!(normalize_host("EXAMPLE.com"), Some("example.com".into()));
    assert_eq!(normalize_host("example.com."), Some("example.com".into()));
    assert_eq!(normalize_host("a-b.com"), Some("a-b.com".into()));
    // 253 characters: 3 labels of 63 plus one of 61, joined by dots.
    let h253 = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(61));
    assert_eq!(h253.len(), 253);
    assert_eq!(normalize_host(&h253), Some(h253.clone()));
    assert_eq!(normalize_host(&format!("{h253}.")), Some(h253.clone()));
    // Refused
    assert_eq!(normalize_host(&format!("{}.com", label(64))), None);
    let h254 = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(62));
    assert_eq!(h254.len(), 254);
    assert_eq!(normalize_host(&h254), None);
    for bad in [
        "a-.com",
        "-a.com",
        "a..com",
        ".a.com",
        "a.com..",
        "a.com...",
        ".",
        "",
        "a b.com",
        "a.com:443",
        "a_b.com",
        "é.com",
    ] {
        assert_eq!(normalize_host(bad), None, "{bad:?}");
    }
}
