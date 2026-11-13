//! Property tests for policy parsing and validation (ADR-0010). Public API only.
//! Business rules checked: a policy that parses never carries limits looser than written,
//! its internal ordering (price <= per-call <= daily) holds, unknown hosts are denied,
//! the generated default is deny-all, and host normalization cannot be used to smuggle a
//! different host past the allowlist.
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use zenvoy_guard::{normalize_host, Policy, PolicyError};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[derive(Debug, Clone)]
struct Dom {
    host: String,
    pay_to: String,
    max_price: u64,
    budget: Option<u64>,
}

#[derive(Debug, Clone)]
struct Spec {
    network: &'static str,
    per_call: u64,
    daily: u64,
    per_min: u32,
    internal: Option<u32>,
    domains: Vec<Dom>,
}

// Small ranges so that both valid and invalid orderings are hit often.
fn amount() -> impl Strategy<Value = u64> {
    prop_oneof![0u64..6, 0u64..1_000, Just(i64::MAX as u64)]
}

fn dom() -> impl Strategy<Value = Dom> {
    (
        "[a-z]{1,8}(\\.[a-z]{1,8}){0,2}",
        prop_oneof![4 => "utest1[a-z0-9]{1,20}", 1 => Just(String::new()), 1 => Just(" utest1x".to_string())],
        amount(),
        proptest::option::of(amount()),
    )
        .prop_map(|(host, pay_to, max_price, budget)| Dom {
            host,
            pay_to,
            max_price,
            budget,
        })
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        prop_oneof![Just("testnet"), Just("mainnet")],
        amount(),
        amount(),
        0u32..4,
        proptest::option::of(0u32..100),
        proptest::collection::vec(dom(), 0..4),
    )
        .prop_map(
            |(network, per_call, daily, per_min, internal, domains)| Spec {
                network,
                per_call,
                daily,
                per_min,
                internal,
                domains,
            },
        )
}

fn render(s: &Spec) -> String {
    let mut t = format!(
        "network = \"{}\"\nmax_per_call_zats = {}\ndaily_budget_zats = {}\nmax_payments_per_minute = {}\n",
        s.network, s.per_call, s.daily, s.per_min
    );
    if let Some(i) = s.internal {
        t += &format!("max_internal_per_day = {i}\n");
    }
    // Duplicate hosts would be a TOML error; keep the first occurrence only.
    let mut seen = std::collections::BTreeSet::new();
    for d in &s.domains {
        if !seen.insert(d.host.clone()) {
            continue;
        }
        t += &format!(
            "[domains.\"{}\"]\npay_to = \"{}\"\nmax_price_zats = {}\n",
            d.host, d.pay_to, d.max_price
        );
        if let Some(b) = d.budget {
            t += &format!("daily_budget_zats = {b}\n");
        }
    }
    t
}

/// Independent statement of the validation rules in ADR-0010.
fn should_accept(s: &Spec, expected: &str) -> bool {
    if s.network != expected
        || s.per_call == 0
        || s.daily == 0
        || s.per_call > s.daily
        || s.per_min == 0
    {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    s.domains
        .iter()
        .filter(|d| seen.insert(d.host.clone()))
        .all(|d| {
            !d.pay_to.is_empty()
                && d.pay_to.trim() == d.pay_to
                && (1..=s.per_call).contains(&d.max_price)
                && d.budget.is_none_or(|b| (1..=s.daily).contains(&b))
        })
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn arbitrary_text_never_panics(s in ".{0,300}", net in prop_oneof![Just("testnet"), Just("mainnet")]) {
        let _ = Policy::from_toml(&s, net);
    }

    // Accepted exactly when the rules say so, and an accepted policy carries exactly the
    // written limits (nothing defaulted upward, nothing widened).
    #[test]
    fn accepted_policy_has_exactly_the_written_limits(
        s in spec(),
        expected in prop_oneof![Just("testnet"), Just("mainnet")],
    ) {
        let text = render(&s);
        let res = Policy::from_toml(&text, expected);
        prop_assert_eq!(res.is_ok(), should_accept(&s, expected), "{}\n{:?}", text, res);
        if let Ok(p) = res {
            prop_assert_eq!(p.network.as_str(), expected);
            prop_assert_eq!(p.max_per_call_zats, s.per_call);
            prop_assert_eq!(p.daily_budget_zats, s.daily);
            prop_assert_eq!(p.max_payments_per_minute, s.per_min);
            prop_assert_eq!(p.max_internal_per_day, s.internal.unwrap_or(24));
            let mut seen = std::collections::BTreeSet::new();
            let written: Vec<_> = s.domains.iter().filter(|d| seen.insert(d.host.clone())).collect();
            prop_assert_eq!(p.domains.len(), written.len());
            for d in written {
                let r = p.domains.get(&d.host).unwrap();
                prop_assert_eq!(&r.pay_to, &d.pay_to);
                prop_assert_eq!(r.max_price_zats, d.max_price);
                prop_assert_eq!(r.daily_budget_zats, d.budget);
            }
        }
    }

    // Ordering invariants hold for every accepted policy, however it was written.
    #[test]
    fn accepted_policy_limits_are_ordered(s in spec()) {
        if let Ok(p) = Policy::from_toml(&render(&s), s.network) {
            prop_assert!(p.max_per_call_zats >= 1 && p.max_per_call_zats <= p.daily_budget_zats);
            prop_assert!(p.max_payments_per_minute >= 1);
            for (host, r) in &p.domains {
                prop_assert_eq!(normalize_host(host), Some(host.clone()));
                prop_assert!(r.max_price_zats >= 1 && r.max_price_zats <= p.max_per_call_zats);
                if let Some(b) = r.daily_budget_zats {
                    prop_assert!(b >= 1 && b <= p.daily_budget_zats);
                }
                prop_assert!(!r.pay_to.is_empty() && r.pay_to.trim() == r.pay_to);
            }
        }
    }

    // A host that was not written in the policy is never allowlisted.
    #[test]
    fn unknown_hosts_are_not_allowlisted(s in spec(), probe in "[a-z]{1,10}\\.[a-z]{2,6}") {
        if let Ok(p) = Policy::from_toml(&render(&s), s.network) {
            let written = s.domains.iter().any(|d| d.host == probe);
            prop_assert_eq!(p.domains.contains_key(&probe), written);
        }
    }

    // The policy written by `init` is deny-all and bound to its network.
    #[test]
    fn default_policy_is_deny_all(probe in ".{0,40}") {
        for net in ["testnet", "mainnet"] {
            let p = Policy::from_toml(&Policy::default_toml(net), net).unwrap();
            prop_assert!(p.domains.is_empty());
            prop_assert!(!p.domains.contains_key(&probe));
            let other = if net == "testnet" { "mainnet" } else { "testnet" };
            prop_assert!(matches!(
                Policy::from_toml(&Policy::default_toml(net), other),
                Err(PolicyError::Invalid(_))
            ));
        }
    }

    // Unknown keys (typos like `max_per_call_zat`) are refused rather than ignored, so a
    // limit can never silently fall away.
    #[test]
    fn unknown_top_level_key_is_refused(key in "[a-z_]{1,20}") {
        let known = ["network", "max_per_call_zats", "daily_budget_zats",
            "max_payments_per_minute", "max_internal_per_day", "domains"];
        prop_assume!(!known.contains(&key.as_str()));
        let text = format!("{}{key} = 1\n", Policy::default_toml("testnet"));
        prop_assert!(Policy::from_toml(&text, "testnet").is_err());
    }

    // Host normalization: idempotent, lowercase ASCII, and equal to the input modulo case
    // and one trailing dot (it never rewrites a host into a different one).
    #[test]
    fn normalize_host_is_faithful(h in ".{0,80}") {
        if let Some(n) = normalize_host(&h) {
            prop_assert_eq!(normalize_host(&n), Some(n.clone()));
            prop_assert!(n.is_ascii() && n == n.to_ascii_lowercase());
            prop_assert!(n.len() <= 253 && !n.is_empty());
            prop_assert!(!n.contains(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.')));
            prop_assert!(!n.starts_with('.') && !n.ends_with('.') && !n.contains(".."));
            let want = h.strip_suffix('.').unwrap_or(&h).to_ascii_lowercase();
            prop_assert_eq!(n, want);
        }
    }

    // Anything that could carry a port, userinfo, path or whitespace is not a host.
    #[test]
    fn normalize_host_rejects_url_syntax(a in "[a-z]{1,8}", b in "[a-z0-9]{0,8}", sep in prop_oneof![
        Just(":"), Just("/"), Just("@"), Just(" "), Just("?"), Just("#"), Just("\\"), Just("\0"), Just("_"), Just("%")]) {
        prop_assert_eq!(normalize_host(&format!("{a}{sep}{b}")), None);
    }

    // Non-ASCII look-alikes are refused (punycode required).
    #[test]
    fn normalize_host_rejects_non_ascii(a in "[a-z]{1,8}", c in "[^\\x00-\\x7f]") {
        prop_assert_eq!(normalize_host(&format!("{a}{c}.com")), None);
    }
}
