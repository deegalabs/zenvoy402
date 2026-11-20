//! Property tests for policy parsing and validation (ADR-0010). Public API only.
//! Business rules checked: a policy that parses never carries limits looser than written,
//! its internal ordering (price <= per-call <= daily, fee ceiling <= daily) holds, the generated default is
//! deny-all, unknown keys are refused, and host normalization (the allowlist key rule)
//! cannot be used to smuggle a different host past the allowlist.
//!
//! Generators are weighted toward policies that have domains and consistent limits, and
//! emit non-canonical domain keys (uppercase, trailing dot, port, bad labels). Exact limits
//! live in `policy_rules.rs` as deterministic tests.
//!
//! Replaying a failure: inputs are random on every run, but each test prints its seed
//! (visible in the failing test's output). Re-run with
//! `PROPTEST_RNG_SEED=<seed> cargo test -p zenvoy-guard --test policy_properties <name>`;
//! `PROPTEST_CASES=<n>` changes the case count. Paste the minimal failing input proptest
//! prints into `policy_rules.rs`. Failure persistence files are deliberately off so CI never
//! reads or writes regression files.
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use zenvoy_guard::{normalize_host, Policy, PolicyError};

const MAX_I63: u64 = i64::MAX as u64;

fn cfg() -> ProptestConfig {
    let mut c = ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    if std::env::var("PROPTEST_CASES").is_err() {
        c.cases = 512;
    }
    if matches!(c.rng_seed, RngSeed::Random) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let seed = nanos ^ u64::from(std::process::id()).rotate_left(40);
        eprintln!("proptest seed {seed}: replay with PROPTEST_RNG_SEED={seed}");
        c.rng_seed = RngSeed::Fixed(seed);
    }
    c
}

// ---- host generators ----

/// A canonical host: 1-4 labels of 1-60 chars, lowercase letters, digits, inner hyphens.
fn canonical_host() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            3 => "[a-z0-9]",
            3 => "[a-z0-9][a-z0-9-]{0,58}[a-z0-9]",
            1 => "[a-z0-9]{60}",
        ],
        1..=4,
    )
    .prop_map(|labels| labels.join("."))
    // The guard refuses a name the HTTP client's URL parser reads as another host (an address
    // such as `0` or `a.1`, or a bad `xn--` label); those are not canonical host names.
    .prop_filter("read as the same host by the url crate", |h| {
        url::Url::parse(&format!("https://{h}/")).is_ok_and(|u| u.host_str() == Some(h.as_str()))
    })
}

/// A string that must NOT be accepted as a policy key (valid look-alikes included).
fn non_canonical_host() -> impl Strategy<Value = String> {
    prop_oneof![
        canonical_host().prop_map(|h| format!("A{h}")),
        canonical_host().prop_map(|h| format!("{}Q", h.to_uppercase())),
        canonical_host().prop_map(|h| format!("{h}.")),
        canonical_host().prop_map(|h| format!("{h}:443")),
        canonical_host().prop_map(|h| format!("{h}/path")),
        canonical_host().prop_map(|h| format!("u@{h}")),
        canonical_host().prop_map(|h| format!(".{h}")),
        canonical_host().prop_map(|h| format!("{h}..x")),
        canonical_host().prop_map(|h| format!("-{h}")),
        canonical_host().prop_map(|h| format!("{h}-.com")),
        canonical_host().prop_map(|h| format!("{h}_x.com")),
        "[a-z0-9]{64,70}".prop_map(|l| format!("{l}.com")),
        Just(String::new()),
    ]
}

/// The documented rule (ADR-0010, policy.rs docs): ASCII LDH host name, labels 1-63 chars
/// starting and ending with a letter or digit, whole name at most 253 chars, at most one
/// trailing dot.
fn is_ldh_host(raw: &str) -> bool {
    let h = raw.strip_suffix('.').unwrap_or(raw);
    if h.is_empty() || h.len() > 253 || !h.is_ascii() {
        return false;
    }
    h.split('.').all(|l| {
        let b = l.as_bytes();
        (1..=63).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

/// Dotted candidates around the limits: 1-5 labels of 1-70 chars including `-`, mixed case,
/// 0-3 trailing dots.
fn dotted_candidate() -> impl Strategy<Value = String> {
    (
        proptest::collection::vec("[a-zA-Z0-9-]{1,70}", 1..=5),
        prop_oneof![6 => Just(0usize), 3 => Just(1), 1 => 2usize..=3],
    )
        .prop_map(|(labels, dots)| format!("{}{}", labels.join("."), ".".repeat(dots)))
}

// ---- policy generators ----

#[derive(Debug, Clone)]
struct Dom {
    host: String,
    canonical: bool,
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
    /// `None` leaves the key out, so the default applies.
    fee: Option<u64>,
    domains: Vec<Dom>,
}

/// The default fee ceiling (ADR-0019), restated here on purpose.
const DEFAULT_FEE: u64 = 25_000;

fn dom(per_call: u64, daily: u64) -> impl Strategy<Value = Dom> {
    (
        prop_oneof![
            10 => canonical_host().prop_map(|h| (h, true)),
            1 => non_canonical_host().prop_map(|h| (h, false)),
        ],
        prop_oneof![
            12 => "utest1[a-z0-9]{1,20}",
            1 => Just(String::new()),
            1 => Just(" utest1x".to_string()),
            1 => Just("utest1x ".to_string()),
        ],
        prop_oneof![
            12 => 1..=per_call.max(1),
            1 => Just(0u64),
            1 => Just(per_call.saturating_add(1)),
        ],
        prop_oneof![
            2 => Just(None),
            10 => (1..=daily.max(1)).prop_map(Some),
            1 => Just(Some(0u64)),
            1 => Just(Some(daily)),
            2 => Just(Some(daily.saturating_add(1))),
        ],
    )
        .prop_map(|((host, canonical), pay_to, max_price, budget)| Dom {
            host,
            canonical,
            pay_to,
            max_price,
            budget,
        })
}

fn spec() -> impl Strategy<Value = Spec> {
    let per_call = prop_oneof![14 => 1u64..500, 1 => Just(0u64), 1 => Just(MAX_I63)];
    per_call
        .prop_flat_map(|per_call| {
            let daily = prop_oneof![
                12 => per_call..=per_call.saturating_add(1000),
                2 => 0..per_call.max(1),
            ];
            (Just(per_call), daily)
        })
        .prop_flat_map(|(per_call, daily)| {
            (
                prop_oneof![8 => Just("testnet"), 1 => Just("mainnet")],
                Just(per_call),
                Just(daily),
                prop_oneof![14 => 1u32..60, 1 => Just(0u32)],
                proptest::option::of(0u32..100),
                // Around the bound `fee <= daily`: below, equal, one above, zero, and absent.
                prop_oneof![
                    // (absent means 25,000, which these small budgets never reach: refused)
                    1 => Just(None),
                    24 => (1..=daily.max(1)).prop_map(Some),
                    1 => Just(Some(0u64)),
                    2 => Just(Some(daily)),
                    1 => Just(Some(daily.saturating_add(1))),
                ],
                prop_oneof![
                    1 => Just(Vec::new()),
                    6 => proptest::collection::vec(dom(per_call, daily), 1..4),
                ],
            )
        })
        .prop_map(
            |(network, per_call, daily, per_min, internal, fee, domains)| Spec {
                network,
                per_call,
                daily,
                per_min,
                internal,
                fee,
                domains,
            },
        )
}

fn expected_network(s: &Spec, same: bool) -> &'static str {
    match (s.network, same) {
        (n, true) => n,
        ("testnet", false) => "mainnet",
        (_, false) => "testnet",
    }
}

fn written(s: &Spec) -> Vec<&Dom> {
    let mut seen = std::collections::BTreeSet::new();
    s.domains
        .iter()
        .filter(|d| seen.insert(d.host.clone()))
        .collect()
}

fn render(s: &Spec) -> String {
    let mut t = format!(
        "network = \"{}\"\nmax_per_call_zats = {}\ndaily_budget_zats = {}\nmax_payments_per_minute = {}\n",
        s.network, s.per_call, s.daily, s.per_min
    );
    if let Some(f) = s.fee {
        t += &format!("max_fee_zats = {f}\n");
    }
    if let Some(i) = s.internal {
        t += &format!("max_internal_per_day = {i}\n");
    }
    for d in written(s) {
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
        // The ceiling must not exceed the daily budget (a payment could never fit otherwise).
        || !(1..=s.daily).contains(&s.fee.unwrap_or(DEFAULT_FEE))
    {
        return false;
    }
    written(s).iter().all(|d| {
        d.canonical
            && !d.pay_to.is_empty()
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
    fn accepted_policy_has_exactly_the_written_limits(s in spec(), same in prop_oneof![6 => Just(true), 1 => Just(false)]) {
        let expected = expected_network(&s, same);
        let text = render(&s);
        let res = Policy::from_toml(&text, expected);
        prop_assert_eq!(res.is_ok(), should_accept(&s, expected), "{}\n{:?}", text, res);
        if let Ok(p) = res {
            prop_assert_eq!(p.network.as_str(), expected);
            prop_assert_eq!(p.max_per_call_zats, s.per_call);
            prop_assert_eq!(p.daily_budget_zats, s.daily);
            prop_assert_eq!(p.max_payments_per_minute, s.per_min);
            prop_assert_eq!(p.max_internal_per_day, s.internal.unwrap_or(24));
            prop_assert_eq!(p.max_fee_zats, s.fee.unwrap_or(DEFAULT_FEE));
            prop_assert!(p.max_fee_zats <= p.daily_budget_zats);
            let w = written(&s);
            prop_assert_eq!(p.domains.len(), w.len());
            for d in w {
                let r = p.domains.get(&d.host).unwrap();
                prop_assert_eq!(&r.pay_to, &d.pay_to);
                prop_assert_eq!(r.max_price_zats, d.max_price);
                prop_assert_eq!(r.daily_budget_zats, d.budget);
            }
        }
    }

    // A non-canonical key is never accepted, whatever else the policy says.
    #[test]
    fn non_canonical_domain_key_is_refused(host in non_canonical_host()) {
        let text = format!(
            "{}[domains.\"{host}\"]\npay_to = \"utest1abc\"\nmax_price_zats = 1\n",
            Policy::default_toml("testnet")
        );
        prop_assert!(Policy::from_toml(&text, "testnet").is_err(), "{host:?}");
    }

    // A canonical key is accepted and looked up under exactly that key.
    #[test]
    fn canonical_domain_key_is_accepted_verbatim(host in canonical_host()) {
        let text = format!(
            "{}[domains.\"{host}\"]\npay_to = \"utest1abc\"\nmax_price_zats = 1\n",
            Policy::default_toml("testnet")
        );
        let p = Policy::from_toml(&text, "testnet").unwrap();
        prop_assert_eq!(p.domains.keys().collect::<Vec<_>>(), vec![&host]);
    }

    // Unknown keys (typos like `max_per_call_zat`) are refused rather than ignored, at the top
    // level and inside a domain, so a limit can never silently fall away.
    #[test]
    fn unknown_keys_are_refused(key in "[a-z_]{1,20}") {
        let top = ["network", "max_per_call_zats", "daily_budget_zats",
            "max_payments_per_minute", "max_internal_per_day", "max_fee_zats", "domains"];
        let dom = ["pay_to", "max_price_zats", "daily_budget_zats"];
        if !top.contains(&key.as_str()) {
            let text = format!("{}{key} = 1\n", Policy::default_toml("testnet"));
            prop_assert!(Policy::from_toml(&text, "testnet").is_err());
        }
        if !dom.contains(&key.as_str()) {
            let text = format!(
                "{}[domains.\"a.com\"]\npay_to = \"utest1abc\"\nmax_price_zats = 1\n{key} = 1\n",
                Policy::default_toml("testnet")
            );
            prop_assert!(Policy::from_toml(&text, "testnet").is_err());
        }
    }

    // Constructed valid hosts (any case, at most one trailing dot) normalize to their
    // lowercase form without the dot; the result is stable.
    #[test]
    fn valid_hosts_normalize_to_lowercase(h in canonical_host(), upper in any::<bool>(), dot in any::<bool>()) {
        let mixed: String = h.chars().enumerate()
            .map(|(i, c)| if upper && i % 2 == 0 { c.to_ascii_uppercase() } else { c })
            .collect();
        let raw = if dot { format!("{mixed}.") } else { mixed };
        let n = normalize_host(&raw);
        prop_assert_eq!(&n, &Some(h.clone()));
        prop_assert_eq!(normalize_host(&h), Some(h));
    }

    // Dotted candidates around the length limits: the verdict equals the documented LDH rule,
    // and an accepted host is the input lowercased without one trailing dot.
    #[test]
    fn dotted_candidates_follow_the_documented_rule(h in dotted_candidate()) {
        let n = normalize_host(&h);
        // The documented rule: letters-digits-hyphens labels within the length limits, and
        // read as the same host by the HTTP client's URL parser.
        let lower = h.strip_suffix('.').unwrap_or(&h).to_ascii_lowercase();
        let client_agrees = url::Url::parse(&format!("https://{lower}/"))
            .is_ok_and(|u| u.host_str() == Some(lower.as_str()));
        prop_assert_eq!(n.is_some(), is_ldh_host(&h) && client_agrees, "{:?}", h);
        if let Some(n) = n {
            prop_assert_eq!(n, h.strip_suffix('.').unwrap_or(&h).to_ascii_lowercase());
        }
    }

    // Constructed invalid hosts are refused: oversize label, oversize name, empty labels,
    // hyphen-edged labels, repeated trailing dots.
    #[test]
    fn constructed_invalid_hosts_are_refused(
        a in "[a-z0-9]{1,10}",
        long in "[a-z0-9]{64,70}",
        many in proptest::collection::vec("[a-z0-9]{50,63}", 5..8),
    ) {
        for bad in [
            format!("{long}.{a}"), format!("{a}.{long}.com"),
            many.join("."),
            format!("{a}..com"), format!(".{a}.com"), format!("{a}.com.."), format!("{a}.com..."),
            format!("{a}-.com"), format!("-{a}.com"), format!("{a}.-b.com"), format!("{a}.b-.com"),
            ".".to_string(), String::new(),
        ] {
            prop_assert_eq!(normalize_host(&bad), None, "{:?}", bad);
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

    // Arbitrary text: an accepted host is always idempotent and ASCII-lowercase.
    #[test]
    fn normalize_host_is_idempotent_on_anything(h in ".{0,80}") {
        if let Some(n) = normalize_host(&h) {
            prop_assert_eq!(normalize_host(&n), Some(n.clone()));
            prop_assert!(n.is_ascii() && n == n.to_ascii_lowercase());
        }
    }
}

// The policy written by `init` is deny-all and bound to its network.
#[test]
fn default_policy_is_deny_all() {
    for net in ["testnet", "mainnet"] {
        let p = Policy::from_toml(&Policy::default_toml(net), net).unwrap();
        assert!(p.domains.is_empty());
        let other = if net == "testnet" {
            "mainnet"
        } else {
            "testnet"
        };
        assert!(matches!(
            Policy::from_toml(&Policy::default_toml(net), other),
            Err(PolicyError::Invalid(_))
        ));
    }
}

// Guards the generators: a healthy share of policies must be accepted, with domains and
// per-domain budgets, otherwise the properties above only test the rejection side.
#[test]
fn generators_reach_the_accept_path() {
    use proptest::strategy::ValueTree;
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strat = spec();
    let (mut n, mut accepted, mut with_domain, mut with_budget) = (0, 0, 0, 0);
    for _ in 0..2000 {
        let s = strat.new_tree(&mut runner).unwrap().current();
        n += 1;
        if Policy::from_toml(&render(&s), s.network).is_ok() {
            accepted += 1;
            with_domain += usize::from(!s.domains.is_empty());
            with_budget += usize::from(written(&s).iter().any(|d| d.budget.is_some()));
        }
    }
    assert!(accepted * 100 >= n * 20, "accepted {accepted}/{n}");
    assert!(with_domain * 100 >= n * 15, "with domain {with_domain}/{n}");
    assert!(with_budget * 100 >= n * 8, "with budget {with_budget}/{n}");
}
