//! Property tests for the hostile-input parsers (docs/spec/x402-zcash-client.md).
//! Public API only. Every property states a business rule from the spec, not just
//! "does not panic". Generators are weighted so that most single options are payable and
//! multi-option challenges often hold two or more payable options
//! (`generators_reach_the_accept_path` pins that).
//!
//! Replaying a failure: inputs are random on every run, but each test prints its seed
//! (visible in the failing test's output). Re-run with
//! `PROPTEST_RNG_SEED=<seed> cargo test -p zenvoy-x402 --test properties <name>`;
//! `PROPTEST_CASES=<n>` changes the case count. proptest also prints the minimal failing
//! input: paste it into a deterministic test in `boundaries.rs`. Failure persistence files
//! are deliberately off, so CI never reads or writes regression files.
#![allow(clippy::unwrap_used)]

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{RngSeed, TestRunner};
use serde_json::{json, Value};
use zenvoy_x402::{
    memo_for_nonce, parse_payment_required, parse_settlement_response, payment_signature,
    select_option, X402Error, ZcashNetwork,
};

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

fn b64(v: &Value) -> String {
    STANDARD.encode(serde_json::to_vec(v).unwrap())
}

fn net_prefix(n: ZcashNetwork) -> &'static str {
    match n {
        ZcashNetwork::Testnet => "utest1",
        ZcashNetwork::Mainnet => "u1",
    }
}

fn other(n: ZcashNetwork) -> ZcashNetwork {
    match n {
        ZcashNetwork::Testnet => ZcashNetwork::Mainnet,
        ZcashNetwork::Mainnet => ZcashNetwork::Testnet,
    }
}

fn any_network() -> impl Strategy<Value = ZcashNetwork> {
    prop_oneof![Just(ZcashNetwork::Testnet), Just(ZcashNetwork::Mainnet)]
}

/// ~93% valid value per field, a hostile one otherwise.
fn mostly(valid: BoxedStrategy<Value>, hostile: BoxedStrategy<Value>) -> BoxedStrategy<Value> {
    prop_oneof![28 => valid, 2 => hostile].boxed()
}

fn valid_binding() -> BoxedStrategy<Value> {
    prop_oneof![
        8 => "[A-Za-z0-9_-]{1,64}",
        1 => "[A-Za-z0-9_-]{64}",
        1 => "[A-Za-z0-9_-]{1}",
    ]
    .prop_map(|n| json!({"version": 1, "nonce": n}))
    .boxed()
}

fn hostile_binding() -> BoxedStrategy<Value> {
    prop_oneof![
        1 => "[A-Za-z0-9_-]{65,90}".prop_map(|n| json!({"version": 1, "nonce": n})),
        1 => ".{0,70}".prop_map(|n| json!({"version": 1, "nonce": n})),
        // Printable ASCII: mostly-valid nonces with punctuation or spaces mixed in.
        2 => "[ -~]{1,64}".prop_map(|n| json!({"version": 1, "nonce": n})),
        2 => "[A-Za-z0-9_-]{0,30}[ -,.-/:-@\\[-^`{-~][A-Za-z0-9_-]{0,30}"
            .prop_map(|n| json!({"version": 1, "nonce": n})),
        1 => "[A-Za-z0-9_-]{1,64}".prop_map(|n| json!({"version": 2, "nonce": n})),
        1 => Just(json!({"version": 1})),
        1 => Just(json!({"nonce": "abc"})),
        1 => Just(json!("nonce")),
        1 => Just(Value::Null),
    ]
    .boxed()
}

fn option_strategy(net: ZcashNetwork) -> BoxedStrategy<Value> {
    let scheme = mostly(
        Just(json!("exact")).boxed(),
        prop_oneof![
            ".{0,12}".prop_map(|s| json!(s)),
            Just(json!("EXACT")),
            Just(json!("upto")),
            any::<u64>().prop_map(|n| json!(n)),
            Just(Value::Null),
        ]
        .boxed(),
    );
    let network = mostly(
        Just(json!(net.caip2())).boxed(),
        prop_oneof![
            Just(json!(other(net).caip2())),
            Just(json!("eip155:84532")),
            Just(json!("zcash:regtest")),
        ]
        .boxed(),
    );
    let asset = mostly(
        Just(json!("ZEC")).boxed(),
        prop_oneof![
            ".{0,12}".prop_map(|s| json!(s)),
            Just(json!("zec")),
            any::<u64>().prop_map(|n| json!(n)),
            Just(Value::Null),
        ]
        .boxed(),
    );
    let amount = mostly(
        prop_oneof![
            10 => 1u64..=MAX_I63,
            10 => 1u64..=100_000,
            1 => Just(1u64),
            1 => Just(MAX_I63),
        ]
        .prop_map(|n| json!(n.to_string()))
        .boxed(),
        prop_oneof![
            any::<u64>().prop_map(|n| json!(n.to_string())),
            Just(json!("0")),
            Just(json!("")),
            Just(json!((MAX_I63 + 1).to_string())),
            any::<i64>().prop_map(|n| json!(format!("{n:+}"))),
            "[0-9]{0,24}".prop_map(|s| json!(s)),
            "[0-9 .eE+-]{0,12}".prop_map(|s| json!(s)),
            any::<u64>().prop_map(|n| json!(n)),
        ]
        .boxed(),
    );
    let good = format!("{}qsfx2y8kf5jsw250jfxfk", net_prefix(net));
    let pay_to = mostly(
        "[a-zA-Z0-9]{0,40}"
            .prop_map(move |s| json!(format!("{}{s}", net_prefix(net))))
            .boxed(),
        prop_oneof![
            Just(json!(format!("{good} "))),
            Just(json!(format!("{good}\n"))),
            Just(json!(format!("{good}é"))),
            Just(json!(format!("{good}-x"))),
            Just(json!(format!(
                "{}abc",
                net_prefix(net).trim_end_matches('1')
            ))),
            Just(json!(format!("{}abc", net_prefix(other(net))))),
            Just(json!("t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs")),
            Just(json!("zs1abcdef")),
            Just(json!("")),
            ".{0,20}".prop_map(|s| json!(s)),
        ]
        .boxed(),
    );
    let timeout = mostly(
        prop_oneof![8 => 1u64..=3600, 1 => Just(1u64), 1 => Just(3600u64)]
            .prop_map(|n| json!(n))
            .boxed(),
        prop_oneof![
            any::<u64>().prop_map(|n| json!(n)),
            Just(json!(0)),
            Just(json!(3601)),
            Just(json!(-5)),
            Just(json!("120")),
        ]
        .boxed(),
    );
    let extra = mostly(
        prop_oneof![
            10 => Just(json!({})),
            17 => valid_binding().prop_map(|b| json!({"memoBinding": b})),
        ]
        .boxed(),
        prop_oneof![
            3 => hostile_binding().prop_map(|b| json!({"memoBinding": b})),
            1 => Just(Value::Null),
        ]
        .boxed(),
    );
    (scheme, network, asset, amount, pay_to, timeout, extra)
        .prop_map(|(scheme, network, asset, amount, pay_to, t, extra)| {
            json!({ "scheme": scheme, "network": network, "asset": asset, "amount": amount,
                    "payTo": pay_to, "maxTimeoutSeconds": t, "extra": extra })
        })
        .boxed()
}

fn challenge(accepts: Vec<Value>) -> String {
    b64(&challenge_json(accepts))
}

fn challenge_json(accepts: Vec<Value>) -> Value {
    json!({ "x402Version": 2, "resource": {"url": "https://api.example.com/x"},
            "accepts": accepts })
}

type Verdict = (u64, String, u64, Option<String>);

/// Independent statement of the strict profile (spec sections 2 and 3), written over the
/// raw JSON rather than the library's typed struct.
fn profile(opt: &Value, net: ZcashNetwork) -> Option<Verdict> {
    fn nonce_ok(n: &str) -> bool {
        !n.is_empty()
            && n.len() <= 64
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }
    let o = opt.as_object()?;
    (o.get("scheme")?.as_str()? == "exact").then_some(())?;
    (o.get("network")?.as_str()? == net.caip2()).then_some(())?;
    (o.get("asset")?.as_str()? == "ZEC").then_some(())?;
    let a = o.get("amount")?.as_str()?;
    (!a.is_empty() && a.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
    let a: u64 = a.parse().ok()?;
    (1..=MAX_I63).contains(&a).then_some(())?;
    let p = o.get("payTo")?.as_str()?;
    (p.starts_with(net_prefix(net)) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then_some(())?;
    let t = o.get("maxTimeoutSeconds")?.as_u64()?;
    (1..=3600).contains(&t).then_some(())?;
    let nonce = match o.get("extra") {
        Some(Value::Object(x)) => match x.get("memoBinding") {
            None => None,
            Some(b) => {
                (b.get("version")?.as_u64()? == 1).then_some(())?;
                let n = b.get("nonce")?.as_str()?;
                nonce_ok(n).then_some(())?;
                Some(n.to_string())
            }
        },
        // `extra` must be an object when present; null or other types are refused.
        None => None,
        Some(_) => return None,
    };
    Some((a, p.to_string(), t, nonce))
}

/// Applies byte-level damage: flip, delete, insert, truncate.
fn damage(mut bytes: Vec<u8>, ops: &[(u8, usize, u8)]) -> Vec<u8> {
    for &(kind, at, byte) in ops {
        if bytes.is_empty() {
            break;
        }
        let i = at % bytes.len();
        match kind % 4 {
            0 => bytes[i] ^= byte | 1,
            1 => {
                bytes.remove(i);
            }
            2 => bytes.insert(i, byte),
            _ => bytes.truncate(i),
        }
    }
    bytes
}

fn damage_ops() -> impl Strategy<Value = Vec<(u8, usize, u8)>> {
    proptest::collection::vec((any::<u8>(), any::<usize>(), any::<u8>()), 0..4)
}

fn payable(net: ZcashNetwork) -> BoxedStrategy<(ZcashNetwork, Vec<Value>)> {
    (
        Just(net),
        proptest::collection::vec(option_strategy(net), 1..6),
    )
        .boxed()
}

#[test]
fn generators_reach_the_accept_path() {
    let mut runner = TestRunner::deterministic();
    let mut singles = 0usize;
    let mut payable_singles = 0usize;
    let mut multis = 0usize;
    let mut two_valid = 0usize;
    let strat = any_network()
        .prop_flat_map(|n| (Just(n), proptest::collection::vec(option_strategy(n), 3..6)));
    for _ in 0..2000 {
        let (net, opts) = strat.new_tree(&mut runner).unwrap().current();
        let valid = opts.iter().filter(|o| profile(o, net).is_some()).count();
        singles += opts.len();
        payable_singles += valid;
        multis += 1;
        if valid >= 2 {
            two_valid += 1;
        }
    }
    assert!(
        payable_singles * 2 >= singles,
        "only {payable_singles}/{singles} options payable"
    );
    assert!(
        two_valid * 100 >= multis * 40,
        "only {two_valid}/{multis} challenges hold two payable options"
    );
}

proptest! {
    #![proptest_config(cfg())]

    // Arbitrary header text never panics.
    #[test]
    fn arbitrary_header_text_never_panics(s in ".{0,300}") {
        let _ = parse_payment_required(&s);
        let _ = parse_settlement_response(&s);
    }

    #[test]
    fn arbitrary_bytes_as_base64_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let h = STANDARD.encode(&bytes);
        if let Ok(pr) = parse_payment_required(&h) {
            prop_assert_eq!(pr.x402_version, 2);
        }
        let _ = parse_settlement_response(&h);
    }

    // Reaches the Ok path: a valid challenge, damaged at byte level, re-encoded in one of
    // the accepted encodings. Never panics; an Ok result is version 2 and every option
    // verdict still equals the independent profile (first payable option wins).
    #[test]
    fn damaged_valid_challenges_stay_consistent(
        (net, opts) in any_network().prop_flat_map(payable),
        ops in damage_ops(),
        url_safe in any::<bool>(),
    ) {
        let json_bytes = serde_json::to_vec(&challenge_json(opts)).unwrap();
        let damaged = damage(json_bytes.clone(), &ops);
        let header = if url_safe { URL_SAFE_NO_PAD.encode(&damaged) } else { STANDARD.encode(&damaged) };
        let parsed = parse_payment_required(&header);
        if damaged == json_bytes {
            prop_assert!(parsed.is_ok());
        }
        if let Ok(pr) = parsed {
            prop_assert_eq!(pr.x402_version, 2);
            for n in [net, other(net)] {
                let want = pr.accepts.iter().position(|o| profile(o, n).is_some());
                match (select_option(&pr, n), want) {
                    (Ok(sel), Some(i)) => prop_assert_eq!(&sel.raw, &pr.accepts[i]),
                    (Err(X402Error::NoCompatibleOption(_)), None) => {}
                    (r, w) => prop_assert!(false, "mismatch {:?} / {:?}", r, w),
                }
            }
        }
    }

    // Undamaged challenges parse in both accepted encodings, with surrounding whitespace.
    #[test]
    fn valid_challenges_parse_in_every_accepted_encoding(
        (_net, opts) in any_network().prop_flat_map(payable),
        pad in "[ \t\r\n]{0,4}",
    ) {
        let bytes = serde_json::to_vec(&challenge_json(opts.clone())).unwrap();
        for h in [STANDARD.encode(&bytes), URL_SAFE_NO_PAD.encode(&bytes)] {
            let pr = parse_payment_required(&format!("{pad}{h}{pad}")).unwrap();
            prop_assert_eq!(pr.accepts, opts.clone());
        }
    }

    // Settlement responses: valid ones round-trip, damaged ones never panic.
    #[test]
    fn settlement_response_round_trips_and_survives_damage(
        success in any::<bool>(),
        txid in proptest::option::of("[0-9a-f]{64}"),
        network in proptest::option::of("zcash:(testnet|mainnet)"),
        reason in proptest::option::of(".{0,30}"),
        ops in damage_ops(),
    ) {
        let mut v = json!({"success": success});
        if let Some(t) = &txid { v["txid"] = json!(t); }
        if let Some(n) = &network { v["network"] = json!(n); }
        if let Some(r) = &reason { v["errorReason"] = json!(r); }
        let r = parse_settlement_response(&b64(&v)).unwrap();
        prop_assert_eq!(r.success, success);
        prop_assert_eq!(r.txid, txid);
        prop_assert_eq!(r.network, network);
        prop_assert_eq!(r.error_reason, reason);
        let damaged = damage(serde_json::to_vec(&v).unwrap(), &ops);
        let _ = parse_settlement_response(&STANDARD.encode(damaged));
    }

    // Any version other than 2 is refused with UnsupportedVersion carrying that version.
    #[test]
    fn only_version_two_is_accepted(v in any::<u64>()) {
        let h = b64(&json!({"x402Version": v, "accepts": []}));
        match parse_payment_required(&h) {
            Ok(pr) => { prop_assert_eq!(v, 2); prop_assert_eq!(pr.x402_version, 2); }
            Err(e) => { prop_assert_ne!(v, 2); prop_assert_eq!(e, X402Error::UnsupportedVersion(v)); }
        }
    }

    // Decoded headers above 16 KiB are refused, whatever they contain.
    #[test]
    fn oversized_decoded_header_is_refused(extra in 1usize..2000) {
        let pad = "a".repeat(16 * 1024 + extra);
        let h = b64(&json!({"x402Version": 2, "error": pad, "accepts": []}));
        prop_assert!(parse_payment_required(&h).is_err());
    }

    // Soundness and completeness against the independent profile, single option.
    #[test]
    fn selected_option_satisfies_strict_profile(
        (net, opt) in any_network().prop_flat_map(|n| (Just(n), option_strategy(n))),
    ) {
        let pr = parse_payment_required(&challenge(vec![opt.clone()])).unwrap();
        match (select_option(&pr, net), profile(&opt, net)) {
            (Ok(sel), Some((a, p, t, n))) => {
                prop_assert_eq!(sel.amount_zats, a);
                prop_assert_eq!(&sel.pay_to, &p);
                prop_assert_eq!(sel.max_timeout_seconds, t);
                prop_assert_eq!(&sel.memo_nonce, &n);
                prop_assert_eq!(sel.memo(), n.map(|n| format!("x402:v1:nonce={n}")));
                prop_assert_eq!(&sel.raw, &opt);
            }
            (Err(X402Error::NoCompatibleOption(_)), None) => {}
            (r, o) => prop_assert!(false, "verdict mismatch: lib={:?} oracle={:?}", r, o),
        }
    }

    // A server cannot make a testnet client pay on mainnet (or the reverse).
    #[test]
    fn option_for_the_other_network_is_never_selected(
        (net, opt) in any_network().prop_flat_map(|n| (Just(n), option_strategy(n))),
    ) {
        let pr = parse_payment_required(&challenge(vec![opt])).unwrap();
        if let Ok(sel) = select_option(&pr, net) {
            prop_assert_eq!(sel.raw["network"].as_str(), Some(net.caip2()));
            prop_assert!(select_option(&pr, other(net)).is_err());
        }
    }

    // The first payable option wins; the expected index comes from the independent
    // profile, not from select_option.
    #[test]
    fn selection_is_first_payable_option(
        (net, opts) in any_network().prop_flat_map(payable),
    ) {
        let pr = parse_payment_required(&challenge(opts.clone())).unwrap();
        let want = opts.iter().position(|o| profile(o, net).is_some());
        match (select_option(&pr, net), want) {
            (Ok(sel), Some(i)) => prop_assert_eq!(sel.raw, opts[i].clone()),
            (Err(_), None) => {}
            (a, b) => prop_assert!(false, "mismatch {:?} / {:?}", a, b),
        }
    }

    // Memo-binding: the memo is exactly the documented text, fits a Zcash memo (512 bytes),
    // carries only the nonce, and the nonce is recoverable (round trip).
    #[test]
    fn memo_round_trips_and_fits(nonce in "[A-Za-z0-9_-]{1,64}") {
        let memo = memo_for_nonce(&nonce);
        prop_assert_eq!(memo.strip_prefix("x402:v1:nonce="), Some(nonce.as_str()));
        prop_assert!(memo.len() <= 512);
        prop_assert!(memo.is_ascii());
    }

    // Round trip: the PAYMENT-SIGNATURE echoes the accepted option verbatim and the
    // resource, with a lowercase txid.
    #[test]
    fn payment_signature_round_trips(
        nonce in proptest::option::of("[A-Za-z0-9_-]{1,64}"),
        amount in 1u64..=MAX_I63,
        txid in "[0-9a-fA-F]{64}",
    ) {
        let extra = match &nonce {
            Some(n) => json!({"memoBinding": {"version": 1, "nonce": n}}),
            None => json!({}),
        };
        let opt = json!({ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
            "amount": amount.to_string(), "payTo": "utest1abc", "maxTimeoutSeconds": 120,
            "extra": extra });
        let pr = parse_payment_required(&challenge(vec![opt.clone()])).unwrap();
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        let header = payment_signature(&sel, &txid).unwrap();
        let back: Value = serde_json::from_slice(&STANDARD.decode(header).unwrap()).unwrap();
        prop_assert_eq!(&back["x402Version"], &json!(2));
        prop_assert_eq!(&back["accepted"], &opt);
        prop_assert_eq!(&back["resource"]["url"], &json!("https://api.example.com/x"));
        let want = txid.to_ascii_lowercase();
        prop_assert_eq!(back["payload"]["txid"].as_str(), Some(want.as_str()));
    }

    #[test]
    fn payment_signature_rejects_non_txids(txid in ".{0,80}") {
        let opt = json!({ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
            "amount": "1", "payTo": "utest1abc", "maxTimeoutSeconds": 1, "extra": {} });
        let pr = parse_payment_required(&challenge(vec![opt])).unwrap();
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        let is_txid = txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit());
        prop_assert_eq!(payment_signature(&sel, &txid).is_ok(), is_txid);
    }
}
