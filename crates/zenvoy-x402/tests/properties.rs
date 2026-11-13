//! Property tests for the hostile-input parsers (docs/spec/x402-zcash-client.md).
//! Public API only. Every property states a business rule from the spec, not just
//! "does not panic".
#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD, Engine};
use proptest::prelude::*;
use serde_json::{json, Value};
use zenvoy_x402::{
    memo_for_nonce, parse_payment_required, parse_settlement_response, payment_signature,
    select_option, X402Error, ZcashNetwork,
};

const MAX_I63: u64 = i64::MAX as u64;

fn b64(v: &Value) -> String {
    STANDARD.encode(serde_json::to_vec(v).unwrap())
}

fn net_prefix(n: ZcashNetwork) -> &'static str {
    match n {
        ZcashNetwork::Testnet => "utest1",
        ZcashNetwork::Mainnet => "u1",
    }
}

fn any_network() -> impl Strategy<Value = ZcashNetwork> {
    prop_oneof![Just(ZcashNetwork::Testnet), Just(ZcashNetwork::Mainnet)]
}

/// Mostly-plausible strings with hostile variants mixed in.
fn str_field(good: &'static str) -> impl Strategy<Value = Value> {
    prop_oneof![
        8 => Just(json!(good)),
        1 => ".{0,12}".prop_map(|s| json!(s)),
        1 => Just(json!(good.to_uppercase())),
        1 => any::<u64>().prop_map(|n| json!(n)),
        1 => Just(Value::Null),
    ]
}

fn amount_field() -> impl Strategy<Value = Value> {
    prop_oneof![
        6 => (1u64..=MAX_I63).prop_map(|n| json!(n.to_string())),
        1 => any::<u64>().prop_map(|n| json!(n.to_string())),
        1 => Just(json!("0")),
        1 => Just(json!("")),
        1 => any::<i64>().prop_map(|n| json!(format!("{n:+}"))),
        1 => "[0-9]{0,24}".prop_map(|s| json!(s)),
        1 => "[0-9 .eE+-]{0,12}".prop_map(|s| json!(s)),
        1 => any::<u64>().prop_map(|n| json!(n)),
    ]
}

fn pay_to_field(net: ZcashNetwork) -> impl Strategy<Value = Value> {
    let good = format!("{}{}", net_prefix(net), "qsfx2y8kf5jsw250jfxfk");
    prop_oneof![
        6 => "[a-z0-9]{0,40}".prop_map(move |s| json!(format!("{}{s}", net_prefix(net)))),
        1 => Just(json!(good.clone())),
        1 => Just(json!(format!("{good} "))),
        1 => Just(json!(format!("{good}\n"))),
        1 => Just(json!(format!("{good}é"))),
        1 => Just(json!(format!("{good}-x"))),
        1 => Just(json!("t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs")),
        1 => Just(json!("zs1abcdef")),
        1 => Just(json!("u1abcdef")),
        1 => Just(json!("utest1abcdef")),
        1 => ".{0,20}".prop_map(|s| json!(s)),
    ]
}

fn timeout_field() -> impl Strategy<Value = Value> {
    prop_oneof![
        6 => (1u64..=3600).prop_map(|n| json!(n)),
        1 => any::<u64>().prop_map(|n| json!(n)),
        1 => Just(json!(0)),
        1 => Just(json!(3601)),
        1 => Just(json!(-5)),
        1 => Just(json!("120")),
    ]
}

fn memo_binding() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => "[A-Za-z0-9_-]{1,64}".prop_map(|n| json!({"version": 1, "nonce": n})),
        1 => "[A-Za-z0-9_-]{65,90}".prop_map(|n| json!({"version": 1, "nonce": n})),
        1 => ".{0,70}".prop_map(|n| json!({"version": 1, "nonce": n})),
        // Printable ASCII: mostly-valid nonces with punctuation or spaces mixed in.
        2 => "[ -~]{1,64}".prop_map(|n| json!({"version": 1, "nonce": n})),
        2 => "[A-Za-z0-9_-]{0,30}[ -,.-/:-@\\[-^`{-~][A-Za-z0-9_-]{0,30}".prop_map(|n| json!({"version": 1, "nonce": n})),
        1 => "[A-Za-z0-9_-]{1,64}".prop_map(|n| json!({"version": 2, "nonce": n})),
        1 => Just(json!({"version": 1})),
        1 => Just(json!({"nonce": "abc"})),
        1 => Just(json!("nonce")),
        1 => Just(Value::Null),
    ]
}

fn extra_field() -> impl Strategy<Value = Value> {
    prop_oneof![
        2 => Just(json!({})),
        5 => memo_binding().prop_map(|b| json!({"memoBinding": b})),
        1 => Just(Value::Null),
    ]
}

fn option_strategy(net: ZcashNetwork) -> impl Strategy<Value = Value> {
    (
        str_field("exact"),
        prop_oneof![
            6 => Just(json!(net.caip2())),
            1 => Just(json!("zcash:testnet")),
            1 => Just(json!("zcash:mainnet")),
            1 => Just(json!("eip155:84532")),
            1 => Just(json!("zcash:regtest")),
        ],
        str_field("ZEC"),
        amount_field(),
        pay_to_field(net),
        timeout_field(),
        extra_field(),
    )
        .prop_map(|(scheme, network, asset, amount, pay_to, t, extra)| {
            json!({ "scheme": scheme, "network": network, "asset": asset, "amount": amount,
                    "payTo": pay_to, "maxTimeoutSeconds": t, "extra": extra })
        })
}

fn challenge(accepts: Vec<Value>) -> String {
    b64(
        &json!({ "x402Version": 2, "resource": {"url": "https://api.example.com/x"},
                 "accepts": accepts }),
    )
}

/// Independent oracle for the strict profile in spec section 2 and 3.
fn nonce_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    // Arbitrary header text never panics, and nothing but a version-2 object is Ok.
    #[test]
    fn arbitrary_header_text_never_panics(s in ".{0,300}") {
        let _ = parse_payment_required(&s);
        let _ = parse_settlement_response(&s);
    }

    #[test]
    fn arbitrary_bytes_as_base64_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let h = STANDARD.encode(&bytes);
        let r = parse_payment_required(&h);
        if let Ok(pr) = r {
            prop_assert_eq!(pr.x402_version, 2);
        }
        let _ = parse_settlement_response(&h);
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

    // Soundness: whatever select_option accepts satisfies every strict-profile rule,
    // and the verdict equals an independent oracle (so valid options are not lost either).
    #[test]
    fn selected_option_satisfies_strict_profile(
        net in any_network(),
        opt in any_network().prop_flat_map(option_strategy),
    ) {
        let h = challenge(vec![opt.clone()]);
        let pr = parse_payment_required(&h).unwrap();
        let res = select_option(&pr, net);

        let oracle = (|| -> Option<(u64, String, u64, Option<String>)> {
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
                None => None,
                // `extra` must be an object when present; null or other types are refused.
                Some(_) => return None,
            };
            Some((a, p.to_string(), t, nonce))
        })();

        match (res, oracle) {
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
        net in any_network(),
        opt in any_network().prop_flat_map(option_strategy),
    ) {
        let other = match net { ZcashNetwork::Testnet => ZcashNetwork::Mainnet, ZcashNetwork::Mainnet => ZcashNetwork::Testnet };
        let pr = parse_payment_required(&challenge(vec![opt])).unwrap();
        if let Ok(sel) = select_option(&pr, net) {
            prop_assert_eq!(sel.raw["network"].as_str(), Some(net.caip2()));
            prop_assert!(select_option(&pr, other).is_err());
        }
    }

    // Selection returns the first usable option and never an unusable one, whatever
    // other options surround it.
    #[test]
    fn selection_is_first_valid_option(
        opts in proptest::collection::vec(option_strategy(ZcashNetwork::Testnet), 0..5),
    ) {
        let pr = parse_payment_required(&challenge(opts.clone())).unwrap();
        let all = select_option(&pr, ZcashNetwork::Testnet);
        let first_ok = opts.iter().position(|o| {
            let one = parse_payment_required(&challenge(vec![o.clone()])).unwrap();
            select_option(&one, ZcashNetwork::Testnet).is_ok()
        });
        match (all, first_ok) {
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
    // resource, with a lowercase txid; non-64-hex txids are refused.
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
