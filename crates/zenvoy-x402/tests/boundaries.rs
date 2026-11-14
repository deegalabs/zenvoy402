//! Deterministic boundary tests for the strict client profile
//! (docs/spec/x402-zcash-client.md sections 2 and 3). Each pins a limit exactly so that an
//! off-by-one in either direction fails here, independent of random generation.
#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use zenvoy_x402::{parse_payment_required, select_option, X402Error, ZcashNetwork};

fn opt(over: Value) -> Value {
    let mut o = json!({ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
        "amount": "100000", "payTo": "utest1abc", "maxTimeoutSeconds": 120, "extra": {} });
    for (k, v) in over.as_object().unwrap() {
        o[k] = v.clone();
    }
    o
}

fn header(accepts: Vec<Value>) -> String {
    STANDARD.encode(serde_json::to_vec(&json!({ "x402Version": 2, "accepts": accepts })).unwrap())
}

fn usable(o: Value, net: ZcashNetwork) -> bool {
    let pr = parse_payment_required(&header(vec![o])).unwrap();
    select_option(&pr, net).is_ok()
}

/// A valid challenge whose decoded JSON is exactly `len` bytes.
fn challenge_of_len(len: usize) -> Vec<u8> {
    let base = br#"{"x402Version":2,"error":"","accepts":[]}"#.len();
    let json = format!(
        r#"{{"x402Version":2,"error":"{}","accepts":[]}}"#,
        "a".repeat(len - base)
    );
    assert_eq!(json.len(), len);
    json.into_bytes()
}

#[test]
fn decoded_header_of_exactly_16384_bytes_is_accepted_and_16385_refused() {
    let ok = parse_payment_required(&STANDARD.encode(challenge_of_len(16384)));
    assert!(ok.is_ok(), "{ok:?}");
    assert_eq!(
        parse_payment_required(&STANDARD.encode(challenge_of_len(16385))),
        Err(X402Error::Malformed("decoded header too large".into()))
    );
}

#[test]
fn encoded_header_limit_does_not_cut_valid_headers_and_is_pinned() {
    // A valid 16 KiB header is 21,848 base64 characters: the encoded pre-check must allow it.
    assert!(STANDARD.encode(challenge_of_len(16384)).len() > 16 * 1024);
    // The pre-decode limit is 32,768 characters after trimming.
    let at_limit = "A".repeat(32768);
    assert_eq!(
        parse_payment_required(&at_limit),
        Err(X402Error::Malformed("decoded header too large".into()))
    );
    let over = "A".repeat(32769);
    assert_eq!(
        parse_payment_required(&over),
        Err(X402Error::Malformed("header too large".into()))
    );
    // Whitespace around the header is trimmed before the limit applies.
    let padded = format!("\n{}\n", STANDARD.encode(challenge_of_len(100)));
    assert!(parse_payment_required(&padded).is_ok());
}

#[test]
fn pay_to_needs_the_exact_network_prefix() {
    let t = ZcashNetwork::Testnet;
    let m = ZcashNetwork::Mainnet;
    assert!(usable(opt(json!({"payTo": "utest1abc"})), t));
    assert!(usable(opt(json!({"payTo": "utest1"})), t));
    for bad in [
        "utestabc",
        "utest",
        "utes1abc",
        "ubc",
        "u1abc",
        "UTEST1abc",
        "xutest1abc",
        "",
    ] {
        assert!(!usable(opt(json!({ "payTo": bad })), t), "{bad:?}");
    }
    let mainnet = |p: &str| opt(json!({"network": "zcash:mainnet", "payTo": p}));
    assert!(usable(mainnet("u1abc"), m));
    for bad in ["utest1abc", "ubc", "uabc", "u"] {
        assert!(!usable(mainnet(bad), m), "{bad:?}");
    }
}

#[test]
fn nonce_of_64_chars_is_accepted_and_65_refused() {
    let with = |n: &str| opt(json!({"extra": {"memoBinding": {"version": 1, "nonce": n}}}));
    let t = ZcashNetwork::Testnet;
    assert!(usable(with(&"a".repeat(64)), t));
    assert!(usable(with("a"), t));
    assert!(!usable(with(&"a".repeat(65)), t));
    assert!(!usable(with(""), t));
    for bad in ["a.b", "a b", "a+b", "a/b", "a=b", "é", "a\n"] {
        assert!(!usable(with(bad), t), "{bad:?}");
    }
    for good in ["a-b", "a_b", "A9"] {
        assert!(usable(with(good), t), "{good:?}");
    }
}

#[test]
fn amount_and_timeout_bounds_are_exact() {
    let t = ZcashNetwork::Testnet;
    assert!(usable(opt(json!({"amount": "1"})), t));
    assert!(usable(opt(json!({"amount": "9223372036854775807"})), t));
    assert!(!usable(opt(json!({"amount": "0"})), t));
    assert!(!usable(opt(json!({"amount": "9223372036854775808"})), t));
    assert!(usable(opt(json!({"maxTimeoutSeconds": 1})), t));
    assert!(usable(opt(json!({"maxTimeoutSeconds": 3600})), t));
    assert!(!usable(opt(json!({"maxTimeoutSeconds": 0})), t));
    assert!(!usable(opt(json!({"maxTimeoutSeconds": 3601})), t));
}

#[test]
fn the_first_payable_option_wins_not_the_last() {
    let a = opt(json!({"amount": "111"}));
    let b = opt(json!({"amount": "222"}));
    let bad = opt(json!({"amount": "0"}));
    let pr = parse_payment_required(&header(vec![bad.clone(), a.clone(), b.clone()])).unwrap();
    assert_eq!(
        select_option(&pr, ZcashNetwork::Testnet)
            .unwrap()
            .amount_zats,
        111
    );
    let pr = parse_payment_required(&header(vec![b, a, bad])).unwrap();
    assert_eq!(
        select_option(&pr, ZcashNetwork::Testnet)
            .unwrap()
            .amount_zats,
        222
    );
}
