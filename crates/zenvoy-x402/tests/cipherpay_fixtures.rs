//! CipherPay `exact` wire-format fixtures (ADR-0002, docs/spec/x402-zcash-client.md).
//!
//! Provenance: the fixtures are derived by hand from the repository's own spec
//! (docs/spec/x402-zcash-client.md, which cites CipherPay's `scheme_exact_zcash.md`, read
//! 2026-11-11). They were NOT captured from a live CipherPay merchant or facilitator and do
//! not by themselves satisfy ADR-0002's "compatibility tests against CipherPay's published
//! format"; the `payTo` is the unit-test address, not an independent vector.
//!
//! Fields used: the option fields, `extra.memoBinding`, the retry payload and the
//! settlement response, all spelled out in the spec. The challenge's top-level `error` and
//! `resource` (`url`, `mimeType`) are not spelled out in spec section 1 (it says
//! `resource: { ...as received... }`); they come from the x402 v2 transport spec the document
//! cites. Nothing about facilitator endpoints is covered: the repository does not document
//! them.
//!
//! `accept-*` fixtures must yield a payable testnet option. Every `reject-*` fixture differs
//! from `accept-spec-example` in one field and must be refused for the reason in
//! `EXPECTED_REJECTIONS`, not merely refused.
#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
use zenvoy_x402::{
    parse_payment_required, parse_settlement_response, payment_signature, select_option, X402Error,
    ZcashNetwork,
};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cipherpay")
}

fn fixtures(prefix: &str) -> Vec<(String, Value)> {
    let mut out: Vec<_> = fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix) && n.ends_with(".json"))
        .map(|n| {
            let v = serde_json::from_slice(&fs::read(dir().join(&n)).unwrap()).unwrap();
            (n, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn header(v: &Value) -> String {
    STANDARD.encode(serde_json::to_vec(v).unwrap())
}

#[test]
fn accepted_fixtures_are_payable_and_echoed_verbatim() {
    let set = fixtures("accept-");
    assert!(set.len() >= 4, "fixture set went missing");
    for (name, v) in set {
        let pr = parse_payment_required(&header(&v)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let sel =
            select_option(&pr, ZcashNetwork::Testnet).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            sel.raw, v["accepts"][0],
            "{name}: option must be kept verbatim"
        );
        assert_eq!(sel.resource.unwrap().url, "https://api.example.com/data");

        // Retry payload shape from spec section 1.
        let txid = "7f3a9b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f00";
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        let sig = payment_signature(&sel, txid).unwrap();
        let payload: Value = serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
        assert_eq!(
            payload,
            json!({ "x402Version": 2, "resource": v["resource"].clone(),
                    "accepted": v["accepts"][0].clone(), "payload": { "txid": txid } }),
            "{name}"
        );
    }
}

#[test]
fn spec_example_amount_and_memo_rules() {
    let (_, v) = &fixtures("accept-spec-example")[0];
    let sel = select_option(
        &parse_payment_required(&header(v)).unwrap(),
        ZcashNetwork::Testnet,
    )
    .unwrap();
    assert_eq!(sel.amount_zats, 100_000);
    assert_eq!(sel.max_timeout_seconds, 120);
    assert_eq!(sel.memo(), None, "base scheme: no memo");

    let (_, v) = &fixtures("accept-memo-binding")[0];
    let sel = select_option(
        &parse_payment_required(&header(v)).unwrap(),
        ZcashNetwork::Testnet,
    )
    .unwrap();
    assert_eq!(sel.memo().as_deref(), Some("x402:v1:nonce=Zx9_abc-123"));
}

/// Fixture file -> (expected `X402Error::UnsupportedVersion` payload, or a substring of the
/// `NoCompatibleOption` reason). Adding a `reject-*` file requires a row here.
const EXPECTED_REJECTIONS: &[(&str, Expect)] = &[
    (
        "reject-amount-decimal.json",
        Expect::Option("amount is not a decimal integer"),
    ),
    (
        "reject-amount-number-type.json",
        Expect::Option("not a Zcash exact option"),
    ),
    (
        "reject-amount-over-i64.json",
        Expect::Option("amount out of range"),
    ),
    (
        "reject-amount-plus-sign.json",
        Expect::Option("amount is not a decimal integer"),
    ),
    (
        "reject-amount-zero.json",
        Expect::Option("amount out of range"),
    ),
    (
        "reject-asset-not-zec.json",
        Expect::Option("asset \"USDC\""),
    ),
    (
        "reject-memo-binding-bad-charset.json",
        Expect::Option("memoBinding.nonce has invalid"),
    ),
    (
        "reject-memo-binding-empty-nonce.json",
        Expect::Option("memoBinding.nonce has invalid"),
    ),
    (
        "reject-memo-binding-nonce-too-long.json",
        Expect::Option("memoBinding.nonce has invalid"),
    ),
    (
        "reject-memo-binding-version-2.json",
        Expect::Option("unsupported memoBinding version"),
    ),
    (
        "reject-network-mainnet.json",
        Expect::Option("network \"zcash:mainnet\""),
    ),
    (
        "reject-payto-mainnet-prefix.json",
        Expect::Option("payTo is not a Unified Address"),
    ),
    (
        "reject-payto-sapling.json",
        Expect::Option("payTo is not a Unified Address"),
    ),
    (
        "reject-payto-transparent.json",
        Expect::Option("payTo is not a Unified Address"),
    ),
    ("reject-scheme-upto.json", Expect::Option("scheme \"upto\"")),
    (
        "reject-timeout-too-long.json",
        Expect::Option("maxTimeoutSeconds out of range"),
    ),
    (
        "reject-timeout-zero.json",
        Expect::Option("maxTimeoutSeconds out of range"),
    ),
    ("reject-version-1.json", Expect::Version(1)),
];

enum Expect {
    Version(u64),
    Option(&'static str),
}

#[test]
fn rejected_fixtures_are_refused_for_the_documented_reason() {
    let set = fixtures("reject-");
    let names: Vec<_> = set.iter().map(|(n, _)| n.as_str()).collect();
    let table: Vec<_> = EXPECTED_REJECTIONS.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names, table,
        "reject fixtures and the expectation table must match"
    );
    for ((name, v), (_, expect)) in set.iter().zip(EXPECTED_REJECTIONS) {
        let parsed = parse_payment_required(&header(v));
        match expect {
            Expect::Version(want) => {
                assert_eq!(
                    parsed.unwrap_err(),
                    X402Error::UnsupportedVersion(*want),
                    "{name}"
                );
            }
            Expect::Option(substr) => {
                let pr = parsed.unwrap_or_else(|e| panic!("{name}: header must parse: {e}"));
                match select_option(&pr, ZcashNetwork::Testnet) {
                    Err(X402Error::NoCompatibleOption(reason)) => {
                        assert!(reason.contains(substr), "{name}: reason {reason:?}");
                    }
                    other => panic!("{name}: expected NoCompatibleOption, got {other:?}"),
                }
            }
        }
    }
}

#[test]
fn testnet_fixture_is_refused_by_a_mainnet_client() {
    let (_, v) = &fixtures("accept-spec-example")[0];
    let pr = parse_payment_required(&header(v)).unwrap();
    assert!(select_option(&pr, ZcashNetwork::Mainnet).is_err());
}

#[test]
fn settlement_fixtures_parse() {
    let (_, ok) = &fixtures("settlement-success")[0];
    let r = parse_settlement_response(&header(ok)).unwrap();
    assert!(r.success);
    assert_eq!(r.network.as_deref(), Some("zcash:testnet"));
    assert_eq!(r.txid.as_deref().map(str::len), Some(64));

    let (_, bad) = &fixtures("settlement-failure")[0];
    let r = parse_settlement_response(&header(bad)).unwrap();
    assert!(!r.success);
    assert_eq!(r.error_reason.as_deref(), Some("payment not found"));
}
