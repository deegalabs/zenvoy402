//! CipherPay `exact` wire-format fixtures (ADR-0002, docs/spec/x402-zcash-client.md).
//!
//! Only fields documented in the spec are used. The spec documents the 402 challenge
//! option, the retry payload and the settlement response; nothing else (for example the
//! facilitator endpoints) is covered, because the repository does not document it.
//! `accept-*` fixtures must yield a payable testnet option; `reject-*` fixtures must be
//! refused (either at version check or at option selection).
#![allow(clippy::unwrap_used)]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
use zenvoy_x402::{
    parse_payment_required, parse_settlement_response, payment_signature, select_option,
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

#[test]
fn rejected_fixtures_are_refused() {
    let set = fixtures("reject-");
    assert!(set.len() >= 15, "fixture set went missing");
    for (name, v) in set {
        let outcome = parse_payment_required(&header(&v))
            .map_err(|e| e.to_string())
            .and_then(|pr| select_option(&pr, ZcashNetwork::Testnet).map_err(|e| e.to_string()));
        assert!(outcome.is_err(), "{name} must be refused, got {outcome:?}");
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
