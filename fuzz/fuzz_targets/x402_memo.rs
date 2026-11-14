#![no_main]
//! The memo-binding extension inside an otherwise valid option. Oracle: a selected nonce is
//! 1-64 chars of [A-Za-z0-9_-] and the memo is exactly `x402:v1:nonce=<nonce>`.
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use zenvoy_x402::{memo_for_nonce, select_option, PaymentRequired, ZcashNetwork};

fuzz_target!(|data: &[u8]| {
    let Ok(binding) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let opt = json!({ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
        "amount": "1", "payTo": "utest1abc", "maxTimeoutSeconds": 1,
        "extra": { "memoBinding": binding } });
    let pr = PaymentRequired {
        x402_version: 2,
        error: None,
        resource: None,
        accepts: vec![opt],
    };
    if let Ok(sel) = select_option(&pr, ZcashNetwork::Testnet) {
        if let Some(n) = &sel.memo_nonce {
            assert!(!n.is_empty() && n.len() <= 64);
            assert!(n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
            assert_eq!(sel.memo(), Some(memo_for_nonce(n)));
        }
    }
});
