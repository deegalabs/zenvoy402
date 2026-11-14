#![no_main]
//! Hostile `PAYMENT-REQUIRED` / `PAYMENT-RESPONSE` header text. Oracle: nothing panics, and
//! anything selected satisfies the strict profile (docs/spec/x402-zcash-client.md).
use libfuzzer_sys::fuzz_target;
use zenvoy_x402::{parse_payment_required, parse_settlement_response, select_option, ZcashNetwork};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_settlement_response(text);
    let Ok(pr) = parse_payment_required(text) else {
        return;
    };
    assert_eq!(pr.x402_version, 2);
    for net in [ZcashNetwork::Testnet, ZcashNetwork::Mainnet] {
        if let Ok(sel) = select_option(&pr, net) {
            assert!(sel.amount_zats >= 1 && sel.amount_zats <= i64::MAX as u64);
            assert!((1..=3600).contains(&sel.max_timeout_seconds));
            assert_eq!(sel.raw["network"].as_str(), Some(net.caip2()));
            assert!(sel.pay_to.bytes().all(|b| b.is_ascii_alphanumeric()));
        }
    }
});
