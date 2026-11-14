#![no_main]
//! Hostile `policy.toml` text. Oracle: nothing panics, and an accepted policy keeps the
//! ordering rules (price <= per-call <= daily budget; every domain key normalized).
use libfuzzer_sys::fuzz_target;
use zenvoy_guard::{normalize_host, Policy};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = normalize_host(text);
    for net in ["testnet", "mainnet"] {
        if let Ok(p) = Policy::from_toml(text, net) {
            assert_eq!(p.network, net);
            assert!(p.max_per_call_zats >= 1 && p.max_per_call_zats <= p.daily_budget_zats);
            for (host, r) in &p.domains {
                assert_eq!(normalize_host(host).as_deref(), Some(host.as_str()));
                assert!(r.max_price_zats >= 1 && r.max_price_zats <= p.max_per_call_zats);
            }
        }
    }
});
