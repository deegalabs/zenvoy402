//! The entry functions of the fuzz targets, one per hostile-input parser, each with an oracle
//! beyond "does not panic". They live here, not in `fuzz_targets/`, so two callers run the same
//! code: the libFuzzer targets (nightly, `fuzz/`) and the stable-toolchain corpus replay test
//! (`crates/zenvoyd/tests/fuzz_corpus.rs`), which runs the seed corpus and every saved crash
//! input in the normal test job. This file includes nothing but the product crates, `serde_json`,
//! `base64` and `url`, and expects `crate::wire` to be the daemon's `wire.rs` (included by path).
//! An oracle failure is a panic.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use zenvoy_guard::{normalize_host, Guard, Ledger, LedgerKey, Policy, LEDGER_FILE};
use zenvoy_x402::{
    memo_for_nonce, parse_payment_required, parse_settlement_response, select_option,
    PaymentRequired, ZcashNetwork,
};

/// `PAYMENT-REQUIRED` / `PAYMENT-RESPONSE` header text, given as the header (base64) and also
/// as the JSON behind it, so the fuzzer mutates the interesting layer. Oracle: anything
/// selected satisfies the strict client profile (docs/spec/x402-zcash-client.md).
pub fn challenge(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        challenge_header(text);
    }
    challenge_header(&STANDARD.encode(data));
}

fn challenge_header(text: &str) {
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
}

/// The memo-binding extension inside an otherwise valid option. Oracle: a selected nonce is
/// 1-64 chars of `[A-Za-z0-9_-]` and the memo is exactly `x402:v1:nonce=<nonce>`.
pub fn memo(data: &[u8]) {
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
}

/// Hostile `policy.toml` text. Oracle: an accepted policy keeps the ordering rules (price <=
/// per-call <= daily budget; every domain key normalized), and a mainnet policy never lets a
/// domain reach private addresses (ADR-0034).
pub fn policy(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = normalize_host(text);
    for net in ["testnet", "mainnet"] {
        if let Ok(p) = Policy::from_toml(text, net) {
            assert_eq!(p.network, net);
            assert!(p.max_per_call_zats >= 1 && p.max_per_call_zats <= p.daily_budget_zats);
            if net == "mainnet" {
                assert!(p.private_address_domains().is_empty());
            }
            for (host, r) in &p.domains {
                assert_eq!(normalize_host(host).as_deref(), Some(host.as_str()));
                assert!(r.max_price_zats >= 1 && r.max_price_zats <= p.max_per_call_zats);
            }
        }
    }
}

/// The guard and the directory of its ledger; the directory is removed when the thread ends
/// (a fuzz process that is killed leaves one small directory, a test thread leaves none).
struct HostGuard {
    guard: Guard,
    dir: std::path::PathBuf,
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

thread_local! {
    /// A guard with an empty allowlist, whose `host_allowed` answers `DomainNotAllowed(name)`
    /// with the name it normalized the host to, or `InvalidHost`.
    static HOST_GUARD: HostGuard = host_guard();
}

fn host_guard() -> HostGuard {
    let dir = std::env::temp_dir().join(format!("zenvoy-oracle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("oracle temp dir");
    let key = LedgerKey::derive(&[5u8; 64]).expect("key");
    let ledger = Ledger::create(&dir.join(LEDGER_FILE), key, 1_800_000_000).expect("ledger");
    let policy = Policy::from_toml(
        "network = \"testnet\"\nmax_per_call_zats = 1\ndaily_budget_zats = 100000\nmax_payments_per_minute = 1\nmax_fee_zats = 1000\n",
        "testnet",
    )
    .expect("policy");
    HostGuard {
        guard: Guard::new(policy, ledger),
        dir,
    }
}

/// The URL of an agent request. Oracle: the host the guard decides on is the host the HTTP
/// client connects to. When `parse_url` accepts a URL and the guard accepts its host as a
/// merchant name, the `url` crate (what reqwest uses) must read the same host from the same
/// string; and a parsed target carries no userinfo and no delimiter in its host.
pub fn url_host(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(t) = crate::wire::parse_url(text) else {
        return;
    };
    assert!(!t.host.is_empty());
    assert!(!t.host.contains(['@', '/', '?', '#']));
    assert!(t.https == text.starts_with("https://"));
    let name = HOST_GUARD.with(|g| match g.guard.host_allowed(&t.host) {
        Err(zenvoy_guard::Denial::DomainNotAllowed(h)) => Some(h),
        Err(zenvoy_guard::Denial::InvalidHost) => None,
        other => panic!("unexpected answer for an empty allowlist: {other:?}"),
    });
    let Some(name) = name else { return };
    assert!(name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
    let parsed = url::Url::parse(text).expect("the url crate refused a URL the guard accepted");
    let client_host = parsed.host_str().expect("no host");
    assert_eq!(
        normalize_host(client_host).as_deref(),
        Some(name.as_str()),
        "guard and client disagree on the host of {text:?}"
    );
    assert_eq!(parsed.port(), None, "a port the guard did not see");
    assert!(parsed.username().is_empty() && parsed.password().is_none());
}

/// One request line of the agent API. Oracle: the daemon's parser never panics; a refusal
/// carries the id the line gave (null only when the line is not JSON); an accepted call's URL
/// goes on through the URL parser like the daemon does.
pub fn ipc(data: &[u8]) {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    use crate::wire::{parse_request, Call};
    match parse_request(line) {
        Ok(req) => {
            let url = match &req.call {
                Call::PayAndFetch(p) => Some(&p.url),
                Call::Status => None,
            };
            if let Some(u) = url {
                let _ = crate::wire::parse_url(u);
            }
            let v: serde_json::Value = serde_json::from_str(line).expect("accepted line is JSON");
            assert_eq!(req.id, v.get("id").cloned().unwrap_or_default());
            // The echoed id is bounded (#122): null, an integer or a string of at most 256 bytes.
            assert!(match &req.id {
                serde_json::Value::Null => true,
                serde_json::Value::Number(n) => n.is_i64() || n.is_u64(),
                serde_json::Value::String(t) => t.len() <= crate::wire::MAX_ID_BYTES,
                _ => false,
            });
            // The dry_run flag is parsed strictly: an accepted pay_and_fetch carries only the
            // parameters it reads, and is a payment only when `dry_run` is absent or false.
            if let Call::PayAndFetch(p) = &req.call {
                if let Some(params) = v.get("params").and_then(|x| x.as_object()) {
                    assert!(params.keys().all(|k| matches!(
                        k.as_str(),
                        "url" | "method" | "headers" | "body_base64" | "dry_run"
                    )));
                    let flag = params.get("dry_run");
                    assert_eq!(
                        p.dry_run,
                        flag == Some(&serde_json::Value::Bool(true)),
                        "dry_run read as {} from {flag:?}",
                        p.dry_run
                    );
                    assert!(flag.is_none_or(serde_json::Value::is_boolean));
                }
            }
        }
        Err(rej) => {
            if rej.id.is_null() && rej.message == "request is not valid JSON" {
                assert!(serde_json::from_str::<serde_json::Value>(line).is_err());
            } else if rej.message == crate::wire::BAD_ID {
                // An id that may not be echoed is not: the refusal carries null.
                assert!(rej.id.is_null());
            } else {
                let v: serde_json::Value =
                    serde_json::from_str(line).expect("a refusal other than bad JSON");
                assert_eq!(rej.id, v.get("id").cloned().unwrap_or_default());
            }
        }
    }
}
