//! Replays the fuzz seed corpus (`fuzz/seeds/<target>/*`) and every saved crash input
//! (`fuzz/regressions/<target>/*`) through the same entry functions the libFuzzer targets run
//! (`fuzz/oracles.rs`), on the pinned stable toolchain, so a regression in a hostile-input
//! parser shows in the normal test job without a nightly build (#41, ADR-0025).
//!
//! The oracles and the daemon's request parser are included by path: `zenvoyd` is a binary
//! crate and `fuzz/` is deliberately outside the workspace.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../fuzz/oracles.rs"]
mod oracles;
#[path = "../src/wire.rs"]
mod wire;

use std::{fs, path::PathBuf};

fn inputs(kind: &str, target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz")
        .join(kind)
        .join(target);
    let Ok(read) = fs::read_dir(&dir) else {
        return vec![];
    };
    let mut out: Vec<_> = read
        .map(|e| {
            let p = e.unwrap().path();
            (p.display().to_string(), fs::read(&p).unwrap())
        })
        .collect();
    out.sort();
    out
}

fn replay(target: &str, min_seeds: usize, entry: fn(&[u8])) {
    let seeds = inputs("seeds", target);
    assert!(
        seeds.len() >= min_seeds,
        "{target}: seed corpus went missing ({} files)",
        seeds.len()
    );
    for (name, data) in seeds.into_iter().chain(inputs("regressions", target)) {
        let result = std::panic::catch_unwind(|| entry(&data));
        assert!(result.is_ok(), "{target}: oracle failed on {name}");
    }
}

#[test]
fn x402_challenge_corpus() {
    replay("x402_challenge", 8, oracles::challenge);
}

#[test]
fn x402_memo_corpus() {
    replay("x402_memo", 5, oracles::memo);
}

#[test]
fn policy_corpus() {
    replay("policy", 4, oracles::policy);
}

#[test]
fn url_host_corpus() {
    replay("url_host", 15, oracles::url_host);
}

#[test]
fn ipc_line_corpus() {
    replay("ipc_line", 12, oracles::ipc);
}

/// The `url_host` oracle reaches the Tor request planning: the Tor fetcher plans the seed URLs
/// the guard accepts, and reads the guard's host from them (#91). Without this the comparison
/// in the oracle could sit behind an early return and the replay would still pass.
#[test]
fn the_tor_planning_reads_the_guards_host_on_the_seeds() {
    let mut compared = 0;
    for (name, data) in inputs("seeds", "url_host") {
        let Ok(text) = std::str::from_utf8(&data) else {
            continue;
        };
        let Ok(t) = wire::parse_url(text) else {
            continue;
        };
        let Some(guard_host) = zenvoy_guard::normalize_host(&t.host) else {
            continue;
        };
        if !t.https || t.host.contains(':') {
            continue;
        }
        let (uri, tor_host) = wire::tor_target(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            zenvoy_guard::normalize_host(&tor_host).as_deref(),
            Some(guard_host.as_str()),
            "{name}"
        );
        assert_eq!(uri.port_u16(), None, "{name}");
        compared += 1;
    }
    assert!(
        compared >= 3,
        "only {compared} seeds reached the Tor planning"
    );
}

/// The oracle's ledger directory has a name nobody can guess: a file planted at the name the
/// first version used (`zenvoy-oracle-<pid>` in the temp dir) neither stops the oracle nor is
/// removed by it.
#[test]
fn the_oracle_temp_dir_name_is_not_predictable() {
    let planted = std::env::temp_dir().join(format!("zenvoy-oracle-{}", std::process::id()));
    fs::write(&planted, b"planted").unwrap();
    let run = std::thread::spawn(|| oracles::url_host(b"https://api.example.com/x")).join();
    let survived = fs::read(&planted).ok();
    let _ = fs::remove_file(&planted);
    assert!(run.is_ok(), "the oracle failed next to a planted file");
    assert_eq!(survived.as_deref(), Some(&b"planted"[..]));
}

/// `name version` of every package in a `Cargo.lock` (v3/v4 layout: `name` then `version`).
fn locked_packages(lockfile: &str) -> Vec<(String, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(lockfile);
    let text = fs::read_to_string(&path).unwrap();
    let field = |line: &str, key: &str| {
        line.strip_prefix(key)
            .and_then(|r| r.strip_prefix(" = \""))
            .and_then(|r| r.strip_suffix('"'))
            .map(str::to_string)
    };
    let mut out = vec![];
    let mut name = None;
    for line in text.lines() {
        if let Some(n) = field(line, "name") {
            name = Some(n);
        } else if let (Some(v), Some(n)) = (field(line, "version"), name.take()) {
            out.push((n, v));
        }
    }
    assert!(out.len() > 10, "{lockfile}: no packages read");
    out
}

/// The fuzz tree has its own lockfile (cargo-fuzz builds it outside the workspace). A crate both
/// trees use must be locked at a version the product also locks, so the fuzzers run the parser
/// code the daemon ships (the `url`/idna chain behind I-139, `serde_json`, `base64`).
#[test]
fn the_fuzz_lockfile_matches_the_product_for_shared_crates() {
    let product = locked_packages("Cargo.lock");
    let fuzz = locked_packages("fuzz/Cargo.lock");
    let differing: Vec<String> = fuzz
        .iter()
        .filter(|(n, _)| product.iter().any(|(pn, _)| pn == n))
        .filter(|p| !product.contains(p))
        .map(|(n, v)| {
            let locked: Vec<&str> = product
                .iter()
                .filter(|(pn, _)| pn == n)
                .map(|(_, pv)| pv.as_str())
                .collect();
            format!("{n} {v} (product: {})", locked.join(", "))
        })
        .collect();
    assert!(
        differing.is_empty(),
        "fuzz/Cargo.lock locks shared crates at versions the product does not: {differing:?}; \
         align them with `cargo update --manifest-path fuzz/Cargo.toml -p <name> --precise <version>`"
    );
}

/// The seeds really reach the interesting paths: a corpus that only hits early returns would
/// pass the replay and prove nothing.
#[test]
fn seeds_reach_the_accept_and_refuse_paths() {
    let ok = |l: &str| wire::parse_request(l).is_ok();
    assert!(ok(r#"{"id":1,"method":"status"}"#));
    assert!(!ok("not json"));
    assert!(wire::parse_url("https://api.example.com/x").is_ok());
    assert!(wire::parse_url("https://a.example@evil.example/").is_err());
    use base64::{engine::general_purpose::STANDARD, Engine};
    let valid = inputs("seeds", "policy")
        .into_iter()
        .find(|(n, _)| n.ends_with("valid.toml"))
        .expect("policy seed");
    let text = String::from_utf8(valid.1).unwrap();
    assert!(zenvoy_guard::Policy::from_toml(&text, "testnet").is_ok());
    use zenvoy_x402::{parse_payment_required, select_option, ZcashNetwork};
    let (name, spec) = &inputs("seeds", "x402_challenge")
        .into_iter()
        .find(|(n, _)| n.ends_with("accept-spec-example.json"))
        .expect("spec seed");
    let pr = parse_payment_required(&STANDARD.encode(spec)).expect(name);
    assert!(select_option(&pr, ZcashNetwork::Testnet).is_ok());
}
