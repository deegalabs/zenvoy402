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

/// The oracle's ledger directory (#93), tested inside a private directory so the test itself
/// never touches a shared, guessable path: names are random and distinct, the directory is new
/// and 0700, and an existing entry (file, directory, symlink) is skipped, never reused or
/// removed; when every name tried exists the oracle refuses instead of reusing one.
#[test]
fn the_oracle_temp_dir_is_random_private_and_new() {
    let parent = tempfile::tempdir().unwrap();
    let parent = parent.path();
    let names: std::collections::HashSet<String> =
        (0..64).map(|_| oracles::random_dir_name()).collect();
    assert_eq!(names.len(), 64, "random names repeat");
    for n in &names {
        let hex = n.strip_prefix("zenvoy-oracle-").unwrap();
        assert!(
            hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "{n}"
        );
    }
    let a = oracles::fresh_dir_in(parent, oracles::random_dir_name);
    let b = oracles::fresh_dir_in(parent, oracles::random_dir_name);
    assert_ne!(a, b);
    for d in [&a, &b] {
        assert!(d.is_dir() && d.parent() == Some(parent));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", d.display());
        }
    }

    fs::write(parent.join("taken-file"), b"file").unwrap();
    fs::create_dir(parent.join("taken-dir")).unwrap();
    fs::write(parent.join("taken-dir/inner"), b"inner").unwrap();
    let mut taken = vec!["taken-file", "taken-dir"];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(parent.join("taken-dir"), parent.join("taken-link")).unwrap();
        taken.push("taken-link");
    }
    let mut queue = taken.iter().copied().chain(["new"]);
    let got = oracles::fresh_dir_in(parent, || queue.next().unwrap().to_string());
    assert_eq!(got, parent.join("new"));
    let all_taken =
        std::panic::catch_unwind(|| oracles::fresh_dir_in(parent, || "taken-dir".to_string()));
    assert!(all_taken.is_err(), "an existing directory was reused");
    assert_eq!(fs::read(parent.join("taken-file")).unwrap(), b"file");
    assert_eq!(fs::read(parent.join("taken-dir/inner")).unwrap(), b"inner");
    assert_eq!(fs::read_dir(parent.join("taken-dir")).unwrap().count(), 1);
}

struct Locked {
    name: String,
    version: String,
    deps: Vec<String>,
}

/// Every package of a `Cargo.lock` (v3/v4 layout: `name`, `version`, `dependencies = [...]`).
fn parse_lock(text: &str) -> Vec<Locked> {
    let field = |line: &str, key: &str| {
        line.strip_prefix(key)
            .and_then(|r| r.strip_prefix(" = \""))
            .and_then(|r| r.strip_suffix('"'))
            .map(str::to_string)
    };
    let mut out: Vec<Locked> = vec![];
    let mut in_deps = false;
    for line in text.lines() {
        if let Some(n) = field(line, "name") {
            out.push(Locked {
                name: n,
                version: String::new(),
                deps: vec![],
            });
        } else if let (Some(v), Some(p)) = (field(line, "version"), out.last_mut()) {
            p.version = v;
        } else if line == "dependencies = [" {
            in_deps = true;
        } else if line == "]" {
            in_deps = false;
        } else if let (true, Some(p)) = (in_deps, out.last_mut()) {
            p.deps.push(
                line.trim()
                    .trim_end_matches(',')
                    .trim_matches('"')
                    .to_string(),
            );
        }
    }
    out
}

fn lockfile(path: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    fs::read_to_string(&path).unwrap()
}

/// What the fuzz lockfile locks apart from the product, as messages (empty when aligned).
fn lockfile_drift(product: &str, fuzz: &str) -> Vec<String> {
    let product = parse_lock(product);
    let fuzz = parse_lock(fuzz);
    assert!(product.len() > 1 && fuzz.len() > 1, "no packages read");
    let mut out = vec![];
    for f in &fuzz {
        let locked: Vec<&str> = product
            .iter()
            .filter(|p| p.name == f.name)
            .map(|p| p.version.as_str())
            .collect();
        if !locked.is_empty() && !locked.contains(&f.version.as_str()) {
            out.push(format!(
                "{} {} (product: {})",
                f.name,
                f.version,
                locked.join(", ")
            ));
        }
    }
    // The version a dependency entry resolves to: `name version [(source)]`, or `name` alone
    // when the lockfile holds one version of it.
    fn resolve(lock: &[Locked], dep: &str) -> (String, Option<String>) {
        let mut parts = dep.split_whitespace();
        let name = parts.next().unwrap_or_default().to_string();
        let version = parts.next().map(str::to_string).or_else(|| {
            let mut v = lock.iter().filter(|p| p.name == name).map(|p| &p.version);
            match (v.next(), v.next()) {
                (Some(only), None) => Some(only.clone()),
                _ => None,
            }
        });
        (name, version)
    }
    // Pairs (package in fuzz/, package in the product) whose dependencies must resolve alike:
    // the same package in both trees, and the fuzz crate itself against the crates whose code it
    // runs (`wire.rs` from zenvoyd, the guard, the x402 crate).
    let consumers = ["zenvoyd", "zenvoy-guard", "zenvoy-x402"];
    for f in &fuzz {
        let partners = product.iter().filter(|p| {
            (p.name == f.name && p.version == f.version)
                || (f.name == "zenvoy-fuzz" && consumers.contains(&p.name.as_str()))
        });
        for p in partners {
            for fd in &f.deps {
                let (name, fv) = resolve(&fuzz, fd);
                for pd in &p.deps {
                    let (pname, pv) = resolve(&product, pd);
                    if pname == name && pv != fv {
                        out.push(format!(
                            "{name} {} for {} (product: {} for {})",
                            fv.as_deref().unwrap_or("?"),
                            f.name,
                            pv.as_deref().unwrap_or("?"),
                            p.name
                        ));
                    }
                }
            }
        }
    }
    out
}

/// The fuzz tree has its own lockfile (cargo-fuzz builds it outside the workspace). A crate both
/// trees use must be locked at a version the product also locks, so the fuzzers run the parser
/// code the daemon ships (the `url`/idna chain behind I-139, `serde_json`, `base64`, `hyper`).
#[test]
fn the_fuzz_lockfile_matches_the_product_for_shared_crates() {
    let differing = lockfile_drift(&lockfile("Cargo.lock"), &lockfile("fuzz/Cargo.lock"));
    assert!(
        differing.is_empty(),
        "fuzz/Cargo.lock locks shared crates apart from the product: {differing:?}; \
         align them with `cargo update --manifest-path fuzz/Cargo.toml -p <name> --precise <version>`"
    );
}

/// A version the product still locks for another crate is not enough: the crates whose code the
/// fuzz tree runs must resolve each shared dependency to the version the product resolves for
/// them. Here the daemon moved to `base64` 0.23 while 0.22 stays in the product through another
/// crate, and the fuzz tree kept 0.22.
#[test]
fn the_lockfile_check_catches_a_dependency_the_daemon_moved_off() {
    let product = r#"
[[package]]
name = "base64"
version = "0.22.1"

[[package]]
name = "base64"
version = "0.23.1"

[[package]]
name = "other"
version = "1.0.0"
dependencies = [
 "base64 0.22.1",
]

[[package]]
name = "zenvoyd"
version = "0.1.0"
dependencies = [
 "base64 0.23.1",
 "other",
]
"#;
    let fuzz = r#"
[[package]]
name = "base64"
version = "0.22.1"

[[package]]
name = "zenvoy-fuzz"
version = "0.0.0"
dependencies = [
 "base64",
]
"#;
    let drift = lockfile_drift(product, fuzz);
    assert!(
        drift.iter().any(|d| d.contains("base64 0.22.1")),
        "{drift:?}"
    );
    let aligned = fuzz.replace("0.22.1", "0.23.1");
    assert_eq!(lockfile_drift(product, &aligned), Vec::<String>::new());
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
    // #183: the expiry seeds reach both sides of the expires_at parser.
    let policy_seed = |name: &str| {
        let (_, bytes) = inputs("seeds", "policy")
            .into_iter()
            .find(|(n, _)| n.ends_with(name))
            .expect("policy seed");
        zenvoy_guard::Policy::from_toml(&String::from_utf8(bytes).unwrap(), "testnet")
    };
    assert!(policy_seed("expires-at-utc.toml")
        .unwrap()
        .expires_at
        .is_some());
    assert!(policy_seed("expires-at-offset.toml").is_err());
    assert!(policy_seed("expires-at-local.toml").is_err());
    use zenvoy_x402::{parse_payment_required, select_option, ZcashNetwork};
    let (name, spec) = &inputs("seeds", "x402_challenge")
        .into_iter()
        .find(|(n, _)| n.ends_with("accept-spec-example.json"))
        .expect("spec seed");
    let pr = parse_payment_required(&STANDARD.encode(spec)).expect(name);
    assert!(select_option(&pr, ZcashNetwork::Testnet).is_ok());
}
