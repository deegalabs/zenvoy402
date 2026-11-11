//! Adversarial tests (threat model A2/A3/A4/A5): the daemon must refuse to pay — before any
//! network access — when the policy denies, or when the policy/ledger was tampered with.

// Test-only helpers: panicking on setup failure is the desired behavior.
#![allow(clippy::unwrap_used)]

use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

const PASS: &str = "integration test passphrase";
const ADDR: &str = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
// Unroutable server: any test that reaches the network fails with a connection error,
// which the assertions below distinguish from a guard denial.
const NO_NET: &str = "https://127.0.0.1:9";

fn zenvoyd(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args(["--dir", dir.to_str().unwrap(), "--server", NO_NET])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn init(dir: &Path) {
    let out = zenvoyd(dir, &["init"], &format!("{PASS}\n{PASS}\n"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn send(dir: &Path, url: &str, to: &str, zats: &str) -> Output {
    zenvoyd(
        dir,
        &["send", "--url", url, "--to", to, "--zats", zats],
        &format!("{PASS}\n"),
    )
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn allow(dir: &Path, host: &str, pay_to: &str, max: u64) {
    let path = dir.join("policy.toml");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&format!(
        "\n[domains.\"{host}\"]\npay_to = \"{pay_to}\"\nmax_price_zats = {max}\n"
    ));
    std::fs::write(path, text).unwrap();
}

#[test]
fn default_policy_denies_everything() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("not in the allowlist"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn payee_swap_is_denied() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = send(
        d.path(),
        "https://api.example.com/data",
        "utest1attackeraddress",
        "1000",
    );
    assert!(
        stderr(&out).contains("does not match the address pinned"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn over_price_and_plain_http_and_userinfo_are_denied() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    assert!(stderr(&send(
        d.path(),
        "https://api.example.com/data",
        ADDR,
        "50001"
    ))
    .contains("price cap"));
    assert!(stderr(&send(d.path(), "http://api.example.com/data", ADDR, "1000")).contains("https"));
    assert!(stderr(&send(
        d.path(),
        "https://api.example.com@evil.com/x",
        ADDR,
        "1000"
    ))
    .contains("userinfo"));
}

#[test]
fn approved_payment_without_network_is_released() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    // Guard approved, then the (unroutable) network failed → reservation must be released.
    assert!(!out.status.success());
    let ledger = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert!(
        ledger.contains("\"kind\":\"reserve\"") && ledger.contains("\"kind\":\"release\""),
        "{ledger}"
    );
}

#[test]
fn deleted_ledger_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    std::fs::remove_file(d.path().join("ledger.jsonl")).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert!(stderr(&out).contains("ledger missing"), "{}", stderr(&out));
}

#[test]
fn tampered_ledger_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let _ = send(d.path(), "https://api.example.com/data", ADDR, "1000"); // writes reserve+release
    let path = d.path().join("ledger.jsonl");
    // Attacker drops the trailing "release" line? Tail truncation keeps a valid chain and only
    // makes the budget MORE conservative. Edit a middle entry instead:
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"amount_zats\":1000", "\"amount_zats\":1");
    std::fs::write(&path, text).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert!(
        stderr(&out).contains("integrity check failed"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn forged_ledger_from_another_seed_fails_closed() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    init(d1.path());
    init(d2.path());
    allow(d1.path(), "api.example.com", ADDR, 50_000);
    // Attacker swaps in a valid-looking ledger made under a different seed.
    std::fs::copy(
        d2.path().join("ledger.jsonl"),
        d1.path().join("ledger.jsonl"),
    )
    .unwrap();
    let out = send(d1.path(), "https://api.example.com/data", ADDR, "1000");
    assert!(
        stderr(&out).contains("integrity check failed"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn ledger_reset_requires_explicit_flag() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    let out = zenvoyd(d.path(), &["ledger", "reset"], &format!("{PASS}\n"));
    assert!(!out.status.success() && stderr(&out).contains("--confirm-budget-reset"));
}

#[cfg(unix)]
#[test]
fn group_writable_policy_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    std::fs::set_permissions(
        d.path().join("policy.toml"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert!(
        stderr(&out).contains("writable by group or others"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn kill_switch_denies_until_resumed() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = zenvoyd(
        d.path(),
        &["pause", "--reason", "incident drill"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert!(stderr(&out).contains("kill switch"), "{}", stderr(&out));
    let out = zenvoyd(d.path(), &["resume"], &format!("{PASS}\n"));
    assert!(out.status.success(), "{}", stderr(&out));
    // After resume the guard approves again (then the unroutable network fails → release).
    let ledger_before = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    let _ = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    let ledger_after = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert!(
        ledger_after.len() > ledger_before.len() && ledger_after.contains("\"kind\":\"reserve\"")
    );
}

#[test]
fn policy_edits_between_runs_are_recorded() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    let _ = zenvoyd(d.path(), &["ledger", "verify"], &format!("{PASS}\n"));
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let _ = zenvoyd(d.path(), &["ledger", "verify"], &format!("{PASS}\n"));
    let ledger = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert_eq!(
        ledger.matches("\"kind\":\"policy_loaded\"").count(),
        2,
        "{ledger}"
    );
}

#[test]
fn mainnet_requires_explicit_opt_in() {
    let d = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args([
            "--dir",
            d.path().to_str().unwrap(),
            "--network",
            "mainnet",
            "init",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASS}\n{PASS}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--allow-mainnet"), "{}", stderr(&out));
    assert!(
        !d.path().join("keystore.age").exists(),
        "nothing may be created without opt-in"
    );
}

#[test]
fn tor_refuses_a_private_merchant_ca_before_unlocking() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    let ca = d.path().join("ca.pem");
    std::fs::write(&ca, "not used").unwrap();
    let out = zenvoyd(
        d.path(),
        &[
            "--tor",
            "run",
            "--once",
            "--extra-root-ca",
            ca.to_str().unwrap(),
        ],
        "",
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("--extra-root-ca cannot be combined with --tor"),
        "{}",
        stderr(&out)
    );
    assert!(
        !d.path().join("tor").exists(),
        "no Tor state may be created"
    );
}

#[test]
fn tor_failure_stops_the_daemon_instead_of_falling_back_to_clearnet() {
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    // A file where Arti's state directory must go: Tor cannot start.
    std::fs::write(d.path().join("tor"), "not a directory").unwrap();
    let out = zenvoyd(d.path(), &["--tor", "run", "--once"], &format!("{PASS}\n"));
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("tor:"), "{err}");
    assert!(!err.contains("daemon started"), "{err}");
}

#[cfg(unix)]
#[test]
fn unlock_service_refuses_a_shared_socket_directory() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    init(d.path());
    let open = d.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = open.join("socket");
    let out = zenvoyd(
        d.path(),
        &[
            "unlock-service",
            "--unit",
            "zenvoyd-does-not-exist.service",
            "--unlock-socket",
            sock.to_str().unwrap(),
        ],
        &format!("{PASS}\n"),
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("must be a 0700 directory"),
        "{}",
        stderr(&out)
    );
    assert!(
        !sock.exists(),
        "no socket may be created in a shared directory"
    );
}
