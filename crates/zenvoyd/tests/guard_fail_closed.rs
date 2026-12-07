//! Adversarial tests (threat model A2/A3/A4/A5): the daemon must refuse to pay — before any
//! network access — when the policy denies, or when the policy/ledger was tampered with.

// Test-only helpers: panicking on setup failure is the desired behavior.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::{
    path::Path,
    process::{Command, Output, Stdio},
    sync::mpsc,
    time::Duration,
};

const PASS: &str = "integration test passphrase";
/// A mainnet Unified Address with an Orchard receiver: account 0 of the public test seed
/// `[0x2a; 32]` (no funds, nobody's wallet). A mainnet policy must pin mainnet addresses (#202).
const MAINNET_ADDR: &str = "u19wrskym4z4z2nnavhqpac2g9fpj8dywlu95qnsk72qcnlhsmxqugd0yvlh43esdwth75l6m5gfcxuunq6tw5ea7xqu9d6jff6u4ms6n9";
const ADDR: &str = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
// Unroutable server: any test that reaches the network fails with a connection error,
// which the assertions below distinguish from a guard denial.
const NO_NET: &str = "https://127.0.0.1:9";

/// Upper bound for one zenvoyd invocation. A run takes 1-3 s idle and was measured at up to
/// ~130 s per test with 64 CPU spinners on 16 cores; a hung child must fail the test as a
/// timeout, never be read as a denial or an approval.
const CHILD_TIMEOUT: Duration = Duration::from_secs(600);
/// What the CLI prints when the keystore cannot be unlocked with the right passphrase: a
/// decrypt failure, a malformed file, a work factor above the unlock bound, or an I/O error.
const UNLOCK_FAILED: [&str; 4] = [
    "wrong passphrase or corrupted keystore",
    "keystore file is malformed",
    "work factor",
    "keystore I/O error",
];
/// Exit code of an `anyhow` error returned from `main`.
const EXIT_ERROR: i32 = 1;

/// The scrypt work factor recorded in the keystore header (plain text in the age format).
fn keystore_log_n(dir: &Path) -> String {
    std::fs::read(dir.join("keystore.age"))
        .ok()
        .and_then(|b| {
            String::from_utf8_lossy(&b[..b.len().min(400)])
                .lines()
                .find(|l| l.starts_with("-> scrypt"))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "no keystore header".into())
}

fn zenvoyd(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args(["--dir", dir.to_str().unwrap(), "--server", NO_NET])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    support::feed_stdin(&mut child, stdin.as_bytes());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let out = match rx.recv_timeout(CHILD_TIMEOUT) {
        Ok(out) => out.unwrap(),
        Err(_) => {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            panic!("TIMEOUT: zenvoyd {args:?} did not exit within {CHILD_TIMEOUT:?}");
        }
    };
    // Every call in this file passes the right passphrase, so an unlock failure is an
    // infrastructure fault, not a guard decision: never let it satisfy a denial assertion.
    assert!(
        out.status.code().is_some(),
        "zenvoyd {args:?} was killed by a signal ({:?}): {}",
        out.status,
        stderr(&out)
    );
    assert!(
        !UNLOCK_FAILED.iter().any(|m| stderr(&out).contains(m)),
        "UNLOCK FAILED with the correct passphrase for zenvoyd {args:?} ({}): {}",
        keystore_log_n(dir),
        stderr(&out)
    );
    out
}

/// Asserts a guard/CLI refusal: exit code 1 (an error from `main`), the expected reason in
/// stderr, and proof that the network was never reached.
fn assert_refused(out: &Output, reason: &str) {
    let err = stderr(out);
    assert_eq!(out.status.code(), Some(EXIT_ERROR), "{err}");
    assert!(err.contains(reason), "expected {reason:?} in: {err}");
    assert!(
        !err.contains("lightwalletd") && !err.contains("guard approved"),
        "refusal must come before any network access: {err}"
    );
}

/// Asserts the guard approved and the unroutable network then failed (not a denial).
fn assert_approved_then_network_failed(out: &Output) {
    let err = stderr(out);
    assert_eq!(out.status.code(), Some(EXIT_ERROR), "{err}");
    assert!(
        err.contains("guard approved") && err.contains("lightwalletd transport error"),
        "{err}"
    );
}

/// `init`, then a wallet that has scanned the chain up to now, so the guard has a chain view
/// (ADR-0031) and the tests below reach the rule they test.
fn init(dir: &Path) {
    init_unsynced(dir);
    scanned(dir, 4_600_100, now());
}

fn init_unsynced(dir: &Path) {
    let out = zenvoyd(dir, &["init"], &format!("{PASS}\n{PASS}\n"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Records a scanned block at `height` dated `time` in the wallet database, as a sync would.
fn scanned(dir: &Path, height: u32, time: u64) {
    zenvoy_wallet::Wallet::open(dir, zenvoy_wallet::NetworkKind::Testnet)
        .unwrap()
        .fixture_scanned_block(height, time)
        .unwrap();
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

/// Appends a domain rule to `policy.toml` without accepting the result (ADR-0039).
fn write_rule(dir: &Path, host: &str, pay_to: &str, max: u64) {
    let path = dir.join("policy.toml");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&format!(
        "\n[domains.\"{host}\"]\npay_to = \"{pay_to}\"\nmax_price_zats = {max}\n"
    ));
    std::fs::write(path, text).unwrap();
}

/// Appends a domain rule and accepts the policy, as an operator would after reviewing it.
fn allow(dir: &Path, host: &str, pay_to: &str, max: u64) {
    write_rule(dir, host, pay_to, max);
    accept(dir);
}

/// The sha256 `policy-check` prints for the policy on disk (also for an expired one, which
/// exits 1).
fn policy_sha256(dir: &Path) -> String {
    let out = zenvoyd(dir, &["policy-check"], "");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("sha256: ").map(str::to_owned))
        .unwrap_or_else(|| panic!("no sha256 from policy-check: {}", stderr(&out)))
}

fn policy_accept(dir: &Path, sha256: &str) -> Output {
    zenvoyd(
        dir,
        &["policy-accept", "--sha256", sha256],
        &format!("{PASS}\n"),
    )
}

fn accept(dir: &Path) {
    let out = policy_accept(dir, &policy_sha256(dir));
    assert!(out.status.success(), "{}", stderr(&out));
}

fn policy_records(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("ledger.jsonl"))
        .unwrap()
        .matches("\"kind\":\"policy_loaded\"")
        .count()
}

#[test]
fn default_policy_denies_everything() {
    let d = support::data_tempdir();
    init(d.path());
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "not in the allowlist");
}

#[test]
fn payee_swap_is_denied() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = send(
        d.path(),
        "https://api.example.com/data",
        "utest1attackeraddress",
        "1000",
    );
    assert_refused(&out, "does not match the address pinned");
}

#[test]
fn over_price_and_plain_http_and_userinfo_are_denied() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let over = send(d.path(), "https://api.example.com/data", ADDR, "50001");
    assert_refused(&over, "exceeds this domain's price cap of 50000");
    let plain = send(d.path(), "http://api.example.com/data", ADDR, "1000");
    assert_refused(&plain, "payments are only made for https URLs");
    let userinfo = send(d.path(), "https://api.example.com@evil.com/x", ADDR, "1000");
    assert_refused(&userinfo, "URLs with userinfo are not allowed");
}

#[test]
fn approved_payment_without_network_is_released() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    // Guard approved, then the (unroutable) network failed → reservation must be released.
    assert_approved_then_network_failed(&out);
    let ledger = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert!(
        ledger.contains("\"kind\":\"reserve\"") && ledger.contains("\"kind\":\"release\""),
        "{ledger}"
    );
}

// ADR-0031: `send` reads the chain view from the wallet as stored and never syncs before the
// guard decides. A wallet that has scanned nothing, or not for longer than the tolerance,
// refuses before any network access; a sync lets the same payment through.
#[test]
fn send_is_refused_without_a_current_chain_view() {
    let d = support::data_tempdir();
    init_unsynced(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "wallet chain view not loaded");
    scanned(d.path(), 4_600_100, now() - 3 * 3_600);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "more than 2 h ahead of the wallet's chain view");
    scanned(d.path(), 4_600_200, now());
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
}

// ADR-0031: `split` reads the chain view from the wallet as stored, like `send`.
#[test]
fn split_is_refused_without_a_current_chain_view() {
    let d = support::data_tempdir();
    init_unsynced(d.path());
    let split = |dir: &Path| {
        zenvoyd(
            dir,
            &["split", "--notes", "4", "--min-note-zats", "1000000"],
            &format!("{PASS}\n"),
        )
    };
    assert_refused(&split(d.path()), "wallet chain view not loaded");
    scanned(d.path(), 4_600_100, now() - 3 * 3_600);
    assert_refused(
        &split(d.path()),
        "more than 2 h ahead of the wallet's chain view",
    );
}

#[test]
fn deleted_ledger_fails_closed() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    std::fs::remove_file(d.path().join("ledger.jsonl")).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "ledger missing");
}

#[test]
fn tampered_ledger_fails_closed() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    // Writes reserve+release.
    assert_approved_then_network_failed(&send(
        d.path(),
        "https://api.example.com/data",
        ADDR,
        "1000",
    ));
    let path = d.path().join("ledger.jsonl");
    // Attacker drops the trailing "release" line? Tail truncation keeps a valid chain and only
    // makes the budget MORE conservative. Edit a middle entry instead:
    let original = std::fs::read_to_string(&path).unwrap();
    let text = original.replace("\"amount_zats\":1000", "\"amount_zats\":1");
    assert_ne!(
        text, original,
        "the edit must change the ledger: {original}"
    );
    std::fs::write(&path, text).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "integrity check failed");
}

#[test]
fn forged_ledger_from_another_seed_fails_closed() {
    let d1 = support::data_tempdir();
    let d2 = support::data_tempdir();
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
    assert_refused(&out, "integrity check failed");
}

#[test]
fn ledger_reset_requires_explicit_flag() {
    let d = support::data_tempdir();
    init(d.path());
    let out = zenvoyd(d.path(), &["ledger", "reset"], &format!("{PASS}\n"));
    assert_refused(&out, "--confirm-budget-reset");
    // Said before the fact: the reset also forgets pending payments.
    assert_refused(&out, "a retry of those requests pays again");
}

#[test]
fn pending_discard_requires_explicit_flag() {
    let d = support::data_tempdir();
    init(d.path());
    let out = zenvoyd(d.path(), &["pending", "discard"], &format!("{PASS}\n"));
    assert_refused(&out, "--confirm-may-pay-again");
    assert_refused(&out, "a retry of those requests pays again");
    assert!(backups(d.path()).is_empty(), "{:?}", backups(d.path()));
}

fn backups(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".bak"))
        .collect()
}

#[test]
fn ledger_reset_refuses_while_the_ledger_is_in_use_and_moves_nothing() {
    let d = support::data_tempdir();
    init(d.path());
    let before = std::fs::read(d.path().join("ledger.jsonl")).unwrap();
    // What a running daemon holds: the exclusive lock on <ledger>.lock.
    let held = std::fs::OpenOptions::new()
        .write(true)
        .open(d.path().join("ledger.lock"))
        .unwrap();
    held.lock().unwrap();
    let out = zenvoyd(
        d.path(),
        &["ledger", "reset", "--confirm-budget-reset"],
        &format!("{PASS}\n"),
    );
    assert_refused(&out, "in use by another zenvoyd process");
    assert_eq!(
        std::fs::read(d.path().join("ledger.jsonl")).unwrap(),
        before,
        "the live ledger must stay where it is"
    );
    assert!(backups(d.path()).is_empty());
}

#[test]
fn ledger_reset_keeps_an_engaged_kill_switch() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = zenvoyd(
        d.path(),
        &["pause", "--reason", "drill"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = zenvoyd(
        d.path(),
        &["ledger", "reset", "--confirm-budget-reset"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(backups(d.path()).len(), 1);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "payments are paused by the operator (kill switch)");
}

/// I-163: `ledger reset` tells the operator, on stdout, where the old ledger went, that the
/// daemon never reads it, how to remove it in both deployments, and which files must stay.
#[test]
fn ledger_reset_names_the_backup_and_how_to_remove_it() {
    let d = support::data_tempdir();
    init(d.path());
    let out = zenvoyd(
        d.path(),
        &["ledger", "reset", "--confirm-budget-reset"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let names = backups(d.path());
    assert_eq!(names.len(), 1);
    let full = std::path::absolute(d.path().join(&names[0])).unwrap();
    let full = full.to_str().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("previous ledger moved to {full}")),
        "{stdout}"
    );
    assert!(stdout.contains("zenvoyd never reads"), "{stdout}");
    // How the path is quoted is `reset_notice_tests`' subject: a temporary directory may hold
    // characters the shell needs quoted (every Windows path does).
    let systemd = stdout
        .lines()
        .find(|l| l.contains("sudo -u zenvoy rm -- "))
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(systemd.contains(&names[0]), "{stdout}");
    assert!(
        stdout.contains(&format!("rm -- /data/testnet/{}", names[0])),
        "{stdout}"
    );
    assert!(stdout.contains("--user 10499:10499"), "{stdout}");
    assert!(
        stdout.contains("never remove ledger.jsonl or ledger.lock"),
        "{stdout}"
    );
}

#[test]
fn ledger_reset_without_a_previous_ledger_says_no_backup_was_made() {
    let d = support::data_tempdir();
    init(d.path());
    std::fs::remove_file(d.path().join("ledger.jsonl")).unwrap();
    let out = zenvoyd(
        d.path(),
        &["ledger", "reset", "--confirm-budget-reset"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(backups(d.path()).is_empty());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("there was no previous ledger; no backup was made"),
        "{stdout}"
    );
    assert!(!stdout.contains(" rm "), "{stdout}");
    assert!(
        stdout.contains("never remove ledger.jsonl or ledger.lock"),
        "{stdout}"
    );
}

#[test]
fn a_cut_short_last_line_is_named_and_only_the_operator_repairs_it() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let path = d.path().join("ledger.jsonl");
    let whole = std::fs::read(&path).unwrap();
    let mut cut = whole.clone();
    cut.extend_from_slice(b"{\"seq\":1,\"event\":{\"kind\":\"res");
    std::fs::write(&path, &cut).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "incomplete last line");
    assert_eq!(std::fs::read(&path).unwrap(), cut, "nothing repairs itself");
    let out = zenvoyd(d.path(), &["ledger", "repair"], &format!("{PASS}\n"));
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(&path).unwrap(), whole);
    assert_approved_then_network_failed(&send(
        d.path(),
        "https://api.example.com/data",
        ADDR,
        "1000",
    ));
}

#[test]
fn ledger_repair_refuses_a_tampered_ledger() {
    let d = support::data_tempdir();
    init(d.path());
    let path = d.path().join("ledger.jsonl");
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"kind\":\"genesis\"", "\"kind\":\"genesis\",\"x\":1");
    std::fs::write(&path, text).unwrap();
    let out = zenvoyd(d.path(), &["ledger", "repair"], &format!("{PASS}\n"));
    assert_refused(&out, "integrity check failed");
}

/// True when `/` is owned by the user running the tests (root in a container): the next tests
/// need a directory somebody else owns, and must not run where chmod on it would succeed.
#[cfg(unix)]
fn root_dir_is_ours() -> bool {
    use std::os::unix::fs::MetadataExt;
    let d = support::data_tempdir();
    std::fs::metadata("/").unwrap().uid() == std::fs::metadata(d.path()).unwrap().uid()
}

#[cfg(unix)]
#[test]
fn operator_commands_refuse_a_data_dir_owned_by_another_user() {
    if root_dir_is_ours() {
        eprintln!("skipped: running as the owner of /");
        return;
    }
    let out = zenvoyd(Path::new("/"), &["status"], "");
    assert_refused(&out, "is owned by another user");
    let out = zenvoyd(Path::new("/"), &["policy-check"], "");
    assert_refused(&out, "is owned by another user");
}

/// Operator commands take the data directory itself, never a link to it (#136): a `--dir` whose
/// last component is a link is refused, and the directory it points to keeps its mode and
/// receives nothing.
#[cfg(unix)]
#[test]
fn operator_commands_refuse_a_data_dir_link_and_change_nothing() {
    use std::os::unix::fs::PermissionsExt;
    // As root the link's directory must pass the root rule, or the refusal would be for a
    // step above it (I-181).
    let t = support::data_tempdir();
    let target = t.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for (args, stdin) in [
        (&["status"][..], String::new()),
        (&["policy-check"][..], String::new()),
        (&["init"][..], format!("{PASS}\n{PASS}\n")),
    ] {
        let out = zenvoyd(&link, args, &stdin);
        assert_refused(&out, "is a symlink");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "{args:?}: the link's target keeps its mode");
        assert_eq!(
            std::fs::read_dir(&target).unwrap().count(),
            0,
            "{args:?}: nothing is created in the link's target"
        );
    }
}

#[cfg(unix)]
#[test]
fn the_agent_client_and_unlock_service_are_exempt_from_the_owner_check() {
    if root_dir_is_ours() {
        eprintln!("skipped: running as the owner of /");
        return;
    }
    let out = zenvoyd(
        Path::new("/"),
        &["--socket", "/nonexistent/zenvoy.sock", "agent", "status"],
        "",
    );
    assert!(
        !stderr(&out).contains("owned by another user"),
        "{}",
        stderr(&out)
    );
    // unlock-service runs as root over the service user's directory (ADR-0014): it is not
    // refused by the check (here it then fails for another reason).
    let out = zenvoyd(Path::new("/"), &["unlock-service"], &format!("{PASS}\n"));
    assert!(
        !stderr(&out).contains("owned by another user"),
        "{}",
        stderr(&out)
    );
}

/// Serves `sock` from a thread: reads each request line, then sends `answer` (if any) and keeps
/// the connection open.
#[cfg(unix)]
fn agent_api_stand_in(sock: &Path, answer: Option<&'static str>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { break };
            let mut line = String::new();
            let _ = BufReader::new(&conn).read_line(&mut line);
            if let Some(a) = answer {
                let _ = conn.write_all(a.as_bytes());
            }
            held.push(conn);
        }
    });
}

/// I-143: a script around `zenvoyd agent` can tell a lost `pay_and_fetch` answer (exit 3:
/// a payment may have been made, do not retry) from a daemon that cannot be reached (exit 1,
/// nothing was sent) and from a refusal (exit 2).
#[cfg(unix)]
#[test]
fn the_agent_client_exit_code_tells_a_lost_answer_from_an_unreachable_daemon() {
    let d = support::data_tempdir();
    let silent = d.path().join("silent.sock");
    agent_api_stand_in(&silent, None);
    let refusing = d.path().join("refusing.sock");
    agent_api_stand_in(
        &refusing,
        Some(
            "{\"id\":1,\"ok\":false,\"error\":{\"code\":\"busy\",\"message\":\"retry shortly\"}}\n",
        ),
    );
    let missing = d.path().join("missing.sock");
    // Its own 30 s limit, not CHILD_TIMEOUT: with `--timeout 1` a client that ignored the flag
    // (and waited its 1200 s default) fails here within 30 s (#118).
    let agent = |sock: &Path, cmd: &[&str]| {
        let child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
            .args([
                "--socket",
                sock.to_str().unwrap(),
                "agent",
                "--timeout",
                "1",
            ])
            .args(cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(out) => out.unwrap(),
            Err(_) => {
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
                panic!("zenvoyd agent --timeout 1 {cmd:?} did not exit within 30 s");
            }
        }
    };
    let fetch = ["fetch", "https://x.test/"];

    let out = agent(&silent, &fetch);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("a payment may have been made"),
        "{}",
        stderr(&out)
    );
    let out = agent(&silent, &["status"]);
    assert_eq!(out.status.code(), Some(EXIT_ERROR), "{}", stderr(&out));
    assert!(
        !stderr(&out).contains("a payment may have been made"),
        "{}",
        stderr(&out)
    );
    let out = agent(&missing, &fetch);
    assert_eq!(out.status.code(), Some(EXIT_ERROR), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("cannot reach zenvoyd"),
        "{}",
        stderr(&out)
    );
    let out = agent(&refusing, &fetch);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn repair_keeps_a_whole_last_entry_that_only_lacks_its_newline() {
    let d = support::data_tempdir();
    init(d.path());
    let out = zenvoyd(
        d.path(),
        &["pause", "--reason", "drill"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let path = d.path().join("ledger.jsonl");
    let mut text = std::fs::read(&path).unwrap();
    assert_eq!(text.pop(), Some(b'\n'));
    std::fs::write(&path, &text).unwrap();
    let out = zenvoyd(d.path(), &["ledger", "repair"], &format!("{PASS}\n"));
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("kept, nothing was removed"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    text.push(b'\n');
    assert_eq!(std::fs::read(&path).unwrap(), text);
}

#[cfg(unix)]
#[test]
fn a_policy_file_others_may_read_or_write_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    // 0640 and 0644 loaded before #202; only the service account may read its policy now.
    for mode in [0o666, 0o644, 0o640] {
        std::fs::set_permissions(
            d.path().join("policy.toml"),
            std::fs::Permissions::from_mode(mode),
        )
        .unwrap();
        let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
        assert_refused(&out, "has group or other bits");
    }
}

// #202: a pin the wallet would never pay refuses the policy, for every command that reads it.
#[cfg(unix)]
#[test]
fn a_pin_the_wallet_cannot_pay_refuses_the_policy_before_any_network_access() {
    let d = support::data_tempdir();
    init(d.path());
    write_rule(d.path(), "api.example.com", "utest1attackeraddress", 50_000);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "the whole policy is refused");
    let check = zenvoyd(d.path(), &["policy-check"], "");
    assert_eq!(check.status.code(), Some(EXIT_ERROR), "{}", stderr(&check));
    assert!(stderr(&check).contains("the whole policy is refused"));
}

#[test]
fn kill_switch_denies_until_resumed() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = zenvoyd(
        d.path(),
        &["pause", "--reason", "incident drill"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "payments are paused by the operator (kill switch)");
    let out = zenvoyd(d.path(), &["resume"], &format!("{PASS}\n"));
    assert!(out.status.success(), "{}", stderr(&out));
    // After resume the guard approves again (then the unroutable network fails → release).
    let ledger_before = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
    let ledger_after = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert!(
        ledger_after.len() > ledger_before.len() && ledger_after.contains("\"kind\":\"reserve\"")
    );
}

// #201: commands that spend nothing still run under a changed policy (the kill switch must
// work during an incident), warn, and do not turn the change into an acceptance.
#[test]
fn commands_that_spend_nothing_run_under_a_changed_policy_and_never_accept_it() {
    let d = support::data_tempdir();
    init(d.path());
    assert_eq!(
        policy_records(d.path()),
        1,
        "init accepts the default it wrote"
    );
    write_rule(d.path(), "api.example.com", ADDR, 50_000);
    for args in [&["ledger", "verify"][..], &["pause"], &["resume"]] {
        let out = zenvoyd(d.path(), args, &format!("{PASS}\n"));
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("changed since it was accepted"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    assert_eq!(policy_records(d.path()), 1);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "changed since it was accepted");
}

// #201: a policy edited after acceptance pays nothing, through any spending command, until the
// operator accepts that exact file.
#[test]
fn a_policy_changed_after_acceptance_pays_nothing_until_that_file_is_accepted() {
    let d = support::data_tempdir();
    init(d.path());
    write_rule(d.path(), "api.example.com", ADDR, 50_000);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "changed since it was accepted");
    let split = zenvoyd(
        d.path(),
        &["split", "--notes", "2", "--min-note-zats", "1000000"],
        &format!("{PASS}\n"),
    );
    assert_refused(&split, "changed since it was accepted");
    let run = zenvoyd(d.path(), &["run"], &format!("{PASS}\n"));
    assert_refused(&run, "changed since it was accepted");
    let ledger = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert!(!ledger.contains("\"kind\":\"reserve\""), "{ledger}");

    // A digest that is not the file's accepts nothing.
    let wrong = "0".repeat(64);
    let out = policy_accept(d.path(), &wrong);
    assert_eq!(out.status.code(), Some(EXIT_ERROR), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("not the policy reviewed"),
        "{}",
        stderr(&out)
    );
    assert_eq!(policy_records(d.path()), 1);

    // policy-accept shows the operator what is accepted before recording it.
    let out = policy_accept(d.path(), &policy_sha256(d.path()));
    assert!(out.status.success(), "{}", stderr(&out));
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(
        shown.contains(&format!("api.example.com -> {ADDR} (max 50000 zats")),
        "{shown}"
    );
    assert_eq!(policy_records(d.path()), 2);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
}

// #201: a ledger that records no accepted policy pays nothing; `init` accepts only the default
// policy it wrote itself, never a file that was already there.
#[cfg(unix)]
#[test]
fn init_accepts_only_the_default_it_wrote_and_an_unaccepted_ledger_pays_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let d = support::data_tempdir();
    let path = d.path().join("policy.toml");
    std::fs::write(
        &path,
        format!(
            "network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\n\n[domains.\"api.example.com\"]\n\
             pay_to = \"{ADDR}\"\nmax_price_zats = 50000\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    init(d.path());
    assert_eq!(policy_records(d.path()), 0);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "records no accepted policy");
    accept(d.path());
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
}

// #201/#202: a policy.toml already present that the daemon would refuse (here, readable by
// others) does not stop `init` halfway: the keystore and ledger are created, nothing is accepted,
// and spending stays refused until the file is fixed and accepted.
#[cfg(unix)]
#[test]
fn init_completes_beside_a_policy_it_would_refuse_and_pays_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let d = support::data_tempdir();
    let path = d.path().join("policy.toml");
    std::fs::write(
        &path,
        format!(
            "network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\n\n[domains.\"api.example.com\"]\n\
             pay_to = \"{ADDR}\"\nmax_price_zats = 50000\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    init(d.path());
    assert!(d.path().join("keystore.age").exists());
    assert_eq!(policy_records(d.path()), 0);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "has group or other bits");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "records no accepted policy");
    accept(d.path());
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
}

// #201: the digest given to `policy-accept` may differ from `policy-check`'s output only in case
// and surrounding whitespace; an empty or shortened digest accepts nothing.
#[test]
fn policy_accept_needs_the_whole_digest_in_any_case() {
    let d = support::data_tempdir();
    init(d.path());
    write_rule(d.path(), "api.example.com", ADDR, 50_000);
    let sha = policy_sha256(d.path());
    for wrong in ["", &sha[..sha.len() - 1], &sha[1..]] {
        let out = policy_accept(d.path(), wrong);
        assert!(!out.status.success(), "accepted {wrong:?}");
        assert_eq!(policy_records(d.path()), 1, "accepted {wrong:?}");
    }
    let out = policy_accept(d.path(), &format!("  {}\t", sha.to_uppercase()));
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(policy_records(d.path()), 2);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
}

// #201: `ledger reset` keeps the operator's acceptance; it does not reopen the policy to change.
#[test]
fn ledger_reset_carries_the_accepted_policy() {
    let d = support::data_tempdir();
    init(d.path());
    allow(d.path(), "api.example.com", ADDR, 50_000);
    let out = zenvoyd(
        d.path(),
        &["ledger", "reset", "--confirm-budget-reset"],
        &format!("{PASS}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(policy_records(d.path()), 1);
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_approved_then_network_failed(&out);
}

#[test]
fn mainnet_requires_explicit_opt_in() {
    let d = support::data_tempdir();
    let out = zenvoyd(
        d.path(),
        &["--network", "mainnet", "init"],
        &format!("{PASS}\n{PASS}\n"),
    );
    assert_refused(&out, "--allow-mainnet");
    assert!(
        !d.path().join("keystore.age").exists(),
        "nothing may be created without opt-in"
    );
}

/// #73 (ADR-0034): `allow_private_addresses` is refused when the policy loads on mainnet, and
/// `policy-check` names it on testnet.
#[cfg(unix)]
#[test]
fn allow_private_addresses_is_refused_on_mainnet_and_shown_on_testnet() {
    use std::os::unix::fs::PermissionsExt;
    let policy = |network: &str| {
        format!(
            "network = \"{network}\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\n\n[domains.\"local.test\"]\npay_to = \"{ADDR}\"\n\
             max_price_zats = 50000\nallow_private_addresses = true\n"
        )
    };
    let write = |dir: &Path, text: &str| {
        let path = dir.join("policy.toml");
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    let d = support::data_tempdir();
    write(d.path(), &policy("mainnet"));
    let out = zenvoyd(
        d.path(),
        &["--network", "mainnet", "--allow-mainnet", "policy-check"],
        "",
    );
    assert_refused(&out, "allow_private_addresses is refused on mainnet");
    let d = support::data_tempdir();
    write(d.path(), &policy("testnet"));
    let out = zenvoyd(d.path(), &["policy-check"], "");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout.contains("local.test -> ") && stdout.contains("private addresses allowed"),
        "{stdout}"
    );
}

#[test]
fn tor_refuses_a_private_merchant_ca_before_unlocking() {
    let d = support::data_tempdir();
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
    assert_refused(&out, "--extra-root-ca cannot be combined with --tor");
    assert!(
        !d.path().join("tor").exists(),
        "no Tor state may be created"
    );
}

/// #146: an out-of-range note flag is refused by the argument parser (exit code 2), before the
/// passphrase is read; stdin is empty, so a check moved after the prompt fails this test. The
/// edges of each range parse and reach the prompt (and fail there, on the empty stdin).
#[test]
fn note_flags_out_of_range_are_refused_before_the_passphrase() {
    const EXIT_USAGE: i32 = 2;
    let d = support::data_tempdir();
    init_unsynced(d.path());
    for args in [
        &["run", "--once", "--target-notes", "0"][..],
        &["run", "--once", "--target-notes", "1001"],
        &["run", "--once", "--min-note-zats", "2100000000000001"],
        &["split", "--notes", "0"],
        &["split", "--notes", "1001"],
        &["split", "--min-note-zats", "2100000000000001"],
        &["status", "--min-note-zats", "2100000000000001"],
    ] {
        let out = zenvoyd(d.path(), args, "");
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(EXIT_USAGE), "{args:?}: {err}");
        assert!(err.contains(args[args.len() - 2]), "{args:?}: {err}");
        assert!(!err.contains("passphrase"), "{args:?}: {err}");
    }
    for args in [
        &[
            "run",
            "--once",
            "--target-notes",
            "1",
            "--min-note-zats",
            "0",
        ][..],
        &["run", "--once", "--min-note-zats", "2100000000000000"],
        &["run", "--once", "--target-notes", "1000"],
        &[
            "split",
            "--notes",
            "1",
            "--min-note-zats",
            "2100000000000000",
        ],
    ] {
        let out = zenvoyd(d.path(), args, "");
        assert_refused(&out, "passphrase");
    }
}

#[test]
fn tor_failure_stops_the_daemon_instead_of_falling_back_to_clearnet() {
    let d = support::data_tempdir();
    init(d.path());
    // A file where Arti's state directory must go: Tor cannot start.
    std::fs::write(d.path().join("tor"), "not a directory").unwrap();
    let out = zenvoyd(d.path(), &["--tor", "run", "--once"], &format!("{PASS}\n"));
    assert_eq!(out.status.code(), Some(EXIT_ERROR), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("tor:"), "{err}");
    assert!(!err.contains("daemon started"), "{err}");
}

#[cfg(target_os = "linux")]
#[test]
fn unlock_service_refuses_a_shared_socket_directory() {
    use std::os::unix::fs::PermissionsExt;
    // The data directory must pass unlock-service's own rule first (#127), or the refusal
    // below would be the data directory's and the socket check would go untested (I-176).
    let d = match support::scratch_data_dir() {
        Ok(d) => d,
        Err(why) if std::env::var_os("CI").is_some() => panic!(
            "no scratch directory here passes unlock-service's data-directory rule, so the \
             socket check cannot be reached: {why}; give CARGO_TARGET_TMPDIR, TMPDIR or HOME \
             a chain owned by root or the test user with no group or other write"
        ),
        Err(why) => {
            eprintln!(
                "SKIPPED (not proven here): no scratch directory passes unlock-service's \
                 data-directory rule ({why}); with CI set this fails"
            );
            return;
        }
    };
    init(d.path());
    // The socket directories sit under a 0777 directory of their own, apart from the data
    // directory, so every case is refused for that ancestor whoever runs the test and wherever
    // TMPDIR is (#111).
    let t = tempfile::tempdir().unwrap();
    let shared = t.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    for (name, mode) in [
        ("open", Some(0o755)),
        ("private", Some(0o700)),
        ("absent", None),
    ] {
        let dir = shared.join(name);
        if let Some(mode) = mode {
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let sock = dir.join("socket");
        // Empty stdin: the directory is judged before the passphrase is read, so the refusal
        // is the directory's, not a failed read.
        let out = zenvoyd(
            d.path(),
            &[
                "unlock-service",
                "--unit",
                "zenvoyd-does-not-exist.service",
                "--unlock-socket",
                sock.to_str().unwrap(),
            ],
            "",
        );
        assert_refused(&out, "refusing to hand over the passphrase");
        // Refused for a directory above it (at the latest `shared`, whoever runs this).
        assert_refused(&out, &format!("above {}:", dir.display()));
        assert!(!stderr(&out).contains("systemctl"), "{}", stderr(&out));
        assert!(!sock.exists(), "{name}: no socket may be created");
        assert_eq!(
            dir.exists(),
            mode.is_some(),
            "{name}: no socket directory is created"
        );
    }
}

/// `unlock-service` judges the data directory before it creates or touches anything in it or
/// anywhere else, and before the passphrase is read (#127): a link
/// is refused; a missing directory is refused and not created; nothing is created or changed.
#[cfg(target_os = "linux")]
#[test]
fn unlock_service_judges_the_data_directory_before_touching_it() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // Where the steps above are not trusted, that is the reason given; the rest holds anyway.
    let chain_ok = support::untrusted_step_above(t.path()).is_none();
    let target = t.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let missing = t.path().join("absent").join("testnet");
    let sock_dir = t.path().join("unlock");
    for (dir, words) in [(&link, "is a symlink"), (&missing, "does not exist")] {
        // Empty stdin: the refusal must be the data directory's, not a failed read.
        let out = zenvoyd(
            dir,
            &[
                "unlock-service",
                "--unit",
                "zenvoyd-does-not-exist.service",
                "--unlock-socket",
                sock_dir.join("socket").to_str().unwrap(),
            ],
            "",
        );
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "{words}: unlock-service changes nothing");
        assert!(
            !t.path().join("absent").exists(),
            "{words}: nothing is created"
        );
        assert!(
            !sock_dir.exists(),
            "{words}: no socket directory is created"
        );
        assert_refused(&out, "refusing to unlock the service: data directory");
        if chain_ok {
            assert_refused(&out, words);
        }
        assert_refused(&out, "ADR-0014");
        assert!(
            !stderr(&out).contains("empty passphrase"),
            "{}",
            stderr(&out)
        );
    }
}

/// #140: a child that exits before reading its stdin (as a refusing zenvoyd may) must not make
/// the stdin write panic the test. The payload is larger than any pipe buffer and the child
/// never reads, so the write is guaranteed to hit a closed pipe; the result must be reported,
/// and the child's exit status and output stay available for the assertions.
#[test]
fn stdin_feed_tolerates_a_child_that_exits_without_reading() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .arg("--help")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = support::feed_stdin(&mut child, &vec![b'x'; 4 << 20]);
    let out = child.wait_with_output().unwrap();
    assert!(
        !written,
        "a 4 MiB write to a child that never reads cannot complete"
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage"));
}

/// #140: only a broken pipe is tolerated. Any other failure of the stdin write (here a
/// descriptor that is not open for writing) still panics the test.
#[cfg(unix)]
#[test]
#[should_panic(expected = "writing the child's stdin failed")]
fn stdin_feed_panics_on_a_write_error_other_than_a_broken_pipe() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .arg("--help")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let read_only = std::fs::File::open("/dev/null").unwrap();
    child.stdin = Some(std::process::ChildStdin::from(std::os::fd::OwnedFd::from(
        read_only,
    )));
    let fed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        support::feed_stdin(&mut child, b"x")
    }));
    let _ = child.wait();
    if let Err(panic) = fed {
        std::panic::resume_unwind(panic);
    }
}

/// ADR-0036: `run` on mainnet with the default socket mode (600: no isolation) is refused before
/// the passphrase is read, and the refusal names the flag. Testnet with the same mode is not
/// refused for this reason (it goes on to read the passphrase and fails on the empty one).
#[cfg(unix)]
#[test]
fn mainnet_run_with_socket_mode_600_is_refused_without_the_unisolated_flag() {
    let d = support::data_tempdir();
    let out = zenvoyd(
        d.path(),
        &["--network", "mainnet", "--allow-mainnet", "run"],
        "",
    );
    assert_refused(&out, "--allow-unisolated-mainnet");
    let out = zenvoyd(d.path(), &["run"], "");
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!text.contains("--allow-unisolated-mainnet"), "{text}");
}

/// ADR-0036: with `--allow-unisolated-mainnet` the same `run` is not refused: it goes on to read
/// the passphrase (empty stdin: it fails there), and logs the flag's warning even when no
/// finding was overridden.
#[cfg(unix)]
#[test]
fn mainnet_run_with_the_unisolated_flag_gets_past_the_gate_and_logs_the_flag() {
    let d = support::data_tempdir();
    let out = zenvoyd(
        d.path(),
        &[
            "--network",
            "mainnet",
            "--allow-mainnet",
            "run",
            "--allow-unisolated-mainnet",
        ],
        "",
    );
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!out.status.success(), "{text}");
    assert!(!text.contains("refusing to start on mainnet"), "{text}");
    assert!(text.contains("--allow-unisolated-mainnet given"), "{text}");
}

/// ADR-0036: the flag is an option of `run` only; every other command refuses it as unknown.
#[test]
fn the_unisolated_flag_exists_only_on_run() {
    let d = support::data_tempdir();
    for args in [
        &["status", "--allow-unisolated-mainnet"][..],
        &["--allow-unisolated-mainnet", "status"][..],
        &["policy-check", "--allow-unisolated-mainnet"][..],
    ] {
        let out = zenvoyd(d.path(), args, "");
        let text = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(!out.status.success(), "{args:?}");
        assert!(text.contains("unexpected argument"), "{args:?}: {text}");
    }
}

/// #183: `policy.toml` with `expires_at` = `at` (UTC), written 0600 with a top-level key placed
/// before the domain tables.
#[cfg(unix)]
fn write_expiring_policy(dir: &Path, network: &str, at: Option<u64>) {
    use std::os::unix::fs::PermissionsExt;
    let expiry = at
        .map(|t| format!("expires_at = {}\n", zenvoy_guard::utc_string(t)))
        .unwrap_or_default();
    let pay_to = if network == "mainnet" {
        MAINNET_ADDR
    } else {
        ADDR
    };
    let text = format!(
        "network = \"{network}\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\n\
         max_payments_per_minute = 10\n{expiry}\n[domains.\"api.example.com\"]\n\
         pay_to = \"{pay_to}\"\nmax_price_zats = 50000\n"
    );
    let path = dir.join("policy.toml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// #183: `policy-check` prints the expiry: none, a future one with the days left, or a past
/// one with exit status 1. On mainnet, a policy without one gets an info line and the exit
/// status does not change.
#[cfg(unix)]
#[test]
fn policy_check_prints_the_expiry() {
    let check = |network: &str, at: Option<u64>| {
        let d = support::data_tempdir();
        write_expiring_policy(d.path(), network, at);
        let args: &[&str] = if network == "mainnet" {
            &["--network", "mainnet", "--allow-mainnet", "policy-check"]
        } else {
            &["policy-check"]
        };
        let out = zenvoyd(d.path(), args, "");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            stderr(&out),
        )
    };
    const INFO: &str = "info: no expiry set; consider expires_at for an unattended deployment";

    let (code, stdout, err) = check("testnet", None);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        stdout.contains("expires: none") && !stdout.contains(INFO),
        "{stdout}"
    );

    let (code, stdout, err) = check("mainnet", None);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        stdout.contains("expires: none") && stdout.contains(INFO),
        "{stdout}"
    );

    let at = now() + 10 * 86_400 + 3_600;
    let (code, stdout, err) = check("mainnet", Some(at));
    assert_eq!(code, Some(0), "{err}");
    let line = format!("expires: {} (in 10 days)", zenvoy_guard::utc_string(at));
    assert!(stdout.contains(&line) && !stdout.contains(INFO), "{stdout}");

    let at = now() - 60;
    let (code, stdout, err) = check("testnet", Some(at));
    assert_eq!(code, Some(EXIT_ERROR), "{stdout}");
    assert!(
        stdout.contains(&format!("expired at {}", zenvoy_guard::utc_string(at))),
        "{stdout}"
    );
    assert!(err.contains("the policy expired"), "{err}");

    // Beyond the 5-year horizon: a policy error.
    let (code, _, err) = check("testnet", Some(now() + 6 * 366 * 86_400));
    assert_eq!(code, Some(EXIT_ERROR), "{err}");
    assert!(err.contains("5 years"), "{err}");
}

/// #183: an expired policy does not stop the daemon from opening its guard (one warning), and
/// the guard refuses the payment before any network access; an expiry beyond the horizon is
/// refused at start.
#[cfg(unix)]
#[test]
fn an_expired_policy_opens_and_refuses_before_the_network() {
    let d = support::data_tempdir();
    init(d.path());
    write_expiring_policy(d.path(), "testnet", Some(now() - 60));
    accept(d.path());
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "denied: the policy expired");
    assert_eq!(
        stderr(&out)
            .matches("all payments and fetches are refused")
            .count(),
        1,
        "one start warning: {}",
        stderr(&out)
    );
    let ledger = std::fs::read_to_string(d.path().join("ledger.jsonl")).unwrap();
    assert!(
        ledger.contains("\"policy_expired\"") && !ledger.contains("\"kind\":\"reserve\""),
        "{ledger}"
    );

    write_expiring_policy(d.path(), "testnet", Some(now() + 6 * 366 * 86_400));
    let out = send(d.path(), "https://api.example.com/data", ADDR, "1000");
    assert_refused(&out, "5 years");
}
