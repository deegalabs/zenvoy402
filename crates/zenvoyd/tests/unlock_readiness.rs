//! Issue #89 / ADR-0027 against the real binary, without systemd or root:
//! - the daemon sends READY=1 only once it is serving locally (wallet opened, guard reconciled),
//!   never before a local failure that stops it;
//! - a passphrase piped on stdin leaves no copy in the process memory once it was used.
#![cfg(target_os = "linux")]
// Test-only helpers: panicking on setup failure is the desired behavior.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::{
    net::TcpListener,
    os::unix::{fs::FileExt, net::UnixDatagram},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Long enough for a debug build under load; a hung child fails the test, it is never a pass.
const WAIT: Duration = Duration::from_secs(300);

fn init(dir: &Path, pass: &str) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args(["--dir", dir.to_str().unwrap(), "init"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    support::feed_stdin(&mut child, format!("{pass}\n{pass}\n").as_bytes());
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `zenvoyd run` with the passphrase piped on stdin and `NOTIFY_SOCKET` pointing at `notify`.
fn run(dir: &Path, server: &str, notify: &Path, pass: &str) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args(["--dir", dir.to_str().unwrap(), "--server", server, "run"])
        .env("NOTIFY_SOCKET", notify)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    support::feed_stdin(&mut child, format!("{pass}\n").as_bytes());
    child
}

fn wait_exit(mut child: Child) -> std::process::Output {
    let deadline = Instant::now() + WAIT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("TIMEOUT: zenvoyd run did not exit");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

/// Occurrences of `needle` in the writable mappings (heap, stacks, .data) of a child process.
/// A parent may read its child's memory under Yama ptrace_scope 0 and 1.
fn count_in_memory(pid: u32, needle: &[u8]) -> usize {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut count = 0;
    const CHUNK: u64 = 1 << 20;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !perms.starts_with("rw") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let start = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        let mut at = start;
        while at < end {
            // Overlap chunks so a match across a boundary is seen once.
            let len = (end - at).min(CHUNK + needle.len() as u64 - 1) as usize;
            let mut buf = vec![0u8; len];
            match mem.read_at(&mut buf, at) {
                Ok(n) => {
                    let buf = &buf[..n];
                    count += buf
                        .windows(needle.len())
                        .enumerate()
                        .filter(|(i, w)| *w == needle && (*i as u64) < CHUNK)
                        .count();
                }
                Err(_) => break, // unreadable region (guard page): skip the rest of it
            }
            at += CHUNK;
        }
    }
    count
}

#[test]
fn ready_is_not_sent_before_a_local_failure_stops_the_daemon() {
    let d = support::data_tempdir();
    let pass = "readiness test passphrase";
    init(d.path(), pass);
    // A wallet database that cannot be opened: the daemon must stop before it says READY.
    std::fs::write(d.path().join("wallet.sqlite"), b"not a sqlite database").unwrap();
    let sock = d.path().join("notify");
    let rx = UnixDatagram::bind(&sock).unwrap();
    rx.set_nonblocking(true).unwrap();
    let out = wait_exit(run(d.path(), "https://127.0.0.1:9", &sock, pass));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    // The stop is the wallet's, after the unlock: a daemon that never read the passphrase
    // also exits without READY and would prove nothing.
    assert!(err.contains("wallet database error"), "{err}");
    let mut buf = [0u8; 64];
    match rx.recv(&mut buf) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!(
            "READY sent by a daemon that stopped during start: {other:?} {:?}",
            String::from_utf8_lossy(&buf)
        ),
    }
}

// A pending-payment store that fails its integrity check stops the start before READY, and
// the error names the command that moves it aside (ADR-0030).
#[test]
fn a_pending_store_that_fails_its_check_stops_the_start_before_ready() {
    use std::os::unix::fs::PermissionsExt;
    let d = support::data_tempdir();
    let pass = "pending refusal test passphrase";
    init(d.path(), pass);
    let file = d.path().join("pending.json");
    std::fs::write(&file, b"{\"format\":\"zenvoy-pending-v2\"}\nnot-a-mac\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let sock = d.path().join("notify");
    let rx = UnixDatagram::bind(&sock).unwrap();
    rx.set_nonblocking(true).unwrap();
    let out = wait_exit(run(d.path(), "https://127.0.0.1:9", &sock, pass));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("pending discard"), "{err}");
    let mut buf = [0u8; 64];
    match rx.recv(&mut buf) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!(
            "READY sent by a daemon that refused its pending store: {other:?} {:?}",
            String::from_utf8_lossy(&buf)
        ),
    }
    assert!(file.exists(), "the refused file is left for the operator");
}

#[test]
fn ready_is_sent_and_no_piped_passphrase_copy_stays_in_memory() {
    let d = support::data_tempdir();
    // Unique, so a match can only be this run's passphrase.
    let pass = format!(
        "memscan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    init(d.path(), &pass);
    // The keystore opens with the piped passphrase, checked without the binary: an unlocked
    // daemon below then had to read it, so a count of zero is not a passphrase never read.
    zenvoy_keystore::reveal_mnemonic(
        &d.path().join(zenvoy_keystore::KEYSTORE_FILE),
        &zenvoy_keystore::Passphrase::new(pass.clone()),
    )
    .expect("the keystore does not open with the piped passphrase");
    let sock = d.path().join("notify");
    let rx = UnixDatagram::bind(&sock).unwrap();
    rx.set_read_timeout(Some(WAIT)).unwrap();
    // A "lightwalletd" that accepts TCP and never answers: the daemon stays in the TLS
    // handshake, after the unlock, for as long as the test needs.
    let lwd = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("https://{}", lwd.local_addr().unwrap());
    let mut child = run(d.path(), &server, &sock, &pass);

    let mut buf = [0u8; 64];
    let n = rx.recv(&mut buf).expect("no READY from the daemon");
    assert_eq!(&buf[..n], b"READY=1\nSTATUS=unlocked\n");
    lwd.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + WAIT;
    let _held = loop {
        match lwd.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("daemon exited before connecting: {status}");
                }
                assert!(Instant::now() < deadline, "daemon never connected");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("{e}"),
        }
    };

    let copies = count_in_memory(child.id(), pass.as_bytes());
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        copies, 0,
        "the piped passphrase is still in the daemon's memory"
    );
}

// `zenvoyd run` checks the pending-payment store against the ledger before it says READY, and
// starts the sweep task that rewrites the store every interval (ADR-0030). The task's debug
// line, every `--interval 1` s while the daemon waits on lightwalletd, shows it runs.
#[test]
fn the_running_daemon_checks_the_pending_store_and_starts_its_sweep() {
    let d = support::data_tempdir();
    let pass = "pending sweep test passphrase";
    init(d.path(), pass);
    let sock = d.path().join("notify");
    let rx = UnixDatagram::bind(&sock).unwrap();
    rx.set_read_timeout(Some(WAIT)).unwrap();
    let lwd = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("https://{}", lwd.local_addr().unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args([
            "--dir",
            d.path().to_str().unwrap(),
            "--server",
            &server,
            "run",
            "--interval",
            "1",
        ])
        .env("NOTIFY_SOCKET", &sock)
        .env("RUST_LOG", "info,zenvoyd=debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    support::feed_stdin(&mut child, format!("{pass}\n").as_bytes());
    let stderr = child.stderr.take().unwrap();
    let (tx, lines) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut buf = [0u8; 64];
    let n = rx.recv(&mut buf).expect("no READY from the daemon");
    assert_eq!(&buf[..n], b"READY=1\nSTATUS=unlocked\n");
    let deadline = Instant::now() + WAIT;
    let mut seen = Vec::new();
    let swept = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) => {
                let done = line.contains("pending-payment store swept");
                seen.push(line);
                if done {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    let log = seen.join("\n");
    assert!(swept, "no sweep line from the running daemon:\n{log}");
    let check = seen
        .iter()
        .position(|l| l.contains("pending-payment startup check; no entry removed"))
        .unwrap_or_else(|| panic!("no startup check line:\n{log}"));
    let sweep = seen
        .iter()
        .position(|l| l.contains("pending-payment store swept"))
        .unwrap();
    assert!(check < sweep, "{log}");
}
