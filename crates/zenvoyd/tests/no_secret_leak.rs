//! Adversarial test (threat model A1/A9): running `zenvoyd init` must never expose the
//! mnemonic in stdout, stderr, or any file other than the encrypted keystore, and the
//! passphrase must not be accepted from the environment.

// Test-only helpers: panicking on setup failure is the desired behavior.
#![allow(clippy::unwrap_used)]

use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use zenvoy_keystore::{Passphrase, KEYSTORE_FILE};

const PASS: &str = "integration test passphrase";

fn run_init(dir: &Path, stdin: &str, extra_env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenvoyd"));
    cmd.args(["--dir", dir.to_str().unwrap(), "init"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn all_files_except_keystore(dir: &Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for entry in walk(dir) {
        if entry.file_name().and_then(|n| n.to_str()) != Some(KEYSTORE_FILE) {
            out.push(std::fs::read(&entry).unwrap());
        }
    }
    out
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files.extend(walk(&p));
        } else {
            files.push(p);
        }
    }
    files
}

#[test]
fn init_never_reveals_mnemonic() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_init(dir.path(), &format!("{PASS}\n{PASS}\n"), &[]);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let phrase = zenvoy_keystore::reveal_mnemonic(
        &dir.path().join(KEYSTORE_FILE),
        &Passphrase::new(PASS.into()),
    )
    .unwrap();
    let words: Vec<&str> = phrase.split_whitespace().collect();
    assert_eq!(words.len(), 24);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Any run of 3 consecutive mnemonic words in output would be a leak.
    for w in words.windows(3) {
        let needle = w.join(" ");
        assert!(
            !stdout.contains(&needle) && !stderr.contains(&needle),
            "mnemonic leaked to process output"
        );
    }
    assert!(
        !stdout.contains(PASS) && !stderr.contains(PASS),
        "passphrase leaked to process output"
    );

    for content in all_files_except_keystore(dir.path()) {
        let text = String::from_utf8_lossy(&content);
        for w in words.windows(3) {
            assert!(!text.contains(&w.join(" ")), "mnemonic leaked to a file");
        }
    }
}

#[test]
fn passphrase_is_not_read_from_environment() {
    let dir = tempfile::tempdir().unwrap();
    // Empty stdin + passphrase-looking env vars: init must fail rather than pick them up.
    let out = run_init(
        dir.path(),
        "",
        &[
            ("ZENVOY_PASSPHRASE", PASS),
            ("ZENVOY_KEYSTORE_PASSPHRASE", PASS),
            ("PASSPHRASE", PASS),
        ],
    );
    assert!(
        !out.status.success(),
        "init must not succeed without a typed passphrase"
    );
    assert!(!dir.path().join(KEYSTORE_FILE).exists());
}

#[test]
fn backup_refuses_non_terminal_stdout() {
    let dir = tempfile::tempdir().unwrap();
    assert!(run_init(dir.path(), &format!("{PASS}\n{PASS}\n"), &[])
        .status
        .success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args(["--dir", dir.path().to_str().unwrap(), "backup"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASS}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    let phrase = zenvoy_keystore::reveal_mnemonic(
        &dir.path().join(KEYSTORE_FILE),
        &Passphrase::new(PASS.into()),
    )
    .unwrap();
    let first3: Vec<&str> = phrase.split_whitespace().take(3).collect();
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&first3.join(" ")));
}

#[test]
fn mismatched_passphrases_create_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_init(dir.path(), &format!("{PASS}\n{PASS}x\n"), &[]);
    assert!(!out.status.success());
    assert!(!dir.path().join(KEYSTORE_FILE).exists());
}

#[cfg(unix)]
#[test]
fn data_dir_and_keystore_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    assert!(run_init(&data, &format!("{PASS}\n{PASS}\n"), &[])
        .status
        .success());
    assert_eq!(
        std::fs::metadata(&data).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(data.join(KEYSTORE_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

/// A pseudo-terminal pair: (master, slave). The slave stands in for a terminal.
#[cfg(unix)]
fn pty() -> (std::fs::File, std::fs::File) {
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    use std::os::unix::ffi::OsStrExt;
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::ffi::OsStr::from_bytes(name.to_bytes()))
        .unwrap();
    (std::fs::File::from(master), slave)
}

/// ZV-A14-3: a container's pty is sent to the log driver, so `backup` refuses there unless
/// the operator acknowledges it, and it needs a terminal on stdin as well as stdout. The
/// refusal comes before any passphrase prompt and before the keystore is read.
#[cfg(unix)]
#[test]
fn backup_refuses_in_a_container_and_without_a_terminal_on_stdin() {
    let dir = tempfile::tempdir().unwrap();
    assert!(run_init(dir.path(), &format!("{PASS}\n{PASS}\n"), &[])
        .status
        .success());
    let run = |container: bool, stdin_is_tty: bool| {
        let (_master, slave) = pty();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenvoyd"));
        cmd.args(["--dir", dir.path().to_str().unwrap(), "backup"])
            .env_remove("container")
            .stdout(slave.try_clone().unwrap())
            .stderr(Stdio::piped());
        if container {
            cmd.env("container", "podman");
        }
        cmd.stdin(if stdin_is_tty {
            Stdio::from(slave)
        } else {
            Stdio::null()
        });
        cmd.output().unwrap()
    };
    let in_container = run(true, true);
    assert!(!in_container.status.success());
    let err = String::from_utf8_lossy(&in_container.stderr);
    assert!(err.contains("inside a container"), "{err}");
    assert!(
        !err.contains("Keystore passphrase"),
        "no prompt first: {err}"
    );
    let no_stdin_tty = run(false, false);
    assert!(!no_stdin_tty.status.success());
    let err = String::from_utf8_lossy(&no_stdin_tty.stderr);
    assert!(
        err.contains("stdin and stdout must both be a terminal"),
        "{err}"
    );
}

/// ZV-B5R-3: the production default. The binary, started without `--log-payment-detail`,
/// writes the fixed marker where a refusal would name the host; with the flag it names it. (The unit
/// tests pin the switch per thread; this one proves the process starts with it off.)
#[test]
fn the_binary_starts_with_payment_detail_off() {
    let dir = tempfile::tempdir().unwrap();
    assert!(run_init(dir.path(), &format!("{PASS}\n{PASS}\n"), &[])
        .status
        .success());
    let send = |flag: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenvoyd"));
        cmd.args(["--dir", dir.path().to_str().unwrap()]);
        if flag {
            cmd.arg("--log-payment-detail");
        }
        cmd.args([
            "send",
            "--url",
            "https://unlisted-b5.example/pathsecret-9?token=QUERYSECRET",
            "--to",
            "utest1notapinnedaddress",
            "--zats",
            "123457",
        ])
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{PASS}\n").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let default = send(false);
    let line = default
        .lines()
        .find(|l| l.contains("guard denied payment"))
        .unwrap_or_else(|| panic!("no denial line:\n{default}"));
    // #88: the host, amount and refusal text print the fixed marker, never a tag.
    assert!(line.contains("<redacted>"), "{line}");
    assert!(!line.contains("<redacted:"), "{line}");
    for needle in ["unlisted-b5", "pathsecret", "QUERYSECRET", "123457"] {
        assert!(
            !line.contains(needle),
            "default log line carries {needle}: {line}"
        );
    }
    // RUST_LOG=debug reached the dependencies too; none of their lines names the host.
    assert!(
        !default
            .lines()
            .any(|l| l.contains("unlisted-b5") && !l.contains("Error")),
        "{default}"
    );
    let detail = send(true);
    assert!(
        detail
            .lines()
            .any(|l| l.contains("guard denied payment") && l.contains("unlisted-b5.example")),
        "{detail}"
    );
}

/// ZV-A14-5, ZV-B5R-5: `run` turns the terminal's echo off once the passphrase is read and
/// puts it back when the daemon exits. The daemon runs in its own session with a pseudo-
/// terminal as its controlling terminal (as a container with `tty: true` does), against a
/// "lightwalletd" that accepts the connection and never answers. A line typed after unlock
/// is discarded on exit (it would otherwise reach the shell). Linux only: it needs `setsid`
/// from util-linux, which macOS does not ship.
#[cfg(target_os = "linux")]
#[test]
fn run_turns_terminal_echo_off_and_restores_it_on_exit() {
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
    use std::io::Read;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    assert!(run_init(dir.path(), &format!("{PASS}\n{PASS}\n"), &[])
        .status
        .success());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let (master, slave) = pty();
    let mut modes = tcgetattr(&slave).unwrap();
    modes.local_modes.insert(LocalModes::ECHO);
    tcsetattr(&slave, OptionalActions::Now, &modes).unwrap();

    let mut child = Command::new("setsid")
        .args(["--ctty", "--wait", env!("CARGO_BIN_EXE_zenvoyd")])
        .args(["--dir", dir.path().to_str().unwrap()])
        .args(["--server", &format!("https://127.0.0.1:{port}"), "run"])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();

    let seen = Arc::new(Mutex::new(String::new()));
    let reader = {
        let seen = seen.clone();
        let mut master = master.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok(n) = master.read(&mut buf) {
                if n == 0 {
                    break;
                }
                seen.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        })
    };
    let snapshot = || seen.lock().unwrap().clone();
    let wait_for = |needle: &str| {
        let t = Instant::now();
        while !snapshot().contains(needle) {
            assert!(
                t.elapsed() < Duration::from_secs(90),
                "no {needle:?} in: {:?}",
                snapshot()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    wait_for("Keystore passphrase");
    (&master).write_all(format!("{PASS}\n").as_bytes()).unwrap();
    wait_for("terminal echo is off");
    assert!(
        !tcgetattr(&slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO),
        "echo is still on after unlock"
    );
    // A line typed now (an operator typing the passphrase again) waits in the input queue.
    (&master).write_all(b"typed-after-unlock\n").unwrap();
    // Hold the connection open until the daemon is in its connect, then let it fail.
    let t = Instant::now();
    let mut held = vec![];
    while held.is_empty() && t.elapsed() < Duration::from_secs(60) {
        if let Ok((c, _)) = listener.accept() {
            held.push(c);
        } else {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert!(!held.is_empty(), "the daemon never connected");
    drop(held);
    drop(listener);
    let t = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if t.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            panic!("daemon did not exit; it printed {:?}", snapshot());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        tcgetattr(&slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO),
        "echo was not restored on exit"
    );
    let mut fds = [PollFd::new(&slave, PollFlags::IN)];
    assert_eq!(
        poll(
            &mut fds,
            Some(&rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 200_000_000
            })
        )
        .unwrap(),
        0,
        "input typed after unlock is still queued for the shell"
    );
    // The reader thread blocks on the master while the test holds the slave; it ends with
    // the test process, so it is not joined.
    drop(reader);
}

/// ZV-B5R-10: the dependency cap is wired into the real process. With `RUST_LOG=debug` the
/// daemon connects to a local "lightwalletd"; hyper and tonic name the destination at debug.
/// With payment detail on the destination shows (so the test cannot pass by never
/// connecting); with it off no line carries it.
#[test]
fn the_binary_caps_dependency_lines_while_payment_detail_is_off() {
    let dir = tempfile::tempdir().unwrap();
    assert!(run_init(dir.path(), &format!("{PASS}\n{PASS}\n"), &[])
        .status
        .success());
    let run = |flag: bool| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenvoyd"));
        cmd.args(["--dir", dir.path().to_str().unwrap()]);
        if flag {
            cmd.arg("--log-payment-detail");
        }
        cmd.args([
            "--server",
            &format!("https://127.0.0.1:{port}"),
            "run",
            "--once",
        ])
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{PASS}\n").as_bytes())
            .unwrap();
        // Close every connection so the daemon fails and exits.
        let t = std::time::Instant::now();
        let mut held = vec![];
        while child.try_wait().unwrap().is_none() && t.elapsed().as_secs() < 90 {
            if let Ok((c, _)) = listener.accept() {
                held.push(c);
                std::thread::sleep(std::time::Duration::from_millis(500));
                held.clear();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        let out = child.wait_with_output().unwrap();
        (port, String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (port, with_detail) = run(true);
    assert!(
        with_detail.contains(&port.to_string()),
        "control: no dependency line names the destination, so this test would prove nothing:\n{with_detail}"
    );
    let (port, capped) = run(false);
    assert!(
        !capped
            .lines()
            .any(|l| l.contains(&port.to_string()) && !l.contains("Error")),
        "a dependency line names the destination:\n{capped}"
    );
}
