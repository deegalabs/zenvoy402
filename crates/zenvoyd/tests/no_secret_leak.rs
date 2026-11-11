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
