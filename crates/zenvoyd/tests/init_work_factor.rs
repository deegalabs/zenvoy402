//! `zenvoyd init` tells the operator which scrypt work factor the new keystore uses.

// Test-only helpers: panicking on setup failure is the desired behavior.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::{
    io::Write,
    process::{Command, Stdio},
};

const PASS: &str = "integration test passphrase";

#[test]
fn init_reports_the_work_factor_written_to_the_keystore() {
    let dir = support::data_tempdir();
    let mut child = Command::new(env!("CARGO_BIN_EXE_zenvoyd"))
        .args(["--dir", dir.path().to_str().unwrap(), "init"])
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
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{err}");

    let header = std::fs::read(dir.path().join("keystore.age")).unwrap();
    let text = String::from_utf8_lossy(&header[..header.len().min(512)]).into_owned();
    let stanza = text.lines().find(|l| l.starts_with("-> scrypt ")).unwrap();
    let factor = stanza.split_whitespace().nth(3).unwrap();
    assert!(
        err.contains(&format!("scrypt N=2^{factor}")),
        "init output does not show the scrypt factor {factor}: {err}"
    );
}
