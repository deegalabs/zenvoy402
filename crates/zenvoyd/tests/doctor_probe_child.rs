//! The doctor's probe child and the probe checks, run unprivileged against the built binary
//! (ADR-0028). Without root the child cannot switch identity and must say so; the doctor run
//! as a normal user must leave every probe check NOT CHECKED.
#![allow(clippy::unwrap_used)]
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_zenvoyd");

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().nth(1).map(|e| e == "0"))
        .unwrap()
}

/// Sends one spec line to `zenvoyd doctor --probe-child` and returns (every output line,
/// exit code).
fn child_with(spec: &str) -> (Vec<String>, Option<i32>) {
    let mut child = Command::new(BIN)
        .args(["doctor", "--probe-child"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(spec.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    drop(stdin);
    let lines: Vec<String> = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(Result::unwrap)
        .collect();
    (lines, child.wait().unwrap().code())
}

#[test]
fn the_probe_child_without_root_refuses_to_run_probes() {
    if is_root() {
        return; // the root engine test covers this case
    }
    let spec = r#"{"uid":54320,"gid":54320,"groups":[54320,54321],"probes":[{"path":"/","access":"exec"}]}"#;
    let (lines, code) = child_with(spec);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(v["state"], "refused");
    assert!(
        v["reason"]
            .as_str()
            .unwrap()
            .starts_with("cannot switch identity: setgroups"),
        "{v}"
    );
    assert_eq!(code, Some(4));
}

#[test]
fn the_probe_child_refuses_root_as_a_target_and_bad_specs() {
    for (spec, why) in [
        (
            r#"{"uid":0,"gid":0,"groups":[],"probes":[]}"#,
            "refusing uid 0 or gid 0",
        ),
        (
            r#"{"uid":54320,"gid":0,"groups":[],"probes":[]}"#,
            "refusing uid 0 or gid 0",
        ),
        ("not json", "spec is not JSON"),
        (
            r#"{"uid":54320,"gid":54320,"groups":[],"probes":[{"path":"rel","access":"read"}]}"#,
            "not absolute",
        ),
    ] {
        let (lines, code) = child_with(spec);
        assert_eq!(lines.len(), 1, "{spec}: {lines:?}");
        let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(v["state"], "refused", "{spec}");
        assert!(v["reason"].as_str().unwrap().contains(why), "{spec}: {v}");
        assert_eq!(code, Some(4));
    }
}

#[test]
fn the_doctor_as_a_normal_user_leaves_every_probe_check_not_checked() {
    if is_root() {
        return;
    }
    let out = Command::new(BIN)
        .args([
            "--socket",
            "/run/zenvoy/zenvoyd.sock",
            "--dir",
            "/var/lib/zenvoy/testnet",
            "doctor",
            "--agent-user",
            "nobody",
            "--json",
        ])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    // 3 on a native host; 1 on WSL, where PLAT-01 fails. Never 0.
    assert!(matches!(out.status.code(), Some(1 | 3)), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let probe_ids = [
        "PROBE-01", "PROBE-02", "ACCT-08", "ACCT-09", "ACCT-10", "ACCT-11", "FILE-05", "SOCK-02",
        "OPER-03", "OPER-04",
    ];
    for c in v["checks"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        if probe_ids.contains(&id) {
            assert_eq!(c["status"], "not_checked", "{id}: {c}");
            assert!(
                ["needs_root", "precondition_plat02", "not_built"]
                    .contains(&c["reason_code"].as_str().unwrap()),
                "{id}: {c}"
            );
        }
    }
    let seen: Vec<&str> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    for id in probe_ids {
        assert!(seen.contains(&id), "{id} missing");
    }
}
