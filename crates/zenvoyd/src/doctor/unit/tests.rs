//! One PASS, one FAIL and one NOT CHECKED fixture per unit and trust check, plus the parsers.

use super::*;
use crate::doctor::{
    probe::Access,
    run,
    sys::FakeSys,
    tests::{
        by_id, reference, reference_argv, show_key, unit_show, BINARY, MAIN_PID, UNIT, UNIT_FILE,
        UNIT_PATH,
    },
    Report, Status,
};

fn go(s: &FakeSys, o: &Options) -> Report {
    run(s, o, "linux")
}

fn st(r: &Report, id: &str) -> Status {
    by_id(r, id).status
}

/// Status and reason code together, so a status flip with the same code is caught.
fn code(r: &Report, id: &str) -> String {
    let c = by_id(r, id);
    let tag = match c.status {
        Status::Pass => "PASS",
        Status::Fail => "FAIL",
        Status::NotChecked => "NC",
    };
    format!("{tag}:{}", c.reason_code)
}

/// The reference host with the unit's `systemctl show` output changed.
fn with_show(over: &[(&str, Option<&str>)]) -> (FakeSys, Options) {
    let (mut s, o) = reference();
    s.run_ok(&show_key(&show_args(UNIT)), 0, &unit_show(over));
    (s, o)
}

fn exec_line(argv: &str, tail: &str) -> String {
    format!("{{ path={BINARY} ; argv[]={argv} ; {tail} ; start_time=[n/a] ; stop_time=[n/a] ; pid={MAIN_PID} ; code=(null) ; status=0/0 }}")
}

/// The reference host with different `ExecStart` words in `systemctl show` only (the unit file
/// and the running process keep their own).
fn with_show_argv(argv: &str) -> (FakeSys, Options) {
    with_show(&[
        ("ExecStart", Some(&exec_line(argv, "ignore_errors=no"))),
        ("ExecStartEx", Some(&exec_line(argv, "flags="))),
    ])
}

/// The reference host with different `ExecStart` words in `systemctl show` and in the unit file
/// (the running process keeps its own).
fn with_argv(argv: &str) -> (FakeSys, Options) {
    let (mut s, o) = with_show_argv(argv);
    let file = UNIT_FILE
        .lines()
        .map(|l| {
            if l.starts_with("ExecStart=") {
                format!("ExecStart={argv}")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    s.file(UNIT_PATH, 0, 0, 0o644, &file);
    (s, o)
}

const UNIT_IDS: &[&str] = &[
    "TRUST-01", "TRUST-02", "UNIT-01", "UNIT-02", "UNIT-03", "UNIT-04", "UNIT-05", "AGNT-02",
];

#[test]
fn the_reference_unit_passes_every_unit_and_trust_check() {
    let (s, o) = reference();
    let r = go(&s, &o);
    for id in UNIT_IDS {
        assert_eq!(st(&r, id), Status::Pass, "{id}: {}", by_id(&r, id).reason);
    }
}

#[test]
fn the_unit_supplies_the_data_dir_socket_and_service_account() {
    let (s, mut o) = reference();
    o.dir = None;
    o.socket = None;
    o.service_user = None;
    let r = go(&s, &o);
    for c in &r.checks {
        if !crate::doctor::tests::NOT_BUILT.contains(&c.def.id) {
            assert_eq!(c.status, Status::Pass, "{}: {}", c.def.id, c.reason);
        }
    }
    let fact = |k: &str| {
        r.facts
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert!(fact("data dir checked").contains("from the unit's ExecStart"));
    assert!(fact("service account").contains("from the unit's User="));
    assert!(fact("network (from the unit)").starts_with("testnet (default)"));
}

#[test]
fn no_unit_leaves_every_unit_check_not_checked() {
    let (s, mut o) = reference();
    o.unit = None;
    let r = go(&s, &o);
    for id in [
        "TRUST-01", "UNIT-01", "UNIT-02", "UNIT-03", "UNIT-04", "UNIT-05", "AGNT-02",
    ] {
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
    }
    assert_eq!(code(&r, "UNIT-02"), "NC:no_unit");
    assert!(!s.calls.borrow().iter().any(|c| c.starts_with(SYSTEMCTL)));
    // TRUST-02 does not need the unit.
    assert_eq!(st(&r, "TRUST-02"), Status::Pass);
}

#[test]
fn an_untrusted_or_failing_systemctl_is_never_run_or_never_replaced() {
    let (mut s, o) = reference();
    s.file(SYSTEMCTL, 1000, 1000, 0o755, "");
    let r = go(&s, &o);
    assert!(!s.calls.borrow().iter().any(|c| c.starts_with(SYSTEMCTL)));
    assert_eq!(code(&r, "UNIT-02"), "NC:tool_untrusted");
    let (mut s, o) = reference();
    s.run_err(&show_key(&show_args(UNIT)), SysError::Timeout);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:systemctl_failed");
    let (mut s, o) = reference();
    s.run_ok(&show_key(&show_args(UNIT)), 1, "");
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:systemctl_failed");
}

#[test]
fn a_unit_that_is_not_loaded_is_not_checked() {
    let (s, o) = with_show(&[("LoadState", Some("not-found")), ("FragmentPath", Some(""))]);
    let r = go(&s, &o);
    for id in [
        "UNIT-01", "UNIT-02", "UNIT-03", "UNIT-04", "UNIT-05", "TRUST-01",
    ] {
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
    }
    assert_eq!(code(&r, "UNIT-02"), "NC:unit_not_loaded");
}

// ---- parsers ----

#[test]
fn the_show_parser_refuses_what_it_does_not_understand() {
    assert!(Props::parse("Id=x\nno equals sign\n").is_err());
    assert!(Props::parse("Id=x\nUser=a\nUser=b\n").is_err());
    assert!(Props::parse("Id=x\nbad key=1\n").is_err());
    let p = Props::parse("Id=x\nExecStart=a\nExecStart=b\nEnvironment=\n").unwrap();
    assert_eq!(p.all("ExecStart").len(), 2);
    assert_eq!(p.one("Environment"), Ok(""));
    assert!(p.one("ExecStart").is_err());
    assert!(p.one("Missing").is_err());
    // The always-present property must be there.
    let (mut s, o) = reference();
    s.run_ok(&show_key(&show_args(UNIT)), 0, "User=zenvoy\n");
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:unparseable");
}

#[test]
fn exec_values_parse_word_by_word_or_not_at_all() {
    let argv = reference_argv().join(" ");
    let e = parse_exec(&exec_line(&argv, "flags="), true).unwrap();
    assert_eq!(e.path, BINARY);
    assert_eq!(e.argv, reference_argv());
    assert_eq!(e.flags.as_deref(), Some(""));
    let e = parse_exec(&exec_line(&argv, "ignore_errors=no"), false).unwrap();
    assert_eq!(e.flags, None);
    let e = parse_exec(&exec_line(&argv, "flags=privileged ignore-failure"), true).unwrap();
    assert_eq!(e.flags.as_deref(), Some("privileged ignore-failure"));
    for bad in [
        format!("{BINARY} --dir \"/var/lib/a b\" run"),
        format!("{BINARY} --dir /x\\ y run"),
        format!("{BINARY} --dir $DIR run"),
        format!("{BINARY}  --dir /x run"),
        format!("{BINARY} --dir /x ; run"),
    ] {
        assert!(
            parse_exec(&exec_line(&bad, "flags="), true).is_err(),
            "{bad}"
        );
    }
    assert!(parse_exec("garbage", false).is_err());
    // A field of the other form is refused.
    assert!(parse_exec(&exec_line(&argv, "flags="), false).is_err());
    assert!(parse_exec(&exec_line(&argv, "ignore_errors=no"), true).is_err());
    // A footer with a field missing or out of order is refused.
    let short = format!("{{ path={BINARY} ; argv[]={argv} ; flags= ; start_time=[n/a] ; pid=1 ; code=(null) ; status=0/0 }}");
    assert!(parse_exec(&short, true).is_err());
}

fn words(s: &str) -> Vec<String> {
    s.split(' ').map(str::to_string).collect()
}

#[test]
fn exec_arguments_follow_the_per_argument_table() {
    let ok = parse_args(&reference_argv()[1..]);
    assert!(ok.findings.is_empty(), "{:?}", ok.findings);
    assert!(!ok.mode_600);
    assert_eq!(ok.get("--dir"), Some("/var/lib/zenvoy/testnet"));
    // Operator choices are facts, not differences.
    let a = parse_args(&words(
        "--dir=/srv/z --socket /run/zenvoy/zenvoyd.sock --tor --network testnet run --socket-mode 660 --interval 30 --extra-root-ca /etc/zenvoy/ca.pem",
    ));
    assert!(a.findings.is_empty(), "{:?}", a.findings);
    assert_eq!(a.get("--dir"), Some("/srv/z"));
    let fails = |s: &str| -> Vec<&'static str> {
        parse_args(&words(s))
            .findings
            .iter()
            .map(|f| f.code)
            .collect()
    };
    let base = "--dir /d --socket /s/x.sock run --socket-mode 660";
    assert_eq!(fails(&format!("{base} --once")), vec!["forbidden_argument"]);
    assert_eq!(
        fails(&format!("{base} --log-payment-detail")),
        vec!["unknown_argument"]
    );
    assert_eq!(fails(&format!("{base} extra")), vec!["unexpected_argument"]);
    assert_eq!(
        fails("--dir /d --socket /s/x.sock --socket-mode 660 run"),
        vec!["before_subcommand"]
    );
    assert_eq!(
        fails("--dir /d --socket /s/x.sock run"),
        vec!["argument_differs"]
    );
    assert_eq!(
        fails("--dir /d run --socket-mode 660"),
        vec!["missing_argument"]
    );
    assert_eq!(
        fails("--dir d --socket /s/x.sock run --socket-mode 660"),
        vec!["argument_differs"]
    );
    assert_eq!(
        fails("--dir /d --socket /s/x.sock status"),
        vec!["unexpected_argument", "not_run", "argument_differs"]
    );
    assert_eq!(fails(&format!("{base} --interval")), vec!["missing_value"]);
    assert_eq!(
        fails(&format!("{base} --tor=yes")),
        vec!["unexpected_value"]
    );
    assert_eq!(
        fails(&format!("{base} --dir /e")),
        vec!["repeated_argument"]
    );
    assert_eq!(
        fails("--dir /d --socket /s/x.sock --network mainnet2 run --socket-mode 660"),
        vec!["argument_differs"]
    );
    let a = parse_args(&words("--dir /d --socket /s/x.sock run --socket-mode 600"));
    assert!(a.mode_600);
    assert_eq!(a.findings.len(), 1);
}

/// #141, I-184: the run flags the daemon bounds at parse time are judged with the same
/// bounds: a value `zenvoyd run` refuses at start is FAIL, one it accepts passes, and
/// `--max-response-bytes` (#122), `--target-notes` and `--min-note-zats` (#146) are in the table.
#[test]
fn bounded_run_flags_are_judged_with_the_daemons_bounds() {
    let fails = |s: &str| -> Vec<&'static str> {
        parse_args(&words(s))
            .findings
            .iter()
            .map(|f| f.code)
            .collect()
    };
    let base = "--dir /d --socket /s/x.sock run --socket-mode 660";
    for ok in [
        "--max-wait 0",
        "--max-wait 3600",
        "--interval 1",
        "--interval=3600",
        "--shutdown-wait 0",
        "--shutdown-wait 3600",
        "--max-response-bytes 65536",
        "--max-response-bytes 33554432",
        "--target-notes 1",
        "--target-notes=1000",
        "--min-note-zats 0",
        "--min-note-zats 2100000000000000",
    ] {
        assert!(fails(&format!("{base} {ok}")).is_empty(), "{ok} was FAIL");
    }
    for bad in [
        "--max-wait 3601",
        "--max-wait=18446744073709551615",
        "--interval 0",
        "--interval 3601",
        "--shutdown-wait 3601",
        "--max-response-bytes 65535",
        "--max-response-bytes 33554433",
        "--max-wait abc",
        "--target-notes 0",
        "--target-notes 1001",
        "--target-notes=18446744073709551615",
        "--target-notes 18446744073709551616",
        "--min-note-zats 2100000000000001",
        "--min-note-zats=18446744073709551615",
    ] {
        assert_eq!(
            fails(&format!("{base} {bad}")),
            vec!["argument_out_of_range"],
            "{bad}"
        );
    }
    assert_eq!(
        fails("--dir /d --socket /s/x.sock --max-wait 5 run --socket-mode 660"),
        vec!["before_subcommand"]
    );
}

/// #141: the doctor's judgement of each bounded flag is the daemon's own parse of it, over the
/// edges of every range and some malformed values.
#[test]
fn the_doctors_bounded_flags_agree_with_the_daemons_parser() {
    let values = [
        "0",
        "1",
        "+1",
        "3600",
        "3601",
        "65535",
        "65536",
        "33554432",
        "33554433",
        "2100000000000000",
        "2100000000000001",
        "18446744073709551615",
        "18446744073709551616",
        "1.5",
        "abc",
        "",
    ];
    let bounded = [
        "--max-wait",
        "--interval",
        "--shutdown-wait",
        "--max-response-bytes",
        "--target-notes",
        "--min-note-zats",
    ];
    for name in bounded {
        for v in values {
            let daemon =
                <crate::Cli as clap::Parser>::try_parse_from(["zenvoyd", "run", name, v]).is_ok();
            let argv = vec![
                "--dir".to_string(),
                "/d".into(),
                "--socket".into(),
                "/s/x.sock".into(),
                "run".into(),
                "--socket-mode".into(),
                "660".into(),
                format!("{name}={v}"),
            ];
            let doctor = parse_args(&argv).findings.is_empty();
            assert_eq!(
                doctor, daemon,
                "{name}={v}: doctor {doctor}, daemon {daemon}"
            );
        }
    }
}

// ---- TRUST-01 ----

#[test]
fn trust01_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "TRUST-01"), Status::Pass);

    let (mut s, o) = reference();
    s.dir("/usr/local/bin", 0, 0, 0o775);
    let r = go(&s, &o);
    assert_eq!(st(&r, "TRUST-01"), Status::Fail);
    assert!(by_id(&r, "TRUST-01")
        .reason
        .contains("root-owned without group or other write"));

    // A CA file the daemon trusts, named in ExecStart, owned by the operator.
    let mut argv = reference_argv().join(" ");
    argv.push_str(" --extra-root-ca /home/opuser/ca.pem");
    let (mut s, o) = with_argv(&argv);
    s.file("/home/opuser/ca.pem", 1000, 1000, 0o644, "");
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "TRUST-01"),
        Status::Fail,
        "{}",
        by_id(&r, "TRUST-01").reason
    );
    assert!(by_id(&r, "TRUST-01")
        .reason
        .contains("--extra-root-ca file"));

    let (mut s, o) = reference();
    s.remove(BINARY);
    assert_eq!(code(&go(&s, &o), "TRUST-01"), "NC:missing");

    let (mut s, o) = reference();
    s.error("/usr/local", SysError::Denied);
    assert_eq!(code(&go(&s, &o), "TRUST-01"), "NC:walk_incomplete");
}

// ---- TRUST-02 ----

#[test]
fn trust02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "TRUST-02"), Status::Pass);
    assert!(by_id(&r, "TRUST-02").reason.contains("self-report"));
    assert!(r
        .facts
        .iter()
        .any(|(k, v)| k == "doctor binary is the ExecStart binary" && v.starts_with("yes")));

    // A copy in the operator's home: FAIL for the walk, "no" for the comparison.
    let (mut s, o) = reference();
    s.dir("/home/opuser/bin", 1000, 1000, 0o755)
        .file("/home/opuser/bin/zenvoyd", 1000, 1000, 0o755, "")
        .link("/proc/self/exe", 0, "/home/opuser/bin/zenvoyd");
    let r = go(&s, &o);
    assert_eq!(st(&r, "TRUST-02"), Status::Fail);
    assert!(r
        .facts
        .iter()
        .any(|(k, v)| k == "doctor binary is the ExecStart binary" && v.starts_with("no")));

    let (mut s, o) = reference();
    s.link("/proc/self/exe", 0, "/usr/local/bin/zenvoyd (deleted)");
    assert_eq!(code(&go(&s, &o), "TRUST-02"), "NC:deleted");

    let (mut s, o) = reference();
    s.remove("/proc/self/exe");
    assert_eq!(code(&go(&s, &o), "TRUST-02"), "NC:unreadable");
}

// ---- UNIT-01 ----

#[test]
fn unit01_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-01"),
        Status::Pass,
        "{}",
        by_id(&r, "UNIT-01").reason
    );
    // The missing search-path directory is judged, and probed, at its nearest existing ancestor.
    assert!(s
        .probes_asked
        .borrow()
        .iter()
        .any(|p| p.path == std::path::Path::new("/usr/local") && p.access == Access::Write));

    // A drop-in the operator's account can write.
    let (mut s, o) = with_show(&[(
        "DropInPaths",
        Some("/etc/systemd/system/zenvoyd.service.d/override.conf"),
    )]);
    s.dir("/etc/systemd/system/zenvoyd.service.d", 0, 0, 0o755)
        .file(
            "/etc/systemd/system/zenvoyd.service.d/override.conf",
            1000,
            1000,
            0o664,
            "[Service]\n",
        );
    assert_eq!(st(&go(&s, &o), "UNIT-01"), Status::Fail);

    // A search-path directory with group write.
    let (mut s, o) = reference();
    s.dir("/run/systemd/system", 0, 0, 0o775);
    assert_eq!(st(&go(&s, &o), "UNIT-01"), Status::Fail);

    // Tested as the agent: a search-path directory it can write.
    let (mut s, o) = reference();
    s.probe("/run/systemd/system", Access::Write, Ok(()));
    assert_eq!(st(&go(&s, &o), "UNIT-01"), Status::Fail);

    // EPERM on that probe is not a denial.
    let (mut s, o) = reference();
    s.probe("/run/systemd/system", Access::Write, Err(1));
    assert_eq!(st(&go(&s, &o), "UNIT-01"), Status::NotChecked);

    // Without root the probe half is not run: never PASS on the root half alone.
    let (mut s, o) = reference();
    s.euid = 1000;
    assert_eq!(st(&go(&s, &o), "UNIT-01"), Status::NotChecked);

    let (mut s, o) = reference();
    s.run_ok(&show_key(&manager_args()), 0, "Version=255\n");
    assert_eq!(code(&go(&s, &o), "UNIT-01"), "NC:property_missing");
}

// ---- UNIT-02 ----

#[test]
fn unit02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "UNIT-02"), Status::Pass);
    let (s, o) = with_show(&[("NeedDaemonReload", Some("yes"))]);
    assert_eq!(st(&go(&s, &o), "UNIT-02"), Status::Fail);
    let (s, o) = with_show(&[("NeedDaemonReload", None)]);
    assert_eq!(code(&go(&s, &o), "UNIT-02"), "NC:property_missing");
    let (s, o) = with_show(&[("NeedDaemonReload", Some("maybe"))]);
    assert_eq!(code(&go(&s, &o), "UNIT-02"), "NC:unparseable");
}

// ---- UNIT-03 ----

#[test]
fn unit03_fails_once_per_difference() {
    for (over, want) in [
        (vec![("UMask", Some("0022"))], "property_differs"),
        (vec![("Restart", Some("on-failure"))], "property_differs"),
        (vec![("LimitCORE", Some("infinity"))], "property_differs"),
        (vec![("NoNewPrivileges", Some("no"))], "property_differs"),
        (
            vec![("CapabilityBoundingSet", Some("cap_net_admin"))],
            "property_differs",
        ),
        (
            vec![("Environment", Some("RUST_LOG=trace"))],
            "property_differs",
        ),
        (vec![("DynamicUser", Some("yes"))], "property_differs"),
        (
            vec![("StandardOutput", Some("file:/tmp/log"))],
            "property_differs",
        ),
        (
            vec![(
                "ExecStartPre",
                Some("{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no ; start_time=[n/a] }"),
            )],
            "extra_command",
        ),
        (vec![("User", Some(""))], "no_user"),
        (vec![("User", Some("root"))], "root_user"),
        (vec![("User", Some("opuser"))], "user_differs"),
        (vec![("Group", Some(""))], "no_group"),
    ] {
        let (s, o) = with_show(&over);
        let r = go(&s, &o);
        assert_eq!(
            st(&r, "UNIT-03"),
            Status::Fail,
            "{over:?}: {}",
            by_id(&r, "UNIT-03").reason
        );
        assert_eq!(code(&r, "UNIT-03"), format!("FAIL:{want}"), "{over:?}");
    }
    // Two differences, two parts of the reason.
    let (s, o) = with_show(&[("UMask", Some("0022")), ("Restart", Some("always"))]);
    let reason = by_id(&go(&s, &o), "UNIT-03").reason.clone();
    assert!(
        reason.contains("UMask=0022") && reason.contains("Restart=always"),
        "{reason}"
    );
}

#[test]
fn unit03_sees_privilege_prefixes_arguments_credentials_and_stdin() {
    let argv = reference_argv().join(" ");
    let (s, o) = with_show(&[("ExecStartEx", Some(&exec_line(&argv, "flags=privileged")))]);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:exec_flags");

    let (s, o) = with_argv(&format!("{argv} --once"));
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:forbidden_argument");

    let (s, o) = with_argv(&argv.replace("--socket-mode 660", "--socket-mode 600"));
    let r = go(&s, &o);
    assert_eq!(code(&r, "UNIT-03"), "FAIL:argument_differs");
    assert!(r.render_human().contains("NO ISOLATION: socket mode 600"));

    let (s, o) = with_argv(&argv.replacen(BINARY, "/usr/local/bin/other", 1));
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:argv0_differs");

    // A credential set in a drop-in (systemctl show prints credentials as [unprintable]).
    let dropin = "/etc/systemd/system/zenvoyd.service.d/cred.conf";
    let (mut s, o) = with_show(&[("DropInPaths", Some(dropin))]);
    s.dir("/etc/systemd/system/zenvoyd.service.d", 0, 0, 0o755)
        .file(
            dropin,
            0,
            0,
            0o644,
            "[Service]\n  LoadCredential = key:/etc/zenvoy/key\n",
        );
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:credential_set");

    // A drop-in that resets stdin: two StandardInput= lines, so which one systemd uses is not
    // known.
    let (mut s, o) = with_show(&[("DropInPaths", Some(dropin))]);
    s.dir("/etc/systemd/system/zenvoyd.service.d", 0, 0, 0o755)
        .file(dropin, 0, 0, 0o644, "[Service]\nStandardInput=\n");
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:several_assignments");

    // The unit's one StandardInput= line is not a file.
    let (mut s, o) = reference();
    let file = UNIT_FILE.replace(
        "StandardInput=file:/run/zenvoy-unlock/socket",
        "StandardInput=null",
    );
    s.file(UNIT_PATH, 0, 0, 0o644, &file);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:stdin_not_file");
}

#[test]
fn unit03_accepts_the_readiness_unit_and_never_passes_unread_items() {
    // The unit of PR #95: Type=notify, NotifyAccess=main, TimeoutStartSec=120.
    let (s, o) = with_show(&[
        ("Type", Some("notify")),
        ("NotifyAccess", Some("main")),
        ("TimeoutStartUSec", Some("2min")),
    ]);
    assert_eq!(st(&go(&s, &o), "UNIT-03"), Status::Pass);

    let (s, o) = with_show(&[("ProtectProc", None)]);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:property_missing");
    let (s, o) = with_show(&[("ExecStartEx", None)]);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:property_missing");
    let (s, o) = with_show(&[("ImportCredential", Some("[unprintable]"))]);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:unprintable");
    let (s, o) = with_show_argv(&format!("{BINARY} --dir /var/lib/a b run"));
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "NC:unparseable");
    let (mut s, o) = reference();
    s.error(UNIT_PATH, SysError::Denied);
    assert_eq!(st(&go(&s, &o), "UNIT-03"), Status::NotChecked);
}

/// The reference table and the shipped unit agree: every `[Service]` key of
/// `deploy/systemd/zenvoyd.service` is compared, or is in `NOT_COMPARED`, and each compared value
/// is accepted. The readiness unit's added keys (PR #95) are covered too.
#[test]
fn the_reference_table_covers_the_shipped_unit() {
    let mut in_service = false;
    for line in UNIT_FILE.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_service = t == "[Service]";
            continue;
        }
        if !in_service || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (k, v) = t.split_once('=').unwrap();
        if ["User", "Group", "ExecStart"].contains(&k) || NOT_COMPARED.contains(&k) {
            continue;
        }
        let allowed = REFERENCE
            .iter()
            .find(|(key, _)| *key == k)
            .unwrap_or_else(|| panic!("{k} is neither compared nor listed as not compared"))
            .1;
        let shown = if k == "StandardInput" {
            v.split(':').next().unwrap()
        } else {
            v
        };
        assert!(allowed.contains(&shown), "{k}={v}");
    }
    for (k, v) in [("Type", "notify"), ("NotifyAccess", "main")] {
        assert!(REFERENCE.iter().any(|(key, a)| *key == k && a.contains(&v)));
    }
    assert!(NOT_COMPARED.contains(&"TimeoutStartSec"));
}

#[test]
fn every_compared_property_is_asked_for() {
    let args = show_args(UNIT);
    let props = args[3].strip_prefix("--property=").unwrap();
    for (k, _) in REFERENCE {
        assert!(props.split(',').any(|p| p == *k), "{k}");
    }
    for k in COMMANDS {
        assert!(props.split(',').any(|p| p == *k), "{k}");
    }
    assert_eq!(args[4], "--");
}

// ---- UNIT-04 ----

#[test]
fn unit04_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "UNIT-04"), Status::Pass);

    let (mut s, o) = reference();
    s.file(
        "/proc/777/status",
        998,
        1500,
        0o444,
        "Uid:\t998\t0\t998\t998\nGid:\t1500\t1500\t1500\t1500\nGroups:\t\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n",
    );
    assert_eq!(code(&go(&s, &o), "UNIT-04"), "FAIL:ids_differ");

    // A running command line that differs, with a hostile word: one line, escaped.
    let (mut s, o) = reference();
    s.file(
        "/proc/777/cmdline",
        998,
        1500,
        0o444,
        "/usr/local/bin/zenvoyd\0run\0x\nPASS  UNIT-04  ok\u{1b}[2J\0",
    );
    let r = go(&s, &o);
    assert_eq!(code(&r, "UNIT-04"), "FAIL:cmdline_differs");
    let text = r.render_human();
    assert!(!text.contains('\u{1b}'));
    assert_eq!(text.lines().filter(|l| l.contains("UNIT-04")).count(), 1);

    let (mut s, o) = reference();
    s.link("/proc/777/exe", 998, "/usr/local/bin/zenvoyd (deleted)");
    assert_eq!(code(&go(&s, &o), "UNIT-04"), "FAIL:exe_deleted");

    let (mut s, o) = reference();
    s.file("/opt/old-zenvoyd", 0, 0, 0o755, "")
        .link("/proc/777/exe", 998, "/opt/old-zenvoyd");
    assert_eq!(code(&go(&s, &o), "UNIT-04"), "FAIL:exe_differs");

    let (s, o) = with_show(&[("MainPID", Some("0"))]);
    assert_eq!(code(&go(&s, &o), "UNIT-04"), "NC:not_running");

    let (mut s, o) = reference();
    s.error("/proc/777/status", SysError::Denied);
    assert_eq!(st(&go(&s, &o), "UNIT-04"), Status::NotChecked);
}

// ---- UNIT-05 ----

#[test]
fn unit05_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "UNIT-05"), Status::Pass);

    let (mut s, o) = reference();
    s.probe("/proc/777/environ", Access::OpenRead, Ok(()));
    let r = go(&s, &o);
    assert_eq!(st(&r, "UNIT-05"), Status::Fail);
    assert!(by_id(&r, "UNIT-05").reason.contains("/proc/777/environ"));

    let (s, o) = with_show(&[("MainPID", Some("0"))]);
    assert_eq!(code(&go(&s, &o), "UNIT-05"), "NC:not_running");

    // ENOENT (a hidden /proc) and EPERM are not denials.
    for errno in [2, 1] {
        let (mut s, o) = reference();
        s.probe("/proc/777/mem", Access::Read, Err(errno));
        assert_eq!(
            st(&go(&s, &o), "UNIT-05"),
            Status::NotChecked,
            "errno {errno}"
        );
    }

    // The process exited after systemctl named it: not counted as absent.
    let (mut s, o) = reference();
    s.remove("/proc/777/environ");
    assert_eq!(code(&go(&s, &o), "UNIT-05"), "NC:vanished");
}

// ---- AGNT-02 ----

#[test]
fn agnt02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "AGNT-02"), Status::Pass);

    let (s, o) = with_show(&[("Group", Some("zenvoy"))]);
    assert_eq!(st(&go(&s, &o), "AGNT-02"), Status::Fail);

    // `Group=` in digits is that gid, also on a host with a group named with the digits.
    let (mut s, o) = with_show(&[("Group", Some("1500"))]);
    assert_eq!(st(&go(&s, &o), "AGNT-02"), Status::Pass);
    let group = format!("{}1500:x:1600:\n", crate::doctor::tests::GROUP);
    s.file("/etc/group", 0, 0, 0o644, &group);
    s.nss = Some((crate::doctor::tests::PASSWD.to_string(), group));
    assert_eq!(st(&go(&s, &o), "AGNT-02"), Status::Pass);

    let (mut s, o) = reference();
    s.dir("/run/zenvoy", 998, 998, 0o750);
    assert_eq!(st(&go(&s, &o), "AGNT-02"), Status::Fail);

    let (s, mut o) = reference();
    o.agents_group = None;
    o.agent_users = vec!["agent".into()];
    assert_eq!(code(&go(&s, &o), "AGNT-02"), "NC:no_agents_group");

    let (s, mut o) = reference();
    o.unit = None;
    assert_eq!(code(&go(&s, &o), "AGNT-02"), "NC:no_unit");
}

/// `Group=` in digits is that gid for the checks of the socket directory and of the unit as
/// well, also on a host with a group named with the digits.
#[test]
fn a_unit_group_in_digits_is_that_gid_for_the_socket_and_unit_checks() {
    let (s, o) = reference();
    let base = go(&s, &o);
    let (mut s, o) = with_show(&[("Group", Some("1500"))]);
    let group = format!("{}1500:x:1600:\n", crate::doctor::tests::GROUP);
    s.file("/etc/group", 0, 0, 0o644, &group);
    s.nss = Some((crate::doctor::tests::PASSWD.to_string(), group));
    let r = go(&s, &o);
    for id in ["SOCK-01", "UNIT-04"] {
        assert_eq!(st(&base, id), Status::Pass, "{id}");
        assert_eq!(code(&r, id), code(&base, id), "{id}");
    }
}

// ---- how the ExecStart words are established ----

#[test]
fn a_field_separator_inside_an_argument_is_never_read_as_a_shorter_list() {
    let footer = "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0";
    for tail in ["ignore_errors=no", "flags="] {
        let v = format!(
            "{{ path={BINARY} ; argv[]={BINARY} --dir /var/lib/zenvoy/testnet ; {tail} ; {footer} --extra-root-ca /home/x/ca.pem ; {tail} ; {footer} }}"
        );
        assert!(parse_exec(&v, tail == "flags=").is_err(), "{v}");
    }
}

/// The reference host whose loaded unit file has a different `ExecStart=` line than the one
/// `systemctl show` reports.
fn with_file_execstart(line: &str) -> (FakeSys, Options) {
    let (mut s, o) = reference();
    let file = UNIT_FILE
        .lines()
        .map(|l| {
            if l.starts_with("ExecStart=") {
                format!("ExecStart={line}")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    s.file(UNIT_PATH, 0, 0, 0o644, &file);
    (s, o)
}

#[test]
fn a_quoted_execstart_line_in_the_unit_file_is_not_checked() {
    let argv = reference_argv().join(" ");
    let quoted = argv.replace("/var/lib/zenvoy/testnet", "\"/var/lib/zenvoy/testnet\"");
    let (s, o) = with_file_execstart(&quoted);
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    assert_eq!(st(&r, "TRUST-01"), Status::NotChecked);
}

#[test]
fn unit_file_words_that_differ_from_systemctl_show_are_not_checked() {
    let argv = reference_argv().join(" ");
    let (s, o) = with_file_execstart(&format!("{argv} --extra-root-ca /home/x/ca.pem"));
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    assert_eq!(st(&r, "TRUST-01"), Status::NotChecked);
    assert!(r
        .facts
        .iter()
        .any(|(k, v)| k == "unit ExecStart" && v.starts_with("not read")));
    // An argument with a space reads as several words in systemctl show: those words do not
    // match the unit file's line.
    let (s, o) = with_show_argv(&format!("{BINARY} --dir /var/lib/a b run"));
    assert_eq!(st(&go(&s, &o), "UNIT-03"), Status::NotChecked);
}

// ---- the opt-in IP filter (ADR-0034, I-169) ----

/// The shipped unit's commented IP filter lines for `key`, uncommented, as one prefix list.
fn shipped_block(key: &str) -> String {
    UNIT_FILE
        .lines()
        .filter_map(|l| l.strip_prefix(&format!("#{key}=")))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_opt_in_ip_filter_is_commented_in_the_shipped_unit_and_matches_the_doctor() {
    for (key, reference) in IP_FILTER {
        assert!(
            assignments(UNIT_FILE, key).is_empty(),
            "{key} must stay off (commented) in the shipped unit"
        );
        let block = shipped_block(key);
        assert!(!block.is_empty(), "the unit documents the opt-in {key}");
        assert_eq!(
            prefix_set(&block),
            prefix_set(&reference.join(" ")),
            "{key}: the unit's commented block and the doctor's reference differ"
        );
    }
}

#[test]
fn unit03_accepts_the_opt_in_ip_filter_and_fails_another_value() {
    // Off (absent, as in the fixture) passes.
    assert!(!unit_show(&[]).contains("IPAddressDeny="));
    let (s, o) = reference();
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "PASS:matches_reference");
    // Empty values pass too.
    let (s, o) = with_show(&[("IPAddressDeny", Some("")), ("IPAddressAllow", Some(""))]);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "PASS:matches_reference");
    // The shipped opt-in block, in another order and with the mapped prefix in dotted form
    // (systemd's own order and notation are not known), passes.
    let mut deny: Vec<String> = shipped_block("IPAddressDeny")
        .split_whitespace()
        .map(|w| {
            if w == "::ffff:0:0/96" {
                "::ffff:0.0.0.0/96".into()
            } else {
                w.to_string()
            }
        })
        .collect();
    deny.reverse();
    let deny = deny.join(" ");
    let allow = shipped_block("IPAddressAllow");
    let (s, o) = with_show(&[
        ("IPAddressDeny", Some(&deny)),
        ("IPAddressAllow", Some(&allow)),
    ]);
    let r = go(&s, &o);
    assert_eq!(
        code(&r, "UNIT-03"),
        "PASS:matches_reference",
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    assert!(
        r.facts
            .iter()
            .any(|(k, v)| k == "IP filter (from the unit)" && v == "IPAddressDeny set"),
        "{:?}",
        r.facts
    );
    // Any other value fails: a narrower deny list, an allow list that reopens everything, a
    // word that is not a prefix.
    for over in [
        vec![("IPAddressDeny", Some("127.0.0.0/8 ::1/128"))],
        vec![("IPAddressDeny", Some(format!("{deny} 8.8.8.0/24").as_str()))],
        vec![
            ("IPAddressDeny", Some(deny.as_str())),
            ("IPAddressAllow", Some("0.0.0.0/0 ::/0")),
        ],
        vec![("IPAddressAllow", Some("any"))],
        vec![("IPAddressDeny", Some("localhost"))],
    ] {
        let over: Vec<(&str, Option<&str>)> = over;
        let (s, o) = with_show(&over);
        let r = go(&s, &o);
        assert_eq!(
            code(&r, "UNIT-03"),
            "FAIL:property_differs",
            "{over:?}: {}",
            by_id(&r, "UNIT-03").reason
        );
    }
}

#[test]
fn prefix_sets_normalize_order_notation_and_host_bits() {
    assert_eq!(prefix_set("10.1.2.3/8"), prefix_set("10.0.0.0/8"));
    assert_eq!(
        prefix_set("::1 10.0.0.0/8"),
        prefix_set("10.0.0.0/8 ::1/128")
    );
    assert_eq!(prefix_set("::ffff:0.0.0.0/96"), prefix_set("::ffff:0:0/96"));
    assert_eq!(prefix_set(""), Some(Default::default()));
    assert_eq!(prefix_set("10.0.0.0/33"), None);
    assert_eq!(prefix_set("localhost"), None);
}

// ---- environment files ----

#[test]
fn environment_files_absent_read_as_empty_and_any_setting_fails() {
    // The fixture leaves EnvironmentFiles out, as systemd 255 does when none is set.
    assert!(!unit_show(&[]).contains("EnvironmentFiles="));
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "UNIT-03"), Status::Pass);
    let (s, o) = with_show(&[(
        "EnvironmentFiles",
        Some("/etc/default/zenvoyd (ignore_errors=yes)"),
    )]);
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:property_differs");
    let dropin = "/etc/systemd/system/zenvoyd.service.d/env.conf";
    let (mut s, o) = with_show(&[("DropInPaths", Some(dropin))]);
    s.dir("/etc/systemd/system/zenvoyd.service.d", 0, 0, 0o755)
        .file(
            dropin,
            0,
            0,
            0o644,
            "[Service]\nEnvironmentFile=-/etc/default/zenvoyd\n",
        );
    assert_eq!(code(&go(&s, &o), "UNIT-03"), "FAIL:environment_file");
}

#[test]
fn an_exec_setting_the_doctor_does_not_know_is_fail_whatever_systemctl_shows() {
    // A command setting outside the doctor's list (a newer systemd's, or any other) is not
    // asked for in systemctl show, so the unit files are read for it: FAIL on any version.
    let dropin = "/etc/systemd/system/zenvoyd.service.d/more.conf";
    for line in ["ExecStartPostEx=/bin/sh -c id", "  ExecFoo = /bin/true"] {
        let (mut s, o) = with_show(&[("DropInPaths", Some(dropin))]);
        s.dir("/etc/systemd/system/zenvoyd.service.d", 0, 0, 0o755)
            .file(dropin, 0, 0, 0o644, &format!("[Service]\n{line}\n"));
        let r = go(&s, &o);
        assert_eq!(code(&r, "UNIT-03"), "FAIL:unknown_exec_setting", "{line}");
        assert!(by_id(&r, "UNIT-03").reason.contains(dropin));
    }
    // Commented out, or a known command property: no such finding.
    let (mut s, o) = with_show(&[("DropInPaths", Some(dropin))]);
    s.dir("/etc/systemd/system/zenvoyd.service.d", 0, 0, 0o755)
        .file(
            dropin,
            0,
            0,
            0o644,
            "[Service]\n# ExecFoo=/bin/true\n; ExecBar=/x\n",
        );
    assert_eq!(st(&go(&s, &o), "UNIT-03"), Status::Pass);
}

// ---- drop-in directories ----

#[test]
fn drop_in_directory_names_follow_the_unit_name() {
    assert_eq!(
        dropin_dirs("zenvoyd.service"),
        vec!["zenvoyd.service.d", "service.d"]
    );
    assert_eq!(
        dropin_dirs("a-b-c.service"),
        vec![
            "a-b-c.service.d",
            "a-b-.service.d",
            "a-.service.d",
            "service.d"
        ]
    );
    assert_eq!(
        dropin_dirs("z-d@x.service"),
        vec![
            "z-d@x.service.d",
            "z-d@.service.d",
            "z-.service.d",
            "z-@x.service.d",
            "z-@.service.d",
            "service.d"
        ]
    );
}

#[test]
fn drop_in_names_of_a_templated_unit_with_dashes_follow_systemd() {
    // systemd's unit_file_expand_dropin_names (src/shared/dropin.c on main; unit_file_find_dirs
    // in v255, same steps): the name,
    // its template, then the dash chain of the prefix, which keeps the instance; the instance's
    // own dashes are never cut.
    assert_eq!(
        dropin_dirs("foo-bar@baz-qux.service"),
        vec![
            "foo-bar@baz-qux.service.d",
            "foo-bar@.service.d",
            "foo-.service.d",
            "foo-@baz-qux.service.d",
            "foo-@.service.d",
            "service.d"
        ]
    );
    // A trailing dash in the prefix is cut once before the chain continues.
    assert_eq!(
        dropin_dirs("a-b-@i.service"),
        vec![
            "a-b-@i.service.d",
            "a-b-@.service.d",
            "a-.service.d",
            "a-@i.service.d",
            "a-@.service.d",
            "service.d"
        ]
    );
    // An instance with dashes and no dash in the prefix adds no prefix directory.
    assert_eq!(
        dropin_dirs("foo@a-b.service"),
        vec!["foo@a-b.service.d", "foo@.service.d", "service.d"]
    );
    // A leading dash ends the chain.
    assert_eq!(dropin_dirs("-a.service"), vec!["-a.service.d", "service.d"]);
}

#[test]
fn unit01_judges_drop_in_directories_without_a_loaded_file() {
    // A per-type drop-in directory not owned by root, empty.
    let (mut s, o) = reference();
    s.dir("/etc/systemd/system/service.d", 1000, 1000, 0o755);
    assert_eq!(code(&go(&s, &o), "UNIT-01"), "FAIL:untrusted_path");
    // The unit's own drop-in directory with group write, empty.
    let (mut s, o) = reference();
    s.dir("/run/systemd/system/zenvoyd.service.d", 0, 0, 0o775);
    assert_eq!(st(&go(&s, &o), "UNIT-01"), Status::Fail);
    // Another unit name: its drop-in directory, writable by the agent per the probe.
    let (mut s, mut o) = reference();
    o.unit = Some("zenvoyd-main.service".into());
    s.run_ok(
        &show_key(&show_args("zenvoyd-main.service")),
        0,
        &unit_show(&[("Id", Some("zenvoyd-main.service"))]),
    )
    .dir("/etc/systemd/system/zenvoyd-.service.d", 0, 0, 0o755)
    .probe(
        "/etc/systemd/system/zenvoyd-.service.d",
        Access::Write,
        Ok(()),
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-01"),
        Status::Fail,
        "{}",
        by_id(&r, "UNIT-01").reason
    );
    assert!(by_id(&r, "UNIT-01").reason.contains("zenvoyd-.service.d"));
}

#[test]
fn a_unit_file_whose_walk_is_not_trusted_is_not_read() {
    let (mut s, o) = reference();
    s.file(UNIT_PATH, 1000, 1000, 0o644, UNIT_FILE);
    let r = go(&s, &o);
    assert_eq!(st(&r, "UNIT-01"), Status::Fail);
    assert_eq!(st(&r, "UNIT-03"), Status::NotChecked);
    assert_eq!(code(&r, "SOCK-04"), "NC:untrusted_unit_file");
    assert!(!s.seen.borrow().is_empty());
}

// ---- one candidate line ----

/// The reference unit file with its `ExecStart=` line quoted (so it cannot be read) and `extra`
/// appended at the end.
fn with_quoted_line_and(extra: &str) -> (FakeSys, Options) {
    let argv = reference_argv().join(" ");
    let quoted = argv.replace("/var/lib/zenvoy/testnet", "\"/var/lib/zenvoy/testnet\"");
    let (mut s, o) = with_file_execstart(&quoted);
    let text = match s.read_file(std::path::Path::new(UNIT_PATH), 1 << 20) {
        Ok(t) => String::from_utf8(t).unwrap(),
        Err(e) => panic!("{e:?}"),
    };
    s.file(UNIT_PATH, 0, 0, 0o644, &format!("{text}\n{extra}\n"));
    (s, o)
}

#[test]
fn an_execstart_line_outside_the_service_section_is_never_the_one_read() {
    let argv = reference_argv().join(" ");
    let (s, o) = with_quoted_line_and(&format!("[X-Other]\nExecStart=\nExecStart={argv}"));
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    assert_eq!(st(&r, "TRUST-01"), Status::NotChecked);
}

#[test]
fn an_execstart_line_that_continues_another_line_is_never_the_one_read() {
    let argv = reference_argv().join(" ");
    let (s, o) = with_quoted_line_and(&format!(
        "X-Note=a \\\nExecStart=\nX-Note2=b \\\nExecStart={argv}"
    ));
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    assert_eq!(st(&r, "TRUST-01"), Status::NotChecked);
}

#[test]
fn a_value_that_looks_like_an_option_is_fail() {
    let fails = |s: &str| -> Vec<&'static str> {
        parse_args(&words(s))
            .findings
            .iter()
            .map(|f| f.code)
            .collect()
    };
    let base = "--dir /d --socket /s/x.sock run --socket-mode 660";
    assert!(fails(&format!("{base} --interval --extra-root-ca /x"))
        .contains(&"value_looks_like_option"));
    assert!(fails(&format!("{base} --interval=-5")).contains(&"value_looks_like_option"));
    assert!(fails("--dir -x --socket /s/x.sock run --socket-mode 660")
        .contains(&"value_looks_like_option"));
    // The option after it is still seen as an option.
    let a = parse_args(&words(&format!("{base} --interval --extra-root-ca /x")));
    assert_eq!(a.get("--extra-root-ca"), Some("/x"));
}

#[test]
fn a_second_standard_input_line_anywhere_is_not_checked() {
    let (mut s, o) = reference();
    s.file(
        UNIT_PATH,
        0,
        0,
        0o644,
        &format!("{UNIT_FILE}\n[X-Other]\nStandardInput=file:/tmp/elsewhere\n"),
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "SOCK-04"),
        Status::NotChecked,
        "{}",
        by_id(&r, "SOCK-04").reason
    );
    // The reference unit still passes.
    let (s, o) = reference();
    let r = go(&s, &o);
    for id in ["UNIT-03", "TRUST-01", "SOCK-04"] {
        assert_eq!(st(&r, id), Status::Pass, "{id}");
    }
}

#[test]
fn a_command_prefix_in_the_unit_file_is_fail() {
    let argv = reference_argv().join(" ");
    let (mut s, o) = with_file_execstart(&format!("-{argv}"));
    s.run_ok(
        &show_key(&show_args(UNIT)),
        0,
        &unit_show(&[(
            "ExecStartEx",
            Some(&exec_line(&argv, "flags=ignore-failure")),
        )]),
    );
    let r = go(&s, &o);
    assert_eq!(
        code(&r, "UNIT-03"),
        "FAIL:command_prefix",
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    assert_eq!(st(&r, "TRUST-01"), Status::NotChecked);
}

#[test]
fn an_unlock_path_with_specifiers_or_dot_components_is_not_read() {
    // systemd expands specifiers and simplifies the path; the doctor reads it only when literal.
    for value in [
        "file:/%T/zv-unlock/socket",
        "file:/run/%p-unlock/socket",
        "file:/run/./zv-unlock/socket",
        "file:/run/x/../zv-unlock/socket",
    ] {
        let (mut s, o) = reference();
        s.dir("/tmp", 0, 0, 0o1777)
            .dir("/tmp/zv-unlock", 1001, 1001, 0o755)
            .file(
                UNIT_PATH,
                0,
                0,
                0o644,
                &UNIT_FILE.replace(
                    "StandardInput=file:/run/zenvoy-unlock/socket",
                    &format!("StandardInput={value}"),
                ),
            );
        let r = go(&s, &o);
        assert_eq!(
            st(&r, "SOCK-04"),
            Status::NotChecked,
            "{value}: {}",
            by_id(&r, "SOCK-04").reason
        );
        assert_eq!(
            st(&r, "UNIT-03"),
            Status::NotChecked,
            "{value}: {}",
            by_id(&r, "UNIT-03").reason
        );
    }
    // A relative value with a specifier is not read either: NOT CHECKED, not FAIL.
    let (mut s, o) = reference();
    s.file(
        UNIT_PATH,
        0,
        0,
        0o644,
        &UNIT_FILE.replace(
            "StandardInput=file:/run/zenvoy-unlock/socket",
            "StandardInput=file:%t/zenvoy-unlock/socket",
        ),
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
}

#[test]
fn unit03_user_must_resolve_to_be_counted() {
    // User=ghost: no such account.
    let (s, mut o) = with_show(&[("User", Some("ghost"))]);
    o.service_user = None;
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
    // NSS says uid 0, the local file says otherwise: the lookup is unknown.
    let (mut s, mut o) = with_show(&[("User", Some("toor"))]);
    o.service_user = None;
    let nss_passwd = format!(
        "{}toor:x:0:0::/root:/bin/sh\n",
        crate::doctor::tests::PASSWD
    );
    s.nss = Some((nss_passwd, crate::doctor::tests::GROUP.to_string()));
    s.file(
        "/etc/passwd",
        0,
        0,
        0o644,
        &format!(
            "{}toor:x:4321:4321::/root:/bin/sh\n",
            crate::doctor::tests::PASSWD
        ),
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "UNIT-03"),
        Status::NotChecked,
        "{}",
        by_id(&r, "UNIT-03").reason
    );
}

#[test]
fn drop_in_names_with_two_dashes_in_a_row() {
    assert_eq!(
        dropin_dirs("a--b.service"),
        vec![
            "a--b.service.d",
            "a--.service.d",
            "a-.service.d",
            "service.d"
        ]
    );
}

/// #240: a `User=` in a uid's canonical digits names the service account by that uid only,
/// never an account so named with another uid; any other value names it by name.
#[test]
fn a_user_value_in_digits_names_the_service_account_by_uid_only() {
    let pw = |name: &str, uid: u32| crate::doctor::accounts::Pw {
        name: name.into(),
        uid,
        gid: uid,
        home: None,
    };
    assert!(user_names("998", &pw("zenvoy", 998)));
    assert!(!user_names("998", &pw("998", 4321)));
    assert!(user_names("zenvoy", &pw("zenvoy", 998)));
    assert!(!user_names("zenvoy", &pw("other", 998)));
    assert!(user_names("0998", &pw("0998", 4321)));
    assert!(!user_names("0998", &pw("zenvoy", 998)));
}
