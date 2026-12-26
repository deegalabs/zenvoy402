//! Framework tests: never PASS by default, exit contract, escaping, privacy, output shape.

use std::collections::BTreeSet;
use std::path::PathBuf;

use super::platform::tests::native_host;
use super::probe::Access;
use super::sys::{FakeSys, SysError};
use super::*;

pub const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash
opuser:x:1000:1000::/home/opuser:/bin/bash
polkitd:x:997:997::/:/usr/sbin/nologin
zenvoy:x:998:998::/var/lib/zenvoy:/usr/sbin/nologin
agent:x:1001:1001::/home/agent:/bin/bash
";
pub const GROUP: &str = "root:x:0:
adm:x:4:opuser
sudo:x:27:opuser
docker:x:999:
polkitd:x:997:
zenvoy:x:998:
opuser:x:1000:
agent:x:1001:
zenvoy-agents:x:1500:agent
";

fn status(uid: u32, gid: u32, groups: &str, cap: &str) -> String {
    format!(
        "Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\nCapInh:\t0000000000000000\nCapPrm:\t{cap}\nCapEff:\t{cap}\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
    )
}

/// The shipped reference unit; the fixture's unit files and `ExecStart` come from it.
pub const UNIT_FILE: &str = include_str!("../../../../deploy/systemd/zenvoyd.service");
pub const UNIT: &str = "zenvoyd.service";
pub const UNIT_PATH: &str = "/etc/systemd/system/zenvoyd.service";
pub const BINARY: &str = "/usr/local/bin/zenvoyd";
pub const MAIN_PID: u32 = 777;

/// The shipped unit's `ExecStart` words.
pub fn reference_argv() -> Vec<String> {
    let line = UNIT_FILE
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .unwrap();
    line.split(' ').map(str::to_string).collect()
}

/// `systemctl show` for the reference unit in the form the doctor expects (part observed on
/// systemd 255, part as recalled), with `over` applied: a `Some` value replaces or adds the key,
/// `None` removes it. Properties systemd omits when empty are left out.
pub fn unit_show(over: &[(&str, Option<&str>)]) -> String {
    let argv = reference_argv().join(" ");
    let exec = |tail: &str| {
        format!("{{ path={BINARY} ; argv[]={argv} ; {tail} ; start_time=[n/a] ; stop_time=[n/a] ; pid={MAIN_PID} ; code=(null) ; status=0/0 }}")
    };
    let mut lines: Vec<(String, String)> = vec![
        ("Id".into(), UNIT.into()),
        ("LoadState".into(), "loaded".into()),
        ("FragmentPath".into(), UNIT_PATH.into()),
        ("DropInPaths".into(), String::new()),
        ("NeedDaemonReload".into(), "no".into()),
        ("MainPID".into(), MAIN_PID.to_string()),
        ("User".into(), "zenvoy".into()),
        ("Group".into(), "zenvoy-agents".into()),
        ("TimeoutStartUSec".into(), "1min 30s".into()),
        ("ExecStart".into(), exec("ignore_errors=no")),
        ("ExecStartEx".into(), exec("flags=")),
    ];
    for (k, allowed) in unit::REFERENCE {
        if !unit::ABSENT_IS_EMPTY.contains(k) {
            lines.push(((*k).into(), allowed[0].into()));
        }
    }
    for (k, v) in over {
        lines.retain(|(key, _)| key != k);
        if let Some(v) = v {
            lines.push(((*k).into(), (*v).into()));
        }
    }
    lines.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

pub fn show_key(args: &[String]) -> String {
    format!("{} {}", unit::SYSTEMCTL, args.join(" "))
}

pub const MANAGER_SHOW: &str = "Version=255.4-1ubuntu8.18\nUnitPath=/etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system\n";

/// Installs the reference unit, the binary and the running daemon (pid 777) in `s`.
fn unit_host(s: &mut FakeSys) {
    let cmdline: String = reference_argv().iter().map(|w| format!("{w}\0")).collect();
    s.file(unit::SYSTEMCTL, 0, 0, 0o755, "")
        .run_ok(&show_key(&unit::manager_args()), 0, MANAGER_SHOW)
        .run_ok(&show_key(&unit::show_args(UNIT)), 0, &unit_show(&[]))
        .dir("/etc/systemd", 0, 0, 0o755)
        .dir("/etc/systemd/system", 0, 0, 0o755)
        .file(UNIT_PATH, 0, 0, 0o644, UNIT_FILE)
        .dir("/run/systemd", 0, 0, 0o755)
        .dir("/run/systemd/system", 0, 0, 0o755)
        .dir("/usr/lib", 0, 0, 0o755)
        .dir("/usr/lib/systemd", 0, 0, 0o755)
        .dir("/usr/lib/systemd/system", 0, 0, 0o755)
        .file(BINARY, 0, 0, 0o755, "")
        .link("/proc/self/exe", 0, BINARY)
        .file("/proc/777/cmdline", 998, 1500, 0o444, &cmdline)
        .link("/proc/777/exe", 998, BINARY)
        .file("/proc/777/environ", 998, 1500, 0o400, "")
        .file("/proc/777/mem", 998, 1500, 0o600, "")
        .dir("/proc/777/fd", 998, 1500, 0o500)
        .file(&format!("{DATA_DIR}/ledger.lock"), 998, 998, 0o600, "");
    for (path, access) in [
        ("/proc/777/environ", Access::Read),
        ("/proc/777/environ", Access::OpenRead),
        ("/proc/777/mem", Access::Read),
        ("/proc/777/mem", Access::OpenRead),
        ("/proc/777/fd", Access::Read),
        // UNIT-01: the search path (the nearest existing ancestor of the missing one).
        ("/etc/systemd/system", Access::Write),
        ("/run/systemd/system", Access::Write),
        ("/usr/lib/systemd/system", Access::Write),
        ("/usr/local", Access::Write),
        // FILE-02: the data dir's ancestors.
        ("/", Access::Write),
        ("/var", Access::Write),
        ("/var/lib", Access::Write),
        ("/var/lib/zenvoy", Access::Write),
    ] {
        s.probe(path, access, EACCES);
    }
}

/// The reference deployment: a native host, root doctor run from the operator's login (uid
/// 1000), service account `zenvoy`, agent `agent` in `zenvoy-agents`, an agent process, the
/// reference unit installed and the daemon running under it.
pub fn reference() -> (FakeSys, Options) {
    let mut s = native_host();
    s.euid = 0;
    s.dir("/usr", 0, 0, 0o755)
        .dir("/usr/bin", 0, 0, 0o755)
        .file("/usr/bin/getent", 0, 0, 0o755, "")
        .file("/usr/bin/id", 0, 0, 0o755, "")
        .file("/usr/bin/sudo", 0, 0, 0o4755, "")
        .dir("/etc", 0, 0, 0o755)
        .file(
            "/etc/nsswitch.conf",
            0,
            0,
            0o644,
            "passwd: files systemd\ngroup: files systemd\nhosts: files dns\n",
        )
        .file("/etc/passwd", 0, 0, 0o644, PASSWD)
        .file("/etc/group", 0, 0, 0o644, GROUP)
        .file(
            "/etc/sudoers",
            0,
            0,
            0o440,
            "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
        )
        .file("/etc/doas.conf", 0, 0, 0o400, "permit persist :wheel\n")
        .dir("/etc/sudoers.d", 0, 0, 0o750)
        .file("/etc/sudoers.d/README", 0, 0, 0o440, "# drop-ins\n")
        .dir("/etc/polkit-1", 0, 0, 0o755)
        .dir("/etc/polkit-1/rules.d", 997, 0, 0o700)
        .file(
            "/etc/polkit-1/rules.d/49-admin.rules",
            0,
            0,
            0o644,
            "polkit.addAdminRule(function(action, subject) { return [\"unix-group:sudo\"]; });\n",
        )
        .file("/proc/self/loginuid", 0, 0, 0o644, "1000")
        .dir("/proc", 0, 0, 0o555)
        .dir("/proc/1", 0, 0, 0o555)
        .file(
            "/proc/1/status",
            0,
            0,
            0o444,
            &status(0, 0, "", "000001ffffffffff"),
        )
        .dir("/proc/4242", 1001, 1001, 0o555)
        .file(
            "/proc/4242/status",
            1001,
            1001,
            0o444,
            &status(1001, 1001, "1001 1500", "0000000000000000"),
        )
        .link("/proc/4242/ns/user", 1001, platform::INIT_USER_NS)
        .dir("/proc/777", 998, 1500, 0o555)
        .file(
            "/proc/777/status",
            998,
            1500,
            0o444,
            &status(998, 1500, "", "0000000000000000"),
        );
    s.nss = Some((PASSWD.to_string(), GROUP.to_string()));
    s.run_ok(
        SUDO_AGENT,
        1,
        "User agent is not allowed to run sudo on ci-host-01.\n",
    );
    probe_host(&mut s);
    unit_host(&mut s);
    let opts = Options {
        dir: Some(PathBuf::from(DATA_DIR)),
        socket: Some(PathBuf::from(SOCKET)),
        agents_group: Some("zenvoy-agents".into()),
        service_user: Some("zenvoy".into()),
        unit: Some(UNIT.into()),
        sections: Section::ALL.into_iter().collect(),
        ..Options::default()
    };
    (s, opts)
}

pub const SUDO_AGENT: &str = "/usr/bin/sudo -n -l -U agent";
pub const DATA_DIR: &str = "/var/lib/zenvoy/testnet";
pub const SOCKET: &str = "/run/zenvoy/zenvoyd.sock";
pub const DATA_FILES: &[&str] = &[
    "keystore.age",
    "policy.toml",
    "ledger.jsonl",
    "wallet.sqlite",
];
pub const EACCES: Result<(), i32> = Err(13);

/// What the probes see on the reference deployment: the agent's home (the positive control),
/// the socket directory and socket of the agents group (the supplementary-group control), the
/// 0700 data dir, a system journal, a syslog file, an input device and the root-executed
/// locations that exist; every probe denied with EACCES except the controls.
fn probe_host(s: &mut FakeSys) {
    s.file("/proc/sys/fs/suid_dumpable", 0, 0, 0o644, "2\n")
        .dir("/home", 0, 0, 0o755)
        .dir("/home/opuser", 1000, 1000, 0o750)
        .probe("/home/opuser", Access::Read, EACCES)
        .probe("/home/opuser", Access::Exec, EACCES)
        .probe("/home/opuser", Access::Write, EACCES)
        .probe("/home", Access::Write, EACCES)
        // The operator's runtime directory, as logind creates it (OPER-04).
        .dir("/run/user", 0, 0, 0o755)
        .probe("/run/user", Access::Write, EACCES)
        .dir("/run/user/1000", 1000, 1000, 0o700)
        .probe("/run/user/1000", Access::Read, EACCES)
        .probe("/run/user/1000", Access::Exec, EACCES)
        .probe("/run/user/1000", Access::Write, EACCES)
        .dir("/home/agent", 1001, 1001, 0o750)
        .probe("/home/agent", Access::Exec, Ok(()))
        .dir("/run", 0, 0, 0o755)
        // OPER-04's walk to /run/user probes each directory on the way for write.
        .probe("/run", Access::Write, EACCES)
        .dir("/run/zenvoy", 998, 1500, 0o750)
        .socket(SOCKET, 998, 1500, 0o660)
        .probe("/run/zenvoy", Access::Exec, Ok(()))
        .probe(SOCKET, Access::Write, Ok(()))
        .probe("/run/zenvoy", Access::Write, EACCES)
        .dir("/var", 0, 0, 0o755)
        .dir("/var/lib", 0, 0, 0o755)
        .dir("/var/lib/zenvoy", 0, 0, 0o755)
        .dir(DATA_DIR, 998, 998, 0o700)
        .probe(DATA_DIR, Access::Read, EACCES)
        .dir("/var/log", 0, 0, 0o755)
        .file("/var/log/syslog", 0, 4, 0o640, "")
        .probe("/var/log/syslog", Access::Read, EACCES)
        .dir("/var/log/journal", 0, 101, 0o2755)
        .dir("/var/log/journal/0123abcd", 0, 101, 0o2755)
        .file(
            "/var/log/journal/0123abcd/system.journal",
            0,
            101,
            0o640,
            "",
        )
        .probe(
            "/var/log/journal/0123abcd/system.journal",
            Access::Read,
            EACCES,
        )
        // The agent's own user journal is readable by the agent and is not counted;
        // it has no probe answer, so probing it would give a NOT CHECKED.
        .file(
            "/var/log/journal/0123abcd/user-1001.journal",
            0,
            101,
            0o640,
            "",
        )
        .file(
            "/var/log/journal/0123abcd/user-1001@0005f0a1-0001.journal~",
            0,
            101,
            0o640,
            "",
        )
        .dir("/dev", 0, 0, 0o755)
        .dir("/dev/input", 0, 0, 0o755)
        .special("/dev/input/event0", 0, 999, 0o660)
        .special("/dev/input/mice", 0, 999, 0o660)
        .probe("/dev/input/event0", Access::Read, EACCES)
        .probe("/etc", Access::Write, EACCES)
        .probe("/etc/sudoers.d", Access::Write, EACCES)
        .dir("/usr/local", 0, 0, 0o755)
        .dir("/usr/local/bin", 0, 0, 0o755)
        .probe("/usr/local/bin", Access::Write, EACCES);
    for f in DATA_FILES {
        let p = format!("{DATA_DIR}/{f}");
        s.file(&p, 998, 998, 0o600, "");
        for a in [Access::Read, Access::Write, Access::OpenRead] {
            s.probe(&p, a, EACCES);
        }
    }
}

pub fn by_id<'a>(r: &'a Report, id: &str) -> &'a Check {
    r.checks.iter().find(|c| c.def.id == id).unwrap()
}

/// Checks registered before they are built: always NOT CHECKED, so exit 0 needs an explicit
/// --allowed-not-checked for each.
pub const NOT_BUILT: &[&str] = &["MEM-01", "MEM-02", "MEM-03", "LOG-01"];

#[test]
fn the_reference_deployment_reaches_exit_0_only_with_unbuilt_checks_allowed() {
    let (s, mut o) = reference();
    let r = run(&s, &o, "linux");
    for c in &r.checks {
        let want = if NOT_BUILT.contains(&c.def.id) {
            Status::NotChecked
        } else {
            Status::Pass
        };
        assert_eq!(
            c.status, want,
            "{} {}: {}",
            c.def.id, c.reason_code, c.reason
        );
    }
    assert_eq!(by_id(&r, "OPER-04").reason_code, "denied");
    assert_eq!(r.checks.len(), CHECKS.len());
    assert_eq!(
        r.exit_code(),
        EXIT_NOT_CHECKED,
        "exit 0 must not be reachable by default"
    );
    assert!(r.no_isolation.is_empty());
    o.allowed = NOT_BUILT.iter().map(|s| s.to_string()).collect();
    assert_eq!(run(&s, &o, "linux").exit_code(), EXIT_OK);
}

#[test]
fn a_sys_where_every_call_fails_gives_zero_pass() {
    for euid in [0, 1000] {
        let (_, o) = reference();
        let s = FakeSys {
            euid,
            fail_everything: true,
            ..FakeSys::default()
        };
        let r = run(&s, &o, "linux");
        assert_eq!(r.counts().pass, 0, "{:#?}", r.checks);
        assert_ne!(r.exit_code(), EXIT_OK);
    }
}

#[test]
fn no_error_kind_from_any_observation_ever_becomes_a_pass() {
    let errors = [
        SysError::NotFound,
        SysError::Denied,
        SysError::NotRegular,
        SysError::Changed,
        SysError::TooLarge,
        SysError::Timeout,
        SysError::Failed("EPERM".into()),
    ];
    for e in errors {
        let (mut s, o) = reference();
        s.fail_with = Some(e.clone());
        let r = run(&s, &o, "linux");
        let passes: Vec<&str> = r
            .checks
            .iter()
            .filter(|c| c.status == Status::Pass)
            .map(|c| c.def.id)
            .collect();
        assert!(passes.is_empty(), "{e:?} gave PASS for {passes:?}");
    }
}

#[test]
fn checks_start_as_not_checked() {
    for def in CHECKS {
        assert_eq!(Check::new(def).status, Status::NotChecked);
    }
    let empty = combine(&ACCT_01, &[], ("no_agent", "none"));
    assert_eq!(empty.status, Status::NotChecked);
}

#[test]
fn combine_fail_beats_not_checked_beats_pass() {
    let p = Finding::pass("p", "p");
    let n = Finding::not_checked("n", "n");
    let f = Finding::fail("f", "f");
    let e = ("x", "x");
    assert_eq!(
        combine(&ACCT_01, &[p.clone(), n.clone(), f], e).status,
        Status::Fail
    );
    assert_eq!(
        combine(&ACCT_01, &[p.clone(), n], e).status,
        Status::NotChecked
    );
    assert_eq!(combine(&ACCT_01, &[p], e).status, Status::Pass);
}

#[test]
fn a_not_checked_outside_the_allowed_list_gives_3_and_inside_gives_0() {
    let (s, mut o) = reference();
    o.operator_user = None;
    let mut s = s;
    s.remove("/proc/self/loginuid");
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "OPER-01").status, Status::NotChecked);
    assert_eq!(r.exit_code(), EXIT_NOT_CHECKED);
    let ncs: Vec<String> = r
        .checks
        .iter()
        .filter(|c| c.status == Status::NotChecked)
        .map(|c| c.def.id.to_string())
        .collect();
    let mut o2 = o.clone();
    o2.allowed = ncs.clone();
    let r2 = run(&s, &o2, "linux");
    assert_eq!(r2.exit_code(), EXIT_OK, "{ncs:?}");
    // The allowed list changes only the exit code: the lines still print.
    let text = r2.render_human();
    for id in &ncs {
        assert!(text.contains(&format!("NOT CHECKED  {id}")), "{text}");
    }
    assert!(text.contains("allowed NOT CHECKED: "));
}

#[test]
fn any_fail_gives_1_even_with_everything_allowed() {
    let (mut s, mut o) = reference();
    s.file(
        "/proc/sys/kernel/osrelease",
        0,
        0,
        0o444,
        "6.18.40.1-microsoft-standard-WSL2",
    );
    o.allowed = CHECKS.iter().map(|c| c.id.to_string()).collect();
    let r = run(&s, &o, "linux");
    assert_eq!(r.exit_code(), EXIT_FAIL);
}

#[test]
fn only_selected_sections_count() {
    let (s, mut o) = reference();
    o.sections = BTreeSet::from([Section::Platform]);
    let r = run(&s, &o, "linux");
    // PLAT-01..03, PROBE-01 and PROBE-02.
    assert_eq!(r.counts().pass, 5);
    assert!(r.checks.iter().all(|c| c.def.section == Section::Platform));
}

#[test]
fn a_panic_while_building_the_report_gives_exit_4_and_prints_nothing() {
    let (text, code) = report_and_code(|| panic!("forced"), false);
    assert_eq!(code, EXIT_INTERNAL);
    assert!(text.is_empty());
}

#[test]
fn the_not_covered_block_is_printed_and_never_counted() {
    let (s, o) = reference();
    let r = run(&s, &o, "linux");
    let text = r.render_human();
    assert!(text.contains("Not covered (never counted):"));
    for n in NOT_COVERED {
        assert!(text.contains(n));
    }
    let c = r.counts();
    assert_eq!(c.pass + c.fail + c.not_checked, CHECKS.len());
    assert!(text.contains("point-in-time snapshot; a later change invalidates it"));
}

/// OPER-04 is built: its title says what it tests, no check outside `NOT_BUILT` calls itself
/// not built, and the "Not covered" block names what OPER-03 and OPER-04 leave out.
#[test]
fn oper04_title_and_its_not_covered_line_are_pinned() {
    assert_eq!(
        OPER_04.title,
        "Tested as the agent: it cannot list, enter or write the operator's runtime directory (/run/user/<uid>)"
    );
    for c in CHECKS {
        if !NOT_BUILT.contains(&c.id) {
            assert!(!c.title.contains("not built"), "{}: {}", c.id, c.title);
        }
    }
    let line = "the operator's login outside its home and runtime directory: not checked; OPER-03 \
                covers the home directory and OPER-04 /run/user/<uid> only";
    assert!(NOT_COVERED.contains(&line));
    let (s, o) = reference();
    assert!(run(&s, &o, "linux").render_human().contains(line));
}

fn status_lines(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            l.starts_with("PASS ") || l.starts_with("FAIL ") || l.starts_with("NOT CHECKED ")
        })
        .count()
}

#[test]
fn hostile_strings_cannot_forge_lines_or_reach_the_terminal() {
    let (mut s, o) = reference();
    s.file(
        "/proc/sys/kernel/osrelease",
        0,
        0,
        0o444,
        "6.8.0\nPASS         FILE-05  forged — ok\u{1b}[2J",
    );
    // A rule file named with a newline and ESC, owned by a non-root account: ACCT-07 names it.
    s.file(
        "/etc/sudoers.d/x\nPASS  ACCT-07  ok\u{1b}]0;t\u{7}",
        1000,
        1000,
        0o440,
        "",
    );
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "ACCT-07").status, Status::Fail);
    let text = r.render_human();
    assert_eq!(status_lines(&text), CHECKS.len(), "{text}");
    assert!(
        text.bytes()
            .all(|b| b == b'\n' || (0x20..0x7f).contains(&b)),
        "byte outside printable ASCII in human output"
    );
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("\\x1b[2J"));
    let json = r.render_json().unwrap();
    assert!(!json.contains('\u{1b}'));
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["reason"].as_str().unwrap().contains("\u{1b}[2J")));
}

#[test]
fn json_output_follows_the_schema() {
    let (s, o) = reference();
    let r = run(&s, &o, "linux");
    let v: serde_json::Value = serde_json::from_str(&r.render_json().unwrap()).unwrap();
    assert_eq!(v["schema"], "zenvoyd-doctor/1");
    for key in [
        "version",
        "platform",
        "sections",
        "operator",
        "facts",
        "checks",
        "not_covered",
        "allowed_not_checked",
        "counts",
        "no_isolation",
    ] {
        assert!(v.get(key).is_some(), "missing {key}");
    }
    assert_eq!(v["operator"]["uid"], 1000);
    assert_eq!(v["operator"]["source"], "/proc/self/loginuid");
    let checks = v["checks"].as_array().unwrap();
    assert_eq!(checks.len(), CHECKS.len());
    for c in checks {
        for key in [
            "id",
            "section",
            "title",
            "status",
            "reason",
            "reason_code",
            "evidence",
            "refs",
        ] {
            assert!(c.get(key).is_some(), "check missing {key}");
        }
        assert!(["pass", "fail", "not_checked"].contains(&c["status"].as_str().unwrap()));
    }
    assert_eq!(v["counts"]["pass"], CHECKS.len() - NOT_BUILT.len());
}

#[test]
fn check_ids_are_unique() {
    let ids: BTreeSet<&str> = CHECKS.iter().map(|c| c.id).collect();
    assert_eq!(ids.len(), CHECKS.len());
}

/// Message templates never pass a verdict. Evidence (paths such as /var/log/secure) is not a
/// template and is allowed; this scans the doctor's non-test source code lines only.
#[test]
fn templates_never_use_verdict_words() {
    let sources = [
        include_str!("mod.rs"),
        include_str!("platform.rs"),
        include_str!("accounts.rs"),
        include_str!("operator.rs"),
        include_str!("warnings.rs"),
        include_str!("trust.rs"),
        include_str!("escape.rs"),
        include_str!("sys.rs"),
        include_str!("files.rs"),
        include_str!("unit.rs"),
        include_str!("as_agent.rs"),
    ];
    for src in sources {
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        for line in code.lines() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            for word in ["secure", "isolated"] {
                assert!(!lower.contains(word), "verdict word '{word}' in: {line}");
            }
        }
    }
}

#[test]
fn rendered_output_never_uses_verdict_words() {
    let (s, o) = reference();
    let r = run(&s, &o, "linux");
    let f = FakeSys {
        fail_everything: true,
        ..FakeSys::default()
    };
    let r2 = run(&f, &o, "linux");
    for text in [
        r.render_human(),
        r2.render_human(),
        stub_report(&o, "windows").render_human(),
    ] {
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains("secure") && !lower.contains("isolated"),
            "{text}"
        );
    }
}

#[test]
fn output_carries_no_policy_or_ledger_content() {
    let (mut s, mut o) = reference();
    s.dir("/var", 0, 0, 0o755)
        .dir("/var/lib", 0, 0, 0o755)
        .dir("/var/lib/zenvoy", 998, 998, 0o700)
        .dir("/var/lib/zenvoy/testnet", 998, 998, 0o700)
        .file(
            "/var/lib/zenvoy/testnet/policy.toml",
            998,
            998,
            0o600,
            "[domains.\"api.private-merchant.test\"]\npay_to = \"utest1privatepayee\"\nmax_price_zats = 424242\n",
        )
        .file(
            "/var/lib/zenvoy/testnet/ledger.jsonl",
            998,
            998,
            0o600,
            "{\"txid\":\"deadbeefcafe\",\"zats\":31337}\n",
        );
    o.dir = Some(PathBuf::from("/var/lib/zenvoy/testnet"));
    o.service_user = None;
    let r = run(&s, &o, "linux");
    assert_eq!(
        by_id(&r, "ACCT-02").status,
        Status::Pass,
        "service from the --dir owner"
    );
    let out = format!("{}{}", r.render_human(), r.render_json().unwrap());
    for secret in [
        "private-merchant",
        "utest1privatepayee",
        "424242",
        "deadbeefcafe",
        "31337",
    ] {
        assert!(!out.contains(secret), "{secret} leaked");
    }
}

#[test]
fn the_same_account_prints_no_isolation() {
    let (s, mut o) = reference();
    o.service_user = Some("agent".into());
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "ACCT-02").status, Status::Fail);
    assert!(r.render_human().contains("NO ISOLATION: same account"));
}

#[test]
fn inside_a_container_every_check_is_not_checked() {
    let (mut s, o) = reference();
    s.file("/.dockerenv", 0, 0, 0o644, "");
    s.link("/proc/self/ns/pid", 0, "pid:[4026532999]");
    let r = run(&s, &o, "linux");
    assert_eq!(r.counts().pass, 0);
    assert_eq!(r.counts().fail, 0);
    assert_eq!(r.exit_code(), EXIT_NOT_CHECKED);
    assert!(r
        .render_human()
        .contains("NO ISOLATION: inside a container; host not checked"));
}

#[test]
fn without_plat02_a_pass_is_withdrawn_but_a_fail_stays() {
    // WSL2: the distro runs outside the initial PID namespace.
    let (mut s, o) = reference();
    s.file(
        "/proc/sys/kernel/osrelease",
        0,
        0,
        0o444,
        "6.18.40.1-microsoft-standard-WSL2",
    );
    s.link("/proc/self/ns/pid", 0, "pid:[4026532001]");
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "PLAT-01").status, Status::Fail);
    assert_eq!(by_id(&r, "PLAT-02").status, Status::NotChecked);
    assert_eq!(r.counts().pass, 0, "{:#?}", r.checks);
    assert_eq!(by_id(&r, "OPER-01").reason_code, "precondition_plat02");
}

#[test]
fn macos_and_windows_get_the_stub() {
    let (s, o) = reference();
    for os in ["macos", "windows"] {
        let r = run(&s, &o, os);
        assert_eq!(r.counts().pass, 0);
        assert_eq!(r.counts().not_checked, CHECKS.len());
        assert_eq!(r.exit_code(), EXIT_NOT_CHECKED);
        assert!(r
            .render_human()
            .contains(&format!("NO ISOLATION: no isolation checks exist for {os}")));
    }
}

#[test]
fn options_reject_unknown_sections_ids_and_bad_names() {
    let cli = |f: &dyn Fn(&mut DoctorCli)| {
        let mut c = DoctorCli::default();
        f(&mut c);
        Options::from_cli(&c, None, None)
    };
    for sec in ["trust", "unit", "memory", "logs"] {
        assert!(cli(&|c| c.section = vec![sec.into()]).is_ok(), "{sec}");
    }
    assert!(cli(&|c| c.unit = Some("zenvoyd".into())).is_err());
    assert!(cli(&|c| c.unit = Some("-x.service".into())).is_err());
    assert!(cli(&|c| c.unit = Some("a b.service".into())).is_err());
    assert_eq!(
        cli(&|_| {}).unwrap().unit.as_deref(),
        Some("zenvoyd.service")
    );
    assert_eq!(cli(&|c| c.no_unit = true).unwrap().unit, None);
    assert!(cli(&|c| c.section = vec!["files".into()]).is_ok());
    assert!(
        Options::from_cli(&DoctorCli::default(), None, Some(PathBuf::from("rel.sock"))).is_err()
    );
    assert!(cli(&|c| c.section = vec!["bogus".into()]).is_err());
    assert!(cli(&|c| c.allowed_not_checked = vec!["OPER-9".into()]).is_err());
    assert!(cli(&|c| c.agent_users = vec!["a\nb".into()]).is_err());
    assert!(cli(&|c| c.agent_users = vec!["a:b".into()]).is_err());
    assert!(cli(&|c| c.operator_user = Some(String::new())).is_err());
    assert!(Options::from_cli(&DoctorCli::default(), Some(PathBuf::from("rel")), None).is_err());
    let o = cli(&|c| c.section = vec!["operator".into()]).unwrap();
    assert!(
        o.sections.contains(&Section::Platform),
        "platform always runs"
    );
    assert_eq!(cli(&|_| {}).unwrap().sections.len(), Section::ALL.len());
}

fn fact<'a>(r: &'a Report, key: &str) -> Option<&'a str> {
    r.facts
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[test]
fn untrusted_tools_are_never_run_and_their_checks_are_not_checked() {
    let (mut s, o) = reference();
    s.file("/usr/bin/getent", 1000, 1000, 0o755, "");
    s.dir("/usr/bin", 0, 0, 0o775);
    let r = run(&s, &o, "linux");
    assert!(s.calls.borrow().is_empty(), "{:?}", s.calls.borrow());
    for id in ["ACCT-01", "ACCT-03", "ACCT-04", "OPER-02"] {
        assert_eq!(
            by_id(&r, id).status,
            Status::NotChecked,
            "{id}: {}",
            by_id(&r, id).reason
        );
    }
    let f = fact(&r, "tool /usr/bin/getent").unwrap_or("");
    assert!(f.starts_with("not used"), "{f}");
}

#[test]
fn an_incomplete_walk_of_a_tool_is_not_checked() {
    let (mut s, mut o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\n",
    );
    s.error("/usr/bin", SysError::Failed("EIO".into()));
    o.agents_group = None;
    o.agent_users = vec!["agent".into()];
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "ACCT-03").status, Status::NotChecked);
    assert!(fact(&r, "tool /usr/bin/id")
        .unwrap_or("")
        .starts_with("not used"));
}

#[test]
fn missing_tools_fall_back_to_the_files_only_when_both_databases_are_exactly_files() {
    let (mut s, o) = reference();
    s.remove("/usr/bin/getent").remove("/usr/bin/id");
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\n",
    );
    let r = run(&s, &o, "linux");
    for id in ["ACCT-01", "ACCT-03", "ACCT-04", "OPER-02"] {
        assert_eq!(
            by_id(&r, id).status,
            Status::Pass,
            "{id}: {}",
            by_id(&r, id).reason
        );
    }
    // "files systemd" can name accounts the files do not hold.
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files systemd\ngroup: files systemd\n",
    );
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "ACCT-03").status, Status::NotChecked);
}

#[test]
fn a_tool_that_fails_at_run_time_is_never_replaced_by_the_files() {
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\n",
    );
    s.run_err("/usr/bin/id -G -- agent", SysError::Timeout);
    let r = run(&s, &o, "linux");
    assert_eq!(by_id(&r, "ACCT-03").status, Status::NotChecked);
}

#[test]
fn empty_success_answers_are_not_answers() {
    let (mut s, o) = reference();
    s.run_ok("/usr/bin/getent passwd -- agent", 0, "");
    let r = run(&s, &o, "linux");
    assert_eq!(
        by_id(&r, "ACCT-01").status,
        Status::NotChecked,
        "{}",
        by_id(&r, "ACCT-01").reason
    );
    let (mut s, o) = reference();
    s.run_ok("/usr/bin/id -G -- agent", 0, "\n");
    let r = run(&s, &o, "linux");
    assert_eq!(
        by_id(&r, "ACCT-03").status,
        Status::NotChecked,
        "{}",
        by_id(&r, "ACCT-03").reason
    );
    let (mut s, o) = reference();
    s.run_ok(
        "/usr/bin/getent passwd -- agent",
        0,
        "someoneelse:x:1001:1001::/:/bin/sh\n",
    );
    assert_eq!(
        by_id(&run(&s, &o, "linux"), "ACCT-01").status,
        Status::NotChecked
    );
}

/// #240: a host whose account database lists first an account named with a uid in digits
/// but carrying another uid. Two ways the doctor reads it: the account files directly (the
/// fallback when getent and id are absent and nsswitch.conf names only `files`), where a key
/// matches by name or uid; and the emulated getent, which reads a key in digits as a uid, as
/// getent does, so its answer and the local file's differ and the lookup is not answered.
fn impostor_host(line: &str, files_only: bool) -> FakeSys {
    let (mut s, _) = reference();
    let passwd = format!("{line}\n{PASSWD}");
    s.file("/etc/passwd", 0, 0, 0o644, &passwd);
    if files_only {
        s.remove("/usr/bin/getent").remove("/usr/bin/id");
        s.file(
            "/etc/nsswitch.conf",
            0,
            0,
            0o644,
            "passwd: files\ngroup: files\n",
        );
        s.nss = None;
    } else {
        s.nss = Some((passwd, GROUP.to_string()));
    }
    s
}

/// #240: every check that reports on an account the doctor identified by uid gives NOT CHECKED
/// with the mismatch named, never PASS or FAIL, when the lookup answers another uid.
#[test]
fn an_account_named_with_the_operators_uid_but_another_uid_is_not_the_operator() {
    for files_only in [true, false] {
        let s = impostor_host("1000:x:1234:1234::/home/x:/bin/bash", files_only);
        let (_, o) = reference();
        let r = run(&s, &o, "linux");
        let wrong: Vec<String> = ["OPER-02", "OPER-03", "OPER-04"]
            .into_iter()
            .map(|id| by_id(&r, id))
            .filter(|c| {
                let named = if files_only {
                    c.reason.contains("the lookup of uid") && c.reason.contains("uid 1234")
                } else {
                    c.reason.contains("NSS and the local file disagree")
                };
                c.status != Status::NotChecked || !named
            })
            .map(|c| format!("{} {:?}: {}", c.def.id, c.status, c.reason))
            .collect();
        assert!(wrong.is_empty(), "files_only={files_only}: {wrong:#?}");
        // The service account taken from the data dir's owner (uid 998) is looked up the same
        // way; without the rule FILE-01 compares the directory with the wrong account and fails.
        let s = impostor_host("998:x:4321:4321::/:/usr/sbin/nologin", files_only);
        let (_, mut o) = reference();
        o.service_user = None;
        o.unit = None;
        let r = run(&s, &o, "linux");
        let c = by_id(&r, "FILE-01");
        assert_eq!(
            c.status,
            Status::NotChecked,
            "files_only={files_only}: {}",
            c.reason
        );
        let named = if files_only {
            c.reason.contains("the lookup of uid") && c.reason.contains("uid 4321")
        } else {
            c.reason.contains("NSS and the local file disagree")
        };
        assert!(named, "files_only={files_only}: {}", c.reason);
    }
}

/// #240: a unit whose `User=` is a uid in digits names the service account by that uid, so its
/// lookup must answer that uid. With an account named with the digits but carrying another uid
/// listed first, no check reports PASS or FAIL on that other account; on a host without it the
/// same unit still resolves the service account and the checks pass.
#[test]
fn a_unit_user_in_digits_is_looked_up_as_that_uid() {
    let ids = [
        "ACCT-01", "ACCT-02", "ACCT-04", "FILE-01", "FILE-03", "FILE-04", "SOCK-01", "UNIT-03",
        "UNIT-04",
    ];
    let numeric_user = |s: &mut FakeSys| {
        s.run_ok(
            &show_key(&unit::show_args(UNIT)),
            0,
            &unit_show(&[("User", Some("998"))]),
        );
    };
    // The key comes from the unit's `User=`, or from `--service-user` with the unit saying the same.
    for (files_only, flag) in [
        (true, None),
        (false, None),
        (true, Some("998")),
        (false, Some("998")),
    ] {
        let mut s = impostor_host("998:x:4321:4321::/:/usr/sbin/nologin", files_only);
        numeric_user(&mut s);
        let (_, mut o) = reference();
        o.service_user = flag.map(String::from);
        let r = run(&s, &o, "linux");
        let wrong: Vec<String> = ids
            .into_iter()
            .map(|id| by_id(&r, id))
            .filter(|c| c.status != Status::NotChecked && c.reason.contains("4321"))
            .map(|c| format!("{} {:?}: {}", c.def.id, c.status, c.reason))
            .collect();
        assert!(
            wrong.is_empty(),
            "files_only={files_only} flag={flag:?}: {wrong:#?}"
        );
        for id in ["ACCT-02", "FILE-01", "UNIT-04"] {
            let c = by_id(&r, id);
            assert_eq!(
                c.status,
                Status::NotChecked,
                "files_only={files_only} {id}: {}",
                c.reason
            );
            // The stand-in is where a lookup by name and a lookup by uid part ways.
            if files_only && id != "ACCT-02" {
                assert!(c.reason.contains("the lookup of uid"), "{id}: {}", c.reason);
            }
        }
    }
    // The control: the same unit on a host without that account.
    let (mut s, mut o) = reference();
    numeric_user(&mut s);
    o.service_user = None;
    let r = run(&s, &o, "linux");
    for id in ["ACCT-02", "FILE-01", "UNIT-03", "UNIT-04"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::Pass, "{id}: {}", c.reason);
    }
}

#[test]
fn duplicate_or_disagreeing_nsswitch_lines_are_not_checked() {
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\npasswd: ldap\n",
    );
    assert_eq!(
        by_id(&run(&s, &o, "linux"), "AGNT-01").status,
        Status::NotChecked
    );
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\ninitgroups: files ldap\n",
    );
    assert_eq!(
        by_id(&run(&s, &o, "linux"), "AGNT-01").status,
        Status::NotChecked
    );
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\ninitgroups: files\n",
    );
    assert_eq!(by_id(&run(&s, &o, "linux"), "AGNT-01").status, Status::Pass);
}

#[test]
fn json_escapes_every_control_and_direction_character() {
    let (mut s, o) = reference();
    s.file(
        "/proc/sys/kernel/osrelease",
        0,
        0,
        0o444,
        "6.8.0\u{7f}\u{85}\u{9b}2J\u{202e}\u{2066}\u{2028}x",
    );
    let json = run(&s, &o, "linux").render_json().unwrap();
    for c in [
        '\u{7f}', '\u{85}', '\u{9b}', '\u{202e}', '\u{2066}', '\u{2028}',
    ] {
        assert!(!json.contains(c), "raw {:?} in JSON", c);
    }
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["platform"]["kernel_release"]
        .as_str()
        .unwrap()
        .contains('\u{202e}'));
}

/// One observation failing at a time: no check may keep a PASS whose stated observation changed,
/// i.e. a single error never turns into a different PASS.
#[test]
fn a_single_failing_observation_never_becomes_a_different_pass() {
    let (s0, o) = reference();
    let base = run(&s0, &o, "linux");
    let calls: Vec<String> = s0.calls.borrow().clone();
    // Every path the run asked about, including ones that do not exist.
    let paths: Vec<std::path::PathBuf> = s0.seen.borrow().iter().cloned().collect();
    assert!(paths.len() > 30, "{}", paths.len());
    let check = |r: &Report, what: &str| {
        for c in &r.checks {
            if c.status == Status::Pass {
                let b = by_id(&base, c.def.id);
                assert_eq!(
                    c.reason, b.reason,
                    "{what}: {} passed with a changed observation",
                    c.def.id
                );
            }
        }
    };
    // NotFound is left out: by the absence rule it is an observation (the path is absent).
    for e in [
        SysError::Failed("EIO".into()),
        SysError::Denied,
        SysError::TooLarge,
        SysError::NotRegular,
        SysError::Changed,
    ] {
        for p in &paths {
            let (mut s, _) = reference();
            s.errors.insert(p.clone(), e.clone());
            check(&run(&s, &o, "linux"), &format!("{} {e:?}", p.display()));
        }
    }
    for call in calls {
        let (mut s, _) = reference();
        s.run_err(&call, SysError::Timeout);
        check(&run(&s, &o, "linux"), &call);
    }
    // Each probe answer in turn becomes one that is not in the errno table, and the probe run
    // as a whole fails.
    let probes: Vec<_> = s0.probes_asked.borrow().clone();
    assert!(probes.len() > 20, "{}", probes.len());
    for p in probes {
        for raw in [Err(1), Err(2), Err(5)] {
            let (mut s, _) = reference();
            s.probe_raw.insert((p.path.clone(), p.access), raw);
            check(&run(&s, &o, "linux"), &format!("probe {p:?} {raw:?}"));
        }
    }
    let (mut s, _) = reference();
    s.probe_failure = Some("probe child after the probes: 2 threads, expected 1".into());
    check(&run(&s, &o, "linux"), "probe run failed");
}

#[test]
fn json_carries_only_printable_ascii_and_round_trips() {
    let (mut s, o) = reference();
    let k = "6.8.0\u{61c}\u{e9}\u{1f600}x";
    s.file("/proc/sys/kernel/osrelease", 0, 0, 0o444, k);
    let json = run(&s, &o, "linux").render_json().unwrap();
    assert!(
        json.bytes()
            .all(|b| b == b'\n' || (0x20..0x7f).contains(&b)),
        "non-ASCII or control byte in JSON"
    );
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["platform"]["kernel_release"], k);
}

/// A whole run against the real host, unprivileged, writes nothing: a temp tree (data dir,
/// socket dir) is identical before and after, and a missing `--dir` is not created. As a
/// non-root user no probe child is started; tools (`getent`, `id`, `systemctl show`) run if
/// present.
#[cfg(target_os = "linux")]
#[test]
fn a_whole_run_writes_nothing_to_the_tree_it_checks() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn snapshot(root: &std::path::Path) -> Vec<(PathBuf, u32, u64, i64, i64, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(p) = stack.pop() {
            let m = std::fs::symlink_metadata(&p).unwrap();
            let content = if m.is_file() {
                std::fs::read(&p).unwrap()
            } else {
                Vec::new()
            };
            out.push((p.clone(), m.mode(), m.size(), m.mtime(), m.ctime(), content));
            if m.is_dir() {
                for e in std::fs::read_dir(&p).unwrap() {
                    stack.push(e.unwrap().path());
                }
            }
        }
        out.sort();
        out
    }
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    for f in DATA_FILES.iter().chain(&["ledger.lock"]) {
        std::fs::write(data.join(f), b"content").unwrap();
    }
    let run_dir = tmp.path().join("run");
    std::fs::create_dir(&run_dir).unwrap();
    let sock = run_dir.join("zenvoyd.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let before = snapshot(tmp.path());
    let me = rustix::process::geteuid().as_raw().to_string();
    for dir in [data.clone(), tmp.path().join("missing")] {
        let opts = Options {
            dir: Some(dir),
            socket: Some(sock.clone()),
            agent_users: vec![me.clone()],
            unit: Some("zenvoyd-doctor-test-absent.service".into()),
            sections: Section::ALL.into_iter().collect(),
            ..Options::default()
        };
        let r = run(&sys::LinuxSys, &opts, "linux");
        assert_eq!(r.checks.len(), CHECKS.len());
    }
    assert_eq!(snapshot(tmp.path()), before);
    assert!(!tmp.path().join("missing").exists());
}

/// #240: only a uid's canonical digits are a uid key; anything else is a name.
#[test]
fn only_canonical_digits_are_a_uid_key() {
    use super::accounts::uid_key;
    assert_eq!(uid_key("998"), Some(998));
    assert_eq!(uid_key("0"), Some(0));
    assert_eq!(uid_key("4294967295"), Some(u32::MAX));
    for name in [
        "",
        "zenvoy",
        "0998",
        "+998",
        " 998",
        "998 ",
        "-1",
        "4294967296",
        "99a",
    ] {
        assert_eq!(uid_key(name), None, "{name:?}");
    }
}
