//! One PASS, one FAIL and one NOT CHECKED fixture per probe check, plus the rules that keep a
//! probe from ever giving a PASS it did not observe.

use super::*;
use crate::doctor::{
    accounts::Context,
    probe::Target,
    run,
    sys::FakeSys,
    tests::{by_id, reference, DATA_DIR, DATA_FILES, EACCES, SOCKET},
    Options, Report, Status,
};

const PROBED_IDS: &[&str] = &[
    "PROBE-01", "PROBE-02", "ACCT-08", "ACCT-09", "ACCT-10", "ACCT-11", "OPER-03", "OPER-04",
    "FILE-05", "SOCK-02", "UNIT-05", "FILE-02", "UNIT-01",
];
/// The checks whose answers come from probes other than the controls.
const JUDGED: &[&str] = &[
    "ACCT-08", "ACCT-09", "ACCT-10", "ACCT-11", "OPER-03", "OPER-04", "FILE-05", "SOCK-02",
    "UNIT-05",
];

fn go(s: &FakeSys, o: &Options) -> Report {
    run(s, o, "linux")
}

fn st(r: &Report, id: &str) -> Status {
    by_id(r, id).status
}

fn assert_all(r: &Report, ids: &[&str], want: Status, code: &str) {
    for id in ids {
        let c = by_id(r, id);
        assert_eq!(c.status, want, "{id}: {} {}", c.reason_code, c.reason);
        assert_eq!(c.reason_code, code, "{id}: {}", c.reason);
    }
}

#[test]
fn the_reference_deployment_passes_every_probe_check_with_the_agents_full_credentials() {
    let (s, o) = reference();
    let r = go(&s, &o);
    for id in PROBED_IDS {
        assert_eq!(st(&r, id), Status::Pass, "{id}: {}", by_id(&r, id).reason);
    }
    assert_eq!(
        *s.probe_targets.borrow(),
        vec![Target {
            uid: 1001,
            gid: 1001,
            groups: vec![1001, 1500]
        }]
    );
}

// ---- preconditions: no probe runs at all ----

#[test]
fn without_root_or_plat02_no_probe_runs_and_every_probe_check_is_not_checked() {
    let (mut s, o) = reference();
    s.euid = 1000;
    let r = go(&s, &o);
    assert_all(&r, PROBED_IDS, Status::NotChecked, "needs_root");
    assert!(s.probe_targets.borrow().is_empty());

    let (s, o) = reference();
    let ctx = Context::load(&s, &o);
    let (checks, _) = super::checks(&ctx, &o, false, &Extra::none());
    for c in checks.iter().filter(|c| PROBED_IDS.contains(&c.def.id)) {
        assert_eq!(c.status, Status::NotChecked, "{}", c.def.id);
        assert_eq!(c.reason_code, "precondition_plat02");
    }
    assert!(s.probe_targets.borrow().is_empty());
}

#[test]
fn an_unknown_agent_or_none_at_all_is_not_checked() {
    let (s, mut o) = reference();
    o.agent_users = vec!["ghost".into()];
    let r = go(&s, &o);
    for id in PROBED_IDS {
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
    }
    let (s, mut o) = reference();
    o.agents_group = None;
    let r = go(&s, &o);
    assert_all(&r, PROBED_IDS, Status::NotChecked, "no_agent");
}

#[test]
fn a_failed_probe_run_is_not_checked_everywhere_never_pass() {
    let (mut s, o) = reference();
    s.probe_failure =
        Some("probe child before the probes: groups {1001}, expected {1001, 1500}".into());
    let r = go(&s, &o);
    assert_all(&r, PROBED_IDS, Status::NotChecked, "probe_failed");
    assert!(by_id(&r, "ACCT-08")
        .reason
        .contains("expected {1001, 1500}"));
}

// ---- PROBE-01 ----

#[test]
fn probe01_without_a_control_or_with_a_denied_control_withdraws_every_probe_answer() {
    // No directory the agent owns: no child is started.
    let (mut s, o) = reference();
    s.dir("/home/agent", 0, 0, 0o755);
    let r = go(&s, &o);
    assert_all(&r, PROBED_IDS, Status::NotChecked, "no_positive_control");
    assert!(s.probe_targets.borrow().is_empty());

    // The owner search bit is off: not a control either.
    let (mut s, o) = reference();
    s.dir("/home/agent", 1001, 1001, 0o640);
    assert_all(
        &go(&s, &o),
        PROBED_IDS,
        Status::NotChecked,
        "no_positive_control",
    );

    // /run/user/<uid> serves as the control when the home is not one.
    let (mut s, o) = reference();
    s.remove("/home/agent")
        .dir("/run/user", 0, 0, 0o755)
        .dir("/run/user/1001", 1001, 1001, 0o700)
        .probe("/run/user/1001", Access::Exec, Ok(()));
    assert_eq!(st(&go(&s, &o), "PROBE-01"), Status::Pass);

    // The control is denied or not answered: nothing the probe said is used, even FAILs.
    for raw in [Err(13), Err(1), Err(2)] {
        let (mut s, o) = reference();
        s.probe("/home/agent", Access::Exec, raw)
            .probe("/etc", Access::Write, Ok(()));
        let r = go(&s, &o);
        assert_all(&r, PROBED_IDS, Status::NotChecked, "control_denied");
    }
}

// ---- PROBE-02 ----

#[test]
fn probe02_pass_not_checked_without_a_path_and_a_denial_withdraws_the_agents_passes() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "PROBE-02"), Status::Pass);
    assert!(by_id(&r, "PROBE-02").reason.contains("gid 1500"));

    // No control path (daemon stopped: the socket directory is gone): PROBE-02 alone is NOT
    // CHECKED and the other checks stand.
    let (mut s, o) = reference();
    s.remove(SOCKET).remove("/run/zenvoy");
    let r = go(&s, &o);
    assert_eq!(st(&r, "PROBE-02"), Status::NotChecked);
    assert_eq!(by_id(&r, "PROBE-02").reason_code, "no_control_path");
    for id in [
        "PROBE-01", "ACCT-08", "ACCT-09", "ACCT-10", "ACCT-11", "FILE-05",
    ] {
        assert_eq!(st(&r, id), Status::Pass, "{id}");
    }

    // Other bits also grant it: not a supplementary-group control.
    let (mut s, o) = reference();
    s.dir("/run/zenvoy", 998, 1500, 0o751)
        .socket(SOCKET, 998, 1500, 0o662);
    assert_eq!(
        by_id(&go(&s, &o), "PROBE-02").reason_code,
        "no_control_path"
    );

    // The agent has no supplementary group.
    let (s, mut o) = reference();
    o.agents_group = None;
    o.agent_users = vec!["agent".into()];
    let mut s = s;
    let group = "root:x:0:\nadm:x:4:opuser\nsudo:x:27:opuser\ndocker:x:999:\npolkitd:x:997:\nzenvoy:x:998:\nopuser:x:1000:\nagent:x:1001:\nzenvoy-agents:x:1500:\n";
    s.file("/etc/group", 0, 0, 0o644, group);
    s.nss = Some((crate::doctor::tests::PASSWD.to_string(), group.to_string()));
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "PROBE-02").reason_code, "no_supplementary_group");
    assert_eq!(st(&r, "ACCT-11"), Status::Pass);

    // Denied where the group grants it: the probe may lack the group, so every PASS of this
    // agent is withdrawn.
    let (mut s, o) = reference();
    s.probe("/run/zenvoy", Access::Exec, Err(13));
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "PROBE-02").reason_code, "group_control_denied");
    for id in JUDGED {
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
        assert_eq!(by_id(&r, id).reason_code, "group_control_denied");
    }
    assert_eq!(st(&r, "PROBE-01"), Status::Pass);
}

// ---- ACCT-08 ----

#[test]
fn acct08_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-08"), Status::Pass);
    assert_eq!(by_id(&r, "ACCT-08").reason_code, "absent");

    let (mut s, o) = reference();
    s.socket("/var/run/docker.sock", 0, 999, 0o660).probe(
        "/var/run/docker.sock",
        Access::Write,
        Ok(()),
    );
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-08"), Status::Fail);
    assert!(by_id(&r, "ACCT-08").reason.contains("/var/run/docker.sock"));

    // The agent's own rootless runtime socket counts too.
    let (mut s, o) = reference();
    s.socket("/run/user/1001/docker.sock", 1001, 1001, 0o600)
        .probe("/run/user/1001/docker.sock", Access::Write, Ok(()));
    assert_eq!(st(&go(&s, &o), "ACCT-08"), Status::Fail);

    // Present per root, ENOENT or EPERM from the probe: not an answer, never absent.
    for raw in [Err(2), Err(1)] {
        let (mut s, o) = reference();
        s.socket("/run/podman/podman.sock", 0, 0, 0o660).probe(
            "/run/podman/podman.sock",
            Access::Write,
            raw,
        );
        assert_eq!(st(&go(&s, &o), "ACCT-08"), Status::NotChecked);
    }
    // The root side cannot see it: not absent.
    let (mut s, o) = reference();
    s.error("/run/containerd/containerd.sock", SysError::Denied);
    assert_eq!(st(&go(&s, &o), "ACCT-08"), Status::NotChecked);
}

// ---- ACCT-09 ----

#[test]
fn acct09_pass_fail_not_checked_and_the_agents_own_journal() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-09"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-09").reason
    );
    assert!(by_id(&r, "ACCT-09")
        .reason
        .contains("2 journal file(s) of agent itself"));

    let (mut s, o) = reference();
    s.probe("/var/log/syslog", Access::Read, Ok(()));
    assert_eq!(st(&go(&s, &o), "ACCT-09"), Status::Fail);

    let (mut s, o) = reference();
    s.probe(
        "/var/log/journal/0123abcd/system.journal",
        Access::Read,
        Ok(()),
    );
    assert_eq!(st(&go(&s, &o), "ACCT-09"), Status::Fail);

    // Only the agent's own uid is skipped, not every uid that starts with the same digits.
    let (mut s, o) = reference();
    let other = "/var/log/journal/0123abcd/user-10010.journal";
    s.file(other, 0, 101, 0o640, "")
        .probe(other, Access::Read, Ok(()));
    assert_eq!(st(&go(&s, &o), "ACCT-09"), Status::Fail);

    let (mut s, o) = reference();
    s.error("/var/log/journal", SysError::Denied);
    assert_eq!(st(&go(&s, &o), "ACCT-09"), Status::NotChecked);
}

// ---- ACCT-10 ----

#[test]
fn acct10_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-10"), Status::Pass);
    assert!(by_id(&r, "ACCT-10")
        .reason
        .contains("1 other entry in /dev/input not probed"));

    let (mut s, o) = reference();
    s.probe("/dev/input/event0", Access::Read, Ok(()));
    assert_eq!(st(&go(&s, &o), "ACCT-10"), Status::Fail);

    let (mut s, o) = reference();
    s.probe("/dev/input/event0", Access::Read, Err(2));
    assert_eq!(st(&go(&s, &o), "ACCT-10"), Status::NotChecked);

    // No input devices at all, seen by root: PASS on absence.
    let (mut s, o) = reference();
    s.remove("/dev/input/event0")
        .remove("/dev/input/mice")
        .remove("/dev/input");
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-10"), Status::Pass);
    assert_eq!(by_id(&r, "ACCT-10").reason_code, "absent");
}

// ---- ACCT-11 ----

#[test]
fn acct11_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "ACCT-11"), Status::Pass);

    let (mut s, o) = reference();
    s.dir("/etc/cron.d", 0, 1001, 0o775)
        .probe("/etc/cron.d", Access::Write, Ok(()));
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-11"), Status::Fail);
    assert!(by_id(&r, "ACCT-11").reason.contains("/etc/cron.d"));

    // A read-only file system is a denial for a write probe.
    let (mut s, o) = reference();
    s.probe("/usr/local/bin", Access::Write, Err(30));
    assert_eq!(st(&go(&s, &o), "ACCT-11"), Status::Pass);

    let (mut s, o) = reference();
    s.probe("/usr/local/bin", Access::Write, Err(22));
    assert_eq!(st(&go(&s, &o), "ACCT-11"), Status::NotChecked);
}

// ---- FILE-05 ----

#[test]
fn file05_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "FILE-05"), Status::Pass);

    for (file, access) in [
        ("keystore.age", Access::OpenRead),
        ("policy.toml", Access::Write),
        ("ledger.jsonl", Access::Read),
        ("wallet.sqlite", Access::Read),
    ] {
        let (mut s, o) = reference();
        s.probe(&format!("{DATA_DIR}/{file}"), access, Ok(()));
        assert_eq!(
            st(&go(&s, &o), "FILE-05"),
            Status::Fail,
            "{file} {access:?}"
        );
    }
    let (mut s, o) = reference();
    s.probe(DATA_DIR, Access::Read, Ok(()));
    assert_eq!(st(&go(&s, &o), "FILE-05"), Status::Fail);

    // EPERM is not a denial.
    let (mut s, o) = reference();
    s.probe(DATA_DIR, Access::Read, Err(1));
    assert_eq!(st(&go(&s, &o), "FILE-05"), Status::NotChecked);

    let (s, mut o) = reference();
    o.dir = None;
    // The unit's ExecStart would name it otherwise.
    o.unit = None;
    assert_eq!(by_id(&go(&s, &o), "FILE-05").reason_code, "no_dir");

    let (s, mut o) = reference();
    o.dir = Some("/var/lib/zenvoy/missing".into());
    // Without a unit: the unit's own data dir would be checked otherwise.
    o.unit = None;
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "FILE-05").reason_code, "dir_missing");
    assert!(!s
        .nodes
        .contains_key(std::path::Path::new("/var/lib/zenvoy/missing")));

    // A keystore that is a link: the no-follow open is not planned on it; the access checks
    // still go through it.
    let (mut s, o) = reference();
    let ks = format!("{DATA_DIR}/keystore.age");
    s.link(&ks, 998, "/tmp/elsewhere");
    let _ = go(&s, &o);
    let asked = s.probes_asked.borrow();
    assert!(!asked.contains(&Probe::new(&ks, Access::OpenRead)));
    assert!(asked.contains(&Probe::new(&ks, Access::Read)));
}

// ---- SOCK-02 ----

#[test]
fn sock02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "SOCK-02"), Status::Pass);

    let (mut s, o) = reference();
    s.probe("/run/zenvoy", Access::Write, Ok(()));
    assert_eq!(st(&go(&s, &o), "SOCK-02"), Status::Fail);

    let (s, mut o) = reference();
    o.socket = None;
    // The unit's ExecStart would name it otherwise.
    o.unit = None;
    assert_eq!(by_id(&go(&s, &o), "SOCK-02").reason_code, "no_socket");

    let (mut s, o) = reference();
    s.remove(SOCKET).remove("/run/zenvoy");
    assert_eq!(
        by_id(&go(&s, &o), "SOCK-02").reason_code,
        "socket_dir_missing"
    );
}

// ---- never PASS from a non-denial ----

/// Every probe other than the controls answers ENOENT, EPERM, ELOOP, EINVAL or EIO (and EROFS
/// on the read probes): no check may PASS on a denial. Paths the root side saw as absent may
/// still PASS on absence, with their own reason code.
#[test]
fn no_errno_outside_the_table_gives_a_pass_from_a_denial() {
    for n in [2, 1, 40, 22, 5, 30] {
        let (mut s, o) = reference();
        let keys: Vec<_> = s.probe_raw.keys().cloned().collect();
        for (path, access) in keys {
            let control = (path.as_path() == std::path::Path::new("/home/agent")
                && access == Access::Exec)
                || path.as_path() == std::path::Path::new("/run/zenvoy") && access == Access::Exec
                || path.as_path() == std::path::Path::new(SOCKET);
            if control || (n == 30 && access == Access::Write) {
                continue;
            }
            s.probe_raw.insert((path, access), Err(n));
        }
        let r = go(&s, &o);
        // With EROFS only the read probes changed; the write-only checks keep their denials.
        let judged: &[&str] = if n == 30 {
            &["ACCT-09", "ACCT-10"]
        } else {
            JUDGED
        };
        for id in judged {
            let c = by_id(&r, id);
            assert!(
                !(c.status == Status::Pass && c.reason_code == "denied"),
                "errno {n}: {id} passed on {}",
                c.reason
            );
        }
        for id in ["ACCT-09", "ACCT-10", "FILE-05", "UNIT-05"] {
            assert_eq!(st(&r, id), Status::NotChecked, "errno {n}: {id}");
        }
        // The checks with a probe half pass on their root half only with every probe denied.
        if n != 30 {
            for id in ["FILE-02", "UNIT-01"] {
                assert_eq!(st(&r, id), Status::NotChecked, "errno {n}: {id}");
            }
        }
    }
}

#[test]
fn every_data_file_is_probed_for_read_write_and_open() {
    let (s, o) = reference();
    let _ = go(&s, &o);
    let asked = s.probes_asked.borrow();
    for f in DATA_FILES {
        for a in [Access::Read, Access::Write, Access::OpenRead] {
            let p = Probe::new(format!("{DATA_DIR}/{f}"), a);
            assert!(asked.contains(&p), "{p:?}");
        }
    }
    assert!(asked.contains(&Probe::new(DATA_DIR, Access::Read)));
    // The no-follow open is planned only for the data files and the daemon's /proc entries
    // (UNIT-05).
    assert!(!asked.iter().any(|p| p.access == Access::OpenRead
        && !p.path.starts_with(DATA_DIR)
        && !p.path.starts_with("/proc/777")));
}

// ---- the system precondition ----

#[test]
fn a_refused_system_precondition_runs_no_probe() {
    for bad in ["1\n", "", "3\n", "0\n0\n"] {
        let (mut s, o) = reference();
        s.file("/proc/sys/fs/suid_dumpable", 0, 0, 0o644, bad);
        let r = go(&s, &o);
        assert_all(
            &r,
            PROBED_IDS,
            Status::NotChecked,
            crate::doctor::probe::PRECONDITION_CODE,
        );
        assert!(s.probe_targets.borrow().is_empty(), "{bad:?}");
        assert!(s.probes_asked.borrow().is_empty());
    }
    let (mut s, o) = reference();
    s.remove("/proc/sys/fs/suid_dumpable");
    let r = go(&s, &o);
    assert_all(
        &r,
        PROBED_IDS,
        Status::NotChecked,
        crate::doctor::probe::PRECONDITION_CODE,
    );
    let (mut s, o) = reference();
    s.file("/proc/sys/fs/suid_dumpable", 0, 0, 0o644, "1\n");
    let r = go(&s, &o);
    assert!(r
        .facts
        .iter()
        .any(|(k, v)| k == "fs.suid_dumpable" && v == "1"));
}

// ---- paths of the probed account itself ----

#[test]
fn a_denial_or_absence_on_the_agents_own_paths_is_not_counted() {
    let (mut s, o) = reference();
    s.dir("/run/user", 0, 0, 0o755)
        .dir("/run/user/1001", 1001, 1001, 0o700)
        .probe("/run/user/1001", Access::Exec, Ok(()))
        .socket("/run/user/1001/docker.sock", 1001, 1001, 0o000)
        .probe("/run/user/1001/docker.sock", Access::Write, Err(13));
    let r = go(&s, &o);
    assert_ne!(
        st(&r, "ACCT-08"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-08").reason
    );
    // Allowed on its own path stays FAIL.
    let (mut s, o) = reference();
    s.dir("/run/user", 0, 0, 0o755)
        .dir("/run/user/1001", 1001, 1001, 0o700)
        .socket("/run/user/1001/docker.sock", 1001, 1001, 0o600)
        .probe("/run/user/1001/docker.sock", Access::Write, Ok(()));
    assert_eq!(st(&go(&s, &o), "ACCT-08"), Status::Fail);
    // Absent under its own directory: not counted, and said so.
    let (mut s, o) = reference();
    s.dir("/run/user", 0, 0, 0o755)
        .dir("/run/user/1001", 1001, 1001, 0o700);
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-08"), Status::Pass);
    assert!(by_id(&r, "ACCT-08")
        .reason
        .contains("own directory not counted"));
}

// ---- FILE-05 without the daemon's files ----

#[test]
fn file05_needs_the_keystore_and_policy_and_names_what_is_absent() {
    let (mut s, o) = reference();
    for f in DATA_FILES {
        s.remove(&format!("{DATA_DIR}/{f}"));
    }
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "FILE-05"),
        Status::NotChecked,
        "{}",
        by_id(&r, "FILE-05").reason
    );
    assert_eq!(by_id(&r, "FILE-05").reason_code, "data_file_absent");

    // Before the first run the ledger and wallet DB may be missing: PASS, naming them.
    let (mut s, o) = reference();
    s.remove(&format!("{DATA_DIR}/ledger.jsonl"))
        .remove(&format!("{DATA_DIR}/wallet.sqlite"));
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-05"), Status::Pass);
    assert!(by_id(&r, "FILE-05").reason.contains("ledger.jsonl absent"));
    assert!(by_id(&r, "FILE-05").reason.contains("wallet.sqlite absent"));
}

// ---- FILE-05 and the pending-payment store ----

#[test]
fn file05_probes_the_pending_store_when_it_exists() {
    let pending = format!("{DATA_DIR}/{}", crate::pending::PENDING_FILE);
    // Absent (before the first run, or moved aside by an operator command): PASS, named.
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-05"), Status::Pass);
    assert!(by_id(&r, "FILE-05").reason.contains("pending.json absent"));

    let with_store = || {
        let (mut s, o) = reference();
        s.file(&pending, 998, 998, 0o600, "");
        for a in [Access::Read, Access::Write, Access::OpenRead] {
            s.probe(&pending, a, EACCES);
        }
        (s, o)
    };
    let (s, o) = with_store();
    assert_eq!(st(&go(&s, &o), "FILE-05"), Status::Pass);
    for access in [Access::Read, Access::Write, Access::OpenRead] {
        let (mut s, o) = with_store();
        s.probe(&pending, access, Ok(()));
        assert_eq!(st(&go(&s, &o), "FILE-05"), Status::Fail, "{access:?}");
    }
}

// ---- nothing in a journal directory is skipped without a record ----

#[test]
fn acct09_records_journal_entries_it_does_not_read() {
    let (mut s, o) = reference();
    s.link("/var/log/journal/feedbeef", 0, "/tmp/elsewhere");
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-09"), Status::NotChecked);
    assert_eq!(by_id(&r, "ACCT-09").reason_code, "unexpected_entry");

    let (mut s, o) = reference();
    s.file("/var/log/journal/0123abcd/notes.txt", 0, 0, 0o644, "");
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-09"), Status::Pass);
    assert!(by_id(&r, "ACCT-09")
        .reason
        .contains("1 other entry in journal directories"));
}

// ---- OPER-03: the operator's home directory ----

#[test]
fn oper03_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "OPER-03"),
        Status::Pass,
        "{}",
        by_id(&r, "OPER-03").reason
    );

    // A 0755 home: the agent can enter and list it.
    let (mut s, o) = reference();
    s.dir("/home/opuser", 1000, 1000, 0o755)
        .probe("/home/opuser", Access::Read, Ok(()))
        .probe("/home/opuser", Access::Exec, Ok(()));
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-03"), Status::Fail);
    assert!(by_id(&r, "OPER-03").reason.contains("0755"));

    let (mut s, o) = reference();
    s.probe("/home/opuser", Access::Write, Ok(()));
    assert_eq!(st(&go(&s, &o), "OPER-03"), Status::Fail);

    // Operator unknown.
    let (mut s, o) = reference();
    s.remove("/proc/self/loginuid");
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-03"), Status::NotChecked);
    assert_eq!(by_id(&r, "OPER-03").reason_code, "unknown_operator");

    // Home absent: NOT CHECKED, never a PASS on absence.
    let (mut s, o) = reference();
    s.remove("/home/opuser");
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-03"), Status::NotChecked);
    assert_eq!(by_id(&r, "OPER-03").reason_code, "home_absent");

    // EPERM is not a denial.
    let (mut s, o) = reference();
    s.probe("/home/opuser", Access::Exec, Err(1));
    assert_eq!(st(&go(&s, &o), "OPER-03"), Status::NotChecked);
}

// ---- OPER-04: the operator's runtime directory ----

const OPER_RUN: &str = "/run/user/1000";

#[test]
fn oper04_pass_when_list_enter_and_write_are_all_denied() {
    let (s, o) = reference();
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-04");
    assert_eq!(c.status, Status::Pass, "{} {}", c.reason_code, c.reason);
    assert_eq!(c.reason_code, "denied");
    // The three accesses on the directory and a write on each of /, /run and /run/user.
    assert!(
        c.reason.contains("denied on 6 present path(s)"),
        "{}",
        c.reason
    );
    let asked = s.probes_asked.borrow();
    for a in [Access::Read, Access::Exec, Access::Write] {
        assert!(asked.contains(&Probe::new(OPER_RUN, a)), "{a:?}");
    }
}

#[test]
fn oper04_fails_when_the_agent_can_list_enter_or_write_it() {
    for access in [Access::Read, Access::Exec, Access::Write] {
        let (mut s, o) = reference();
        s.probe(OPER_RUN, access, Ok(()));
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-04");
        assert_eq!(c.status, Status::Fail, "{access:?}: {}", c.reason);
        assert_eq!(c.reason_code, "allowed");
        assert!(c.reason.contains(OPER_RUN), "{}", c.reason);
        assert!(c.reason.contains("logind creates it 0700"), "{}", c.reason);
    }
}

#[test]
fn oper04_is_not_checked_without_a_runtime_dir_an_operator_or_an_answer() {
    // No login session of the operator now: nothing was observed, never a PASS on absence.
    let (mut s, o) = reference();
    s.remove(OPER_RUN);
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-04");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "runtime_dir_absent");
    assert!(c.reason.contains("no login session"), "{}", c.reason);

    // The operator is unknown.
    let (mut s, o) = reference();
    s.remove("/proc/self/loginuid");
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-04"), Status::NotChecked);
    assert_eq!(by_id(&r, "OPER-04").reason_code, "unknown_operator");

    // The root side cannot see it.
    let (mut s, o) = reference();
    s.error(OPER_RUN, SysError::Denied);
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-04"), Status::NotChecked);
    assert_eq!(by_id(&r, "OPER-04").reason_code, "unobservable");

    // Not a directory (a link to somewhere else): not probed, never PASS.
    let (mut s, o) = reference();
    s.remove(OPER_RUN).link(OPER_RUN, 1000, "/tmp/elsewhere");
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-04"), Status::NotChecked);
    assert_eq!(by_id(&r, "OPER-04").reason_code, "not_a_directory");
    assert!(!s
        .probes_asked
        .borrow()
        .iter()
        .any(|p| p.path.as_path() == std::path::Path::new(OPER_RUN)));

    // A probe that gives no answer, or one that is not a denial.
    for raw in [Err(1), Err(2), Err(5)] {
        let (mut s, o) = reference();
        s.probe(OPER_RUN, Access::Exec, raw);
        let r = go(&s, &o);
        assert_eq!(st(&r, "OPER-04"), Status::NotChecked, "{raw:?}");
        assert_eq!(by_id(&r, "OPER-04").reason_code, "probe_inconclusive");
    }
}

/// The account found for the operator's uid must have that uid.
/// OPER-03 and OPER-04 are then NOT CHECKED, and the other account's paths are not probed.
#[test]
fn oper03_and_oper04_refuse_a_lookup_that_answers_another_uid() {
    let (mut s, o) = reference();
    s.remove("/usr/bin/getent").remove("/usr/bin/id");
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\n",
    );
    let passwd = crate::doctor::tests::PASSWD.replace(
        "opuser:x:1000:1000",
        "1000:x:2000:2000::/home/other:/bin/bash\nopuser:x:1000:1000",
    );
    s.file("/etc/passwd", 0, 0, 0o644, &passwd);
    s.dir("/run/user/1000", 1000, 1000, 0o777)
        .probe("/run/user/1000", Access::Read, Ok(()))
        .probe("/run/user/1000", Access::Exec, Ok(()))
        .probe("/run/user/1000", Access::Write, Ok(()))
        .dir("/run/user/2000", 2000, 2000, 0o700)
        .probe("/run/user/2000", Access::Read, EACCES)
        .probe("/run/user/2000", Access::Exec, EACCES)
        .probe("/run/user/2000", Access::Write, EACCES)
        .dir("/home/other", 2000, 2000, 0o700)
        .probe("/home/other", Access::Read, EACCES)
        .probe("/home/other", Access::Exec, EACCES)
        .probe("/home/other", Access::Write, EACCES);
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "OPER-01").status, Status::Pass);
    for id in ["OPER-03", "OPER-04"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::NotChecked, "{id}: {}", c.reason);
        assert_eq!(c.reason_code, "lookup_failed", "{id}: {}", c.reason);
        assert!(c.reason.contains("the lookup of uid"), "{id}: {}", c.reason);
        assert!(c.reason.contains("uid 2000"), "{id}: {}", c.reason);
    }
    let asked = s.probes_asked.borrow();
    assert!(!asked
        .iter()
        .any(|p| p.path.starts_with("/run/user/2000") || p.path.starts_with("/home/other")));
}

/// A PASS says the directory is the operator's: one owned by anyone else is NOT CHECKED and not
/// probed, and the PASS names the path, its owner and its mode.
#[test]
fn oper04_needs_a_runtime_dir_owned_by_the_operator_and_shows_it() {
    for owner in [0, 998, 4321] {
        let (mut s, o) = reference();
        s.dir(OPER_RUN, owner, owner, 0o700);
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-04");
        assert_eq!(c.status, Status::NotChecked, "{owner}: {}", c.reason);
        assert_eq!(c.reason_code, "unexpected_owner", "{owner}: {}", c.reason);
        assert!(c.reason.contains(&format!("uid {owner}")), "{}", c.reason);
        assert!(!s
            .probes_asked
            .borrow()
            .iter()
            .any(|p| p.path.as_path() == std::path::Path::new(OPER_RUN)));
    }
    let (s, o) = reference();
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-04");
    assert_eq!(c.status, Status::Pass, "{}", c.reason);
    assert!(
        c.reason
            .contains("/run/user/1000: a directory owned by uid 1000, mode 0700"),
        "{}",
        c.reason
    );
}

/// OPER-03 and OPER-04 also observe the directory that holds the home or the runtime directory,
/// the last step of their walk from `/`: root-owned with no group or other write (root
/// `lstat`), and not writable as the agent. Otherwise NOT CHECKED, or FAIL when the agent was
/// allowed to write it.
#[test]
fn oper03_and_oper04_observe_the_directory_that_holds_their_path() {
    for (id, parent, path) in [
        ("OPER-03", "/home", "/home/opuser"),
        ("OPER-04", "/run/user", OPER_RUN),
    ] {
        // The reference: root-owned 0755, write denied as the agent, and said in the PASS.
        let (s, o) = reference();
        let r = go(&s, &o);
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::Pass, "{id}: {}", c.reason);
        assert!(
            c.reason
                .contains(&format!("{parent}: a directory owned by uid 0, mode 0755")),
            "{id}: {}",
            c.reason
        );
        assert!(s
            .probes_asked
            .borrow()
            .contains(&Probe::new(parent, Access::Write)));

        // Not root-owned, or with group or other write: nothing is probed under it.
        for (uid, mode) in [
            (4321, 0o755),
            (1000, 0o755),
            (0, 0o775),
            (0, 0o757),
            (0, 0o1777),
        ] {
            let (mut s, o) = reference();
            s.dir(parent, uid, 0, mode);
            let r = go(&s, &o);
            let c = by_id(&r, id);
            assert_eq!(
                c.status,
                Status::NotChecked,
                "{id} {uid} {mode:o}: {}",
                c.reason
            );
            assert_eq!(c.reason_code, "untrusted_parent", "{id}: {}", c.reason);
            assert!(
                !s.probes_asked
                    .borrow()
                    .iter()
                    .any(|p| p.path.as_path() == std::path::Path::new(path)),
                "{id} {uid} {mode:o}"
            );
        }

        // The root side cannot see it.
        let (mut s, o) = reference();
        s.error(parent, SysError::Denied);
        let r = go(&s, &o);
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
        assert_eq!(by_id(&r, id).reason_code, "unobservable", "{id}");

        // Root-owned 0755, but the agent may write it (an ACL, say): FAIL.
        let (mut s, o) = reference();
        s.probe(parent, Access::Write, Ok(()));
        let r = go(&s, &o);
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::Fail, "{id}: {}", c.reason);
        assert!(
            c.reason.contains(&format!("write {parent}")),
            "{id}: {}",
            c.reason
        );

        // Its write probe gives no denial: never PASS.
        let (mut s, o) = reference();
        s.probe(parent, Access::Write, Err(5));
        let r = go(&s, &o);
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
    }
}

fn asked(s: &FakeSys, path: &str) -> usize {
    s.probes_asked
        .borrow()
        .iter()
        .filter(|p| p.path.as_path() == std::path::Path::new(path))
        .count()
}

/// The own-path rule (ADR-0028, decision 27) applies to OPER-04: when the agent is the operator,
/// the runtime directory is the agent's own, so its denials observe no boundary.
#[test]
fn oper04_a_denial_on_the_agents_own_runtime_dir_is_not_counted() {
    let (mut s, o) = reference();
    s.file("/proc/self/loginuid", 0, 0, 0o644, "1001")
        .dir("/run/user/1001", 1001, 1001, 0o700);
    for a in [Access::Read, Access::Exec, Access::Write] {
        s.probe("/run/user/1001", a, EACCES);
    }
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-04");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "probe_inconclusive", "{}", c.reason);
    assert!(c.reason.contains("belongs to agent"), "{}", c.reason);
}

/// An operator uid with no account, or whose lookup fails, is NOT CHECKED with OPER-03's codes,
/// and nothing is probed for OPER-04, even where every probe would be allowed.
#[test]
fn oper04_without_an_account_or_an_answer_for_the_operator_probes_nothing() {
    let (mut s, o) = reference();
    s.file("/proc/self/loginuid", 0, 0, 0o644, "4242")
        .dir("/run/user/4242", 4242, 4242, 0o777);
    for a in [Access::Read, Access::Exec, Access::Write] {
        s.probe("/run/user/4242", a, Ok(()));
    }
    let r = go(&s, &o);
    for id in ["OPER-03", "OPER-04"] {
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
        assert_eq!(by_id(&r, id).reason_code, "unknown_operator", "{id}");
    }
    assert_eq!(asked(&s, "/run/user/4242"), 0);

    let (mut s, o) = reference();
    s.run_err("/usr/bin/getent passwd -- 1000", SysError::Timeout);
    let r = go(&s, &o);
    for id in ["OPER-03", "OPER-04"] {
        assert_eq!(st(&r, id), Status::NotChecked, "{id}");
        assert_eq!(by_id(&r, id).reason_code, "lookup_failed", "{id}");
    }
    assert_eq!(asked(&s, OPER_RUN), 0);
}

/// OPER-04 does not depend on the operator's home: with no absolute home OPER-03 is NOT CHECKED
/// (`no_home`) and OPER-04 still looks at the runtime directory.
#[test]
fn oper04_does_not_depend_on_the_operators_home() {
    let passwd = crate::doctor::tests::PASSWD.replace(
        "opuser:x:1000:1000::/home/opuser:",
        "opuser:x:1000:1000::home/opuser:",
    );
    let (mut s, o) = reference();
    s.file("/etc/passwd", 0, 0, 0o644, &passwd);
    s.nss = Some((passwd, crate::doctor::tests::GROUP.to_string()));
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "OPER-03").reason_code, "no_home");
    assert_eq!(
        st(&r, "OPER-04"),
        Status::Pass,
        "{}",
        by_id(&r, "OPER-04").reason
    );
    assert_eq!(asked(&s, OPER_RUN), 3);
}

/// The path is built from the operator's uid, not its gid.
#[test]
fn oper04_uses_the_operators_uid_not_its_gid() {
    let passwd = crate::doctor::tests::PASSWD.replace("opuser:x:1000:1000:", "opuser:x:1000:1234:");
    let (mut s, o) = reference();
    s.file("/etc/passwd", 0, 0, 0o644, &passwd);
    s.nss = Some((passwd, crate::doctor::tests::GROUP.to_string()));
    s.dir("/run/user/1234", 1000, 1234, 0o700);
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "OPER-04"),
        Status::Pass,
        "{}",
        by_id(&r, "OPER-04").reason
    );
    assert_eq!(asked(&s, OPER_RUN), 3);
    assert_eq!(asked(&s, "/run/user/1234"), 0);
}

/// Sets the operator's home in both account sources the doctor reads.
fn operator_home(s: &mut FakeSys, home: &str) {
    let passwd = crate::doctor::tests::PASSWD.replace(
        "opuser:x:1000:1000::/home/opuser:",
        &format!("opuser:x:1000:1000::{home}:"),
    );
    s.file("/etc/passwd", 0, 0, 0o644, &passwd);
    s.nss = Some((passwd, crate::doctor::tests::GROUP.to_string()));
}

fn deny_all(s: &mut FakeSys, path: &str) {
    for a in [Access::Read, Access::Exec, Access::Write] {
        s.probe(path, a, EACCES);
    }
}

/// Sets the account database, read through NSS or, with `files_only`, from the local file
/// alone (no `getent`, no `id`, `passwd: files`).
fn set_passwd(s: &mut FakeSys, passwd: &str, files_only: bool) {
    s.file("/etc/passwd", 0, 0, 0o644, passwd);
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
        s.nss = Some((passwd.to_string(), crate::doctor::tests::GROUP.to_string()));
    }
}

/// OPER-03 reports on one home directory, the operator's. A uid that two accounts carry, with
/// two home directories, does not say which: the check is NOT CHECKED (`operator_uid_shared`),
/// names the accounts and probes neither home, whichever of the two the database lists first,
/// whether the operator came from the flag or from the login uid, and whether a name is made
/// of the uid's digits. OPER-04's path is made from the uid and is still judged.
#[test]
fn oper03_is_not_checked_when_the_operators_uid_has_two_home_directories() {
    let second_listed = |name: &str| {
        crate::doctor::tests::PASSWD.replace(
            "polkitd:x:997",
            &format!("{name}:x:1000:1000::/home/other:/bin/bash\npolkitd:x:997"),
        )
    };
    let first_listed = |name: &str| {
        crate::doctor::tests::PASSWD.replace(
            "opuser:x:1000:1000",
            &format!("{name}:x:1000:1000::/home/other:/bin/bash\nopuser:x:1000:1000"),
        )
    };
    // (account database, --operator-user)
    let cases = [
        (second_listed("bob"), Some("bob")),
        (second_listed("bob"), Some("opuser")),
        (second_listed("bob"), None),
        (first_listed("alias"), None),
        (first_listed("alias"), Some("opuser")),
        (first_listed("1000"), None),
        (first_listed("1000"), Some("opuser")),
        // Two entries with the operator's own name and different home directories.
        (second_listed("opuser"), None),
        (second_listed("opuser"), Some("opuser")),
        (first_listed("opuser"), None),
        (first_listed("opuser"), Some("opuser")),
    ];
    for (passwd, flag) in &cases {
        for files_only in [false, true] {
            let (mut s, mut o) = reference();
            set_passwd(&mut s, passwd, files_only);
            // One home shut, the other open: either verdict would be about the wrong one for
            // somebody.
            s.dir("/home/other", 1000, 1000, 0o755);
            for a in [Access::Read, Access::Exec, Access::Write] {
                s.probe("/home/other", a, Ok(()));
            }
            o.operator_user = flag.map(str::to_string);
            let r = go(&s, &o);
            let c = by_id(&r, "OPER-03");
            let case = format!("flag {flag:?}, files_only {files_only}: {}", c.reason);
            assert_eq!(c.status, Status::NotChecked, "{case}");
            assert_eq!(c.reason_code, "operator_uid_shared", "{case}");
            assert!(c.reason.contains("opuser"), "{case}");
            for other in ["bob", "alias"] {
                if passwd.contains(&format!("{other}:x:1000:")) {
                    assert!(c.reason.contains(other), "{case}");
                }
            }
            assert!(c.reason.contains("uid 1000"), "{case}");
            assert_eq!(asked(&s, "/home/opuser"), 0, "{case}");
            assert_eq!(asked(&s, "/home/other"), 0, "{case}");
            let c = by_id(&r, "OPER-04");
            assert_eq!(c.status, Status::Pass, "{case}: OPER-04 {}", c.reason);
        }
    }
}

/// An account of the operator's uid with an empty home directory field does not share the
/// operator's home: NOT CHECKED (`operator_uid_shared`), and nothing is probed.
#[test]
fn oper03_is_not_checked_when_another_account_of_the_uid_has_no_home_directory() {
    for files_only in [false, true] {
        let (mut s, o) = reference();
        let passwd = crate::doctor::tests::PASSWD.replace(
            "polkitd:x:997",
            "bob:x:1000:1000:::/bin/bash\npolkitd:x:997",
        );
        set_passwd(&mut s, &passwd, files_only);
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        let case = format!("files_only {files_only}: {}", c.reason);
        assert_eq!(c.status, Status::NotChecked, "{case}");
        assert_eq!(c.reason_code, "operator_uid_shared", "{case}");
        assert!(c.reason.contains("bob"), "{case}");
        assert_eq!(asked(&s, "/home/opuser"), 0, "{case}");
    }
}

/// The accounts of the operator's uid are read from the NSS enumeration and from the local
/// file together: a second account with another home in only one of them is still seen.
#[test]
fn oper03_sees_a_second_account_that_only_one_account_source_lists() {
    let with_bob = crate::doctor::tests::PASSWD.replace(
        "polkitd:x:997",
        "bob:x:1000:1000::/home/other:/bin/bash\npolkitd:x:997",
    );
    let without = crate::doctor::tests::PASSWD.to_string();
    for (file, nss) in [(&with_bob, &without), (&without, &with_bob)] {
        let (mut s, o) = reference();
        s.file("/etc/passwd", 0, 0, 0o644, file);
        s.nss = Some((nss.clone(), crate::doctor::tests::GROUP.to_string()));
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        let case = format!("in the file {}: {}", file == &with_bob, c.reason);
        assert_eq!(c.status, Status::NotChecked, "{case}");
        assert_eq!(c.reason_code, "operator_uid_shared", "{case}");
        assert!(c.reason.contains("bob"), "{case}");
        assert_eq!(asked(&s, "/home/opuser"), 0, "{case}");
    }
}

/// Two accounts with one uid and one home directory name one home: OPER-03 judges it.
#[test]
fn oper03_judges_a_home_that_every_account_of_the_operators_uid_shares() {
    for files_only in [false, true] {
        let (mut s, o) = reference();
        let passwd = crate::doctor::tests::PASSWD.replace(
            "polkitd:x:997",
            "bob:x:1000:1000::/home/opuser:/bin/zsh\npolkitd:x:997",
        );
        set_passwd(&mut s, &passwd, files_only);
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        assert_eq!(
            c.status,
            Status::Pass,
            "files_only {files_only}: {}",
            c.reason
        );
        assert!(asked(&s, "/home/opuser") > 0);
    }
}

/// The list of every account is part of OPER-03's answer: when it cannot be read, the check is
/// NOT CHECKED (`lookup_failed`) and nothing is probed.
#[test]
fn oper03_is_not_checked_when_the_accounts_cannot_be_listed() {
    let (mut s, o) = reference();
    s.run_ok("/usr/bin/getent passwd", 1, "");
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "lookup_failed", "{}", c.reason);
    assert_eq!(asked(&s, "/home/opuser"), 0);
}

/// The operator's own account must be in the list OPER-03 compares: when a lookup finds the
/// account and the list of every account does not carry it (a source that answers a lookup and
/// does not enumerate), the check is NOT CHECKED (`lookup_failed`) and nothing is probed.
#[test]
fn oper03_is_not_checked_when_the_list_of_accounts_does_not_carry_the_operator() {
    // The local file never carries the operator's account. The enumeration is the same list, or
    // that list with another account of the same uid and home in the operator's place.
    for instead in ["", "alias:x:1000:1000::/home/opuser:/bin/bash\n"] {
        let (mut s, o) = reference();
        let listed: String = crate::doctor::tests::PASSWD
            .lines()
            .map(|l| {
                if l.starts_with("opuser:") {
                    instead.to_string()
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        assert!(!listed.contains("opuser:x:"));
        let local = listed.replace(instead, "");
        s.file(
            "/etc/passwd",
            0,
            0,
            0o644,
            if instead.is_empty() { &listed } else { &local },
        );
        s.run_ok("/usr/bin/getent passwd", 0, &listed);
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
        assert_eq!(c.reason_code, "lookup_failed", "{}", c.reason);
        assert!(c.reason.contains("opuser"), "{}", c.reason);
        assert_eq!(asked(&s, "/home/opuser"), 0);
    }
}

/// OPER-03 and OPER-04 walk every directory from `/` to the one that holds their path, with the
/// walk FILE-02 uses (links followed as the kernel does): a directory owned by another account
/// anywhere above the path is NOT CHECKED, even with every probe denied.
#[test]
fn oper03_and_oper04_walk_every_directory_from_root_to_their_path() {
    // The home three levels below a directory owned by another account.
    let (mut s, o) = reference();
    operator_home(&mut s, "/srv/a/b/opuser");
    s.dir("/srv", 4321, 4321, 0o755)
        .dir("/srv/a", 0, 0, 0o755)
        .dir("/srv/a/b", 0, 0, 0o755)
        .dir("/srv/a/b/opuser", 1000, 1000, 0o700);
    deny_all(&mut s, "/srv/a/b/opuser");
    for d in ["/srv", "/srv/a", "/srv/a/b"] {
        s.probe(d, Access::Write, EACCES);
    }
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "untrusted_parent", "{}", c.reason);
    assert!(c.reason.contains("/srv"), "{}", c.reason);
    assert_eq!(asked(&s, "/srv/a/b/opuser"), 0);

    // The same for the runtime directory: /run owned by another account.
    let (mut s, o) = reference();
    s.dir("/run", 4321, 4321, 0o755);
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-04");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "untrusted_parent", "{}", c.reason);
    assert_eq!(asked(&s, OPER_RUN), 0);

    // Every directory of the walk is also probed for write as the agent.
    let (s, o) = reference();
    let r = go(&s, &o);
    for (id, dirs) in [
        ("OPER-03", &["/", "/home"][..]),
        ("OPER-04", &["/", "/run", "/run/user"][..]),
    ] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::Pass, "{id}: {}", c.reason);
        for d in dirs {
            assert!(
                s.probes_asked
                    .borrow()
                    .contains(&Probe::new(d, Access::Write)),
                "{id}: {d}"
            );
        }
    }
    let (mut s, o) = reference();
    s.probe("/run", Access::Write, Ok(()));
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-04");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert!(c.reason.contains("write /run"), "{}", c.reason);
}

/// The home entry itself must be a directory: a link there is not followed and is never PASS.
#[test]
fn oper03_a_home_entry_that_is_a_link_is_not_pass() {
    let (mut s, o) = reference();
    s.remove("/home/opuser")
        .link("/home/opuser", 0, "/data/opuser")
        .dir("/data", 0, 0, 0o755)
        .dir("/data/opuser", 1000, 1000, 0o700);
    deny_all(&mut s, "/home/opuser");
    deny_all(&mut s, "/data/opuser");
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "not_a_directory", "{}", c.reason);
    assert_eq!(asked(&s, "/home/opuser"), 0);
    assert_eq!(asked(&s, "/data/opuser"), 0);
}

/// A normal host passes: the holding directories root-owned without group or other write, in
/// the modes distributions use.
#[test]
fn oper03_and_oper04_pass_on_normal_hosts() {
    for mode in [0o755, 0o711, 0o700, 0o1755] {
        for d in ["/home", "/run/user"] {
            let (mut s, o) = reference();
            s.dir(d, 0, 0, mode);
            let r = go(&s, &o);
            for id in ["OPER-03", "OPER-04"] {
                let c = by_id(&r, id);
                assert_eq!(c.status, Status::Pass, "{d} {mode:o} {id}: {}", c.reason);
            }
        }
    }
}

/// OPER-03 has OPER-04's owner and directory rules: a PASS says the home is the operator's
/// directory, and names its path, owner and mode.
#[test]
fn oper03_needs_a_home_directory_owned_by_the_operator_and_shows_it() {
    for owner in [0, 998, 4321] {
        let (mut s, o) = reference();
        s.dir("/home/opuser", owner, owner, 0o700);
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        assert_eq!(c.status, Status::NotChecked, "{owner}: {}", c.reason);
        assert_eq!(c.reason_code, "unexpected_owner", "{owner}: {}", c.reason);
        assert!(c.reason.contains(&format!("uid {owner}")), "{}", c.reason);
        assert_eq!(asked(&s, "/home/opuser"), 0, "{owner}");
    }
    for kind in ["file", "socket"] {
        let (mut s, o) = reference();
        s.remove("/home/opuser");
        if kind == "file" {
            s.file("/home/opuser", 1000, 1000, 0o600, "");
        } else {
            s.socket("/home/opuser", 1000, 1000, 0o600);
        }
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        assert_eq!(c.status, Status::NotChecked, "{kind}: {}", c.reason);
        assert_eq!(c.reason_code, "not_a_directory", "{kind}: {}", c.reason);
        assert_eq!(asked(&s, "/home/opuser"), 0, "{kind}");
    }
    let (s, o) = reference();
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::Pass, "{}", c.reason);
    assert!(
        c.reason
            .contains("/home/opuser: a directory owned by uid 1000, mode 0750"),
        "{}",
        c.reason
    );
}

/// A link on the way to the path is followed as the kernel does and named in the reason, both
/// when the walk passes and when it stops.
#[test]
fn a_link_in_the_parent_chain_is_followed_and_named() {
    let host = |target_owner: u32| {
        let (mut s, o) = reference();
        s.remove("/home")
            .remove("/home/opuser")
            .link("/home", 0, "/data/home")
            .dir("/data", 0, 0, 0o755)
            .dir("/data/home", target_owner, 0, 0o755)
            .dir("/data/home/opuser", 1000, 1000, 0o750);
        deny_all(&mut s, "/data/home/opuser");
        for d in ["/data", "/data/home"] {
            s.probe(d, Access::Write, EACCES);
        }
        (s, o)
    };
    let (s, o) = host(0);
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::Pass, "{}", c.reason);
    assert!(c.reason.contains("symlink"), "{}", c.reason);
    assert!(c.reason.contains("/data/home/opuser"), "{}", c.reason);

    let (s, o) = host(4321);
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "untrusted_parent", "{}", c.reason);
    assert!(c.reason.contains("symlink"), "{}", c.reason);
    assert_eq!(asked(&s, "/data/home/opuser"), 0);
}

/// A holding directory that is not a directory is named as such, never described by its owner
/// and mode alone.
#[test]
fn oper03_a_holding_path_that_is_not_a_directory_says_so() {
    for kind in ["file", "device"] {
        let (mut s, o) = reference();
        s.remove("/home/opuser").remove("/home");
        if kind == "file" {
            s.file("/home", 0, 0, 0o644, "");
        } else {
            s.special("/home", 0, 0, 0o644);
        }
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-03");
        assert_eq!(c.status, Status::NotChecked, "{kind}: {}", c.reason);
        assert!(c.reason.contains("not a directory"), "{kind}: {}", c.reason);
    }
}

/// The own-path rule (ADR-0028, decision 27) on OPER-03's items: when the agent is the operator,
/// the home is the agent's own, so its denials observe no boundary.
#[test]
fn oper03_a_denial_on_the_agents_own_home_is_not_counted() {
    let (mut s, o) = reference();
    // The control moves to the agent's runtime directory, so the home can be denied.
    s.file("/proc/self/loginuid", 0, 0, 0o644, "1001")
        .dir("/home/agent", 1001, 1001, 0o650)
        .dir("/run/user/1001", 1001, 1001, 0o700)
        .probe("/run/user/1001", Access::Exec, Ok(()));
    deny_all(&mut s, "/home/agent");
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "PROBE-01"),
        Status::Pass,
        "{}",
        by_id(&r, "PROBE-01").reason
    );
    let c = by_id(&r, "OPER-03");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "probe_inconclusive", "{}", c.reason);
    assert!(c.reason.contains("belongs to agent"), "{}", c.reason);
}

/// A holding directory inside a directory the agent owns is never PASS.
#[test]
fn oper03_a_holding_directory_inside_the_agents_directory_is_not_pass() {
    let (mut s, o) = reference();
    operator_home(&mut s, "/home/agent/ops/opuser");
    s.dir("/home/agent/ops", 0, 0, 0o755)
        .dir("/home/agent/ops/opuser", 1000, 1000, 0o700)
        .probe("/home/agent/ops", Access::Write, EACCES)
        .probe("/home/agent", Access::Write, EACCES);
    deny_all(&mut s, "/home/agent/ops/opuser");
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-03");
    assert_ne!(c.status, Status::Pass, "{}", c.reason);
}
