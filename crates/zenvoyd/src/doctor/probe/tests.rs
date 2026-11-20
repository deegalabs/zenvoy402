//! Probe engine, parent side: errno table, wire format, credential check from outside, and
//! every way a child can misbehave (all of them give an error, never answers).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::*;
use crate::doctor::sys::SysError;

const AGENT: u32 = 1001;

fn target() -> Target {
    Target {
        uid: AGENT,
        gid: AGENT,
        groups: vec![AGENT, 1500],
    }
}

/// A probe child's status. `edit` rewrites one line by its key.
fn status_with(edit: &[(&str, &str)]) -> String {
    let mut lines = vec![
        ("Name", "zenvoyd".to_string()),
        ("State", "S (sleeping)".to_string()),
        ("TracerPid", "0".to_string()),
        ("Uid", format!("{AGENT}\t{AGENT}\t{AGENT}\t{AGENT}")),
        ("Gid", format!("{AGENT}\t{AGENT}\t{AGENT}\t{AGENT}")),
        ("Groups", "1500 1001".to_string()),
        ("Threads", "1".to_string()),
        ("CapInh", "0000000000000000".to_string()),
        ("CapPrm", "0000000000000000".to_string()),
        ("CapEff", "0000000000000000".to_string()),
        ("CapBnd", "000001ffffffffff".to_string()),
        ("CapAmb", "0000000000000000".to_string()),
    ];
    for (k, v) in edit {
        match lines.iter_mut().find(|(lk, _)| lk == k) {
            Some(l) => l.1 = v.to_string(),
            None => lines.push((k, v.to_string())),
        }
    }
    lines
        .iter()
        .filter(|(_, v)| v != "<drop>")
        .map(|(k, v)| format!("{k}:\t{v}\n"))
        .collect()
}

fn good_status() -> String {
    status_with(&[])
}

const GOOD_STAT: &str = "4321 (zenvoyd) S 4300 4321 4321 0 -1 4194560 0 0";

#[test]
fn the_errno_table_has_exactly_two_denials() {
    for a in [Access::Read, Access::Exec, Access::OpenRead, Access::Write] {
        assert_eq!(classify(a, Ok(())), Answer::Allowed);
        assert_eq!(classify(a, Err(13)), Answer::Denied("EACCES"));
    }
    assert_eq!(classify(Access::Write, Err(30)), Answer::Denied("EROFS"));
    // EROFS on a read probe, EPERM, ENOENT, ELOOP, EINVAL, EIO and unknown errnos are not
    // answers.
    for a in [Access::Read, Access::Exec, Access::OpenRead] {
        assert_eq!(classify(a, Err(30)), Answer::Other("EROFS".into()));
    }
    for (n, name) in [
        (1, "EPERM"),
        (2, "ENOENT"),
        (40, "ELOOP"),
        (22, "EINVAL"),
        (5, "EIO"),
        (4000, "errno 4000"),
    ] {
        for a in [Access::Read, Access::Write, Access::Exec, Access::OpenRead] {
            assert_eq!(classify(a, Err(n)), Answer::Other(name.into()), "{a:?} {n}");
        }
    }
}

#[test]
fn the_spec_round_trips_and_refuses_what_it_cannot_carry() {
    let probes = vec![
        Probe::new("/home/agent", Access::Exec),
        Probe::new("/var/lib/zenvoy/testnet/keystore.age", Access::OpenRead),
        Probe::new("/run/zenvoy", Access::Write),
        Probe::new("/var/log/syslog", Access::Read),
    ];
    let line = spec_line(&target(), &probes).unwrap();
    assert!(!line.contains('\n'));
    assert_eq!(parse_spec(&line).unwrap(), (target(), probes));
    for bad in [
        "",
        "not json",
        r#"{"uid":1,"gid":1,"groups":[],"probes":[{"path":"rel","access":"read"}]}"#,
        r#"{"uid":1,"gid":1,"groups":[],"probes":[{"path":"/x","access":"delete"}]}"#,
        r#"{"uid":-1,"gid":1,"groups":[],"probes":[]}"#,
        r#"{"uid":1,"gid":1,"groups":[4294967296],"probes":[]}"#,
        r#"{"uid":1,"gid":1,"probes":[]}"#,
    ] {
        assert!(parse_spec(bad).is_err(), "{bad}");
    }
    let too_many = vec![Probe::new("/x", Access::Read); MAX_PROBES + 1];
    assert!(spec_line(&target(), &too_many).is_err());
}

#[test]
fn answers_must_match_the_probes_one_to_one() {
    let probes = vec![
        Probe::new("/a", Access::Read),
        Probe::new("/b", Access::Write),
        Probe::new("/c", Access::Write),
    ];
    let line = results_line(&[Ok(()), Err(13), Err(30)]);
    assert_eq!(
        parse_answers(&line, &probes).unwrap(),
        vec![
            Answer::Allowed,
            Answer::Denied("EACCES"),
            Answer::Denied("EROFS")
        ]
    );
    let short = results_line(&[Ok(()), Err(13)]);
    assert!(parse_answers(&short, &probes).is_err());
    for bad in [
        "garbage",
        r#"{"state":"switched"}"#,
        r#"{"state":"done","results":[{"ok":false},{"errno":13},{"errno":13}]}"#,
        r#"{"state":"done","results":[{"ok":true,"errno":13},{"errno":13},{"errno":13}]}"#,
        r#"{"state":"done","results":[{"errno":0},{"errno":13},{"errno":13}]}"#,
        r#"{"state":"done","results":[{"errno":"13"},{"errno":13},{"errno":13}]}"#,
    ] {
        assert!(parse_answers(bad, &probes).is_err(), "{bad}");
    }
}

#[test]
fn the_first_line_is_switched_or_the_childs_refusal() {
    assert_eq!(parse_hello(SWITCHED), Ok(()));
    let e = parse_hello(&refused_line("cannot switch identity: EPERM")).unwrap_err();
    assert!(e.contains("cannot switch identity: EPERM"), "{e}");
    assert!(parse_hello(r#"{"state":"switched","extra":1}"#).is_err());
    assert!(parse_hello("switched").is_err());
    assert!(parse_hello(r#"{"state":"done","results":[]}"#).is_err());
}

#[test]
fn the_credential_check_accepts_only_the_exact_target() {
    assert_eq!(credentials_match(&good_status(), &target()), Ok(()));
    // Groups compare as a set: order and repetition do not matter.
    assert_eq!(
        credentials_match(&status_with(&[("Groups", "1001 1500 1500")]), &target()),
        Ok(())
    );
    let bad: &[(&str, &str)] = &[
        ("CapPrm", "0000000000000001"),
        ("CapEff", "0000000000200000"),
        ("CapAmb", "0000000000000400"),
        ("Groups", "1001"),
        ("Groups", "1001 1500 4"),
        ("Groups", ""),
        ("Uid", "1001\t1001\t0\t1001"),
        ("Uid", "1001\t1001\t1001\t0"),
        ("Uid", "0\t1001\t1001\t1001"),
        ("Gid", "1001\t0\t1001\t1001"),
        ("Gid", "1001\t1001\t1001\t1500"),
        ("Threads", "2"),
        ("TracerPid", "777"),
        ("State", "T (stopped)"),
        ("State", "t (tracing stop)"),
        ("State", "Z (zombie)"),
        ("Threads", "<drop>"),
        ("TracerPid", "<drop>"),
        ("State", "<drop>"),
        ("CapAmb", "<drop>"),
        ("Groups", "<drop>"),
        ("Uid", "1001\t1001\t1001"),
    ];
    for (k, v) in bad {
        let s = status_with(&[(k, v)]);
        assert!(
            credentials_match(&s, &target()).is_err(),
            "{k}={v} was accepted"
        );
    }
}

#[test]
fn the_child_must_lead_its_own_session_without_a_terminal() {
    assert_eq!(session_ok(GOOD_STAT), Ok(()));
    // A comm with spaces and parentheses does not confuse the parser.
    assert_eq!(session_ok("4321 (a) b (c) S 4300 4321 4321 0 -1 0"), Ok(()));
    assert!(session_ok("4321 (zenvoyd) S 4300 4300 4300 0 -1 0").is_err());
    assert!(session_ok("4321 (zenvoyd) S 4300 4321 4321 34816 -1 0").is_err());
    assert!(session_ok("garbage").is_err());
}

/// A scripted probe child.
struct Script {
    recv: VecDeque<Result<String, String>>,
    statuses: VecDeque<String>,
    owners: VecDeque<(u32, u32)>,
    stat: String,
    exit: Result<Option<i32>, String>,
    sent: Vec<String>,
    killed: bool,
    send_fails: bool,
}

impl Script {
    fn good(answers: &[Result<(), i32>]) -> Script {
        Script {
            recv: VecDeque::from([Ok(SWITCHED.to_string()), Ok(results_line(answers))]),
            statuses: VecDeque::from([good_status(), good_status()]),
            owners: VecDeque::from([(0, 0), (0, 0)]),
            stat: GOOD_STAT.into(),
            exit: Ok(Some(0)),
            sent: Vec::new(),
            killed: false,
            send_fails: false,
        }
    }
}

impl ChildIo for Script {
    fn send(&mut self, line: &str) -> Result<(), String> {
        if self.send_fails {
            return Err("broken pipe".into());
        }
        self.sent.push(line.to_string());
        Ok(())
    }
    fn recv(&mut self, _until: Instant) -> Result<String, String> {
        self.recv
            .pop_front()
            .unwrap_or_else(|| Err("the probe child closed its output".into()))
    }
    fn status(&mut self) -> Result<(String, u32, u32), String> {
        let s = self
            .statuses
            .pop_front()
            .ok_or_else(|| "/proc/4321/status: NotFound".to_string())?;
        let (u, g) = self.owners.pop_front().unwrap_or((0, 0));
        Ok((s, u, g))
    }
    fn end(&mut self, _until: Instant) -> Result<(), String> {
        match self.recv.pop_front() {
            None => Ok(()),
            Some(Ok(_)) => Err("the probe child sent more after its answers".into()),
            Some(Err(e)) => Err(e),
        }
    }
    fn stat(&mut self) -> Result<String, String> {
        Ok(self.stat.clone())
    }
    fn finish(&mut self, _until: Instant) -> Result<Option<i32>, String> {
        self.exit.clone()
    }
    fn kill(&mut self) {
        self.killed = true;
    }
}

fn probes() -> Vec<Probe> {
    vec![
        Probe::new("/home/agent", Access::Exec),
        Probe::new("/run/zenvoy", Access::Write),
    ]
}

fn until() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[test]
fn a_well_behaved_child_gives_classified_answers() {
    let mut s = Script::good(&[Ok(()), Err(13)]);
    let got = drive(&mut s, &target(), &probes(), until()).unwrap();
    assert_eq!(got, vec![Answer::Allowed, Answer::Denied("EACCES")]);
    assert_eq!(s.sent.len(), 2);
    assert_eq!(parse_spec(&s.sent[0]).unwrap(), (target(), probes()));
    assert_eq!(s.sent[1], GO);
    assert!(!s.killed);
}

/// Every misbehaviour gives an error (so every dependent check is NOT CHECKED) and kills the
/// child; none gives answers.
#[test]
fn every_child_anomaly_is_an_error_and_kills_the_child() {
    type Edit = Box<dyn Fn(&mut Script)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "refused",
            Box::new(|s| s.recv[0] = Ok(refused_line("cannot switch identity: EPERM"))),
        ),
        (
            "died before switching",
            Box::new(|s| {
                s.recv.clear();
            }),
        ),
        (
            "died during the probes",
            Box::new(|s| {
                s.recv.pop_back();
            }),
        ),
        (
            "timed out",
            Box::new(|s| {
                s.recv[1] = Err("the probe child did not answer before the deadline".into())
            }),
        ),
        (
            "invalid JSON",
            Box::new(|s| s.recv[1] = Ok("{not json".into())),
        ),
        (
            "wrong number of answers",
            Box::new(|s| s.recv[1] = Ok(results_line(&[Ok(())]))),
        ),
        (
            "stopped before the go-ahead",
            Box::new(|s| s.statuses[0] = status_with(&[("State", "T (stopped)")])),
        ),
        (
            "traced before the go-ahead",
            Box::new(|s| s.statuses[0] = status_with(&[("TracerPid", "999")])),
        ),
        (
            "capability before the go-ahead",
            Box::new(|s| s.statuses[0] = status_with(&[("CapPrm", "0000000000000001")])),
        ),
        (
            "a group missing",
            Box::new(|s| s.statuses[0] = status_with(&[("Groups", "1001")])),
        ),
        (
            "credentials changed during the probes",
            Box::new(|s| s.statuses[1] = status_with(&[("Uid", "1001\t1001\t1001\t0")])),
        ),
        (
            "second thread during the probes",
            Box::new(|s| s.statuses[1] = status_with(&[("Threads", "2")])),
        ),
        (
            "status unreadable after the probes",
            Box::new(|s| {
                s.statuses.pop_back();
            }),
        ),
        (
            "controlling terminal",
            Box::new(|s| s.stat = "4321 (zenvoyd) S 4300 4321 4321 34816 -1 0".into()),
        ),
        (
            "not its own session",
            Box::new(|s| s.stat = "4321 (zenvoyd) S 4300 4300 4300 0 -1 0".into()),
        ),
        ("non-zero exit", Box::new(|s| s.exit = Ok(Some(1)))),
        ("killed by a signal", Box::new(|s| s.exit = Ok(None))),
        (
            "did not exit",
            Box::new(|s| s.exit = Err("the probe child did not exit before the deadline".into())),
        ),
        ("cannot write", Box::new(|s| s.send_fails = true)),
        // The status entry owned by the agent while the content shows the agent's ids.
        (
            "status owned by the agent before the go-ahead",
            Box::new(|s| s.owners[0] = (AGENT, AGENT)),
        ),
        (
            "status owned by the agent after the probes",
            Box::new(|s| s.owners[1] = (AGENT, 0)),
        ),
        // A line after the answers.
        (
            "an extra line after the answers",
            Box::new(|s| s.recv.push_back(Ok(results_line(&[Ok(()), Ok(())])))),
        ),
    ];
    for (what, edit) in cases {
        let mut s = Script::good(&[Ok(()), Err(13)]);
        edit(&mut s);
        let r = drive(&mut s, &target(), &probes(), until());
        assert!(r.is_err(), "{what}: gave {r:?}");
        assert!(s.killed, "{what}: child not killed");
    }
}

/// The system precondition's decision.
#[test]
fn the_system_precondition_accepts_only_0_or_2() {
    for ok in [&b"0\n"[..], b"2\n", b"0", b"2"] {
        assert_eq!(suid_dumpable_ok(&Ok(ok.to_vec())), Ok(()), "{ok:?}");
    }
    for bad in [
        &b"1\n"[..],
        b"",
        b"3\n",
        b"x",
        b"0\n0\n",
        b" 0\n",
        b"0\n\n",
        b"\n",
    ] {
        let e = suid_dumpable_ok(&Ok(bad.to_vec())).unwrap_err();
        assert!(e.contains("fs.suid_dumpable"), "{bad:?}: {e}");
    }
    for err in [SysError::NotFound, SysError::Denied, SysError::TooLarge] {
        assert!(suid_dumpable_ok(&Err(err)).is_err());
    }
}

/// The zenvoyd binary for the root test: `ZENVOYD_BIN` must name it (never guessed by path).
#[cfg(target_os = "linux")]
fn zenvoyd_bin() -> std::path::PathBuf {
    std::env::var_os("ZENVOYD_BIN")
        .expect("set ZENVOYD_BIN to the zenvoyd binary built from this tree")
        .into()
}

/// Root only (`sudo env ZENVOYD_BIN=<built zenvoyd> <test binary> --ignored root_probe_engine`,
/// to be run by the doctor-live CI job, not in the tree yet). It goes through the production
/// entry, so the system precondition is read first; it prints the value the runner has. The
/// real child with a supplementary group is allowed a 0640 file of that group, denied a
/// 0600 file, and denied the 0640 file without the group; the engine's outside checks (all
/// four ids, groups as a set, no capabilities, one thread, its own session, no terminal) pass
/// on the way. No account is needed: the kernel takes any uid and gid.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root; to be run by the doctor-live CI job (not in the tree yet)"]
fn root_probe_engine_sees_supplementary_groups_and_denials() {
    use std::os::unix::fs::{chown, PermissionsExt};
    assert!(rustix::process::geteuid().is_root(), "run as root");
    let dir = tempfile::Builder::new()
        .prefix("zenvoy-probe-")
        .tempdir_in("/tmp")
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let g640 = dir.path().join("group-0640");
    let o600 = dir.path().join("owner-0600");
    std::fs::write(&g640, b"x").unwrap();
    std::fs::write(&o600, b"x").unwrap();
    chown(&g640, Some(0), Some(54321)).unwrap();
    std::fs::set_permissions(&g640, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::set_permissions(&o600, std::fs::Permissions::from_mode(0o600)).unwrap();
    let probes = vec![
        Probe::new(&g640, Access::Read),
        Probe::new(&g640, Access::OpenRead),
        Probe::new(&o600, Access::Read),
        Probe::new(&o600, Access::OpenRead),
        Probe::new(dir.path(), Access::Write),
    ];
    let with_group = Target {
        uid: 54320,
        gid: 54320,
        groups: vec![54320, 54321],
    };
    let sys = crate::doctor::sys::LinuxSys;
    println!(
        "fs.suid_dumpable on this host: {}",
        suid_dumpable_fact(&sys)
    );
    let before = children_started();
    let got = run_child(&sys, &zenvoyd_bin(), &with_group, &probes).unwrap();
    assert_eq!(children_started(), before + 1);
    assert_eq!(
        got,
        vec![
            Answer::Allowed,
            Answer::Allowed,
            Answer::Denied("EACCES"),
            Answer::Denied("EACCES"),
            Answer::Denied("EACCES"),
        ]
    );
    let without = Target {
        groups: vec![54320],
        ..with_group
    };
    let got = run_child(&sys, &zenvoyd_bin(), &without, &probes[..2]).unwrap();
    assert_eq!(
        got,
        vec![Answer::Denied("EACCES"), Answer::Denied("EACCES")]
    );
    // The child refuses root as a target even when it could switch.
    let root = Target {
        uid: 0,
        gid: 0,
        groups: vec![0],
    };
    let e = run_child(&sys, &zenvoyd_bin(), &root, &probes[..1]).unwrap_err();
    assert!(e.contains("uid 0 or gid 0"), "{e}");
}
