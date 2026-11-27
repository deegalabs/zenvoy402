//! One PASS, one FAIL and one NOT CHECKED fixture per root-side files check.

use super::*;
use crate::doctor::{
    probe::Access,
    run,
    sys::FakeSys,
    tests::{by_id, reference, show_key, unit_show, DATA_DIR, SOCKET, UNIT},
    unit::show_args,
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

fn data(name: &str) -> String {
    format!("{DATA_DIR}/{name}")
}

#[test]
fn the_reference_deployment_passes_every_root_side_files_check() {
    let (s, o) = reference();
    let r = go(&s, &o);
    for id in [
        "FILE-01", "FILE-02", "FILE-03", "FILE-04", "SOCK-01", "SOCK-03", "SOCK-04",
    ] {
        assert_eq!(st(&r, id), Status::Pass, "{id}: {}", by_id(&r, id).reason);
    }
}

#[test]
fn the_data_files_follow_the_crates_names() {
    assert_eq!(
        data_files(),
        vec![
            "keystore.age",
            "policy.toml",
            "ledger.jsonl",
            "ledger.lock",
            "wallet.sqlite"
        ]
    );
}

// ---- FILE-01 ----

#[test]
fn file01_pass_fail_and_not_checked() {
    let (mut s, o) = reference();
    s.dir(DATA_DIR, 998, 998, 0o750);
    assert_eq!(code(&go(&s, &o), "FILE-01"), "FAIL:bad_owner_or_mode");

    let (mut s, o) = reference();
    s.dir(DATA_DIR, 1001, 998, 0o700);
    assert_eq!(st(&go(&s, &o), "FILE-01"), Status::Fail);

    let (mut s, o) = reference();
    s.link(DATA_DIR, 0, "/srv/zenvoy");
    assert_eq!(code(&go(&s, &o), "FILE-01"), "FAIL:symlink");

    let (s, mut o) = reference();
    o.dir = Some("/var/lib/zenvoy/missing".into());
    // Without a unit: the unit's own data dir would be checked otherwise.
    o.unit = None;
    let r = go(&s, &o);
    assert_eq!(code(&r, "FILE-01"), "NC:missing");
    assert!(!s.nodes.contains_key(Path::new("/var/lib/zenvoy/missing")));

    let (s, mut o) = reference();
    o.service_user = Some("ghost".into());
    assert_eq!(code(&go(&s, &o), "FILE-01"), "NC:unknown_service");
}

// ---- FILE-02 ----

#[test]
fn file02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "FILE-02"),
        Status::Pass,
        "{}",
        by_id(&r, "FILE-02").reason
    );
    // Owned by the service account is allowed for an ancestor.
    let (mut s, o) = reference();
    s.dir("/var/lib/zenvoy", 998, 998, 0o755);
    s.probe("/var/lib/zenvoy", Access::Write, Err(13));
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::Pass);

    // An ancestor writable by its group (root half).
    let (mut s, o) = reference();
    s.dir("/var/lib", 0, 0, 0o775);
    assert_eq!(code(&go(&s, &o), "FILE-02"), "FAIL:ancestor_writable");
    // An ancestor owned by the agent.
    let (mut s, o) = reference();
    s.dir("/var/lib/zenvoy", 1001, 1001, 0o755);
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::Fail);
    // Tested as the agent: an ancestor it can write (an ACL, say).
    let (mut s, o) = reference();
    s.probe("/var/lib/zenvoy", Access::Write, Ok(()));
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::Fail);

    // EPERM is not a denial; not root, no probe: never PASS on the root half alone.
    let (mut s, o) = reference();
    s.probe("/var", Access::Write, Err(1));
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::NotChecked);
    let (mut s, o) = reference();
    s.euid = 998;
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::NotChecked);
    let (mut s, o) = reference();
    s.error("/var/lib", SysError::Denied);
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::NotChecked);
}

// ---- FILE-03 ----

#[test]
fn file03_pass_fail_and_not_checked() {
    let (mut s, o) = reference();
    s.file(&data("policy.toml"), 998, 998, 0o644, "");
    let r = go(&s, &o);
    assert_eq!(code(&r, "FILE-03"), "FAIL:bad_data_file");
    assert!(by_id(&r, "FILE-03").reason.contains("policy.toml"));

    // A second hard link to the keystore.
    let (mut s, o) = reference();
    s.nlink(&data("keystore.age"), 2);
    assert!(by_id(&go(&s, &o), "FILE-03")
        .reason
        .contains("2 hard links"));

    // A FIFO in place of the ledger: refused by type, nothing is opened.
    let (mut s, o) = reference();
    s.special(&data("ledger.jsonl"), 998, 998, 0o600);
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-03"), Status::Fail);
    assert!(by_id(&r, "FILE-03").reason.contains("not a regular file"));

    let (mut s, o) = reference();
    s.link(&data("keystore.age"), 998, "/tmp/k");
    assert_eq!(st(&go(&s, &o), "FILE-03"), Status::Fail);

    let (mut s, o) = reference();
    s.file(&data("wallet.sqlite"), 0, 0, 0o600, "");
    assert_eq!(st(&go(&s, &o), "FILE-03"), Status::Fail);

    // Before the first run there is no ledger lock: NOT CHECKED, never PASS.
    let (mut s, o) = reference();
    s.remove(&data("ledger.lock"));
    let r = go(&s, &o);
    assert_eq!(code(&r, "FILE-03"), "NC:missing");
    assert!(by_id(&r, "FILE-03").reason.contains("first run"));

    let (mut s, o) = reference();
    s.error(&data("keystore.age"), SysError::Failed("EIO".into()));
    assert_eq!(code(&go(&s, &o), "FILE-03"), "NC:unobservable");
}

// The pending-payment store is checked like the other data files when it exists; its absence
// (before the first run, or after `pending discard` or `ledger reset`) is no finding.
#[test]
fn file03_checks_the_pending_store_only_when_it_exists() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-03"), Status::Pass);
    assert!(!by_id(&r, "FILE-03").reason.contains("pending.json"));

    let (mut s, o) = reference();
    s.file(&data("pending.json"), 998, 998, 0o600, "");
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-03"), Status::Pass);
    assert!(by_id(&r, "FILE-03").reason.contains("pending.json"));

    let (mut s, o) = reference();
    s.file(&data("pending.json"), 998, 998, 0o644, "");
    let r = go(&s, &o);
    assert_eq!(code(&r, "FILE-03"), "FAIL:bad_data_file");
    assert!(by_id(&r, "FILE-03").reason.contains("pending.json"));

    let (mut s, o) = reference();
    s.file(&data("pending.json"), 1000, 1000, 0o600, "");
    assert_eq!(code(&go(&s, &o), "FILE-03"), "FAIL:bad_data_file");

    let (mut s, o) = reference();
    s.error(&data("pending.json"), SysError::Failed("EIO".into()));
    assert_eq!(code(&go(&s, &o), "FILE-03"), "NC:unobservable");
}

// ---- FILE-04 ----

#[test]
fn file04_pass_fail_and_not_checked() {
    // A link that stays inside, and a Tor state dir closed to everyone else.
    let (mut s, o) = reference();
    s.dir(&data("tor"), 998, 1500, 0o700)
        .file(&data("tor/state"), 998, 1500, 0o600, "")
        .link(&data("current"), 998, "tor/state");
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "FILE-04"),
        Status::Pass,
        "{}",
        by_id(&r, "FILE-04").reason
    );
    let ev = &by_id(&r, "FILE-04").evidence;
    assert!(ev.contains(&("in_agents_gid".into(), "2".into())), "{ev:?}");

    let (mut s, o) = reference();
    s.dir(&data("tor"), 998, 998, 0o750);
    assert_eq!(code(&go(&s, &o), "FILE-04"), "FAIL:bad_entry");

    let (mut s, o) = reference();
    s.link(&data("wallet.sqlite-wal"), 998, "../../../../tmp/x");
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-04"), Status::Fail);
    assert!(by_id(&r, "FILE-04").reason.contains("pointing out"));
    let (mut s, o) = reference();
    s.link(&data("x"), 998, "/etc/shadow");
    assert_eq!(st(&go(&s, &o), "FILE-04"), Status::Fail);

    let (mut s, o) = reference();
    s.file(&data("planted"), 1001, 1001, 0o600, "");
    assert_eq!(st(&go(&s, &o), "FILE-04"), Status::Fail);

    // A hostile name: one line per check, nothing raw on the terminal.
    let (mut s, o) = reference();
    s.file(&data("x\nPASS  FILE-04  ok\u{1b}[2J"), 998, 998, 0o644, "");
    let r = go(&s, &o);
    assert_eq!(st(&r, "FILE-04"), Status::Fail);
    let text = r.render_human();
    assert!(!text.contains('\u{1b}'));
    assert_eq!(text.lines().filter(|l| l.contains("FILE-04")).count(), 1);

    let (mut s, o) = reference();
    s.dir(&data("tor"), 998, 998, 0o700);
    s.error(&data("tor"), SysError::Denied);
    assert_eq!(st(&go(&s, &o), "FILE-04"), Status::NotChecked);

    // Deeper than the bound: NOT CHECKED, never PASS.
    let (mut s, o) = reference();
    let mut p = DATA_DIR.to_string();
    for i in 0..MAX_DEPTH + 1 {
        p.push_str(&format!("/d{i}"));
        s.dir(&p, 998, 998, 0o700);
    }
    assert_eq!(code(&go(&s, &o), "FILE-04"), "NC:bound_exceeded");
}

#[test]
fn links_are_judged_lexically_inside_the_data_dir() {
    let root = Path::new("/d");
    assert!(stays_inside(root, Path::new("/d/a"), Path::new("b")));
    assert!(stays_inside(root, Path::new("/d/x/a"), Path::new("../b")));
    assert!(stays_inside(root, Path::new("/d/a"), Path::new("/d/b")));
    assert!(!stays_inside(root, Path::new("/d/a"), Path::new("..")));
    assert!(!stays_inside(root, Path::new("/d/a"), Path::new("../d2/b")));
    assert!(!stays_inside(root, Path::new("/d/a"), Path::new("/etc")));
    assert!(!stays_inside(root, Path::new("/d/a"), Path::new("/d")));
}

// ---- SOCK-01 ----

#[test]
fn sock01_pass_fail_and_not_checked() {
    let (mut s, o) = reference();
    s.dir("/run/zenvoy", 998, 1500, 0o755);
    assert_eq!(code(&go(&s, &o), "SOCK-01"), "FAIL:bad_socket_dir");

    let (mut s, o) = reference();
    s.dir("/run/zenvoy", 998, 1500, 0o770);
    assert!(by_id(&go(&s, &o), "SOCK-01").reason.contains("group write"));

    let (mut s, o) = reference();
    s.dir("/run/zenvoy", 998, 998, 0o750);
    assert_eq!(st(&go(&s, &o), "SOCK-01"), Status::Fail);

    // The daemon's primary group is not the agents group (the demo layout): setgid needed.
    let (mut s, o) = reference();
    s.run_ok(
        &show_key(&show_args(UNIT)),
        0,
        &unit_show(&[("Group", Some("zenvoy"))]),
    );
    assert!(by_id(&go(&s, &o), "SOCK-01").reason.contains("not setgid"));
    s.dir("/run/zenvoy", 998, 1500, 0o2750);
    s.probe("/run/zenvoy", Access::Exec, Ok(()))
        .probe("/run/zenvoy", Access::Write, Err(13));
    assert_eq!(st(&go(&s, &o), "SOCK-01"), Status::Pass);

    let (mut s, o) = reference();
    s.remove(SOCKET).remove("/run/zenvoy");
    assert_eq!(code(&go(&s, &o), "SOCK-01"), "NC:socket_dir_missing");

    let (s, mut o) = reference();
    o.agents_group = None;
    o.agent_users = vec!["agent".into()];
    assert_eq!(code(&go(&s, &o), "SOCK-01"), "NC:no_agents_group");
}

// ---- SOCK-03 ----

#[test]
fn sock03_pass_fail_and_not_checked() {
    let (mut s, o) = reference();
    s.socket(SOCKET, 998, 1500, 0o666);
    assert_eq!(code(&go(&s, &o), "SOCK-03"), "FAIL:bad_socket");

    let (mut s, o) = reference();
    s.socket(SOCKET, 998, 1500, 0o600);
    let r = go(&s, &o);
    assert_eq!(st(&r, "SOCK-03"), Status::Fail);
    assert!(r.render_human().contains("NO ISOLATION: socket mode 600"));

    let (mut s, o) = reference();
    s.file(SOCKET, 998, 1500, 0o660, "");
    assert_eq!(code(&go(&s, &o), "SOCK-03"), "FAIL:not_a_socket");

    let (mut s, o) = reference();
    s.socket(SOCKET, 998, 998, 0o660);
    assert_eq!(st(&go(&s, &o), "SOCK-03"), Status::Fail);

    let (mut s, o) = reference();
    s.remove(SOCKET);
    assert_eq!(code(&go(&s, &o), "SOCK-03"), "NC:socket_missing");
}

// ---- SOCK-04 ----

#[test]
fn sock04_pass_fail_and_not_checked() {
    let (mut s, o) = reference();
    s.dir("/run/zenvoy-unlock", 0, 0, 0o700);
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "PASS:root_only");

    let (mut s, o) = reference();
    s.dir("/run/zenvoy-unlock", 0, 0, 0o755);
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "FAIL:bad_unlock_dir");
    let (mut s, o) = reference();
    s.dir("/run/zenvoy-unlock", 998, 998, 0o700);
    assert_eq!(st(&go(&s, &o), "SOCK-04"), Status::Fail);

    let (mut s, o) = reference();
    s.error("/run/zenvoy-unlock", SysError::Denied);
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "NC:unobservable");

    // The directory is judged with every directory above it, walked as consumed (#111).
    let (mut s, o) = reference();
    s.dir("/run/zenvoy-unlock", 0, 0, 0o700);
    s.dir("/run", 0, 0, 0o777);
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "FAIL:untrusted_ancestor");
    let (mut s, o) = reference();
    s.dir("/run", 0, 0, 0o777);
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "FAIL:untrusted_ancestor");
    let (mut s, o) = reference();
    s.dir("/run/zenvoy-unlock", 0, 0, 0o700);
    s.dir("/run", 1000, 1000, 0o755);
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "FAIL:untrusted_ancestor");
    // A root-owned link to a root-only directory is still not a directory.
    let (mut s, o) = reference();
    s.dir("/var/unlock", 0, 0, 0o700);
    s.link("/run/zenvoy-unlock", 0, "/var/unlock");
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "FAIL:not_a_directory");

    // Without a unit the unlock socket's path is unknown: never PASS by absence.
    let (s, mut o) = reference();
    o.unit = None;
    assert_eq!(code(&go(&s, &o), "SOCK-04"), "NC:no_unit");
}

// ---- flags against the unit ----

#[test]
fn a_dir_or_socket_flag_other_than_the_units_is_fail_and_never_a_pass_elsewhere() {
    // A second complete, clean tree passed as --dir.
    let (mut s, mut o) = reference();
    let other = "/srv/zenvoy";
    s.dir("/srv", 0, 0, 0o755).dir(other, 998, 998, 0o700);
    for f in data_files() {
        s.file(&format!("{other}/{f}"), 998, 998, 0o600, "");
    }
    o.dir = Some(other.into());
    let r = go(&s, &o);
    assert_eq!(code(&r, "FILE-01"), "FAIL:flag_differs_from_unit");
    assert!(
        by_id(&r, "FILE-01").reason.contains(other)
            && by_id(&r, "FILE-01").reason.contains(DATA_DIR)
    );
    for id in ["FILE-01", "FILE-02", "FILE-03", "FILE-04", "FILE-05"] {
        assert_ne!(st(&r, id), Status::Pass, "{id}");
    }
    let fact = |k: &str| {
        r.facts
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(fact("unit --dir").as_deref(), Some(DATA_DIR));

    let (s, mut o) = reference();
    o.socket = Some("/run/other/zenvoyd.sock".into());
    let r = go(&s, &o);
    assert_eq!(code(&r, "SOCK-01"), "FAIL:flag_differs_from_unit");
    for id in ["SOCK-02", "SOCK-03", "AGNT-02"] {
        assert_ne!(st(&r, id), Status::Pass, "{id}");
    }

    // Without a readable ExecStart the unit's paths are unknown, and the facts say so.
    let (mut s, o) = reference();
    s.run_ok(
        &show_key(&show_args(UNIT)),
        0,
        &unit_show(&[("ExecStart", None)]),
    );
    let r = go(&s, &o);
    assert!(r
        .facts
        .iter()
        .any(|(k, v)| k == "unit --dir" && v.starts_with("unknown")));
}

// ---- the service account's source ----

#[test]
fn a_service_account_taken_from_the_data_dirs_owner_never_passes_the_owner_half() {
    // --no-unit and no --service-user: the service account is the data dir's owner, so
    // comparing owners with it compares the directory with itself.
    let (s, mut o) = reference();
    o.unit = None;
    o.service_user = None;
    let r = go(&s, &o);
    for id in ["FILE-01", "FILE-03", "FILE-04"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::NotChecked, "{id}: {}", c.reason);
        assert_eq!(c.reason_code, "service_from_dir_owner", "{id}");
        assert!(c.reason.contains("--service-user"), "{id}: {}", c.reason);
    }
    // A mode that is wrong whoever the service account is stays FAIL.
    let (mut s, mut o) = reference();
    o.unit = None;
    o.service_user = None;
    s.dir(DATA_DIR, 998, 998, 0o750);
    assert_eq!(code(&go(&s, &o), "FILE-01"), "FAIL:bad_owner_or_mode");
    // With --service-user the owner half is checked.
    let (s, mut o) = reference();
    o.unit = None;
    let r = go(&s, &o);
    for id in ["FILE-01", "FILE-03", "FILE-04"] {
        assert_eq!(st(&r, id), Status::Pass, "{id}: {}", by_id(&r, id).reason);
    }
}

#[test]
fn a_service_account_with_uid_0_is_fail() {
    // A root-owned tree checked against a service account that is root.
    let (mut s, mut o) = reference();
    o.unit = None;
    o.service_user = Some("root".into());
    s.dir(DATA_DIR, 0, 0, 0o700);
    for f in data_files() {
        s.file(&data(&f), 0, 0, 0o600, "");
    }
    let r = go(&s, &o);
    for id in ["FILE-01", "FILE-03", "FILE-04"] {
        assert_eq!(
            code(&r, id),
            "FAIL:service_uid_0",
            "{id}: {}",
            by_id(&r, id).reason
        );
    }
    // An account other than root with uid 0, named by the unit's User=.
    let (mut s, o) = reference();
    let passwd = format!(
        "{}toor:x:0:0::/root:/bin/sh\n",
        crate::doctor::tests::PASSWD
    );
    s.file("/etc/passwd", 0, 0, 0o644, &passwd);
    s.nss = Some((passwd, crate::doctor::tests::GROUP.to_string()));
    let mut o = o;
    o.service_user = None;
    s.run_ok(
        &format!("/usr/bin/systemctl {}", show_args(UNIT).join(" ")),
        0,
        &unit_show(&[("User", Some("toor"))]),
    );
    let r = go(&s, &o);
    for id in ["FILE-01", "SOCK-01", "SOCK-03"] {
        assert_eq!(
            code(&r, id),
            "FAIL:service_uid_0",
            "{id}: {}",
            by_id(&r, id).reason
        );
    }
    assert_eq!(code(&r, "UNIT-03"), "FAIL:root_user");
}

#[test]
fn a_root_owned_deployment_with_the_service_account_from_the_dir_owner_is_not_checked() {
    // Everything root's, no unit and no --service-user: the service account is root, taken
    // from the data dir's owner. No owner comparison passes, the socket's included.
    let (mut s, mut o) = reference();
    o.unit = None;
    o.service_user = None;
    s.dir(DATA_DIR, 0, 0, 0o700);
    for f in data_files() {
        s.file(&data(&f), 0, 0, 0o600, "");
    }
    s.dir("/run/zenvoy", 0, 1500, 0o2750)
        .socket(SOCKET, 0, 1500, 0o660);
    let r = go(&s, &o);
    for id in [
        "FILE-01", "FILE-02", "FILE-03", "FILE-04", "SOCK-01", "SOCK-03",
    ] {
        assert_eq!(
            code(&r, id),
            "NC:service_from_dir_owner",
            "{id}: {}",
            by_id(&r, id).reason
        );
    }
}

#[test]
fn file02_never_passes_against_the_data_dirs_own_owner() {
    let (s, mut o) = reference();
    o.unit = None;
    o.service_user = None;
    let r = go(&s, &o);
    let c = by_id(&r, "FILE-02");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "service_from_dir_owner");
    // An ancestor writable by others stays FAIL.
    let (mut s, mut o) = reference();
    o.unit = None;
    o.service_user = None;
    s.dir("/var/lib/zenvoy", 0, 0, 0o777);
    assert_eq!(st(&go(&s, &o), "FILE-02"), Status::Fail);
}
