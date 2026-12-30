//! One PASS, one FAIL and one NOT CHECKED fixture per account and operator check.

use super::*;
use crate::doctor::{
    run,
    sys::FakeSys,
    sys::{Output, SysError},
    tests::{by_id, reference, GROUP, PASSWD, SUDO_AGENT},
    Options, Report, Status,
};

fn go(s: &FakeSys, o: &Options) -> Report {
    run(s, o, "linux")
}

fn st(r: &Report, id: &str) -> Status {
    by_id(r, id).status
}

/// Replaces both the files and the NSS view of passwd/group.
fn accounts(s: &mut FakeSys, passwd: &str, group: &str) {
    s.file("/etc/passwd", 0, 0, 0o644, passwd);
    s.file("/etc/group", 0, 0, 0o644, group);
    s.nss = Some((passwd.to_string(), group.to_string()));
}

// ---- AGNT-01 ----

#[test]
fn agnt01_pass_fail_free_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "AGNT-01"), Status::Pass);
    let mut s2 = reference().0;
    s2.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files sss\ngroup: files sss\n",
    );
    let r = go(&s2, &o);
    assert_eq!(st(&r, "AGNT-01"), Status::NotChecked);
    assert!(by_id(&r, "AGNT-01").reason.contains("sss"));
    let mut o2 = o.clone();
    o2.agents_group = None;
    o2.agent_users = vec!["agent".into()];
    assert_eq!(st(&go(&s, &o2), "AGNT-01"), Status::NotChecked);
    let mut s3 = reference().0;
    s3.remove("/etc/nsswitch.conf");
    assert_eq!(st(&go(&s3, &o), "AGNT-01"), Status::NotChecked);
    let mut s4 = reference().0;
    s4.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: compat\ngroup: compat\n",
    );
    assert_eq!(st(&go(&s4, &o), "AGNT-01"), Status::NotChecked);
}

#[test]
fn nsswitch_sources_drop_actions_and_comments() {
    let conf = "# c\npasswd:  files [NOTFOUND=return] systemd # x\ngroup: files ldap\n";
    assert_eq!(
        nss_sources(conf, "passwd").unwrap(),
        vec!["files", "systemd"]
    );
    assert_eq!(nss_sources(conf, "group").unwrap(), vec!["files", "ldap"]);
    assert_eq!(nss_sources(conf, "shadow"), None);
}

// ---- agent set ----

#[test]
fn primary_members_of_the_agents_group_are_agents() {
    let (mut s, o) = reference();
    let passwd = format!("{PASSWD}bot:x:1002:1500::/home/bot:/bin/sh\n");
    accounts(&mut s, &passwd, GROUP);
    let r = go(&s, &o);
    assert!(
        r.facts
            .iter()
            .any(|(k, v)| k == "agents" && v.contains("bot")),
        "{:?}",
        r.facts
    );
}

#[test]
fn an_nss_only_group_member_is_found() {
    let (mut s, o) = reference();
    // The NSS view has an extra member in the docker group; the files do not.
    let nss_group = GROUP.replace("docker:x:999:", "docker:x:999:agent");
    s.nss = Some((PASSWD.to_string(), nss_group));
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files ldap\ngroup: files ldap\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-03"), Status::Fail);
}

#[test]
fn remote_sources_without_nss_are_not_checked() {
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files ldap\ngroup: files ldap\n",
    );
    s.file("/usr/bin/id", 1000, 1000, 0o755, ""); // untrusted: not run
    s.file("/usr/bin/getent", 1000, 1000, 0o755, "");
    let r = go(&s, &o);
    for id in ["ACCT-01", "ACCT-03", "ACCT-04"] {
        assert_eq!(
            st(&r, id),
            Status::NotChecked,
            "{id}: {}",
            by_id(&r, id).reason
        );
    }
}

#[test]
fn an_account_not_found_through_a_remote_source_is_not_absent() {
    // A remote source that is down answers "not found" like an absent entry, so with a
    // non-local source a group that is not found is unknown, not absent.
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files systemd\ngroup: files ldap\n",
    );
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-03");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert!(c.reason.contains("non-local"), "{}", c.reason);
    // With local sources only, the same absence is an answer.
    let (s2, o2) = reference();
    assert_eq!(st(&go(&s2, &o2), "ACCT-03"), Status::Pass);
}

// ---- ACCT-01 ----

#[test]
fn acct01_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "ACCT-01"), Status::Pass);
    // uid 0 agent
    let mut o2 = o.clone();
    o2.agent_users = vec!["root".into()];
    assert_eq!(st(&go(&s, &o2), "ACCT-01"), Status::Fail);
    // the operator as agent
    let mut o3 = o.clone();
    o3.agent_users = vec!["opuser".into()];
    let r = go(&s, &o3);
    assert_eq!(st(&r, "ACCT-01"), Status::Fail);
    assert_eq!(by_id(&r, "ACCT-01").reason_code, "operator_uid");
    // unknown agent
    let mut o4 = o.clone();
    o4.agent_users = vec!["ghost".into()];
    let r = go(&s, &o4);
    assert_eq!(st(&r, "ACCT-01"), Status::NotChecked);
    assert_eq!(by_id(&r, "ACCT-01").reason_code, "unknown_agent");
    // no service account identified
    let mut o5 = o.clone();
    o5.service_user = None;
    // The reference --dir would name the service account by its owner, and the unit by its
    // User=.
    o5.dir = None;
    o5.unit = None;
    assert_eq!(st(&go(&s, &o5), "ACCT-01"), Status::NotChecked);
    // no agent at all
    let o6 = Options {
        sections: o.sections.clone(),
        ..Options::default()
    };
    assert_eq!(by_id(&go(&s, &o6), "ACCT-01").reason_code, "no_agent");
}

#[test]
fn nss_and_files_that_disagree_are_not_checked() {
    let (mut s, o) = reference();
    let nss_passwd = PASSWD.replace("agent:x:1001:1001", "agent:x:0:1001");
    s.nss = Some((nss_passwd, GROUP.to_string()));
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-01"),
        Status::NotChecked,
        "{}",
        by_id(&r, "ACCT-01").reason
    );
}

// ---- ACCT-02 ----

#[test]
fn acct02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "ACCT-02"), Status::Pass);
    let mut o2 = o.clone();
    o2.service_user = Some("agent".into());
    assert_eq!(st(&go(&s, &o2), "ACCT-02"), Status::Fail);
    let mut o3 = o.clone();
    o3.service_user = None;
    // The reference --dir would name the service account by its owner, and the unit by its
    // User=.
    o3.dir = None;
    o3.unit = None;
    assert_eq!(st(&go(&s, &o3), "ACCT-02"), Status::NotChecked);
    let mut o4 = o.clone();
    o4.service_user = Some("ghost".into());
    assert_eq!(st(&go(&s, &o4), "ACCT-02"), Status::NotChecked);
}

// ---- ACCT-03 ----

#[test]
fn acct03_pass_fail_for_each_listed_group_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "ACCT-03"), Status::Pass);
    for (i, g) in listed_groups().enumerate() {
        let (mut s, o) = reference();
        let gid = 3000 + i;
        let base: String = GROUP
            .lines()
            .filter(|l| !l.starts_with(&format!("{g}:")))
            .map(|l| format!("{l}\n"))
            .collect();
        let group = format!("{base}{g}:x:{gid}:agent\n");
        accounts(&mut s, PASSWD, &group);
        let r = go(&s, &o);
        assert_eq!(
            st(&r, "ACCT-03"),
            Status::Fail,
            "{g}: {}",
            by_id(&r, "ACCT-03").reason
        );
    }
    // primary gid 0
    let (mut s, o) = reference();
    accounts(
        &mut s,
        &PASSWD.replace("agent:x:1001:1001", "agent:x:1001:0"),
        GROUP,
    );
    assert_eq!(st(&go(&s, &o), "ACCT-03"), Status::Fail);
    // groups unknown
    let (mut s, o) = reference();
    s.run_err("/usr/bin/id -G -- agent", SysError::Timeout);
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files ldap\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-03"), Status::NotChecked);
}

#[test]
fn the_listed_groups_are_the_shared_vector() {
    let v: Vec<&str> = listed_groups().collect();
    assert_eq!(v.len(), 16);
    for g in ["sudo", "docker", "adm", "systemd-journal", "root", "staff"] {
        assert!(v.contains(&g));
    }
}

// ---- ACCT-04 ----

#[test]
fn acct04_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "ACCT-04"), Status::Pass);
    let (mut s2, _) = reference();
    accounts(
        &mut s2,
        PASSWD,
        &GROUP.replace("zenvoy:x:998:", "zenvoy:x:998:agent"),
    );
    assert_eq!(st(&go(&s2, &o), "ACCT-04"), Status::Fail);
    let (mut s3, _) = reference();
    accounts(
        &mut s3,
        &PASSWD.replace("agent:x:1001:1001", "agent:x:1001:998"),
        GROUP,
    );
    assert_eq!(
        by_id(&go(&s3, &o), "ACCT-04").reason_code,
        "same_primary_gid"
    );
    let mut o4 = o.clone();
    o4.service_user = None;
    // The reference --dir would name the service account by its owner, and the unit by its
    // User=.
    o4.dir = None;
    o4.unit = None;
    assert_eq!(st(&go(&s, &o4), "ACCT-04"), Status::NotChecked);
}

// ---- the agent set: every account of an agent's uid ----

/// `helper` carries the agent's uid 1001 with its own primary group; it is not named and is not
/// in the agents group.
const HELPER: &str = "helper:x:1001:1002::/home/helper:/bin/sh\n";

fn with_helper(group: &str) -> (FakeSys, Options) {
    let (mut s, o) = reference();
    accounts(
        &mut s,
        &format!("{PASSWD}{HELPER}"),
        &format!("{group}helper:x:1002:\n"),
    );
    (s, o)
}

#[test]
fn an_account_with_an_agents_uid_is_judged_by_its_own_groups() {
    // In a listed group: ACCT-03 names it.
    let (s, o) = with_helper(&GROUP.replace("docker:x:999:", "docker:x:999:helper"));
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-03");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert_eq!(c.reason_code, "listed_group");
    assert!(c.reason.contains("helper"), "{}", c.reason);

    // In the service account's group: ACCT-04 names it.
    let (s, o) = with_helper(&GROUP.replace("zenvoy:x:998:", "zenvoy:x:998:helper"));
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-04");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert!(c.reason.contains("helper"), "{}", c.reason);

    // With no such group both checks still look at it, and sudo is asked about it too: no
    // scripted answer for that question, so ACCT-05 is not a PASS.
    let (s, o) = with_helper(GROUP);
    let r = go(&s, &o);
    for id in ["ACCT-03", "ACCT-04"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::Pass, "{id}: {}", c.reason);
    }
    assert!(s
        .calls
        .borrow()
        .iter()
        .any(|c| c == "/usr/bin/sudo -n -l -U helper"));
    assert_ne!(st(&r, "ACCT-05"), Status::Pass);
}

#[test]
fn the_agent_set_is_not_judged_when_the_accounts_of_its_uid_cannot_be_listed() {
    // The enumeration fails: no group check passes on the named account alone.
    let (mut s, o) = reference();
    s.run_ok("/usr/bin/getent passwd", 1, "");
    let r = go(&s, &o);
    for id in ["ACCT-03", "ACCT-04", "ACCT-05"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::NotChecked, "{id}: {}", c.reason);
    }
    for id in ["ACCT-01", "ACCT-02", "ACCT-06", "ACCT-12", "OPER-02"] {
        let c = by_id(&r, id);
        assert_ne!(c.status, Status::Pass, "{id}: {}", c.reason);
    }
    // The enumeration answers without the agent's own account: the list is not the whole set.
    let (mut s, o) = reference();
    s.run_ok(
        "/usr/bin/getent passwd",
        0,
        &PASSWD.replace("agent:x:1001:1001::/home/agent:/bin/bash\n", ""),
    );
    s.file(
        "/etc/passwd",
        0,
        0,
        0o644,
        &PASSWD.replace("agent:x:1001:1001::/home/agent:/bin/bash\n", ""),
    );
    let r = go(&s, &o);
    for id in ["ACCT-03", "ACCT-04"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::NotChecked, "{id}: {}", c.reason);
    }
}

/// No getent and no id on the host, and both databases name only `files`: the local files
/// answer.
fn files_only(s: &mut FakeSys) {
    s.nss = None;
    s.remove("/usr/bin/getent").remove("/usr/bin/id");
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files\ngroup: files\n",
    );
}

/// A word in digits that is one account's uid and another account's name is not taken for
/// either: the account checks are not passed on it. The same for a group.
#[test]
fn a_key_that_is_one_accounts_uid_and_anothers_name_is_not_answered() {
    // An agents group member named with another account's uid.
    for stand_in in [false, true] {
        for by_flag in [false, true] {
            let (mut s, mut o) = reference();
            let gid = if by_flag { 1002 } else { 1500 };
            let passwd = format!(
                "{PASSWD}bob:x:1002:1002::/home/bob:/bin/sh\n1002:x:1003:{gid}::/home/other:/bin/sh\n"
            );
            let group = format!(
                "{}bob:x:1002:\n",
                GROUP.replace("docker:x:999:", "docker:x:999:1002")
            );
            accounts(&mut s, &passwd, &group);
            if stand_in {
                files_only(&mut s);
            }
            if by_flag {
                o.agent_users.push("1002".into());
            }
            let r = go(&s, &o);
            for id in ["ACCT-03", "ACCT-04"] {
                let c = by_id(&r, id);
                assert_eq!(
                    c.status,
                    Status::NotChecked,
                    "{id} {stand_in} {by_flag}: {}",
                    c.reason
                );
            }
        }
    }
    // A rule that names such a word, as a user and as a group.
    let (mut s, o) = reference();
    let passwd = format!(
        "{PASSWD}bob:x:1002:1002::/home/bob:/bin/sh\n1002:x:1001:1002::/home/other:/bin/sh\n"
    );
    accounts(&mut s, &passwd, &format!("{GROUP}bob:x:1002:\n"));
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass 1002 as root\n",
    );
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-06");
    assert_ne!(c.status, Status::Pass, "{}", c.reason);
    let (mut s, o) = reference();
    let group = format!("{GROUP}first:x:1060:\n1060:x:1600:agent\n");
    accounts(&mut s, PASSWD, &group);
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass :1060 as root\n",
    );
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-06");
    assert_ne!(c.status, Status::Pass, "{}", c.reason);
    // A word in digits that names one account only is still answered.
    let (mut s, o) = reference();
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass 1000 as root\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Pass);
}

/// The members of every group entry that carries the agents group's gid are agents.
#[test]
fn the_members_of_every_entry_of_the_agents_gid_are_agents() {
    let passwd = format!("{PASSWD}other:x:1003:1003::/home/other:/bin/sh\n");
    let docker = GROUP.replace("docker:x:999:", "docker:x:999:other");
    for (extra, by_gid, stand_in) in [
        ("agents2:x:1500:other\n", false, false),
        ("zenvoy-agents:x:1500:other\n", false, false),
        ("1500:x:1500:other\n", true, false),
        ("agents2:x:1500:other\n", false, true),
    ] {
        let (mut s, mut o) = reference();
        accounts(&mut s, &passwd, &format!("{docker}other:x:1003:\n{extra}"));
        if stand_in {
            files_only(&mut s);
        }
        if by_gid {
            o.agents_group = Some("1500".into());
        }
        let r = go(&s, &o);
        let c = by_id(&r, "ACCT-03");
        assert_eq!(c.status, Status::Fail, "{extra} {stand_in}: {}", c.reason);
        assert!(
            c.reason.contains("other is in listed group"),
            "{extra}: {}",
            c.reason
        );
    }
    // The other entry listed first, the group given by its gid.
    let (mut s, mut o) = reference();
    let group = format!(
        "agents2:x:1500:other\n{}other:x:1003:\n",
        GROUP.replace("docker:x:999:", "docker:x:999:agent")
    );
    accounts(&mut s, &passwd, &group);
    o.agents_group = Some("1500".into());
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-03");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert!(
        c.reason.contains("agent is in listed group"),
        "{}",
        c.reason
    );
    // The groups cannot be listed, while every other lookup answers: the agent set is not
    // known to be whole.
    let (mut s, o) = reference();
    s.run_ok("/usr/bin/getent group", 2, "");
    let r = go(&s, &o);
    assert_eq!(code_of(&r, "AGNT-01"), "NC:members_unlisted");
    assert_ne!(st(&r, "ACCT-03"), Status::Pass);
    // A member of the other entry that carries the operator's uid.
    let (mut s, o) = reference();
    let passwd = format!("{PASSWD}opuser2:x:1000:1000::/home/opuser:/bin/sh\n");
    accounts(&mut s, &passwd, &format!("{GROUP}agents2:x:1500:opuser2\n"));
    assert_eq!(st(&go(&s, &o), "OPER-02"), Status::Fail);
}

/// The same word, with the entry that carries it as a name listed before the entry that
/// carries it as an id, on both lookup paths.
#[test]
fn a_key_in_digits_that_names_two_accounts_is_not_answered_in_either_order() {
    for stand_in in [false, true] {
        for by_flag in [false, true] {
            let (mut s, mut o) = reference();
            let gid = if by_flag { 1002 } else { 1500 };
            let passwd = format!(
                "1002:x:1003:{gid}::/home/other:/bin/sh\n{PASSWD}bob:x:1002:1002::/home/bob:/bin/sh\n"
            );
            let group = format!(
                "{}bob:x:1002:\n",
                GROUP.replace("docker:x:999:", "docker:x:999:1002")
            );
            accounts(&mut s, &passwd, &group);
            if stand_in {
                files_only(&mut s);
            }
            if by_flag {
                o.agent_users.push("1002".into());
            }
            let r = go(&s, &o);
            for id in ["ACCT-03", "ACCT-04"] {
                let c = by_id(&r, id);
                assert_eq!(
                    c.status,
                    Status::NotChecked,
                    "{id} {stand_in} {by_flag}: {}",
                    c.reason
                );
            }
        }
    }
}

/// The same for a group word given with `--agents-group`, in both orders, on both paths.
#[test]
fn a_key_in_digits_that_names_two_groups_is_not_answered_in_either_order() {
    for stand_in in [false, true] {
        for name_first in [false, true] {
            let (mut s, mut o) = reference();
            let group = if name_first {
                format!("1500:x:1600:opuser\n{GROUP}")
            } else {
                format!("{GROUP}1500:x:1600:opuser\n")
            };
            accounts(&mut s, PASSWD, &group);
            if stand_in {
                files_only(&mut s);
            }
            o.agents_group = Some("1500".into());
            let r = go(&s, &o);
            for id in ["AGNT-01", "ACCT-03", "OPER-02"] {
                let c = by_id(&r, id);
                assert_eq!(
                    c.status,
                    Status::NotChecked,
                    "{id} {stand_in} {name_first}: {}",
                    c.reason
                );
            }
        }
    }
}

/// ACCT-07 does not pass on a path owned by polkit's account while an agent is not resolved.
#[test]
fn acct07_does_not_pass_on_polkits_owner_while_an_agent_is_not_resolved() {
    let (mut s, mut o) = reference();
    s.dir("/etc/polkit-1/rules.d", 997, 0, 0o700);
    o.agent_users.push("nobody-here".into());
    let r = go(&s, &o);
    assert_eq!(code_of(&r, "ACCT-07"), "NC:agent_unresolved");
    // The same while the members of the agents group cannot be listed.
    let (mut s, o) = reference();
    s.dir("/etc/polkit-1/rules.d", 997, 0, 0o700);
    s.run_ok("/usr/bin/getent group", 2, "");
    let r = go(&s, &o);
    assert_eq!(code_of(&r, "ACCT-07"), "NC:agent_unresolved");
}

/// The entry that carries the word as its uid can come from the lookup alone, with a source
/// that does not list its accounts: the listed entry named with the word still makes two.
#[test]
fn a_key_in_digits_answered_by_a_source_that_does_not_list_it_is_still_compared() {
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files ldap\ngroup: files ldap\n",
    );
    s.run_ok(
        "/usr/bin/getent passwd -- 1002",
        0,
        "bob:x:1002:1002::/home/bob:/bin/sh\n",
    );
    let listed = format!("{PASSWD}1002:x:1001:1002::/home/other:/bin/sh\n");
    s.run_ok("/usr/bin/getent passwd", 0, &listed);
    s.run_ok("/usr/bin/id -G -- 1002", 0, "1002\n");
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o644,
        "permit nopass 1002 as root\n",
    );
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-06");
    assert_ne!(c.status, Status::Pass, "{}", c.reason);
}

/// The same for a group: the entry that carries the word as its gid comes from the lookup
/// alone, and a listed group named with the word still makes two.
#[test]
fn a_group_key_in_digits_answered_by_a_source_that_does_not_list_it_is_still_compared() {
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files ldap\ngroup: files ldap\n",
    );
    s.run_ok("/usr/bin/getent group -- 1700", 0, "ops:x:1700:\n");
    let listed = format!("{GROUP}1700:x:1001:\n");
    s.run_ok("/usr/bin/getent group", 0, &listed);
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o644,
        "permit nopass :1700 as root\n",
    );
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-06");
    assert_ne!(c.status, Status::Pass, "{}", c.reason);
}

/// An entry of the agents gid that only the local group file carries, while the enumeration
/// answers without it: its members are agents all the same.
#[test]
fn an_entry_of_the_agents_gid_only_in_the_local_file_counts() {
    let (mut s, o) = reference();
    let passwd = format!("{PASSWD}other:x:1003:1003::/home/other:/bin/sh\n");
    let listed = format!(
        "{}other:x:1003:\n",
        GROUP.replace("docker:x:999:", "docker:x:999:other")
    );
    accounts(&mut s, &passwd, &listed);
    let local = format!("{listed}agents2:x:1500:other\n");
    s.file("/etc/group", 0, 0, 0o644, &local);
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-03");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert!(
        c.reason.contains("other is in listed group"),
        "{}",
        c.reason
    );
}

/// A listed group name with a second entry: an agent in either gid is in the listed group.
#[test]
fn every_entry_of_a_listed_group_name_counts() {
    let (mut s, o) = reference();
    let group = format!("{GROUP}docker:x:1700:agent\n");
    accounts(&mut s, PASSWD, &group);
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-03");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
}

/// A polkit rule tree owned by polkit's account is accepted only while no agent carries that
/// account's uid.
#[test]
fn acct07_does_not_accept_an_owner_whose_uid_an_agent_carries() {
    let (mut s, o) = reference();
    let passwd = PASSWD.replace("polkitd:x:997:997:", "polkitd:x:1001:1001:");
    assert_ne!(passwd, PASSWD);
    accounts(&mut s, &passwd, GROUP);
    s.dir("/etc/polkit-1/rules.d", 1001, 0, 0o700);
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-07");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert_eq!(c.reason_code, "bad_owner", "{}", c.reason);
    // An agent named polkit.
    let (mut s, mut o) = reference();
    let passwd = format!("{PASSWD}polkit:x:1005:1005::/home/polkit:/bin/sh\n");
    accounts(&mut s, &passwd, &format!("{GROUP}polkit:x:1005:\n"));
    s.dir("/etc/polkit-1/rules.d", 1005, 0, 0o700);
    o.agent_users.push("polkit".into());
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-07");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    // The owner that is polkit's and no agent's is still accepted.
    let (mut s, o) = reference();
    s.dir("/etc/polkit-1/rules.d", 997, 0, 0o700);
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::Pass);
}

/// A listed account is judged as the list gave it, whatever its name is: digits that are its
/// own uid, digits that are another account's uid, or a name given with `--agent-user`.
#[test]
fn an_account_of_an_agents_uid_with_a_name_in_digits_is_judged() {
    // 1001 is the agent's uid, 997 is polkitd's (in no listed group), 1000 is the operator's.
    for name in ["1001", "997", "1000"] {
        for stand_in in [false, true] {
            let (mut s, o) = reference();
            let passwd = format!("{PASSWD}{name}:x:1001:1002::/home/other:/bin/sh\n");
            let group = format!(
                "{}other:x:1002:\n",
                GROUP.replace("docker:x:999:", &format!("docker:x:999:{name}"))
            );
            accounts(&mut s, &passwd, &group);
            if stand_in {
                files_only(&mut s);
            }
            let r = go(&s, &o);
            let c = by_id(&r, "ACCT-03");
            assert_eq!(c.status, Status::Fail, "{name} {stand_in}: {}", c.reason);
            assert!(
                c.reason.contains(&format!("{name} is in listed group")),
                "{name} {stand_in}: {}",
                c.reason
            );
        }
    }
    // The same account also named with --agent-user: still judged, once or twice.
    let (mut s, mut o) = reference();
    let passwd = format!("{PASSWD}1001:x:1001:1002::/home/other:/bin/sh\n");
    let group = format!(
        "{}other:x:1002:\n",
        GROUP.replace("docker:x:999:", "docker:x:999:1001")
    );
    accounts(&mut s, &passwd, &group);
    o.agent_users.push("1001".into());
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-03");
    assert_eq!(c.status, Status::Fail, "{}", c.reason);
    assert!(c.reason.contains("1001 is in listed group"), "{}", c.reason);
}

/// Two named agents share a uid and the list of accounts carries only the first: the list is
/// not the whole set for the second either.
#[test]
fn every_named_agent_must_be_in_the_list_of_its_uid() {
    let (mut s, mut o) = reference();
    let listed = PASSWD.to_string();
    let helper = "helper:x:1001:1002::/home/helper:/bin/sh\n";
    accounts(&mut s, &listed, &format!("{GROUP}helper:x:1002:\n"));
    s.run_ok("/usr/bin/getent passwd -- helper", 0, helper);
    s.run_ok("/usr/bin/id -G -- helper", 0, "1002\n");
    o.agent_users.push("helper".into());
    let r = go(&s, &o);
    for id in ["ACCT-03", "ACCT-04"] {
        let c = by_id(&r, id);
        assert_eq!(c.status, Status::NotChecked, "{id}: {}", c.reason);
        assert_eq!(c.reason_code, "lookup_failed", "{id}: {}", c.reason);
    }
}

// ---- ACCT-06 ----

fn doas_vectors() -> Vec<(String, String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/isolation/doas");
    std::fs::read_to_string(format!("{dir}/manifest.tsv"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (f, want) = l.split_once('\t').unwrap();
            let text = std::fs::read_to_string(format!("{dir}/{f}")).unwrap();
            (f.to_string(), text, want.to_string())
        })
        .collect()
}

/// The vectors' account database (see the manifest header).
fn vector_names(id: DoasIdentity) -> Result<bool, String> {
    match id {
        DoasIdentity::User("remotename") | DoasIdentity::Group("remotename") => {
            Err("lookup failed".into())
        }
        DoasIdentity::User(n) => Ok(["agent", "agentalias", "1001"].contains(&n)),
        DoasIdentity::Group(g) => {
            Ok(["agent", "zenvoy-agents", "agentsalias", "1001", "1500"].contains(&g))
        }
    }
}

#[test]
fn the_shared_doas_vectors_give_their_verdicts() {
    let v = doas_vectors();
    assert!(v.len() >= 20);
    let mut wrong = Vec::new();
    for (file, text, want) in v {
        let got = match doas_verdict(&text, &vector_names) {
            DoasVerdict::None => "none",
            DoasVerdict::Mention(_) => "mention",
            DoasVerdict::Unparsed(_) => "unparsed",
            DoasVerdict::Unknown(_) => "unknown",
        };
        if got != want {
            wrong.push(format!("{file}: got {got}, want {want}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn only_quotes_and_continuations_stop_a_word_from_being_a_keyword() {
    // Quoted: not a keyword (doas reads a quoted "permit" as a plain word).
    assert!(matches!(
        doas_verdict("\"permit\" agent\n", &vector_names),
        DoasVerdict::Unparsed(_)
    ));
    // A quoted option is read as the identity, so the next word is a syntax error in doas.
    assert!(matches!(
        doas_verdict("permit \"nopass\" agent\n", &vector_names),
        DoasVerdict::Unparsed(_)
    ));
    // A backslash-newline inside the word, or between words, makes the next word plain.
    assert!(matches!(
        doas_verdict("permit nop\\\nass agent\n", &vector_names),
        DoasVerdict::Unparsed(_)
    ));
    assert!(matches!(
        doas_verdict("permit \\\nnopass agent\n", &vector_names),
        DoasVerdict::Unparsed(_)
    ));
    // An ordinary escaped letter changes nothing: still the keyword.
    assert!(matches!(
        doas_verdict("permit nop\\ass agent\n", &vector_names),
        DoasVerdict::Mention(_)
    ));
    // An unquoted, unescaped '#' ends the word even when it touches it.
    assert!(matches!(
        doas_verdict("permit agent#x\n", &vector_names),
        DoasVerdict::Mention(_)
    ));
}

#[test]
fn acct06_compares_identities_by_id_through_the_account_database() {
    let (mut s, o) = reference();
    let passwd = format!("{PASSWD}agentalias:x:1001:1001::/home/agent:/bin/sh\n");
    accounts(&mut s, &passwd, GROUP);
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass agentalias as root\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Fail);
    let (mut s, o) = reference();
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass 1001 as root\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Fail);
    // A name lookup that fails is not checked.
    let (mut s, o) = reference();
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass remotename as root\n",
    );
    s.run_err("/usr/bin/getent passwd -- remotename", SysError::Timeout);
    assert_eq!(
        by_id(&go(&s, &o), "ACCT-06").reason_code,
        "doas_identity_unknown"
    );
}

#[test]
fn acct06_reads_the_configuration_directory() {
    let (mut s, o) = reference();
    s.dir("/etc/doas.d", 0, 0, 0o755).file(
        "/etc/doas.d/agents.conf",
        0,
        0,
        0o400,
        "permit :zenvoy-agents\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Fail);
    let (mut s, o) = reference();
    s.dir("/etc/doas.d", 0, 0, 0o755)
        .file("/etc/doas.d/README", 0, 0, 0o400, "notes\n");
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::NotChecked);
    let (mut s, o) = reference();
    s.dir("/etc/doas.d", 0, 0, 0o700)
        .error("/etc/doas.d", SysError::Denied);
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::NotChecked);
    let (mut s, o) = reference();
    s.dir("/etc/doas.d", 0, 0, 0o755)
        .file("/etc/doas.d/ops.conf", 0, 0, 0o400, "permit :wheel\n");
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Pass);
}

#[test]
fn acct06_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Pass);
    let (mut s2, _) = reference();
    s2.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass \\\n  :zenvoy-agents as root\n",
    );
    assert_eq!(st(&go(&s2, &o), "ACCT-06"), Status::Fail);
    let (mut s3, _) = reference();
    s3.file("/etc/doas.conf", 0, 0, 0o400, "permit :wheel\n");
    assert_eq!(st(&go(&s3, &o), "ACCT-06"), Status::Pass);
    s3.error("/etc/doas.conf", SysError::Denied);
    assert_eq!(st(&go(&s3, &o), "ACCT-06"), Status::NotChecked);
    let (mut s4, _) = reference();
    s4.file("/usr/local/etc/doas.conf", 0, 0, 0o400, "allow agent\n");
    assert_eq!(st(&go(&s4, &o), "ACCT-06"), Status::NotChecked);
    let (mut s5, _) = reference();
    s5.error("/etc/doas.conf", SysError::Failed("EIO".into()));
    assert_eq!(st(&go(&s5, &o), "ACCT-06"), Status::NotChecked);
}

// ---- ACCT-07 ----

#[test]
fn acct07_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-07"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-07").reason
    );
    // a group-writable sudoers drop-in
    let (mut s2, _) = reference();
    s2.file("/etc/sudoers.d/90-x", 0, 0, 0o664, "");
    assert_eq!(st(&go(&s2, &o), "ACCT-07"), Status::Fail);
    // a polkit rule naming the agents group
    let (mut s3, _) = reference();
    s3.file(
        "/etc/polkit-1/rules.d/60-agents.rules",
        0,
        0,
        0o644,
        "polkit.addRule(function(a, s) { if (s.isInGroup(\"zenvoy-agents\")) return polkit.Result.YES; });\n",
    );
    let r = go(&s3, &o);
    assert_eq!(by_id(&r, "ACCT-07").reason_code, "polkit_mention");
    // a polkit directory owned by an ordinary account
    let (mut s4, _) = reference();
    s4.dir("/etc/polkit-1/rules.d", 1000, 1000, 0o700);
    assert_eq!(st(&go(&s4, &o), "ACCT-07"), Status::Fail);
    // non-root: the drop-in directory cannot be listed
    let (mut s5, _) = reference();
    s5.error("/etc/sudoers.d", SysError::Denied);
    s5.euid = 1000;
    let r = go(&s5, &o);
    assert_eq!(st(&r, "ACCT-07"), Status::NotChecked);
    // a parent directory not root-controlled
    let (mut s6, _) = reference();
    s6.dir("/etc/polkit-1", 1000, 1000, 0o755);
    assert_eq!(
        by_id(&go(&s6, &o), "ACCT-07").reason_code,
        "untrusted_parent"
    );
}

#[test]
fn acct07_without_a_mention_records_a_fact_not_a_pass_reason() {
    let (s, o) = reference();
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-07");
    assert!(!c.reason.contains("mention"), "{}", c.reason);
    assert!(c.evidence.iter().any(|(k, _)| k == "polkit_mention_scan"));
}

#[test]
fn acct07_does_not_read_below_a_directory_that_failed() {
    let (mut s, o) = reference();
    s.dir("/etc/sudoers.d", 1000, 1000, 0o755)
        .file("/etc/sudoers.d/90-loose", 0, 0, 0o666, "");
    let c = go(&s, &o);
    let c = by_id(&c, "ACCT-07");
    assert_eq!(c.status, Status::Fail);
    assert!(!c.reason.contains("90-loose"), "{}", c.reason);
}

#[test]
fn acct07_does_not_read_below_an_untrusted_parent() {
    // /etc/polkit-1 is owned by an ordinary account: the rule tree below it is not listed or
    // read; the FAIL of the parent stands alone.
    let (mut s, o) = reference();
    s.dir("/etc/polkit-1", 1000, 1000, 0o755);
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-07");
    assert_eq!(c.status, Status::Fail);
    assert_eq!(c.reason_code, "untrusted_parent");
    assert!(
        !s.seen
            .borrow()
            .contains(Path::new("/etc/polkit-1/rules.d/49-admin.rules")),
        "an entry below an untrusted parent was looked at"
    );
}

#[test]
fn acct07_a_rule_directory_reached_through_a_link_is_not_checked() {
    let (mut s, o) = reference();
    s.dir("/usr/share", 0, 0, 0o755)
        .dir("/usr/share/polkit-1", 0, 0, 0o755)
        .dir("/usr/lib", 0, 0, 0o755)
        .dir("/usr/lib/rules", 0, 0, 0o755)
        .link("/usr/share/polkit-1/rules.d", 0, "/usr/lib/rules");
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::NotChecked);
}

#[test]
fn acct07_covers_the_other_rule_locations_and_sudoers_includes() {
    for dir in [
        "/etc/doas.d",
        "/run/polkit-1/rules.d",
        "/usr/local/share/polkit-1/rules.d",
    ] {
        let (mut s, o) = reference();
        let parent = std::path::Path::new(dir).parent().unwrap();
        let mut acc = String::new();
        for c in parent.components().skip(1) {
            acc.push('/');
            acc.push_str(&c.as_os_str().to_string_lossy());
            s.dir(&acc, 0, 0, 0o755);
        }
        s.dir(dir, 0, 0, 0o777);
        assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::Fail, "{dir}");
    }
    let (mut s, o) = reference();
    s.file(
        "/etc/sudoers",
        0,
        0,
        0o440,
        "root ALL=(ALL) ALL\n@includedir /opt/sudo.d\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::NotChecked);
    s.file(
        "/etc/sudoers",
        0,
        0,
        0o440,
        "root ALL=(ALL) ALL\n@include /etc/sudoers.d.bak\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::NotChecked);
    // Compared as written: a path that is not normalized is not taken as inside.
    for inc in [
        "/etc/sudoers.d/../rules",
        "/etc/sudoers.d/./x",
        "/etc//sudoers.d/x",
        "sudoers.d/x",
    ] {
        s.file(
            "/etc/sudoers",
            0,
            0,
            0o440,
            &format!("root ALL=(ALL) ALL\n@include {inc}\n"),
        );
        assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::NotChecked, "{inc}");
    }
    s.file(
        "/etc/sudoers",
        0,
        0,
        0o440,
        "root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::Pass);
}

#[test]
fn acct07_include_lines_outside_the_plain_form_are_not_checked() {
    let mut wrong = Vec::new();
    for text in [
        // Lines the doctor takes as include lines but that are not in the plain form.
        "@include\"/opt/rules\"\n",
        "@includedir\"/opt/rules.d\"\n",
        "@include /etc/sudoers.d/.. # local\n",
        "@include \"/etc/sudoers.d/..\" \"x\"\n",
        "@include \"/etc/sudoers.d/x\\\n/../../opt/rules\"\n",
        "Defaults env_reset \\\n@include /etc/sudoers.d/x\n",
        "@include /etc/sudoers.d/%h\n",
        "@include=x\n",
        "@include#x\n",
        "@include(x\n",
        "@include!x\n",
        "@include\\\t\n/opt/rules\n",
        "!!@include /opt/rules\n",
        "# note \\\n!!@include /opt/rules\n",
    ] {
        let (mut s, o) = reference();
        s.file(
            "/etc/sudoers",
            0,
            0,
            0o440,
            &format!("root ALL=(ALL) ALL\n{text}"),
        );
        let r = go(&s, &o);
        let c = by_id(&r, "ACCT-07");
        if c.status != Status::NotChecked {
            wrong.push(format!("{text:?} gave {:?}", c.status));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn acct07_reads_include_lines_in_drop_in_files_too() {
    let (mut s, o) = reference();
    s.file(
        "/etc/sudoers.d/50-ops",
        0,
        0,
        0o440,
        "%ops ALL=(ALL) ALL\n@include /opt/rules\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::NotChecked);
    let (mut s, o) = reference();
    s.file(
        "/etc/sudoers.d/50-ops",
        0,
        0,
        0o440,
        "%ops ALL=(ALL) ALL\n@include /etc/sudoers.d/51-more\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::Pass);
}

#[test]
fn acct07_a_drop_in_too_large_to_read_is_not_checked() {
    let (mut s, o) = reference();
    let big = "# x\n".repeat(4 * 1024 * 1024 / 4 + 1);
    s.file("/etc/sudoers.d/50-big", 0, 0, 0o440, &big);
    assert_eq!(st(&go(&s, &o), "ACCT-07"), Status::NotChecked);
}

#[test]
fn acct07_a_link_inside_a_rule_directory_is_not_checked() {
    let (mut s, o) = reference();
    s.dir("/opt", 0, 0, 0o755)
        .dir("/opt/rules", 0, 0, 0o755)
        .file("/opt/rules/x", 0, 0, 0o440, "@include /tmp/x\n")
        .link("/etc/sudoers.d/rules", 0, "/opt/rules");
    assert_eq!(
        st(&go(&s, &o), "ACCT-07"),
        Status::NotChecked,
        "link to a directory"
    );
    let (mut s, o) = reference();
    s.dir("/opt", 0, 0, 0o755)
        .file("/opt/x", 0, 0, 0o440, "@include /tmp/x\n")
        .link("/etc/sudoers.d/x", 0, "/opt/x");
    assert_eq!(
        st(&go(&s, &o), "ACCT-07"),
        Status::NotChecked,
        "link to a file"
    );
}

#[test]
fn polkit_mentions_match_quoted_names_and_unix_identities_only() {
    let names = vec!["agent".to_string()];
    assert!(polkit_mentions("subject.user == \"agent\"", &names).is_some());
    assert!(polkit_mentions("Identity=unix-user:agent;unix-group:x", &names).is_some());
    assert!(polkit_mentions("subject.user == \"agent2\" // agents", &names).is_none());
}

// ---- ACCT-12 ----

fn proc_status(uid: u32, gid: u32, groups: &str, cap: &str) -> String {
    format!(
        "Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\nCapPrm:\t{cap}\nCapEff:\t{cap}\nCapAmb:\t0000000000000000\n"
    )
}

#[test]
fn acct12_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-12"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-12").reason
    );
    // an agent process holding a group outside its account (docker)
    let (mut s2, _) = reference();
    s2.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        &proc_status(1001, 1001, "1001 1500 999", "0"),
    );
    assert_eq!(st(&go(&s2, &o), "ACCT-12"), Status::Fail);
    // capabilities in the initial user namespace
    let (mut s3, _) = reference();
    s3.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        &proc_status(1001, 1001, "1001", "0000000000003000"),
    );
    assert_eq!(st(&go(&s3, &o), "ACCT-12"), Status::Fail);
    // capabilities inside a sandbox's own user namespace are not host capabilities
    s3.link("/proc/4242/ns/user", 1001, "user:[4026532444]");
    let r = go(&s3, &o);
    assert_eq!(
        st(&r, "ACCT-12"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-12").reason
    );
    // an empty namespace link (unprivileged-style answer) is not "another namespace"
    s3.link("/proc/4242/ns/user", 1001, "");
    assert_eq!(st(&go(&s3, &o), "ACCT-12"), Status::NotChecked);
    // an unknown uid holding the agents group
    let (mut s4, _) = reference();
    s4.dir("/proc/5000", 1000, 1000, 0o555).file(
        "/proc/5000/status",
        1000,
        1000,
        0o444,
        &proc_status(1000, 1000, "1000 1500", "0"),
    );
    assert_eq!(st(&go(&s4, &o), "ACCT-12"), Status::Fail);
    // fewer groups than the account is not a divergence
    let (mut s5, _) = reference();
    s5.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        &proc_status(1001, 1001, "", "0"),
    );
    assert_eq!(st(&go(&s5, &o), "ACCT-12"), Status::Pass);
    // not root
    let (mut s6, _) = reference();
    s6.euid = 1000;
    assert_eq!(by_id(&go(&s6, &o), "ACCT-12").reason_code, "needs_root");
    // the daemon (agents gid) with the service account unknown
    let mut o7 = o.clone();
    o7.service_user = None;
    // The reference --dir would name the service account by its owner, and the unit by its
    // User=.
    o7.dir = None;
    o7.unit = None;
    assert_eq!(st(&go(&s, &o7), "ACCT-12"), Status::NotChecked);
    // a process that vanished during the scan is skipped
    let (mut s8, _) = reference();
    s8.dir("/proc/6000", 0, 0, 0o555);
    assert_eq!(st(&go(&s8, &o), "ACCT-12"), Status::Pass);
    // an unreadable status is not checked
    let (mut s9, _) = reference();
    s9.error("/proc/4242/status", SysError::Denied);
    assert_eq!(st(&go(&s9, &o), "ACCT-12"), Status::NotChecked);
    // /proc unreadable
    let (mut s10, _) = reference();
    s10.error("/proc", SysError::Denied);
    assert_eq!(
        by_id(&go(&s10, &o), "ACCT-12").reason_code,
        "proc_unreadable"
    );
}

#[test]
fn acct12_compares_the_real_gid() {
    // Real gid docker (999), outside the agent's groups: a divergence.
    let (mut s, o) = reference();
    s.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        "Uid:\t1001\t1001\t1001\t1001\nGid:\t999\t999\t999\t999\nGroups:\t1001\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n",
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-12"),
        Status::Fail,
        "{}",
        by_id(&r, "ACCT-12").reason
    );
    // A setgid program: the real gid is the agent's, the effective gid is not counted.
    s.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        "Uid:\t1001\t1001\t1001\t1001\nGid:\t1001\t999\t999\t999\nGroups:\t1001\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n",
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-12"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-12").reason
    );
}

#[test]
fn acct12_two_agent_accounts_sharing_a_uid() {
    // agent and agent2 share uid 1001; agent2 has only its own group 1002.
    let (mut s, mut o) = reference();
    let passwd = format!("{PASSWD}agent2:x:1001:1002::/home/agent2:/bin/sh\n");
    let group = format!("{GROUP}agent2:x:1002:\n");
    accounts(&mut s, &passwd, &group);
    o.agent_users.push("agent2".into());
    // The process holds groups of one account but not of the other: which account it runs as
    // cannot be told, so it is not judged either way.
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-12");
    assert_eq!(c.status, Status::NotChecked, "{}", c.reason);
    assert_eq!(c.reason_code, "scan_incomplete");
    // A group neither account has is a divergence whichever account it is.
    s.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        &proc_status(1001, 1001, "1001 999", "0"),
    );
    assert_eq!(st(&go(&s, &o), "ACCT-12"), Status::Fail);
    // Only groups both accounts have: PASS.
    let group = format!(
        "{}agent2:x:1002:\n",
        GROUP.replace("agent:x:1001:", "agent:x:1001:agent2")
    )
    .replace(
        "zenvoy-agents:x:1500:agent",
        "zenvoy-agents:x:1500:agent,agent2",
    );
    accounts(&mut s, &passwd, &group);
    s.file(
        "/proc/4242/status",
        1001,
        1001,
        0o444,
        &proc_status(1001, 1001, "1001 1500", "0"),
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-12"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-12").reason
    );
}

#[test]
fn acct12_a_setuid_program_run_by_the_agent_is_not_another_account() {
    // Real and saved uid are the agent's, effective uid is root: the process is the agent's
    // setuid program, outside what ACCT-12 examines (ADR-0028), not an unknown account.
    let (mut s, o) = reference();
    s.dir("/proc/5100", 0, 0, 0o555).file(
        "/proc/5100/status",
        0,
        0,
        0o444,
        "Uid:\t1001\t0\t0\t0\nGid:\t1001\t1001\t1001\t1001\nGroups:\t1001 1500\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\nCapAmb:\t0000000000000000\n",
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-12"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-12").reason
    );
}

#[test]
fn acct12_with_no_agent_process_says_so() {
    let (mut s, o) = reference();
    s.remove("/proc/4242")
        .remove("/proc/4242/status")
        .remove("/proc/4242/ns/user");
    let r = go(&s, &o);
    let c = by_id(&r, "ACCT-12");
    assert_eq!(c.status, Status::Pass);
    assert!(
        c.reason
            .contains("no process of an agent account was running"),
        "{}",
        c.reason
    );
}

#[test]
fn proc_status_without_a_groups_line_is_not_understood() {
    let no_groups = "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n";
    assert!(parse_proc_status(no_groups).is_none());
    // An empty Groups line is an answer: no supplementary groups.
    assert!(parse_proc_status(&format!("{no_groups}Groups:\t\n")).is_some());
}

#[test]
fn proc_status_needs_all_four_ids_and_three_capability_sets() {
    assert!(parse_proc_status(&proc_status(1, 1, "", "0")).is_some());
    assert!(parse_proc_status(
        "Uid:\t1\t1\t1\nGid:\t1\t1\t1\t1\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n"
    )
    .is_none());
    assert!(
        parse_proc_status("Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nCapPrm:\t0\nCapEff:\t0\n").is_none()
    );
    assert!(parse_proc_status(&proc_status(1, 1, "x", "0")).is_none());
}

// ---- OPER-01 / OPER-02 ----

#[test]
fn oper01_pass_and_not_checked_from_each_source() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(st(&r, "OPER-01"), Status::Pass);
    let mut s2 = reference().0;
    s2.file("/proc/self/loginuid", 0, 0, 0o644, "4294967295");
    let r = go(&s2, &o);
    assert_eq!(by_id(&r, "OPER-01").reason_code, "unknown_operator");
    s2.env.insert("SUDO_UID", "1000".into());
    assert_eq!(st(&go(&s2, &o), "OPER-01"), Status::Pass);
    let mut s3 = reference().0;
    s3.remove("/proc/self/loginuid");
    s3.env.insert("DOAS_USER", "opuser".into());
    assert_eq!(st(&go(&s3, &o), "OPER-01"), Status::Pass);
    let mut o4 = o.clone();
    o4.operator_user = Some("ghost".into());
    assert_eq!(st(&go(&s, &o4), "OPER-01"), Status::NotChecked);
}

#[test]
fn an_operator_variable_naming_root_does_not_identify_the_operator() {
    let (_, o) = reference();
    for (var, value) in [
        ("SUDO_UID", "0"),
        ("PKEXEC_UID", "0"),
        ("DOAS_USER", "root"),
    ] {
        let mut s = reference().0;
        s.remove("/proc/self/loginuid");
        s.env.insert(var, value.into());
        let r = go(&s, &o);
        assert_eq!(
            st(&r, "OPER-01"),
            Status::NotChecked,
            "{var}={value}: {}",
            by_id(&r, "OPER-01").reason
        );
    }
}

#[test]
fn oper02_pass_fail_and_not_checked() {
    let (s, o) = reference();
    assert_eq!(st(&go(&s, &o), "OPER-02"), Status::Pass);
    // the operator in the agents group
    let (mut s2, _) = reference();
    accounts(
        &mut s2,
        PASSWD,
        &GROUP.replace(
            "zenvoy-agents:x:1500:agent",
            "zenvoy-agents:x:1500:agent,opuser",
        ),
    );
    // Membership makes the operator an agent too, so both failures are reported.
    let r = go(&s2, &o);
    assert_eq!(st(&r, "OPER-02"), Status::Fail);
    assert!(by_id(&r, "OPER-02")
        .reason
        .contains("is a member of zenvoy-agents"));
    assert!(by_id(&r, "OPER-02")
        .reason
        .contains("is the operator's account"));
    // the agent is the operator
    let mut o3 = o.clone();
    o3.operator_user = Some("agent".into());
    assert_eq!(
        by_id(&go(&s, &o3), "OPER-02").reason_code,
        "agent_is_operator"
    );
    // operator uid without an account name
    let (mut s4, _) = reference();
    s4.file("/proc/self/loginuid", 0, 0, 0o644, "4242424");
    let r = go(&s4, &o);
    assert_eq!(st(&r, "OPER-02"), Status::NotChecked);
    assert_eq!(by_id(&r, "OPER-02").reason_code, "operator_unnamed");
    // operator unknown
    let (mut s5, _) = reference();
    s5.remove("/proc/self/loginuid");
    assert_eq!(st(&go(&s5, &o), "OPER-02"), Status::NotChecked);
}

/// OPER-02 judges every account of the operator's uid by its own groups, not only the account
/// the lookup by uid answers.
#[test]
fn oper02_judges_every_account_of_the_operators_uid() {
    let passwd = format!("{PASSWD}opuser2:x:1000:1000::/home/opuser:/bin/sh\n");
    // (answer of `id -G` for the second account, exit code, expected result)
    for (gids, exit, want) in [
        ("1000 1500\n", 0, "FAIL:operator_in_agents_group"),
        ("1000\n", 0, "PASS:agent_not_operator"),
        ("", 1, "NC:groups_unknown"),
    ] {
        let (mut s, o) = reference();
        accounts(&mut s, &passwd, GROUP);
        s.run_ok("/usr/bin/id -G -- opuser2", exit, gids);
        let r = go(&s, &o);
        assert_eq!(code_of(&r, "OPER-02"), want, "{gids:?}");
        assert!(
            by_id(&r, "OPER-02").reason.contains("opuser2"),
            "{}",
            by_id(&r, "OPER-02").reason
        );
    }
}

/// A host whose operator account (primary gid `gid`) comes from a source that answers a lookup
/// and does not list it. `extra` is added to what `getent passwd` lists; `id` is the exit code
/// and answer of `id -G` for the operator's account.
fn unlisted_operator(gid: u32, id: (i32, &str), extra: &str) -> (FakeSys, Options) {
    let listed: String = PASSWD
        .lines()
        .filter(|l| !l.starts_with("opuser:"))
        .map(|l| format!("{l}\n"))
        .collect();
    let (mut s, o) = reference();
    accounts(&mut s, &listed, GROUP);
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files ldap\ngroup: files ldap\n",
    );
    s.run_ok("/usr/bin/getent passwd", 0, &format!("{listed}{extra}"));
    let operator = format!("opuser:x:1000:{gid}::/home/opuser:/bin/bash\n");
    s.run_ok("/usr/bin/getent passwd -- 1000", 0, &operator);
    s.run_ok("/usr/bin/id -G -- opuser", id.0, id.1);
    (s, o)
}

const SECOND: &str = "opuser2:x:1000:1000::/home/opuser:/bin/sh\n";

/// The operator's account is not in the list: another account of the uid could be missing too,
/// so OPER-02 does not pass, and still fails when the operator's account is in the group.
#[test]
fn oper02_does_not_pass_when_the_accounts_of_the_operators_uid_are_not_all_known() {
    for (gids, want) in [
        ("1000\n", "NC:lookup_failed"),
        ("1000 1500\n", "FAIL:operator_in_agents_group"),
    ] {
        let (s, o) = unlisted_operator(1000, (0, gids), "");
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-02");
        assert_eq!(code_of(&r, "OPER-02"), want, "{}", c.reason);
        assert!(c.reason.contains("account opuser "), "{}", c.reason);
    }
}

/// The list lacks the operator's own account and carries another one of the uid: that one is
/// judged all the same.
#[test]
fn oper02_judges_a_listed_account_when_the_list_lacks_the_operators_own() {
    for (gids, want) in [
        ("1000 1500\n", "FAIL:operator_in_agents_group"),
        ("1000\n", "NC:lookup_failed"),
    ] {
        let (mut s, o) = unlisted_operator(1000, (0, "1000\n"), SECOND);
        s.run_ok("/usr/bin/id -G -- opuser2", 0, gids);
        let r = go(&s, &o);
        let c = by_id(&r, "OPER-02");
        assert_eq!(code_of(&r, "OPER-02"), want, "{}", c.reason);
        let named = c.reason.contains("account opuser2 is a member");
        assert_eq!(named, c.status == Status::Fail, "{}", c.reason);
    }
}

/// The account entry itself gives the agents group as the primary one: OPER-02 fails also when
/// `id` does not answer.
#[test]
fn oper02_fails_on_the_primary_group_when_id_does_not_answer() {
    let (s, o) = unlisted_operator(1500, (1, ""), "");
    let r = go(&s, &o);
    let c = by_id(&r, "OPER-02");
    assert_eq!(
        code_of(&r, "OPER-02"),
        "FAIL:operator_in_agents_group",
        "{}",
        c.reason
    );
}

/// One account of the operator's uid in the agents group fails OPER-02 also when the groups of
/// another one cannot be read.
#[test]
fn oper02_fails_on_one_account_when_the_groups_of_another_cannot_be_read() {
    let (mut s, o) = reference();
    let passwd = format!(
        "{PASSWD}opuser2:x:1000:1000::/home/opuser:/bin/sh\nopuser3:x:1000:1000::/home/opuser:/bin/sh\n"
    );
    accounts(&mut s, &passwd, GROUP);
    s.run_ok("/usr/bin/id -G -- opuser2", 1, "");
    s.run_ok("/usr/bin/id -G -- opuser3", 0, "1000 1500\n");
    let r = go(&s, &o);
    assert_eq!(code_of(&r, "OPER-02"), "FAIL:operator_in_agents_group");
    assert!(by_id(&r, "OPER-02").reason.contains("opuser3"));
}

// ---- ACCT-05 ----

fn sudo_file(name: &str) -> Vec<u8> {
    if name == "-" {
        return Vec::new();
    }
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/isolation/sudo")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn sudo_out(stdout: &[u8], stderr: &[u8]) -> Output {
    Output {
        code: Some(1),
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
    }
}

#[test]
fn the_shared_sudo_vectors_give_their_verdicts() {
    let manifest = String::from_utf8(sudo_file("manifest.tsv")).unwrap();
    let mut n = 0;
    for line in manifest
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        let got = sudo_verdict(f[1], &sudo_out(&sudo_file(f[2]), &sudo_file(f[3])));
        let kind = match got {
            SudoVerdict::NotAllowed => "pass",
            SudoVerdict::KnownWarning(_) => "known_warning",
            SudoVerdict::RulesListed => "rules_listed",
            SudoVerdict::NotUnderstood(_) => "not_understood",
        };
        assert_eq!(kind, f[4], "case {}", f[0]);
        n += 1;
    }
    assert!(n >= 15, "{n}");
}

#[test]
fn acct05_pass_fail_and_not_checked() {
    let (s, o) = reference();
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-05"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-05").reason
    );
    assert!(s.calls.borrow().iter().any(|c| c == SUDO_AGENT));

    let listing = sudo_file("listing-en.out");
    let (mut s, o) = reference();
    s.run_full(SUDO_AGENT, sudo_out(&listing, b""));
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-05"), Status::Fail);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "rules_listed");

    let (mut s, o) = reference();
    s.run_full(SUDO_AGENT, sudo_out(&sudo_file("listing-pt.out"), b""));
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-05"), Status::Fail);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "answer_not_understood");

    // The not-allowed answer with a known warning: NOT CHECKED, never PASS.
    let (mut s, o) = reference();
    s.run_full(
        SUDO_AGENT,
        sudo_out(
            &sudo_file("not-allowed.out"),
            &sudo_file("warning-resolve.err"),
        ),
    );
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-05"), Status::NotChecked);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "sudo_known_warning");

    // Killed by a signal, timed out, not root.
    let (mut s, o) = reference();
    s.run_full(
        SUDO_AGENT,
        Output {
            code: None,
            ..sudo_out(&sudo_file("not-allowed.out"), b"")
        },
    );
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::NotChecked);
    let (mut s, o) = reference();
    s.run_err(SUDO_AGENT, SysError::Timeout);
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::NotChecked);
    let (mut s, o) = reference();
    s.euid = 1000;
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "needs_root");
    assert!(!s
        .calls
        .borrow()
        .iter()
        .any(|c| c.starts_with("/usr/bin/sudo")));

    // Sudo rules from a source other than files.
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files systemd\ngroup: files systemd\nsudoers: files sss\n",
    );
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "sudoers_source");
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files systemd\ngroup: files systemd\nsudoers: files\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::Pass);
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files systemd\ngroup: files systemd\nsudoers: files\nsudoers: ldap\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::NotChecked);

    // An untrusted sudo is never run.
    let (mut s, o) = reference();
    s.file("/usr/bin/sudo", 1000, 0, 0o4755, "");
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-05"), Status::NotChecked);
    assert!(!s
        .calls
        .borrow()
        .iter()
        .any(|c| c.starts_with("/usr/bin/sudo")));

    // No sudo at the standard paths: PASS only without sudoers files.
    let (mut s, o) = reference();
    s.remove("/usr/bin/sudo");
    let r = go(&s, &o);
    assert_eq!(st(&r, "ACCT-05"), Status::NotChecked);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "sudoers_without_sudo");
    let (mut s, o) = reference();
    s.remove("/usr/bin/sudo")
        .remove("/etc/sudoers")
        .remove("/etc/sudoers.d/README")
        .remove("/etc/sudoers.d");
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-05"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-05").reason
    );
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "sudo_absent");
    let (mut s, o) = reference();
    s.remove("/usr/bin/sudo")
        .remove("/etc/sudoers")
        .remove("/etc/sudoers.d/README")
        .remove("/etc/sudoers.d")
        .dir("/usr/local", 0, 0, 0o755)
        .dir("/usr/local/bin", 0, 0, 0o755)
        .file("/usr/local/bin/sudo", 0, 0, 0o4755, "");
    let r = go(&s, &o);
    assert_eq!(by_id(&r, "ACCT-05").reason_code, "sudo_elsewhere");

    // Two agents, one with rules.
    let (mut s, mut o) = reference();
    o.agent_users = vec!["opuser".into()];
    s.run_full(
        "/usr/bin/sudo -n -l -U opuser",
        sudo_out(&listing.clone(), b""),
    );
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::Fail);

    // No agent.
    let (s, mut o) = reference();
    o.agents_group = None;
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::NotChecked);
}

#[test]
fn acct05_a_second_sudo_implementation_is_not_checked() {
    // A trusted /usr/bin/sudo answers "not allowed", but another sudo binary is installed
    // (sudo-rs next to classic sudo): the doctor asks only /usr/bin/sudo.
    for other in [
        "/usr/bin/sudo-rs",
        "/usr/bin/sudo.ws",
        "/usr/lib/cargo/bin/sudo",
    ] {
        let (mut s, o) = reference();
        s.dir("/usr/lib", 0, 0, 0o755)
            .dir("/usr/lib/cargo", 0, 0, 0o755)
            .dir("/usr/lib/cargo/bin", 0, 0, 0o755)
            .file(other, 0, 0, 0o4755, "");
        let r = go(&s, &o);
        let c = by_id(&r, "ACCT-05");
        assert_eq!(c.status, Status::NotChecked, "{other}: {}", c.reason);
        assert_eq!(c.reason_code, "several_sudo", "{other}");
        assert!(c.reason.contains(other), "{}", c.reason);
    }
    // The same file reached by two names is one implementation.
    let (mut s, o) = reference();
    s.file("/usr/bin/sudo.real", 0, 0, 0o4755, "");
    s.remove("/usr/bin/sudo");
    s.link("/usr/bin/sudo", 0, "/usr/bin/sudo.real").link(
        "/usr/bin/sudo-rs",
        0,
        "/usr/bin/sudo.real",
    );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-05"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-05").reason
    );
    // A second binary that cannot be observed is not checked either.
    let (mut s, o) = reference();
    s.error("/usr/bin/sudo-rs", SysError::Denied);
    assert_eq!(st(&go(&s, &o), "ACCT-05"), Status::NotChecked);
}

#[test]
fn acct05_without_sudo_looks_at_every_rule_file_location() {
    // No sudo binary anywhere and no /etc/sudoers*, but sudo-rs's own rules file or the vendor
    // directory exists: not PASS.
    for path in ["/etc/sudoers-rs", "/usr/etc/sudoers", "/usr/etc/sudoers.d"] {
        let (mut s, o) = reference();
        s.remove("/usr/bin/sudo")
            .remove("/etc/sudoers")
            .remove("/etc/sudoers.d/README")
            .remove("/etc/sudoers.d")
            .dir("/usr/etc", 0, 0, 0o755)
            .file(path, 0, 0, 0o440, "");
        let r = go(&s, &o);
        let c = by_id(&r, "ACCT-05");
        assert_eq!(c.status, Status::NotChecked, "{path}: {}", c.reason);
        assert_eq!(c.reason_code, "sudoers_without_sudo", "{path}");
    }
}

#[test]
fn acct07_covers_sudo_rs_and_vendor_sudoers_locations() {
    // Each new location, loose: FAIL (it was not looked at before).
    for (dir, file) in [
        (None, "/etc/sudoers-rs"),
        (Some("/usr/etc"), "/usr/etc/sudoers"),
        (Some("/usr/etc/sudoers.d"), "/usr/etc/sudoers.d/90-x"),
    ] {
        let (mut s, o) = reference();
        s.dir("/usr/etc", 0, 0, 0o755);
        if let Some(d) = dir {
            s.dir(d, 0, 0, 0o755);
        }
        s.file(file, 0, 0, 0o666, "");
        let r = go(&s, &o);
        assert_eq!(
            st(&r, "ACCT-07"),
            Status::Fail,
            "{file}: {}",
            by_id(&r, "ACCT-07").reason
        );
    }
    // openSUSE's vendor file includes /etc/sudoers.d and its own drop-in directory: PASS.
    let (mut s, o) = reference();
    s.dir("/usr/etc", 0, 0, 0o755)
        .dir("/usr/etc/sudoers.d", 0, 0, 0o750)
        .file(
            "/usr/etc/sudoers",
            0,
            0,
            0o440,
            "root ALL=(ALL) ALL\n@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n",
        )
        .file(
            "/etc/sudoers-rs",
            0,
            0,
            0o440,
            "@includedir /etc/sudoers.d\n",
        );
    let r = go(&s, &o);
    assert_eq!(
        st(&r, "ACCT-07"),
        Status::Pass,
        "{}",
        by_id(&r, "ACCT-07").reason
    );
    // sudo-rs reads rules from a socket named by @socket (sudo-rs sudoers(5)); in any sudoers
    // file it is an include line the doctor does not read.
    for file in ["/etc/sudoers-rs", "/etc/sudoers"] {
        let (mut s, o) = reference();
        s.file(file, 0, 0, 0o440, "@socket /run/rules.sock\n");
        let r = go(&s, &o);
        let c = by_id(&r, "ACCT-07");
        assert_eq!(c.status, Status::NotChecked, "{file}: {}", c.reason);
        assert_eq!(c.reason_code, "include_not_understood", "{file}");
    }
}

#[test]
fn an_account_a_doas_rule_names_not_found_through_a_remote_passwd_source_is_unknown() {
    // passwd has a non-local source: "not found" for the rule's account is not absence.
    let (mut s, o) = reference();
    s.file(
        "/etc/nsswitch.conf",
        0,
        0,
        0o644,
        "passwd: files ldap\ngroup: files systemd\n",
    )
    .file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass ghostuser as root\n",
    );
    let r = go(&s, &o);
    assert_eq!(code_of(&r, "ACCT-06"), "NC:doas_identity_unknown");
    // With local sources only, the same account is absent and the rule names nobody known.
    let (mut s, o) = reference();
    s.file(
        "/etc/doas.conf",
        0,
        0,
        0o400,
        "permit nopass ghostuser as root\n",
    );
    assert_eq!(st(&go(&s, &o), "ACCT-06"), Status::Pass);
}

#[test]
fn acct05_runs_sudo_even_with_a_second_sudo_binary() {
    // A listing is an observed FAIL whatever else is installed.
    let (mut s, o) = reference();
    s.file("/usr/bin/sudo.ws", 0, 0, 0o4755, "");
    s.run_full(SUDO_AGENT, sudo_out(&sudo_file("listing-en.out"), b""));
    let r = go(&s, &o);
    assert_eq!(code_of(&r, "ACCT-05"), "FAIL:rules_listed");
    let (mut s, o) = reference();
    s.file("/usr/bin/sudo.ws", 0, 0, 0o4755, "");
    s.run_full(SUDO_AGENT, sudo_out(&sudo_file("listing-pt.out"), b""));
    assert_eq!(
        code_of(&go(&s, &o), "ACCT-05"),
        "FAIL:answer_not_understood"
    );
    // Only "not allowed" becomes NOT CHECKED.
    let (mut s, o) = reference();
    s.file("/usr/bin/sudo.ws", 0, 0, 0o4755, "");
    assert_eq!(code_of(&go(&s, &o), "ACCT-05"), "NC:several_sudo");
    assert!(s.calls.borrow().iter().any(|c| c == SUDO_AGENT));
}

fn code_of(r: &Report, id: &str) -> String {
    let c = by_id(r, id);
    let tag = match c.status {
        Status::Pass => "PASS",
        Status::Fail => "FAIL",
        Status::NotChecked => "NC",
    };
    format!("{tag}:{}", c.reason_code)
}
