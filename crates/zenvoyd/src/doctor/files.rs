//! The files section's root-side checks (ADR-0028): FILE-01 to FILE-04 and SOCK-01, SOCK-03,
//! SOCK-04. FILE-05 and SOCK-02 are observed as the agent (`as_agent.rs`); FILE-02's probe half
//! is there too.
//!
//! Everything here is `lstat` (links are never followed) plus bounded directory listings. A
//! missing data dir or socket is NOT CHECKED and nothing is created.

use std::path::{Component, Path, PathBuf};

use super::{
    accounts::{Context, Lookup},
    as_agent::Targets,
    combine,
    sys::{Kind, Meta, Sys, SysError},
    trust::{unlock_dir, walk_owned, UnlockDir, Walk},
    unit::UnitView,
    Check, CheckDef, Finding, Options, Status, FILE_01, FILE_03, FILE_04, SOCK_01, SOCK_03,
    SOCK_04,
};

/// Entries FILE-04 visits before it gives up (NOT CHECKED).
const MAX_ENTRIES: usize = 20_000;
/// Directory depth FILE-04 descends before it gives up (NOT CHECKED).
const MAX_DEPTH: usize = 32;
const DIR_MAX: usize = 20_000;
/// Paths named in a FAIL reason before the rest are only counted.
const NAMED: usize = 8;

/// The data dir's files FILE-03 checks: keystore, policy, ledger, the ledger's lock file and the
/// wallet DB. The lock file name follows `zenvoy_guard::ledger` (`<ledger>.lock`).
pub fn data_files() -> Vec<String> {
    let ledger = zenvoy_guard::ledger::LEDGER_FILE;
    let lock = Path::new(ledger)
        .with_extension("lock")
        .display()
        .to_string();
    vec![
        zenvoy_keystore::KEYSTORE_FILE.to_string(),
        zenvoy_guard::policy::POLICY_FILE.to_string(),
        ledger.to_string(),
        lock,
        zenvoy_wallet::WALLET_DB_FILE.to_string(),
    ]
}

/// Data files FILE-03 checks only when they exist: the pending-payment store (ADR-0030), absent
/// before the first run and after `pending discard` or `ledger reset`.
pub fn optional_data_files() -> Vec<String> {
    vec![crate::pending::PENDING_FILE.to_string()]
}

/// What the files section observed.
pub struct FilesObs {
    pub checks: Vec<Check>,
    /// FILE-02's root half.
    pub file02: Vec<Finding>,
    /// FILE-02's probe targets: the directories the walk passed through.
    pub ancestors: Targets,
}

type Why = (&'static str, String);

fn nc(def: &'static CheckDef, why: &Why) -> Check {
    Check::new(def).not_checked(why.0, why.1.clone())
}

fn service_uid(ctx: &Context) -> Result<u32, Why> {
    match &ctx.service {
        None => Err((
            "no_service",
            "service account not identified (pass --service-user or --dir, or check a unit)".into(),
        )),
        Some(s) => match &s.lookup {
            Lookup::Found(p) => Ok(p.uid),
            Lookup::Absent => Err((
                "unknown_service",
                format!("the service account (from {}) does not exist", s.source),
            )),
            Lookup::Unknown(e) => Err(("lookup_failed", e.clone())),
        },
    }
}

fn data_dir(opts: &Options) -> Result<&Path, Why> {
    opts.dir.as_deref().ok_or((
        "no_dir",
        "data dir unknown; pass --dir or check a unit whose ExecStart names it".into(),
    ))
}

fn lstat_present(sys: &dyn Sys, path: &Path, what: &str) -> Result<Meta, Why> {
    match sys.lstat(path) {
        Ok(m) => Ok(m),
        Err(SysError::NotFound) => Err((
            "missing",
            format!(
                "{what} {} does not exist (root lstat); it is not created",
                path.display()
            ),
        )),
        Err(e) => Err((
            "unobservable",
            format!("{}: {}", path.display(), e.describe()),
        )),
    }
}

/// FILE-01: the data dir is a directory, owned by the service account, with no group or other
/// bits.
fn file01(sys: &dyn Sys, opts: &Options, svc: &Result<u32, Why>) -> Check {
    let check = Check::new(&FILE_01);
    let dir = match data_dir(opts) {
        Ok(d) => d,
        Err(w) => return nc(&FILE_01, &w),
    };
    let m = match lstat_present(sys, dir, "data dir") {
        Ok(m) => m,
        Err(w) => return nc(&FILE_01, &w),
    };
    let svc = match svc {
        Ok(u) => *u,
        Err(w) => return nc(&FILE_01, w),
    };
    let d = dir.display();
    match m.kind {
        Kind::Symlink => {
            return check.fail(
                "symlink",
                format!("{d} is a symlink; name the directory itself"),
            )
        }
        Kind::Dir => {}
        _ => return check.fail("not_a_directory", format!("{d} is not a directory")),
    }
    let mut bad = Vec::new();
    if m.uid != svc {
        bad.push(format!(
            "owned by uid {}, not the service account (uid {svc})",
            m.uid
        ));
    }
    if m.mode & 0o077 != 0 {
        bad.push(format!("mode {:04o} has group or other bits", m.mode));
    }
    if bad.is_empty() {
        check.pass(
            "service_owned",
            format!("{d}: a directory owned by uid {svc}, mode {:04o}", m.mode),
        )
    } else {
        check.fail("bad_owner_or_mode", format!("{d}: {}", bad.join("; ")))
    }
}

/// FILE-02 root half: the walk from `/` to the data dir's parent, every step owned by root or
/// the service account with no group or other write.
fn file02_root(sys: &dyn Sys, opts: &Options, svc: &Result<u32, Why>) -> (Vec<Finding>, Targets) {
    let dir = match data_dir(opts) {
        Ok(d) => d,
        Err(w) => return (vec![Finding::not_checked(w.0, w.1.clone())], Err(w)),
    };
    let svc = match svc {
        Ok(u) => *u,
        Err(w) => return (vec![Finding::not_checked(w.0, w.1.clone())], Err(w.clone())),
    };
    if dir
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        let w = (
            "unparseable",
            format!("{} is not a normalized path", dir.display()),
        );
        return (vec![Finding::not_checked(w.0, w.1.clone())], Err(w));
    }
    let Some(parent) = dir.parent() else {
        let w = (
            "no_parent",
            format!("{} has no parent directory", dir.display()),
        );
        return (vec![Finding::not_checked(w.0, w.1.clone())], Err(w));
    };
    let out = walk_owned(sys, parent, &[0, svc]);
    let f = match &out.walk {
        Walk::Trusted => Finding::pass(
            "ancestors_controlled",
            format!(
                "the {} directories from / to {} are owned by root or uid {svc} with no group or other write",
                out.dirs.len(),
                parent.display()
            ),
        ),
        Walk::Untrusted(why) => Finding::fail(
            "ancestor_writable",
            format!("{why}; every ancestor of the data dir must be writable only by root or the service account"),
        ),
        Walk::Missing(why) => Finding::not_checked("missing", why.clone()),
        Walk::NotChecked(why) => Finding::not_checked("walk_incomplete", why.clone()),
    };
    let targets = if out.walk == Walk::Trusted {
        Ok(out.dirs)
    } else {
        Err((
            "walk_incomplete",
            "the ancestors' walk did not complete, so they were not probed".to_string(),
        ))
    };
    (vec![f], targets)
}

/// FILE-03: each data file is a regular file owned by the service account, with no group or
/// other bits and one hard link. The optional ones are checked when they exist.
fn file03(sys: &dyn Sys, opts: &Options, svc: &Result<u32, Why>) -> Check {
    let dir = match data_dir(opts) {
        Ok(d) => d,
        Err(w) => return nc(&FILE_03, &w),
    };
    let svc = match svc {
        Ok(u) => *u,
        Err(w) => return nc(&FILE_03, w),
    };
    let mut findings = Vec::new();
    let mut ok = Vec::new();
    let optional = optional_data_files();
    for name in data_files().into_iter().chain(optional.iter().cloned()) {
        let path = dir.join(&name);
        let p = path.display();
        let m = match lstat_present(sys, &path, "data file") {
            Ok(m) => m,
            Err((code, _)) if code == "missing" && optional.contains(&name) => continue,
            Err((code, why)) => {
                let why = if code == "missing" {
                    format!("{why} (the ledger, its lock and the wallet DB appear at the daemon's first run)")
                } else {
                    why
                };
                findings.push(Finding::not_checked(code, why));
                continue;
            }
        };
        // The rule the policy loader applies too (#202), with hard links reported here only.
        let facts = zenvoy_guard::FileFacts {
            kind: match m.kind {
                Kind::File => zenvoy_guard::FileKind::File,
                Kind::Dir => zenvoy_guard::FileKind::Dir,
                Kind::Symlink => zenvoy_guard::FileKind::Symlink,
                Kind::Socket | Kind::Other => zenvoy_guard::FileKind::Other,
            },
            uid: m.uid,
            mode: m.mode,
            nlink: m.nlink,
        };
        let bad: Vec<String> = zenvoy_guard::data_file_problems(&facts, svc)
            .iter()
            .map(ToString::to_string)
            .collect();
        if bad.is_empty() {
            ok.push(name);
        } else {
            findings.push(Finding::fail(
                "bad_data_file",
                format!("{p}: {}", bad.join("; ")),
            ));
        }
    }
    if !ok.is_empty() {
        findings.push(Finding::pass(
            "data_files_ok",
            format!(
                "{} in {}: regular files owned by uid {svc}, no group or other bits, one hard link each",
                ok.join(", "),
                dir.display()
            ),
        ));
    }
    combine(&FILE_03, &findings, ("not_run", "no file checked"))
}

/// Whether a link at `link` pointing to `target` stays inside `root`, resolved lexically.
fn stays_inside(root: &Path, link: &Path, target: &Path) -> bool {
    let start = if target.is_absolute() {
        PathBuf::from("/")
    } else {
        link.parent()
            .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
    };
    let mut at = start;
    for c in target.components() {
        match c {
            Component::ParentDir => {
                at.pop();
            }
            Component::Normal(n) => at.push(n),
            _ => {}
        }
    }
    at.starts_with(root) && at != root
}

/// FILE-04: every entry under the data dir, without following links.
fn file04(sys: &dyn Sys, opts: &Options, svc: &Result<u32, Why>, agents_gid: Option<u32>) -> Check {
    let check = Check::new(&FILE_04);
    let root = match data_dir(opts) {
        Ok(d) => d.to_path_buf(),
        Err(w) => return nc(&FILE_04, &w),
    };
    let svc = match svc {
        Ok(u) => *u,
        Err(w) => return nc(&FILE_04, w),
    };
    match lstat_present(sys, &root, "data dir") {
        Ok(m) if m.kind == Kind::Dir => {}
        Ok(_) => {
            return check.not_checked(
                "not_a_directory",
                format!(
                    "{} is not a directory (root lstat); see FILE-01",
                    root.display()
                ),
            )
        }
        Err(w) => return nc(&FILE_04, &w),
    }
    let mut stack = vec![(root.clone(), 0usize)];
    let mut bad: Vec<String> = Vec::new();
    let mut open: Vec<String> = Vec::new();
    let (mut seen, mut in_agents_gid, mut vanished) = (0usize, 0usize, 0usize);
    while let Some((dir, depth)) = stack.pop() {
        let names = match sys.read_dir(&dir, DIR_MAX) {
            Ok(n) => n,
            Err(e) => {
                open.push(format!("{}: {}", dir.display(), e.describe()));
                continue;
            }
        };
        let mut names = names;
        names.sort();
        for name in names {
            seen += 1;
            if seen > MAX_ENTRIES {
                return check.not_checked(
                    "bound_exceeded",
                    format!("more than {MAX_ENTRIES} entries under {}", root.display()),
                );
            }
            let path = dir.join(&name);
            let m = match sys.lstat(&path) {
                Ok(m) => m,
                // Listed, then gone (a database's journal file, for example).
                Err(SysError::NotFound) => {
                    vanished += 1;
                    continue;
                }
                Err(e) => {
                    open.push(format!("{}: {}", path.display(), e.describe()));
                    continue;
                }
            };
            if Some(m.gid) == agents_gid {
                in_agents_gid += 1;
            }
            if m.kind == Kind::Symlink {
                match sys.read_link(&path) {
                    Ok(t) if stays_inside(&root, &path, &t) => {}
                    Ok(t) => bad.push(format!(
                        "{} is a symlink pointing out of the data dir (to {})",
                        path.display(),
                        t.display()
                    )),
                    Err(e) => open.push(format!("{}: {}", path.display(), e.describe())),
                }
                continue;
            }
            if m.uid != svc && m.uid != 0 {
                bad.push(format!("{} is owned by uid {}", path.display(), m.uid));
            } else if m.mode & 0o077 != 0 {
                bad.push(format!("{} has mode {:04o}", path.display(), m.mode));
            }
            if m.kind == Kind::Dir {
                if depth + 1 >= MAX_DEPTH {
                    return check.not_checked(
                        "bound_exceeded",
                        format!(
                            "directories deeper than {MAX_DEPTH} levels under {}",
                            root.display()
                        ),
                    );
                }
                stack.push((path, depth + 1));
            }
        }
    }
    let check = check
        .with("entries", seen.to_string())
        // The reference unit's primary group is the agents group, so files the daemon creates
        // carry its gid; without group bits that grants nothing (an ACL entry would show in the
        // group bits as its mask). Counted, not judged.
        .with("in_agents_gid", in_agents_gid.to_string());
    if !bad.is_empty() {
        let more = bad.len().saturating_sub(NAMED);
        let mut why = bad.into_iter().take(NAMED).collect::<Vec<_>>().join("; ");
        if more > 0 {
            why.push_str(&format!("; and {more} more"));
        }
        return check.fail(
            "bad_entry",
            format!("{why} (every entry must be owned by the service account or root, with no group or other bits, and no link may point out)"),
        );
    }
    if !open.is_empty() {
        return check.not_checked("unobservable", open.join("; "));
    }
    let mut why = format!(
        "{seen} entries under {}: owned by uid {svc} or root, no group or other bits, no symlink pointing out",
        root.display()
    );
    if vanished > 0 {
        why.push_str(&format!("; {vanished} listed and gone before lstat"));
    }
    check.pass("tree_closed", why)
}

/// The daemon's primary gid: the unit's `Group=`, else the service account's primary group.
fn daemon_gid(ctx: &Context, view: &UnitView) -> Result<u32, Why> {
    if let Some(g) = view.group() {
        return match ctx.db.service_group(&g) {
            Lookup::Found(gr) => Ok(gr.gid),
            Lookup::Absent => Err(("unknown_group", format!("Group={g} does not exist"))),
            Lookup::Unknown(e) => Err(("lookup_failed", e)),
        };
    }
    ctx.service_pw()
        .map(|p| p.gid)
        .ok_or(("no_service", "service account not identified".into()))
}

fn socket_path(opts: &Options) -> Result<&Path, Why> {
    opts.socket.as_deref().ok_or((
        "no_socket",
        "socket path unknown; pass --socket or check a unit whose ExecStart names it".into(),
    ))
}

fn agents(ctx: &Context) -> Result<u32, Why> {
    match &ctx.agents_group {
        None => Err(("no_agents_group", "no --agents-group given".into())),
        Some((name, Lookup::Absent)) => Err((
            "unknown_group",
            format!("agents group {name} does not exist"),
        )),
        Some((_, Lookup::Unknown(e))) => Err(("lookup_failed", e.clone())),
        Some((_, Lookup::Found(g))) => Ok(g.gid),
    }
}

/// SOCK-01: the socket directory: the service account's, the agents group's, no other bits, no
/// group write, setgid when the daemon's primary gid is not the agents group.
fn sock01(ctx: &Context, opts: &Options, view: &UnitView, svc: &Result<u32, Why>) -> Check {
    let check = Check::new(&SOCK_01);
    let dir = match socket_path(opts) {
        Ok(s) => match s.parent() {
            Some(d) => d,
            None => return check.not_checked("no_socket", "the socket path has no directory"),
        },
        Err(w) => return nc(&SOCK_01, &w),
    };
    let m = match ctx.sys.lstat(dir) {
        Ok(m) => m,
        Err(SysError::NotFound) => {
            return check.not_checked(
                "socket_dir_missing",
                format!("{} does not exist (root lstat); with the systemd unit it exists only while the daemon runs", dir.display()),
            )
        }
        Err(e) => return check.not_checked("unobservable", format!("{}: {}", dir.display(), e.describe())),
    };
    let (svc, agents_gid, daemon) = match (svc.clone(), agents(ctx), daemon_gid(ctx, view)) {
        (Ok(s), Ok(a), Ok(d)) => (s, a, d),
        (Err(w), _, _) | (_, Err(w), _) | (_, _, Err(w)) => return nc(&SOCK_01, &w),
    };
    let d = dir.display();
    match m.kind {
        Kind::Dir => {}
        Kind::Symlink => return check.fail("symlink", format!("{d} is a symlink")),
        _ => return check.fail("not_a_directory", format!("{d} is not a directory")),
    }
    let setgid_needed = daemon != agents_gid;
    let mut bad = Vec::new();
    if m.uid != svc {
        bad.push(format!("owned by uid {}, not uid {svc}", m.uid));
    }
    if m.gid != agents_gid {
        bad.push(format!(
            "group gid {}, not the agents group's gid {agents_gid}",
            m.gid
        ));
    }
    if m.mode & 0o007 != 0 {
        bad.push(format!("mode {:04o} has other bits", m.mode));
    }
    if m.mode & 0o020 != 0 {
        bad.push(format!("mode {:04o} lets the group write", m.mode));
    }
    if setgid_needed && m.mode & 0o2000 == 0 {
        bad.push(format!(
            "not setgid, and the daemon's primary gid {daemon} is not the agents group's, so the socket would not get the agents group"
        ));
    }
    if bad.is_empty() {
        check.pass(
            "socket_dir_ok",
            format!(
                "{d}: owner uid {svc}, group gid {agents_gid}, mode {:04o}{}",
                m.mode,
                if setgid_needed {
                    " (setgid, needed)"
                } else {
                    " (setgid not needed: the daemon's primary group is the agents group)"
                }
            ),
        )
    } else {
        check.fail("bad_socket_dir", format!("{d}: {}", bad.join("; ")))
    }
}

/// SOCK-03: the socket: a socket, mode 0660, the service account's and the agents group's.
fn sock03(ctx: &Context, opts: &Options, svc: &Result<u32, Why>) -> (Check, bool) {
    let check = Check::new(&SOCK_03);
    let sock = match socket_path(opts) {
        Ok(s) => s,
        Err(w) => return (nc(&SOCK_03, &w), false),
    };
    let m = match ctx.sys.lstat(sock) {
        Ok(m) => m,
        Err(SysError::NotFound) => {
            return (
                check.not_checked(
                    "socket_missing",
                    format!(
                        "{} does not exist (root lstat); it exists only while the daemon runs",
                        sock.display()
                    ),
                ),
                false,
            )
        }
        Err(e) => {
            return (
                check.not_checked(
                    "unobservable",
                    format!("{}: {}", sock.display(), e.describe()),
                ),
                false,
            )
        }
    };
    let (svc, agents_gid) = match (svc.clone(), agents(ctx)) {
        (Ok(s), Ok(a)) => (s, a),
        (Err(w), _) | (_, Err(w)) => return (nc(&SOCK_03, &w), false),
    };
    let s = sock.display();
    if m.kind != Kind::Socket {
        return (
            check.fail("not_a_socket", format!("{s} is not a socket")),
            false,
        );
    }
    let mode = m.mode & 0o7777;
    let mut bad = Vec::new();
    let mode_600 = mode == 0o600;
    if mode_600 {
        bad.push("mode 0600: only the service account can connect, so an agent with its own account cannot (reference: 0660)".to_string());
    } else if mode != 0o660 {
        bad.push(format!("mode {mode:04o} (reference: 0660)"));
    }
    if m.uid != svc {
        bad.push(format!("owned by uid {}, not uid {svc}", m.uid));
    }
    if m.gid != agents_gid {
        bad.push(format!(
            "group gid {}, not the agents group's gid {agents_gid}",
            m.gid
        ));
    }
    let c = if bad.is_empty() {
        check.pass(
            "socket_ok",
            format!("{s}: a socket, mode 0660, owner uid {svc}, group gid {agents_gid}"),
        )
    } else {
        check.fail("bad_socket", format!("{s}: {}", bad.join("; ")))
    };
    (c, mode_600)
}

/// SOCK-04: the unlock socket's directory, when present, is root's with no group or other bits,
/// and every directory above it is root-controlled: the rule `unlock-service` applies before it
/// hands the passphrase over ([`unlock_dir`], issue #111).
fn sock04(sys: &dyn Sys, view: &UnitView) -> Check {
    let check = Check::new(&SOCK_04);
    let file = match view.stdin_file() {
        Ok(f) => f,
        Err(w) => return nc(&SOCK_04, &w),
    };
    let Some(dir) = file.parent() else {
        return check.not_checked("no_parent", format!("{} has no directory", file.display()));
    };
    let verdict = unlock_dir(sys, dir);
    let why = verdict.describe(dir);
    match verdict {
        UnlockDir::Absent => check.pass(
            "absent",
            format!("{why}; unlock-service creates it at the first unlock"),
        ),
        UnlockDir::Trusted(_) => check.pass("root_only", why),
        UnlockDir::NotADirectory => check.fail("not_a_directory", why),
        UnlockDir::BadDir { .. } => check.fail("bad_unlock_dir", why),
        UnlockDir::UntrustedAncestor(_) => check.fail("untrusted_ancestor", why),
        UnlockDir::NotChecked(_) => check.not_checked("unobservable", why),
    }
}

/// Applies what is known about the service account itself to a check that compares owners
/// with it. A service account with uid 0, named by `--service-user` or the unit's `User=`, is
/// FAIL in every such check: root owns everything, so the comparison shows nothing, and the
/// daemon would run as root. A service account taken from the data dir's owner makes the owner
/// half of FILE-01, FILE-03, FILE-04, SOCK-01 and SOCK-03 compare with the directory's own
/// owner, so their PASS becomes NOT CHECKED; a FAIL (a mode, a type, an owner that differs from
/// the directory's) stays. FILE-02's root half follows the same rule in `observe`.
fn judge_service(c: Check, ctx: &Context, svc: &Result<u32, Why>) -> Check {
    let Some(service) = &ctx.service else {
        return c;
    };
    let owner_checks = [FILE_01.id, FILE_03.id, FILE_04.id];
    if !owner_checks.contains(&c.def.id) && ![SOCK_01.id, SOCK_03.id].contains(&c.def.id) {
        return c;
    }
    if service.from_dir_owner {
        if c.status == Status::Pass {
            return c.not_checked(
                "service_from_dir_owner",
                format!(
                    "the service account was taken from the {}, so comparing owners with it compares with the directory's own owner; pass --service-user (or check the unit)",
                    service.source
                ),
            );
        }
        return c;
    }
    if svc == &Ok(0) {
        return Check::new(c.def).fail(
            "service_uid_0",
            format!(
                "the service account (from {}) is uid 0: the daemon must run under its own account, not root",
                service.source
            ),
        );
    }
    c
}

/// Every root-side files check, plus whether the socket is mode 0600.
pub fn observe(ctx: &Context, opts: &Options, view: &UnitView) -> (FilesObs, bool) {
    let sys = ctx.sys;
    let svc = service_uid(ctx);
    let agents_gid = ctx.agents_gid();
    let (mut file02, ancestors) = file02_root(sys, opts, &svc);
    // FILE-02 accepts ancestors owned by the service account: taken from the data dir's owner,
    // that half compares with the directory's own owner, so its PASS is NOT CHECKED.
    if let Some(service) = ctx.service.as_ref().filter(|s| s.from_dir_owner) {
        for f in file02.iter_mut().filter(|f| f.status == Status::Pass) {
            *f = Finding::not_checked(
                "service_from_dir_owner",
                format!(
                    "the service account was taken from the {}, so ancestors owned by it are accepted on the directory's own word; pass --service-user (or check the unit)",
                    service.source
                ),
            );
        }
    }
    let (s03, mode_600) = sock03(ctx, opts, &svc);
    let checks = vec![
        file01(sys, opts, &svc),
        file03(sys, opts, &svc),
        file04(sys, opts, &svc, agents_gid),
        sock01(ctx, opts, view, &svc),
        s03,
        sock04(sys, view),
    ]
    .into_iter()
    .map(|c| judge_service(c, ctx, &svc))
    .collect();
    (
        FilesObs {
            checks,
            file02,
            ancestors,
        },
        mode_600,
    )
}

// The doctor describes a Linux deployment; its fixtures use Unix paths and owners.
#[cfg(test)]
#[cfg(unix)]
mod tests;
