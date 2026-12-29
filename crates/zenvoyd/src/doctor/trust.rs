//! The consumed-path trust walk (ADR-0028).
//!
//! The doctor walks a path the way the kernel consumes it, one component at a time, without
//! resolving it first. Every directory it passes through, and so the directory holding each
//! symlink, must be root-owned with no group or other write bit, and each symlink target is
//! walked by the same rule. The final object must be root-owned with no group or other write.
//!
//! This differs on purpose from the shell bootstrap rule in `demo/lib-isolation-checks.sh`
//! (`check_trusted_path`), which checks the resolved path and its ancestors. The doctor runs a
//! tool by its path after the check, so it also requires the directory holding each link to be
//! root-controlled. `tests/fixtures/isolation/paths.tsv` holds one expected column per rule and
//! both implementations are tested against it.

use std::{
    collections::VecDeque,
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use super::sys::{Kind, Meta, Sys, SysError};

/// Symlinks followed before the walk gives up (the kernel's own limit is 40).
const MAX_LINKS: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Walk {
    /// Every step is root-controlled.
    Trusted,
    /// A step is not root-controlled; the string names the path and what is wrong.
    Untrusted(String),
    /// A component does not exist (seen by `lstat`).
    Missing(String),
    /// The walk could not be completed (unreadable step, loop, bound).
    NotChecked(String),
}

impl Walk {
    /// The value used in `paths.tsv`'s doctor column.
    #[cfg(test)]
    pub fn vector_name(&self) -> &'static str {
        match self {
            Walk::Trusted => "trusted",
            Walk::Untrusted(_) => "untrusted",
            Walk::Missing(_) => "missing",
            Walk::NotChecked(_) => "not_checked",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Walk::Trusted => "root-controlled at every step".into(),
            Walk::Untrusted(s) | Walk::Missing(s) | Walk::NotChecked(s) => s.clone(),
        }
    }
}

fn owner_text(owners: &[u32]) -> String {
    match owners {
        [0] => "root".into(),
        _ => owners
            .iter()
            .map(|u| {
                if *u == 0 {
                    "root".to_string()
                } else {
                    format!("uid {u}")
                }
            })
            .collect::<Vec<_>>()
            .join(" or "),
    }
}

/// Who may own a step of a walk.
#[derive(Clone, Copy)]
enum Owners<'a> {
    Listed(&'a [u32]),
    /// Any owner; only the group and other write bits are judged. Used to find where a path
    /// leads before its owner is known, never as a verdict on its own.
    Any,
}

fn controlled(sys: &dyn Sys, path: &Path, owners: Owners) -> Result<Kind, Walk> {
    let meta = match sys.lstat(path) {
        Ok(m) => m,
        Err(SysError::NotFound) => {
            return Err(Walk::Missing(format!("{} does not exist", path.display())))
        }
        Err(e) => {
            return Err(Walk::NotChecked(format!(
                "{}: {}",
                path.display(),
                e.describe()
            )))
        }
    };
    if meta.kind == Kind::Symlink {
        return Ok(Kind::Symlink);
    }
    if let Owners::Listed(owners) = owners {
        if !owners.contains(&meta.uid) {
            return Err(Walk::Untrusted(format!(
                "{} is owned by uid {}, not {}",
                path.display(),
                meta.uid,
                owner_text(owners)
            )));
        }
    }
    if meta.mode & 0o022 != 0 {
        return Err(Walk::Untrusted(format!(
            "{} is writable by group or other (mode {:04o})",
            path.display(),
            meta.mode
        )));
    }
    Ok(meta.kind)
}

/// Walks `path` as consumed, every step owned by root. `path` must be absolute.
pub fn walk_consumed(sys: &dyn Sys, path: &Path) -> Walk {
    walk_owned(sys, path, &[0]).walk
}

/// The result of [`walk_owned`].
pub struct WalkOut {
    pub walk: Walk,
    /// Every directory the walk passed through, in order (the root directory first; the final
    /// object only when it is a directory).
    pub dirs: Vec<PathBuf>,
    /// Where the walk ended, with links followed as the kernel would (meaningful only when
    /// `walk` is `Trusted`).
    pub end: PathBuf,
    /// Every symlink the walk followed, with the target it read, in order.
    pub links: Vec<(PathBuf, PathBuf)>,
}

/// The same walk with a set of allowed owners.
pub fn walk_owned(sys: &dyn Sys, path: &Path, owners: &[u32]) -> WalkOut {
    walk_by(sys, path, Owners::Listed(owners))
}

fn walk_by(sys: &dyn Sys, path: &Path, owners: Owners) -> WalkOut {
    let mut out = WalkOut {
        walk: Walk::Trusted,
        dirs: Vec::new(),
        end: PathBuf::from("/"),
        links: Vec::new(),
    };
    let stop = |mut out: WalkOut, w: Walk| {
        out.walk = w;
        out
    };
    if !path.is_absolute() {
        let w = Walk::NotChecked(format!("{} is not an absolute path", path.display()));
        return stop(out, w);
    }
    if let Err(w) = controlled(sys, &out.end, owners) {
        return stop(out, w);
    }
    out.dirs.push(out.end.clone());
    let mut pending: VecDeque<OsString> = components(path);
    let mut links = 0usize;
    while let Some(name) = pending.pop_front() {
        if name == ".." {
            out.end.pop();
            continue;
        }
        let candidate = out.end.join(&name);
        let kind = match controlled(sys, &candidate, owners) {
            Ok(k) => k,
            Err(w) => return stop(out, w),
        };
        match kind {
            Kind::Symlink => {
                // The directory holding the link (`out.end`) was already checked.
                links += 1;
                if links > MAX_LINKS {
                    let w = Walk::NotChecked(format!(
                        "more than {MAX_LINKS} symlinks while walking {}",
                        path.display()
                    ));
                    return stop(out, w);
                }
                let target = match sys.read_link(&candidate) {
                    Ok(t) => t,
                    Err(e) => {
                        let w =
                            Walk::NotChecked(format!("{}: {}", candidate.display(), e.describe()));
                        return stop(out, w);
                    }
                };
                out.links.push((candidate, target.clone()));
                if target.is_absolute() {
                    out.end = PathBuf::from("/");
                }
                for c in components(&target).into_iter().rev() {
                    pending.push_front(c);
                }
            }
            Kind::Dir => {
                out.end = candidate;
                if !out.dirs.contains(&out.end) {
                    out.dirs.push(out.end.clone());
                }
            }
            Kind::File | Kind::Socket | Kind::Other => {
                if !pending.is_empty() {
                    let w = Walk::NotChecked(format!("{} is not a directory", candidate.display()));
                    return stop(out, w);
                }
                out.end = candidate;
            }
        }
    }
    out
}

/// The unlock socket directory as judged by the one rule `unlock-service` and the doctor's
/// SOCK-04 share (ADR-0014, issue #111).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockDir {
    /// A directory (not a link) owned by root with no group or other bits, and every directory
    /// above it, walked as consumed, root-controlled. `meta` is the directory's `lstat`.
    Trusted(Meta),
    /// The directory does not exist (root's `lstat`) and every directory above it is
    /// root-controlled.
    Absent,
    /// The path's last component is not a directory (a link to one included).
    NotADirectory,
    /// The directory is not root's or has group or other bits.
    BadDir { uid: u32, mode: u32 },
    /// A directory above it is not root-controlled; the string says which and why.
    UntrustedAncestor(String),
    /// The rule could not be applied (not absolute, unreadable step, missing ancestor).
    NotChecked(String),
}

impl UnlockDir {
    pub fn describe(&self, dir: &Path) -> String {
        let d = dir.display();
        match self {
            UnlockDir::Trusted(m) => format!("{d}: owned by root, mode {:04o}", m.mode),
            UnlockDir::Absent => format!("{d} does not exist (root lstat)"),
            UnlockDir::NotADirectory => format!("{d} is not a directory"),
            UnlockDir::BadDir { uid, mode } => format!(
                "{d}: owner uid {uid}, mode {mode:04o} (expected root, no group or other bits)"
            ),
            UnlockDir::UntrustedAncestor(s) => format!("above {d}: {s}"),
            UnlockDir::NotChecked(s) => s.clone(),
        }
    }
}

/// Judges the unlock socket directory `dir`: every directory above it walked as consumed
/// (root-owned, no group or other write, links followed by the same rule), then `dir` itself by
/// `lstat`, never through a link: a root-owned directory with no group or other bits.
pub fn unlock_dir(sys: &dyn Sys, dir: &Path) -> UnlockDir {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return UnlockDir::NotChecked(format!("{} has no parent directory", dir.display()));
    };
    let above = walk_owned(sys, parent, &[0]);
    match above.walk {
        Walk::Trusted => {}
        Walk::Untrusted(s) => return UnlockDir::UntrustedAncestor(s),
        Walk::Missing(s) | Walk::NotChecked(s) => return UnlockDir::NotChecked(s),
    }
    // Where the kernel resolves the parent to; the last component is never followed.
    match sys.lstat(&above.end.join(name)) {
        Err(SysError::NotFound) => UnlockDir::Absent,
        Err(e) => UnlockDir::NotChecked(format!("{}: {}", dir.display(), e.describe())),
        Ok(m) if m.kind != Kind::Dir => UnlockDir::NotADirectory,
        Ok(m) if m.uid != 0 || m.mode & 0o077 != 0 => UnlockDir::BadDir {
            uid: m.uid,
            mode: m.mode,
        },
        Ok(m) => UnlockDir::Trusted(m),
    }
}

/// Judges the unlock socket `unlock-service` bound, by `lstat`: a socket owned by root (systemd,
/// as root, is the only peer the unit expects) with no group or other bits. `Err` says why not.
pub fn unlock_socket(sys: &dyn Sys, socket: &Path) -> Result<(), String> {
    let s = socket.display();
    match sys.lstat(socket) {
        Err(e) => Err(format!("{s}: {}", e.describe())),
        Ok(m) if m.kind != Kind::Socket => Err(format!("{s} is not a socket")),
        Ok(m) if m.uid != 0 || m.mode & 0o077 != 0 => Err(format!(
            "{s}: owner uid {}, mode {:04o} (expected root, no group or other bits)",
            m.uid, m.mode
        )),
        Ok(_) => Ok(()),
    }
}

/// The data directory as `unlock-service` judges it before it opens anything in it (#127).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataDir {
    /// A directory (not a link) with no group or other bits, and every directory above it,
    /// walked as consumed, owned by root or by the directory's owner with no group or other
    /// write. `meta` is the directory's `lstat`.
    Trusted(Meta),
    /// The directory does not exist (`lstat`).
    Missing,
    /// The path's last component is a symlink.
    Symlink,
    /// The path's last component is not a directory.
    NotADirectory,
    /// The directory has group or other bits.
    BadMode { uid: u32, mode: u32 },
    /// A directory above it is not root's or the directory owner's, or is writable by group
    /// or other; the string says which and why.
    UntrustedAncestor(String),
    /// The rule could not be applied (not absolute, unreadable step, missing ancestor, a step
    /// that changed while it was judged).
    NotChecked(String),
}

impl DataDir {
    pub fn describe(&self, dir: &Path) -> String {
        let d = dir.display();
        match self {
            DataDir::Trusted(m) => {
                format!(
                    "{d}: a directory owned by uid {}, mode {:04o}",
                    m.uid, m.mode
                )
            }
            DataDir::Missing => format!("{d} does not exist"),
            DataDir::Symlink => format!("{d} is a symlink; name the directory itself"),
            DataDir::NotADirectory => format!("{d} is not a directory"),
            DataDir::BadMode { uid, mode } => {
                format!("{d}: owner uid {uid}, mode {mode:04o} has group or other bits")
            }
            DataDir::UntrustedAncestor(s) => format!("above {d}: {s}"),
            DataDir::NotChecked(s) => s.clone(),
        }
    }
}

/// Judges the data directory `dir` without creating, opening or changing anything: `dir`
/// itself by `lstat`, never through a link, must be a directory with no group or other bits,
/// and every directory above it, walked as consumed, must be owned by root or by `dir`'s owner
/// with no group or other write (the doctor's FILE-01 and FILE-02, with the directory's owner
/// as the service account).
pub fn unlock_data_dir(sys: &dyn Sys, dir: &Path) -> DataDir {
    if !dir.is_absolute() {
        return DataDir::NotChecked(format!(
            "{} is not an absolute path; pass --dir with the data directory's absolute path",
            dir.display()
        ));
    }
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return DataDir::NotChecked(format!("{} has no parent directory", dir.display()));
    };
    let ancestors = |w: Walk| match w {
        Walk::Trusted => None,
        Walk::Untrusted(s) => Some(DataDir::UntrustedAncestor(s)),
        Walk::Missing(s) | Walk::NotChecked(s) => Some(DataDir::NotChecked(s)),
    };
    // Where the parent leads (group and other write judged), before the owner is known.
    let lead = walk_by(sys, parent, Owners::Any);
    if let Some(v) = ancestors(lead.walk) {
        return v;
    }
    let first = match sys.lstat(&lead.end.join(name)) {
        Ok(m) => m,
        Err(SysError::NotFound) => return DataDir::Missing,
        Err(e) => return DataDir::NotChecked(format!("{}: {}", dir.display(), e.describe())),
    };
    match first.kind {
        Kind::Dir => {}
        Kind::Symlink => return DataDir::Symlink,
        _ => return DataDir::NotADirectory,
    }
    // The same walk again, every step owned by root or by the directory's owner.
    let above = walk_owned(sys, parent, &[0, first.uid]);
    if let Some(v) = ancestors(above.walk) {
        return v;
    }
    match sys.lstat(&above.end.join(name)) {
        Ok(m)
            if m.kind == Kind::Dir
                && m.dev == first.dev
                && m.ino == first.ino
                && m.uid == first.uid =>
        {
            if m.mode & 0o077 != 0 {
                DataDir::BadMode {
                    uid: m.uid,
                    mode: m.mode,
                }
            } else {
                DataDir::Trusted(m)
            }
        }
        Ok(_) | Err(SysError::NotFound) => {
            DataDir::NotChecked(format!("{} changed while it was judged", dir.display()))
        }
        Err(e) => DataDir::NotChecked(format!("{}: {}", dir.display(), e.describe())),
    }
}

/// Normal components and `..`; `.` and the root are dropped.
fn components(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

// The doctor describes a Linux deployment; its fixtures use Unix paths and owners.
#[cfg(test)]
#[cfg(unix)]
pub(crate) mod tests {
    use super::*;
    use crate::doctor::sys::FakeSys;

    /// One row of `paths.tsv`.
    pub struct PathCase {
        pub name: String,
        pub entries: String,
        pub path: String,
        pub shell: String,
        pub doctor: String,
    }

    pub fn path_cases() -> Vec<PathCase> {
        include_str!("../../tests/fixtures/isolation/paths.tsv")
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                assert_eq!(f.len(), 5, "bad paths.tsv row: {l}");
                PathCase {
                    name: f[0].into(),
                    entries: f[1].into(),
                    path: f[2].into(),
                    shell: f[3].into(),
                    doctor: f[4].into(),
                }
            })
            .collect()
    }

    /// Builds the tree of a `paths.tsv` row: `rel:type:uid:mode[:target]`, `;`-separated;
    /// a target starting with `@` is absolute inside the tree.
    pub fn fake_tree(entries: &str) -> FakeSys {
        let mut sys = FakeSys::default();
        sys.dir("/", 0, 0, 0o755);
        for e in entries.split(';').filter(|e| !e.is_empty()) {
            let f: Vec<&str> = e.split(':').collect();
            let path = format!("/{}", f[0]);
            let uid: u32 = f[2].parse().unwrap();
            let mode = u32::from_str_radix(f[3], 8).unwrap();
            match f[1] {
                "d" => sys.dir(&path, uid, uid, mode),
                "f" => sys.file(&path, uid, uid, mode, ""),
                "l" => {
                    let target = f[4]
                        .strip_prefix('@')
                        .map_or_else(|| f[4].to_string(), |abs| format!("/{abs}"));
                    sys.link(&path, uid, &target)
                }
                other => panic!("bad entry type {other}"),
            };
        }
        sys
    }

    #[test]
    fn the_shared_path_vectors_give_the_doctor_column() {
        let cases = path_cases();
        assert!(cases.len() >= 8, "paths.tsv lost rows");
        for c in cases {
            let sys = fake_tree(&c.entries);
            let got = walk_consumed(&sys, Path::new(&format!("/{}", c.path)));
            assert_eq!(got.vector_name(), c.doctor, "{}: {got:?}", c.name);
        }
    }

    #[test]
    fn the_vectors_contain_a_case_where_the_two_rules_differ() {
        assert!(path_cases()
            .iter()
            .any(|c| c.shell == "ok" && c.doctor == "untrusted"));
    }

    #[test]
    fn an_unreadable_step_is_not_checked_never_trusted() {
        let mut sys = fake_tree("usr:d:0:755;usr/bin:d:0:755;usr/bin/id:f:0:755");
        sys.error("/usr/bin", SysError::Denied);
        assert!(matches!(
            walk_consumed(&sys, Path::new("/usr/bin/id")),
            Walk::NotChecked(_)
        ));
        let sys = FakeSys {
            fail_everything: true,
            ..FakeSys::default()
        };
        assert!(matches!(
            walk_consumed(&sys, Path::new("/usr/bin/id")),
            Walk::NotChecked(_)
        ));
    }

    #[test]
    fn a_relative_path_is_not_checked() {
        let sys = fake_tree("");
        assert!(matches!(
            walk_consumed(&sys, Path::new("usr/bin/id")),
            Walk::NotChecked(_)
        ));
    }

    /// The unlock socket rule shared by SOCK-04 and `unlock-service` (#111).
    #[test]
    fn the_unlock_dir_rule_judges_the_directory_and_every_step_above_it() {
        let base = "run:d:0:755;var:d:0:755";
        let cases: &[(&str, &str)] = &[
            ("run/u:d:0:700", "trusted"),
            ("", "absent"),
            ("run/u:d:0:750", "bad"),
            ("run/u:d:0:701", "bad"),
            ("run/u:d:1000:700", "bad"),
            ("run/u:f:0:600", "not_dir"),
            ("var/u:d:0:700;run/u:l:0:777:@var/u", "not_dir"),
            // A root-owned link above, into a root-controlled directory, is walked through.
            (
                "var/r:d:0:755;var/r/u:d:0:700;lnk:l:0:777:@var/r",
                "trusted",
            ),
            (
                "home:d:0:755;home/me:d:1000:755;home/me/u:d:0:700;lnk:l:0:777:@home/me",
                "ancestor",
            ),
        ];
        for (extra, want) in cases {
            let sys = fake_tree(&format!("{base};{extra}"));
            let dir = if extra.contains("lnk") {
                "/lnk/u"
            } else {
                "/run/u"
            };
            let got = unlock_dir(&sys, Path::new(dir));
            let name = match &got {
                UnlockDir::Trusted(_) => "trusted",
                UnlockDir::Absent => "absent",
                UnlockDir::NotADirectory => "not_dir",
                UnlockDir::BadDir { .. } => "bad",
                UnlockDir::UntrustedAncestor(_) => "ancestor",
                UnlockDir::NotChecked(_) => "not_checked",
            };
            assert_eq!(name, *want, "{extra}: {got:?}");
        }
        for run in ["run:d:0:777", "run:d:0:775", "run:d:1000:755"] {
            let sys = fake_tree(&format!("{run};run/u:d:0:700"));
            assert!(matches!(
                unlock_dir(&sys, Path::new("/run/u")),
                UnlockDir::UntrustedAncestor(_)
            ));
            // An absent directory under an untrusted chain is not "absent".
            let sys = fake_tree(run);
            assert!(matches!(
                unlock_dir(&sys, Path::new("/run/u")),
                UnlockDir::UntrustedAncestor(_)
            ));
        }
        // Missing ancestor, unreadable step, relative path, no parent: never trusted or absent.
        let sys = fake_tree("");
        assert!(matches!(
            unlock_dir(&sys, Path::new("/run/u")),
            UnlockDir::NotChecked(_)
        ));
        let mut sys = fake_tree("run:d:0:755");
        sys.error("/run/u", SysError::Denied);
        assert!(matches!(
            unlock_dir(&sys, Path::new("/run/u")),
            UnlockDir::NotChecked(_)
        ));
        for p in ["run/u", "/"] {
            assert!(matches!(
                unlock_dir(&sys, Path::new(p)),
                UnlockDir::NotChecked(_)
            ));
        }
        let sys = FakeSys {
            fail_everything: true,
            ..FakeSys::default()
        };
        assert!(matches!(
            unlock_dir(&sys, Path::new("/run/u")),
            UnlockDir::NotChecked(_)
        ));
    }

    /// The data directory rule of `unlock-service` (#127).
    #[test]
    fn the_unlock_data_dir_rule_judges_the_directory_and_every_step_above_it() {
        let base = "var:d:0:755;var/lib:d:0:755";
        let name = |v: &DataDir| match v {
            DataDir::Trusted(_) => "trusted",
            DataDir::Missing => "missing",
            DataDir::Symlink => "symlink",
            DataDir::NotADirectory => "not_dir",
            DataDir::BadMode { .. } => "bad_mode",
            DataDir::UntrustedAncestor(_) => "ancestor",
            DataDir::NotChecked(_) => "not_checked",
        };
        let cases: &[(&str, &str, &str)] = &[
            // The reference deployment: the service account owns the parent and the directory.
            ("var/lib/z:d:998:700;var/lib/z/t:d:998:700", "/var/lib/z/t", "trusted"),
            ("var/lib/z:d:0:755;var/lib/z/t:d:0:700", "/var/lib/z/t", "trusted"),
            ("var/lib/z:d:998:700;var/lib/z/t:l:998:777:@srv/other;srv:d:0:755;srv/other:d:0:755", "/var/lib/z/t", "symlink"),
            ("var/lib/z:d:998:700", "/var/lib/z/t", "missing"),
            ("var/lib/z:d:998:700;var/lib/z/t:f:998:600", "/var/lib/z/t", "not_dir"),
            ("var/lib/z:d:998:700;var/lib/z/t:d:998:750", "/var/lib/z/t", "bad_mode"),
            ("var/lib/z:d:998:700;var/lib/z/t:d:998:701", "/var/lib/z/t", "bad_mode"),
            // A step owned by a third account, or writable by group or other.
            ("var/lib/z:d:1000:700;var/lib/z/t:d:998:700", "/var/lib/z/t", "ancestor"),
            ("var/lib/z:d:998:770;var/lib/z/t:d:998:700", "/var/lib/z/t", "ancestor"),
            ("var/lib/z:d:0:1777;var/lib/z/t:d:998:700", "/var/lib/z/t", "ancestor"),
            // A missing ancestor is never "missing": nothing above may be created either.
            ("", "/var/lib/z/t", "not_checked"),
            // A root-owned link above, into a trusted chain, is walked through.
            (
                "var/lib/z:d:998:700;var/lib/z/t:d:998:700;lnk:l:0:777:@var/lib/z",
                "/lnk/t",
                "trusted",
            ),
            // A link above, owned by the directory's owner, into a directory it does not own.
            (
                "home:d:0:755;home/me:d:1000:755;home/me/t:d:998:700;var/lib/z:d:998:700;var/lib/z/l:l:998:777:@home/me",
                "/var/lib/z/l/t",
                "ancestor",
            ),
        ];
        for (extra, dir, want) in cases {
            let sys = fake_tree(&format!("{base};{extra}"));
            let got = unlock_data_dir(&sys, Path::new(dir));
            assert_eq!(name(&got), *want, "{extra} {dir}: {got:?}");
        }
        let sys = fake_tree(base);
        for p in ["var/lib/z/t", "/", "z"] {
            assert_eq!(
                name(&unlock_data_dir(&sys, Path::new(p))),
                "not_checked",
                "{p}"
            );
        }
        let mut sys = fake_tree(&format!("{base};var/lib/z:d:998:700;var/lib/z/t:d:998:700"));
        sys.error("/var/lib/z/t", SysError::Denied);
        assert_eq!(
            name(&unlock_data_dir(&sys, Path::new("/var/lib/z/t"))),
            "not_checked"
        );
        let sys = FakeSys {
            fail_everything: true,
            ..FakeSys::default()
        };
        assert_eq!(
            name(&unlock_data_dir(&sys, Path::new("/var/lib/z/t"))),
            "not_checked"
        );
    }

    /// A view whose `lstat` of `path` answers from `first` on the first call and from
    /// `second` afterwards; every other observation comes from `first`.
    struct Changes {
        first: FakeSys,
        second: FakeSys,
        path: PathBuf,
        calls: std::cell::Cell<usize>,
    }

    impl Sys for Changes {
        fn euid(&self) -> u32 {
            self.first.euid()
        }
        fn lstat(&self, path: &Path) -> Result<Meta, SysError> {
            if path != self.path {
                return self.first.lstat(path);
            }
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() == 1 {
                self.first.lstat(path)
            } else {
                self.second.lstat(path)
            }
        }
        fn stat(&self, path: &Path) -> Result<Meta, SysError> {
            self.first.stat(path)
        }
        fn read_link(&self, path: &Path) -> Result<PathBuf, SysError> {
            self.first.read_link(path)
        }
        fn read_file(&self, path: &Path, max: usize) -> Result<Vec<u8>, SysError> {
            self.first.read_file(path, max)
        }
        fn read_dir(&self, path: &Path, max: usize) -> Result<Vec<OsString>, SysError> {
            self.first.read_dir(path, max)
        }
        fn run(
            &self,
            program: &Path,
            args: &[&str],
            max: usize,
            timeout: std::time::Duration,
        ) -> Result<crate::doctor::sys::Output, SysError> {
            self.first.run(program, args, max, timeout)
        }
        fn operator_env(&self, var: crate::doctor::sys::OperatorVar) -> Option<String> {
            self.first.operator_env(var)
        }
        fn probe_as(
            &self,
            target: &crate::doctor::probe::Target,
            probes: &[crate::doctor::probe::Probe],
        ) -> Result<Vec<crate::doctor::probe::Answer>, String> {
            self.first.probe_as(target, probes)
        }
    }

    /// The directory the second pass sees must be the one the first pass judged (#127).
    #[test]
    fn the_unlock_data_dir_rule_refuses_a_directory_that_changed_between_its_passes() {
        let base = "var:d:0:755;var/lib:d:0:755;var/lib/z:d:998:700";
        let tree = || fake_tree(&format!("{base};var/lib/z/t:d:998:700"));
        let t = PathBuf::from("/var/lib/z/t");
        let view = |second| Changes {
            first: tree(),
            second,
            path: t.clone(),
            calls: Default::default(),
        };
        assert!(matches!(
            unlock_data_dir(&view(tree()), &t),
            DataDir::Trusted(_)
        ));
        let m = tree().lstat(&t).unwrap();
        let mut other_inode = tree();
        other_inode.identity("/var/lib/z/t", m.dev, m.ino + 1_000);
        let mut other_dev = tree();
        other_dev.identity("/var/lib/z/t", m.dev + 1, m.ino);
        let mut other_owner = tree();
        other_owner.dir("/var/lib/z/t", 0, 0, 0o700);
        other_owner.identity("/var/lib/z/t", m.dev, m.ino);
        let mut a_link = tree();
        a_link.link("/var/lib/z/t", 998, "/srv/other");
        a_link.identity("/var/lib/z/t", m.dev, m.ino);
        for (what, second) in [
            ("another inode", other_inode),
            ("another device", other_dev),
            ("another owner", other_owner),
            ("a link", a_link),
        ] {
            let view = view(second);
            let got = unlock_data_dir(&view, &t);
            assert!(
                matches!(&got, DataDir::NotChecked(s) if s.contains("changed while it was judged")),
                "{what}: {got:?}"
            );
            assert_eq!(view.calls.get(), 2, "{what}: both passes looked");
        }
    }

    #[test]
    fn the_unlock_socket_must_be_a_root_socket_with_no_group_or_other_bits() {
        let mut sys = fake_tree("run:d:0:755;run/u:d:0:700");
        sys.socket("/run/u/s", 0, 0, 0o600);
        assert_eq!(unlock_socket(&sys, Path::new("/run/u/s")), Ok(()));
        for (uid, mode) in [(1000, 0o600), (0, 0o660), (0, 0o604)] {
            sys.socket("/run/u/s", uid, 0, mode);
            assert!(unlock_socket(&sys, Path::new("/run/u/s")).is_err());
        }
        sys.file("/run/u/s", 0, 0, 0o600, "");
        assert!(unlock_socket(&sys, Path::new("/run/u/s")).is_err());
        sys.link("/run/u/s", 0, "/run/u/t");
        assert!(unlock_socket(&sys, Path::new("/run/u/s")).is_err());
        sys.remove("/run/u/s");
        assert!(unlock_socket(&sys, Path::new("/run/u/s")).is_err());
    }

    #[test]
    fn an_untrusted_root_directory_is_untrusted() {
        let mut sys = fake_tree("x:f:0:755");
        sys.dir("/", 0, 0, 0o777);
        assert!(matches!(
            walk_consumed(&sys, Path::new("/x")),
            Walk::Untrusted(_)
        ));
    }
}
