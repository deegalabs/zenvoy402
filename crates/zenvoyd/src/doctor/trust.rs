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

use super::sys::{Kind, Sys, SysError};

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

fn controlled(sys: &dyn Sys, path: &Path, owners: &[u32]) -> Result<Kind, Walk> {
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
    if !owners.contains(&meta.uid) {
        return Err(Walk::Untrusted(format!(
            "{} is owned by uid {}, not {}",
            path.display(),
            meta.uid,
            owner_text(owners)
        )));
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
}

/// The same walk with a set of allowed owners.
pub fn walk_owned(sys: &dyn Sys, path: &Path, owners: &[u32]) -> WalkOut {
    let mut out = WalkOut {
        walk: Walk::Trusted,
        dirs: Vec::new(),
        end: PathBuf::from("/"),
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

#[cfg(test)]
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
