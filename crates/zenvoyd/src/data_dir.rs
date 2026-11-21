//! The data directory of the operator commands (issue #136, ADR-0021 amendment 2026-11-21).
//!
//! `--dir` names the directory itself. Its last component is judged by `lstat` and a link is
//! refused; the directory must be the caller's before anything is changed; its mode is then set
//! to 0700 through a handle opened without following a link, which must be the directory that
//! was judged. Run as root, the directory must also pass `unlock-service`'s data-directory rule
//! ([`unlock_data_dir`], I-180), and a missing one is created, one level at a time, only where
//! the unlock socket's rule would create a directory ([`unlock_dir`] answers `Absent`: every
//! directory above it root-controlled). Anything else is refused, never changed. `unlock-service`
//! and the agent client do not use this (they never create or change the data directory).

use std::{io, os::unix::fs::PermissionsExt, path::Path};

use rustix::fs::{Mode, OFlags};

use crate::doctor::{
    sys::{meta_of, Kind, Meta, Sys, SysError},
    trust::{unlock_data_dir, unlock_dir, DataDir, UnlockDir},
};

/// What an operator has to fix, after the reason.
const FIX: &str = "pass the data directory itself with --dir, not a link to it, and run \
                   operator commands as its owner; run as root, the directory must also have no \
                   group or other bits and every directory above it be owned by root with no \
                   group or other write (ADR-0021)";

fn refuse(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing the data directory: {why}; {FIX}"),
    )
}

/// Operator commands act as the data directory's owner: another uid (root included) could read
/// the keystore it unlocks or rewrite the directory's mode, and would leave files the service
/// user cannot open. Run them as the service user (`sudo -u zenvoy zenvoyd ...`).
pub fn check_dir_owner(dir: &Path, dir_uid: u32, my_uid: u32) -> io::Result<()> {
    if dir_uid == my_uid {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is owned by another user (uid {dir_uid}, you are uid {my_uid}); run operator commands as the data directory's owner, e.g. `sudo -u zenvoy zenvoyd ...`",
            dir.display()
        ),
    ))
}

/// Prepares `dir` for an operator command run by uid `me`: judged, created when missing (0700),
/// pinned and set to 0700 through the pin. `root_view` is how root judges it; root is refused
/// without one (no such view on this platform).
pub fn prepare(dir: &Path, me: u32, root_view: Option<&dyn Sys>) -> io::Result<()> {
    let seen = if me == 0 {
        let Some(sys) = root_view else {
            return Err(refuse(
                "operator commands run as root only on Linux; run them as the data directory's owner",
            ));
        };
        as_root(sys, dir)?
    } else {
        as_user(dir, me)?
    };
    let fd = pin(dir, &seen).map_err(|e| refuse(&format!("{}: {e}", dir.display())))?;
    std::fs::File::from(fd).set_permissions(std::fs::Permissions::from_mode(0o700))
}

/// A user other than root: the last component by `lstat`, never through a link, and the
/// directory the caller's. A missing directory is created first, as before.
fn as_user(dir: &Path, me: u32) -> io::Result<Meta> {
    let lstat = |d: &Path| std::fs::symlink_metadata(d).map(|m| meta_of(&m));
    let m = match lstat(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
            lstat(dir)?
        }
        r => r?,
    };
    match m.kind {
        Kind::Dir => {}
        Kind::Symlink => return Err(refuse(&DataDir::Symlink.describe(dir))),
        _ => return Err(refuse(&DataDir::NotADirectory.describe(dir))),
    }
    check_dir_owner(dir, m.uid, me)?;
    Ok(m)
}

/// Root: the data directory must be root's and pass `unlock-service`'s rule; a missing one is
/// created only under root-controlled directories.
fn as_root(sys: &dyn Sys, dir: &Path) -> io::Result<Meta> {
    // The owner first, for the usual mistake (root over the service user's directory).
    if let Ok(m) = sys.lstat(dir) {
        if m.kind == Kind::Dir {
            check_dir_owner(dir, m.uid, 0)?;
        }
    }
    let verdict = match unlock_data_dir(sys, dir) {
        DataDir::Missing => {
            create_as_root(sys, dir)?;
            unlock_data_dir(sys, dir)
        }
        v => v,
    };
    let DataDir::Trusted(m) = verdict else {
        return Err(refuse(&verdict.describe(dir)));
    };
    check_dir_owner(dir, m.uid, 0)?;
    Ok(m)
}

/// Creates the missing levels of `dir`, from the top, each (mode 0700, not recursively) only
/// when [`unlock_dir`] judges it `Absent`.
fn create_as_root(sys: &dyn Sys, dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    loop {
        match sys.lstat(cur) {
            Err(SysError::NotFound) => missing.push(cur),
            Ok(_) => break,
            Err(e) => return Err(refuse(&format!("{}: {}", cur.display(), e.describe()))),
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    for level in missing.into_iter().rev() {
        let verdict = unlock_dir(sys, level);
        if verdict != UnlockDir::Absent {
            return Err(refuse(&verdict.describe(level)));
        }
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(level)?;
    }
    Ok(())
}

/// Opens `dir` as a directory without following a link; the handle must show the device,
/// inode, owner and mode `seen` (its `lstat`).
pub fn pin(dir: &Path, seen: &Meta) -> io::Result<rustix::fd::OwnedFd> {
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    same_as_seen(&fd, seen)?;
    Ok(fd)
}

/// The handle `fd` must show the device, inode, owner and mode `seen`, and be a directory.
pub fn same_as_seen(fd: &rustix::fd::OwnedFd, seen: &Meta) -> io::Result<()> {
    let st = meta_of(&std::fs::File::from(fd.try_clone()?).metadata()?);
    let same = st.kind == Kind::Dir
        && st.dev == seen.dev
        && st.ino == seen.ino
        && st.uid == seen.uid
        && st.mode == seen.mode;
    if same {
        Ok(())
    } else {
        Err(io::Error::other("changed between the check and the open"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::sys::FakeSys;
    use std::path::PathBuf;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn my_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A view in which `dir` and every directory above it are root's, mode 0755.
    fn root_chain(dir: &Path) -> FakeSys {
        let mut s = FakeSys::default();
        s.dir("/", 0, 0, 0o755);
        let mut cur = PathBuf::from("/");
        for c in dir.components().skip(1) {
            cur.push(c);
            s.dir(cur.to_str().unwrap(), 0, 0, 0o755);
        }
        s
    }

    fn msg(e: io::Error) -> String {
        e.to_string()
    }

    /// The decisive case (#136): a `--dir` that is a link to a 0755 directory is refused; the
    /// target keeps its mode and receives nothing, whoever runs the command.
    #[test]
    fn a_link_is_refused_and_its_target_is_left_alone_as_a_user_and_as_root() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let m = msg(prepare(&link, my_uid(), None).unwrap_err());
        assert!(m.contains("is a symlink; name the directory itself"), "{m}");
        assert!(m.contains("ADR-0021"), "{m}");

        // Root, with the link's target root-owned in the view (the case the owner check alone
        // would let through).
        let mut view = root_chain(t.path());
        view.dir(target.to_str().unwrap(), 0, 0, 0o755);
        view.link(link.to_str().unwrap(), 0, target.to_str().unwrap());
        let m = msg(prepare(&link, 0, Some(&view)).unwrap_err());
        assert!(m.contains("is a symlink"), "{m}");

        assert_eq!(mode(&target), 0o755, "the link's target keeps its mode");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    }

    #[test]
    fn a_user_gets_a_fresh_directory_0700_and_an_own_directory_set_to_0700() {
        let t = tempfile::tempdir().unwrap();
        let fresh = t.path().join("a").join("testnet");
        prepare(&fresh, my_uid(), None).unwrap();
        assert_eq!(mode(&fresh), 0o700);
        let own = t.path().join("own");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        prepare(&own, my_uid(), None).unwrap();
        assert_eq!(mode(&own), 0o700);
        let file = t.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let m = msg(prepare(&file, my_uid(), None).unwrap_err());
        assert!(m.contains("is not a directory"), "{m}");
    }

    /// A directory of another uid is refused before its mode changes.
    #[test]
    fn another_users_directory_is_refused_and_unchanged() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = msg(prepare(&d, my_uid() + 1, None).unwrap_err());
        assert!(m.contains("is owned by another user"), "{m}");
        assert_eq!(mode(&d), 0o755);
    }

    /// Root over the service user's directory, a root directory with group or other bits, or a
    /// directory under a step root does not control: refused, nothing changed or created.
    #[test]
    fn root_is_refused_what_fails_unlock_services_rule_and_nothing_changes() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ds = d.to_str().unwrap();

        let mut view = root_chain(t.path());
        view.dir(ds, 998, 998, 0o700);
        let m = msg(prepare(&d, 0, Some(&view)).unwrap_err());
        assert!(m.contains("is owned by another user"), "{m}");

        let mut view = root_chain(t.path());
        view.dir(ds, 0, 0, 0o755);
        let m = msg(prepare(&d, 0, Some(&view)).unwrap_err());
        assert!(m.contains("has group or other bits"), "{m}");

        let mut view = root_chain(t.path());
        view.dir(t.path().to_str().unwrap(), 0, 0, 0o777);
        view.dir(ds, 0, 0, 0o700);
        let m = msg(prepare(&d, 0, Some(&view)).unwrap_err());
        assert!(m.contains("writable by group or other"), "{m}");

        assert_eq!(mode(&d), 0o755, "a refused directory keeps its mode");

        let m = msg(prepare(&d, 0, None).unwrap_err());
        assert!(m.contains("only on Linux"), "{m}");
    }

    /// Root does not create a missing data directory inside a directory it does not control
    /// (the service user's), nor below a missing or relative path.
    #[test]
    fn root_creates_nothing_under_a_directory_it_does_not_control() {
        let t = tempfile::tempdir().unwrap();
        let svc = t.path().join("svc");
        std::fs::create_dir(&svc).unwrap();
        let missing = svc.join("testnet");
        let mut view = root_chain(t.path());
        view.dir(svc.to_str().unwrap(), 998, 998, 0o700);
        let m = msg(prepare(&missing, 0, Some(&view)).unwrap_err());
        assert!(m.contains("is owned by uid 998, not root"), "{m}");
        assert!(!missing.exists(), "nothing is created");

        let m = msg(prepare(Path::new("relative/testnet"), 0, Some(&view)).unwrap_err());
        assert!(m.contains("is not an absolute path"), "{m}");
        assert!(!Path::new("relative").exists());
    }

    /// Under root-controlled directories, root creates the missing levels 0700, from the top,
    /// each judged before it is created. The fake view does not see what was created, so the
    /// first call creates the top level and then refuses the next one (its parent is missing
    /// in the view); once the view shows it, the next level is created.
    #[test]
    fn root_creates_the_missing_levels_0700_from_the_top_each_judged_first() {
        let t = tempfile::tempdir().unwrap();
        let top = t.path().join(".zenvoy");
        let dir = top.join("testnet");
        let mut view = root_chain(t.path());
        let m = msg(create_as_root(&view, &dir).unwrap_err());
        assert!(m.contains("does not exist"), "{m}");
        assert_eq!(mode(&top), 0o700);
        assert!(!dir.exists(), "a level is created only after it is judged");
        view.dir(top.to_str().unwrap(), 0, 0, 0o700);
        create_as_root(&view, &dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
    }
}
