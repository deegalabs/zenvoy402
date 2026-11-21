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
                "operator commands run as root only on Linux; run them as a user other than root \
                 that owns the data directory (for a directory root owns, give it to that user \
                 first, or pass --dir with a new directory that user creates)",
            ));
        };
        as_root(sys, dir)?
    } else {
        as_user(dir, me)?
    };
    finish(dir, &seen)
}

/// Pins the judged directory and sets its mode 0700 through the pin.
fn finish(dir: &Path, seen: &Meta) -> io::Result<()> {
    let fd = pin(dir, seen).map_err(|e| refuse(&format!("{}: {e}", dir.display())))?;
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

/// Root: the data directory must be root's and pass `unlock-service`'s rule; its missing levels
/// are created, one at a time from the top, only under root-controlled directories.
fn as_root(sys: &dyn Sys, dir: &Path) -> io::Result<Meta> {
    match sys.lstat(dir) {
        // The owner first, for the usual mistake (root over the service user's directory).
        Ok(m) if m.kind == Kind::Dir => check_dir_owner(dir, m.uid, 0)?,
        // Every missing level, from the top, each judged before it is created (ZV-136-1). A
        // relative path is left to the rule, which refuses it.
        Err(SysError::NotFound) if dir.is_absolute() => create_as_root(sys, dir)?,
        _ => {}
    }
    let verdict = unlock_data_dir(sys, dir);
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

    /// `prepare`'s path for a user other than root, run as `me` whatever uid runs the tests
    /// (as root, `prepare` itself would take the root path, ZV-136-2).
    fn prepare_as_user(dir: &Path, me: u32) -> io::Result<()> {
        let seen = as_user(dir, me)?;
        finish(dir, &seen)
    }

    /// The owner of `p` on disk: the user the user-path tests act as.
    fn owner(p: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(p).unwrap().uid()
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

    /// A root view that sees the real disk under `real` (so it shows what `prepare` creates),
    /// with every node there reported as root's; everything else comes from `fake`.
    struct RealUnder {
        fake: FakeSys,
        real: PathBuf,
    }

    impl Sys for RealUnder {
        fn euid(&self) -> u32 {
            0
        }
        fn lstat(&self, path: &Path) -> Result<Meta, SysError> {
            if !path.starts_with(&self.real) {
                return self.fake.lstat(path);
            }
            match std::fs::symlink_metadata(path) {
                Ok(m) => Ok(Meta {
                    uid: 0,
                    gid: 0,
                    ..meta_of(&m)
                }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Err(SysError::NotFound),
                Err(e) => Err(SysError::Failed(e.to_string())),
            }
        }
        fn stat(&self, path: &Path) -> Result<Meta, SysError> {
            self.fake.stat(path)
        }
        fn read_link(&self, path: &Path) -> Result<PathBuf, SysError> {
            if path.starts_with(&self.real) {
                return std::fs::read_link(path).map_err(|e| SysError::Failed(e.to_string()));
            }
            self.fake.read_link(path)
        }
        fn read_file(&self, path: &Path, max: usize) -> Result<Vec<u8>, SysError> {
            self.fake.read_file(path, max)
        }
        fn read_dir(&self, path: &Path, max: usize) -> Result<Vec<std::ffi::OsString>, SysError> {
            self.fake.read_dir(path, max)
        }
        fn run(
            &self,
            program: &Path,
            args: &[&str],
            max: usize,
            timeout: std::time::Duration,
        ) -> Result<crate::doctor::sys::Output, SysError> {
            self.fake.run(program, args, max, timeout)
        }
        fn operator_env(&self, var: crate::doctor::sys::OperatorVar) -> Option<String> {
            self.fake.operator_env(var)
        }
        fn probe_as(
            &self,
            target: &crate::doctor::probe::Target,
            probes: &[crate::doctor::probe::Probe],
        ) -> Result<Vec<crate::doctor::probe::Answer>, String> {
            self.fake.probe_as(target, probes)
        }
    }

    /// The parent of `real` and everything above it root's, mode 0755, in the fake part; the
    /// disk from `real` down.
    fn real_under(real: &Path) -> RealUnder {
        let mut fake = root_chain(real.parent().unwrap());
        fake.dir(real.parent().unwrap().to_str().unwrap(), 0, 0, 0o755);
        RealUnder {
            fake,
            real: real.to_path_buf(),
        }
    }

    /// ZV-136-1: root on a fresh account, `--dir` defaulting to `$HOME/.zenvoy/<network>` with
    /// both levels missing under root-controlled directories: `prepare` creates both, 0700,
    /// each judged before it is created. (The real disk is the test user's, so the pin, which
    /// compares the real owner, refuses at the end; root would pass it.)
    #[test]
    fn root_prepare_creates_every_missing_level_under_root_controlled_directories() {
        let t = tempfile::tempdir().unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let top = t.path().join(".zenvoy");
        let dir = top.join("testnet");
        let view = real_under(t.path());
        let r = prepare(&dir, 0, Some(&view));
        assert!(dir.exists(), "not created: {r:?}");
        assert_eq!(mode(&top), 0o700, "{r:?}");
        assert_eq!(mode(&dir), 0o700, "{r:?}");
        if my_uid() != 0 {
            let m = msg(r.unwrap_err());
            assert!(m.contains("changed between the check and the open"), "{m}");
        }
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

        let m = msg(prepare_as_user(&link, owner(t.path())).unwrap_err());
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
        prepare_as_user(&fresh, owner(t.path())).unwrap();
        assert_eq!(mode(&fresh), 0o700);
        let own = t.path().join("own");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        prepare_as_user(&own, owner(t.path())).unwrap();
        assert_eq!(mode(&own), 0o700);
        let file = t.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let m = msg(prepare_as_user(&file, owner(t.path())).unwrap_err());
        assert!(m.contains("is not a directory"), "{m}");
    }

    /// A directory of another uid is refused before its mode changes.
    #[test]
    fn another_users_directory_is_refused_and_unchanged() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = msg(prepare_as_user(&d, owner(&d).wrapping_add(1)).unwrap_err());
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

    /// ZV-136-3: the handle must be the directory the view judged. A view that calls a real
    /// 0755 directory of the test user trusted (root's, 0700, its real device and inode) is
    /// refused as root, and the directory keeps its mode.
    #[test]
    fn root_prepare_refuses_a_handle_that_is_not_what_the_view_judged() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let real = std::fs::symlink_metadata(&d).unwrap();
        let mut view = root_chain(t.path());
        view.dir(d.to_str().unwrap(), 0, 0, 0o700);
        view.identity(d.to_str().unwrap(), real.dev(), real.ino());
        let m = msg(prepare(&d, 0, Some(&view)).unwrap_err());
        assert!(m.contains("changed between the check and the open"), "{m}");
        assert_eq!(mode(&d), 0o755, "a refused directory keeps its mode");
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
