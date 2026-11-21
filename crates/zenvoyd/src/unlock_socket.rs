//! The unlock socket of `unlock-service` (ADR-0014, issue #111).
//!
//! Before the passphrase is read, the socket's directory is judged by the rule the doctor's
//! SOCK-04 applies ([`unlock_dir`]: the directory root's with no group or other bits, every
//! directory above it root-controlled, walked as consumed) and then pinned: opened as a
//! directory without following a link, and the handle must be the directory `lstat` judged.
//! The socket is bound, checked and removed through that handle (`/proc/self/fd/<n>/<name>`),
//! so a path swapped after the check cannot move the socket elsewhere. The socket is created
//! with mode 0600 set on its descriptor before the bind (the process umask is never changed),
//! must then be a root-owned socket, and the passphrase goes only to a peer whose kernel
//! credentials (`SO_PEERCRED`) show root.
//!
//! The data directory is judged first, before anything is created or opened anywhere
//! ([`unlock_data_dir`]: a directory, not a link, with no group or other bits, every directory
//! above it owned by root or the directory's owner with no group or other write), and pinned
//! the same way. `unlock-service` never creates it or changes its mode, and reads the keystore
//! through the pinned handle, opened without following a link (issue #127).

use std::{
    ffi::OsString,
    os::{fd::AsRawFd, unix::net::UnixListener},
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use rustix::fs::{FileType, Mode, OFlags};

use crate::doctor::{
    sys::{Meta, Sys},
    trust::{unlock_data_dir, unlock_dir, unlock_socket, DataDir, UnlockDir},
};

/// What an operator has to fix, after the reason.
const FIX: &str = "the unlock socket's directory must be owned by root with no group or other \
                   bits, and every directory above it owned by root with no group or other write; \
                   run unlock-service as root and fix the owner and mode, or pass an \
                   --unlock-socket under /run (ADR-0014)";

fn refuse(why: &str) -> anyhow::Error {
    anyhow!("refusing to hand over the passphrase: {why}; {FIX}")
}

/// What an operator has to fix about the data directory, after the reason.
const DATA_FIX: &str = "the data directory must exist and be a directory, not a link, with no \
                        group or other bits, and every directory above it owned by root or the \
                        data directory's owner with no group or other write; unlock-service \
                        never creates or changes it: create it with `zenvoyd init` as the \
                        service user and pass its absolute path with --dir (ADR-0014)";

fn refuse_data_dir(why: &str) -> anyhow::Error {
    anyhow!("refusing to unlock the service: data directory {why}; {DATA_FIX}")
}

/// The data directory, judged and held open.
#[derive(Debug)]
pub struct PinnedDataDir {
    fd: rustix::fd::OwnedFd,
    shown: PathBuf,
}

/// Judges the data directory `dir` with [`unlock_data_dir`] and pins it. Creates, opens and
/// changes nothing before the verdict; refuses anything but a trusted directory.
pub fn prepare_data_dir(sys: &dyn Sys, dir: &Path) -> Result<PinnedDataDir> {
    let verdict = unlock_data_dir(sys, dir);
    let DataDir::Trusted(seen) = verdict else {
        return Err(refuse_data_dir(&verdict.describe(dir)));
    };
    let fd = pin(dir, &seen).map_err(|e| refuse_data_dir(&format!("{}: {e}", dir.display())))?;
    Ok(PinnedDataDir {
        fd,
        shown: dir.to_path_buf(),
    })
}

impl PinnedDataDir {
    /// Opens `name` in the pinned directory without following a link, without blocking and
    /// without taking a terminal; it must be a regular file.
    pub fn open_file(&self, name: &str) -> Result<OpenFile> {
        let shown = self.shown.join(name);
        let fd = rustix::fs::openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            rustix::io::Errno::NOENT => anyhow!(
                "no keystore found at {}; run `zenvoyd init` as the service user first",
                shown.display()
            ),
            rustix::io::Errno::LOOP => {
                refuse_data_dir(&format!("{} is a symlink", shown.display()))
            }
            e => anyhow!("opening {}: {e}", shown.display()),
        })?;
        let st = rustix::fs::fstat(&fd).with_context(|| format!("checking {}", shown.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(refuse_data_dir(&format!(
                "{} is not a regular file",
                shown.display()
            )));
        }
        Ok(OpenFile { fd })
    }
}

/// A regular file opened in a pinned directory.
#[derive(Debug)]
pub struct OpenFile {
    fd: rustix::fd::OwnedFd,
}

impl OpenFile {
    /// The opened file as a path (`/proc/self/fd/<n>`): opening it reopens this inode, never
    /// a name in the directory.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
    }
}

/// The unlock socket's directory, judged and held open.
#[derive(Debug)]
pub struct PinnedDir {
    fd: rustix::fd::OwnedFd,
    seen: Meta,
    name: OsString,
    shown: PathBuf,
}

/// Judges `socket`'s directory with the shared rule, creates it (0700) when it is absent under
/// a trusted chain, judges it again and pins it. Refuses anything else, before any socket
/// exists.
pub fn prepare(sys: &dyn Sys, socket: &Path) -> Result<PinnedDir> {
    let (dir, name) = match (socket.parent(), socket.file_name()) {
        (Some(d), Some(n)) if !d.as_os_str().is_empty() => (d, n),
        _ => bail!("--unlock-socket needs a parent directory and a file name"),
    };
    let mut verdict = unlock_dir(sys, dir);
    if verdict == UnlockDir::Absent {
        use std::os::unix::fs::DirBuilderExt;
        // Not recursive: the chain above was just judged root-controlled and exists.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {} (unlock-service runs as root)", dir.display()))?;
        verdict = unlock_dir(sys, dir);
    }
    let UnlockDir::Trusted(seen) = verdict else {
        return Err(refuse(&verdict.describe(dir)));
    };
    let fd = pin(dir, &seen).map_err(|e| refuse(&format!("{}: {e}", dir.display())))?;
    Ok(PinnedDir {
        fd,
        seen,
        name: name.to_os_string(),
        shown: socket.to_path_buf(),
    })
}

/// Opens `dir` as a directory without following a link; the handle must show the device,
/// inode, owner and mode `seen` (its `lstat`).
fn pin(dir: &Path, seen: &Meta) -> std::io::Result<rustix::fd::OwnedFd> {
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    same_as_seen(&fd, seen)?;
    Ok(fd)
}

fn same_as_seen(fd: &rustix::fd::OwnedFd, seen: &Meta) -> std::io::Result<()> {
    let st = rustix::fs::fstat(fd)?;
    let same = FileType::from_raw_mode(st.st_mode) == FileType::Directory
        && st.st_dev == seen.dev
        && st.st_ino == seen.ino
        && st.st_uid == seen.uid
        && st.st_mode & 0o7777 == seen.mode;
    if same {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "changed between the check and the open",
        ))
    }
}

impl PinnedDir {
    /// The socket's path through the pinned handle.
    fn inner(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd())).join(&self.name)
    }

    /// Binds the socket inside the pinned directory with mode 0600. A stale socket left there
    /// is replaced; anything else at the name is refused. The directory must still show what
    /// was judged, and the bound socket must then pass the shared rule's socket half in `sys`'s
    /// view (root-owned, no group or other bits) before a `Bound` exists; on refusal it is
    /// removed.
    pub fn bind(self, sys: &dyn Sys) -> Result<Bound> {
        same_as_seen(&self.fd, &self.seen)
            .map_err(|e| refuse(&format!("{}: {e}", self.shown.display())))?;
        let inner = self.inner();
        match std::fs::symlink_metadata(&inner) {
            Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
                std::fs::remove_file(&inner)
                    .with_context(|| format!("removing stale {}", self.shown.display()))?
            }
            Ok(_) => bail!("{} exists and is not a socket", self.shown.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("checking {}", self.shown.display())),
        }
        // The socket is born 0600 without touching the process umask: Linux creates the
        // socket file with the unbound socket inode's mode minus the umask (af_unix.c,
        // `unix_bind_bsd` in Linux 6.18), so the mode set on the descriptor is an upper bound. unix(7) documents
        // only the umask part; the check below, not this, is what refuses anything wider.
        let listener = unix_listener_0600(&inner)
            .with_context(|| format!("binding {}", self.shown.display()))?;
        let bound = Bound {
            listener,
            inner,
            shown: self.shown,
            _dir: self.fd,
        };
        bound.check(sys)?;
        Ok(bound)
    }
}

/// A listening Unix socket at `path`, its mode set to 0600 on the descriptor before `bind`.
fn unix_listener_0600(path: &Path) -> std::io::Result<UnixListener> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600))?;
    rustix::net::bind(&fd, &SocketAddrUnix::new(path)?)?;
    rustix::net::listen(&fd, 1)?;
    Ok(UnixListener::from(fd))
}

/// The uid of the process at the other end of `stream` (`SO_PEERCRED`, taken by the kernel when
/// it connected).
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    Ok(rustix::net::sockopt::socket_peercred(stream)?.uid.as_raw())
}

/// Whether the passphrase may be written to the peer whose uid is `peer`: only root, which is
/// what systemd connects as for `StandardInput=file:` (ADR-0014). An unreadable credential is a
/// refusal.
pub fn check_peer(peer: std::io::Result<u32>, socket: &Path) -> Result<()> {
    let s = socket.display();
    match peer {
        Ok(0) => Ok(()),
        Ok(uid) => Err(anyhow!(
            "refusing to hand over the passphrase: the process that connected to {s} runs as \
             uid {uid}, not root; systemd connects as root for StandardInput=file:{s}, so find \
             what else uses that path and start the unit again"
        )),
        Err(e) => Err(anyhow!(
            "refusing to hand over the passphrase: cannot read the credentials of the process \
             that connected to {s} ({e})"
        )),
    }
}

/// Hands the passphrase line to the peer of `stream`, but only after [`check_peer`] accepted the
/// peer's kernel credentials: a refused peer receives no byte.
pub fn hand_over(
    pass: &zenvoy_keystore::Passphrase,
    stream: &mut std::os::unix::net::UnixStream,
    socket: &Path,
) -> Result<()> {
    check_peer(peer_uid(stream), socket)?;
    stream.set_nonblocking(false)?;
    pass.write_line_to(stream)?;
    Ok(())
}

/// The bound socket; removed (through the pinned handle) on every exit path.
#[derive(Debug)]
pub struct Bound {
    pub listener: UnixListener,
    inner: PathBuf,
    shown: PathBuf,
    // Dropped after `Drop::drop` ran, so the removal still resolves through it.
    _dir: rustix::fd::OwnedFd,
}

impl Bound {
    /// The socket's path as the operator named it.
    pub fn shown(&self) -> &Path {
        &self.shown
    }

    /// The bound path must be a root-owned socket with no group or other bits (the shared
    /// rule's socket half).
    fn check(&self, sys: &dyn Sys) -> Result<()> {
        unlock_socket(sys, &self.inner).map_err(|why| {
            let why = why.replace(
                &self.inner.display().to_string(),
                &self.shown.display().to_string(),
            );
            refuse(&why)
        })
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.inner);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::doctor::sys::{FakeSys, Kind};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn seen(path: &Path) -> Meta {
        let m = std::fs::symlink_metadata(path).unwrap();
        Meta {
            kind: if m.is_dir() { Kind::Dir } else { Kind::Other },
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode() & 0o7777,
            dev: m.dev(),
            ino: m.ino(),
            nlink: m.nlink(),
        }
    }

    /// A view in which the socket `p` will bind is root's, mode 0600 (the real one is the
    /// test user's).
    fn root_view(p: &PinnedDir) -> FakeSys {
        let mut s = FakeSys::default();
        s.socket(p.inner().to_str().unwrap(), 0, 0, 0o600);
        s
    }

    fn pinned(dir: &Path, name: &str) -> PinnedDir {
        let seen = seen(dir);
        PinnedDir {
            fd: pin(dir, &seen).unwrap(),
            seen,
            name: name.into(),
            shown: dir.join(name),
        }
    }

    #[test]
    fn a_path_swapped_after_the_check_does_not_move_the_socket() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let elsewhere = t.path().join("elsewhere");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&elsewhere).unwrap();
        let p = pinned(&a, "socket");
        // After the check: the judged directory moves away and a link takes its name.
        let moved = t.path().join("moved");
        std::fs::rename(&a, &moved).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &a).unwrap();
        let view = root_view(&p);
        let bound = p.bind(&view).unwrap();
        assert!(
            !elsewhere.join("socket").exists(),
            "followed the swapped link"
        );
        let m = std::fs::symlink_metadata(moved.join("socket")).unwrap();
        assert!(std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()));
        assert_eq!(m.mode() & 0o777, 0o600, "the socket is born 0600");
        drop(bound);
        assert!(!moved.join("socket").exists(), "removed on drop");
    }

    #[test]
    fn the_pin_refuses_a_link_and_a_directory_replaced_after_lstat() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir(&a).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        assert!(pin(&link, &seen(&a)).is_err(), "a link is never opened");

        let before = seen(&a);
        std::fs::rename(&a, t.path().join("old")).unwrap();
        std::fs::create_dir(&a).unwrap();
        assert!(pin(&a, &before).is_err(), "another directory at the path");

        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o700)).unwrap();
        let before = seen(&a);
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(pin(&a, &before).is_err(), "a mode change after lstat");
    }

    #[test]
    fn bind_replaces_a_stale_socket_and_refuses_anything_else() {
        let t = tempfile::tempdir().unwrap();
        let stale = UnixListener::bind(t.path().join("socket")).unwrap();
        drop(stale);
        let p = pinned(t.path(), "socket");
        let view = root_view(&p);
        drop(p.bind(&view).unwrap());

        std::fs::write(t.path().join("socket"), b"").unwrap();
        let p = pinned(t.path(), "socket");
        let view = root_view(&p);
        let err = p.bind(&view).unwrap_err();
        assert!(format!("{err:#}").contains("is not a socket"), "{err:#}");
    }

    #[test]
    fn bind_refuses_a_directory_whose_mode_changed_after_the_pin() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir(&a).unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = pinned(&a, "socket");
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o777)).unwrap();
        let view = root_view(&p);
        let err = p.bind(&view).unwrap_err();
        assert!(format!("{err:#}").contains("refusing"), "{err:#}");
        assert!(!a.join("socket").exists());
    }

    #[test]
    fn prepare_refuses_before_creating_anything_under_an_untrusted_chain() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("unlock");
        let mut sys = FakeSys::default();
        sys.dir("/", 0, 0, 0o755);
        let mut cur = PathBuf::from("/");
        for c in t.path().components().skip(1) {
            cur.push(c);
            sys.dir(cur.to_str().unwrap(), 0, 0, 0o777);
        }
        let err = prepare(&sys, &dir.join("socket")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("refusing to hand over the passphrase"),
            "{msg}"
        );
        assert!(msg.contains("writable by group or other"), "{msg}");
        assert!(msg.contains("ADR-0014"), "{msg}");
        assert!(!dir.exists(), "nothing is created under an untrusted chain");
    }

    #[test]
    fn prepare_refuses_every_verdict_but_trusted() {
        use crate::doctor::{sys::SysError, trust::tests::fake_tree};
        let base = "run:d:0:755;var:d:0:755";
        // (extra tree entries, words the refusal must carry)
        let cases = [
            ("run/u:d:1000:700", "owner uid 1000"),
            ("run/u:d:0:750", "mode 0750"),
            ("var/u:d:0:700;run/u:l:0:777:@var/u", "is not a directory"),
            ("run:d:1000:755;run/u:d:0:700", "owned by uid 1000"),
        ];
        for (extra, words) in cases {
            let s = fake_tree(&format!("{base};{extra}"));
            let msg = format!("{:#}", prepare(&s, Path::new("/run/u/socket")).unwrap_err());
            assert!(
                msg.contains("refusing to hand over the passphrase"),
                "{msg}"
            );
            assert!(msg.contains(words), "{words:?} in {msg}");
        }
        let mut s = fake_tree(base);
        s.error("/run/u", SysError::Denied);
        let msg = format!("{:#}", prepare(&s, Path::new("/run/u/socket")).unwrap_err());
        assert!(
            msg.contains("refusing") && msg.contains("permission denied"),
            "{msg}"
        );
        let s = FakeSys::default();
        assert!(prepare(&s, Path::new("socket")).is_err());
        assert!(prepare(&s, Path::new("/")).is_err());
    }

    #[test]
    fn the_bound_socket_must_be_roots() {
        let t = tempfile::tempdir().unwrap();
        let p = pinned(t.path(), "socket");
        let mut s = root_view(&p);
        let bound = p.bind(&s).unwrap();
        let inner = bound.inner.to_str().unwrap().to_string();
        bound.check(&s).unwrap();
        for (uid, mode) in [(1000, 0o600), (0, 0o660), (0, 0o606)] {
            s.socket(&inner, uid, 0, mode);
            let msg = format!("{:#}", bound.check(&s).unwrap_err());
            assert!(msg.contains("refusing"), "{msg}");
            assert!(
                msg.contains(t.path().to_str().unwrap()),
                "names the real path: {msg}"
            );
            assert!(!msg.contains("/proc/self/fd"), "{msg}");
        }
        s.file(&inner, 0, 0, 0o600, "");
        assert!(format!("{:#}", bound.check(&s).unwrap_err()).contains("is not a socket"));
        s.remove(&inner);
        assert!(bound.check(&s).is_err(), "a missing socket is refused");
    }

    #[test]
    fn bind_refuses_a_socket_that_is_not_roots_and_leaves_nothing() {
        let t = tempfile::tempdir().unwrap();
        for (uid, mode) in [
            (Some(1000), 0o600),
            (Some(0), 0o660),
            (Some(0), 0o602),
            (None, 0),
        ] {
            let p = pinned(t.path(), "socket");
            let mut view = FakeSys::default();
            if let Some(uid) = uid {
                view.socket(p.inner().to_str().unwrap(), uid, 0, mode);
            }
            let msg = format!("{:#}", p.bind(&view).unwrap_err());
            assert!(
                msg.contains("refusing to hand over the passphrase"),
                "{msg}"
            );
            assert!(
                !t.path().join("socket").exists(),
                "{uid:?} {mode:o}: the refused socket is removed"
            );
        }
    }

    /// ZV-111-6: overlapping binds (threads, each in its own directory) all give 0600 sockets
    /// and leave the process umask as it was.
    #[test]
    fn overlapping_binds_give_0600_sockets_and_leave_the_umask_alone() {
        // Read from procfs: reading it with umask(2) would change it, racing other tests.
        let umask = || {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("Umask:").map(|v| v.trim().to_string()))
                .unwrap()
        };
        let before = umask();
        let t = tempfile::tempdir().unwrap();
        for round in 0..20 {
            let handles: Vec<_> = (0..8)
                .map(|i| {
                    let dir = t.path().join(format!("{round}-{i}"));
                    std::fs::create_dir(&dir).unwrap();
                    std::thread::spawn(move || {
                        let p = pinned(&dir, "socket");
                        let view = root_view(&p);
                        let bound = p.bind(&view).unwrap();
                        let m = std::fs::symlink_metadata(dir.join("socket")).unwrap();
                        drop(bound);
                        m.mode() & 0o777
                    })
                })
                .collect();
            for h in handles {
                assert_eq!(h.join().unwrap(), 0o600, "round {round}");
            }
            assert_eq!(umask(), before, "round {round}: the umask changed");
        }
    }

    /// A view in which `dir` and every directory above it are root's, mode 0755.
    fn trusted_view(dir: &Path) -> FakeSys {
        let mut s = FakeSys::default();
        s.dir("/", 0, 0, 0o755);
        let mut cur = PathBuf::from("/");
        for c in dir.components().skip(1) {
            cur.push(c);
            s.dir(cur.to_str().unwrap(), 0, 0, 0o755);
        }
        s
    }

    #[test]
    fn prepare_data_dir_refuses_a_link_and_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut view = trusted_view(t.path());
        view.link(link.to_str().unwrap(), 0, target.to_str().unwrap());
        let msg = format!("{:#}", prepare_data_dir(&view, &link).unwrap_err());
        assert!(
            msg.contains("refusing to unlock the service: data directory"),
            "{msg}"
        );
        assert!(msg.contains("is a symlink"), "{msg}");
        let msg = format!(
            "{:#}",
            prepare_data_dir(&crate::doctor::sys::LinuxSys, &link).unwrap_err()
        );
        assert!(msg.contains("refusing to unlock the service"), "{msg}");
        let mode = std::fs::metadata(&target).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o755, "unlock-service changes nothing");
        let absent = t.path().join("absent");
        assert!(prepare_data_dir(&crate::doctor::sys::LinuxSys, &absent).is_err());
        assert!(!absent.exists(), "a missing data directory is not created");
    }

    /// A view in which `dir` and every directory above it are root's, mode 0755, and `dir`
    /// carries its real device and inode, so the pin can match it.
    pub(crate) fn real_trusted_view(dir: &Path) -> FakeSys {
        let mut s = trusted_view(dir);
        let m = seen(dir);
        s.dir(dir.to_str().unwrap(), m.uid, m.gid, 0o700);
        s.identity(dir.to_str().unwrap(), m.dev, m.ino);
        s
    }

    /// ZV-127-3: the handle must be the directory the rule judged; a view that judges a real
    /// directory as trusted but names another device and inode is refused.
    #[test]
    fn prepare_data_dir_refuses_a_handle_that_is_not_the_judged_directory() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir(&a).unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o700)).unwrap();
        prepare_data_dir(&real_trusted_view(&a), &a).unwrap();
        let mut view = real_trusted_view(&a);
        let m = seen(&a);
        view.identity(a.to_str().unwrap(), m.dev, m.ino + 1);
        let msg = format!("{:#}", prepare_data_dir(&view, &a).unwrap_err());
        assert!(
            msg.contains("refusing to unlock the service: data directory"),
            "{msg}"
        );
        assert!(
            msg.contains("changed between the check and the open"),
            "{msg}"
        );
        view.identity(a.to_str().unwrap(), m.dev + 1, m.ino);
        assert!(prepare_data_dir(&view, &a).is_err(), "another device");
    }

    #[test]
    fn the_keystore_is_opened_through_the_pin_and_never_through_a_link() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir(&a).unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(a.join("keystore.age"), b"first").unwrap();
        let pinned = PinnedDataDir {
            fd: pin(&a, &seen(&a)).unwrap(),
            shown: a.clone(),
        };
        // The judged directory moves away and a link to another directory takes its name.
        let elsewhere = t.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("keystore.age"), b"other").unwrap();
        std::fs::rename(&a, t.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &a).unwrap();
        let f = pinned.open_file("keystore.age").unwrap();
        assert_eq!(std::fs::read(f.path()).unwrap(), b"first");

        let moved = t.path().join("moved");
        std::fs::remove_file(moved.join("keystore.age")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("keystore.age"), moved.join("keystore.age"))
            .unwrap();
        let msg = format!("{:#}", pinned.open_file("keystore.age").unwrap_err());
        assert!(msg.contains("is a symlink"), "{msg}");
        std::fs::remove_file(moved.join("keystore.age")).unwrap();
        let msg = format!("{:#}", pinned.open_file("keystore.age").unwrap_err());
        assert!(msg.contains("no keystore found"), "{msg}");
        std::fs::create_dir(moved.join("keystore.age")).unwrap();
        let msg = format!("{:#}", pinned.open_file("keystore.age").unwrap_err());
        assert!(msg.contains("not a regular file"), "{msg}");
        std::fs::remove_dir(moved.join("keystore.age")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            moved.join("keystore.age"),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let msg = format!("{:#}", pinned.open_file("keystore.age").unwrap_err());
        assert!(
            msg.contains("not a regular file"),
            "a FIFO neither blocks nor passes: {msg}"
        );
    }

    #[test]
    fn only_a_root_peer_gets_the_passphrase() {
        let sock = Path::new("/run/zenvoy-unlock/socket");
        check_peer(Ok(0), sock).unwrap();
        for uid in [1, 998, 1000, u32::MAX] {
            let msg = format!("{:#}", check_peer(Ok(uid), sock).unwrap_err());
            assert!(
                msg.contains("refusing to hand over the passphrase"),
                "{msg}"
            );
            assert!(msg.contains(&format!("uid {uid}")), "{msg}");
            assert!(msg.contains("/run/zenvoy-unlock/socket"), "{msg}");
        }
        let err = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(
            check_peer(Err(err), sock).is_err(),
            "unreadable credentials"
        );
    }

    #[test]
    fn the_peer_uid_is_the_connecting_process_uid() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let me = rustix::process::geteuid().as_raw();
        assert_eq!(peer_uid(&a).unwrap(), me);
        // As a normal user, the real kernel credential is refused.
        assert_eq!(check_peer(peer_uid(&a), Path::new("/s")).is_ok(), me == 0);
    }

    #[test]
    fn a_non_root_peer_receives_no_byte_of_the_passphrase() {
        use std::io::Read;
        let me = rustix::process::geteuid().as_raw();
        if me == 0 {
            eprintln!("skipped: running as root, the peer would be accepted");
            return;
        }
        let (mut ours, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let pass = zenvoy_keystore::Passphrase::new("correct horse battery".into());
        let msg = format!(
            "{:#}",
            hand_over(&pass, &mut ours, Path::new("/s")).unwrap_err()
        );
        assert!(msg.contains(&format!("uid {me}, not root")), "{msg}");
        drop(ours);
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        assert!(
            got.is_empty(),
            "the refused peer received {} bytes",
            got.len()
        );
    }
}
