//! Everything the doctor observes goes through [`Sys`], so every check can be tested against
//! [`FakeSys`] and no test needs root, real accounts or environment overrides (ADR-0028).
//!
//! The trait has no operation that writes, creates, changes modes, locks, connects to a socket
//! or talks IPC: the doctor writes nothing to the deployment by construction.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use super::probe::{Answer, Probe, Target};

/// File type as seen by `lstat` (links are never followed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Socket,
    /// A FIFO or a device node.
    Other,
}

/// The parts of `lstat` the checks use. `mode` holds the permission bits including
/// setuid, setgid and sticky (`st_mode & 0o7777`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub dev: u64,
    pub ino: u64,
    /// Hard links to the inode.
    pub nlink: u64,
}

/// Why an observation did not give an answer. Only `NotFound` from a root-side `lstat` can
/// mean "absent"; nothing here ever means "allowed" or "denied" on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SysError {
    NotFound,
    /// EACCES.
    Denied,
    /// `read_file` on something that is not a regular file.
    NotRegular,
    /// The file opened is not the file `lstat` saw.
    Changed,
    /// A byte or entry bound was exceeded.
    TooLarge,
    Timeout,
    Failed(String),
}

impl SysError {
    pub fn describe(&self) -> String {
        match self {
            SysError::NotFound => "not found".into(),
            SysError::Denied => "permission denied".into(),
            SysError::NotRegular => "not a regular file".into(),
            SysError::Changed => "changed between lstat and open".into(),
            SysError::TooLarge => "size bound exceeded".into(),
            SysError::Timeout => "timed out".into(),
            SysError::Failed(s) => s.clone(),
        }
    }
}

/// Result of a subprocess: exit code (None when killed by a signal), bounded stdout and
/// bounded stderr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The only environment variables the doctor reads: the ones that identify the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorVar {
    SudoUid,
    PkexecUid,
    DoasUser,
}

impl OperatorVar {
    pub fn name(self) -> &'static str {
        match self {
            OperatorVar::SudoUid => "SUDO_UID",
            OperatorVar::PkexecUid => "PKEXEC_UID",
            OperatorVar::DoasUser => "DOAS_USER",
        }
    }
}

pub trait Sys {
    /// The doctor's effective uid.
    fn euid(&self) -> u32;
    fn lstat(&self, path: &Path) -> Result<Meta, SysError>;
    /// Like `lstat` but follows links. Used only to compare file identities (the running
    /// daemon's `/proc/<pid>/exe`, the doctor's own binary, the `ExecStart` binary); a check
    /// never takes ownership or mode from it.
    fn stat(&self, path: &Path) -> Result<Meta, SysError>;
    fn read_link(&self, path: &Path) -> Result<PathBuf, SysError>;
    /// Reads a regular file of at most `max` bytes. The file must be regular per `lstat`; it is
    /// opened without following a final link, without blocking and without taking a terminal,
    /// and the opened handle must be a regular file with the same device and inode.
    fn read_file(&self, path: &Path, max: usize) -> Result<Vec<u8>, SysError>;
    /// Entry names of a directory, at most `max` of them. The directory must be a directory per
    /// `lstat`; it is listed through a handle opened without following links, whose device and
    /// inode must match.
    fn read_dir(&self, path: &Path, max: usize) -> Result<Vec<OsString>, SysError>;
    /// Runs `program` (absolute path) with `args`, a cleared environment (`LC_ALL=C` and a fixed
    /// PATH only), cwd `/`, stdin from `/dev/null`, at most `max` bytes each of stdout and
    /// stderr, and a timeout.
    fn run(
        &self,
        program: &Path,
        args: &[&str],
        max: usize,
        timeout: Duration,
    ) -> Result<Output, SysError>;
    fn operator_env(&self, var: OperatorVar) -> Option<String>;
    /// Runs `probes` with `target`'s credentials in a separate child process that is checked
    /// from outside (`probe.rs`), and returns one classified answer per probe. An error means
    /// no answer at all: every check that depends on the run is NOT CHECKED. This is the only
    /// observation made as another account; it only asks, it changes nothing.
    fn probe_as(&self, target: &Target, probes: &[Probe]) -> Result<Vec<Answer>, String>;
}

/// The parts of a `std::fs::Metadata` the checks use (from `symlink_metadata` it is an
/// `lstat`).
#[cfg(unix)]
pub fn meta_of(m: &std::fs::Metadata) -> Meta {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let ft = m.file_type();
    let kind = if ft.is_symlink() {
        Kind::Symlink
    } else if ft.is_dir() {
        Kind::Dir
    } else if ft.is_file() {
        Kind::File
    } else if ft.is_socket() {
        Kind::Socket
    } else {
        Kind::Other
    };
    Meta {
        kind,
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode() & 0o7777,
        dev: m.dev(),
        ino: m.ino(),
        nlink: m.nlink(),
    }
}

#[cfg(target_os = "linux")]
pub use linux::LinuxSys;

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        ffi::OsString,
        io::Read,
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::mpsc,
        time::{Duration, Instant},
    };

    use super::{meta_of, Kind, Meta, OperatorVar, Output, Sys, SysError};
    use crate::doctor::probe::{self, Answer, Probe, Target};

    /// Fixed PATH for subprocesses. Tools are always run by absolute path; this only matters for
    /// what those tools themselves exec.
    const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

    pub struct LinuxSys;

    /// Reads at most `max + 1` bytes of a child's pipe on a thread.
    fn drain<R: Read + Send + 'static>(
        pipe: Option<R>,
        max: usize,
    ) -> mpsc::Receiver<std::io::Result<Vec<u8>>> {
        let (tx, rx) = mpsc::channel();
        if let Some(pipe) = pipe {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let r = pipe.take(max as u64 + 1).read_to_end(&mut buf);
                let _ = tx.send(r.map(|_| buf));
            });
        }
        rx
    }

    fn map_err(e: &std::io::Error) -> SysError {
        match rustix::io::Errno::from_io_error(e) {
            Some(rustix::io::Errno::NOENT) => SysError::NotFound,
            Some(rustix::io::Errno::ACCESS) => SysError::Denied,
            // A /proc entry whose process exited after it was opened.
            Some(rustix::io::Errno::SRCH) => SysError::NotFound,
            _ => SysError::Failed(format!("{:?}", e.kind())),
        }
    }

    /// `/proc/self/...` as `/proc/<pid>/...`: the same entry, without the `self` link, so that
    /// `open_by_levels` can reach the doctor's own process entries.
    fn without_proc_self(path: &Path) -> PathBuf {
        match path.strip_prefix("/proc/self") {
            Ok(rest) => Path::new("/proc")
                .join(rustix::process::getpid().as_raw_nonzero().to_string())
                .join(rest),
            Err(_) => path.to_path_buf(),
        }
    }

    /// Opens `path` one level at a time: `/`, then each component relative to the handle of the
    /// one before, as a directory and without following a link, and the last with `last`. No
    /// link at any level is followed, and the caller checks that the last handle is the object
    /// its `lstat` saw. A relative path, or one with a `..` component, is refused (a `.`
    /// component is dropped by `Path::components` before the walk) (ADR-0028).
    fn open_by_levels(
        path: &Path,
        last: rustix::fs::OFlags,
    ) -> Result<rustix::fd::OwnedFd, SysError> {
        use rustix::fs::{Mode, OFlags};
        let io = |e: rustix::io::Errno| map_err(&std::io::Error::from(e));
        let path = without_proc_self(path);
        if !path.is_absolute() {
            return Err(SysError::Failed("not an absolute path".into()));
        }
        let mut names = Vec::new();
        for c in path.components() {
            match c {
                std::path::Component::RootDir => {}
                std::path::Component::Normal(n) => names.push(n),
                _ => return Err(SysError::Failed("the path has a '..' component".into())),
            }
        }
        let dir = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC;
        let Some((final_name, parents)) = names.split_last() else {
            return rustix::fs::open("/", last, Mode::empty()).map_err(io);
        };
        let mut fd = rustix::fs::open("/", dir, Mode::empty()).map_err(io)?;
        for n in parents {
            fd = rustix::fs::openat(&fd, *n, dir, Mode::empty()).map_err(io)?;
        }
        rustix::fs::openat(&fd, *final_name, last, Mode::empty()).map_err(io)
    }

    impl Sys for LinuxSys {
        fn euid(&self) -> u32 {
            rustix::process::geteuid().as_raw()
        }

        fn lstat(&self, path: &Path) -> Result<Meta, SysError> {
            std::fs::symlink_metadata(path)
                .map(|m| meta_of(&m))
                .map_err(|e| map_err(&e))
        }

        fn stat(&self, path: &Path) -> Result<Meta, SysError> {
            std::fs::metadata(path)
                .map(|m| meta_of(&m))
                .map_err(|e| map_err(&e))
        }

        fn read_link(&self, path: &Path) -> Result<PathBuf, SysError> {
            std::fs::read_link(path).map_err(|e| map_err(&e))
        }

        fn read_file(&self, path: &Path, max: usize) -> Result<Vec<u8>, SysError> {
            let before = self.lstat(path)?;
            if before.kind != Kind::File {
                return Err(SysError::NotRegular);
            }
            // No final link is followed, a FIFO or device swapped in after the `lstat` does not
            // block the open, and no terminal is taken (ADR-0028). The `fstat` below then
            // refuses anything that is not the regular file `lstat` saw.
            // Every level is opened by handle without following a link (`open_by_levels`).
            use rustix::fs::OFlags;
            let fd = open_by_levels(
                path,
                OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY
                    | OFlags::CLOEXEC,
            )?;
            let file = std::fs::File::from(fd);
            let after = file.metadata().map_err(|e| map_err(&e))?;
            if !after.file_type().is_file()
                || after.dev() != before.dev
                || after.ino() != before.ino
            {
                return Err(SysError::Changed);
            }
            let mut buf = Vec::new();
            file.take(max as u64 + 1)
                .read_to_end(&mut buf)
                .map_err(|e| map_err(&e))?;
            if buf.len() > max {
                return Err(SysError::TooLarge);
            }
            Ok(buf)
        }

        fn read_dir(&self, path: &Path, max: usize) -> Result<Vec<OsString>, SysError> {
            use rustix::fs::OFlags;
            use std::os::unix::ffi::OsStrExt;
            let before = self.lstat(path)?;
            if before.kind != Kind::Dir {
                return Err(SysError::Failed("not a directory".into()));
            }
            // Listed through a handle reached one level at a time from `/` (`open_by_levels`),
            // only as a directory; the last handle must be the directory `lstat` saw
            // (ADR-0028).
            let fd = open_by_levels(
                path,
                OFlags::RDONLY
                    | OFlags::DIRECTORY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
            )?;
            let st = rustix::fs::fstat(&fd).map_err(|e| map_err(&std::io::Error::from(e)))?;
            if st.st_dev != before.dev || st.st_ino != before.ino {
                return Err(SysError::Changed);
            }
            let mut dir =
                rustix::fs::Dir::read_from(&fd).map_err(|e| map_err(&std::io::Error::from(e)))?;
            let mut out = Vec::new();
            while let Some(entry) = dir.read() {
                let entry = entry.map_err(|e| map_err(&std::io::Error::from(e)))?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if out.len() == max {
                    return Err(SysError::TooLarge);
                }
                out.push(std::ffi::OsStr::from_bytes(name).to_os_string());
            }
            Ok(out)
        }

        fn run(
            &self,
            program: &Path,
            args: &[&str],
            max: usize,
            timeout: Duration,
        ) -> Result<Output, SysError> {
            if !program.is_absolute() {
                return Err(SysError::Failed("tool path is not absolute".into()));
            }
            let mut child = Command::new(program)
                .args(args)
                .env_clear()
                .env("PATH", CHILD_PATH)
                .env("LC_ALL", "C")
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| map_err(&e))?;
            let deadline = Instant::now() + timeout;
            let out_rx = drain(child.stdout.take(), max);
            let err_rx = drain(child.stderr.take(), max);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SysError::Timeout);
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(map_err(&e));
                    }
                }
            };
            let collect = |rx: mpsc::Receiver<std::io::Result<Vec<u8>>>| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(remaining.max(Duration::from_millis(100))) {
                    Ok(Ok(buf)) if buf.len() > max => Err(SysError::TooLarge),
                    Ok(Ok(buf)) => Ok(buf),
                    Ok(Err(e)) => Err(map_err(&e)),
                    // A descendant still holds the pipe open, or there was no pipe.
                    Err(_) => Err(SysError::Timeout),
                }
            };
            let stdout = collect(out_rx)?;
            let stderr = collect(err_rx)?;
            Ok(Output {
                code: status.code(),
                stdout,
                stderr,
            })
        }

        fn operator_env(&self, var: OperatorVar) -> Option<String> {
            std::env::var(var.name()).ok()
        }

        fn probe_as(&self, target: &Target, probes: &[Probe]) -> Result<Vec<Answer>, String> {
            if self.euid() != 0 {
                return Err("probing as an agent account needs root".into());
            }
            probe::run_child(self, Path::new("/proc/self/exe"), target, probes)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn tools_run_with_a_cleared_environment_in_the_root_directory() {
            let out = LinuxSys
                .run(
                    Path::new("/bin/sh"),
                    &["-c", "env; pwd"],
                    4096,
                    Duration::from_secs(5),
                )
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let mut lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.pop(), Some("/"), "{text}");
            lines.retain(|l| {
                !l.starts_with("PWD=") && !l.starts_with("SHLVL=") && *l != "_=/usr/bin/env"
            });
            lines.sort_unstable();
            assert_eq!(
                lines,
                vec!["LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"],
                "{text}"
            );
        }

        #[test]
        fn stderr_is_kept_apart_from_stdout_and_bounded() {
            let out = LinuxSys
                .run(
                    Path::new("/bin/sh"),
                    &["-c", "echo out; echo err >&2"],
                    64,
                    Duration::from_secs(5),
                )
                .unwrap();
            assert_eq!(out.stdout, b"out\n");
            assert_eq!(out.stderr, b"err\n");
            let r = LinuxSys.run(
                Path::new("/bin/sh"),
                &[
                    "-c",
                    "i=0; while [ $i -lt 200 ]; do echo xxxxxxxxxx >&2; i=$((i+1)); done",
                ],
                1024,
                Duration::from_secs(5),
            );
            assert_eq!(r, Err(SysError::TooLarge));
        }

        #[test]
        fn an_exited_process_reads_as_not_found() {
            let e = std::io::Error::from_raw_os_error(rustix::io::Errno::SRCH.raw_os_error());
            assert_eq!(map_err(&e), SysError::NotFound);
        }

        #[test]
        fn a_relative_tool_path_is_refused() {
            assert!(LinuxSys
                .run(Path::new("sh"), &[], 16, Duration::from_secs(1))
                .is_err());
        }

        #[test]
        fn a_tool_past_its_deadline_is_killed() {
            let r = LinuxSys.run(
                Path::new("/bin/sh"),
                &["-c", "sleep 5"],
                16,
                Duration::from_millis(200),
            );
            assert_eq!(r, Err(SysError::Timeout));
        }

        #[test]
        fn tool_output_over_the_bound_is_refused() {
            let r = LinuxSys.run(
                Path::new("/bin/sh"),
                &[
                    "-c",
                    "i=0; while [ $i -lt 200 ]; do echo xxxxxxxxxx; i=$((i+1)); done",
                ],
                1024,
                Duration::from_secs(5),
            );
            assert_eq!(r, Err(SysError::TooLarge));
        }

        #[test]
        fn read_file_refuses_non_regular_files_and_large_files() {
            let dir = tempfile::tempdir().unwrap();
            assert_eq!(
                LinuxSys.read_file(dir.path(), 16),
                Err(SysError::NotRegular)
            );
            let f = dir.path().join("f");
            std::fs::write(&f, b"0123456789").unwrap();
            assert_eq!(LinuxSys.read_file(&f, 9), Err(SysError::TooLarge));
            assert_eq!(LinuxSys.read_file(&f, 10).unwrap(), b"0123456789");
            let l = dir.path().join("l");
            std::os::unix::fs::symlink(&f, &l).unwrap();
            assert_eq!(LinuxSys.read_file(&l, 16), Err(SysError::NotRegular));
            assert_eq!(
                LinuxSys.read_file(&dir.path().join("none"), 16),
                Err(SysError::NotFound)
            );
        }

        #[test]
        fn lstat_tells_sockets_fifos_and_hard_links_apart_and_stat_follows_links() {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("s.sock");
            let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            assert_eq!(LinuxSys.lstat(&sock).unwrap().kind, Kind::Socket);
            let fifo = dir.path().join("fifo");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            assert_eq!(LinuxSys.lstat(&fifo).unwrap().kind, Kind::Other);
            // A FIFO is refused before any open, so nothing blocks waiting for a writer.
            assert_eq!(LinuxSys.read_file(&fifo, 16), Err(SysError::NotRegular));
            let f = dir.path().join("f");
            std::fs::write(&f, b"x").unwrap();
            assert_eq!(LinuxSys.lstat(&f).unwrap().nlink, 1);
            std::fs::hard_link(&f, dir.path().join("g")).unwrap();
            assert_eq!(LinuxSys.lstat(&f).unwrap().nlink, 2);
            let l = dir.path().join("l");
            std::os::unix::fs::symlink(&f, &l).unwrap();
            let (lm, tm) = (LinuxSys.stat(&l).unwrap(), LinuxSys.lstat(&f).unwrap());
            assert_eq!((lm.dev, lm.ino, lm.kind), (tm.dev, tm.ino, Kind::File));
            assert_eq!(LinuxSys.lstat(&l).unwrap().kind, Kind::Symlink);
            // A directory is listed only as itself: a link to one is refused.
            let d = dir.path().join("d");
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("x"), b"").unwrap();
            assert_eq!(
                LinuxSys.read_dir(&d, 8).unwrap(),
                vec![std::ffi::OsString::from("x")]
            );
            let dl = dir.path().join("dl");
            std::os::unix::fs::symlink(&d, &dl).unwrap();
            assert!(LinuxSys.read_dir(&dl, 8).is_err());
            assert_eq!(LinuxSys.read_dir(&d, 0), Err(SysError::TooLarge));
        }

        #[test]
        fn read_dir_follows_no_link_at_any_level() {
            // real/sub listed through link/sub: the link is not the last component, and it is
            // refused all the same; the real path is listed.
            let dir = tempfile::tempdir().unwrap();
            let sub = dir.path().join("real").join("sub");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("x"), b"").unwrap();
            assert_eq!(
                LinuxSys.read_dir(&sub, 8).unwrap(),
                vec![std::ffi::OsString::from("x")]
            );
            std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
            let through = dir.path().join("link").join("sub");
            assert_eq!(LinuxSys.lstat(&through).unwrap().kind, Kind::Dir);
            assert!(LinuxSys.read_dir(&through, 8).is_err());
            // A relative path or one with `..` is not listed either.
            assert!(LinuxSys.read_dir(Path::new("relative/dir"), 8).is_err());
            assert!(LinuxSys
                .read_dir(&dir.path().join("real").join("..").join("real"), 8)
                .is_err());
        }

        #[test]
        fn read_file_follows_no_link_at_any_level() {
            let dir = tempfile::tempdir().unwrap();
            let real = dir.path().join("real");
            std::fs::create_dir(&real).unwrap();
            std::fs::write(real.join("f"), b"x").unwrap();
            assert_eq!(LinuxSys.read_file(&real.join("f"), 8).unwrap(), b"x");
            std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
            let through = dir.path().join("link").join("f");
            assert_eq!(LinuxSys.lstat(&through).unwrap().kind, Kind::File);
            assert!(LinuxSys.read_file(&through, 8).is_err());
            assert!(LinuxSys
                .read_file(&real.join("..").join("real").join("f"), 8)
                .is_err());
            // The doctor's own /proc entries stay readable: /proc/self is read as /proc/<pid>.
            let status = LinuxSys
                .read_file(Path::new("/proc/self/status"), 64 * 1024)
                .unwrap();
            assert!(String::from_utf8_lossy(&status).contains("Uid:"));
        }

        #[test]
        fn lstat_of_a_missing_path_creates_nothing() {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("missing-data-dir");
            assert_eq!(LinuxSys.lstat(&p), Err(SysError::NotFound));
            assert_eq!(LinuxSys.read_dir(&p, 8), Err(SysError::NotFound));
            assert!(!p.exists());
        }
    }
}

#[cfg(test)]
pub use fake::FakeSys;

#[cfg(test)]
mod fake {
    use std::{
        cell::RefCell,
        collections::BTreeMap,
        ffi::OsString,
        path::{Path, PathBuf},
        time::Duration,
    };

    use super::{Kind, Meta, OperatorVar, Output, Sys, SysError};
    use crate::doctor::probe::{classify, Access, Answer, Probe, Target};

    #[derive(Clone, Debug)]
    pub enum FakeNode {
        File { meta: Meta, content: Vec<u8> },
        Dir { meta: Meta },
        Link { meta: Meta, target: PathBuf },
    }

    impl FakeNode {
        fn meta(&self) -> Meta {
            match self {
                FakeNode::File { meta, .. }
                | FakeNode::Dir { meta }
                | FakeNode::Link { meta, .. } => *meta,
            }
        }
    }

    /// An in-memory host. Unknown paths are `NotFound`; `errors` forces an error for a path;
    /// `fail_everything` makes every call fail, which must never produce a PASS.
    #[derive(Default)]
    pub struct FakeSys {
        pub euid: u32,
        pub nodes: BTreeMap<PathBuf, FakeNode>,
        pub errors: BTreeMap<PathBuf, SysError>,
        pub runs: BTreeMap<String, Result<Output, SysError>>,
        pub env: BTreeMap<&'static str, String>,
        pub fail_everything: bool,
        /// Every call fails with this error (after `fail_everything`).
        pub fail_with: Option<SysError>,
        /// Emulates `/usr/bin/getent` and `/usr/bin/id` from passwd and group text.
        pub nss: Option<(String, String)>,
        pub calls: RefCell<Vec<String>>,
        /// Every path any call asked about, present or not.
        pub seen: RefCell<std::collections::BTreeSet<PathBuf>>,
        pub next_ino: u64,
        /// Raw probe results (`Err(errno)`), classified by the real errno table. A probe with
        /// no entry answers EIO, which is not an answer.
        pub probe_raw: BTreeMap<(PathBuf, Access), Result<(), i32>>,
        /// Makes every probe run fail as a whole, as a misbehaving child would.
        pub probe_failure: Option<String>,
        pub probe_targets: RefCell<Vec<Target>>,
        pub probes_asked: RefCell<Vec<Probe>>,
    }

    impl FakeSys {
        fn meta(&mut self, kind: Kind, uid: u32, gid: u32, mode: u32) -> Meta {
            self.next_ino += 1;
            Meta {
                kind,
                uid,
                gid,
                mode,
                dev: 1,
                ino: self.next_ino,
                nlink: 1,
            }
        }

        pub fn dir(&mut self, path: &str, uid: u32, gid: u32, mode: u32) -> &mut Self {
            let meta = self.meta(Kind::Dir, uid, gid, mode);
            self.nodes
                .insert(PathBuf::from(path), FakeNode::Dir { meta });
            self
        }

        pub fn file(
            &mut self,
            path: &str,
            uid: u32,
            gid: u32,
            mode: u32,
            content: &str,
        ) -> &mut Self {
            let meta = self.meta(Kind::File, uid, gid, mode);
            self.nodes.insert(
                PathBuf::from(path),
                FakeNode::File {
                    meta,
                    content: content.as_bytes().to_vec(),
                },
            );
            self
        }

        /// A Unix socket: `lstat` shows `Kind::Socket`; it cannot be read.
        pub fn socket(&mut self, path: &str, uid: u32, gid: u32, mode: u32) -> &mut Self {
            let meta = self.meta(Kind::Socket, uid, gid, mode);
            self.nodes.insert(
                PathBuf::from(path),
                FakeNode::File {
                    meta,
                    content: Vec::new(),
                },
            );
            self
        }

        /// Sets the hard-link count of an existing node.
        pub fn nlink(&mut self, path: &str, n: u64) -> &mut Self {
            if let Some(node) = self.nodes.get_mut(Path::new(path)) {
                match node {
                    FakeNode::File { meta, .. }
                    | FakeNode::Dir { meta }
                    | FakeNode::Link { meta, .. } => meta.nlink = n,
                }
            }
            self
        }

        /// Sets the device and inode of an existing node (to describe a real file).
        pub fn identity(&mut self, path: &str, dev: u64, ino: u64) -> &mut Self {
            if let Some(node) = self.nodes.get_mut(Path::new(path)) {
                match node {
                    FakeNode::File { meta, .. }
                    | FakeNode::Dir { meta }
                    | FakeNode::Link { meta, .. } => {
                        meta.dev = dev;
                        meta.ino = ino;
                    }
                }
            }
            self
        }

        /// A FIFO or device node: `lstat` shows `Kind::Other`; it cannot be read.
        pub fn special(&mut self, path: &str, uid: u32, gid: u32, mode: u32) -> &mut Self {
            let meta = self.meta(Kind::Other, uid, gid, mode);
            self.nodes.insert(
                PathBuf::from(path),
                FakeNode::File {
                    meta,
                    content: Vec::new(),
                },
            );
            self
        }

        pub fn link(&mut self, path: &str, uid: u32, target: &str) -> &mut Self {
            let meta = self.meta(Kind::Symlink, uid, uid, 0o777);
            self.nodes.insert(
                PathBuf::from(path),
                FakeNode::Link {
                    meta,
                    target: PathBuf::from(target),
                },
            );
            self
        }

        pub fn probe(&mut self, path: &str, access: Access, raw: Result<(), i32>) -> &mut Self {
            self.probe_raw.insert((PathBuf::from(path), access), raw);
            self
        }

        pub fn remove(&mut self, path: &str) -> &mut Self {
            self.nodes.remove(Path::new(path));
            self
        }

        pub fn error(&mut self, path: &str, e: SysError) -> &mut Self {
            self.errors.insert(PathBuf::from(path), e);
            self
        }

        pub fn run_ok(&mut self, cmd: &str, code: i32, stdout: &str) -> &mut Self {
            self.runs.insert(
                cmd.to_string(),
                Ok(Output {
                    code: Some(code),
                    stdout: stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                }),
            );
            self
        }

        pub fn run_full(&mut self, cmd: &str, out: Output) -> &mut Self {
            self.runs.insert(cmd.to_string(), Ok(out));
            self
        }

        pub fn run_err(&mut self, cmd: &str, e: SysError) -> &mut Self {
            self.runs.insert(cmd.to_string(), Err(e));
            self
        }

        fn node(&self, path: &Path) -> Result<&FakeNode, SysError> {
            self.seen.borrow_mut().insert(path.to_path_buf());
            if self.fail_everything {
                return Err(SysError::Failed("fake: everything fails".into()));
            }
            if let Some(e) = &self.fail_with {
                return Err(e.clone());
            }
            if let Some(e) = self.errors.get(path) {
                return Err(e.clone());
            }
            self.nodes.get(path).ok_or(SysError::NotFound)
        }
    }

    impl Sys for FakeSys {
        fn euid(&self) -> u32 {
            self.euid
        }

        fn lstat(&self, path: &Path) -> Result<Meta, SysError> {
            self.node(path).map(FakeNode::meta)
        }

        fn stat(&self, path: &Path) -> Result<Meta, SysError> {
            let mut p = path.to_path_buf();
            for _ in 0..40 {
                match self.node(&p)? {
                    FakeNode::Link { target, .. } => {
                        p = match p.parent() {
                            Some(dir) if target.is_relative() => dir.join(target),
                            _ => target.clone(),
                        }
                    }
                    other => return Ok(other.meta()),
                }
            }
            Err(SysError::Failed("fake: too many links".into()))
        }

        fn read_link(&self, path: &Path) -> Result<PathBuf, SysError> {
            match self.node(path)? {
                FakeNode::Link { target, .. } => Ok(target.clone()),
                _ => Err(SysError::Failed("not a link".into())),
            }
        }

        fn read_file(&self, path: &Path, max: usize) -> Result<Vec<u8>, SysError> {
            match self.node(path)? {
                FakeNode::File { meta, .. } if meta.kind != Kind::File => Err(SysError::NotRegular),
                FakeNode::File { content, .. } if content.len() > max => Err(SysError::TooLarge),
                FakeNode::File { content, .. } => Ok(content.clone()),
                _ => Err(SysError::NotRegular),
            }
        }

        fn read_dir(&self, path: &Path, max: usize) -> Result<Vec<OsString>, SysError> {
            match self.node(path)? {
                FakeNode::Dir { meta } if meta.kind == Kind::Dir => {}
                _ => return Err(SysError::Failed("not a directory".into())),
            }
            let names: Vec<OsString> = self
                .nodes
                .keys()
                .filter(|p| p.parent() == Some(path) && p.as_path() != path)
                .filter_map(|p| p.file_name().map(|n| n.to_os_string()))
                .collect();
            if names.len() > max {
                return Err(SysError::TooLarge);
            }
            Ok(names)
        }

        fn run(
            &self,
            program: &Path,
            args: &[&str],
            _max: usize,
            _timeout: Duration,
        ) -> Result<Output, SysError> {
            let mut key = program.display().to_string();
            for a in args {
                key.push(' ');
                key.push_str(a);
            }
            self.calls.borrow_mut().push(key.clone());
            if self.fail_everything {
                return Err(SysError::Failed("fake: everything fails".into()));
            }
            if let Some(e) = &self.fail_with {
                return Err(e.clone());
            }
            if let Some(r) = self.runs.get(&key) {
                return r.clone();
            }
            if let Some((passwd, group)) = &self.nss {
                if let Some(out) = emulate_nss(passwd, group, &program.display().to_string(), args)
                {
                    return Ok(out);
                }
            }
            Err(SysError::Failed(format!("fake: no answer for {key}")))
        }

        fn operator_env(&self, var: OperatorVar) -> Option<String> {
            if self.fail_everything || self.fail_with.is_some() {
                return None;
            }
            self.env.get(var.name()).cloned()
        }

        fn probe_as(&self, target: &Target, probes: &[Probe]) -> Result<Vec<Answer>, String> {
            self.probe_targets.borrow_mut().push(target.clone());
            self.probes_asked
                .borrow_mut()
                .extend(probes.iter().cloned());
            if self.fail_everything {
                return Err("fake: everything fails".into());
            }
            if let Some(e) = &self.fail_with {
                return Err(format!("fake: {}", e.describe()));
            }
            if let Some(e) = &self.probe_failure {
                return Err(e.clone());
            }
            Ok(probes
                .iter()
                .map(|p| {
                    let raw = self
                        .probe_raw
                        .get(&(p.path.clone(), p.access))
                        .cloned()
                        .unwrap_or(Err(5));
                    classify(p.access, raw)
                })
                .collect())
        }
    }

    fn out(code: i32, s: String) -> Output {
        Output {
            code: Some(code),
            stdout: s.into_bytes(),
            stderr: Vec::new(),
        }
    }

    /// `getent passwd|group [-- key]` and `id -G -- name` over colon-separated text.
    fn emulate_nss(passwd: &str, group: &str, program: &str, args: &[&str]) -> Option<Output> {
        let find = |text: &str, key: &str| -> Option<String> {
            text.lines()
                .find(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    // getent reads a key in digits as an id, never as a name.
                    let by_id = key.bytes().all(|b| b.is_ascii_digit());
                    f.len() > 2 && if by_id { f[2] == key } else { f[0] == key }
                })
                .map(|l| format!("{l}\n"))
        };
        match (program, args) {
            ("/usr/bin/getent", ["passwd"]) => Some(out(0, passwd.to_string())),
            ("/usr/bin/getent", ["group"]) => Some(out(0, group.to_string())),
            ("/usr/bin/getent", [db, "--", key]) => {
                let text = if *db == "passwd" { passwd } else { group };
                Some(find(text, key).map_or_else(|| out(2, String::new()), |l| out(0, l)))
            }
            ("/usr/bin/id", ["-G", "--", name]) => {
                let pw = passwd.lines().find(|l| l.split(':').next() == Some(*name));
                let Some(pw) = pw else {
                    return Some(out(1, String::new()));
                };
                let mut gids = vec![pw.split(':').nth(3).unwrap_or("").to_string()];
                for g in group.lines() {
                    let f: Vec<&str> = g.split(':').collect();
                    if f.len() > 3
                        && f[3].split(',').any(|m| m == *name)
                        && !gids.contains(&f[2].to_string())
                    {
                        gids.push(f[2].to_string());
                    }
                }
                Some(out(0, format!("{}\n", gids.join(" "))))
            }
            _ => None,
        }
    }
}
