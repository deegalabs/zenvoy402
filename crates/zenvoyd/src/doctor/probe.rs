//! The probe engine, parent side (ADR-0028).
//!
//! An agent's access is observed by a separate child process: the doctor binary re-executed
//! from `/proc/self/exe` as a hidden subcommand (`probe_child.rs`), with an empty environment,
//! cwd `/`, no terminal and pipes only. The child switches to the agent's credentials while it
//! has one thread, checks itself, and waits. This side then checks the child from outside,
//! before the probes and again before it accepts the answers. Any anomaly (a credential
//! mismatch, a stopped or traced child, a controlling terminal, a child that dies, times out or
//! answers something this side does not parse) is an error, and every probe check that depends
//! on the run is NOT CHECKED.
//!
//! The errno table lives here and only here: only EACCES is a denial (EROFS too, for write
//! probes); success is "allowed"; anything else is not an answer.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

// The child counter is only read by tests and only bumped by the Linux probe child.
#[cfg(any(test, target_os = "linux"))]
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    accounts::parse_proc_status,
    sys::{Sys, SysError},
};

/// The system setting read before every probe child is created (ADR-0028, decision 24).
pub const SUID_DUMPABLE: &str = "/proc/sys/fs/suid_dumpable";
/// The reason code every probe check carries when that precondition refuses.
pub const PRECONDITION_CODE: &str = "precondition_suid_dumpable";

/// Probe children created by this process (the root test reads it).
#[cfg(any(test, target_os = "linux"))]
static CHILDREN_STARTED: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
pub fn children_started() -> usize {
    CHILDREN_STARTED.load(Ordering::SeqCst)
}

fn short(s: &str) -> String {
    s.chars().take(200).collect()
}

/// The precondition's decision: the content of `fs.suid_dumpable` must be exactly `0` or `2`, with or
/// without one trailing newline. Anything else, and any read error, refuses.
pub fn suid_dumpable_ok(read: &Result<Vec<u8>, SysError>) -> Result<(), String> {
    let bytes = match read {
        Ok(b) => b,
        Err(e) => {
            return Err(format!(
                "{SUID_DUMPABLE} (fs.suid_dumpable) could not be read: {}; no probe was run",
                e.describe()
            ))
        }
    };
    let value = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if value == b"0" || value == b"2" {
        return Ok(());
    }
    Err(format!(
        "fs.suid_dumpable is '{}', not 0 or 2; no probe was run",
        short(&String::from_utf8_lossy(bytes))
    ))
}

/// The precondition's read: bounded, through `Sys`, before every probe child is created.
pub fn precondition(sys: &dyn Sys) -> Result<(), String> {
    suid_dumpable_ok(&sys.read_file(Path::new(SUID_DUMPABLE), 16))
}

/// The observed value, for the Facts block.
pub fn suid_dumpable_fact(sys: &dyn Sys) -> String {
    match sys.read_file(Path::new(SUID_DUMPABLE), 16) {
        Ok(b) => short(String::from_utf8_lossy(&b).trim_end()),
        Err(e) => format!("not read: {}", e.describe()),
    }
}

/// How long one probe child may take, from spawn to exit.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(20);
/// Bounds on what crosses the pipes.
pub const MAX_PROBES: usize = 4096;
pub const MAX_LINE: usize = 1 << 20;

/// Linux errno values the table names (asm-generic/errno-base.h).
const EACCES: i32 = 13;
const EROFS: i32 = 30;

/// What a probe asks. `OpenRead` is a read-only open that does not follow a final link, does
/// not block and does not take a terminal; it is planned only for regular files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Read,
    Write,
    Exec,
    OpenRead,
}

impl Access {
    fn wire(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
            Access::Exec => "exec",
            Access::OpenRead => "open_read",
        }
    }

    fn from_wire(s: &str) -> Option<Access> {
        match s {
            "read" => Some(Access::Read),
            "write" => Some(Access::Write),
            "exec" => Some(Access::Exec),
            "open_read" => Some(Access::OpenRead),
            _ => None,
        }
    }

    /// The verb used in check reasons ("the agent can <verb> <path>").
    pub fn verb(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
            Access::Exec => "search or execute",
            Access::OpenRead => "open for reading",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Probe {
    pub path: PathBuf,
    pub access: Access,
}

impl Probe {
    pub fn new(path: impl Into<PathBuf>, access: Access) -> Probe {
        Probe {
            path: path.into(),
            access,
        }
    }
}

/// A classified probe answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Allowed,
    /// A denial in the errno table, with the errno's name.
    Denied(&'static str),
    /// Not an answer: any other errno, named.
    Other(String),
}

/// The credentials a probe child must run with. `groups` is the full supplementary list
/// (the primary gid included, as `initgroups` sets it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

pub fn errno_name(n: i32) -> String {
    let name = match n {
        1 => "EPERM",
        2 => "ENOENT",
        5 => "EIO",
        6 => "ENXIO",
        13 => "EACCES",
        16 => "EBUSY",
        20 => "ENOTDIR",
        21 => "EISDIR",
        22 => "EINVAL",
        26 => "ETXTBSY",
        30 => "EROFS",
        36 => "ENAMETOOLONG",
        40 => "ELOOP",
        95 => "EOPNOTSUPP",
        _ => return format!("errno {n}"),
    };
    name.to_string()
}

/// The errno table (ADR-0028). Read, list, exec and open probes: only EACCES is a denial.
/// Write probes: EACCES or EROFS. Success is "allowed". Everything else (EPERM, ENOENT, ELOOP,
/// EINVAL, EIO, any unknown errno) is not an answer.
pub fn classify(access: Access, raw: Result<(), i32>) -> Answer {
    match raw {
        Ok(()) => Answer::Allowed,
        Err(EACCES) => Answer::Denied("EACCES"),
        Err(EROFS) if access == Access::Write => Answer::Denied("EROFS"),
        Err(n) => Answer::Other(errno_name(n)),
    }
}

// ---- wire format (JSON lines) ----

fn ids(v: &serde_json::Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}

/// The first line the parent writes: the target credentials and the probes.
pub fn spec_line(target: &Target, probes: &[Probe]) -> Result<String, String> {
    if probes.len() > MAX_PROBES {
        return Err(format!("more than {MAX_PROBES} probes"));
    }
    let mut list = Vec::with_capacity(probes.len());
    for p in probes {
        let path = p
            .path
            .to_str()
            .ok_or_else(|| "a probe path is not UTF-8".to_string())?;
        list.push(serde_json::json!({ "path": path, "access": p.access.wire() }));
    }
    let v = serde_json::json!({
        "uid": target.uid,
        "gid": target.gid,
        "groups": target.groups,
        "probes": list,
    });
    serde_json::to_string(&v).map_err(|e| format!("spec: {e}"))
}

pub fn parse_spec(line: &str) -> Result<(Target, Vec<Probe>), String> {
    let v: serde_json::Value =
        serde_json::from_str(line.trim_end()).map_err(|_| "spec is not JSON".to_string())?;
    let uid = ids(&v["uid"]).ok_or("spec: uid")?;
    let gid = ids(&v["gid"]).ok_or("spec: gid")?;
    let groups = v["groups"]
        .as_array()
        .ok_or("spec: groups")?
        .iter()
        .map(|g| ids(g).ok_or("spec: group"))
        .collect::<Result<Vec<u32>, &str>>()?;
    let list = v["probes"].as_array().ok_or("spec: probes")?;
    if list.len() > MAX_PROBES {
        return Err("spec: too many probes".into());
    }
    let mut probes = Vec::with_capacity(list.len());
    for p in list {
        let path = p["path"].as_str().ok_or("spec: probe path")?;
        if !path.starts_with('/') || path.contains('\0') {
            return Err("spec: probe path is not absolute".into());
        }
        let access = p["access"]
            .as_str()
            .and_then(Access::from_wire)
            .ok_or("spec: probe access")?;
        probes.push(Probe::new(path, access));
    }
    Ok((Target { uid, gid, groups }, probes))
}

pub const SWITCHED: &str = r#"{"state":"switched"}"#;
pub const GO: &str = "go";

pub fn refused_line(reason: &str) -> String {
    serde_json::json!({ "state": "refused", "reason": reason }).to_string()
}

/// The child's answer line: one entry per probe, in order.
pub fn results_line(raw: &[Result<(), i32>]) -> String {
    let list: Vec<serde_json::Value> = raw
        .iter()
        .map(|r| match r {
            Ok(()) => serde_json::json!({ "ok": true }),
            Err(n) => serde_json::json!({ "errno": n }),
        })
        .collect();
    serde_json::json!({ "state": "done", "results": list }).to_string()
}

fn state_of(line: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(line.trim_end())
        .map_err(|_| "the probe child sent a line that is not JSON".to_string())
}

/// The child's first line: `Ok(())` when it switched, the child's own reason otherwise.
pub fn parse_hello(line: &str) -> Result<(), String> {
    let v = state_of(line)?;
    match v["state"].as_str() {
        Some("switched") if v.as_object().is_some_and(|o| o.len() == 1) => Ok(()),
        Some("refused") => Err(format!(
            "the probe child refused: {}",
            short(v["reason"].as_str().unwrap_or("no reason given"))
        )),
        _ => Err("the probe child sent an unexpected first line".into()),
    }
}

/// The child's answers, classified by the errno table; exactly one per probe.
pub fn parse_answers(line: &str, probes: &[Probe]) -> Result<Vec<Answer>, String> {
    let v = state_of(line)?;
    if v["state"].as_str() != Some("done") {
        return Err("the probe child did not send its answers".into());
    }
    let list = v["results"]
        .as_array()
        .ok_or("the probe child's answers are not a list")?;
    if list.len() != probes.len() {
        return Err(format!(
            "the probe child sent {} answers for {} probes",
            list.len(),
            probes.len()
        ));
    }
    let mut out = Vec::with_capacity(list.len());
    for (r, p) in list.iter().zip(probes) {
        let raw = if r["ok"].as_bool() == Some(true) && r.as_object().is_some_and(|o| o.len() == 1)
        {
            Ok(())
        } else {
            match r["errno"].as_i64().and_then(|n| i32::try_from(n).ok()) {
                Some(n) if n > 0 && r.as_object().is_some_and(|o| o.len() == 1) => Err(n),
                _ => return Err("the probe child sent an answer this side does not parse".into()),
            }
        };
        out.push(classify(p.access, raw));
    }
    Ok(out)
}

// ---- the credential check (child self-check and parent outside check) ----

/// `/proc/<pid>/status` of a probe child must show: all four `Uid:` and all four `Gid:` fields
/// equal to the target's, `Groups:` equal to the target's list as a set, `CapPrm`, `CapEff`
/// and `CapAmb` zero, `Threads: 1`, `TracerPid: 0`, and a state that is neither stopped,
/// traced, zombie nor dead. The child runs this on itself after the switch; the parent runs it
/// from outside before and after the probes.
pub fn credentials_match(status: &str, target: &Target) -> Result<(), String> {
    let st = parse_proc_status(status).ok_or("status not understood")?;
    if st.uids.iter().any(|u| *u != target.uid) {
        return Err(format!(
            "uid fields {:?}, expected {} in all four",
            st.uids, target.uid
        ));
    }
    if st.gids.iter().any(|g| *g != target.gid) {
        return Err(format!(
            "gid fields {:?}, expected {} in all four",
            st.gids, target.gid
        ));
    }
    let have: BTreeSet<u32> = st.groups.iter().copied().collect();
    let want: BTreeSet<u32> = target.groups.iter().copied().collect();
    if have != want {
        return Err(format!("groups {have:?}, expected {want:?}"));
    }
    if st.caps_nonzero {
        return Err("a permitted, effective or ambient capability is set".into());
    }
    match st.threads {
        Some(1) => {}
        Some(n) => return Err(format!("{n} threads, expected 1")),
        None => return Err("no Threads line".into()),
    }
    match st.tracer_pid {
        Some(0) => {}
        Some(p) => return Err(format!("traced by pid {p}")),
        None => return Err("no TracerPid line".into()),
    }
    match st.state {
        Some('R' | 'S' | 'D') => Ok(()),
        Some(c) => Err(format!("process state {c}")),
        None => Err("no State line".into()),
    }
}

/// From `/proc/<pid>/stat`: (pid, session id, controlling terminal number).
pub fn parse_stat(stat: &str) -> Option<(i64, i64, i64)> {
    let (head, rest) = stat.rsplit_once(')')?;
    let pid = head.split_once(" (")?.0.trim().parse().ok()?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let session = f.get(3)?.parse().ok()?;
    let tty = f.get(4)?.parse().ok()?;
    Some((pid, session, tty))
}

/// The child leads its own session and has no controlling terminal.
pub fn session_ok(stat: &str) -> Result<(), String> {
    let (pid, session, tty) = parse_stat(stat).ok_or("stat not understood")?;
    if session != pid {
        return Err(format!("session {session} is not its own ({pid})"));
    }
    if tty != 0 {
        return Err("it has a controlling terminal".into());
    }
    Ok(())
}

// ---- the engine ----

/// What the engine needs from a running probe child. `RealChild` is the process; tests use a
/// scripted fake.
pub trait ChildIo {
    fn send(&mut self, line: &str) -> Result<(), String>;
    /// The next line from the child, or an error at `until`.
    fn recv(&mut self, until: Instant) -> Result<String, String>;
    /// `/proc/<child>/status`, read from outside, with the uid and gid that own it, taken by
    /// `fstat` from the same open handle.
    fn status(&mut self) -> Result<(String, u32, u32), String>;
    /// `/proc/<child>/stat`, read from outside.
    fn stat(&mut self) -> Result<String, String>;
    /// Closes the child's stdin and waits for it until `until`: its exit code, `None` for a
    /// signal.
    fn finish(&mut self, until: Instant) -> Result<Option<i32>, String>;
    /// After the child exited: `Ok` only when its output ends with no further line.
    fn end(&mut self, until: Instant) -> Result<(), String>;
    fn kill(&mut self);
}

fn check_child(io: &mut dyn ChildIo, target: &Target) -> Result<(), String> {
    let (status, uid, gid) = io.status()?;
    credentials_match(&status, target)?;
    // While the content shows the agent's ids, the entry must stay owned by root (ADR-0028,
    // decision 25).
    if (uid, gid) != (0, 0) {
        return Err(format!("its status entry is owned by {uid}:{gid}, not 0:0"));
    }
    session_ok(&io.stat()?)
}

fn drive_inner(
    io: &mut dyn ChildIo,
    target: &Target,
    probes: &[Probe],
    until: Instant,
) -> Result<Vec<Answer>, String> {
    io.send(&spec_line(target, probes)?)?;
    parse_hello(&io.recv(until)?)?;
    check_child(io, target).map_err(|e| format!("probe child before the probes: {e}"))?;
    io.send(GO)?;
    let answers = parse_answers(&io.recv(until)?, probes)?;
    check_child(io, target).map_err(|e| format!("probe child after the probes: {e}"))?;
    match io.finish(until)? {
        Some(0) => {}
        Some(c) => return Err(format!("the probe child exited with {c}")),
        None => return Err("the probe child was killed by a signal".into()),
    }
    // Nothing after the answer line (ADR-0028, decision 26).
    io.end(until)?;
    Ok(answers)
}

/// Runs `probes` through a started child. Any error kills the child.
pub fn drive(
    io: &mut dyn ChildIo,
    target: &Target,
    probes: &[Probe],
    until: Instant,
) -> Result<Vec<Answer>, String> {
    let r = drive_inner(io, target, probes, until);
    if r.is_err() {
        io.kill();
    }
    r
}

/// The only way a probe child is created: the precondition first, then the child, then
/// the engine. `exe` is `/proc/self/exe` in production; the root test passes the built binary.
#[cfg(target_os = "linux")]
pub fn run_child(
    sys: &dyn Sys,
    exe: &Path,
    target: &Target,
    probes: &[Probe],
) -> Result<Vec<Answer>, String> {
    precondition(sys)?;
    CHILDREN_STARTED.fetch_add(1, Ordering::SeqCst);
    let mut child = real::RealChild::spawn(exe)?;
    drive(&mut child, target, probes, Instant::now() + PROBE_DEADLINE)
}

#[cfg(target_os = "linux")]
mod real {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        path::Path,
        process::{Child, ChildStdin, Command, Stdio},
        sync::mpsc,
        time::{Duration, Instant},
    };

    use std::os::unix::fs::MetadataExt;

    use super::{ChildIo, MAX_LINE};

    enum Msg {
        Line(String),
        Eof,
        Fail(String),
    }

    /// A probe child: `<exe> doctor --probe-child` with an empty environment, cwd `/`, stdin
    /// and stdout as pipes and stderr discarded. The `Child` is kept until it is reaped, so its
    /// pid cannot be reused while `/proc/<pid>` is read.
    pub(super) struct RealChild {
        child: Child,
        pid: u32,
        stdin: Option<ChildStdin>,
        lines: mpsc::Receiver<Msg>,
        reaped: bool,
    }

    /// Reads a `/proc` entry and the owner of the open handle (`fstat`).
    fn read_bounded(path: &str) -> Result<(String, u32, u32), String> {
        let f = std::fs::File::open(path).map_err(|e| format!("{path}: {}", e.kind()))?;
        let meta = f.metadata().map_err(|e| format!("{path}: {}", e.kind()))?;
        let mut buf = Vec::new();
        f.take(64 * 1024)
            .read_to_end(&mut buf)
            .map_err(|e| format!("{path}: {}", e.kind()))?;
        Ok((
            String::from_utf8_lossy(&buf).into_owned(),
            meta.uid(),
            meta.gid(),
        ))
    }

    impl RealChild {
        /// Private on purpose: only `run_child` creates a child.
        pub(super) fn spawn(exe: &Path) -> Result<RealChild, String> {
            let mut child = Command::new(exe)
                .args(["doctor", "--probe-child"])
                .env_clear()
                .current_dir("/")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("cannot start the probe child: {}", e.kind()))?;
            let pid = child.id();
            let stdin = child.stdin.take();
            let (tx, rx) = mpsc::channel();
            match child.stdout.take() {
                Some(out) => {
                    std::thread::spawn(move || {
                        let mut reader = BufReader::new(out.take(MAX_LINE as u64 * 2));
                        loop {
                            let mut line = String::new();
                            let m = match reader.read_line(&mut line) {
                                Ok(0) => Msg::Eof,
                                Ok(_) => Msg::Line(line),
                                Err(e) => {
                                    Msg::Fail(format!("reading the probe child: {}", e.kind()))
                                }
                            };
                            let end = !matches!(m, Msg::Line(_));
                            if tx.send(m).is_err() || end {
                                break;
                            }
                        }
                    });
                }
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("the probe child has no output pipe".into());
                }
            }
            Ok(RealChild {
                child,
                pid,
                stdin,
                lines: rx,
                reaped: false,
            })
        }
    }

    impl ChildIo for RealChild {
        fn send(&mut self, line: &str) -> Result<(), String> {
            let stdin = self
                .stdin
                .as_mut()
                .ok_or("the probe child's input is closed")?;
            stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("writing to the probe child: {}", e.kind()))
        }

        fn recv(&mut self, until: Instant) -> Result<String, String> {
            let wait = until.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(wait) {
                Ok(Msg::Line(line)) if line.len() <= MAX_LINE => Ok(line),
                Ok(Msg::Line(_)) => Err("the probe child sent a line over the bound".into()),
                Ok(Msg::Eof) => Err("the probe child closed its output".into()),
                Ok(Msg::Fail(e)) => Err(e),
                Err(_) => Err("the probe child did not answer before the deadline".into()),
            }
        }

        fn end(&mut self, until: Instant) -> Result<(), String> {
            let wait = until.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(wait) {
                Ok(Msg::Eof) => Ok(()),
                Ok(Msg::Line(_)) => Err("the probe child sent more after its answers".into()),
                Ok(Msg::Fail(e)) => Err(e),
                Err(_) => Err("the probe child's output did not end before the deadline".into()),
            }
        }

        fn status(&mut self) -> Result<(String, u32, u32), String> {
            read_bounded(&format!("/proc/{}/status", self.pid))
        }

        fn stat(&mut self) -> Result<String, String> {
            read_bounded(&format!("/proc/{}/stat", self.pid)).map(|(s, _, _)| s)
        }

        fn finish(&mut self, until: Instant) -> Result<Option<i32>, String> {
            drop(self.stdin.take());
            loop {
                match self.child.try_wait() {
                    Ok(Some(status)) => {
                        self.reaped = true;
                        return Ok(status.code());
                    }
                    Ok(None) if Instant::now() >= until => {
                        self.kill();
                        return Err("the probe child did not exit before the deadline".into());
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    Err(e) => {
                        self.kill();
                        return Err(format!("waiting for the probe child: {}", e.kind()));
                    }
                }
            }
        }

        fn kill(&mut self) {
            if !self.reaped {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.reaped = true;
            }
        }
    }

    impl Drop for RealChild {
        fn drop(&mut self) {
            self.kill();
        }
    }
}

#[cfg(test)]
mod tests;
