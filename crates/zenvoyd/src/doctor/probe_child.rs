//! The probe child (ADR-0028): the only doctor code that changes privilege.
//!
//! Entered as `zenvoyd doctor --probe-child`, re-executed by the doctor from `/proc/self/exe`
//! with an empty environment, cwd `/`, stdin and stdout as pipes and stderr discarded. It is
//! dispatched before anything starts a thread. Sequence:
//!
//! 1. Refuse unless `/proc/self/status` shows exactly one thread.
//! 2. Start a new session (no controlling terminal).
//! 3. Read the spec line (target credentials and probes) from stdin. Refuse uid 0 and gid 0.
//! 4. Set the supplementary groups, then real/effective/saved gid, then real/effective/saved
//!    uid, with the raw per-thread calls (the process has one thread, so that is the process).
//! 5. Check itself with the same rule the parent applies from outside, and read its process
//!    attribute (R2 of the security review), again before it writes the answers.
//! 6. Write "switched", then wait for the parent's go-ahead (the parent checks this process
//!    from outside in between).
//! 7. Run the probes, write the raw answers, and wait for the parent to close stdin.
//!
//! Any failure writes one "refused" line with the reason and exits non-zero. It never prints
//! anything else, and it never execs.

use std::io::{BufRead, Read, Write};

use rustix::{
    fs::{Access as FsAccess, Mode, OFlags},
    process::{dumpable_behavior, DumpableBehavior, Gid, Uid},
    thread::{set_thread_groups, set_thread_res_gid, set_thread_res_uid},
};

use super::probe::{
    credentials_match, errno_name, parse_spec, refused_line, results_line, Access, Probe, GO,
    MAX_LINE, SWITCHED,
};
use super::{EXIT_INTERNAL, EXIT_OK};

fn errno(e: rustix::io::Errno) -> String {
    errno_name(e.raw_os_error())
}

/// R2: the process attribute read from inside must be "not dumpable" or "readable only by
/// root"; "dumpable" or a failed read refuses.
pub fn dumpable_ok(r: Result<DumpableBehavior, rustix::io::Errno>) -> Result<(), String> {
    match r {
        Ok(DumpableBehavior::NotDumpable | DumpableBehavior::DumpableReadableOnlyByRoot) => Ok(()),
        Ok(DumpableBehavior::Dumpable) => {
            Err("the process attribute reads as dumpable after the switch".into())
        }
        Err(e) => Err(format!(
            "the process attribute could not be read: {}",
            errno(e)
        )),
    }
}

fn read_status() -> Result<String, String> {
    let f = std::fs::File::open("/proc/self/status")
        .map_err(|e| format!("/proc/self/status: {}", e.kind()))?;
    let mut buf = Vec::new();
    f.take(64 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| format!("/proc/self/status: {}", e.kind()))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn threads(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
}

fn read_line(input: &mut dyn BufRead, max: usize) -> Result<String, String> {
    let mut line = String::new();
    let n = (&mut *input)
        .take(max as u64 + 1)
        .read_line(&mut line)
        .map_err(|e| format!("reading the parent: {}", e.kind()))?;
    if n == 0 {
        return Err("the parent closed the pipe".into());
    }
    if n > max || !line.ends_with('\n') {
        return Err("a line from the parent is over the bound".into());
    }
    Ok(line)
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), String> {
    out.write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| format!("writing to the parent: {}", e.kind()))
}

/// One probe, with the child's current credentials. `Read`/`Write`/`Exec` use access(2),
/// which checks the real ids; the child's real, effective and saved ids are all the target's.
fn run_probe(p: &Probe) -> Result<(), i32> {
    let r = match p.access {
        Access::Read => rustix::fs::access(&p.path, FsAccess::READ_OK),
        Access::Write => rustix::fs::access(&p.path, FsAccess::WRITE_OK),
        Access::Exec => rustix::fs::access(&p.path, FsAccess::EXEC_OK),
        Access::OpenRead => rustix::fs::open(
            &p.path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(drop),
    };
    r.map_err(|e| e.raw_os_error())
}

fn child(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<(), String> {
    match threads(&read_status()?) {
        Some(1) => {}
        other => {
            return Err(format!(
                "expected one thread before the switch, saw {other:?}"
            ))
        }
    }
    rustix::process::setsid().map_err(|e| format!("cannot start a new session: {}", errno(e)))?;
    let (target, probes) = parse_spec(&read_line(input, MAX_LINE)?)?;
    if target.uid == 0 || target.gid == 0 {
        return Err("refusing uid 0 or gid 0 as the probe target".into());
    }
    let all = std::iter::once(target.uid)
        .chain(std::iter::once(target.gid))
        .chain(target.groups.iter().copied());
    if all.into_iter().any(|id| id == u32::MAX) {
        return Err("refusing id 4294967295 in the probe target".into());
    }
    let groups: Vec<Gid> = target.groups.iter().map(|g| Gid::from_raw(*g)).collect();
    let gid = Gid::from_raw(target.gid);
    let uid = Uid::from_raw(target.uid);
    set_thread_groups(&groups)
        .map_err(|e| format!("cannot switch identity: setgroups: {}", errno(e)))?;
    set_thread_res_gid(gid, gid, gid)
        .map_err(|e| format!("cannot switch identity: setresgid: {}", errno(e)))?;
    set_thread_res_uid(uid, uid, uid)
        .map_err(|e| format!("cannot switch identity: setresuid: {}", errno(e)))?;
    credentials_match(&read_status()?, &target).map_err(|e| format!("self-check: {e}"))?;
    dumpable_ok(dumpable_behavior()).map_err(|e| format!("self-check: {e}"))?;
    write_line(out, SWITCHED)?;
    if read_line(input, 16)?.trim_end() != GO {
        return Err("unexpected go-ahead line".into());
    }
    let raw: Vec<Result<(), i32>> = probes.iter().map(run_probe).collect();
    dumpable_ok(dumpable_behavior()).map_err(|e| format!("self-check after the probes: {e}"))?;
    write_line(out, &results_line(&raw))?;
    // Stay alive until the parent has checked this process again and closes the pipe.
    let mut sink = [0u8; 256];
    let mut budget = 64 * 1024;
    loop {
        match input.read(&mut sink) {
            Ok(0) => return Ok(()),
            Ok(n) if n < budget => budget -= n,
            Ok(_) => return Err("the parent kept writing".into()),
            Err(e) => return Err(format!("waiting for the parent: {}", e.kind())),
        }
    }
}

/// Entry point; returns the process exit code.
pub fn main() -> i32 {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match child(&mut input, &mut out) {
        Ok(()) => EXIT_OK,
        Err(reason) => {
            let _ = write_line(&mut out, &refused_line(&reason));
            EXIT_INTERNAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_child_accepts_only_a_non_dumpable_attribute() {
        assert_eq!(dumpable_ok(Ok(DumpableBehavior::NotDumpable)), Ok(()));
        assert_eq!(
            dumpable_ok(Ok(DumpableBehavior::DumpableReadableOnlyByRoot)),
            Ok(())
        );
        assert!(dumpable_ok(Ok(DumpableBehavior::Dumpable)).is_err());
        assert!(dumpable_ok(Err(rustix::io::Errno::INVAL)).is_err());
    }
}
