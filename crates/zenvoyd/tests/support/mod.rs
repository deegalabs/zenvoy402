//! Helpers shared by the integration tests.

// Test-only helpers: panicking on setup failure is the desired behavior. Not every test file
// uses every helper.
#![allow(clippy::unwrap_used, clippy::panic, dead_code, unused_imports)]

use std::path::Path;

/// Writes `bytes` to the child's piped stdin, then closes it. Returns whether every byte was
/// written. A child that exits before reading all of its stdin (a refusing zenvoyd may) closes
/// the pipe and the write fails with a broken pipe (#140): that is tolerated, so the caller
/// asserts on the child's exit status and output instead. Bytes in the pipe are not bytes read:
/// a test that needs the passphrase read proves it from the child's behavior (a successful
/// init, an unlocked daemon). Any other write error panics.
pub fn feed_stdin(child: &mut std::process::Child, bytes: &[u8]) -> bool {
    use std::io::Write;
    let mut stdin = child.stdin.take().unwrap();
    match stdin.write_all(bytes) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => false,
        Err(e) => panic!("writing the child's stdin failed: {e}"),
    }
}

/// A temporary data directory the operator commands accept whoever runs the tests (#136,
/// ZV-136-2): a plain temporary directory for a user other than root; as root, one whose
/// chain passes the root rule ([`scratch_data_dir`]), since root refuses a data directory
/// under a group- or other-writable step such as `/tmp`.
pub fn data_tempdir() -> tempfile::TempDir {
    if running_as_root() {
        root_data_tempdir()
    } else {
        tempfile::tempdir().unwrap()
    }
}

#[cfg(target_os = "linux")]
fn root_data_tempdir() -> tempfile::TempDir {
    scratch_data_dir().unwrap_or_else(|why| {
        panic!(
            "running as root, no scratch directory passes the operator commands' root rule \
             ({why}); give CARGO_TARGET_TMPDIR, TMPDIR or HOME a chain owned by root with no \
             group or other write"
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn root_data_tempdir() -> tempfile::TempDir {
    panic!("operator commands refuse root outside Linux; run the tests as another user")
}

/// Whether the tests run with effective uid 0.
#[cfg(unix)]
pub fn running_as_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
}

#[cfg(not(unix))]
pub fn running_as_root() -> bool {
    false
}

/// A 0700 data directory whose chain passes unlock-service's data-directory rule, under the
/// first of Cargo's per-target scratch directory, TMPDIR and HOME that gives one; else why none
/// did.
#[cfg(target_os = "linux")]
pub fn scratch_data_dir() -> Result<tempfile::TempDir, String> {
    use std::os::unix::fs::PermissionsExt;
    let bases = [
        Some(std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))),
        Some(std::env::temp_dir()),
        std::env::var_os("HOME").map(std::path::PathBuf::from),
    ];
    let mut why = Vec::new();
    for base in bases.into_iter().flatten() {
        let Ok(d) = tempfile::tempdir_in(&base) else {
            why.push(format!("{}: cannot create a directory", base.display()));
            continue;
        };
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        match untrusted_step_above(d.path()) {
            None => return Ok(d),
            Some(w) => why.push(w),
        }
    }
    Err(why.join("; "))
}

/// Why `dir`'s ancestors would fail unlock-service's data-directory rule (a step not owned by
/// root or `dir`'s owner, or writable by group or other), if they would.
#[cfg(target_os = "linux")]
pub fn untrusted_step_above(dir: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let owner = std::fs::symlink_metadata(dir).unwrap().uid();
    let dir = std::fs::canonicalize(dir).unwrap();
    dir.ancestors().skip(1).find_map(|a| {
        let m = std::fs::symlink_metadata(a).unwrap();
        (![0, owner].contains(&m.uid()) || m.mode() & 0o022 != 0).then(|| {
            format!(
                "{}: uid {}, mode {:o}",
                a.display(),
                m.uid(),
                m.mode() & 0o7777
            )
        })
    })
}
