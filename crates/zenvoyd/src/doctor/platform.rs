//! PLAT-01..03: where the doctor runs (ADR-0028).

use std::path::Path;

use super::{
    sys::{Kind, Sys, SysError},
    Check, PLAT_01, PLAT_02, PLAT_03,
};

/// Case-insensitive kernel-release substrings that mark WSL (shared with the demo scripts).
const WSL_MARKERS: &str = include_str!("../../tests/fixtures/isolation/wsl/markers.txt");

/// Paths whose presence marks WSL. INFERRED from WSL2's init (it registers the interop binfmt
/// entry and creates /run/WSL); the kernel-release markers are the primary signal.
const WSL_PATHS: &[&str] = &["/proc/sys/fs/binfmt_misc/WSLInterop", "/run/WSL"];

/// Namespace links of the initial PID and user namespaces. INFERRED from the kernel's fixed
/// PROC_PID_INIT_INO (0xEFFFFFFC) and PROC_USER_INIT_INO (0xEFFFFFFD); the doctor-live CI leg
/// (not in the tree yet) is where this is confirmed on a real host.
pub const INIT_PID_NS: &str = "pid:[4026531836]";
pub const INIT_USER_NS: &str = "user:[4026531837]";

/// Files whose presence means a container runtime started this process tree.
const CONTAINER_FILES: &[&str] = &["/.dockerenv", "/run/.containerenv"];

pub fn wsl_markers() -> impl Iterator<Item = &'static str> {
    WSL_MARKERS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// True when the kernel release carries a WSL marker.
pub fn osrelease_is_wsl(osrelease: &str) -> bool {
    let lower = osrelease.to_ascii_lowercase();
    wsl_markers().any(|m| lower.contains(m))
}

pub struct PlatformObs {
    pub kernel: Option<String>,
    pub checks: Vec<Check>,
    /// PLAT-02 passed: the doctor sees the host.
    pub host_view: bool,
    pub container: bool,
}

fn read_text(sys: &dyn Sys, path: &str, max: usize) -> Result<String, SysError> {
    sys.read_file(Path::new(path), max).map(|b| {
        String::from_utf8_lossy(&b)
            .trim_end_matches(['\n', '\0'])
            .to_string()
    })
}

/// A namespace link target of the form `type:[digits]`; anything else is not an answer.
pub fn ns_id(target: &Path) -> Option<String> {
    let s = target.to_str()?;
    let (kind, rest) = s.split_once(":[")?;
    let digits = rest.strip_suffix(']')?;
    let ok = !kind.is_empty()
        && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit());
    ok.then(|| s.to_string())
}

fn ns(sys: &dyn Sys, path: &str) -> Result<String, SysError> {
    let target = sys.read_link(Path::new(path))?;
    ns_id(&target).ok_or_else(|| SysError::Failed(format!("{path}: not a namespace identifier")))
}

pub fn observe(sys: &dyn Sys) -> PlatformObs {
    let kernel = read_text(sys, "/proc/sys/kernel/osrelease", 256);
    let plat01 = plat01(sys, &kernel);
    let wsl = matches!(&kernel, Ok(k) if osrelease_is_wsl(k));
    let (plat02, host_view, container) = plat02(sys, wsl);
    let plat03 = plat03(sys);
    PlatformObs {
        kernel: kernel.ok(),
        checks: vec![plat01, plat02, plat03],
        host_view,
        container,
    }
}

fn plat01(sys: &dyn Sys, kernel: &Result<String, SysError>) -> Check {
    let check = Check::new(&PLAT_01);
    let k = match kernel {
        Ok(k) => k,
        Err(e) => {
            return check.not_checked(
                "unreadable",
                format!("/proc/sys/kernel/osrelease: {}", e.describe()),
            )
        }
    };
    if k.trim().is_empty() {
        return check.not_checked("empty", "/proc/sys/kernel/osrelease is empty");
    }
    if osrelease_is_wsl(k) {
        return check
            .fail(
                "wsl_marker",
                format!("kernel release '{k}' carries a WSL marker; the claim is not made for WSL (#32)"),
            )
            .with("kernel_release", k.clone());
    }
    for p in WSL_PATHS {
        match sys.lstat(Path::new(p)) {
            Ok(_) => {
                return check.fail(
                    "wsl_marker",
                    format!("{p} exists; the claim is not made for WSL (#32)"),
                )
            }
            Err(SysError::NotFound) => {}
            Err(e) => return check.not_checked("unreadable", format!("{p}: {}", e.describe())),
        }
    }
    check
        .pass(
            "no_wsl_marker",
            format!(
                "kernel release '{k}' carries no WSL marker and {} do not exist",
                WSL_PATHS.join(", ")
            ),
        )
        .with("kernel_release", k.clone())
}

/// PLAT-02: a positive observation that the doctor sees the host: the same mount namespace as
/// PID 1, the initial PID and user namespaces, no syscall filter and an unconfined LSM label.
fn plat02(sys: &dyn Sys, wsl: bool) -> (Check, bool, bool) {
    let check = Check::new(&PLAT_02);
    // A marker counts as absent only when lstat says it does not exist; any other error leaves
    // the question open.
    let mut container = false;
    let mut marker_error = None;
    for f in CONTAINER_FILES {
        match sys.lstat(Path::new(f)) {
            Ok(_) => container = true,
            Err(SysError::NotFound) => {}
            Err(e) => marker_error = Some(format!("{f}: {}", e.describe())),
        }
    }
    let pid_ns = ns(sys, "/proc/self/ns/pid");
    if let Ok(p) = &pid_ns {
        if p != INIT_PID_NS && !wsl {
            container = true;
        }
    }
    let not_observed = |code: &'static str, why: String| {
        (
            Check::new(&PLAT_02).not_checked(code, format!("not observed: {why}")),
            false,
            container,
        )
    };
    if let Some(e) = marker_error {
        return not_observed("unreadable", e);
    }
    let self_mnt = match ns(sys, "/proc/self/ns/mnt") {
        Ok(v) => v,
        Err(e) => {
            return not_observed("unreadable", format!("/proc/self/ns/mnt: {}", e.describe()))
        }
    };
    let init_mnt = match ns(sys, "/proc/1/ns/mnt") {
        Ok(v) => v,
        Err(SysError::Denied) => {
            return not_observed(
                "needs_root",
                "/proc/1/ns/mnt is readable only by root".into(),
            )
        }
        Err(e) => return not_observed("unreadable", format!("/proc/1/ns/mnt: {}", e.describe())),
    };
    if self_mnt != init_mnt {
        return not_observed(
            "other_mount_namespace",
            format!("mount namespace {self_mnt} differs from PID 1's {init_mnt}"),
        );
    }
    match &pid_ns {
        Ok(p) if p == INIT_PID_NS => {}
        Ok(p) => {
            return not_observed(
                "other_pid_namespace",
                format!("PID namespace {p} is not the initial one"),
            )
        }
        Err(e) => {
            return not_observed("unreadable", format!("/proc/self/ns/pid: {}", e.describe()))
        }
    }
    match ns(sys, "/proc/self/ns/user") {
        Ok(u) if u == INIT_USER_NS => {}
        Ok(u) => {
            return not_observed(
                "other_user_namespace",
                format!("user namespace {u} is not the initial one"),
            )
        }
        Err(e) => {
            return not_observed(
                "unreadable",
                format!("/proc/self/ns/user: {}", e.describe()),
            )
        }
    }
    let status = match read_text(sys, "/proc/self/status", 64 * 1024) {
        Ok(s) => s,
        Err(e) => {
            return not_observed("unreadable", format!("/proc/self/status: {}", e.describe()))
        }
    };
    match status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .map(str::trim)
    {
        Some("0") => {}
        Some(v) => {
            return not_observed(
                "syscall_filter",
                format!("a syscall filter is active (Seccomp: {v})"),
            )
        }
        None => return not_observed("unreadable", "no Seccomp line in /proc/self/status".into()),
    }
    let label = match read_text(sys, "/proc/self/attr/current", 4096) {
        Ok(l) => l,
        Err(e) => {
            return not_observed(
                "lsm_label_unreadable",
                format!("/proc/self/attr/current: {}", e.describe()),
            )
        }
    };
    let unconfined = label == "unconfined" || label.split(':').nth(2) == Some("unconfined_t");
    if !unconfined {
        return not_observed("confined", format!("LSM label '{label}' is not unconfined"));
    }
    if container {
        return not_observed("container", "a container marker is present".into());
    }
    (
        check
            .pass(
                "host_view",
                format!(
                    "same mount namespace as PID 1 ({self_mnt}), initial PID and user namespaces, Seccomp 0, LSM label '{label}'"
                ),
            )
            .with("mnt_ns", self_mnt)
            .with("lsm_label", label),
        true,
        false,
    )
}

fn plat03(sys: &dyn Sys) -> Check {
    let check = Check::new(&PLAT_03);
    let p = "/sys/fs/cgroup/cgroup.controllers";
    match sys.lstat(Path::new(p)) {
        Ok(m) if m.kind == Kind::File => check.pass("cgroup_v2", format!("{p} exists")),
        Ok(_) => check.not_checked("unexpected_type", format!("{p} is not a regular file")),
        Err(SysError::NotFound) => check.fail(
            "no_cgroup_v2",
            format!("{p} does not exist; cgroup v2 is not mounted at /sys/fs/cgroup (memory limits set in a systemd unit depend on it)"),
        ),
        Err(e) => check.not_checked("unreadable", format!("{p}: {}", e.describe())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::doctor::{sys::FakeSys, Status};

    /// A native host seen from a root shell in the initial namespaces.
    pub fn native_host() -> FakeSys {
        let mut s = FakeSys::default();
        s.dir("/", 0, 0, 0o755)
            .file(
                "/proc/sys/kernel/osrelease",
                0,
                0,
                0o444,
                "6.8.0-45-generic\n",
            )
            .link("/proc/self/ns/mnt", 0, "mnt:[4026531841]")
            .link("/proc/1/ns/mnt", 0, "mnt:[4026531841]")
            .link("/proc/self/ns/pid", 0, INIT_PID_NS)
            .link("/proc/self/ns/user", 0, INIT_USER_NS)
            .file(
                "/proc/self/status",
                0,
                0,
                0o444,
                "Name:\tzenvoyd\nSeccomp:\t0\nSeccomp_filters:\t0\n",
            )
            .file("/proc/self/attr/current", 0, 0, 0o666, "unconfined\n")
            .file(
                "/sys/fs/cgroup/cgroup.controllers",
                0,
                0,
                0o444,
                "cpu memory pids\n",
            );
        s
    }

    fn status_of(obs: &PlatformObs, id: &str) -> Status {
        obs.checks
            .iter()
            .find(|c| c.def.id == id)
            .map(|c| c.status)
            .unwrap()
    }

    #[test]
    fn a_native_host_passes_all_three() {
        let obs = observe(&native_host());
        for id in ["PLAT-01", "PLAT-02", "PLAT-03"] {
            assert_eq!(status_of(&obs, id), Status::Pass, "{id}: {:?}", obs.checks);
        }
        assert!(obs.host_view);
        assert!(!obs.container);
    }

    #[test]
    fn the_shared_wsl_vectors_classify_as_expected() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/isolation/wsl/osrelease.tsv"
        ))
        .unwrap();
        let mut n = 0;
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (sample, want) = line.split_once('\t').unwrap();
            assert_eq!(osrelease_is_wsl(sample), want == "wsl", "{sample}");
            n += 1;
        }
        assert!(n >= 6);
    }

    #[test]
    fn plat01_fails_on_a_wsl_release_or_marker_path_and_is_not_checked_when_unreadable() {
        let mut s = native_host();
        s.file(
            "/proc/sys/kernel/osrelease",
            0,
            0,
            0o444,
            "6.18.40.1-microsoft-standard-WSL2",
        );
        assert_eq!(status_of(&observe(&s), "PLAT-01"), Status::Fail);
        let mut s = native_host();
        s.dir("/run/WSL", 0, 0, 0o755);
        assert_eq!(status_of(&observe(&s), "PLAT-01"), Status::Fail);
        let mut s = native_host();
        s.error("/proc/sys/kernel/osrelease", SysError::Denied);
        assert_eq!(status_of(&observe(&s), "PLAT-01"), Status::NotChecked);
        let mut s = native_host();
        s.error("/run/WSL", SysError::Failed("EIO".into()));
        assert_eq!(status_of(&observe(&s), "PLAT-01"), Status::NotChecked);
    }

    type Mutation = Box<dyn Fn(&mut FakeSys)>;

    #[test]
    fn plat02_is_never_pass_without_every_positive_observation() {
        let cases: Vec<(&str, Mutation)> = vec![
            (
                "non-root cannot read pid 1",
                Box::new(|s| {
                    s.error("/proc/1/ns/mnt", SysError::Denied);
                }),
            ),
            (
                "other mount ns",
                Box::new(|s| {
                    s.link("/proc/self/ns/mnt", 0, "mnt:[4026532000]");
                }),
            ),
            (
                "other pid ns",
                Box::new(|s| {
                    s.link("/proc/self/ns/pid", 0, "pid:[4026532001]");
                }),
            ),
            (
                "other user ns",
                Box::new(|s| {
                    s.link("/proc/self/ns/user", 0, "user:[4026532002]");
                }),
            ),
            (
                "seccomp",
                Box::new(|s| {
                    s.file("/proc/self/status", 0, 0, 0o444, "Seccomp:\t2\n");
                }),
            ),
            (
                "no seccomp line",
                Box::new(|s| {
                    s.file("/proc/self/status", 0, 0, 0o444, "Name:\tx\n");
                }),
            ),
            (
                "confined",
                Box::new(|s| {
                    s.file(
                        "/proc/self/attr/current",
                        0,
                        0,
                        0o666,
                        "docker-default (enforce)\n",
                    );
                }),
            ),
            (
                "no lsm label",
                Box::new(|s| {
                    s.error("/proc/self/attr/current", SysError::Failed("EINVAL".into()));
                }),
            ),
            (
                "container marker unreadable",
                Box::new(|s| {
                    s.error("/run/.containerenv", SysError::Denied);
                }),
            ),
            (
                "dockerenv",
                Box::new(|s| {
                    s.file("/.dockerenv", 0, 0, 0o644, "");
                }),
            ),
        ];
        for (name, mutate) in cases {
            let mut s = native_host();
            mutate(&mut s);
            let obs = observe(&s);
            assert_eq!(status_of(&obs, "PLAT-02"), Status::NotChecked, "{name}");
            assert!(!obs.host_view, "{name}");
        }
    }

    #[test]
    fn empty_or_malformed_namespace_links_are_never_compared() {
        // Seen on the development machine: an unprivileged readlink of /proc/1/ns/mnt
        // succeeds with an empty target. Two empty values must not count as "the same".
        let mut s = native_host();
        s.link("/proc/self/ns/mnt", 0, "")
            .link("/proc/1/ns/mnt", 0, "");
        let obs = observe(&s);
        assert_eq!(status_of(&obs, "PLAT-02"), Status::NotChecked);
        let mut s = native_host();
        s.link("/proc/1/ns/mnt", 0, "mnt:[x]");
        assert_eq!(status_of(&observe(&s), "PLAT-02"), Status::NotChecked);
        assert_eq!(
            ns_id(Path::new("mnt:[4026531841]")),
            Some("mnt:[4026531841]".into())
        );
        for bad in ["", "mnt:[]", "mnt:4026531841", "mnt:[1]x", ":[1]"] {
            assert_eq!(ns_id(Path::new(bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn an_empty_kernel_release_is_not_an_answer() {
        let mut s = native_host();
        s.file("/proc/sys/kernel/osrelease", 0, 0, 0o444, "\n");
        assert_eq!(status_of(&observe(&s), "PLAT-01"), Status::NotChecked);
    }

    #[test]
    fn selinux_unconfined_type_counts_as_unconfined() {
        let mut s = native_host();
        s.file(
            "/proc/self/attr/current",
            0,
            0,
            0o666,
            "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\0",
        );
        assert_eq!(status_of(&observe(&s), "PLAT-02"), Status::Pass);
    }

    #[test]
    fn a_non_initial_pid_namespace_marks_a_container_except_on_wsl() {
        let mut s = native_host();
        s.link("/proc/self/ns/pid", 0, "pid:[4026532001]");
        assert!(observe(&s).container);
        s.file(
            "/proc/sys/kernel/osrelease",
            0,
            0,
            0o444,
            "6.18.40.1-microsoft-standard-WSL2",
        );
        let obs = observe(&s);
        assert!(
            !obs.container,
            "WSL2 runs the distro outside the initial PID namespace"
        );
        assert!(!obs.host_view);
    }

    #[test]
    fn plat03_pass_fail_and_not_checked() {
        assert_eq!(status_of(&observe(&native_host()), "PLAT-03"), Status::Pass);
        let mut s = native_host();
        s.remove("/sys/fs/cgroup/cgroup.controllers");
        assert_eq!(status_of(&observe(&s), "PLAT-03"), Status::Fail);
        let mut s = native_host();
        s.error("/sys/fs/cgroup/cgroup.controllers", SysError::Denied);
        assert_eq!(status_of(&observe(&s), "PLAT-03"), Status::NotChecked);
    }
}
