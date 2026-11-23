//! Start-up warnings for `zenvoyd run` (ADR-0028, #34) and the mainnet gate (ADR-0036).
//!
//! Negative only: a warning names a condition under which there is no boundary between the
//! daemon and an agent, or the isolation claim is not made. When no condition matches, nothing about isolation is logged; silence
//! is not a claim. On testnet the daemon never refuses to start because of these (ADR-0023).
//! On mainnet the conditions that mean "no boundary" refuse the start, and so does a fact the
//! rule needs and could not read, unless the operator passes `--allow-unisolated-mainnet`
//! (ADR-0036). Warnings and refusal come from the one function [`assess`], so they cannot drift.

use super::{operator::parse_loginuid, platform::osrelease_is_wsl};

/// What `/proc/self/loginuid` said. A value that is unset and a value that could not be read
/// are different facts: the first means "no login session" (a service started by PID 1, a
/// container), the second means nothing is known (no audit support, macOS, a masked `/proc`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoginUid {
    Set(u32),
    /// Read, and holds the kernel's "unset" value (4294967295).
    Unset,
    /// Absent, unreadable or not a number.
    #[default]
    Unknown,
}

/// Pure: the content of `/proc/self/loginuid` (`None` when it could not be read) as a
/// [`LoginUid`]. Uses the doctor's `parse_loginuid` for the numeric rules.
pub fn classify_loginuid(content: Option<&[u8]>) -> LoginUid {
    let Some(bytes) = content else {
        return LoginUid::Unknown;
    };
    if let Some(uid) = parse_loginuid(bytes) {
        return LoginUid::Set(uid);
    }
    let text = std::str::from_utf8(bytes).unwrap_or("");
    if text.strip_suffix('\n').unwrap_or(text) == u32::MAX.to_string() {
        LoginUid::Unset
    } else {
        LoginUid::Unknown
    }
}

/// Pure: whether the content of `/proc/self/uid_map` is the one line `0 0 4294967295`, the
/// identity map of the host's user namespace. Anything else, or unreadable, is false.
pub fn classify_init_userns(content: Option<&[u8]>) -> bool {
    let Some(text) = content.and_then(|b| std::str::from_utf8(b).ok()) else {
        return false;
    };
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let first = lines
        .next()
        .map(|l| l.split_whitespace().collect::<Vec<_>>());
    lines.next().is_none() && first.as_deref() == Some(&["0", "0", "4294967295"][..])
}

/// The highest uid of a system (service) account on the usual Linux defaults (`useradd --system`,
/// `SYS_UID_MAX` of login.defs). An account above it is an ordinary, human-range account.
const SYSTEM_UID_MAX: u32 = 999;

/// What the daemon knows about itself at start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupFacts {
    pub os: String,
    pub osrelease: Option<String>,
    pub euid: Option<u32>,
    pub socket_mode: u32,
    pub loginuid: LoginUid,
    /// Whether the process looks like it runs inside a container (`in_container()`); the host is then not
    /// seen, and the result is a warning only (Docker Compose is a supported deployment).
    pub container: bool,
    /// A container marker the daemon's account cannot forge (not the `container` variable).
    /// Only this counts as evidence of a boundary on mainnet; `container` alone is a warning.
    pub container_evidence: bool,
    /// The daemon runs in the host's own user namespace (its `uid_map` is the identity map of
    /// every uid). The uid and container evidence is read in the daemon's namespaces, and any
    /// account can create a user namespace in which it is mapped to a uid it chooses; so that
    /// evidence counts only here (ADR-0036).
    pub init_userns: bool,
}

/// How a finding weighs on mainnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Weight {
    /// A warning only.
    Warn,
    /// No boundary between the daemon and an agent: a warning, and a refusal on mainnet.
    NoBoundary,
    /// A fact the rule needs could not be read: no warning, a refusal on mainnet.
    Unknown,
}

struct Finding {
    weight: Weight,
    text: String,
}

/// The one evaluation behind both the warnings and the mainnet gate, in a fixed order.
fn assess(f: &StartupFacts) -> Vec<Finding> {
    let mut w = Vec::new();
    let mut add = |weight, text: String| w.push(Finding { weight, text });
    if f.os != "linux" {
        add(
            Weight::Warn,
            format!(
                "the claim is not made here: no isolation checks exist for {}; run `zenvoyd doctor`",
                f.os
            ),
        );
    }
    if f.osrelease.as_deref().is_some_and(osrelease_is_wsl) {
        add(
            Weight::Warn,
            "the claim is not made here: this is WSL (#32); run `zenvoyd doctor`".into(),
        );
    }
    if f.euid == Some(0) {
        add(
            Weight::Warn,
            "outside the tested deployment: the daemon runs as root; run `zenvoyd doctor`".into(),
        );
    }
    if f.container {
        add(
            Weight::Warn,
            "inside a container: the host was not checked; run `zenvoyd doctor` on the host".into(),
        );
    }
    // Owner-only: the group cannot connect, whatever the other bits say. Not on Windows, where the
    // endpoint is a named pipe and the mode has no effect.
    let owner_only = f.os != "windows" && f.socket_mode & 0o020 == 0;
    let mut no_boundary = false;
    if owner_only {
        no_boundary = true;
        add(
            Weight::NoBoundary,
            format!(
                "no isolation: --socket-mode {:o} lets only this account use the agent API, so an agent would run under the daemon's account; run `zenvoyd doctor`",
                f.socket_mode
            ),
        );
    }
    if f.euid.is_some_and(|e| f.loginuid == LoginUid::Set(e)) {
        no_boundary = true;
        add(
            Weight::NoBoundary,
            "this daemon runs under a login account; if the agent also runs under this account, there is no boundary; run `zenvoyd doctor`"
                .into(),
        );
    }
    if f.euid.is_none() {
        add(
            Weight::Unknown,
            "cannot tell whether the agent runs under another account: the daemon's user id could not be read (there is no boundary check for this platform)"
                .into(),
        );
    }
    // Positive evidence of a boundary, or none (ADR-0036): a container, or a service account
    // (system uid) with no login session. Absence of evidence is "not checked", never a pass.
    // Evidence counts only in the host's user namespace. A login uid that is set is a human who
    // started the daemon under another account (`runuser -u`, ADR-0012): the case where it equals
    // the daemon's uid is already `no_boundary` above and never reaches this line.
    let service_account = f.init_userns
        && f.euid.is_some_and(|u| {
            (1..=SYSTEM_UID_MAX).contains(&u)
                && matches!(f.loginuid, LoginUid::Unset | LoginUid::Set(_))
        });
    let container_shown = f.init_userns && f.container_evidence;
    if f.euid.is_some() && !no_boundary && !container_shown && !service_account {
        add(
            Weight::Unknown,
            "no evidence of a boundary: the daemon is neither in a container nor under a service account in the host's own user namespace, so nothing shows that an agent runs under another account"
                .into(),
        );
    }
    w
}

/// Pure: one line per matching condition, in a fixed order.
pub fn startup_warnings(f: &StartupFacts) -> Vec<String> {
    assess(f)
        .into_iter()
        .filter(|x| x.weight != Weight::Unknown)
        .map(|x| x.text)
        .collect()
}

/// The findings that weigh on mainnet: "no boundary" conditions and unknown facts, each as the
/// line a warning prints (or the unknown-fact line). Empty when nothing blocks. The gate that
/// uses them is `crate::mainnet_gate` (ADR-0036); it lives outside the doctor files, whose
/// wording rule (no verdict words) its flag name would break.
pub fn blocking_reasons(f: &StartupFacts) -> Vec<String> {
    assess(f)
        .into_iter()
        .filter(|x| x.weight != Weight::Warn)
        .map(|x| x.text)
        .collect()
}

/// Gathers [`StartupFacts`] for this process. Best effort: a value that cannot be read stays
/// unknown. For the warnings that only drops a line; on mainnet it is not evidence of a boundary,
/// so it refuses the start (`crate::mainnet_gate`, ADR-0036).
pub fn gather(socket_mode: u32, container: bool, container_evidence: bool) -> StartupFacts {
    let read = |p: &str| -> Option<Vec<u8>> {
        use std::io::Read;
        let mut buf = Vec::new();
        std::fs::File::open(p)
            .ok()?
            .take(256)
            .read_to_end(&mut buf)
            .ok()?;
        Some(buf)
    };
    #[cfg(unix)]
    let euid = Some(rustix::process::geteuid().as_raw());
    #[cfg(not(unix))]
    let euid = None;
    StartupFacts {
        os: std::env::consts::OS.to_string(),
        osrelease: read("/proc/sys/kernel/osrelease")
            .map(|b| String::from_utf8_lossy(&b).trim().to_string()),
        euid,
        socket_mode,
        loginuid: classify_loginuid(read("/proc/self/loginuid").as_deref()),
        container,
        container_evidence,
        init_userns: classify_init_userns(read("/proc/self/uid_map").as_deref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet() -> StartupFacts {
        StartupFacts {
            os: "linux".into(),
            osrelease: Some("6.8.0-45-generic".into()),
            euid: Some(998),
            socket_mode: 0o660,
            loginuid: LoginUid::Unset,
            container: false,
            container_evidence: false,
            init_userns: true,
        }
    }

    #[test]
    fn no_matching_condition_logs_nothing_about_isolation() {
        assert!(startup_warnings(&quiet()).is_empty());
        let unknown = StartupFacts {
            osrelease: None,
            euid: None,
            ..quiet()
        };
        assert!(startup_warnings(&unknown).is_empty());
    }

    #[test]
    fn each_condition_warns_once_and_points_to_doctor() {
        let cases: Vec<(StartupFacts, &str)> = vec![
            (
                StartupFacts {
                    os: "macos".into(),
                    osrelease: None,
                    ..quiet()
                },
                "macos",
            ),
            (
                StartupFacts {
                    osrelease: Some("6.18.40.1-microsoft-standard-WSL2".into()),
                    ..quiet()
                },
                "WSL",
            ),
            (
                StartupFacts {
                    euid: Some(0),
                    ..quiet()
                },
                "root",
            ),
            (
                StartupFacts {
                    socket_mode: 0o600,
                    ..quiet()
                },
                "600",
            ),
            (
                StartupFacts {
                    loginuid: LoginUid::Set(998),
                    ..quiet()
                },
                "login account",
            ),
        ];
        for (facts, needle) in cases {
            let w = startup_warnings(&facts);
            assert_eq!(w.len(), 1, "{needle}: {w:?}");
            assert!(w[0].contains(needle), "{w:?}");
            assert!(w[0].contains("run `zenvoyd doctor`"), "{w:?}");
        }
    }

    #[test]
    fn only_the_identity_uid_map_is_the_hosts_user_namespace() {
        assert!(classify_init_userns(Some(
            b"         0          0 4294967295\n"
        )));
        assert!(classify_init_userns(Some(b"0 0 4294967295")));
        for bad in [
            None,
            Some(&b""[..]),
            Some(&b"998 1000 1\n"[..]),
            Some(&b"0 100000 65536\n"[..]),
            Some(&b"0 0 1\n"[..]),
            Some(&b"0 0 4294967295\n1 5 1\n"[..]),
        ] {
            assert!(!classify_init_userns(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_login_uid_file_is_told_apart_from_an_unset_login_uid() {
        assert_eq!(classify_loginuid(Some(b"4294967295\n")), LoginUid::Unset);
        assert_eq!(classify_loginuid(Some(b"1000\n")), LoginUid::Set(1000));
        for bad in [
            None,
            Some(&b""[..]),
            Some(&b"abc"[..]),
            Some(&b"-1"[..]),
            Some(&b"99999999999"[..]),
        ] {
            assert_eq!(classify_loginuid(bad), LoginUid::Unknown, "{bad:?}");
        }
    }

    #[test]
    fn the_login_account_warning_is_conditional_and_only_mode_600_says_no_isolation() {
        let w = startup_warnings(&StartupFacts {
            loginuid: LoginUid::Set(998),
            ..quiet()
        });
        assert!(w[0].starts_with("this daemon runs under a login account; if the agent"));
        let w = startup_warnings(&StartupFacts {
            euid: Some(0),
            socket_mode: 0o600,
            ..quiet()
        });
        assert_eq!(w.len(), 2);
        assert!(w[0].starts_with("outside the tested deployment: "), "{w:?}");
        assert!(w[1].starts_with("no isolation: "), "{w:?}");
    }

    #[test]
    fn a_login_uid_different_from_the_daemon_uid_does_not_warn() {
        assert!(startup_warnings(&StartupFacts {
            loginuid: LoginUid::Set(1000),
            ..quiet()
        })
        .is_empty());
    }
}
