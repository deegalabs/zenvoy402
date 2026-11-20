//! Start-up warnings for `zenvoyd run` (ADR-0028, #34).
//!
//! Negative only: a warning names a condition under which there is no boundary between the
//! daemon and an agent, or the isolation claim is not made. When no condition matches, nothing about isolation is logged; silence
//! is not a claim. The daemon never refuses to start because of these (ADR-0023).

use super::{operator::parse_loginuid, platform::osrelease_is_wsl};

/// What the daemon knows about itself at start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupFacts {
    pub os: String,
    pub osrelease: Option<String>,
    pub euid: Option<u32>,
    pub socket_mode: u32,
    pub loginuid: Option<u32>,
}

/// Pure: one line per matching condition, in a fixed order.
pub fn startup_warnings(f: &StartupFacts) -> Vec<String> {
    let mut w = Vec::new();
    if f.os != "linux" {
        w.push(format!(
            "the claim is not made here: no isolation checks exist for {}; run `zenvoyd doctor`",
            f.os
        ));
    }
    if f.osrelease.as_deref().is_some_and(osrelease_is_wsl) {
        w.push("the claim is not made here: this is WSL (#32); run `zenvoyd doctor`".into());
    }
    if f.euid == Some(0) {
        w.push(
            "outside the tested deployment: the daemon runs as root; run `zenvoyd doctor`".into(),
        );
    }
    if f.socket_mode == 0o600 {
        w.push(
            "no isolation: --socket-mode 600 lets only this account use the agent API, so an agent would run under the daemon's account; run `zenvoyd doctor`"
                .into(),
        );
    }
    if f.loginuid.is_some() && f.loginuid == f.euid {
        w.push(
            "this daemon runs under a login account; if the agent also runs under this account, there is no boundary; run `zenvoyd doctor`"
                .into(),
        );
    }
    w
}

/// Gathers [`StartupFacts`] for this process. Best effort: anything unreadable is left out,
/// which can only remove a warning's input, never add a claim.
pub fn gather(socket_mode: u32) -> StartupFacts {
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
        loginuid: read("/proc/self/loginuid").and_then(|b| parse_loginuid(&b)),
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
            loginuid: None,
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
                    loginuid: Some(998),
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
    fn the_login_account_warning_is_conditional_and_only_mode_600_says_no_isolation() {
        let w = startup_warnings(&StartupFacts {
            loginuid: Some(998),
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
            loginuid: Some(1000),
            ..quiet()
        })
        .is_empty());
    }
}
