//! The mainnet gate of `zenvoyd run` (ADR-0036): on mainnet, refuse to start when the
//! daemon's own start-up facts say there is no boundary to an agent, or a fact the rule needs
//! could not be read, unless the operator passes `--allow-unisolated-mainnet`.
//!
//! The facts and the findings are those of the start-up warnings (`doctor::warnings`, one
//! evaluation for both), so a reason here is always a line the warnings print. The flag is a
//! `run` option: no environment variable and no agent API method reads it.

use std::fmt;

use zenvoy_wallet::NetworkKind;

use crate::doctor::warnings::{blocking_reasons, StartupFacts};

/// Mainnet refused: the reasons, each the line a warning prints (or the unknown-fact line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reasons: Vec<String>,
}

impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "refusing to start on mainnet: the start-up facts show no boundary between the daemon and an agent ({}). \
             Run the daemon and the agent under separate accounts or containers: see \
             docs/DEPLOY-docker.md and ADR-0012/ADR-0014. An operator who accepts that an agent \
             on this host can reach the daemon's account may pass --allow-unisolated-mainnet \
             (ADR-0036)",
            self.reasons.join("; ")
        )
    }
}

impl std::error::Error for Refusal {}

/// The mainnet gate. Testnet: always `Ok` with no reasons. Mainnet: `Err` when a finding says
/// "not isolated" or a needed fact is unknown, unless `allow_unisolated`; then `Ok` with the
/// reasons, which the caller logs as a warning.
pub fn mainnet_gate(
    f: &StartupFacts,
    network: NetworkKind,
    allow_unisolated: bool,
) -> Result<Vec<String>, Refusal> {
    if network != NetworkKind::Mainnet {
        return Ok(Vec::new());
    }
    let reasons = blocking_reasons(f);
    if reasons.is_empty() || allow_unisolated {
        Ok(reasons)
    } else {
        Err(Refusal { reasons })
    }
}

/// The log lines for the flag: none unless it was given on mainnet; then one line that says so,
/// whether or not a finding was overridden, and one per overridden finding.
pub fn flag_log_lines(
    network: NetworkKind,
    allow_unisolated: bool,
    overridden: &[String],
) -> Vec<String> {
    if network != NetworkKind::Mainnet || !allow_unisolated {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "--allow-unisolated-mainnet given: this mainnet start does not require a boundary between the daemon and an agent ({} finding(s) overridden)",
        overridden.len()
    )];
    lines.extend(
        overridden
            .iter()
            .map(|r| format!("--allow-unisolated-mainnet: starting on mainnet although {r}")),
    );
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::warnings::{startup_warnings, LoginUid};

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

    fn gate(f: &StartupFacts, network: NetworkKind, allow: bool) -> Result<Vec<String>, Refusal> {
        mainnet_gate(f, network, allow)
    }

    #[test]
    fn mainnet_with_a_quiet_isolated_deployment_starts_without_reasons() {
        assert_eq!(gate(&quiet(), NetworkKind::Mainnet, false), Ok(vec![]));
    }

    #[test]
    fn mainnet_is_refused_for_each_not_isolated_condition_and_the_reason_is_the_warning() {
        let cases = [
            StartupFacts {
                socket_mode: 0o600,
                ..quiet()
            },
            StartupFacts {
                loginuid: LoginUid::Set(998),
                ..quiet()
            },
        ];
        for f in cases {
            let Err(r) = gate(&f, NetworkKind::Mainnet, false) else {
                panic!("not refused: {f:?}");
            };
            // The refusal quotes the very lines the warnings print: one source.
            for reason in &r.reasons {
                assert!(startup_warnings(&f).contains(reason), "{reason}");
            }
            assert_eq!(r.reasons.len(), 1);
            assert!(r.to_string().contains("--allow-unisolated-mainnet"), "{r}");
            assert!(r.to_string().contains("docs/DEPLOY-docker.md"), "{r}");
        }
    }

    #[test]
    fn the_flag_lets_an_unisolated_mainnet_start_and_returns_the_reasons_to_log() {
        let f = StartupFacts {
            socket_mode: 0o600,
            loginuid: LoginUid::Set(998),
            ..quiet()
        };
        let Ok(reasons) = gate(&f, NetworkKind::Mainnet, true) else {
            panic!("refused with the flag");
        };
        assert_eq!(reasons.len(), 2, "{reasons:?}");
    }

    #[test]
    fn testnet_is_never_refused_and_has_no_reasons() {
        let f = StartupFacts {
            socket_mode: 0o600,
            loginuid: LoginUid::Set(998),
            euid: None,
            ..quiet()
        };
        assert_eq!(gate(&f, NetworkKind::Testnet, false), Ok(vec![]));
    }

    #[test]
    fn an_unknown_fact_is_refused_on_mainnet_but_silent_in_warnings() {
        let f = StartupFacts {
            euid: None,
            ..quiet()
        };
        assert!(startup_warnings(&f).is_empty());
        let Err(r) = gate(&f, NetworkKind::Mainnet, false) else {
            panic!("unknown facts were not refused");
        };
        assert!(r.reasons[0].contains("cannot tell"), "{r}");
        assert!(gate(&f, NetworkKind::Mainnet, true).is_ok());
    }

    #[test]
    fn the_other_warnings_do_not_refuse_and_a_container_warns_without_refusing() {
        for f in [
            StartupFacts {
                os: "macos".into(),
                ..quiet()
            },
            StartupFacts {
                osrelease: Some("6.18-microsoft-standard-WSL2".into()),
                ..quiet()
            },
            StartupFacts {
                euid: Some(0),
                container: true,
                container_evidence: true,
                ..quiet()
            },
            StartupFacts {
                container: true,
                ..quiet()
            },
        ] {
            assert_eq!(gate(&f, NetworkKind::Mainnet, false), Ok(vec![]), "{f:?}");
        }
        let w = startup_warnings(&StartupFacts {
            container: true,
            ..quiet()
        });
        assert_eq!(w.len(), 1);
        assert!(
            w[0].contains("container") && w[0].contains("host was not checked"),
            "{w:?}"
        );
    }

    /// A deployment is shown to have a boundary only by positive evidence: a service account
    /// with no login session (what the bundled systemd unit gives) or a container (Compose).
    #[test]
    fn the_bundled_deployments_keep_starting_on_mainnet() {
        // systemd: User=zenvoy (a system uid), started by PID 1, loginuid unset.
        let systemd = StartupFacts {
            euid: Some(998),
            ..quiet()
        };
        assert_eq!(gate(&systemd, NetworkKind::Mainnet, false), Ok(vec![]));
        // The reference isolated deployment (ADR-0012): `runuser -u zenvoy` from a human login.
        let runuser = StartupFacts {
            euid: Some(998),
            loginuid: LoginUid::Set(1000),
            ..quiet()
        };
        assert_eq!(gate(&runuser, NetworkKind::Mainnet, false), Ok(vec![]));
        // Compose: uid 10499 inside a container; the login uid there is unset or unreadable.
        for loginuid in [LoginUid::Unset, LoginUid::Unknown] {
            let compose = StartupFacts {
                euid: Some(10499),
                container: true,
                container_evidence: true,
                loginuid,
                ..quiet()
            };
            assert_eq!(gate(&compose, NetworkKind::Mainnet, false), Ok(vec![]));
        }
    }

    #[test]
    fn no_evidence_of_a_boundary_is_refused_on_mainnet_and_silent_in_warnings() {
        let cases = [
            // The login uid could not be read, or is not there (no audit, macOS, masked /proc).
            StartupFacts {
                loginuid: LoginUid::Unknown,
                ..quiet()
            },
            StartupFacts {
                os: "macos".into(),
                osrelease: None,
                loginuid: LoginUid::Unknown,
                ..quiet()
            },
            StartupFacts {
                osrelease: Some("6.18-microsoft-standard-WSL2".into()),
                loginuid: LoginUid::Unknown,
                ..quiet()
            },
            // No login session, but an ordinary (human range) or root account.
            StartupFacts {
                euid: Some(1000),
                ..quiet()
            },
            StartupFacts {
                euid: Some(0),
                ..quiet()
            },
        ];
        for f in cases {
            let Err(r) = gate(&f, NetworkKind::Mainnet, false) else {
                panic!("started without evidence of a boundary: {f:?}");
            };
            assert!(r.reasons[0].contains("no evidence of a boundary"), "{r}");
            assert!(gate(&f, NetworkKind::Mainnet, true).is_ok());
            assert_eq!(gate(&f, NetworkKind::Testnet, false), Ok(vec![]));
            assert!(!startup_warnings(&f)
                .iter()
                .any(|w| w.contains("no evidence")));
        }
    }

    #[test]
    fn every_socket_mode_that_leaves_the_owner_alone_is_refused() {
        for mode in [0o600, 0o700, 0o640, 0o200, 0o400, 0o1600, 0o4600, 0o10600] {
            let f = StartupFacts {
                socket_mode: mode,
                ..quiet()
            };
            let Err(r) = gate(&f, NetworkKind::Mainnet, false) else {
                panic!("mode {mode:o} was not refused");
            };
            assert!(
                r.reasons[0].contains(&format!("--socket-mode {mode:o}")),
                "{r}"
            );
        }
        for mode in [0o660, 0o620, 0o770, 0o2660] {
            let f = StartupFacts {
                socket_mode: mode,
                ..quiet()
            };
            assert_eq!(
                gate(&f, NetworkKind::Mainnet, false),
                Ok(vec![]),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn on_windows_the_refusal_does_not_suggest_a_socket_mode() {
        let f = StartupFacts {
            os: "windows".into(),
            osrelease: None,
            euid: None,
            socket_mode: 0o600,
            loginuid: LoginUid::Unknown,
            container: false,
            container_evidence: false,
            init_userns: false,
        };
        let Err(r) = gate(&f, NetworkKind::Mainnet, false) else {
            panic!("windows mainnet started without the flag");
        };
        assert!(!r.to_string().contains("socket-mode"), "{r}");
        assert!(r.to_string().contains("--allow-unisolated-mainnet"), "{r}");
        assert!(gate(&f, NetworkKind::Mainnet, true).is_ok());
    }

    /// A marker anyone can create (the `container` variable) is a hint and a warning, never
    /// evidence: a container with no marker the daemon's account cannot forge is refused.
    #[test]
    fn a_container_marker_that_needs_no_root_is_not_evidence() {
        let f = StartupFacts {
            euid: Some(1000),
            loginuid: LoginUid::Unknown,
            container: true,
            container_evidence: false,
            ..quiet()
        };
        let Err(r) = gate(&f, NetworkKind::Mainnet, false) else {
            panic!("a forgeable marker was taken as evidence");
        };
        assert!(r.reasons[0].contains("no evidence of a boundary"), "{r}");
        assert!(startup_warnings(&f).iter().any(|w| w.contains("container")));
        let proved = StartupFacts {
            container_evidence: true,
            ..f
        };
        assert_eq!(gate(&proved, NetworkKind::Mainnet, false), Ok(vec![]));
    }

    /// The reference isolated deployment (ADR-0012, `runuser -u zenvoy` from a human login):
    /// the login uid stays the human's, the daemon runs under a system uid.
    #[test]
    fn a_system_uid_launched_from_a_human_login_is_evidence() {
        let f = StartupFacts {
            euid: Some(998),
            loginuid: LoginUid::Set(1000),
            ..quiet()
        };
        assert_eq!(gate(&f, NetworkKind::Mainnet, false), Ok(vec![]));
        // Same uid as the login uid: a login account, refused.
        let same = StartupFacts {
            euid: Some(998),
            loginuid: LoginUid::Set(998),
            ..quiet()
        };
        assert!(gate(&same, NetworkKind::Mainnet, false).is_err());
        // A human-range uid launched from another login is not a service account.
        let human = StartupFacts {
            euid: Some(1001),
            loginuid: LoginUid::Set(1000),
            ..quiet()
        };
        assert!(gate(&human, NetworkKind::Mainnet, false).is_err());
    }

    /// The flag's own warning is logged whenever it is given on mainnet, with or without findings.
    #[test]
    fn the_flag_warning_is_logged_even_when_no_finding_was_overridden() {
        let none = flag_log_lines(NetworkKind::Mainnet, true, &[]);
        assert_eq!(none.len(), 1, "{none:?}");
        assert!(
            none[0].contains("--allow-unisolated-mainnet given"),
            "{none:?}"
        );
        assert!(none[0].contains("0 finding(s)"), "{none:?}");
        let two = flag_log_lines(NetworkKind::Mainnet, true, &["a".into(), "b".into()]);
        assert_eq!(two.len(), 3, "{two:?}");
        assert!(flag_log_lines(NetworkKind::Mainnet, false, &[]).is_empty());
        assert!(flag_log_lines(NetworkKind::Testnet, true, &["a".into()]).is_empty());
    }

    /// The uid and container evidence is read in the daemon's own namespaces, and an account that
    /// starts the daemon can map itself any uid in a user namespace it creates without root. So
    /// the evidence counts only in the host's user namespace; elsewhere the flag is needed.
    #[test]
    fn evidence_read_outside_the_hosts_user_namespace_is_not_evidence() {
        let shapes = [
            StartupFacts {
                euid: Some(998),
                loginuid: LoginUid::Unset,
                ..quiet()
            },
            StartupFacts {
                euid: Some(998),
                loginuid: LoginUid::Set(0),
                ..quiet()
            },
            StartupFacts {
                euid: Some(10499),
                container: true,
                container_evidence: true,
                ..quiet()
            },
        ];
        for f in shapes {
            let host = StartupFacts {
                init_userns: true,
                ..f.clone()
            };
            assert_eq!(
                gate(&host, NetworkKind::Mainnet, false),
                Ok(vec![]),
                "{host:?}"
            );
            let inner = StartupFacts {
                init_userns: false,
                ..f
            };
            let Err(r) = gate(&inner, NetworkKind::Mainnet, false) else {
                panic!("started from a user namespace of its own: {inner:?}");
            };
            assert!(r.reasons[0].contains("no evidence of a boundary"), "{r}");
            assert!(gate(&inner, NetworkKind::Mainnet, true).is_ok());
            assert_eq!(gate(&inner, NetworkKind::Testnet, false), Ok(vec![]));
            assert!(!startup_warnings(&inner)
                .iter()
                .any(|w| w.contains("no evidence")));
        }
    }
}
