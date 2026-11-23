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
            "refusing to start on mainnet: this deployment is not shown to be isolated ({}). \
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::warnings::startup_warnings;

    fn quiet() -> StartupFacts {
        StartupFacts {
            os: "linux".into(),
            osrelease: Some("6.8.0-45-generic".into()),
            euid: Some(998),
            socket_mode: 0o660,
            loginuid: None,
            container: false,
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
                loginuid: Some(998),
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
            loginuid: Some(998),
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
            loginuid: Some(998),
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
}
