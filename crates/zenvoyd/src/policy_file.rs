//! The one way the daemon loads `policy.toml` (#202). Every command that reads the policy
//! (`run`, `send`, `split`, `pause`, `resume`, `ledger verify`, `policy-check`, `ledger
//! export`) goes through [`load`], so none of them can read a policy the others would refuse.
//!
//! It adds two things to the guard's loader: the uid the file must belong to (the effective
//! uid of this process, so the service account must own its own policy), and the payee rule
//! of the wallet applied to every pin. A pin that is not a Unified Address with an Orchard
//! receiver for this network, or not in the encoding the wallet records for it, refuses the
//! whole policy, not only its domain.

use std::path::Path;

use zenvoy_guard::{DomainRule, Policy, PolicyError, POLICY_FILE};
use zenvoy_wallet::{ensure_ironwood_recipient, recorded_encoding, NetworkKind, WalletError};

/// Loads, checks and validates `<dir>/policy.toml`; returns it with the SHA-256 of its bytes.
pub fn load(dir: &Path, network: NetworkKind) -> Result<(Policy, String), PolicyError> {
    let (policy, sha256) =
        Policy::load_with_hash(&dir.join(POLICY_FILE), network_name(network), owner())?;
    check_pins(&policy, network)?;
    Ok((policy, sha256))
}

/// Refuses a policy with any pin the wallet would refuse to pay.
fn check_pins(policy: &Policy, network: NetworkKind) -> Result<(), PolicyError> {
    for (host, rule) in &policy.domains {
        if let Err(e) = ensure_ironwood_recipient(network, &rule.pay_to) {
            let why = match e {
                WalletError::UnshieldedRecipient => {
                    "it has no Orchard receiver (a transparent or Sapling-only address)"
                }
                _ => "it is not an address for this network",
            };
            return Err(PolicyError::Invalid(format!(
                "domain {host:?}: pay_to must be a Unified Address with an Orchard receiver \
                 for {}, and {why}; the whole policy is refused",
                network_name(network)
            )));
        }
        // #186: the wallet records a payment's payee in its own encoding of the address, and
        // the pause check (I-211) and the per-domain wallet usage compare that record with
        // the pin. Another encoding of the same address would pause the daemon on every
        // payment to it, so it is refused, with the encoding to use.
        match recorded_encoding(&rule.pay_to) {
            Some(recorded) if recorded == rule.pay_to => {}
            Some(recorded) => {
                return Err(PolicyError::Invalid(format!(
                    "domain {host:?}: pay_to is not written in the encoding the wallet records \
                     for this address; use {recorded}; the whole policy is refused"
                )));
            }
            None => {
                return Err(PolicyError::Invalid(format!(
                    "domain {host:?}: pay_to is not an address the wallet can record; \
                     the whole policy is refused"
                )));
            }
        }
    }
    Ok(())
}

/// What `policy-check` and `policy-accept` show the operator before acceptance (ADR-0039): every
/// field of the policy and of each domain except `expires_at`, which the caller prints against its
/// clock. The patterns name every field, so a field added to `Policy` or `DomainRule` does not
/// compile until it is shown here.
pub fn summary(policy: &Policy) -> Vec<String> {
    let Policy {
        network,
        max_per_call_zats,
        daily_budget_zats,
        max_payments_per_minute,
        max_internal_per_day,
        max_fee_zats,
        expires_at: _,
        domains,
    } = policy;
    let mut lines = vec![
        format!(
            "policy OK: per-call {max_per_call_zats} zats, 24h budget {daily_budget_zats} zats, fee ceiling {max_fee_zats} zats per transaction, {max_payments_per_minute} payments/min, {} allowlisted domain(s)",
            domains.len()
        ),
        format!("network {network}; at most {max_internal_per_day} internal self-transfers (note splits) per day"),
    ];
    for (host, rule) in domains {
        let DomainRule {
            pay_to,
            max_price_zats,
            daily_budget_zats,
            allow_private_addresses,
            paths,
            methods,
        } = rule;
        let list = |v: &Option<Vec<String>>| {
            v.as_ref()
                .map_or_else(|| "any".to_string(), |v| v.join(", "))
        };
        lines.push(format!(
            "  {host} -> {pay_to} (max {max_price_zats} zats{})",
            if *allow_private_addresses {
                "; private addresses allowed (ADR-0034)"
            } else {
                ""
            }
        ));
        lines.push(format!(
            "    24h budget: {}; paths: {}; methods: {}",
            daily_budget_zats.map_or_else(|| "none".to_string(), |b| format!("{b} zats")),
            list(paths),
            list(methods)
        ));
    }
    lines
}

pub fn network_name(n: NetworkKind) -> &'static str {
    match n {
        NetworkKind::Testnet => "testnet",
        NetworkKind::Mainnet => "mainnet",
    }
}

#[cfg(unix)]
fn owner() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// No file-owner rule off Unix (the guard ignores the value there).
#[cfg(not(unix))]
fn owner() -> u32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const UA: &str = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
    // Testnet P2PKH for the key hash [7; 20], as in the wallet's own recipient test.
    const TRANSPARENT: &str = "tmAMWUnnjjpM7TDb81PykSxGJpThsw453ND";

    fn write(dir: &Path, pay_to: &str) {
        let text = format!(
            "network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\nmax_fee_zats = 25000\n\n\
             [domains.\"good.example\"]\npay_to = \"{UA}\"\nmax_price_zats = 50000\n\n\
             [domains.\"other.example\"]\npay_to = \"{pay_to}\"\nmax_price_zats = 50000\n"
        );
        let path = dir.join(POLICY_FILE);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn a_policy_whose_pins_the_wallet_can_pay_loads() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), UA);
        let (policy, _) = load(dir.path(), NetworkKind::Testnet).unwrap();
        assert_eq!(policy.domains.len(), 2);
    }

    // A pin the wallet would never pay used to load and deny every payment to that domain in
    // silence; now the operator learns it at start, and no domain runs on a half-valid policy.
    #[test]
    fn a_pin_the_wallet_would_refuse_refuses_the_whole_policy() {
        let dir = tempfile::tempdir().unwrap();
        for (bad, says) in [
            (TRANSPARENT, "no Orchard receiver"),
            ("utest1typo", "not an address for this network"),
            ("not-an-address", "not an address for this network"),
        ] {
            write(dir.path(), bad);
            match load(dir.path(), NetworkKind::Testnet) {
                Err(PolicyError::Invalid(m)) => {
                    assert!(m.contains("\"other.example\""), "{m}");
                    assert!(m.contains(says), "{bad}: {m}");
                    assert!(m.contains("whole policy"), "{m}");
                }
                other => panic!("{bad}: expected a refusal, got {other:?}"),
            }
        }
    }

    // #246: a pin with an Orchard receiver and also a transparent or a Sapling receiver loads, on
    // purpose. The payee rule asks for an Orchard receiver and the wallet pays that receiver
    // (`a_payee_ua_with_orchard_and_another_receiver_is_paid_in_ironwood_only` in zenvoy-wallet),
    // so the other receivers are never paid; refusing such an address would only refuse merchants
    // whose wallets publish the common multi-receiver UA.
    #[test]
    fn a_pin_with_orchard_and_another_receiver_loads() {
        use zenvoy_wallet::{fixture_payee_ua, fixture_ua_carries, ExtraReceiver};
        let dir = tempfile::tempdir().unwrap();
        for extra in [ExtraReceiver::Transparent, ExtraReceiver::Sapling] {
            let pin = fixture_payee_ua(NetworkKind::Testnet, extra).unwrap();
            assert!(
                fixture_ua_carries(NetworkKind::Testnet, &pin, extra),
                "{extra:?}"
            );
            write(dir.path(), &pin);
            let (policy, _) = load(dir.path(), NetworkKind::Testnet).unwrap();
            assert_eq!(policy.domains["other.example"].pay_to, pin, "{extra:?}");
        }
    }

    // #186: the wallet records the address it paid in the encoding `zcash_address` writes, and
    // the pause check (I-211) and the per-domain usage compare that record with the pin. These
    // strings decode to the receivers of `UA` but are not the encoding the wallet writes, so a
    // pin written this way would make every payment to it look like another payee's. The policy
    // is refused, and the message gives the encoding to use.
    const UA_OTHER_ENCODINGS: [&str; 3] = [
        "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvce7yq67v",
        "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvc6sh4vsn",
        "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvcmdppedp",
    ];

    #[test]
    fn a_pin_not_in_the_encoding_the_wallet_records_refuses_the_whole_policy() {
        let dir = tempfile::tempdir().unwrap();
        for other in UA_OTHER_ENCODINGS {
            assert!(
                ensure_ironwood_recipient(NetworkKind::Testnet, other).is_ok(),
                "{other} must decode as a payable address, or the test proves nothing"
            );
            assert!(!other.eq_ignore_ascii_case(UA));
            write(dir.path(), other);
            match load(dir.path(), NetworkKind::Testnet) {
                Err(PolicyError::Invalid(m)) => {
                    assert!(m.contains("\"other.example\""), "{m}");
                    assert!(m.contains("whole policy"), "{m}");
                    assert!(m.contains(UA), "the message gives the encoding to use: {m}");
                }
                other_result => panic!("{other}: expected a refusal, got {other_result:?}"),
            }
        }
    }

    #[test]
    fn a_testnet_pin_does_not_load_on_mainnet() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), UA);
        let text = std::fs::read_to_string(dir.path().join(POLICY_FILE)).unwrap();
        std::fs::write(
            dir.path().join(POLICY_FILE),
            text.replace("network = \"testnet\"", "network = \"mainnet\""),
        )
        .unwrap();
        match load(dir.path(), NetworkKind::Mainnet) {
            Err(PolicyError::Invalid(m)) => assert!(m.contains("for mainnet"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_file_rule_applies_through_the_daemons_loader() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), UA);
        std::fs::set_permissions(
            dir.path().join(POLICY_FILE),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(matches!(
            load(dir.path(), NetworkKind::Testnet),
            Err(PolicyError::Untrusted { .. })
        ));
    }
}
