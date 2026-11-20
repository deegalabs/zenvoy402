//! Operator-owned spend policy (ADR-0010). Loaded once at daemon start; there is no API to
//! change it at runtime. The file must not be writable by group/others.

use std::{collections::BTreeMap, path::Path};

use serde::Deserialize;

pub const POLICY_FILE: &str = "policy.toml";

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy file not found at {0}")]
    NotFound(String),
    #[error("policy file {0} is writable by group or others; refusing to load (chmod 600)")]
    InsecurePermissions(String),
    #[error("policy file is invalid: {0}")]
    Parse(String),
    #[error("policy is inconsistent: {0}")]
    Invalid(String),
    #[error("policy I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Per-domain rule. A domain without a rule is denied.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DomainRule {
    /// The only Unified Address this domain may be paid at (payee pinning).
    pub pay_to: String,
    /// Maximum price for a single resource from this domain.
    pub max_price_zats: u64,
    /// Optional rolling-24h budget for this domain (in addition to the global one).
    #[serde(default)]
    pub daily_budget_zats: Option<u64>,
    /// Lets the daemon connect to this domain when its name resolves to an address that is not
    /// publicly routable (loopback, private, link-local and the other special-purpose ranges).
    /// Off by default: on the clearnet path such an answer is refused before any connection
    /// (ADR-0034, #73). For local and private test merchants only; refused when the policy
    /// loads on mainnet. A binary that predates the key refuses the file (unknown field).
    #[serde(default)]
    pub allow_private_addresses: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// "testnet" or "mainnet"; must match the daemon's network.
    pub network: String,
    /// Hard cap for any single payment.
    pub max_per_call_zats: u64,
    /// Global rolling-24h budget across all domains.
    pub daily_budget_zats: u64,
    /// Maximum number of payments approved in any rolling 60 s window.
    pub max_payments_per_minute: u32,
    /// Maximum internal self-transfers (note splits) per rolling 24 h; bounds fee drain.
    #[serde(default = "default_internal_per_day")]
    pub max_internal_per_day: u32,
    /// Ceiling for the network fee of one transaction (payment or note split). Each approval
    /// counts the price plus this amount against the budgets, a note split counts this amount,
    /// and the wallet refuses to build a transaction whose fee is higher (ADR-0019). The most a
    /// payment can take out of the wallet is `max_per_call_zats + max_fee_zats`.
    #[serde(default = "default_max_fee")]
    pub max_fee_zats: u64,
    /// Allowlisted domains keyed by lowercase ASCII host name.
    #[serde(default)]
    pub domains: BTreeMap<String, DomainRule>,
}

/// The fee ceiling applied when `policy.toml` has no `max_fee_zats`: 5,000 zats (the ZIP 317
/// marginal fee) times 5 logical actions, the shape of a payment or note split whose change is
/// divided into 4 notes (4 change outputs + 1 payment output). ADR-0019 has the arithmetic.
pub const DEFAULT_MAX_FEE_ZATS: u64 = 25_000;

fn default_max_fee() -> u64 {
    DEFAULT_MAX_FEE_ZATS
}

fn default_internal_per_day() -> u32 {
    24
}

impl Policy {
    pub fn from_toml(text: &str, expected_network: &str) -> Result<Self, PolicyError> {
        let policy: Policy = toml::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        // A policy written before `max_fee_zats` existed gets the default; say so when that
        // default is what makes the policy invalid.
        let fee_key_present = toml::from_str::<toml::Table>(text)
            .map(|t| t.contains_key("max_fee_zats"))
            .unwrap_or(true);
        policy.validate(expected_network, fee_key_present)?;
        Ok(policy)
    }

    /// Loads and validates the policy file, refusing group/world-writable files on Unix.
    pub fn load(path: &Path, expected_network: &str) -> Result<Self, PolicyError> {
        Self::load_with_hash(path, expected_network).map(|(p, _)| p)
    }

    /// Like [`Policy::load`], also returning the SHA-256 (hex) of the exact file bytes so the
    /// daemon can record policy changes in the ledger.
    pub fn load_with_hash(
        path: &Path,
        expected_network: &str,
    ) -> Result<(Self, String), PolicyError> {
        use sha2::{Digest, Sha256};
        if !path.exists() {
            return Err(PolicyError::NotFound(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(PolicyError::InsecurePermissions(path.display().to_string()));
            }
        }
        let bytes = std::fs::read(path)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| PolicyError::Parse("policy file is not valid UTF-8".into()))?;
        let policy = Self::from_toml(text, expected_network)?;
        Ok((policy, hex::encode(Sha256::digest(&bytes))))
    }

    fn validate(&self, expected_network: &str, fee_key_present: bool) -> Result<(), PolicyError> {
        let invalid = |m: String| Err(PolicyError::Invalid(m));
        if self.network != expected_network {
            return invalid(format!(
                "policy is for {:?} but daemon runs on {expected_network:?}",
                self.network
            ));
        }
        if self.max_per_call_zats == 0 || self.daily_budget_zats == 0 {
            return invalid("caps must be greater than zero".into());
        }
        if self.max_per_call_zats > self.daily_budget_zats {
            return invalid("max_per_call_zats exceeds daily_budget_zats".into());
        }
        if self.max_payments_per_minute == 0 {
            return invalid("max_payments_per_minute must be greater than zero".into());
        }
        if self.max_fee_zats == 0 || self.max_fee_zats > self.daily_budget_zats {
            return invalid(if fee_key_present {
                "max_fee_zats must be in 1..=daily_budget_zats".into()
            } else {
                format!(
                    "max_fee_zats is missing from the policy file, so its default of \
                     {DEFAULT_MAX_FEE_ZATS} zats applies, which is above daily_budget_zats; \
                     add max_fee_zats = <ceiling in 1..=daily_budget_zats> (ADR-0019)"
                )
            });
        }
        for (host, rule) in &self.domains {
            if normalize_host(host).as_deref() != Some(host.as_str()) {
                return invalid(format!(
                    "domain key {host:?} must be a lowercase ASCII host name that the HTTP \
                     client's URL parser reads unchanged: a label starting with `xn--` must be \
                     valid punycode, and a last label that is all digits or a `0x` number makes \
                     the name an address, which is refused (ADR-0025)"
                ));
            }
            if rule.pay_to.trim().is_empty() || rule.pay_to.trim() != rule.pay_to {
                return invalid(format!(
                    "domain {host:?}: pay_to must be a non-empty address without whitespace"
                ));
            }
            if rule.max_price_zats == 0 || rule.max_price_zats > self.max_per_call_zats {
                return invalid(format!(
                    "domain {host:?}: max_price_zats must be in 1..=max_per_call_zats"
                ));
            }
            if rule.allow_private_addresses && self.network == "mainnet" {
                return invalid(format!(
                    "domain {host:?}: allow_private_addresses is refused on mainnet; it lets the \
                     daemon connect to non-public addresses and exists for local test merchants \
                     only (ADR-0034)"
                ));
            }
            if let Some(b) = rule.daily_budget_zats {
                if b == 0 || b > self.daily_budget_zats {
                    return invalid(format!(
                        "domain {host:?}: daily_budget_zats must be in 1..=daily_budget_zats"
                    ));
                }
            }
        }
        Ok(())
    }

    /// The domains whose `allow_private_addresses` is set, in key order.
    pub fn private_address_domains(&self) -> Vec<&str> {
        self.domains
            .iter()
            .filter(|(_, r)| r.allow_private_addresses)
            .map(|(h, _)| h.as_str())
            .collect()
    }

    /// A conservative starting policy: testnet-sized caps and no allowed domains (deny-all).
    pub fn default_toml(network: &str) -> String {
        format!(
            "# Zenvoy402 spend policy. Owned by the operator; the agent cannot change it.\n\
             # Domains not listed below are denied. Amounts are in zatoshis (1 ZEC = 100000000).\n\
             network = \"{network}\"\n\
             max_per_call_zats = 100000\n\
             daily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\n\
             max_internal_per_day = 24\n\
             # Network-fee ceiling per transaction. A payment counts price + this against the\n\
             # budgets, a note split counts this; the wallet refuses to build above it.\n\
             # 25000 = 5 actions x 5000 (a 4-way change split). Must be in 1..=daily_budget_zats.\n\
             max_fee_zats = {DEFAULT_MAX_FEE_ZATS}\n\
             \n\
             # [domains.\"api.example.com\"]\n\
             # pay_to = \"utest1...\"          # the ONLY address this domain may be paid at\n\
             # max_price_zats = 50000\n\
             # daily_budget_zats = 200000     # optional per-domain cap\n\
             # allow_private_addresses = true # testnet only: a local or private test merchant\n"
        )
    }
}

/// Normalizes a host for policy lookup: ASCII only (punycode required for IDNs, which
/// blocks homograph look-alikes), lowercased, single trailing dot removed, no ports/paths,
/// and read as the same host by the `url` crate the HTTP client uses.
pub fn normalize_host(host: &str) -> Option<String> {
    let h = host.strip_suffix('.').unwrap_or(host);
    if h.is_empty() || h.len() > 253 || !h.is_ascii() {
        return None;
    }
    let valid = h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if !valid {
        return None;
    }
    let name = h.to_ascii_lowercase();
    // The HTTP client (reqwest) parses the URL with the `url` crate. The guard must decide on
    // the host the client connects to, so a name `url` refuses (e.g. an `xn--` label that is
    // not valid punycode) or reads differently (e.g. `127.1` as an address) is refused here,
    // for policy keys and for requests alike (#41).
    match url::Url::parse(&format!("https://{name}/")) {
        Ok(u) if u.host_str() == Some(name.as_str()) => Some(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
network = "testnet"
max_per_call_zats = 100000
daily_budget_zats = 1000000
max_payments_per_minute = 10

[domains."api.example.com"]
pay_to = "utest1abc"
max_price_zats = 50000
daily_budget_zats = 200000
"#;

    #[test]
    fn parses_valid_policy() {
        let p = Policy::from_toml(GOOD, "testnet").unwrap();
        assert_eq!(p.domains["api.example.com"].max_price_zats, 50000);
        assert_eq!(p.max_internal_per_day, 24);
    }

    #[test]
    fn rejects_network_mismatch() {
        assert!(matches!(
            Policy::from_toml(GOOD, "mainnet"),
            Err(PolicyError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{GOOD}\nallow_everything = true\n");
        assert!(matches!(
            Policy::from_toml(&text, "testnet"),
            Err(PolicyError::Parse(_))
        ));
    }

    // #73: the per-domain opt-out of the merchant address policy is read on testnet, is off
    // when absent, and is refused when the policy loads on mainnet.
    #[test]
    fn allow_private_addresses_is_per_domain_and_off_by_default() {
        let p = Policy::from_toml(GOOD, "testnet").unwrap();
        assert!(!p.domains["api.example.com"].allow_private_addresses);
        assert!(p.private_address_domains().is_empty());
        let text = format!(
            "{GOOD}allow_private_addresses = true\n\n[domains.\"other.example.com\"]\npay_to = \"utest1def\"\nmax_price_zats = 1000\n"
        );
        let p = Policy::from_toml(&text, "testnet").unwrap();
        assert!(p.domains["api.example.com"].allow_private_addresses);
        assert!(!p.domains["other.example.com"].allow_private_addresses);
        assert_eq!(p.private_address_domains(), ["api.example.com"]);
    }

    #[test]
    fn allow_private_addresses_is_refused_on_mainnet() {
        let main = GOOD.replace("\"testnet\"", "\"mainnet\"");
        assert!(Policy::from_toml(&main, "mainnet").is_ok());
        for value in ["true", "false"] {
            let text = format!("{main}allow_private_addresses = {value}\n");
            let r = Policy::from_toml(&text, "mainnet");
            if value == "true" {
                let err = r.unwrap_err();
                assert!(matches!(err, PolicyError::Invalid(_)), "{err}");
                assert!(err.to_string().contains("allow_private_addresses"), "{err}");
                assert!(err.to_string().contains("mainnet"), "{err}");
            } else {
                assert!(r.is_ok(), "false is the default and harmless");
            }
        }
    }

    // A parser that does not know a domain key refuses the file (fail closed), as older
    // binaries do with `allow_private_addresses`; a misspelling is refused the same way.
    #[test]
    fn a_misspelled_domain_key_is_refused() {
        let text = format!("{GOOD}allow_private_address = true\n");
        assert!(matches!(
            Policy::from_toml(&text, "testnet"),
            Err(PolicyError::Parse(_))
        ));
        let text = format!("{GOOD}allow_private_addresses = \"yes\"\n");
        assert!(matches!(
            Policy::from_toml(&text, "testnet"),
            Err(PolicyError::Parse(_))
        ));
    }

    // The key is part of the file, so the hash the ledger records changes with it.
    #[cfg(unix)]
    #[test]
    fn the_recorded_policy_hash_changes_with_the_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE);
        let hash = |text: &str| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            Policy::load_with_hash(&path, "testnet").unwrap().1
        };
        let without = hash(GOOD);
        let with = hash(&format!("{GOOD}allow_private_addresses = true\n"));
        assert_ne!(without, with);
    }

    #[test]
    fn rejects_inconsistent_caps() {
        let text = GOOD.replace("max_per_call_zats = 100000", "max_per_call_zats = 5000000");
        assert!(matches!(
            Policy::from_toml(&text, "testnet"),
            Err(PolicyError::Invalid(_))
        ));
        let text = GOOD.replace("max_price_zats = 50000", "max_price_zats = 200000");
        assert!(matches!(
            Policy::from_toml(&text, "testnet"),
            Err(PolicyError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_non_canonical_domain_keys() {
        let text = GOOD.replace("api.example.com", "API.Example.com");
        assert!(matches!(
            Policy::from_toml(&text, "testnet"),
            Err(PolicyError::Invalid(_))
        ));
    }

    #[test]
    fn default_policy_is_valid_and_denies_everything() {
        let p = Policy::from_toml(&Policy::default_toml("testnet"), "testnet").unwrap();
        assert!(p.domains.is_empty());
    }

    #[test]
    fn host_normalization() {
        assert_eq!(
            normalize_host("API.Example.COM.").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_host("xn--pple-43d.com").as_deref(),
            Some("xn--pple-43d.com")
        );
        assert_eq!(
            normalize_host("аpple.com"),
            None,
            "Cyrillic homograph must be rejected"
        );
        assert_eq!(normalize_host("example.com:443"), None);
        assert_eq!(normalize_host("evil.com/x"), None);
        assert_eq!(normalize_host("-bad.com"), None);
        assert_eq!(normalize_host(""), None);
    }

    /// The guard and the HTTP client (`url`, as reqwest uses it) must read the same host from
    /// every host the guard accepts: a label the client refuses is refused here too (#41).
    #[test]
    fn a_host_the_http_client_refuses_or_reads_differently_is_refused() {
        // `xn--` followed by something that is not valid punycode (found by the url_host fuzzer).
        assert_eq!(normalize_host("xn--ttp--8a0m"), None);
        assert_eq!(normalize_host("xn--ttp--8a0m.example.com."), None);
        assert_eq!(normalize_host("api.xn--"), None);
        // Numeric forms the client reads as an address.
        assert_eq!(normalize_host("127.1"), None);
        assert_eq!(normalize_host("0x7f.1"), None);
        let toml = "network = \"testnet\"\nmax_per_call_zats = 10\ndaily_budget_zats = 100\n\
             max_payments_per_minute = 1\nmax_fee_zats = 10\n\
             [domains.\"xn--ttp--8a0m.example.com\"]\npay_to = \"utest1a\"\nmax_price_zats = 5\n";
        assert!(Policy::from_toml(toml, "testnet").is_err());
        // Valid punycode and ordinary names are unchanged.
        assert!(normalize_host("xn--80ak6aa92e.com").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_group_writable_policy_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE);
        std::fs::write(&path, GOOD).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(
            Policy::load(&path, "testnet"),
            Err(PolicyError::InsecurePermissions(_))
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Policy::load(&path, "testnet").is_ok());
    }
}
