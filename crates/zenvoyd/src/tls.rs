//! The process's TLS provider (ADR-0040).
//!
//! Every outbound TLS client in zenvoyd (tonic to lightwalletd, reqwest to merchants, the Tor
//! paths of zcash_client_backend and Arti's relay links) takes the rustls process default
//! provider. This module is the one place that installs it: the `aws-lc-rs` provider, whose
//! key-exchange order starts with the hybrid group X25519MLKEM768. Servers without that group
//! still get X25519; post-quantum key exchange is offered, never required.

use rustls::crypto::CryptoProvider;
use rustls::NamedGroup;

/// Why the process does not have the provider this module installs.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TlsProviderError {
    #[error("another TLS provider was installed before zenvoyd's (ADR-0040)")]
    AlreadyInstalled,
    #[error(
        "the TLS provider does not offer the hybrid post-quantum group X25519MLKEM768 first; \
         this build lacks rustls' prefer-post-quantum feature (ADR-0040)"
    )]
    NoHybridFirst,
}

/// The provider zenvoyd uses for every TLS connection.
pub fn product_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Whether `provider` offers X25519MLKEM768 as its first key-exchange group, which is what a
/// client sends its first key share for.
pub fn check_provider(provider: &CryptoProvider) -> Result<(), TlsProviderError> {
    match provider.kx_groups.first() {
        Some(g) if g.name() == NamedGroup::X25519MLKEM768 => Ok(()),
        _ => Err(TlsProviderError::NoHybridFirst),
    }
}

/// Installs the product provider as the process default and checks what is installed. Called
/// once, as the first statement of `main`; no other non-test code installs a provider.
pub fn install_tls_provider() -> Result<(), TlsProviderError> {
    let provider = product_provider();
    check_provider(&provider)?;
    provider
        .install_default()
        .map_err(|_| TlsProviderError::AlreadyInstalled)?;
    match CryptoProvider::get_default() {
        Some(installed) => check_provider(installed),
        None => Err(TlsProviderError::AlreadyInstalled),
    }
}

/// Test code gets the product provider through this, never by installing one of its own, so no
/// test result depends on which test ran first (ADR-0040).
#[cfg(test)]
pub fn ensure_test_provider() {
    let _ = install_tls_provider();
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_product_provider_offers_the_hybrid_group_first() {
        assert_eq!(check_provider(&product_provider()), Ok(()));
        let groups: Vec<_> = product_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    }

    #[test]
    fn ring_is_rejected() {
        let ring = rustls::crypto::ring::default_provider();
        assert_eq!(check_provider(&ring), Err(TlsProviderError::NoHybridFirst));
    }

    #[test]
    fn aws_lc_without_the_hybrid_group_first_is_rejected() {
        let mut p = product_provider();
        p.kx_groups
            .retain(|g| g.name() != NamedGroup::X25519MLKEM768);
        assert_eq!(check_provider(&p), Err(TlsProviderError::NoHybridFirst));
        let mut p = product_provider();
        p.kx_groups.rotate_left(1);
        assert_eq!(check_provider(&p), Err(TlsProviderError::NoHybridFirst));
    }

    #[test]
    fn a_second_install_is_an_error_and_the_default_stays_hybrid() {
        ensure_test_provider();
        assert_eq!(
            install_tls_provider(),
            Err(TlsProviderError::AlreadyInstalled)
        );
        assert_eq!(
            check_provider(CryptoProvider::get_default().unwrap()),
            Ok(())
        );
    }

    /// The only non-test files allowed to install or build a TLS provider, relative to `crates/`.
    const PROVIDER_ALLOWLIST: &[&str] = &["zenvoyd/src/tls.rs"];

    /// Tripwire (ADR-0040): `main` installs the provider before anything else, and no other
    /// non-test code in the product crates installs one, builds a TLS config with its own
    /// provider, hands a client a preconfigured TLS config, or names the ring provider.
    ///
    /// Scope: every `.rs` file under `crates/`. Allowed, and only these: the files in
    /// [`PROVIDER_ALLOWLIST`], files under a `tests` directory, and a module's unit tests (the
    /// text after its `#[cfg(test)]\nmod tests`). `demo/` is out of scope: it is demo code,
    /// each demo binary installs aws-lc-rs once as the first statement of its own `main`
    /// (ADR-0040 amendment for #226), and it is checked by review, not by this test.
    ///
    /// Limits: a source scan cannot see a Cargo feature that switches a dependency to ring, a
    /// custom tonic connector (`connect_with_connector`), a third-party provider crate, or a
    /// name assembled to evade the patterns. Those are checked by review and by `cargo deny`.
    #[test]
    fn the_provider_has_one_install_site_run_first() {
        let main = include_str!("main.rs");
        let body = main
            .split_once("fn main() -> Result<()> {")
            .map(|(_, b)| b.trim_start())
            .unwrap();
        assert!(
            body.starts_with("let tls = tls::install_tls_provider();"),
            "main must call install_tls_provider() first"
        );

        // The scan covers `crates/`; a new workspace member outside it needs a decision here.
        let root = include_str!("../../../Cargo.toml");
        assert!(
            root.contains("members = [\"crates/*\", \"demo/*\"]"),
            "workspace members changed: extend this tripwire's scope or record why not"
        );

        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut offenders = Vec::new();
        let mut stack = vec![crates.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n != "target") {
                        stack.push(path);
                    }
                    continue;
                }
                let rel = path.strip_prefix(&crates).unwrap();
                if path.extension().is_none_or(|e| e != "rs")
                    || rel.components().any(|c| c.as_os_str() == "tests")
                    || PROVIDER_ALLOWLIST
                        .iter()
                        .any(|a| rel == std::path::Path::new(a))
                {
                    continue;
                }
                let src = std::fs::read_to_string(&path).unwrap();
                // A module's unit tests are skipped: from `#[cfg(test)]\nmod tests` to the
                // module's closing brace at column 0. Code after it is scanned.
                let product = match src.split_once("#[cfg(test)]\nmod tests") {
                    Some((before, rest)) => {
                        let after = rest.split_once("\n}\n").map_or("", |(_, a)| a);
                        format!("{before}{after}")
                    }
                    None => src.clone(),
                };
                // A client built with its own provider would bypass the process default too.
                if [
                    "install_default(",
                    "builder_with_provider(",
                    "with_provider_and_",
                    "use_preconfigured_tls(",
                    "builder_with_details(",
                    // A client held to TLS 1.2 has no hybrid group, whatever its provider.
                    "with_protocol_versions(",
                    "max_tls_version(",
                    "TLS12",
                    "crypto::ring",
                    "crypto::{",
                    "ring::default_provider",
                    "CryptoProvider {",
                ]
                .iter()
                .any(|p| product.contains(p))
                {
                    offenders.push(path);
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "provider installed or bypassed in {offenders:?}"
        );
    }
}
