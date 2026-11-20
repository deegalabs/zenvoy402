//! The merchant address policy of the clearnet fetcher (ADR-0034, #73).
//!
//! A merchant connection may only go to a publicly routable address, unless the operator set
//! `allow_private_addresses = true` on that domain in `policy.toml` (testnet only). The check
//! lives in the HTTP client's DNS resolver: the name is resolved once, every address of the
//! answer is checked, and the client connects only to the addresses this resolver returned, so
//! the address checked is the address used. One address outside the policy refuses the whole
//! answer. An address literal in a URL never reaches a resolver, so the fetcher checks it
//! against the same rule before sending (`check_literal`).
//!
//! Nothing here logs: the host and the addresses are payment metadata (I-120), and the error
//! names neither.

use std::{
    collections::BTreeSet,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
};

/// IPv4 ranges that are not publicly routable. Checked block by block on 2026-11-20 against the
/// IANA IPv4 and IPv6 Special-Purpose Address Registries as fetched that day by the security
/// review of #73 (ADR-0034): no block that IANA marks not globally reachable is let through. A
/// few globally reachable special-purpose blocks are refused too, which only errs on the closed
/// side.
const V4_NOT_PUBLIC: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),       // "this network", includes the unspecified address
    ([10, 0, 0, 0], 8),      // private
    ([100, 64, 0, 0], 10),   // shared address space (CGNAT)
    ([127, 0, 0, 0], 8),     // loopback
    ([169, 254, 0, 0], 16),  // link-local
    ([172, 16, 0, 0], 12),   // private
    ([192, 0, 0, 0], 24),    // IETF protocol assignments
    ([192, 0, 2, 0], 24),    // documentation (TEST-NET-1)
    ([192, 88, 99, 0], 24),  // 6to4 relay anycast (deprecated)
    ([192, 168, 0, 0], 16),  // private
    ([198, 18, 0, 0], 15),   // benchmarking
    ([198, 51, 100, 0], 24), // documentation (TEST-NET-2)
    ([203, 0, 113, 0], 24),  // documentation (TEST-NET-3)
    ([224, 0, 0, 0], 4),     // multicast
    ([240, 0, 0, 0], 4),     // reserved, includes the limited broadcast address
];

/// The NAT64 well-known prefix (RFC 6052): the last 32 bits are an IPv4 address, judged by the
/// IPv4 rule, so a DNS64 network still reaches public IPv4 merchants.
const NAT64_WKP: (u128, u8) = (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96);
/// Global unicast (2000::/3). Everything outside it is refused: unspecified, loopback,
/// IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) forms, discard-only, ORCHID, the
/// SRv6 block, unique local, link-local, site-local and multicast.
const V6_GLOBAL: (u128, u8) = (0x2000_0000_0000_0000_0000_0000_0000_0000, 3);
/// Inside 2000::/3 but not publicly routable, or carrying another address inside.
const V6_NOT_PUBLIC: &[(u128, u8)] = &[
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 23), // IETF protocol assignments (Teredo, ...)
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32), // documentation
    (0x2002_0000_0000_0000_0000_0000_0000_0000, 16), // 6to4 (embeds an IPv4 address)
    (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20), // documentation (RFC 9637)
];

fn in_v4(ip: Ipv4Addr, (net, len): ([u8; 4], u8)) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    u32::from(ip) & mask == u32::from_be_bytes(net) & mask
}

fn in_v6(ip: Ipv6Addr, (net, len): (u128, u8)) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    u128::from(ip) & mask == net & mask
}

/// Whether `ip` is publicly routable under this policy.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !V4_NOT_PUBLIC.iter().any(|r| in_v4(v4, *r)),
        IpAddr::V6(v6) => {
            if in_v6(v6, NAT64_WKP) {
                let o = v6.octets();
                return is_public(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])));
            }
            in_v6(v6, V6_GLOBAL) && !V6_NOT_PUBLIC.iter().any(|r| in_v6(v6, *r))
        }
    }
}

/// A refusal by the merchant address policy. Names neither the host nor the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRefused;

impl std::fmt::Display for AddressRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("merchant address outside the merchant address policy; no connection made")
    }
}

impl std::error::Error for AddressRefused {}

/// Which merchant domains may resolve to non-public addresses. Built once at start from the
/// policy the guard loaded, the same one whose hash the ledger records.
#[derive(Debug, Clone, Default)]
pub struct AddressPolicy {
    private_allowed: BTreeSet<String>,
}

impl AddressPolicy {
    /// No domain may use a non-public address (the tests' baseline; `run` builds the policy
    /// with `from_policy`).
    #[cfg(test)]
    pub fn strict() -> Self {
        Self::default()
    }

    /// The domains with `allow_private_addresses = true`.
    pub fn from_policy(policy: &zenvoy_guard::Policy) -> Self {
        Self {
            private_allowed: policy
                .private_address_domains()
                .into_iter()
                .map(str::to_string)
                .collect(),
        }
    }

    fn allows_private(&self, host: &str) -> bool {
        zenvoy_guard::normalize_host(host).is_some_and(|h| self.private_allowed.contains(&h))
    }

    /// Checks a whole answer for `host`: empty, or one address outside the policy, refuses it.
    pub fn check(&self, host: &str, addrs: &[IpAddr]) -> Result<(), AddressRefused> {
        if addrs.is_empty() {
            return Err(AddressRefused);
        }
        if self.allows_private(host) || addrs.iter().all(|ip| is_public(*ip)) {
            Ok(())
        } else {
            Err(AddressRefused)
        }
    }

    /// An address literal as the URL host (`[::1]` or `127.0.0.1`): it is connected to without
    /// any resolver, so it is checked here. No domain allowance applies to a literal.
    pub fn check_literal(host: &str) -> Result<(), AddressRefused> {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match bare.parse::<IpAddr>() {
            Ok(ip) if !is_public(ip) => Err(AddressRefused),
            _ => Ok(()),
        }
    }
}

/// The name lookup the resolver performs once per connection: the system resolver
/// (`getaddrinfo` through tokio), or a fixed answer in tests.
pub type Lookup = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>
        + Send
        + Sync,
>;

pub fn system_lookup() -> Lookup {
    Arc::new(|host: String| {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    })
}

/// The HTTP client's resolver: resolves once, checks every address, and hands the client
/// exactly the checked addresses (the client sets the URL's port on them).
pub struct CheckedResolver {
    pub policy: Arc<AddressPolicy>,
    pub lookup: Lookup,
}

impl reqwest::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let policy = self.policy.clone();
        let lookup = self.lookup.clone();
        Box::pin(async move {
            let addrs = lookup(host.clone()).await?;
            policy.check(&host, &addrs)?;
            let out: reqwest::dns::Addrs =
                Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn non_public_addresses_are_refused() {
        for a in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "::127.0.0.1",
            "::8.8.8.8",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "5f00::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip(a)), "{a} must be refused");
        }
    }

    #[test]
    fn public_addresses_pass() {
        for a in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700::1111",
            "2a00:1450::1",
            "2001:200::1",
            "3fff:1000::1",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(ip(a)), "{a} must pass");
        }
    }

    #[test]
    fn one_bad_address_refuses_the_whole_answer() {
        let p = AddressPolicy::strict();
        assert!(p.check("api.example.com", &[ip("93.184.216.34")]).is_ok());
        assert_eq!(
            p.check("api.example.com", &[ip("93.184.216.34"), ip("10.0.0.1")]),
            Err(AddressRefused)
        );
        assert_eq!(
            p.check("api.example.com", &[ip("2606:4700::1111"), ip("::1")]),
            Err(AddressRefused)
        );
        assert_eq!(p.check("api.example.com", &[]), Err(AddressRefused));
    }

    #[test]
    fn the_allowance_is_per_domain_and_keyed_on_the_normalized_name() {
        let policy = zenvoy_guard::Policy::from_toml(
            "network = \"testnet\"\nmax_per_call_zats = 10\ndaily_budget_zats = 100\n\
             max_payments_per_minute = 1\nmax_fee_zats = 10\n\
             [domains.\"local.test\"]\npay_to = \"utest1a\"\nmax_price_zats = 5\n\
             allow_private_addresses = true\n\
             [domains.\"api.example.com\"]\npay_to = \"utest1b\"\nmax_price_zats = 5\n",
            "testnet",
        )
        .unwrap();
        let p = AddressPolicy::from_policy(&policy);
        let lo = [ip("127.0.0.1"), ip("::1")];
        assert!(p.check("local.test", &lo).is_ok());
        assert!(
            p.check("LOCAL.test.", &lo).is_ok(),
            "same name as the guard reads"
        );
        assert_eq!(p.check("api.example.com", &lo), Err(AddressRefused));
        assert_eq!(p.check("sub.local.test", &lo), Err(AddressRefused));
        assert_eq!(p.check("local.test", &[]), Err(AddressRefused));
    }

    #[test]
    fn address_literals_are_judged_by_the_same_rule() {
        for h in [
            "127.0.0.1",
            "[::1]",
            "10.1.2.3",
            "[::ffff:127.0.0.1]",
            "[fe80::1]",
        ] {
            assert_eq!(AddressPolicy::check_literal(h), Err(AddressRefused), "{h}");
        }
        for h in [
            "8.8.8.8",
            "[2606:4700::1111]",
            "api.example.com",
            "localhost",
        ] {
            assert!(AddressPolicy::check_literal(h).is_ok(), "{h}");
        }
    }

    #[test]
    fn the_refusal_names_no_host_and_no_address() {
        let text = AddressRefused.to_string();
        assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
        assert!(!text.contains("example"), "{text}");
    }
}
