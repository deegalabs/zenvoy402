//! Operator-owned spend policy (ADR-0010). Loaded once at daemon start; there is no API to
//! change it at runtime. The file must not be writable by group/others.

use std::{collections::BTreeMap, path::Path};

use serde::Deserialize;

pub const POLICY_FILE: &str = "policy.toml";

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy file not found at {0}")]
    NotFound(String),
    #[error(
        "policy file {path} is not trusted: {problems}; refusing to load (it must be a regular \
         file, not a symlink, owned by the user the daemon runs as, mode 600: replace a symlink \
         with the file, then chown it to that user and chmod 600)"
    )]
    Untrusted { path: String, problems: String },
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
    /// The path prefixes this domain may be fetched and paid at (#200). Absent: the whole host.
    /// A prefix ending in `/` covers what lies under it; any other prefix covers itself and what
    /// lies under it as a further segment (`/api` covers `/api` and `/api/x`, not `/apix`). With
    /// a list, a request path outside [`path_in_scope_grammar`] is refused, so the path the guard
    /// compares is the path both HTTP clients send. A binary that predates the key refuses the
    /// file (unknown field).
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// The HTTP methods this domain may be fetched and paid with, from [`FETCH_METHODS`], in
    /// upper case (#200). Absent: every method the daemon fetches with. A binary that predates
    /// the key refuses the file (unknown field).
    #[serde(default)]
    pub methods: Option<Vec<String>>,
}

/// The HTTP methods the daemon fetches with: the clearnet fetcher sends exactly these, the Tor
/// fetcher a subset (GET and POST), and a policy's `methods` names only these (#200).
pub const FETCH_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE"];

impl DomainRule {
    /// Whether this rule lets the daemon fetch and pay `resource` (the request target as the
    /// URL gives it: path, then any query or fragment) with `method` (#200). The query and
    /// fragment are not compared, and an empty path is `/`. `method` is `None` only for the
    /// operator's manual payment, which fetches nothing; every agent request has one.
    pub fn permits(&self, resource: &str, method: Option<&str>) -> bool {
        if let (Some(allowed), Some(m)) = (&self.methods, method) {
            if !allowed.iter().any(|a| a.eq_ignore_ascii_case(m)) {
                return false;
            }
        }
        let Some(prefixes) = &self.paths else {
            return true;
        };
        let path = request_path(resource);
        path_in_scope_grammar(path) && prefixes.iter().any(|p| prefix_covers(p, path))
    }
}

/// The path part of a request target: cut at the first `?` or `#`, empty read as `/`.
fn request_path(resource: &str) -> &str {
    let end = resource.find(['?', '#']).unwrap_or(resource.len());
    match &resource[..end] {
        "" => "/",
        path => path,
    }
}

/// The paths a scoped domain may be asked for (#200): they start with `/`; hold only letters,
/// digits and `- . _ ~ / : @ + , =`; and have no `.` or `..` segment and no empty segment
/// except the last (a trailing `/`). The two HTTP clients read such a path as it is written,
/// with nothing to decode, strip or resolve, so the prefix compared is the path sent. Anything
/// else (`%`, `;`, `\`, spaces, control characters, non-ASCII) is refused, not normalized.
pub fn path_in_scope_grammar(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let chars_ok = rest.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.' | b'_' | b'~' | b'/' | b':' | b'@' | b'+' | b',' | b'='
            )
    });
    if !chars_ok {
        return false;
    }
    let segments: Vec<&str> = rest.split('/').collect();
    let last = segments.len().saturating_sub(1);
    segments
        .iter()
        .enumerate()
        .all(|(i, s)| *s != "." && *s != ".." && (!s.is_empty() || i == last))
}

/// Whether the policy prefix `prefix` covers the request path `path` at a segment boundary.
fn prefix_covers(prefix: &str, path: &str) -> bool {
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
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
    /// When the policy stops authorizing anything (ADR-0010 amendment, #183): from this second
    /// on the guard approves no payment and no internal operation and fetches nothing. A TOML
    /// offset date-time in UTC (`Z` suffix only), unquoted. Absent: no expiry. A binary that
    /// predates the key refuses the file (unknown field).
    #[serde(default)]
    pub expires_at: Option<PolicyExpiry>,
    /// Allowlisted domains keyed by lowercase ASCII host name.
    #[serde(default)]
    pub domains: BTreeMap<String, DomainRule>,
}

/// The farthest an `expires_at` may lie after the time the policy is loaded: five years of
/// 365 days plus two leap days.
pub const MAX_EXPIRY_HORIZON_SECS: u64 = (5 * 365 + 2) * 86_400;

/// A policy expiry: the first second (unix time, UTC) at which the policy authorizes nothing.
/// Read from a TOML offset date-time whose offset is `Z`; fractional seconds are dropped, so
/// the expiry never moves later than written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyExpiry(u64);

impl PolicyExpiry {
    /// The expiry as unix seconds.
    pub fn unix_secs(self) -> u64 {
        self.0
    }

    /// The expiry in RFC 3339 UTC form, `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn to_utc_string(self) -> String {
        utc_string(self.0)
    }

    fn from_datetime(dt: &toml::value::Datetime) -> Result<Self, String> {
        use toml::value::Offset;
        let (Some(date), Some(time)) = (dt.date, dt.time) else {
            return Err(
                "expires_at must be a full date and time, such as 2027-03-01T00:00:00Z".into(),
            );
        };
        if dt.offset != Some(Offset::Z) {
            return Err(
                "expires_at must be in UTC with the `Z` suffix, such as 2027-03-01T00:00:00Z"
                    .into(),
            );
        }
        if date.year < 1970 {
            return Err("expires_at must be after 1970".into());
        }
        let leap = date.year % 4 == 0 && (date.year % 100 != 0 || date.year % 400 == 0);
        let month_days = match date.month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if date.month == 0 || date.month > 12 || date.day == 0 || date.day > month_days {
            return Err("expires_at is not a calendar date".into());
        }
        let days = days_from_civil(i64::from(date.year), date.month, date.day);
        let secs = days * 86_400
            + i64::from(time.hour) * 3_600
            + i64::from(time.minute) * 60
            + i64::from(time.second);
        u64::try_from(secs)
            .map(PolicyExpiry)
            .map_err(|_| "expires_at must be after 1970".into())
    }
}

impl<'de> Deserialize<'de> for PolicyExpiry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let dt = toml::value::Datetime::deserialize(d)?;
        Self::from_datetime(&dt).map_err(serde::de::Error::custom)
    }
}

/// Where a policy stands against its expiry at a given time ([`Policy::expiry_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    /// The policy has no `expires_at`.
    None,
    /// The policy expires in `remaining` seconds (at least 1).
    Active { at: PolicyExpiry, remaining: u64 },
    /// The policy expired at `at`; it authorizes nothing.
    Expired { at: PolicyExpiry },
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let (m, d) = (i64::from(month), i64::from(day));
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (H. Hinnant's `civil_from_days`).
pub fn utc_string(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX / 2);
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// The fee ceiling applied when `policy.toml` has no `max_fee_zats`: 5,000 zats (the ZIP 317
/// marginal fee before ZIP 2009) times 5 logical actions, the shape of a payment or note split
/// whose change is divided into 4 notes (4 change outputs + 1 payment output). ADR-0019 has the
/// arithmetic. From the ZIP 2009 height the wallet pays 1,000 per action, so that shape costs
/// 5,000 and the default leaves headroom; it is kept unchanged (ADR-0038).
pub const DEFAULT_MAX_FEE_ZATS: u64 = 25_000;

fn default_max_fee() -> u64 {
    DEFAULT_MAX_FEE_ZATS
}

fn default_internal_per_day() -> u32 {
    24
}

/// What a file is, read without following a symlink (or from an open handle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    /// A socket, a FIFO or a device node.
    Other,
}

/// The facts the data-file rule judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    pub kind: FileKind,
    pub uid: u32,
    /// Permission bits (`st_mode & 0o7777`).
    pub mode: u32,
    pub nlink: u64,
}

impl FileFacts {
    #[cfg(unix)]
    fn of(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        let t = m.file_type();
        let kind = if t.is_symlink() {
            FileKind::Symlink
        } else if t.is_file() {
            FileKind::File
        } else if t.is_dir() {
            FileKind::Dir
        } else {
            FileKind::Other
        };
        FileFacts {
            kind,
            uid: m.uid(),
            mode: m.mode() & 0o7777,
            nlink: m.nlink(),
        }
    }
}

/// One way a data file breaks the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileProblem {
    NotRegular,
    Owner {
        actual: u32,
        expected: u32,
    },
    GroupOrOtherBits(u32),
    HardLinks(u64),
    /// The file read is not the file checked (it was replaced in between).
    Replaced,
}

impl FileProblem {
    /// Whether the policy loader refuses a file for this problem. A hard link gives nobody a
    /// write the inode's owner and mode do not already give, and refusing one would stop a
    /// daemon whose directory is backed up by hard links, so only the doctor reports it.
    pub fn refuses_load(&self) -> bool {
        !matches!(self, FileProblem::HardLinks(_))
    }
}

impl std::fmt::Display for FileProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileProblem::NotRegular => write!(f, "not a regular file"),
            FileProblem::Owner { actual, expected } => {
                write!(f, "owned by uid {actual}, not uid {expected}")
            }
            FileProblem::GroupOrOtherBits(mode) => {
                write!(f, "mode {mode:04o} has group or other bits")
            }
            FileProblem::HardLinks(n) => write!(f, "{n} hard links (expected 1)"),
            FileProblem::Replaced => write!(f, "replaced while it was being read"),
        }
    }
}

/// The rule for a file in the daemon's data directory (#202), one owner for the policy loader
/// and the doctor's FILE-03: a regular file, owned by `expected_owner`, no group or other
/// permission bits, one hard link. A file owned by root is refused too: the service account
/// must own what it reads from its data directory (ADR-0018's "service user or root" is about
/// the unit file, not this directory).
pub fn data_file_problems(facts: &FileFacts, expected_owner: u32) -> Vec<FileProblem> {
    let mut problems = Vec::new();
    if facts.kind != FileKind::File {
        problems.push(FileProblem::NotRegular);
    }
    if facts.uid != expected_owner {
        problems.push(FileProblem::Owner {
            actual: facts.uid,
            expected: expected_owner,
        });
    }
    if facts.mode & 0o077 != 0 {
        problems.push(FileProblem::GroupOrOtherBits(facts.mode));
    }
    if facts.kind == FileKind::File && facts.nlink != 1 {
        problems.push(FileProblem::HardLinks(facts.nlink));
    }
    problems
}

/// Refuses a file that breaks the rule when looked at without following a link (`linked`) or
/// through the handle that will be read (`opened`), or when the two are different files.
#[cfg(unix)]
fn check_trusted(
    path: &Path,
    linked: &std::fs::Metadata,
    opened: &std::fs::Metadata,
    expected_owner: u32,
) -> Result<(), PolicyError> {
    let mut problems: Vec<FileProblem> = Vec::new();
    for m in [linked, opened] {
        for p in data_file_problems(&FileFacts::of(m), expected_owner) {
            if p.refuses_load() && !problems.contains(&p) {
                problems.push(p);
            }
        }
    }
    if problems.is_empty() && !same_file(linked, opened) {
        problems.push(FileProblem::Replaced);
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(PolicyError::Untrusted {
        path: path.display().to_string(),
        problems: problems
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; "),
    })
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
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

    /// Loads and validates the policy file and returns it with the SHA-256 (hex) of the exact
    /// bytes read, so the daemon can record which policy it runs.
    ///
    /// On Unix the file must pass [`data_file_problems`] for `expected_owner` (the uid the
    /// daemon runs as), hard links aside: a regular file, not a symlink, owned by that uid, no
    /// group or other permission bits (#202). The facts are taken without following a link,
    /// then again from the opened handle, and the two must name the same file (device and
    /// inode), so a file swapped between the check and the read is refused. The rule holds
    /// only together with the data directory's (`zenvoyd`'s `data_dir`): a parent directory
    /// another user may write lets that user replace the file. Elsewhere `expected_owner` is
    /// ignored and no file rule applies.
    pub fn load_with_hash(
        path: &Path,
        expected_network: &str,
        expected_owner: u32,
    ) -> Result<(Self, String), PolicyError> {
        use sha2::{Digest, Sha256};
        let linked = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PolicyError::NotFound(path.display().to_string()));
            }
            Err(e) => return Err(e.into()),
        };
        // Judged before opening too: opening a FIFO would block.
        #[cfg(unix)]
        check_trusted(path, &linked, &linked, expected_owner)?;
        let mut file = std::fs::File::open(path)?;
        #[cfg(unix)]
        check_trusted(path, &linked, &file.metadata()?, expected_owner)?;
        #[cfg(not(unix))]
        let _ = (linked, expected_owner);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)?;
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
            if let Some(paths) = &rule.paths {
                if paths.is_empty() || !paths.iter().all(|p| path_in_scope_grammar(p)) {
                    return invalid(format!(
                        "domain {host:?}: paths must be a non-empty list of path prefixes, each \
                         starting with `/` and made of letters, digits and `- . _ ~ / : @ + , =` \
                         only, with no `.`, `..` or empty segment (use [\"/\"] for the whole \
                         host, or remove the domain to deny it)"
                    ));
                }
            }
            if let Some(methods) = &rule.methods {
                if methods.is_empty()
                    || !methods.iter().all(|m| FETCH_METHODS.contains(&m.as_str()))
                {
                    return invalid(format!(
                        "domain {host:?}: methods must be a non-empty list of {FETCH_METHODS:?}, \
                         in upper case"
                    ));
                }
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

    /// Where the policy stands against its `expires_at` at `now` (unix seconds): the one rule
    /// for the guard, `policy-check` and the startup log (#183). The expiry second itself is
    /// already expired. The guard passes its chain-checked decision time (ADR-0031); callers
    /// without a chain view pass the raw clock, and their answer is advisory.
    pub fn expiry_at(&self, now: u64) -> ExpiryState {
        match self.expires_at {
            None => ExpiryState::None,
            Some(at) if now >= at.0 => ExpiryState::Expired { at },
            Some(at) => ExpiryState::Active {
                at,
                remaining: at.0 - now,
            },
        }
    }

    /// Load-time check of `expires_at` against the clock: no later than
    /// [`MAX_EXPIRY_HORIZON_SECS`] after `now`. A past value is accepted (the daemon starts and
    /// refuses everything). Kept out of [`Policy::from_toml`] so parsing stays clock-free.
    pub fn check_expiry_horizon(&self, now: u64) -> Result<(), PolicyError> {
        match self.expires_at {
            Some(at) if at.0 > now.saturating_add(MAX_EXPIRY_HORIZON_SECS) => {
                Err(PolicyError::Invalid(format!(
                    "expires_at {} is more than 5 years away; pick an earlier date (an expiry is \
                     a stop for a deployment nobody watches, not a far-off formality)",
                    at.to_utc_string()
                )))
            }
            _ => Ok(()),
        }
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
             # 25000 = 5 actions x 5000 (a 4-way change split at the ZIP 317 fee; from the\n\
             # ZIP 2009 height the wallet pays 1000 per action). Must be in 1..=daily_budget_zats.\n\
             max_fee_zats = {DEFAULT_MAX_FEE_ZATS}\n\
             # Optional: from this UTC time on, nothing is paid and nothing is fetched until the\n\
             # operator edits this file, accepts it with zenvoyd policy-accept and restarts the daemon\n\
             # (at most 5 years ahead).\n\
             # expires_at = 2027-03-01T00:00:00Z\n\
             \n\
             # [domains.\"api.example.com\"]\n\
             # pay_to = \"utest1...\"          # the ONLY address this domain may be paid at\n\
             # max_price_zats = 50000\n\
             # daily_budget_zats = 200000     # optional per-domain cap\n\
             # allow_private_addresses = true # testnet only: a local or private test merchant\n\
             # paths = [\"/v1/reports/\"]       # optional: only these path prefixes (default: whole host)\n\
             # methods = [\"GET\"]              # optional: only these methods (default: all)\n"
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
            Policy::load_with_hash(&path, "testnet", my_uid(dir.path()))
                .unwrap()
                .1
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

    /// `GOOD` with `expires_at = <value>` as a top-level key (before the domain tables).
    fn with_expiry(value: &str) -> String {
        GOOD.replacen(
            "max_payments_per_minute = 10\n",
            &format!("max_payments_per_minute = 10\nexpires_at = {value}\n"),
            1,
        )
    }

    const T0: u64 = 1_800_000_000; // 2027-01-15T08:00:00Z

    // #183: no `expires_at` means no expiry at any date.
    #[test]
    fn no_expires_at_means_no_expiry() {
        let p = Policy::from_toml(GOOD, "testnet").unwrap();
        assert_eq!(p.expires_at, None);
        for now in [0, T0, u64::MAX] {
            assert_eq!(p.expiry_at(now), ExpiryState::None);
        }
        assert!(p.check_expiry_horizon(T0).is_ok());
    }

    // #183: the expiry second itself is expired; one second before is active.
    #[test]
    fn expiry_state_turns_at_the_expiry_second() {
        let p = Policy::from_toml(&with_expiry("2027-03-01T00:00:00Z"), "testnet").unwrap();
        let at = p.expires_at.unwrap();
        assert_eq!(at.unix_secs(), 1_803_859_200);
        assert_eq!(at.to_utc_string(), "2027-03-01T00:00:00Z");
        assert_eq!(
            p.expiry_at(1_803_859_199),
            ExpiryState::Active { at, remaining: 1 }
        );
        assert_eq!(p.expiry_at(1_803_859_200), ExpiryState::Expired { at });
        assert_eq!(p.expiry_at(u64::MAX), ExpiryState::Expired { at });
    }

    // #183: only a full date-time with the `Z` suffix is accepted, unquoted; anything else is
    // a parse error, so the daemon does not start.
    #[test]
    fn expires_at_accepts_only_a_utc_date_time() {
        for ok in [
            "2027-03-01T00:00:00Z",
            "2027-03-01 00:00:00Z",
            "2027-03-01T00:00:00.999Z",
        ] {
            let p = Policy::from_toml(&with_expiry(ok), "testnet").unwrap();
            assert_eq!(p.expires_at.unwrap().unix_secs(), 1_803_859_200, "{ok}");
        }
        for bad in [
            "2027-03-01T00:00:00+00:00",
            "2027-03-01T00:00:00-03:00",
            "2027-03-01T00:00:00",
            "2027-03-01",
            "00:00:00",
            "\"2027-03-01T00:00:00Z\"",
            "1803859200",
            "1969-12-31T23:59:59Z",
            "2027-02-30T00:00:00Z",
            "true",
        ] {
            let err = Policy::from_toml(&with_expiry(bad), "testnet").unwrap_err();
            assert!(matches!(err, PolicyError::Parse(_)), "{bad}: {err}");
        }
    }

    // #183: the horizon is a load-time check with the clock passed in; parsing is clock-free.
    #[test]
    fn an_expiry_beyond_five_years_is_refused_at_load() {
        let p = Policy::from_toml(&with_expiry("2027-03-01T00:00:00Z"), "testnet").unwrap();
        let at = p.expires_at.unwrap().unix_secs();
        assert!(p.check_expiry_horizon(at - MAX_EXPIRY_HORIZON_SECS).is_ok());
        let err = p
            .check_expiry_horizon(at - MAX_EXPIRY_HORIZON_SECS - 1)
            .unwrap_err();
        assert!(matches!(err, PolicyError::Invalid(_)), "{err}");
        assert!(err.to_string().contains("5 years"), "{err}");
        // A past expiry is accepted: the daemon starts and refuses everything.
        assert!(p.check_expiry_horizon(at + 1).is_ok());
        assert!(p.check_expiry_horizon(u64::MAX).is_ok());
    }

    #[test]
    fn utc_strings_round_trip_through_the_parser() {
        for t in [0u64, 951_782_400, 1_709_164_800, T0, 4_102_444_799] {
            let text = with_expiry(&utc_string(t));
            let p = Policy::from_toml(&text, "testnet").unwrap();
            assert_eq!(p.expires_at.unwrap().unix_secs(), t, "{}", utc_string(t));
        }
        assert_eq!(utc_string(951_782_400), "2000-02-29T00:00:00Z");
    }

    // The default policy shows the key commented out, and uncommenting it keeps it valid.
    #[test]
    fn the_default_policy_documents_expires_at() {
        let text = Policy::default_toml("testnet");
        assert!(text.contains("# expires_at = 2027-03-01T00:00:00Z"));
        let p =
            Policy::from_toml(&text.replace("# expires_at =", "expires_at ="), "testnet").unwrap();
        assert_eq!(
            p.expires_at.unwrap().to_utc_string(),
            "2027-03-01T00:00:00Z"
        );
    }

    #[cfg(unix)]
    fn my_uid(dir: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).unwrap().uid()
    }

    #[cfg(unix)]
    fn write_policy(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, GOOD).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn untrusted(r: Result<(Policy, String), PolicyError>) -> String {
        match r {
            Err(PolicyError::Untrusted { problems, .. }) => problems,
            other => panic!("expected an untrusted-file refusal, got {other:?}"),
        }
    }

    // #202: the daemon runs only a policy file its own user owns and nobody else can read or
    // write.
    #[cfg(unix)]
    #[test]
    fn a_policy_file_any_other_user_may_read_or_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE);
        let me = my_uid(dir.path());
        for mode in [0o664, 0o644, 0o640, 0o604, 0o620, 0o602, 0o601] {
            write_policy(&path, mode);
            let problems = untrusted(Policy::load_with_hash(&path, "testnet", me));
            assert!(
                problems.contains("group or other bits"),
                "{mode:o}: {problems}"
            );
        }
        write_policy(&path, 0o600);
        assert!(Policy::load_with_hash(&path, "testnet", me).is_ok());
        write_policy(&path, 0o400);
        assert!(Policy::load_with_hash(&path, "testnet", me).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_policy_file_owned_by_another_user_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE);
        write_policy(&path, 0o600);
        let me = my_uid(dir.path());
        let other = me.wrapping_add(1);
        let problems = untrusted(Policy::load_with_hash(&path, "testnet", other));
        assert!(
            problems.contains(&format!("owned by uid {me}, not uid {other}")),
            "{problems}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_policy_file_is_refused_even_when_its_target_is_good() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.toml");
        write_policy(&target, 0o600);
        let me = my_uid(dir.path());
        assert!(Policy::load_with_hash(&target, "testnet", me).is_ok());
        let link = dir.path().join(POLICY_FILE);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let problems = untrusted(Policy::load_with_hash(&link, "testnet", me));
        assert!(problems.contains("not a regular file"), "{problems}");
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_or_directory_at_the_policy_path_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let me = my_uid(dir.path());
        let sub = dir.path().join("as-dir");
        std::fs::create_dir(&sub).unwrap();
        let problems = untrusted(Policy::load_with_hash(&sub, "testnet", me));
        assert!(problems.contains("not a regular file"), "{problems}");
        let fifo = dir.path().join("as-fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            let problems = untrusted(Policy::load_with_hash(&fifo, "testnet", me));
            assert!(problems.contains("not a regular file"), "{problems}");
        }
    }

    // A hard link gives nobody a write the inode does not already give; the doctor reports it,
    // the loader does not refuse it (a backup by hard links must not stop the daemon).
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_policy_file_loads_and_the_doctor_rule_still_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE);
        write_policy(&path, 0o600);
        std::fs::hard_link(&path, dir.path().join("backup.toml")).unwrap();
        let me = my_uid(dir.path());
        assert!(Policy::load_with_hash(&path, "testnet", me).is_ok());
        let facts = FileFacts::of(&std::fs::symlink_metadata(&path).unwrap());
        assert_eq!(
            data_file_problems(&facts, me),
            vec![FileProblem::HardLinks(2)]
        );
    }

    #[test]
    fn the_data_file_rule_names_every_problem_and_hard_links_only_for_the_doctor() {
        let good = FileFacts {
            kind: FileKind::File,
            uid: 7,
            mode: 0o600,
            nlink: 1,
        };
        assert!(data_file_problems(&good, 7).is_empty());
        let bad = FileFacts {
            kind: FileKind::File,
            uid: 0,
            mode: 0o640,
            nlink: 3,
        };
        let problems = data_file_problems(&bad, 7);
        assert_eq!(
            problems,
            vec![
                FileProblem::Owner {
                    actual: 0,
                    expected: 7
                },
                FileProblem::GroupOrOtherBits(0o640),
                FileProblem::HardLinks(3),
            ]
        );
        let refused: Vec<_> = problems.iter().filter(|p| p.refuses_load()).collect();
        assert_eq!(refused.len(), 2);
        for kind in [FileKind::Dir, FileKind::Symlink, FileKind::Other] {
            let p = data_file_problems(&FileFacts { kind, ..good }, 7);
            assert_eq!(p, vec![FileProblem::NotRegular], "{kind:?}");
        }
    }

    #[test]
    fn a_missing_policy_file_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Policy::load_with_hash(&dir.path().join(POLICY_FILE), "testnet", 0),
            Err(PolicyError::NotFound(_))
        ));
    }

    // #200: a domain's `paths` and `methods` narrow what the daemon fetches and pays there.
    fn scoped(paths: &str, methods: &str) -> DomainRule {
        let text = format!("{GOOD}paths = {paths}\nmethods = {methods}\n");
        Policy::from_toml(&text, "testnet").unwrap().domains["api.example.com"].clone()
    }

    #[test]
    fn a_domain_without_paths_or_methods_is_the_whole_host() {
        let rule = Policy::from_toml(GOOD, "testnet").unwrap().domains["api.example.com"].clone();
        assert_eq!((rule.paths.as_ref(), rule.methods.as_ref()), (None, None));
        for (resource, method) in [("/", "GET"), ("/a%20b", "PUT"), ("/x/../y", "DELETE")] {
            assert!(rule.permits(resource, Some(method)), "{resource} {method}");
        }
    }

    #[test]
    fn a_scoped_domain_permits_only_what_lies_under_its_prefixes() {
        let rule = scoped(r#"["/v1/paid/", "/report"]"#, r#"["GET", "POST"]"#);
        for ok in [
            "/v1/paid/",
            "/v1/paid/x",
            "/v1/paid/x/y.json",
            "/v1/paid/x?q=../../free",
            "/v1/paid/x#frag",
            "/report",
            "/report/",
            "/report/2026-12",
            "/report?year=2026",
        ] {
            assert!(rule.permits(ok, Some("GET")), "{ok}");
        }
        for out in [
            "/",
            "",
            "?q=1",
            "#f",
            "/v1/paid",
            "/v1/paidx",
            "/v1/free",
            "/reports",
            "/report.json",
            "/REPORT",
            "/v1/Paid/x",
        ] {
            assert!(!rule.permits(out, Some("GET")), "{out:?}");
        }
        // A whole-host scope written out: everything in the grammar.
        let all = scoped(r#"["/"]"#, r#"["GET"]"#);
        assert!(all.permits("", Some("GET")) && all.permits("?q", Some("GET")));
        assert!(all.permits("/any/thing", Some("GET")));
    }

    #[test]
    fn a_scoped_domain_refuses_a_path_an_http_client_would_rewrite() {
        let rule = scoped(r#"["/v1/paid/"]"#, r#"["GET"]"#);
        for bad in [
            "/v1/paid/../free",
            "/v1/paid/./x",
            "/v1/paid/.\t./free",
            "/v1/paid/.\r./free",
            "/v1/paid/.\n./free",
            "/v1/paid/\t../free",
            "/v1/paid/x ",
            "/v1/paid/ x",
            "/v1/paid/..;/free",
            "/v1/paid/x;y",
            "/v1/paid/%2e%2e/free",
            "/v1/paid/%2E%2E/free",
            "/v1/paid/%25",
            "/v1/paid/%2f..",
            "/v1/paid\\..\\free",
            "/v1/paid/\\../free",
            "/v1/paid//free",
            "/v1/paid/x\0",
            "/v1/paid/\u{7f}",
            "/v1/paid/caf\u{e9}",
            "/v1/paid/x|y",
            "/v1/paid/x\"y",
        ] {
            assert!(!rule.permits(bad, Some("GET")), "{bad:?}");
        }
    }

    #[test]
    fn a_scoped_domain_permits_only_its_methods() {
        let rule = scoped(r#"["/v1/"]"#, r#"["GET"]"#);
        assert!(rule.permits("/v1/x", Some("GET")));
        assert!(
            rule.permits("/v1/x", Some("get")),
            "the fetchers send it upper-cased"
        );
        for m in ["POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS", ""] {
            assert!(!rule.permits("/v1/x", Some(m)), "{m:?}");
        }
        // The operator's manual payment fetches nothing and carries no method.
        assert!(rule.permits("/v1/x", None));
        assert!(!rule.permits("/v2/x", None), "the path still applies to it");
        // Methods alone: every path, those methods only.
        let only = Policy::from_toml(&format!("{GOOD}methods = [\"POST\"]\n"), "testnet").unwrap();
        let only = &only.domains["api.example.com"];
        assert!(only.permits("/a%20b", Some("POST")) && !only.permits("/", Some("GET")));
    }

    #[test]
    fn invalid_paths_or_methods_refuse_the_policy() {
        for (key, value) in [
            ("paths", "[]"),
            ("paths", r#"["v1/"]"#),
            ("paths", r#"["/v1/../x"]"#),
            ("paths", r#"["/v1/%2e"]"#),
            ("paths", r#"["/v1//"]"#),
            ("paths", r#"["/v1?x"]"#),
            ("paths", r#"["/v1 "]"#),
            ("paths", r#"["/a", ""]"#),
            ("paths", r#""/v1/""#),
            ("methods", "[]"),
            ("methods", r#"["get"]"#),
            ("methods", r#"["PATCH"]"#),
            ("methods", r#"["OPTIONS"]"#),
            ("methods", r#"["GET", "TRACE"]"#),
            ("methods", r#""GET""#),
        ] {
            let text = format!("{GOOD}{key} = {value}\n");
            let err = Policy::from_toml(&text, "testnet").unwrap_err();
            assert!(err.to_string().contains(key), "{key} = {value}: {err}");
        }
        for (key, value) in [
            ("paths", r#"["/"]"#),
            ("paths", r#"["/v1/", "/a:b@c+d,e=f~g_h.i-j"]"#),
            ("methods", r#"["GET", "HEAD", "POST", "PUT", "DELETE"]"#),
        ] {
            let text = format!("{GOOD}{key} = {value}\n");
            assert!(
                Policy::from_toml(&text, "testnet").is_ok(),
                "{key} = {value}"
            );
        }
    }

    #[test]
    fn the_default_policy_shows_paths_and_methods_commented_out() {
        let text = Policy::default_toml("testnet");
        assert!(text.contains("# paths = [") && text.contains("# methods = ["));
        // The commented-out domain example, uncommented, is a valid rule.
        let (head, example) = text.split_once("# [domains.").unwrap();
        let example: String = format!("# [domains.{example}")
            .lines()
            .map(|l| l.strip_prefix("# ").unwrap_or(l).to_string() + "\n")
            .collect();
        let uncommented = format!("{head}{}", example.replace("utest1...", "utest1abc"));
        let p = Policy::from_toml(&uncommented, "testnet").unwrap();
        let rule = &p.domains["api.example.com"];
        assert!(rule.permits("/v1/reports/x", Some("GET")) && !rule.permits("/v1/x", Some("GET")));
    }

    mod scope_grammar {
        use super::super::path_in_scope_grammar;
        use proptest::prelude::*;

        proptest! {
            // Every path the scope grammar accepts is the path the clearnet client sends: the
            // `url` crate (reqwest's parser) reads it back unchanged, with nothing decoded,
            // stripped or resolved (#200). The Tor client's parser is checked in zenvoyd.
            #[test]
            fn an_accepted_path_is_sent_as_written(
                path in "/[A-Za-z0-9._~/:@+,=%;\\\\ \t\r\n?#-]{0,24}",
            ) {
                if path_in_scope_grammar(&path) {
                    let url = url::Url::parse(&format!("https://h.example{path}")).unwrap();
                    prop_assert_eq!(url.path(), path.as_str());
                }
            }

            #[test]
            fn dot_segments_are_never_accepted(
                head in "/[a-z/]{0,6}",
                dots in "\\.{1,2}",
                tail in "(/[a-z]{0,4})?",
            ) {
                let path = format!("{}{}{dots}{tail}", head, if head.ends_with('/') { "" } else { "/" });
                prop_assert!(!path_in_scope_grammar(&path), "{}", path);
            }
        }
    }
}
