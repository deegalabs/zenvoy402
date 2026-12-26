//! zenvoy-guard: decides whether a payment may happen, and records every decision in a
//! tamper-evident ledger (ADR-0010). Pure logic plus one append-only file; no network.
//!
//! Evaluation order (first failure wins): kill switch → HTTPS → host → allowlist → payee pin →
//! amount → per-call cap → per-resource price cap → wallet cross-check and chain view loaded,
//! clock within the tolerance of the chain view (ADR-0031) → policy expiry, on that decision
//! time (#183) → rate limit → domain budget → global budget. Approved amounts are *reserved* immediately and count against budgets until
//! released.

pub mod audit;
pub mod ledger;
pub mod policy;

use std::collections::HashSet;
use std::fmt;

pub use ledger::{
    Event, HoldsLedgerLock, Ledger, LedgerError, LedgerKey, LedgerLock, Repair, LEDGER_FILE,
};
pub use policy::{
    data_file_problems, normalize_host, path_in_scope_grammar, utc_string, DomainRule, ExpiryState,
    FileFacts, FileKind, FileProblem, Policy, PolicyError, PolicyExpiry, DEFAULT_MAX_FEE_ZATS,
    FETCH_METHODS, MAX_EXPIRY_HORIZON_SECS, POLICY_FILE,
};

const DAY_SECS: u64 = 86_400;
const MINUTE_SECS: u64 = 60;
const MAX_DENIALS_PER_MINUTE: usize = 20;
const MAX_RESOURCE_BYTES: usize = 256;
/// What a denial of a host outside the policy is recorded under.
const UNLISTED_HOST_LABEL: &str = "<unlisted>";
/// How far before its reservation a wallet spend may be dated and still match it: a spend is
/// dated the later of the wallet's build time and its block's time, and one without a build
/// time carries the miner's block time, which can trail the local clock.
pub const RECONCILE_SLACK_SECS: u64 = 2 * 3_600;
/// Recorded as the txid when a matching wallet spend has no known txid.
const UNKNOWN_TXID: &str = "unknown (reconciled from wallet)";
/// How far the clock may run ahead of the wallet's chain view (the time of the newest block
/// the wallet has scanned) before payments and internal operations are refused (ADR-0031).
/// The same slack reconciliation allows between a block's time and the local clock.
pub const CLOCK_TOLERANCE_SECS: u64 = 2 * 3_600;
/// The reason the `Pause` row carries when the daemon pauses itself because the wallet shows a
/// spend the guard did not authorise ([`Guard::check_unmatched`], #186).
pub const UNMATCHED_PAUSE_REASON: &str = "wallet spend not authorised by the guard";

/// How the clock compares with the wallet's chain view (ADR-0031); see [`Guard::clock_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockState {
    /// Within the tolerance: payments may be decided.
    Agrees,
    /// The clock is more than the tolerance ahead of the chain view.
    ClockAhead,
    /// The clock is more than the tolerance behind the chain view.
    ClockBehind,
    /// The clock agrees, but the ledger's last entry is more than the tolerance ahead of the
    /// chain view.
    LedgerAhead,
}

/// How the ledger settled a payment reservation ([`Guard::reservation_outcome`]). `Debug`
/// hides the txid.
#[derive(Clone, PartialEq, Eq)]
pub enum ReservationOutcome {
    /// Neither committed nor released.
    Open,
    /// Committed with this txid (or the reconciliation's unknown marker).
    Committed(String),
    Released,
}

impl fmt::Debug for ReservationOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => f.write_str("Open"),
            Self::Committed(_) => f.write_str("Committed([REDACTED])"),
            Self::Released => f.write_str("Released"),
        }
    }
}

/// What the caller wants to pay for. Fields come from the 402 challenge and the request URL.
#[derive(Debug, Clone)]
pub struct SpendIntent<'a> {
    pub https: bool,
    pub host: &'a str,
    pub resource: &'a str,
    /// The HTTP method of the request; `None` only for the operator's manual payment, which
    /// fetches nothing (#200).
    pub method: Option<&'a str>,
    pub pay_to: &'a str,
    pub amount_zats: u64,
}

/// Why a payment was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    HttpsRequired,
    InvalidHost,
    DomainNotAllowed(String),
    /// The domain is listed, but this path or method is outside its `paths` or `methods` (#200).
    ResourceNotAllowed {
        host: String,
    },
    PayToMismatch {
        host: String,
    },
    ZeroAmount,
    ExceedsPerCall {
        amount: u64,
        cap: u64,
    },
    ExceedsResourcePrice {
        amount: u64,
        cap: u64,
    },
    RateLimited {
        per_minute: u32,
    },
    ExceedsDomainBudget {
        host: String,
    },
    ExceedsDailyBudget,
    InternalLimit,
    InvalidFeeCeiling,
    Paused,
    UnknownReservation(u64),
    Ledger(String),
    /// The clock is more than the tolerance ahead of the wallet's chain view (ADR-0031).
    ClockAhead,
    /// The clock is more than the tolerance behind the wallet's chain view (ADR-0031).
    ClockBehind,
    /// The clock agrees with the chain view, but the ledger's last entry is dated more than the
    /// tolerance after it (ADR-0031).
    LedgerAhead,
    /// The policy's `expires_at` has passed, on the guard's clock (#183).
    PolicyExpired,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Denial::HttpsRequired => write!(f, "denied: payments are only made for https URLs"),
            Denial::InvalidHost => write!(f, "denied: invalid or non-ASCII host"),
            Denial::DomainNotAllowed(h) => write!(f, "denied: domain {h} is not in the allowlist"),
            Denial::ResourceNotAllowed { host } => write!(
                f,
                "denied: this path or method is outside the paths and methods allowed for {host}"
            ),
            Denial::PayToMismatch { host } => write!(
                f,
                "denied: payment address does not match the address pinned for {host}"
            ),
            Denial::ZeroAmount => write!(f, "denied: zero amount"),
            Denial::ExceedsPerCall { amount, cap } => {
                write!(f, "denied: {amount} zats exceeds the per-call cap of {cap}")
            }
            Denial::ExceedsResourcePrice { amount, cap } => write!(
                f,
                "denied: {amount} zats exceeds this domain's price cap of {cap}"
            ),
            Denial::RateLimited { per_minute } => write!(
                f,
                "denied: rate limit of {per_minute} payments per minute reached"
            ),
            Denial::ExceedsDomainBudget { host } => {
                write!(f, "denied: 24h budget for {host} exhausted")
            }
            Denial::ExceedsDailyBudget => write!(f, "denied: global 24h budget exhausted"),
            Denial::InternalLimit => write!(f, "denied: internal operation limit reached"),
            Denial::InvalidFeeCeiling => write!(
                f,
                "denied: the fee ceiling of an internal operation must be in 1..=max_fee_zats"
            ),
            Denial::Paused => write!(
                f,
                "denied: payments are paused by the operator (kill switch)"
            ),
            Denial::UnknownReservation(id) => {
                write!(f, "denied: unknown or already settled reservation {id}")
            }
            Denial::Ledger(e) => write!(f, "denied: ledger unavailable ({e})"),
            Denial::ClockAhead => write!(
                f,
                "denied: the system clock is more than 2 h ahead of the wallet's chain view; let the wallet sync (a running daemon, or `zenvoyd run --once`) or correct the clock"
            ),
            Denial::ClockBehind => write!(
                f,
                "denied: the system clock is more than 2 h behind the wallet's chain view; correct the clock, or, if the clock is right, the block times lightwalletd served are ahead of it: check the lightwalletd server the daemon uses"
            ),
            Denial::PolicyExpired => write!(
                f,
                "denied: the policy expired (expires_at in policy.toml); nothing is paid or fetched until the operator sets a later expires_at, or removes it, accepts the edited file with zenvoyd policy-accept and restarts the daemon"
            ),
            Denial::LedgerAhead => write!(
                f,
                "denied: the spend ledger's last entry is dated more than 2 h after the wallet's chain view (the clock agrees with the chain view; the entry was written while the clock, or the block times lightwalletd served, ran ahead); payments resume when the chain reaches that time (`zenvoyd ledger verify` shows how far), or stop the daemon and start a new ledger with `zenvoyd ledger reset --confirm-budget-reset`"
            ),
        }
    }
}

impl std::error::Error for Denial {}

impl Denial {
    /// Stable, coarse code safe to return to the (untrusted) agent. Details such as caps,
    /// amounts or remaining budget stay in the operator-facing `Display` text.
    pub fn code(&self) -> &'static str {
        match self {
            Denial::HttpsRequired | Denial::InvalidHost => "invalid_request",
            // Same code as an unlisted domain: the agent learns that the request is not allowed,
            // not which part of the rule refused it (it can still probe paths one by one).
            Denial::DomainNotAllowed(_) | Denial::ResourceNotAllowed { .. } => {
                "merchant_not_allowed"
            }
            Denial::PayToMismatch { .. } => "payee_mismatch",
            Denial::ZeroAmount
            | Denial::ExceedsPerCall { .. }
            | Denial::ExceedsResourcePrice { .. } => "price_not_allowed",
            Denial::RateLimited { .. } => "rate_limited",
            Denial::ExceedsDomainBudget { .. } | Denial::ExceedsDailyBudget => "budget_exhausted",
            Denial::InternalLimit => "internal_limit",
            Denial::InvalidFeeCeiling => "invalid_request",
            Denial::Paused => "paused",
            Denial::PolicyExpired => "policy_expired",
            Denial::UnknownReservation(_)
            | Denial::Ledger(_)
            | Denial::ClockAhead
            | Denial::ClockBehind
            | Denial::LedgerAhead => "unavailable",
        }
    }
}

/// The normalized merchant name for `host`, or `InvalidHost`. An address literal is refused
/// (dotted quad, shortened or numeric forms such as `127.1` or `2130706433`, and anything
/// whose last label is all digits or a `0x` number: no top-level domain looks like that),
/// so a policy cannot send the daemon to a raw address.
fn merchant_host(host: &str) -> Result<String, Denial> {
    let h = normalize_host(host).ok_or(Denial::InvalidHost)?;
    let last = h.rsplit('.').next().unwrap_or("");
    let numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit())));
    if numeric {
        return Err(Denial::InvalidHost);
    }
    Ok(h)
}

impl From<LedgerError> for Denial {
    fn from(e: LedgerError) -> Self {
        Denial::Ledger(e.to_string())
    }
}

/// Proof that a payment was approved; must be settled with [`Guard::commit`] or [`Guard::release`].
///
/// An affine token: only the guard creates one and settling it consumes it, so the compiler
/// rejects a second settlement or a forged reservation. Dropping one unsettled leaves its
/// ledger entry open, which keeps counting until reconciliation (the safe direction).
///
/// ```compile_fail,E0382
/// fn settle_twice(g: &mut zenvoy_guard::Guard, r: zenvoy_guard::Reservation) {
///     let _ = g.commit(r, "tx", 0);
///     let _ = g.release(r, "again", 0);
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn duplicate(r: zenvoy_guard::Reservation) -> (zenvoy_guard::Reservation, zenvoy_guard::Reservation) {
///     (r.clone(), r)
/// }
/// ```
///
/// ```compile_fail,E0451
/// fn forge() -> zenvoy_guard::Reservation {
///     zenvoy_guard::Reservation { id: 1, amount_zats: 1 }
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a reservation must be committed or released"]
pub struct Reservation {
    id: u64,
    /// The price of the payment (what the merchant is paid).
    amount_zats: u64,
    /// The network-fee ceiling reserved on top of the price. The wallet must refuse to build a
    /// payment whose fee is above it.
    fee_ceiling_zats: u64,
}

impl Reservation {
    /// Ledger id of the `Reserve` entry.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The same id as a [`ReservationId`], the form the pending-payment store records. Copy,
    /// so it outlives the commit or release that consumes the reservation.
    pub fn issued_id(&self) -> ReservationId {
        ReservationId(self.id)
    }

    /// The price of the payment (what the merchant is paid).
    pub fn amount_zats(&self) -> u64 {
        self.amount_zats
    }

    /// The fee ceiling reserved on top of the price; pass the same value to the wallet.
    pub fn fee_ceiling_zats(&self) -> u64 {
        self.fee_ceiling_zats
    }
}

/// The ledger id of a `Reserve` entry, as issued by the guard: obtained only from a
/// [`Reservation`] (or, in test builds of dependants, from the `test-support` feature), so a
/// recorded payment cites a reservation the guard actually made rather than any integer.
///
/// ```compile_fail,E0423
/// fn forge() -> zenvoy_guard::ReservationId {
///     zenvoy_guard::ReservationId(1)
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReservationId(u64);

impl ReservationId {
    /// The ledger id.
    pub fn get(self) -> u64 {
        self.0
    }

    /// Test fixture (feature `test-support`): an id for store tests that need no guard.
    #[cfg(feature = "test-support")]
    pub fn for_tests(id: u64) -> Self {
        Self(id)
    }
}

/// An outgoing payment observed by the wallet itself (from its own sent notes, which it
/// recovers from the chain), independent of the ledger. See [`Guard::set_observed_spends`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedSpend {
    /// The later of the wallet's build time and the block time; the one it has when the other
    /// is missing (unix seconds).
    pub ts: u64,
    pub pay_to: String,
    /// The value paid to `pay_to` (compare with a reservation's price).
    pub amount_zats: u64,
    /// The network fee of the transaction (compare with a reservation's fee ceiling). Callers
    /// pass the policy ceiling when the wallet recorded no fee, never zero.
    pub fee_zats: u64,
    /// Transaction id as the wallet records it, when known. Lets reconciliation skip spends
    /// the ledger already attributed to a committed reservation.
    pub txid: Option<String>,
}

impl ObservedSpend {
    /// What left the wallet: value plus fee.
    pub fn outflow(&self) -> u64 {
        self.amount_zats.saturating_add(self.fee_zats)
    }
}

/// The ledger position a wallet view is taken at, from [`Guard::observation_marker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationMarker {
    /// Number of ledger entries at that moment.
    ledger_len: usize,
    /// Reservations open at that moment: their payment may still be queued for the wallet, so
    /// the view cannot be trusted to contain them.
    open: Vec<u64>,
}

/// The wallet's view of its outgoing payments, and the ledger position it was taken at.
struct Observation {
    spends: Vec<ObservedSpend>,
    /// Entries at or after `marker.ledger_len`, and the reservations that were open at the
    /// marker, are not in the view and are counted on top of it.
    marker: ObservationMarker,
}

/// The wallet's own record of the payments it built, dated at or after `since` (unix
/// seconds), taken in one query so the window always travels with the data it covers.
/// For reconciliation it must include unmined transactions the wallet considers expired.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WalletWindow {
    pub since: u64,
    pub spends: Vec<ObservedSpend>,
    /// The identity of the wallet database the window was read from (ADR-0032), `None` when
    /// it could not be shown. Only a release needs it: a reservation is released only when
    /// the ledger recorded this same database before the reservation was made.
    pub database: Option<String>,
}

/// Outcome of [`Guard::reconcile_stale`]: how each stale reservation was settled.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Reservation ids committed against a matching wallet spend, with the txid recorded.
    pub committed: Vec<(u64, String)>,
    /// Reservation ids released because the wallet shows no spend that could be theirs.
    pub released: Vec<u64>,
    /// Reservation ids left open because a spend can be neither matched nor ruled out: they
    /// predate the wallet window, the wallet lacks a payment the ledger committed in it, or
    /// the ledger does not show that this wallet database was already in use when they were
    /// made (fail closed; they stop counting after 24 h anyway).
    pub unverifiable: Vec<u64>,
}

/// What [`Guard::check_unmatched`] did when it paused. Carries no payment metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmatchedPause {
    findings: usize,
}

impl UnmatchedPause {
    /// How many distinct spends were unauthorised on two consecutive rounds.
    pub fn findings(&self) -> usize {
        self.findings
    }
}

/// A wallet spend's identity across rounds ([`Guard::check_unmatched`]): the txid with the
/// payee and the amount, or, without a txid, the time with them. The time is left out when the
/// txid is known: a spend is dated at its creation until mined, then at its block.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SpendKey {
    txid: Option<String>,
    ts: Option<u64>,
    pay_to: String,
    amount_zats: u64,
}

impl SpendKey {
    fn of(s: &ObservedSpend) -> Self {
        Self {
            txid: s.txid.clone(),
            ts: s.txid.is_none().then_some(s.ts),
            pay_to: s.pay_to.clone(),
            amount_zats: s.amount_zats,
        }
    }
}

/// The resource as the ledger stores it: the path only (the query string and fragment are
/// cut: they carry search terms, record ids and API keys, and the guard decides per domain,
/// never per query), at most [`MAX_RESOURCE_BYTES`], cut on a character boundary. The agent
/// chooses it, so the ledger line must not grow with it.
fn clip_resource(resource: &str) -> String {
    let resource = resource
        .split_once(['?', '#'])
        .map_or(resource, |(path, _)| path);
    let mut end = resource.len().min(MAX_RESOURCE_BYTES);
    while !resource.is_char_boundary(end) {
        end -= 1;
    }
    resource[..end].to_string()
}

pub struct Guard {
    policy: Policy,
    ledger: Ledger,
    /// `None` until the wallet cross-check is loaded; payments are refused until then.
    observed: Option<Observation>,
    /// Reservations this instance issued and has not settled: their payments may still be
    /// in flight, so [`Guard::reconcile_stale`] never touches them.
    in_flight: Vec<u64>,
    /// Denials the per-minute cap kept out of the ledger since the last one written.
    suppressed_denials: u64,
    /// The time of the newest block the wallet has scanned (ADR-0031), `None` until loaded;
    /// payments are refused until then, like without the wallet cross-check.
    chain_view: Option<u64>,
    /// The newest chain view this guard has loaded; never lowered, kept when the chain view is
    /// forgotten, read only by the pre-network expiry check (#183).
    chain_seen: u64,
    /// The last [`Guard::clock_state`] given out by [`Guard::clock_transition`].
    clock_reported: ClockState,
    /// Whether [`Guard::expiry_report`] last reported the policy expired (#189).
    expiry_reported: bool,
    /// The spends [`Guard::check_unmatched`] found unauthorised on the last successful round,
    /// `None` when there was none (a new process, a failed round, a pause).
    unmatched_seen: Option<HashSet<SpendKey>>,
    /// Unit tests of the other rules: the chain view follows the clock each call passes, as a
    /// wallet that syncs would. Any explicit chain view turns it off. Never in a build.
    #[cfg(test)]
    chain_follows_clock: bool,
}

/// The operator's acceptance of a policy, as the ledger records it (ADR-0039).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAcceptance {
    /// The last accepted policy is this one.
    Accepted,
    /// The ledger records no accepted policy.
    NeverAccepted,
    /// The ledger records another policy as the last accepted one.
    Changed {
        /// The digest of the policy last accepted.
        accepted: String,
    },
}

impl Guard {
    /// Payments stay refused until [`Guard::set_observed_spends`] is called (fail closed).
    pub fn new(policy: Policy, ledger: Ledger) -> Self {
        Self {
            policy,
            ledger,
            observed: None,
            in_flight: Vec::new(),
            suppressed_denials: 0,
            chain_view: None,
            chain_seen: 0,
            clock_reported: ClockState::Agrees,
            expiry_reported: false,
            unmatched_seen: None,
            #[cfg(test)]
            chain_follows_clock: false,
        }
    }

    /// Loads the wallet's chain view: the time (unix seconds) of the newest block the wallet
    /// has scanned, as its sync recorded it, or `None` when it has scanned none (ADR-0031).
    pub fn set_chain_view(&mut self, block_time: Option<u64>) {
        self.chain_view = block_time;
        self.chain_seen = self.chain_seen.max(block_time.unwrap_or(0));
        #[cfg(test)]
        {
            self.chain_follows_clock = false;
        }
    }

    /// The chain view `now` would have under [`Guard::chain_follows_clock`] (tests only).
    fn chain_at(&self, now: u64) -> Option<u64> {
        #[cfg(test)]
        if self.chain_follows_clock {
            return self.chain_view.map(|_| now);
        }
        let _ = now;
        self.chain_view
    }

    /// Builder form of [`Guard::set_chain_view`].
    pub fn with_chain_view(mut self, block_time: u64) -> Self {
        self.set_chain_view(Some(block_time));
        self
    }

    /// The guard's clock (ADR-0031), the one rule for every use of `now`: decisions, usage,
    /// the dry run, the denial window and every ledger entry. `now`, never later than
    /// the chain view plus [`CLOCK_TOLERANCE_SECS`] (the clock is never moved forward on the
    /// chain's word, only held back), never earlier than the ledger's last entry (a clock set
    /// back cannot reopen budgets).
    fn time(&self, now: u64) -> u64 {
        let capped = self.chain_at(now).map_or(now, |chain| {
            now.min(chain.saturating_add(CLOCK_TOLERANCE_SECS))
        });
        capped.max(self.ledger.last_ts())
    }

    /// The time a payment or internal operation is decided at, or why none may be decided now:
    /// the wallet cross-check or the chain view is not loaded (I-034, ADR-0031), or the clock
    /// and the chain view disagree ([`Guard::clock_state`]).
    fn decision_time(&self, now: u64) -> Result<u64, Denial> {
        if self.observed.is_none() {
            return Err(Denial::Ledger("wallet cross-check not loaded".into()));
        }
        match self.clock_state(now) {
            None => Err(Denial::Ledger("wallet chain view not loaded".into())),
            Some(ClockState::Agrees) => Ok(self.time(now)),
            Some(ClockState::ClockAhead) => Err(Denial::ClockAhead),
            Some(ClockState::ClockBehind) => Err(Denial::ClockBehind),
            Some(ClockState::LedgerAhead) => Err(Denial::LedgerAhead),
        }
    }

    /// How the clock compares with the chain view at `now`, `None` without a chain view. The
    /// time a decision would be taken at, `max(now, ledger's last entry)`, must lie within
    /// [`CLOCK_TOLERANCE_SECS`] of the chain view on both sides; otherwise the state names which
    /// side disagrees: the clock ahead, the ledger ahead with the clock in agreement, or the
    /// clock behind.
    pub fn clock_state(&self, now: u64) -> Option<ClockState> {
        let chain = self.chain_at(now)?;
        let last = self.ledger.last_ts();
        let highest = chain.saturating_add(CLOCK_TOLERANCE_SECS);
        Some(if now > highest {
            ClockState::ClockAhead
        } else if last > highest {
            ClockState::LedgerAhead
        } else if now.max(last).saturating_add(CLOCK_TOLERANCE_SECS) < chain {
            ClockState::ClockBehind
        } else {
            ClockState::Agrees
        })
    }

    /// How far the ledger's last entry is dated after the chain view at `now` (seconds, zero
    /// when it is not after it), `None` without a chain view. With [`ClockState::LedgerAhead`],
    /// payments resume once the chain view has moved this much minus [`CLOCK_TOLERANCE_SECS`].
    pub fn ledger_lead(&self, now: u64) -> Option<u64> {
        let chain = self.chain_at(now)?;
        Some(self.ledger.last_ts().saturating_sub(chain))
    }

    /// Reports a change of [`Guard::clock_state`] at `now` since the last report, so the daemon
    /// logs each transition once. Without a chain view nothing is reported: the state is
    /// unknown, and the next chain view decides.
    pub fn clock_transition(&mut self, now: u64) -> Option<ClockState> {
        let state = self.clock_state(now)?;
        (state != self.clock_reported).then(|| {
            self.clock_reported = state;
            state
        })
    }

    /// Whether the policy has expired at the time the fetch check reads it
    /// ([`Guard::latest_time`], [`Policy::expiry_at`], #183):
    /// `Some(true)` the first time it is reported expired, `Some(false)` on later reports,
    /// `None` while it has not expired. Lets the daemon stop its internal operations and log
    /// that once (#189); decisions still go through [`Guard::authorize_internal`].
    pub fn expiry_report(&mut self, now: u64) -> Option<bool> {
        let expired = self.unexpired(self.latest_time(now)).is_err();
        let first = expired && !self.expiry_reported;
        self.expiry_reported = expired;
        expired.then_some(first)
    }

    /// Loads the wallet's own view of outgoing payments. Budgets then use the larger of the
    /// ledger's and the wallet's usage, so dropping trailing ledger entries (which leaves a
    /// valid HMAC chain) cannot hide recent spends (issue #8). Payee pins attribute wallet
    /// spends to domains; spends to unpinned addresses count against the global budget only.
    pub fn set_observed_spends(&mut self, spends: Vec<ObservedSpend>) {
        let marker = self.observation_marker();
        self.set_observed_spends_since(spends, marker);
    }

    /// The ledger position to pass to [`Guard::set_observed_spends_since`]. Take it *before*
    /// reading the wallet: reservations made while the wallet is read are then counted on top
    /// of the view (never hidden by it), and so are the reservations still open at this
    /// moment (their payment may be queued behind the wallet read).
    pub fn observation_marker(&self) -> ObservationMarker {
        let day_start = self.ledger.last_ts().saturating_sub(DAY_SECS);
        let open = self
            .open_reserves()
            .into_iter()
            .filter(|(_, ts)| *ts > day_start)
            .map(|(id, _)| id)
            .collect();
        ObservationMarker {
            ledger_len: self.ledger.events().len(),
            open,
        }
    }

    /// Like [`Guard::set_observed_spends`] for a view read after `marker` was taken. The
    /// ledger's reservations written since then are not in the view; budgets count the view
    /// plus those reservations, so a refresh interval never opens a gap (ADR-0019).
    pub fn set_observed_spends_since(
        &mut self,
        spends: Vec<ObservedSpend>,
        marker: ObservationMarker,
    ) {
        self.observed = Some(Observation { spends, marker });
    }

    /// Forgets the wallet cross-check and the chain view; payments are refused until both are
    /// loaded again.
    pub fn clear_observed_spends(&mut self) {
        self.observed = None;
        self.chain_view = None;
        self.unmatched_seen = None;
    }

    /// Builder form of [`Guard::set_observed_spends`].
    pub fn with_observed_spends(mut self, spends: Vec<ObservedSpend>) -> Self {
        self.set_observed_spends(spends);
        self
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The ledger's chain id (its genesis MAC, [`Ledger::chain_id`]). Read-only.
    pub fn ledger_chain_id(&self) -> [u8; 32] {
        self.ledger.chain_id()
    }

    /// The latest time recorded in the ledger: the floor the guard applies to `now`.
    pub fn ledger_last_ts(&self) -> u64 {
        self.ledger.last_ts()
    }

    /// True when ledger entry `id` is a payment `Reserve` ([`Ledger::is_reserve`]).
    pub fn is_reserve(&self, id: u64) -> bool {
        self.ledger.is_reserve(id)
    }

    /// How the ledger settled payment reservation `id`; `None` when `id` is not a payment
    /// `Reserve` of this ledger. Read-only. A commit or release always follows its reserve, so
    /// the search starts after it.
    pub fn reservation_outcome(&self, id: u64) -> Option<ReservationOutcome> {
        if !self.ledger.is_reserve(id) {
            return None;
        }
        let after = usize::try_from(id).ok()?.saturating_add(1);
        let settled = self
            .ledger
            .events()
            .get(after..)
            .unwrap_or_default()
            .iter()
            .find_map(|e| match e {
                Event::Commit { id: i, txid, .. } if *i == id => {
                    Some(ReservationOutcome::Committed(txid.clone()))
                }
                Event::Release { id: i, .. } if *i == id => Some(ReservationOutcome::Released),
                _ => None,
            });
        Some(settled.unwrap_or(ReservationOutcome::Open))
    }

    /// The time of the ledger's latest payment commit, the reconciliation's included. Read-only.
    pub fn last_commit_ts(&self) -> Option<u64> {
        self.ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                Event::Commit { ts, .. } => Some(*ts),
                _ => None,
            })
            .max()
    }

    /// True while the operator kill switch is engaged (last pause/resume event is a pause).
    pub fn is_paused(&self) -> bool {
        self.ledger
            .events()
            .iter()
            .rev()
            .find_map(|e| match e {
                Event::Pause { .. } => Some(true),
                Event::Resume { .. } => Some(false),
                _ => None,
            })
            .unwrap_or(false)
    }

    /// Engages the kill switch. Idempotent: pausing while paused records nothing new.
    pub fn pause(&mut self, reason: &str, now: u64) -> Result<(), Denial> {
        if self.is_paused() {
            return Ok(());
        }
        let ts = self.time(now);
        self.ledger.append(Event::Pause {
            ts,
            reason: reason.to_string(),
        })?;
        Ok(())
    }

    /// The daemon's reaction to a wallet spend the guard did not authorise (#186, ADR-0010
    /// amendment 2026-12-15). Call it once per successful round, right after the wallet view
    /// was refreshed; nothing else may call it (operator commands never pause).
    ///
    /// The view is classified read-only with [`audit::classify`], the export's classifier, so
    /// the rule exists once. A spend is a finding when it is `Unauthorised` and dated after the
    /// latest `Resume` row (a resume acknowledges everything dated before it; the row survives
    /// restarts). The daemon pauses, with [`UNMATCHED_PAUSE_REASON`], when a finding was also a
    /// finding on the previous successful round. Nothing is checked and the count starts again
    /// while paused, without a wallet view, or while [`Guard::clock_state`] is not `Agrees`.
    /// A spend is identified by its txid, payee and amount, or, without a txid, by its time,
    /// payee and amount, so a spend that gets mined (and dated at its block) stays the same.
    pub fn check_unmatched(&mut self, now: u64) -> Result<Option<UnmatchedPause>, Denial> {
        if self.is_paused() || self.clock_state(now) != Some(ClockState::Agrees) {
            self.unmatched_seen = None;
            return Ok(None);
        }
        let Some(observed) = &self.observed else {
            self.unmatched_seen = None;
            return Ok(None);
        };
        let events = self.ledger.events();
        let acknowledged = events.iter().rev().find_map(|e| match e {
            Event::Resume { ts } => Some(*ts),
            _ => None,
        });
        let window = WalletWindow {
            since: 0,
            spends: observed.spends.clone(),
            database: None,
        };
        let found: HashSet<SpendKey> = audit::classify(events, &window)
            .spends
            .into_iter()
            .filter(|c| c.class == audit::SpendClass::Unauthorised)
            .filter(|c| acknowledged.is_none_or(|resumed| c.spend.ts > resumed))
            .map(|c| SpendKey::of(&c.spend))
            .collect();
        let findings = self
            .unmatched_seen
            .as_ref()
            .map_or(0, |seen| found.intersection(seen).count());
        if findings == 0 {
            self.unmatched_seen = Some(found);
            return Ok(None);
        }
        // Pause first: if the row cannot be written, the error goes to the caller with the
        // count kept (the daemon's round then starts it again, so it still fails closed).
        self.pause(UNMATCHED_PAUSE_REASON, now)?;
        self.unmatched_seen = None;
        Ok(Some(UnmatchedPause { findings }))
    }

    /// Forgets the unauthorised spends of the last round: the round that follows a failed one
    /// counts as the first ([`Guard::check_unmatched`]).
    pub fn forget_unmatched(&mut self) {
        self.unmatched_seen = None;
    }

    /// Releases the kill switch. Idempotent.
    pub fn resume(&mut self, now: u64) -> Result<(), Denial> {
        if !self.is_paused() {
            return Ok(());
        }
        let ts = self.time(now);
        self.ledger.append(Event::Resume { ts })?;
        Ok(())
    }

    /// Whether the policy with digest `sha256` is the one the operator last accepted
    /// (ADR-0039). Only an accepted policy may spend; anything else is refused by the caller.
    pub fn policy_acceptance(&self, sha256: &str) -> PolicyAcceptance {
        match self.ledger.accepted_policy() {
            Some(last) if last == sha256 => PolicyAcceptance::Accepted,
            Some(last) => PolicyAcceptance::Changed {
                accepted: last.to_string(),
            },
            None => PolicyAcceptance::NeverAccepted,
        }
    }

    /// Records the operator's acceptance of the policy with digest `sha256` (a `policy_loaded`
    /// entry), unless it is already the accepted one. Only `init` (for the default policy it
    /// wrote) and `policy-accept` call it (ADR-0039). Returns true if recorded.
    pub fn accept_policy(&mut self, sha256: &str, now: u64) -> Result<bool, Denial> {
        if self.ledger.accepted_policy() == Some(sha256) {
            return Ok(false);
        }
        let ts = self.time(now);
        self.ledger.append(Event::PolicyLoaded {
            ts,
            sha256: sha256.to_string(),
        })?;
        Ok(true)
    }

    /// Records that the daemon uses the wallet database `id` from now on (ADR-0032), if the
    /// last record names another database or none is recorded. `None` (or an empty id) means
    /// the daemon cannot show which database it uses: a record that names no database is
    /// written when the last record names one, so that record stops applying. Call it before
    /// any reservation can be made against the database. Returns true if recorded.
    pub fn record_wallet_database(&mut self, id: Option<&str>, now: u64) -> Result<bool, Denial> {
        let id = id.unwrap_or_default();
        let last = self.last_wallet_record();
        let unchanged = if id.is_empty() {
            last.is_none_or(str::is_empty)
        } else {
            last == Some(id)
        };
        if unchanged {
            return Ok(false);
        }
        let ts = self.time(now);
        self.ledger.append(Event::WalletDatabase {
            ts,
            id: id.to_string(),
        })?;
        Ok(true)
    }

    /// The wallet database the ledger recorded last, if that record names one.
    pub fn recorded_wallet_database(&self) -> Option<&str> {
        self.last_wallet_record().filter(|id| !id.is_empty())
    }

    /// The id of the last `wallet_database` entry, empty when it names no database.
    fn last_wallet_record(&self) -> Option<&str> {
        self.ledger.events().iter().rev().find_map(|e| match e {
            Event::WalletDatabase { id, .. } => Some(id.as_str()),
            _ => None,
        })
    }

    /// Evaluates an intent at wall-clock time `now` (unix seconds). On approval, appends a
    /// `Reserve` entry before returning, so the amount counts even if the process crashes.
    pub fn evaluate(&mut self, intent: &SpendIntent<'_>, now: u64) -> Result<Reservation, Denial> {
        let (host, now) = match self.decide(intent, now) {
            Ok(ok) => ok,
            Err(denial) => {
                self.record_denial(intent.host, &denial, now)?;
                return Err(denial);
            }
        };
        let id = self.ledger.next_id();
        self.ledger.append(Event::Reserve {
            id,
            ts: now,
            host,
            pay_to: intent.pay_to.to_string(),
            // The price and the fee ceiling are stored apart; each is compared with its own
            // counterpart (the wallet's value and the wallet's fee).
            amount_zats: intent.amount_zats,
            resource: clip_resource(intent.resource),
            fee_ceiling_zats: Some(self.policy.max_fee_zats),
        })?;
        self.in_flight.push(id);
        Ok(Reservation {
            id,
            amount_zats: intent.amount_zats,
            fee_ceiling_zats: self.policy.max_fee_zats,
        })
    }

    /// Wallet outflow a payment of `amount` is accounted for: the amount plus the policy's
    /// per-transaction fee ceiling. The wallet refuses to build above that ceiling.
    fn outflow(&self, amount: u64) -> u64 {
        amount.saturating_add(self.policy.max_fee_zats)
    }

    /// The accounted outflow of a stored reservation or internal entry. A line written before
    /// ADR-0019 has no fee ceiling; it is read with the policy's current one (never as zero).
    fn stored_outflow(&self, price: u64, fee_ceiling: Option<u64>) -> u64 {
        price.saturating_add(fee_ceiling.unwrap_or(self.policy.max_fee_zats))
    }

    /// Dry run: would `evaluate` approve this intent right now? Records nothing and
    /// reserves nothing (the answer can change before a real payment). The agent API reaches
    /// it only through a `pay_and_fetch` dry run, for the challenge a merchant sent in that
    /// call (#79), never with a payee or amount the agent chose.
    pub fn check(&self, intent: &SpendIntent<'_>, now: u64) -> Result<(), Denial> {
        self.decide(intent, now).map(|_| ())
    }

    /// Records a denial in the ledger for audit. Bounded three ways so an agent cannot grow
    /// the ledger without bound: a host outside the policy is written under one fixed label
    /// (its name is the agent's text), each (host, code) is written at most once per minute,
    /// and at most [`MAX_DENIALS_PER_MINUTE`] denials are written per minute in all, except a
    /// payee swap, which only the per-(host, code) rule bounds (one line per listed domain a
    /// minute). What the cap held back is counted and written on the next denial that is recorded.
    fn record_denial(&mut self, host: &str, denial: &Denial, now: u64) -> Result<(), Denial> {
        if matches!(denial, Denial::Ledger(_)) {
            return Ok(());
        }
        let now = self.time(now);
        let host = match normalize_host(host) {
            Some(h) if self.policy.domains.contains_key(&h) => h,
            _ => UNLISTED_HOST_LABEL.to_string(),
        };
        let code = denial.code();
        let since = now.saturating_sub(MINUTE_SECS);
        let mut written = 0usize;
        let mut recent = false;
        for e in self
            .ledger
            .events()
            .iter()
            .rev()
            .take_while(|e| e.ts() > since)
        {
            if let Event::Denied {
                host: h, code: c, ..
            } = e
            {
                written += 1;
                recent |= *h == host && c == code;
            }
        }
        if recent {
            return Ok(());
        }
        // A payee swap is the evidence of a hostile merchant: the pair rule above already
        // bounds it to one line per listed host per minute, so the global cap does not hold it back.
        if written >= MAX_DENIALS_PER_MINUTE && !matches!(denial, Denial::PayToMismatch { .. }) {
            self.suppressed_denials = self.suppressed_denials.saturating_add(1);
            return Ok(());
        }
        let suppressed = (self.suppressed_denials > 0).then_some(self.suppressed_denials);
        self.ledger.append(Event::Denied {
            ts: now,
            host,
            code: code.to_string(),
            suppressed,
        })?;
        self.suppressed_denials = 0;
        Ok(())
    }

    /// Pre-network check (ADR-0011 amendment): may the daemon contact `host` at all for an
    /// agent at `now`? True only while the kill switch is off, the host is a valid name (never
    /// an address literal) listed in the policy, and the policy has not expired at the latest
    /// time the guard knows: the clock, the newest chain view it has loaded or the ledger's last
    /// entry (#183). An unlisted host is refused as such even when the policy expired. Reads
    /// state only: records nothing, reserves nothing, so an agent cannot grow the ledger by
    /// calling it. It decides nothing about a payment; [`Guard::evaluate`] still
    /// does, after the challenge is known.
    pub fn host_allowed(&self, host: &str, now: u64) -> Result<(), Denial> {
        if self.is_paused() {
            return Err(Denial::Paused);
        }
        let host = merchant_host(host)?;
        if !self.policy.domains.contains_key(&host) {
            return Err(Denial::DomainNotAllowed(host));
        }
        // No clock-state refusal here (a fetch moves no money), so the expiry is read at the
        // latest time the guard knows.
        self.unexpired(self.latest_time(now))
    }

    /// Pre-network check for an agent's request (ADR-0011 amendment, #200): [`Guard::host_allowed`]
    /// for the host, then the domain's `paths` and `methods` for `resource` (path and query, as
    /// the URL gives it) and `method`. Records nothing, like `host_allowed`.
    pub fn request_allowed(
        &self,
        host: &str,
        resource: &str,
        method: &str,
        now: u64,
    ) -> Result<(), Denial> {
        self.host_allowed(host, now)?;
        let host = merchant_host(host)?;
        match self.policy.domains.get(&host) {
            Some(rule) if rule.permits(resource, Some(method)) => Ok(()),
            Some(_) => Err(Denial::ResourceNotAllowed { host }),
            None => Err(Denial::DomainNotAllowed(host)),
        }
    }

    /// The latest time the guard knows: the clock, the newest chain view it has loaded and the
    /// ledger's last entry (#183). Neither a clock set back nor a chain view that stopped moving
    /// or was forgotten lowers it; disagreeing clocks can only make it later. Read only for
    /// the expiry before any fetch and for the operator's expiry report.
    fn latest_time(&self, now: u64) -> u64 {
        now.max(self.chain_at(now).unwrap_or(0))
            .max(self.chain_seen)
            .max(self.ledger.last_ts())
    }

    /// Refuses once the policy's `expires_at` is reached at `at`, a time the guard's clock
    /// gave ([`Guard::decision_time`] or [`Guard::time`]).
    fn unexpired(&self, at: u64) -> Result<(), Denial> {
        match self.policy.expiry_at(at) {
            ExpiryState::Expired { .. } => Err(Denial::PolicyExpired),
            ExpiryState::None | ExpiryState::Active { .. } => Ok(()),
        }
    }

    /// Pure decision: returns the normalized host and the clamped time on approval.
    fn decide(&self, intent: &SpendIntent<'_>, now: u64) -> Result<(String, u64), Denial> {
        if self.is_paused() {
            return Err(Denial::Paused);
        }
        if !intent.https {
            return Err(Denial::HttpsRequired);
        }
        let host = merchant_host(intent.host)?;
        let rule = self
            .policy
            .domains
            .get(&host)
            .ok_or_else(|| Denial::DomainNotAllowed(host.clone()))?
            .clone();
        if !rule.permits(intent.resource, intent.method) {
            return Err(Denial::ResourceNotAllowed { host });
        }
        // The 402's `payTo` must be the pin as text, stricter than [`same_payee`]: the payer
        // pays this string and the pending store keys a retry on it, so a merchant sending
        // another encoding of the pin would make a second payment for one request (#209, #186).
        if intent.pay_to != rule.pay_to {
            return Err(Denial::PayToMismatch { host });
        }
        let amount = intent.amount_zats;
        let outflow = self.outflow(amount);
        if amount == 0 {
            return Err(Denial::ZeroAmount);
        }
        if amount > self.policy.max_per_call_zats {
            return Err(Denial::ExceedsPerCall {
                amount,
                cap: self.policy.max_per_call_zats,
            });
        }
        if amount > rule.max_price_zats {
            return Err(Denial::ExceedsResourcePrice {
                amount,
                cap: rule.max_price_zats,
            });
        }

        // One clock (ADR-0031): never behind the ledger (a clock set back cannot reopen
        // budgets), never more than the tolerance ahead of the chain view (refused instead).
        let now = self.decision_time(now)?;
        // The expiry is compared with the decision time, known only here (#183).
        self.unexpired(now)?;
        let usage = self.usage(now);
        if usage.payments_last_minute >= u64::from(self.policy.max_payments_per_minute) {
            return Err(Denial::RateLimited {
                per_minute: self.policy.max_payments_per_minute,
            });
        }
        if let Some(domain_cap) = rule.daily_budget_zats {
            let used = usage
                .per_host
                .iter()
                .find(|(h, _)| *h == host)
                .map(|(_, v)| *v)
                .unwrap_or(0);
            if used.saturating_add(outflow) > domain_cap {
                return Err(Denial::ExceedsDomainBudget { host });
            }
        }
        if usage.total.saturating_add(outflow) > self.policy.daily_budget_zats {
            return Err(Denial::ExceedsDailyBudget);
        }
        Ok((host, now))
    }

    /// Records that the reserved payment was broadcast as `txid`. The amount keeps counting.
    pub fn commit(&mut self, r: Reservation, txid: &str, now: u64) -> Result<(), Denial> {
        self.ensure_open(r.id)?;
        let ts = self.time(now);
        self.ledger.append(Event::Commit {
            id: r.id,
            ts,
            txid: txid.to_string(),
        })?;
        self.in_flight.retain(|id| *id != r.id);
        Ok(())
    }

    /// Releases a reservation whose payment was not broadcast; its amount stops counting.
    pub fn release(&mut self, r: Reservation, reason: &str, now: u64) -> Result<(), Denial> {
        self.ensure_open(r.id)?;
        let ts = self.time(now);
        self.ledger.append(Event::Release {
            id: r.id,
            ts,
            reason: reason.to_string(),
        })?;
        self.in_flight.retain(|id| *id != r.id);
        Ok(())
    }

    /// Authorizes an internal self-transfer (note split). It moves no value out except the fee,
    /// so `fee_ceiling_zats` (in `1..=max_fee_zats`) is counted against the 24h budget as
    /// reserved, and the caller must give the same ceiling to the wallet. Also bounded by count
    /// per 24h. Refused until the wallet cross-check is loaded, like a payment. Returns the
    /// entry's id: when the split fails before anything was signed, give it to
    /// [`Guard::release_internal`].
    pub fn authorize_internal(
        &mut self,
        purpose: &str,
        fee_ceiling_zats: u64,
        now: u64,
    ) -> Result<u64, Denial> {
        if self.is_paused() {
            return Err(Denial::Paused);
        }
        if fee_ceiling_zats == 0 || fee_ceiling_zats > self.policy.max_fee_zats {
            return Err(Denial::InvalidFeeCeiling);
        }
        let now = self.decision_time(now)?;
        self.unexpired(now)?;
        let since = now.saturating_sub(DAY_SECS);
        let count = self
            .ledger
            .events()
            .iter()
            .filter(|e| matches!(e, Event::Internal { ts, .. } if *ts > since))
            .count();
        if count >= self.policy.max_internal_per_day as usize {
            return Err(Denial::InternalLimit);
        }
        if self.usage(now).total.saturating_add(fee_ceiling_zats) > self.policy.daily_budget_zats {
            return Err(Denial::ExceedsDailyBudget);
        }
        let id = self.ledger.next_id();
        self.ledger.append(Event::Internal {
            id,
            ts: now,
            purpose: purpose.to_string(),
            fee_ceiling_zats: Some(fee_ceiling_zats),
        })?;
        Ok(id)
    }

    /// Releases an internal authorization whose transaction was never built (nothing was
    /// signed or broadcast): its fee ceiling stops counting. The attempt still counts toward
    /// `max_internal_per_day`. Never call this once a transaction may have been sent.
    pub fn release_internal(&mut self, id: u64, reason: &str, now: u64) -> Result<(), Denial> {
        let events = self.ledger.events();
        let is_internal = events
            .iter()
            .any(|e| matches!(e, Event::Internal { id: i, .. } if *i == id));
        let settled = events
            .iter()
            .any(|e| matches!(e, Event::Release { id: i, .. } if *i == id));
        if !is_internal || settled {
            return Err(Denial::UnknownReservation(id));
        }
        let ts = self.time(now);
        self.ledger.append(Event::Release {
            id,
            ts,
            reason: reason.to_string(),
        })?;
        Ok(())
    }

    /// Spending within the rolling 24h window, per domain and in total: the larger of the
    /// ledger's view and the wallet's view plus the reservations the wallet's view predates.
    /// The per-minute count comes from the ledger only.
    pub fn usage(&self, now: u64) -> Usage {
        let now = self.time(now);
        let day_start = now.saturating_sub(DAY_SECS);
        let (mut u, since_marker) = self.ledger_usage(now);
        let mut wallet_total = 0u64;
        let mut wallet_per_host: Vec<(String, u64)> = Vec::new();
        if let Some(obs) = &self.observed {
            for s in obs.spends.iter().filter(|s| s.ts > day_start) {
                wallet_total = wallet_total.saturating_add(s.outflow());
                for (host, rule) in &self.policy.domains {
                    if same_payee(&s.pay_to, &rule.pay_to) {
                        add_to(&mut wallet_per_host, host, s.outflow());
                    }
                }
            }
        }
        u.wallet_total = wallet_total;
        // The wallet's view predates the reservations written after `ledger_len`: add them.
        for (host, v) in &since_marker.per_host {
            add_to(&mut wallet_per_host, host, *v);
        }
        let combined_total = wallet_total.saturating_add(since_marker.total);
        u.total = u.total.max(combined_total);
        for (host, w) in wallet_per_host {
            match u.per_host.iter_mut().find(|(h, _)| *h == host) {
                Some((_, v)) => *v = (*v).max(w),
                None => u.per_host.push((host, w)),
            }
        }
        u
    }

    /// Spending within the rolling 24h window, as seen by the ledger alone, and the part of it
    /// written at or after the wallet view's ledger position (everything, with no view).
    fn ledger_usage(&self, now: u64) -> (Usage, Usage) {
        let day_start = now.saturating_sub(DAY_SECS);
        let minute_start = now.saturating_sub(MINUTE_SECS);
        let first_unseen = self.observed.as_ref().map_or(0, |o| o.marker.ledger_len);
        let open_at_marker: &[u64] = self.observed.as_ref().map_or(&[], |o| &o.marker.open);
        let released: Vec<u64> = self
            .ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                Event::Release { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        let mut all = Usage::default();
        let mut unseen = Usage::default();
        for (index, e) in self.ledger.events().iter().enumerate() {
            let (id, ts, host, outflow) = match e {
                Event::Reserve {
                    id,
                    ts,
                    host,
                    amount_zats,
                    fee_ceiling_zats,
                    ..
                } => {
                    if *ts > minute_start {
                        all.payments_last_minute += 1;
                    }
                    (
                        *id,
                        *ts,
                        Some(host),
                        self.stored_outflow(*amount_zats, *fee_ceiling_zats),
                    )
                }
                // Note-split fees count against the global budget only.
                Event::Internal {
                    id,
                    ts,
                    fee_ceiling_zats,
                    ..
                } => (
                    *id,
                    *ts,
                    None,
                    fee_ceiling_zats.unwrap_or(self.policy.max_fee_zats),
                ),
                _ => continue,
            };
            if ts > day_start && !released.contains(&id) {
                add_outflow(&mut all, host, outflow);
                // A split pays the wallet's own address, which the wallet view never lists:
                // its fee is always on top of the view, whatever the ledger position.
                let is_internal = host.is_none();
                if index >= first_unseen || is_internal || open_at_marker.contains(&id) {
                    add_outflow(&mut unseen, host, outflow);
                }
            }
        }
        (all, unseen)
    }

    /// Settles reservations left open by a process that stopped between `evaluate` and
    /// `commit`/`release` (issue #22). Every open reservation dated before `stale_before`
    /// that this instance did not issue itself is matched, oldest first, against `wallet`:
    ///
    /// - a spend that could be this payment → `Commit` with its txid (the amount keeps counting);
    /// - no such spend, `wallet.since` is at or before the reservation time minus the slack,
    ///   the wallet holds every txid the ledger committed in its window, and the last wallet
    ///   database the ledger recorded before the reservation is `wallet.database` (ADR-0032)
    ///   → `Release`;
    /// - otherwise → left open (`unverifiable`): the window does not reach far enough back, or
    ///   the wallet database is not shown to be the one the payment would have been built in.
    ///
    /// A spend "could be" the payment when its amount is equal, its payee is the same (letter
    /// case aside) or unknown, it is dated no more than two hours before the reservation, it
    /// is not already recorded by a `Commit` (by txid), and no other reservation claimed it. Exact-payee matches are
    /// assigned before unknown-payee ones. Ambiguity therefore commits, never releases (fail
    /// closed). Runs while paused: it records the past and authorizes nothing.
    pub fn reconcile_stale(
        &mut self,
        wallet: &WalletWindow,
        stale_before: u64,
        now: u64,
    ) -> Result<ReconcileReport, Denial> {
        let events = self.ledger.events();
        // A wallet that lacks a payment the ledger committed inside its window is not the
        // database (or not the whole database) the payments were built in: it cannot show
        // that a stale payment was never built, so nothing is released against it.
        let wallet_complete = events.iter().all(|e| match e {
            Event::Commit { ts, txid, .. } if commit_in_window(*ts, txid, wallet.since) => {
                wallet_holds(wallet, txid)
            }
            _ => true,
        });
        let mut claimed = claimed_by_commits(events, &wallet.spends);
        // ADR-0032: a release needs the ledger to show that the database read now was already
        // the one in use when the reservation was made: the last database record written
        // before the reservation, in ledger order, names it. A missing record, or an unknown
        // current database, shows nothing.
        let mut db_in_effect: Option<&str> = None;
        let mut known_db: Vec<(u64, bool)> = Vec::new();
        for e in events {
            match e {
                // A record that names no database shows nothing for what follows it.
                Event::WalletDatabase { id, .. } => {
                    db_in_effect = (!id.is_empty()).then_some(id.as_str());
                }
                Event::Reserve { id, .. } => known_db.push((
                    *id,
                    db_in_effect.is_some() && db_in_effect == wallet.database.as_deref(),
                )),
                _ => {}
            }
        }
        let stale: Vec<(u64, u64, String, u64)> = events
            .iter()
            .filter_map(|e| match e {
                Event::Reserve {
                    id,
                    ts,
                    pay_to,
                    amount_zats,
                    ..
                } if *ts < stale_before => Some((*id, *ts, pay_to.clone(), *amount_zats)),
                _ => None,
            })
            .filter(|(id, ..)| !self.in_flight.contains(id) && self.ensure_open(*id).is_ok())
            .collect();
        let candidates: Vec<PaymentCandidate<'_>> = stale
            .iter()
            .map(|(_, ts, pay_to, amount)| PaymentCandidate {
                reserved_at: *ts,
                pay_to,
                amount_zats: *amount,
            })
            .collect();
        let matched = assign_spends(&wallet.spends, &mut claimed, &candidates);

        let mut report = ReconcileReport::default();
        for ((id, ts, pay_to, _), slot) in stale.into_iter().zip(matched) {
            let settle_ts = self.time(now);
            match slot.and_then(|i| wallet.spends.get(i)) {
                Some(spend) => {
                    let txid = spend
                        .txid
                        .clone()
                        .unwrap_or_else(|| UNKNOWN_TXID.to_string());
                    self.ledger.append(Event::Commit {
                        id,
                        ts: settle_ts,
                        txid: txid.clone(),
                    })?;
                    report.committed.push((id, txid));
                }
                // #243: a payee that no longer decodes (a pin an earlier decoder read, such
                // as one with nonzero padding bits before zcash_address 0.15) matches no wallet
                // record, so the missing match shows nothing: the reservation stays open and
                // counts until the operator acts.
                None if wallet_complete
                    && payee_key(&pay_to).is_some()
                    && ts.saturating_sub(RECONCILE_SLACK_SECS) >= wallet.since
                    && known_db.contains(&(id, true)) =>
                {
                    self.ledger.append(Event::Release {
                        id,
                        ts: settle_ts,
                        reason: "reconciled: no matching wallet spend".to_string(),
                    })?;
                    report.released.push(id);
                }
                None => report.unverifiable.push(id),
            }
        }
        Ok(report)
    }

    /// The ledger's entries in order, for read-only views ([`audit::classify`], [`audit::rows`]).
    pub fn ledger_events(&self) -> &[Event] {
        self.ledger.events()
    }

    /// Ids of reservations not yet committed or released, oldest first.
    pub fn open_reservations(&self) -> Vec<u64> {
        self.open_reserves().into_iter().map(|(id, _)| id).collect()
    }

    /// The one definition of an open reservation: a payment `Reserve` with neither a `Commit`
    /// nor a `Release`, as `(id, ts)`, oldest first. `Internal` entries are never open in this
    /// sense (a split is settled only by the build step, never by reconciliation).
    fn open_reserves(&self) -> Vec<(u64, u64)> {
        let events = self.ledger.events();
        events
            .iter()
            .filter_map(|e| match e {
                Event::Reserve { id, ts, .. } => Some((*id, *ts)),
                _ => None,
            })
            .filter(|(id, _)| {
                !events.iter().any(|e| {
                    matches!(e, Event::Commit { id: i, .. } | Event::Release { id: i, .. } if i == id)
                })
            })
            .collect()
    }

    fn ensure_open(&self, id: u64) -> Result<(), Denial> {
        if self.open_reserves().iter().any(|(open, _)| *open == id) {
            Ok(())
        } else {
            Err(Denial::UnknownReservation(id))
        }
    }
}

/// A reservation as the match rule sees it: when it was made, its payee and its price.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PaymentCandidate<'a> {
    pub(crate) reserved_at: u64,
    pub(crate) pay_to: &'a str,
    pub(crate) amount_zats: u64,
}

/// Whether the payee the wallet recorded is the reservation's pinned payee (#186, ADR-0010
/// amendments 2026-12-15 and 2026-12-19). The wallet records the encoding it writes, and a pin may be
/// written in another case (zcash_address 0.15 reads an all-uppercase string as lowercase), so
/// the text is never compared: both strings go through one decoder
/// ([`payee_key`]) and match when it reads the same network and the same receivers from both.
/// A string that decodes matches no string that does not. Two strings that do not decode are
/// compared as text, ignoring letter case: the daemon refuses a pin that does not decode and the
/// wallet records only addresses it decoded, so that branch serves only placeholder payees in
/// tests. Shared by [`could_be_payment`], the per-domain usage and the audit classifier.
pub(crate) fn same_payee(recorded: &str, pinned: &str) -> bool {
    match (payee_key(recorded), payee_key(pinned)) {
        (Some(r), Some(p)) => r == p,
        (None, None) => recorded.eq_ignore_ascii_case(pinned),
        _ => false,
    }
}

/// What a payee address decodes to: its network and its receivers. A unified address keeps its
/// receivers (not its metadata items) in the decoder's order, so two encodings of one address
/// give equal keys; another receiver set, kind of address or network gives another key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PayeeKey(zcash_protocol::consensus::NetworkType, Receivers);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Receivers {
    Unified(Vec<zcash_address::unified::Receiver>),
    Sapling([u8; 43]),
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    Tex([u8; 20]),
}

impl zcash_address::TryFromAddress for Receivers {
    type Error = std::convert::Infallible;

    fn try_from_sapling(
        _: zcash_protocol::consensus::NetworkType,
        data: [u8; 43],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self::Sapling(data))
    }

    fn try_from_unified(
        _: zcash_protocol::consensus::NetworkType,
        ua: zcash_address::unified::Address,
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        use zcash_address::unified::Container;
        Ok(Self::Unified(ua.items()))
    }

    fn try_from_transparent_p2pkh(
        _: zcash_protocol::consensus::NetworkType,
        data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self::P2pkh(data))
    }

    fn try_from_transparent_p2sh(
        _: zcash_protocol::consensus::NetworkType,
        data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self::P2sh(data))
    }

    fn try_from_tex(
        _: zcash_protocol::consensus::NetworkType,
        data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self::Tex(data))
    }
}

/// The one decoder of payee strings ([`same_payee`]): `None` for a string `zcash_address` does
/// not read as an address (Sprout included).
pub(crate) fn payee_key(s: &str) -> Option<PayeeKey> {
    let (net, r) = zcash_address::ZcashAddress::try_from_encoded(s)
        .ok()?
        .convert::<(zcash_protocol::consensus::NetworkType, Receivers)>()
        .ok()?;
    Some(PayeeKey(net, r))
}

/// The one match predicate between a wallet spend and a reservation, shared by
/// [`Guard::reconcile_stale`] and the audit classifier ([`audit::classify`]): the amount is
/// equal, the payee is the same ([`same_payee`], when `exact`) or unknown (not `exact`), and
/// the spend is dated no more than [`RECONCILE_SLACK_SECS`] before the reservation.
fn could_be_payment(spend: &ObservedSpend, candidate: &PaymentCandidate<'_>, exact: bool) -> bool {
    spend.amount_zats == candidate.amount_zats
        && if exact {
            same_payee(&spend.pay_to, candidate.pay_to)
        } else {
            spend.pay_to.is_empty()
        }
        && spend.ts >= candidate.reserved_at.saturating_sub(RECONCILE_SLACK_SECS)
}

/// For each spend, whether a `Commit` already records it by txid (so no reservation may match
/// it by amount).
fn claimed_by_commits(events: &[Event], spends: &[ObservedSpend]) -> Vec<bool> {
    let committed: std::collections::HashSet<&str> = events
        .iter()
        .filter_map(|e| match e {
            Event::Commit { txid, .. } => Some(txid.as_str()),
            _ => None,
        })
        .collect();
    spends
        .iter()
        .map(|s| s.txid.as_deref().is_some_and(|t| committed.contains(t)))
        .collect()
}

/// Assigns unclaimed spends to `candidates`, oldest candidate first, in two passes so an
/// unknown-payee spend is only used once exact-payee matches are assigned. Marks each spend it
/// assigns in `claimed`; returns, per candidate, the index of its spend.
fn assign_spends(
    spends: &[ObservedSpend],
    claimed: &mut [bool],
    candidates: &[PaymentCandidate<'_>],
) -> Vec<Option<usize>> {
    let mut matched: Vec<Option<usize>> = vec![None; candidates.len()];
    for exact in [true, false] {
        for (slot, candidate) in matched.iter_mut().zip(candidates) {
            if slot.is_some() {
                continue;
            }
            let found = spends.iter().enumerate().position(|(i, s)| {
                !claimed.get(i).copied().unwrap_or(true) && could_be_payment(s, candidate, exact)
            });
            if let Some(i) = found {
                if let Some(c) = claimed.get_mut(i) {
                    *c = true;
                }
                *slot = Some(i);
            }
        }
    }
    matched
}

/// Whether a commit falls where a wallet window read from `since` must hold it: dated at or
/// after `since` plus the slack, with a txid the ledger actually knows.
fn commit_in_window(ts: u64, txid: &str, since: u64) -> bool {
    ts >= since.saturating_add(RECONCILE_SLACK_SECS) && txid != UNKNOWN_TXID
}

/// Whether the wallet window holds a spend with this txid.
fn wallet_holds(wallet: &WalletWindow, txid: &str) -> bool {
    wallet
        .spends
        .iter()
        .any(|s| s.txid.as_deref() == Some(txid))
}

fn add_to(per_host: &mut Vec<(String, u64)>, host: &str, v: u64) {
    match per_host.iter_mut().find(|(h, _)| h == host) {
        Some((_, x)) => *x = x.saturating_add(v),
        None => per_host.push((host.to_string(), v)),
    }
}

fn add_outflow(u: &mut Usage, host: Option<&String>, outflow: u64) {
    u.total = u.total.saturating_add(outflow);
    if let Some(host) = host {
        add_to(&mut u.per_host, host, outflow);
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Usage {
    /// Max of the ledger total and `wallet_total`.
    pub total: u64,
    /// Outgoing value the wallet observed in the window (cross-check, issue #8).
    pub wallet_total: u64,
    pub per_host: Vec<(String, u64)>,
    pub payments_last_minute: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    // A payee that decodes (the Orchard-only `UA` of the payee tests): reconciliation releases
    // only a reservation whose payee decodes (#243), so a placeholder would release nothing.
    const PAY_TO: &str = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
    const T0: u64 = 1_800_000_000;
    /// The `max_fee_zats` of the test policy: every approval also counts this much. A realistic
    /// value (the ZIP 317 fee of a 2-action transaction before the ZIP 2009 height, ADR-0038), so
    /// that arithmetic mistakes show.
    const FEE: u64 = 10_000;

    fn policy() -> Policy {
        Policy::from_toml(&policy_toml(), "testnet").unwrap()
    }

    fn policy_toml() -> String {
        format!(
            r#"
network = "testnet"
max_per_call_zats = 100000
daily_budget_zats = 300000
max_payments_per_minute = 3
max_internal_per_day = 2
max_fee_zats = 10000

[domains."api.example.com"]
pay_to = "{PAY_TO}"
max_price_zats = 60000
daily_budget_zats = 160000

[domains."data.example.org"]
pay_to = "utest1other"
max_price_zats = 100000
"#
        )
    }

    /// Tests of rules other than the clock floor: a chain view that follows the clock each call
    /// passes (ADR-0031). The clock-floor tests set an explicit chain view, which ends it.
    impl Guard {
        fn following_clock(mut self) -> Self {
            self.chain_view = Some(T0);
            self.chain_follows_clock = true;
            self
        }
    }

    fn guard() -> (tempfile::TempDir, Guard) {
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        (
            dir,
            Guard::new(policy(), ledger)
                .with_observed_spends(vec![])
                .following_clock(),
        )
    }

    #[test]
    fn the_guard_reports_the_ledger_facts_the_pending_store_checks() {
        let (_d, mut g) = guard();
        let chain = g.ledger_chain_id();
        assert_ne!(chain, [0u8; 32]);
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 5)
            .unwrap();
        let id = r.id();
        assert!(g.is_reserve(id));
        g.commit(r, "tx", T0 + 9).unwrap();
        assert!(
            g.is_reserve(id),
            "a committed reservation is still a Reserve entry"
        );
        assert!(!g.is_reserve(id + 1), "the commit entry is not a Reserve");
        assert!(!g.is_reserve(0), "genesis is not a Reserve");
        assert_eq!(g.ledger_last_ts(), T0 + 9);
        assert_eq!(g.ledger_chain_id(), chain);
    }

    #[test]
    fn the_guard_answers_how_each_reservation_was_settled() {
        let (_d, mut g) = guard();
        let committed = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 5)
            .unwrap();
        let released = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 6)
            .unwrap();
        let open = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 7)
            .unwrap();
        let (c, r, o) = (committed.id(), released.id(), open.id());
        assert_eq!(g.reservation_outcome(o), Some(ReservationOutcome::Open));
        g.commit(committed, "aa11", T0 + 8).unwrap();
        g.release(released, "not sent", T0 + 9).unwrap();
        assert_eq!(
            g.reservation_outcome(c),
            Some(ReservationOutcome::Committed("aa11".into()))
        );
        assert_eq!(g.reservation_outcome(r), Some(ReservationOutcome::Released));
        assert_eq!(g.reservation_outcome(o), Some(ReservationOutcome::Open));
        // Not a payment reservation: genesis, a commit entry, an id past the end.
        for id in [0, c + 3, u64::MAX] {
            assert_eq!(g.reservation_outcome(id), None, "id {id}");
        }
        assert_eq!(g.last_commit_ts(), Some(T0 + 8));
        let shown = format!("{:?}", ReservationOutcome::Committed("aa11".into()));
        assert!(!shown.contains("aa11"), "{shown}");
    }

    #[test]
    fn no_commit_means_no_last_commit_time() {
        let (_d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 5)
            .unwrap();
        g.release(r, "not sent", T0 + 6).unwrap();
        assert_eq!(g.last_commit_ts(), None);
    }

    #[test]
    fn the_issued_id_names_the_reserve_entry_and_outlives_the_settlement() {
        let (_d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 5)
            .unwrap();
        let issued: ReservationId = r.issued_id();
        assert_eq!(issued.get(), r.id());
        g.commit(r, "tx", T0 + 9).unwrap();
        // Copy: still there after the reservation was settled, for the pending store.
        assert!(g.is_reserve(issued.get()));
    }

    fn intent(host: &str, pay_to: &'static str, amount: u64) -> SpendIntent<'static> {
        SpendIntent {
            https: true,
            host: Box::leak(host.to_string().into_boxed_str()),
            resource: "/data",
            method: None,
            pay_to,
            amount_zats: amount,
        }
    }

    #[test]
    fn approves_valid_payment_and_records_it() {
        let (_d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.commit(r, "txid1", T0 + 1).unwrap();
        assert_eq!(g.usage(T0 + 2).total, 50_000 + FEE);
    }

    #[test]
    fn denies_plain_http() {
        let (_d, mut g) = guard();
        let mut i = intent("api.example.com", PAY_TO, 1000);
        i.https = false;
        assert_eq!(g.evaluate(&i, T0), Err(Denial::HttpsRequired));
    }

    #[test]
    fn denies_unlisted_domain_and_homographs() {
        let (_d, mut g) = guard();
        assert!(matches!(
            g.evaluate(&intent("evil.com", PAY_TO, 1000), T0),
            Err(Denial::DomainNotAllowed(_))
        ));
        assert_eq!(
            g.evaluate(&intent("аpi.example.com", PAY_TO, 1000), T0),
            Err(Denial::InvalidHost)
        );
        assert!(matches!(
            g.evaluate(&intent("api.example.com.evil.com", PAY_TO, 1000), T0),
            Err(Denial::DomainNotAllowed(_))
        ));
    }

    #[test]
    fn host_case_and_trailing_dot_are_normalized() {
        let (_d, mut g) = guard();
        assert!(g
            .evaluate(&intent("API.Example.com.", PAY_TO, 1000), T0)
            .is_ok());
    }

    #[test]
    fn denies_payee_swap() {
        let (_d, mut g) = guard();
        assert!(matches!(
            g.evaluate(&intent("api.example.com", "utest1attacker", 1000), T0),
            Err(Denial::PayToMismatch { .. })
        ));
    }

    #[test]
    fn denies_zero_and_oversized_amounts() {
        let (_d, mut g) = guard();
        assert_eq!(
            g.evaluate(&intent("api.example.com", PAY_TO, 0), T0),
            Err(Denial::ZeroAmount)
        );
        assert!(matches!(
            g.evaluate(&intent("data.example.org", "utest1other", 100_001), T0),
            Err(Denial::ExceedsPerCall { .. })
        ));
        assert!(matches!(
            g.evaluate(&intent("api.example.com", PAY_TO, 60_001), T0),
            Err(Denial::ExceedsResourcePrice { .. })
        ));
    }

    #[test]
    fn enforces_rate_limit_then_recovers() {
        let (_d, mut g) = guard();
        for i in 0..3 {
            let r = g
                .evaluate(&intent("api.example.com", PAY_TO, 1000), T0 + i)
                .unwrap();
            g.commit(r, "t", T0 + i).unwrap();
        }
        assert!(matches!(
            g.evaluate(&intent("api.example.com", PAY_TO, 1000), T0 + 10),
            Err(Denial::RateLimited { .. })
        ));
        assert!(g
            .evaluate(&intent("api.example.com", PAY_TO, 1000), T0 + 61)
            .is_ok());
    }

    #[test]
    fn enforces_domain_budget() {
        let (_d, mut g) = guard();
        for i in 0..2 {
            let r = g
                .evaluate(&intent("api.example.com", PAY_TO, 60_000), T0 + i * 100)
                .unwrap();
            g.commit(r, "t", T0 + i * 100).unwrap();
        }
        // 140k used of 160k: a price of 10_001 (outflow 20_001) is over, 10_000 fits exactly.
        assert!(matches!(
            g.evaluate(&intent("api.example.com", PAY_TO, 10_001), T0 + 300),
            Err(Denial::ExceedsDomainBudget { .. })
        ));
        assert!(g
            .evaluate(&intent("api.example.com", PAY_TO, 10_000), T0 + 300)
            .is_ok());
    }

    #[test]
    fn enforces_global_budget_across_domains_and_rolls_over() {
        let (_d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 60_000), T0)
            .unwrap();
        g.commit(r, "t", T0).unwrap();
        for i in 1..=2 {
            let r = g
                .evaluate(
                    &intent("data.example.org", "utest1other", 100_000 - FEE),
                    T0 + i * 100,
                )
                .unwrap();
            g.commit(r, "t", T0 + i * 100).unwrap();
        }
        // 270k of 300k used.
        assert_eq!(
            g.evaluate(&intent("data.example.org", "utest1other", 50_000), T0 + 400),
            Err(Denial::ExceedsDailyBudget)
        );
        // After 24h the first payments leave the window.
        assert!(g
            .evaluate(
                &intent("data.example.org", "utest1other", 50_000),
                T0 + DAY_SECS + 250
            )
            .is_ok());
    }

    #[test]
    fn released_reservations_stop_counting_but_pending_ones_count() {
        let (_d, mut g) = guard();
        let r1 = g
            .evaluate(
                &intent("data.example.org", "utest1other", 100_000 - FEE),
                T0,
            )
            .unwrap();
        let _pending = g
            .evaluate(
                &intent("data.example.org", "utest1other", 100_000 - FEE),
                T0 + 100,
            )
            .unwrap();
        assert_eq!(
            g.usage(T0 + 200).total,
            200_000,
            "unsettled reservations must count (crash safety)"
        );
        g.release(r1, "broadcast failed", T0 + 200).unwrap();
        assert_eq!(g.usage(T0 + 201).total, 100_000);
    }

    #[test]
    fn reservations_cannot_be_settled_twice() {
        let (_d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 1000), T0)
            .unwrap();
        let id = r.id;
        g.commit(r, "t", T0).unwrap();
        // Outside this crate a second settlement does not compile (see `Reservation`); the
        // ledger check still refuses a copy made here.
        let copy = Reservation {
            id,
            amount_zats: 1000,
            fee_ceiling_zats: FEE,
        };
        assert_eq!(
            g.release(copy, "x", T0),
            Err(Denial::UnknownReservation(id))
        );
        assert_eq!(
            g.commit(
                Reservation {
                    id: 999,
                    amount_zats: 1,
                    fee_ceiling_zats: FEE
                },
                "t",
                T0
            ),
            Err(Denial::UnknownReservation(999))
        );
    }

    #[test]
    fn clock_rollback_does_not_reopen_budget() {
        let (_d, g) = guard();
        let spent = T0 + DAY_SECS;
        // The chain view stays where the spending happened: the chain never goes back.
        let mut g = g.with_chain_view(spent + 200);
        // Spend the full 300k global budget, spaced to stay under the rate limit.
        for i in 0..3 {
            let t = spent + i * 100;
            let r = g
                .evaluate(&intent("data.example.org", "utest1other", 100_000 - FEE), t)
                .unwrap();
            g.commit(r, "t", t).unwrap();
        }
        let one = intent("data.example.org", "utest1other", 1);
        // Attacker sets the clock back two days, or less: the time is clamped to the ledger's
        // last timestamp, so the 24h window still holds the spends.
        for back in [T0 - DAY_SECS, spent + 200 - CLOCK_TOLERANCE_SECS + 60] {
            assert_eq!(g.evaluate(&one, back), Err(Denial::ExceedsDailyBudget));
        }
    }

    /// A guard whose chain view stays at `chain`, with the global budget spent at `chain`.
    fn spent_at(chain: u64) -> (tempfile::TempDir, Guard) {
        let (d, g) = guard();
        let mut g = g.with_chain_view(chain);
        for i in 0..3 {
            let r = g
                .evaluate(
                    &intent("data.example.org", "utest1other", 100_000 - FEE),
                    chain + i * 100,
                )
                .unwrap();
            g.commit(r, "t", chain + i * 100).unwrap();
        }
        (d, g)
    }

    // ADR-0031: the clock jumps 25 h forward while the chain does not move. The budget refusal
    // holds: the payment is refused as `unavailable`, never approved against an empty window.
    #[test]
    fn a_forward_clock_jump_without_chain_progress_keeps_the_budget_refused() {
        let (_d, mut g) = spent_at(T0);
        let jumped = T0 + 25 * 3_600;
        let refused = g.evaluate(&intent("data.example.org", "utest1other", 1), jumped);
        assert_eq!(refused, Err(Denial::ClockAhead));
        assert_eq!(refused.unwrap_err().code(), "unavailable");
        assert_eq!(
            g.authorize_internal("split", FEE, jumped),
            Err(Denial::ClockAhead),
            "internal operations follow the same rule"
        );
        assert_eq!(
            g.check(&intent("data.example.org", "utest1other", 1), jumped),
            Err(Denial::ClockAhead)
        );
        // The usage seen at the jumped clock is the usage at the chain view plus the tolerance.
        assert_eq!(g.usage(jumped).total, 300_000);
    }

    // ADR-0031: when the chain really moved 25 h, the budget rolls over as before.
    #[test]
    fn twenty_five_hours_of_chain_roll_the_budget_over() {
        let (_d, mut g) = spent_at(T0);
        let later = T0 + 25 * 3_600;
        g.set_chain_view(Some(later - 60));
        assert!(g
            .evaluate(&intent("data.example.org", "utest1other", 1), later)
            .is_ok());
    }

    // ADR-0031: a chain view that fell behind (lightwalletd unreachable, chain stalled) refuses
    // payments until the wallet's sync moves it again; a correct clock then pays.
    #[test]
    fn a_stale_chain_view_refuses_until_the_chain_view_moves() {
        let (_d, g) = guard();
        let mut g = g.with_chain_view(T0);
        let now = T0 + CLOCK_TOLERANCE_SECS + 1;
        let i = intent("api.example.com", PAY_TO, 1_000);
        assert_eq!(g.evaluate(&i, now), Err(Denial::ClockAhead));
        assert_eq!(
            g.authorize_internal("split", FEE, now),
            Err(Denial::ClockAhead)
        );
        g.set_chain_view(Some(now - 30));
        assert!(g.evaluate(&i, now).is_ok());
        assert!(g.authorize_internal("split", FEE, now).is_ok());
    }

    // ADR-0031: within the tolerance the clock is believed; the budget window can move by at
    // most the tolerance beyond the chain view, so what drops out is at most that slice.
    #[test]
    fn a_jump_within_the_tolerance_is_believed_and_bounded() {
        // Spends at T0 + DAY, + 100 and + 200; the chain view then sits one tolerance short of
        // 24 h after the first one.
        let (_d, mut g) = spent_at(T0 + DAY_SECS);
        let chain = T0 + 2 * DAY_SECS - CLOCK_TOLERANCE_SECS;
        g.set_chain_view(Some(chain));
        let i = intent("data.example.org", "utest1other", 1);
        let at_edge = chain + CLOCK_TOLERANCE_SECS;
        assert_eq!(g.evaluate(&i, at_edge + 1), Err(Denial::ClockAhead));
        // At the edge only the first spend, inside the tolerance slice, has left the window.
        assert_eq!(g.usage(at_edge).total, 200_000);
        assert_eq!(
            g.usage(at_edge + 3_600).total,
            200_000,
            "never beyond the edge"
        );
        assert!(g.evaluate(&i, at_edge).is_ok());
    }

    // ADR-0031: every user of the clock uses the same capped time: entries written while the
    // clock is ahead never carry a time beyond the chain view plus the tolerance, so a later
    // correct clock is not held back by them, and the dry run and the denial window follow the
    // same time.
    #[test]
    fn entries_written_while_the_clock_is_ahead_are_capped() {
        let (_d, g) = guard();
        let mut g = g.with_chain_view(T0);
        let jumped = T0 + 25 * 3_600;
        let cap = T0 + CLOCK_TOLERANCE_SECS;
        let _ = g.evaluate(&intent("api.example.com", PAY_TO, 1_000), jumped);
        g.pause("test", jumped).unwrap();
        g.resume(jumped).unwrap();
        assert!(g.accept_policy("other", jumped).unwrap());
        assert!(g.ledger.events().iter().all(|e| e.ts() <= cap));
        assert!(g.ledger.events().iter().any(|e| e.ts() == cap));
        // The denial window: a second identical refusal in the same capped minute is not written.
        let before = g.ledger.events().len();
        let _ = g.evaluate(&intent("api.example.com", PAY_TO, 1_000), jumped + 600);
        assert_eq!(g.ledger.events().len(), before, "same capped minute");
        // The dry run answers on the same clock: refused while the clock is ahead, approved
        // once it is corrected, and it writes nothing either way.
        let i = intent("api.example.com", PAY_TO, 1_000);
        let before = g.ledger.events().len();
        assert_eq!(g.check(&i, jumped), Err(Denial::ClockAhead));
        assert_eq!(g.check(&i, cap), Ok(()));
        assert_eq!(
            g.ledger.events().len(),
            before,
            "the dry run records nothing"
        );
        // The clock corrected: payments resume at once.
        assert!(g.evaluate(&i, cap).is_ok());
    }

    // ADR-0031, restart: a fresh guard has no chain view and refuses before the first one is
    // loaded, whatever the clock says; a stale chain view then refuses the jumped clock.
    #[test]
    fn a_restarted_guard_refuses_before_its_first_chain_view() {
        let (d, g) = spent_at(T0);
        let jumped = T0 + 25 * 3_600;
        let mut g = restarted(&d, g);
        g.set_chain_view(None);
        let i = intent("data.example.org", "utest1other", 1);
        assert_eq!(g.evaluate(&i, jumped).unwrap_err().code(), "unavailable");
        assert_eq!(
            g.authorize_internal("split", FEE, jumped)
                .unwrap_err()
                .code(),
            "unavailable"
        );
        g.set_chain_view(Some(T0 + 300));
        assert_eq!(g.evaluate(&i, jumped), Err(Denial::ClockAhead));
        // Forgetting the cross-check forgets the chain view too.
        g.set_chain_view(Some(jumped));
        g.clear_observed_spends();
        g.set_observed_spends(vec![]);
        assert_eq!(g.evaluate(&i, jumped).unwrap_err().code(), "unavailable");
    }

    // ADR-0031: the transition is reported once each way, so the daemon logs it once.
    #[test]
    fn the_clock_transition_is_reported_once_each_way() {
        let (_d, g) = guard();
        let mut g = g.with_chain_view(T0);
        let jumped = T0 + 25 * 3_600;
        assert_eq!(g.clock_transition(T0), None);
        assert_eq!(g.clock_transition(jumped), Some(ClockState::ClockAhead));
        assert_eq!(g.clock_transition(jumped + 15), None);
        g.set_chain_view(Some(jumped));
        assert_eq!(g.clock_transition(jumped + 30), Some(ClockState::Agrees));
        assert_eq!(g.clock_transition(jumped + 45), None);
    }

    /// A guard whose chain view is `chain`, with nothing spent.
    fn synced(chain: u64) -> (tempfile::TempDir, Guard) {
        let (d, g) = guard();
        (d, g.with_chain_view(chain))
    }

    // ADR-0031: the clock must agree with the chain view within the tolerance in both
    // directions; a clock further behind is refused too, so every decision is dated within the
    // tolerance of the chain view and a budget spent in that span stays spent across it.
    #[test]
    fn a_clock_behind_the_chain_view_is_refused() {
        let chain = T0 + 22 * 3_600 + 10;
        let (_d, mut g) = synced(chain);
        let behind = chain - CLOCK_TOLERANCE_SECS - 1;
        let big = intent("data.example.org", "utest1other", 100_000 - FEE);
        let refused = g.evaluate(&big, behind);
        assert_eq!(refused, Err(Denial::ClockBehind));
        assert_eq!(refused.unwrap_err().code(), "unavailable");
        assert_eq!(
            g.authorize_internal("split", FEE, behind),
            Err(Denial::ClockBehind)
        );
        assert_eq!(g.clock_state(behind), Some(ClockState::ClockBehind));
        let earliest = chain - CLOCK_TOLERANCE_SECS;
        for k in 0..3 {
            let r = g.evaluate(&big, earliest + k * 100).unwrap();
            g.commit(r, "t", earliest + k * 100).unwrap();
        }
        assert_eq!(
            g.evaluate(
                &intent("data.example.org", "utest1other", 1),
                chain + CLOCK_TOLERANCE_SECS
            ),
            Err(Denial::ExceedsDailyBudget)
        );
    }

    // ADR-0031: a ledger whose last entry is dated more than the tolerance after the chain
    // view holds payments even with a correct clock, and says so with its own sentence and the
    // way out; payments resume once the chain view reaches it.
    #[test]
    fn a_ledger_ahead_of_the_chain_view_refuses_with_a_correct_clock() {
        let (_d, mut g) = guard();
        g.set_chain_view(None);
        let ahead = T0 + 30 * 3_600;
        assert!(g.accept_policy("changed", ahead).unwrap());
        let now = T0 + 100;
        g.set_chain_view(Some(now));
        let i = intent("api.example.com", PAY_TO, 1_000);
        assert_eq!(g.clock_state(now), Some(ClockState::LedgerAhead));
        assert_eq!(g.evaluate(&i, now), Err(Denial::LedgerAhead));
        assert_eq!(
            g.authorize_internal("split", FEE, now),
            Err(Denial::LedgerAhead)
        );
        let text = Denial::LedgerAhead.to_string();
        assert!(
            text.contains("zenvoyd ledger reset --confirm-budget-reset"),
            "{text}"
        );
        assert!(!text.contains("correct the clock"), "{text}");
        assert!(
            text.contains("lightwalletd"),
            "names the other cause: {text}"
        );
        // `ledger verify` reports the lead: 30 h ahead of the chain view, 28 h beyond the tolerance.
        assert_eq!(g.ledger_lead(now), Some(ahead - now));
        let behind = Denial::ClockBehind.to_string();
        assert!(behind.contains("correct the clock"), "{behind}");
        assert!(
            behind.contains("lightwalletd"),
            "names the other cause: {behind}"
        );
        let caught_up = ahead - CLOCK_TOLERANCE_SECS;
        g.set_chain_view(Some(caught_up));
        assert!(g.evaluate(&i, caught_up).is_ok());
    }

    /// The clock is correct again: nothing written while it was ahead holds the next payment.
    fn pays_at_once_after_correction(g: &mut Guard) {
        let now = T0 + 30;
        g.set_chain_view(Some(now));
        assert_eq!(g.clock_state(now), Some(ClockState::Agrees));
        assert!(g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), now)
            .is_ok());
    }

    #[test]
    fn reconciliation_entries_written_while_the_clock_is_ahead_are_capped() {
        let (d, mut g) = synced(T0);
        let _left_open = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 10)
            .unwrap();
        let mut g = restarted(&d, g);
        g.set_chain_view(Some(T0 + 20));
        let jumped = T0 + 25 * 3_600;
        let w = WalletWindow {
            since: 0,
            spends: vec![spent_tx(T0 + 12, PAY_TO, 1_000, &"bb".repeat(32))],
            database: None,
        };
        let report = g.reconcile_stale(&w, jumped, jumped).unwrap();
        assert_eq!(report.committed.len(), 1, "{report:?}");
        pays_at_once_after_correction(&mut g);
    }

    #[test]
    fn a_wallet_database_record_written_while_the_clock_is_ahead_is_capped() {
        let (_d, mut g) = synced(T0);
        assert!(g
            .record_wallet_database(Some("db-1"), T0 + 25 * 3_600)
            .unwrap());
        pays_at_once_after_correction(&mut g);
    }

    #[test]
    fn an_internal_release_written_while_the_clock_is_ahead_is_capped() {
        let (_d, mut g) = synced(T0);
        let id = g.authorize_internal("split", FEE, T0 + 5).unwrap();
        g.release_internal(id, "not built", T0 + 25 * 3_600)
            .unwrap();
        pays_at_once_after_correction(&mut g);
    }

    // The approved value (ADR-0031): two hours, the edge included.
    #[test]
    fn the_tolerance_is_two_hours() {
        assert_eq!(CLOCK_TOLERANCE_SECS, 7_200);
        let (_d, mut g) = synced(T0);
        let i = intent("api.example.com", PAY_TO, 1_000);
        assert!(g.evaluate(&i, T0 + 7_200).is_ok());
        assert_eq!(g.evaluate(&i, T0 + 7_201), Err(Denial::ClockAhead));
        let (_d, mut g) = synced(T0 + 2 * 7_200);
        assert_eq!(g.evaluate(&i, T0 + 7_199), Err(Denial::ClockBehind));
        assert!(g.evaluate(&i, T0 + 7_200).is_ok());
    }

    // The reported state is the state: each kind of disagreement is reported as itself, and
    // losing the chain view reports nothing (the next view decides).
    #[test]
    fn the_clock_transition_names_the_state_and_ignores_a_lost_view() {
        let (_d, mut g) = synced(T0);
        let jumped = T0 + 25 * 3_600;
        assert_eq!(g.clock_transition(jumped), Some(ClockState::ClockAhead));
        g.clear_observed_spends();
        assert_eq!(
            g.clock_transition(jumped),
            None,
            "no view: nothing reported"
        );
        g.set_observed_spends(vec![]);
        g.set_chain_view(Some(jumped + 3 * 3_600));
        assert_eq!(g.clock_transition(jumped), Some(ClockState::ClockBehind));
        g.set_chain_view(Some(jumped));
        assert_eq!(g.clock_transition(jumped), Some(ClockState::Agrees));
    }

    #[test]
    fn budget_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let key = || LedgerKey::derive(&[3u8; 64]).unwrap();
        {
            let mut g = Guard::new(policy(), Ledger::create(&path, key(), T0).unwrap())
                .with_observed_spends(vec![])
                .following_clock();
            for i in 0..3 {
                let r = g
                    .evaluate(
                        &intent("data.example.org", "utest1other", 100_000 - FEE),
                        T0 + i * 100,
                    )
                    .unwrap();
                g.commit(r, "t", T0 + i * 100).unwrap();
            }
        }
        let mut g = Guard::new(policy(), Ledger::open(&path, key()).unwrap())
            .with_observed_spends(vec![])
            .following_clock();
        assert_eq!(
            g.evaluate(&intent("data.example.org", "utest1other", 1), T0 + 500),
            Err(Denial::ExceedsDailyBudget)
        );
    }

    #[test]
    fn internal_operations_are_bounded() {
        let (_d, mut g) = guard();
        g.authorize_internal("split", FEE, T0).unwrap();
        g.authorize_internal("split", FEE, T0 + 1).unwrap();
        assert_eq!(
            g.authorize_internal("split", FEE, T0 + 2),
            Err(Denial::InternalLimit)
        );
        assert!(g
            .authorize_internal("split", FEE, T0 + DAY_SECS + 1)
            .is_ok());
    }

    #[test]
    fn payment_loop_is_cut_off() {
        // Simulates a prompt-injected agent hammering one allowed endpoint.
        let (_d, mut g) = guard();
        let mut approved = 0u64;
        for i in 0..1000 {
            if let Ok(r) = g.evaluate(&intent("api.example.com", PAY_TO, 60_000), T0 + i * 30) {
                approved += r.amount_zats;
                g.commit(r, "t", T0 + i * 30).unwrap();
            }
        }
        assert!(
            approved + FEE <= 160_000,
            "domain budget must cap total spend; got {approved}"
        );
    }

    #[test]
    fn kill_switch_blocks_payments_and_internal_ops() {
        let (_d, mut g) = guard();
        g.pause("incident", T0).unwrap();
        assert!(g.is_paused());
        assert_eq!(
            g.evaluate(&intent("api.example.com", PAY_TO, 1000), T0 + 1),
            Err(Denial::Paused)
        );
        assert_eq!(
            g.authorize_internal("split", FEE, T0 + 1),
            Err(Denial::Paused)
        );
        g.resume(T0 + 2).unwrap();
        assert!(!g.is_paused());
        assert!(g
            .evaluate(&intent("api.example.com", PAY_TO, 1000), T0 + 3)
            .is_ok());
    }

    // I-108: the pre-network question. It reads state only.
    /// The expiry of the expiring test policy: 1,000 s after `T0`.
    const EXPIRY: u64 = T0 + 1_000;

    /// The test guard (chain view following the clock) with `expires_at` = [`EXPIRY`].
    fn expiring_guard() -> (tempfile::TempDir, Guard) {
        let text = policy_toml().replacen(
            "max_fee_zats = 10000\n",
            &format!(
                "max_fee_zats = 10000\nexpires_at = {}\n",
                utc_string(EXPIRY)
            ),
            1,
        );
        let p = Policy::from_toml(&text, "testnet").unwrap();
        assert_eq!(p.expires_at.map(PolicyExpiry::unix_secs), Some(EXPIRY));
        let (d, mut g) = guard();
        g.policy = p;
        (d, g)
    }

    fn denied_codes(g: &Guard) -> Vec<String> {
        g.ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                Event::Denied { code, .. } => Some(code.clone()),
                _ => None,
            })
            .collect()
    }

    // #183: without `expires_at` nothing changes, at any date the clock agrees with.
    #[test]
    fn without_an_expiry_payments_are_approved_at_any_date() {
        let (_d, mut g) = guard();
        for t in [T0, T0 + 400 * DAY_SECS, T0 + 4_000 * DAY_SECS] {
            let r = g
                .evaluate(&intent("api.example.com", PAY_TO, 1_000), t)
                .unwrap();
            g.release(r, "test", t).unwrap();
            assert_eq!(g.host_allowed("api.example.com", t), Ok(()));
        }
    }

    // #183: approved before the expiry; at the expiry second and after, `policy_expired`, one
    // ordinary `Denied` row, nothing reserved; internal operations and the dry run too.
    #[test]
    fn an_expired_policy_approves_nothing_and_records_the_denial() {
        let (_d, mut g) = expiring_guard();
        let pay = intent("api.example.com", PAY_TO, 1_000);
        let r = g.evaluate(&pay, EXPIRY - 1).unwrap();
        g.release(r, "test", EXPIRY - 1).unwrap();
        let id = g.authorize_internal("split", FEE, EXPIRY - 1).unwrap();
        g.release_internal(id, "test", EXPIRY - 1).unwrap();
        let before = g.ledger.events().len();
        let usage = g.usage(EXPIRY).total;

        for t in [EXPIRY, EXPIRY + 1, EXPIRY + 30 * DAY_SECS] {
            let refused = g.evaluate(&pay, t);
            assert_eq!(refused, Err(Denial::PolicyExpired), "at {t}");
            assert_eq!(refused.unwrap_err().code(), "policy_expired");
            assert_eq!(g.check(&pay, t), Err(Denial::PolicyExpired));
            assert_eq!(
                g.authorize_internal("split", FEE, t),
                Err(Denial::PolicyExpired)
            );
        }
        // One Denied row (the per-minute pair rule holds back the repeat at EXPIRY + 1), then
        // one more a month later; no Reserve and no Internal entry.
        assert_eq!(denied_codes(&g), ["policy_expired", "policy_expired"]);
        assert!(g.ledger.events()[before..]
            .iter()
            .all(|e| matches!(e, Event::Denied { .. })));
        assert_eq!(g.usage(EXPIRY).total, usage);
    }

    // #183: the pre-network check refuses a listed host as `policy_expired` and an unlisted
    // one as `merchant_not_allowed`, records nothing, and the kill switch still comes first.
    #[test]
    fn an_expired_policy_fetches_nothing_and_still_names_an_unlisted_host() {
        let (_d, mut g) = expiring_guard();
        assert_eq!(g.host_allowed("api.example.com", EXPIRY - 1), Ok(()));
        let before = g.ledger.events().len();
        for t in [EXPIRY, EXPIRY + DAY_SECS] {
            assert_eq!(
                g.host_allowed("api.example.com", t),
                Err(Denial::PolicyExpired)
            );
            assert_eq!(
                g.host_allowed("other.example.com", t),
                Err(Denial::DomainNotAllowed("other.example.com".into()))
            );
            assert_eq!(g.host_allowed("127.0.0.1", t), Err(Denial::InvalidHost));
        }
        assert_eq!(
            g.ledger.events().len(),
            before,
            "host_allowed records nothing"
        );
        g.pause("drill", EXPIRY).unwrap();
        assert_eq!(
            g.host_allowed("api.example.com", EXPIRY),
            Err(Denial::Paused)
        );
    }

    // #183, ADR-0031: the expiry is read on the guard's clock. A clock set back by less than
    // the tolerance moves the stop by less than the tolerance; further back, the clock-state
    // refusal applies.
    #[test]
    fn a_clock_set_back_moves_the_stop_by_at_most_the_tolerance() {
        let (_d, g) = expiring_guard();
        let pay = intent("api.example.com", PAY_TO, 1_000);
        // Real time (the chain view) is past the expiry; the clock is set back.
        let real = EXPIRY + 100;
        let mut g = g.with_chain_view(real);
        let back_within = real - (CLOCK_TOLERANCE_SECS - 1);
        assert!(back_within < EXPIRY);
        let r = g.evaluate(&pay, back_within);
        assert!(r.is_ok(), "within the tolerance the clock decides: {r:?}");
        g.release(r.unwrap(), "test", back_within).unwrap();
        // Once real time is the tolerance past the expiry, no clock within the tolerance of
        // the chain pays: the stop moved by at most CLOCK_TOLERANCE_SECS.
        let mut g = g.with_chain_view(EXPIRY + CLOCK_TOLERANCE_SECS);
        assert_eq!(
            g.evaluate(&pay, EXPIRY - 1),
            Err(Denial::ClockBehind),
            "further back than the tolerance: the clock-state refusal"
        );
        assert_eq!(
            g.authorize_internal("split", FEE, EXPIRY - 1),
            Err(Denial::ClockBehind)
        );
        assert_eq!(g.evaluate(&pay, EXPIRY), Err(Denial::PolicyExpired));
        assert_eq!(
            g.authorize_internal("split", FEE, EXPIRY),
            Err(Denial::PolicyExpired)
        );
        // The pre-network check reads the guard's clock: never earlier than the ledger's last
        // entry, which the refusal above dated at the expiry.
        assert_eq!(
            g.host_allowed("api.example.com", EXPIRY - 1),
            Err(Denial::PolicyExpired)
        );
    }

    // #183: the pre-network check has no clock-state refusal, so it reads the expiry at the
    // latest time the guard knows. Neither a clock set back far on an idle ledger nor a chain
    // view that stopped moving reopens fetches after the expiry.
    #[test]
    fn a_clock_set_back_or_a_stalled_chain_view_fetches_nothing_after_the_expiry() {
        let (_d, g) = expiring_guard();
        let g = g.with_chain_view(EXPIRY + CLOCK_TOLERANCE_SECS);
        assert!(g.ledger.last_ts() < EXPIRY);
        for back in [T0, EXPIRY - 1, 0] {
            assert_eq!(
                g.host_allowed("api.example.com", back),
                Err(Denial::PolicyExpired),
                "clock at {back}"
            );
        }
        // A chain view that stopped moving (lightwalletd stalled) does not hold the clock back
        // past the expiry either.
        let (_d, g) = expiring_guard();
        let g = g.with_chain_view(EXPIRY - 3 * 3600);
        assert_eq!(
            g.host_allowed("api.example.com", EXPIRY),
            Err(Denial::PolicyExpired)
        );
        // Before the expiry on every clock the guard knows, fetches go on.
        let (_d, g) = expiring_guard();
        let g = g.with_chain_view(EXPIRY - 1);
        assert_eq!(g.host_allowed("api.example.com", EXPIRY - 1), Ok(()));
    }

    // #183/#189: the operator's report reads the expiry at the same time as the fetch check,
    // so a chain view past the expiry that stops fetches is also logged.
    #[test]
    fn the_expiry_report_uses_the_same_time_as_the_fetch_check() {
        let (_d, g) = expiring_guard();
        let mut g = g.with_chain_view(EXPIRY + 60);
        assert_eq!(
            g.host_allowed("api.example.com", T0),
            Err(Denial::PolicyExpired)
        );
        assert_eq!(g.expiry_report(T0), Some(true));
    }

    // #183: a chain view the guard once saw still holds fetches after the expiry when the
    // wallet read fails later and the chain view is forgotten.
    #[test]
    fn a_forgotten_chain_view_does_not_reopen_fetches_after_the_expiry() {
        let (_d, g) = expiring_guard();
        let mut g = g.with_chain_view(EXPIRY + 60);
        g.clear_observed_spends();
        assert!(g.ledger.last_ts() < EXPIRY);
        assert_eq!(
            g.host_allowed("api.example.com", T0),
            Err(Denial::PolicyExpired)
        );
    }

    /// A guard whose `api.example.com` rule allows `GET` and `POST` under `/v1/paid/` only (#200).
    fn scoped_guard() -> (tempfile::TempDir, Guard) {
        let text = policy_toml().replace(
            "daily_budget_zats = 160000\n",
            "daily_budget_zats = 160000\npaths = [\"/v1/paid/\"]\nmethods = [\"GET\", \"POST\"]\n",
        );
        let policy = Policy::from_toml(&text, "testnet").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        let g = Guard::new(policy, ledger)
            .with_observed_spends(vec![])
            .following_clock();
        (dir, g)
    }

    #[test]
    fn a_request_outside_a_domains_paths_or_methods_is_refused_before_any_fetch() {
        let (_d, mut g) = scoped_guard();
        let events = g.ledger.events().len();
        let host = "api.example.com";
        assert_eq!(g.request_allowed(host, "/v1/paid/x?y", "GET", T0), Ok(()));
        assert_eq!(
            g.request_allowed("API.example.com.", "/v1/paid/x", "post", T0),
            Ok(())
        );
        let out = Err(Denial::ResourceNotAllowed { host: host.into() });
        for (resource, method) in [
            ("/v1/free", "GET"),
            ("/v1/paid", "GET"),
            ("/v1/paid/.\t./free", "GET"),
            ("/v1/paid/%2e%2e/free", "GET"),
            ("?q", "GET"),
            ("/v1/paid/x", "PUT"),
            ("/v1/paid/x", "DELETE"),
        ] {
            assert_eq!(
                g.request_allowed(host, resource, method, T0),
                out,
                "{resource} {method}"
            );
        }
        assert_eq!(
            Denial::ResourceNotAllowed { host: host.into() }.code(),
            "merchant_not_allowed"
        );
        // A domain without a scope is the whole host, as before.
        assert_eq!(
            g.request_allowed("data.example.org", "/a%20b", "PUT", T0),
            Ok(())
        );
        assert_eq!(
            g.request_allowed("other.example.com", "/v1/paid/x", "GET", T0),
            Err(Denial::DomainNotAllowed("other.example.com".into()))
        );
        assert_eq!(g.ledger.events().len(), events, "records nothing");
        g.pause("incident", T0).unwrap();
        assert_eq!(
            g.request_allowed(host, "/v1/paid/x", "GET", T0),
            Err(Denial::Paused)
        );
    }

    #[test]
    fn a_payment_outside_a_domains_paths_or_methods_is_refused() {
        let (_d, mut g) = scoped_guard();
        let at = |resource, method| SpendIntent {
            resource,
            method,
            ..intent("api.example.com", PAY_TO, 1_000)
        };
        let host = "api.example.com".to_string();
        for (resource, method) in [
            ("/v1/free", Some("GET")),
            ("/v1/paid/x", Some("PUT")),
            ("/v1/paid/../free", Some("GET")),
            ("/v1/free", None),
        ] {
            assert_eq!(
                g.evaluate(&at(resource, method), T0).unwrap_err(),
                Denial::ResourceNotAllowed { host: host.clone() },
                "{resource} {method:?}"
            );
        }
        // Checked before the payee pin: the scope refusal is what the operator sees.
        let wrong_payee = SpendIntent {
            pay_to: "utest1attacker",
            ..at("/v1/free", Some("GET"))
        };
        assert_eq!(
            g.evaluate(&wrong_payee, T0).unwrap_err(),
            Denial::ResourceNotAllowed { host }
        );
        assert_eq!(g.usage(T0).total, 0, "nothing reserved");
        let r = g.evaluate(&at("/v1/paid/x?q=1", Some("POST")), T0).unwrap();
        g.commit(r, "tx", T0).unwrap();
        // The operator's manual payment carries no method; the path still applies.
        let r = g.evaluate(&at("/v1/paid/y", None), T0 + 1).unwrap();
        g.commit(r, "tx2", T0 + 1).unwrap();
    }

    #[test]
    fn host_allowed_is_the_kill_switch_and_the_allowlist_and_records_nothing() {
        let (_d, mut g) = guard();
        let events = g.ledger.events().len();
        assert_eq!(g.host_allowed("api.example.com", T0), Ok(()));
        assert_eq!(g.host_allowed("API.Example.COM.", T0), Ok(()));
        assert_eq!(
            g.host_allowed("other.example.com", T0),
            Err(Denial::DomainNotAllowed("other.example.com".into()))
        );
        for bad in [
            "",
            "api.example.com:443",
            "api.example.com/x",
            "[::1]",
            "é.com",
        ] {
            assert_eq!(g.host_allowed(bad, T0), Err(Denial::InvalidHost), "{bad:?}");
        }
        g.pause("incident", T0).unwrap();
        let paused = g.ledger.events().len();
        assert_eq!(g.host_allowed("api.example.com", T0), Err(Denial::Paused));
        assert_eq!(g.host_allowed("other.example.com", T0), Err(Denial::Paused));
        assert_eq!(g.ledger.events().len(), paused, "records nothing");
        assert_eq!(paused, events + 1, "only the pause itself was recorded");
    }

    #[test]
    fn an_address_literal_is_never_a_merchant_host() {
        let (_d, g) = guard();
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "127.0.0.0x1",
            "1.2.3.4.",
        ] {
            assert_eq!(g.host_allowed(ip, T0), Err(Denial::InvalidHost), "{ip}");
            assert_eq!(
                g.check(&intent(ip, PAY_TO, 1000), T0),
                Err(Denial::InvalidHost),
                "{ip}"
            );
        }
        // Names that merely contain digits stay valid names.
        assert_eq!(
            g.host_allowed("1password.example", T0),
            Err(Denial::DomainNotAllowed("1password.example".into()))
        );
        assert_eq!(
            g.host_allowed("api.example.com", T0),
            Ok(()),
            "a listed name is unaffected"
        );
    }

    #[test]
    fn kill_switch_survives_restart_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let key = || LedgerKey::derive(&[3u8; 64]).unwrap();
        {
            let mut g = Guard::new(policy(), Ledger::create(&path, key(), T0).unwrap())
                .with_observed_spends(vec![]);
            g.pause("incident", T0).unwrap();
            g.pause("again", T0 + 1).unwrap();
        }
        let ledger = Ledger::open(&path, key()).unwrap();
        let pauses = ledger
            .events()
            .iter()
            .filter(|e| matches!(e, Event::Pause { .. }))
            .count();
        assert_eq!(pauses, 1, "pausing twice must record one event");
        let mut g = Guard::new(policy(), ledger).with_observed_spends(vec![]);
        assert_eq!(
            g.evaluate(&intent("api.example.com", PAY_TO, 1000), T0 + 5),
            Err(Denial::Paused)
        );
    }

    #[test]
    fn check_is_a_dry_run() {
        let (_d, mut g) = guard();
        assert!(g
            .check(&intent("api.example.com", PAY_TO, 60_000), T0)
            .is_ok());
        assert_eq!(g.usage(T0).total, 0, "check must not reserve");
        assert!(matches!(
            g.check(&intent("evil.com", PAY_TO, 1), T0),
            Err(Denial::DomainNotAllowed(_))
        ));
        // check agrees with evaluate.
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 60_000), T0)
            .unwrap();
        g.commit(r, "t", T0).unwrap();
        assert_eq!(g.usage(T0).total, 60_000 + FEE);
    }

    fn denied_count(g: &Guard) -> usize {
        g.ledger
            .events()
            .iter()
            .filter(|e| matches!(e, Event::Denied { .. }))
            .count()
    }

    #[test]
    fn many_unlisted_hosts_write_a_bounded_number_of_denials() {
        let (_d, mut g) = guard();
        for i in 0..1_000 {
            let host = format!("a{i}.evil.example");
            let _ = g.evaluate(&intent(&host, PAY_TO, 1), T0);
        }
        assert!(
            denied_count(&g) <= 2,
            "unlisted hosts share one label: {} lines",
            denied_count(&g)
        );
        assert!(g.ledger.events().iter().all(|e| match e {
            Event::Denied { host, .. } => !host.contains("evil"),
            _ => true,
        }));
    }

    fn many_domains_guard(n: usize) -> (tempfile::TempDir, Guard) {
        let mut toml = String::from(
            "network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 300000\nmax_payments_per_minute = 3\nmax_internal_per_day = 2\nmax_fee_zats = 10000\n",
        );
        for i in 0..n {
            toml.push_str(&format!(
                "[domains.\"h{i}.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"
            ));
        }
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        let policy = Policy::from_toml(&toml, "testnet").unwrap();
        (dir, Guard::new(policy, ledger).with_observed_spends(vec![]))
    }

    #[test]
    fn denials_are_capped_per_minute_overall_and_the_rest_is_counted() {
        let (_d, mut g) = many_domains_guard(100);
        for i in 0..100 {
            let host = format!("h{i}.example.com");
            let _ = g.evaluate(&intent(&host, PAY_TO, 90_000), T0);
        }
        assert_eq!(denied_count(&g), MAX_DENIALS_PER_MINUTE);
        // The next minute's first denial carries how many were not written.
        let _ = g.evaluate(&intent("h0.example.com", PAY_TO, 90_000), T0 + 120);
        let last = g.ledger.events().last().cloned();
        assert!(
            matches!(last, Some(Event::Denied { suppressed: Some(n), .. }) if n as usize == 100 - MAX_DENIALS_PER_MINUTE),
            "{last:?}"
        );
    }

    #[test]
    fn a_payee_swap_is_recorded_even_behind_the_cap() {
        let (_d, mut g) = many_domains_guard(30);
        // Past the cap with price denials (amount above the per-resource price).
        for i in 0..25 {
            let host = format!("h{i}.example.com");
            let _ = g.evaluate(&intent(&host, PAY_TO, 90_000), T0);
        }
        assert_eq!(denied_count(&g), MAX_DENIALS_PER_MINUTE);
        let _ = g.evaluate(&intent("h29.example.com", "utest1attacker", 1), T0 + 30);
        assert!(g.ledger.events().iter().any(|e| matches!(e,
            Event::Denied { host, code, .. } if host == "h29.example.com" && code == "payee_mismatch")));
    }

    #[test]
    fn the_suppressed_count_is_written_once() {
        let (_d, mut g) = many_domains_guard(30);
        for i in 0..25 {
            let host = format!("h{i}.example.com");
            let _ = g.evaluate(&intent(&host, PAY_TO, 90_000), T0);
        }
        let _ = g.evaluate(&intent("h0.example.com", PAY_TO, 90_000), T0 + 120);
        let _ = g.evaluate(&intent("h1.example.com", PAY_TO, 90_000), T0 + 121);
        let counts: Vec<Option<u64>> = g
            .ledger
            .events()
            .iter()
            .rev()
            .take(2)
            .filter_map(|e| match e {
                Event::Denied { suppressed, .. } => Some(*suppressed),
                _ => None,
            })
            .collect();
        assert_eq!(counts, vec![None, Some(5)]);
    }

    #[test]
    fn the_ledger_keeps_the_path_but_never_the_query_or_fragment() {
        let (d, mut g) = guard();
        let mut i = intent("api.example.com", PAY_TO, 1_000);
        i.resource = "/search?q=private+term&api_key=SECRET#frag";
        let _ = g.evaluate(&i, T0).unwrap();
        let stored: Vec<String> = g
            .ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                Event::Reserve { resource, .. } => Some(resource.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(stored, ["/search"]);
        let raw = std::fs::read_to_string(d.path().join(LEDGER_FILE)).unwrap();
        assert!(!raw.contains("SECRET") && !raw.contains("private"), "{raw}");
    }

    #[test]
    fn a_long_resource_is_stored_clipped() {
        let (_d, mut g) = guard();
        let long = format!("/{}", "r".repeat(60_000));
        let mut i = intent("api.example.com", PAY_TO, 1_000);
        i.resource = Box::leak(long.into_boxed_str());
        let _ = g.evaluate(&i, T0).unwrap();
        let stored = g.ledger.events().iter().find_map(|e| match e {
            Event::Reserve { resource, .. } => Some(resource.len()),
            _ => None,
        });
        assert!(
            stored.is_some_and(|n| n <= MAX_RESOURCE_BYTES),
            "{stored:?}"
        );
    }

    #[test]
    fn denials_are_audited_but_throttled() {
        let (_d, mut g) = guard();
        for i in 0..50 {
            let _ = g.evaluate(&intent("evil.com", PAY_TO, 1), T0 + i);
        }
        let denied = |g: &Guard| {
            g.ledger
                .events()
                .iter()
                .filter(|e| matches!(e, Event::Denied { .. }))
                .count()
        };
        assert_eq!(
            denied(&g),
            1,
            "50 identical denials within a minute → 1 entry"
        );
        let _ = g.evaluate(&intent("evil.com", PAY_TO, 1), T0 + 120);
        assert_eq!(denied(&g), 2);
        let _ = g.evaluate(&intent("api.example.com", "utest1attacker", 1), T0 + 121);
        assert_eq!(denied(&g), 3, "a different code is recorded separately");
    }

    #[test]
    fn agent_facing_codes_leak_no_amounts_or_hosts() {
        let denials = [
            Denial::ExceedsPerCall {
                amount: 123,
                cap: 456,
            },
            Denial::ExceedsDomainBudget {
                host: "secret.example".into(),
            },
            Denial::DomainNotAllowed("secret.example".into()),
            Denial::RateLimited { per_minute: 9 },
        ];
        for d in denials {
            let code = d.code();
            assert!(
                code.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{code}"
            );
        }
    }

    #[test]
    fn only_the_last_accepted_policy_counts_as_accepted() {
        let (_d, mut g) = guard();
        assert_eq!(g.policy_acceptance("aaaa"), PolicyAcceptance::NeverAccepted);
        g.accept_policy("aaaa", T0).unwrap();
        assert_eq!(g.policy_acceptance("aaaa"), PolicyAcceptance::Accepted);
        assert_eq!(
            g.policy_acceptance("bbbb"),
            PolicyAcceptance::Changed {
                accepted: "aaaa".into()
            }
        );
        g.accept_policy("bbbb", T0 + 1).unwrap();
        assert_eq!(
            g.policy_acceptance("aaaa"),
            PolicyAcceptance::Changed {
                accepted: "bbbb".into()
            },
            "an earlier acceptance does not carry over to a later change back"
        );
    }

    #[test]
    fn policy_changes_are_recorded_once_per_change() {
        let (_d, mut g) = guard();
        assert!(g.accept_policy("aaaa", T0).unwrap());
        assert!(
            !g.accept_policy("aaaa", T0 + 1).unwrap(),
            "same hash: no new entry"
        );
        assert!(g.accept_policy("bbbb", T0 + 2).unwrap());
        assert!(
            g.accept_policy("aaaa", T0 + 3).unwrap(),
            "reverting is also a change"
        );
    }

    /// A wallet-observed payment of `amount_zats` (value) with the test policy's fee.
    fn spent(ts: u64, pay_to: &str, amount_zats: u64) -> ObservedSpend {
        ObservedSpend {
            ts,
            pay_to: pay_to.to_string(),
            amount_zats,
            fee_zats: FEE,
            txid: None,
        }
    }

    fn spent_tx(ts: u64, pay_to: &str, amount_zats: u64, txid: &str) -> ObservedSpend {
        ObservedSpend {
            txid: Some(txid.to_string()),
            ..spent(ts, pay_to, amount_zats)
        }
    }

    fn open_ids(g: &Guard) -> Vec<u64> {
        g.open_reservations()
    }

    /// A new process on the same ledger, as after a crash or kill: the previous process's
    /// open reservations are now stale.
    fn restarted(d: &tempfile::TempDir, g: Guard) -> Guard {
        drop(g);
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::open(&d.path().join(LEDGER_FILE), key).unwrap();
        Guard::new(policy(), ledger)
            .with_observed_spends(vec![])
            .following_clock()
    }

    /// The wallet's view over the 24 h before `now`.
    fn window(now: u64, spends: Vec<ObservedSpend>) -> WalletWindow {
        WalletWindow {
            since: now - DAY_SECS,
            spends,
            database: Some(DB.to_string()),
        }
    }

    /// The wallet database the reconciliation tests read, recorded before their reservations.
    const DB: &str = "0b6c2f4e-db00-4a1e-9c33-5d2f00000001";

    /// A guard whose ledger records the wallet database [`DB`] before anything else.
    fn guard_db() -> (tempfile::TempDir, Guard) {
        let (d, mut g) = guard();
        assert!(g.record_wallet_database(Some(DB), T0 - 1).unwrap());
        (d, g)
    }

    const LATER: u64 = T0 + 3_600;
    const SLACK: u64 = RECONCILE_SLACK_SECS;

    /// Reserves `amount` to api.example.com at `ts` in a process that then dies.
    fn one_stale(amount: u64, ts: u64) -> (tempfile::TempDir, Guard, Reservation) {
        let (d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, amount), ts)
            .unwrap();
        let g = restarted(&d, g);
        (d, g, r)
    }

    // Issue #22 (b): a reservation left open by a killed daemon whose payment the wallet did
    // build is committed with the wallet's txid and keeps counting.
    #[test]
    fn stale_reservation_with_matching_wallet_spend_is_committed() {
        let (_d, mut g, r) = one_stale(50_000, T0);
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "aa11")]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.committed, vec![(r.id, "aa11".to_string())]);
        assert!(rep.released.is_empty() && rep.unverifiable.is_empty());
        assert!(matches!(
            g.ledger.events().last(),
            Some(Event::Commit { id, txid, .. }) if *id == r.id && txid == "aa11"
        ));
        assert_eq!(
            g.usage(LATER).total,
            50_000 + FEE,
            "a committed payment keeps counting"
        );
    }

    /// A wallet-observed payment with an explicit fee.
    fn spent_fee(
        ts: u64,
        pay_to: &str,
        amount_zats: u64,
        txid: &str,
        fee_zats: u64,
    ) -> ObservedSpend {
        ObservedSpend {
            fee_zats,
            ..spent_tx(ts, pay_to, amount_zats, txid)
        }
    }

    // ADR-0019 (b): reconciliation matches by payee, price and time. The fee, whatever it is
    // next to the reservation's ceiling, never excludes a match: fewer matches would release
    // payments that were made.
    #[test]
    fn the_fee_never_excludes_a_reconciliation_match() {
        for fee in [0, 1, FEE, FEE + 1, 10 * FEE] {
            let (_d, mut g, r) = one_stale(50_000, T0);
            let w = window(LATER, vec![spent_fee(T0 + 40, PAY_TO, 50_000, "f1", fee)]);
            let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
            assert_eq!(rep.committed, vec![(r.id, "f1".to_string())], "fee {fee}");
            assert!(rep.released.is_empty(), "fee {fee}");
        }
    }

    // A note split is settled by its build step alone: reconciliation never commits, releases
    // or counts it as open, with an empty wallet window or with one that holds a payment of
    // exactly the split's ceiling.
    #[test]
    fn reconciliation_never_touches_a_note_split_authorization() {
        let (d, mut g) = guard_db();
        let split = g.authorize_internal("auto split", FEE, T0).unwrap();
        let g2 = restarted(&d, g);
        let mut g = g2;
        assert!(
            g.open_reservations().is_empty(),
            "a split is not a reservation"
        );
        let before = g.usage(LATER).total;
        assert_eq!(before, FEE);
        for spends in [vec![], vec![spent_tx(T0 + 40, "", FEE, "s1")]] {
            let rep = g
                .reconcile_stale(&window(LATER, spends), LATER, LATER)
                .unwrap();
            assert_eq!(rep, ReconcileReport::default());
            assert_eq!(g.usage(LATER).total, before);
        }
        // It still can only be given back through its own path.
        assert_eq!(
            g.release(
                Reservation {
                    id: split,
                    amount_zats: 0,
                    fee_ceiling_zats: FEE
                },
                "x",
                LATER
            ),
            Err(Denial::UnknownReservation(split))
        );
    }

    // Issue #22 (c): no wallet spend could be this payment → it never left; budget is freed.
    #[test]
    fn stale_reservation_without_matching_spend_is_released() {
        let (_d, mut g, r) = one_stale(50_000, T0);
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep.released, vec![r.id]);
        assert!(rep.committed.is_empty());
        assert!(matches!(
            g.ledger.events().last(),
            Some(Event::Release { id, .. }) if *id == r.id
        ));
        assert_eq!(g.usage(LATER).total, 0);
    }

    #[test]
    fn spends_to_another_payee_or_of_another_amount_do_not_match() {
        let (_d, mut g, r) = one_stale(50_000, T0);
        let w = window(
            LATER,
            vec![
                spent_tx(T0 + 40, "utest1other", 50_000, "b1"),
                spent_tx(T0 + 40, PAY_TO, 49_999, "b2"),
                spent_tx(T0 + 40, PAY_TO, 50_001, "b3"),
            ],
        );
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.released, vec![r.id]);
    }

    #[test]
    fn a_spend_already_claimed_by_a_commit_is_not_reused() {
        let (d, mut g) = guard_db();
        let paid = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.commit(paid, "c0ffee", T0 + 5).unwrap();
        let stale = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0 + 10)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "c0ffee")]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.released, vec![stale.id]);
        assert_eq!(g.usage(LATER).total, 50_000 + FEE);
    }

    // Without a txid the wallet spend cannot be tied to the earlier commit, so it may be the
    // stale payment's: commit (over-counts for at most 24 h) rather than release.
    #[test]
    fn a_txid_less_spend_is_not_assumed_to_belong_to_an_earlier_commit() {
        let (d, mut g) = guard_db();
        let paid = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.commit(paid, "c0ffee", T0 + 5).unwrap();
        let stale = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0 + 10)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = window(LATER, vec![spent(T0 + 40, PAY_TO, 50_000)]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.committed, vec![(stale.id, UNKNOWN_TXID.to_string())]);
        assert!(matches!(
            g.ledger.events().last(),
            Some(Event::Commit { txid, .. }) if txid == UNKNOWN_TXID
        ));
    }

    // A wallet database that lacks a payment the ledger committed in its window (replaced,
    // restored from the seed, or recreated) cannot prove a stale payment was never built.
    #[test]
    fn a_wallet_missing_a_committed_payment_releases_nothing() {
        let (d, mut g) = guard_db();
        let paid = g
            .evaluate(&intent("data.example.org", "utest1other", 70_000), T0)
            .unwrap();
        g.commit(paid, "known", T0 + 5).unwrap();
        let stale = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0 + 10)
            .unwrap();
        let mut g = restarted(&d, g);
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep.unverifiable, vec![stale.id]);
        assert_eq!(open_ids(&g), vec![stale.id]);

        // The same ledger against the wallet that did record the earlier payment releases.
        let w = window(
            LATER,
            vec![spent_tx(T0 + 40, "utest1other", 70_000, "known")],
        );
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.released, vec![stale.id]);
    }

    #[test]
    fn one_wallet_spend_settles_at_most_one_reservation() {
        let (d, mut g) = guard_db();
        let a = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let b = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0 + 1)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "d1")]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.committed, vec![(a.id, "d1".to_string())]);
        assert_eq!(rep.released, vec![b.id]);
    }

    // Fail closed: when the wallet cannot tell who a spend went to, a same-amount spend could
    // be ours, so the reservation keeps counting.
    #[test]
    fn ambiguous_spends_commit_rather_than_release() {
        let (d, mut g) = guard_db();
        let a = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let b = g
            .evaluate(&intent("data.example.org", "utest1other", 70_000), T0 + 1)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = window(
            LATER,
            vec![
                spent_tx(T0 + 40, "", 50_000, "e1"),
                spent_tx(T0 + 41, "utest1other", 70_000, "e2"),
            ],
        );
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(
            rep.committed,
            vec![(a.id, "e1".to_string()), (b.id, "e2".to_string())]
        );
        assert!(rep.released.is_empty());
        assert_eq!(g.usage(LATER).total, 120_000 + 2 * FEE);
    }

    // An older reservation must not take an unknown-payee spend that is the only possible
    // match of a later one when an exact match is available to it.
    #[test]
    fn exact_payee_matches_are_preferred_over_unknown_payee_ones() {
        let (d, mut g) = guard_db();
        let a = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let b = g
            .evaluate(&intent("data.example.org", "utest1other", 50_000), T0 + 1)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = window(
            LATER,
            vec![
                spent_tx(T0 + 40, "", 50_000, "unknown-payee"),
                spent_tx(T0 + 41, PAY_TO, 50_000, "exact"),
            ],
        );
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(
            rep.committed,
            vec![
                (a.id, "exact".to_string()),
                (b.id, "unknown-payee".to_string())
            ]
        );
        assert!(rep.released.is_empty());
    }

    #[test]
    fn wallet_spends_match_within_the_two_hour_slack_only() {
        // A mined spend carries the miner's block time, which can trail the local clock.
        let (_d, mut g, r) = one_stale(50_000, T0);
        let w = window(LATER, vec![spent_tx(T0 - SLACK, PAY_TO, 50_000, "edge")]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.committed, vec![(r.id, "edge".to_string())]);

        let (_d, mut g, r) = one_stale(50_000, T0);
        let w = window(LATER, vec![spent_tx(T0 - SLACK - 1, PAY_TO, 50_000, "old")]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.released, vec![r.id]);
    }

    #[test]
    fn fresh_reservations_are_left_alone() {
        let (_d, mut g, r) = one_stale(50_000, T0);
        let rep = g
            .reconcile_stale(&window(T0 + 10, vec![]), T0, T0 + 10)
            .unwrap();
        assert_eq!(rep, ReconcileReport::default());
        assert_eq!(open_ids(&g), vec![r.id]);
    }

    // A payment of this process may still be in flight; only its own flow settles it.
    #[test]
    fn reservations_issued_by_this_process_are_never_reconciled() {
        let (_d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep, ReconcileReport::default());
        assert_eq!(open_ids(&g), vec![r.id]);
        g.commit(r, "tx", LATER).unwrap();
    }

    // The wallet must cover the whole span a matching spend could be dated in (reservation
    // time minus the slack) before a missing spend can mean "never built".
    #[test]
    fn release_needs_the_wallet_window_to_cover_the_slack() {
        for (since, released) in [(T0 - SLACK, true), (T0 - SLACK + 1, false), (T0, false)] {
            let (_d, mut g, r) = one_stale(50_000, T0);
            let w = WalletWindow {
                since,
                ..window(LATER, vec![])
            };
            let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
            if released {
                assert_eq!(rep.released, vec![r.id], "since = {since}");
            } else {
                assert_eq!(rep.unverifiable, vec![r.id], "since = {since}");
                assert_eq!(open_ids(&g), vec![r.id]);
            }
        }
    }

    #[test]
    fn reservations_older_than_the_wallet_window_stay_open_and_counting() {
        let (_d, mut g, r) = one_stale(50_000, T0);
        let now = T0 + 2 * DAY_SECS;
        let rep = g.reconcile_stale(&window(now, vec![]), now, now).unwrap();
        assert_eq!(rep.unverifiable, vec![r.id]);
        assert_eq!(open_ids(&g), vec![r.id]);
    }

    #[test]
    fn settlements_never_rewind_ledger_time() {
        let (d, mut g) = guard_db();
        let _stale = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.pause("x", LATER + 500).unwrap();
        let mut g = restarted(&d, g);
        g.reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert!(matches!(
            g.ledger.events().last(),
            Some(Event::Release { ts, .. }) if *ts == LATER + 500
        ));
    }

    #[test]
    fn reconciliation_runs_while_paused_and_is_idempotent_across_restart() {
        let (d, mut g) = guard_db();
        let a = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let b = g
            .evaluate(&intent("api.example.com", PAY_TO, 20_000), T0 + 1)
            .unwrap();
        g.pause("operator", T0 + 2).unwrap();
        let mut g = restarted(&d, g);
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "g1")]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.committed, vec![(a.id, "g1".to_string())]);
        assert_eq!(rep.released, vec![b.id]);

        let mut g = restarted(&d, g);
        assert!(open_ids(&g).is_empty());
        let rep = g.reconcile_stale(&w, LATER + 1, LATER + 1).unwrap();
        assert_eq!(rep, ReconcileReport::default());
        assert_eq!(g.usage(LATER + 1).total, 50_000 + FEE);
    }

    /// A reservation left by a process that died, on a ledger prepared by `prepare`, settled
    /// against an empty window that reads the database `current`.
    fn reconcile_with(
        prepare: impl FnOnce(&mut Guard),
        current: Option<&str>,
    ) -> (Reservation, ReconcileReport) {
        let (d, mut g) = guard();
        prepare(&mut g);
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = WalletWindow {
            database: current.map(str::to_string),
            ..window(LATER, vec![])
        };
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        (r, rep)
    }

    // ADR-0032: release only when the ledger recorded the database read now before the
    // reservation was made. No record, another database, or an unknown current database
    // shows nothing, and the reservation keeps counting.
    #[test]
    fn release_needs_the_current_database_recorded_before_the_reservation() {
        let (r, rep) = reconcile_with(
            |g| {
                g.record_wallet_database(Some(DB), T0 - 1).unwrap();
            },
            Some(DB),
        );
        assert_eq!(rep.released, vec![r.id], "known database");

        for (prepare, current, case) in [
            (None, Some(DB), "no record at all"),
            (Some("another-database"), Some(DB), "another database"),
            (Some(DB), None, "current database not shown"),
            (Some(DB), Some(""), "empty identity"),
        ] {
            let (r, rep) = reconcile_with(
                |g| {
                    if let Some(id) = prepare {
                        g.record_wallet_database(Some(id), T0 - 1).unwrap();
                    }
                },
                current,
            );
            assert_eq!(rep.unverifiable, vec![r.id], "{case}");
            assert!(rep.released.is_empty(), "{case}");
        }
    }

    // A database first recorded after the reservation (recreated, or recorded at the first
    // start after an upgrade) does not show it was in use when the reservation was made.
    #[test]
    fn a_database_recorded_after_the_reservation_releases_nothing() {
        let (d, mut g) = guard();
        g.record_wallet_database(Some("old-database"), T0 - 1)
            .unwrap();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        assert!(g.record_wallet_database(Some(DB), LATER).unwrap());
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep.unverifiable, vec![r.id]);
        assert_eq!(g.usage(LATER).total, 50_000 + FEE, "keeps counting");

        // Upgrade: no record before the reservation, the record written at the next start.
        let (d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        assert!(g.record_wallet_database(Some(DB), LATER).unwrap());
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep.unverifiable, vec![r.id]);
    }

    // The new condition gates releases only: a matching spend still commits without any record.
    #[test]
    fn a_matching_spend_commits_without_a_database_record() {
        let (r, rep) = {
            let (d, mut g) = guard();
            let r = g
                .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
                .unwrap();
            let mut g = restarted(&d, g);
            let w = WalletWindow {
                database: None,
                ..window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "f1")])
            };
            (r, g.reconcile_stale(&w, LATER, LATER).unwrap())
        };
        assert_eq!(rep.committed, vec![(r.id, "f1".to_string())]);
    }

    // The record in effect at the reservation decides: a database used before and after a
    // spell on another one is the one the reservation's payment would have been built in.
    #[test]
    fn the_record_in_effect_at_the_reservation_decides() {
        let (d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        g.record_wallet_database(Some("another-database"), T0 + 10)
            .unwrap();
        let other = WalletWindow {
            database: Some("another-database".into()),
            ..window(LATER, vec![])
        };
        assert_eq!(
            g.reconcile_stale(&other, LATER, LATER)
                .unwrap()
                .unverifiable,
            vec![r.id]
        );
        let mut g = restarted(&d, g);
        g.record_wallet_database(Some(DB), LATER).unwrap();
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep.released, vec![r.id]);
    }

    // ADR-0032 decision 3: ledger order decides, not time. A record written after the
    // reservation whose time is clamped to (or below) the reservation's is still after it.
    #[test]
    fn ledger_order_not_time_decides_which_record_is_in_effect() {
        let (d, mut g) = guard();
        g.record_wallet_database(Some("old-database"), T0 - 1)
            .unwrap();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        // The clock stepped back (or the restart fell in the same second): the record's
        // time is clamped to the reservation's, but it was written after it.
        assert!(g.record_wallet_database(Some(DB), T0 - 500).unwrap());
        let rep = g
            .reconcile_stale(&window(LATER, vec![]), LATER, LATER)
            .unwrap();
        assert_eq!(rep.unverifiable, vec![r.id]);
        assert!(rep.released.is_empty());
    }

    // ADR-0032 decision 3: the last record before the reservation is the one in effect.
    #[test]
    fn the_last_record_before_the_reservation_decides() {
        for (current, released) in [("first-database", false), (DB, true)] {
            let (d, mut g) = guard();
            g.record_wallet_database(Some("first-database"), T0 - 2)
                .unwrap();
            g.record_wallet_database(Some(DB), T0 - 1).unwrap();
            let r = g
                .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
                .unwrap();
            let mut g = restarted(&d, g);
            let w = WalletWindow {
                database: Some(current.to_string()),
                ..window(LATER, vec![])
            };
            let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
            if released {
                assert_eq!(rep.released, vec![r.id], "{current}");
            } else {
                assert_eq!(rep.unverifiable, vec![r.id], "{current}");
                assert!(rep.released.is_empty(), "{current}");
            }
        }
    }

    // A record that names no database ends the one before it, is written once, and matches
    // no database (ADR-0032 decision 4).
    #[test]
    fn a_record_that_names_no_database_ends_the_one_before_it() {
        let (d, mut g) = guard();
        assert!(
            !g.record_wallet_database(None, T0 - 3).unwrap(),
            "nothing to end"
        );
        g.record_wallet_database(Some(DB), T0 - 2).unwrap();
        assert!(g.record_wallet_database(None, T0 - 1).unwrap());
        assert!(!g.record_wallet_database(None, T0 - 1).unwrap(), "once");
        assert!(
            !g.record_wallet_database(Some(""), T0 - 1).unwrap(),
            "empty is none"
        );
        assert_eq!(g.recorded_wallet_database(), None);
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        for current in [Some(DB.to_string()), Some(String::new()), None] {
            let w = WalletWindow {
                database: current.clone(),
                ..window(LATER, vec![])
            };
            let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
            assert_eq!(rep.unverifiable, vec![r.id], "{current:?}");
        }
        // The database recorded again later applies to reservations made after it.
        assert!(g.record_wallet_database(Some(DB), LATER).unwrap());
        assert_eq!(g.recorded_wallet_database(), Some(DB));
    }

    #[test]
    fn a_wallet_database_is_recorded_once_until_it_changes() {
        let (_d, mut g) = guard();
        assert_eq!(g.recorded_wallet_database(), None);
        assert!(
            !g.record_wallet_database(Some(""), T0).unwrap(),
            "empty is never recorded"
        );
        assert!(g.record_wallet_database(Some(DB), T0).unwrap());
        assert!(!g.record_wallet_database(Some(DB), T0 + 1).unwrap());
        assert!(g
            .record_wallet_database(Some("another-database"), T0 + 2)
            .unwrap());
        assert!(g.record_wallet_database(Some(DB), T0 + 3).unwrap());
        assert_eq!(g.recorded_wallet_database(), Some(DB));
        let kinds: Vec<&str> = g.ledger.events().iter().map(Event::kind).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "wallet_database").count(), 3);
        // Ledger time never moves back for it.
        g.pause("x", T0 + 100).unwrap();
        g.record_wallet_database(Some("third"), T0 + 50).unwrap();
        assert!(matches!(
            g.ledger.events().last(),
            Some(Event::WalletDatabase { ts, .. }) if *ts == T0 + 100
        ));
    }

    #[test]
    fn payments_are_refused_until_the_wallet_cross_check_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        let mut g = Guard::new(policy(), ledger);
        let denial = g
            .evaluate(&intent("api.example.com", PAY_TO, 10_000), T0)
            .unwrap_err();
        assert_eq!(denial.code(), "unavailable");
        g.set_observed_spends(vec![]);
        // The chain view is part of the same gate (ADR-0031).
        let denial = g
            .evaluate(&intent("api.example.com", PAY_TO, 10_000), T0)
            .unwrap_err();
        assert_eq!(denial.code(), "unavailable");
        g.set_chain_view(Some(T0));
        assert!(g
            .evaluate(&intent("api.example.com", PAY_TO, 10_000), T0)
            .is_ok());
    }

    /// Issue #8: dropping trailing ledger lines leaves a valid HMAC chain, so the ledger alone
    /// under-counts. The wallet's own sent notes keep the budget intact.
    #[test]
    fn truncated_ledger_cannot_hide_spends_the_wallet_observed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let key = || LedgerKey::derive(&[3u8; 64]).unwrap();
        let mut observed = Vec::new();
        {
            let mut g = Guard::new(policy(), Ledger::create(&path, key(), T0).unwrap())
                .with_observed_spends(vec![])
                .following_clock();
            for i in 0..3 {
                let t = T0 + i * 100;
                let r = g
                    .evaluate(&intent("data.example.org", "utest1other", 100_000 - FEE), t)
                    .unwrap();
                g.commit(r, &format!("tx{i}"), t).unwrap();
                observed.push(spent(t + 30, "utest1other", 100_000 - FEE));
            }
        }
        // Attacker keeps only the genesis line: still a valid chain.
        let text = std::fs::read_to_string(&path).unwrap();
        let first = text.lines().next().unwrap();
        std::fs::write(&path, format!("{first}\n")).unwrap();

        {
            let ledger_only = Guard::new(policy(), Ledger::open(&path, key()).unwrap())
                .with_observed_spends(vec![]);
            assert_eq!(
                ledger_only.usage(T0 + 500).total,
                0,
                "precondition: the truncated ledger alone forgets the spends"
            );
        }

        let mut g = Guard::new(policy(), Ledger::open(&path, key()).unwrap())
            .with_observed_spends(observed)
            .following_clock();
        let u = g.usage(T0 + 500);
        assert_eq!((u.total, u.wallet_total), (300_000, 300_000));
        assert_eq!(
            g.evaluate(&intent("data.example.org", "utest1other", 1), T0 + 500),
            Err(Denial::ExceedsDailyBudget)
        );
    }

    #[test]
    fn wallet_spends_count_against_the_pinned_domain_budget() {
        let (_d, mut g) = guard();
        g.set_observed_spends(vec![spent(T0, PAY_TO, 150_000 - FEE)]);
        assert_eq!(
            g.evaluate(&intent("api.example.com", PAY_TO, 1), T0 + 10),
            Err(Denial::ExceedsDomainBudget {
                host: "api.example.com".into()
            })
        );
        // Another domain still has global headroom (150k of 300k used).
        assert!(g
            .evaluate(
                &intent("data.example.org", "utest1other", 100_000 - FEE),
                T0 + 10
            )
            .is_ok());
    }

    #[test]
    fn ledger_and_wallet_views_are_not_double_counted_and_expire_after_24h() {
        let (_d, mut g) = guard();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.commit(r, "tx", T0).unwrap();
        // The same payment as seen by the wallet, plus an unpinned spend from a day ago.
        g.set_observed_spends(vec![
            spent(T0 + 40, PAY_TO, 50_000),
            spent(T0 - DAY_SECS, "utest1elsewhere", 290_000 - FEE),
        ]);
        let u = g.usage(T0 + 60);
        assert_eq!(u.total, 50_000 + FEE, "max of the two views, not their sum");
        assert_eq!(
            u.per_host,
            vec![("api.example.com".to_string(), 50_000 + FEE)]
        );
    }

    #[test]
    fn spends_to_unpinned_addresses_count_globally() {
        let (_d, mut g) = guard();
        g.set_observed_spends(vec![spent(T0, "utest1elsewhere", 290_000 - FEE)]);
        assert_eq!(
            g.evaluate(&intent("data.example.org", "utest1other", 20_000), T0 + 1),
            Err(Denial::ExceedsDailyBudget)
        );
    }

    // ----- Audit export (#184): classification and rows, read-only -----

    use crate::audit::{classify, rows, Row, Settlement, SpendClass};

    fn classes(g: &Guard, w: &WalletWindow) -> Vec<SpendClass> {
        classify(g.ledger_events(), w)
            .spends
            .into_iter()
            .map(|s| s.class)
            .collect()
    }

    #[test]
    fn a_wallet_spend_with_no_reservation_is_unauthorised() {
        let (_d, g) = guard_db();
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "x1")]);
        let c = classify(g.ledger_events(), &w);
        assert_eq!(c.spends[0].class, SpendClass::Unauthorised);
        assert_eq!(c.unauthorised(), 1);
    }

    #[test]
    fn a_committed_payment_matches_its_wallet_spend_by_txid() {
        let (_d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let id = r.id();
        g.commit(r, "aa11", T0 + 5).unwrap();
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "aa11")]);
        assert_eq!(
            classes(&g, &w),
            vec![SpendClass::Matched { reservation: id }]
        );
        assert!(classify(g.ledger_events(), &w).unconfirmed.is_empty());
        // The wallet shows no payee for some outputs: the txid and the amount still match.
        let w = window(LATER, vec![spent_tx(T0 + 40, "", 50_000, "aa11")]);
        assert_eq!(
            classes(&g, &w),
            vec![SpendClass::Matched { reservation: id }]
        );
    }

    #[test]
    fn a_spend_with_a_committed_txid_that_does_not_fit_the_reservation_is_unauthorised() {
        let (_d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let id = r.id();
        g.commit(r, "aa11", T0 + 5).unwrap();
        let other = "utest1someoneelse";
        for (spends, want) in [
            // Another amount under the committed txid.
            (
                vec![spent_tx(T0 + 40, PAY_TO, 7, "aa11")],
                vec![SpendClass::Unauthorised],
            ),
            // Another payee under the committed txid.
            (
                vec![spent_tx(T0 + 40, other, 50_000, "aa11")],
                vec![SpendClass::Unauthorised],
            ),
            // A second output of the committed transaction: one commit, one spend.
            (
                vec![
                    spent_tx(T0 + 40, PAY_TO, 50_000, "aa11"),
                    spent_tx(T0 + 40, PAY_TO, 50_000, "aa11"),
                ],
                vec![
                    SpendClass::Matched { reservation: id },
                    SpendClass::Unauthorised,
                ],
            ),
        ] {
            assert_eq!(
                classes(&g, &window(LATER, spends.clone())),
                want,
                "{spends:?}"
            );
        }
        // A mismatched output is never matched by amount to another reservation either: here
        // an open one it would fit.
        let _open = g
            .evaluate(&intent("api.example.com", PAY_TO, 7), T0 + 50)
            .unwrap();
        let w = window(LATER, vec![spent_tx(T0 + 60, PAY_TO, 7, "aa11")]);
        assert_eq!(classes(&g, &w), vec![SpendClass::Unauthorised]);
        // Nor does a date before the genesis excuse it: the ledger names its txid, so it is
        // not a spend the ledger knows nothing about.
        let w = WalletWindow {
            since: 0,
            ..window(LATER, vec![spent_tx(T0 - 3_600, PAY_TO, 7, "aa11")])
        };
        assert_eq!(classes(&g, &w), vec![SpendClass::Unauthorised]);
        // The same for a second output of the committed transaction.
        let w = WalletWindow {
            since: 0,
            ..window(
                LATER,
                vec![
                    spent_tx(T0 - 3_600, PAY_TO, 50_000, "aa11"),
                    spent_tx(T0 - 3_600, other, 900_000, "aa11"),
                ],
            )
        };
        assert_eq!(
            classes(&g, &w),
            vec![
                SpendClass::Matched { reservation: id },
                SpendClass::Unauthorised
            ]
        );
        assert!(classify(g.ledger_events(), &w)
            .spends
            .iter()
            .all(|s| s.committed));
    }

    #[test]
    fn a_commit_the_wallet_does_not_hold_is_unconfirmed() {
        let (_d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0 + SLACK)
            .unwrap();
        let id = r.id();
        g.commit(r, "aa11", T0 + SLACK + 5).unwrap();
        let w = WalletWindow {
            since: T0,
            ..window(LATER, vec![])
        };
        assert_eq!(classify(g.ledger_events(), &w).unconfirmed, vec![id]);
        // A commit too close to the window's start (within the slack) is not judged.
        let w = WalletWindow {
            since: T0 + 10,
            ..w
        };
        assert!(classify(g.ledger_events(), &w).unconfirmed.is_empty());
    }

    #[test]
    fn a_commit_with_the_unknown_txid_marker_is_matched_by_amount() {
        let (d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        let mut g = restarted(&d, g);
        let w = window(LATER, vec![spent(T0 + 40, PAY_TO, 50_000)]);
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        assert_eq!(rep.committed, vec![(r.id, UNKNOWN_TXID.to_string())]);
        assert_eq!(
            classes(&g, &w),
            vec![SpendClass::MatchedByAmount { reservation: r.id }]
        );
        let paid = rows(g.ledger_events(), FEE)
            .into_iter()
            .find_map(|row| match row {
                Row::Payment { settlement, .. } => Some(settlement),
                _ => None,
            });
        assert!(matches!(paid, Some(Settlement::PaidMatchedByAmount { .. })));
        // The marker is never a txid: it is not reported unconfirmed.
        assert!(classify(g.ledger_events(), &window(LATER, vec![]))
            .unconfirmed
            .is_empty());
    }

    #[test]
    fn a_released_payment_the_wallet_shows_is_unauthorised() {
        let (_d, mut g) = guard_db();
        let r = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.release(r, "not sent", T0 + 1).unwrap();
        let w = window(LATER, vec![spent_tx(T0 + 40, PAY_TO, 50_000, "z9")]);
        assert_eq!(classes(&g, &w), vec![SpendClass::Unauthorised]);
    }

    #[test]
    fn wallet_spends_before_the_genesis_are_before_ledger_not_unauthorised() {
        // A reset ledger: new genesis at T0, wallet spends from before it.
        let (_d, g) = guard_db();
        let w = WalletWindow {
            since: 0,
            ..window(
                LATER,
                vec![
                    spent_tx(T0 - 3_600, PAY_TO, 50_000, "old"),
                    spent_tx(T0 + 10, PAY_TO, 50_000, "new"),
                ],
            )
        };
        assert_eq!(
            classes(&g, &w),
            vec![SpendClass::BeforeLedger, SpendClass::Unauthorised]
        );
    }

    /// The ledger after `build`, restarted so every reservation is stale, classified and then
    /// reconciled against `spends`: the spends the export assigns by amount are exactly the
    /// ones reconciliation commits, to the same reservations.
    fn assert_export_agrees_with_reconcile(
        case: &str,
        build: impl FnOnce(&mut Guard),
        spends: Vec<ObservedSpend>,
    ) {
        let (d, mut g) = guard_db();
        build(&mut g);
        let mut g = restarted(&d, g);
        let w = window(LATER, spends);
        let by_amount: Vec<(u64, Option<String>)> = classify(g.ledger_events(), &w)
            .spends
            .into_iter()
            .filter_map(|s| match s.class {
                SpendClass::MatchedByAmount { reservation } => Some((reservation, s.spend.txid)),
                _ => None,
            })
            .collect();
        let rep = g.reconcile_stale(&w, LATER, LATER).unwrap();
        let mut committed: Vec<(u64, Option<String>)> = rep
            .committed
            .into_iter()
            .map(|(id, txid)| (id, (txid != UNKNOWN_TXID).then_some(txid)))
            .collect();
        let mut by_amount = by_amount;
        by_amount.sort();
        committed.sort();
        assert_eq!(by_amount, committed, "{case}");
    }

    #[test]
    fn the_export_matches_by_amount_exactly_what_reconciliation_commits() {
        let pay = |g: &mut Guard, host: &str, to: &'static str, amount: u64, ts: u64| {
            g.evaluate(&intent(host, to, amount), ts).unwrap()
        };
        assert_export_agrees_with_reconcile(
            "one open reservation, one matching spend",
            |g| {
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0);
            },
            vec![spent_tx(T0 + 40, PAY_TO, 50_000, "e1")],
        );
        assert_export_agrees_with_reconcile(
            "spend dated more than the slack before the reservation",
            |g| {
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0 + SLACK + 10);
            },
            vec![spent_tx(T0, PAY_TO, 50_000, "e2")],
        );
        assert_export_agrees_with_reconcile(
            "another payee, another amount",
            |g| {
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0);
            },
            vec![
                spent_tx(T0 + 40, "utest1other", 50_000, "e3"),
                spent_tx(T0 + 41, PAY_TO, 50_001, "e4"),
            ],
        );
        assert_export_agrees_with_reconcile(
            "exact payee assigned before unknown payee",
            |g| {
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0);
                let _ = pay(g, "data.example.org", "utest1other", 50_000, T0 + 1);
            },
            vec![
                spent(T0 + 40, "", 50_000),
                spent_tx(T0 + 41, "utest1other", 50_000, "e5"),
            ],
        );
        assert_export_agrees_with_reconcile(
            "two reservations, one spend",
            |g| {
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0);
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0 + 1);
            },
            vec![spent_tx(T0 + 40, PAY_TO, 50_000, "e6")],
        );
        assert_export_agrees_with_reconcile(
            "a spend a commit already records is not matched again",
            |g| {
                let r = pay(g, "api.example.com", PAY_TO, 50_000, T0);
                g.commit(r, "e7", T0 + 2).unwrap();
                let _ = pay(g, "api.example.com", PAY_TO, 50_000, T0 + 3);
            },
            vec![spent_tx(T0 + 40, PAY_TO, 50_000, "e7")],
        );
    }

    #[test]
    fn rows_list_every_decision_kind_with_its_fields() {
        let (_d, mut g) = guard_db();
        assert!(g.accept_policy("p1", T0).unwrap());
        let paid = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0 + 1)
            .unwrap();
        let paid_id = paid.id();
        g.commit(paid, "aa11", T0 + 2).unwrap();
        let released = g
            .evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 3)
            .unwrap();
        let released_id = released.id();
        g.release(released, "not sent", T0 + 4).unwrap();
        let open = g
            .evaluate(&intent("api.example.com", PAY_TO, 2_000), T0 + 5)
            .unwrap();
        let internal = g.authorize_internal("note split", 7_000, T0 + 6).unwrap();
        assert!(g
            .evaluate(&intent("evil.example.net", PAY_TO, 1), T0 + 7)
            .is_err());
        assert!(g.accept_policy("p2", T0 + 8).unwrap());
        g.pause("operator", T0 + 9).unwrap();
        g.resume(T0 + 10).unwrap();

        let p1 = Some("p1".to_string());
        let rs = rows(g.ledger_events(), FEE);
        assert_eq!(rs.len(), 9, "{rs:?}");
        assert_eq!(
            rs[0],
            Row::PolicyLoaded {
                ts: T0,
                sha256: "p1".into()
            }
        );
        assert!(
            matches!(&rs[1], Row::Payment { id, host, pay_to, amount_zats: 50_000, resource, fee_ceiling, settlement: Settlement::Paid { ts, txid }, policy_sha256, ts: _ }
            if *id == paid_id && host == "api.example.com" && pay_to == PAY_TO && resource == "/data"
            && fee_ceiling.zats == FEE && !fee_ceiling.from_current_policy && *ts == T0 + 2 && txid == "aa11" && *policy_sha256 == p1)
        );
        assert!(
            matches!(&rs[2], Row::Payment { id, settlement: Settlement::Released { ts, reason }, .. }
            if *id == released_id && *ts == T0 + 4 && reason == "not sent")
        );
        assert!(
            matches!(&rs[3], Row::Payment { id, settlement: Settlement::Open, .. } if *id == open.id())
        );
        assert!(
            matches!(&rs[4], Row::Internal { id, purpose, fee_ceiling, .. }
            if *id == internal && purpose == "note split" && fee_ceiling.zats == 7_000)
        );
        assert!(
            matches!(&rs[5], Row::Refused { host, unlisted: true, code, suppressed: 0, policy_sha256, .. }
            if host == UNLISTED_HOST_LABEL && !code.is_empty() && *policy_sha256 == p1)
        );
        assert_eq!(
            rs[6],
            Row::PolicyLoaded {
                ts: T0 + 8,
                sha256: "p2".into()
            }
        );
        assert!(matches!(&rs[7], Row::Pause { reason, .. } if reason == "operator"));
        assert!(matches!(rs[8], Row::Resume { .. }));
    }

    #[test]
    fn a_format_1_line_exports_with_the_current_fee_ceiling_and_says_so() {
        let events = vec![
            Event::Genesis {
                created_at: T0,
                format: None,
            },
            Event::Reserve {
                id: 1,
                ts: T0 + 1,
                host: "api.example.com".into(),
                pay_to: PAY_TO.into(),
                amount_zats: 5,
                resource: "/data".into(),
                fee_ceiling_zats: None,
            },
        ];
        assert!(
            matches!(&rows(&events, 1_234)[0], Row::Payment { fee_ceiling, .. }
            if fee_ceiling.zats == 1_234 && fee_ceiling.from_current_policy)
        );
    }

    // ----- #186: a wallet spend the guard did not authorise pauses the daemon -----

    /// One post-sync round: the refreshed wallet view, then the check.
    fn round(g: &mut Guard, spends: Vec<ObservedSpend>, now: u64) -> Option<UnmatchedPause> {
        g.set_observed_spends(spends);
        g.check_unmatched(now).unwrap()
    }

    fn pause_reasons(g: &Guard) -> Vec<String> {
        g.ledger_events()
            .iter()
            .filter_map(|e| match e {
                Event::Pause { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn an_unauthorised_spend_pauses_on_the_second_consecutive_round_only() {
        let (_d, mut g) = guard_db();
        let stray = vec![spent_tx(T0 + 40, "utest1thief", 70_000, "f1")];
        assert_eq!(round(&mut g, stray.clone(), T0 + 60), None);
        assert!(!g.is_paused(), "one round is not enough");
        let p = round(&mut g, stray.clone(), T0 + 75).expect("second round pauses");
        assert_eq!(p.findings(), 1);
        assert!(g.is_paused());
        assert_eq!(pause_reasons(&g), vec![UNMATCHED_PAUSE_REASON.to_string()]);
        assert_eq!(
            UNMATCHED_PAUSE_REASON, "wallet spend not authorised by the guard",
            "the reason is the operator's only clue in the ledger: pinned"
        );
        // Paused: further rounds record nothing.
        for t in [T0 + 90, T0 + 105] {
            assert_eq!(round(&mut g, stray.clone(), t), None);
        }
        assert_eq!(pause_reasons(&g).len(), 1, "one pause row");
        assert_eq!(
            g.evaluate(&intent("api.example.com", PAY_TO, 1_000), T0 + 120)
                .unwrap_err()
                .code(),
            "paused"
        );
    }

    #[test]
    fn a_failed_round_resets_the_count() {
        let (_d, mut g) = guard_db();
        let stray = vec![spent_tx(T0 + 40, "utest1thief", 70_000, "f1")];
        // A failed refresh (no view) between two sightings.
        assert_eq!(round(&mut g, stray.clone(), T0 + 60), None);
        g.clear_observed_spends();
        assert_eq!(
            g.check_unmatched(T0 + 75).unwrap(),
            None,
            "no view, no check"
        );
        g.set_chain_view(Some(T0 + 75));
        g = g.following_clock();
        assert_eq!(
            round(&mut g, stray.clone(), T0 + 90),
            None,
            "count restarted"
        );
        // A failed sync (the view kept, but the round did not complete) also resets it.
        g.forget_unmatched();
        assert_eq!(
            round(&mut g, stray.clone(), T0 + 105),
            None,
            "count restarted"
        );
        assert!(!g.is_paused());
        assert!(round(&mut g, stray, T0 + 120).is_some());
    }

    #[test]
    fn accounted_spends_never_pause() {
        let (d, mut g) = guard_db();
        // Committed by txid (an ADR-0030 pending payment has the same commit).
        let paid = g
            .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
            .unwrap();
        g.commit(paid, "c1", T0 + 5).unwrap();
        // In flight in this process: broadcast, not yet committed.
        let _in_flight = g
            .evaluate(&intent("api.example.com", PAY_TO, 20_000), T0 + 10)
            .unwrap();
        let spends = vec![
            spent_tx(T0 + 8, PAY_TO, 50_000, "c1"),
            spent_tx(T0 + 12, PAY_TO, 20_000, "c2"),
            // Dated before the ledger's genesis.
            spent_tx(T0 - 3_600, "utest1elsewhere", 9_000, "old"),
        ];
        for t in 0..3 {
            assert_eq!(round(&mut g, spends.clone(), T0 + 30 + t * 15), None);
        }
        // An open reservation left by a dead process, its spend dated within the slack before
        // it (a block time trailing the clock), then committed by amount by reconciliation.
        let _stale = g
            .evaluate(&intent("api.example.com", PAY_TO, 30_000), T0 + 600)
            .unwrap();
        let mut g = restarted(&d, g);
        let mut spends = spends;
        spends.push(spent(T0 + 600 - SLACK + 1, PAY_TO, 30_000));
        for t in 0..3 {
            assert_eq!(round(&mut g, spends.clone(), T0 + 700 + t * 15), None);
        }
        g.reconcile_stale(&window(LATER, spends.clone()), LATER, LATER)
            .unwrap();
        for t in 0..3 {
            assert_eq!(round(&mut g, spends.clone(), LATER + t * 15), None);
        }
        assert!(!g.is_paused());
    }

    // A payee recorded in another letter case is the pinned payee, for open reservations and
    // commits alike; any other difference is another payee. `PAY_TO` decodes (#243), so
    // this runs the decoded arm of `same_payee` (an all-uppercase Bech32m string reads as its
    // lowercase form); the first assertions keep the text arm for payees that do not decode
    // (placeholders only: the loader refuses such a pin) case-insensitive (#243).
    #[test]
    fn a_payee_recorded_in_another_letter_case_is_the_pinned_payee() {
        assert!(payee_key("utest1abc").is_none());
        assert!(same_payee("utest1abc", "UTEST1ABC"));
        assert!(same_payee("UTEST1ABC", "utest1abc"));
        assert!(!same_payee("utest1abc", "utest1abd"));
        let recorded = PAY_TO.to_uppercase();
        assert_ne!(recorded, PAY_TO);
        let (d, mut g) = guard_db();
        let open = g
            .evaluate(&intent("api.example.com", PAY_TO, 20_000), T0 + 10)
            .unwrap();
        let paid = g
            .evaluate(&intent("api.example.com", PAY_TO, 30_000), T0 + 11)
            .unwrap();
        let paid_id = paid.id();
        g.commit(paid, "c1", T0 + 15).unwrap();
        let spends = vec![
            spent_tx(T0 + 12, &recorded, 20_000, "e1"),
            spent_tx(T0 + 14, &recorded, 30_000, "c1"),
        ];
        assert_eq!(
            classes(&g, &window(LATER, spends.clone())),
            vec![
                SpendClass::MatchedByAmount {
                    reservation: open.id()
                },
                SpendClass::Matched {
                    reservation: paid_id
                },
            ]
        );
        for t in 0..3 {
            assert_eq!(round(&mut g, spends.clone(), T0 + 30 + t * 15), None);
        }
        // Another receiver set, or another address, is another payee: not matched.
        for other in ["utest1merchantorchardonly", "utest1thief"] {
            let w = window(LATER, vec![spent_tx(T0 + 12, other, 20_000, "e2")]);
            assert_eq!(classes(&g, &w), vec![SpendClass::Unauthorised], "{other}");
        }
        // Reconciliation follows the same rule: left open by a dead process, it commits.
        let mut g = restarted(&d, g);
        let rep = g
            .reconcile_stale(&window(LATER, spends), LATER, LATER)
            .unwrap();
        assert_eq!(rep.committed.len(), 1);
        assert!(rep.released.is_empty());
    }

    /// A payable testnet UA (Orchard + transparent), as the wallet writes it.
    const UA: &str = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
    /// The other Bech32m strings whose payload bits carry the bytes of [`UA`]: valid checksums,
    /// nonzero trailing padding bits. zcash_address 0.14 decoded them to the receivers of `UA`;
    /// from 0.15.0 the decoder refuses them (ZIP 173, ZIP 316 and ZIP 320 require zero padding),
    /// so none of them is an address any more.
    const UA_OTHER_ENCODINGS: [&str; 3] = [
        "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvce7yq67v",
        "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvc6sh4vsn",
        "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvcmdppedp",
    ];

    /// A guard like [`guard_db`] whose policy pins `pin` for api.example.com, and the same
    /// guard after a restart.
    fn guard_pinned(pin: &str) -> (tempfile::TempDir, Guard) {
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        let mut g = Guard::new(pinned_policy(pin), ledger)
            .with_observed_spends(vec![])
            .following_clock();
        assert!(g.record_wallet_database(Some(DB), T0 - 1).unwrap());
        (dir, g)
    }

    fn pinned_policy(pin: &str) -> Policy {
        Policy::from_toml(&policy_toml().replace(PAY_TO, pin), "testnet").unwrap()
    }

    fn restarted_pinned(d: &tempfile::TempDir, g: Guard, pin: &str) -> Guard {
        drop(g);
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::open(&d.path().join(LEDGER_FILE), key).unwrap();
        Guard::new(pinned_policy(pin), ledger)
            .with_observed_spends(vec![])
            .following_clock()
    }

    // #186, #243: the payee rule reads network and receivers, not the text, so another valid
    // encoding of the same receivers is the same payee even when it differs by more than letter
    // case: here the Revision 2 encoding of `UA`'s Orchard item. Revision and metadata are not
    // compared. A text comparison, exact or case-insensitive, fails this.
    #[test]
    fn the_revision_2_encoding_of_the_pin_is_the_same_payee() {
        use zcash_address::unified::{self, Container, Encoding};
        let (net, _, ua) = unified::Address::decode(UA).unwrap();
        let r2 =
            unified::Address::try_from_items(unified::Revision::R2, ua.items_as_parsed().to_vec())
                .unwrap()
                .encode(&net);
        assert!(!r2.eq_ignore_ascii_case(UA), "{r2}");
        assert!(payee_key(&r2).is_some(), "{r2}");
        assert!(same_payee(&r2, UA), "{r2}");
        assert!(same_payee(UA, &r2), "{r2}");
    }

    // #186: the wallet records the encoding `zcash_address` writes, so the payee rule compares
    // what one decoder reads (network and receivers), never the text. From zcash_address 0.15.0
    // the decoder reads an all-uppercase string as its lowercase form, so a pin written in upper
    // case is still the payee of the wallet's lowercase record: classified, not paused, counted
    // against its domain and committed by reconciliation. (The daemon's loader refuses such a
    // pin; this covers the guard's own rule.)
    #[test]
    fn a_payee_recorded_for_the_upper_case_pin_is_the_pinned_payee() {
        // `intent` takes a `&'static str`; leaking one test string is harmless.
        let pin: &'static str = Box::leak(UA.to_ascii_uppercase().into_boxed_str());
        assert!(
            payee_key(pin).is_some(),
            "upper case decodes from zcash_address 0.15.0"
        );
        let (d, mut g) = guard_pinned(pin);
        let open = g
            .evaluate(&intent("api.example.com", pin, 20_000), T0 + 10)
            .unwrap();
        let paid = g
            .evaluate(&intent("api.example.com", pin, 30_000), T0 + 11)
            .unwrap();
        let paid_id = paid.id();
        g.commit(paid, "c1", T0 + 15).unwrap();
        let spends = vec![
            spent_tx(T0 + 12, UA, 20_000, "e1"),
            spent_tx(T0 + 14, UA, 30_000, "c1"),
        ];
        assert_eq!(
            classes(&g, &window(LATER, spends.clone())),
            vec![
                SpendClass::MatchedByAmount {
                    reservation: open.id()
                },
                SpendClass::Matched {
                    reservation: paid_id
                },
            ]
        );
        for t in 0..3 {
            assert_eq!(round(&mut g, spends.clone(), T0 + 30 + t * 15), None);
        }
        g.set_observed_spends(vec![spent(T0 + 40, UA, 70_000)]);
        let u = g.usage(T0 + 60);
        let host = u
            .per_host
            .iter()
            .find(|(h, _)| h == "api.example.com")
            .map(|(_, v)| *v);
        assert!(host.is_some_and(|v| v >= 70_000), "{:?}", u.per_host);
        let mut g = restarted_pinned(&d, g, pin);
        let rep = g
            .reconcile_stale(&window(LATER, spends), LATER, LATER)
            .unwrap();
        assert_eq!(rep.committed.len(), 1);
        assert!(rep.released.is_empty());
    }

    // #243: from zcash_address 0.15.0 a string with nonzero Bech32m padding bits is not an
    // address, so it is never the payee of the wallet's record of `UA`. A ledger written with
    // such a pin (only possible before the daemon's loader refused one, #186) now classifies
    // those payments `unauthorised`: the check fails closed (a pause the operator lifts with
    // `resume` after reading the export), it never matches another payee.
    #[test]
    fn a_pin_with_nonzero_padding_bits_is_not_the_payee_of_the_canonical_record() {
        for pin in UA_OTHER_ENCODINGS {
            assert!(payee_key(pin).is_none(), "{pin}");
            assert!(!same_payee(UA, pin), "{pin}");
            assert!(!same_payee(pin, UA), "{pin}");
            let (_d, mut g) = guard_pinned(pin);
            let paid = g
                .evaluate(&intent("api.example.com", pin, 30_000), T0 + 11)
                .unwrap();
            g.commit(paid, "c1", T0 + 15).unwrap();
            assert_eq!(
                classes(
                    &g,
                    &window(LATER, vec![spent_tx(T0 + 14, UA, 30_000, "c1")])
                ),
                vec![SpendClass::Unauthorised],
                "{pin}"
            );
        }
    }

    /// #243: a reservation made in an earlier process for a pin that no longer decodes
    /// (nonzero padding bits, read before zcash_address 0.15) matches no wallet record, not even
    /// the canonical record of the same payment, so reconciliation cannot show it was never
    /// built. It is neither committed nor released: it stays open and counts toward the budget
    /// until the operator acts (the maintainer's decision, 2026-12-19).
    #[test]
    fn a_stale_reservation_whose_payee_no_longer_decodes_is_never_released() {
        for pin in UA_OTHER_ENCODINGS {
            for spends in [vec![], vec![spent_tx(T0 + 14, UA, 30_000, "c1")]] {
                let (d, mut g) = guard_pinned(pin);
                let r = g
                    .evaluate(&intent("api.example.com", pin, 30_000), T0 + 11)
                    .unwrap();
                let held = g.usage(T0 + 12).total;
                assert!(held >= 30_000, "{pin}: {held}");
                let mut g = restarted_pinned(&d, g, pin);
                let rep = g
                    .reconcile_stale(&window(LATER, spends.clone()), LATER, LATER)
                    .unwrap();
                assert!(rep.released.is_empty(), "{pin}: {rep:?}");
                assert!(rep.committed.is_empty(), "{pin}: {rep:?}");
                assert_eq!(rep.unverifiable, vec![r.id], "{pin}");
                assert_eq!(open_ids(&g), vec![r.id], "{pin}");
                assert_eq!(g.usage(LATER).total, held, "{pin}: {} spends", spends.len());
            }
        }
    }

    /// A string that decodes never matches one that does not, whatever their text: an address
    /// and a non-address are two payees (#186). Red-checked 2026-12-16: it fails
    /// when the mixed arm of `same_payee` answers true.
    #[test]
    fn an_address_never_matches_a_string_that_does_not_decode() {
        assert!(payee_key(UA).is_some());
        for other in ["utest1merchant", "", "not an address", &UA[..UA.len() - 1]] {
            assert!(payee_key(other).is_none(), "{other}");
            assert!(!same_payee(UA, other), "{other}");
            assert!(!same_payee(other, UA), "{other}");
        }
    }

    /// The payee rule over generated addresses: a UA and its upper-case form are its payee; a
    /// string with nonzero padding bits (not an address from zcash_address 0.15.0), a changed
    /// receiver byte, a dropped receiver or the other network never is.
    mod payee_properties {
        use super::super::same_payee;
        use proptest::prelude::*;
        use zcash_address::unified::{self, Encoding, Receiver, Revision};
        use zcash_protocol::consensus::NetworkType;

        const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

        fn polymod(values: &[u8]) -> u32 {
            const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
            let mut chk: u32 = 1;
            for v in values {
                let b = chk >> 25;
                chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(*v);
                for (i, g) in GEN.iter().enumerate() {
                    if (b >> i) & 1 == 1 {
                        chk ^= g;
                    }
                }
            }
            chk
        }

        /// Every other string with the same hrp whose payload bits carry the same bytes, with
        /// nonzero padding bits: built here from the Bech32m definition, not by the decoder
        /// under test.
        fn other_encodings(s: &str) -> Vec<String> {
            let (hrp, rest) = s.rsplit_once('1').unwrap();
            let groups: Vec<u8> = rest
                .bytes()
                .map(|c| CHARSET.iter().position(|x| *x == c).unwrap() as u8)
                .collect();
            let data = &groups[..groups.len() - 6];
            let spare = (data.len() * 5) % 8;
            (1u8..(1 << spare))
                .map(|flip| {
                    let mut d = data.to_vec();
                    *d.last_mut().unwrap() ^= flip;
                    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
                    v.push(0);
                    v.extend(hrp.bytes().map(|c| c & 31));
                    v.extend(&d);
                    v.extend([0u8; 6]);
                    let pm = polymod(&v) ^ 0x2bc8_30a3;
                    d.extend((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8));
                    let body: String = d.iter().map(|g| CHARSET[*g as usize] as char).collect();
                    format!("{hrp}1{body}")
                })
                .collect()
        }

        fn ua(items: Vec<Receiver>, net: NetworkType) -> String {
            let items = items.into_iter().map(unified::Uitem::Data).collect();
            unified::Address::try_from_items(Revision::R0, items)
                .unwrap()
                .encode(&net)
        }

        proptest! {
            #[test]
            fn a_ua_is_its_payee_and_a_padded_string_or_another_receiver_never_is(
                orchard in proptest::array::uniform32(any::<u8>()),
                tail in proptest::array::uniform11(any::<u8>()),
                p2pkh in proptest::option::of(proptest::array::uniform20(any::<u8>())),
                at in 0usize..43,
                bit in 0u8..8,
            ) {
                let mut o = [0u8; 43];
                o[..32].copy_from_slice(&orchard);
                o[32..].copy_from_slice(&tail);
                let with = |o: [u8; 43]| {
                    let mut items = vec![Receiver::Orchard(o)];
                    items.extend(p2pkh.map(Receiver::P2pkh));
                    items
                };
                let canonical = ua(with(o), NetworkType::Test);
                prop_assert!(same_payee(&canonical, &canonical));
                let upper = canonical.to_ascii_uppercase();
                prop_assert!(same_payee(&upper, &canonical));
                prop_assert!(same_payee(&canonical, &upper));
                let others = other_encodings(&canonical);
                for other in &others {
                    prop_assert_ne!(other, &canonical);
                    prop_assert!(!same_payee(other, &canonical), "{}", other);
                    prop_assert!(!same_payee(&canonical, other), "{}", other);
                }
                let mut changed = o;
                changed[at] ^= 1 << bit;
                prop_assert!(!same_payee(&ua(with(changed), NetworkType::Test), &canonical));
                prop_assert!(!same_payee(&ua(with(o), NetworkType::Main), &canonical));
                if p2pkh.is_some() {
                    let dropped = ua(vec![Receiver::Orchard(o)], NetworkType::Test);
                    prop_assert!(!same_payee(&dropped, &canonical));
                }
            }
        }

        /// The generator above does produce other encodings: of the fixture UA, three.
        #[test]
        fn the_generator_finds_the_other_encodings_of_the_fixture() {
            assert_eq!(
                other_encodings(super::UA),
                super::UA_OTHER_ENCODINGS.to_vec()
            );
        }
    }

    #[test]
    fn nothing_pauses_or_counts_while_the_clock_disagrees_or_while_paused() {
        let (_d, mut g) = guard_db();
        let stray = vec![spent_tx(T0 + 40, "utest1thief", 70_000, "f1")];
        // The chain view three hours behind the clock: the clock is ahead.
        g.set_chain_view(Some(T0 + 60 - 3 * 3_600));
        for t in [T0 + 60, T0 + 75, T0 + 90] {
            assert_ne!(g.clock_state(t), Some(ClockState::Agrees));
            assert_eq!(round(&mut g, stray.clone(), t), None);
        }
        assert!(!g.is_paused());
        // Back in agreement: the rounds while it disagreed did not count.
        g = g.following_clock();
        assert_eq!(round(&mut g, stray.clone(), T0 + 105), None);
        // Paused by the operator: no check, and the operator's reason stays the only one.
        g.pause("operator", T0 + 110).unwrap();
        for t in [T0 + 120, T0 + 135, T0 + 150] {
            assert_eq!(round(&mut g, stray.clone(), t), None);
        }
        assert_eq!(pause_reasons(&g), vec!["operator".to_string()]);
        // The clock behind the chain view, and no chain view at all: no check either.
        let (_d, mut g) = guard_db();
        g.set_chain_view(Some(T0 + 60 + 3 * 3_600));
        for t in [T0 + 60, T0 + 75] {
            assert_ne!(g.clock_state(t), Some(ClockState::Agrees));
            assert_eq!(round(&mut g, stray.clone(), t), None);
        }
        g.set_chain_view(None);
        for t in [T0 + 90, T0 + 105] {
            assert_ne!(g.clock_state(t), Some(ClockState::Agrees));
            assert_eq!(round(&mut g, stray.clone(), t), None);
        }
        assert!(!g.is_paused());
    }

    // Only the same spend on two consecutive rounds pauses: the last round's findings replace
    // the ones before (no union), and a spend is its txid, payee and amount together.
    #[test]
    fn only_the_same_spend_on_consecutive_rounds_pauses() {
        let (_d, mut g) = guard_db();
        let a = spent_tx(T0 + 40, "utest1thief", 70_000, "f1");
        let b = spent_tx(T0 + 41, "utest1thief", 71_000, "f2");
        let a_other_amount = ObservedSpend {
            amount_zats: 70_001,
            ..a.clone()
        };
        let a_other_payee = ObservedSpend {
            pay_to: "utest1other".into(),
            ..a.clone()
        };
        let mut t = T0 + 60;
        for view in [&a, &b, &a, &a_other_amount, &a, &a_other_payee] {
            assert_eq!(round(&mut g, vec![view.clone()], t), None);
            t += 15;
        }
        assert!(!g.is_paused());
        assert_eq!(
            round(&mut g, vec![a_other_payee.clone()], t).map(|p| p.findings()),
            Some(1)
        );
    }

    // A spend keeps its identity when it gets mined: listed unmined (dated at creation), then
    // mined (dated at its block), with the same txid, it is the same finding.
    #[test]
    fn a_spend_that_gets_mined_between_two_rounds_is_the_same_finding() {
        let (_d, mut g) = guard_db();
        let unmined = spent_tx(T0 + 40, "utest1thief", 70_000, "f1");
        let mined = ObservedSpend {
            ts: T0 + 55,
            ..unmined.clone()
        };
        assert_eq!(round(&mut g, vec![unmined], T0 + 60), None);
        assert_eq!(
            round(&mut g, vec![mined], T0 + 75).map(|p| p.findings()),
            Some(1)
        );
    }

    // A spend dated at the resume's own second is acknowledged; one second later it is not.
    #[test]
    fn a_resume_acknowledges_a_spend_dated_at_its_own_second() {
        let (d, mut g) = guard_db();
        g.pause("operator", T0 + 100).unwrap();
        g.resume(T0 + 200).unwrap();
        let mut g = restarted(&d, g);
        let at = spent_tx(T0 + 200, "utest1thief", 70_000, "f1");
        for t in [T0 + 300, T0 + 315, T0 + 330] {
            assert_eq!(round(&mut g, vec![at.clone()], t), None);
        }
        let after = spent_tx(T0 + 201, "utest1thief", 70_000, "f2");
        assert_eq!(
            round(&mut g, vec![at.clone(), after.clone()], T0 + 345),
            None
        );
        assert!(round(&mut g, vec![at, after], T0 + 360).is_some());
    }

    // The wallet cross-check attributes a spend to its domain under the same payee rule.
    #[test]
    fn a_wallet_spend_in_another_letter_case_counts_against_its_domain() {
        let (_d, mut g) = guard_db();
        g.set_observed_spends(vec![spent(T0 + 40, &PAY_TO.to_uppercase(), 70_000)]);
        let u = g.usage(T0 + 60);
        let host = u
            .per_host
            .iter()
            .find(|(h, _)| h == "api.example.com")
            .map(|(_, v)| *v);
        assert!(host.is_some_and(|v| v >= 70_000), "{:?}", u.per_host);
    }

    #[test]
    fn a_resume_acknowledges_the_spends_dated_before_it_across_a_restart() {
        let (d, mut g) = guard_db();
        let old = spent_tx(T0 + 40, "utest1thief", 70_000, "f1");
        // Broadcast before the resume (unmined: dated at creation), mined after it.
        let unmined = spent_tx(T0 + 150, "utest1thief", 80_000, "f2");
        round(&mut g, vec![old.clone()], T0 + 60);
        assert!(round(&mut g, vec![old.clone()], T0 + 75).is_some());
        // `zenvoyd resume` needs a stopped daemon: resume, then a new process.
        let g2 = restarted(&d, g);
        let mut g = g2;
        g.resume(T0 + 200).unwrap();
        let mut g = restarted(&d, g);
        for t in 0..3 {
            assert_eq!(
                round(
                    &mut g,
                    vec![old.clone(), unmined.clone()],
                    T0 + 300 + t * 15
                ),
                None,
                "the old spend and the unmined one are dated before the resume"
            );
        }
        assert!(!g.is_paused());
        let mined = ObservedSpend {
            ts: T0 + 400,
            ..unmined.clone()
        };
        assert_eq!(
            round(&mut g, vec![old.clone(), mined.clone()], T0 + 420),
            None
        );
        let p = round(&mut g, vec![old.clone(), mined.clone()], T0 + 435)
            .expect("a spend mined after the resume pauses");
        assert_eq!(p.findings(), 1, "the old spend is not a finding");
        // A new spend after a second resume pauses too.
        let mut g = restarted(&d, g);
        g.resume(T0 + 500).unwrap();
        let mut g = restarted(&d, g);
        let new = spent_tx(T0 + 600, "utest1thief", 90_000, "f3");
        let all = vec![old, mined, new];
        assert_eq!(round(&mut g, all.clone(), T0 + 620), None);
        assert_eq!(
            round(&mut g, all.clone(), T0 + 635).map(|p| p.findings()),
            Some(1)
        );
        assert_eq!(
            pause_reasons(&g),
            vec![UNMATCHED_PAUSE_REASON.to_string(); 3]
        );
    }

    #[test]
    fn a_txid_less_spend_is_one_finding_by_time_payee_and_amount() {
        let (_d, mut g) = guard_db();
        let s = spent(T0 + 40, "utest1thief", 70_000);
        let twice = vec![s.clone(), s.clone()];
        assert_eq!(round(&mut g, twice.clone(), T0 + 60), None);
        assert_eq!(round(&mut g, twice, T0 + 75).map(|p| p.findings()), Some(1));
        // Another time is another spend: seen once, it does not pause on its own.
        let (_d, mut g) = guard_db();
        assert_eq!(round(&mut g, vec![s.clone()], T0 + 60), None);
        let moved = ObservedSpend { ts: T0 + 41, ..s };
        assert_eq!(round(&mut g, vec![moved], T0 + 75), None);
    }

    // No second predicate: on every fixture the pause fires on the second round exactly when
    // the export's classifier reports an unauthorised spend.
    #[test]
    fn the_pause_rule_is_the_export_classifier() {
        type Build = fn(&mut Guard);
        let fixtures: Vec<(&str, Build, Vec<ObservedSpend>)> = vec![
            ("empty", |_| {}, vec![]),
            (
                "no reservation",
                |_| {},
                vec![spent_tx(T0 + 40, PAY_TO, 50_000, "x1")],
            ),
            (
                "committed by txid",
                |g| {
                    let r = g
                        .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
                        .unwrap();
                    g.commit(r, "x1", T0 + 2).unwrap();
                },
                vec![spent_tx(T0 + 40, PAY_TO, 50_000, "x1")],
            ),
            (
                "committed txid, another payee",
                |g| {
                    let r = g
                        .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
                        .unwrap();
                    g.commit(r, "x1", T0 + 2).unwrap();
                },
                vec![spent_tx(T0 + 40, "utest1other", 50_000, "x1")],
            ),
            (
                "released, then seen",
                |g| {
                    let r = g
                        .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
                        .unwrap();
                    g.release(r, "not sent", T0 + 2).unwrap();
                },
                vec![spent_tx(T0 + 40, PAY_TO, 50_000, "x1")],
            ),
            (
                "open, another encoding",
                |g| {
                    let _ = g
                        .evaluate(&intent("api.example.com", PAY_TO, 50_000), T0)
                        .unwrap();
                },
                vec![spent_tx(T0 + 40, "utest1enc", 50_000, "x1")],
            ),
            (
                "before the genesis",
                |_| {},
                vec![spent_tx(T0 - 3_600, PAY_TO, 50_000, "x1")],
            ),
        ];
        for (case, build, spends) in fixtures {
            let (_d, mut g) = guard_db();
            build(&mut g);
            let expected =
                classify(g.ledger_events(), &window(LATER, spends.clone())).unauthorised();
            assert_eq!(round(&mut g, spends.clone(), T0 + 60), None, "{case}");
            let p = round(&mut g, spends, T0 + 75);
            assert_eq!(
                p.map(|p| p.findings()),
                (expected > 0).then_some(expected),
                "{case}"
            );
        }
    }
}
