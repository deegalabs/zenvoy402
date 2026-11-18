//! zenvoy-guard: decides whether a payment may happen, and records every decision in a
//! tamper-evident ledger (ADR-0010). Pure logic plus one append-only file; no network.
//!
//! Evaluation order (first failure wins): HTTPS → host → allowlist → payee pin → amount →
//! per-call cap → per-resource price cap → rate limit → domain budget → global budget.
//! Approved amounts are *reserved* immediately and count against budgets until released.

pub mod ledger;
pub mod policy;

use std::fmt;

pub use ledger::{Event, Ledger, LedgerError, LedgerKey, LEDGER_FILE};
pub use policy::{
    normalize_host, DomainRule, Policy, PolicyError, DEFAULT_MAX_FEE_ZATS, POLICY_FILE,
};

const DAY_SECS: u64 = 86_400;
const MINUTE_SECS: u64 = 60;

/// What the caller wants to pay for. Fields come from the 402 challenge and the request URL.
#[derive(Debug, Clone)]
pub struct SpendIntent<'a> {
    pub https: bool,
    pub host: &'a str,
    pub resource: &'a str,
    pub pay_to: &'a str,
    pub amount_zats: u64,
}

/// Why a payment was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    HttpsRequired,
    InvalidHost,
    DomainNotAllowed(String),
    PayToMismatch { host: String },
    ZeroAmount,
    ExceedsPerCall { amount: u64, cap: u64 },
    ExceedsResourcePrice { amount: u64, cap: u64 },
    RateLimited { per_minute: u32 },
    ExceedsDomainBudget { host: String },
    ExceedsDailyBudget,
    InternalLimit,
    InvalidFeeCeiling,
    Paused,
    UnknownReservation(u64),
    Ledger(String),
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Denial::HttpsRequired => write!(f, "denied: payments are only made for https URLs"),
            Denial::InvalidHost => write!(f, "denied: invalid or non-ASCII host"),
            Denial::DomainNotAllowed(h) => write!(f, "denied: domain {h} is not in the allowlist"),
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
            Denial::DomainNotAllowed(_) => "merchant_not_allowed",
            Denial::PayToMismatch { .. } => "payee_mismatch",
            Denial::ZeroAmount
            | Denial::ExceedsPerCall { .. }
            | Denial::ExceedsResourcePrice { .. } => "price_not_allowed",
            Denial::RateLimited { .. } => "rate_limited",
            Denial::ExceedsDomainBudget { .. } | Denial::ExceedsDailyBudget => "budget_exhausted",
            Denial::InternalLimit => "internal_limit",
            Denial::InvalidFeeCeiling => "invalid_request",
            Denial::Paused => "paused",
            Denial::UnknownReservation(_) | Denial::Ledger(_) => "unavailable",
        }
    }
}

impl From<LedgerError> for Denial {
    fn from(e: LedgerError) -> Self {
        Denial::Ledger(e.to_string())
    }
}

/// Proof that a payment was approved; must be settled with [`Guard::commit`] or [`Guard::release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a reservation must be committed or released"]
pub struct Reservation {
    pub id: u64,
    /// The price of the payment (what the merchant is paid).
    pub amount_zats: u64,
    /// The network-fee ceiling reserved on top of the price. The wallet must refuse to build a
    /// payment whose fee is above it.
    pub fee_ceiling_zats: u64,
}

/// An outgoing payment observed by the wallet itself (from its own sent notes, which it
/// recovers from the chain), independent of the ledger. See [`Guard::set_observed_spends`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedSpend {
    /// Block time if mined, otherwise creation time (unix seconds).
    pub ts: u64,
    pub pay_to: String,
    /// The value paid to `pay_to` (compare with a reservation's price).
    pub amount_zats: u64,
    /// The network fee of the transaction (compare with a reservation's fee ceiling). Callers
    /// pass the policy ceiling when the wallet recorded no fee, never zero.
    pub fee_zats: u64,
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

pub struct Guard {
    policy: Policy,
    ledger: Ledger,
    /// `None` until the wallet cross-check is loaded; payments are refused until then.
    observed: Option<Observation>,
}

impl Guard {
    /// Payments stay refused until [`Guard::set_observed_spends`] is called (fail closed).
    pub fn new(policy: Policy, ledger: Ledger) -> Self {
        Self {
            policy,
            ledger,
            observed: None,
        }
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
        let events = self.ledger.events();
        let day_start = self.ledger.last_ts().saturating_sub(DAY_SECS);
        let open = events
            .iter()
            .filter_map(|e| match e {
                Event::Reserve { id, ts, .. } if *ts > day_start => Some(*id),
                _ => None,
            })
            .filter(|id| {
                !events.iter().any(|e| {
                    matches!(e, Event::Commit { id: i, .. } | Event::Release { id: i, .. } if i == id)
                })
            })
            .collect();
        ObservationMarker {
            ledger_len: events.len(),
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

    /// Forgets the wallet cross-check; payments are refused until it is loaded again.
    pub fn clear_observed_spends(&mut self) {
        self.observed = None;
    }

    /// Builder form of [`Guard::set_observed_spends`].
    pub fn with_observed_spends(mut self, spends: Vec<ObservedSpend>) -> Self {
        self.set_observed_spends(spends);
        self
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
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
        let ts = now.max(self.ledger.last_ts());
        self.ledger.append(Event::Pause {
            ts,
            reason: reason.to_string(),
        })?;
        Ok(())
    }

    /// Releases the kill switch. Idempotent.
    pub fn resume(&mut self, now: u64) -> Result<(), Denial> {
        if !self.is_paused() {
            return Ok(());
        }
        let ts = now.max(self.ledger.last_ts());
        self.ledger.append(Event::Resume { ts })?;
        Ok(())
    }

    /// Records the hash of the loaded policy if it differs from the last recorded one, so
    /// every policy change made between runs is visible in the ledger. Returns true if recorded.
    pub fn record_policy(&mut self, sha256: &str, now: u64) -> Result<bool, Denial> {
        let last = self.ledger.events().iter().rev().find_map(|e| match e {
            Event::PolicyLoaded { sha256, .. } => Some(sha256.as_str()),
            _ => None,
        });
        if last == Some(sha256) {
            return Ok(false);
        }
        let ts = now.max(self.ledger.last_ts());
        self.ledger.append(Event::PolicyLoaded {
            ts,
            sha256: sha256.to_string(),
        })?;
        Ok(true)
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
            resource: intent.resource.to_string(),
            fee_ceiling_zats: Some(self.policy.max_fee_zats),
        })?;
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
    /// reserves nothing (the answer can change before a real payment).
    pub fn check(&self, intent: &SpendIntent<'_>, now: u64) -> Result<(), Denial> {
        self.decide(intent, now).map(|_| ())
    }

    /// Records a denial in the ledger for audit, at most once per (host, code) per minute so a
    /// misbehaving agent cannot grow the ledger without bound.
    fn record_denial(&mut self, host: &str, denial: &Denial, now: u64) -> Result<(), Denial> {
        if matches!(denial, Denial::Ledger(_)) {
            return Ok(());
        }
        let now = now.max(self.ledger.last_ts());
        let host = normalize_host(host).unwrap_or_else(|| "<invalid>".to_string());
        let code = denial.code();
        let since = now.saturating_sub(MINUTE_SECS);
        let recent = self
            .ledger
            .events()
            .iter()
            .rev()
            .take_while(|e| e.ts() > since)
            .any(
                |e| matches!(e, Event::Denied { host: h, code: c, .. } if *h == host && c == code),
            );
        if !recent {
            self.ledger.append(Event::Denied {
                ts: now,
                host,
                code: code.to_string(),
            })?;
        }
        Ok(())
    }

    /// Pure decision: returns the normalized host and the clamped time on approval.
    fn decide(&self, intent: &SpendIntent<'_>, now: u64) -> Result<(String, u64), Denial> {
        if self.is_paused() {
            return Err(Denial::Paused);
        }
        if !intent.https {
            return Err(Denial::HttpsRequired);
        }
        let host = normalize_host(intent.host).ok_or(Denial::InvalidHost)?;
        let rule = self
            .policy
            .domains
            .get(&host)
            .ok_or_else(|| Denial::DomainNotAllowed(host.clone()))?
            .clone();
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

        // Never let time run backwards relative to the ledger (clock rollback cannot reopen budgets).
        let now = now.max(self.ledger.last_ts());
        if self.observed.is_none() {
            return Err(Denial::Ledger("wallet cross-check not loaded".into()));
        }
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
        let ts = now.max(self.ledger.last_ts());
        self.ledger.append(Event::Commit {
            id: r.id,
            ts,
            txid: txid.to_string(),
        })?;
        Ok(())
    }

    /// Releases a reservation whose payment was not broadcast; its amount stops counting.
    pub fn release(&mut self, r: Reservation, reason: &str, now: u64) -> Result<(), Denial> {
        self.ensure_open(r.id)?;
        let ts = now.max(self.ledger.last_ts());
        self.ledger.append(Event::Release {
            id: r.id,
            ts,
            reason: reason.to_string(),
        })?;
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
        if self.observed.is_none() {
            return Err(Denial::Ledger("wallet cross-check not loaded".into()));
        }
        let now = now.max(self.ledger.last_ts());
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
        let ts = now.max(self.ledger.last_ts());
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
        let day_start = now.saturating_sub(DAY_SECS);
        let (mut u, since_marker) = self.ledger_usage(now);
        let mut wallet_total = 0u64;
        let mut wallet_per_host: Vec<(String, u64)> = Vec::new();
        if let Some(obs) = &self.observed {
            for s in obs.spends.iter().filter(|s| s.ts > day_start) {
                wallet_total = wallet_total.saturating_add(s.outflow());
                for (host, rule) in &self.policy.domains {
                    if rule.pay_to == s.pay_to {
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

    fn ensure_open(&self, id: u64) -> Result<(), Denial> {
        let events = self.ledger.events();
        let reserved = events
            .iter()
            .any(|e| matches!(e, Event::Reserve { id: rid, .. } if *rid == id));
        let settled = events
            .iter()
            .any(|e| matches!(e, Event::Commit { id: rid, .. } | Event::Release { id: rid, .. } if *rid == id));
        if reserved && !settled {
            Ok(())
        } else {
            Err(Denial::UnknownReservation(id))
        }
    }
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

    const PAY_TO: &str = "utest1merchant";
    const T0: u64 = 1_800_000_000;
    /// The `max_fee_zats` of the test policy: every approval also counts this much. A realistic
    /// value (the ZIP 317 fee of a 2-action transaction), so that arithmetic mistakes show.
    const FEE: u64 = 10_000;

    fn policy() -> Policy {
        Policy::from_toml(
            &format!(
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
            ),
            "testnet",
        )
        .unwrap()
    }

    fn guard() -> (tempfile::TempDir, Guard) {
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, T0).unwrap();
        (
            dir,
            Guard::new(policy(), ledger).with_observed_spends(vec![]),
        )
    }

    fn intent(host: &str, pay_to: &'static str, amount: u64) -> SpendIntent<'static> {
        SpendIntent {
            https: true,
            host: Box::leak(host.to_string().into_boxed_str()),
            resource: "/data",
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
        g.commit(r, "t", T0).unwrap();
        assert_eq!(g.release(r, "x", T0), Err(Denial::UnknownReservation(r.id)));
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
        let (_d, mut g) = guard();
        // Spend the full 300k global budget, spaced to stay under the rate limit.
        for i in 0..3 {
            let t = T0 + DAY_SECS + i * 100;
            let r = g
                .evaluate(&intent("data.example.org", "utest1other", 100_000 - FEE), t)
                .unwrap();
            g.commit(r, "t", t).unwrap();
        }
        // Attacker sets the clock back two days. Without clamping to the ledger's last
        // timestamp the 24h window would be empty and this would be approved.
        assert_eq!(
            g.evaluate(&intent("data.example.org", "utest1other", 1), T0 - DAY_SECS),
            Err(Denial::ExceedsDailyBudget)
        );
    }

    #[test]
    fn budget_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let key = || LedgerKey::derive(&[3u8; 64]).unwrap();
        {
            let mut g = Guard::new(policy(), Ledger::create(&path, key(), T0).unwrap())
                .with_observed_spends(vec![]);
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
        let mut g =
            Guard::new(policy(), Ledger::open(&path, key()).unwrap()).with_observed_spends(vec![]);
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
                g.commit(r, "t", T0 + i * 30).unwrap();
                approved += r.amount_zats;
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
    fn policy_changes_are_recorded_once_per_change() {
        let (_d, mut g) = guard();
        assert!(g.record_policy("aaaa", T0).unwrap());
        assert!(
            !g.record_policy("aaaa", T0 + 1).unwrap(),
            "same hash: no new entry"
        );
        assert!(g.record_policy("bbbb", T0 + 2).unwrap());
        assert!(
            g.record_policy("aaaa", T0 + 3).unwrap(),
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
        }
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
                .with_observed_spends(vec![]);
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
            .with_observed_spends(observed);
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
}
