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
pub use policy::{normalize_host, DomainRule, Policy, PolicyError, POLICY_FILE};

const DAY_SECS: u64 = 86_400;
const MINUTE_SECS: u64 = 60;
/// How far before its reservation a wallet spend may be dated and still match it: a mined
/// spend carries the miner's block time, which can trail the local clock.
const RECONCILE_SLACK_SECS: u64 = 2 * 3_600;
/// Recorded as the txid when a matching wallet spend has no known txid.
const UNKNOWN_TXID: &str = "unknown (reconciled from wallet)";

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
    amount_zats: u64,
}

impl Reservation {
    /// Ledger id of the `Reserve` entry.
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn amount_zats(&self) -> u64 {
        self.amount_zats
    }
}

/// An outgoing payment observed by the wallet itself (from its own sent notes, which it
/// recovers from the chain), independent of the ledger. See [`Guard::set_observed_spends`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedSpend {
    /// Block time if mined, otherwise creation time (unix seconds).
    pub ts: u64,
    pub pay_to: String,
    pub amount_zats: u64,
    /// Transaction id as the wallet records it, when known. Lets reconciliation skip spends
    /// the ledger already attributed to a committed reservation.
    pub txid: Option<String>,
}

/// The wallet's own record of the payments it built, dated at or after `since` (unix
/// seconds), taken in one query so the window always travels with the data it covers.
/// For reconciliation it must include unmined transactions the wallet considers expired.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WalletWindow {
    pub since: u64,
    pub spends: Vec<ObservedSpend>,
}

/// Outcome of [`Guard::reconcile_stale`]: how each stale reservation was settled.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Reservation ids committed against a matching wallet spend, with the txid recorded.
    pub committed: Vec<(u64, String)>,
    /// Reservation ids released because the wallet shows no spend that could be theirs.
    pub released: Vec<u64>,
    /// Reservation ids left open because a spend can be neither matched nor ruled out: they
    /// predate the wallet window, or the wallet lacks a payment the ledger committed in it
    /// (fail closed; they stop counting after 24 h anyway).
    pub unverifiable: Vec<u64>,
}

pub struct Guard {
    policy: Policy,
    ledger: Ledger,
    /// `None` until the wallet cross-check is loaded; payments are refused until then.
    observed: Option<Vec<ObservedSpend>>,
    /// Reservations this instance issued and has not settled: their payments may still be
    /// in flight, so [`Guard::reconcile_stale`] never touches them.
    in_flight: Vec<u64>,
}

impl Guard {
    /// Payments stay refused until [`Guard::set_observed_spends`] is called (fail closed).
    pub fn new(policy: Policy, ledger: Ledger) -> Self {
        Self {
            policy,
            ledger,
            observed: None,
            in_flight: Vec::new(),
        }
    }

    /// Loads the wallet's own view of outgoing payments. Budgets then use the larger of the
    /// ledger's and the wallet's usage, so dropping trailing ledger entries (which leaves a
    /// valid HMAC chain) cannot hide recent spends (issue #8). Payee pins attribute wallet
    /// spends to domains; spends to unpinned addresses count against the global budget only.
    pub fn set_observed_spends(&mut self, spends: Vec<ObservedSpend>) {
        self.observed = Some(spends);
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
            amount_zats: intent.amount_zats,
            resource: intent.resource.to_string(),
        })?;
        self.in_flight.push(id);
        Ok(Reservation {
            id,
            amount_zats: intent.amount_zats,
        })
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
            if used.saturating_add(amount) > domain_cap {
                return Err(Denial::ExceedsDomainBudget { host });
            }
        }
        if usage.total.saturating_add(amount) > self.policy.daily_budget_zats {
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
        self.in_flight.retain(|id| *id != r.id);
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
        self.in_flight.retain(|id| *id != r.id);
        Ok(())
    }

    /// Authorizes an internal self-transfer (note split). Moves no value out except the fee,
    /// but is still recorded and bounded per 24h to cap fee drain.
    pub fn authorize_internal(&mut self, purpose: &str, now: u64) -> Result<(), Denial> {
        if self.is_paused() {
            return Err(Denial::Paused);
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
        let id = self.ledger.next_id();
        self.ledger.append(Event::Internal {
            id,
            ts: now,
            purpose: purpose.to_string(),
        })?;
        Ok(())
    }

    /// Spending within the rolling 24h window: the larger of the ledger's and the wallet's view,
    /// per domain and in total. The per-minute count comes from the ledger only.
    pub fn usage(&self, now: u64) -> Usage {
        let mut u = self.ledger_usage(now);
        let day_start = now.saturating_sub(DAY_SECS);
        let mut wallet_total = 0u64;
        let mut wallet_per_host: Vec<(String, u64)> = Vec::new();
        for s in self.observed.iter().flatten().filter(|s| s.ts > day_start) {
            wallet_total = wallet_total.saturating_add(s.amount_zats);
            for (host, rule) in &self.policy.domains {
                if rule.pay_to == s.pay_to {
                    match wallet_per_host.iter_mut().find(|(h, _)| h == host) {
                        Some((_, v)) => *v = v.saturating_add(s.amount_zats),
                        None => wallet_per_host.push((host.clone(), s.amount_zats)),
                    }
                }
            }
        }
        u.wallet_total = wallet_total;
        u.total = u.total.max(wallet_total);
        for (host, w) in wallet_per_host {
            match u.per_host.iter_mut().find(|(h, _)| *h == host) {
                Some((_, v)) => *v = (*v).max(w),
                None => u.per_host.push((host, w)),
            }
        }
        u
    }

    /// Spending within the rolling 24h window, as seen by the ledger alone.
    fn ledger_usage(&self, now: u64) -> Usage {
        let day_start = now.saturating_sub(DAY_SECS);
        let minute_start = now.saturating_sub(MINUTE_SECS);
        let released: Vec<u64> = self
            .ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                Event::Release { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        let mut u = Usage::default();
        for e in self.ledger.events() {
            if let Event::Reserve {
                id,
                ts,
                host,
                amount_zats,
                ..
            } = e
            {
                if *ts > minute_start {
                    u.payments_last_minute += 1;
                }
                if *ts > day_start && !released.contains(id) {
                    u.total = u.total.saturating_add(*amount_zats);
                    match u.per_host.iter_mut().find(|(h, _)| h == host) {
                        Some((_, v)) => *v = v.saturating_add(*amount_zats),
                        None => u.per_host.push((host.clone(), *amount_zats)),
                    }
                }
            }
        }
        u
    }

    /// Settles reservations left open by a process that stopped between `evaluate` and
    /// `commit`/`release` (issue #22). Every open reservation dated before `stale_before`
    /// that this instance did not issue itself is matched, oldest first, against `wallet`:
    ///
    /// - a spend that could be this payment → `Commit` with its txid (the amount keeps counting);
    /// - no such spend, `wallet.since` is at or before the reservation time minus the slack,
    ///   and the wallet holds every txid the ledger committed in its window → `Release`;
    /// - otherwise → left open (`unverifiable`): the window does not reach far enough back, or
    ///   the wallet database is not the one the payments were built in.
    ///
    /// A spend "could be" the payment when its amount is equal, its payee is equal or unknown,
    /// it is dated no more than two hours before the reservation, it is not already recorded
    /// by a `Commit` (by txid), and no other reservation claimed it. Exact-payee matches are
    /// assigned before unknown-payee ones. Ambiguity therefore commits, never releases (fail
    /// closed). Runs while paused: it records the past and authorizes nothing.
    pub fn reconcile_stale(
        &mut self,
        wallet: &WalletWindow,
        stale_before: u64,
        now: u64,
    ) -> Result<ReconcileReport, Denial> {
        let events = self.ledger.events();
        let committed_txids: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                Event::Commit { txid, .. } => Some(txid.as_str()),
                _ => None,
            })
            .collect();
        // A wallet that lacks a payment the ledger committed inside its window is not the
        // database (or not the whole database) the payments were built in: it cannot show
        // that a stale payment was never built, so nothing is released against it.
        let wallet_txids: Vec<&str> = wallet
            .spends
            .iter()
            .filter_map(|s| s.txid.as_deref())
            .collect();
        let wallet_complete = events.iter().all(|e| match e {
            Event::Commit { ts, txid, .. }
                if *ts >= wallet.since.saturating_add(RECONCILE_SLACK_SECS)
                    && txid != UNKNOWN_TXID =>
            {
                wallet_txids.contains(&txid.as_str())
            }
            _ => true,
        });
        let mut claimed: Vec<bool> = wallet
            .spends
            .iter()
            .map(|s| {
                s.txid
                    .as_deref()
                    .is_some_and(|t| committed_txids.contains(&t))
            })
            .collect();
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

        // Two passes so an unknown-payee spend is only used once exact matches are assigned.
        let mut matched: Vec<Option<usize>> = vec![None; stale.len()];
        for exact in [true, false] {
            for (slot, (_, ts, pay_to, amount)) in matched.iter_mut().zip(&stale) {
                if slot.is_some() {
                    continue;
                }
                let earliest = ts.saturating_sub(RECONCILE_SLACK_SECS);
                let found = wallet.spends.iter().enumerate().position(|(i, s)| {
                    !claimed.get(i).copied().unwrap_or(true)
                        && s.amount_zats == *amount
                        && if exact {
                            s.pay_to == *pay_to
                        } else {
                            s.pay_to.is_empty()
                        }
                        && s.ts >= earliest
                });
                if let Some(i) = found {
                    if let Some(c) = claimed.get_mut(i) {
                        *c = true;
                    }
                    *slot = Some(i);
                }
            }
        }

        let mut report = ReconcileReport::default();
        for ((id, ts, ..), slot) in stale.into_iter().zip(matched) {
            let settle_ts = now.max(self.ledger.last_ts());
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
                None if wallet_complete
                    && ts.saturating_sub(RECONCILE_SLACK_SECS) >= wallet.since =>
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

    /// Ids of reservations not yet committed or released, oldest first.
    pub fn open_reservations(&self) -> Vec<u64> {
        self.ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                Event::Reserve { id, .. } => Some(*id),
                _ => None,
            })
            .filter(|id| self.ensure_open(*id).is_ok())
            .collect()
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

    fn policy() -> Policy {
        Policy::from_toml(
            &format!(
                r#"
network = "testnet"
max_per_call_zats = 100000
daily_budget_zats = 300000
max_payments_per_minute = 3
max_internal_per_day = 2

[domains."api.example.com"]
pay_to = "{PAY_TO}"
max_price_zats = 60000
daily_budget_zats = 150000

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
        assert_eq!(g.usage(T0 + 2).total, 50_000);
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
        // 120k used of 150k: 60k more would exceed the domain budget.
        assert!(matches!(
            g.evaluate(&intent("api.example.com", PAY_TO, 60_000), T0 + 300),
            Err(Denial::ExceedsDomainBudget { .. })
        ));
        assert!(g
            .evaluate(&intent("api.example.com", PAY_TO, 30_000), T0 + 300)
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
                    &intent("data.example.org", "utest1other", 100_000),
                    T0 + i * 100,
                )
                .unwrap();
            g.commit(r, "t", T0 + i * 100).unwrap();
        }
        // 260k of 300k used.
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
            .evaluate(&intent("data.example.org", "utest1other", 100_000), T0)
            .unwrap();
        let _pending = g
            .evaluate(
                &intent("data.example.org", "utest1other", 100_000),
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
        };
        assert_eq!(
            g.release(copy, "x", T0),
            Err(Denial::UnknownReservation(id))
        );
        assert_eq!(
            g.commit(
                Reservation {
                    id: 999,
                    amount_zats: 1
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
                .evaluate(&intent("data.example.org", "utest1other", 100_000), t)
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
                        &intent("data.example.org", "utest1other", 100_000),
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
        g.authorize_internal("split", T0).unwrap();
        g.authorize_internal("split", T0 + 1).unwrap();
        assert_eq!(
            g.authorize_internal("split", T0 + 2),
            Err(Denial::InternalLimit)
        );
        assert!(g.authorize_internal("split", T0 + DAY_SECS + 1).is_ok());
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
            approved <= 150_000,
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
        assert_eq!(g.authorize_internal("split", T0 + 1), Err(Denial::Paused));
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
        assert_eq!(g.usage(T0).total, 60_000);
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

    fn spent(ts: u64, pay_to: &str, amount_zats: u64) -> ObservedSpend {
        ObservedSpend {
            ts,
            pay_to: pay_to.to_string(),
            amount_zats,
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
        Guard::new(policy(), ledger).with_observed_spends(vec![])
    }

    /// The wallet's view over the 24 h before `now`.
    fn window(now: u64, spends: Vec<ObservedSpend>) -> WalletWindow {
        WalletWindow {
            since: now - DAY_SECS,
            spends,
        }
    }

    const LATER: u64 = T0 + 3_600;
    const SLACK: u64 = RECONCILE_SLACK_SECS;

    /// Reserves `amount` to api.example.com at `ts` in a process that then dies.
    fn one_stale(amount: u64, ts: u64) -> (tempfile::TempDir, Guard, Reservation) {
        let (d, mut g) = guard();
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
            50_000,
            "a committed payment keeps counting"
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
        let (d, mut g) = guard();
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
        assert_eq!(g.usage(LATER).total, 50_000);
    }

    // Without a txid the wallet spend cannot be tied to the earlier commit, so it may be the
    // stale payment's: commit (over-counts for at most 24 h) rather than release.
    #[test]
    fn a_txid_less_spend_is_not_assumed_to_belong_to_an_earlier_commit() {
        let (d, mut g) = guard();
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
        let (d, mut g) = guard();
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
        let (d, mut g) = guard();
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
        let (d, mut g) = guard();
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
        assert_eq!(g.usage(LATER).total, 120_000);
    }

    // An older reservation must not take an unknown-payee spend that is the only possible
    // match of a later one when an exact match is available to it.
    #[test]
    fn exact_payee_matches_are_preferred_over_unknown_payee_ones() {
        let (d, mut g) = guard();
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
        let (_d, mut g) = guard();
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
                spends: vec![],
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
        let (d, mut g) = guard();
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
        let (d, mut g) = guard();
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
        assert_eq!(g.usage(LATER + 1).total, 50_000);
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
                    .evaluate(&intent("data.example.org", "utest1other", 100_000), t)
                    .unwrap();
                g.commit(r, &format!("tx{i}"), t).unwrap();
                observed.push(spent(t + 30, "utest1other", 100_000));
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
        g.set_observed_spends(vec![spent(T0, PAY_TO, 150_000)]);
        assert_eq!(
            g.evaluate(&intent("api.example.com", PAY_TO, 1), T0 + 10),
            Err(Denial::ExceedsDomainBudget {
                host: "api.example.com".into()
            })
        );
        // Another domain still has global headroom (150k of 300k used).
        assert!(g
            .evaluate(&intent("data.example.org", "utest1other", 100_000), T0 + 10)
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
            spent(T0 - DAY_SECS, "utest1elsewhere", 290_000),
        ]);
        let u = g.usage(T0 + 60);
        assert_eq!(u.total, 50_000, "max of the two views, not their sum");
        assert_eq!(u.per_host, vec![("api.example.com".to_string(), 50_000)]);
    }

    #[test]
    fn spends_to_unpinned_addresses_count_globally() {
        let (_d, mut g) = guard();
        g.set_observed_spends(vec![spent(T0, "utest1elsewhere", 290_000)]);
        assert_eq!(
            g.evaluate(&intent("data.example.org", "utest1other", 20_000), T0 + 1),
            Err(Denial::ExceedsDailyBudget)
        );
    }
}
