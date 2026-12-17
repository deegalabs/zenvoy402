//! `pay_and_fetch` orchestration (ADR-0011): fetch → on 402 parse the challenge → guard
//! decides and reserves → pay → commit → retry with PAYMENT-SIGNATURE until accepted or
//! timeout. Network and wallet are behind traits so the whole flow is testable offline.

use std::{
    collections::HashMap,
    fmt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tracing::{debug, info, warn};

use crate::errors::{default_contract, Contract, NEEDS_OPERATOR, RETRY_REUSES_PAYMENT};
use crate::pending::{
    store_now, CheckReport, CheckedEntry, Content, EntryId, LoadReport, NewEntry, Opened,
    PendingError, PendingStore, ReservationOutcomes, Slot, MAX_LIFETIME_SECS,
};
use crate::redact::{Meta, TxidTag};
use zenvoy_guard::{Denial, Guard, ReservationId, SpendIntent};
use zenvoy_x402::{
    parse_payment_required, parse_settlement_response, payment_signature, select_option,
    ZcashNetwork, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE,
};

/// Longest piece of agent- or merchant-supplied text written to one log field. A request line
/// may be up to 1 MiB, so logging it whole would let the agent inflate the log (#21).
const LOG_FIELD_MAX: usize = 256;

/// `s` made safe for one log field: control characters (newlines included) are escaped so the
/// text cannot forge log lines, and the result is cut to about `LOG_FIELD_MAX` bytes on a
/// character boundary, with the original length noted.
fn clip(s: &str) -> std::borrow::Cow<'_, str> {
    if s.len() <= LOG_FIELD_MAX && !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(LOG_FIELD_MAX + 32);
    let mut truncated = false;
    for c in s.chars() {
        if out.len() >= LOG_FIELD_MAX {
            truncated = true;
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if truncated {
        out.push_str(&format!("...[{} bytes]", s.len()));
    }
    std::borrow::Cow::Owned(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Why a fetcher returned no response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Not sent, not reached, timed out or broken off; the detail is for the operator's log.
    Failed(String),
    /// The response body is over the fetcher's limit (the operator's `--max-response-bytes`,
    /// 10 MiB by default, #122): the same request meets the same limit, so this is not "could
    /// not be reached" (#116).
    TooLarge,
    /// The merchant's name resolved to an address the merchant address policy refuses (not
    /// publicly routable, and the domain does not allow private addresses), so no connection
    /// was made (ADR-0034, #73). The agent sees `fetch_failed`.
    AddressRefused,
}

impl From<String> for FetchError {
    fn from(detail: String) -> Self {
        FetchError::Failed(detail)
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Failed(detail) => f.write_str(detail),
            FetchError::TooLarge => f.write_str("response body exceeds the response size limit"),
            FetchError::AddressRefused => f.write_str(
                "the merchant's address is outside the merchant address policy; no connection made",
            ),
        }
    }
}

impl std::error::Error for FetchError {}

#[async_trait]
pub trait Fetcher: Send + Sync {
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError>;
}

/// Why a payment returned no txid, split by whether money may have moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayError {
    /// Failed before any transaction was handed to the network: the reservation is released.
    NotSent(String),
    /// Failed at or after broadcast (or the wallet task stopped mid-payment): the payment may
    /// be on the network, so the reservation stays open and keeps counting until startup
    /// reconciliation settles it against the wallet (issue #22). `txid` is the transaction's
    /// id when one exists (a broadcast that failed), so the agent can be handed it and the
    /// flow can remember it; `None` when the wallet task stopped and the id is unknown.
    MaybeSent {
        txid: Option<String>,
        detail: String,
    },
}

impl fmt::Display for PayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayError::NotSent(d) => write!(f, "payment not sent: {d}"),
            PayError::MaybeSent { detail, .. } => {
                write!(f, "payment may have been sent: {detail}")
            }
        }
    }
}

impl std::error::Error for PayError {}

#[async_trait]
pub trait Payer: Send + Sync {
    /// Builds, proves and broadcasts a payment; returns the txid. Fails without building (as
    /// [`PayError::NotSent`]) when the network fee would exceed `max_fee_zats`, and fails with
    /// `NotSent` for every error that happens before a transaction exists.
    async fn pay(
        &self,
        to: &str,
        zats: u64,
        memo: Option<String>,
        max_fee_zats: u64,
    ) -> Result<String, PayError>;
}

/// A payment [`reserve_pay_settle`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paid {
    /// The reservation the payment was made under, as the guard issued it: the
    /// pending-payment store records it with the entry (#74).
    pub id: ReservationId,
    pub txid: String,
    /// False when the ledger could not record the commit: the reservation then stays open
    /// and counting, and startup reconciliation records it later.
    pub recorded: bool,
}

/// Why [`reserve_pay_settle`] returned no txid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendError {
    /// The guard refused: nothing was reserved and the wallet was not called.
    Denied(Denial),
    /// The payment was not sent; its reservation was released.
    NotSent(String),
    /// The payment may have been sent; reservation `id` stays open and counting until startup
    /// reconciliation settles it (fail closed, issue #22).
    MaybeSent {
        id: ReservationId,
        txid: Option<String>,
        detail: String,
    },
}

impl fmt::Display for SpendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpendError::Denied(d) => write!(f, "{d}"),
            SpendError::NotSent(d) => write!(f, "payment not sent: {d}"),
            SpendError::MaybeSent { id, detail, .. } => write!(
                f,
                "payment may have been sent: {detail}; reservation {} stays open until reconciled",
                id.get()
            ),
        }
    }
}

impl std::error::Error for SpendError {}

/// The single reserve -> pay -> settle path: every payment, from the agent API or the
/// operator `send` command, goes through it, so the settlement rules exist once. The guard
/// decides and reserves before the wallet (or the network) is touched; the reservation token
/// is settled at most once here: committed on a txid, released when the payment was not
/// sent, kept open when it may have been sent (it then keeps counting until startup
/// reconciliation settles it). A failed commit or release is logged and leaves the
/// reservation open, which keeps counting (the safe direction); a failed commit is also
/// reported in [`Paid::recorded`].
pub async fn reserve_pay_settle<P: Payer + ?Sized>(
    guard: &Mutex<Guard>,
    payer: &P,
    intent: &SpendIntent<'_>,
    memo: Option<String>,
    now: fn() -> u64,
) -> Result<Paid, SpendError> {
    let reservation = {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        let at = now();
        crate::service::log_clock_transition(&mut g, at);
        g.evaluate(intent, at)
    }
    .map_err(|d| {
        warn!(detail = %Meta(clip(&d.to_string())), host = %Meta(clip(intent.host)), "guard denied payment");
        SpendError::Denied(d)
    })?;
    let id = reservation.issued_id();
    info!(id = id.get(), zats = %Meta(intent.amount_zats), host = %Meta(clip(intent.host)), "guard approved; reservation recorded");

    // The ceiling the reservation accounted for; the wallet enforces the same one.
    let result = payer
        .pay(
            intent.pay_to,
            intent.amount_zats,
            memo,
            reservation.fee_ceiling_zats(),
        )
        .await;
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(txid) => {
            let recorded = match g.commit(reservation, &txid, now()) {
                Ok(()) => true,
                Err(e) => {
                    // Money moved; the reservation keeps counting, which is the safe direction.
                    warn!(error = %e, txid = %TxidTag(clip(&txid)), "could not record commit");
                    false
                }
            };
            info!(txid = %TxidTag(clip(&txid)), zats = %Meta(intent.amount_zats), host = %Meta(clip(intent.host)), "payment broadcast");
            Ok(Paid { id, txid, recorded })
        }
        Err(PayError::NotSent(detail)) => {
            warn!(detail = %Meta(clip(&detail)), id = id.get(), "payment failed; releasing reservation");
            if let Err(e) = g.release(reservation, &detail, now()) {
                warn!(error = %e, id = id.get(), "could not record release; the reservation keeps counting");
            }
            Err(SpendError::NotSent(detail))
        }
        Err(PayError::MaybeSent { txid, detail }) => {
            // Fail closed: never release what may have left; reconciliation settles it.
            warn!(detail = %Meta(clip(&detail)), id = id.get(), "payment outcome unknown; reservation stays open until reconciled");
            drop(reservation);
            Err(SpendError::MaybeSent { id, txid, detail })
        }
    }
}

/// Lets shutdown stop new payments and wait for the ones in flight (issue #22). A payment
/// holds a ticket from before the guard reserves until its reservation is committed or
/// released, so "no tickets" means no reservation of this process is unsettled by its flow.
#[derive(Default)]
pub struct PaymentGate {
    /// The shutdown signal: level-triggered, set once, never cleared (ADR-0030). Closing the
    /// gate and signalling the waiting calls are the same event.
    closing: crate::level::Level,
    /// Set when the drain limit has passed: calls still running are answered now.
    cut: crate::level::Level,
    active: AtomicUsize,
    idle: tokio::sync::Notify,
}

impl PaymentGate {
    /// `None` once shutdown has begun. Counts first, then checks, so `close_and_wait` either
    /// sees this payment or this payment sees the gate closed.
    fn enter(&self) -> Option<GateTicket<'_>> {
        self.active.fetch_add(1, Ordering::SeqCst);
        let ticket = GateTicket(self);
        if self.closing.is_set() {
            return None;
        }
        Some(ticket)
    }

    /// Sets the shutdown signal: no new payment starts and every wait on it ends.
    pub fn begin_shutdown(&self) {
        self.closing.set();
    }

    pub fn is_closing(&self) -> bool {
        self.closing.is_set()
    }

    /// Resolves once shutdown has begun, also for a caller that asks afterwards.
    pub async fn closed(&self) {
        self.closing.wait().await;
    }

    /// The drain limit has passed: calls still running are answered, then the process exits.
    pub fn cut_calls(&self) {
        self.cut.set();
    }

    async fn cut(&self) {
        self.cut.wait().await;
    }

    /// Payments currently between reservation and settlement.
    pub fn in_flight(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Refuses new payments, then waits up to `limit` for in-flight ones to settle.
    /// Returns false if some were still in flight when the limit expired.
    pub async fn close_and_wait(&self, limit: Duration) -> bool {
        self.closing.set();
        tokio::time::timeout(limit, async {
            loop {
                let idle = self.idle.notified();
                tokio::pin!(idle);
                idle.as_mut().enable();
                if self.in_flight() == 0 {
                    return;
                }
                idle.await;
            }
        })
        .await
        .is_ok()
    }
}

struct GateTicket<'a>(&'a PaymentGate);

impl Drop for GateTicket<'_> {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Agent-facing error: `code` is stable and coarse; `message` is safe to show the agent.
/// Operator detail goes to logs only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError {
    pub code: &'static str,
    pub message: String,
    /// Present when money already moved (so the agent/operator can reconcile).
    pub txid: Option<String>,
    /// `retryable` and `owner_action` on the wire (ADR-0029). Fixed by the code, unless a
    /// construction site with its own fixed message sets another listed case.
    pub contract: Contract,
}

impl AgentError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            txid: None,
            contract: default_contract(code),
        }
    }

    fn with_txid(mut self, txid: String) -> Self {
        self.txid = Some(txid);
        self
    }

    fn with_contract(mut self, contract: Contract) -> Self {
        self.contract = contract;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentInfo {
    pub txid: String,
    pub amount_zats: u64,
    pub settlement_success: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOutcome {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub payment: Option<PaymentInfo>,
}

/// The guard's answer for the challenge a dry run received (#79): what a payment of that
/// challenge would get right now. `code` is the coarse denial code when not allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    pub code: Option<&'static str>,
    /// The merchant's price in the challenge.
    pub amount_zats: u64,
}

/// What a dry run returns: the merchant's answer to the unpaid request and, when that answer
/// was a 402 with a compatible Zcash option, the guard's verdict for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunOutcome {
    pub response: FetchOutcome,
    pub verdict: Option<Verdict>,
}

pub struct FlowConfig {
    pub network: ZcashNetwork,
    /// Upper bound on how long we keep retrying after paying (also capped by the challenge).
    pub max_wait: Duration,
    pub retry_interval: Duration,
    /// Merchants are reached over Tor (`--tor`); recorded with each pending entry.
    pub tor: bool,
}

/// Payments broadcast (or possibly broadcast) whose content the merchant has not delivered,
/// found by what was asked and who is paid (method, URL, request body and payee; not the
/// challenge bytes or the price, which a merchant may change with every challenge), so a
/// retried `pay_and_fetch` reuses the transaction instead of paying again. Request headers are
/// not part of it. The entries live in the pending-payment store (ADR-0030): kept across
/// restarts until they expire (`maxTimeoutSeconds` plus `--max-wait`, counted from the
/// payment). One lock per entry id serializes the stretch from the lookup to the entry being
/// recorded, so two identical calls never both pay.
pub struct PendingPayments {
    store: Arc<PendingStore>,
    locks: Mutex<HashMap<EntryId, Arc<tokio::sync::Mutex<()>>>>,
    /// The monotonic clock the store's expiry is read with (a test moves it).
    clock: fn() -> Instant,
}

impl PendingPayments {
    pub fn new(store: Arc<PendingStore>) -> Self {
        Self {
            store,
            locks: Mutex::new(HashMap::new()),
            clock: Instant::now,
        }
    }

    pub fn store(&self) -> &Arc<PendingStore> {
        &self.store
    }

    #[cfg(test)]
    fn with_clock(mut self, clock: fn() -> Instant) -> Self {
        self.clock = clock;
        self
    }

    /// Waits for, then holds, the lock of `id`. Locks nobody holds or waits for are dropped
    /// here, so the table stays as small as the number of calls in flight.
    async fn lock(&self, id: EntryId) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, l| Arc::strong_count(l) > 1);
            locks.entry(id).or_default().clone()
        };
        lock.lock_owned().await
    }
}

/// A pending-payment store in `dir` for tests, keyed like the tests' ledger.
#[cfg(test)]
pub(crate) fn test_pending(dir: &std::path::Path, guard: &Mutex<Guard>) -> PendingPayments {
    let keys =
        crate::pending::PendingKeys::derive(&[5u8; 64]).unwrap_or_else(|e| unreachable!("{e}"));
    let g = guard.lock().unwrap_or_else(|e| e.into_inner());
    let (store, _) = PendingStore::load(
        dir,
        keys,
        zenvoy_wallet::NetworkKind::Testnet,
        &*g,
        1_800_000_000,
        Instant::now(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    PendingPayments::new(Arc::new(store))
}

/// [`test_pending`] with room for `cap` entries.
#[cfg(test)]
pub(crate) fn test_pending_capped(
    dir: &std::path::Path,
    guard: &Mutex<Guard>,
    cap: usize,
) -> PendingPayments {
    std::fs::create_dir_all(dir).unwrap_or_else(|e| unreachable!("{e}"));
    let store = test_pending(dir, guard).store;
    let store = Arc::try_unwrap(store).unwrap_or_else(|_| unreachable!("one owner"));
    PendingPayments::new(Arc::new(store.with_cap(cap)))
}

/// What a call presents to the merchant: the payment it made itself, or the one it reuses.
struct Held {
    txid: String,
    amount_zats: u64,
    signature: String,
}

/// `unavailable` texts of a store that refuses new payments (ADR-0029 daemon case). Fixed, no
/// numbers; nothing was reserved when one is returned.
pub(crate) const STORE_FULL: &str = "the daemon cannot record new payments right now (its pending-payment store is full); nothing was paid; retry later or ask the operator";
pub(crate) const STORE_UNWRITABLE: &str = "the daemon cannot record new payments right now (its pending-payment store could not be written); nothing was paid; retry later or ask the operator";
pub(crate) const STORE_INTERNAL: &str = "the daemon cannot record new payments right now (its pending-payment store hit an internal error); nothing was paid; retry later or ask the operator";

/// The store refused a slot: `unavailable`, before the guard reserves.
fn store_refusal(e: &PendingError) -> AgentError {
    warn!(error = %e, "new payment refused before reserving: the pending-payment store cannot record it");
    AgentError::new(
        "unavailable",
        match e {
            PendingError::Full { .. } => STORE_FULL,
            PendingError::Poisoned => STORE_INTERNAL,
            _ => STORE_UNWRITABLE,
        },
    )
}

/// Logs the store's 75 % line once on the way up; asking below the mark arms it again. Asked
/// after each record and each sweep.
fn report_watermark(store: &PendingStore) {
    if let Some(c) = store.crossed_watermark() {
        warn!(entries = c.entries, cap = c.cap, "pending-payment store at 75 % of its cap; at the cap new payments are refused until entries are delivered or expire");
    }
}

/// One sweep of the pending-payment store at `at`, logged: expired entries leave the file, a
/// store that could not write retries, and the 75 % line is asked again.
fn sweep_round(store: &PendingStore, at: Instant) {
    let swept = store.sweep_report(at);
    debug!(
        dropped = swept.dropped,
        entries = store.len(),
        "pending-payment store swept"
    );
    if swept.dropped > 0 {
        info!(dropped = swept.dropped, "expired pending payments dropped");
    }
    match swept.write {
        Ok(()) => {}
        Err(PendingError::MemoryOnly) => {
            warn!("pending-payment store written without an entry it cannot hold; new payments are refused until that entry expires")
        }
        Err(e) => {
            warn!(error = %e, "pending-payment store could not be written; new payments are refused until a write succeeds")
        }
    }
    report_watermark(store);
}

/// The log lines of a load of the pending-payment store (counts only), and the warning about
/// a missing file, given here where the file is found missing: the load writes the empty file,
/// so a start that fails after it would lose a warning left for later. `wall_now` is the wall
/// clock in seconds. Returns whether that warning was given.
pub(crate) fn log_pending_load(
    store: &PendingStore,
    report: &LoadReport,
    ledger: &impl ReservationOutcomes,
    wall_now: u64,
) -> bool {
    info!(
        entries = store.len(),
        expired_dropped = report.expired_dropped,
        clock_ahead = report.clock_ahead,
        created = report.created,
        "pending-payment store loaded"
    );
    if report.write_failed {
        warn!("could not write the pending store at load; new payments are refused until a write succeeds");
    }
    warn_missing_store(report, ledger, wall_now)
}

/// The one warning about a missing file: given when the load found no file and the ledger
/// records a payment within the store's maximum lifetime. Returns whether it was given.
fn warn_missing_store(load: &LoadReport, ledger: &impl ReservationOutcomes, wall_now: u64) -> bool {
    let recent = ledger
        .last_commit_ts()
        .is_some_and(|ts| ts.saturating_add(MAX_LIFETIME_SECS) > wall_now);
    if load.created && recent {
        warn!(
            max_lifetime_secs = MAX_LIFETIME_SECS,
            "no pending-payment store was found, and the ledger records a payment within the store's maximum lifetime; if a payment made in that time was not delivered yet, a retry of its request pays again"
        );
        return true;
    }
    false
}

/// One warning per entry of a row: the reservation id and the txid tag, nothing else.
fn warn_row(row: &[CheckedEntry], what: &str) {
    for e in row {
        match &e.txid {
            Some(t) => {
                warn!(reservation = e.reservation, txid = %TxidTag(t), "pending payment kept: {what}")
            }
            None => warn!(reservation = e.reservation, "pending payment kept: {what}"),
        }
    }
}

/// The startup check (ADR-0030): after reconciliation and before the daemon reports ready,
/// every entry of the store is sorted by how the ledger settled its reservation, and logged.
/// Nothing is removed and nothing is written: startup never removes an entry. `wall_now` is
/// the wall clock in seconds; the warning about a missing file is given here only when the
/// load did not give it (`warned_at_load`), so a recent commit the reconciliation added still
/// counts.
pub(crate) fn startup_check(
    store: &PendingStore,
    load: &LoadReport,
    ledger: &impl ReservationOutcomes,
    wall_now: u64,
    warned_at_load: bool,
) -> CheckReport {
    let report = store.check_against(ledger);
    info!(
        committed_same = report.committed_same.len(),
        committed_other = report.committed_other.len(),
        open = report.open.len(),
        released = report.released.len(),
        unknown = report.unknown.len(),
        "pending-payment startup check; no entry removed"
    );
    warn_row(
        &report.committed_other,
        "the ledger records another transaction (or none) for its reservation",
    );
    warn_row(&report.open, "the ledger holds its reservation open");
    warn_row(&report.released, "the ledger released its reservation");
    warn_row(&report.unknown, "its reservation is not one of this ledger");
    if !warned_at_load {
        warn_missing_store(load, ledger, wall_now);
    }
    report
}

/// Sweeps the pending-payment store every `interval` (at least 1 s), from one interval after
/// it starts. Never ends on its own; a failed write is logged and retried on the next round.
pub(crate) async fn sweep_pending(store: Arc<PendingStore>, interval: Duration) {
    let interval = interval.max(Duration::from_secs(1));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        sweep_round(&store, Instant::now());
    }
}

/// What an agent's request asks the guard to approve. The method is always the request's own,
/// so a scoped domain's `methods` apply to every agent payment (#200); only the operator's
/// manual payment, which fetches nothing, passes none.
fn agent_intent<'a>(
    target: &'a UrlTarget,
    method: &'a str,
    option: &'a zenvoy_x402::SelectedOption,
) -> SpendIntent<'a> {
    SpendIntent {
        https: target.https,
        host: &target.host,
        resource: &target.resource,
        method: Some(method),
        pay_to: &option.pay_to,
        amount_zats: option.amount_zats,
    }
}

/// The URL as the pending key holds it (spec section 4, #109): `https://`, the host as the
/// guard normalises it (lower case, one trailing dot removed: `normalize_host`), then the path
/// and query byte for byte, with an empty path read as `/` and the fragment left out (neither
/// fetcher sends it). No port: the guard refuses any port, `:443` included, before this runs.
/// `None` for a host the guard would refuse, which `pay_and_fetch` has already ruled out.
fn key_url(target: &UrlTarget) -> Option<String> {
    let host = zenvoy_guard::normalize_host(&target.host)?;
    let resource = target.resource.split('#').next().unwrap_or_default();
    let slash = if resource.starts_with('/') { "" } else { "/" };
    Some(format!("https://{host}{slash}{resource}"))
}

/// What identifies a payment across calls: the method, the URL (normalised by [`key_url`]),
/// the request body and the payee, so a proof is sent again only with the request that
/// received the paid challenge. Keyed with the store's id key ([`PendingStore::entry_id`]); the
/// body enters as its SHA-256 digest, so an entry's size does not depend on it; no body and an
/// empty body are the same request (both send zero body bytes), whatever the method. Not the
/// price, which a merchant may quote differently with every challenge; the proof of the
/// original payment (with its own amount) is what is sent again.
fn entry_id(
    store: &PendingStore,
    req: &HttpRequest,
    url: &str,
    option: &zenvoy_x402::SelectedOption,
) -> EntryId {
    store.entry_id(
        &req.method,
        url,
        &option.pay_to,
        req.body.as_deref().unwrap_or_default(),
    )
}

/// GET and HEAD, in any case: the methods that never carry a request body (#108), and the
/// ones polled until the deadline after paying.
pub fn is_bodyless(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

pub struct Flow<F: Fetcher, P: Payer> {
    pub fetcher: F,
    pub payer: P,
    pub guard: Arc<Mutex<Guard>>,
    pub pending: PendingPayments,
    pub gate: PaymentGate,
    pub config: FlowConfig,
    pub now: fn() -> u64,
}

pub use crate::wire::{parse_url, UrlTarget};

/// Where the unpaid first request of a call ended: an answer that needs no payment, or a 402
/// with a compatible Zcash option.
enum FirstAnswer {
    Done(FetchOutcome),
    Challenge(Box<Challenge>),
}

/// A 402 with a compatible Zcash option, and what led to it.
struct Challenge {
    target: UrlTarget,
    req: HttpRequest,
    option: zenvoy_x402::SelectedOption,
    /// The 402 itself, which a dry run returns.
    first: HttpResponse,
}

impl<F: Fetcher, P: Payer> Flow<F, P> {
    /// The part `pay_and_fetch` and its dry run share (#79): the checks before any request,
    /// the unpaid first request and the reading of a 402. Nothing here pays, reserves, writes
    /// the ledger or looks at pending payments.
    async fn first_answer(&self, mut req: HttpRequest) -> Result<FirstAnswer, AgentError> {
        let target = parse_url(&req.url).map_err(|m| AgentError::new("invalid_request", m))?;
        if !target.https {
            return Err(AgentError::new(
                "invalid_request",
                "only https URLs are supported",
            ));
        }
        // A body on GET or HEAD is refused here, before anything is sent (#108): the fetchers
        // would not send it alike (the Tor path cannot), and the pending key holds the body's
        // digest, so the key and the bytes on the wire must agree. An empty body is no body.
        if is_bodyless(&req.method) && req.body.as_deref().is_some_and(|b| !b.is_empty()) {
            return Err(AgentError::new(
                "invalid_request",
                "a GET or HEAD request cannot carry a body",
            ));
        }
        // The daemon contacts only hosts the operator listed, at the paths and with the methods
        // listed for them, and only while payments are not paused and the policy has not
        // expired: the guard says so before any request leaves (ADR-0011, #183, #200). Nothing is recorded, so this cannot be used to grow the ledger.
        self.guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .request_allowed(&target.host, &target.resource, &req.method, (self.now)())
            .map_err(|d| {
                warn!(detail = %Meta(clip(&d.to_string())), host = %Meta(clip(&target.host)), "request refused before any network access");
                AgentError::new(d.code(), "the request was refused by the operator's policy")
            })?;
        // The agent may not inject protocol headers; we own the payment conversation.
        req.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE)
                && !k.eq_ignore_ascii_case("X-PAYMENT")
        });

        let first = self.fetch(&req, None).await?;
        if first.status != 402 {
            return Ok(FirstAnswer::Done(outcome(first, None)));
        }

        let header = first.header(HEADER_PAYMENT_REQUIRED).ok_or_else(|| {
            AgentError::new(
                "unsupported_challenge",
                "402 without an x402 v2 PAYMENT-REQUIRED header",
            )
        })?;
        let required = parse_payment_required(header).map_err(|e| {
            warn!(error = %Meta(clip(&e.to_string())), url = %Meta(clip(&req.url)), "unparseable challenge");
            AgentError::new(
                "unsupported_challenge",
                "the payment challenge could not be parsed",
            )
        })?;
        let option = select_option(&required, self.config.network).map_err(|e| {
            warn!(error = %Meta(clip(&e.to_string())), url = %Meta(clip(&req.url)), "no compatible option");
            AgentError::new(
                "no_compatible_option",
                "the merchant offers no compatible Zcash payment option",
            )
        })?;

        Ok(FirstAnswer::Challenge(Box::new(Challenge {
            target,
            req,
            option,
            first,
        })))
    }

    /// Dry run (#79): sends the same unpaid first request `pay_and_fetch` sends and, on a 402
    /// with a compatible Zcash option, returns the guard's verdict for that challenge and stops.
    /// It never pays, reserves, sends a proof, writes the ledger (not even a denial) or touches
    /// pending payments. Any other answer is returned as `pay_and_fetch` returns it. The verdict
    /// covers only the challenge received in this call and can change before a real payment.
    pub async fn dry_run(&self, req: HttpRequest) -> Result<DryRunOutcome, AgentError> {
        let (target, req, option, first) = match self.first_answer(req).await? {
            FirstAnswer::Done(response) => {
                return Ok(DryRunOutcome {
                    response,
                    verdict: None,
                })
            }
            FirstAnswer::Challenge(c) => (c.target, c.req, c.option, c.first),
        };
        let intent = agent_intent(&target, &req.method, &option);
        // The real call's clock rule (ADR-0031): the same decision, and the same once-per-change
        // log line when the clock and the chain view start or stop agreeing (memory only).
        let decision = {
            let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            let at = (self.now)();
            crate::service::log_clock_transition(&mut g, at);
            g.check(&intent, at)
        };
        match &decision {
            Ok(()) => {
                info!(host = %Meta(clip(&target.host)), zats = %Meta(option.amount_zats), "dry run: the guard would allow this payment; nothing paid")
            }
            // The same detail a real refusal logs ("guard denied payment"), so the operator sees
            // a refused dry run (a payee swap included) although nothing reaches the ledger.
            Err(d) => {
                warn!(detail = %Meta(clip(&d.to_string())), host = %Meta(clip(&target.host)), "dry run: the guard would deny this payment; nothing paid")
            }
        }
        Ok(DryRunOutcome {
            response: outcome(first, None),
            verdict: Some(Verdict {
                allowed: decision.is_ok(),
                code: decision.err().map(|d| d.code()),
                amount_zats: option.amount_zats,
            }),
        })
    }

    /// One agent call. The shutdown signal never interrupts the pay step; at the end of the
    /// drain limit (`PaymentGate::cut_calls`) a call that is still running is answered from
    /// the step it was in (ADR-0030, shutdown answers), immediately before the process exits.
    pub async fn pay_and_fetch(&self, req: HttpRequest) -> Result<FetchOutcome, AgentError> {
        let step = Step::default();
        tokio::select! {
            biased;
            r = self.pay_and_fetch_steps(req, &step) => r,
            () = self.gate.cut() => Err(self.cut_answer(&step)),
        }
    }

    /// The answer for a call still running when the drain limit passed.
    fn cut_answer(&self, step: &Step) -> AgentError {
        match step.get() {
            Stage::Early => AgentError::new("unavailable", SHUTTING_DOWN_UNPAID),
            // Never a retryable pair: the payment may have been made.
            Stage::Paying => {
                AgentError::new("payment_failed", "the wallet could not confirm the payment")
                    .with_contract(NEEDS_OPERATOR)
            }
            Stage::Holding { id, txid } => self.shutdown_kept(id, txid),
        }
    }

    /// `not_accepted` with the txid for a call that holds a payment when the daemon stops.
    /// A retry reuses the payment only if the file holds it with a proof to send.
    fn shutdown_kept(&self, id: EntryId, txid: String) -> AgentError {
        let contract = if self
            .pending
            .store()
            .survives_restart(&id, (self.pending.clock)())
        {
            RETRY_REUSES_PAYMENT
        } else {
            NEEDS_OPERATOR
        };
        AgentError::new("not_accepted", SHUTDOWN_KEPT)
            .with_txid(txid)
            .with_contract(contract)
    }

    async fn pay_and_fetch_steps(
        &self,
        req: HttpRequest,
        step: &Step,
    ) -> Result<FetchOutcome, AgentError> {
        let (target, req, option) = match self.first_answer(req).await? {
            FirstAnswer::Done(out) => return Ok(out),
            FirstAnswer::Challenge(c) => (c.target, c.req, c.option),
        };

        let url = key_url(&target).ok_or_else(|| {
            AgentError::new(
                "invalid_request",
                "the request was refused by the operator's policy",
            )
        })?;
        let store = self.pending.store();
        let id = entry_id(store, &req, &url, &option);
        // Held from the lookup until the payment is on record: a second identical call waits
        // here and then finds it.
        let key_lock = self.pending.lock(id).await;
        let held = match store.lookup(&id, (self.pending.clock)()) {
            Some((view, opened)) => reused(view, opened, &option)?,
            None => {
                // The place in the store is taken before the guard reserves: a store that
                // cannot record a payment refuses it before any money moves.
                let slot = store
                    .reserve_slot((self.pending.clock)())
                    .map_err(|e| store_refusal(&e))?;
                self.pay(&target, &req.method, &option, id, slot, step)
                    .await?
            }
        };
        drop(key_lock);
        // From here on the call presents what it holds: it never reads the store again, so an
        // entry that leaves the store meanwhile can never lead to a second payment in this call.
        let Held {
            txid,
            amount_zats: amount,
            signature,
        } = held;
        // No await since the payment was found or recorded: the call holds a payment from here.
        step.set(Stage::Holding {
            id,
            txid: txid.clone(),
        });
        let mut paid_req = req.clone();
        paid_req
            .headers
            .push((HEADER_PAYMENT_SIGNATURE.to_string(), signature));

        let wait = Duration::from_secs(option.max_timeout_seconds).min(self.config.max_wait);
        let deadline = Instant::now() + wait;
        // A request that may change something at the merchant is not resent every interval:
        // with the payment it goes out at most twice. A GET or HEAD is polled until the deadline.
        let max_sends: usize = if is_bodyless(&req.method) {
            usize::MAX
        } else {
            2
        };
        let mut sends = 0usize;
        loop {
            // After the signal no new send starts: the payment is kept, the agent is told so.
            // A send already on the wire is not cut here; it finishes (or the drain limit ends it).
            if self.gate.is_closing() {
                return Err(self.shutdown_kept(id, txid));
            }
            sends += 1;
            let resp = self.fetch(&paid_req, Some(&txid)).await?;
            if (200..300).contains(&resp.status) {
                // Only the entry of the delivered transaction leaves. A failed write leaves the
                // store degraded; the content is still the answer.
                if let Err(e) = store.remove_if(&id, &txid) {
                    warn!(error = %e, txid = %TxidTag(&txid), "delivered payment left the pending-payment store in memory only; the file is rewritten by the next sweep");
                }
                let settlement = resp
                    .header(HEADER_PAYMENT_RESPONSE)
                    .and_then(|h| parse_settlement_response(h).ok())
                    .map(|s| s.success);
                info!(txid = %TxidTag(&txid), status = resp.status, "merchant accepted payment");
                return Ok(outcome(
                    resp,
                    Some(PaymentInfo {
                        txid,
                        amount_zats: amount,
                        settlement_success: settlement,
                    }),
                ));
            }
            if resp.status != 402 {
                // Not the content and not "pay first": the payment stays pending, so the
                // same request later reuses it instead of paying again.
                warn!(txid = %TxidTag(&txid), status = resp.status, "merchant answered the paid request with an error");
                return Err(AgentError::new(
                    "not_accepted",
                    "payment broadcast but the merchant did not deliver the content; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment until it expires",
                )
                .with_txid(txid));
            }
            // A refusal the profile marks as terminal (spec section 4) ends the call now: the
            // same proof would be refused again. The entry is not removed, so the same request
            // is not paid again while it lives (until `maxTimeoutSeconds` + `--max-wait` from
            // the payment, restarts included; after that a retry is a new purchase, #74); any
            // other 402 means "not yet".
            if let Some(refusal) = terminal_refusal(&resp) {
                warn!(txid = %TxidTag(&txid), category = refusal.category(), "merchant refused the payment proof for good");
                return Err(AgentError::new("not_accepted", refusal.message())
                    .with_txid(txid)
                    .with_contract(NEEDS_OPERATOR));
            }
            if Instant::now() >= deadline || sends >= max_sends {
                warn!(txid = %TxidTag(&txid), "merchant did not accept the payment before the deadline");
                return Err(AgentError::new(
                    "not_accepted",
                    "payment broadcast but not yet accepted by the merchant; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment until it expires",
                )
                .with_txid(txid));
            }
            // The signal ends the wait at once; the check above then answers.
            tokio::select! {
                () = tokio::time::sleep(self.config.retry_interval) => {}
                () = self.gate.closed() => {}
            }
        }
    }

    /// Records a payment that was made, with the proof for the challenge that was paid (or
    /// none when it cannot be built). Runs on the paying task, synchronously, while the gate
    /// ticket is held; it never fails the call: a store that cannot write keeps the entry in
    /// memory (degraded) and the error goes to the log.
    fn record(
        &self,
        slot: Slot<'_>,
        id: EntryId,
        option: &zenvoy_x402::SelectedOption,
        reservation: ReservationId,
        txid: &str,
        proof: Option<&str>,
    ) {
        // Read once, under the guard's lock and never under the store's: the store's clock
        // never runs behind the ledger's last time.
        let created_at = {
            let g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            store_now((self.now)(), &*g)
        };
        // Seconds, rounded up: an entry lives at least its whole retry window.
        let retry_window = self
            .config
            .max_wait
            .as_secs()
            .saturating_add(u64::from(self.config.max_wait.subsec_nanos() > 0));
        let entry = NewEntry {
            id,
            reservation,
            txid,
            amount_zats: option.amount_zats,
            created_at,
            lifetime_secs: option.max_timeout_seconds.saturating_add(retry_window),
            tor: self.config.tor,
            content: proof.map_or(Content::NoProof, |p| Content::Proof(p.as_bytes())),
        };
        if let Err(e) = slot.fill(entry, (self.pending.clock)()) {
            warn!(error = %e, txid = %TxidTag(txid), "payment recorded in memory only; new payments are refused until the pending-payment store can be written");
        }
        report_watermark(self.pending.store());
    }

    async fn pay(
        &self,
        target: &UrlTarget,
        method: &str,
        option: &zenvoy_x402::SelectedOption,
        id: EntryId,
        slot: Slot<'_>,
        step: &Step,
    ) -> Result<Held, AgentError> {
        // Held until the payment is settled and recorded below; shutdown waits for it.
        let _ticket = self
            .gate
            .enter()
            .ok_or_else(|| AgentError::new("unavailable", SHUTTING_DOWN_UNPAID))?;
        step.set(Stage::Paying);
        let intent = agent_intent(target, method, option);
        let result =
            reserve_pay_settle(&self.guard, &self.payer, &intent, option.memo(), self.now).await;
        // Between the payer returning and the pending entry being stored there is no
        // suspension point: the store write is synchronous and runs on this task while the
        // gate ticket is held. Do not add an `.await` before `record`.
        match result {
            Ok(paid) => {
                let signature = payment_signature(option, &paid.txid).ok();
                self.record(slot, id, option, paid.id, &paid.txid, signature.as_deref());
                match signature {
                    Some(signature) => Ok(Held {
                        txid: paid.txid,
                        amount_zats: option.amount_zats,
                        signature,
                    }),
                    // The same request would fail the same way: the operator has to look.
                    None => Err(AgentError::new("payment_failed", "invalid txid")
                        .with_txid(paid.txid)
                        .with_contract(NEEDS_OPERATOR)),
                }
            }
            // The code is coarse and safe for the agent; the detail went to the log.
            Err(SpendError::Denied(d)) => Err(AgentError::new(
                d.code(),
                "payment refused by the operator's spending policy",
            )),
            Err(SpendError::NotSent(_)) => Err(AgentError::new(
                "payment_failed",
                "the wallet could not make the payment",
            )),
            // The wallet could not confirm it. When its id is known the agent gets it and the
            // payment is recorded, so retrying the same request does not pay again.
            Err(SpendError::MaybeSent {
                id: reservation,
                txid: Some(txid),
                ..
            }) => {
                let signature = payment_signature(option, &txid).ok();
                self.record(slot, id, option, reservation, &txid, signature.as_deref());
                Err(AgentError::new(
                    "payment_failed",
                    "the wallet could not confirm the payment; it may have been sent (transaction id attached); retry the same request (same method, URL and body bytes) later and the daemon reuses it",
                )
                .with_txid(txid)
                .with_contract(RETRY_REUSES_PAYMENT))
            }
            // Nothing to reuse: a retry is a new payment decision, so it may pay again while
            // this one still counts. The operator reconciles first.
            Err(SpendError::MaybeSent { txid: None, .. }) => Err(AgentError::new(
                "payment_failed",
                "the wallet could not confirm the payment",
            )
            .with_contract(NEEDS_OPERATOR)),
        }
    }

    /// Fetches `req`; `txid` is the payment the request carries, if any, and is attached to
    /// the error. An over-limit answer is `response_too_large` (#116): not retryable, for the
    /// operator, and with a txid the payment stays pending, so a retry is not paid again until
    /// the entry expires (it meets the same limit).
    async fn fetch(
        &self,
        req: &HttpRequest,
        txid: Option<&str>,
    ) -> Result<HttpResponse, AgentError> {
        let err = match self.fetcher.fetch(req).await {
            Ok(resp) => return Ok(resp),
            Err(FetchError::TooLarge) => {
                match txid {
                    Some(t) => {
                        warn!(txid = %TxidTag(t), url = %Meta(clip(&req.url)), "merchant response over the size limit")
                    }
                    None => {
                        warn!(url = %Meta(clip(&req.url)), "merchant response over the size limit")
                    }
                }
                AgentError::new(
                    "response_too_large",
                    match txid {
                        Some(_) => TOO_LARGE_PAID,
                        None => TOO_LARGE_UNPAID,
                    },
                )
            }
            Err(FetchError::Failed(detail)) => {
                warn!(detail = %Meta(clip(&detail)), url = %Meta(clip(&req.url)), "fetch failed");
                AgentError::new("fetch_failed", "the merchant could not be reached")
            }
            // A fixed sentence the operator can act on (the domain's `allow_private_addresses`
            // key, testnet only); host and address are never in it (I-120, ADR-0034).
            Err(FetchError::AddressRefused) => {
                match txid {
                    Some(t) => {
                        warn!(txid = %TxidTag(t), url = %Meta(clip(&req.url)), "fetch refused: the merchant's address is not publicly routable and its domain does not allow private addresses; no connection made")
                    }
                    None => {
                        warn!(url = %Meta(clip(&req.url)), "fetch refused: the merchant's address is not publicly routable and its domain does not allow private addresses; no connection made")
                    }
                }
                AgentError::new("fetch_failed", "the merchant could not be reached")
            }
        };
        Err(match txid {
            Some(t) => err.with_txid(t.to_string()),
            None => err,
        })
    }
}

/// `unavailable` for a call that has not paid when the daemon stops: no money moved.
const SHUTTING_DOWN_UNPAID: &str = "the daemon is shutting down; retry later";

/// `not_accepted` for a call that holds a payment when the daemon stops (ADR-0030). Fixed, no
/// numbers: the entry's lifetime is the operator's setting.
pub(crate) const SHUTDOWN_KEPT: &str = "the daemon is shutting down; the payment is kept until it expires, and the time the daemon is stopped counts; retry the same request (same method, URL and body bytes) after it restarts and the daemon reuses it; a retry after the expiry is a new purchase";

/// Where one call is, for the answer at the end of the drain limit.
#[derive(Default, Clone)]
enum Stage {
    /// Before the pay step: nothing paid.
    #[default]
    Early,
    /// In the pay step (holds a gate ticket): the payment may be made.
    Paying,
    /// Holds a recorded payment (made or found).
    Holding { id: EntryId, txid: String },
}

#[derive(Default)]
struct Step(Mutex<Stage>);

impl Step {
    fn set(&self, stage: Stage) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = stage;
    }

    fn get(&self) -> Stage {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// What a call that finds a recorded payment presents: the proof as it was first sent. An
/// entry without a proof is rebuilt from its txid as before; content that cannot be used is
/// `payment_failed` with the txid, for the operator. Never a new payment.
fn reused(
    view: crate::pending::EntryView,
    opened: Opened,
    option: &zenvoy_x402::SelectedOption,
) -> Result<Held, AgentError> {
    let Some(txid) = view.txid else {
        warn!("a pending payment for this request records no transaction id; not paying again");
        return Err(AgentError::new("payment_failed", UNUSABLE_PROOF).with_contract(NEEDS_OPERATOR));
    };
    info!(txid = %TxidTag(&txid), "reusing pending payment for the same request");
    let signature = match opened {
        Opened::Proof(bytes) => String::from_utf8(bytes.to_vec()).ok(),
        // The same request would fail the same way: the operator has to look.
        Opened::NoProof => Some(payment_signature(option, &txid).map_err(|_| {
            AgentError::new("payment_failed", "invalid txid")
                .with_txid(txid.clone())
                .with_contract(NEEDS_OPERATOR)
        })?),
        Opened::Unusable => None,
    };
    match signature {
        Some(signature) => Ok(Held {
            txid,
            amount_zats: view.amount_zats,
            signature,
        }),
        None => {
            warn!(txid = %TxidTag(&txid), "the recorded proof of a pending payment cannot be sent; not paying again");
            Err(AgentError::new("payment_failed", UNUSABLE_PROOF)
                .with_txid(txid)
                .with_contract(NEEDS_OPERATOR))
        }
    }
}

/// `payment_failed` for a recorded payment whose proof cannot be sent again.
pub(crate) const UNUSABLE_PROOF: &str = "a payment for this request was already made but its proof cannot be sent again; the daemon does not pay the same request again until the payment expires; ask the operator to reconcile the transaction id with the merchant";

/// `response_too_large` after paying: the payment stays pending and the txid is attached. It
/// names no size: the limit is an operator setting (#122), which a fixed number would misstate.
pub(crate) const TOO_LARGE_PAID: &str = "payment broadcast but the merchant's response is over the daemon's response size limit and was not delivered; a retry meets the same limit; ask the operator to reconcile the transaction id with the merchant";
/// `response_too_large` on the first answer, before this call presented or made a payment. It
/// speaks only of this call: a payment an earlier call made for the same request may exist and
/// stays pending (the pending entry is looked up only after a 402 is read).
pub(crate) const TOO_LARGE_UNPAID: &str = "the merchant's response is over the daemon's response size limit and was not delivered; this call paid nothing (a payment an earlier call made for the same request, if any, stays pending); a retry meets the same limit";

/// Why a merchant refused a payment proof for good (spec section 4). The agent is told only
/// the category, never the merchant's text, which is untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalRefusal {
    /// The proof was already used (the txid or the nonce was consumed).
    Replayed,
    /// The proof was rejected as malformed or for a network, scheme or version the merchant
    /// does not support.
    Invalid,
}

impl TerminalRefusal {
    fn category(self) -> &'static str {
        match self {
            Self::Replayed => "replayed",
            Self::Invalid => "invalid",
        }
    }
    fn message(self) -> &'static str {
        match self {
            Self::Replayed => "payment broadcast but the merchant refused its proof as already used (replayed) and will not accept it again; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant",
            Self::Invalid => "payment broadcast but the merchant rejected its proof as invalid or unsupported and will not accept it as sent; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant",
        }
    }
}

/// The error codes that make a 402 to a paid request terminal (spec section 4), written
/// lowercase with `-` (an `_` in the merchant's code reads as `-`). Every other code, and a
/// 402 without one, means "not yet": the flow keeps retrying, it never pays again.
/// Sources: `payment-replayed` / `payment_replayed`, cipherpay-x402 f9b944a
/// src/middleware.ts and the demo merchant; the rest, x402 v2 specification section 9.
const TERMINAL_CODES: &[(&str, TerminalRefusal)] = &[
    ("payment-replayed", TerminalRefusal::Replayed),
    ("invalid-payload", TerminalRefusal::Invalid),
    ("invalid-network", TerminalRefusal::Invalid),
    ("invalid-scheme", TerminalRefusal::Invalid),
    ("unsupported-scheme", TerminalRefusal::Invalid),
    ("invalid-x402-version", TerminalRefusal::Invalid),
    ("invalid-payment-requirements", TerminalRefusal::Invalid),
];

/// Longest code read from a merchant's text; anything longer is not a code.
const MAX_CODE_BYTES: usize = 64;
/// Largest 402 body parsed for a problem `type`; a larger body is not read.
const MAX_PROBLEM_BODY_BYTES: usize = 16 * 1024;

/// The terminal category of one code: the text up to its first `:` (so `code: detail` counts),
/// trimmed, compared without case and with `_` read as `-`. Lookalikes are not codes.
fn terminal_code(text: &str) -> Option<TerminalRefusal> {
    let code = text.split(':').next().unwrap_or_default().trim();
    if code.is_empty() || code.len() > MAX_CODE_BYTES {
        return None;
    }
    let code: String = code
        .chars()
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    TERMINAL_CODES
        .iter()
        .find(|(known, _)| *known == code)
        .map(|(_, refusal)| *refusal)
}

/// Whether a 402 to a paid request is a terminal refusal: the `error` of its PAYMENT-REQUIRED,
/// or the last path segment of the `type` of a JSON problem body (RFC 9457, as CipherPay
/// sends), names a code in [`TERMINAL_CODES`]. Either source is enough. Any status other
/// than 402 is never a refusal, whatever it carries: a 2xx is the content.
fn terminal_refusal(resp: &HttpResponse) -> Option<TerminalRefusal> {
    if resp.status != 402 {
        return None;
    }
    let from_header = resp
        .header(HEADER_PAYMENT_REQUIRED)
        .and_then(|h| parse_payment_required(h).ok())
        .and_then(|r| r.error)
        .and_then(|e| terminal_code(&e));
    from_header.or_else(|| {
        if resp.body.len() > MAX_PROBLEM_BODY_BYTES {
            return None;
        }
        let body: serde_json::Value = serde_json::from_slice(&resp.body).ok()?;
        let kind = body.get("type")?.as_str()?;
        terminal_code(kind.rsplit('/').next().unwrap_or_default())
    })
}

fn outcome(resp: HttpResponse, payment: Option<PaymentInfo>) -> FetchOutcome {
    FetchOutcome {
        status: resp.status,
        content_type: resp.header("content-type").map(str::to_string),
        body: resp.body,
        payment,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pending::ReservationOutcome;
    use std::sync::atomic::AtomicBool;

    // #122, I-183: the two over-limit messages name no size: the limit is an operator
    // setting, so a number in them would be wrong for any other value. Pinned word for word.
    #[test]
    fn the_over_limit_messages_name_no_size() {
        assert_eq!(
            TOO_LARGE_PAID,
            "payment broadcast but the merchant's response is over the daemon's response size limit and was not delivered; a retry meets the same limit; ask the operator to reconcile the transaction id with the merchant"
        );
        assert_eq!(
            TOO_LARGE_UNPAID,
            "the merchant's response is over the daemon's response size limit and was not delivered; this call paid nothing (a payment an earlier call made for the same request, if any, stays pending); a retry meets the same limit"
        );
        for m in [TOO_LARGE_PAID, TOO_LARGE_UNPAID] {
            assert!(!m.chars().any(|c| c.is_ascii_digit()), "{m}");
            assert!(!m.contains("MiB") && !m.contains("KiB"), "{m}");
        }
    }
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use zenvoy_guard::{Ledger, LedgerKey, Policy, LEDGER_FILE};

    const PAY_TO: &str = "utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju";
    const TXID: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    /// The guards' chain view (ADR-0031): the fake clock of these tests; the clock-floor test
    /// sets its own.
    const CHAIN_VIEW: u64 = 1_800_000_000;
    const URL: &str = "https://api.example.com/report";
    /// The fee ceiling of the test policy (`max_fee_zats` in [`policy`]); every reservation
    /// counts its price plus this.
    const CEILING: u64 = 12_345;

    #[test]
    fn log_fields_are_clipped_to_a_bounded_length() {
        assert_eq!(clip("short"), "short");
        let huge = format!("https://x/{}", "a".repeat(1024 * 1024));
        let c = clip(&huge);
        assert!(c.len() <= LOG_FIELD_MAX + 32, "{} bytes", c.len());
        assert!(c.ends_with(&format!("[{} bytes]", huge.len())));
        // Never splits a multi-byte character.
        let wide = "é".repeat(LOG_FIELD_MAX);
        assert!(clip(&wide).starts_with('é'));
        assert!(clip(&wide).len() <= LOG_FIELD_MAX + 32);
        // Control characters cannot start a new log line.
        let forged = "x\n2026-11-12T00:00:00Z  INFO zenvoyd: payment broadcast\r\u{1b}[2J";
        let c = clip(forged);
        assert!(!c.chars().any(char::is_control), "{c}");
        assert!(c.contains("\\n"));
        let many = "\n".repeat(10_000);
        assert!(!clip(&many).contains('\n'));
        assert!(clip(&many).len() <= LOG_FIELD_MAX + 32);
    }

    fn challenge(pay_to: &str, amount: &str, extra: serde_json::Value) -> String {
        STANDARD.encode(
            serde_json::to_vec(&json!({ "x402Version": 2, "resource": { "url": URL },
                "accepts": [{ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
                    "amount": amount, "payTo": pay_to, "maxTimeoutSeconds": 60, "extra": extra }] }))
            .unwrap(),
        )
    }

    /// Fake merchant: returns 402 until it sees a PAYMENT-SIGNATURE, then (after
    /// `accept_after` paid requests) 200 with a body.
    struct FakeMerchant {
        challenge: String,
        accept_after: usize,
        paid_requests: AtomicUsize,
        seen_signatures: Mutex<Vec<String>>,
        /// Every request, paid or not.
        fetches: AtomicUsize,
        /// When set, each 402 carries a fresh memo-binding nonce (as the demo merchant does).
        rotate_nonce: AtomicBool,
        /// When set, each 402 asks for one zat more than the previous one.
        rotate_price: AtomicBool,
        issued: AtomicUsize,
        /// When set, paid requests are answered with this status and no content.
        paid_status: Mutex<Option<u16>>,
        /// When set, replaces `challenge` from now on.
        challenge_override: Mutex<Option<String>>,
        /// When set, the 402 to a paid request carries this `error` in its PAYMENT-REQUIRED.
        paid_error: Mutex<Option<String>>,
        /// When set, the 402 to a paid request carries this body.
        paid_body: Mutex<Option<Vec<u8>>>,
    }

    impl FakeMerchant {
        fn next_challenge(&self) -> String {
            if self.rotate_price.load(Ordering::SeqCst) {
                let n = self.issued.fetch_add(1, Ordering::SeqCst);
                return challenge(PAY_TO, &(50_000 + n).to_string(), json!({}));
            }
            if self.rotate_nonce.load(Ordering::SeqCst) {
                let n = self.issued.fetch_add(1, Ordering::SeqCst);
                return challenge(
                    PAY_TO,
                    "50000",
                    json!({ "memoBinding": { "version": 1, "nonce": format!("n{n}") } }),
                );
            }
            match self.challenge_override.lock().unwrap().clone() {
                Some(c) => c,
                None => self.challenge.clone(),
            }
        }
    }

    #[async_trait]
    impl Fetcher for Arc<FakeMerchant> {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            match req
                .headers
                .iter()
                .find(|(k, _)| k == HEADER_PAYMENT_SIGNATURE)
            {
                None => Ok(HttpResponse {
                    status: 402,
                    headers: vec![(HEADER_PAYMENT_REQUIRED.into(), self.next_challenge())],
                    body: vec![],
                }),
                Some((_, sig)) => {
                    self.seen_signatures.lock().unwrap().push(sig.clone());
                    let n = self.paid_requests.fetch_add(1, Ordering::SeqCst) + 1;
                    if let Some(status) = *self.paid_status.lock().unwrap() {
                        // The refusal markers, when set, ride on this status too (#97).
                        let headers = match self.paid_error.lock().unwrap().clone() {
                            Some(error) => {
                                let mut v: serde_json::Value = serde_json::from_slice(
                                    &STANDARD.decode(self.next_challenge()).unwrap(),
                                )
                                .unwrap();
                                v["error"] = json!(error);
                                vec![(
                                    HEADER_PAYMENT_REQUIRED.into(),
                                    STANDARD.encode(serde_json::to_vec(&v).unwrap()),
                                )]
                            }
                            None => vec![],
                        };
                        return Ok(HttpResponse {
                            status,
                            headers,
                            body: self
                                .paid_body
                                .lock()
                                .unwrap()
                                .clone()
                                .unwrap_or_else(|| b"not the content".to_vec()),
                        });
                    }
                    if n >= self.accept_after {
                        Ok(HttpResponse {
                            status: 200,
                            headers: vec![("content-type".into(), "application/json".into())],
                            body: b"{\"data\":42}".to_vec(),
                        })
                    } else {
                        let mut header = self.next_challenge();
                        if let Some(error) = self.paid_error.lock().unwrap().clone() {
                            let mut v: serde_json::Value =
                                serde_json::from_slice(&STANDARD.decode(&header).unwrap()).unwrap();
                            v["error"] = json!(error);
                            header = STANDARD.encode(serde_json::to_vec(&v).unwrap());
                        }
                        Ok(HttpResponse {
                            status: 402,
                            headers: vec![(HEADER_PAYMENT_REQUIRED.into(), header)],
                            body: self.paid_body.lock().unwrap().clone().unwrap_or_default(),
                        })
                    }
                }
            }
        }
    }

    struct FakePayer {
        calls: AtomicUsize,
        memos: Mutex<Vec<Option<String>>>,
        /// The `to` of each call, as the payer received it.
        payees: Mutex<Vec<String>>,
        fee_ceilings: Mutex<Vec<u64>>,
        fail: bool,
    }

    #[async_trait]
    impl Payer for Arc<FakePayer> {
        async fn pay(
            &self,
            to: &str,
            _zats: u64,
            memo: Option<String>,
            max_fee_zats: u64,
        ) -> Result<String, PayError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.payees.lock().unwrap().push(to.to_owned());
            self.fee_ceilings.lock().unwrap().push(max_fee_zats);
            self.memos.lock().unwrap().push(memo);
            if self.fail {
                Err(PayError::NotSent("insufficient funds".into()))
            } else {
                Ok(TXID.into())
            }
        }
    }

    fn policy(max_price: u64) -> Policy {
        Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\nmax_fee_zats = 12345\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = {max_price}\n"),
            "testnet",
        ).unwrap()
    }

    fn guard(dir: &std::path::Path, max_price: u64) -> Arc<Mutex<Guard>> {
        guard_with(dir, policy(max_price))
    }

    fn guard_with(dir: &std::path::Path, policy: Policy) -> Arc<Mutex<Guard>> {
        let ledger = Ledger::create(
            &dir.join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
            1,
        )
        .unwrap();
        Arc::new(Mutex::new(
            Guard::new(policy, ledger)
                .with_observed_spends(vec![])
                .with_chain_view(CHAIN_VIEW),
        ))
    }

    type Setup = (
        tempfile::TempDir,
        Arc<FakeMerchant>,
        Arc<FakePayer>,
        Flow<Arc<FakeMerchant>, Arc<FakePayer>>,
    );

    fn setup(challenge: String, accept_after: usize, fail: bool, max_price: u64) -> Setup {
        setup_with(challenge, accept_after, fail, policy(max_price))
    }

    fn setup_with(challenge: String, accept_after: usize, fail: bool, policy: Policy) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let merchant = Arc::new(FakeMerchant {
            challenge,
            accept_after,
            paid_requests: AtomicUsize::new(0),
            seen_signatures: Mutex::new(vec![]),
            fetches: AtomicUsize::new(0),
            rotate_nonce: AtomicBool::new(false),
            rotate_price: AtomicBool::new(false),
            issued: AtomicUsize::new(0),
            paid_status: Mutex::new(None),
            challenge_override: Mutex::new(None),
            paid_error: Mutex::new(None),
            paid_body: Mutex::new(None),
        });
        let payer = Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            payees: Mutex::new(vec![]),
            fee_ceilings: Mutex::new(vec![]),
            fail,
        });
        let g = guard_with(dir.path(), policy);
        let flow = Flow {
            fetcher: merchant.clone(),
            payer: payer.clone(),
            guard: g.clone(),
            pending: test_pending(dir.path(), &g),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(50),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: || 1_800_000_000,
        };
        (dir, merchant, payer, flow)
    }

    fn get(url: &str) -> HttpRequest {
        HttpRequest {
            url: url.into(),
            method: "GET".into(),
            headers: vec![],
            body: None,
        }
    }

    fn post(url: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            body: Some(b"{\"q\":1}".to_vec()),
            ..get(url)
        }
    }

    /// #209: the wallet is asked to pay the very string the guard compared with the pin, byte
    /// for byte: nothing between the 402 and the payer re-encodes, trims or re-cases `payTo`.
    #[tokio::test]
    async fn the_payer_gets_the_pinned_pay_to_byte_for_byte() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        flow.pay_and_fetch(get(URL)).await.unwrap();
        let payees = payer.payees.lock().unwrap();
        assert_eq!(payees.len(), 1);
        assert_eq!(payees[0].as_bytes(), PAY_TO.as_bytes());
    }

    /// #209: a `payTo` that names the pinned address in another letter case is not the pin: the
    /// guard compares bytes, so the payment is refused and the payer is never called.
    #[tokio::test]
    async fn a_pay_to_that_differs_from_the_pin_only_in_case_is_refused() {
        let recased = format!("utest1{}", PAY_TO["utest1".len()..].to_ascii_uppercase());
        let (_d, _merchant, payer, flow) =
            setup(challenge(&recased, "50000", json!({})), 1, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "payee_mismatch");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert!(payer.payees.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pays_and_returns_resource() {
        let (_d, merchant, payer, flow) = setup(
            challenge(
                PAY_TO,
                "50000",
                json!({ "memoBinding": { "version": 1, "nonce": "n42" } }),
            ),
            1,
            false,
            60_000,
        );
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"{\"data\":42}");
        assert_eq!(out.payment.unwrap().txid, TXID);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            payer.memos.lock().unwrap()[0].as_deref(),
            Some("x402:v1:nonce=n42")
        );
        let sig = merchant.seen_signatures.lock().unwrap()[0].clone();
        let decoded: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
        assert_eq!(decoded["payload"]["txid"], TXID);
    }

    #[tokio::test]
    async fn retries_until_merchant_accepts_without_paying_twice() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 3, false, 60_000);
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 3);
    }

    /// The wallet is given exactly the fee ceiling the reservation accounted for (the policy's
    /// `max_fee_zats`, 12345 in this fixture): not zero, not unbounded.
    #[tokio::test]
    async fn the_payer_is_given_the_fee_ceiling_the_reservation_accounted_for() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(*payer.fee_ceilings.lock().unwrap(), vec![CEILING]);
        let g = flow.guard.lock().unwrap();
        assert_eq!(
            g.usage(1_800_000_000).total,
            50_000 + CEILING,
            "the same ceiling is what the budget counted"
        );
    }

    #[tokio::test]
    async fn timeout_returns_txid_and_a_second_call_reuses_it() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT, "not yet: retry");
        let _ = flow.pay_and_fetch(get(URL)).await;
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            1,
            "identical challenge must not be paid twice"
        );
    }

    // #97, spec section 4: a 402 whose PAYMENT-REQUIRED `error` names a replay ends the call
    // at the first answer, with the txid and a fixed message that does not repeat the
    // merchant's text; the payment stays pending, so the same request does not pay again.
    #[tokio::test]
    async fn a_replayed_proof_stops_the_retries_at_once_and_keeps_the_payment() {
        let (_d, merchant, payer, flow) = setup(
            challenge(PAY_TO, "50000", json!({})),
            usize::MAX,
            false,
            60_000,
        );
        *merchant.paid_error.lock().unwrap() =
            Some("payment-replayed: MERCHANT-TEXT nonce already used".into());
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 1, "no retry");
        assert!(err.message.contains("already used"), "{}", err.message);
        assert!(!err.message.contains("MERCHANT-TEXT"), "{}", err.message);
        assert_eq!(err.contract, NEEDS_OPERATOR, "refused for good: no retry");
        // The pending payment is kept: the same request presents the proof again, unpaid.
        let again = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(again.txid.as_deref(), Some(TXID));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "never paid twice");
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 2);
    }

    // CipherPay's middleware (cipherpay-x402 f9b944a, src/middleware.ts) answers a replay with
    // a 402 whose problem body has `type` `https://cipherpay.app/errors/payment-replayed` and
    // whose PAYMENT-REQUIRED carries no `error`.
    #[tokio::test]
    async fn a_replay_named_by_the_problem_body_type_stops_at_once() {
        let (_d, merchant, payer, flow) = setup(
            challenge(PAY_TO, "50000", json!({})),
            usize::MAX,
            false,
            60_000,
        );
        *merchant.paid_body.lock().unwrap() = Some(
            serde_json::to_vec(
                &json!({ "type": "https://cipherpay.app/errors/payment-replayed",
                "title": "Payment Replayed", "status": 402, "x402Version": 2 }),
            )
            .unwrap(),
        );
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 1, "no retry");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    // A proof the merchant rejects as malformed or unsupported is not sent again either.
    #[tokio::test]
    async fn an_invalid_proof_stops_at_once_with_its_own_category() {
        let (_d, merchant, _p, flow) = setup(
            challenge(PAY_TO, "50000", json!({})),
            usize::MAX,
            false,
            60_000,
        );
        *merchant.paid_error.lock().unwrap() = Some("invalid_payload".into());
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 1, "no retry");
        assert!(err.message.contains("invalid"), "{}", err.message);
        assert!(!err.message.contains("already used"), "{}", err.message);
        assert_eq!(err.contract, NEEDS_OPERATOR, "refused for good: no retry");
    }

    // "Not yet": CipherPay answers a proof whose transaction is not confirmed with the same
    // `payment-invalid` 402 it uses for a wrong payment, and its facilitator says
    // `payment_not_confirmed`; the demo merchant says "needs N confirmations". All keep the
    // retries going until the merchant accepts, and the payment is made once.
    #[tokio::test]
    async fn a_not_confirmed_402_keeps_retrying_until_accepted() {
        for (error, body) in [
            (Some("payment_not_confirmed"), None),
            (Some("needs 1 confirmations, has 0"), None),
            (
                None,
                Some(json!({ "type": "https://cipherpay.app/errors/payment-invalid" })),
            ),
        ] {
            let (_d, merchant, payer, flow) =
                setup(challenge(PAY_TO, "50000", json!({})), 3, false, 60_000);
            *merchant.paid_error.lock().unwrap() = error.map(str::to_string);
            *merchant.paid_body.lock().unwrap() = body.map(|b| serde_json::to_vec(&b).unwrap());
            let out = flow.pay_and_fetch(get(URL)).await.unwrap();
            assert_eq!(out.status, 200, "{error:?}");
            assert_eq!(
                merchant.paid_requests.load(Ordering::SeqCst),
                3,
                "{error:?}"
            );
            assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        }
    }

    // An error the profile does not list keeps the current behaviour: retry until accepted
    // or the deadline. Lookalikes of a terminal code are unknown, not terminal.
    #[tokio::test]
    async fn an_unknown_error_keeps_retrying() {
        for error in [
            "something odd happened",
            "settlement_pending",
            "payment-replayed-ish",
            "not payment-replayed",
            "insufficient_funds",
        ] {
            let (_d, merchant, payer, flow) =
                setup(challenge(PAY_TO, "50000", json!({})), 3, false, 60_000);
            *merchant.paid_error.lock().unwrap() = Some(error.into());
            let out = flow.pay_and_fetch(get(URL)).await.unwrap();
            assert_eq!(out.status, 200, "{error}");
            assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 3, "{error}");
            assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        }
    }

    /// A body and a PAYMENT-REQUIRED that both name a replay, as a merchant could send them
    /// with any status.
    fn mark_replayed(merchant: &FakeMerchant) -> Vec<u8> {
        let body = serde_json::to_vec(
            &json!({ "type": "https://cipherpay.app/errors/payment-replayed", "data": 42 }),
        )
        .unwrap();
        *merchant.paid_error.lock().unwrap() = Some("payment-replayed".into());
        *merchant.paid_body.lock().unwrap() = Some(body.clone());
        body
    }

    // I-142: only a 402 can be a terminal refusal. A 2xx that carries every replay marker is
    // the content the agent paid for, and completes the call.
    #[tokio::test]
    async fn a_2xx_with_refusal_markers_is_still_the_content() {
        let (_d, merchant, payer, flow) = setup(
            challenge(PAY_TO, "50000", json!({})),
            usize::MAX,
            false,
            60_000,
        );
        let body = mark_replayed(&merchant);
        *merchant.paid_status.lock().unwrap() = Some(200);
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!((out.status, out.body), (200, body));
        assert_eq!(out.payment.unwrap().txid, TXID);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    // I-142: another non-402 status with the markers gets the generic answer for an error
    // status, not a refusal category.
    #[tokio::test]
    async fn an_error_status_with_refusal_markers_is_not_a_refusal() {
        let (_d, merchant, _p, flow) = setup(
            challenge(PAY_TO, "50000", json!({})),
            usize::MAX,
            false,
            60_000,
        );
        mark_replayed(&merchant);
        *merchant.paid_status.lock().unwrap() = Some(500);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert!(
            err.message.contains("did not deliver the content"),
            "{}",
            err.message
        );
        assert!(!err.message.contains("already used"), "{}", err.message);
    }

    // I-142: the check itself answers only for a 402, whatever the markers say.
    #[test]
    fn only_a_402_is_examined_for_a_refusal() {
        let header = STANDARD.encode(
            serde_json::to_vec(&json!({ "x402Version": 2, "error": "payment-replayed",
                "accepts": [] }))
            .unwrap(),
        );
        let body = br#"{"type":"https://cipherpay.app/errors/payment-replayed"}"#.to_vec();
        for status in [200, 201, 204, 302, 400, 403, 409, 500, 503] {
            let resp = HttpResponse {
                status,
                headers: vec![(HEADER_PAYMENT_REQUIRED.into(), header.clone())],
                body: body.clone(),
            };
            assert_eq!(terminal_refusal(&resp), None, "{status}");
        }
        let resp = HttpResponse {
            status: 402,
            headers: vec![(HEADER_PAYMENT_REQUIRED.into(), header)],
            body,
        };
        assert_eq!(terminal_refusal(&resp), Some(TerminalRefusal::Replayed));
    }

    // I-142: only the last path segment of the problem `type` is the code.
    #[test]
    fn only_the_last_segment_of_the_problem_type_counts() {
        let resp = |kind: &str| HttpResponse {
            status: 402,
            headers: vec![],
            body: serde_json::to_vec(&json!({ "type": kind })).unwrap(),
        };
        for kind in [
            "https://cipherpay.app/errors/payment-replayed/payment-invalid",
            "https://cipherpay.app/payment-replayed/errors/x",
            "payment-replayed/",
        ] {
            assert_eq!(terminal_refusal(&resp(kind)), None, "{kind}");
        }
        assert_eq!(
            terminal_refusal(&resp(
                "https://cipherpay.app/errors/payment-invalid/payment-replayed"
            )),
            Some(TerminalRefusal::Replayed)
        );
    }

    // The terminal set of spec section 4, its accepted spellings, and what stays "not yet".
    #[test]
    fn only_the_listed_codes_are_terminal() {
        use TerminalRefusal::{Invalid, Replayed};
        for (text, want) in [
            ("payment-replayed", Some(Replayed)),
            ("payment_replayed", Some(Replayed)),
            ("PAYMENT-REPLAYED", Some(Replayed)),
            (" payment-replayed : txid already used", Some(Replayed)),
            ("invalid_payload", Some(Invalid)),
            ("invalid_network", Some(Invalid)),
            ("invalid_scheme", Some(Invalid)),
            ("unsupported_scheme", Some(Invalid)),
            ("invalid_x402_version", Some(Invalid)),
            ("invalid_payment_requirements", Some(Invalid)),
            ("", None),
            ("payment-invalid", None),
            ("payment_not_confirmed", None),
            ("settlement_pending", None),
            ("insufficient_funds", None),
            ("invalid_transaction_state", None),
            ("unexpected_verify_error", None),
            ("payment-replayedx", None),
            ("the payment-replayed check", None),
            ("unknown or expired nonce", None),
            ("https://cipherpay.app/errors/payment-replayed", None),
        ] {
            assert_eq!(terminal_code(text), want, "{text:?}");
        }
        let long = format!("payment-replayed{}", " ".repeat(MAX_CODE_BYTES));
        assert_eq!(
            terminal_code(&long),
            Some(Replayed),
            "trimmed before the bound"
        );
        assert_eq!(terminal_code(&"a".repeat(MAX_CODE_BYTES + 1)), None);
    }

    // The problem body is read only when it is small JSON with a string `type`.
    #[test]
    fn the_problem_body_counts_only_when_small_json_with_a_type() {
        let resp = |body: Vec<u8>| HttpResponse {
            status: 402,
            headers: vec![],
            body,
        };
        let replay = br#"{"type":"https://cipherpay.app/errors/payment-replayed"}"#.to_vec();
        assert_eq!(
            terminal_refusal(&resp(replay.clone())),
            Some(TerminalRefusal::Replayed)
        );
        let mut padded = replay.clone();
        padded.truncate(padded.len() - 1);
        padded.extend(format!(r#","p":"{}"}}"#, "x".repeat(MAX_PROBLEM_BODY_BYTES)).bytes());
        assert_eq!(terminal_refusal(&resp(padded)), None, "too large to read");
        for other in [
            br#"{"type":7}"#.to_vec(),
            br#"{"title":"payment-replayed"}"#.to_vec(),
            b"payment-replayed".to_vec(),
            vec![],
        ] {
            assert_eq!(terminal_refusal(&resp(other)), None);
        }
    }

    #[tokio::test]
    async fn payee_swap_in_challenge_is_refused_before_paying() {
        let attacker = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        let (_d, _m, payer, flow) =
            setup(challenge(attacker, "50000", json!({})), 1, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "payee_mismatch");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    // ADR-0031: while the clock is more than the tolerance ahead of the wallet's chain view an
    // agent payment is refused with the existing `unavailable` code (retryable, owner action),
    // the wallet is never called and the merchant sees no payment proof.
    #[tokio::test]
    async fn an_agent_payment_is_unavailable_while_the_clock_is_ahead() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let now = (flow.now)();
        flow.guard
            .lock()
            .unwrap()
            .set_chain_view(Some(now - zenvoy_guard::CLOCK_TOLERANCE_SECS - 1));
        let e = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(e.code, "unavailable");
        assert_eq!(e.contract, crate::errors::default_contract("unavailable"));
        assert_eq!(e.txid, None);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 0);
        // The wallet syncs: the same request pays.
        flow.guard.lock().unwrap().set_chain_view(Some(now - 25));
        flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    // ADR-0031 with #79: a dry run decides on the real call's clock. While the clock is more
    // than the tolerance ahead of the chain view it answers the real call's code, `unavailable`,
    // as a refused verdict (the merchant's 402 is returned as for any refused dry run), pays
    // nothing, sends no proof and writes no ledger line; once the wallet syncs it allows.
    #[tokio::test]
    async fn a_dry_run_while_the_clock_is_ahead_reports_unavailable_and_pays_nothing() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let now = (flow.now)();
        flow.guard
            .lock()
            .unwrap()
            .set_chain_view(Some(now - zenvoy_guard::CLOCK_TOLERANCE_SECS - 1));
        let before = ledger_text(d.path());
        let out = flow.dry_run(get(URL)).await.unwrap();
        assert_eq!(
            out.verdict,
            Some(Verdict {
                allowed: false,
                code: Some("unavailable"),
                amount_zats: 50_000
            })
        );
        assert_eq!((out.response.status, out.response.payment), (402, None));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 0);
        assert!(merchant.seen_signatures.lock().unwrap().is_empty());
        assert_eq!(ledger_text(d.path()), before, "a dry run records nothing");
        // The real call in the same state refuses with the same code and pays nothing.
        let real = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(real.code, "unavailable");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        // The wallet syncs: the dry run allows.
        flow.guard.lock().unwrap().set_chain_view(Some(now - 25));
        let out = flow.dry_run(get(URL)).await.unwrap();
        assert_eq!(out.verdict.map(|v| v.allowed), Some(true));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    fn ledger_text(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join(LEDGER_FILE)).unwrap()
    }

    // #79, I-167: a dry run sends the unpaid request, returns the guard's verdict and the
    // merchant's price for the challenge it received, and stops: no payer call, no proof sent,
    // no ledger line (not even a reservation), whatever the verdict.
    #[tokio::test]
    async fn a_dry_run_returns_the_verdict_and_price_and_pays_nothing() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let before = ledger_text(d.path());
        let out = flow.dry_run(get(URL)).await.unwrap();
        assert_eq!(
            out.verdict,
            Some(Verdict {
                allowed: true,
                code: None,
                amount_zats: 50_000
            })
        );
        assert_eq!((out.response.status, out.response.payment), (402, None));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0, "no payment");
        assert_eq!(
            merchant.fetches.load(Ordering::SeqCst),
            1,
            "one unpaid request"
        );
        assert!(
            merchant.seen_signatures.lock().unwrap().is_empty(),
            "no proof"
        );
        assert_eq!(
            ledger_text(d.path()),
            before,
            "nothing reserved or recorded"
        );
        assert_eq!(flow.guard.lock().unwrap().usage(1_800_000_000).total, 0);
        assert_eq!(flow.pending.store().len(), 0);
        assert_eq!(on_disk(d.path(), &flow), 0);
    }

    #[tokio::test]
    async fn a_refused_dry_run_gives_the_coarse_code_and_writes_no_denial() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "70000", json!({})), 1, false, 60_000);
        let before = ledger_text(d.path());
        let out = flow.dry_run(get(URL)).await.unwrap();
        assert_eq!(
            out.verdict,
            Some(Verdict {
                allowed: false,
                code: Some("price_not_allowed"),
                amount_zats: 70_000
            })
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert!(merchant.seen_signatures.lock().unwrap().is_empty());
        assert_eq!(ledger_text(d.path()), before, "a dry run records no denial");
    }

    #[tokio::test]
    async fn a_dry_run_of_a_payee_swap_answers_payee_mismatch_and_sends_no_proof() {
        let attacker = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        let (d, merchant, payer, flow) =
            setup(challenge(attacker, "50000", json!({})), 1, false, 60_000);
        let before = ledger_text(d.path());
        let out = flow.dry_run(get(URL)).await.unwrap();
        let v = out.verdict.unwrap();
        assert_eq!((v.allowed, v.code), (false, Some("payee_mismatch")));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 0);
        assert!(merchant.seen_signatures.lock().unwrap().is_empty());
        assert_eq!(ledger_text(d.path()), before);
    }

    /// The store's file, as text.
    fn pending_file(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join(crate::pending::PENDING_FILE)).unwrap()
    }

    /// The live entries' fields that do not move with the clock.
    fn entries<F: Fetcher, P: Payer>(f: &Flow<F, P>) -> Vec<(u64, Option<String>, u64, u64, u64)> {
        f.pending
            .store()
            .views(Instant::now())
            .into_iter()
            .map(|v| {
                (
                    v.reservation,
                    v.txid,
                    v.amount_zats,
                    v.created_at,
                    v.expires_at,
                )
            })
            .collect()
    }

    /// A payment an earlier call made for the same request stays pending as it was: the dry run
    /// neither sends its proof again nor removes, extends or replaces the entry (its file is
    /// byte for byte the same), and the next real call still reuses it.
    #[tokio::test]
    async fn a_dry_run_leaves_a_pending_payment_for_the_same_request_untouched() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        let pending = entries(&flow);
        assert_eq!(pending.len(), 1);
        let file = pending_file(d.path());
        let proofs = merchant.seen_signatures.lock().unwrap().len();
        let ledger = ledger_text(d.path());
        let out = flow.dry_run(get(URL)).await.unwrap();
        assert!(out.verdict.is_some());
        assert_eq!(entries(&flow), pending, "the pending entry is untouched");
        assert_eq!(
            pending_file(d.path()),
            file,
            "the store's file is untouched"
        );
        assert_eq!(
            merchant.seen_signatures.lock().unwrap().len(),
            proofs,
            "no proof sent"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(ledger_text(d.path()), ledger);
        let _ = flow.pay_and_fetch(get(URL)).await;
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            1,
            "the real call still reuses it"
        );
    }

    /// #141: a retry window too large to add to the clock does not panic after the payment
    /// went out: the call still returns its txid and the payment stays pending (for the
    /// store's longest lifetime), so the same request reuses it instead of paying again.
    #[tokio::test]
    async fn a_retry_window_beyond_the_clock_keeps_the_payment_pending_without_panicking() {
        let (_d, _merchant, payer, mut flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        flow.config.max_wait = Duration::from_secs(u64::MAX);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert!(err.txid.is_some(), "the txid is returned");
        let e = entries(&flow);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].4 - e[0].3, crate::pending::MAX_LIFETIME_SECS);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            1,
            "the second call reuses the pending payment"
        );
    }

    /// #141, I-184: a paid call's pending entry lives the challenge's `maxTimeoutSeconds`
    /// plus `--max-wait` (rounded up to whole seconds), counted from when it was recorded (a
    /// retry window distinct from zero, so dropping either term fails).
    #[tokio::test]
    async fn a_pending_entry_lives_the_challenges_timeout_plus_the_retry_window() {
        for (max_wait, window) in [
            (Duration::from_secs(30), 30),
            (Duration::from_millis(29_001), 30),
        ] {
            let (_d, _merchant, _payer, mut flow) =
                setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
            flow.config.max_wait = max_wait;
            flow.config.retry_interval = Duration::from_millis(1);
            // The merchant never accepts: end the retries at once.
            let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
            assert_eq!(err.code, "not_accepted");
            let views = flow.pending.store().views(Instant::now());
            assert_eq!(views.len(), 1);
            assert_eq!(views[0].created_at, 1_800_000_000);
            assert_eq!(views[0].expires_at, 1_800_000_000 + 60 + window);
            assert!(views[0].remaining <= Duration::from_secs(60 + window));
            assert!(views[0].remaining > Duration::from_secs(60 + window - 5));
        }
    }

    /// #141, I-184: an entry past its expiry is forgotten, so the same request is a new
    /// purchase through the guard; one still alive is reused.
    #[tokio::test]
    async fn an_expired_pending_entry_is_forgotten_and_a_live_one_is_reused() {
        static SKEW: AtomicU64 = AtomicU64::new(0);
        fn clock() -> Instant {
            static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
            *BASE.get_or_init(Instant::now) + Duration::from_secs(SKEW.load(Ordering::SeqCst))
        }
        let (_d, _merchant, payer, mut flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        flow.pending = PendingPayments::new(flow.pending.store().clone()).with_clock(clock);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        SKEW.store(60, Ordering::SeqCst);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            1,
            "a live entry is reused"
        );
        // 60 s + 50 ms rounded up to 61 s: past it, the entry is gone.
        SKEW.store(61 + 1, Ordering::SeqCst);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            2,
            "an expired entry is forgotten and the request paid again"
        );
    }

    /// #79, I-167: the agent API's routing of a parsed request line. A line with
    /// `dry_run: true` never reaches the payer; the same line without it pays once.
    #[tokio::test]
    async fn a_dry_run_line_never_reaches_the_payer_and_a_plain_line_pays_once() {
        use crate::wire::{parse_request, Call};
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let before = ledger_text(d.path());
        let call = |line: &str| match parse_request(line).unwrap().call {
            Call::PayAndFetch(p) => p,
            other => panic!("{other:?}"),
        };
        let dry = crate::ipc::call_pay_and_fetch(
            &flow,
            call(r#"{"id":1,"method":"pay_and_fetch","params":{"url":"https://api.example.com/report","dry_run":true}}"#),
        )
        .await
        .unwrap();
        assert_eq!(
            dry["verdict"],
            json!({ "allowed": true, "amount_zats": 50_000 })
        );
        assert_eq!(dry["payment"], serde_json::Value::Null);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert!(merchant.seen_signatures.lock().unwrap().is_empty());
        assert_eq!(ledger_text(d.path()), before);
        let real = crate::ipc::call_pay_and_fetch(
            &flow,
            call(r#"{"id":2,"method":"pay_and_fetch","params":{"url":"https://api.example.com/report"}}"#),
        )
        .await
        .unwrap();
        assert!(real.get("verdict").is_none());
        assert_eq!(real["payment"]["txid"], TXID);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    /// #79, I-167: for the same challenge and state, a dry run's verdict is the real call's
    /// decision: allowed when the real call pays, else the code of the real call's error. Covers
    /// the payee pin, the price cap, the rate limit and the daily budget.
    #[tokio::test]
    async fn a_dry_run_verdict_equals_the_real_decision_for_the_same_challenge() {
        async fn same(flow: &Flow<Arc<FakeMerchant>, Arc<FakePayer>>) -> Option<&'static str> {
            let dry = flow.dry_run(get(URL)).await.unwrap().verdict.unwrap();
            let real = flow.pay_and_fetch(get(URL)).await;
            assert_eq!(dry.allowed, real.is_ok(), "{real:?}");
            assert_eq!(dry.code, real.as_ref().err().map(|e| e.code), "{real:?}");
            assert_eq!(dry.amount_zats, 50_000);
            dry.code
        }
        let attacker = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        let (_d, _m, _p, flow) = setup(challenge(attacker, "50000", json!({})), 1, false, 60_000);
        assert_eq!(same(&flow).await, Some("payee_mismatch"));
        let (_d, _m, _p, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, false, 40_000);
        assert_eq!(same(&flow).await, Some("price_not_allowed"));
        // The fixture allows 10 payments a minute and a budget for more: the 11th is rate-limited.
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        for _ in 0..10 {
            assert_eq!(same(&flow).await, None);
        }
        assert_eq!(same(&flow).await, Some("rate_limited"));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 10);
        // A daily budget for one payment (price plus the fee ceiling): the second is refused.
        let (d, _m, _p, mut flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let policy = Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 60000\ndaily_budget_zats = 70000\nmax_payments_per_minute = 10\nmax_fee_zats = 12345\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"),
            "testnet",
        )
        .unwrap();
        let ledger = Ledger::create(
            &d.path().join("budget-ledger.jsonl"),
            LedgerKey::derive(&[6u8; 64]).unwrap(),
            1,
        )
        .unwrap();
        flow.guard = Arc::new(Mutex::new(
            Guard::new(policy, ledger)
                .with_observed_spends(vec![])
                .with_chain_view(CHAIN_VIEW),
        ));
        assert_eq!(same(&flow).await, None);
        assert_eq!(same(&flow).await, Some("budget_exhausted"));
    }

    /// #79: the declared residual, pinned. A merchant that prices by a request
    /// parameter lets dry runs find the per-resource cap exactly, with no payment and no ledger
    /// line (threat model, "What a dry run still shows"). If this stops holding, update the docs.
    #[tokio::test]
    async fn dry_runs_find_the_cap_of_a_merchant_that_prices_by_request() {
        struct PricedByQuery(AtomicUsize);
        #[async_trait]
        impl Fetcher for PricedByQuery {
            async fn fetch(&self, r: &HttpRequest) -> Result<HttpResponse, FetchError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                let n = r.url.rsplit("n=").next().unwrap_or("1");
                Ok(HttpResponse {
                    status: 402,
                    headers: vec![(
                        HEADER_PAYMENT_REQUIRED.into(),
                        challenge(PAY_TO, n, json!({})),
                    )],
                    body: vec![],
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let payer = Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            payees: Mutex::new(vec![]),
            fee_ceilings: Mutex::new(vec![]),
            fail: false,
        });
        let g = guard(dir.path(), 54_321);
        let flow = Flow {
            fetcher: PricedByQuery(AtomicUsize::new(0)),
            payer: payer.clone(),
            guard: g.clone(),
            pending: test_pending(dir.path(), &g),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(10),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: || 1_800_000_000,
        };
        let before = ledger_text(dir.path());
        let (mut lo, mut hi) = (1u64, 100_000u64);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let v = flow
                .dry_run(get(&format!("{URL}?n={mid}")))
                .await
                .unwrap()
                .verdict
                .unwrap();
            if v.allowed {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        assert_eq!(lo, 54_321, "the cap is found");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(ledger_text(dir.path()), before);
        assert!(
            flow.fetcher.0.load(Ordering::SeqCst) <= 17,
            "about log2(100000) requests"
        );
    }

    #[tokio::test]
    async fn a_dry_run_of_a_free_resource_answers_like_pay_and_fetch() {
        struct Plain;
        #[async_trait]
        impl Fetcher for Plain {
            async fn fetch(&self, _r: &HttpRequest) -> Result<HttpResponse, FetchError> {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "text/plain".into())],
                    body: b"free".to_vec(),
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let payer = Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            payees: Mutex::new(vec![]),
            fee_ceilings: Mutex::new(vec![]),
            fail: false,
        });
        let g = guard(dir.path(), 60_000);
        let flow = Flow {
            fetcher: Plain,
            payer: payer.clone(),
            guard: g.clone(),
            pending: test_pending(dir.path(), &g),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(10),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: || 1,
        };
        let real = flow.pay_and_fetch(get(URL)).await.unwrap();
        let dry = flow.dry_run(get(URL)).await.unwrap();
        assert_eq!(dry.response, real);
        assert_eq!(dry.verdict, None);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    /// The checks before any request and the challenge parsing are the same as pay_and_fetch's.
    #[tokio::test]
    async fn a_dry_run_refuses_what_pay_and_fetch_refuses_before_paying() {
        let (_d, merchant, payer, flow) = setup("bm90IGpzb24=".into(), 1, false, 60_000);
        let err = flow.dry_run(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "unsupported_challenge");
        let err = flow
            .dry_run(get("https://nobody.example.net/x"))
            .await
            .unwrap_err();
        assert_eq!(err.code, "merchant_not_allowed");
        let err = flow
            .dry_run(get("http://api.example.com/x"))
            .await
            .unwrap_err();
        assert_eq!(err.code, "invalid_request");
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 1);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    // #36, ADR-0029: a refusal of the payment stage carries one sentence and its code's pair
    // whatever rule refused (payee pin, per-call cap, domain price cap, rate limit, domain
    // budget, daily budget), so the agent learns no more than the code; the two price caps and
    // the two budgets are one answer each, field for field (I-143).
    #[tokio::test]
    async fn policy_refusals_carry_only_what_their_code_says() {
        const SENTENCE: &str = "payment refused by the operator's spending policy";
        const TOP: &str =
            "max_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10";
        let attacker = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        fn with_policy(pay_to: &str, top: &str, domain: &str, amount: &str) -> Setup {
            let (dir, merchant, payer, flow) =
                setup(challenge(pay_to, amount, json!({})), 1, false, 60_000);
            let policy = Policy::from_toml(
                &format!("network = \"testnet\"\n{top}\nmax_fee_zats = 12345\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\n{domain}\n"),
                "testnet",
            )
            .unwrap();
            let sub = dir.path().join("p");
            std::fs::create_dir(&sub).unwrap();
            let ledger = Ledger::create(
                &sub.join(LEDGER_FILE),
                LedgerKey::derive(&[5u8; 64]).unwrap(),
                1,
            )
            .unwrap();
            let guard = Arc::new(Mutex::new(
                Guard::new(policy, ledger)
                    .with_observed_spends(vec![])
                    .with_chain_view(CHAIN_VIEW),
            ));
            (dir, merchant, payer, Flow { guard, ..flow })
        }
        // (rule, payee asked, top of the policy, domain section, price asked, paid calls
        // before, code)
        let cases: &[(&str, &str, &str, &str, &str, usize, &str)] = &[
            ("payee pin", attacker, TOP, "max_price_zats = 60000", "50000", 0, "payee_mismatch"),
            ("per-call cap", PAY_TO, TOP, "max_price_zats = 100000", "100001", 0, "price_not_allowed"),
            ("domain price cap", PAY_TO, TOP, "max_price_zats = 60000", "60001", 0, "price_not_allowed"),
            (
                "rate limit",
                PAY_TO,
                "max_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 1",
                "max_price_zats = 60000",
                "50000",
                1,
                "rate_limited",
            ),
            (
                "domain budget",
                PAY_TO,
                TOP,
                "max_price_zats = 60000\ndaily_budget_zats = 70000",
                "50000",
                1,
                "budget_exhausted",
            ),
            (
                "daily budget",
                PAY_TO,
                "max_per_call_zats = 60000\ndaily_budget_zats = 70000\nmax_payments_per_minute = 10",
                "max_price_zats = 60000",
                "50000",
                1,
                "budget_exhausted",
            ),
        ];
        let mut refusals = Vec::new();
        for (rule, pay_to, top, domain, amount, before, code) in cases {
            let (_d, _m, payer, flow) = with_policy(pay_to, top, domain, amount);
            for _ in 0..*before {
                flow.pay_and_fetch(get(URL)).await.unwrap();
            }
            let e = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(payer.calls.load(Ordering::SeqCst), *before, "{rule}");
            assert_eq!(e.code, *code, "{rule}");
            assert_eq!(e.message, SENTENCE, "{rule}");
            assert_eq!(
                e.contract,
                crate::errors::default_contract(e.code),
                "{rule}"
            );
            assert_eq!(e.txid, None, "{rule}");
            refusals.push(e);
        }
        assert_eq!(
            refusals[1], refusals[2],
            "the two price caps are one answer"
        );
        assert_eq!(refusals[4], refusals[5], "the two budgets are one answer");
        for e in &refusals[..3] {
            assert_eq!(e.contract, NEEDS_OPERATOR, "{}", e.code);
        }
    }

    #[tokio::test]
    async fn inflated_price_is_refused_before_paying() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "90000", json!({})), 1, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "price_not_allowed");
        assert!(
            !err.message.contains("90000") && !err.message.contains("60000"),
            "agent must not learn caps"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    // #200: a domain scoped to some paths and methods is fetched and paid only there. Anything
    // else is refused before any request leaves, with the same code as an unlisted domain.
    #[tokio::test]
    async fn a_request_outside_the_domains_paths_or_methods_is_never_sent() {
        let text = format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\nmax_fee_zats = 12345\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\npaths = [\"/report\"]\nmethods = [\"GET\"]\n");
        let policy = Policy::from_toml(&text, "testnet").unwrap();
        let (_d, merchant, payer, flow) =
            setup_with(challenge(PAY_TO, "50000", json!({})), 1, false, policy);
        let outside = [
            get("https://api.example.com/free"),
            get("https://api.example.com/reports"),
            get("https://api.example.com/report/.\t./free"),
            get("https://api.example.com/report/%2e%2e/free"),
            get("https://api.example.com/report/..;/free"),
            get("https://api.example.com?report"),
            post(URL),
            HttpRequest {
                method: "DELETE".into(),
                ..get(URL)
            },
        ];
        for req in outside {
            let what = format!("{} {}", req.method, req.url);
            let err = flow.pay_and_fetch(req.clone()).await.unwrap_err();
            assert_eq!(err.code, "merchant_not_allowed", "{what}");
            let err = flow.dry_run(req).await.unwrap_err();
            assert_eq!(err.code, "merchant_not_allowed", "dry run: {what}");
        }
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0, "nothing sent");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        let out = flow
            .pay_and_fetch(get(&format!("{URL}?year=2026")))
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unlisted_merchant_is_refused() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        let err = flow
            .pay_and_fetch(get("https://other.example.com/x"))
            .await
            .unwrap_err();
        assert_eq!(err.code, "merchant_not_allowed");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn wallet_failure_releases_reservation() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, true, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(
            (err.contract.retryable, err.contract.owner_action),
            (true, true),
            "not sent: may clear by itself, else the operator looks"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            flow.guard.lock().unwrap().usage(1_800_000_000).total,
            0,
            "failed payment must not count"
        );
    }

    #[tokio::test]
    async fn non_402_is_passed_through_without_payment() {
        struct Plain;
        #[async_trait]
        impl Fetcher for Plain {
            async fn fetch(&self, _r: &HttpRequest) -> Result<HttpResponse, FetchError> {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"free".to_vec(),
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let payer = Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            payees: Mutex::new(vec![]),
            fee_ceilings: Mutex::new(vec![]),
            fail: false,
        });
        let g = guard(dir.path(), 60_000);
        let flow = Flow {
            fetcher: Plain,
            payer: payer.clone(),
            guard: g.clone(),
            pending: test_pending(dir.path(), &g),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(10),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: || 1,
        };
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!((out.status, out.payment), (200, None));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn plain_http_and_unsupported_challenges_are_refused() {
        let (_d, _m, payer, flow) = setup("bm90IGpzb24=".into(), 1, false, 60_000);
        assert_eq!(
            flow.pay_and_fetch(get("http://api.example.com/x"))
                .await
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            flow.pay_and_fetch(get(URL)).await.unwrap_err().code,
            "unsupported_challenge"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn agent_cannot_inject_payment_headers() {
        let (_d, merchant, _p, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let mut req = get(URL);
        req.headers
            .push((HEADER_PAYMENT_SIGNATURE.into(), "forged".into()));
        let _ = flow.pay_and_fetch(req).await.unwrap();
        assert!(merchant
            .seen_signatures
            .lock()
            .unwrap()
            .iter()
            .all(|s| s != "forged"));
    }

    /// A wallet that blocks mid-payment until the test lets it finish (with `outcome`), so a
    /// shutdown can arrive while the reservation is open.
    struct SlowPayer {
        started: tokio::sync::Notify,
        finish: tokio::sync::Notify,
        outcome: Result<String, PayError>,
    }

    #[async_trait]
    impl Payer for Arc<SlowPayer> {
        async fn pay(
            &self,
            _: &str,
            _: u64,
            _: Option<String>,
            _: u64,
        ) -> Result<String, PayError> {
            self.started.notify_one();
            self.finish.notified().await;
            self.outcome.clone()
        }
    }

    type SlowSetup = (
        tempfile::TempDir,
        Arc<SlowPayer>,
        Arc<Flow<Arc<FakeMerchant>, Arc<SlowPayer>>>,
    );

    fn slow_setup(outcome: Result<String, PayError>) -> SlowSetup {
        let (dir, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let payer = Arc::new(SlowPayer {
            started: tokio::sync::Notify::new(),
            finish: tokio::sync::Notify::new(),
            outcome,
        });
        let flow = Arc::new(Flow {
            fetcher: merchant,
            payer: payer.clone(),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        });
        (dir, payer, flow)
    }

    // Issue #22 (a): shutdown waits for a payment in flight and lets it commit.
    #[tokio::test]
    async fn shutdown_waits_for_an_in_flight_payment_to_settle() {
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        assert_eq!(flow.gate.in_flight(), 1);

        let (wallet_task, _stopped) = wallet_stub();
        let mut closing = tokio::spawn({
            let flow = flow.clone();
            async move {
                crate::service::shutdown_answering(
                    &flow.gate,
                    &crate::ipc::Control::daemon(),
                    &flow.guard,
                    Duration::from_secs(5),
                    wallet_task,
                )
                .await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut closing)
                .await
                .is_err(),
            "shutdown must wait for the payment"
        );
        payer.finish.notify_one();

        assert!(closing.await.unwrap(), "settled within the limit");
        // The payment finished and is kept; no new send starts after the signal.
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        let g = flow.guard.lock().unwrap();
        assert_eq!(g.usage(1_800_000_000).total, 50_000 + CEILING);
        // Settled: a fresh instance has nothing stale to reconcile.
        assert_eq!(g.open_reservations(), Vec::<u64>::new());
    }

    #[tokio::test]
    async fn no_payment_starts_once_shutdown_began() {
        let (_d, _payer, flow) = slow_setup(Ok(TXID.into()));
        assert!(flow.gate.close_and_wait(Duration::from_millis(10)).await);
        // Bounded: if the gate let it through, the slow wallet would block it forever.
        let err = tokio::time::timeout(Duration::from_secs(2), flow.pay_and_fetch(get(URL)))
            .await
            .expect("refused without reaching the wallet")
            .unwrap_err();
        assert_eq!(err.code, "unavailable");
        let g = flow.guard.lock().unwrap();
        assert_eq!(
            g.usage(1_800_000_000).payments_last_minute,
            0,
            "nothing reserved"
        );
        assert_eq!(flow.gate.in_flight(), 0);
    }

    // Issue #22 (d): the wait is bounded; the payment's reservation stays open (counting), and
    // the next start can settle it.
    #[tokio::test]
    async fn shutdown_timeout_leaves_the_reservation_open_and_counting() {
        let (d, payer, flow) = slow_setup(Ok(TXID.into()));
        // The daemon records its wallet database before the agent API exists (ADR-0032).
        flow.guard
            .lock()
            .unwrap()
            .record_wallet_database(Some("wallet-db"), 1_700_000_000)
            .unwrap();
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        assert!(!flow.gate.close_and_wait(Duration::from_millis(20)).await);
        let id = {
            let g = flow.guard.lock().unwrap();
            assert_eq!(
                g.usage(1_800_000_000).total,
                50_000 + CEILING,
                "still counts"
            );
            match g.open_reservations().as_slice() {
                [id] => *id,
                other => panic!("expected one open reservation, got {other:?}"),
            }
        };

        // The process exits: the payment task dies with it. The next start opens an intact
        // ledger and settles the reservation (here the wallet never built it).
        task.abort();
        let _ = task.await;
        drop(flow);
        let ledger = Ledger::open(
            &d.path().join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
        )
        .expect("the ledger left by the timed-out shutdown verifies");
        let mut next = Guard::new(policy(60_000), ledger)
            .with_observed_spends(vec![])
            .with_chain_view(CHAIN_VIEW);
        let later = 1_800_003_600;
        let window = zenvoy_guard::WalletWindow {
            since: later - 86_400,
            spends: vec![],
            database: Some("wallet-db".into()),
        };
        let report = next.reconcile_stale(&window, later, later).unwrap();
        assert_eq!(report.released, vec![id]);
        assert!(next.open_reservations().is_empty());
    }

    // The daemon's shutdown sequence keeps the wallet task alive until the payment settles.
    #[tokio::test]
    async fn shutdown_stops_the_wallet_task_only_after_payments_settle() {
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        let (wallet_task, mut stopped) = wallet_stub();
        let shutdown = tokio::spawn({
            let flow = flow.clone();
            async move {
                crate::service::shutdown_answering(
                    &flow.gate,
                    &crate::ipc::Control::daemon(),
                    &flow.guard,
                    Duration::from_secs(5),
                    wallet_task,
                )
                .await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut stopped)
                .await
                .is_err(),
            "wallet task must keep running while a payment is in flight"
        );
        payer.finish.notify_one();
        assert!(shutdown.await.unwrap());
        assert!(stopped.await.is_err(), "wallet task stopped after the wait");
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.txid.as_deref(), Some(TXID), "paid and kept");
        assert!(flow.guard.lock().unwrap().open_reservations().is_empty());
    }

    // ---- Shutdown answers (ADR-0030, shutdown) ----

    /// Delays the merchant's answers: `unpaid` for a request without a proof, `paid` for one
    /// with it. `sent` is notified when a request has reached the merchant.
    struct Delayed {
        inner: Arc<FakeMerchant>,
        unpaid: Duration,
        paid: Duration,
        sent: tokio::sync::Notify,
    }

    #[async_trait]
    impl Fetcher for Arc<Delayed> {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            let has_proof = req
                .headers
                .iter()
                .any(|(k, _)| k == HEADER_PAYMENT_SIGNATURE);
            self.sent.notify_one();
            tokio::time::sleep(if has_proof { self.paid } else { self.unpaid }).await;
            self.inner.fetch(req).await
        }
    }

    type DelayedFlow = Arc<Flow<Arc<Delayed>, Arc<FakePayer>>>;

    /// A flow whose merchant answers after the given delays and accepts the first paid request
    /// (`accept_after` 1) or never (`accept_after` 10 000).
    fn delayed_setup(
        accept_after: usize,
        unpaid: Duration,
        paid: Duration,
        retry_interval: Duration,
    ) -> (tempfile::TempDir, Arc<Delayed>, DelayedFlow) {
        let (dir, merchant, payer, flow) = setup(
            challenge(PAY_TO, "50000", json!({})),
            accept_after,
            false,
            60_000,
        );
        let delayed = Arc::new(Delayed {
            inner: merchant,
            unpaid,
            paid,
            sent: tokio::sync::Notify::new(),
        });
        let mut config = flow.config;
        config.max_wait = Duration::from_secs(60);
        config.retry_interval = retry_interval;
        let flow = Arc::new(Flow {
            fetcher: delayed.clone(),
            payer,
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config,
            now: flow.now,
        });
        (dir, delayed, flow)
    }

    fn assert_never_retryable(e: &AgentError) {
        assert!(
            !e.contract.retryable,
            "{}: a call whose payment may exist is never told to retry as is",
            e.code
        );
    }

    #[tokio::test]
    async fn a_call_in_the_pay_step_never_gets_a_retryable_answer() {
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        // The pay-step wait expires with the payment still open, then the drain limit.
        flow.gate.begin_shutdown();
        assert!(!flow.gate.close_and_wait(Duration::from_millis(30)).await);
        flow.gate.cut_calls();
        let err = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("answered at the cut")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(err.contract, NEEDS_OPERATOR);
        assert_never_retryable(&err);
        assert!(err.txid.is_none());
    }

    #[tokio::test]
    async fn the_signal_does_not_interrupt_the_pay_step() {
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        flow.gate.begin_shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished(), "the pay step runs on");
        payer.finish.notify_one();
        let err = task.await.unwrap().unwrap_err();
        // Paid, recorded, and no new send starts after the signal.
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert!(err.message.contains("until it expires"), "{}", err.message);
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
        assert_eq!(flow.pending.store().len(), 1, "the payment is kept");
    }

    #[tokio::test]
    async fn shutdown_answers_a_call_in_the_retry_sleep_with_not_accepted_and_the_txid() {
        let (_d, merchant, flow) = delayed_setup(
            10_000,
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_secs(300),
        );
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(post(URL)).await }
        });
        // The unpaid request, then the paid one: the call is now in its retry sleep.
        merchant.sent.notified().await;
        merchant.sent.notified().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!task.is_finished());
        flow.gate.begin_shutdown();
        let err = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the sleep ends at once")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
        assert!(err.message.contains("until it expires"), "{}", err.message);
        assert_eq!(
            merchant.inner.paid_requests.load(Ordering::SeqCst),
            1,
            "no new send after the signal"
        );
    }

    #[tokio::test]
    async fn the_shutdown_answer_needs_the_operator_when_the_entry_is_not_on_disk() {
        let (_d, merchant, flow) = delayed_setup(
            10_000,
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_secs(300),
        );
        crate::pending::fail_next_write();
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(post(URL)).await }
        });
        merchant.sent.notified().await;
        merchant.sent.notified().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        flow.gate.begin_shutdown();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, NEEDS_OPERATOR, "degraded store: not on disk");
    }

    /// A stand-in for the wallet task: alive until aborted, and the receiver resolves (with an
    /// error) once it is gone.
    fn wallet_stub() -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (alive, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _alive = alive;
            std::future::pending::<()>().await;
        });
        (task, stopped)
    }

    #[tokio::test]
    async fn a_signal_set_while_the_paid_send_is_out_is_seen_when_it_comes_back() {
        // GET, so the call would poll: the merchant answers 402 (not yet) after the signal was
        // set, and the call must see it then, not sleep a whole retry interval first.
        let (_d, merchant, flow) = delayed_setup(
            10_000,
            Duration::ZERO,
            Duration::from_millis(200),
            Duration::from_secs(300),
        );
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        merchant.sent.notified().await;
        merchant.sent.notified().await;
        flow.gate.begin_shutdown();
        let err = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the level was seen, no sleep of 300 s")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(merchant.inner.paid_requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_call_that_finds_a_recorded_entry_after_the_signal_sends_nothing() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let first = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(first.txid.as_deref(), Some(TXID));
        let sent = merchant.paid_requests.load(Ordering::SeqCst);
        flow.gate.begin_shutdown();
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
        assert!(err.message.contains("until it expires"), "{}", err.message);
        assert_eq!(
            merchant.paid_requests.load(Ordering::SeqCst),
            sent,
            "the stored proof is not presented to the merchant once the daemon stops"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "not paid again");
    }

    /// What the daemon's connection handler does with a line, for the shutdown test below.
    struct CallHandler(Arc<Flow<Arc<FakeMerchant>, Arc<SlowPayer>>>);

    impl crate::ipc::Handler for CallHandler {
        fn handle_line(
            &self,
            _line: &str,
        ) -> impl std::future::Future<Output = serde_json::Value> + Send {
            let flow = self.0.clone();
            async move {
                match flow.pay_and_fetch(get(URL)).await {
                    Ok(_) => json!({ "ok": true }),
                    Err(e) => crate::ipc::error_response(serde_json::Value::Null, &e),
                }
            }
        }
    }

    // The production sequence (`service::shutdown_answering`) on a real connection: the call in
    // its pay step is not cut by the signal, the pay-step wait runs out, the drain runs to its
    // last fifth, then the call is answered and only then the wallet task stops.
    #[tokio::test]
    async fn the_shutdown_sequence_answers_a_call_in_the_pay_step_in_the_documented_order() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let control = crate::ipc::Control::daemon();
        let gate = crate::ipc::Gate::with_control(
            Arc::new(CallHandler(flow.clone())),
            crate::ipc::LIMITS,
            control.clone(),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        gate.admit(server);
        let (rd, mut wr) = tokio::io::split(client);
        let mut rd = tokio::io::BufReader::new(rd);
        wr.write_all(b"{\"method\":\"pay_and_fetch\"}\n")
            .await
            .unwrap();
        payer.started.notified().await; // in the pay step, and it never finishes

        let (wallet_task, mut stopped) = wallet_stub();
        let wait = Duration::from_millis(250); // drain 250 ms, grace 50 ms: the cut at 450 ms
        let begun = Instant::now();
        let shutdown = tokio::spawn({
            let flow = flow.clone();
            async move {
                crate::service::shutdown_answering(
                    &flow.gate,
                    &control,
                    &flow.guard,
                    wait,
                    wallet_task,
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(1), &mut stopped)
                .await
                .is_err(),
            "the wallet task runs while the pay step does"
        );
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), rd.read_line(&mut line))
            .await
            .expect("answered before the process exits")
            .unwrap();
        let answered_at = begun.elapsed();
        let answer: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(answer["error"]["code"], "payment_failed");
        assert_eq!(answer["error"]["retryable"], false);
        assert_eq!(answer["error"]["owner_action"], true);
        assert!(answer["error"]
            .get("txid")
            .is_none_or(serde_json::Value::is_null));
        assert!(
            answered_at >= Duration::from_millis(440),
            "not before the pay-step wait (250 ms) and the first four fifths of the drain (200 ms): {answered_at:?}"
        );
        let settled = tokio::time::timeout(Duration::from_secs(2), shutdown)
            .await
            .expect("the sequence ends within the grace")
            .unwrap();
        assert!(!settled, "the pay-step wait expired");
        let total = begun.elapsed();
        assert!(
            total < Duration::from_millis(1200),
            "wait + drain, not more: {total:?}"
        );
        assert!(stopped.await.is_err(), "the wallet task stopped last");
    }

    #[tokio::test]
    async fn a_paid_request_on_the_wire_finishes_during_shutdown() {
        let (_d, merchant, flow) = delayed_setup(
            1,
            Duration::ZERO,
            Duration::from_millis(200),
            Duration::from_millis(1),
        );
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        merchant.sent.notified().await; // unpaid
        merchant.sent.notified().await; // paid, now on the wire
        tokio::time::sleep(Duration::from_millis(50)).await;
        flow.gate.begin_shutdown();
        let out = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("within the drain limit")
            .unwrap()
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.payment.unwrap().txid, TXID);
        assert_eq!(
            flow.pending.store().len(),
            0,
            "delivered: the entry is removed"
        );
    }

    #[tokio::test]
    async fn a_paid_request_still_open_at_the_cut_gets_not_accepted_with_the_txid() {
        let (_d, merchant, flow) = delayed_setup(
            1,
            Duration::ZERO,
            Duration::from_secs(300),
            Duration::from_millis(1),
        );
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        merchant.sent.notified().await;
        merchant.sent.notified().await;
        flow.gate.begin_shutdown();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !task.is_finished(),
            "the send on the wire is not cut by the signal"
        );
        flow.gate.cut_calls();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
    }

    #[tokio::test]
    async fn a_call_before_the_pay_step_is_answered_unavailable_at_the_cut() {
        let (_d, _merchant, flow) = delayed_setup(
            1,
            Duration::from_secs(300),
            Duration::ZERO,
            Duration::from_millis(1),
        );
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        flow.gate.begin_shutdown();
        flow.gate.cut_calls();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, "unavailable");
        assert_eq!(err.contract, default_contract("unavailable"));
    }

    // A broadcast error does not prove the payment never left: keep counting it.
    #[tokio::test]
    async fn an_uncertain_payment_failure_keeps_the_reservation_open() {
        let (_d, payer, flow) = slow_setup(Err(PayError::MaybeSent {
            txid: None,
            detail: "broadcast timed out".into(),
        }));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        payer.finish.notify_one();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, "payment_failed");
        let g = flow.guard.lock().unwrap();
        assert_eq!(g.open_reservations().len(), 1);
        assert_eq!(g.usage(1_800_000_000).total, 50_000 + CEILING);
        assert_eq!(flow.gate.in_flight(), 0);
    }

    type PayCall = (String, u64, Option<String>, u64);

    /// A wallet returning a fixed outcome, recording what it was asked to pay.
    struct FixedPayer(
        Result<String, PayError>,
        AtomicUsize,
        Mutex<Option<PayCall>>,
    );

    impl FixedPayer {
        fn new(outcome: Result<String, PayError>) -> Self {
            Self(outcome, AtomicUsize::new(0), Mutex::new(None))
        }
    }

    #[async_trait]
    impl Payer for FixedPayer {
        async fn pay(
            &self,
            to: &str,
            zats: u64,
            memo: Option<String>,
            max_fee_zats: u64,
        ) -> Result<String, PayError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            *self.2.lock().unwrap() = Some((to.to_string(), zats, memo, max_fee_zats));
            self.0.clone()
        }
    }

    fn operator_intent(amount: u64) -> SpendIntent<'static> {
        SpendIntent {
            https: true,
            host: "api.example.com",
            resource: "/r",
            method: None,
            pay_to: PAY_TO,
            amount_zats: amount,
        }
    }

    // The operator `send` command and the agent flow share `reserve_pay_settle`; these pin
    // its settlement rules without the HTTP flow around it.
    #[tokio::test]
    async fn the_shared_spend_path_settles_each_outcome_once() {
        let now: fn() -> u64 = || 1_800_000_000;
        let dir = tempfile::tempdir().unwrap();
        let g = guard(dir.path(), 60_000);

        let paid = FixedPayer::new(Ok(TXID.into()));
        let result =
            reserve_pay_settle(&g, &paid, &operator_intent(10_000), Some("m".into()), now).await;
        let id = result.as_ref().map(|p| p.id).unwrap();
        assert!(
            g.lock().unwrap().is_reserve(id.get()),
            "Paid carries the id of the reservation it was made under"
        );
        assert_eq!(
            result,
            Ok(Paid {
                id,
                txid: TXID.to_string(),
                recorded: true
            })
        );
        assert_eq!(
            paid.2.lock().unwrap().clone(),
            Some((PAY_TO.to_string(), 10_000, Some("m".to_string()), CEILING)),
            "the wallet pays exactly what the guard approved, under the ceiling the guard reserved"
        );

        let not_sent = FixedPayer::new(Err(PayError::NotSent("no funds".into())));
        assert_eq!(
            reserve_pay_settle(&g, &not_sent, &operator_intent(20_000), None, now).await,
            Err(SpendError::NotSent("no funds".into()))
        );

        let maybe = FixedPayer::new(Err(PayError::MaybeSent {
            txid: None,
            detail: "timeout".into(),
        }));
        let err = reserve_pay_settle(&g, &maybe, &operator_intent(30_000), None, now)
            .await
            .unwrap_err();
        let SpendError::MaybeSent { id, .. } = err else {
            panic!("expected MaybeSent, got {err:?}");
        };

        {
            let gg = g.lock().unwrap();
            assert_eq!(
                gg.open_reservations(),
                vec![id.get()],
                "only the uncertain one stays open"
            );
            assert_eq!(
                gg.usage(now()).total,
                40_000 + 2 * CEILING,
                "paid + uncertain count; not-sent does not"
            );
        }
        // The ledger records the txid the wallet returned.
        drop(g);
        let ledger = Ledger::open(
            &dir.path().join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
        )
        .unwrap();
        let txids: Vec<&str> = ledger
            .events()
            .iter()
            .filter_map(|e| match e {
                zenvoy_guard::Event::Commit { txid, .. } => Some(txid.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(txids, vec![TXID]);
    }

    #[tokio::test]
    async fn the_shared_spend_path_never_calls_the_wallet_on_a_denial() {
        let now: fn() -> u64 = || 1_800_000_000;
        let dir = tempfile::tempdir().unwrap();
        let g = guard(dir.path(), 60_000);
        let payer = FixedPayer::new(Ok(TXID.into()));
        let err = reserve_pay_settle(&g, &payer, &operator_intent(60_001), None, now)
            .await
            .unwrap_err();
        assert!(matches!(err, SpendError::Denied(_)), "{err:?}");
        assert_eq!(payer.1.load(Ordering::SeqCst), 0);
        assert!(g.lock().unwrap().open_reservations().is_empty());
    }

    /// A wallet that makes the ledger unwritable while it pays, then returns `outcome`.
    struct LedgerBreakingPayer {
        ledger: std::path::PathBuf,
        outcome: Result<String, PayError>,
    }

    #[async_trait]
    impl Payer for LedgerBreakingPayer {
        async fn pay(
            &self,
            _: &str,
            _: u64,
            _: Option<String>,
            _: u64,
        ) -> Result<String, PayError> {
            std::fs::remove_file(&self.ledger).unwrap();
            self.outcome.clone()
        }
    }

    // Money moved but the commit could not be written: the txid is still returned, flagged
    // unrecorded, and the reservation stays open and counting for reconciliation.
    #[tokio::test]
    async fn an_unrecorded_commit_still_returns_the_txid_and_keeps_counting() {
        let now: fn() -> u64 = || 1_800_000_000;
        let dir = tempfile::tempdir().unwrap();
        let g = guard(dir.path(), 60_000);
        let payer = LedgerBreakingPayer {
            ledger: dir.path().join(LEDGER_FILE),
            outcome: Ok(TXID.into()),
        };
        let paid = reserve_pay_settle(&g, &payer, &operator_intent(10_000), None, now)
            .await
            .unwrap();
        assert_eq!((paid.txid.as_str(), paid.recorded), (TXID, false));
        let gg = g.lock().unwrap();
        assert_eq!(gg.open_reservations().len(), 1);
        assert_eq!(gg.usage(now()).total, 10_000 + CEILING);
    }

    #[tokio::test]
    async fn an_unrecorded_release_keeps_the_reservation_counting() {
        let now: fn() -> u64 = || 1_800_000_000;
        let dir = tempfile::tempdir().unwrap();
        let g = guard(dir.path(), 60_000);
        let payer = LedgerBreakingPayer {
            ledger: dir.path().join(LEDGER_FILE),
            outcome: Err(PayError::NotSent("no funds".into())),
        };
        let err = reserve_pay_settle(&g, &payer, &operator_intent(10_000), None, now)
            .await
            .unwrap_err();
        assert_eq!(err, SpendError::NotSent("no funds".into()));
        let gg = g.lock().unwrap();
        assert_eq!(gg.open_reservations().len(), 1);
        assert_eq!(gg.usage(now()).total, 10_000 + CEILING);
    }

    use crate::redact::test_logs::{
        start_logs, tags_outside_txid, thread_logs, without_timestamps_and_tags,
    };

    // #79, I-167: a refused dry run leaves the operator a warn line with the same denial
    // detail a real refusal logs ("guard denied payment"), and still no ledger line.
    #[tokio::test]
    async fn a_refused_dry_run_logs_the_denial_detail_at_warn() {
        start_logs();
        crate::redact::reveal_on_this_thread(true);
        let attacker = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        let (d, _m, _p, flow) = setup(challenge(attacker, "50000", json!({})), 1, false, 60_000);
        let before = ledger_text(d.path());
        let out = flow.dry_run(get(URL)).await.unwrap();
        assert_eq!(out.verdict.unwrap().code, Some("payee_mismatch"));
        let detail = zenvoy_guard::Denial::PayToMismatch {
            host: "api.example.com".into(),
        }
        .to_string();
        let text = thread_logs();
        let line = text
            .lines()
            .find(|l| l.contains("dry run") && l.contains("WARN"))
            .unwrap_or_else(|| panic!("no warn line for the refused dry run: {text}"));
        assert!(line.contains(&clip(&detail).to_string()), "{line}");
        assert_eq!(ledger_text(d.path()), before, "still no ledger line");
    }

    // #21/ADR-0017: agent-, merchant- and wallet-supplied text reaches the log clipped and
    // escaped on the shared spend path too (it moved there from Flow::pay).
    #[tokio::test]
    async fn the_shared_spend_path_clips_supplied_log_fields() {
        start_logs();
        // The clipping applies to the text the operator asked to see.
        crate::redact::reveal_on_this_thread(true);
        let now: fn() -> u64 = || 1_800_000_000;
        let dir = tempfile::tempdir().unwrap();
        let g = guard(dir.path(), 60_000);
        const MARK: &str = "zv-clip-test";
        let forged = "\n2026-11-12T00:00:00Z  INFO zenvoyd: payment broadcast";
        let huge_host = format!("{MARK}{}{}.com", forged, "a".repeat(4096));
        let denied = SpendIntent {
            host: &huge_host,
            ..operator_intent(1_000)
        };
        let payer = FixedPayer::new(Ok(TXID.into()));
        assert!(reserve_pay_settle(&g, &payer, &denied, None, now)
            .await
            .is_err());
        let detail = format!("{MARK}{}{}", forged, "b".repeat(4096));
        let failing = FixedPayer::new(Err(PayError::NotSent(detail.clone())));
        let _ = reserve_pay_settle(&g, &failing, &operator_intent(1_000), None, now).await;
        let uncertain = FixedPayer::new(Err(PayError::MaybeSent { txid: None, detail }));
        let _ = reserve_pay_settle(&g, &uncertain, &operator_intent(1_000), None, now).await;

        let text = thread_logs();
        let ours: Vec<&str> = text.lines().filter(|l| l.contains(MARK)).collect();
        assert!(
            ours.iter().any(|l| l.contains("guard denied payment")),
            "{text}"
        );
        assert!(
            ours.iter()
                .any(|l| l.contains("payment failed; releasing reservation")),
            "{text}"
        );
        assert!(
            ours.iter().any(|l| l.contains("payment outcome unknown")),
            "{text}"
        );
        for line in &ours {
            assert!(
                line.len() < 2 * LOG_FIELD_MAX + 400,
                "unclipped line: {} bytes",
                line.len()
            );
        }
        assert!(
            !text.lines().any(|l| l.starts_with("2026-11-12T00:00:00Z")),
            "a supplied newline forged a log line"
        );
    }

    // I-108: the daemon makes no request for an agent before the guard has said the host
    // may be used at all (kill switch off, valid name, in the allowlist).
    #[tokio::test]
    async fn a_host_outside_the_allowlist_gets_no_request() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        for url in [
            "https://other.example.com/x",
            "https://api.example.com:8443/x",
            "https://api.example.com.evil.test/x",
            "https://[::1]/x",
        ] {
            let err = flow.pay_and_fetch(get(url)).await.unwrap_err();
            assert!(
                matches!(err.code, "merchant_not_allowed" | "invalid_request"),
                "{url}: {err:?}"
            );
        }
        assert_eq!(
            merchant.fetches.load(Ordering::SeqCst),
            0,
            "no request was made"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        // The pre-check records nothing: an agent cannot grow the ledger with it.
        assert_eq!(flow.guard.lock().unwrap().usage(1_800_000_000).total, 0);
    }

    #[tokio::test]
    async fn a_paused_daemon_makes_no_request() {
        let (_d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        flow.guard
            .lock()
            .unwrap()
            .pause("test", 1_800_000_000)
            .unwrap();
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "paused");
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0);
    }

    // #186: paused for a wallet spend the guard did not authorise, the agent's answer is the
    // plain `paused`: neither the reason nor anything about the spend reaches it.
    #[tokio::test]
    async fn an_unmatched_spend_pause_answers_the_agent_plain_paused() {
        let (_d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        flow.guard
            .lock()
            .unwrap()
            .pause(zenvoy_guard::UNMATCHED_PAUSE_REASON, 1_800_000_000)
            .unwrap();
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        let wire = crate::ipc::error_response(json!(1), &err).to_string();
        assert_eq!(err.code, "paused");
        assert!(err.txid.is_none());
        for leak in [
            zenvoy_guard::UNMATCHED_PAUSE_REASON,
            "wallet",
            "spend",
            "authoris",
        ] {
            assert!(!wire.contains(leak), "{leak} in {wire}");
        }
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0);
    }

    /// [`policy`] with `expires_at` at the flow's clock (`1_800_000_000`), so it has expired
    /// for every request the test flows make (#183).
    fn expired_policy() -> Policy {
        Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\nmax_fee_zats = 12345\nexpires_at = 2027-01-15T08:00:00Z\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"),
            "testnet",
        )
        .unwrap()
    }

    // #183: an expired policy answers `policy_expired` before any request leaves, pays
    // nothing, and the flow keeps serving: the next call gets the same answer.
    #[tokio::test]
    async fn an_expired_policy_makes_no_request_and_pays_nothing() {
        let (d, merchant, payer, mut flow) =
            setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        drop(flow.guard);
        let ledger = Ledger::open(
            &d.path().join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
        )
        .unwrap();
        flow.guard = Arc::new(Mutex::new(
            Guard::new(expired_policy(), ledger)
                .with_observed_spends(vec![])
                .with_chain_view(CHAIN_VIEW),
        ));
        for _ in 0..2 {
            let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(err.code, "policy_expired");
            assert_eq!(err.txid, None);
        }
        let err = flow
            .pay_and_fetch(get("https://other.example.com/x"))
            .await
            .unwrap_err();
        assert_eq!(err.code, "merchant_not_allowed");
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    // An address literal is never a merchant name, even if a policy lists one.
    #[tokio::test]
    async fn an_ip_literal_host_gets_no_request_even_when_listed() {
        let (_d, merchant, _payer, mut flow) =
            setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\nmax_fee_zats = 12345\n\n[domains.\"127.0.0.1\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"),
            "testnet",
        )
        .unwrap();
        let ledger = Ledger::create(
            &dir.path().join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
            1,
        )
        .unwrap();
        flow.guard = Arc::new(Mutex::new(
            Guard::new(policy, ledger)
                .with_observed_spends(vec![])
                .with_chain_view(CHAIN_VIEW),
        ));
        for url in [
            "https://127.0.0.1/x",
            "https://127.1/x",
            "https://2130706433/x",
        ] {
            let err = flow.pay_and_fetch(get(url)).await.unwrap_err();
            assert_eq!(err.code, "invalid_request", "{url}");
        }
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0);
    }

    // I-053: a merchant that issues a fresh nonce with every challenge is paid once, not
    // once per call: the pending payment is found by request, body and payee, not by challenge
    // bytes, and the original proof is sent again.
    #[tokio::test]
    async fn a_rotating_nonce_merchant_is_paid_once_across_calls() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        merchant.rotate_nonce.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(err.code, "not_accepted");
            assert_eq!(err.txid.as_deref(), Some(TXID));
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        let sigs = merchant.seen_signatures.lock().unwrap();
        assert!(
            sigs.windows(2).all(|w| w[0] == w[1]),
            "the proof of the original payment is reused"
        );
    }

    // A merchant that quotes a slightly different amount with every challenge is still asked
    // for one payment per request: the amount is not part of what identifies it.
    #[tokio::test]
    async fn a_merchant_that_changes_its_price_is_paid_once_across_calls() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        merchant.rotate_price.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(err.code, "not_accepted");
            assert_eq!(err.txid.as_deref(), Some(TXID));
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        let sigs = merchant.seen_signatures.lock().unwrap();
        assert!(
            sigs.windows(2).all(|w| w[0] == w[1]),
            "the proof of the original payment, with its original amount, is reused"
        );
    }

    #[tokio::test]
    async fn a_different_payee_or_method_is_a_different_payment() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(get(URL)).await;
        let _ = flow.pay_and_fetch(post(URL)).await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2, "method differs");
        let other = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        *merchant.challenge_override.lock().unwrap() = Some(challenge(other, "50000", json!({})));
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(
            err.code, "payee_mismatch",
            "a new payee is never paid or reused"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2);
    }

    fn with_body(mut req: HttpRequest, body: Option<&[u8]>) -> HttpRequest {
        req.body = body.map(<[u8]>::to_vec);
        req
    }

    // A pending payment is found by the request body too: a request with the same method,
    // URL and payee but another body is a new payment decision, and the proof is sent again
    // only with the body that received the paid challenge.
    #[tokio::test]
    async fn a_different_body_is_a_different_payment() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let a = with_body(post(URL), Some(b"{\"q\":1}"));
        let b = with_body(post(URL), Some(b"{\"q\":2}"));
        let err = flow.pay_and_fetch(a.clone()).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        let err = flow.pay_and_fetch(b).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            2,
            "another body is not answered with the pending payment"
        );
        // The first body still finds its own pending payment.
        let _ = flow.pay_and_fetch(a).await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2, "same body reuses");
        assert!(merchant.paid_requests.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn the_same_body_reuses_the_pending_payment() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        for _ in 0..3 {
            let err = flow
                .pay_and_fetch(with_body(post(URL), Some(b"{\"q\":1}")))
                .await
                .unwrap_err();
            assert_eq!(err.code, "not_accepted");
            assert_eq!(err.txid.as_deref(), Some(TXID));
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    // No body and an empty body both send zero body bytes, so they are the same request,
    // whatever the method; a non-empty body is another request (and is refused on GET/HEAD).
    #[tokio::test]
    async fn no_body_and_an_empty_body_are_the_same_request() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(with_body(get(URL), None)).await;
        let _ = flow.pay_and_fetch(with_body(get(URL), Some(b""))).await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        let _ = flow.pay_and_fetch(with_body(post(URL), None)).await;
        let _ = flow.pay_and_fetch(with_body(post(URL), Some(b""))).await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2);
        let _ = flow.pay_and_fetch(with_body(post(URL), Some(b"x"))).await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 3);
    }

    // #108: a GET or HEAD with a non-empty body is refused at the agent API before any
    // request, whatever the case of the method, so the pending key (which holds the body's
    // digest) never describes bytes a fetcher would not send. An empty body is no body.
    #[tokio::test]
    async fn a_get_or_head_with_a_body_is_refused_before_any_request() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        for method in ["GET", "get", "HEAD", "Head"] {
            let req = HttpRequest {
                method: method.into(),
                ..with_body(get(URL), Some(b"x"))
            };
            let err = flow.pay_and_fetch(req).await.unwrap_err();
            assert_eq!(err.code, "invalid_request", "{method}");
            assert_eq!(err.message, "a GET or HEAD request cannot carry a body");
            assert_eq!(err.txid, None);
        }
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0, "nothing sent");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
        let out = flow
            .pay_and_fetch(with_body(get(URL), Some(b"")))
            .await
            .unwrap();
        assert_eq!(out.status, 200, "an empty body is no body");
    }

    // With the same body, another method is another request.
    #[tokio::test]
    async fn a_different_method_with_the_same_body_is_a_different_payment() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let body = Some(&b"{\"q\":1}"[..]);
        let _ = flow.pay_and_fetch(with_body(post(URL), body)).await;
        let put = HttpRequest {
            method: "PUT".into(),
            ..with_body(post(URL), body)
        };
        let _ = flow.pay_and_fetch(put).await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2);
    }

    // With the same method and body, another URL is another request.
    #[tokio::test]
    async fn a_different_url_with_the_same_body_is_a_different_payment() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let body = Some(&b"{\"q\":1}"[..]);
        let _ = flow.pay_and_fetch(with_body(post(URL), body)).await;
        let _ = flow
            .pay_and_fetch(with_body(post("https://api.example.com/other"), body))
            .await;
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2);
    }

    // #109: the URL in the pending key uses the guard's host normalisation (case, one trailing
    // dot), an empty path reads as `/`, and the fragment, which no fetcher sends, is left out:
    // spellings that send the same request to the same merchant share one payment.
    #[tokio::test]
    async fn equivalent_url_spellings_reuse_the_pending_payment() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        for url in [
            "https://api.example.com/report?a=1",
            "https://API.Example.COM/report?a=1",
            "https://api.example.com./report?a=1",
            "https://Api.Example.Com./report?a=1#section",
        ] {
            let err = flow.pay_and_fetch(get(url)).await.unwrap_err();
            assert_eq!(err.code, "not_accepted", "{url}");
            assert_eq!(err.txid.as_deref(), Some(TXID), "{url}");
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "paid once");
        let sigs = merchant.seen_signatures.lock().unwrap().clone();
        assert!(sigs.windows(2).all(|w| w[0] == w[1]), "same proof reused");
        for url in [
            "https://api.example.com?a=1",
            "https://API.EXAMPLE.COM./?a=1",
        ] {
            let _ = flow.pay_and_fetch(get(url)).await;
        }
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            2,
            "an empty path is `/`: one more payment for the two spellings of `/?a=1`"
        );
    }

    // #109: path and query are compared byte for byte; the daemon does not decode, reorder or
    // fold them, so each of these is its own request and its own payment decision.
    #[tokio::test]
    async fn different_paths_or_queries_are_different_payments() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let urls = [
            "https://api.example.com/report",
            "https://api.example.com/Report",
            "https://api.example.com/report/",
            "https://api.example.com/%72eport",
            "https://api.example.com/report?",
            "https://api.example.com/report?a=1&b=2",
            "https://api.example.com/report?b=2&a=1",
            "https://api.example.com/report?A=1&b=2",
        ];
        for url in urls {
            let err = flow.pay_and_fetch(get(url)).await.unwrap_err();
            assert_eq!(err.code, "not_accepted", "{url}");
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), urls.len());
    }

    // #109: an explicit port, even the default 443, is refused by the guard's host check
    // before any request, so a port never reaches the pending key.
    #[tokio::test]
    async fn a_url_with_a_port_is_refused_before_any_request() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        for url in [
            "https://api.example.com:443/report",
            "https://api.example.com:/report",
            "https://api.example.com:8443/report",
        ] {
            let err = flow.pay_and_fetch(get(url)).await.unwrap_err();
            assert_eq!(err.code, "invalid_request", "{url}");
        }
        assert_eq!(merchant.fetches.load(Ordering::SeqCst), 0);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    // Bodies are compared byte for byte: whitespace or letter case that a reader might call
    // the same JSON still makes another request.
    #[tokio::test]
    async fn bodies_are_compared_byte_for_byte() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        for body in [
            &b"{\"q\":1}"[..],
            b"{ \"q\": 1 }",
            b"{\"Q\":1}",
            b"{\"q\":1}\n",
        ] {
            let _ = flow.pay_and_fetch(with_body(post(URL), Some(body))).await;
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 4);
    }

    // What the flow feeds the entry id: the upper-cased method, the normalised URL, the
    // payee and the body bytes (no body and an empty body alike). The keyed encoding itself is
    // pinned by the store's known-answer test.
    #[test]
    fn the_entry_id_is_fed_the_normalised_request() {
        let (d, _m, _p, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let _ = d;
        let store = flow.pending.store();
        let required = parse_payment_required(&challenge(PAY_TO, "50000", json!({}))).unwrap();
        let option = select_option(&required, ZcashNetwork::Testnet).unwrap();
        let req = HttpRequest {
            method: "post".into(),
            ..with_body(
                post("https://API.Example.com./report?q=A#frag"),
                Some(b"abc"),
            )
        };
        let url = key_url(&parse_url(&req.url).unwrap()).unwrap();
        assert_eq!(url, "https://api.example.com/report?q=A");
        assert_eq!(
            entry_id(store, &req, &url, &option),
            store.entry_id("POST", "https://api.example.com/report?q=A", PAY_TO, b"abc")
        );
        assert_eq!(
            entry_id(store, &with_body(post(URL), None), URL, &option),
            entry_id(store, &with_body(post(URL), Some(b"")), URL, &option)
        );
        let big = vec![b'a'; 1024 * 1024];
        let mut other = big.clone();
        other[1024 * 1024 - 1] = b'b';
        assert_ne!(
            entry_id(store, &with_body(post(URL), Some(&big)), URL, &option),
            entry_id(store, &with_body(post(URL), Some(&other)), URL, &option)
        );
    }

    // #109: the URL rule on its own, spelling by spelling.
    #[test]
    fn the_key_url_normalises_only_the_host_the_empty_path_and_the_fragment() {
        let k = |u: &str| key_url(&parse_url(u).unwrap());
        let same = [
            "https://api.example.com/",
            "https://api.example.com",
            "https://API.EXAMPLE.COM.",
            "https://api.example.com#x",
            "https://api.example.com/#x?y",
        ];
        for u in same {
            assert_eq!(k(u).as_deref(), Some("https://api.example.com/"), "{u}");
        }
        assert_eq!(
            k("https://api.example.com?a=B").as_deref(),
            Some("https://api.example.com/?a=B")
        );
        assert_eq!(
            k("https://api.example.com/A%2Fb/?x=%41").as_deref(),
            Some("https://api.example.com/A%2Fb/?x=%41"),
            "path and query byte for byte"
        );
        for refused in [
            "https://api.example.com:443/",
            "https://api.example.com../",
            "https://-api.example.com/",
        ] {
            assert_eq!(k(refused), None, "{refused}");
        }
    }

    /// The fake merchant, except that every paid request gets an answer over the fetcher's
    /// size limit (#116).
    struct PaidTooLarge(Arc<FakeMerchant>);

    #[async_trait]
    impl Fetcher for PaidTooLarge {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            if req
                .headers
                .iter()
                .any(|(k, _)| k == HEADER_PAYMENT_SIGNATURE)
            {
                self.0.paid_requests.fetch_add(1, Ordering::SeqCst);
                return Err(FetchError::TooLarge);
            }
            self.0.fetch(req).await
        }
    }

    // #116: a paid answer over the size limit is `response_too_large` with the txid, not
    // retryable and for the operator, never the retryable "could not be reached"; the payment
    // stays pending, so the same request is not paid again and meets the same limit.
    #[tokio::test]
    async fn an_oversized_paid_answer_is_not_retryable_and_is_not_paid_again() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let flow = Flow {
            fetcher: PaidTooLarge(merchant.clone()),
            payer: payer.clone(),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        };
        for _ in 0..2 {
            let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(err.code, "response_too_large");
            assert_eq!(err.txid.as_deref(), Some(TXID));
            assert_eq!(err.contract, NEEDS_OPERATOR);
            assert_eq!(err.message, TOO_LARGE_PAID);
            assert!(!err.message.contains("could not be reached"));
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "paid once");
        assert_eq!(
            merchant.paid_requests.load(Ordering::SeqCst),
            2,
            "one paid send per call: an over-limit answer ends the call"
        );
    }

    /// The fake merchant, except that every request with a proof fails to connect.
    struct PaidDown(Arc<FakeMerchant>);

    #[async_trait]
    impl Fetcher for PaidDown {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            if req
                .headers
                .iter()
                .any(|(k, _)| k == HEADER_PAYMENT_SIGNATURE)
            {
                self.0.paid_requests.fetch_add(1, Ordering::SeqCst);
                return Err("connection reset".to_string().into());
            }
            self.0.fetch(req).await
        }
    }

    // A paid request that cannot be delivered is `fetch_failed` with the txid, retryable, and
    // the payment stays pending: the retry reuses it and is not paid again.
    #[tokio::test]
    async fn a_failed_paid_fetch_carries_the_txid_and_is_not_paid_again() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let flow = Flow {
            fetcher: PaidDown(merchant.clone()),
            payer: payer.clone(),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        };
        for _ in 0..2 {
            let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(err.code, "fetch_failed");
            assert_eq!(err.txid.as_deref(), Some(TXID));
            assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "paid once");
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 2);
    }

    /// The fake merchant, except that once `big` is set every request without a proof gets an
    /// answer over the size limit.
    struct UnpaidTooLarge(Arc<FakeMerchant>, Arc<AtomicBool>);

    #[async_trait]
    impl Fetcher for UnpaidTooLarge {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            let paid = req
                .headers
                .iter()
                .any(|(k, _)| k == HEADER_PAYMENT_SIGNATURE);
            if !paid && self.1.load(Ordering::SeqCst) {
                return Err(FetchError::TooLarge);
            }
            self.0.fetch(req).await
        }
    }

    // #116 (security review of #125): an over-limit first answer, before any proof is sent,
    // speaks only of this call; it never denies a payment an earlier call made for the same
    // request, which stays pending and is reused.
    #[tokio::test]
    async fn an_over_limit_first_answer_does_not_deny_a_pending_payment() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let big = Arc::new(AtomicBool::new(false));
        let flow = Flow {
            fetcher: UnpaidTooLarge(merchant.clone(), big.clone()),
            payer: payer.clone(),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        };
        let first = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(first.txid.as_deref(), Some(TXID));
        big.store(true, Ordering::SeqCst);
        let second = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(second.code, "response_too_large");
        assert_eq!(second.txid, None);
        assert!(
            !second.message.contains("nothing was paid"),
            "{}",
            second.message
        );
        assert!(
            second.message.contains("this call paid nothing"),
            "{}",
            second.message
        );
        big.store(false, Ordering::SeqCst);
        let third = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(
            third.txid.as_deref(),
            Some(TXID),
            "the payment is still pending"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    /// A wallet that takes a while to pay, so two calls overlap.
    struct YieldingPayer(AtomicUsize);

    #[async_trait]
    impl Payer for Arc<YieldingPayer> {
        async fn pay(
            &self,
            _: &str,
            _: u64,
            _: Option<String>,
            _: u64,
        ) -> Result<String, PayError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            Ok(TXID.into())
        }
    }

    #[tokio::test]
    async fn concurrent_identical_calls_pay_once() {
        // The merchant needs a few paid requests before it accepts, so the first call is still
        // pending when the second one looks for it (a call that completed has consumed its
        // payment: an identical request after that is a new purchase).
        let (_d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 3, false, 60_000);
        let payer = Arc::new(YieldingPayer(AtomicUsize::new(0)));
        let flow = Flow {
            fetcher: merchant,
            payer: payer.clone(),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        };
        let (a, b) = tokio::join!(flow.pay_and_fetch(get(URL)), flow.pay_and_fetch(get(URL)));
        assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
        assert_eq!(payer.0.load(Ordering::SeqCst), 1);
        assert_eq!(flow.gate.in_flight(), 0);
    }

    // I-109: only a 2xx answer to the paid request completes the call. Any other answer
    // keeps the payment pending, so a retry of the same request reuses it.
    #[tokio::test]
    async fn a_failing_answer_to_the_paid_request_is_not_a_completion() {
        for status in [302u16, 400, 404, 409, 429, 431, 500, 503] {
            let (_d, merchant, payer, flow) =
                setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
            *merchant.paid_status.lock().unwrap() = Some(status);
            let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
            assert_eq!(err.code, "not_accepted", "{status}");
            assert_eq!(err.txid.as_deref(), Some(TXID), "{status}");
            assert!(!err.message.contains(&status.to_string()), "{status}");
            assert_eq!(err.contract, RETRY_REUSES_PAYMENT, "{status}");

            *merchant.paid_status.lock().unwrap() = None;
            let out = flow.pay_and_fetch(get(URL)).await.unwrap();
            assert_eq!(out.status, 200, "{status}");
            assert_eq!(out.payment.unwrap().txid, TXID);
            assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "{status}");
        }
    }

    #[tokio::test]
    async fn any_2xx_answer_completes_and_clears_the_pending_payment() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        *merchant.paid_status.lock().unwrap() = Some(204);
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(out.status, 204);
        let _ = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            2,
            "a completed payment is not reused"
        );
    }

    // I-109: a request that may change something is sent with the payment at most twice,
    // however long the merchant takes; a GET keeps polling until the deadline.
    #[tokio::test]
    async fn a_non_idempotent_request_is_not_resent_every_interval() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert!(
            merchant.paid_requests.load(Ordering::SeqCst) <= 2,
            "{} paid requests",
            merchant.paid_requests.load(Ordering::SeqCst)
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    // I-053: a pending payment is offered again only for a challenge this client would
    // accept today: a fresh challenge whose proof would be too large is refused, and nothing
    // is paid or sent.
    #[tokio::test]
    async fn a_pending_payment_is_not_reused_for_a_challenge_that_is_too_large() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        let paid_before = merchant.paid_requests.load(Ordering::SeqCst);

        let huge = STANDARD.encode(
            serde_json::to_vec(&json!({ "x402Version": 2,
                "resource": { "url": format!("{URL}/{}", "r".repeat(5_000)) },
                "accepts": [{ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
                    "amount": "50000", "payTo": PAY_TO, "maxTimeoutSeconds": 60, "extra": {} }] }))
            .unwrap(),
        );
        *merchant.challenge_override.lock().unwrap() = Some(huge);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "no_compatible_option");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), paid_before);
    }

    // I-110: a payment whose outcome is uncertain but whose transaction id is known
    // returns that id to the agent and is remembered, so a retry does not pay again.
    #[tokio::test]
    async fn an_uncertain_payment_returns_its_txid_and_is_not_paid_again() {
        let (_d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        merchant.rotate_nonce.store(true, Ordering::SeqCst);
        let flow = Flow {
            fetcher: merchant,
            payer: FixedPayer::new(Err(PayError::MaybeSent {
                txid: Some(TXID.into()),
                detail: "broadcast timed out".into(),
            })),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        };
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert!(
            !err.message.contains("timed out"),
            "wallet detail stays in the log"
        );
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
        {
            let g = flow.guard.lock().unwrap();
            assert_eq!(g.open_reservations().len(), 1, "still counting");
            assert_eq!(g.usage(1_800_000_000).total, 50_000 + CEILING);
        }
        let again = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(again.code, "not_accepted");
        assert_eq!(again.txid.as_deref(), Some(TXID));
        assert_eq!(flow.payer.1.load(Ordering::SeqCst), 1, "not paid again");
    }

    // Without a known txid there is nothing to hand over or remember.
    #[tokio::test]
    async fn an_uncertain_payment_without_a_txid_returns_none() {
        let (_d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let flow = Flow {
            fetcher: merchant,
            payer: FixedPayer::new(Err(PayError::MaybeSent {
                txid: None,
                detail: "wallet task stopped".into(),
            })),
            guard: flow.guard,
            pending: flow.pending,
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        };
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.contract, NEEDS_OPERATOR, "a retry could pay again");
        assert_eq!((err.code, err.txid), ("payment_failed", None));
    }

    /// I-120, ADR-0022: a payment, a retry, a refusal of each kind, a
    /// timeout, a terminal refusal by the merchant (#97), an unparseable challenge, a challenge with no compatible option, a fetch
    /// failure and an unknown payment outcome write log lines, and none of them says which
    /// host was paid, how much, to whom, under which txid, or which query the agent sent.
    #[tokio::test]
    async fn no_log_line_of_the_payment_paths_carries_metadata() {
        crate::redact::reveal_on_this_thread(false);
        let secret_url = "https://api.example.com/pathsecret-7/report?token=QUERYSECRET";
        start_logs();
        {
            // Paid, with the merchant needing a retry.
            let (_d, _m, _p, flow) = setup(challenge(PAY_TO, "50000", json!({})), 2, false, 60_000);
            flow.pay_and_fetch(get(secret_url)).await.unwrap();
            // Same request again: the pending payment is reused or paid again.
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            // Inflated price, unlisted host, wallet failure.
            let (_d, _m, _p, flow) = setup(challenge(PAY_TO, "90000", json!({})), 1, false, 60_000);
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            let _ = flow
                .pay_and_fetch(get("https://other.example.com/x?k=OTHERSECRET"))
                .await;
            let (_d, _m, _p, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, true, 60_000);
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            // Merchant never accepts before the deadline.
            let (_d, _m, _p, flow) = setup(
                challenge(PAY_TO, "50000", json!({})),
                1_000_000,
                false,
                60_000,
            );
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            // #97: a terminal refusal whose merchant text names the host and the amount.
            let (_d, merchant, _p, flow) = setup(
                challenge(PAY_TO, "50000", json!({})),
                1_000_000,
                false,
                60_000,
            );
            *merchant.paid_error.lock().unwrap() =
                Some("payment-replayed: api.example.com 50000 OTHERSECRET".into());
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            // I-120: the four lines that carry `url=`, or a wallet text, off the paid path.
            // A challenge that does not parse.
            let (_d, _m, _p, flow) = setup("%%not-a-challenge%%".into(), 1, false, 60_000);
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            // A challenge with no option this client accepts (mainnet on a testnet daemon).
            let mainnet = STANDARD.encode(
                serde_json::to_vec(&json!({ "x402Version": 2, "resource": { "url": secret_url },
                    "accepts": [{ "scheme": "exact", "network": "zcash:mainnet", "asset": "ZEC",
                        "amount": "50000", "payTo": PAY_TO, "maxTimeoutSeconds": 60, "extra": {} }] }))
                .unwrap(),
            );
            let (_d, _m, _p, flow) = setup(mainnet, 1, false, 60_000);
            let _ = flow.pay_and_fetch(get(secret_url)).await;
            // A merchant that cannot be reached, its error naming the URL.
            struct Down;
            #[async_trait]
            impl Fetcher for Down {
                async fn fetch(&self, r: &HttpRequest) -> Result<HttpResponse, FetchError> {
                    Err(format!("connect to {} refused", r.url).into())
                }
            }
            let (_d, _m, _p, paid) = setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
            let down = Flow {
                fetcher: Down,
                payer: FixedPayer::new(Ok(TXID.into())),
                guard: paid.guard,
                pending: paid.pending,
                gate: PaymentGate::default(),
                config: paid.config,
                now: paid.now,
            };
            let _ = down.pay_and_fetch(get(secret_url)).await;
            // A paid answer over the size limit (#116).
            let (_d, merchant, _p, big) =
                setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
            let big = Flow {
                fetcher: PaidTooLarge(merchant),
                payer: FixedPayer::new(Ok(TXID.into())),
                guard: big.guard,
                pending: big.pending,
                gate: PaymentGate::default(),
                config: big.config,
                now: big.now,
            };
            let _ = big.pay_and_fetch(get(secret_url)).await;
            // A payment whose outcome is unknown, the wallet text naming the host and amount.
            let (_d, merchant, _p, unsure) =
                setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
            let unsure = Flow {
                fetcher: merchant,
                payer: FixedPayer::new(Err(PayError::MaybeSent {
                    txid: Some(TXID.into()),
                    detail: format!("lost api.example.com after 50000 zats, txid {TXID}"),
                })),
                guard: unsure.guard,
                pending: unsure.pending,
                gate: PaymentGate::default(),
                config: unsure.config,
                now: unsure.now,
            };
            let _ = unsure.pay_and_fetch(get(secret_url)).await;
            // The pending-payment store (ADR-0030): a record that only reached memory, the
            // refusal while degraded, a sweep that cannot write and one that can, a load that
            // could not write, the startup check with every warning, the 75 % line and the
            // move aside of `pending discard`.
            let (d, _m, _p, store) =
                setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
            crate::pending::fail_next_write();
            let _ = store.pay_and_fetch(get(secret_url)).await;
            let _ = store
                .pay_and_fetch(get("https://api.example.com/second?k=OTHERSECRET"))
                .await;
            crate::pending::fail_next_write();
            sweep_round(store.pending.store(), Instant::now());
            sweep_round(store.pending.store(), Instant::now());
            log_pending_load(
                store.pending.store(),
                &LoadReport {
                    created: true,
                    write_failed: true,
                    ..LoadReport::default()
                },
                &Settled(std::collections::BTreeMap::new(), Some(1_800_000_000)),
                1_800_000_000,
            );
            let ids: Vec<u64> = store
                .pending
                .store()
                .views(Instant::now())
                .iter()
                .map(|v| v.reservation)
                .collect();
            for outcome in [
                Some(ReservationOutcome::Committed("ab".repeat(32))),
                Some(ReservationOutcome::Open),
                Some(ReservationOutcome::Released),
                None,
            ] {
                let settled = Settled(
                    ids.iter()
                        .filter_map(|id| outcome.clone().map(|o| (*id, o)))
                        .collect(),
                    Some(1_800_000_000),
                );
                let _ = startup_check(
                    store.pending.store(),
                    &LoadReport {
                        created: true,
                        ..LoadReport::default()
                    },
                    &settled,
                    1_800_000_000,
                    false,
                );
            }
            let (_d2, _m, _p, mut capped) =
                setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
            capped.pending = test_pending_capped(&d.path().join("capped"), &capped.guard, 4);
            for q in ["a", "b", "c"] {
                let _ = capped
                    .pay_and_fetch(get(&format!("{secret_url}&n={q}")))
                    .await;
            }
            crate::report_pending_moved(Some(&crate::pending::MovedAside {
                backup: crate::pending::backup_path(d.path(), 1_800_000_000),
                count: crate::pending::Count::Verified(2),
            }));
        }
        let raw = thread_logs();
        for line in [
            "payment recorded in memory only",
            "new payment refused before reserving",
            "pending-payment store could not be written",
            "pending-payment store swept",
            "pending-payment store loaded",
            "could not write the pending store at load",
            "pending-payment startup check",
            "the ledger records another transaction",
            "the ledger holds its reservation open",
            "the ledger released its reservation",
            "its reservation is not one of this ledger",
            "no pending-payment store was found",
            "pending-payment store at 75 % of its cap",
            "pending-payment store moved aside by operator",
            "unparseable challenge",
            "no compatible option",
            "fetch failed",
            "merchant response over the size limit",
            "payment outcome unknown",
            "refused the payment proof for good",
        ] {
            assert!(raw.contains(line), "the test must write {line:?}: {raw}");
        }
        assert!(raw.contains("url=<redacted>"), "{raw}");
        // #88: host, amount, payee, URL and refusal texts print the fixed marker, not a tag.
        let tagged = tags_outside_txid(&raw);
        assert!(
            tagged.is_empty(),
            "tag outside txid:\n{}",
            tagged.join("\n")
        );
        assert!(raw.contains("host=<redacted>"), "{raw}");
        assert!(raw.contains("zats=<redacted>"), "{raw}");
        let logs = without_timestamps_and_tags(&raw);
        assert!(
            logs.contains("guard approved"),
            "the test must exercise the paying path: {logs}"
        );
        for needle in [
            "example.com",
            "QUERYSECRET",
            "pathsecret",
            "OTHERSECRET",
            "50000",
            "90000",
            "60000",
            "12345",
            TXID,
            &TXID[..16],
            &PAY_TO[..16],
        ] {
            assert!(!logs.contains(needle), "log carries {needle:?}:\n{logs}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // The pending-payment store (ADR-0030)

    /// How many entries a fresh load of `dir` finds: what a restart would know.
    fn on_disk<F: Fetcher, P: Payer>(dir: &std::path::Path, flow: &Flow<F, P>) -> usize {
        let keys = crate::pending::PendingKeys::derive(&[5u8; 64]).unwrap();
        let g = flow.guard.lock().unwrap();
        let (store, _) = PendingStore::load(
            dir,
            keys,
            zenvoy_wallet::NetworkKind::Testnet,
            &*g,
            1_800_000_000,
            Instant::now(),
        )
        .unwrap();
        store.len()
    }

    /// The daemon started again on `dir`: the ledger and the store are opened from disk, with
    /// the store's wall clock at `wall`.
    fn reopen<P: Payer>(
        dir: &std::path::Path,
        merchant: Arc<FakeMerchant>,
        payer: P,
        wall: u64,
    ) -> Flow<Arc<FakeMerchant>, P> {
        reopen_with(dir, merchant, payer, wall, policy(60_000))
    }

    /// [`reopen`] under another policy: the operator changed it between the two runs.
    fn reopen_with<P: Payer>(
        dir: &std::path::Path,
        merchant: Arc<FakeMerchant>,
        payer: P,
        wall: u64,
        policy: Policy,
    ) -> Flow<Arc<FakeMerchant>, P> {
        let ledger = Ledger::open(
            &dir.join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
        )
        .unwrap();
        let g = Arc::new(Mutex::new(
            Guard::new(policy, ledger)
                .with_observed_spends(vec![])
                .with_chain_view(CHAIN_VIEW),
        ));
        let keys = crate::pending::PendingKeys::derive(&[5u8; 64]).unwrap();
        let (store, _) = PendingStore::load(
            dir,
            keys,
            zenvoy_wallet::NetworkKind::Testnet,
            &*g.lock().unwrap(),
            wall,
            Instant::now(),
        )
        .unwrap();
        Flow {
            fetcher: merchant,
            payer,
            guard: g,
            pending: PendingPayments::new(Arc::new(store)),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(50),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: || 1_800_000_000,
        }
    }

    fn fresh_payer() -> Arc<FakePayer> {
        Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            payees: Mutex::new(vec![]),
            fee_ceilings: Mutex::new(vec![]),
            fail: false,
        })
    }

    /// The same flow with another payer.
    fn with_payer<P: Payer>(
        flow: Flow<Arc<FakeMerchant>, Arc<FakePayer>>,
        payer: P,
    ) -> Flow<Arc<FakeMerchant>, P> {
        Flow {
            fetcher: flow.fetcher,
            payer,
            guard: flow.guard,
            pending: flow.pending,
            gate: flow.gate,
            config: flow.config,
            now: flow.now,
        }
    }

    /// A payer that lets other tasks run before it pays.
    struct Yielding(Arc<FakePayer>);

    #[async_trait]
    impl Payer for Yielding {
        async fn pay(
            &self,
            to: &str,
            zats: u64,
            memo: Option<String>,
            max_fee_zats: u64,
        ) -> Result<String, PayError> {
            tokio::task::yield_now().await;
            self.0.pay(to, zats, memo, max_fee_zats).await
        }
    }

    #[tokio::test]
    async fn a_pending_payment_survives_a_restart() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        let first_proof = merchant.seen_signatures.lock().unwrap()[0].clone();
        drop(flow);

        let again = fresh_payer();
        let flow = reopen(d.path(), merchant.clone(), again.clone(), 1_800_000_010);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(again.calls.load(Ordering::SeqCst), 0, "not paid again");
        let seen = merchant.seen_signatures.lock().unwrap().clone();
        assert_eq!(seen.last(), Some(&first_proof), "the proof as first sent");
    }

    #[tokio::test]
    async fn concurrent_identical_calls_after_restart_pay_once() {
        let (d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        drop(flow);
        let payer = fresh_payer();
        let flow = reopen(d.path(), merchant, Yielding(payer.clone()), 1_800_000_000);
        let (a, b) = tokio::join!(flow.pay_and_fetch(post(URL)), flow.pay_and_fetch(post(URL)));
        assert_eq!(a.unwrap_err().txid.as_deref(), Some(TXID));
        assert_eq!(b.unwrap_err().txid.as_deref(), Some(TXID));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(flow.pending.store().len(), 1);
    }

    #[tokio::test]
    async fn an_expired_entry_is_a_new_purchase_after_restart() {
        let (d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        drop(flow);
        // 60 s of challenge timeout plus 50 ms of retry window, rounded up: 61 s.
        let again = fresh_payer();
        let flow = reopen(d.path(), merchant, again.clone(), 1_800_000_062);
        assert_eq!(flow.pending.store().len(), 0, "dropped at load");
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(again.calls.load(Ordering::SeqCst), 1, "a new purchase");
    }

    #[tokio::test]
    async fn a_terminal_refusal_is_remembered_across_restart() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        mark_replayed(&merchant);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        drop(flow);
        let again = fresh_payer();
        let flow = reopen(d.path(), merchant, again.clone(), 1_800_000_010);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(again.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_maybe_sent_payment_with_a_txid_survives_restart() {
        let (d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let flow = with_payer(
            flow,
            FixedPayer::new(Err(PayError::MaybeSent {
                txid: Some(TXID.into()),
                detail: "broadcast timed out".into(),
            })),
        );
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(err.contract, RETRY_REUSES_PAYMENT);
        drop(flow);
        let again = fresh_payer();
        let flow = reopen(d.path(), merchant.clone(), again.clone(), 1_800_000_010);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(again.calls.load(Ordering::SeqCst), 0, "not paid again");
        let seen = merchant.seen_signatures.lock().unwrap().clone();
        assert!(!seen.is_empty(), "the recorded proof is presented");
        assert!(seen.iter().all(|s| s == &seen[0]));
    }

    #[tokio::test]
    async fn shutdown_waits_until_the_pending_entry_is_on_disk() {
        let (d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let flow = Arc::new(flow);
        let in_flight = Arc::new(AtomicUsize::new(usize::MAX));
        {
            let (flow, in_flight) = (flow.clone(), in_flight.clone());
            crate::pending::on_next_write(Box::new(move || {
                in_flight.store(flow.gate.in_flight(), Ordering::SeqCst);
            }));
        }
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(
            in_flight.load(Ordering::SeqCst),
            1,
            "the payment counts as in flight while its entry is written"
        );
        assert_eq!(on_disk(d.path(), &flow), 1);
    }

    // Between the payer returning and the entry being stored the call never yields: a call
    // dropped at its first suspension after paying still leaves the payment on record.
    #[tokio::test]
    async fn a_call_dropped_right_after_paying_still_leaves_the_payment_on_record() {
        let (d, _merchant, payer, mut flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        flow.config.max_wait = Duration::from_secs(3600);
        flow.config.retry_interval = Duration::from_secs(3600);
        let mut call = Box::pin(flow.pay_and_fetch(post(URL)));
        let polled = std::future::Future::poll(
            call.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        );
        assert!(polled.is_pending());
        drop(call);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(flow.pending.store().len(), 1);
        assert_eq!(on_disk(d.path(), &flow), 1);
    }

    /// Takes the entry out of the store at the first paid request, as an expiry sweep could.
    struct SweptMidway(Arc<FakeMerchant>, Arc<PendingStore>);

    #[async_trait]
    impl Fetcher for SweptMidway {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            let paid = req
                .headers
                .iter()
                .any(|(k, _)| k == HEADER_PAYMENT_SIGNATURE);
            if paid {
                let _ = self.1.sweep(Instant::now() + Duration::from_secs(86_400));
            }
            self.0.fetch(req).await
        }
    }

    // A call presents the payment it holds until it ends: an entry that leaves the store
    // meanwhile never leads to a second payment in the same call.
    #[tokio::test]
    async fn an_entry_that_leaves_the_store_mid_call_never_leads_to_a_second_payment() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 3, false, 60_000);
        let store = flow.pending.store().clone();
        let flow = Flow {
            fetcher: SweptMidway(merchant.clone(), store.clone()),
            payer: payer.clone(),
            guard: flow.guard,
            pending: flow.pending,
            gate: flow.gate,
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_secs(5),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: flow.now,
        };
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        let seen = merchant.seen_signatures.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|s| s == &seen[0]), "one proof throughout");
    }

    #[tokio::test]
    async fn a_full_store_refuses_before_reserving() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let flow = Flow {
            pending: test_pending_capped(&d.path().join("capped"), &flow.guard, 1),
            ..flow
        };
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        let before = ledger_text(d.path());
        let err = flow
            .pay_and_fetch(with_body(post(URL), Some(b"another")))
            .await
            .unwrap_err();
        assert_eq!(err.code, "unavailable");
        assert_eq!(err.message, STORE_FULL);
        assert!(err.txid.is_none());
        assert_eq!(ledger_text(d.path()), before, "nothing reserved");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        // What is already paid is still reused.
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        drop(merchant);
    }

    #[tokio::test]
    async fn the_cap_holds_under_concurrency() {
        let (d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let flow = Flow {
            pending: test_pending_capped(&d.path().join("capped"), &flow.guard, 1),
            ..flow
        };
        let flow = with_payer(flow, Yielding(payer.clone()));
        let (a, b) = tokio::join!(
            flow.pay_and_fetch(with_body(post(URL), Some(b"one"))),
            flow.pay_and_fetch(with_body(post(URL), Some(b"two")))
        );
        let codes = [a.unwrap_err().code, b.unwrap_err().code];
        assert!(codes.contains(&"unavailable"), "{codes:?}");
        assert!(codes.contains(&"not_accepted"), "{codes:?}");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(flow.pending.store().len(), 1);
    }

    // A payment whose entry cannot be written is still answered with its txid and still
    // reused; new payments are refused before reserving until a write succeeds.
    #[tokio::test]
    async fn a_degraded_store_refuses_new_payments_and_recovers() {
        let (d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        crate::pending::fail_next_write();
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "reused in memory");
        let before = ledger_text(d.path());
        let err = flow
            .pay_and_fetch(with_body(post(URL), Some(b"another")))
            .await
            .unwrap_err();
        assert_eq!(err.code, "unavailable");
        assert_eq!(err.message, STORE_UNWRITABLE);
        assert_eq!(ledger_text(d.path()), before, "nothing reserved");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        // The next sweep writes the file: new payments are accepted again.
        flow.pending.store().sweep(Instant::now()).unwrap();
        assert_eq!(on_disk(d.path(), &flow), 1);
        let _ = flow
            .pay_and_fetch(with_body(post(URL), Some(b"another")))
            .await
            .unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_store_that_hit_an_internal_error_refuses_new_payments_before_reserving() {
        let (d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        flow.pending.store().poison_for_tests();
        let before = ledger_text(d.path());
        let err = flow
            .pay_and_fetch(with_body(post(URL), Some(b"another")))
            .await
            .unwrap_err();
        assert_eq!(err.code, "unavailable");
        assert_eq!(err.message, STORE_INTERNAL);
        assert_eq!(ledger_text(d.path()), before);
        // What is already paid keeps working.
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_delivery_whose_removal_cannot_be_written_still_returns_the_content() {
        let (d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        // The entry's own write works; the write that removes it fails.
        crate::pending::on_next_write(Box::new(|| {
            crate::pending::on_next_write(Box::new(crate::pending::fail_next_write));
        }));
        let out = flow.pay_and_fetch(post(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(flow.pending.store().len(), 0, "gone in memory");
        assert_eq!(on_disk(d.path(), &flow), 1, "not yet on disk");
        flow.pending.store().sweep(Instant::now()).unwrap();
        assert_eq!(on_disk(d.path(), &flow), 0, "the next sweep writes it");
    }

    // A txid the wallet returned in a shape no proof can carry: the call ends for the
    // operator with the txid, and the payment stays on record so a retry pays nothing.
    #[tokio::test]
    async fn a_payment_with_an_unusable_txid_is_recorded_and_not_paid_again() {
        let (_d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let flow = with_payer(flow, FixedPayer::new(Ok("not a txid".into())));
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(err.txid.as_deref(), Some("not a txid"));
        assert_eq!(err.contract, NEEDS_OPERATOR);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(flow.payer.1.load(Ordering::SeqCst), 1);
    }

    // Two requests paid under two transactions: delivering one removes its entry only; the
    // other stays on disk and is still reused.
    #[tokio::test]
    async fn delivery_removes_only_the_entry_of_the_delivered_transaction() {
        const OTHER: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
        let (d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let flow = with_payer(
            flow,
            SeqPayer(Mutex::new(
                [Ok(TXID.to_string()), Ok(OTHER.to_string())].into(),
            )),
        );
        *merchant.paid_status.lock().unwrap() = Some(500);
        let a = with_body(post(URL), Some(b"a"));
        let b = with_body(post(URL), Some(b"b"));
        assert_eq!(
            flow.pay_and_fetch(a.clone())
                .await
                .unwrap_err()
                .txid
                .as_deref(),
            Some(TXID)
        );
        assert_eq!(
            flow.pay_and_fetch(b.clone())
                .await
                .unwrap_err()
                .txid
                .as_deref(),
            Some(OTHER)
        );
        assert_eq!(on_disk(d.path(), &flow), 2);
        *merchant.paid_status.lock().unwrap() = None;
        assert_eq!(flow.pay_and_fetch(a).await.unwrap().status, 200);
        let left: Vec<Option<String>> = flow
            .pending
            .store()
            .views(Instant::now())
            .into_iter()
            .map(|v| v.txid)
            .collect();
        assert_eq!(left, vec![Some(OTHER.to_string())]);
        assert_eq!(on_disk(d.path(), &flow), 1);
        *merchant.paid_status.lock().unwrap() = Some(500);
        let err = flow.pay_and_fetch(b).await.unwrap_err();
        assert_eq!(err.txid.as_deref(), Some(OTHER), "still reused");
    }

    // A store one place below its cap, and N distinct calls released together: one takes the
    // last place and pays, every other is refused before reserving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_last_place_goes_to_one_of_n_concurrent_calls() {
        const CAP: usize = 4;
        const N: usize = 8;
        let (d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let flow = Flow {
            pending: test_pending_capped(&d.path().join("capped"), &flow.guard, CAP),
            ..flow
        };
        for i in 0..CAP - 1 {
            let body = format!("fill-{i}");
            let _ = flow
                .pay_and_fetch(with_body(post(URL), Some(body.as_bytes())))
                .await
                .unwrap_err();
        }
        assert_eq!(flow.pending.store().len(), CAP - 1);
        let before = ledger_text(d.path());
        let flow = Arc::new(with_payer(flow, Yielding(payer.clone())));
        let barrier = Arc::new(tokio::sync::Barrier::new(N));
        let tasks: Vec<_> = (0..N)
            .map(|i| {
                let (flow, barrier) = (flow.clone(), barrier.clone());
                tokio::spawn(async move {
                    let body = format!("race-{i}");
                    barrier.wait().await;
                    flow.pay_and_fetch(with_body(post(URL), Some(body.as_bytes())))
                        .await
                        .unwrap_err()
                        .code
                })
            })
            .collect();
        let mut codes = Vec::new();
        for t in tasks {
            codes.push(t.await.unwrap());
        }
        let paid = codes.iter().filter(|c| **c == "not_accepted").count();
        let refused = codes.iter().filter(|c| **c == "unavailable").count();
        assert_eq!((paid, refused), (1, N - 1), "{codes:?}");
        assert_eq!(payer.calls.load(Ordering::SeqCst), CAP);
        assert_eq!(flow.pending.store().len(), CAP);
        let reserves = |t: &str| t.matches("\"kind\":\"reserve\"").count();
        assert_eq!(
            reserves(&ledger_text(d.path())) - reserves(&before),
            1,
            "one reservation"
        );
    }

    #[tokio::test]
    async fn only_a_delivery_removes_the_entry() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        *merchant.paid_status.lock().unwrap() = Some(500);
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(on_disk(d.path(), &flow), 1, "an error status keeps it");
        *merchant.paid_status.lock().unwrap() = None;
        let out = flow.pay_and_fetch(post(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(on_disk(d.path(), &flow), 0, "the delivery removes it");
    }

    #[tokio::test]
    async fn expired_entries_leave_the_disk_without_a_new_payment() {
        let (d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(on_disk(d.path(), &flow), 1);
        let dropped = flow
            .pending
            .store()
            .sweep(Instant::now() + Duration::from_secs(62))
            .unwrap();
        assert_eq!(dropped, 1);
        assert_eq!(on_disk(d.path(), &flow), 0);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    /// A payer that answers each call with the next outcome of its list.
    struct SeqPayer(Mutex<std::collections::VecDeque<Result<String, PayError>>>);

    #[async_trait]
    impl Payer for SeqPayer {
        async fn pay(
            &self,
            _to: &str,
            _zats: u64,
            _memo: Option<String>,
            _max_fee_zats: u64,
        ) -> Result<String, PayError> {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(PayError::NotSent("no more outcomes".into())))
        }
    }

    /// The ledger's lines as (kind, id, txid), in order.
    fn ledger_events(dir: &std::path::Path) -> Vec<(String, u64, Option<String>)> {
        ledger_text(dir)
            .lines()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let e = &v["event"];
                (
                    e["kind"].as_str().unwrap().to_string(),
                    e["id"].as_u64().unwrap_or(0),
                    e["txid"].as_str().map(str::to_string),
                )
            })
            .collect()
    }

    // Each entry names the reservation its own payment was made under: a paid one the
    // reservation the ledger committed with its txid, a maybe-sent one the reservation issued
    // for that call, which stays open.
    #[tokio::test]
    async fn each_entry_names_the_reservation_of_its_payment() {
        let (d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let flow = with_payer(
            flow,
            SeqPayer(Mutex::new(
                [
                    Ok(a.clone()),
                    Ok(b.clone()),
                    Err(PayError::MaybeSent {
                        txid: Some(c.clone()),
                        detail: "broadcast timed out".into(),
                    }),
                ]
                .into(),
            )),
        );
        for body in [&b"one"[..], b"two", b"three"] {
            let _ = flow
                .pay_and_fetch(with_body(post(URL), Some(body)))
                .await
                .unwrap_err();
        }
        let events = ledger_events(d.path());
        let reserves: Vec<u64> = events
            .iter()
            .filter(|(k, _, _)| k == "reserve")
            .map(|(_, id, _)| *id)
            .collect();
        assert_eq!(reserves.len(), 3);
        let committed = |txid: &str| {
            events
                .iter()
                .find(|(k, _, t)| k == "commit" && t.as_deref() == Some(txid))
                .map(|(_, id, _)| *id)
        };
        let views = flow.pending.store().views(Instant::now());
        assert_eq!(views.len(), 3);
        let of = |txid: &str| {
            views
                .iter()
                .find(|v| v.txid.as_deref() == Some(txid))
                .unwrap()
                .reservation
        };
        assert_eq!(Some(of(&a)), committed(&a));
        assert_eq!(Some(of(&b)), committed(&b));
        assert_ne!(of(&a), of(&b));
        // The third call's reservation: issued last, never committed.
        assert_eq!(of(&c), reserves[2]);
        assert!(events
            .iter()
            .all(|(k, id, _)| !(k == "commit" && *id == reserves[2])));
    }

    // An entry's time never runs behind the ledger's last time, even when the wall clock does.
    #[tokio::test]
    async fn an_entry_is_dated_no_earlier_than_the_ledgers_last_time() {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        drop(flow);
        let dir = d.path().join("ahead");
        std::fs::create_dir(&dir).unwrap();
        let ledger = Ledger::create(
            &dir.join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
            1_800_000_500,
        )
        .unwrap();
        let g = Arc::new(Mutex::new(
            Guard::new(policy(60_000), ledger)
                .with_observed_spends(vec![])
                .with_chain_view(CHAIN_VIEW),
        ));
        let flow = Flow {
            fetcher: merchant,
            payer: payer.clone(),
            pending: test_pending(&dir, &g),
            guard: g,
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(50),
                retry_interval: Duration::from_millis(1),
                tor: false,
            },
            now: || 1_800_000_000,
        };
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        let views = flow.pending.store().views(Instant::now());
        assert_eq!(views.len(), 1);
        assert!(
            views[0].created_at >= 1_800_000_500,
            "{}",
            views[0].created_at
        );
    }

    // A recorded proof that cannot be opened is never replaced by a new payment: the retry
    // ends for the operator with the txid.
    #[tokio::test]
    async fn a_recorded_payment_whose_proof_cannot_be_opened_is_not_paid_again() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        crate::pending::fail_sealing(true);
        let first = flow.pay_and_fetch(post(URL)).await;
        crate::pending::fail_sealing(false);
        assert_eq!(first.unwrap_err().code, "not_accepted");
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(err.message, UNUSABLE_PROOF);
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, NEEDS_OPERATOR);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
    }

    // -----------------------------------------------------------------------------------------
    // Startup check, and a policy changed between runs (ADR-0030)

    /// A ledger's answers chosen per reservation, and the time of its latest commit.
    struct Settled(
        std::collections::BTreeMap<u64, ReservationOutcome>,
        Option<u64>,
    );

    impl ReservationOutcomes for Settled {
        fn reservation_outcome(&self, id: u64) -> Option<ReservationOutcome> {
            self.0.get(&id).cloned()
        }
        fn last_commit_ts(&self) -> Option<u64> {
            self.1
        }
    }

    const BODIES: [&[u8]; 6] = [
        b"same",
        b"other",
        b"marker",
        b"open",
        b"released",
        b"unknown",
    ];

    // After a restart every entry is sorted by its reservation's ledger state and kept,
    // whatever that state; the warnings name the reservation and a txid tag, and the same
    // requests then reuse their payments instead of paying again.
    #[tokio::test]
    async fn startup_keeps_every_entry_whatever_the_ledger_state() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        crate::redact::reveal_on_this_thread(false);
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        for body in BODIES {
            let _ = flow
                .pay_and_fetch(with_body(post(URL), Some(body)))
                .await
                .unwrap_err();
        }
        assert_eq!(payer.calls.load(Ordering::SeqCst), BODIES.len());
        let mut ids: Vec<u64> = flow
            .pending
            .store()
            .views(Instant::now())
            .iter()
            .map(|v| v.reservation)
            .collect();
        ids.sort_unstable();
        drop(flow);
        let settled = Settled(
            [
                (ids[0], ReservationOutcome::Committed(TXID.into())),
                (ids[1], ReservationOutcome::Committed("ab".repeat(32))),
                (
                    ids[2],
                    ReservationOutcome::Committed("unknown (reconciled from wallet)".into()),
                ),
                (ids[3], ReservationOutcome::Open),
                (ids[4], ReservationOutcome::Released),
                // ids[5]: not a reservation of this ledger, as the check is told.
            ]
            .into_iter()
            .collect(),
            Some(1_800_000_000),
        );
        let file = d.path().join(crate::pending::PENDING_FILE);
        let before = std::fs::read(&file).unwrap();

        let again = fresh_payer();
        let flow = reopen(d.path(), merchant.clone(), again.clone(), 1_800_000_010);
        start_logs();
        let report = startup_check(
            flow.pending.store(),
            &LoadReport::default(),
            &settled,
            1_800_000_010,
            false,
        );
        let logs = thread_logs();
        let rows = [
            report.committed_same.len(),
            report.committed_other.len(),
            report.open.len(),
            report.released.len(),
            report.unknown.len(),
        ];
        assert_eq!(rows, [1, 2, 1, 1, 1]);
        assert_eq!(
            std::fs::read(&file).unwrap(),
            before,
            "the check writes nothing"
        );
        assert_eq!(flow.pending.store().len(), BODIES.len(), "nothing removed");
        for id in &ids[1..] {
            assert!(logs.contains(&format!("reservation={id}")), "{id}: {logs}");
        }
        assert!(
            !logs.contains(&format!("reservation={} ", ids[0])),
            "an entry committed with its own txid is the normal case: {logs}"
        );
        assert!(logs.contains("txid=<redacted:"), "{logs}");
        assert!(!logs.contains(TXID), "{logs}");
        for body in BODIES {
            let err = flow
                .pay_and_fetch(with_body(post(URL), Some(body)))
                .await
                .unwrap_err();
            assert_eq!(err.txid.as_deref(), Some(TXID));
        }
        assert_eq!(again.calls.load(Ordering::SeqCst), 0, "not paid again");
    }

    // A missing store warns once when the ledger records a payment made within the store's
    // maximum lifetime: such a payment may have had an entry. No warning otherwise.
    #[test]
    fn a_missing_store_warns_once_when_the_ledger_paid_within_the_maximum_lifetime() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        let (_d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let store = flow.pending.store();
        let now = 1_800_000_000;
        let created = LoadReport {
            created: true,
            ..LoadReport::default()
        };
        let line = "no pending-payment store was found";
        let cases = [
            (&created, Some(now - MAX_LIFETIME_SECS + 1), false, 1),
            (&created, Some(now + 5), false, 1),
            (&created, Some(now - MAX_LIFETIME_SECS), false, 0),
            (&created, None, false, 0),
            (&LoadReport::default(), Some(now), false, 0),
            // Already given at load: not twice.
            (&created, Some(now), true, 0),
        ];
        for (load, commit, warned_at_load, lines) in cases {
            start_logs();
            let _ = startup_check(
                store,
                load,
                &Settled(std::collections::BTreeMap::new(), commit),
                now,
                warned_at_load,
            );
            let logs = thread_logs();
            assert_eq!(logs.matches(line).count(), lines, "{commit:?}: {logs}");
        }
    }

    // A start that fails after the load (at the wallet or at reconciliation) has already
    // written the empty file, so the next start finds one: the warning about the missing file
    // is not lost with the failed start.
    #[tokio::test]
    async fn a_start_that_fails_after_the_load_does_not_lose_the_missing_store_warning() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        let (d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        drop(flow);
        std::fs::remove_file(d.path().join(crate::pending::PENDING_FILE)).unwrap();
        let now = 1_800_000_010;
        // The start steps of `zenvoyd run` that touch the store; `completes` is false for a
        // start that fails between the load and the check.
        let start = |completes: bool| {
            let ledger = Ledger::open(
                &d.path().join(LEDGER_FILE),
                LedgerKey::derive(&[5u8; 64]).unwrap(),
            )
            .unwrap();
            let g = Guard::new(policy(60_000), ledger);
            let keys = crate::pending::PendingKeys::derive(&[5u8; 64]).unwrap();
            let (store, report) = PendingStore::load(
                d.path(),
                keys,
                zenvoy_wallet::NetworkKind::Testnet,
                &g,
                now,
                Instant::now(),
            )
            .unwrap();
            let warned = log_pending_load(&store, &report, &g, now);
            if completes {
                let _ = startup_check(&store, &report, &g, now, warned);
            }
        };
        start_logs();
        start(false);
        start(true);
        let logs = thread_logs();
        assert_eq!(
            logs.matches("no pending-payment store was found").count(),
            1,
            "{logs}"
        );
    }

    // The real guard answers the check: a payment committed under its own txid.
    #[tokio::test]
    async fn the_startup_check_reads_the_guards_ledger() {
        let (d, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        drop(flow);
        let flow = reopen(d.path(), merchant, fresh_payer(), 1_800_000_010);
        let g = flow.guard.lock().unwrap();
        let report = startup_check(flow.pending.store(), &LoadReport::default(), &*g, 1, false);
        assert_eq!(report.committed_same.len(), 1, "{report:?}");
    }

    // #183: a payment left pending by one run is not delivered after the policy expired: no
    // request to the merchant, nothing paid, the entry kept (the operator may move the expiry).
    #[tokio::test]
    async fn a_pending_payment_is_not_delivered_after_the_policy_expired() {
        let (d, merchant, _p, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(flow.pending.store().len(), 1);
        drop(flow);
        let fetches = merchant.fetches.load(Ordering::SeqCst);
        let again = fresh_payer();
        let flow = reopen_with(
            d.path(),
            merchant.clone(),
            again.clone(),
            1_800_000_010,
            expired_policy(),
        );
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "policy_expired");
        assert_eq!(
            merchant.fetches.load(Ordering::SeqCst),
            fetches,
            "merchant contacted after expiry"
        );
        assert_eq!(again.calls.load(Ordering::SeqCst), 0);
        assert_eq!(flow.pending.store().len(), 1, "the entry is kept");
    }

    fn policy_with(domains: &str) -> Policy {
        Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\nmax_fee_zats = 12345\n\n{domains}"),
            "testnet",
        )
        .unwrap()
    }

    // The operator changed the policy between two runs. An entry recorded under the old one
    // never makes the daemon contact a host the new policy removed, or any host while paused,
    // and no change ever pays the old payee: a pinned payee that changed is refused by the
    // guard once the entry expires. Before that, a challenge that still names the paid payee
    // gets the recorded proof again: no money moves, and the resend is checked against the
    // host rule only.
    #[tokio::test]
    async fn a_policy_change_between_runs_never_reaches_a_removed_host_or_pays_the_old_payee() {
        let other = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        let removed = policy_with(
            "[domains.\"elsewhere.example\"]\npay_to = \"utest1x\"\nmax_price_zats = 60000\n",
        );
        let repinned = || {
            policy_with(&format!(
                "[domains.\"api.example.com\"]\npay_to = \"{other}\"\nmax_price_zats = 60000\n"
            ))
        };

        // The domain was removed: no request at all, the entry kept.
        let (d, merchant, _p, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        drop(flow);
        let fetches = merchant.fetches.load(Ordering::SeqCst);
        let again = fresh_payer();
        let flow = reopen_with(
            d.path(),
            merchant.clone(),
            again.clone(),
            1_800_000_010,
            removed,
        );
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "merchant_not_allowed");
        assert_eq!(
            merchant.fetches.load(Ordering::SeqCst),
            fetches,
            "removed host contacted"
        );
        assert_eq!(again.calls.load(Ordering::SeqCst), 0);
        assert_eq!(flow.pending.store().len(), 1, "the entry is kept");

        // Paused: no request either.
        let (d, merchant, _p, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        drop(flow);
        let fetches = merchant.fetches.load(Ordering::SeqCst);
        let again = fresh_payer();
        let flow = reopen(d.path(), merchant.clone(), again.clone(), 1_800_000_010);
        flow.guard
            .lock()
            .unwrap()
            .pause("operator", 1_800_000_010)
            .unwrap();
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "paused");
        assert_eq!(
            merchant.fetches.load(Ordering::SeqCst),
            fetches,
            "paused host contacted"
        );
        assert_eq!(again.calls.load(Ordering::SeqCst), 0);
        assert_eq!(flow.pending.store().len(), 1, "the entry is kept");

        // The pin changed while the entry lives: the recorded proof goes to the same host
        // again, nothing is paid.
        let (d, merchant, _p, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        let first_proof = merchant.seen_signatures.lock().unwrap()[0].clone();
        let proofs_before = merchant.seen_signatures.lock().unwrap().len();
        drop(flow);
        let again = fresh_payer();
        let flow = reopen_with(
            d.path(),
            merchant.clone(),
            again.clone(),
            1_800_000_010,
            repinned(),
        );
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(
            again.calls.load(Ordering::SeqCst),
            0,
            "paid on a changed pin"
        );
        // The merchant keeps every proof of both runs: the second run sent at least one, and
        // only the recorded one.
        let seen = merchant.seen_signatures.lock().unwrap().clone();
        assert!(seen.len() > proofs_before, "the proof was not sent again");
        assert!(
            seen[proofs_before..].iter().all(|p| p == &first_proof),
            "another proof was sent"
        );
        drop(flow);

        // Once it expired, the old payee's challenge is a new purchase the new pin refuses.
        let flow = reopen_with(
            d.path(),
            merchant.clone(),
            again.clone(),
            1_800_010_000,
            repinned(),
        );
        assert_eq!(flow.pending.store().len(), 0, "expired at load");
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_ne!(err.txid.as_deref(), Some(TXID));
        assert_eq!(
            again.calls.load(Ordering::SeqCst),
            0,
            "the old payee was paid"
        );
    }

    // The daemon's sweep task: a store left degraded by a failed write gets its file written
    // one interval later, and new payments are accepted again.
    #[tokio::test]
    async fn the_sweep_task_rewrites_a_degraded_store() {
        let (d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        crate::pending::fail_next_write();
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert!(flow.pending.store().is_degraded());
        assert_eq!(on_disk(d.path(), &flow), 0);
        // The task's shortest interval.
        let task = tokio::spawn(sweep_pending(flow.pending.store().clone(), Duration::ZERO));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(on_disk(d.path(), &flow), 0, "not before one interval");
        let mut waited = 0;
        while flow.pending.store().is_degraded() && waited < 100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            waited += 1;
        }
        assert!(!flow.pending.store().is_degraded());
        assert_eq!(on_disk(d.path(), &flow), 1, "written by the sweep task");
        let _ = flow
            .pay_and_fetch(with_body(post(URL), Some(b"another")))
            .await
            .unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 2, "new payments again");
        task.abort();
    }

    // A sweep asks for the 75 % mark too: entries that left by expiry arm the line again, so
    // the next fill that reaches the mark reports it.
    #[tokio::test]
    async fn a_sweep_arms_the_75_percent_line_again() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        let (d, _merchant, _payer, mut flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        flow.pending = test_pending_capped(&d.path().join("capped"), &flow.guard, 4);
        // Lives 60 s; the two after it live 1060 s.
        flow.config.max_wait = Duration::ZERO;
        let _ = flow
            .pay_and_fetch(with_body(post(URL), Some(b"one")))
            .await
            .unwrap_err();
        flow.config.max_wait = Duration::from_secs(1000);
        for body in [&b"two"[..], b"three"] {
            let _ = flow
                .pay_and_fetch(with_body(post(URL), Some(body)))
                .await
                .unwrap_err();
        }
        let line = "pending-payment store at 75 % of its cap";
        assert_eq!(thread_logs().matches(line).count(), 1, "3 of 4");
        sweep_round(
            flow.pending.store(),
            Instant::now() + Duration::from_secs(100),
        );
        assert_eq!(flow.pending.store().len(), 2);
        let _ = flow
            .pay_and_fetch(with_body(post(URL), Some(b"four")))
            .await
            .unwrap_err();
        assert_eq!(
            thread_logs().matches(line).count(),
            2,
            "reported again after the sweep: {}",
            thread_logs()
        );
    }

    // The entry's time is read after the payment is settled: never before the commit.
    #[tokio::test]
    async fn an_entry_is_dated_after_its_payment_is_settled() {
        static CLOCK: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1_800_000_000);
        let (d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        // Every read of the wall clock is 10 s later than the one before.
        let flow = Flow {
            now: || CLOCK.fetch_add(10, Ordering::SeqCst),
            ..flow
        };
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        let commit_ts = ledger_text(d.path())
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|v| v["event"]["kind"] == "commit")
            .and_then(|v| v["event"]["ts"].as_u64())
            .unwrap();
        let views = flow.pending.store().views(Instant::now());
        assert_eq!(views.len(), 1);
        assert!(
            views[0].created_at > commit_ts,
            "created {} not after the commit at {commit_ts}",
            views[0].created_at
        );
    }

    // No suspension point between a maybe-sent payment with a txid and its record either: a
    // call dropped after its first poll still leaves that payment on record.
    #[tokio::test]
    async fn a_call_dropped_right_after_a_maybe_sent_payment_still_leaves_it_on_record() {
        let (d, _merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let flow = with_payer(
            flow,
            FixedPayer::new(Err(PayError::MaybeSent {
                txid: Some(TXID.into()),
                detail: "broadcast timed out".into(),
            })),
        );
        let mut call = Box::pin(flow.pay_and_fetch(post(URL)));
        let _ = std::future::Future::poll(
            call.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        );
        drop(call);
        assert_eq!(flow.payer.1.load(Ordering::SeqCst), 1);
        assert_eq!(flow.pending.store().len(), 1);
        assert_eq!(on_disk(d.path(), &flow), 1);
    }

    /// A first call that pays and leaves its entry, then the entry rewritten into `how`.
    async fn paid_then(how: crate::pending::Tamper) -> Setup {
        let (d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let _ = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        flow.pending.store().tamper_for_tests(how);
        (d, merchant, payer, flow)
    }

    // A recorded payment that cannot be presented is never replaced by a new payment, whatever
    // the reason: no txid, a proof that is not text, or content that does not open.
    #[tokio::test]
    async fn a_recorded_payment_without_a_txid_is_not_paid_again() {
        let (_d, _m, payer, flow) = paid_then(crate::pending::Tamper::NoTxid).await;
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(
            (err.code, err.message.as_str()),
            ("payment_failed", UNUSABLE_PROOF)
        );
        assert_eq!(err.txid, None);
        assert_eq!(err.contract, NEEDS_OPERATOR);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "not paid again");
    }

    #[tokio::test]
    async fn a_recorded_proof_that_is_not_text_is_not_paid_again() {
        let (_d, _m, payer, flow) = paid_then(crate::pending::Tamper::ProofNotText).await;
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(
            (err.code, err.message.as_str()),
            ("payment_failed", UNUSABLE_PROOF)
        );
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, NEEDS_OPERATOR);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "not paid again");
    }

    #[tokio::test]
    async fn recorded_content_that_does_not_open_is_not_paid_again() {
        let (_d, _m, payer, flow) = paid_then(crate::pending::Tamper::Unopenable).await;
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(
            (err.code, err.message.as_str()),
            ("payment_failed", UNUSABLE_PROOF)
        );
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(err.contract, NEEDS_OPERATOR);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "not paid again");
    }

    // An entry recorded without a proof presents one rebuilt from its txid.
    #[tokio::test]
    async fn an_entry_without_a_proof_presents_one_rebuilt_from_its_txid() {
        let (_d, merchant, payer, flow) = paid_then(crate::pending::Tamper::NoProof).await;
        let first = merchant.seen_signatures.lock().unwrap()[0].clone();
        let err = flow.pay_and_fetch(post(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1, "not paid again");
        let seen = merchant.seen_signatures.lock().unwrap().clone();
        assert_eq!(seen.last(), Some(&first));
    }
}
