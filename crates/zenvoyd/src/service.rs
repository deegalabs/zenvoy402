//! Single owner of the wallet (issue #5, ADR-0011): one task holds the `Wallet` and the seed;
//! payment requests and periodic sync/note-management rounds are serialized through it, so
//! concurrent agent requests can never race for the same notes.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use zenvoy_guard::{ClockState, Guard, ObservedSpend, ReconcileReport, WalletWindow};
use zenvoy_keystore::UnlockedSeed;
use zenvoy_wallet::{
    broadcast, Client, Expired, NoteSplit, OutgoingPayment, Transport, Wallet, WalletStatus,
};

use crate::{
    flow::{PayError, Payer, PaymentGate},
    redact::{Meta, TxidTag},
};

// The log lines that carry wallet or payment values are functions of their own, so a test
// can drive each one (the callers need a live wallet).

/// A failed sync or note-management round. The error text can carry balances and fee ceilings
/// (for example a split that lacks funds), so it is payment metadata.
pub(crate) fn log_round_failure(e: &dyn std::fmt::Display, msg: &str) {
    warn!(error = %Meta(e), "{msg}");
}

pub(crate) fn log_payment_sent(txid: &str, prove_sign: Duration, broadcast: Duration) {
    info!(txid = %TxidTag(txid), prove_sign_ms = prove_sign.as_millis() as u64, broadcast_ms = broadcast.as_millis() as u64, "payment broadcast");
}

fn log_split_sent(txid: &str, prove_sign: Duration) {
    info!(txid = %TxidTag(txid), prove_sign_ms = prove_sign.as_millis() as u64, "split broadcast");
}

/// Chain heights are public; the balance and note counts are the operator's own history (one
/// line per round), so they are debug-level and redacted by type.
pub(crate) fn log_synced(s: &WalletStatus, took: Duration) {
    info!(
        tip = s.chain_tip,
        scanned = s.fully_scanned,
        sync_ms = took.as_millis() as u64,
        "synced"
    );
    debug!(
        ironwood_spendable = %Meta(s.ironwood_spendable),
        ironwood_total = %Meta(s.ironwood_total),
        notes_above_min = %Meta(s.ironwood_notes_above_min),
        "wallet state after sync"
    );
}

/// The wallet window the guard cross-checks and reconciles against (24 h).
const WINDOW_SECS: u64 = 86_400;

/// Logs a change of the clock floor's state (ADR-0031) once, at the moment the guard sees it:
/// a fixed sentence per state, with what the operator can do and no time, amount or host.
pub(crate) fn log_clock_transition(guard: &mut Guard, now: u64) {
    match guard.clock_transition(now) {
        Some(ClockState::Agrees) => info!("system clock agrees with the wallet's chain view again; payments and internal operations are allowed"),
        Some(ClockState::ClockAhead) => warn!("system clock is more than 2 h ahead of the wallet's chain view; payments and internal operations are refused until the wallet syncs or the clock is corrected"),
        Some(ClockState::ClockBehind) => warn!("system clock is more than 2 h behind the wallet's chain view; payments and internal operations are refused until the clock is corrected, or, if the clock is right, the block times lightwalletd served are ahead of it: check the lightwalletd server"),
        Some(ClockState::LedgerAhead) => warn!("the spend ledger's last entry is dated more than 2 h after the wallet's chain view while the clock agrees with it (it was written while the clock, or the block times lightwalletd served, ran ahead); `zenvoyd ledger verify` shows how far; payments and internal operations are refused until the chain reaches that time, or stop the daemon and start a new ledger with `zenvoyd ledger reset --confirm-budget-reset`"),
        None => {}
    }
}

/// #189: whether the policy's expiry (#183) stops the daemon's internal operations at `now`.
/// Rounds then end after sync, so `status` stays current, without calling
/// `authorize_internal`; the stop is logged once, not every round.
fn internal_stopped_by_expiry(guard: &mut Guard, now: u64) -> bool {
    match guard.expiry_report(now) {
        Some(true) => {
            warn!("the policy expired (expires_at in policy.toml): the note split and other internal operations are stopped; sync goes on");
            true
        }
        Some(false) => true,
        None => false,
    }
}

enum Command {
    Pay {
        to: String,
        zats: u64,
        memo: Option<String>,
        max_fee_zats: u64,
        reply: oneshot::Sender<Result<String, PayError>>,
    },
    Status {
        reply: oneshot::Sender<Result<WalletStatus, String>>,
    },
}

/// Cheap, cloneable handle to the wallet task.
#[derive(Clone)]
pub struct WalletHandle {
    tx: mpsc::Sender<Command>,
}

impl WalletHandle {
    pub async fn status(&self) -> Result<WalletStatus, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Status { reply })
            .await
            .map_err(|_| "wallet task stopped".to_string())?;
        rx.await.map_err(|_| "wallet task stopped".to_string())?
    }
}

#[async_trait]
impl Payer for WalletHandle {
    async fn pay(
        &self,
        to: &str,
        zats: u64,
        memo: Option<String>,
        max_fee_zats: u64,
    ) -> Result<String, PayError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Pay {
                to: to.to_string(),
                zats,
                memo,
                max_fee_zats,
                reply,
            })
            .await
            .map_err(|_| PayError::NotSent("wallet task stopped".into()))?;
        // Once queued, the wallet task may have broadcast before it stopped.
        rx.await.map_err(|_| PayError::MaybeSent {
            txid: None,
            detail: "wallet task stopped during the payment".into(),
        })?
    }
}

/// Payer for one-shot operator commands (`send`): it connects to lightwalletd, bootstrapping
/// Tor if asked, only when `pay` is called, i.e. after the guard has decided.
pub struct OneShotPayer<'a> {
    pub wallet: tokio::sync::Mutex<Wallet>,
    pub seed: &'a UnlockedSeed,
    pub server: String,
    pub tor: bool,
    pub dir: std::path::PathBuf,
    pub split: NoteSplit,
}

#[async_trait]
impl Payer for OneShotPayer<'_> {
    async fn pay(
        &self,
        to: &str,
        zats: u64,
        memo: Option<String>,
        max_fee_zats: u64,
    ) -> Result<String, PayError> {
        let transport = crate::base_transport(self.tor, &self.dir)
            .await
            .map_err(|e| PayError::NotSent(e.to_string()))?;
        let lwd = Lightwalletd::new(self.server.clone(), transport);
        let mut wallet = self.wallet.lock().await;
        pay_once(
            &mut wallet,
            &lwd,
            self.seed,
            to,
            zats,
            memo.as_deref(),
            self.split,
            max_fee_zats,
        )
        .await
    }
}

/// A lightwalletd endpoint and the transport used to reach it (ADR-0013).
#[derive(Clone, Debug)]
pub struct Lightwalletd {
    pub server: String,
    pub transport: Transport,
    pub deadlines: NetDeadlines,
}

impl Lightwalletd {
    /// The endpoint with the default deadlines.
    pub fn new(server: String, transport: Transport) -> Self {
        Self {
            server,
            transport,
            deadlines: NetDeadlines::default(),
        }
    }

    pub async fn connect(&self) -> Result<Client> {
        Ok(self
            .transport
            .connect_within(&self.server, self.deadlines.lightwalletd)
            .await?)
    }
}

/// How long each stretch of work against lightwalletd may take, so a silent or slow server
/// cannot hold the wallet task (and every payment queued behind it) forever.
#[derive(Clone, Copy, Debug)]
pub struct NetDeadlines {
    /// Connecting and each call (the wallet's own deadlines).
    pub lightwalletd: zenvoy_wallet::Deadlines,
    /// A payment's connect and sync, before any transaction exists: past it the payment is
    /// "not sent".
    pub sync: Duration,
    /// Handing a built transaction to the node: past it the payment is "maybe sent".
    pub broadcast: Duration,
    /// A background round's connect and sync; the next round starts over.
    pub round: Duration,
}

impl Default for NetDeadlines {
    fn default() -> Self {
        Self {
            lightwalletd: zenvoy_wallet::Deadlines::default(),
            sync: Duration::from_secs(120),
            broadcast: Duration::from_secs(60),
            round: Duration::from_secs(600),
        }
    }
}

/// Connects to lightwalletd and syncs the wallet; the caller bounds it with a deadline.
pub(crate) async fn connect_and_sync(
    wallet: &mut Wallet,
    lightwalletd: &Lightwalletd,
) -> Result<(Client, Duration)> {
    let mut client = lightwalletd.connect().await?;
    let took = wallet.sync(&mut client).await?;
    Ok((client, took))
}

/// A split's broadcast within `limit`; past it, an error (the split may have been relayed, so
/// the caller keeps its fee ceiling reserved, as for any broadcast failure).
pub(crate) async fn broadcast_within(
    client: &mut Client,
    tx: &zenvoy_wallet::BuiltTx,
    limit: Duration,
) -> Result<Duration> {
    tokio::time::timeout(limit, broadcast(client, tx))
        .await
        .map_err(|_| anyhow::anyhow!(late("broadcast", limit)))?
        .map_err(Into::into)
}

/// Runs `work` within `limit`; past it, an error that names the stretch. For the operator's
/// one-shot paths in `main`; the wallet task uses the named helpers above.
pub(crate) async fn within_deadline<T, E: Into<anyhow::Error>>(
    limit: Duration,
    what: &'static str,
    work: impl std::future::Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| anyhow::anyhow!(late(what, limit)))?
        .map_err(Into::into)
}

/// The error text of a stretch that passed its deadline.
fn late(what: &str, limit: Duration) -> String {
    format!(
        "lightwalletd: {what} did not finish within {} s",
        limit.as_secs()
    )
}

pub struct ServiceConfig {
    pub lightwalletd: Lightwalletd,
    pub split: NoteSplit,
    pub interval: Duration,
}

/// Spawns the wallet task. It runs a sync + note-management round every `interval` and
/// serves commands in between, one at a time.
pub fn spawn(
    mut wallet: Wallet,
    seed: UnlockedSeed,
    guard: Arc<Mutex<Guard>>,
    config: ServiceConfig,
) -> (WalletHandle, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<Command>(32);
    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(config.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    None => break,
                    Some(Command::Pay { to, zats, memo, max_fee_zats, reply }) => {
                        let res = pay_once(&mut wallet, &config.lightwalletd, &seed, &to, zats, memo.as_deref(), config.split, max_fee_zats)
                            .await;
                        let _ = reply.send(res);
                    }
                    Some(Command::Status { reply }) => {
                        let _ = reply.send(wallet.status(config.split.min_note_value).map_err(|e| e.to_string()));
                    }
                },
                _ = ticker.tick() => {
                    if let Err(e) = round(&mut wallet, &guard, &config.lightwalletd, &seed, config.split).await {
                        log_round_failure(&e, "round failed; will retry");
                    }
                }
            }
        }
        // `seed` is zeroized when the task ends.
    });
    (WalletHandle { tx }, task)
}

/// Builds, proves and broadcasts one payment; returns the txid. Callers must have obtained a
/// guard reservation first. Errors before broadcast are [`PayError::NotSent`] (among them a
/// fee above `max_fee_zats`, refused before the key is derived); a broadcast error is
/// [`PayError::MaybeSent`] (the node may have relayed it before failing).
#[allow(clippy::too_many_arguments)] // one call site per spend path; a params struct would widen the diff
pub async fn pay_once(
    wallet: &mut Wallet,
    lightwalletd: &Lightwalletd,
    seed: &UnlockedSeed,
    to: &str,
    zats: u64,
    memo: Option<&str>,
    split: NoteSplit,
    max_fee_zats: u64,
) -> Result<String, PayError> {
    let not_sent = |e: &dyn std::fmt::Display| PayError::NotSent(e.to_string());
    let limit = lightwalletd.deadlines.sync;
    let (mut client, _) = tokio::time::timeout(limit, connect_and_sync(wallet, lightwalletd))
        .await
        .map_err(|_| PayError::NotSent(late("connect and sync", limit)))?
        .map_err(|e| not_sent(&e))?;
    // Proving is CPU-bound (~1.7 s); keep it off the async worker's cooperative budget.
    // Every error up to here, `FeeAboveCeiling` included, happens before a transaction
    // exists: "not sent".
    let txs = tokio::task::block_in_place(|| {
        wallet.build_payment(seed, to, zats, memo, split, max_fee_zats)
    })
    .map_err(|e| not_sent(&e))?;
    let tx = match txs.as_slice() {
        [single] => single,
        _ => {
            return Err(PayError::NotSent(
                "multi-transaction proposals are not supported".into(),
            ))
        }
    };
    let ms = transmit_within(
        &tx.txid,
        lightwalletd.deadlines.broadcast,
        broadcast(&mut client, tx),
    )
    .await?;
    log_payment_sent(&tx.txid, tx.prove_sign, ms);
    Ok(tx.txid.clone())
}

/// The step that hands a built transaction to the network. Every failure here is
/// [`PayError::MaybeSent`], with the transaction's id: the node may have relayed the
/// transaction before the error (a timeout, a dropped connection, an error code that says
/// otherwise, no answer within `limit`), so the reservation must stay open and the id must
/// reach the caller. `send` is the broadcast, injectable so the classification is tested
/// without a network.
async fn transmit_within<E: std::fmt::Display>(
    txid: &str,
    limit: Duration,
    send: impl std::future::Future<Output = Result<Duration, E>>,
) -> Result<Duration, PayError> {
    let maybe_sent = |detail: String| PayError::MaybeSent {
        txid: Some(txid.to_string()),
        detail,
    };
    match tokio::time::timeout(limit, send).await {
        Ok(sent) => sent.map_err(|e| maybe_sent(e.to_string())),
        Err(_) => Err(maybe_sent(format!(
            "no answer within {} s",
            limit.as_secs()
        ))),
    }
}

/// One of the wallet's recorded outgoing payments as the guard's cross-check sees it: the
/// value and the fee apart, so each is compared with its own counterpart. A payment for which
/// the wallet recorded no fee counts the policy's ceiling (`fallback_fee_zats`), never zero.
/// This is the only conversion from a wallet record to the guard's view: the cross-check and
/// the reconciliation window both go through it.
pub fn observed_spend(p: OutgoingPayment, fallback_fee_zats: u64) -> ObservedSpend {
    ObservedSpend {
        ts: p.ts,
        pay_to: p.to,
        amount_zats: p.zats,
        fee_zats: p.fee_zats.unwrap_or(fallback_fee_zats),
        txid: p.txid,
    }
}

/// The wallet's own record of payments sent to others in the last 24h, for the guard's
/// ledger cross-check (issue #8). `fallback_fee_zats`: see [`observed_spend`].
pub fn observed_spends(
    wallet: &Wallet,
    now: u64,
    fallback_fee_zats: u64,
) -> Result<Vec<ObservedSpend>> {
    Ok(wallet_window(wallet, now, Expired::Exclude, fallback_fee_zats)?.spends)
}

/// What the guard needs from the wallet before it approves anything: the cross-check (I-034)
/// and the chain view (ADR-0031), the time of the newest block the wallet's sync scanned. The
/// only reader of either for the guard; the chain view has no other source.
pub struct WalletView {
    pub spends: Vec<ObservedSpend>,
    pub chain_time: Option<u64>,
}

/// The 24 h window is cut at the guard's clock (ADR-0031): `now`, never later than the chain
/// view plus the tolerance, so a read while the clock is ahead still covers the window the
/// guard counts. The guard's clock is never earlier than that, so the read always covers it.
pub fn wallet_view(wallet: &Wallet, now: u64, fallback_fee_zats: u64) -> Result<WalletView> {
    let chain_time = wallet.chain_time()?;
    let at = chain_time.map_or(now, |chain| {
        now.min(chain.saturating_add(zenvoy_guard::CLOCK_TOLERANCE_SECS))
    });
    Ok(WalletView {
        spends: observed_spends(wallet, at, fallback_fee_zats)?,
        chain_time,
    })
}

/// Loads the wallet view into a guard that no payment is using yet (operator commands, start).
/// An error leaves the guard refusing payments (fail closed).
pub fn load_wallet_view(guard: &mut Guard, wallet: &Wallet, now: u64) -> Result<()> {
    guard.clear_observed_spends();
    let view = wallet_view(wallet, now, guard.policy().max_fee_zats)?;
    guard.set_observed_spends(view.spends);
    guard.set_chain_view(view.chain_time);
    Ok(())
}

/// The wallet's spends for `zenvoyd ledger export` (ADR-0037): from `since` minus the match
/// slack (so a spend near the start can still match its reservation), expired ones included,
/// cut at the guard's clock as [`wallet_view`] does. Returns the chain view with it. Read-only.
pub fn audit_window(
    wallet: &zenvoy_wallet::WalletReader,
    since: u64,
    now: u64,
    fallback_fee_zats: u64,
) -> Result<(WalletWindow, Option<u64>)> {
    let chain_time = wallet.chain_time()?;
    let at = chain_time.map_or(now, |chain| {
        now.min(chain.saturating_add(zenvoy_guard::CLOCK_TOLERANCE_SECS))
    });
    let from = since.saturating_sub(zenvoy_guard::RECONCILE_SLACK_SECS);
    let payments = wallet.outgoing_since(from, at, Expired::Include)?;
    Ok((window_of(from, payments, fallback_fee_zats), chain_time))
}

fn wallet_window(
    wallet: &Wallet,
    now: u64,
    expired: Expired,
    fallback_fee_zats: u64,
) -> Result<WalletWindow> {
    let since = now.saturating_sub(WINDOW_SECS);
    let payments = wallet.outgoing_since(since, now, expired)?;
    Ok(window_of(since, payments, fallback_fee_zats))
}

/// The guard's window over `payments`, each converted by [`observed_spend`]. It names no
/// wallet database; [`reconcile_stale`] adds the one it reads.
fn window_of(since: u64, payments: Vec<OutgoingPayment>, fallback_fee_zats: u64) -> WalletWindow {
    WalletWindow {
        since,
        spends: payments
            .into_iter()
            .map(|p| observed_spend(p, fallback_fee_zats))
            .collect(),
        database: None,
    }
}

/// The wallet database's identity (ADR-0032), or `None` when it cannot be shown. An error is
/// logged without its text (it can name wallet details) and only withholds automatic
/// releases; it never stops the daemon.
fn database_id(wallet: &Wallet) -> Option<String> {
    match wallet.database_id() {
        Ok(id) => id,
        Err(e) => {
            warn!(error = %Meta(&e), "could not read the wallet database identity; interrupted reservations are not released automatically");
            None
        }
    }
}

/// Records in the ledger that the daemon uses this wallet database from now on (ADR-0032),
/// so a reservation made after this point can later be released against it. Call it before
/// any reservation can be made against the database: at startup, inside
/// [`create_account_and_record`], and inside [`send_guard`]. A database whose identity cannot
/// be shown is recorded as "no database shown" when the last record names one, so no later
/// reservation is taken for that database's. A ledger write failure is an error.
pub fn record_wallet_database(wallet: &Wallet, guard: &Mutex<Guard>, now: u64) -> Result<bool> {
    let id = database_id(wallet);
    let recorded = guard
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_wallet_database(id.as_deref(), now)?;
    match (recorded, id) {
        (true, Some(_)) => info!("wallet database recorded in the ledger; reservations made before it are not released automatically"),
        (true, None) => warn!("wallet database identity not shown; reservations made from now on are not released automatically"),
        (false, _) => {}
    }
    Ok(recorded)
}

/// `run`'s account step: creates the account if the database has none (`create` reaches
/// lightwalletd in the daemon; tests pass an offline fixture), then records the database
/// before the agent API exists, so every reservation of this process follows its record.
pub async fn create_account_and_record<F>(
    wallet: &mut Wallet,
    guard: &Mutex<Guard>,
    now: u64,
    create: F,
) -> Result<()>
where
    F: AsyncFnOnce(&mut Wallet) -> Result<()>,
{
    create(wallet).await?;
    record_wallet_database(wallet, guard, now)?;
    Ok(())
}

/// `send`'s guard: loads the wallet cross-check and chain view (fail closed on error) and
/// records the database the payment will be built in, before the guard can reserve. The
/// wallet is not synced first (no network before the guard decides): after more than the
/// clock tolerance without a sync, `send` is refused until the wallet syncs (ADR-0031).
pub fn send_guard(mut guard: Guard, wallet: &Wallet, now: u64) -> Result<Mutex<Guard>> {
    load_wallet_view(&mut guard, wallet, now)?;
    let guard = Mutex::new(guard);
    record_wallet_database(wallet, &guard, now)?;
    Ok(guard)
}

/// Settles reservations a previous process left open (issue #22). Call at startup, before
/// any payment can be evaluated, with the wallet as stored on disk (before syncing): every
/// transaction the wallet built is recorded there before broadcast, and expired ones are
/// included so a partial scan cannot make a sent payment look absent. Only payment
/// reservations are settled here; a note split's authorization is settled by its build step
/// alone.
pub fn reconcile_stale(
    wallet: &Wallet,
    guard: &Arc<Mutex<Guard>>,
    now: u64,
) -> Result<ReconcileReport> {
    // A wallet without an account was recreated (or never used): it cannot show that any
    // payment was never built, so it settles nothing.
    if !wallet.has_account()? {
        warn!("wallet has no account yet; open reservations are left for a later start");
        return Ok(ReconcileReport::default());
    }
    let fallback_fee = guard
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .policy()
        .max_fee_zats;
    let mut window = wallet_window(wallet, now, Expired::Include, fallback_fee)?;
    window.database = database_id(wallet);
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    Ok(g.reconcile_stale(&window, now, now)?)
}

/// Startup step before the agent API exists: load the wallet cross-check (fail closed on
/// error), record the wallet database when it has an account (ADR-0032), then settle
/// reservations a previous process left open. A reconciliation error
/// leaves them open and counting, so it is logged rather than fatal.
pub fn prepare_guard(wallet: &Wallet, guard: &Arc<Mutex<Guard>>, now: u64) -> Result<()> {
    refresh_observed(wallet, guard)?;
    record_wallet_database(wallet, guard, now)?;
    match reconcile_stale(wallet, guard, now) {
        Ok(r) if r == ReconcileReport::default() => {}
        Ok(r) => info!(
            committed = ?r.committed.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            released = ?r.released,
            unverifiable = ?r.unverifiable,
            "reconciled reservations left open by a previous run"
        ),
        Err(e) => warn!(error = %e, "could not reconcile stale reservations; they keep counting"),
    }
    Ok(())
}

/// The longest the daemon spends writing the answers of calls still open after the pay steps
/// are done (ADR-0030, shutdown). Total shutdown time is at most `--shutdown-wait` plus this.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(5);

/// The whole shutdown sequence (ADR-0030, shutdown):
///
/// 1. at one moment: stop accepting connections, close the payment gate, set the level-triggered
///    signal (calls in the retry sleep wake, no call starts a new send);
/// 2. wait up to `wait` for pay steps, which the signal never touches;
/// 3. drain, up to `min(wait, DRAIN_LIMIT)`: wait until every connection slot is back, which
///    means every answer is written; at the last fifth of the limit the calls still running
///    are answered from the step they are in (`PaymentGate::cut_calls`);
/// 4. take the guard lock, stop the wallet task.
///
/// Returns false if the pay-step wait expired.
pub async fn shutdown_answering(
    gate: &PaymentGate,
    control: &crate::ipc::Control,
    guard: &Mutex<Guard>,
    wait: Duration,
    wallet_task: tokio::task::JoinHandle<()>,
) -> bool {
    control.stop();
    gate.begin_shutdown();
    let settled = gate.close_and_wait(wait).await;
    // Counted now: the cut below drops the calls still in their pay step, and the count after
    // it would read zero.
    let in_flight = gate.in_flight();
    let drain = wait.min(DRAIN_LIMIT);
    let grace = drain / 5;
    if !control.drained(drain.saturating_sub(grace)).await {
        warn!("drain limit reached; answering the calls still running");
        gate.cut_calls();
        let _ = control.drained(grace).await;
    }
    if !settled {
        warn!(
            in_flight,
            "shutdown wait expired; their reservations stay open and are reconciled at the next start"
        );
    }
    // Every ledger append happens under this lock and contains no await, so taking it waits
    // out an append in progress. Later appends by tasks the runtime is about to drop still
    // complete whole lines: the runtime finishes the poll in progress before the process
    // exits. A hard kill (SIGKILL) has no such guarantee.
    drop(guard.lock().unwrap_or_else(|e| e.into_inner()));
    wallet_task.abort();
    settled
}

/// Refreshes the guard's cross-check and chain view (ADR-0031) in one read; on failure the
/// guard refuses payments until the next successful refresh (fail closed). The ledger position
/// is taken before the wallet is read, so reservations made meanwhile count on top of the view
/// (ADR-0019). A change of the clock floor's state is logged here once.
pub fn refresh_observed(wallet: &Wallet, guard: &Arc<Mutex<Guard>>) -> Result<()> {
    let (marker, fallback_fee) = {
        let g = guard.lock().unwrap_or_else(|e| e.into_inner());
        (g.observation_marker(), g.policy().max_fee_zats)
    };
    let now = crate::unix_now();
    let result = wallet_view(wallet, now, fallback_fee);
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(view) => {
            g.set_observed_spends_since(view.spends, marker);
            g.set_chain_view(view.chain_time);
            log_clock_transition(&mut g, now);
            Ok(())
        }
        Err(e) => {
            g.clear_observed_spends();
            Err(e)
        }
    }
}

/// Settles the guard's authorization of a note split after the build step. A split that failed
/// to build produced nothing that can leave the wallet, so its fee ceiling is given back (a
/// failing split would otherwise consume the budget every round, for 24 h). Call this only for
/// the build step: once a transaction exists and is being broadcast the outcome can be
/// ambiguous and the authorization stays.
pub fn settle_split_build<T, E: std::fmt::Display>(
    guard: &mut Guard,
    authorization: u64,
    built: Result<T, E>,
) -> Result<T, E> {
    if let Err(e) = &built {
        let reason = format!("split not built: {e}");
        if let Err(denial) = guard.release_internal(authorization, &reason, crate::unix_now()) {
            warn!(%denial, "could not release a failed split's authorization");
        }
    }
    built
}

/// The guarded path of a note split, shared by the daemon round and the operator command:
/// the guard authorizes the fee ceiling, `build` produces the transactions (and whatever the
/// broadcast needs), the authorization is settled with [`settle_split_build`], then each
/// transaction is handed to `send`. A failure of `send` never releases the authorization.
pub async fn authorize_build_and_send_split<C, T>(
    guard: &Mutex<Guard>,
    purpose: &str,
    build: impl AsyncFnOnce(u64) -> Result<(C, Vec<T>)>,
    mut send: impl AsyncFnMut(&mut C, &T) -> Result<()>,
) -> Result<()> {
    let (max_fee_zats, authorization) = {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        let ceiling = g.policy().max_fee_zats;
        let now = crate::unix_now();
        log_clock_transition(&mut g, now);
        let id = g.authorize_internal(purpose, ceiling, now)?;
        (ceiling, id)
    };
    let built = build(max_fee_zats).await;
    let (mut carrier, txs) = {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        settle_split_build(&mut g, authorization, built)?
    };
    for tx in txs {
        send(&mut carrier, &tx).await?;
    }
    Ok(())
}

/// The log line of a pause for a wallet spend the guard did not authorise (#186). Fixed: no
/// host, amount, payee, txid or count.
pub const UNMATCHED_PAUSE_LOG: &str = "the wallet shows a spend the guard did not authorise; payments are paused until `zenvoyd resume` (stop the daemon and run `zenvoyd ledger export` to see it)";

/// The step of a daemon round after a successful sync: refresh the guard's view of the wallet
/// ([`refresh_observed`]), then let the guard pause on a spend it did not authorise
/// ([`Guard::check_unmatched`], #186). Only [`round`] calls it: startup and operator commands
/// load the view without the check, so they never pause.
pub fn refresh_and_check(wallet: &Wallet, guard: &Arc<Mutex<Guard>>) -> Result<()> {
    refresh_observed(wallet, guard)?;
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    if g.check_unmatched(crate::unix_now())?.is_some() {
        warn!("{UNMATCHED_PAUSE_LOG}");
    }
    Ok(())
}

/// The sync step of [`round`]: connect, sync, read the status, refresh and check.
async fn sync_and_check(
    wallet: &mut Wallet,
    guard: &Arc<Mutex<Guard>>,
    lightwalletd: &Lightwalletd,
    split: NoteSplit,
) -> Result<(Client, WalletStatus)> {
    let limit = lightwalletd.deadlines.round;
    let (client, took) = tokio::time::timeout(limit, connect_and_sync(wallet, lightwalletd))
        .await
        .map_err(|_| anyhow::anyhow!(late("connect and sync", limit)))??;
    let s = after_sync(wallet, guard, split, took)?;
    Ok((client, s))
}

/// What a round does once its sync succeeded: read the status, refresh the guard's wallet view
/// and run the unmatched-spend check (#186). Kept apart from the network so tests drive it.
fn after_sync(
    wallet: &Wallet,
    guard: &Arc<Mutex<Guard>>,
    split: NoteSplit,
    took: Duration,
) -> Result<WalletStatus> {
    let s = wallet.status(split.min_note_value)?;
    log_synced(&s, took);
    refresh_and_check(wallet, guard)?;
    Ok(s)
}

/// One daemon round: sync, then top up spendable notes if below target (ADR-0009).
pub async fn round(
    wallet: &mut Wallet,
    guard: &Arc<Mutex<Guard>>,
    lightwalletd: &Lightwalletd,
    seed: &UnlockedSeed,
    split: NoteSplit,
) -> Result<()> {
    let synced = sync_and_check(wallet, guard, lightwalletd, split).await;
    if synced.is_err() {
        // A failed round breaks the run of consecutive sightings (#186).
        guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .forget_unmatched();
    }
    let (client, s) = synced?;

    {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_paused() {
            // Kill switch engaged: no internal operations either; nothing to warn about.
            return Ok(());
        }
        if internal_stopped_by_expiry(&mut g, crate::unix_now()) {
            return Ok(());
        }
    }
    let target = split.target_notes.get();
    // Headroom for the split's own fee. It does not price the split: the wallet's proposal sets
    // the fee (ZIP 317 with the ZIP 2009 schedule, ADR-0038) and `max_fee_zats` bounds it.
    let needed = (target as u64)
        .saturating_mul(split.min_note_value.into_u64())
        .saturating_add(20_000);
    let pending_change = s.ironwood_total > s.ironwood_spendable;
    if s.ironwood_notes_above_min < target && s.ironwood_spendable >= needed && !pending_change {
        info!(target, "note count below target; splitting");
        // Even self-transfers need a guard decision: bounded per 24h, and their fee ceiling is
        // counted against the budget. The wallet enforces the same ceiling.
        let wallet = &mut *wallet;
        let broadcast_limit = lightwalletd.deadlines.broadcast;
        authorize_build_and_send_split(
            guard,
            "auto split",
            // Never broadcast in the build step: a failure here releases the ceiling, and a
            // failed broadcast must keep it (the relay may have accepted the split).
            async move |max_fee_zats| {
                let txs =
                    tokio::task::block_in_place(|| wallet.build_split(seed, split, max_fee_zats))?;
                Ok((client, txs))
            },
            async move |client, tx| {
                broadcast_within(client, tx, broadcast_limit).await?;
                log_split_sent(&tx.txid, tx.prove_sign);
                Ok(())
            },
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use zenvoy_guard::{Ledger, LedgerKey, Policy, SpendIntent, LEDGER_FILE};
    use zenvoy_wallet::NetworkKind;

    /// The fee ceiling of the test policies.
    const CEILING: u64 = 25_000;
    // A payee that decodes (the one of flow.rs's tests): startup reconciliation releases only a
    // reservation whose payee decodes (#243).
    const PAY_TO: &str = "utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju";
    /// The chain view of the test guards: synced up to the moment the guard is made (ADR-0031).
    /// The clock-floor tests set their own, or read it from a wallet database.
    fn chain_now() -> u64 {
        crate::unix_now()
    }

    fn split_guard() -> (tempfile::TempDir, Guard) {
        let policy = Policy::from_toml(
            "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\nmax_fee_zats = 25000\nmax_internal_per_day = 24\n",
            "testnet",
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, crate::unix_now()).unwrap();
        (
            dir,
            Guard::new(policy, ledger)
                .with_observed_spends(vec![])
                .with_chain_view(chain_now()),
        )
    }

    /// A split that fails to build gives its ceiling back; one that was built keeps it.
    #[test]
    fn a_split_that_fails_to_build_does_not_keep_its_budget() {
        let (_d, mut g) = split_guard();
        for _ in 0..10 {
            let id = g
                .authorize_internal("auto split", 25_000, crate::unix_now())
                .unwrap();
            let r: Result<(), String> = settle_split_build(&mut g, id, Err("proposal".into()));
            assert!(r.is_err());
        }
        assert_eq!(g.usage(crate::unix_now()).total, 0);
        let id = g
            .authorize_internal("auto split", 25_000, crate::unix_now())
            .unwrap();
        let r: Result<u8, String> = settle_split_build(&mut g, id, Ok(7));
        assert_eq!(r, Ok(7));
        assert_eq!(g.usage(crate::unix_now()).total, 25_000);
    }

    fn total(g: &Mutex<Guard>) -> u64 {
        g.lock().unwrap().usage(crate::unix_now()).total
    }

    /// The guarded split path with fakes: a build that fails gives the ceiling back and sends
    /// nothing. The guard has decided before the build runs (I-020): the ceiling is already
    /// counted inside the build step.
    #[tokio::test]
    async fn the_split_path_gives_the_ceiling_back_when_the_build_fails() {
        let (_d, g) = split_guard();
        let guard = Mutex::new(g);
        let sent = std::cell::Cell::new(0u32);

        let r = authorize_build_and_send_split(
            &guard,
            "test split",
            async |_| -> Result<((), Vec<u8>)> {
                assert_eq!(
                    total(&guard),
                    25_000,
                    "the guard must have authorized before anything is built"
                );
                bail!("proposal failed")
            },
            async |_: &mut (), _: &u8| {
                sent.set(sent.get() + 1);
                Ok(())
            },
        )
        .await;
        assert!(r.is_err());
        assert_eq!(sent.get(), 0);
        assert_eq!(
            total(&guard),
            0,
            "a failed build must give the ceiling back"
        );
    }

    /// A send that fails after the build keeps the ceiling, whatever the error.
    #[tokio::test]
    async fn the_split_path_keeps_the_ceiling_when_the_broadcast_fails() {
        let (_d, g) = split_guard();
        let guard = Mutex::new(g);
        let sent = std::cell::Cell::new(0u32);

        let r = authorize_build_and_send_split(
            &guard,
            "test split",
            async |ceiling| {
                assert_eq!(ceiling, 25_000);
                assert_eq!(
                    total(&guard),
                    25_000,
                    "the guard must have authorized before anything is built"
                );
                Ok(((), vec![1u8, 2]))
            },
            async |_: &mut (), _: &u8| -> Result<()> {
                sent.set(sent.get() + 1);
                bail!("broadcast failed after the relay accepted it")
            },
        )
        .await;
        assert!(r.is_err());
        assert_eq!(sent.get(), 1);
        assert_eq!(
            total(&guard),
            25_000,
            "a failed broadcast must keep the ceiling"
        );
    }

    fn outgoing(fee_zats: Option<u64>) -> OutgoingPayment {
        OutgoingPayment {
            ts: 1_800_000_000,
            to: "utest1payee".into(),
            zats: 50_000,
            fee_zats,
            txid: Some("aa11".into()),
        }
    }

    /// The cross-check carries the wallet's recorded fee next to the value, so the guard counts
    /// what really left the wallet and can compare each with its own counterpart.
    #[test]
    fn the_cross_check_carries_the_wallets_value_and_recorded_fee() {
        let s = observed_spend(outgoing(Some(10_000)), 25_000);
        assert_eq!((s.amount_zats, s.fee_zats), (50_000, 10_000));
        assert_eq!(s.outflow(), 60_000);
        assert_eq!(s.pay_to, "utest1payee");
        assert_eq!(s.ts, 1_800_000_000);
        assert_eq!(s.txid.as_deref(), Some("aa11"));
    }

    /// A payment whose fee the wallet did not record counts the policy ceiling, not zero.
    #[test]
    fn a_payment_without_a_recorded_fee_counts_the_ceiling() {
        let s = observed_spend(outgoing(None), 25_000);
        assert_eq!((s.amount_zats, s.fee_zats), (50_000, 25_000));
        assert_eq!(s.outflow(), 75_000);
    }

    fn guard_at(dir: &std::path::Path, create: bool) -> Guard {
        let policy = Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\nmax_fee_zats = {CEILING}\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"),
            "testnet",
        )
        .unwrap();
        let key = LedgerKey::derive(&[5u8; 64]).unwrap();
        let path = dir.join(LEDGER_FILE);
        let ledger = if create {
            Ledger::create(&path, key, 1).unwrap()
        } else {
            Ledger::open(&path, key).unwrap()
        };
        Guard::new(policy, ledger)
            .with_observed_spends(vec![])
            .with_chain_view(chain_now())
    }

    fn intent(amount_zats: u64) -> SpendIntent<'static> {
        SpendIntent {
            https: true,
            host: "api.example.com",
            resource: "/r",
            method: None,
            pay_to: PAY_TO,
            amount_zats,
        }
    }

    // Once queued, the wallet task may have broadcast before stopping: never "not sent".
    #[tokio::test]
    async fn a_wallet_task_that_stops_mid_payment_is_maybe_sent() {
        let (tx, mut rx) = mpsc::channel::<Command>(1);
        let handle = WalletHandle { tx };
        let task = tokio::spawn(async move {
            // Take the payment, then stop without replying.
            let cmd = rx.recv().await;
            drop(cmd);
        });
        let err = handle.pay("utest1x", 1, None, CEILING).await.unwrap_err();
        assert!(matches!(err, PayError::MaybeSent { .. }), "{err:?}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_wallet_task_already_stopped_is_not_sent() {
        let (tx, rx) = mpsc::channel::<Command>(1);
        drop(rx);
        let err = WalletHandle { tx }
            .pay("utest1x", 1, None, CEILING)
            .await
            .unwrap_err();
        assert!(matches!(err, PayError::NotSent(_)), "{err:?}");
    }

    #[test]
    fn startup_preparation_reconciles_after_loading_the_cross_check() {
        let dir = tempfile::tempdir().unwrap();
        {
            let _ = guard_at(dir.path(), true);
        }
        let mut g = guard_at(dir.path(), false);
        g.clear_observed_spends();
        let guard = Arc::new(Mutex::new(g));
        let wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        wallet
            .fixture_scanned_block(4_600_100, crate::unix_now())
            .unwrap();
        prepare_guard(&wallet, &guard, crate::unix_now()).unwrap();
        let g = guard.lock().unwrap();
        assert!(
            g.check(&intent(1), crate::unix_now()).is_ok(),
            "cross-check loaded"
        );
    }

    // A recreated wallet database (no account) cannot prove a stale payment was never built.
    #[test]
    fn startup_releases_nothing_against_a_wallet_without_an_account() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let id = {
            let mut g = guard_at(dir.path(), true);
            g.evaluate(&intent(50_000), now - 60).unwrap().id()
        };
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), false)));
        let wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let report = reconcile_stale(&wallet, &guard, now).unwrap();
        assert!(report.released.is_empty());
        let g = guard.lock().unwrap();
        assert_eq!(g.open_reservations(), vec![id]);
        assert_eq!(
            g.usage(now).total,
            50_000 + CEILING,
            "keeps counting, price plus ceiling"
        );
    }

    /// An interrupted payment (reserved, then the process died) whose wallet record has the
    /// same value as the price, a recorded fee and a txid. Returns the reservation id, the new
    /// process's guard and the wallet window made by the one conversion, `observed_spend`.
    fn interrupted_then_recorded(
        fee_zats: Option<u64>,
    ) -> (tempfile::TempDir, u64, Guard, WalletWindow, u64) {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let id = {
            let mut g = guard_at(dir.path(), true);
            g.evaluate(&intent(50_000), now - 120).unwrap().id()
        };
        let g = guard_at(dir.path(), false);
        let window = window_of(
            now - WINDOW_SECS,
            vec![OutgoingPayment {
                ts: now - 100,
                to: PAY_TO.into(),
                zats: 50_000,
                fee_zats,
                txid: Some("bb22".into()),
            }],
            CEILING,
        );
        (dir, id, g, window, now)
    }

    /// The decisive merge test: the wallet window holds only the value in the observed amount
    /// and the fee in its own field, so an interrupted reservation whose payment the wallet
    /// recorded (same txid, value equal to the price, non-zero fee) is committed, never released.
    #[test]
    fn an_interrupted_payment_with_a_recorded_fee_is_committed_not_released() {
        let (_d, id, mut g, window, now) = interrupted_then_recorded(Some(10_000));
        let spend = window.spends.first().unwrap();
        assert_eq!(
            (spend.amount_zats, spend.fee_zats),
            (50_000, 10_000),
            "value and fee apart"
        );
        let report = g.reconcile_stale(&window, now, now).unwrap();
        assert_eq!(report.committed, vec![(id, "bb22".to_string())]);
        assert!(report.released.is_empty() && report.unverifiable.is_empty());
        assert_eq!(g.usage(now).total, 50_000 + CEILING, "it keeps counting");
    }

    /// The fee never excludes a match: whatever the wallet recorded (above the ceiling, zero,
    /// or nothing, which counts the ceiling), the payment is committed.
    #[test]
    fn the_recorded_fee_never_excludes_a_reconciliation_match() {
        for fee in [Some(CEILING * 4), Some(0), Some(1), None] {
            let (_d, id, mut g, window, now) = interrupted_then_recorded(fee);
            let report = g.reconcile_stale(&window, now, now).unwrap();
            assert_eq!(report.committed, vec![(id, "bb22".to_string())], "{fee:?}");
            assert!(report.released.is_empty(), "{fee:?}");
        }
    }

    /// Every failure before a transaction exists is "not sent" (the reservation is released),
    /// the unreachable lightwalletd here standing for the whole stretch up to the build, where
    /// a fee above the ceiling is refused too.
    #[tokio::test]
    async fn a_payment_that_fails_before_any_transaction_exists_is_not_sent() {
        let dir = tempfile::tempdir().unwrap();
        let seed = zenvoy_keystore::create(
            &dir.path().join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap();
        let mut wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let lwd = Lightwalletd::new("https://127.0.0.1:1".into(), Transport::Direct);
        let err = pay_once(
            &mut wallet,
            &lwd,
            &seed,
            "utest1x",
            1_000,
            None,
            NoteSplit::new(4, 1_000_000).unwrap(),
            CEILING,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PayError::NotSent(_)), "{err:?}");
    }

    /// A lightwalletd that accepts connections and never answers.
    async fn silent_lightwalletd() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        (format!("https://{addr}"), task)
    }

    fn short_deadlines() -> NetDeadlines {
        NetDeadlines {
            lightwalletd: zenvoy_wallet::Deadlines {
                connect: Duration::from_secs(30),
                request: Duration::from_secs(30),
            },
            sync: Duration::from_millis(400),
            broadcast: Duration::from_millis(400),
            round: Duration::from_millis(400),
        }
    }

    // A silent lightwalletd does not hold a payment (and the wallet task with it) forever:
    // the stretch before any transaction exists ends at its deadline, as "not sent".
    #[tokio::test]
    async fn a_payment_against_a_silent_lightwalletd_ends_not_sent_at_the_deadline() {
        let (server, task) = silent_lightwalletd().await;
        let dir = tempfile::tempdir().unwrap();
        let seed = zenvoy_keystore::create(
            &dir.path().join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap();
        let mut wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let lwd = Lightwalletd {
            server,
            transport: Transport::Direct,
            deadlines: short_deadlines(),
        };
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            pay_once(
                &mut wallet,
                &lwd,
                &seed,
                "utest1x",
                1_000,
                None,
                NoteSplit::new(4, 1_000_000).unwrap(),
                CEILING,
            ),
        )
        .await
        .expect("a payment against a silent lightwalletd did not end")
        .unwrap_err();
        assert!(matches!(err, PayError::NotSent(_)), "{err:?}");
        task.abort();
    }

    // A round against a silent lightwalletd ends at its deadline, so the wallet task serves
    // payments and status again.
    #[tokio::test]
    async fn a_round_against_a_silent_lightwalletd_ends_at_the_deadline() {
        let (server, task) = silent_lightwalletd().await;
        let dir = tempfile::tempdir().unwrap();
        let seed = zenvoy_keystore::create(
            &dir.path().join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap();
        let mut wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), true)));
        let lwd = Lightwalletd {
            server,
            transport: Transport::Direct,
            deadlines: short_deadlines(),
        };
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            round(
                &mut wallet,
                &guard,
                &lwd,
                &seed,
                NoteSplit::new(4, 1_000_000).unwrap(),
            ),
        )
        .await
        .expect("a round against a silent lightwalletd did not end");
        assert!(res.is_err());
        task.abort();
    }

    // A broadcast that never answers ends at its deadline as "maybe sent", with the txid: the
    // node may have relayed it, so the reservation stays open.
    #[tokio::test]
    async fn a_broadcast_that_never_answers_ends_maybe_sent_at_the_deadline() {
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            transmit_within(
                "aa11",
                Duration::from_millis(200),
                std::future::pending::<Result<Duration, String>>(),
            ),
        )
        .await
        .expect("a silent broadcast did not end")
        .unwrap_err();
        assert!(
            matches!(&err, PayError::MaybeSent { txid: Some(t), .. } if t == "aa11"),
            "{err:?}"
        );
    }

    // I-110: a failure of the broadcast never means "not sent", whatever the error says.
    #[tokio::test]
    async fn a_broadcast_failure_is_maybe_sent_with_the_txid() {
        for detail in [
            "deadline has elapsed",
            "connection reset",
            "rejected: code 1",
        ] {
            let err = transmit_within("aa11", Duration::from_secs(60), async {
                Err::<Duration, _>(detail)
            })
            .await
            .unwrap_err();
            assert_eq!(
                err,
                PayError::MaybeSent {
                    txid: Some("aa11".into()),
                    detail: detail.into()
                }
            );
        }
        let took = Duration::from_millis(7);
        assert_eq!(
            transmit_within("aa11", Duration::from_secs(60), async {
                Ok::<_, String>(took)
            })
            .await,
            Ok(took)
        );
    }

    /// A wallet database with an account and one recorded payment (value 50,000, fee 10,000),
    /// and a guard whose ledger holds an open reservation for the same price and payee that a
    /// crashed process left behind.
    fn crashed_payment_with_a_wallet_record(
    ) -> (tempfile::TempDir, Wallet, Arc<Mutex<Guard>>, u64, u64) {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let id = {
            let mut g = guard_at(dir.path(), true);
            g.evaluate(&intent(50_000), now - 120).unwrap().id()
        };
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), false)));
        let seed = zenvoy_keystore::create(
            &dir.path().join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap();
        let mut wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        wallet
            .fixture_account_with_payment(
                &seed,
                &zenvoy_wallet::FixturePayment {
                    to: PAY_TO.into(),
                    zats: 50_000,
                    fee_zats: Some(10_000),
                    txid: [0xbb; 32],
                    created_unix: now - 100,
                },
            )
            .unwrap();
        (dir, wallet, guard, id, now)
    }

    // ADR-0037: the export's window is read from the database through the read-only reader,
    // from `since` minus the match slack, so a spend just before `--since` can still match its
    // reservation; one older than that is left out.
    #[test]
    fn the_audit_window_reaches_back_by_the_slack_and_reads_read_only() {
        let (d, wallet, _guard, _id, now) = crashed_payment_with_a_wallet_record();
        drop(wallet);
        let reader = zenvoy_wallet::WalletReader::open(d.path()).unwrap();
        let spend_ts = now - 100;
        let slack = zenvoy_guard::RECONCILE_SLACK_SECS;
        let (w, _) = audit_window(&reader, spend_ts + slack - 10, now, 10_000).unwrap();
        assert_eq!(w.since, spend_ts - 10);
        let [s] = w.spends.as_slice() else {
            panic!("expected the spend inside the slack, got {w:?}");
        };
        assert_eq!((s.amount_zats, s.fee_zats), (50_000, 10_000));
        let (w, _) = audit_window(&reader, spend_ts + slack + 10, now, 10_000).unwrap();
        assert!(w.spends.is_empty(), "{w:?}");
    }

    // I-111: the real window (the wallet database read, not the pure conversion) reaches
    // the guard with the value alone in the amount and the fee in its own field, so a crashed
    // payment the wallet recorded is committed with its txid, never released.
    #[test]
    fn startup_commits_a_crashed_payment_the_wallet_recorded() {
        let (_d, wallet, guard, id, now) = crashed_payment_with_a_wallet_record();
        let report = reconcile_stale(&wallet, &guard, now).unwrap();
        assert!(report.released.is_empty(), "{report:?}");
        assert!(report.unverifiable.is_empty(), "{report:?}");
        let [(committed, txid)] = report.committed.as_slice() else {
            panic!("expected one commit, got {report:?}");
        };
        assert_eq!(*committed, id);
        assert_eq!(
            txid,
            &"bb".repeat(32),
            "the wallet's txid travels with the match"
        );
        assert!(guard.lock().unwrap().open_reservations().is_empty());
    }

    /// The earlier payment every database below holds: committed in the ledger with this txid.
    const EARLIER_TXID: [u8; 32] = [0xbb; 32];

    /// A wallet database in `dir` with an account made from `seed` and the earlier payment
    /// (value 50,000) as the database records it. The fixture's birthday (height 4,600,000)
    /// is older than every reservation below, as a coarse birthday would be (ADR-0015).
    fn database_with_the_earlier_payment(
        dir: &std::path::Path,
        seed: &UnlockedSeed,
        now: u64,
    ) -> Wallet {
        let mut wallet = Wallet::open(dir, NetworkKind::Testnet).unwrap();
        wallet
            .fixture_account_with_payment(
                seed,
                &zenvoy_wallet::FixturePayment {
                    to: PAY_TO.into(),
                    zats: 50_000,
                    fee_zats: Some(10_000),
                    txid: EARLIER_TXID,
                    created_unix: now - 3_000,
                },
            )
            .unwrap();
        // Synced up to `now` (ADR-0031: the chain view the guard reads).
        wallet.fixture_scanned_block(4_600_100, now).unwrap();
        wallet
    }

    fn test_seed(dir: &std::path::Path) -> UnlockedSeed {
        zenvoy_keystore::create(
            &dir.join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap()
    }

    /// A ledger in `dir` holding the earlier payment, committed with [`EARLIER_TXID`], and an
    /// interrupted one (20,000, reserved, then the process died: possibly built and sent),
    /// with `prepare` run on the guard first. Returns the interrupted reservation's id.
    fn earlier_and_interrupted(
        dir: &std::path::Path,
        now: u64,
        prepare: impl FnOnce(&mut Guard),
    ) -> u64 {
        let mut g = guard_at(dir, true);
        prepare(&mut g);
        let paid = g.evaluate(&intent(50_000), now - 3_100).unwrap();
        g.commit(paid, &"bb".repeat(32), now - 3_000).unwrap();
        g.evaluate(&intent(20_000), now - 120).unwrap().id()
    }

    // ADR-0032, the decisive case: a wallet database created after the reservation (from the
    // same seed) holds the account and every payment the ledger committed, but not the
    // interrupted one's transaction. It cannot show that payment was never built, so the
    // reservation stays open and counting (`unverifiable`), never released.
    #[test]
    fn a_database_created_after_the_reservation_releases_nothing() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        // The database the payments were built in, recorded before them as the daemon does.
        let earlier_db = tempfile::tempdir().unwrap();
        let earlier = database_with_the_earlier_payment(earlier_db.path(), &seed, now);
        let id = earlier_and_interrupted(ledger_dir.path(), now, |g| {
            g.record_wallet_database(earlier.database_id().unwrap().as_deref(), now - 3_200)
                .unwrap();
        });
        drop(earlier);

        // The operator recreates the database from the seed; the next start reads it.
        let recreated_db = tempfile::tempdir().unwrap();
        let recreated = database_with_the_earlier_payment(recreated_db.path(), &seed, now);
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        prepare_guard(&recreated, &guard, now).unwrap();
        let g = guard.lock().unwrap();
        assert_eq!(g.open_reservations(), vec![id], "not released at the start");
        assert_eq!(
            g.usage(now).total,
            50_000 + CEILING + 20_000 + CEILING,
            "the interrupted payment keeps counting"
        );
    }

    /// The same, read through the report of the start itself.
    #[test]
    fn the_recreated_database_reports_the_reservation_unverifiable() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let id = earlier_and_interrupted(ledger_dir.path(), now, |g| {
            g.record_wallet_database(Some("earlier-database"), now - 3_200)
                .unwrap();
        });
        let db = tempfile::tempdir().unwrap();
        let recreated = database_with_the_earlier_payment(db.path(), &seed, now);
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        record_wallet_database(&recreated, &guard, now).unwrap();
        let report = reconcile_stale(&recreated, &guard, now).unwrap();
        assert_eq!(report.unverifiable, vec![id]);
        assert!(report.released.is_empty() && report.committed.is_empty());
    }

    // The database the ledger recorded before the reservation is the one read now: it shows
    // the interrupted payment was never built, so the reservation is released.
    #[test]
    fn a_database_known_before_the_reservation_releases_it() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = database_with_the_earlier_payment(db.path(), &seed, now);
        let id = {
            // The first start records the database before any reservation.
            {
                let _ = guard_at(ledger_dir.path(), true);
            }
            let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
            prepare_guard(&wallet, &guard, now - 3_200).unwrap();
            let mut g = guard.lock().unwrap();
            let paid = g.evaluate(&intent(50_000), now - 3_100).unwrap();
            g.commit(paid, &"bb".repeat(32), now - 3_000).unwrap();
            g.evaluate(&intent(20_000), now - 120).unwrap().id()
        };
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        assert!(
            !record_wallet_database(&wallet, &guard, now).unwrap(),
            "already known"
        );
        let report = reconcile_stale(&wallet, &guard, now).unwrap();
        assert_eq!(report.released, vec![id]);
        let g = guard.lock().unwrap();
        assert!(g.open_reservations().is_empty());
        assert_eq!(g.usage(now).total, 50_000 + CEILING);
    }

    // Upgrade: a database in use before the record existed counts as known only from the
    // first start after the upgrade. Reservations made before that start stay open; one made
    // after it is released at a later start.
    #[test]
    fn after_an_upgrade_the_database_is_known_from_the_first_start_only() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = database_with_the_earlier_payment(db.path(), &seed, now);
        // Written by a binary that recorded no database.
        let before = earlier_and_interrupted(ledger_dir.path(), now, |_| {});

        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        prepare_guard(&wallet, &guard, now - 60).unwrap();
        let after = {
            let mut g = guard.lock().unwrap();
            assert_eq!(g.open_reservations(), vec![before], "not released");
            assert_eq!(
                g.recorded_wallet_database(),
                wallet.database_id().unwrap().as_deref(),
                "recorded at the first start"
            );
            g.evaluate(&intent(30_000), now - 50).unwrap().id()
        };
        drop(guard);
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        let report = reconcile_stale(&wallet, &guard, now).unwrap();
        assert_eq!(report.released, vec![after]);
        assert_eq!(report.unverifiable, vec![before]);
    }

    // A record that names something else (garbled, or another database) shows nothing: no
    // release, and the start goes on and records the database it reads.
    #[test]
    fn a_garbled_record_withholds_the_release_and_never_the_start() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = database_with_the_earlier_payment(db.path(), &seed, now);
        let id = earlier_and_interrupted(ledger_dir.path(), now, |g| {
            g.record_wallet_database(Some("\u{0}not an identity\n"), now - 3_200)
                .unwrap();
        });
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        prepare_guard(&wallet, &guard, now).unwrap();
        let g = guard.lock().unwrap();
        assert_eq!(g.open_reservations(), vec![id]);
        assert_eq!(
            g.recorded_wallet_database(),
            wallet.database_id().unwrap().as_deref()
        );
        assert!(g.check(&intent(1), now).is_ok(), "the daemon serves");
    }

    // The account-creation path of `run`: the start finds no account and records nothing;
    // `run`'s account step creates it and records the database, before any reservation.
    #[tokio::test]
    async fn the_database_is_recorded_when_run_creates_the_account() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        {
            let _ = guard_at(ledger_dir.path(), true);
        }
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        let mut wallet = Wallet::open(db.path(), NetworkKind::Testnet).unwrap();
        prepare_guard(&wallet, &guard, now).unwrap();
        assert_eq!(guard.lock().unwrap().recorded_wallet_database(), None);
        // `create_account` needs lightwalletd; the fixture creates the account offline.
        create_account_and_record(&mut wallet, &guard, now, async |w| {
            w.fixture_account_with_payment(
                &seed,
                &zenvoy_wallet::FixturePayment {
                    to: PAY_TO.into(),
                    zats: 50_000,
                    fee_zats: Some(10_000),
                    txid: EARLIER_TXID,
                    created_unix: now - 3_000,
                },
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let g = guard.lock().unwrap();
        assert_eq!(
            g.recorded_wallet_database(),
            wallet.database_id().unwrap().as_deref()
        );
        assert!(g.recorded_wallet_database().is_some());
    }

    // A failed account creation records nothing and is an error.
    #[tokio::test]
    async fn a_failed_account_creation_records_nothing() {
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let guard = Mutex::new(guard_at(ledger_dir.path(), true));
        let mut wallet = Wallet::open(db.path(), NetworkKind::Testnet).unwrap();
        let r = create_account_and_record(&mut wallet, &guard, crate::unix_now(), async |_| {
            bail!("lightwalletd unreachable")
        })
        .await;
        assert!(r.is_err());
        assert_eq!(guard.lock().unwrap().recorded_wallet_database(), None);
    }

    // `send`'s guard loads the cross-check and records the database before it can reserve, so
    // the operator's payment follows the record of the database it is built in.
    #[test]
    fn the_send_guard_records_the_database_before_the_reservation() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = database_with_the_earlier_payment(db.path(), &seed, now);
        {
            let _ = guard_at(ledger_dir.path(), true);
        }
        let mut g = guard_at(ledger_dir.path(), false);
        g.clear_observed_spends();
        let guard = send_guard(g, &wallet, now).unwrap();
        let id = guard
            .lock()
            .unwrap()
            .evaluate(&intent(20_000), now)
            .expect("cross-check loaded")
            .id();
        drop(guard);
        // The payment died in flight; the next start reads the same database and releases.
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        let report = reconcile_stale(&wallet, &guard, now + 600).unwrap();
        assert_eq!(report.released, vec![id]);
    }

    // ADR-0032: a database with an account whose identity cannot be shown ends the record
    // in effect, so reservations made while it is in use are never taken for the earlier
    // database's.
    #[test]
    fn a_database_whose_identity_is_not_shown_ends_the_earlier_record() {
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let keys2 = tempfile::tempdir().unwrap();
        let seed2 = test_seed(keys2.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        // Database X is used first and recorded.
        let x_dir = tempfile::tempdir().unwrap();
        let x = database_with_the_earlier_payment(x_dir.path(), &seed, now);
        {
            let _ = guard_at(ledger_dir.path(), true);
        }
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        prepare_guard(&x, &guard, now - 3_200).unwrap();
        drop(guard);
        // Database Y is another file whose identity cannot be shown (two accounts).
        let y_dir = tempfile::tempdir().unwrap();
        let mut y = database_with_the_earlier_payment(y_dir.path(), &seed, now);
        // The second call creates the second account, then fails on the fixed transaction id.
        let _ = y.fixture_account_with_payment(
            &seed2,
            &zenvoy_wallet::FixturePayment {
                to: PAY_TO.into(),
                zats: 1,
                fee_zats: None,
                txid: [0xcc; 32],
                created_unix: now - 3_000,
            },
        );
        assert!(y.has_account().unwrap());
        assert_eq!(y.database_id().unwrap(), None, "identity not shown");
        // Creating the second account can rewind the scanned blocks: keep one scanned.
        if y.chain_time().unwrap().is_none() {
            y.fixture_scanned_block(4_600_100, now).unwrap();
        }
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        prepare_guard(&y, &guard, now - 300).unwrap();
        let id = guard
            .lock()
            .unwrap()
            .evaluate(&intent(20_000), now - 120)
            .unwrap()
            .id();
        drop(guard);
        // The process died; its payment would have been built in Y. X is read again.
        let guard = Arc::new(Mutex::new(guard_at(ledger_dir.path(), false)));
        prepare_guard(&x, &guard, now).unwrap();
        assert_eq!(guard.lock().unwrap().open_reservations(), vec![id]);
    }

    // The record's log line names no database and no wallet value.
    #[test]
    fn recording_the_database_logs_no_identity() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = database_with_the_earlier_payment(db.path(), &seed, now);
        let guard = Mutex::new(guard_at(ledger_dir.path(), true));
        assert!(record_wallet_database(&wallet, &guard, now).unwrap());
        let logs = thread_logs();
        assert!(logs.contains("wallet database recorded"), "{logs}");
        let id = wallet.database_id().unwrap().unwrap();
        assert!(!logs.contains(&id), "{logs}");
        assert!(!logs.contains(&id[..8]), "{logs}");
    }

    // ---- ADR-0031: the clock floor, fed by the wallet's chain view ----

    /// Three hours: more than the clock tolerance.
    const BEHIND: u64 = 3 * 3_600;

    /// A wallet database whose newest scanned block is dated `block_time`.
    fn wallet_synced_to(dir: &std::path::Path, block_time: u64) -> Wallet {
        let wallet = Wallet::open(dir, NetworkKind::Testnet).unwrap();
        wallet.fixture_scanned_block(4_600_100, block_time).unwrap();
        wallet
    }

    // Restart with the clock ahead: no approval before the first chain view is loaded, none
    // against a stale one, and payments resume once the wallet's sync moves it.
    #[test]
    fn a_restart_with_the_clock_ahead_is_refused_until_the_wallet_syncs() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        {
            let _ = guard_at(dir.path(), true);
        }
        let mut g = guard_at(dir.path(), false);
        g.clear_observed_spends();
        let guard = Arc::new(Mutex::new(g));
        let refused = guard.lock().unwrap().evaluate(&intent(1_000), now);
        assert_eq!(refused.unwrap_err().code(), "unavailable", "nothing loaded");
        // The database as the last run left it: synced 25 h ago.
        let wallet = wallet_synced_to(dir.path(), now - 25 * 3_600);
        prepare_guard(&wallet, &guard, now).unwrap();
        let refused = guard.lock().unwrap().evaluate(&intent(1_000), now);
        assert_eq!(refused, Err(zenvoy_guard::Denial::ClockAhead));
        // The first sync round scans the chain up to now.
        wallet.fixture_scanned_block(4_600_200, now - 25).unwrap();
        refresh_observed(&wallet, &guard).unwrap();
        assert!(guard.lock().unwrap().evaluate(&intent(1_000), now).is_ok());
    }

    // The transition is logged once each way, with a fixed sentence and no time or value.
    #[test]
    fn the_clock_floor_logs_once_per_transition_without_metadata() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let stale = now - BEHIND;
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), true)));
        let wallet = wallet_synced_to(dir.path(), stale);
        for _ in 0..3 {
            refresh_observed(&wallet, &guard).unwrap();
            let _ = guard.lock().unwrap().evaluate(&intent(1_000), now);
        }
        wallet.fixture_scanned_block(4_600_200, now).unwrap();
        for _ in 0..3 {
            refresh_observed(&wallet, &guard).unwrap();
        }
        let logs = thread_logs();
        assert_eq!(logs.matches("more than 2 h ahead").count(), 1, "{logs}");
        assert_eq!(logs.matches("agrees with the wallet").count(), 1, "{logs}");
        for line in logs.lines().filter(|l| l.contains("chain view")) {
            for needle in [
                stale.to_string(),
                now.to_string(),
                (now - stale).to_string(),
            ] {
                assert!(!line.contains(&needle[..needle.len().min(6)]), "{line}");
            }
            assert!(!line.contains("api.example.com"), "{line}");
        }
    }

    // #189: after the policy's expiry, every round stops before the note split, so no round
    // calls `authorize_internal` or fails with a warning; the stop is logged once, without
    // the expiry or the time.
    #[test]
    fn an_expired_policy_stops_the_split_and_logs_it_once() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        let policy = Policy::from_toml(
            "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 10\nmax_fee_zats = 25000\nmax_internal_per_day = 24\n\
             expires_at = 2026-01-01T00:00:00Z\n",
            "testnet",
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = LedgerKey::derive(&[3u8; 64]).unwrap();
        let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key, crate::unix_now()).unwrap();
        let mut g = Guard::new(policy, ledger)
            .with_observed_spends(vec![])
            .with_chain_view(chain_now());
        let ledger_len = || {
            std::fs::read_to_string(dir.path().join(LEDGER_FILE))
                .unwrap()
                .len()
        };
        let before = ledger_len();
        for _ in 0..4 {
            assert!(internal_stopped_by_expiry(&mut g, crate::unix_now()));
        }
        assert_eq!(ledger_len(), before, "nothing reserved or denied");
        let logs = thread_logs();
        assert_eq!(
            logs.matches("internal operations are stopped").count(),
            1,
            "{logs}"
        );
        assert!(!logs.contains("2026-01-01"), "{logs}");
        // Without an expiry, rounds go on to the split as before, silently.
        let (_d, mut g) = split_guard();
        assert!(!internal_stopped_by_expiry(&mut g, crate::unix_now()));
        assert_eq!(
            thread_logs()
                .matches("internal operations are stopped")
                .count(),
            1
        );
    }

    // A note split (daemon round or operator command) is refused while the clock is ahead,
    // before anything is built.
    #[tokio::test]
    async fn the_split_path_is_refused_while_the_clock_is_ahead() {
        let (_d, g) = split_guard();
        let guard = Mutex::new(g.with_chain_view(crate::unix_now() - BEHIND));
        let built = std::cell::Cell::new(false);
        let r = authorize_build_and_send_split(
            &guard,
            "test split",
            async |_| -> Result<((), Vec<u8>)> {
                built.set(true);
                Ok(((), vec![]))
            },
            async |_: &mut (), _: &u8| Ok(()),
        )
        .await;
        let err = r.unwrap_err();
        assert_eq!(
            err.downcast_ref::<zenvoy_guard::Denial>(),
            Some(&zenvoy_guard::Denial::ClockAhead)
        );
        assert!(!built.get());
        assert_eq!(total(&guard), 0);
    }

    struct CountingPayer(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl Payer for CountingPayer {
        async fn pay(
            &self,
            _: &str,
            _: u64,
            _: Option<String>,
            _: u64,
        ) -> Result<String, PayError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok("aa".repeat(32))
        }
    }

    // The operator `send` reads the chain view from the wallet as stored: a wallet not synced
    // for longer than the tolerance refuses the payment before the wallet is called.
    #[tokio::test]
    async fn the_operator_send_is_refused_while_the_clock_is_ahead() {
        let ledger_dir = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = wallet_synced_to(db.path(), now - BEHIND);
        let guard = send_guard(guard_at(ledger_dir.path(), true), &wallet, now).unwrap();
        let payer = CountingPayer(Default::default());
        let err =
            crate::flow::reserve_pay_settle(&guard, &payer, &intent(1_000), None, crate::unix_now)
                .await
                .unwrap_err();
        assert_eq!(
            err,
            crate::flow::SpendError::Denied(zenvoy_guard::Denial::ClockAhead)
        );
        assert_eq!(payer.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(guard.lock().unwrap().open_reservations().is_empty());
        // Synced: the same send goes through.
        wallet.fixture_scanned_block(4_600_200, now).unwrap();
        let guard = send_guard(guard.into_inner().unwrap(), &wallet, now).unwrap();
        crate::flow::reserve_pay_settle(&guard, &payer, &intent(1_000), None, crate::unix_now)
            .await
            .unwrap();
        assert_eq!(payer.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // ADR-0031, one clock: the wallet's 24 h window is cut at the guard's clock, so a wallet
    // read while the clock is ahead still carries the payments the chain view's window holds.
    #[test]
    fn the_wallet_window_is_cut_at_the_guards_clock() {
        let db = tempfile::tempdir().unwrap();
        let ledger_dir = tempfile::tempdir().unwrap();
        let seed = test_seed(db.path());
        let now = crate::unix_now();
        // A payment the wallet made 50 minutes ago (value 50,000 + fee 10,000); synced to now.
        let wallet = database_with_the_earlier_payment(db.path(), &seed, now);
        // A ledger without that payment (after `ledger reset`, or a truncated tail: I-034).
        let mut g = guard_at(ledger_dir.path(), true);
        load_wallet_view(&mut g, &wallet, now).unwrap();
        assert_eq!(g.usage(now).wallet_total, 60_000, "control: honest clock");
        let jumped = now + 25 * 3_600;
        load_wallet_view(&mut g, &wallet, jumped).unwrap();
        assert_eq!(g.clock_state(jumped), Some(ClockState::ClockAhead));
        assert_eq!(g.usage(jumped).wallet_total, 60_000, "read while ahead");
        assert_eq!(g.usage(now).wallet_total, 60_000, "after the correction");
    }

    // Each refusing state has its own operator line, and the payment and split paths log the
    // transition themselves (once each).
    #[tokio::test]
    async fn the_clock_log_line_names_the_state_on_every_path() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        const AHEAD: &str = "system clock is more than 2 h ahead";
        const BEHIND_LINE: &str = "system clock is more than 2 h behind";
        const LEDGER: &str = "spend ledger's last entry";
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let stale = now - BEHIND;
        // The payment path.
        let guard = Mutex::new(guard_at(dir.path(), true).with_chain_view(stale));
        let payer = CountingPayer(Default::default());
        for _ in 0..2 {
            let _ = crate::flow::reserve_pay_settle(
                &guard,
                &payer,
                &intent(1_000),
                None,
                crate::unix_now,
            )
            .await;
        }
        assert_eq!(thread_logs().matches(AHEAD).count(), 1, "payment path");
        // The split path.
        let (_d, g) = split_guard();
        let guard = Mutex::new(g.with_chain_view(stale));
        for _ in 0..2 {
            let _ = authorize_build_and_send_split(
                &guard,
                "test split",
                async |_| -> Result<((), Vec<u8>)> { Ok(((), vec![])) },
                async |_: &mut (), _: &u8| Ok(()),
            )
            .await;
        }
        assert_eq!(thread_logs().matches(AHEAD).count(), 2, "split path");
        // A clock behind the chain view.
        let (_d, g) = split_guard();
        let mut g = g.with_chain_view(now + BEHIND);
        log_clock_transition(&mut g, now);
        assert_eq!(thread_logs().matches(BEHIND_LINE).count(), 1);
        // A ledger ahead of the chain view with a correct clock: its own line and the way out.
        let (_d, mut g) = split_guard();
        g.set_chain_view(None);
        g.accept_policy("changed", now + 30 * 3_600).unwrap();
        g.set_chain_view(Some(now));
        log_clock_transition(&mut g, now);
        let logs = thread_logs();
        assert_eq!(logs.matches(LEDGER).count(), 1, "{logs}");
        assert!(
            logs.contains("zenvoyd ledger reset --confirm-budget-reset"),
            "{logs}"
        );
        assert_eq!(
            logs.matches(AHEAD).count(),
            2,
            "not reported as a clock ahead"
        );
        // Losing the chain view is not reported as agreement.
        g.clear_observed_spends();
        log_clock_transition(&mut g, now);
        assert!(!thread_logs().contains("agrees with the wallet"));
    }

    #[test]
    fn the_wallet_view_carries_the_value_and_the_recorded_fee_apart() {
        let (_d, wallet, _guard, _id, now) = crashed_payment_with_a_wallet_record();
        let spends = observed_spends(&wallet, now, CEILING).unwrap();
        let [s] = spends.as_slice() else {
            panic!("expected one spend, got {spends:?}");
        };
        assert_eq!((s.amount_zats, s.fee_zats), (50_000, 10_000));
        assert_eq!(s.pay_to, PAY_TO);
    }

    /// I-120: the lines that carry wallet and payment values write markers, not values,
    /// at every level: the broadcast line of every payment, the split line, the balance line
    /// of each round and the error of a failed round (which can carry balances and fees).
    #[test]
    fn wallet_and_payment_log_lines_carry_no_values() {
        use crate::redact::test_logs::{
            start_logs, tags_outside_txid, thread_logs, without_timestamps_and_tags,
        };
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        let txid = "bb7f3c91d2e84a5600c1d9e3f4a7b2c8d5e6f1a0b9c8d7e6f5a4b3c2d1e0f9a8";
        log_payment_sent(txid, Duration::from_millis(1700), Duration::from_millis(40));
        log_split_sent(txid, Duration::from_millis(1700));
        let status = WalletStatus {
            chain_tip: 4_000_000,
            fully_scanned: 4_000_000,
            ironwood_spendable: 7_654_321,
            ironwood_total: 8_765_432,
            orchard_total: 0,
            sapling_total: 0,
            ironwood_notes_above_min: 9_871,
            ironwood_spendable_notes: 3,
        };
        log_synced(&status, Duration::from_millis(900));
        log_round_failure(
            &"InsufficientFunds { available: 7654321, required: 9988776 }",
            "round failed; will retry",
        );
        let raw = thread_logs();
        // #88: balances, note counts and round errors print the fixed marker; only the txid
        // keeps a tag (it links this line to the flow's line of the same payment).
        let tagged = tags_outside_txid(&raw);
        assert!(
            tagged.is_empty(),
            "tag outside txid:\n{}",
            tagged.join("\n")
        );
        assert!(raw.contains("txid=<redacted:"), "{raw}");
        assert!(raw.contains("ironwood_spendable=<redacted>"), "{raw}");
        let logs = without_timestamps_and_tags(&raw);
        for line in [
            "payment broadcast",
            "split broadcast",
            "synced",
            "wallet state",
            "round failed",
        ] {
            assert!(
                logs.contains(line),
                "line {line:?} was not written:\n{logs}"
            );
        }
        for needle in ["bb7f3c91", "7654321", "8765432", "9871", "9988776"] {
            assert!(!logs.contains(needle), "log carries {needle:?}:\n{logs}");
        }
    }

    // ---- #186: a wallet spend the guard did not authorise pauses the daemon ----

    const STRAY_TO: &str = "utest1strayreceiver";
    const STRAY_ZATS: u64 = 73_519;
    const STRAY_TXID: [u8; 32] = [0xcd; 32];

    /// A wallet database in `dir`, synced up to `now`, holding a payment no reservation of the
    /// ledger accounts for.
    fn wallet_with_a_stray_spend(dir: &std::path::Path, now: u64) -> Wallet {
        let seed = test_seed(dir);
        let mut wallet = Wallet::open(dir, NetworkKind::Testnet).unwrap();
        wallet
            .fixture_account_with_payment(
                &seed,
                &zenvoy_wallet::FixturePayment {
                    to: STRAY_TO.into(),
                    zats: STRAY_ZATS,
                    fee_zats: Some(10_000),
                    txid: STRAY_TXID,
                    created_unix: now - 600,
                },
            )
            .unwrap();
        wallet.fixture_scanned_block(4_600_100, now).unwrap();
        wallet
    }

    fn pause_rows(dir: &std::path::Path) -> usize {
        guard_at(dir, false)
            .ledger_events()
            .iter()
            .filter(|e| matches!(e, zenvoy_guard::Event::Pause { .. }))
            .count()
    }

    // Startup loads the view without the check; one round does not pause; the second does,
    // with one fixed log line, and the agent's next payment is refused as `paused` before the
    // wallet is called. The pause is in the ledger, so a restart keeps it.
    #[tokio::test]
    async fn two_rounds_with_a_stray_spend_pause_the_daemon_and_the_pause_survives_a_restart() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = wallet_with_a_stray_spend(dir.path(), now);
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), true)));
        prepare_guard(&wallet, &guard, now).unwrap();
        let split = NoteSplit::new(4, 1_000_000).unwrap();
        after_sync(&wallet, &guard, split, Duration::ZERO).unwrap();
        assert!(!guard.lock().unwrap().is_paused(), "startup plus one round");
        after_sync(&wallet, &guard, split, Duration::ZERO).unwrap();
        assert!(guard.lock().unwrap().is_paused(), "two rounds");
        let payer = CountingPayer(Default::default());
        let err =
            crate::flow::reserve_pay_settle(&guard, &payer, &intent(1_000), None, crate::unix_now)
                .await
                .unwrap_err();
        assert_eq!(
            err,
            crate::flow::SpendError::Denied(zenvoy_guard::Denial::Paused)
        );
        assert_eq!(payer.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Further rounds while paused write nothing.
        after_sync(&wallet, &guard, split, Duration::ZERO).unwrap();
        let logs = thread_logs();
        assert_eq!(logs.matches(UNMATCHED_PAUSE_LOG).count(), 1, "{logs}");
        drop(guard);
        assert_eq!(pause_rows(dir.path()), 1);
        // Restart: paused before any round.
        let restarted = Arc::new(Mutex::new(guard_at(dir.path(), false)));
        prepare_guard(&wallet, &restarted, now).unwrap();
        assert!(restarted.lock().unwrap().is_paused());
        let err = crate::flow::reserve_pay_settle(
            &restarted,
            &payer,
            &intent(1_000),
            None,
            crate::unix_now,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err,
            crate::flow::SpendError::Denied(zenvoy_guard::Denial::Paused)
        );
    }

    // ---- #267: a split the daemon built, waiting for its block, is not a stray spend ----

    /// A funded wallet in `dir` whose daemon has just built a note split through the guarded
    /// split path (the real build: propose, prove, sign, store). The broadcast is withheld, so
    /// the split stays unmined, as it does between its broadcast and its block.
    async fn wallet_with_a_waiting_split(
        dir: &std::path::Path,
        now: u64,
    ) -> (Wallet, Arc<Mutex<Guard>>, NoteSplit) {
        let seed = test_seed(dir);
        let mut wallet = Wallet::open(dir, NetworkKind::Testnet).unwrap();
        wallet
            .fixture_funded_account(&seed, &[5_000_000], now)
            .unwrap();
        let guard = Arc::new(Mutex::new(guard_at(dir, true)));
        prepare_guard(&wallet, &guard, now).unwrap();
        let split = NoteSplit::new(4, 1_000_000).unwrap();
        let mut sent = 0;
        authorize_build_and_send_split(
            &guard,
            "auto split",
            async |max_fee_zats| Ok(((), wallet.build_split(&seed, split, max_fee_zats)?)),
            async |_, _| {
                sent += 1;
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(sent, 1, "one split transaction was built");
        (wallet, guard, split)
    }

    /// A payment to someone else that no decision of the ledger accounts for, recorded beside
    /// whatever the wallet in `dir` already holds.
    fn add_a_stray_spend(wallet: &Wallet, now: u64) {
        wallet
            .fixture_record_payment(&zenvoy_wallet::FixturePayment {
                to: STRAY_TO.into(),
                zats: STRAY_ZATS,
                fee_zats: Some(10_000),
                txid: STRAY_TXID,
                created_unix: now - 600,
            })
            .unwrap();
    }

    /// Two rounds over `wallet`: the first sighting never pauses, so the answer is the second.
    fn paused_after_two_rounds(
        wallet: &Wallet,
        guard: &Arc<Mutex<Guard>>,
        split: NoteSplit,
    ) -> bool {
        for _ in 0..2 {
            after_sync(wallet, guard, split, Duration::ZERO).unwrap();
        }
        guard.lock().unwrap().is_paused()
    }

    // The split waits through several rounds without a pause. The same guard, over the same
    // wallet, then pauses on a stray spend at its second sighting: the check was running all
    // along, and a waiting split hides nothing beside it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_split_waiting_for_its_block_does_not_pause_and_a_stray_spend_beside_it_does() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let (wallet, guard, split) = wallet_with_a_waiting_split(dir.path(), now).await;
        assert!(!paused_after_two_rounds(&wallet, &guard, split));
        assert!(!paused_after_two_rounds(&wallet, &guard, split));
        // The export reads the same data directory: no wallet spend while only the split waits.
        let reader = zenvoy_wallet::WalletReader::open(dir.path()).unwrap();
        let (window, _) = audit_window(&reader, 0, now, CEILING).unwrap();
        assert!(window.spends.is_empty());
        add_a_stray_spend(&wallet, now);
        after_sync(&wallet, &guard, split, Duration::ZERO).unwrap();
        assert!(!guard.lock().unwrap().is_paused(), "first sighting");
        after_sync(&wallet, &guard, split, Duration::ZERO).unwrap();
        assert!(guard.lock().unwrap().is_paused(), "second sighting");
        // And the export lists the stray spend, classed as not authorised.
        let (window, _) = audit_window(&reader, 0, now, CEILING).unwrap();
        assert_eq!(window.spends.len(), 1);
        assert_eq!(window.spends[0].amount_zats, STRAY_ZATS);
        let classified =
            zenvoy_guard::audit::classify(guard.lock().unwrap().ledger_events(), &window);
        assert_eq!(classified.unauthorised(), 1);
        drop(guard);
        assert_eq!(pause_rows(dir.path()), 1);
    }

    // The same after a restart with the split still unmined: a new guard over the ledger and a
    // reopened wallet database, startup and rounds, no pause; then a stray spend pauses, here
    // one of the split's own amount: the amount is not what makes an output own.
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_restart_a_waiting_split_does_not_pause_and_a_stray_spend_beside_it_does() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let (wallet, guard, split) = wallet_with_a_waiting_split(dir.path(), now).await;
        drop(guard);
        drop(wallet);
        let wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), false)));
        prepare_guard(&wallet, &guard, now).unwrap();
        assert!(!guard.lock().unwrap().is_paused(), "startup");
        assert!(!paused_after_two_rounds(&wallet, &guard, split));
        assert!(!paused_after_two_rounds(&wallet, &guard, split));
        wallet
            .fixture_record_payment(&zenvoy_wallet::FixturePayment {
                to: STRAY_TO.into(),
                zats: 1_000,
                fee_zats: Some(5_000),
                txid: STRAY_TXID,
                created_unix: now,
            })
            .unwrap();
        assert!(paused_after_two_rounds(&wallet, &guard, split));
        drop(guard);
        assert_eq!(pause_rows(dir.path()), 1);
    }

    // #162-style canary: the pause's log line carries no host, amount, payee or txid.
    #[test]
    fn the_unmatched_pause_log_line_carries_no_payment_metadata() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = wallet_with_a_stray_spend(dir.path(), now);
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), true)));
        for _ in 0..2 {
            after_sync(
                &wallet,
                &guard,
                NoteSplit::new(4, 1_000_000).unwrap(),
                Duration::ZERO,
            )
            .unwrap();
        }
        assert!(guard.lock().unwrap().is_paused());
        let logs = thread_logs();
        let lines: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("did not authorise"))
            .collect();
        assert_eq!(lines.len(), 1, "{logs}");
        let txid_hex = hex::encode(STRAY_TXID);
        let mut reversed = STRAY_TXID;
        reversed.reverse();
        for needle in [
            STRAY_TO.to_string(),
            STRAY_ZATS.to_string(),
            "73,519".to_string(),
            "api.example.com".to_string(),
            txid_hex[..12].to_string(),
            hex::encode(reversed)[..12].to_string(),
            PAY_TO.to_string(),
        ] {
            assert!(!lines[0].contains(&needle), "{needle}: {}", lines[0]);
        }
        // The reason in the ledger is the fixed one too.
        let g = guard.lock().unwrap();
        let reasons: Vec<&str> = g
            .ledger_events()
            .iter()
            .filter_map(|e| match e {
                zenvoy_guard::Event::Pause { reason, .. } => Some(reason.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(reasons, vec![zenvoy_guard::UNMATCHED_PAUSE_REASON]);
    }

    // Operator commands load the view without the check: `ledger verify` (load_wallet_view),
    // `send` (send_guard, then a payment) and startup (prepare_guard) never pause, however
    // often they run.
    #[tokio::test]
    async fn operator_commands_never_pause_on_a_stray_spend() {
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let wallet = wallet_with_a_stray_spend(dir.path(), now);
        let payer = CountingPayer(Default::default());
        {
            let _ = guard_at(dir.path(), true);
        }
        // Each path runs three times on one guard: a check hidden in any of them would see the
        // stray spend on consecutive calls and pause. (`load_wallet_view` starts from a cleared
        // view each time, so for it the test shows only that it writes no pause.)
        {
            let mut g = guard_at(dir.path(), false);
            for _ in 0..3 {
                load_wallet_view(&mut g, &wallet, now).unwrap();
                assert!(!g.is_paused());
            }
        }
        {
            let guard = send_guard(guard_at(dir.path(), false), &wallet, now).unwrap();
            for _ in 0..3 {
                crate::flow::reserve_pay_settle(
                    &guard,
                    &payer,
                    &intent(1_000),
                    None,
                    crate::unix_now,
                )
                .await
                .unwrap();
            }
        }
        {
            let guard = Arc::new(Mutex::new(guard_at(dir.path(), false)));
            for _ in 0..3 {
                prepare_guard(&wallet, &guard, now).unwrap();
                assert!(!guard.lock().unwrap().is_paused());
            }
        }
        assert_eq!(payer.0.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(pause_rows(dir.path()), 0);
    }

    // A failed round between two sightings starts the count again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_round_between_two_sightings_does_not_pause() {
        let (server, task) = silent_lightwalletd().await;
        let dir = tempfile::tempdir().unwrap();
        let now = crate::unix_now();
        let mut wallet = wallet_with_a_stray_spend(dir.path(), now);
        let seed = zenvoy_keystore::unlock(
            &dir.path().join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap();
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), true)));
        let lwd = Lightwalletd {
            server,
            transport: Transport::Direct,
            deadlines: short_deadlines(),
        };
        after_sync(
            &wallet,
            &guard,
            NoteSplit::new(4, 1_000_000).unwrap(),
            Duration::ZERO,
        )
        .unwrap();
        let failed = round(
            &mut wallet,
            &guard,
            &lwd,
            &seed,
            NoteSplit::new(4, 1_000_000).unwrap(),
        )
        .await;
        assert!(failed.is_err());
        after_sync(
            &wallet,
            &guard,
            NoteSplit::new(4, 1_000_000).unwrap(),
            Duration::ZERO,
        )
        .unwrap();
        assert!(!guard.lock().unwrap().is_paused(), "the count restarted");
        after_sync(
            &wallet,
            &guard,
            NoteSplit::new(4, 1_000_000).unwrap(),
            Duration::ZERO,
        )
        .unwrap();
        assert!(guard.lock().unwrap().is_paused());
        task.abort();
    }
}
