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
use tracing::{info, warn};
use zenvoy_guard::{Guard, ObservedSpend, ReconcileReport, WalletWindow};
use zenvoy_keystore::UnlockedSeed;
use zenvoy_wallet::{broadcast, Client, Expired, NoteSplit, Transport, Wallet, WalletStatus};

use crate::flow::{PayError, Payer, PaymentGate};

/// The wallet window the guard cross-checks and reconciles against (24 h).
const WINDOW_SECS: u64 = 86_400;

enum Command {
    Pay {
        to: String,
        zats: u64,
        memo: Option<String>,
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
    async fn pay(&self, to: &str, zats: u64, memo: Option<String>) -> Result<String, PayError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Pay {
                to: to.to_string(),
                zats,
                memo,
                reply,
            })
            .await
            .map_err(|_| PayError::NotSent("wallet task stopped".into()))?;
        // Once queued, the wallet task may have broadcast before it stopped.
        rx.await
            .map_err(|_| PayError::MaybeSent("wallet task stopped during the payment".into()))?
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
    async fn pay(&self, to: &str, zats: u64, memo: Option<String>) -> Result<String, PayError> {
        let transport = crate::base_transport(self.tor, &self.dir)
            .await
            .map_err(|e| PayError::NotSent(e.to_string()))?;
        let lwd = Lightwalletd {
            server: self.server.clone(),
            transport,
        };
        let mut wallet = self.wallet.lock().await;
        pay_once(
            &mut wallet,
            &lwd,
            self.seed,
            to,
            zats,
            memo.as_deref(),
            self.split,
        )
        .await
    }
}

/// A lightwalletd endpoint and the transport used to reach it (ADR-0013).
#[derive(Clone, Debug)]
pub struct Lightwalletd {
    pub server: String,
    pub transport: Transport,
}

impl Lightwalletd {
    pub async fn connect(&self) -> Result<Client> {
        Ok(self.transport.connect(&self.server).await?)
    }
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
                    Some(Command::Pay { to, zats, memo, reply }) => {
                        let res = pay_once(&mut wallet, &config.lightwalletd, &seed, &to, zats, memo.as_deref(), config.split)
                            .await;
                        let _ = reply.send(res);
                    }
                    Some(Command::Status { reply }) => {
                        let _ = reply.send(wallet.status(config.split.min_note_value).map_err(|e| e.to_string()));
                    }
                },
                _ = ticker.tick() => {
                    if let Err(e) = round(&mut wallet, &guard, &config.lightwalletd, &seed, config.split).await {
                        warn!(error = %e, "round failed; will retry");
                    }
                }
            }
        }
        // `seed` is zeroized when the task ends.
    });
    (WalletHandle { tx }, task)
}

/// Builds, proves and broadcasts one payment; returns the txid. Callers must have obtained a
/// guard reservation first. Errors before broadcast are [`PayError::NotSent`]; a broadcast
/// error is [`PayError::MaybeSent`] (the node may have relayed it before failing).
pub async fn pay_once(
    wallet: &mut Wallet,
    lightwalletd: &Lightwalletd,
    seed: &UnlockedSeed,
    to: &str,
    zats: u64,
    memo: Option<&str>,
    split: NoteSplit,
) -> Result<String, PayError> {
    let not_sent = |e: &dyn std::fmt::Display| PayError::NotSent(e.to_string());
    let mut client = lightwalletd.connect().await.map_err(|e| not_sent(&e))?;
    wallet.sync(&mut client).await.map_err(|e| not_sent(&e))?;
    // Proving is CPU-bound (~1.7 s); keep it off the async worker's cooperative budget.
    let txs = tokio::task::block_in_place(|| wallet.build_payment(seed, to, zats, memo, split))
        .map_err(|e| not_sent(&e))?;
    let tx = match txs.as_slice() {
        [single] => single,
        _ => {
            return Err(PayError::NotSent(
                "multi-transaction proposals are not supported".into(),
            ))
        }
    };
    let ms = broadcast(&mut client, tx)
        .await
        .map_err(|e| PayError::MaybeSent(e.to_string()))?;
    info!(txid = %tx.txid, prove_sign_ms = tx.prove_sign.as_millis() as u64, broadcast_ms = ms.as_millis() as u64, "payment broadcast");
    Ok(tx.txid.clone())
}

/// The wallet's own record of payments sent to others in the last 24h, for the guard's
/// ledger cross-check (issue #8).
pub fn observed_spends(wallet: &Wallet, now: u64) -> Result<Vec<ObservedSpend>> {
    Ok(wallet_window(wallet, now, Expired::Exclude)?.spends)
}

fn wallet_window(wallet: &Wallet, now: u64, expired: Expired) -> Result<WalletWindow> {
    let since = now.saturating_sub(WINDOW_SECS);
    let spends = wallet
        .outgoing_since(since, now, expired)?
        .into_iter()
        .map(|p| ObservedSpend {
            ts: p.ts,
            pay_to: p.to,
            amount_zats: p.zats,
            txid: p.txid,
        })
        .collect();
    Ok(WalletWindow { since, spends })
}

/// Settles reservations a previous process left open (issue #22). Call at startup, before
/// any payment can be evaluated, with the wallet as stored on disk (before syncing): every
/// transaction the wallet built is recorded there before broadcast, and expired ones are
/// included so a partial scan cannot make a sent payment look absent.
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
    let window = wallet_window(wallet, now, Expired::Include)?;
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    Ok(g.reconcile_stale(&window, now, now)?)
}

/// Startup step before the agent API exists: load the wallet cross-check (fail closed on
/// error), then settle reservations a previous process left open. A reconciliation error
/// leaves them open and counting, so it is logged rather than fatal.
pub fn prepare_guard(wallet: &Wallet, guard: &Arc<Mutex<Guard>>, now: u64) -> Result<()> {
    refresh_observed(wallet, guard)?;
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

/// Shutdown sequence (issue #22): refuse new payments, wait up to `wait` for those in flight
/// while the wallet task keeps running (their broadcasts need it), then stop the wallet task.
/// Returns false if the wait expired; those reservations stay open for the next start.
pub async fn shutdown(
    gate: &PaymentGate,
    guard: &Mutex<Guard>,
    wait: Duration,
    wallet_task: tokio::task::JoinHandle<()>,
) -> bool {
    let settled = gate.close_and_wait(wait).await;
    if !settled {
        warn!(
            in_flight = gate.in_flight(),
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

/// Refreshes the guard's cross-check; on failure the guard refuses payments until the next
/// successful refresh (fail closed).
pub fn refresh_observed(wallet: &Wallet, guard: &Arc<Mutex<Guard>>) -> Result<()> {
    let result = observed_spends(wallet, crate::unix_now());
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(spends) => {
            g.set_observed_spends(spends);
            Ok(())
        }
        Err(e) => {
            g.clear_observed_spends();
            Err(e)
        }
    }
}

/// One daemon round: sync, then top up spendable notes if below target (ADR-0009).
pub async fn round(
    wallet: &mut Wallet,
    guard: &Arc<Mutex<Guard>>,
    lightwalletd: &Lightwalletd,
    seed: &UnlockedSeed,
    split: NoteSplit,
) -> Result<()> {
    let mut client = lightwalletd.connect().await?;
    let took = wallet.sync(&mut client).await?;
    let s = wallet.status(split.min_note_value)?;
    info!(
        tip = s.chain_tip,
        scanned = s.fully_scanned,
        ironwood_spendable = s.ironwood_spendable,
        ironwood_total = s.ironwood_total,
        notes_above_min = s.ironwood_notes_above_min,
        sync_ms = took.as_millis() as u64,
        "synced"
    );
    refresh_observed(wallet, guard)?;

    if guard.lock().unwrap_or_else(|e| e.into_inner()).is_paused() {
        // Kill switch engaged: no internal operations either; nothing to warn about.
        return Ok(());
    }
    let target = split.target_notes.get();
    let needed = (target as u64)
        .saturating_mul(split.min_note_value.into_u64())
        .saturating_add(20_000);
    let pending_change = s.ironwood_total > s.ironwood_spendable;
    if s.ironwood_notes_above_min < target && s.ironwood_spendable >= needed && !pending_change {
        info!(
            have = s.ironwood_notes_above_min,
            target, "note count below target; splitting"
        );
        // Even self-transfers need a guard decision (bounded per 24h to cap fee drain).
        guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .authorize_internal("auto split", crate::unix_now())?;
        let txs = tokio::task::block_in_place(|| wallet.build_split(seed, split))?;
        for tx in txs {
            broadcast(&mut client, &tx).await?;
            info!(txid = %tx.txid, prove_sign_ms = tx.prove_sign.as_millis() as u64, "split broadcast");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zenvoy_guard::{Ledger, LedgerKey, Policy, SpendIntent, LEDGER_FILE};
    use zenvoy_wallet::NetworkKind;

    const PAY_TO: &str = "utest1merchant";

    fn guard_at(dir: &std::path::Path, create: bool) -> Guard {
        let policy = Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"),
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
        Guard::new(policy, ledger).with_observed_spends(vec![])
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
        let err = handle.pay("utest1x", 1, None).await.unwrap_err();
        assert!(matches!(err, PayError::MaybeSent(_)), "{err:?}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_wallet_task_already_stopped_is_not_sent() {
        let (tx, rx) = mpsc::channel::<Command>(1);
        drop(rx);
        let err = WalletHandle { tx }
            .pay("utest1x", 1, None)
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
        prepare_guard(&wallet, &guard, crate::unix_now()).unwrap();
        let g = guard.lock().unwrap();
        assert!(
            g.check(
                &SpendIntent {
                    https: true,
                    host: "api.example.com",
                    resource: "/r",
                    pay_to: PAY_TO,
                    amount_zats: 1,
                },
                crate::unix_now()
            )
            .is_ok(),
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
            g.evaluate(
                &SpendIntent {
                    https: true,
                    host: "api.example.com",
                    resource: "/r",
                    pay_to: PAY_TO,
                    amount_zats: 50_000,
                },
                now - 60,
            )
            .unwrap()
            .id()
        };
        let guard = Arc::new(Mutex::new(guard_at(dir.path(), false)));
        let wallet = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let report = reconcile_stale(&wallet, &guard, now).unwrap();
        assert!(report.released.is_empty());
        let g = guard.lock().unwrap();
        assert_eq!(g.open_reservations(), vec![id]);
        assert_eq!(g.usage(now).total, 50_000, "keeps counting");
    }
}
