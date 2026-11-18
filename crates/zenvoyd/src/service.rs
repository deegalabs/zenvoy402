//! Single owner of the wallet (issue #5, ADR-0011): one task holds the `Wallet` and the seed;
//! payment requests and periodic sync/note-management rounds are serialized through it, so
//! concurrent agent requests can never race for the same notes.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{bail, Result};
use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};
use zenvoy_guard::{Guard, ObservedSpend};
use zenvoy_keystore::UnlockedSeed;
use zenvoy_wallet::{broadcast, Client, NoteSplit, Transport, Wallet, WalletStatus};

use crate::flow::Payer;

enum Command {
    Pay {
        to: String,
        zats: u64,
        memo: Option<String>,
        max_fee_zats: u64,
        reply: oneshot::Sender<Result<String, String>>,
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
    ) -> Result<String, String> {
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
            .map_err(|_| "wallet task stopped".to_string())?;
        rx.await.map_err(|_| "wallet task stopped".to_string())?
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
                    Some(Command::Pay { to, zats, memo, max_fee_zats, reply }) => {
                        let res = pay_once(&mut wallet, &config.lightwalletd, &seed, &to, zats, memo.as_deref(), config.split, max_fee_zats)
                            .await
                            .map_err(|e| e.to_string());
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
/// guard reservation first.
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
) -> Result<String> {
    let mut client = lightwalletd.connect().await?;
    wallet.sync(&mut client).await?;
    // Proving is CPU-bound (~1.7 s); keep it off the async worker's cooperative budget.
    let txs = tokio::task::block_in_place(|| {
        wallet.build_payment(seed, to, zats, memo, split, max_fee_zats)
    })?;
    let tx = match txs.as_slice() {
        [single] => single,
        _ => bail!("multi-transaction proposals are not supported"),
    };
    let ms = broadcast(&mut client, tx).await?;
    info!(txid = %tx.txid, prove_sign_ms = tx.prove_sign.as_millis() as u64, broadcast_ms = ms.as_millis() as u64, "payment broadcast");
    Ok(tx.txid.clone())
}

/// The wallet's own record of payments sent to others in the last 24h, for the guard's
/// ledger cross-check (issue #8).
pub fn observed_spends(wallet: &Wallet, now: u64) -> Result<Vec<ObservedSpend>> {
    Ok(wallet
        .outgoing_since(now.saturating_sub(86_400), now)?
        .into_iter()
        .map(|p| ObservedSpend {
            ts: p.ts,
            pay_to: p.to,
            // Value plus fee: the wallet's real outflow, the same measure the guard reserves.
            amount_zats: p.zats.saturating_add(p.fee_zats.unwrap_or(0)),
        })
        .collect())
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
