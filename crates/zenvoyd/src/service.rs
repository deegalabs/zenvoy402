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
use zenvoy_wallet::{
    broadcast, Client, NoteSplit, OutgoingPayment, Transport, Wallet, WalletStatus,
};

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

/// One of the wallet's recorded outgoing payments as the guard's cross-check sees it: the
/// value and the fee apart, so each is compared with its own counterpart. A payment for which
/// the wallet recorded no fee counts the policy's ceiling (`fallback_fee_zats`), never zero.
pub fn observed_spend(p: OutgoingPayment, fallback_fee_zats: u64) -> ObservedSpend {
    ObservedSpend {
        ts: p.ts,
        pay_to: p.to,
        amount_zats: p.zats,
        fee_zats: p.fee_zats.unwrap_or(fallback_fee_zats),
    }
}

/// The wallet's own record of payments sent to others in the last 24h, for the guard's
/// ledger cross-check (issue #8). `fallback_fee_zats`: see [`observed_spend`].
pub fn observed_spends(
    wallet: &Wallet,
    now: u64,
    fallback_fee_zats: u64,
) -> Result<Vec<ObservedSpend>> {
    Ok(wallet
        .outgoing_since(now.saturating_sub(86_400), now)?
        .into_iter()
        .map(|p| observed_spend(p, fallback_fee_zats))
        .collect())
}

/// Refreshes the guard's cross-check; on failure the guard refuses payments until the next
/// successful refresh (fail closed). The ledger position is taken before the wallet is read,
/// so reservations made meanwhile count on top of the view (ADR-0019).
pub fn refresh_observed(wallet: &Wallet, guard: &Arc<Mutex<Guard>>) -> Result<()> {
    let (marker, fallback_fee) = {
        let g = guard.lock().unwrap_or_else(|e| e.into_inner());
        (g.observation_marker(), g.policy().max_fee_zats)
    };
    let result = observed_spends(wallet, crate::unix_now(), fallback_fee);
    let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(spends) => {
            g.set_observed_spends_since(spends, marker);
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
        let id = g.authorize_internal(purpose, ceiling, crate::unix_now())?;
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
        // Even self-transfers need a guard decision: bounded per 24h, and their fee ceiling is
        // counted against the budget. The wallet enforces the same ceiling.
        let wallet = &mut *wallet;
        authorize_build_and_send_split(
            guard,
            "auto split",
            async move |max_fee_zats| {
                let txs =
                    tokio::task::block_in_place(|| wallet.build_split(seed, split, max_fee_zats))?;
                Ok((client, txs))
            },
            async |client, tx| {
                broadcast(client, tx).await?;
                info!(txid = %tx.txid, prove_sign_ms = tx.prove_sign.as_millis() as u64, "split broadcast");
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
    use zenvoy_guard::{Ledger, LedgerKey, Policy, LEDGER_FILE};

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
        (dir, Guard::new(policy, ledger).with_observed_spends(vec![]))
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
    /// nothing.
    #[tokio::test]
    async fn the_split_path_gives_the_ceiling_back_when_the_build_fails() {
        let (_d, g) = split_guard();
        let guard = Mutex::new(g);
        let sent = std::cell::Cell::new(0u32);

        let r = authorize_build_and_send_split(
            &guard,
            "test split",
            async |_| -> Result<((), Vec<u8>)> { bail!("proposal failed") },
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
    }

    /// A payment whose fee the wallet did not record counts the policy ceiling, not zero.
    #[test]
    fn a_payment_without_a_recorded_fee_counts_the_ceiling() {
        let s = observed_spend(outgoing(None), 25_000);
        assert_eq!((s.amount_zats, s.fee_zats), (50_000, 25_000));
        assert_eq!(s.outflow(), 75_000);
    }
}
