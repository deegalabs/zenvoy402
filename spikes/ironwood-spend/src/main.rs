//! Phase 0 spike: prove that librustzcash (zcash_client_backend 0.25 / zcash_client_sqlite 0.23)
//! can receive and spend Ironwood notes on Zcash testnet, and measure the costs.
//!
//! THROWAWAY CODE. Testnet only. The mnemonic is stored in plaintext in the data directory
//! (outside the repo) — this deliberately violates the production key-handling invariants
//! because the spike measures the library, not our security model. Nothing here ships.
//!
//! API usage adapted from zcash/zcash-devtool (MIT OR Apache-2.0).

use std::{
    collections::BTreeMap,
    convert::Infallible,
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Instant,
};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bip0039::{Count, English, Mnemonic};
use clap::{Parser, Subcommand};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::SecretVec;
use tonic::transport::{Channel, ClientTlsConfig};

use zcash_client_backend::{
    data_api::{
        chain::{error as chain_error, BlockCache, BlockSource},
        scanning::ScanRange,
        wallet::{
            create_proposed_transactions, propose_standard_transfer_to_address,
            ConfirmationsPolicy, SpendingKeys,
        },
        Account, AccountBirthday, WalletRead, WalletWrite,
    },
    fees::StandardFeeRule,
    proto::{
        compact_formats::CompactBlock,
        service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    },
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{util::SystemClock, wallet::init::init_wallet_db, WalletDb};
use zcash_keys::{address::Address, keys::UnifiedAddressRequest, keys::UnifiedSpendingKey};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus::{BlockHeight, Network},
    memo::{Memo, MemoBytes},
    value::Zatoshis,
    ShieldedPool,
};

const PARAMS: Network = Network::TestNetwork;

#[derive(Parser)]
#[command(about = "Zenvoy402 Phase 0: Ironwood spend spike (testnet only)")]
struct Cli {
    /// Wallet data directory (keep it outside the repository).
    #[arg(long, env = "ZENVOY_SPIKE_DIR")]
    dir: Option<PathBuf>,
    /// lightwalletd endpoint.
    #[arg(long, default_value = "https://testnet.zec.rocks:443")]
    server: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new wallet (24-word mnemonic) with birthday near the chain tip.
    Init,
    /// Print a fresh Unified Address (post-NU6.3, payments to the Orchard receiver land in Ironwood).
    Address {
        /// Receivers: "orchard" (Orchard only) or "shielded" (Orchard + Sapling).
        #[arg(long, default_value = "orchard")]
        receivers: String,
    },
    /// Sync the wallet with the chain and print balances.
    Sync,
    /// Print balances from the local wallet DB (no network).
    Balance,
    /// Send zatoshis with a memo; prints timings for propose / prove+sign / broadcast.
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        zats: u64,
        #[arg(long)]
        memo: Option<String>,
        /// Min confirmations for spendable notes (default policy: 3 trusted / 10 untrusted).
        #[arg(long)]
        min_conf: Option<std::num::NonZeroU32>,
    },
    /// Ask lightwalletd whether a txid is mined (and at which height).
    TxStatus {
        #[arg(long)]
        txid: String,
    },
    /// Fetch a full transaction, trial-decrypt it with the wallet's keys (recipient side),
    /// store the result, and print the decrypted Ironwood memos.
    Enhance {
        #[arg(long)]
        txid: String,
    },
}

fn txid_to_internal(txid: &str) -> Result<Vec<u8>> {
    let mut hash = hex::decode(txid)?;
    hash.reverse(); // display order -> internal byte order
    Ok(hash)
}

type Db = WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>>;

fn data_dir(cli: &Cli) -> Result<PathBuf> {
    let dir = match &cli.dir {
        Some(d) => d.clone(),
        None => PathBuf::from(std::env::var("HOME").context("HOME not set")?).join(".zenvoy-spike-testnet"),
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn open_db(dir: &std::path::Path) -> Result<Db> {
    Ok(WalletDb::for_path(dir.join("wallet.sqlite"), PARAMS, SystemClock, UnwrapErr(SysRng))?)
}

fn read_seed(dir: &std::path::Path) -> Result<SecretVec<u8>> {
    let phrase = std::fs::read_to_string(dir.join("mnemonic.txt")).context("no wallet; run `init` first")?;
    let mnemonic = <Mnemonic<English>>::from_phrase(phrase.trim())?;
    Ok(SecretVec::new(mnemonic.to_seed("").to_vec()))
}

async fn connect(server: &str) -> Result<CompactTxStreamerClient<Channel>> {
    let channel = Channel::from_shared(server.to_string())?
        .tls_config(ClientTlsConfig::new().with_webpki_roots())?
        .connect()
        .await
        .with_context(|| format!("connecting to {server}"))?;
    Ok(CompactTxStreamerClient::new(channel))
}

fn first_account(db: &Db) -> Result<<Db as WalletRead>::AccountId> {
    db.get_account_ids()?.into_iter().next().ok_or_else(|| anyhow!("no account; run `init`"))
}

/// Minimal in-memory compact block cache for `zcash_client_backend::sync::run`.
#[derive(Clone, Default)]
struct MemCache(Arc<Mutex<BTreeMap<u32, CompactBlock>>>);

impl MemCache {
    fn guard(&self) -> std::sync::MutexGuard<'_, BTreeMap<u32, CompactBlock>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn height_of(b: &CompactBlock) -> u32 {
    u32::try_from(b.height).unwrap_or(u32::MAX)
}

impl BlockSource for MemCache {
    type Error = Infallible;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), chain_error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), chain_error::Error<WalletErrT, Self::Error>>,
    {
        let start = from_height.map(u32::from).unwrap_or(0);
        let blocks: Vec<CompactBlock> = self
            .guard()
            .range(start..)
            .take(limit.unwrap_or(usize::MAX))
            .map(|(_, b)| b.clone())
            .collect();
        for b in blocks {
            with_block(b)?;
        }
        Ok(())
    }
}

#[async_trait]
impl BlockCache for MemCache {
    fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, Self::Error> {
        let g = self.guard();
        let tip = match range {
            Some(r) => g
                .keys()
                .copied()
                .filter(|h| r.block_range().contains(&BlockHeight::from_u32(*h)))
                .max(),
            None => g.keys().next_back().copied(),
        };
        Ok(tip.map(BlockHeight::from_u32))
    }

    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        let (s, e) = (u32::from(range.block_range().start), u32::from(range.block_range().end));
        Ok(self.guard().range(s..e).map(|(_, b)| b.clone()).collect())
    }

    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        let mut g = self.guard();
        for b in compact_blocks {
            g.insert(height_of(&b), b);
        }
        Ok(())
    }

    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
        let (s, e) = (u32::from(range.block_range().start), u32::from(range.block_range().end));
        self.guard().retain(|h, _| !(s..e).contains(h));
        Ok(())
    }
}

fn print_balance(db: &Db) -> Result<()> {
    let summary = db
        .get_wallet_summary(ConfirmationsPolicy::default())?
        .ok_or_else(|| anyhow!("wallet not synced yet"))?;
    println!(
        "chain tip: {}  fully scanned: {}",
        summary.chain_tip_height(),
        summary.fully_scanned_height()
    );
    for (id, b) in summary.account_balances() {
        println!(
            "account {id:?}\n  ironwood: spendable {} / total {}\n  orchard:  spendable {} / total {}\n  sapling:  spendable {} / total {}\n  total: {} zats",
            b.ironwood_balance().spendable_value().into_u64(),
            b.ironwood_balance().total().into_u64(),
            b.orchard_balance().spendable_value().into_u64(),
            b.orchard_balance().total().into_u64(),
            b.sapling_balance().spendable_value().into_u64(),
            b.sapling_balance().total().into_u64(),
            b.total().into_u64(),
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // Both ring and aws-lc end up in the dependency graph; pick one explicitly.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let dir = data_dir(&cli)?;

    match &cli.cmd {
        Cmd::Init => {
            if dir.join("mnemonic.txt").exists() {
                return Err(anyhow!("wallet already exists in {}", dir.display()));
            }
            let mut client = connect(&cli.server).await?;
            let tip: u32 = client
                .get_latest_block(service::ChainSpec::default())
                .await?
                .into_inner()
                .height
                .try_into()?;
            let birthday_height = tip.saturating_sub(100);
            let treestate = client
                .get_tree_state(service::BlockId { height: u64::from(birthday_height - 1), ..Default::default() })
                .await?
                .into_inner();
            let birthday = AccountBirthday::from_treestate(treestate, None)
                .map_err(|e| anyhow!("birthday: {e:?}"))?;

            let mnemonic: Mnemonic<English> = Mnemonic::generate(Count::Words24);
            write_secret_file(&dir.join("mnemonic.txt"), mnemonic.phrase())?;
            let seed = SecretVec::new(mnemonic.to_seed("").to_vec());

            let mut db = open_db(&dir)?;
            init_wallet_db(&mut db, None).map_err(|e| anyhow!("init_wallet_db: {e:?}"))?;
            let (account, _usk) = db.create_account("spike", &seed, &birthday, None)?;
            println!("wallet created in {} (birthday {birthday_height}, tip {tip})", dir.display());
            println!("account: {account:?}");
        }
        Cmd::Address { receivers } => {
            let request = match receivers.as_str() {
                "orchard" => UnifiedAddressRequest::ORCHARD,
                "shielded" => UnifiedAddressRequest::SHIELDED,
                other => return Err(anyhow!("unknown receivers {other:?}")),
            };
            let mut db = open_db(&dir)?;
            let account = first_account(&db)?;
            let (ua, _) = db
                .get_next_available_address(account, request)?
                .ok_or_else(|| anyhow!("could not derive address"))?;
            println!("{}", ua.encode(&PARAMS));
        }
        Cmd::Sync => {
            let mut client = connect(&cli.server).await?;
            let mut db = open_db(&dir)?;
            let cache = MemCache::default();
            let t = Instant::now();
            zcash_client_backend::sync::run(&mut client, &PARAMS, &cache, &mut db, 1000)
                .await
                .map_err(|e| anyhow!("sync: {e}"))?;
            println!("sync took {} ms", t.elapsed().as_millis());
            print_balance(&db)?;
        }
        Cmd::Balance => print_balance(&open_db(&dir)?)?,
        Cmd::Send { to, zats, memo, min_conf } => {
            let mut db = open_db(&dir)?;
            let account_id = first_account(&db)?;
            let account = db.get_account(account_id)?.ok_or_else(|| anyhow!("account missing"))?;
            let derivation = account
                .source()
                .key_derivation()
                .ok_or_else(|| anyhow!("view-only account"))?;
            let seed = read_seed(&dir)?;
            let usk = UnifiedSpendingKey::from_seed(
                &PARAMS,
                secrecy::ExposeSecret::expose_secret(&seed),
                derivation.account_index(),
            )
            .map_err(|e| anyhow!("usk: {e:?}"))?;

            let to = Address::decode(&PARAMS, to).ok_or_else(|| anyhow!("invalid address"))?;
            let amount = Zatoshis::from_u64(*zats).map_err(|_| anyhow!("invalid amount"))?;
            let memo = memo
                .as_deref()
                .map(Memo::from_str)
                .transpose()
                .map_err(|e| anyhow!("memo: {e:?}"))?
                .map(MemoBytes::from);
            let policy = min_conf
                .map(ConfirmationsPolicy::new_symmetrical)
                .unwrap_or_default();

            let t0 = Instant::now();
            // CommitmentTreeErrT only appears in the error type; it is never produced here.
            let proposal = propose_standard_transfer_to_address::<_, _, Infallible>(
                &mut db,
                &PARAMS,
                StandardFeeRule::Zip317,
                account_id,
                policy,
                &to,
                amount,
                memo,
                None,
                ShieldedPool::Ironwood,
                None,
                None,
            )
            .map_err(|e| anyhow!("propose: {e}"))?;
            let t_propose = t0.elapsed();
            println!("proposal: {} step(s), fee {} zats", proposal.steps().len(),
                proposal.steps().iter().map(|s| s.balance().fee_required().into_u64()).sum::<u64>());

            let prover = LocalTxProver::bundled();
            let t1 = Instant::now();
            let txids = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
                &mut db,
                &PARAMS,
                &SystemClock,
                &mut UnwrapErr(SysRng),
                &prover,
                &prover,
                &SpendingKeys::from_unified_spending_key(usk),
                OvkPolicy::Sender,
                &proposal,
                None,
            )
            .map_err(|e| anyhow!("create: {e}"))?;
            let t_create = t1.elapsed();

            let mut client = connect(&cli.server).await?;
            for txid in txids.iter() {
                let tx = db.get_transaction(*txid)?.ok_or_else(|| anyhow!("tx {txid} not in db"))?;
                let mut raw = service::RawTransaction::default();
                tx.write(&mut raw.data)?;
                let size = raw.data.len();
                let t2 = Instant::now();
                let resp = client.send_transaction(raw).await?.into_inner();
                let t_send = t2.elapsed();
                if resp.error_code != 0 {
                    return Err(anyhow!("broadcast failed ({}): {}", resp.error_code, resp.error_message));
                }
                println!("txid: {}", tx.txid());
                println!(
                    "{{\"tx_bytes\":{size},\"propose_ms\":{},\"prove_sign_ms\":{},\"broadcast_ms\":{}}}",
                    t_propose.as_millis(),
                    t_create.as_millis(),
                    t_send.as_millis()
                );
            }
        }
        Cmd::Enhance { txid } => {
            let mut client = connect(&cli.server).await?;
            let raw = client
                .get_transaction(service::TxFilter { hash: txid_to_internal(txid)?, ..Default::default() })
                .await?
                .into_inner();
            if raw.height == 0 || raw.height == u64::MAX {
                return Err(anyhow!("transaction not mined"));
            }
            let height = BlockHeight::from_u32(u32::try_from(raw.height)?);
            let tx = zcash_primitives::transaction::Transaction::read(
                &raw.data[..],
                zcash_protocol::consensus::BranchId::for_height(&PARAMS, height),
            )?;
            let mut db = open_db(&dir)?;
            let t = Instant::now();
            zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(&PARAMS, &mut db, &tx, Some(height))?;
            println!("trial-decrypt + store took {} ms (tx v{:?}, {} bytes)", t.elapsed().as_millis(), tx.version(), raw.data.len());
            // Print what the recipient side now sees.
            let conn = rusqlite::Connection::open(dir.join("wallet.sqlite"))?;
            let mut stmt = conn.prepare(
                "SELECT n.value, n.is_change, n.memo FROM ironwood_received_notes n \
                 JOIN transactions t ON t.id_tx = n.transaction_id WHERE t.txid = ?1",
            )?;
            let rows = stmt.query_map([txid_to_internal(txid)?], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?, r.get::<_, Option<Vec<u8>>>(2)?))
            })?;
            for row in rows {
                let (value, is_change, memo) = row?;
                let text = memo.as_deref().map(|m| match MemoBytes::from_bytes(m).ok().and_then(|b| Memo::try_from(b).ok()) {
                    Some(Memo::Text(t)) => format!("text {:?}", &*t),
                    Some(Memo::Empty) => "empty".to_string(),
                    Some(other) => format!("{other:?}"),
                    None => "undecodable".to_string(),
                });
                println!("ironwood note: value {value} change {is_change} memo {}", text.unwrap_or_else(|| "none".into()));
            }
        }
        Cmd::TxStatus { txid } => {
            let hash = txid_to_internal(txid)?;
            let mut client = connect(&cli.server).await?;
            let raw = client
                .get_transaction(service::TxFilter { hash, ..Default::default() })
                .await?
                .into_inner();
            match raw.height {
                0 => println!("in mempool (not mined yet)"),
                h if h == u64::MAX => println!("not found / orphaned"),
                h => println!("mined at height {h}"),
            }
        }
    }
    Ok(())
}

fn write_secret_file(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(contents.as_bytes())?;
    Ok(())
}
