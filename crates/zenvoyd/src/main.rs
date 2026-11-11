//! zenvoyd — Zenvoy402 daemon and operator CLI.
//!
//! Secrets policy (ADR-0008): the passphrase is read only from the controlling terminal
//! (or, when stdin is not a terminal, from one line of stdin for automation). It is never
//! accepted through environment variables or command-line arguments, and the mnemonic is
//! never printed except by the explicit `backup` command on a terminal.

use std::{
    io::{BufRead, IsTerminal},
    path::PathBuf,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use tracing::{info, warn};
use zeroize::Zeroize;

use zenvoy_keystore::{Passphrase, KEYSTORE_FILE};
use zenvoy_wallet::{broadcast, connect, NetworkKind, NoteSplit, Wallet};

#[derive(Parser)]
#[command(
    name = "zenvoyd",
    version,
    about = "Zenvoy402 daemon: shielded x402 payments for AI agents (pre-alpha, testnet)"
)]
struct Cli {
    /// Data directory (default: $HOME/.zenvoy/<network>).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    /// Network: testnet (default) or mainnet. Mainnet must be explicit.
    #[arg(long, global = true, default_value = "testnet")]
    network: NetworkKind,
    /// lightwalletd endpoint (default depends on network).
    #[arg(long, global = true)]
    server: Option<String>,
    /// Emit logs as JSON.
    #[arg(long, global = true)]
    log_json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the encrypted keystore (asks for a passphrase twice). Offline.
    Init,
    /// Display the mnemonic for backup. Terminal only.
    Backup,
    /// Unlock and run the daemon: create the account if needed, sync, manage notes.
    Run {
        /// Seconds between sync rounds.
        #[arg(long, default_value_t = 15)]
        interval: u64,
        /// Target number of spendable Ironwood notes to maintain.
        #[arg(long, default_value_t = 4)]
        target_notes: usize,
        /// Minimum value (zatoshis) of a note counted towards the target.
        #[arg(long, default_value_t = 1_000_000)]
        min_note_zats: u64,
        /// Exit after one sync + note-management round (for scripted checks).
        #[arg(long)]
        once: bool,
    },
    /// Print sync state, balances and note counts (no passphrase needed).
    Status {
        #[arg(long, default_value_t = 1_000_000)]
        min_note_zats: u64,
    },
    /// Print a fresh receiving address (no passphrase needed).
    Address,
    /// Operator: split the spendable balance into N notes now.
    Split {
        #[arg(long, default_value_t = 4)]
        notes: usize,
        #[arg(long, default_value_t = 1_000_000)]
        min_note_zats: u64,
    },
    /// Operator test command until the agent API exists (Phase 3): send a payment.
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        zats: u64,
        #[arg(long)]
        memo: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.log_json);
    // Both ring and aws-lc can end up in the graph; select one explicitly.
    let _ = rustls::crypto::ring::default_provider().install_default();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(cli))
}

fn init_logging(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("info,schemerz=warn,zcash_client_backend=warn")
    });
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

async fn run(cli: Cli) -> Result<()> {
    let dir = data_dir(&cli)?;
    let server = cli
        .server
        .clone()
        .unwrap_or_else(|| cli.network.default_server().to_string());
    let keystore = dir.join(KEYSTORE_FILE);
    if cli.network == NetworkKind::Mainnet {
        warn!("MAINNET selected: pre-alpha software, unaudited — do not use real funds");
    }

    match cli.cmd {
        Cmd::Init => {
            let p1 = read_passphrase("New keystore passphrase (min 12 chars): ")?;
            let p2 = read_passphrase("Repeat passphrase: ")?;
            if !same_passphrase(&p1, &p2) {
                bail!("passphrases do not match");
            }
            zenvoy_keystore::create(&keystore, &p1)?;
            info!(path = %keystore.display(), "keystore created; run `zenvoyd backup` on a terminal to record the mnemonic");
        }
        Cmd::Backup => {
            if !std::io::stdout().is_terminal() {
                bail!("refusing to print the mnemonic: stdout is not a terminal");
            }
            let pass = read_passphrase("Keystore passphrase: ")?;
            let phrase = zenvoy_keystore::reveal_mnemonic(&keystore, &pass)?;
            println!(
                "\nWrite these 24 words down offline. Anyone with them controls the funds.\n\n{}\n",
                phrase.as_str()
            );
        }
        Cmd::Run {
            interval,
            target_notes,
            min_note_zats,
            once,
        } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            drop(pass);
            let split = NoteSplit::new(target_notes, min_note_zats)?;
            let mut wallet = Wallet::open(&dir, cli.network)?;
            let mut client = connect(&server).await?;
            wallet.create_account(&mut client, &seed).await?;
            info!(server = %server, interval, target_notes, min_note_zats, "daemon started");

            loop {
                if let Err(e) = round(&mut wallet, &server, &seed, split).await {
                    warn!(error = %e, "round failed; will retry");
                }
                if once {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
                    _ = tokio::signal::ctrl_c() => { info!("shutdown requested"); break; }
                }
            }
            // `seed` is zeroized when dropped here.
        }
        Cmd::Status { min_note_zats } => {
            let wallet = Wallet::open(&dir, cli.network)?;
            let min = NoteSplit::new(1, min_note_zats)?.min_note_value;
            let s = wallet.status(min)?;
            println!(
                "chain tip:        {}\nfully scanned:    {}",
                s.chain_tip, s.fully_scanned
            );
            println!(
                "ironwood:         {} spendable / {} total zats",
                s.ironwood_spendable, s.ironwood_total
            );
            println!(
                "ironwood notes > {min_note_zats} zats: {}",
                s.ironwood_notes_above_min
            );
            println!(
                "orchard total:    {}\nsapling total:    {}",
                s.orchard_total, s.sapling_total
            );
        }
        Cmd::Address => {
            let mut wallet = Wallet::open(&dir, cli.network)?;
            println!("{}", wallet.next_address()?);
        }
        Cmd::Split {
            notes,
            min_note_zats,
        } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let mut wallet = Wallet::open(&dir, cli.network)?;
            let mut client = connect(&server).await?;
            wallet.sync(&mut client).await?;
            for tx in wallet.build_split(&seed, NoteSplit::new(notes, min_note_zats)?)? {
                let ms = broadcast(&mut client, &tx).await?;
                println!(
                    "split txid {} (prove+sign {} ms, broadcast {} ms)",
                    tx.txid,
                    tx.prove_sign.as_millis(),
                    ms.as_millis()
                );
            }
        }
        Cmd::Send { to, zats, memo } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let mut wallet = Wallet::open(&dir, cli.network)?;
            let mut client = connect(&server).await?;
            wallet.sync(&mut client).await?;
            let split = NoteSplit::new(4, 1_000_000)?;
            for tx in wallet.build_payment(&seed, &to, zats, memo.as_deref(), split)? {
                let ms = broadcast(&mut client, &tx).await?;
                println!(
                    "txid {} (prove+sign {} ms, broadcast {} ms)",
                    tx.txid,
                    tx.prove_sign.as_millis(),
                    ms.as_millis()
                );
            }
        }
    }
    Ok(())
}

/// One daemon round: sync, then top up spendable notes if below target (ADR-0009).
async fn round(
    wallet: &mut Wallet,
    server: &str,
    seed: &zenvoy_keystore::UnlockedSeed,
    split: NoteSplit,
) -> Result<()> {
    let mut client = connect(server).await?;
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
        for tx in wallet.build_split(seed, split)? {
            broadcast(&mut client, &tx).await?;
            info!(txid = %tx.txid, prove_sign_ms = tx.prove_sign.as_millis() as u64, "split broadcast");
        }
    }
    Ok(())
}

fn data_dir(cli: &Cli) -> Result<PathBuf> {
    let dir = match &cli.dir {
        Some(d) => d.clone(),
        None => {
            let home = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .ok_or_else(|| anyhow!("cannot determine home directory; pass --dir"))?;
            let net = match cli.network {
                NetworkKind::Testnet => "testnet",
                NetworkKind::Mainnet => "mainnet",
            };
            PathBuf::from(home).join(".zenvoy").join(net)
        }
    };
    create_private_dir(&dir).with_context(|| format!("creating data dir {}", dir.display()))?;
    Ok(dir)
}

fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Reads a passphrase from the controlling terminal, or one stdin line when not a terminal.
fn read_passphrase(prompt: &str) -> Result<Passphrase> {
    let mut value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)?
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        line.zeroize();
        trimmed
    };
    if value.is_empty() {
        value.zeroize();
        bail!("empty passphrase");
    }
    let p = Passphrase::new(value.clone());
    value.zeroize();
    Ok(p)
}

fn same_passphrase(a: &Passphrase, b: &Passphrase) -> bool {
    zenvoy_keystore::passphrases_match(a, b)
}
