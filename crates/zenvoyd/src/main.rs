//! zenvoyd — Zenvoy402 daemon and operator CLI.
//!
//! Secrets policy (ADR-0008): the passphrase is read only from the controlling terminal
//! (or, when stdin is not a terminal, from one line of stdin for automation). It is never
//! accepted through environment variables or command-line arguments, and the mnemonic is
//! never printed except by the explicit `backup` command on a terminal.

use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use secrecy::ExposeSecret;
use tracing::{info, warn};
use zeroize::Zeroize;

#[cfg(unix)]
mod data_dir;
mod doctor;
mod errors;
mod export;
mod flow;
mod http;
mod ipc;
mod level;
mod mainnet_gate;
mod merchant_addr;
mod pending;
mod policy_file;
use policy_file::network_name;
mod redact;
mod sd_notify;
mod service;
mod stdin_secret;
mod tls;
#[cfg(target_os = "linux")]
mod unlock_socket;
mod unlock_watch;
mod wire;

use zenvoy_guard::{
    ClockState, ExpiryState, Guard, Ledger, LedgerKey, Policy, PolicyAcceptance, Repair,
    SpendIntent, LEDGER_FILE, POLICY_FILE,
};
use zenvoy_keystore::{Passphrase, UnlockedSeed, KEYSTORE_FILE};
use zenvoy_wallet::{NetworkKind, NoteSplit, Transport, Wallet};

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
    /// Operator only: show host, amount, payee, txid and refusal detail in logs. Off by
    /// default: log lines then carry a short tag instead (ADR-0022). The journal or container
    /// log is readable by more accounts than the ledger is.
    #[arg(long, global = true)]
    log_payment_detail: bool,
    /// Agent API endpoint (default: <dir>/zenvoyd.sock; on Windows \\.\pipe\zenvoyd-<network>).
    #[arg(long, global = true)]
    socket: Option<String>,
    /// Required together with `--network mainnet`: acknowledges this is pre-alpha, unaudited
    /// software that moves real money.
    #[arg(long, global = true)]
    allow_mainnet: bool,
    /// Route lightwalletd and merchant traffic through Tor (in-process Arti, state in
    /// <dir>/tor). Never falls back to clearnet (ADR-0013).
    #[arg(long, global = true)]
    tor: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the encrypted keystore (asks for a passphrase twice). Offline.
    Init,
    /// Display the mnemonic for backup. Terminal only; inside a container it needs
    /// `--allow-container` (see below).
    Backup {
        /// Acknowledge that this runs in a container and that the container's log driver does
        /// not record the terminal (the Compose `operator` service uses `logging: none`).
        /// Without it a container refuses, because a pty is sent to the log driver.
        #[arg(long)]
        allow_container: bool,
    },
    /// Unlock and run the daemon: create the account if needed, sync, manage notes.
    Run {
        /// Seconds between sync rounds, 1 to 3600.
        #[arg(long, default_value_t = 15, value_parser = u64_within(SYNC_INTERVAL_BOUNDS))]
        interval: u64,
        /// Target number of spendable Ironwood notes to maintain, 1 to 1000.
        #[arg(long, default_value_t = 4, value_parser = u64_within(TARGET_NOTES_BOUNDS))]
        target_notes: u64,
        /// Minimum value (zatoshis) of a note counted towards the target, 0 to
        /// 2,100,000,000,000,000 (21,000,000 ZEC).
        #[arg(long, default_value_t = 1_000_000, value_parser = u64_within(MIN_NOTE_ZATS_BOUNDS))]
        min_note_zats: u64,
        /// Exit after one sync + note-management round (for scripted checks; no agent API).
        #[arg(long)]
        once: bool,
        /// Max seconds to keep retrying a merchant after paying, 0 to 3600 (the x402 profile's
        /// largest `maxTimeoutSeconds`; the wait is also capped by the challenge's value; 0
        /// sends the proof once, without polling).
        #[arg(long, default_value_t = 120, value_parser = u64_within(MAX_WAIT_BOUNDS))]
        max_wait: u64,
        /// Additional trusted root CA (PEM) for private merchants. Operator setting only.
        #[arg(long)]
        extra_root_ca: Option<PathBuf>,
        /// Unix socket permissions in octal: 600 (same user) or 660 (agent in the socket's group;
        /// put the socket in a setgid directory owned by that group). World access is refused.
        #[arg(long, default_value = "600")]
        socket_mode: String,
        /// Mainnet only: start although the deployment is not shown to be isolated from the
        /// agent (socket mode 600, the daemon under a login account, or a fact that could not
        /// be read). Without it `run` refuses on mainnet in those cases (ADR-0036). Operator
        /// setting: no environment variable and no agent API call sets it; using it logs a
        /// warning. Testnet ignores it.
        #[arg(long)]
        allow_unisolated_mainnet: bool,
        /// On SIGINT/SIGTERM, max seconds to wait for payments in flight to settle before
        /// exiting, 0 to 3600. Unsettled reservations are reconciled at the next start (issue #22).
        #[arg(long, default_value_t = 30, value_parser = u64_within(SHUTDOWN_WAIT_BOUNDS))]
        shutdown_wait: u64,
        #[command(flatten)]
        response_limit: http::ResponseLimitArg,
    },
    /// Agent-side client for the local API (what an agent SDK does). Needs `zenvoyd run`.
    Agent {
        /// Seconds to wait for the daemon's answer, 1 to 7200 (default 1200, above a paid call's
        /// worst case under `--tor` with the daemon's defaults, docs/API.md; raise it when
        /// `--max-wait` is raised). Exit code 3: a `fetch` whose answer was lost (a payment may
        /// have been made); 2: the daemon answered with an error; 1: anything else.
        #[arg(long, default_value_t = ipc::DEFAULT_AGENT_TIMEOUT.as_secs(), value_parser = timeout_secs_up_to(AGENT_TIMEOUT_MAX_SECS))]
        timeout: u64,
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Print sync state, balances and note counts (no passphrase needed).
    Status {
        /// Minimum value (zatoshis) of a note counted, 0 to 2,100,000,000,000,000.
        #[arg(long, default_value_t = 1_000_000, value_parser = u64_within(MIN_NOTE_ZATS_BOUNDS))]
        min_note_zats: u64,
    },
    /// Print a fresh receiving address (no passphrase needed).
    Address,
    /// Operator: split the spendable balance into N notes now.
    Split {
        /// Number of notes, 1 to 1000.
        #[arg(long, default_value_t = 4, value_parser = u64_within(TARGET_NOTES_BOUNDS))]
        notes: u64,
        /// Minimum value (zatoshis) of each note, 0 to 2,100,000,000,000,000.
        #[arg(long, default_value_t = 1_000_000, value_parser = u64_within(MIN_NOTE_ZATS_BOUNDS))]
        min_note_zats: u64,
    },
    /// Operator test command until the agent API exists (Phase 3): pay for a URL.
    /// The guard evaluates the URL's host against the policy before anything is built.
    Send {
        /// The resource being paid for (its host must be allowlisted in policy.toml).
        #[arg(long)]
        url: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        zats: u64,
        #[arg(long)]
        memo: Option<String>,
    },
    /// Spend ledger maintenance.
    Ledger {
        #[command(subcommand)]
        cmd: LedgerCmd,
    },
    /// Pending-payment store maintenance.
    Pending {
        #[command(subcommand)]
        cmd: PendingCmd,
    },
    /// Validate policy.toml and print a summary and its sha256 (no passphrase needed).
    PolicyCheck,
    /// Accept the current policy.toml after reviewing it (ADR-0039): prints the summary, refuses
    /// unless `--sha256` is the file's digest (copy it from `policy-check`), then records it in
    /// the ledger. The daemon refuses to spend under any other policy. Operator only; the daemon
    /// must be stopped.
    PolicyAccept {
        /// The policy's sha256, as `policy-check` printed it.
        #[arg(long)]
        sha256: String,
    },
    /// Kill switch: deny every payment and internal operation until `resume`. Operator only.
    Pause {
        #[arg(long, default_value = "operator pause")]
        reason: String,
    },
    /// Release the kill switch. Operator only.
    Resume,
    /// Operator (root, Linux): start a systemd-managed zenvoyd and hand it the passphrase once,
    /// over a root-only socket the unit reads as stdin (ADR-0014). The passphrase is checked
    /// against the keystore first.
    UnlockService {
        /// systemd unit to start.
        #[arg(long, default_value = "zenvoyd.service")]
        unit: String,
        /// Socket the unit names in `StandardInput=file:`; its directory must be root-only.
        #[arg(long, default_value = doctor::UNLOCK_SOCKET)]
        unlock_socket: PathBuf,
        /// Seconds to wait for systemd to connect (1 to 3600).
        #[arg(long, default_value_t = 90, value_parser = timeout_secs_up_to(UNLOCK_TIMEOUT_MAX_SECS))]
        timeout: u64,
        /// Seconds to wait, after the hand-over, for the unit to report unlocked or failed
        /// (above the unit's TimeoutStartSec=120, so systemd's own verdict is the one shown;
        /// 1 to 3600).
        #[arg(long, default_value_t = 180, value_parser = timeout_secs_up_to(UNLOCK_TIMEOUT_MAX_SECS))]
        ready_timeout: u64,
    },
    /// Per-check deployment self-test; writes nothing (ADR-0028). Run as root by absolute path
    /// from the operator's login, never through the agent. Exit 0 only with no FAIL and every
    /// NOT CHECKED allowed; any other exit, or death by a signal, means "not proven". The memory
    /// and logs checks are registered and not built (#34): see the Not covered block.
    Doctor(doctor::DoctorCli),
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Fetch a URL, paying its x402 challenge if the operator's policy allows it.
    Fetch {
        url: String,
        #[arg(long, default_value = "GET")]
        method: String,
        /// Extra request header, "Name: value" (repeatable; each name once, without regard to case).
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Request body (sent as-is).
        #[arg(long)]
        data: Option<String>,
        /// Send the unpaid request only: on a 402, print the policy's verdict for that
        /// challenge and the merchant's price, and never pay (#79).
        #[arg(long)]
        dry_run: bool,
    },
    /// Coarse daemon status: paused, synced, spendable notes.
    Status,
}

#[derive(Subcommand)]
enum LedgerCmd {
    /// Verify the ledger's integrity chain and print 24h usage.
    Verify,
    /// Remove an incomplete last line left by a crash during a write (the ledger is verified
    /// first; a line that fails verification is never repaired). Requires the passphrase.
    Repair,
    /// Start a new ledger (resets ledger history; payments the wallet observed in the last 24 h
    /// still count against budgets). Also moves the pending-payment store aside: a retry of
    /// those requests pays again. Requires the passphrase and an explicit flag. Moving the
    /// store aside needs a data directory on a filesystem with hard links; elsewhere the reset
    /// is refused before anything changes.
    Reset {
        #[arg(long)]
        confirm_budget_reset: bool,
    },
    /// Write the ledger's decisions and the wallet's spends, each classified, to a new file
    /// (ADR-0037). Read-only: appends nothing to the ledger, does not sync the wallet. Refused
    /// while the daemon runs. Requires the passphrase. The file holds payment metadata (hosts,
    /// amounts, payees, txids): it is created with mode 0600 and never overwrites. Exits 2 when
    /// a wallet spend matches no guard decision.
    Export {
        /// The file to create; it must not exist.
        #[arg(long)]
        out: PathBuf,
        /// Leave out rows and spends dated before this Unix time (seconds).
        #[arg(long)]
        since: Option<u64>,
        #[arg(long, value_enum, default_value = "csv")]
        format: export::Format,
    },
}

#[derive(Subcommand)]
enum PendingCmd {
    /// Move the pending-payment store aside (the way out when the daemon refuses to start on
    /// it). Payments the merchant had not accepted yet are forgotten: a retry of those requests
    /// pays again. Requires the passphrase and an explicit flag; refused while the daemon runs.
    /// Needs a data directory on a filesystem with hard links; elsewhere nothing is moved and
    /// the error says how to move the file by hand with the daemon stopped.
    Discard {
        #[arg(long)]
        confirm_may_pay_again: bool,
    },
}

/// The upper bound of `unlock-service --timeout` and `--ready-timeout`, in seconds.
const UNLOCK_TIMEOUT_MAX_SECS: u64 = 3600;

/// The upper bound of `agent --timeout`, in seconds: above a paid call's worst-case floor when a
/// challenge asks for the x402 profile's largest `maxTimeoutSeconds` (3600 s, 4357 s in all,
/// docs/API.md "How long a call can take"), so a raised `--max-wait` stays reachable (#132).
/// `--max-wait` itself is bounded by that same `zenvoy_x402::MAX_TIMEOUT_SECS` (#141); a test
/// ties this bound to it (#142).
const AGENT_TIMEOUT_MAX_SECS: u64 = 7200;

/// `run --max-wait`, in seconds: up to the x402 profile's largest `maxTimeoutSeconds` (the wait
/// is capped by the challenge's value anyway), so the pending entry's expiry fits the clock; 0
/// sends the proof once, without polling (#141).
const MAX_WAIT_BOUNDS: (u64, u64) = (0, zenvoy_x402::MAX_TIMEOUT_SECS);
// A pending entry's lifetime includes `--max-wait`; file format 1 bounds it with its own
// constant, which never shrinks. Raising the CLI bound past it needs a new format first.
const _: () = assert!(MAX_WAIT_BOUNDS.1 <= pending::MAX_ALLOWED_MAX_WAIT);

/// `run --interval`, in seconds: 0 would make the wallet task's timer panic, and the guard's
/// chain view, refreshed each round, must stay within its clock tolerance (I-184).
const SYNC_INTERVAL_BOUNDS: (u64, u64) = (1, 3600);
const _: () = assert!(SYNC_INTERVAL_BOUNDS.1 < zenvoy_guard::CLOCK_TOLERANCE_SECS);

/// `run --shutdown-wait`, in seconds; 0 does not wait (#141).
const SHUTDOWN_WAIT_BOUNDS: (u64, u64) = (0, 3600);

/// `run --target-notes` and `split --notes`: what the wallet's `NoteSplit` accepts, 1 to
/// `NoteSplit::MAX_TARGET_NOTES` (1,000) notes (#146).
const TARGET_NOTES_BOUNDS: (u64, u64) = NoteSplit::TARGET_NOTES_BOUNDS;

/// `--min-note-zats` of `run`, `split` and `status`, in zatoshis: what the wallet's `NoteSplit`
/// accepts, 0 to `MAX_MONEY` (21,000,000 ZEC) (#146).
const MIN_NOTE_ZATS_BOUNDS: (u64, u64) = NoteSplit::MIN_NOTE_ZATS_BOUNDS;

/// The parser of every bounded number flag of the daemon: a whole number within `bounds`
/// (inclusive). `zenvoyd doctor` judges a unit's `ExecStart` values with it too, so the two
/// cannot disagree (I-184).
fn u64_within(bounds: (u64, u64)) -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(bounds.0..=bounds.1)
}

/// The parser of every `--timeout`-style flag: whole seconds from 1 to `max`, so a deadline
/// computed from it cannot overflow the clock (#118).
fn timeout_secs_up_to(max: u64) -> clap::builder::RangedU64ValueParser<u64> {
    u64_within((1, max))
}

/// `zenvoyd agent`'s exit code for a `pay_and_fetch` whose answer was lost (ADR-0029): not 1,
/// which also means "could not reach the daemon, nothing was sent" (I-143).
const EXIT_LOST_ANSWER: i32 = 3;

fn main() -> Result<()> {
    let tls = tls::install_tls_provider();
    let cli = Cli::parse();
    // Before logging, the runtime and data_dir() (which creates and chmods): the doctor writes
    // nothing to the deployment and never uses the --network default (ADR-0028).
    if let Cmd::Doctor(args) = &cli.cmd {
        if let Err(e) = &tls {
            eprintln!("warning: {e}");
        }
        std::process::exit(doctor::run_cli(args, cli.dir.clone(), cli.socket.clone()));
    }
    redact::set_reveal(cli.log_payment_detail);
    init_logging(cli.log_json, cli.log_payment_detail);
    if cli.log_payment_detail {
        warn!("payment detail in logs is ON (--log-payment-detail): hosts, amounts, payees and txids are written in clear");
    }
    // ADR-0040: a command that opens a TLS connection refuses to run without the hybrid
    // provider; offline commands (the kill switch among them) only warn.
    if let Err(e) = tls {
        if opens_network(&cli.cmd) {
            bail!("{e}; refusing to open network connections");
        }
        warn!("{e}");
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(cli))
}

/// Whether `cmd` builds a TLS client (lightwalletd or a merchant), and so must not run without
/// the process provider of ADR-0040. Every command is listed, so a new one must be classified.
fn opens_network(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Run { .. } | Cmd::Split { .. } | Cmd::Send { .. } => true,
        Cmd::Init
        | Cmd::Backup { .. }
        | Cmd::Agent { .. }
        | Cmd::Status { .. }
        | Cmd::Address
        | Cmd::Ledger { .. }
        | Cmd::Pending { .. }
        | Cmd::PolicyCheck
        | Cmd::PolicyAccept { .. }
        | Cmd::Pause { .. }
        | Cmd::Resume
        | Cmd::UnlockService { .. }
        | Cmd::Doctor(_) => false,
    }
}

/// Whether a log line from `target` at `level` may be written. The zenvoy crates pass their
/// payment metadata through `redact::Meta`; dependencies (reqwest, hyper, tonic, Arti) do not,
/// and at `debug` they write the host of every new connection. While payment detail is off,
/// their lines are limited to warnings and errors whatever `RUST_LOG` says (ADR-0022).
fn line_allowed(reveal: bool, target: &str, level: tracing::Level) -> bool {
    reveal || target.starts_with("zenvoy") || level <= tracing::Level::WARN
}

/// The filter for the one log layer: the dependency cap, then the operator's `RUST_LOG`.
fn layer_filter<S>(
    reveal: bool,
    env: tracing_subscriber::EnvFilter,
) -> impl tracing_subscriber::layer::Filter<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use tracing_subscriber::filter::{filter_fn, FilterExt};
    filter_fn(move |m| line_allowed(reveal, m.target(), *m.level())).and(env)
}

fn init_logging(json: bool, reveal: bool) {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, Layer};
    let env = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("info,schemerz=warn,zcash_client_backend=warn")
    });
    let layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let registry = tracing_subscriber::registry();
    if json {
        registry
            .with(layer.json().with_filter(layer_filter(reveal, env)))
            .init();
    } else {
        registry
            .with(layer.with_filter(layer_filter(reveal, env)))
            .init();
    }
}

async fn run(cli: Cli) -> Result<()> {
    // An agent client with an explicit socket needs no data directory (it may run as a user
    // that has none, which is exactly the isolated deployment).
    let dir = match (&cli.cmd, &cli.socket) {
        (Cmd::Agent { .. }, Some(_)) => PathBuf::new(),
        // Judged in its own branch, never created or changed (#127).
        (Cmd::UnlockService { .. }, _) => data_dir_path(&cli)?,
        _ => data_dir(&cli)?,
    };
    let server = cli
        .server
        .clone()
        .unwrap_or_else(|| cli.network.default_server().to_string());
    let keystore = dir.join(KEYSTORE_FILE);
    if cli.network == NetworkKind::Mainnet {
        if !cli.allow_mainnet {
            bail!(
                "mainnet requires --allow-mainnet: zenvoyd is pre-alpha and unaudited; \
                 see docs/MAINNET-READINESS.md before moving real funds"
            );
        }
        warn!("MAINNET selected: pre-alpha software, unaudited — real funds at risk");
    }

    match cli.cmd {
        Cmd::Init => {
            let p1 = read_passphrase("New keystore passphrase (min 12 chars): ")?;
            let p2 = read_passphrase("Repeat passphrase: ")?;
            if !same_passphrase(&p1, &p2) {
                bail!("passphrases do not match");
            }
            let seed = zenvoy_keystore::create(&keystore, &p1)?;
            let factor = zenvoy_keystore::work_factor(&keystore)?
                .map_or_else(|| "unknown".to_string(), |n| n.to_string());
            info!(path = %keystore.display(), "keystore created (scrypt N=2^{factor}); run `zenvoyd backup` on a terminal to record the mnemonic");
            let written = write_default_policy(&dir, cli.network)?;
            let ledger = Ledger::create(&dir.join(LEDGER_FILE), ledger_key(&seed)?, unix_now())?;
            accept_default_policy(&dir, cli.network, ledger, written.as_deref())?;
            info!(
                "spend ledger created; edit policy.toml to allowlist domains (deny-all by default), then review it with `zenvoyd policy-check` and accept it with `zenvoyd policy-accept`"
            );
        }
        Cmd::Backup { allow_container } => {
            if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
                bail!("refusing to print the mnemonic: stdin and stdout must both be a terminal");
            }
            if !allow_container && in_container() {
                bail!(
                    "refusing to print the mnemonic inside a container: its terminal is sent to the \
                     log driver. Run backup outside the container, or with a log driver of `none` \
                     (the Compose `operator` service) and pass --allow-container"
                );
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
            max_wait,
            extra_root_ca,
            socket_mode,
            allow_unisolated_mainnet,
            shutdown_wait,
            response_limit,
        } => {
            let socket_mode = u32::from_str_radix(&socket_mode, 8)
                .map_err(|_| anyhow!("--socket-mode must be octal, e.g. 600 or 660"))?;
            // Warnings never refuse on testnet (ADR-0023, ADR-0028); on mainnet the same
            // findings refuse unless the operator accepts them (ADR-0036).
            let facts =
                doctor::warnings::gather(socket_mode, in_container(), in_container_evidence());
            for w in doctor::warnings::startup_warnings(&facts) {
                warn!("{w}");
            }
            let accepted =
                mainnet_gate::mainnet_gate(&facts, cli.network, allow_unisolated_mainnet)?;
            for line in
                mainnet_gate::flag_log_lines(cli.network, allow_unisolated_mainnet, &accepted)
            {
                warn!("{line}");
            }
            // Bounded at parse time already; checked again before anything else starts.
            let max_response_bytes = response_limit.limit()?.bytes();
            // Bounded at parse time already (#146); checked again before the passphrase.
            let split = note_split(target_notes, min_note_zats)?;
            if cli.tor && extra_root_ca.is_some() {
                bail!("--extra-root-ca cannot be combined with --tor: a private CA means a private merchant Tor cannot reach");
            }
            let pass = read_passphrase("Keystore passphrase: ")?;
            let echo = quiet_terminal();
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            drop(pass);
            announce_unlocked(&echo);
            // Fail closed: no daemon without a valid policy and an intact ledger.
            let guard = Arc::new(Mutex::new(open_guard(
                &dir,
                cli.network,
                &seed,
                GuardUse::Spend,
            )?));
            // Fail closed as well: payments made and not yet delivered are known before the
            // agent API exists, so a retry after a restart reuses them (ADR-0030).
            let (pending_store, pending_load, missing_warned) = {
                let keys = pending::PendingKeys::derive(seed.as_secret().expose_secret())?;
                let g = guard.lock().map_err(|_| anyhow!("guard state poisoned"))?;
                let (store, report) = pending::PendingStore::load(
                    &dir,
                    keys,
                    cli.network,
                    &*g,
                    unix_now(),
                    std::time::Instant::now(),
                )?;
                let warned = flow::log_pending_load(&store, &report, &*g, unix_now());
                (Arc::new(store), report, warned)
            };
            // Pre-warm the proving key in the background so no payment pays its ~2 s build cost.
            let warm = tokio::task::spawn_blocking(zenvoy_wallet::warm_proving_key);
            let mut wallet = Wallet::open(&dir, cli.network)?;
            // Load the wallet's view of recent spends and settle reservations a previous
            // process left open, before any payment can be evaluated (issues #8, #22).
            service::prepare_guard(&wallet, &guard, unix_now())?;
            // After reconciliation: every pending entry against its reservation's ledger state,
            // logged; nothing is removed (ADR-0030).
            {
                let g = guard.lock().map_err(|_| anyhow!("guard state poisoned"))?;
                flow::startup_check(
                    &pending_store,
                    &pending_load,
                    &*g,
                    unix_now(),
                    missing_warned,
                );
            }
            // Expired entries leave the disk on every interval, and a store that could not
            // write retries here (it refuses new payments meanwhile). Watched below: the daemon
            // stops if it ends.
            let mut sweep_task = tokio::spawn(flow::sweep_pending(
                pending_store.clone(),
                Duration::from_secs(interval),
            ));
            // Every local start step passed; only the network ones follow (ADR-0027).
            sd_notify::ready();
            let transport = base_transport(cli.tor, &dir).await?;
            // lightwalletd and merchants never share circuits (ADR-0013).
            let lwd = service::Lightwalletd::new(server.clone(), transport.isolated());
            let limit = lwd.deadlines.round;
            let mut client = service::within_deadline(limit, "connect", lwd.connect()).await?;
            // Creates the account if needed and records the database before the agent API
            // exists (ADR-0032). A silent lightwalletd ends the start at the deadline.
            service::create_account_and_record(&mut wallet, &guard, unix_now(), async |w| {
                service::within_deadline(
                    limit,
                    "account creation",
                    w.create_account(&mut client, &seed),
                )
                .await
            })
            .await?;
            info!(server = %server, tor = cli.tor, interval, target_notes, min_note_zats, max_response_bytes, "daemon started");
            match warm.await {
                Ok(took) => info!(ms = took.as_millis() as u64, "proving key warmed"),
                Err(e) => {
                    warn!(error = %e, "proving key warm-up task failed; first payment will build it")
                }
            }

            if once {
                sweep_task.abort();
                if let Err(e) = service::round(&mut wallet, &guard, &lwd, &seed, split).await {
                    service::log_round_failure(&e, "round failed");
                }
                return Ok(());
            }

            // One task owns the wallet and seed; everything else talks to it via a handle.
            let (handle, wallet_task) = service::spawn(
                wallet,
                seed,
                guard.clone(),
                service::ServiceConfig {
                    lightwalletd: lwd,
                    split,
                    interval: Duration::from_secs(interval),
                },
            );
            let guard_for_signal = guard.clone();
            let guard_for_shutdown = guard.clone();
            let api = Arc::new(ipc::Api {
                flow: flow::Flow {
                    fetcher: response_limit.fetcher(match &transport {
                        Transport::Tor(tor) => {
                            http::MerchantTransport::Tor(http::TorFetcher::new(tor.clone()))
                        }
                        // Which listed domains may resolve to non-public addresses, from
                        // the policy the guard loaded and the ledger recorded (ADR-0034).
                        Transport::Direct => http::MerchantTransport::Direct(
                            http::HttpsFetcher::new(extra_root_ca.as_deref(), {
                                let g =
                                    guard.lock().map_err(|_| anyhow!("guard state poisoned"))?;
                                merchant_addr::AddressPolicy::from_policy(g.policy())
                            })?,
                        ),
                    })?,
                    payer: handle.clone(),
                    guard: guard.clone(),
                    pending: flow::PendingPayments::new(pending_store.clone()),
                    gate: flow::PaymentGate::default(),
                    config: flow::FlowConfig {
                        network: x402_network(cli.network),
                        max_wait: Duration::from_secs(max_wait),
                        retry_interval: Duration::from_secs(5),
                        tor: cli.tor,
                    },
                    now: unix_now,
                },
                wallet: handle,
                guard,
            });
            let endpoint = ipc::endpoint(&dir, network_name(cli.network), cli.socket.as_deref());
            let api_for_shutdown = api.clone();
            let api_control = ipc::Control::daemon();
            let server_task = tokio::spawn({
                let endpoint = endpoint.clone();
                let control = api_control.clone();
                async move { ipc::serve(api, &endpoint, socket_mode, control).await }
            });
            let pause_guard = guard_for_signal;
            let requested = async {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => info!("shutdown requested"),
                    _ = sigterm() => info!("SIGTERM received; shutting down"),
                    _ = pause_on_sigusr1(pause_guard) => {}
                }
            };
            let stop = until_stop(requested, server_task, &mut sweep_task).await;
            service::shutdown_answering(
                &api_for_shutdown.flow.gate,
                &api_control,
                &guard_for_shutdown,
                Duration::from_secs(shutdown_wait),
                wallet_task,
            )
            .await;
            sweep_task.abort();
            #[cfg(unix)]
            let _ = std::fs::remove_file(&endpoint);
            // After the pay steps ended: whatever a failed write left only in memory goes to
            // disk once more before the process ends (ADR-0030).
            let written = last_pending_write(&pending_store);
            // The seed lives inside the wallet task and is zeroized when it is dropped.
            // Both reasons reach the exit status: a failed write may make a retry pay again.
            match (stop.exit(), written) {
                (Err(stopped), Err(unwritten)) => bail!("{stopped:#}; also: {unwritten:#}"),
                (Err(e), Ok(())) | (Ok(()), Err(e)) => return Err(e),
                (Ok(()), Ok(())) => {}
            }
        }
        Cmd::Agent { timeout, cmd } => {
            let endpoint = ipc::endpoint(&dir, network_name(cli.network), cli.socket.as_deref());
            let req = agent_request(cmd)?;
            let mut resp = match ipc::request(&endpoint, &req, Duration::from_secs(timeout)).await {
                Ok(resp) => resp,
                Err(e) if e.is::<ipc::LostAnswer>() => {
                    eprintln!("Error: {e}");
                    std::process::exit(EXIT_LOST_ANSWER);
                }
                Err(e) => return Err(e),
            };
            // Show text bodies inline for humans; keep base64 for binary.
            if let Some(b64) = resp.pointer("/result/body_base64").and_then(|v| v.as_str()) {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                    if let Ok(text) = String::from_utf8(bytes) {
                        resp["result"]["body_text"] = serde_json::Value::String(text);
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&resp)?);
            if resp.get("ok") != Some(&serde_json::Value::Bool(true)) {
                std::process::exit(2);
            }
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
                "ironwood notes > {min_note_zats} zats: {} unspent, {} spendable now",
                s.ironwood_notes_above_min, s.ironwood_spendable_notes
            );
            println!(
                "orchard total:    {}\nsapling total:    {}",
                s.orchard_total, s.sapling_total
            );
            // #219: operator only (the agent's status says nothing about other pools, ADR-0011).
            if s.has_funds_outside_ironwood() {
                println!(
                    "warning:          funds outside Ironwood are never spent by this wallet \
                     (payments and splits use Ironwood notes only); see docs/MIGRATIONS.md"
                );
            }
        }
        Cmd::Address => {
            let mut wallet = Wallet::open(&dir, cli.network)?;
            println!("{}", wallet.next_address()?);
        }
        Cmd::Split {
            notes,
            min_note_zats,
        } => {
            // Bounded at parse time already (#146); checked again before the passphrase.
            let split = note_split(notes, min_note_zats)?;
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let mut guard = open_guard(&dir, cli.network, &seed, GuardUse::Spend)?;
            let mut wallet = Wallet::open(&dir, cli.network)?;
            // Cross-check and chain view (ADR-0031) as the wallet holds them before this sync.
            service::load_wallet_view(&mut guard, &wallet, unix_now())?;
            let lwd =
                service::Lightwalletd::new(server.clone(), base_transport(cli.tor, &dir).await?);
            // The split's fee ceiling counts against the budget; the wallet enforces it too.
            // Everything up to the built transactions: a failure there sends nothing, so the
            // ceiling is given back to the budget.
            let guard = Mutex::new(guard);
            service::authorize_build_and_send_split(
                &guard,
                "operator split",
                async |max_fee_zats| {
                    let (client, _) = service::within_deadline(
                        lwd.deadlines.round,
                        "connect and sync",
                        service::connect_and_sync(&mut wallet, &lwd),
                    )
                    .await?;
                    let txs = wallet.build_split(&seed, split, max_fee_zats)?;
                    Ok((client, txs))
                },
                async |client, tx| {
                    let ms = service::broadcast_within(client, tx, lwd.deadlines.broadcast).await?;
                    println!(
                        "split txid {} (prove+sign {} ms, broadcast {} ms)",
                        tx.txid,
                        tx.prove_sign.as_millis(),
                        ms.as_millis()
                    );
                    Ok(())
                },
            )
            .await?;
        }
        Cmd::Send {
            url,
            to,
            zats,
            memo,
        } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            drop(pass);
            let guard = open_guard(&dir, cli.network, &seed, GuardUse::Spend)?;
            let wallet = Wallet::open(&dir, cli.network)?;
            // Cross-check loaded and database recorded before the guard can reserve (ADR-0032).
            let guard = service::send_guard(guard, &wallet, unix_now())?;
            let target = flow::parse_url(&url).map_err(|e| anyhow!(e))?;
            // The guard decides (and reserves) before any network access; the payer connects
            // (Tor bootstrap included) only inside `pay`.
            let payer = service::OneShotPayer {
                wallet: tokio::sync::Mutex::new(wallet),
                seed: &seed,
                server: server.clone(),
                tor: cli.tor,
                dir: dir.clone(),
                split: NoteSplit::new(4, 1_000_000)?,
            };
            let intent = SpendIntent {
                https: target.https,
                host: &target.host,
                resource: &target.resource,
                method: None,
                pay_to: &to,
                amount_zats: zats,
            };
            let paid = flow::reserve_pay_settle(&guard, &payer, &intent, memo, unix_now).await?;
            println!("txid {}", paid.txid);
            if !paid.recorded {
                bail!(
                    "payment {} was sent but the ledger could not record it; it keeps counting and is recorded at the next `zenvoyd run`",
                    paid.txid
                );
            }
        }
        Cmd::Ledger {
            cmd: LedgerCmd::Export { out, since, format },
        } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            drop(pass);
            let key = ledger_key(&seed)?;
            drop(seed);
            // The key moves into the ledger and is dropped (zeroized) when `run` returns, so
            // nothing secret is left when the process exits with status 2 below.
            let s = export::run(&dir, cli.network, key, &out, since, format, unix_now())?;
            println!(
                "wrote {} ledger rows and {} wallet spends to {}; it holds payment metadata (hosts, amounts, payees, txids): keep it private",
                s.rows,
                s.spends,
                out.display()
            );
            if s.policy_changed {
                println!("the policy file (sha256 {}) differs from the last one the ledger recorded; it is recorded on the next `zenvoyd run`", s.policy_sha256);
            }
            if !s.complete {
                println!("INCOMPLETE: the wallet's chain view is not within 2 h of the clock (or the ledger), or the wallet database is not the one the ledger recorded (wallet_database: {}): see the `result` line of the file's header", s.wallet_database.label());
            }
            if s.unconfirmed > 0 {
                println!("{} committed payment(s) the wallet does not hold: see the rows with wallet \"unconfirmed\"", s.unconfirmed);
            }
            let code = export::exit_code(&s);
            if code != 0 {
                eprintln!("{}", export::UnauthorisedSpends(s.unauthorised));
                std::process::exit(code);
            }
        }
        Cmd::Ledger {
            cmd: LedgerCmd::Verify,
        } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let mut guard = open_guard(&dir, cli.network, &seed, GuardUse::Inspect)?;
            let wallet = Wallet::open(&dir, cli.network)?;
            let now = unix_now();
            service::load_wallet_view(&mut guard, &wallet, now)?;
            match guard.clock_state(now) {
                Some(ClockState::ClockAhead) => println!("the system clock is more than 2 h ahead of the wallet's chain view: payments are refused until the wallet syncs or the clock is corrected; usage below is counted at the chain view plus 2 h"),
                Some(ClockState::ClockBehind) => println!("the system clock is more than 2 h behind the wallet's chain view: payments are refused until the clock is corrected, or, if the clock is right, the block times lightwalletd served are ahead of it: check the lightwalletd server"),
                Some(ClockState::LedgerAhead) => {
                    let lead = guard.ledger_lead(now).unwrap_or(0);
                    println!(
                        "the ledger's last entry is dated {} after the wallet's chain view while the clock agrees with it (it was written while the clock, or the block times lightwalletd served, ran ahead): payments are refused until the chain has moved about {} more, or start a new ledger with `zenvoyd ledger reset --confirm-budget-reset`; usage below is counted at the ledger's last entry",
                        approx_duration(lead),
                        approx_duration(lead.saturating_sub(zenvoy_guard::CLOCK_TOLERANCE_SECS)),
                    );
                }
                Some(ClockState::Agrees) | None => {}
            }
            let u = guard.usage(now);
            println!(
                "ledger OK; 24h usage: {} zats total (wallet observed {} zats), {} payments in the last minute",
                u.total, u.wallet_total, u.payments_last_minute
            );
            for (host, v) in u.per_host {
                println!("  {host}: {v} zats");
            }
        }
        Cmd::Ledger {
            cmd: LedgerCmd::Reset {
                confirm_budget_reset,
            },
        } => {
            if !confirm_budget_reset {
                bail!(
                    "resetting the ledger erases its history (wallet-observed spends of the last 24 h still count) and also moves the pending-payment store aside: a retry of those requests pays again; re-run with --confirm-budget-reset"
                );
            }
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let pending_keys = pending::PendingKeys::derive(seed.as_secret().expose_secret())?;
            let (_ledger, report, pending) =
                reset_ledger(&dir, ledger_key(&seed)?, &pending_keys, unix_now())?;
            // The new ledger is in place whatever happened to the pending store: report it first.
            if let Some(b) = &report.backup {
                warn!(backup = %b.display(), "previous ledger moved aside");
            }
            // stdout, not only the log: the operator must learn where the old file went and how
            // to remove it (I-163, ADR-0021 amendment of 2026-11-20).
            {
                use std::io::Write as _;
                // Not `print!`: it panics on a closed pipe, after the ledger was replaced and
                // before the lines below; the log line above already names the backup.
                let _ = std::io::stdout()
                    .write_all(reset_backup_notice(report.backup.as_deref()).as_bytes());
            }
            if let Some(reason) = &report.carried_pause {
                warn!(reason = %reason, "kill switch carried into the new ledger; `zenvoyd resume` releases it");
            }
            match &report.carried_policy {
                Some(sha256) => {
                    info!(policy_sha256 = %sha256, "accepted policy carried into the new ledger")
                }
                None => warn!(
                    "the previous ledger recorded no accepted policy, or could not be verified: the daemon spends nothing until `zenvoyd policy-accept`"
                ),
            }
            warn!("new spend ledger created by operator; budget history reset");
            let moved = pending_after_reset(pending)?;
            report_pending_moved(moved.as_ref());
        }
        Cmd::Pending {
            cmd: PendingCmd::Discard {
                confirm_may_pay_again,
            },
        } => {
            if !confirm_may_pay_again {
                bail!(
                    "discarding the pending-payment store forgets payments the merchants have not accepted yet: a retry of those requests pays again; re-run with --confirm-may-pay-again"
                );
            }
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            drop(pass);
            let keys = pending::PendingKeys::derive(seed.as_secret().expose_secret())?;
            drop(seed);
            let moved = pending::discard(&dir, &keys, unix_now())?;
            report_pending_moved(moved.as_ref());
        }
        Cmd::Ledger {
            cmd: LedgerCmd::Repair,
        } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            match Ledger::repair_tail(&dir.join(LEDGER_FILE), ledger_key(&seed)?)? {
                Repair::Whole => println!("ledger was whole; nothing changed"),
                Repair::Completed(kind) => {
                    warn!(
                        kind,
                        "last ledger entry was complete and valid; its newline was restored"
                    );
                    println!(
                        "the last line was a complete, valid `{kind}` entry missing only its newline: it was kept, nothing was removed"
                    );
                }
                Repair::Truncated { bytes } => {
                    warn!(bytes, "incomplete last line removed from the ledger");
                    println!("removed an incomplete last line ({bytes} bytes)");
                }
            }
        }
        Cmd::PolicyAccept { sha256: reviewed } => {
            let (p, sha256) = policy_file::load(&dir, cli.network)?;
            let now = unix_now();
            p.check_expiry_horizon(now)?;
            for line in policy_file::summary(&p) {
                println!("{line}");
            }
            println!("{}", expiry_line(p.expiry_at(now)));
            println!("sha256: {sha256}");
            if !reviewed.trim().eq_ignore_ascii_case(&sha256) {
                bail!(
                    "policy.toml is not the policy reviewed: its sha256 is {sha256}, not {}; review it again with `zenvoyd policy-check`; nothing was accepted",
                    reviewed.trim()
                );
            }
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let ledger = Ledger::open(&dir.join(LEDGER_FILE), ledger_key(&seed)?)?;
            let mut guard = Guard::new(p, ledger);
            if guard.accept_policy(&sha256, now)? {
                info!(policy_sha256 = %sha256, "policy accepted by the operator");
                println!("policy accepted: {sha256}");
            } else {
                println!("this policy is already the accepted one; nothing changed");
            }
        }
        Cmd::Pause { reason } => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let mut guard = open_guard(&dir, cli.network, &seed, GuardUse::Inspect)?;
            guard.pause(&reason, unix_now())?;
            warn!(reason = %reason, "kill switch engaged: all payments denied");
            println!("paused");
        }
        Cmd::Resume => {
            let pass = read_passphrase("Keystore passphrase: ")?;
            let seed = zenvoy_keystore::unlock(&keystore, &pass)?;
            let mut guard = open_guard(&dir, cli.network, &seed, GuardUse::Inspect)?;
            guard.resume(unix_now())?;
            info!("kill switch released");
            println!("resumed");
        }
        Cmd::UnlockService {
            unit,
            unlock_socket,
            timeout,
            ready_timeout,
        } => {
            // Judge and pin the data directory before anything is created or opened, then the
            // socket's directory, both before the passphrase is typed (#127, #111).
            let data = prepare_data_dir(&dir)?;
            let pinned = prepare_unlock_socket(&unlock_socket)?;
            let pass = read_passphrase("Keystore passphrase: ")?;
            // Catch typos before starting anything: the passphrase must open this keystore,
            // read through the pinned data directory.
            check_keystore(&data, &pass)?;
            unlock_service(&pass, &unit, pinned, Duration::from_secs(timeout))?;
            drop(pass);
            println!("passphrase handed to {unit}; waiting for it to unlock");
            println!(
                "{}",
                unlock_watch::watch(&unit, Duration::from_secs(ready_timeout))?
            );
        }
        Cmd::PolicyCheck => {
            let (p, sha256) = policy_file::load(&dir, cli.network)?;
            // This machine's clock, not the daemon's chain-checked one: the answer is advisory
            // (#183).
            let now = unix_now();
            p.check_expiry_horizon(now)?;
            for line in policy_file::summary(&p) {
                println!("{line}");
            }
            let expiry = p.expiry_at(now);
            println!("{}", expiry_line(expiry));
            println!("sha256: {sha256}");
            println!(
                "the daemon spends only under the policy last accepted; to accept this one, stop the daemon and run `zenvoyd policy-accept --sha256 <the sha256 above>`"
            );
            if expiry == ExpiryState::None && cli.network == NetworkKind::Mainnet {
                println!("info: no expiry set; consider expires_at for an unattended deployment");
            }
            if let ExpiryState::Expired { .. } = expiry {
                bail!(
                    "the policy expired: the daemon pays and fetches nothing until expires_at is set later, or removed, the file accepted with policy-accept and the daemon restarted"
                );
            }
        }
        // Dispatched in main() before this function; never reached.
        Cmd::Doctor(_) => bail!("doctor is dispatched before the daemon runtime"),
    }
    Ok(())
}

/// How long before the policy's expiry `zenvoyd run` warns at start (#183).
const EXPIRY_WARNING_SECS: u64 = 7 * 86_400;

/// The `policy-check` line for the policy's expiry (#183).
fn expiry_line(state: ExpiryState) -> String {
    match state {
        ExpiryState::None => "expires: none".into(),
        ExpiryState::Expired { at } => format!("expired at {}", at.to_utc_string()),
        ExpiryState::Active { at, remaining } => {
            let days = remaining / 86_400;
            let left = match days {
                0 => "less than 1 day".to_string(),
                1 => "1 day".to_string(),
                n => format!("{n} days"),
            };
            format!("expires: {} (in {left})", at.to_utc_string())
        }
    }
}

/// Why `zenvoyd run` stopped serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// A signal asked for it.
    Requested,
    /// The agent API's task ended.
    ApiStopped,
    /// The pending-payment sweep task ended: expired entries would stay on disk and a store
    /// that could not write might never recover, so the daemon stops (ADR-0030).
    SweepStopped,
}

impl Stop {
    /// How `zenvoyd run` ends after this stop: with an error when the sweep task stopped, so a
    /// supervisor sees the failure.
    fn exit(self) -> Result<()> {
        if self == Self::SweepStopped {
            bail!(
                "the pending-payment sweep stopped, so the daemon stopped with it; start it again"
            );
        }
        Ok(())
    }
}

/// The pending store's last write before `run` returns, whatever stopped it. An error when the
/// write failed, so a supervisor sees that a retry of the requests it held may pay again.
fn last_pending_write(store: &pending::PendingStore) -> Result<()> {
    match store.write_on_exit() {
        pending::ExitWrite::NotNeeded => Ok(()),
        pending::ExitWrite::Written => {
            info!("pending-payment store written on exit");
            Ok(())
        }
        pending::ExitWrite::Poisoned => {
            tracing::error!("pending-payment store not written on exit: a bug interrupted it earlier; the file keeps its last good state");
            Ok(())
        }
        pending::ExitWrite::Failed(e) => {
            tracing::error!(error = %e, "pending-payment store could not be written on exit");
            bail!("the pending-payment store could not be written on exit ({e}); a retry of a request paid since the last good write may pay again")
        }
    }
}

/// Serves until a stop is requested, the agent API ends, or the sweep task ends.
async fn until_stop(
    requested: impl std::future::Future<Output = ()>,
    server_task: tokio::task::JoinHandle<Result<()>>,
    sweep_task: &mut tokio::task::JoinHandle<()>,
) -> Stop {
    tokio::select! {
        () = requested => Stop::Requested,
        r = server_task => {
            warn!(result = ?r, "agent API stopped");
            Stop::ApiStopped
        }
        r = sweep_task => {
            let how = if r.is_err() { "failed" } else { "ended" };
            tracing::error!(how, "the pending-payment sweep task stopped; the daemon stops with it");
            Stop::SweepStopped
        }
    }
}

/// Resolves on SIGTERM (systemctl stop, docker stop) so shutdown runs the same cleanup as
/// Ctrl-C. Never resolves where SIGTERM does not exist.
async fn sigterm() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
                return;
            }
            Err(e) => warn!(error = %e, "cannot install SIGTERM handler"),
        }
    }
    std::future::pending::<()>().await
}

/// Kill switch for a running daemon: SIGUSR1 engages pause (persisted in the ledger) without
/// stopping the process. Only the daemon's OS user or root can send it, not the agent.
/// Never returns on Unix; resolves immediately-pending forever on other platforms.
async fn pause_on_sigusr1(guard: Arc<Mutex<Guard>>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sig = match signal(SignalKind::user_defined1()) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "cannot install SIGUSR1 handler; use `zenvoyd pause` after stopping");
                return std::future::pending().await;
            }
        };
        loop {
            sig.recv().await;
            let res = guard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pause("SIGUSR1 from operator", unix_now());
            match res {
                Ok(()) => warn!(
                    "kill switch engaged by SIGUSR1: all payments denied until `zenvoyd resume`"
                ),
                Err(e) => warn!(error = %e, "could not record pause"),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = guard;
        std::future::pending::<()>().await
    }
}

fn x402_network(n: NetworkKind) -> zenvoy_x402::ZcashNetwork {
    match n {
        NetworkKind::Testnet => zenvoy_x402::ZcashNetwork::Testnet,
        NetworkKind::Mainnet => zenvoy_x402::ZcashNetwork::Mainnet,
    }
}

/// A duration for an operator line, rounded up: minutes below 2 h, else hours and minutes.
fn approx_duration(secs: u64) -> String {
    let mins = secs.div_ceil(60);
    if mins < 120 {
        format!("{mins} min")
    } else {
        format!("{} h {} min", mins / 60, mins % 60)
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Clearnet unless `--tor`; with `--tor`, bootstraps Arti or fails (no fallback).
pub(crate) async fn base_transport(tor: bool, dir: &Path) -> Result<Transport> {
    if !tor {
        return Ok(Transport::Direct);
    }
    info!("bootstrapping Tor");
    let started = std::time::Instant::now();
    let t = Transport::tor(&dir.join("tor")).await?;
    info!(
        ms = started.elapsed().as_millis() as u64,
        "Tor bootstrapped"
    );
    Ok(t)
}

fn ledger_key(seed: &UnlockedSeed) -> Result<LedgerKey> {
    Ok(LedgerKey::derive(seed.as_secret().expose_secret())?)
}

/// What a command opens the guard for (ADR-0039).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardUse {
    /// The command may spend (`run`, `send`, `split`): it refuses unless the policy on disk is
    /// the one the operator last accepted.
    Spend,
    /// The command spends nothing (`pause`, `resume`, `ledger verify`): it runs under any
    /// policy, so the kill switch and inspection keep working, and warns when the policy is not
    /// the accepted one. It records nothing about the policy.
    Inspect,
}

/// Loads the policy and verifies the ledger. Any failure means: do not pay. Only `init` and
/// `policy-accept` record a policy; this never does.
fn open_guard(
    dir: &Path,
    network: NetworkKind,
    seed: &UnlockedSeed,
    usage: GuardUse,
) -> Result<Guard> {
    let (policy, sha256) = policy_file::load(dir, network)?;
    let now = unix_now();
    // An expiry beyond the horizon is a policy error (#183); a past one starts the daemon in
    // the refused state, so the operator can still read status and the ledger.
    policy.check_expiry_horizon(now)?;
    match policy.expiry_at(now) {
        ExpiryState::Expired { at } => warn!(
            expires_at = %at.to_utc_string(),
            "the policy expired: all payments and fetches are refused until expires_at is set later, or removed, the file accepted with policy-accept and the daemon restarted"
        ),
        ExpiryState::Active { at, remaining } if remaining <= EXPIRY_WARNING_SECS => warn!(
            expires_at = %at.to_utc_string(),
            "the policy expires within 7 days: after that all payments and fetches are refused"
        ),
        ExpiryState::Active { .. } | ExpiryState::None => {}
    }
    let ledger = Ledger::open(&dir.join(LEDGER_FILE), ledger_key(seed)?)?;
    let guard = Guard::new(policy, ledger);
    let refusal = match guard.policy_acceptance(&sha256) {
        PolicyAcceptance::Accepted => None,
        PolicyAcceptance::NeverAccepted => Some(format!(
            "the ledger records no accepted policy (policy.toml sha256 {sha256})"
        )),
        PolicyAcceptance::Changed { accepted } => Some(format!(
            "policy.toml changed since it was accepted (accepted sha256 {accepted}, now {sha256})"
        )),
    };
    if let Some(why) = refusal {
        match usage {
            GuardUse::Spend => bail!(
                "{why}: nothing is paid under a policy the operator has not accepted; review it with `zenvoyd policy-check`, then, with the daemon stopped, run `zenvoyd policy-accept --sha256 <its sha256>`"
            ),
            GuardUse::Inspect => warn!(
                "{why}: this command runs, but the daemon will not start or pay until the policy is accepted with `zenvoyd policy-accept`"
            ),
        }
    }
    if guard.is_paused() {
        warn!("kill switch is engaged: all payments are denied until `zenvoyd resume`");
    }
    Ok(guard)
}

/// Records `init`'s acceptance of the default policy it wrote (`written`, the digest of the bytes
/// it wrote), when the file on disk is still exactly those bytes; otherwise, or when an
/// operator's policy was already there, nothing is accepted and the operator must accept it
/// (ADR-0039).
fn accept_default_policy(
    dir: &Path,
    network: NetworkKind,
    ledger: Ledger,
    written: Option<&str>,
) -> Result<()> {
    // A policy that was already there is neither loaded nor accepted here: init must not stop
    // halfway, after the keystore and ledger exist, because of a file it did not write.
    let Some(written) = written else {
        warn!(
            "policy.toml was already there and is not accepted: review it with `zenvoyd policy-check` and accept it with `zenvoyd policy-accept --sha256 <its sha256>`"
        );
        return Ok(());
    };
    let (policy, sha256) = policy_file::load(dir, network)?;
    if written != sha256 {
        warn!(
            policy_sha256 = %sha256,
            "policy.toml changed after init wrote it and is not accepted: review it with `zenvoyd policy-check` and accept it with `zenvoyd policy-accept --sha256 <its sha256>`"
        );
        return Ok(());
    }
    Guard::new(policy, ledger).accept_policy(&sha256, unix_now())?;
    Ok(())
}

/// Writes a deny-all default policy if none exists (never overwrites an operator's policy) and
/// returns the sha256 of what it wrote, `None` when a policy was already there.
fn write_default_policy(dir: &Path, network: NetworkKind) -> Result<Option<String>> {
    let path = dir.join(POLICY_FILE);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&path) {
        Ok(mut f) => {
            let text = Policy::default_toml(network_name(network));
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            use sha2::Digest as _;
            Ok(Some(hex::encode(sha2::Sha256::digest(text.as_bytes()))))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The data directory's path, from `--dir` or the default under `$HOME`; nothing is checked,
/// created or changed.
fn data_dir_path(cli: &Cli) -> Result<PathBuf> {
    Ok(match &cli.dir {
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
    })
}

/// The data directory, created (0700) when absent; it must be the directory itself (not a
/// link) and the caller's, and as root it must pass `unlock-service`'s rule (`data_dir::prepare`,
/// issue #136). Not used by `unlock-service`, which runs as root over the service user's
/// directory and only judges it (`prepare_data_dir`, ADR-0014).
fn data_dir(cli: &Cli) -> Result<PathBuf> {
    let dir = data_dir_path(cli)?;
    create_private_dir(&dir).with_context(|| format!("preparing data dir {}", dir.display()))?;
    Ok(dir)
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let me = current_uid().map_err(|e| std::io::Error::other(e.to_string()))?;
    #[cfg(target_os = "linux")]
    let root_view: Option<&dyn doctor::sys::Sys> = Some(&doctor::sys::LinuxSys);
    #[cfg(not(target_os = "linux"))]
    let root_view: Option<&dyn doctor::sys::Sys> = None;
    data_dir::prepare(dir, me, root_view)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Judges and pins the data directory for `unlock-service` before anything is created or
/// opened (`unlock_socket::prepare_data_dir`, issue #127).
#[cfg(target_os = "linux")]
fn prepare_data_dir(dir: &Path) -> Result<unlock_socket::PinnedDataDir> {
    unlock_socket::prepare_data_dir(&doctor::sys::LinuxSys, dir)
}

/// The passphrase must open the keystore, read through the pinned data directory without
/// following a link.
#[cfg(target_os = "linux")]
fn check_keystore(data: &unlock_socket::PinnedDataDir, pass: &Passphrase) -> Result<()> {
    let file = data.open_file(KEYSTORE_FILE)?;
    drop(zenvoy_keystore::unlock(&file.path(), pass)?);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn check_keystore(data: &std::convert::Infallible, _: &Passphrase) -> Result<()> {
    match *data {}
}

#[cfg(not(target_os = "linux"))]
fn prepare_data_dir(_: &Path) -> Result<std::convert::Infallible> {
    bail!("unlock-service is only available on Linux with systemd")
}

/// Judges the unlock socket's directory with the doctor's SOCK-04 rule and pins it
/// (`unlock_socket`, issue #111). Nothing is bound yet.
#[cfg(target_os = "linux")]
fn prepare_unlock_socket(socket: &Path) -> Result<unlock_socket::PinnedDir> {
    unlock_socket::prepare(&doctor::sys::LinuxSys, socket)
}

#[cfg(not(target_os = "linux"))]
fn prepare_unlock_socket(_: &Path) -> Result<std::convert::Infallible> {
    bail!("unlock-service is only available on Linux with systemd")
}

/// Serves the passphrase exactly once on a root-only socket in the pinned directory, then
/// removes it. systemd (as root) connects when it starts the unit and wires the connection to
/// the daemon's stdin (ADR-0014).
#[cfg(target_os = "linux")]
fn unlock_service(
    pass: &Passphrase,
    unit: &str,
    dir: unlock_socket::PinnedDir,
    timeout: Duration,
) -> Result<()> {
    let bound = dir.bind(&doctor::sys::LinuxSys)?;
    let listener = &bound.listener;
    listener.set_nonblocking(true)?;
    let socket = bound.shown();

    let status = unlock_watch::systemctl()?
        .args(["start", "--no-block", "--", unit])
        .status()
        .context("running systemctl")?;
    if !status.success() {
        bail!("systemctl start {unit} failed ({status})");
    }
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("--timeout {} s is too large", timeout.as_secs()))?;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    bail!(
                        "systemd did not connect within {} s; does {unit} use StandardInput=file:{}?",
                        timeout.as_secs(),
                        socket.display()
                    );
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    };
    // Only root (systemd) may receive it; the credential is the kernel's, taken at connect.
    unlock_socket::hand_over(pass, &mut stream, socket)?;
    Ok(())
}

/// The effective uid, from the OS (not from procfs, which macOS lacks and a non-dumpable
/// process sees as root's).
#[cfg(unix)]
fn current_uid() -> Result<u32> {
    Ok(rustix::process::geteuid().as_raw())
}

#[cfg(not(target_os = "linux"))]
fn unlock_service(
    _: &Passphrase,
    _: &str,
    dir: std::convert::Infallible,
    _: Duration,
) -> Result<()> {
    match dir {}
}

/// The busybox image the Docker recipes use for one-off containers on the data volume
/// (docs/DEPLOY-docker.md, deploy/docker/smoke-test.sh).
const BUSYBOX_IMAGE: &str =
    "busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

/// `ledger reset`: a new ledger, then, while its lock is still held, the pending-payment store
/// of the old ledger moved aside. One instant names both backups. Returns the new ledger (its
/// lock released when the caller drops it) and, apart, the outcome of the move: a failure there
/// comes after the ledger was replaced.
fn reset_ledger(
    dir: &Path,
    key: LedgerKey,
    pending_keys: &pending::PendingKeys,
    ts: u64,
) -> Result<(
    Ledger,
    zenvoy_guard::ledger::ResetReport,
    Result<Option<pending::MovedAside>, pending::PendingError>,
)> {
    let path = dir.join(LEDGER_FILE);
    let backup = dir.join(format!("{LEDGER_FILE}.{ts}.bak"));
    // Checked before the ledger is touched, so a taken name refuses the whole reset; checked
    // again under the lock by `move_aside`.
    pending::ensure_backup_free(&pending::backup_path(dir, ts))?;
    // The move aside needs hard links; a filesystem without them refuses before the reset.
    pending::ensure_can_link(dir)?;
    // The lock is taken before anything moves: a running daemon makes this fail.
    let (ledger, report) = Ledger::reset(&path, &backup, key, ts)?;
    // The old ledger's entries cite its reservations and chain: the new ledger never uses them.
    let moved = pending::move_aside(dir, pending_keys, ts, &ledger);
    Ok((ledger, report, moved))
}

/// What `ledger reset` says when the new ledger is in place but the pending-payment store was
/// not moved aside.
const PENDING_NOT_MOVED_AFTER_RESET: &str =
    "the new ledger is in place, but the pending-payment store was not moved aside \
     (the daemon refuses to start on it): run `zenvoyd pending discard --confirm-may-pay-again`";

/// The move-aside result of `ledger reset`, a failure naming the command that finishes the job.
fn pending_after_reset(
    moved: Result<Option<pending::MovedAside>, pending::PendingError>,
) -> Result<Option<pending::MovedAside>> {
    moved.context(PENDING_NOT_MOVED_AFTER_RESET)
}

/// The log line and the stdout notice of a moved-aside pending store.
fn report_pending_moved(moved: Option<&pending::MovedAside>) {
    use std::io::Write as _;
    if let Some(m) = moved {
        warn!(backup = %m.backup.display(), "pending-payment store moved aside by operator");
    }
    // Not `print!`: it panics on a closed pipe after the files moved.
    let _ = std::io::stdout().write_all(pending_notice(moved).as_bytes());
}

/// What `pending discard` and `ledger reset` print about the pending-payment store: where it
/// went and how many entries it held. Never its contents.
fn pending_notice(moved: Option<&pending::MovedAside>) -> String {
    let Some(m) = moved else {
        return "there was no pending-payment store; nothing was moved\n".to_owned();
    };
    let count = match m.count {
        pending::Count::Verified(1) => "1 entry, verified".to_owned(),
        pending::Count::Verified(n) => format!("{n} entries, verified"),
        pending::Count::Unverified => {
            "entry count unverified: the file failed its integrity check or could not be read"
                .to_owned()
        }
    };
    format!(
        "pending-payment store moved to {} ({count}); a retry of those requests pays again\n\
         zenvoyd never reads it again and never deletes it; remove it once you no longer need \
         it (it holds the txids and amounts of those payments)\n",
        m.backup.display()
    )
}

/// What `ledger reset` prints about the old ledger (I-163, ADR-0021 amendment of 2026-11-20).
/// No payment, budget or kill-switch decision reads a file zenvoyd moved aside and zenvoyd never
/// deletes one (today no code path opens a reset backup); the operator removes it. The
/// removal commands name the two reference deployments: the systemd unit (service user
/// `zenvoy`, ADR-0014) and Docker Compose (project `zenvoy402`, data in `/data/testnet` as uid
/// 10499, ADR-0016); the Compose image has no shell, so removal is a one-off busybox container.
fn reset_backup_notice(backup: Option<&Path>) -> String {
    let lock = Path::new(LEDGER_FILE).with_extension("lock");
    let keep = format!(
        "never remove {LEDGER_FILE} or {}: they are the live ledger and its lock\n",
        lock.display()
    );
    let Some(backup) = backup else {
        return format!("there was no previous ledger; no backup was made\n{keep}");
    };
    let full = std::path::absolute(backup).unwrap_or_else(|_| backup.to_path_buf());
    let name = backup
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Inside the reference container the data directory is under `/data`, so the path this
    // process sees is the path the one-off container sees (whatever `--dir` is); anywhere else
    // the line names the reference layout.
    let in_volume = if full.starts_with("/data") {
        full.to_string_lossy().into_owned()
    } else {
        format!("/data/testnet/{name}")
    };
    format!(
        "previous ledger moved to {shown}\n\
         zenvoyd never reads it again and never deletes it; remove it once you no longer need \
         its records (it may hold resource query strings, I-121). Removal is safe while the \
         daemon runs:\n  \
         systemd:  sudo -u zenvoy rm -- {full}\n  \
         Compose:  docker run --rm --log-driver none --network none --cap-drop ALL --user 10499:10499 \
         -v zenvoy402_zenvoy-data:/data {BUSYBOX_IMAGE} rm -- {in_volume}\n\
         {keep}",
        shown = full.display(),
        full = shell_quote(&full.to_string_lossy()),
        in_volume = shell_quote(&in_volume),
    )
}

/// Quotes `s` for a POSIX shell when it holds anything outside a plain path alphabet.
fn shell_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:,@=".contains(c));
    if plain {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// True when the process looks like it runs in a container. Markers: the files Docker and
/// Podman create, the `container` variable (Podman, systemd-nspawn, LXC), a container runtime
/// in PID 1's cgroup (Docker, containerd and Kubernetes, CRI-O, Podman) and an overlay root
/// filesystem (containerd and CRI-O create neither marker file). Best effort and biased to
/// refuse: a host with an overlay root also matches, and the operator passes
/// `--allow-container` once they know the log driver records nothing.
fn in_container() -> bool {
    container_markers(
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists(),
        std::env::var_os("container").is_some(),
        &std::fs::read_to_string("/proc/1/cgroup").unwrap_or_default(),
        &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
    )
}

/// The container markers the daemon's own account cannot create: the marker files (in `/` and
/// `/run`), PID 1's cgroup and the overlay root. The `container` variable is left out because
/// any account can set it; the mainnet gate counts only these as evidence (ADR-0036).
fn in_container_evidence() -> bool {
    container_evidence_markers(
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists(),
        &std::fs::read_to_string("/proc/1/cgroup").unwrap_or_default(),
        &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
    )
}

fn container_evidence_markers(marker_file: bool, cgroup: &str, mountinfo: &str) -> bool {
    container_markers(marker_file, false, cgroup, mountinfo)
}

fn container_markers(marker_file: bool, env_var: bool, cgroup: &str, mountinfo: &str) -> bool {
    const RUNTIMES: [&str; 5] = ["docker", "kubepods", "containerd", "libpod", "crio"];
    let in_cgroup = cgroup.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        RUNTIMES.iter().any(|r| lower.contains(r))
    });
    // mountinfo: `id parent maj:min root mountpoint opts [optional...] - fstype source opts`
    let overlay_root = mountinfo.lines().any(|l| {
        let mut f = l.split_whitespace();
        let mount_point = f.nth(4);
        let fstype = l
            .split(" - ")
            .nth(1)
            .and_then(|r| r.split_whitespace().next());
        mount_point == Some("/") && fstype == Some("overlay")
    });
    marker_file || env_var || in_cgroup || overlay_root
}

/// Terminal echo switched off for the life of the daemon; the saved settings come back when
/// the guard drops (normal exit, error, signal-driven shutdown). Settings are restored only
/// while the process is in the terminal's foreground process group: `tcsetattr` from the
/// background raises SIGTTOU and would stop the process instead of letting it exit (the
/// daemon sent to the background with Ctrl-Z and `bg`). Unread input is discarded with them
/// (TCSAFLUSH): the daemon never reads it, and left in the queue it would reach the shell
/// when the daemon exits (a passphrase typed again, shown and run as a command).
#[cfg(unix)]
struct EchoOff(Option<rustix::termios::Termios>);

#[cfg(unix)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Some(saved) = self.0.take() {
            let stdin = std::io::stdin();
            if rustix::termios::tcgetpgrp(&stdin).is_ok_and(|fg| fg == rustix::process::getpgrp()) {
                let _ = rustix::termios::tcsetattr(
                    &stdin,
                    rustix::termios::OptionalActions::Flush,
                    &saved,
                );
            }
        }
    }
}

/// Turns terminal echo off on `fd` when it is a terminal; returns the settings it replaced.
#[cfg(unix)]
fn echo_off<Fd: std::os::fd::AsFd>(fd: Fd) -> std::io::Result<Option<rustix::termios::Termios>> {
    use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
    let Ok(saved) = tcgetattr(&fd) else {
        return Ok(None); // not a terminal
    };
    let mut modes = saved.clone();
    modes
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK | LocalModes::ECHONL);
    tcsetattr(&fd, OptionalActions::Now, &modes)?;
    Ok(Some(saved))
}

/// After the passphrase is read the daemon reads nothing from its terminal, but the line
/// discipline would still echo whatever is typed into it (an operator who attached late and
/// typed the passphrase again), and a container sends that echo to its log driver
/// (I-123). Echo goes off right after the passphrase is read, so the key-derivation wait
/// is covered too, and comes back when the daemon exits.
#[cfg(unix)]
fn quiet_terminal() -> EchoOff {
    match echo_off(std::io::stdin()) {
        Ok(saved) => EchoOff(saved),
        Err(e) => {
            warn!(error = %e, "could not turn terminal echo off");
            EchoOff(None)
        }
    }
}

#[cfg(unix)]
fn announce_unlocked(echo: &EchoOff) {
    if echo.0.is_some() {
        eprintln!("unlocked; terminal echo is off until the daemon exits, nothing more is read from this terminal");
    }
}

#[cfg(not(unix))]
struct EchoOff;

#[cfg(not(unix))]
fn quiet_terminal() -> EchoOff {
    EchoOff
}

#[cfg(not(unix))]
fn announce_unlocked(_: &EchoOff) {}

/// The wallet's `NoteSplit` from the note flags: the parser bounds them already (#146), and this
/// refuses again what the wallet does not accept, before anything is unlocked.
fn note_split(target_notes: u64, min_note_zats: u64) -> Result<NoteSplit> {
    let target_notes =
        usize::try_from(target_notes).map_err(|_| anyhow!("note count out of range"))?;
    Ok(NoteSplit::new(target_notes, min_note_zats)?)
}

fn read_passphrase(prompt: &str) -> Result<Passphrase> {
    let mut value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)?
    } else {
        // Not through std's buffered Stdin, which would keep a copy for the life of the process.
        stdin_secret::read_line()?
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

#[cfg(test)]
mod expiry_line_tests {
    #![allow(clippy::unwrap_used)]
    use super::expiry_line;
    use zenvoy_guard::Policy;

    const AT: u64 = 1_803_859_200; // 2027-03-01T00:00:00Z

    fn line(expiry: Option<&str>, now: u64) -> String {
        let extra = expiry
            .map(|e| format!("expires_at = {e}\n"))
            .unwrap_or_default();
        let text = format!(
            "network = \"testnet\"\nmax_per_call_zats = 1\ndaily_budget_zats = 1000000\n\
             max_payments_per_minute = 1\n{extra}"
        );
        expiry_line(Policy::from_toml(&text, "testnet").unwrap().expiry_at(now))
    }

    // #183: the days left are whole days, rounded down; the expiry second itself is expired.
    #[test]
    fn the_expiry_line_counts_whole_days_left() {
        let e = Some("2027-03-01T00:00:00Z");
        assert_eq!(line(None, AT), "expires: none");
        assert_eq!(
            line(e, AT - 1),
            "expires: 2027-03-01T00:00:00Z (in less than 1 day)"
        );
        assert_eq!(
            line(e, AT - 86_400),
            "expires: 2027-03-01T00:00:00Z (in 1 day)"
        );
        assert_eq!(
            line(e, AT - 2 * 86_400 - 5),
            "expires: 2027-03-01T00:00:00Z (in 2 days)"
        );
        assert_eq!(line(e, AT), "expired at 2027-03-01T00:00:00Z");
    }
}

#[cfg(test)]
mod hygiene_tests {
    use super::*;

    // ADR-0031: `ledger verify` says how far the ledger runs ahead, so the operator can wait
    // for a small lead instead of resetting the ledger.
    #[test]
    fn approx_duration_rounds_up_for_the_operator() {
        assert_eq!(approx_duration(0), "0 min");
        assert_eq!(approx_duration(61), "2 min");
        assert_eq!(approx_duration(7_199), "2 h 0 min");
        assert_eq!(approx_duration(7_140), "119 min");
        assert_eq!(approx_duration(30 * 3_600 + 1), "30 h 1 min");
    }
    use tracing_subscriber::{layer::SubscriberExt, Layer};

    /// I-120: with payment detail off, a dependency's debug line (reqwest writes the host of
    /// every new connection) never reaches the log, even with `RUST_LOG=debug`; the zenvoy
    /// crates' own debug lines and dependency warnings still do. With the operator switch on,
    /// nothing is capped.
    #[test]
    fn dependency_lines_are_capped_while_payment_detail_is_off() {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = |reveal: bool| {
            let buf = Buf::default();
            let w = buf.clone();
            let layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(move || w.clone())
                .with_filter(layer_filter(
                    reveal,
                    tracing_subscriber::EnvFilter::new("debug"),
                ));
            tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
                tracing::debug!(target: "reqwest::connect", "starting new connection: https://leakhost.invalid/");
                tracing::warn!(target: "hyper_util::client", "kept warning");
                tracing::debug!(target: "zenvoyd::service", "own debug line");
            });
            let bytes = buf.0.lock().unwrap().clone();
            String::from_utf8(bytes).unwrap()
        };
        let off = capture(false);
        assert!(!off.contains("leakhost"), "{off}");
        assert!(
            off.contains("kept warning") && off.contains("own debug line"),
            "{off}"
        );
        assert!(capture(true).contains("leakhost"));
    }

    #[test]
    fn container_evidence_ignores_the_environment_variable_and_keeps_the_root_only_markers() {
        // The variable can be set by anyone: a hint for warnings, not evidence for the gate.
        assert!(container_markers(false, true, "", ""));
        assert!(!container_evidence_markers(
            false,
            "0::/\n",
            "26 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        ));
        assert!(container_evidence_markers(true, "", ""));
        assert!(container_evidence_markers(
            false,
            "0::/system.slice/docker-abc.scope\n",
            ""
        ));
    }

    #[test]
    fn container_markers_cover_docker_podman_containerd_and_overlay_roots() {
        let none = container_markers(
            false,
            false,
            "0::/\n",
            "26 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        assert!(!none);
        assert!(container_markers(true, false, "", ""), "marker file");
        assert!(container_markers(false, true, "", ""), "container variable");
        assert!(
            container_markers(false, false, "12:pids:/kubepods/burstable/pod1/abc\n", ""),
            "kubernetes cgroup"
        );
        assert!(
            container_markers(false, false, "0::/system.slice/docker-abc.scope\n", ""),
            "docker cgroup"
        );
        assert!(
            container_markers(
                false,
                false,
                "0::/\n",
                "1250 1100 0:60 / / rw,relatime - overlay overlay rw,lowerdir=/x\n"
            ),
            "overlay root without marker files (containerd, CRI-O)"
        );
        // An overlay that is not the root is not a container.
        assert!(!container_markers(
            false,
            false,
            "0::/\n",
            "30 26 0:27 / /var/lib/x rw - overlay overlay rw\n26 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        ));
    }
}

#[cfg(all(test, unix))]
mod tty_tests {
    /// I-123: restoring the terminal from a process in a background process group must not
    /// stop the process (tcsetattr from the background raises SIGTTOU). The daemon in the
    /// background, after Ctrl-Z and `bg`, is that process.
    ///
    /// The test runs this binary's `bg_probe` in a shell with job control, as the background
    /// job of a session whose controlling terminal is a pseudo-terminal, and fails if the
    /// probe is stopped instead of finishing. Linux only (`setsid --ctty`).
    #[cfg(target_os = "linux")]
    #[test]
    fn restoring_the_terminal_from_the_background_does_not_stop_the_process() {
        use std::os::unix::ffi::OsStrExt;
        use std::time::{Duration, Instant};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::ffi::OsStr::from_bytes(name.to_bytes()))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report");
        let exe = std::env::current_exe().unwrap();
        let script = format!(
            "set -m; {} --exact tty_tests::bg_probe --nocapture & wait",
            exe.display()
        );
        let mut shell = std::process::Command::new("setsid")
            .args(["--ctty", "sh", "-c", &script])
            .env("ZV_BG_PROBE", &report)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let t = Instant::now();
        let finished = loop {
            if std::fs::read_to_string(&report).is_ok_and(|r| r.contains("done")) {
                break true;
            }
            if t.elapsed() > Duration::from_secs(30) {
                break false;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let state = std::fs::read_to_string(&report).unwrap_or_default();
        let _ = std::process::Command::new("pkill")
            .args(["-KILL", "-s", &shell.id().to_string()])
            .status();
        let _ = shell.kill();
        let _ = shell.wait();
        assert!(finished, "the probe was stopped or hung; report: {state:?}");
    }

    /// The probe of the test above: a no-op unless the test started it. It reads the terminal
    /// settings (allowed from the background), then drops the guard that restores them.
    #[cfg(target_os = "linux")]
    #[test]
    fn bg_probe() {
        use std::io::Write;
        let Some(report) = std::env::var_os("ZV_BG_PROBE") else {
            return;
        };
        let saved = tcgetattr(std::io::stdin()).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&report)
            .unwrap();
        writeln!(f, "restoring").unwrap();
        drop(super::EchoOff(Some(saved)));
        writeln!(f, "done").unwrap();
    }

    use rustix::{
        pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags},
        termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions},
    };

    /// I-123: after unlock the terminal does not echo what is typed into it.
    #[test]
    fn echo_is_turned_off_on_a_terminal_and_a_non_terminal_is_left_alone() {
        use std::os::unix::ffi::OsStrExt;
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::ffi::OsStr::from_bytes(name.to_bytes()))
            .unwrap();
        let mut modes = tcgetattr(&slave).unwrap();
        modes.local_modes.insert(LocalModes::ECHO);
        tcsetattr(&slave, OptionalActions::Now, &modes).unwrap();
        assert!(tcgetattr(&slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO));

        assert!(super::echo_off(&slave).unwrap().is_some());
        let after = tcgetattr(&slave).unwrap().local_modes;
        assert!(!after.intersects(
            LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK | LocalModes::ECHONL
        ));

        let plain = tempfile::tempfile().unwrap();
        assert!(super::echo_off(&plain).unwrap().is_none());
    }
}

/// The request line the agent client sends for `cmd`. `fetch --dry-run` is the only way it sets
/// `dry_run`, and it sets it to `true` (#79).
fn agent_request(cmd: AgentCmd) -> Result<serde_json::Value> {
    Ok(match cmd {
        AgentCmd::Fetch {
            url,
            method,
            headers,
            data,
            dry_run,
        } => {
            let mut map = serde_json::Map::new();
            for h in headers {
                let (k, v) = h
                    .split_once(':')
                    .ok_or_else(|| anyhow!("header must be \"Name: value\""))?;
                let name = k.trim();
                if map.keys().any(|n| n.eq_ignore_ascii_case(name)) {
                    return Err(anyhow!(
                        "header {name:?} is given more than once; join its values with \", \" in one --header"
                    ));
                }
                map.insert(
                    name.to_string(),
                    serde_json::Value::String(v.trim().to_string()),
                );
            }
            let mut params = serde_json::json!({ "url": url, "method": method, "headers": map });
            if let Some(d) = data {
                params["body_base64"] =
                    serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(d));
            }
            if dry_run {
                params["dry_run"] = serde_json::Value::Bool(true);
            }
            serde_json::json!({ "id": 1, "method": "pay_and_fetch", "params": params })
        }
        AgentCmd::Status => serde_json::json!({ "id": 1, "method": "status" }),
    })
}

#[cfg(test)]
mod agent_cli_tests {
    use super::*;

    fn request(args: &[&str]) -> serde_json::Value {
        let cli = Cli::try_parse_from(args).unwrap();
        match cli.cmd {
            Cmd::Agent { cmd, .. } => agent_request(cmd).unwrap(),
            _ => panic!("not an agent command"),
        }
    }

    // A header name is given once (names compared without case), as the daemon reads a request
    // line: two `--header` with one name are refused instead of keeping one of them.
    #[test]
    fn fetch_refuses_a_header_name_given_twice() {
        for second in ["Accept: b", "accept: b"] {
            let cli = Cli::try_parse_from([
                "zenvoyd",
                "agent",
                "fetch",
                "https://x.example/r",
                "--header",
                "Accept: a",
                "--header",
                second,
            ])
            .unwrap();
            let Cmd::Agent { cmd, .. } = cli.cmd else {
                panic!("not an agent command")
            };
            let err = agent_request(cmd).unwrap_err().to_string();
            assert!(err.contains("given more than once"), "{err}");
        }
        let one = request(&[
            "zenvoyd",
            "agent",
            "fetch",
            "https://x.example/r",
            "--header",
            "Accept: a",
            "--header",
            "Accept-Language: en",
        ]);
        assert_eq!(one["params"]["headers"]["Accept"], "a");
    }

    // I-167: the CLI sends the flag it was given, and only then.
    #[test]
    fn fetch_dry_run_sends_dry_run_true_and_a_plain_fetch_sends_no_flag() {
        let dry = request(&[
            "zenvoyd",
            "agent",
            "fetch",
            "https://x.example/r",
            "--dry-run",
        ]);
        assert_eq!(dry["method"], "pay_and_fetch");
        assert_eq!(dry["params"]["dry_run"], serde_json::Value::Bool(true));
        assert_eq!(dry["params"]["url"], "https://x.example/r");
        let plain = request(&["zenvoyd", "agent", "fetch", "https://x.example/r"]);
        assert_eq!(plain["method"], "pay_and_fetch");
        assert!(plain["params"].get("dry_run").is_none(), "{plain}");
        // The daemon's parser reads both lines as the CLI meant them.
        for (line, want) in [(dry, true), (plain, false)] {
            match wire::parse_request(&line.to_string()).unwrap().call {
                wire::Call::PayAndFetch(p) => assert_eq!(p.dry_run, want),
                other => panic!("{other:?}"),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// I-207 / ADR-0040: the commands that open a TLS connection (lightwalletd or a merchant)
    /// are the ones `main` refuses to start without the hybrid provider; the offline ones,
    /// the kill switch among them, only warn.
    #[test]
    fn only_network_commands_refuse_to_start_without_the_hybrid_provider() {
        let opens = |args: &[&str]| {
            let mut argv = vec!["zenvoyd"];
            argv.extend_from_slice(args);
            opens_network(&Cli::try_parse_from(argv).unwrap().cmd)
        };
        assert!(opens(&["run"]));
        assert!(opens(&[
            "split",
            "--notes",
            "4",
            "--min-note-zats",
            "1000000"
        ]));
        assert!(opens(&[
            "send",
            "--url",
            "https://a.example/x",
            "--to",
            "utest1x",
            "--zats",
            "1"
        ]));
        for offline in [
            &["init"][..],
            &["status"],
            &["address"],
            &["policy-check"],
            &["pause", "--reason", "r"],
            &["resume"],
            &["ledger", "verify"],
        ] {
            assert!(!opens(offline), "{offline:?}");
        }
    }

    /// I-180: the passphrase is checked against the keystore of the pinned data directory,
    /// whatever its path names afterwards.
    #[cfg(target_os = "linux")]
    #[test]
    fn unlock_service_reads_the_keystore_through_the_pinned_data_directory() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let elsewhere = t.path().join("elsewhere");
        for d in [&a, &elsewhere] {
            std::fs::create_dir(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let pass_a = Passphrase::new("pinned keystore passphrase".into());
        let pass_b = Passphrase::new("other keystore passphrase".into());
        zenvoy_keystore::create(&a.join(KEYSTORE_FILE), &pass_a).unwrap();
        zenvoy_keystore::create(&elsewhere.join(KEYSTORE_FILE), &pass_b).unwrap();
        let view = unlock_socket::tests::real_trusted_view(&a);
        let data = unlock_socket::prepare_data_dir(&view, &a).unwrap();
        // After the check, the path names another directory with another keystore.
        std::fs::rename(&a, t.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &a).unwrap();
        check_keystore(&data, &pass_a).unwrap();
        assert!(
            check_keystore(&data, &pass_b).is_err(),
            "the keystore at the path's new target was read"
        );
    }

    #[test]
    fn ledger_export_requires_an_output_file() {
        // Rows never go to stdout: without --out the command does not parse.
        assert!(Cli::try_parse_from(["zenvoyd", "ledger", "export"]).is_err());
        assert!(Cli::try_parse_from(["zenvoyd", "ledger", "export", "--format", "json"]).is_err());
        assert!(Cli::try_parse_from([
            "zenvoyd", "ledger", "export", "--out", "f", "--format", "xml"
        ])
        .is_err());
        let cli = Cli::try_parse_from([
            "zenvoyd", "ledger", "export", "--out", "f", "--since", "5", "--format", "json",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Ledger {
                cmd: LedgerCmd::Export {
                    since: Some(5),
                    format: export::Format::Json,
                    ..
                }
            }
        ));
    }

    #[test]
    fn unlock_service_timeouts_are_bounded_at_parse_time() {
        for flag in ["--timeout", "--ready-timeout"] {
            for bad in ["0", "3601", "18446744073709551615"] {
                assert!(
                    Cli::try_parse_from(["zenvoyd", "unlock-service", flag, bad]).is_err(),
                    "{flag} {bad} was accepted"
                );
            }
            assert!(Cli::try_parse_from(["zenvoyd", "unlock-service", flag, "3600"]).is_ok());
        }
    }

    /// #118: `agent --timeout` is bounded at parse time, so the deadline computed from it
    /// cannot overflow (it panicked at 18446744073709551615).
    /// The flag reaches the command, and the default is the SDKs' 1200 s.
    /// #132: its bound is 7200 s, above a paid call's worst-case floor with the x402 profile's
    /// largest `maxTimeoutSeconds` (3600 s, 4357 s in all, docs/API.md).
    #[test]
    fn the_agent_timeout_is_bounded_at_parse_time_and_defaults_to_1200_s() {
        for bad in ["0", "7201", "9223372036854775807", "18446744073709551615"] {
            assert!(
                Cli::try_parse_from(["zenvoyd", "agent", "--timeout", bad, "status"]).is_err(),
                "--timeout {bad} was accepted"
            );
        }
        let timeout_of = |args: &[&str]| match Cli::try_parse_from(args).unwrap().cmd {
            Cmd::Agent { timeout, .. } => timeout,
            _ => panic!("not the agent command"),
        };
        assert_eq!(
            timeout_of(&["zenvoyd", "agent", "--timeout", "7", "status"]),
            7
        );
        assert_eq!(
            timeout_of(&["zenvoyd", "agent", "--timeout", "3600", "status"]),
            3600
        );
        assert_eq!(
            timeout_of(&["zenvoyd", "agent", "--timeout", "7200", "status"]),
            7200
        );
        assert_eq!(timeout_of(&["zenvoyd", "agent", "status"]), 1200);
    }

    /// #142: the agent bound stays above the floor docs/API.md derives ("How long a call can
    /// take") for the x402 profile's largest `maxTimeoutSeconds`; fails when that cap is raised.
    #[test]
    fn the_agent_timeout_bound_is_above_the_floor_for_the_profiles_largest_max_timeout() {
        // First fetch 150 s, wallet step 452 s, the wait, one 5 s retry interval, one more fetch.
        let floor = 150 + 452 + zenvoy_x402::MAX_TIMEOUT_SECS + 5 + 150;
        assert_eq!(floor, 4357, "docs/API.md and ADR-0029 quote this figure");
        assert!(AGENT_TIMEOUT_MAX_SECS > floor);
    }

    /// #141: `run --max-wait` is bounded at parse time by the x402 profile's largest
    /// `maxTimeoutSeconds` (the wait is capped by the challenge's value anyway), so the pending
    /// entry's expiry computed from it cannot overflow the clock; 0 stays valid (the proof is
    /// sent once, no polling) and 120 s stays the default.
    #[test]
    fn run_max_wait_is_bounded_at_parse_time_by_the_profiles_largest_max_timeout() {
        let max_wait_of = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Cmd::Run { max_wait, .. }) => Ok(max_wait),
            Ok(_) => panic!("not the run command"),
            Err(e) => Err(e),
        };
        let above = (zenvoy_x402::MAX_TIMEOUT_SECS + 1).to_string();
        for bad in ["3601", above.as_str(), "18446744073709551615", "-1"] {
            assert!(
                max_wait_of(&["zenvoyd", "run", "--max-wait", bad]).is_err(),
                "--max-wait {bad} was accepted"
            );
        }
        let cap = zenvoy_x402::MAX_TIMEOUT_SECS.to_string();
        assert_eq!(
            max_wait_of(&["zenvoyd", "run", "--max-wait", cap.as_str()]).ok(),
            Some(zenvoy_x402::MAX_TIMEOUT_SECS)
        );
        assert_eq!(
            max_wait_of(&["zenvoyd", "run", "--max-wait", "0"]).ok(),
            Some(0),
            "--max-wait 0 (send the proof once) was refused"
        );
        assert_eq!(max_wait_of(&["zenvoyd", "run"]).ok(), Some(120));
    }

    /// #141, I-184: `run --interval` takes 1 to 3600 s (0 made the wallet task's timer
    /// panic; above the guard's clock tolerance payments would be refused between rounds) and
    /// `--shutdown-wait` 0 to 3600 s (0: do not wait); defaults 15 s and 30 s.
    #[test]
    fn run_interval_and_shutdown_wait_are_bounded_at_parse_time() {
        let of = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Cmd::Run {
                interval,
                shutdown_wait,
                ..
            }) => Ok((interval, shutdown_wait)),
            Ok(_) => panic!("not the run command"),
            Err(e) => Err(e),
        };
        for bad in ["0", "3601", "18446744073709551615", "-1"] {
            assert!(
                of(&["zenvoyd", "run", "--interval", bad]).is_err(),
                "--interval {bad} was accepted"
            );
        }
        for bad in ["3601", "18446744073709551615", "-1"] {
            assert!(
                of(&["zenvoyd", "run", "--shutdown-wait", bad]).is_err(),
                "--shutdown-wait {bad} was accepted"
            );
        }
        assert_eq!(
            of(&["zenvoyd", "run", "--interval", "1"]).ok(),
            Some((1, 30))
        );
        assert_eq!(
            of(&[
                "zenvoyd",
                "run",
                "--interval",
                "3600",
                "--shutdown-wait",
                "3600"
            ])
            .ok(),
            Some((3600, 3600))
        );
        assert_eq!(
            of(&["zenvoyd", "run", "--shutdown-wait", "0"]).ok(),
            Some((15, 0))
        );
        assert_eq!(of(&["zenvoyd", "run"]).ok(), Some((15, 30)));
    }

    /// #146: the note flags are bounded at parse time by what the wallet's `NoteSplit` accepts:
    /// a note count of 1 to 1,000 and a minimum note value of at most 21,000,000 ZEC in
    /// zatoshis (`MAX_MONEY`), on `run`, `split` and `status` alike; defaults 4 and 1,000,000.
    #[test]
    fn note_flags_are_bounded_at_parse_time_on_run_split_and_status() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.cmd);
        let run = |args: &[&str]| match parse(args) {
            Ok(Cmd::Run {
                target_notes,
                min_note_zats,
                ..
            }) => Ok((target_notes, min_note_zats)),
            Ok(_) => panic!("not the run command"),
            Err(e) => Err(e),
        };
        let split = |args: &[&str]| match parse(args) {
            Ok(Cmd::Split {
                notes,
                min_note_zats,
            }) => Ok((notes, min_note_zats)),
            Ok(_) => panic!("not the split command"),
            Err(e) => Err(e),
        };
        let status = |args: &[&str]| match parse(args) {
            Ok(Cmd::Status { min_note_zats }) => Ok(min_note_zats),
            Ok(_) => panic!("not the status command"),
            Err(e) => Err(e),
        };
        let max_money = "2100000000000000";
        for bad in [
            "0",
            "1001",
            "18446744073709551615",
            "-1",
            "18446744073709551616",
            "abc",
        ] {
            assert!(
                run(&["zenvoyd", "run", "--target-notes", bad]).is_err(),
                "run --target-notes {bad} was accepted"
            );
            assert!(
                split(&["zenvoyd", "split", "--notes", bad]).is_err(),
                "split --notes {bad} was accepted"
            );
        }
        for bad in ["2100000000000001", "18446744073709551615", "-1", "abc"] {
            assert!(
                run(&["zenvoyd", "run", "--min-note-zats", bad]).is_err(),
                "run --min-note-zats {bad} was accepted"
            );
            assert!(
                split(&["zenvoyd", "split", "--min-note-zats", bad]).is_err(),
                "split --min-note-zats {bad} was accepted"
            );
            assert!(
                status(&["zenvoyd", "status", "--min-note-zats", bad]).is_err(),
                "status --min-note-zats {bad} was accepted"
            );
        }
        assert_eq!(
            run(&[
                "zenvoyd",
                "run",
                "--target-notes",
                "1",
                "--min-note-zats",
                "0"
            ])
            .ok(),
            Some((1, 0))
        );
        assert_eq!(
            run(&["zenvoyd", "run", "--min-note-zats", max_money]).ok(),
            Some((4, 2_100_000_000_000_000))
        );
        assert_eq!(run(&["zenvoyd", "run"]).ok(), Some((4, 1_000_000)));
        assert_eq!(
            split(&[
                "zenvoyd",
                "split",
                "--notes",
                "1",
                "--min-note-zats",
                max_money
            ])
            .ok(),
            Some((1, 2_100_000_000_000_000))
        );
        assert_eq!(split(&["zenvoyd", "split"]).ok(), Some((4, 1_000_000)));
        assert_eq!(
            run(&["zenvoyd", "run", "--target-notes", "1000"]).ok(),
            Some((1_000, 1_000_000))
        );
        assert_eq!(
            split(&["zenvoyd", "split", "--notes", "1000"]).ok(),
            Some((1_000, 1_000_000))
        );
        assert_eq!(
            status(&["zenvoyd", "status", "--min-note-zats", max_money]).ok(),
            Some(2_100_000_000_000_000)
        );
        assert_eq!(status(&["zenvoyd", "status"]).ok(), Some(1_000_000));
    }

    /// #146: the second check `run` and `split` make before the passphrase refuses
    /// what the wallet refuses. This pins the function; its place before the prompt cannot be
    /// observed while the parser holds the same bounds.
    #[test]
    fn note_split_refuses_what_the_wallet_refuses() {
        let max_money = 2_100_000_000_000_000_u64;
        assert!(note_split(0, 0).is_err());
        assert!(note_split(1_001, 0).is_err());
        assert!(note_split(u64::MAX, 0).is_err());
        assert!(note_split(1, max_money + 1).is_err());
        assert!(note_split(1, 0).is_ok());
        assert!(note_split(1_000, max_money).is_ok());
    }

    /// #122: `run --max-response-bytes` takes 64 KiB to 32 MiB, whole bytes, and defaults to
    /// the 10 MiB of before.
    #[test]
    fn the_response_limit_flag_is_bounded_at_parse_time_and_defaults_to_10_mib() {
        let limit_of = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Cmd::Run { response_limit, .. }) => Some(response_limit.max_response_bytes),
            Ok(_) => panic!("not the run command"),
            Err(_) => None,
        };
        // 63 KiB, one byte under 64 KiB, one byte over 32 MiB, 33 MiB, 64 MiB, beyond u64, not
        // a number.
        for bad in [
            "0",
            "64512",
            "65535",
            "33554433",
            "34603008",
            "67108864",
            "18446744073709551616",
            "-1",
            "10MiB",
        ] {
            assert_eq!(
                limit_of(&["zenvoyd", "run", "--max-response-bytes", bad]),
                None,
                "--max-response-bytes {bad} was accepted"
            );
        }
        for good in [65_536_u64, 1_000_000, 33_554_432] {
            let arg = good.to_string();
            assert_eq!(
                limit_of(&["zenvoyd", "run", "--max-response-bytes", &arg]),
                Some(good)
            );
            assert!(http::ResponseLimit::new(good).is_some());
        }
        assert_eq!(limit_of(&["zenvoyd", "run"]), Some(10 * 1024 * 1024));
    }

    #[test]
    fn a_data_dir_owned_by_another_uid_is_refused_with_the_way_out() {
        let err =
            data_dir::check_dir_owner(Path::new("/var/lib/zenvoy/testnet"), 998, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("sudo -u zenvoy"), "{err}");
        assert!(data_dir::check_dir_owner(Path::new("/x"), 998, 998).is_ok());
    }
}

// The removal commands are POSIX shell text with POSIX paths (the two deployments are Linux).
#[cfg(all(test, unix))]
mod reset_notice_tests {
    use super::*;

    #[test]
    fn removal_commands_quote_a_path_the_shell_would_split() {
        let notice = reset_backup_notice(Some(Path::new("/srv/my data/ledger.jsonl.1.bak")));
        assert!(
            notice.contains("previous ledger moved to /srv/my data/ledger.jsonl.1.bak\n"),
            "{notice}"
        );
        assert!(
            notice.contains("sudo -u zenvoy rm -- '/srv/my data/ledger.jsonl.1.bak'\n"),
            "{notice}"
        );
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(
            shell_quote("/var/lib/zenvoy/x.bak"),
            "/var/lib/zenvoy/x.bak"
        );
    }

    #[test]
    fn everything_a_shell_would_expand_or_split_is_quoted() {
        for s in [
            "a b", "a$b", "a`b`", "$(x)", "a\nb", "a\tb", "a;b", "a&b", "a|b", "a*b", "a?b", "a[b",
            "~a", "a\"b", "a\\b", "a#b", "a!b", "a<b", "a>b", "a(b", "a{b", "",
        ] {
            assert_eq!(shell_quote(s), format!("'{s}'"), "{s:?}");
        }
    }

    #[test]
    fn the_compose_command_names_the_real_path_inside_the_data_volume() {
        // The Compose line alone: the systemd line names the same path when it is under /data.
        fn compose_line(notice: &str) -> &str {
            notice.lines().find(|l| l.contains("Compose:")).unwrap()
        }
        let mainnet = reset_backup_notice(Some(Path::new("/data/mainnet/ledger.jsonl.1.bak")));
        assert!(
            compose_line(&mainnet).ends_with(" rm -- /data/mainnet/ledger.jsonl.1.bak"),
            "{mainnet}"
        );
        let host = reset_backup_notice(Some(Path::new("/var/lib/zenvoy/x/ledger.jsonl.1.bak")));
        assert!(
            compose_line(&host).ends_with(" rm -- /data/testnet/ledger.jsonl.1.bak"),
            "{host}"
        );
    }

    /// The names in the notice are copies of deploy/ and of the documented recipe: a change
    /// there (a new uid, volume, image digest or flag) must fail here.
    #[test]
    fn removal_commands_name_what_deploy_and_the_docs_name() {
        let compose = include_str!("../../../deploy/docker/compose.yaml");
        let dockerfile = include_str!("../../../deploy/docker/Dockerfile");
        let unit = include_str!("../../../deploy/systemd/zenvoyd.service");
        let smoke = include_str!("../../../deploy/docker/smoke-test.sh");
        let doc = include_str!("../../../docs/DEPLOY-docker.md");
        assert!(compose.lines().any(|l| l == "name: zenvoy402"));
        assert!(compose.lines().any(|l| l == "  zenvoy-data: {}"));
        assert!(compose.contains("user: \"10499:10499\""));
        assert!(dockerfile.contains("USER 10499:10499"));
        assert!(dockerfile.contains("\"--dir\", \"/data/testnet\""));
        assert!(unit.lines().any(|l| l == "User=zenvoy"));
        assert!(smoke.contains(&format!("BUSYBOX={BUSYBOX_IMAGE}\n")));

        let notice =
            reset_backup_notice(Some(Path::new("/data/testnet/ledger.jsonl.<unix-ts>.bak")));
        let printed = notice
            .lines()
            .find_map(|l| l.trim_start().strip_prefix("Compose:"))
            .map(str::trim)
            .unwrap();
        // `<unix-ts>` is quoted in the printed form; the recipe shows the placeholder bare.
        let printed = printed.replace(
            "'/data/testnet/ledger.jsonl.<unix-ts>.bak'",
            "/data/testnet/ledger.jsonl.<unix-ts>.bak",
        );
        let recipe = doc
            .replace("\\\n", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(recipe.contains(&printed), "{printed}");
    }
}

/// `pending discard` and the move-aside of `ledger reset` (#74).
#[cfg(test)]
mod pending_cmd_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    const T: u64 = 1_800_000_000;
    const TXID: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn seed() -> Vec<u8> {
        (0u8..64).collect()
    }

    fn pending_keys() -> pending::PendingKeys {
        pending::PendingKeys::derive(&seed()).unwrap()
    }

    /// A ledger with one payment reservation and a pending store holding its entry.
    fn ledger_and_pending(dir: &Path) {
        let key = || LedgerKey::derive(&seed()).unwrap();
        let mut ledger = Ledger::create(&dir.join(LEDGER_FILE), key(), T).unwrap();
        ledger
            .append(zenvoy_guard::Event::Reserve {
                id: 1,
                ts: T + 1,
                host: "a.example".into(),
                pay_to: "utest1x".into(),
                amount_zats: 1_000,
                resource: "/r".into(),
                fee_ceiling_zats: None,
            })
            .unwrap();
        let (store, _) = pending::PendingStore::load(
            dir,
            pending_keys(),
            NetworkKind::Testnet,
            &ledger,
            T + 2,
            std::time::Instant::now(),
        )
        .unwrap();
        let id = pending_keys().entry_id("GET", "https://a.example/r", "utest1x", b"");
        store
            .reserve_slot(std::time::Instant::now())
            .unwrap()
            .fill(
                pending::NewEntry {
                    id,
                    reservation: zenvoy_guard::ReservationId::for_tests(1),
                    txid: TXID,
                    amount_zats: 1_000,
                    created_at: pending::StoreTime::at(T + 2),
                    lifetime_secs: 600,
                    tor: false,
                    content: pending::Content::Proof(b"secret-proof-bytes"),
                },
                std::time::Instant::now(),
            )
            .unwrap();
    }

    #[test]
    fn ledger_reset_moves_the_pending_store_aside_and_reports_the_count() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        ledger_and_pending(dir);
        let live = std::fs::read(dir.join(pending::PENDING_FILE)).unwrap();
        let key = LedgerKey::derive(&seed()).unwrap();
        let (ledger, report, moved) = reset_ledger(dir, key, &pending_keys(), T + 50).unwrap();
        let moved = moved.unwrap();
        // One instant names both backups.
        assert_eq!(
            report.backup.as_deref(),
            Some(dir.join(format!("{LEDGER_FILE}.{}.bak", T + 50)).as_path())
        );
        let moved = moved.expect("the pending store was moved aside");
        assert_eq!(moved.backup, pending::backup_path(dir, T + 50));
        assert_eq!(moved.count, pending::Count::Verified(1));
        assert!(!dir.join(pending::PENDING_FILE).exists());
        assert_eq!(std::fs::read(&moved.backup).unwrap(), live);
        // The new ledger's store starts empty: no entry of the old ledger is reused.
        let (store, loaded) = pending::PendingStore::load(
            dir,
            pending_keys(),
            NetworkKind::Testnet,
            &ledger,
            T + 60,
            std::time::Instant::now(),
        )
        .unwrap();
        assert!(loaded.created);
        assert_eq!(store.len(), 0);

        let notice = pending_notice(Some(&moved));
        assert!(notice.contains("1 entry"), "{notice}");
        assert!(
            notice.contains("a retry of those requests pays again"),
            "{notice}"
        );
        assert!(
            notice.contains(&moved.backup.display().to_string()),
            "{notice}"
        );
        assert!(
            !notice.contains(TXID) && !notice.contains("secret-proof"),
            "{notice}"
        );
    }

    #[test]
    fn ledger_reset_refuses_before_resetting_when_the_pending_backup_name_is_taken() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        ledger_and_pending(dir);
        let ledger_before = std::fs::read(dir.join(LEDGER_FILE)).unwrap();
        std::fs::write(pending::backup_path(dir, T + 50), b"earlier").unwrap();
        let key = LedgerKey::derive(&seed()).unwrap();
        let Err(err) = reset_ledger(dir, key, &pending_keys(), T + 50) else {
            panic!("the reset was expected to refuse");
        };
        assert!(
            matches!(
                err.downcast_ref::<pending::PendingError>(),
                Some(pending::PendingError::BackupExists(_))
            ),
            "{err:#}"
        );
        assert_eq!(std::fs::read(dir.join(LEDGER_FILE)).unwrap(), ledger_before);
        assert!(dir.join(pending::PENDING_FILE).exists());
        assert_eq!(
            std::fs::read(pending::backup_path(dir, T + 50)).unwrap(),
            b"earlier"
        );
    }

    #[test]
    fn ledger_reset_refuses_before_resetting_on_a_filesystem_without_hard_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        ledger_and_pending(dir);
        let ledger_before = std::fs::read(dir.join(LEDGER_FILE)).unwrap();
        let pending_before = std::fs::read(dir.join(pending::PENDING_FILE)).unwrap();
        pending::fail_next_link();
        let key = LedgerKey::derive(&seed()).unwrap();
        let Err(err) = reset_ledger(dir, key, &pending_keys(), T + 50) else {
            panic!("the reset was expected to refuse");
        };
        assert!(
            matches!(
                err.downcast_ref::<pending::PendingError>(),
                Some(pending::PendingError::CannotLink(_))
            ),
            "{err:#}"
        );
        let text = format!("{err:#}");
        assert!(text.contains("move pending.json"), "{text}");
        assert!(text.contains("by hand"), "{text}");
        assert_eq!(std::fs::read(dir.join(LEDGER_FILE)).unwrap(), ledger_before);
        assert_eq!(
            std::fs::read(dir.join(pending::PENDING_FILE)).unwrap(),
            pending_before
        );
        assert!(!dir.join(format!("{LEDGER_FILE}.{}.bak", T + 50)).exists());
        assert!(!dir.join(".pending-link-probe").exists());
        assert!(!dir.join(".pending-link-probe.link").exists());
        // Without the failure the same reset goes through.
        let key = LedgerKey::derive(&seed()).unwrap();
        let (_ledger, _report, moved) = reset_ledger(dir, key, &pending_keys(), T + 50).unwrap();
        assert!(moved.unwrap().is_some());
    }

    #[test]
    fn the_pending_notice_never_names_contents_and_says_what_it_moved() {
        let none = pending_notice(None);
        assert!(none.contains("no pending-payment store"), "{none}");
        let unverified = pending_notice(Some(&pending::MovedAside {
            backup: PathBuf::from("/d/pending.json.1.bak"),
            count: pending::Count::Unverified,
        }));
        assert!(unverified.contains("unverified"), "{unverified}");
        assert!(
            unverified.contains("a retry of those requests pays again"),
            "{unverified}"
        );
        let two = pending_notice(Some(&pending::MovedAside {
            backup: PathBuf::from("/d/pending.json.1.bak"),
            count: pending::Count::Verified(2),
        }));
        assert!(two.contains("2 entries"), "{two}");
    }

    /// A move that fails after the reset names the command that finishes it, and that command
    /// parses.
    #[test]
    fn a_failed_move_after_reset_names_the_discard_command() {
        let err = pending_after_reset(Err(pending::PendingError::Write(std::io::Error::other(
            "disk full",
        ))))
        .unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("new ledger is in place"), "{message}");
        let named = message.split('`').nth(1).unwrap();
        let cli = Cli::try_parse_from(named.split_whitespace())
            .unwrap_or_else(|e| panic!("`{named}` does not parse: {e}"));
        assert!(matches!(
            cli.cmd,
            Cmd::Pending {
                cmd: PendingCmd::Discard {
                    confirm_may_pay_again: true
                }
            }
        ));
    }

    /// Every load refusal names a recovery command (pending::tests); that command must exist.
    #[test]
    fn the_load_error_names_the_discard_command() {
        let message = pending::PendingError::Mac.to_string();
        let named = message.split('`').nth(1).unwrap();
        let cli = Cli::try_parse_from(named.split_whitespace())
            .unwrap_or_else(|e| panic!("`{named}` does not parse: {e}"));
        assert!(matches!(
            cli.cmd,
            Cmd::Pending {
                cmd: PendingCmd::Discard {
                    confirm_may_pay_again: true
                }
            }
        ));
    }
}

/// What stops `zenvoyd run` once it serves.
#[cfg(test)]
mod stop_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn serving() -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(std::future::pending())
    }

    // The sweep task is watched: if it ends, for any reason, the daemon stops serving and
    // reports it, instead of running on with a store that is never swept again.
    #[tokio::test]
    async fn a_sweep_task_that_ends_stops_the_daemon() {
        let mut ended = tokio::spawn(async {});
        let stop = tokio::time::timeout(
            Duration::from_secs(5),
            until_stop(std::future::pending(), serving(), &mut ended),
        )
        .await
        .expect("a daemon whose sweep task ended kept serving");
        assert_eq!(stop, Stop::SweepStopped);

        #[allow(unreachable_code)]
        let mut panicked = tokio::spawn(async { panic!("sweep failed") });
        let stop = tokio::time::timeout(
            Duration::from_secs(5),
            until_stop(std::future::pending(), serving(), &mut panicked),
        )
        .await
        .expect("a daemon whose sweep task panicked kept serving");
        assert_eq!(stop, Stop::SweepStopped);
    }

    // `zenvoyd run` ends with an error only when the sweep task stopped; the other stops end
    // it with success. The call at the end of `run` is by reading.
    #[test]
    fn only_a_stopped_sweep_ends_the_run_with_an_error() {
        let err = Stop::SweepStopped.exit().unwrap_err();
        assert!(err.to_string().contains("sweep stopped"), "{err}");
        assert!(Stop::Requested.exit().is_ok());
        assert!(Stop::ApiStopped.exit().is_ok());
    }

    #[tokio::test]
    async fn a_requested_stop_and_a_stopped_api_are_told_apart() {
        let mut sweeping = tokio::spawn(std::future::pending::<()>());
        let stop = until_stop(async {}, serving(), &mut sweeping).await;
        assert_eq!(stop, Stop::Requested);
        let api = tokio::spawn(async { Ok(()) });
        assert_eq!(
            until_stop(std::future::pending(), api, &mut sweeping).await,
            Stop::ApiStopped
        );
        sweeping.abort();
    }
}
