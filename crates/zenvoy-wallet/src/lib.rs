//! librustzcash integration for zenvoyd (ADR-0004).
//!
//! Scope: wallet database lifecycle, chain sync, Ironwood payments with memos, and note
//! splitting for concurrency (ADR-0009). Policy decisions (whether a payment is allowed)
//! do NOT live here — that is the guard's job (Phase 2). Spending keys are derived from the
//! [`UnlockedSeed`] only for the duration of a build call and are never stored.

mod cache;
#[cfg(any(test, feature = "test-support"))]
mod funded_fixture;

use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant},
};

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::ExposeSecret;
use tonic::transport::{Channel, ClientTlsConfig};
use tracing::{debug, info, warn};

use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        error::Error as DataApiError,
        wallet::{
            create_proposed_transactions,
            input_selection::{GreedyInputSelector, LockFilter, SpendPolicy},
            propose_transfer, ConfirmationsPolicy, SpendingKeys, TargetHeight,
        },
        Account, AccountBirthday, InputSource, MaxSpendMode, NoteFilter, TargetValue, WalletRead,
        WalletWrite,
    },
    fees::{zip317::MultiOutputChangeStrategy, DustOutputPolicy, SplitPolicy, StandardFeeRule},
    proposal::{MaxTransactionSize, Proposal},
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    wallet::OvkPolicy,
};
use zcash_client_sqlite::{
    util::SystemClock, wallet::init::init_wallet_db, ReceivedNoteId, WalletDb,
};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::{
    consensus,
    memo::{Memo, MemoBytes},
    value::Zatoshis,
    ShieldedPool, TxId,
};
use zip321::{Payment, TransactionRequest};

use zenvoy_keystore::UnlockedSeed;

pub use cache::MemBlockCache;

/// Name of the wallet database file inside the data directory.
pub const WALLET_DB_FILE: &str = "wallet.sqlite";

type Db = WalletDb<rusqlite::Connection, consensus::Network, SystemClock, UnwrapErr<SysRng>>;
pub type Client = CompactTxStreamerClient<Channel>;

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("wallet database error: {0}")]
    Db(String),
    #[error("wallet not initialized: run `zenvoyd init` and let the daemon create the account")]
    NoAccount,
    #[error("wallet has not been synced yet")]
    NotSynced,
    #[error("lightwalletd transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    #[error("lightwalletd returned an error: {0}")]
    Rpc(#[from] tonic::Status),
    #[error("chain sync failed: {0}")]
    Sync(String),
    #[error("invalid recipient address")]
    InvalidAddress,
    #[error("invalid amount")]
    InvalidAmount,
    #[error("invalid memo (max 512 bytes of UTF-8)")]
    InvalidMemo,
    #[error("could not build a transaction proposal: {0}")]
    Proposal(String),
    /// #219: the Ironwood notes cannot cover the spend and part of the balance sits in Orchard or
    /// Sapling notes, which this wallet never spends. No amounts: the message may be logged.
    #[error("not enough spendable Ironwood funds: this wallet spends Ironwood notes only, and part of its balance is in Orchard or Sapling notes (see docs/MIGRATIONS.md, #219)")]
    FundsOutsideIronwood,
    #[error("could not create the transaction: {0}")]
    Build(String),
    #[error("broadcast rejected by lightwalletd (code {code}): {message}")]
    Broadcast { code: i32, message: String },
    #[error(
        "the network fee of this payment ({fee} zats) is above the policy ceiling of {max} zats"
    )]
    FeeAboveCeiling { fee: u64, max: u64 },
    #[error("invalid note management parameters: {0}")]
    InvalidSplit(&'static str),
    #[error("recipient must be a Unified Address with an Orchard receiver (payments land in Ironwood); transparent and Sapling-only addresses are refused")]
    UnshieldedRecipient,
    /// #238: tonic speaks TLS only to an `https` URL, so any other scheme would reach
    /// lightwalletd in plaintext. No URL in the message: it may be logged.
    #[error("the lightwalletd server URL must start with https:// (a plaintext connection is refused); check --server")]
    InsecureServer,
    #[error("tor: {0}")]
    Tor(String),
    #[error("lightwalletd did not answer within {0} s")]
    Timeout(u64),
}

/// How long lightwalletd may take before a call gives up, so a server (or a path to it) that
/// accepts a connection and then stays silent cannot hold the wallet, and with it every
/// payment, forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadlines {
    /// The whole connection: TCP, TLS and, over Tor, the circuit to the server.
    pub connect: Duration,
    /// Each call on a direct connection, up to its response headers (a streamed body is not
    /// covered: the caller bounds a whole sync).
    pub request: Duration,
}

impl Deadlines {
    pub const DEFAULT_CONNECT: Duration = Duration::from_secs(60);
    pub const DEFAULT_REQUEST: Duration = Duration::from_secs(60);
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            connect: Self::DEFAULT_CONNECT,
            request: Self::DEFAULT_REQUEST,
        }
    }
}

fn db_err(e: impl std::fmt::Display) -> WalletError {
    WalletError::Db(e.to_string())
}

/// Which Zcash network the wallet operates on. Mainnet must be chosen explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    Testnet,
    Mainnet,
}

impl NetworkKind {
    pub fn params(self) -> consensus::Network {
        match self {
            NetworkKind::Testnet => consensus::Network::TestNetwork,
            NetworkKind::Mainnet => consensus::Network::MainNetwork,
        }
    }

    pub fn default_server(self) -> &'static str {
        match self {
            NetworkKind::Testnet => "https://testnet.zec.rocks:443",
            NetworkKind::Mainnet => "https://zec.rocks:443",
        }
    }
}

/// The string the wallet records as the payee of a payment to `to`: zcash_client_sqlite 0.24.0
/// stores `encode()` of the address the payment request parsed (`recipient_params`). `None`
/// when `to` does not parse. The daemon refuses a pin that differs from it (#186): the guard
/// compares a 402's `payTo` with the pin as text, and merchants write this encoding.
pub fn recorded_encoding(to: &str) -> Option<String> {
    ZcashAddress::try_from_encoded(to).ok().map(|a| a.encode())
}

/// A form of Unified Address the daemon refuses as a pin although the wallet could pay its
/// Orchard receiver (#211, the maintainer's decision 2026-12-19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedPinForm {
    /// It carries a ZIP 273 post-quantum P2SH receiver (typecode 0x04), in any revision.
    PqP2sh,
    /// It is a Revision 2 Unified Address, which the x402 client profile never offers as a
    /// `payTo` (it takes the Revision 0 prefix). `revision_0` is the Revision 0 encoding of the
    /// same items, when one exists.
    Revision2 { revision_0: Option<String> },
}

/// Whether `to` is a Unified Address in a form the daemon does not support as a pin
/// ([`UnsupportedPinForm`]). `None` for a supported form and for a string that is not a
/// Unified Address (the other payee checks refuse those).
pub fn unsupported_pin_form(to: &str) -> Option<UnsupportedPinForm> {
    use zcash_address::unified::{self, Container, Encoding};
    let (net, revision, ua) = unified::Address::decode(to).ok()?;
    let items = ua.items_as_parsed();
    if items
        .iter()
        .any(|i| matches!(i, unified::Uitem::Data(unified::Receiver::PqP2sh(_))))
    {
        return Some(UnsupportedPinForm::PqP2sh);
    }
    match revision {
        unified::Revision::R0 => None,
        _ => Some(UnsupportedPinForm::Revision2 {
            revision_0: unified::Address::try_from_items(unified::Revision::R0, items.to_vec())
                .ok()
                .map(|r0| r0.encode(&net)),
        }),
    }
}

/// The payee rule: a Unified Address for `network` with an Orchard receiver, so the payment
/// lands in the Ironwood pool. Transparent and Sapling-only addresses are refused
/// (`UnshieldedRecipient`), as is anything that does not decode for this network
/// (`InvalidAddress`). The wallet applies it before building a payment and the daemon when it
/// loads a policy's pins (#202).
pub fn ensure_ironwood_recipient(network: NetworkKind, to: &str) -> Result<(), WalletError> {
    match zcash_keys::address::Address::decode(&network.params(), to) {
        Some(zcash_keys::address::Address::Unified(ua)) if ua.orchard().is_some() => Ok(()),
        Some(_) => Err(WalletError::UnshieldedRecipient),
        None => Err(WalletError::InvalidAddress),
    }
}

/// Which receivers a [`fixture_payee_ua`] carries besides its Orchard one.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy)]
pub enum ExtraReceiver {
    Transparent,
    Sapling,
    /// A ZIP 273 post-quantum P2SH receiver (typecode 0x04), which zcash_address decodes from
    /// 0.15.0 (#211).
    PqP2sh,
    /// The same PQ P2SH item in a Revision 0 Unified Address (`utest1…`, testnet only):
    /// [`FIXTURE_R0_PQ_P2SH_UA`]. A producer must not write one, but a consumer accepts it beside
    /// an Orchard item (zcash_address 0.15 `DataTypecode::PqP2sh`), and the x402 profile's
    /// `utest1` prefix check lets it through (#211).
    PqP2shInR0,
    /// An item of a typecode no release defines (0x10).
    Unknown,
}

/// A Revision 0 testnet Unified Address with an Orchard receiver and a ZIP 273 PQ P2SH receiver
/// (scheme byte 0x01, commitment `[9; 32]`). zcash_address refuses to produce it, so it was
/// encoded by hand on 2026-12-19: the Orchard item of the guard tests' `UA`, then the PQ P2SH
/// item, in typecode order, the 16-byte `utest` padding, F4Jumble, Bech32m. Tests check that it
/// decodes and carries both receivers ([`fixture_ua_carries`]).
#[cfg(any(test, feature = "test-support"))]
pub const FIXTURE_R0_PQ_P2SH_UA: &str = "utest1uhme5l6ft9sqfatv8hzu7hks0z708qf99ghz3t5d2jmrlglxv7pazt64fdawus2q2568lenr9mvmwjwu540jf7kftwndzl7sc6nw2tuwz2tx6awvjfw3akap95uegy44t0xgykfzt9p9cw5s0rfeht3hygjj7wuq";

/// The typecode of [`ExtraReceiver::Unknown`]: below the metadata range, defined by no ZIP.
#[cfg(any(test, feature = "test-support"))]
const FIXTURE_UNKNOWN_TYPECODE: u32 = 0x10;

/// Test fixture (feature `test-support`): the Revision 2 encoding of the Unified Address `to`
/// (same items, the `zutest` / `zu` or `tutest` / `tu` prefix), or `None` if `to` is not one.
#[cfg(any(test, feature = "test-support"))]
pub fn fixture_revision_2_encoding(to: &str) -> Option<String> {
    use zcash_address::unified::{self, Container, Encoding};
    let (net, _, ua) = unified::Address::decode(to).ok()?;
    let r2 = unified::Address::try_from_items(unified::Revision::R2, ua.items_as_parsed().to_vec())
        .ok()?;
    Some(r2.encode(&net))
}

/// Test fixture (feature `test-support`): a Unified Address on `network` with an Orchard
/// receiver and one `extra` receiver, from a fixed key that no wallet of the tests holds (#246).
#[cfg(any(test, feature = "test-support"))]
pub fn fixture_payee_ua(network: NetworkKind, extra: ExtraReceiver) -> Result<String, WalletError> {
    if let ExtraReceiver::PqP2shInR0 = extra {
        return match network {
            NetworkKind::Testnet => Ok(FIXTURE_R0_PQ_P2SH_UA.to_string()),
            NetworkKind::Mainnet => Err(WalletError::InvalidAddress),
        };
    }
    let params = network.params();
    let usk = UnifiedSpendingKey::from_seed(&params, &[0x46u8; 32], zip32::AccountId::ZERO)
        .map_err(|e| WalletError::Build(format!("fixture key: {e:?}")))?;
    let (orchard_only, _) = usk
        .to_unified_full_viewing_key()
        .default_address(UnifiedAddressRequest::ORCHARD)
        .map_err(|e| WalletError::Build(format!("fixture address: {e:?}")))?;
    let orchard = orchard_only.orchard().copied();
    let ua = match extra {
        ExtraReceiver::Transparent => zcash_keys::address::UnifiedAddress::from_receivers(
            orchard,
            None,
            Some(zcash_transparent::address::TransparentAddress::PublicKeyHash([7u8; 20])),
            None,
            None,
        ),
        ExtraReceiver::Sapling => zcash_keys::address::UnifiedAddress::from_receivers(
            orchard,
            Some(
                usk.sapling()
                    .ok_or(WalletError::InvalidAddress)?
                    .default_address()
                    .1,
            ),
            None,
            None,
            None,
        ),
        // Returned above; zcash_address cannot produce it.
        ExtraReceiver::PqP2shInR0 => None,
        ExtraReceiver::PqP2sh | ExtraReceiver::Unknown => {
            use zcash_address::unified::{self, Encoding};
            let orchard = orchard.ok_or(WalletError::InvalidAddress)?;
            let other = match extra {
                ExtraReceiver::PqP2sh => unified::Receiver::PqP2sh(
                    unified::PqP2shReceiver::from_parts(unified::PqScheme::BONSAI, [9u8; 32]),
                ),
                _ => unified::Receiver::Unknown {
                    typecode: FIXTURE_UNKNOWN_TYPECODE,
                    data: vec![9u8; 20],
                },
            };
            let items = vec![
                unified::Uitem::Data(unified::Receiver::Orchard(orchard.to_raw_address_bytes())),
                unified::Uitem::Data(other),
            ];
            // ZIP 273 defines the PQ P2SH item only in Revision 2 Unified Addresses.
            let revision = match extra {
                ExtraReceiver::PqP2sh => unified::Revision::R2,
                _ => unified::Revision::R0,
            };
            let ua = unified::Address::try_from_items(revision, items)
                .map_err(|e| WalletError::Build(format!("fixture address: {e:?}")))?;
            use zcash_protocol::consensus::Parameters;
            return Ok(ua.encode(&params.network_type()));
        }
    }
    .ok_or(WalletError::InvalidAddress)?;
    Ok(ua.encode(&params))
}

/// Test fixture: whether `address` is a Unified Address with an Orchard receiver and the
/// `extra` receiver, and no other one, so a test that uses [`fixture_payee_ua`] can check it
/// got what it asked for.
#[cfg(any(test, feature = "test-support"))]
pub fn fixture_ua_carries(network: NetworkKind, address: &str, extra: ExtraReceiver) -> bool {
    let Some(zcash_keys::address::Address::Unified(ua)) =
        zcash_keys::address::Address::decode(&network.params(), address)
    else {
        return false;
    };
    use zcash_keys::address::TransparentReceiver;
    let legacy = matches!(ua.transparent(), Some(TransparentReceiver::Legacy(_)));
    let pq_p2sh = matches!(ua.transparent(), Some(TransparentReceiver::PqP2sh(_)));
    let unknown: Vec<u32> = ua.unknown().iter().map(|(t, _)| *t).collect();
    let want_unknown: &[u32] = match extra {
        ExtraReceiver::Unknown => &[FIXTURE_UNKNOWN_TYPECODE],
        _ => &[],
    };
    ua.orchard().is_some()
        && ua.sapling().is_some() == matches!(extra, ExtraReceiver::Sapling)
        && legacy == matches!(extra, ExtraReceiver::Transparent)
        && pq_p2sh == matches!(extra, ExtraReceiver::PqP2sh | ExtraReceiver::PqP2shInR0)
        && unknown == want_unknown
}

impl FromStr for NetworkKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "testnet" | "test" => Ok(NetworkKind::Testnet),
            "mainnet" | "main" => Ok(NetworkKind::Mainnet),
            other => Err(format!(
                "unknown network {other:?} (expected testnet or mainnet)"
            )),
        }
    }
}

/// How change should be split into spendable notes (ADR-0009).
#[derive(Debug, Clone, Copy)]
pub struct NoteSplit {
    /// Number of notes the change should be split into.
    pub target_notes: NonZeroUsize,
    /// Minimum value of each split note.
    pub min_note_value: Zatoshis,
}

impl NoteSplit {
    /// The largest note count `new` accepts. The same `NoteSplit` shapes the change of every
    /// payment, and zcash_client_backend's `SplitPolicy::split_count` counts down from the
    /// target one by one on every proposal (about 4 ns a step), while the fee for that many
    /// actions overflows `Zatoshis` above about 4.2 × 10^11; 1,000 notes cost about 5,000,000
    /// zats of ZIP 317 fee before the ZIP 2009 height and about 1,000,000 from it (ADR-0038), and
    /// a negligible countdown (#146).
    pub const MAX_TARGET_NOTES: usize = 1_000;
    /// The note counts `new` accepts, inclusive: 1 to `MAX_TARGET_NOTES`.
    /// `zenvoyd` parses `--target-notes` / `--notes` with these bounds (#146).
    pub const TARGET_NOTES_BOUNDS: (u64, u64) = (1, Self::MAX_TARGET_NOTES as u64);
    /// The minimum note values `new` accepts, inclusive, in zatoshis: 0 to `MAX_MONEY`
    /// (21,000,000 ZEC), the range of `Zatoshis`. `zenvoyd` parses `--min-note-zats` with these
    /// bounds (#146).
    pub const MIN_NOTE_ZATS_BOUNDS: (u64, u64) = (0, zcash_protocol::value::MAX_MONEY);

    pub fn new(target_notes: usize, min_note_zats: u64) -> Result<Self, WalletError> {
        if target_notes > Self::MAX_TARGET_NOTES {
            return Err(WalletError::InvalidSplit("target_notes must be <= 1000"));
        }
        Ok(Self {
            target_notes: NonZeroUsize::new(target_notes)
                .ok_or(WalletError::InvalidSplit("target_notes must be >= 1"))?,
            min_note_value: Zatoshis::from_u64(min_note_zats)
                .map_err(|_| WalletError::InvalidSplit("min note value out of range"))?,
        })
    }

    fn policy(self) -> SplitPolicy {
        SplitPolicy::with_min_output_value(self.target_notes, self.min_note_value)
    }
}

/// Wallet state snapshot for status reporting and note management.
#[derive(Debug, Clone)]
pub struct WalletStatus {
    pub chain_tip: u32,
    pub fully_scanned: u32,
    pub ironwood_spendable: u64,
    pub ironwood_total: u64,
    pub orchard_total: u64,
    pub sapling_total: u64,
    /// Unspent Ironwood notes whose value strictly exceeds the configured minimum. Counts notes
    /// that are not confirmed yet: the note manager uses it so that it does not split twice.
    pub ironwood_notes_above_min: usize,
    /// Ironwood notes above the minimum that a payment built now could spend, under the same
    /// confirmations policy as `ironwood_spendable`. This is what the agent is told (#24).
    pub ironwood_spendable_notes: usize,
}

impl WalletStatus {
    /// #219: part of the balance is in Orchard or Sapling notes, which this wallet never spends.
    /// Transparent value is not counted: the wallet never sees any (#225, see
    /// `Wallet::has_funds_outside_ironwood`).
    pub fn has_funds_outside_ironwood(&self) -> bool {
        self.orchard_total > 0 || self.sapling_total > 0
    }
}

/// A built, proven and signed transaction ready for broadcast.
#[derive(Clone)]
pub struct BuiltTx {
    pub txid: String,
    pub raw: Vec<u8>,
    pub prove_sign: Duration,
}

impl std::fmt::Debug for BuiltTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltTx")
            .field("txid", &self.txid)
            .field("bytes", &self.raw.len())
            .field("prove_sign_ms", &self.prove_sign.as_millis())
            .finish()
    }
}

/// Connects to a lightwalletd endpoint over TLS (webpki roots).
/// Wallet birthdays are rounded down to a multiple of this many blocks (~2.9 days at 25 s
/// blocks), so lightwalletd learns only the window a wallet was created in, shared by every
/// wallet created in it, not the minute (issue #7, ADR-0015).
pub const BIRTHDAY_BUCKET_BLOCKS: u32 = 10_000;

/// Birthday for a new account: at least 100 blocks below `tip` (reorg margin), rounded down to
/// a bucket boundary, never below height 1.
pub fn coarse_birthday(tip: u32) -> u32 {
    let h = tip.saturating_sub(100);
    (h - h % BIRTHDAY_BUCKET_BLOCKS).max(1)
}

/// How the wallet reaches lightwalletd (ADR-0013). `Tor` never falls back to clearnet.
#[derive(Clone)]
pub enum Transport {
    Direct,
    Tor(zcash_client_backend::tor::Client),
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Transport::Direct => "Transport::Direct",
            Transport::Tor(_) => "Transport::Tor",
        })
    }
}

impl Transport {
    /// Bootstraps an in-process Tor client (Arti) with its state under `state_dir`, which is
    /// created owner-only if missing. Arti's own permission checks stay enabled.
    pub async fn tor(state_dir: &Path) -> Result<Self, WalletError> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(state_dir)
            .map_err(|e| WalletError::Tor(format!("cannot create Tor state dir: {e}")))?;
        let client = zcash_client_backend::tor::Client::create(state_dir, |_| {})
            .await
            .map_err(|e| WalletError::Tor(format!("bootstrap failed: {e}")))?;
        Ok(Transport::Tor(client))
    }

    /// A handle whose Tor streams never share circuits with this one (no-op for `Direct`).
    pub fn isolated(&self) -> Self {
        match self {
            Transport::Direct => Transport::Direct,
            Transport::Tor(c) => Transport::Tor(c.isolated_client()),
        }
    }

    pub fn is_tor(&self) -> bool {
        matches!(self, Transport::Tor(_))
    }

    /// Opens a lightwalletd gRPC client over this transport, within the default deadlines.
    pub async fn connect(&self, server: &str) -> Result<Client, WalletError> {
        self.connect_within(server, Deadlines::default()).await
    }

    /// Opens a lightwalletd gRPC client over this transport; the whole connection ends with
    /// [`WalletError::Timeout`] once `deadlines.connect` passes.
    pub async fn connect_within(
        &self,
        server: &str,
        deadlines: Deadlines,
    ) -> Result<Client, WalletError> {
        tokio::time::timeout(deadlines.connect, self.open(server, deadlines))
            .await
            .map_err(|_| WalletError::Timeout(deadlines.connect.as_secs()))?
    }

    async fn open(&self, server: &str, deadlines: Deadlines) -> Result<Client, WalletError> {
        let uri = https_server(server)?;
        match self {
            Transport::Direct => connect_direct(server, deadlines).await,
            Transport::Tor(tor) => tor
                .connect_to_lightwalletd(uri, true)
                .await
                .map_err(|e| WalletError::Tor(format!("lightwalletd over Tor: {e}"))),
        }
    }
}

/// The lightwalletd URL, refused unless its scheme is `https` (#238): tonic and the Tor
/// connector use TLS only for that scheme, so any other one would reach the server in
/// plaintext. Checked once, before either transport opens a connection.
fn https_server(server: &str) -> Result<tonic::transport::Uri, WalletError> {
    let uri = server
        .parse::<tonic::transport::Uri>()
        .map_err(|_| WalletError::Sync("invalid server URL: check --server".into()))?;
    if !uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        return Err(WalletError::InsecureServer);
    }
    Ok(uri)
}

/// Direct (clearnet) connection to lightwalletd, within the default deadlines. Prefer
/// [`Transport::connect`].
pub async fn connect(server: &str) -> Result<Client, WalletError> {
    Transport::Direct.connect(server).await
}

/// Direct connection. Each call is bounded by `deadlines.request` up to its response headers,
/// and HTTP/2 keepalive pings end a connection whose peer stopped answering mid-stream.
async fn connect_direct(server: &str, deadlines: Deadlines) -> Result<Client, WalletError> {
    connect_direct_with(server, deadlines, direct_tls_config()).await
}

/// [`connect_direct`] with its TLS settings passed in, so a test can add a CA and a domain and
/// still go through the wallet's own channel builder (#223).
async fn connect_direct_with(
    server: &str,
    deadlines: Deadlines,
    tls: ClientTlsConfig,
) -> Result<Client, WalletError> {
    let channel = Channel::from_shared(server.to_string())
        .map_err(|_| WalletError::Sync("invalid server URL: check --server".into()))?
        .tls_config(tls)?
        .connect_timeout(deadlines.connect)
        .timeout(deadlines.request)
        .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .connect()
        .await?;
    Ok(CompactTxStreamerClient::new(channel))
}

/// The TLS settings of the direct lightwalletd channel. A test adds only a CA and a domain to
/// this builder, so it exercises the provider choice the wallet makes (#223).
fn direct_tls_config() -> ClientTlsConfig {
    ClientTlsConfig::new().with_webpki_roots()
}

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

pub struct Wallet {
    db: Db,
    network: NetworkKind,
    path: PathBuf,
}

/// What [`Wallet::fixture_account_with_payment`] and [`Wallet::fixture_record_payment`] record.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct FixturePayment {
    pub to: String,
    pub zats: u64,
    pub fee_zats: Option<u64>,
    pub txid: [u8; 32],
    /// When the wallet created the transaction (unix seconds, UTC).
    pub created_unix: u64,
}

/// A payment this wallet sent to someone else, as recorded in its own database (sent notes are
/// also recovered from the chain via the OVK on rescan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingPayment {
    /// The later of the time the wallet recorded when it built the transaction and its
    /// block's time; the one it has when the other is missing (unix seconds).
    pub ts: u64,
    pub to: String,
    pub zats: u64,
    /// Network fee of the transaction, when the wallet recorded it. A transaction with several
    /// external outputs repeats its fee on each of them (over-counting, the safe direction).
    pub fee_zats: Option<u64>,
    /// Transaction id in the usual display form (the one `build_payment` returns), if the
    /// stored id is well formed.
    pub txid: Option<String>,
}

/// Which wallet transactions [`Wallet::outgoing_since`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expired {
    /// Skip unmined transactions whose expiry height the wallet has seen pass (they never
    /// moved funds). For budget accounting.
    Exclude,
    /// Report every transaction the wallet created, expired or not. For reconciliation,
    /// where "the wallet has no row" must mean "never built" and a partially scanned chain
    /// must not make a mined payment look expired.
    Include,
}

/// Outputs any wallet account sent to someone else, read from the rows the wallet wrote when
/// it built the transaction (`sent_notes`): whether an output counts as sent to someone else
/// is decided from those rows and the wallet's own addresses. An output back to the wallet is
/// excluded in the two ways a sent row records one:
///
/// - with a receiving account (`to_account_id`): change;
/// - with an address the wallet derived itself (`addresses`): a note split's own output,
///   before and after it is mined. The library records a shielded output to an own address
///   as an external one (zcash_client_sqlite 0.24.0, `store_transaction_to_be_sent`), so
///   without this a split read as a payment to someone else (#267).
///
/// Only rows the library derived from an account's own key count (`key_scope >= 0`; an
/// imported or post-quantum row has a negative scope). In this build every row is such a
/// row: the library's writers of any other address are behind its `transparent-inputs` and
/// `transparent-key-import` features, which this wallet is built without, and the product
/// never imports an account (see `transparent_value_is_not_counted_by_this_wallet`; review
/// this query if either changes). An output with no recorded address is reported (fail
/// closed): both NULL guards are needed, a bare `NOT IN` would hide that row, and a NULL in
/// the list would hide every row. The list form is evaluated once per query; a correlated
/// `NOT EXISTS` scans `addresses`, which has no index on `address`, once per sent output.
///
/// The time of a row is the later of the time the wallet recorded when it built the
/// transaction (`created`) and the time of the block it was mined in: a payment the wallet
/// built is never dated before the wallet built it. With one of the two missing it is the
/// other; with both missing it is NULL and the caller counts the row at its own time.
const OUTGOING_SQL: &str = "
    SELECT o.to_address,
           o.value,
           t.fee,
           MAX(IFNULL(b.time, CAST(strftime('%s', substr(t.created, 1, 19)) AS INTEGER)),
               IFNULL(CAST(strftime('%s', substr(t.created, 1, 19)) AS INTEGER), b.time)),
           t.txid
    FROM sent_notes o
    JOIN transactions t ON t.id_tx = o.transaction_id
    LEFT JOIN blocks b ON b.height = t.mined_height
    WHERE o.to_account_id IS NULL
      AND (o.to_address IS NULL
           OR o.to_address NOT IN (SELECT a.address FROM addresses a
                                   WHERE a.address IS NOT NULL AND a.key_scope >= 0))";

/// Appended to [`OUTGOING_SQL`] for [`Expired::Exclude`].
const NOT_EXPIRED_SQL: &str = "
      AND NOT (t.mined_height IS NULL
               AND t.expiry_height BETWEEN 1 AND (SELECT IFNULL(MAX(height), 0) FROM blocks))";

impl Wallet {
    /// Opens (and migrates) the wallet database in `dir`.
    pub fn open(dir: &Path, network: NetworkKind) -> Result<Self, WalletError> {
        restrict_db_file(&db_path(dir))?;
        let mut db = WalletDb::for_path(
            db_path(dir),
            network.params(),
            SystemClock,
            UnwrapErr(SysRng),
        )
        .map_err(db_err)?;
        init_wallet_db(&mut db, None).map_err(|e| WalletError::Db(format!("{e:?}")))?;
        Ok(Self {
            db,
            network,
            path: db_path(dir),
        })
    }

    pub fn has_account(&self) -> Result<bool, WalletError> {
        Ok(!self.db.get_account_ids().map_err(db_err)?.is_empty())
    }

    /// The identity of this wallet database (ADR-0032): the random id the database gave its
    /// account when the account was created (a v4 UUID, never derived from the seed), so a
    /// database recreated from the same seed has another one. `None` unless the database
    /// holds exactly one account: zenvoyd creates one, so anything else is not shown.
    pub fn database_id(&self) -> Result<Option<String>, WalletError> {
        Ok(
            match self.db.get_account_ids().map_err(db_err)?.as_slice() {
                [account] => Some(account.expose_uuid().to_string()),
                _ => None,
            },
        )
    }

    /// Creates the wallet account from the seed with a birthday near the current chain tip.
    /// NOTE: fetching the tree state reveals the approximate birthday to the server.
    pub async fn create_account(
        &mut self,
        client: &mut Client,
        seed: &UnlockedSeed,
    ) -> Result<(), WalletError> {
        if self.has_account()? {
            return Ok(());
        }
        let tip = latest_height(client).await?;
        let birthday_height = coarse_birthday(tip);
        let treestate = client
            .get_tree_state(service::BlockId {
                height: u64::from(birthday_height - 1),
                ..Default::default()
            })
            .await?
            .into_inner();
        let birthday = AccountBirthday::from_treestate(treestate, None)
            .map_err(|e| WalletError::Sync(format!("birthday: {e:?}")))?;
        self.db
            .create_account("zenvoy", seed.as_secret(), &birthday, None)
            .map_err(db_err)?;
        info!(birthday = birthday_height, tip, "wallet account created");
        Ok(())
    }

    /// Test fixture (feature `test-support`): creates the account offline at a fixed birthday
    /// and records one payment to someone else as the wallet database would hold it after
    /// building it, with the transaction's fee when one is given.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_account_with_payment(
        &mut self,
        seed: &UnlockedSeed,
        payment: &FixturePayment,
    ) -> Result<(), WalletError> {
        use zcash_client_backend::data_api::chain::ChainState;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                consensus::BlockHeight::from_u32(4_600_000),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        self.db
            .create_account("fixture", seed.as_secret(), &birthday, None)
            .map_err(db_err)?;
        self.fixture_record_payment(payment)
    }

    /// Test fixture (feature `test-support`): records one payment to someone else in the
    /// existing account, as the wallet database would hold it after building it: a transaction
    /// that is not mined, with one sent output and no receiving account.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_record_payment(&self, payment: &FixturePayment) -> Result<(), WalletError> {
        let conn = rusqlite::Connection::open(&self.path).map_err(db_err)?;
        let account_id: i64 = conn
            .query_row("SELECT id FROM accounts", [], |r| r.get(0))
            .map_err(db_err)?;
        conn.execute(
            "INSERT INTO transactions (txid, created, fee, expiry_height, min_observed_height)
             VALUES (?1, datetime(?2, 'unixepoch'), ?3, 5000000, 1)",
            rusqlite::params![
                payment.txid.to_vec(),
                payment.created_unix as i64,
                payment.fee_zats.map(|f| f as i64)
            ],
        )
        .map_err(db_err)?;
        conn.execute(
            "INSERT INTO sent_notes (transaction_id, output_pool, output_index,
                                     from_account_id, to_address, value)
             VALUES (?1, 3, 0, ?2, ?3, ?4)",
            rusqlite::params![
                conn.last_insert_rowid(),
                account_id,
                payment.to,
                payment.zats as i64
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    fn account(&self) -> Result<<Db as WalletRead>::AccountId, WalletError> {
        self.db
            .get_account_ids()
            .map_err(db_err)?
            .into_iter()
            .next()
            .ok_or(WalletError::NoAccount)
    }

    /// Returns a fresh diversified Unified Address with an Orchard receiver
    /// (post-NU6.3, payments to it land in the Ironwood pool).
    pub fn next_address(&mut self) -> Result<String, WalletError> {
        let account = self.account()?;
        let (ua, _) = self
            .db
            .get_next_available_address(account, UnifiedAddressRequest::ORCHARD)
            .map_err(db_err)?
            .ok_or(WalletError::Db("could not derive address".into()))?;
        Ok(ua.encode(&self.network.params()))
    }

    /// Scans the chain until the wallet is up to date.
    pub async fn sync(&mut self, client: &mut Client) -> Result<Duration, WalletError> {
        let cache = MemBlockCache::default();
        let start = Instant::now();
        zcash_client_backend::sync::run(client, &self.network.params(), &cache, &mut self.db, 1000)
            .await
            .map_err(|e| WalletError::Sync(e.to_string()))?;
        let elapsed = start.elapsed();
        debug!(ms = elapsed.as_millis() as u64, "sync complete");
        Ok(elapsed)
    }

    /// Payments sent to others at or after `since` (unix seconds). Rows without any timestamp
    /// are reported with `ts = now_fallback` so they count (fail closed).
    pub fn outgoing_since(
        &self,
        since: u64,
        now_fallback: u64,
        expired: Expired,
    ) -> Result<Vec<OutgoingPayment>, WalletError> {
        outgoing_at(&self.path, since, now_fallback, expired)
    }

    /// The wallet's chain view (ADR-0031): the header time (unix seconds) of the highest block
    /// its sync has scanned, as lightwalletd served it, or `None` when it has scanned none. The
    /// sync stores every block it scans (`blocks`), so this moves only when the sync does.
    pub fn chain_time(&self) -> Result<Option<u64>, WalletError> {
        chain_time_at(&self.path)
    }

    /// Test fixture (feature `test-support`): records a block at `height` with header time
    /// `time` as the sync would after scanning it (the chain view's source).
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_scanned_block(&self, height: u32, time: u64) -> Result<(), WalletError> {
        let conn = rusqlite::Connection::open(&self.path).map_err(db_err)?;
        conn.execute(
            "INSERT INTO blocks (height, hash, time, sapling_tree, sapling_commitment_tree_size,
                                orchard_commitment_tree_size, ironwood_commitment_tree_size,
                                sapling_output_count, orchard_action_count, ironwood_action_count)
             VALUES (?1, ?2, ?3, x'00', 0, 0, 0, 0, 0, 0)",
            rusqlite::params![height, height.to_le_bytes().repeat(8), time as i64],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn status(&self, min_note_value: Zatoshis) -> Result<WalletStatus, WalletError> {
        let summary = self
            .db
            .get_wallet_summary(ConfirmationsPolicy::default())
            .map_err(db_err)?
            .ok_or(WalletError::NotSynced)?;
        let account = self.account()?;
        let balance = summary
            .account_balances()
            .get(&account)
            .ok_or(WalletError::NoAccount)?;
        let tip = summary.chain_tip_height();
        let meta = self
            .db
            .get_account_metadata(
                account,
                &NoteFilter::ExceedsMinValue(min_note_value),
                TargetHeight::from(tip + 1),
                &[],
                LockFilter::Unfiltered,
            )
            .map_err(db_err)?;
        // Fail closed: if the selection cannot be made (no anchor yet, for example), report none.
        // `LockFilter::Unfiltered` matches the payment path, which builds from the same note set.
        let spendable_notes = self
            .db
            .select_spendable_notes(
                account,
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                &[ShieldedPool::Ironwood],
                TargetHeight::from(tip + 1),
                ConfirmationsPolicy::default(),
                &[],
                LockFilter::Unfiltered,
            )
            .map(|notes| {
                notes
                    .ironwood()
                    .iter()
                    .filter(|n| n.note_value().is_ok_and(|v| v > min_note_value))
                    .count()
            })
            .unwrap_or_else(|e| {
                warn!(error = %e, "spendable note selection failed; reporting none");
                0
            });
        Ok(WalletStatus {
            chain_tip: u32::from(tip),
            fully_scanned: u32::from(summary.fully_scanned_height()),
            ironwood_spendable: balance.ironwood_balance().spendable_value().into_u64(),
            ironwood_total: balance.ironwood_balance().total().into_u64(),
            orchard_total: balance.orchard_balance().total().into_u64(),
            sapling_total: balance.sapling_balance().total().into_u64(),
            ironwood_notes_above_min: meta.ironwood().map(|p| p.note_count()).unwrap_or(0),
            ironwood_spendable_notes: spendable_notes,
        })
    }

    /// Builds (proposes, proves, signs) a payment. Change is split per `split`. The proposal's
    /// network fee must not exceed `max_fee_zats`; this is checked before proving or signing.
    pub fn build_payment(
        &mut self,
        seed: &UnlockedSeed,
        to: &str,
        amount_zats: u64,
        memo: Option<&str>,
        split: NoteSplit,
        max_fee_zats: u64,
    ) -> Result<Vec<BuiltTx>, WalletError> {
        let request = self.payment_request(to, amount_zats, memo)?;
        self.build(seed, request, split, max_fee_zats)
    }

    /// The transaction request of a payment, after the recipient rule. A Unified Address with
    /// an Orchard receiver passes whatever other receivers it carries; the payment then goes to
    /// the Orchard receiver and lands in Ironwood (#246).
    fn payment_request(
        &self,
        to: &str,
        amount_zats: u64,
        memo: Option<&str>,
    ) -> Result<TransactionRequest, WalletError> {
        // ADR-0001 / I-041: never pay to transparent or Sapling-only recipients, whatever the
        // caller. Checked before anything touches the wallet.
        self.ensure_ironwood_recipient(to)?;
        let address = ZcashAddress::from_str(to).map_err(|_| WalletError::InvalidAddress)?;
        let amount = Zatoshis::from_u64(amount_zats).map_err(|_| WalletError::InvalidAmount)?;
        let memo = memo
            .map(|m| {
                Memo::from_str(m)
                    .map(MemoBytes::from)
                    .map_err(|_| WalletError::InvalidMemo)
            })
            .transpose()?;
        let payment = Payment::new(address, Some(amount), memo, None, None, vec![])
            .map_err(|_| WalletError::InvalidAddress)?;
        TransactionRequest::new(vec![payment]).map_err(|e| WalletError::Proposal(format!("{e:?}")))
    }

    fn ensure_ironwood_recipient(&self, to: &str) -> Result<(), WalletError> {
        ensure_ironwood_recipient(self.network, to)
    }

    /// Splits the spendable balance into `split.target_notes` notes by paying a minimal amount
    /// to our own address; the change becomes the split notes (ADR-0009). Like a payment, the
    /// split's network fee must not exceed `max_fee_zats` (checked before proving or signing).
    pub fn build_split(
        &mut self,
        seed: &UnlockedSeed,
        split: NoteSplit,
        max_fee_zats: u64,
    ) -> Result<Vec<BuiltTx>, WalletError> {
        let own = self.next_address()?;
        let address = ZcashAddress::from_str(&own).map_err(|_| WalletError::InvalidAddress)?;
        let payment = Payment::without_memo(address, Zatoshis::const_from_u64(1_000));
        let request = TransactionRequest::new(vec![payment])
            .map_err(|e| WalletError::Proposal(format!("{e:?}")))?;
        self.build(seed, request, split, max_fee_zats)
    }

    fn build(
        &mut self,
        seed: &UnlockedSeed,
        request: TransactionRequest,
        split: NoteSplit,
        max_fee_zats: u64,
    ) -> Result<Vec<BuiltTx>, WalletError> {
        let proposal = self.propose(request, split)?;
        self.build_proposal(seed, &proposal, max_fee_zats)
    }

    /// Proposes the transactions that pay `request`, with change split per `split`. No key is
    /// touched here; [`Self::build_proposal`] proves and signs.
    ///
    /// The fee follows ZIP 317 with the ZIP 2009 schedule at the target height (chain tip + 1,
    /// the height the proposal is built for; #197, ADR-0038). Without a known chain tip the
    /// wallet refuses (fail closed) rather than guess a height.
    fn propose(
        &mut self,
        request: TransactionRequest,
        split: NoteSplit,
    ) -> Result<Proposal<StandardFeeRule, ReceivedNoteId>, WalletError> {
        // #219 / ADR-0001 amendment: fund every spend from Ironwood (version 3) notes only.
        // Orchard and Sapling notes are left alone; a wallet that holds funds only there refuses
        // to pay instead of spending them. The change of an Ironwood-funded spend returns to
        // Ironwood because zcash_client_backend 0.26 puts change in a pool the transaction already
        // uses (`select_change_pool`); the fallback pool of the change strategy below applies only
        // to a transaction with no shielded flows (#209).
        self.propose_with(
            request,
            split,
            &SpendPolicy::shielded_pools([ShieldedPool::Ironwood]),
        )
    }

    /// Whether any Orchard or Sapling value (confirmed or not) is held by the account.
    /// Transparent value is not looked at because this wallet never sees any: it is built
    /// without zcash_client_sqlite's `transparent-inputs` feature and hands out Orchard-receiver
    /// addresses only (#225; pinned by `transparent_value_is_not_counted_by_this_wallet`).
    fn has_funds_outside_ironwood(&self) -> Result<bool, WalletError> {
        let summary = self
            .db
            .get_wallet_summary(ConfirmationsPolicy::default())
            .map_err(db_err)?
            .ok_or(WalletError::NotSynced)?;
        let account = self.account()?;
        let balance = summary
            .account_balances()
            .get(&account)
            .ok_or(WalletError::NoAccount)?;
        Ok(!balance.orchard_balance().total().is_zero()
            || !balance.sapling_balance().total().is_zero())
    }

    /// [`Self::propose`] with the input selection restricted by `spend_policy`. When the
    /// permitted notes cannot cover the request while value sits in a pool the policy leaves
    /// out, the error says so ([`WalletError::FundsOutsideIronwood`]) instead of a bare
    /// "insufficient funds".
    fn propose_with(
        &mut self,
        request: TransactionRequest,
        split: NoteSplit,
        spend_policy: &SpendPolicy,
    ) -> Result<Proposal<StandardFeeRule, ReceivedNoteId>, WalletError> {
        let params = self.network.params();
        let account_id = self.account()?;
        let confirmations = ConfirmationsPolicy::default();
        // Without a known chain tip there is no target height to price at: refuse (fail closed).
        self.db
            .get_target_and_anchor_heights(confirmations.trusted())
            .map_err(db_err)?
            .ok_or(WalletError::NotSynced)?;
        let change_strategy = MultiOutputChangeStrategy::new(
            StandardFeeRule::Zip317,
            None,
            ShieldedPool::Ironwood,
            DustOutputPolicy::default(),
            split.policy(),
        );
        let proposed = propose_transfer::<_, _, _, _, std::convert::Infallible>(
            &mut self.db,
            &params,
            account_id,
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            confirmations,
            spend_policy,
            MaxTransactionSize::ZIP_273_DEFAULT,
            None,
            None,
        );
        let proposal = match proposed {
            Ok(proposal) => proposal,
            Err(e) => {
                let insufficient = matches!(e, DataApiError::InsufficientFunds { .. });
                let excluded = !spend_policy.permits_shielded(ShieldedPool::Orchard)
                    || !spend_policy.permits_shielded(ShieldedPool::Sapling);
                if insufficient && excluded && self.has_funds_outside_ironwood()? {
                    return Err(WalletError::FundsOutsideIronwood);
                }
                return Err(WalletError::Proposal(e.to_string()));
            }
        };
        Ok(proposal)
    }

    /// Proves, signs and stores the transactions of `proposal`. The proposal's network fee is
    /// checked against `max_fee_zats` first, before the spending key is derived: every spend
    /// path (payments and note splits) goes through here with the ceiling the guard accounted.
    /// The fee rule must have been created for the proposal's own target height, so the fee,
    /// the dust threshold and the builder all use one height (ADR-0038).
    fn build_proposal(
        &mut self,
        seed: &UnlockedSeed,
        proposal: &Proposal<StandardFeeRule, ReceivedNoteId>,
        max_fee_zats: u64,
    ) -> Result<Vec<BuiltTx>, WalletError> {
        ensure_fee_within(proposal_fee_zats(proposal)?, max_fee_zats)?;

        let params = self.network.params();
        let account_id = self.account()?;
        let account = self
            .db
            .get_account(account_id)
            .map_err(db_err)?
            .ok_or(WalletError::NoAccount)?;
        let derivation = account
            .source()
            .key_derivation()
            .ok_or(WalletError::NoAccount)?;

        // Derive the spending key only now, and drop it as soon as the build returns.
        let usk = UnifiedSpendingKey::from_seed(
            &params,
            seed.as_secret().expose_secret(),
            derivation.account_index(),
        )
        .map_err(|e| WalletError::Build(format!("key derivation: {e:?}")))?;
        let prover = LocalTxProver::bundled();
        let start = Instant::now();
        let txids = create_proposed_transactions::<
            _,
            _,
            std::convert::Infallible,
            _,
            std::convert::Infallible,
            _,
        >(
            &mut self.db,
            &params,
            &SystemClock,
            &mut UnwrapErr(SysRng),
            &prover,
            &prover,
            &SpendingKeys::from_unified_spending_key(usk),
            OvkPolicy::Sender,
            proposal,
            None,
        )
        .map_err(|e| WalletError::Build(e.to_string()))?;
        let prove_sign = start.elapsed();

        let mut built = Vec::new();
        for txid in txids.iter() {
            let tx = self
                .db
                .get_transaction(*txid)
                .map_err(db_err)?
                .ok_or(WalletError::Build("built tx missing from db".into()))?;
            let mut raw = Vec::new();
            tx.write(&mut raw)
                .map_err(|e| WalletError::Build(e.to_string()))?;
            built.push(BuiltTx {
                txid: tx.txid().to_string(),
                raw,
                prove_sign,
            });
        }
        Ok(built)
    }
}

/// The network fee of a proposal: the sum over its steps (one transaction each).
fn proposal_fee_zats<R, N>(proposal: &Proposal<R, N>) -> Result<u64, WalletError> {
    proposal
        .steps()
        .iter()
        .try_fold(Zatoshis::ZERO, |acc, step| {
            acc + step.balance().fee_required()
        })
        .map(Zatoshis::into_u64)
        .ok_or_else(|| WalletError::Proposal("fee overflow".into()))
}

/// Fails closed when a proposed fee is above the ceiling the guard accounted for.
fn ensure_fee_within(fee: u64, max: u64) -> Result<(), WalletError> {
    if fee > max {
        return Err(WalletError::FeeAboveCeiling { fee, max });
    }
    Ok(())
}

/// Builds the post-NU6.3 (Ironwood) proving key into zcash_primitives' process-wide cache.
/// Costs ~2 s once (results/README.md); afterwards every payment pays only the proof.
/// Blocking: call from `spawn_blocking`. Returns how long it took.
pub fn warm_proving_key() -> Duration {
    let start = Instant::now();
    let _ = zcash_primitives::transaction::builder::cached_orchard_proving_key(
        orchard::circuit::OrchardCircuitVersion::PostNu6_3,
    );
    start.elapsed()
}

/// Broadcasts a built transaction.
pub async fn broadcast(client: &mut Client, tx: &BuiltTx) -> Result<Duration, WalletError> {
    let start = Instant::now();
    let resp = client
        .send_transaction(service::RawTransaction {
            data: tx.raw.clone(),
            height: 0,
        })
        .await?
        .into_inner();
    if resp.error_code != 0 {
        return Err(WalletError::Broadcast {
            code: resp.error_code,
            message: resp.error_message,
        });
    }
    Ok(start.elapsed())
}

pub async fn latest_height(client: &mut Client) -> Result<u32, WalletError> {
    let h = client
        .get_latest_block(service::ChainSpec::default())
        .await?
        .into_inner()
        .height;
    u32::try_from(h).map_err(|_| WalletError::Sync("block height out of range".into()))
}

/// Creates the wallet DB owner-only (0600) before SQLite opens it, and tightens an existing
/// one, instead of relying on the process umask (a container has no UMask=). SQLite gives its
/// -wal/-shm files the main file's permissions.
fn restrict_db_file(path: &Path) -> Result<(), WalletError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(db_err)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(db_err)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn outgoing_at(
    path: &Path,
    since: u64,
    now_fallback: u64,
    expired: Expired,
) -> Result<Vec<OutgoingPayment>, WalletError> {
    let conn = read_only(path)?;
    let sql = match expired {
        Expired::Exclude => format!("{OUTGOING_SQL}{NOT_EXPIRED_SQL}"),
        Expired::Include => OUTGOING_SQL.to_string(),
    };
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
            ))
        })
        .map_err(db_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (to, value, fee, ts, txid) = row.map_err(db_err)?;
        let txid = txid
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(|b| TxId::from_bytes(b).to_string());
        let ts = ts
            .and_then(|t| u64::try_from(t).ok())
            .unwrap_or(now_fallback);
        if ts < since {
            continue;
        }
        let zats = u64::try_from(value).map_err(|_| db_err("negative output value"))?;
        out.push(OutgoingPayment {
            ts,
            to: to.unwrap_or_default(),
            zats,
            fee_zats: fee.and_then(|f| u64::try_from(f).ok()),
            txid,
        });
    }
    Ok(out)
}

fn chain_time_at(path: &Path) -> Result<Option<u64>, WalletError> {
    use rusqlite::OptionalExtension;
    let conn = read_only(path)?;
    let time: Option<i64> = conn
        .query_row(
            "SELECT time FROM blocks ORDER BY height DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    // A negative time is not a time: no chain view (the guard then refuses, fail closed).
    Ok(time.and_then(|t| u64::try_from(t).ok()))
}

/// Opens the wallet database at `path` read-only; a missing file is an error, never created.
fn read_only(path: &Path) -> Result<rusqlite::Connection, WalletError> {
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(db_err)
}

/// A read-only view of an existing wallet database, for the ledger export (ADR-0037): it
/// never creates, migrates or writes the database, unlike [`Wallet::open`]. A database that
/// does not exist, or whose schema the queries do not match, is an error (fail closed).
#[derive(Debug)]
pub struct WalletReader {
    path: PathBuf,
}

impl WalletReader {
    pub fn open(dir: &Path) -> Result<Self, WalletError> {
        let path = db_path(dir);
        read_only(&path)?;
        Ok(Self { path })
    }

    /// As [`Wallet::outgoing_since`].
    pub fn outgoing_since(
        &self,
        since: u64,
        now_fallback: u64,
        expired: Expired,
    ) -> Result<Vec<OutgoingPayment>, WalletError> {
        outgoing_at(&self.path, since, now_fallback, expired)
    }

    /// As [`Wallet::chain_time`].
    pub fn chain_time(&self) -> Result<Option<u64>, WalletError> {
        chain_time_at(&self.path)
    }

    /// As [`Wallet::database_id`], read with a plain query over the accounts table.
    pub fn database_id(&self) -> Result<Option<String>, WalletError> {
        let conn = read_only(&self.path)?;
        let mut stmt = conn.prepare("SELECT uuid FROM accounts").map_err(db_err)?;
        let ids = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        Ok(match ids.as_slice() {
            [id] => uuid_text(id),
            _ => None,
        })
    }
}

/// A 16-byte UUID in its hyphenated lower-case form; `None` for any other length.
fn uuid_text(bytes: &[u8]) -> Option<String> {
    let b: [u8; 16] = bytes.try_into().ok()?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        hex.get(0..8)?,
        hex.get(8..12)?,
        hex.get(12..16)?,
        hex.get(16..20)?,
        hex.get(20..32)?
    ))
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join(WALLET_DB_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lightwalletd that accepts the connection and never answers (not even the TLS
    /// handshake). Keeps every accepted socket open until the test ends.
    async fn silent_server() -> (String, tokio::task::JoinHandle<()>) {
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

    // A lightwalletd that never answers does not hold the caller forever: connecting ends with
    // an error once the connect deadline passes.
    #[tokio::test]
    async fn connecting_to_a_silent_lightwalletd_ends_at_the_deadline() {
        // tonic takes the process provider; with both ring and aws-lc compiled, rustls picks
        // none on its own. zenvoyd installs aws-lc-rs (ADR-0040); the test does the same.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (server, task) = silent_server().await;
        let deadlines = Deadlines {
            connect: Duration::from_millis(300),
            request: Duration::from_millis(300),
        };
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            Transport::Direct.connect_within(&server, deadlines),
        )
        .await
        .expect("connecting to a silent lightwalletd did not end");
        assert!(
            matches!(res, Err(WalletError::Timeout(_))),
            "{:?}",
            res.err()
        );
        task.abort();
    }

    /// Runs one TLS handshake from the wallet's own connector (`connect_direct_with` on
    /// `direct_tls_config`, adding only a test CA and a domain) to a server built on `provider`,
    /// passed explicitly and never installed (ADR-0040 item 4). Returns the group and the kind
    /// of handshake the server saw. The handshake is all that is needed; no gRPC is served.
    async fn lightwalletd_handshake_with(
        provider: rustls::crypto::CryptoProvider,
    ) -> (Option<rustls::NamedGroup>, Option<rustls::HandshakeKind>) {
        use std::sync::Arc;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zenvoy wallet test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca_issuer)
            .unwrap();

        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        // tonic requires HTTP/2 through ALPN.
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let conn = tls.get_ref().1;
                    let group = conn.negotiated_key_exchange_group().map(|g| g.name());
                    let _ = tx.send((group, conn.handshake_kind()));
                    // Hold the connection open until the test ends.
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            }
        });

        let tls = direct_tls_config()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca_cert.pem()))
            .domain_name("localhost");
        let client = connect_direct_with(
            &format!("https://127.0.0.1:{port}"),
            Deadlines::default(),
            tls,
        )
        .await
        .expect("the TLS handshake to the test server");
        let seen = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("the server saw no handshake")
            .expect("server task ended");
        drop(client);
        task.abort();
        seen
    }

    // #223: the lightwalletd channel, built by the wallet's own connector, offers the hybrid
    // group first on the process provider zenvoyd installs (aws-lc-rs, ADR-0040). The server
    // accepts both X25519MLKEM768 and X25519 and rustls takes the client's order, so a client
    // without the hybrid group, or with it second, gets X25519 with no retry.
    // Red-checked 2026-12-14: it fails (X25519) with `ring` as the process provider, and it
    // fails when `connect_direct_with` ignores the TLS settings it is given.
    #[tokio::test]
    async fn the_lightwalletd_channel_negotiates_the_hybrid_group() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
        ];
        // A full handshake: the client offered the hybrid key share first, with no retry.
        assert_eq!(
            lightwalletd_handshake_with(provider).await,
            (
                Some(rustls::NamedGroup::X25519MLKEM768),
                Some(rustls::HandshakeKind::Full)
            )
        );
    }

    /// #238: the scheme rule itself, for the URLs that must pass as well as those refused. An
    /// invalid URL is not echoed in the error (it could carry credentials).
    #[test]
    fn only_an_https_lightwalletd_url_passes_the_scheme_rule() {
        for ok in [
            "https://lwd.example:9067",
            "HTTPS://lwd.example",
            "https://abc.onion:443",
        ] {
            assert!(https_server(ok).is_ok(), "{ok}");
        }
        for refused in [
            "http://lwd.example",
            "http://abc.onion",
            "grpc://lwd.example",
            "ws://lwd.example",
            "lwd.example:9067",
        ] {
            assert!(
                matches!(https_server(refused), Err(WalletError::InsecureServer)),
                "{refused}"
            );
        }
        let err = https_server("https://user:secret@[bad")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("secret"), "{err}");
    }

    /// #238: a lightwalletd URL whose scheme is not `https` is refused before any connection,
    /// so no byte reaches the listener (tonic would otherwise speak plaintext to it). The check
    /// sits in `Transport::open` before either transport; only the direct one is driven here,
    /// as a Tor client cannot bootstrap offline.
    /// Red-checked 2026-12-15 with the scheme check disabled: with no provider installed (as in
    /// this test process) it panics in tonic's TLS setup; with a provider installed for the
    /// check, `http://` connects in plaintext and the test fails on "connected".
    #[tokio::test]
    async fn a_lightwalletd_url_that_is_not_https_is_refused_before_connecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let deadlines = Deadlines {
            connect: Duration::from_secs(2),
            request: Duration::from_secs(2),
        };
        for server in [
            format!("http://127.0.0.1:{port}"),
            format!("HTTP://127.0.0.1:{port}"),
            format!("grpc://127.0.0.1:{port}"),
            format!("127.0.0.1:{port}"),
        ] {
            let err = Transport::Direct
                .connect_within(&server, deadlines)
                .await
                .err()
                .unwrap_or_else(|| panic!("{server}: connected"));
            assert!(
                matches!(err, WalletError::InsecureServer),
                "{server}: {err:?}"
            );
            assert!(err.to_string().contains("https://"), "{err}");
        }
        let accepted = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(accepted.is_err(), "a connection reached the listener");
    }

    // #237: the other leg of I-207. A lightwalletd without ML-KEM (a ring-only server, the
    // provider passed and never installed, ADR-0040 item 4) still gets a connection, on X25519,
    // through the same connector.
    // Red-checked 2026-12-15: it fails when the server offers only secp256r1, and when
    // `connect_direct_with` ignores the TLS settings it is given.
    #[tokio::test]
    async fn the_lightwalletd_channel_falls_back_to_x25519_without_ml_kem() {
        // Only the group is asserted: whether rustls reaches X25519 with or without a
        // HelloRetryRequest is the library's choice, and either way the connection is X25519.
        // A client that lost ML-KEM still passes here; the hybrid test above catches that.
        let (group, _) =
            lightwalletd_handshake_with(rustls::crypto::ring::default_provider()).await;
        assert_eq!(group, Some(rustls::NamedGroup::X25519));
    }

    // The defaults are bounded, so a daemon that never sets them still gives up.
    #[test]
    fn the_default_deadlines_are_bounded() {
        let d = Deadlines::default();
        assert!(d.connect > Duration::ZERO && d.connect <= Duration::from_secs(120));
        assert!(d.request > Duration::ZERO && d.request <= Duration::from_secs(120));
    }

    /// #146: the bounds `zenvoyd` parses the note flags with are exactly what `new` accepts.
    #[test]
    fn note_split_bounds_are_what_new_accepts() {
        let (min_n, max_n) = NoteSplit::TARGET_NOTES_BOUNDS;
        let (min_z, max_z) = NoteSplit::MIN_NOTE_ZATS_BOUNDS;
        let n = |v: u64| usize::try_from(v).unwrap();
        assert!(NoteSplit::new(n(min_n), min_z).is_ok());
        assert!(NoteSplit::new(n(max_n), max_z).is_ok());
        assert!(NoteSplit::new(n(min_n) - 1, min_z).is_err());
        assert!(NoteSplit::new(n(min_n), max_z + 1).is_err());
        assert!(NoteSplit::new(n(max_n) + 1, min_z).is_err());
        assert_eq!(min_z, 0);
    }

    /// #146: the note count has a real maximum, 1,000, enforced by `new` itself, so
    /// the change of every payment is shaped with a bounded count (the split countdown walks
    /// down one by one; huge counts overflow the fee).
    #[test]
    fn note_split_refuses_more_than_max_target_notes() {
        assert_eq!(NoteSplit::MAX_TARGET_NOTES, 1_000);
        assert_eq!(NoteSplit::TARGET_NOTES_BOUNDS, (1, 1_000));
        assert!(NoteSplit::new(1_000, 1_000_000).is_ok());
        assert!(matches!(
            NoteSplit::new(1_001, 1_000_000),
            Err(WalletError::InvalidSplit(_))
        ));
        assert!(NoteSplit::new(usize::MAX, 0).is_err());
    }

    #[test]
    fn network_parsing_requires_explicit_name() {
        assert_eq!(
            "testnet".parse::<NetworkKind>().unwrap(),
            NetworkKind::Testnet
        );
        assert_eq!(
            "mainnet".parse::<NetworkKind>().unwrap(),
            NetworkKind::Mainnet
        );
        assert!("".parse::<NetworkKind>().is_err());
        assert!("prod".parse::<NetworkKind>().is_err());
    }

    #[test]
    fn note_split_rejects_zero_notes() {
        assert!(matches!(
            NoteSplit::new(0, 1_000),
            Err(WalletError::InvalidSplit(_))
        ));
        assert!(NoteSplit::new(4, 1_000_000).is_ok());
    }

    fn test_seed(dir: &Path) -> UnlockedSeed {
        zenvoy_keystore::create(
            &dir.join("keystore.age"),
            &zenvoy_keystore::Passphrase::new("test passphrase 123".into()),
        )
        .unwrap()
    }

    fn usk(seed: &UnlockedSeed) -> UnifiedSpendingKey {
        usk_on(NetworkKind::Testnet, seed)
    }

    fn usk_on(network: NetworkKind, seed: &UnlockedSeed) -> UnifiedSpendingKey {
        UnifiedSpendingKey::from_seed(
            &network.params(),
            seed.as_secret().expose_secret(),
            zip32::AccountId::ZERO,
        )
        .unwrap()
    }

    #[test]
    fn transparent_and_sapling_only_recipients_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        use zcash_address::ToAddress;
        let net = zcash_protocol::consensus::NetworkType::Test;
        let sapling_bytes = usk(&seed).sapling().unwrap().default_address().1.to_bytes();
        let sapling_only = zcash_address::ZcashAddress::from_sapling(net, sapling_bytes).encode();
        let transparent =
            zcash_address::ZcashAddress::from_transparent_p2pkh(net, [7u8; 20]).encode();
        let split = NoteSplit::new(1, 1_000).unwrap();
        for to in [&sapling_only, &transparent] {
            assert!(
                matches!(
                    w.build_payment(&seed, to, 1_000, None, split, 20_000),
                    Err(WalletError::UnshieldedRecipient)
                ),
                "{to} must be refused"
            );
        }
        assert!(matches!(
            w.build_payment(&seed, "not-an-address", 1_000, None, split, 20_000),
            Err(WalletError::InvalidAddress)
        ));
    }

    /// #211: a Revision 2 Unified Address whose only receiver is a ZIP 273 post-quantum P2SH
    /// item decodes (zcash_address 0.15), but it has no Orchard receiver, so the payee rule
    /// refuses it as unshielded.
    #[test]
    fn a_ua_with_only_a_pq_p2sh_receiver_is_refused() {
        use zcash_address::unified::{self, Encoding};
        let net = zcash_protocol::consensus::NetworkType::Test;
        let pq = unified::Receiver::PqP2sh(unified::PqP2shReceiver::from_parts(
            unified::PqScheme::BONSAI,
            [9u8; 32],
        ));
        let ua =
            unified::Address::try_from_items(unified::Revision::R2, vec![unified::Uitem::Data(pq)])
                .unwrap();
        let encoded = ua.encode(&net);
        let refused = ensure_ironwood_recipient(NetworkKind::Testnet, &encoded);
        assert!(
            matches!(refused, Err(WalletError::UnshieldedRecipient)),
            "{encoded}: {refused:?}"
        );
    }

    /// A one-step proposal paying `value` to a fresh address of the test seed, funded by one
    /// transparent input, with exactly `fee` as the network fee and no change. It targets height
    /// 2.
    fn proposal_with_fee(
        seed: &UnlockedSeed,
        value: u64,
        fee: u64,
    ) -> Proposal<StandardFeeRule, ReceivedNoteId> {
        use std::collections::BTreeMap;
        use zcash_client_backend::{fees::TransactionBalance, wallet::WalletTransparentOutput};
        use zcash_protocol::{consensus::BlockHeight, PoolType};
        use zcash_transparent::{
            address::TransparentAddress,
            bundle::{OutPoint, TxOut},
        };
        let params = NetworkKind::Testnet.params();
        let (ua, _) = usk(seed)
            .to_unified_full_viewing_key()
            .default_address(UnifiedAddressRequest::ORCHARD)
            .unwrap();
        let to = ZcashAddress::from_str(&ua.encode(&params)).unwrap();
        let request = TransactionRequest::new(vec![Payment::without_memo(
            to,
            Zatoshis::from_u64(value).unwrap(),
        )])
        .unwrap();
        let input = WalletTransparentOutput::from_parts(
            OutPoint::new([9u8; 32], 0),
            TxOut::new(
                Zatoshis::from_u64(value + fee).unwrap(),
                TransparentAddress::PublicKeyHash([7u8; 20]).script().into(),
            ),
            Some(BlockHeight::from_u32(1)),
            None,
            None,
            None,
        )
        .unwrap();
        Proposal::single_step(
            request,
            BTreeMap::from([(0usize, PoolType::IRONWOOD)]),
            vec![input],
            None,
            BlockHeight::from_u32(1),
            TransactionBalance::new(vec![], Zatoshis::from_u64(fee).unwrap()).unwrap(),
            StandardFeeRule::Zip317,
            TargetHeight::from(BlockHeight::from_u32(2)),
            ConfirmationsPolicy::default(),
            false,
            true,
        )
        .unwrap()
    }

    /// The fee check sits inside the build path that every payment and note split takes: a
    /// proposal above the ceiling is refused with the typed error before any key is derived or
    /// anything is proven (the wallet in this test has no account, so any later step would fail
    /// differently).
    #[test]
    fn building_a_proposal_above_the_fee_ceiling_is_refused_before_anything_else() {
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let proposal = proposal_with_fee(&seed, 1_000, 25_000);
        assert_eq!(proposal_fee_zats(&proposal).unwrap(), 25_000);
        assert!(matches!(
            w.build_proposal(&seed, &proposal, 24_999),
            Err(WalletError::FeeAboveCeiling {
                fee: 25_000,
                max: 24_999
            })
        ));
        // At the ceiling the check passes and the build goes on, to fail later for want of
        // an account: the error is not the fee error.
        assert!(matches!(
            w.build_proposal(&seed, &proposal, 25_000),
            Err(WalletError::NoAccount)
        ));
    }

    #[test]
    fn a_fee_above_the_ceiling_is_refused_and_the_ceiling_itself_is_allowed() {
        assert!(ensure_fee_within(10_000, 20_000).is_ok());
        assert!(ensure_fee_within(20_000, 20_000).is_ok());
        assert!(matches!(
            ensure_fee_within(20_001, 20_000),
            Err(WalletError::FeeAboveCeiling {
                fee: 20_001,
                max: 20_000
            })
        ));
    }

    #[test]
    fn birthdays_are_bucketed_below_the_reorg_margin() {
        assert_eq!(coarse_birthday(4_609_100), 4_600_000);
        assert_eq!(coarse_birthday(4_600_100), 4_600_000);
        assert_eq!(
            coarse_birthday(4_600_099),
            4_590_000,
            "reorg margin crosses a boundary"
        );
        assert_eq!(coarse_birthday(50), 1);
        for tip in [10_100u32, 123_456, 4_609_058, u32::MAX] {
            let b = coarse_birthday(tip);
            assert!(b <= tip.saturating_sub(100) && b.is_multiple_of(BIRTHDAY_BUCKET_BLOCKS));
        }
    }

    #[cfg(unix)]
    #[test]
    fn wallet_db_is_owner_only_regardless_of_umask() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(WALLET_DB_FILE);
        // An existing DB created world-readable (pre-fix behaviour) is tightened on open.
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(Wallet::open(dir.path(), NetworkKind::Testnet).unwrap());
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        // A fresh DB is created owner-only.
        let fresh = tempfile::tempdir().unwrap();
        drop(Wallet::open(fresh.path(), NetworkKind::Testnet).unwrap());
        for entry in std::fs::read_dir(fresh.path()).unwrap() {
            let p = entry.unwrap().path();
            assert_eq!(
                mode(&p) & 0o077,
                0,
                "{} is group/world accessible",
                p.display()
            );
        }
    }

    /// ADR-0031: the chain view is the time of the highest scanned block, `None` before any.
    #[test]
    fn the_chain_view_is_the_time_of_the_highest_scanned_block() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        assert_eq!(w.chain_time().unwrap(), None);
        let conn = rusqlite::Connection::open(db_path(dir.path())).unwrap();
        // Out of order, and with a time that does not grow with the height: the height decides.
        for (height, time) in [(4_600_002u32, 1_800_000_100i64), (4_600_001, 1_800_000_200)] {
            conn.execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree, sapling_commitment_tree_size,
                                    orchard_commitment_tree_size, ironwood_commitment_tree_size,
                                    sapling_output_count, orchard_action_count,
                                    ironwood_action_count)
                 VALUES (?1, ?2, ?3, x'00', 0, 0, 0, 0, 0, 0)",
                rusqlite::params![height, [height as u8; 32].to_vec(), time],
            )
            .unwrap();
        }
        assert_eq!(w.chain_time().unwrap(), Some(1_800_000_100));
    }

    /// A negative block time is not a time: no chain view (never an unbounded one).
    #[test]
    fn a_negative_block_time_is_no_chain_view() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let conn = rusqlite::Connection::open(db_path(dir.path())).unwrap();
        conn.execute(
            "INSERT INTO blocks (height, hash, time, sapling_tree, sapling_commitment_tree_size,
                                orchard_commitment_tree_size, ironwood_commitment_tree_size,
                                sapling_output_count, orchard_action_count,
                                ironwood_action_count)
             VALUES (?1, ?2, ?3, x'00', 0, 0, 0, 0, 0, 0)",
            rusqlite::params![4_600_001u32, [1u8; 32].to_vec(), -1i64],
        )
        .unwrap();
        assert_eq!(w.chain_time().unwrap(), None);
    }

    #[test]
    fn outgoing_query_matches_the_migrated_schema() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        assert_eq!(w.outgoing_since(0, 1, Expired::Exclude).unwrap(), vec![]);
        assert_eq!(w.outgoing_since(0, 1, Expired::Include).unwrap(), vec![]);
    }

    /// The outgoing read returns the transaction's recorded fee next to each external output,
    /// and `None` when the wallet recorded none (the daemon then counts the policy ceiling).
    #[test]
    fn outgoing_payments_carry_the_fee_the_wallet_recorded() {
        use zcash_client_backend::data_api::chain::ChainState;
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                zcash_protocol::consensus::BlockHeight::from_u32(4_600_000),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        w.db.create_account("t", seed.as_secret(), &birthday, None)
            .unwrap();
        let conn = rusqlite::Connection::open(db_path(dir.path())).unwrap();
        let account_id: i64 = conn
            .query_row("SELECT id FROM accounts", [], |r| r.get(0))
            .unwrap();
        for (n, fee) in [(1i64, Some(10_000i64)), (2, None)] {
            conn.execute(
                "INSERT INTO transactions (id_tx, txid, created, fee, expiry_height, min_observed_height)
                 VALUES (?1, ?2, '2026-11-17 10:00:00', ?3, 5000000, 1)",
                rusqlite::params![n, vec![n as u8; 32], fee],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sent_notes (transaction_id, output_pool, output_index,
                                         from_account_id, to_address, value)
                 VALUES (?1, 3, 0, ?2, ?3, ?4)",
                rusqlite::params![n, account_id, format!("utest1payee{n}"), 1_000 * n],
            )
            .unwrap();
        }
        // Both variants of the query (budget accounting and reconciliation) carry the fee and
        // the txid, so no reader of `OUTGOING_SQL` sees a payment without them.
        for expired in [Expired::Exclude, Expired::Include] {
            let mut got = w.outgoing_since(0, 1, expired).unwrap();
            got.sort_by_key(|p| p.zats);
            assert_eq!(got.len(), 2, "{expired:?}");
            assert_eq!((got[0].zats, got[0].fee_zats), (1_000, Some(10_000)));
            assert_eq!((got[1].zats, got[1].fee_zats), (2_000, None));
            for (p, n) in got.iter().zip([1u8, 2]) {
                assert_eq!(p.txid, Some(TxId::from_bytes([n; 32]).to_string()));
            }
        }
    }

    #[test]
    fn spending_keys_and_seed_never_reach_the_wallet_db() {
        use zcash_client_backend::data_api::chain::ChainState;
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        {
            let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
            let birthday = AccountBirthday::from_parts(
                ChainState::empty(
                    zcash_protocol::consensus::BlockHeight::from_u32(4_600_000),
                    zcash_primitives::block::BlockHash([0u8; 32]),
                ),
                None,
            );
            w.db.create_account("t", seed.as_secret(), &birthday, None)
                .unwrap();
            assert!(w.has_account().unwrap());
            let _ = w.next_address().unwrap();
        }
        let k = usk(&seed);
        let secrets: Vec<(&str, Vec<u8>)> = vec![
            ("seed", seed.as_secret().expose_secret().clone()),
            (
                "orchard spending key",
                k.orchard().unwrap().to_bytes().to_vec(),
            ),
            (
                "sapling extended spending key",
                k.sapling().unwrap().to_bytes().to_vec(),
            ),
        ];
        let mut scanned = 0;
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.starts_with(WALLET_DB_FILE) {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            scanned += bytes.len();
            for (label, secret) in &secrets {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_slice()),
                    "{label} found in {name}"
                );
            }
        }
        assert!(scanned > 0, "wallet DB files were scanned");
    }

    // ADR-0032: the identity stays with one database file and is never derived from the
    // seed, so a database recreated from the same seed is told apart from the earlier one.
    #[test]
    fn a_database_recreated_from_the_same_seed_has_another_identity() {
        use zcash_client_backend::data_api::chain::ChainState;
        let keys = tempfile::tempdir().unwrap();
        let seed = test_seed(keys.path());
        let birthday = || {
            AccountBirthday::from_parts(
                ChainState::empty(
                    zcash_protocol::consensus::BlockHeight::from_u32(4_600_000),
                    zcash_primitives::block::BlockHash([0u8; 32]),
                ),
                None,
            )
        };
        let first = tempfile::tempdir().unwrap();
        let id = {
            let mut w = Wallet::open(first.path(), NetworkKind::Testnet).unwrap();
            assert_eq!(w.database_id().unwrap(), None, "no account, nothing shown");
            w.db.create_account("t", seed.as_secret(), &birthday(), None)
                .unwrap();
            w.database_id().unwrap().unwrap()
        };
        let reopened = Wallet::open(first.path(), NetworkKind::Testnet).unwrap();
        assert_eq!(
            reopened.database_id().unwrap().as_deref(),
            Some(id.as_str())
        );

        let second = tempfile::tempdir().unwrap();
        let mut w = Wallet::open(second.path(), NetworkKind::Testnet).unwrap();
        w.db.create_account("t", seed.as_secret(), &birthday(), None)
            .unwrap();
        let other = w.database_id().unwrap().unwrap();
        assert_ne!(other, id, "same seed, same birthday, another database");
    }

    // ADR-0032 decision 2: a database with more than one account shows no identity.
    #[test]
    fn a_database_with_several_accounts_shows_no_identity() {
        use zcash_client_backend::data_api::chain::ChainState;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                zcash_protocol::consensus::BlockHeight::from_u32(4_600_000),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        let (k1, k2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (s1, s2) = (test_seed(k1.path()), test_seed(k2.path()));
        let dir = tempfile::tempdir().unwrap();
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        w.db.create_account("a", s1.as_secret(), &birthday, None)
            .unwrap();
        assert!(w.database_id().unwrap().is_some());
        w.db.create_account("b", s2.as_secret(), &birthday, None)
            .unwrap();
        assert_eq!(w.database_id().unwrap(), None);
        assert!(w.has_account().unwrap());
    }

    // ADR-0037: the export's reader shows the same identity as the wallet, and never creates,
    // migrates or writes the database.
    #[test]
    fn the_read_only_reader_shows_the_wallet_identity_and_writes_nothing() {
        use zcash_client_backend::data_api::chain::ChainState;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                zcash_protocol::consensus::BlockHeight::from_u32(4_600_000),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        let missing = tempfile::tempdir().unwrap();
        assert!(WalletReader::open(missing.path()).is_err());
        assert!(
            !db_path(missing.path()).exists(),
            "a missing database is never created"
        );

        let (k1, k2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (s1, s2) = (test_seed(k1.path()), test_seed(k2.path()));
        let dir = tempfile::tempdir().unwrap();
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let reader = WalletReader::open(dir.path()).unwrap();
        assert_eq!(reader.database_id().unwrap(), None, "no account");
        w.db.create_account("a", s1.as_secret(), &birthday, None)
            .unwrap();
        w.fixture_scanned_block(4_600_010, 1_800_000_000).unwrap();
        let id = w.database_id().unwrap();
        assert!(id.is_some());
        drop(w);
        let before = std::fs::read(db_path(dir.path())).unwrap();
        let reader = WalletReader::open(dir.path()).unwrap();
        assert_eq!(reader.database_id().unwrap(), id);
        assert_eq!(reader.chain_time().unwrap(), Some(1_800_000_000));
        assert!(reader
            .outgoing_since(0, 1, Expired::Include)
            .unwrap()
            .is_empty());
        drop(reader);
        assert_eq!(
            std::fs::read(db_path(dir.path())).unwrap(),
            before,
            "the database is byte-identical after reading"
        );

        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        w.db.create_account("b", s2.as_secret(), &birthday, None)
            .unwrap();
        assert_eq!(
            WalletReader::open(dir.path())
                .unwrap()
                .database_id()
                .unwrap(),
            None,
            "several accounts show no identity, as the wallet does"
        );
    }

    #[test]
    fn fresh_wallet_db_has_no_account() {
        let dir = tempfile::tempdir().unwrap();
        let w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        assert!(!w.has_account().unwrap());
        assert!(matches!(
            w.status(Zatoshis::ZERO),
            Err(WalletError::NotSynced | WalletError::NoAccount)
        ));
    }

    #[test]
    fn built_tx_debug_does_not_dump_raw_bytes() {
        let tx = BuiltTx {
            txid: "ab".into(),
            raw: vec![0xde, 0xad, 0xbe, 0xef],
            prove_sign: Duration::from_millis(5),
        };
        let s = format!("{tx:?}");
        assert!(s.contains("bytes: 4") && !s.contains("222"));
    }

    // ---- Wallet::status: spendable-note selection (#49) ----

    const TIP: u32 = 4_600_200;
    const MIN_NOTE: u64 = 1_000_000;

    /// A synced-looking wallet database built offline: one account, a scan queue up to `TIP`, a
    /// checkpoint 3 blocks behind the tip (the anchor of the default confirmations policy), and
    /// Ironwood notes written straight into the tables `Wallet::status` reads. The rows follow
    /// the schema of zcash_client_sqlite 0.24 (a bump of that crate may require updating them).
    /// `notes` is `(mined_height, value, settled, rho)` for each note: a settled note gets the
    /// tip as its `witness_settled_height` (every block from its own through the tip scanned),
    /// an unsettled one none.
    fn status_fixture(dir: &Path, notes: &[(u32, u64, bool, [u8; 32])]) -> Wallet {
        wallet_fixture(dir, NetworkKind::Testnet, TIP, notes)
    }

    /// [`status_fixture`] on `network` with its chain tip at `tip`: the birthday is 200 blocks
    /// below the tip and the scan queue covers the blocks above it.
    fn wallet_fixture(
        dir: &Path,
        network: NetworkKind,
        tip: u32,
        notes: &[(u32, u64, bool, [u8; 32])],
    ) -> Wallet {
        use zcash_client_backend::data_api::chain::ChainState;
        let seed = test_seed(dir);
        let mut w = Wallet::open(dir, network).unwrap();
        let birthday_height = tip - 200;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                consensus::BlockHeight::from_u32(birthday_height),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        w.db.create_account("fixture", seed.as_secret(), &birthday, None)
            .unwrap();
        let fvk = orchard::keys::FullViewingKey::from(usk_on(network, &seed).orchard().unwrap());
        let diversifier = fvk
            .address_at(0u32, orchard::keys::Scope::External)
            .diversifier()
            .as_array()
            .to_vec();
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let account_id: i64 = conn
            .query_row("SELECT id FROM accounts", [], |r| r.get(0))
            .unwrap();
        conn.execute(
            "INSERT INTO scan_queue (block_range_start, block_range_end, priority)
             VALUES (?1, ?2, 10)",
            [birthday_height + 1, tip + 1],
        )
        .unwrap();
        // Anchor: the newest checkpoint at or below target (TIP + 1) minus the confirmations of the
        // policy. Checkpoints at TIP - 2, TIP - 1 and TIP put the anchor at TIP - 2 under the
        // default policy (3 confirmations) and at TIP under a 1-confirmation policy, so a test can
        // tell the two policies apart.
        for table in [
            "sapling_tree_checkpoints",
            "orchard_tree_checkpoints",
            "ironwood_tree_checkpoints",
        ] {
            for height in [tip - 2, tip - 1, tip] {
                conn.execute(
                    &format!("INSERT INTO {table} (checkpoint_id, position) VALUES (?1, NULL)"),
                    [height],
                )
                .unwrap();
            }
        }
        let mut heights: Vec<u32> = notes.iter().map(|n| n.0).collect();
        heights.sort_unstable();
        heights.dedup();
        for h in &heights {
            conn.execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree, sapling_commitment_tree_size,
                                    orchard_commitment_tree_size, ironwood_commitment_tree_size,
                                    sapling_output_count, orchard_action_count,
                                    ironwood_action_count)
                 VALUES (?1, ?2, 0, x'00', 0, 0, 0, 0, 0, 0)",
                rusqlite::params![h, [*h as u8; 32].to_vec()],
            )
            .unwrap();
        }
        for (i, (height, value, stabilized, rho)) in notes.iter().enumerate() {
            let id = i as i64 + 1;
            conn.execute(
                "INSERT INTO transactions (id_tx, txid, block, mined_height, min_observed_height)
                 VALUES (?1, ?2, ?3, ?3, 1)",
                rusqlite::params![id, [id as u8; 32].to_vec(), height],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ironwood_received_notes
                    (id, transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                     nf, is_change, commitment_tree_position, recipient_key_scope,
                     witness_settled_height, note_version)
                 VALUES (?1, ?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?1, 0, ?8, 3)",
                rusqlite::params![
                    id,
                    account_id,
                    diversifier,
                    *value as i64,
                    rho.to_vec(),
                    [7u8; 32].to_vec(),
                    [id as u8; 32].to_vec(),
                    stabilized.then_some(tip)
                ],
            )
            .unwrap();
        }
        w
    }

    /// Adds a confirmed, stabilized Orchard (pre-Ironwood, note version 2) note of `value` zats
    /// at `height` to a [`wallet_fixture`] wallet, on its own transaction `id_tx`.
    fn add_orchard_note(w: &Wallet, id_tx: i64, height: u32, value: u64, rho: [u8; 32]) {
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let (account_id, diversifier): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT account_id, diversifier FROM ironwood_received_notes LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO blocks (height, hash, time, sapling_tree,
                 sapling_commitment_tree_size, orchard_commitment_tree_size,
                 ironwood_commitment_tree_size, sapling_output_count, orchard_action_count,
                 ironwood_action_count)
             VALUES (?1, ?2, 0, x'00', 0, 0, 0, 0, 0, 0)",
            rusqlite::params![height, [height as u8; 32].to_vec()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, block, mined_height, min_observed_height)
             VALUES (?1, ?2, ?3, ?3, 1)",
            rusqlite::params![id_tx, [id_tx as u8; 32].to_vec(), height],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchard_received_notes
                (id, transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                 nf, is_change, commitment_tree_position, recipient_key_scope,
                 witness_settled_height, note_version)
             VALUES (?1, ?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?1, 0, ?8, 2)",
            rusqlite::params![
                id_tx,
                account_id,
                diversifier,
                value as i64,
                rho.to_vec(),
                [9u8; 32].to_vec(),
                [id_tx as u8 ^ 0xff; 32].to_vec(),
                height,
            ],
        )
        .unwrap();
    }

    /// A wallet with one funded note and one payment to `outside` (73,519 zats, built 10
    /// minutes before `SENDS_NOW`), mined in a scanned block with header time `tip_time` less
    /// the block spacing. The sent rows are written as the build path stores them (Ironwood,
    /// pool 4, output 0, no receiving account); the block is scanned by the library.
    fn wallet_with_a_mined_payment(dir: &Path, tip_time: u64) -> (Wallet, String, [u8; 32]) {
        use zcash_client_backend::proto::compact_formats::CompactTx;
        let seed = test_seed(dir);
        let mut w = Wallet::open(dir, NetworkKind::Testnet).unwrap();
        let outside = fixture_payee_ua(NetworkKind::Testnet, ExtraReceiver::Sapling).unwrap();
        let txid = [0xab; 32];
        w.fixture_funded_account_served(&seed, &[5_000_000], tip_time, |w, own| {
            let conn = rusqlite::Connection::open(&w.path).map_err(db_err)?;
            let account_id: i64 = conn
                .query_row("SELECT id FROM accounts", [], |r| r.get(0))
                .map_err(db_err)?;
            conn.execute(
                "INSERT INTO transactions (txid, created, fee, expiry_height, min_observed_height)
                 VALUES (?1, datetime(?2, 'unixepoch'), 2000, 5000000, 1)",
                rusqlite::params![txid.to_vec(), (SENDS_NOW - 600) as i64],
            )
            .map_err(db_err)?;
            conn.execute(
                "INSERT INTO sent_notes (transaction_id, output_pool, output_index,
                                         from_account_id, to_address, value)
                 VALUES (?1, 4, 0, ?2, ?3, 73519)",
                rusqlite::params![conn.last_insert_rowid(), account_id, outside],
            )
            .map_err(db_err)?;
            Ok(vec![CompactTx {
                index: 1,
                txid: txid.to_vec(),
                ironwood_actions: vec![funded_fixture::ironwood_action(200, own, 1)?],
                ..Default::default()
            }])
        })
        .unwrap();
        (w, outside, txid)
    }

    /// A payment the wallet built is reported as outgoing from the row written when it was
    /// built, in the budget view and in the export view; what a scan later stores for that
    /// transaction does not change it. The stored note is asserted, so the test cannot pass
    /// on a block the scan ignored.
    #[test]
    fn a_payment_stays_outgoing_whatever_a_scanned_block_says_about_its_output() {
        let dir = tempfile::tempdir().unwrap();
        let (w, outside, txid) = wallet_with_a_mined_payment(dir.path(), SENDS_NOW);

        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let (stored, mined): (i64, Option<i64>) = conn
            .query_row(
                "SELECT COUNT(*), MAX(t.mined_height)
                 FROM ironwood_received_notes r JOIN transactions t ON t.id_tx = r.transaction_id
                 WHERE t.txid = ?1 AND r.action_index = 0",
                [txid.to_vec()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            stored, 1,
            "the scan stored the served note at the payment's output"
        );
        assert!(
            mined.is_some(),
            "the scan marked the payment's transaction mined"
        );

        for expired in [Expired::Exclude, Expired::Include] {
            let out = w.outgoing_since(0, SENDS_NOW, expired).unwrap();
            let paid: Vec<(&str, u64)> = out.iter().map(|o| (o.to.as_str(), o.zats)).collect();
            assert_eq!(paid, [(outside.as_str(), 73_519)], "{expired:?}");
        }
    }

    /// The time of a payment the wallet built is never earlier than the time the wallet
    /// recorded when it built it: the payment's time is the later of the build time and the
    /// block time, with the block time on either side of the build time.
    #[test]
    fn a_mined_payment_is_never_dated_before_the_time_the_wallet_built_it() {
        let built = SENDS_NOW - 600;
        let dir = tempfile::tempdir().unwrap();
        let (w, _, _) = wallet_with_a_mined_payment(dir.path(), SENDS_NOW - 3 * 86_400);
        let mined: Option<i64> = rusqlite::Connection::open(&w.path)
            .unwrap()
            .query_row(
                "SELECT b.time FROM transactions t JOIN blocks b ON b.height = t.mined_height
                 WHERE t.txid = ?1",
                [[0xab_u8; 32].to_vec()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            mined.is_some_and(|t| (t as u64) < SENDS_NOW - 86_400),
            "the payment is mined in a block dated before the window: {mined:?}"
        );
        for expired in [Expired::Exclude, Expired::Include] {
            let out = w
                .outgoing_since(SENDS_NOW - 86_400, SENDS_NOW, expired)
                .unwrap();
            let paid: Vec<(u64, u64)> = out.iter().map(|o| (o.ts, o.zats)).collect();
            assert_eq!(paid, [(built, 73_519)], "{expired:?}");
        }

        let dir = tempfile::tempdir().unwrap();
        let (w, _, _) = wallet_with_a_mined_payment(dir.path(), SENDS_NOW);
        let out = w.outgoing_since(0, SENDS_NOW, Expired::Exclude).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].ts > built && out[0].ts <= SENDS_NOW, "{}", out[0].ts);
    }

    /// A note split stays out of the outgoing query after it is mined. Built and stored by
    /// the real build path, then scanned by the library in a block that carries the split's
    /// txid (with a note to the wallet's own address, not the split's real actions): the
    /// transaction is mined and its sent row is still the one the build wrote.
    #[test]
    fn a_split_built_and_then_mined_is_not_an_outgoing_payment() {
        use zcash_client_backend::proto::compact_formats::CompactTx;
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let notes = [5_000_000];
        w.fixture_funded_account(&seed, &notes, SENDS_NOW).unwrap();
        let split = NoteSplit::new(4, 1_000_000).unwrap();
        assert_eq!(w.build_split(&seed, split, 25_000).unwrap().len(), 1);
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let txid: Vec<u8> = conn
            .query_row(
                "SELECT txid FROM transactions WHERE created IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        w.fixture_next_block(&notes, SENDS_NOW + 25, |own| {
            Ok(vec![CompactTx {
                index: 1,
                txid: txid.clone(),
                ironwood_actions: vec![funded_fixture::ironwood_action(200, own, 1)?],
                ..Default::default()
            }])
        })
        .unwrap();

        // (sent rows without a receiving account, mined height)
        let (sent, mined): (i64, Option<i64>) = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM sent_notes s
                         WHERE s.transaction_id = t.id_tx AND s.to_account_id IS NULL),
                        t.mined_height
                 FROM transactions t WHERE t.txid = ?1",
                [txid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(sent, 1, "the split's own output is still a sent row");
        assert!(mined.is_some(), "the scan marked the split mined");
        for expired in [Expired::Exclude, Expired::Include] {
            assert_eq!(w.outgoing_since(0, SENDS_NOW, expired).unwrap(), vec![]);
        }
    }

    /// #267: a note split pays the wallet's own address. Built and stored by the real build
    /// path (propose, prove, sign, store) and not yet mined, it is not a payment to someone
    /// else: the wallet database records it as a sent output with no receiving account, and
    /// the outgoing query knows the address as its own.
    /// Also the tripwire for the text match: the string the library records for the split's
    /// output is the string it stored for the address. Two splits wait at once, each paid to
    /// an address of its own, so the rule cannot be "the latest address".
    #[test]
    fn a_split_built_and_not_mined_is_not_an_outgoing_payment() {
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        w.fixture_funded_account(&seed, &[5_000_000, 5_000_000], SENDS_NOW)
            .unwrap();
        let split = NoteSplit::new(4, 1_000_000).unwrap();
        for _ in 0..2 {
            assert_eq!(w.build_split(&seed, split, 25_000).unwrap().len(), 1);
        }

        // What the library stored: each split's own output as a sent row without a receiving
        // account, in a transaction that is not mined.
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        // (value, receiving account, mined height, transaction, address)
        type Stored = (i64, Option<i64>, Option<i64>, i64, String);
        let stored: Vec<Stored> = conn
            .prepare(
                "SELECT s.value, s.to_account_id, t.mined_height, s.transaction_id, s.to_address
                 FROM sent_notes s JOIN transactions t ON t.id_tx = s.transaction_id
                 WHERE s.to_account_id IS NULL",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(stored.len(), 2);
        for row in &stored {
            assert_eq!((row.0, row.1, row.2), (1_000, None, None));
        }
        assert_ne!(stored[0].3, stored[1].3, "two transactions");
        assert_ne!(stored[0].4, stored[1].4, "two own addresses");
        drop(conn);

        for expired in [Expired::Exclude, Expired::Include] {
            assert_eq!(w.outgoing_since(0, SENDS_NOW, expired).unwrap(), vec![]);
        }
        // After a restart, and through the export's read-only view.
        drop(w);
        let reopened = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        assert_eq!(
            reopened
                .outgoing_since(0, SENDS_NOW, Expired::Include)
                .unwrap(),
            vec![]
        );
        let reader = WalletReader::open(dir.path()).unwrap();
        assert_eq!(
            reader
                .outgoing_since(0, SENDS_NOW, Expired::Include)
                .unwrap(),
            vec![]
        );

        // Only an address derived from the account's own key makes an output own: with the
        // rows marked as imported (a negative key scope) the same output is reported.
        let conn = rusqlite::Connection::open(dir.path().join(WALLET_DB_FILE)).unwrap();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON; UPDATE addresses SET key_scope = -1;",
        )
        .unwrap();
        drop(conn);
        let listed = reader
            .outgoing_since(0, SENDS_NOW, Expired::Include)
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|p| p.zats == 1_000));
    }

    /// #267, the other side: while a split waits for its block, every output to someone else
    /// is still reported: a payment in a transaction of its own, an outside output inside the
    /// split's own transaction, and an output the database holds no address for. Only the
    /// split's output to the wallet's own address is left out. This is the only test that
    /// fails when the own-address rule is widened: to the whole transaction (the 41,000 row),
    /// to an output with no address (42,000), to a compare that ignores letter case (43,000)
    /// or to a prefix compare (44,000). The rows after those are look-alikes: the own address
    /// with a space before or after it or with its last character cut, an empty address, and
    /// an outside output of the split's own amount. At the end the split expires unmined: it
    /// leaves the budget view with the rest of its transaction and the export view is the same.
    #[test]
    fn an_outside_payment_is_still_outgoing_while_a_split_waits() {
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        w.fixture_funded_account(&seed, &[5_000_000], SENDS_NOW)
            .unwrap();
        w.build_split(&seed, NoteSplit::new(4, 1_000_000).unwrap(), 25_000)
            .unwrap();
        let outside = fixture_payee_ua(NetworkKind::Testnet, ExtraReceiver::Sapling).unwrap();
        w.fixture_record_payment(&FixturePayment {
            to: outside.clone(),
            zats: 73_519,
            fee_zats: Some(2_000),
            txid: [0xcd; 32],
            created_unix: SENDS_NOW - 600,
        })
        .unwrap();
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let (split_tx, account_id): (i64, i64) = conn
            .query_row(
                "SELECT transaction_id, from_account_id FROM sent_notes WHERE value = 1000",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        // The own address in another case, or with a byte appended, is not the own address.
        let own: String = conn
            .query_row(
                "SELECT to_address FROM sent_notes WHERE value = 1000",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut cut = own.clone();
        cut.pop();
        let rows: [(i64, Option<String>, i64); 9] = [
            (7, Some(outside.clone()), 41_000),
            (8, None, 42_000),
            (9, Some(own.to_uppercase()), 43_000),
            (10, Some(format!("{own}q")), 44_000),
            (11, Some(format!("{own} ")), 45_000),
            (12, Some(format!(" {own}")), 46_000),
            (13, Some(cut), 47_000),
            (14, Some(String::new()), 48_000),
            (15, Some(outside.clone()), 1_000),
        ];
        for (index, to, value) in &rows {
            conn.execute(
                "INSERT INTO sent_notes (transaction_id, output_pool, output_index,
                                         from_account_id, to_address, value)
                 VALUES (?1, 4, ?2, ?3, ?4, ?5)",
                rusqlite::params![split_tx, index, account_id, to, value],
            )
            .unwrap();
        }
        let expiry: u32 = conn
            .query_row(
                "SELECT expiry_height FROM transactions WHERE id_tx = ?1",
                [split_tx],
                |r| r.get(0),
            )
            .unwrap();
        drop(conn);
        let in_split_tx: Vec<u64> = vec![
            1_000, 41_000, 42_000, 43_000, 44_000, 45_000, 46_000, 47_000, 48_000,
        ];
        let mut all = in_split_tx.clone();
        all.push(73_519);

        let reader = WalletReader::open(dir.path()).unwrap();
        for seen in [
            w.outgoing_since(0, SENDS_NOW, Expired::Exclude).unwrap(),
            w.outgoing_since(0, SENDS_NOW, Expired::Include).unwrap(),
            reader
                .outgoing_since(0, SENDS_NOW, Expired::Include)
                .unwrap(),
        ] {
            let mut zats: Vec<u64> = seen.iter().map(|p| p.zats).collect();
            zats.sort_unstable();
            assert_eq!(zats, all);
            assert!(seen.iter().all(|p| p.to != own), "{seen:?}");
        }

        // The split's transaction expires unmined: the wallet has seen a block at its expiry.
        w.fixture_scanned_block(expiry, SENDS_NOW).unwrap();
        let zats = |seen: Vec<OutgoingPayment>| {
            let mut zats: Vec<u64> = seen.iter().map(|p| p.zats).collect();
            zats.sort_unstable();
            zats
        };
        assert_eq!(
            zats(w.outgoing_since(0, SENDS_NOW, Expired::Exclude).unwrap()),
            vec![73_519]
        );
        assert_eq!(
            zats(
                reader
                    .outgoing_since(0, SENDS_NOW, Expired::Include)
                    .unwrap()
            ),
            all
        );
    }

    /// A payment request of `zats` to the wallet's own next address.
    fn self_payment(w: &mut Wallet, zats: u64) -> TransactionRequest {
        let to = ZcashAddress::from_str(&w.next_address().unwrap()).unwrap();
        TransactionRequest::new(vec![Payment::without_memo(
            to,
            Zatoshis::const_from_u64(zats),
        )])
        .unwrap()
    }

    /// #219 / ADR-0001 amendment: payments and splits are funded from Ironwood notes only. A
    /// wallet whose Ironwood note alone cannot cover a payment, but whose Orchard note would
    /// make up the difference, refuses (fail closed) instead of spending the Orchard note. The
    /// first proposal shows the fixture's Orchard note is selectable when every pool is allowed,
    /// so the refusal is the policy's doing, not the fixture's.
    #[test]
    fn payments_are_funded_from_ironwood_notes_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        add_orchard_note(&w, 50, TIP - 90, 1_000_000, rho(2));
        let split = NoteSplit::new(1, 0).unwrap();

        let request = self_payment(&mut w, 1_500_000);
        let any_pool = w
            .propose_with(request, split, &SpendPolicy::default())
            .unwrap();
        let pools: std::collections::BTreeSet<_> = any_pool
            .steps()
            .first()
            .shielded_inputs()
            .unwrap()
            .notes()
            .iter()
            .map(|n| n.note().pool())
            .collect();
        assert!(pools.contains(&ShieldedPool::Orchard), "{pools:?}");

        // The refusal names the cause, so the operator knows the funds are not lost (#219).
        let request = self_payment(&mut w, 1_500_000);
        let refused = w.propose(request, split);
        assert!(
            matches!(&refused, Err(WalletError::FundsOutsideIronwood)),
            "{refused:?}"
        );
        assert!(w
            .status(Zatoshis::ZERO)
            .unwrap()
            .has_funds_outside_ironwood());

        // Within the Ironwood note alone the payment is proposed, from Ironwood only.
        let request = self_payment(&mut w, 500_000);
        let ironwood_only = w.propose(request, split).unwrap();
        for note in ironwood_only
            .steps()
            .first()
            .shielded_inputs()
            .unwrap()
            .notes()
        {
            assert_eq!(note.note().pool(), ShieldedPool::Ironwood);
        }
    }

    /// #209: a payment's outputs, the payee's and the change, all go to the Ironwood pool, whose
    /// notes the transaction builder writes as note version V3 (lead byte 0x03, ZIP 2005:
    /// `add_ironwood_output` in zcash_primitives 0.32). The V3 encoding itself is that crate's.
    /// The change pool follows the pools the transaction spends from (`select_change_pool` in
    /// zcash_client_backend 0.26), so what keeps change out of Orchard is the Ironwood-only input
    /// policy (#219): the first proposal shows that, with every pool allowed, the same wallet
    /// sends change to Orchard, so the assertions below can fail. Replacing that policy in
    /// `propose` does not turn this test red (the input selector takes the Ironwood note first
    /// for the smaller payment); `payments_are_funded_from_ironwood_notes_only` covers the policy.
    #[test]
    fn payment_and_change_outputs_go_to_the_ironwood_pool() {
        use zcash_protocol::PoolType;
        let ironwood = PoolType::Shielded(ShieldedPool::Ironwood);
        let dir = tempfile::tempdir().unwrap();
        let mut w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        add_orchard_note(&w, 50, TIP - 90, 1_000_000, rho(2));
        let split = NoteSplit::new(1, 0).unwrap();

        let request = self_payment(&mut w, 1_500_000);
        let any_pool = w
            .propose_with(request, split, &SpendPolicy::default())
            .unwrap();
        let change_pools: Vec<_> = any_pool
            .steps()
            .first()
            .balance()
            .proposed_change()
            .iter()
            .map(|c| c.output_pool())
            .collect();
        assert!(
            change_pools.contains(&PoolType::Shielded(ShieldedPool::Orchard)),
            "{change_pools:?}"
        );

        let request = self_payment(&mut w, 300_000);
        let proposal = w.propose(request, split).unwrap();
        let step = proposal.steps().first();
        assert!(!step.payment_pools().is_empty());
        for pool in step.payment_pools().values() {
            assert_eq!(*pool, ironwood);
        }
        let change = step.balance().proposed_change();
        assert!(!change.is_empty(), "the fixture payment leaves change");
        for c in change {
            assert_eq!(c.output_pool(), ironwood);
        }
    }

    /// #246: a payee Unified Address that carries an Orchard receiver together with a
    /// transparent or a Sapling receiver passes the recipient rule (ADR-0001), and the payment
    /// built for it goes to the Orchard receiver: its one payment output and its change are in
    /// the Ironwood pool, and the transaction has no transparent or Sapling output. The request
    /// goes through `payment_request`, the path `build_payment` takes. The wallet fixture has no
    /// commitment tree, so the test stops at the proposal, the step that picks each output's
    /// pool; proving and signing follow it.
    /// Red-checked 2026-12-15: it fails when the request is built for the transparent receiver
    /// alone (the proposal is refused) or for the Sapling receiver alone (the payment pool is
    /// then Sapling), when the recipient rule refuses such UAs, and when the fixture returns an
    /// Orchard-only UA. The fixture wallet holds only an Ironwood note, so the change assertion
    /// does not react to the change strategy's fallback pool; a mixed-pool wallet would.
    #[test]
    fn a_payee_ua_with_orchard_and_another_receiver_is_paid_in_ironwood_only() {
        use zcash_protocol::PoolType;
        let ironwood = PoolType::Shielded(ShieldedPool::Ironwood);
        let dir = tempfile::tempdir().unwrap();
        let mut w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        let split = NoteSplit::new(1, 0).unwrap();
        for extra in [
            ExtraReceiver::Transparent,
            ExtraReceiver::Sapling,
            ExtraReceiver::PqP2sh,
            ExtraReceiver::PqP2shInR0,
            ExtraReceiver::Unknown,
        ] {
            let what = format!("Orchard + {extra:?}");
            let to = fixture_payee_ua(NetworkKind::Testnet, extra).unwrap();
            assert!(
                fixture_ua_carries(NetworkKind::Testnet, &to, extra),
                "{what}: the fixture lacks its second receiver"
            );
            assert!(
                ensure_ironwood_recipient(NetworkKind::Testnet, &to).is_ok(),
                "{what}"
            );
            let request = w.payment_request(&to, 300_000, Some("memo")).unwrap();
            let proposal = w.propose(request, split).unwrap();
            assert_eq!(proposal.steps().len(), 1, "{what}");
            let step = proposal.steps().first();
            let pools: Vec<_> = step.payment_pools().values().copied().collect();
            assert_eq!(pools, [ironwood], "{what}");
            let change = step.balance().proposed_change();
            assert!(
                !change.is_empty(),
                "{what}: the fixture payment leaves change"
            );
            for c in change {
                assert_eq!(c.output_pool(), ironwood, "{what}");
            }
        }
    }

    /// #186: the pause check (I-211) matches the payee the wallet recorded against the pin
    /// ignoring letter case and nothing else. zcash_client_sqlite 0.24.0 records an external
    /// output's address as `recipient_address.encode()`, where `recipient_address` is the
    /// `ZcashAddress` of the request's payment (`recipient_params`, and `create_proposed_
    /// transactions` takes it from `payment.recipient_address()`). So the premise is that this
    /// re-encoding gives back the pin up to letter case, also for the multi-receiver pins #246
    /// accepts. The test re-encodes the address of the request `payment_request` builds, for
    /// Orchard + transparent and Orchard + Sapling pins. A pin in mixed case is refused before any
    /// request is built. From zcash_address 0.15.0 a pin in upper case decodes as its lowercase
    /// form, so the wallet records the lowercase pin, which the pause check matches (the daemon's
    /// loader refuses an upper-case pin anyway, policy_file). The fixture
    /// has no commitment tree, so a real built transaction is not stored here.
    /// Red-checked 2026-12-16: it fails when `payment_request` rebuilds the address from its
    /// Orchard receiver alone (another encoding of the same payee).
    #[test]
    fn the_wallet_records_a_multi_receiver_pin_as_the_pin_itself() {
        let dir = tempfile::tempdir().unwrap();
        let w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        for extra in [
            ExtraReceiver::Transparent,
            ExtraReceiver::Sapling,
            ExtraReceiver::PqP2sh,
            ExtraReceiver::PqP2shInR0,
            ExtraReceiver::Unknown,
        ] {
            let pin = fixture_payee_ua(NetworkKind::Testnet, extra).unwrap();
            let request = w.payment_request(&pin, 300_000, None).unwrap();
            let recorded: Vec<String> = request
                .payments()
                .values()
                .map(|p| p.recipient_address().encode())
                .collect();
            assert_eq!(
                recorded,
                std::slice::from_ref(&pin),
                "{extra:?}: the wallet would record another address than the pin"
            );
            let mixed: String = pin
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            assert!(
                matches!(
                    w.payment_request(&mixed, 300_000, None),
                    Err(WalletError::InvalidAddress)
                ),
                "{extra:?}: a pin in mixed case is refused"
            );
            let upper = w
                .payment_request(&pin.to_ascii_uppercase(), 300_000, None)
                .unwrap();
            let recorded: Vec<String> = upper
                .payments()
                .values()
                .map(|p| p.recipient_address().encode())
                .collect();
            assert_eq!(
                recorded,
                std::slice::from_ref(&pin),
                "{extra:?}: an upper-case pin is recorded as the lowercase pin"
            );
        }
    }

    /// #219: with nothing outside Ironwood, a shortfall stays the plain "insufficient funds"
    /// proposal error; the Orchard/Sapling message is never shown to a wallet it does not fit.
    #[test]
    fn a_shortfall_with_nothing_outside_ironwood_is_plain_insufficient_funds() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        assert!(!w
            .status(Zatoshis::ZERO)
            .unwrap()
            .has_funds_outside_ironwood());
        let request = self_payment(&mut w, 1_500_000);
        let refused = w.propose(request, NoteSplit::new(1, 0).unwrap());
        assert!(
            matches!(&refused, Err(WalletError::Proposal(m)) if m.contains("nsufficient")),
            "{refused:?}"
        );
    }

    /// #219: a wallet whose funds are all in Orchard, with no Ironwood note at all, refuses with
    /// the Orchard/Sapling message, not a bare proposal error, and never spends the Orchard note.
    #[test]
    fn a_wallet_with_only_orchard_notes_refuses_with_the_outside_ironwood_error() {
        let dir = tempfile::tempdir().unwrap();
        // The helper copies the account and diversifier from the Ironwood note, then that note
        // is removed, so the wallet holds Orchard value only.
        let mut w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        add_orchard_note(&w, 50, TIP - 90, 2_000_000, rho(2));
        rusqlite::Connection::open(&w.path)
            .unwrap()
            .execute("DELETE FROM ironwood_received_notes", [])
            .unwrap();
        assert!(w
            .status(Zatoshis::ZERO)
            .unwrap()
            .has_funds_outside_ironwood());
        let request = self_payment(&mut w, 500_000);
        let refused = w.propose(request, NoteSplit::new(1, 0).unwrap());
        assert!(
            matches!(&refused, Err(WalletError::FundsOutsideIronwood)),
            "{refused:?}"
        );
    }

    /// #225: this wallet is built without zcash_client_sqlite's `transparent-inputs` feature and
    /// hands out Orchard-receiver addresses only, so it never counts transparent value. A
    /// transparent output recorded in the database for the account is invisible: the status
    /// reports nothing outside Ironwood and a shortfall stays plain "insufficient funds".
    /// The first assert (the summary's unshielded balance is zero) is the tripwire: it fails
    /// when the wallet is built with `transparent-inputs` (red-checked). The other two record
    /// today's behaviour and would not fail on their own, because `has_funds_outside_ironwood`
    /// reads only Orchard and Sapling and the Ironwood-only spend policy ignores transparent
    /// inputs. When the tripwire fires, the shortfall message
    /// ([`WalletError::FundsOutsideIronwood`] and `has_funds_outside_ironwood`) must name it.
    #[test]
    fn transparent_value_is_not_counted_by_this_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = status_fixture(dir.path(), &[(TIP - 100, 1_000_000, true, rho(1))]);
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let (account_id, address_id, address): (i64, i64, String) = conn
            .query_row(
                "SELECT account_id, id, address FROM addresses LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        let height = TIP - 50;
        conn.execute(
            "INSERT OR IGNORE INTO blocks (height, hash, time, sapling_tree,
                 sapling_commitment_tree_size, orchard_commitment_tree_size,
                 ironwood_commitment_tree_size, sapling_output_count, orchard_action_count,
                 ironwood_action_count)
             VALUES (?1, ?2, 0, x'00', 0, 0, 0, 0, 0, 0)",
            rusqlite::params![height, [height as u8; 32].to_vec()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, block, mined_height, min_observed_height)
             VALUES (60, ?1, ?2, ?2, 1)",
            rusqlite::params![[60u8; 32].to_vec(), height],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transparent_received_outputs
                (id, transaction_id, output_index, account_id, address, script, value_zat,
                 max_observed_unspent_height, address_id)
             VALUES (1, 60, 0, ?1, ?2, x'76a914070707070707070707070707070707070707070788ac',
                     5000000, ?3, ?4)",
            rusqlite::params![account_id, address, TIP, address_id],
        )
        .unwrap();
        let held: i64 = conn
            .query_row(
                "SELECT SUM(value_zat) FROM transparent_received_outputs",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(held, 5_000_000, "the fixture holds transparent value");
        drop(conn);

        let summary =
            w.db.get_wallet_summary(ConfirmationsPolicy::default())
                .unwrap()
                .unwrap();
        let account = w.account().unwrap();
        let balance = summary.account_balances().get(&account).unwrap();
        assert!(balance.unshielded_balance().total().is_zero());
        assert!(!w.has_funds_outside_ironwood().unwrap());
        let request = self_payment(&mut w, 1_500_000);
        let refused = w.propose(request, NoteSplit::new(1, 0).unwrap());
        assert!(
            matches!(&refused, Err(WalletError::Proposal(m)) if m.contains("nsufficient")),
            "{refused:?}"
        );
    }

    /// The network fee `propose` prices for a payment of 100,000 zats from one Ironwood note of
    /// 2,000,000 zats, on `network` with the chain tip at `tip` (so the transaction targets
    /// `tip + 1`), with the change split into `change_notes` notes of at least 100,000 zats.
    fn proposed_fee(network: NetworkKind, tip: u32, change_notes: usize) -> u64 {
        let proposal = propose_payment(network, tip, 2_000_000, change_notes).unwrap();
        assert_eq!(proposal.steps().len(), 1);
        proposal_fee_zats(&proposal).unwrap()
    }

    /// Proposes a payment of 100,000 zats from one Ironwood note of `note_value` zats, on
    /// `network` with the chain tip at `tip`.
    fn propose_payment(
        network: NetworkKind,
        tip: u32,
        note_value: u64,
        change_notes: usize,
    ) -> Result<Proposal<StandardFeeRule, ReceivedNoteId>, WalletError> {
        let dir = tempfile::tempdir().unwrap();
        let mut w = wallet_fixture(
            dir.path(),
            network,
            tip,
            &[(tip - 100, note_value, true, rho(1))],
        );
        let to = ZcashAddress::from_str(&w.next_address().unwrap()).unwrap();
        let request = TransactionRequest::new(vec![Payment::without_memo(
            to,
            Zatoshis::const_from_u64(100_000),
        )])
        .unwrap();
        let proposal = w.propose(request, NoteSplit::new(change_notes, 100_000).unwrap())?;
        // The proposal targets tip + 1; upstream's rule prices (fee and dust threshold) at it.
        assert_eq!(
            u32::from(zcash_protocol::consensus::BlockHeight::from(
                proposal.min_target_height()
            )),
            tip + 1
        );
        Ok(proposal)
    }

    /// #197: the dust threshold of the change follows the marginal fee at the target height, as
    /// upstream's change strategies do. Above the fee reduction height a 1,500-zat change
    /// (above the 1,000-zat threshold) is kept as a change output; below it a 1,500-zat change is
    /// under the 5,000-zat threshold and the proposal fails for want of funds.
    #[test]
    fn the_change_dust_threshold_follows_the_target_height() {
        let kept = propose_payment(NetworkKind::Testnet, TIP, 100_000 + 2_000 + 1_500, 1).unwrap();
        let balance = kept.steps().first().balance();
        assert_eq!(balance.fee_required().into_u64(), 2_000);
        let change: Vec<u64> = balance
            .proposed_change()
            .iter()
            .map(|c| c.value().into_u64())
            .collect();
        assert_eq!(change, vec![1_500]);

        let below = propose_payment(NetworkKind::Mainnet, 3_589_998, 100_000 + 10_000 + 1_500, 1);
        assert!(
            matches!(&below, Err(WalletError::Proposal(m)) if m.contains("nsufficient")),
            "{below:?}"
        );
    }

    /// #197 / ADR-0038 removal plan: `zcash_client_sqlite` 0.23.0 skipped notes under 5,000 zats
    /// whatever the height; from 0.24.0 note selection uses the marginal fee at the target height
    /// (wallet/common.rs). Above the fee reduction height a 4,000-zat note is selected: the
    /// payment needs it (100,000 + 2,000 fee > 100,000 + change). Below the height the same note
    /// is under the 5,000-zat floor and the proposal fails for want of funds. The heights are the
    /// exact boundary on each network: the tip one block below it targets the first block of the
    /// new fee (target = tip + 1), the tip two blocks below it the last block of the old one. The
    /// lower case also fails for the fee alone (2 actions at 5,000 > the 4,000 surplus), so it
    /// pins where the schedule changes, not the note floor by itself; upstream owns both
    /// (`zip317::marginal_fee`), from the same target height.
    #[test]
    fn a_note_between_the_two_marginal_fees_is_selectable_above_the_fee_reduction_height() {
        fn propose_with_small_note(
            network: NetworkKind,
            tip: u32,
        ) -> Result<Proposal<StandardFeeRule, ReceivedNoteId>, WalletError> {
            let dir = tempfile::tempdir().unwrap();
            let mut w = wallet_fixture(
                dir.path(),
                network,
                tip,
                &[
                    (tip - 100, 100_000, true, rho(1)),
                    (tip - 100, 4_000, true, rho(2)),
                ],
            );
            let to = ZcashAddress::from_str(&w.next_address().unwrap()).unwrap();
            let request = TransactionRequest::new(vec![Payment::without_memo(
                to,
                Zatoshis::const_from_u64(100_000),
            )])
            .unwrap();
            w.propose(request, NoteSplit::new(1, 100_000).unwrap())
        }
        for (network, first_new_target) in [
            (NetworkKind::Mainnet, 3_590_000u32),
            (NetworkKind::Testnet, 4_465_026u32),
        ] {
            let at = format!("{network:?} target {first_new_target}");
            let selected = propose_with_small_note(network, first_new_target - 1)
                .unwrap_or_else(|e| panic!("{at}: {e:?}"));
            let step = selected.steps().first();
            let inputs: Vec<u64> = step
                .shielded_inputs()
                .map(|i| {
                    i.notes()
                        .iter()
                        .map(|n| n.note().value().into_u64())
                        .collect()
                })
                .unwrap_or_default();
            assert!(inputs.contains(&4_000), "{at}: {inputs:?}");
            assert_eq!(step.balance().fee_required().into_u64(), 2_000, "{at}");

            let below = propose_with_small_note(network, first_new_target - 2);
            assert!(
                matches!(&below, Err(WalletError::Proposal(m)) if m.contains("nsufficient")),
                "{network:?} target {}: {below:?}",
                first_new_target - 1
            );
        }
    }

    /// #197 / ADR-0038: without a known chain tip there is no target height to price at; the
    /// wallet refuses to propose (fail closed) instead of guessing one.
    #[test]
    fn a_wallet_without_a_chain_tip_refuses_to_propose() {
        use zcash_client_backend::data_api::chain::ChainState;
        let dir = tempfile::tempdir().unwrap();
        let seed = test_seed(dir.path());
        let mut w = Wallet::open(dir.path(), NetworkKind::Testnet).unwrap();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                consensus::BlockHeight::from_u32(4_600_000),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        w.db.create_account("fixture", seed.as_secret(), &birthday, None)
            .unwrap();
        let to = ZcashAddress::from_str(&w.next_address().unwrap()).unwrap();
        let request = TransactionRequest::new(vec![Payment::without_memo(
            to,
            Zatoshis::const_from_u64(1_000),
        )])
        .unwrap();
        let refused = w.propose(request, NoteSplit::new(1, 0).unwrap());
        assert!(
            matches!(refused, Err(WalletError::NotSynced)),
            "{refused:?}"
        );
    }

    /// #197 / ZIP 2009: from the activation height (testnet 4,465,026) a 2-action Ironwood
    /// payment (one spend; payment and change outputs) pays 1,000 zats per action.
    #[test]
    fn a_two_action_payment_above_the_fee_reduction_height_pays_the_zip2009_fee() {
        assert_eq!(proposed_fee(NetworkKind::Testnet, TIP, 1), 2_000);
    }

    /// #197: the marginal fee applies per action above the grace actions too: a payment whose
    /// change is split into 4 notes has 5 outputs, 5 actions, 5,000 zats.
    #[test]
    fn a_five_action_payment_above_the_fee_reduction_height_pays_1000_per_action() {
        assert_eq!(proposed_fee(NetworkKind::Testnet, TIP, 4), 5_000);
    }

    /// #197: the rule is chosen by the target height (tip + 1). The block before the mainnet
    /// activation (3,590,000) still pays ZIP 317 at 5,000 per action.
    #[test]
    fn a_payment_targeting_the_block_before_the_fee_reduction_height_pays_zip317() {
        assert_eq!(proposed_fee(NetworkKind::Mainnet, 3_589_998, 1), 10_000);
        assert_eq!(proposed_fee(NetworkKind::Testnet, 4_465_024, 1), 10_000);
    }

    /// #197: the boundary is inclusive: a transaction targeting the activation height itself
    /// pays the reduced fee, on both networks.
    #[test]
    fn a_payment_targeting_the_fee_reduction_height_itself_pays_the_zip2009_fee() {
        assert_eq!(proposed_fee(NetworkKind::Mainnet, 3_589_999, 1), 2_000);
        assert_eq!(proposed_fee(NetworkKind::Testnet, 4_465_025, 1), 2_000);
    }

    /// A valid Orchard `rho` (a small field element), distinct per note.
    fn rho(n: u8) -> [u8; 32] {
        let mut r = [0u8; 32];
        r[0] = n;
        r
    }

    #[test]
    fn status_counts_only_confirmed_notes_above_the_minimum_as_spendable() {
        let dir = tempfile::tempdir().unwrap();
        let w = status_fixture(
            dir.path(),
            &[
                (4_600_100, 2_000_000, true, rho(1)), // confirmed, above the minimum
                (4_600_101, 3_000_000, true, rho(2)), // confirmed, above the minimum
                (4_600_102, 500_000, true, rho(3)),   // confirmed, below the minimum
                (TIP, 2_000_000, false, rho(4)),      // mined in the tip block: unconfirmed
                (TIP - 1, 2_000_000, true, rho(5)), // one block below the tip: inside the 3-block window
            ],
        );
        let st = w.status(Zatoshis::const_from_u64(MIN_NOTE)).unwrap();
        assert_eq!(st.chain_tip, TIP);
        // The two recent notes are in the wallet's view of notes above the minimum...
        assert_eq!(st.ironwood_notes_above_min, 4);
        // ...but the agent status counts only what a payment could spend now under the default
        // confirmations policy (anchor at TIP - 2). Under a 1-confirmation policy the note at
        // TIP - 1 would count, so this also pins the policy.
        assert_eq!(st.ironwood_spendable_notes, 2);
    }

    #[test]
    fn status_reports_zero_and_logs_when_the_selection_fails() {
        use std::sync::{Arc, Mutex};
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
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
            type Writer = Buf;
            fn make_writer(&'a self) -> Buf {
                self.clone()
            }
        }
        let dir = tempfile::tempdir().unwrap();
        // One good note and one row the selection cannot decode (an invalid rho): the selection
        // fails as a whole, the way a corrupt wallet row would make it fail.
        let w = status_fixture(
            dir.path(),
            &[
                (4_600_100, 2_000_000, true, rho(1)),
                (4_600_101, 2_000_000, true, [0xff; 32]),
            ],
        );
        let buf = Buf::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let st = tracing::subscriber::with_default(sub, || {
            w.status(Zatoshis::const_from_u64(MIN_NOTE)).unwrap()
        });
        assert_eq!(st.ironwood_spendable_notes, 0);
        // The rest of the status is still reported.
        assert_eq!(st.chain_tip, TIP);
        let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("WARN"), "no warning logged: {log}");
        assert!(
            log.contains("spendable note selection failed"),
            "wrong warning: {log}"
        );
    }

    // ---- contract of the wallet-spend query against a database with real sends (#41) ----

    /// One transaction as zcash_client_sqlite 0.24 stores it after the wallet built or saw it.
    struct Tx {
        id: i64,
        /// Mined at this height; its block row carries the block time.
        mined: Option<(u32, u64)>,
        /// The wallet's local creation time (unix seconds), `None` when it recorded none.
        created: Option<u64>,
        expiry: u32,
        fee: Option<u64>,
        /// External outputs: `(pool code, output index, payee, value)`.
        paid: Vec<(i64, i64, &'static str, u64)>,
        /// Outputs back to the wallet's own account, `(output index, value, is_change)`: each is a
        /// `sent_notes` row to the own account plus the matching Ironwood received note, which is
        /// how a send's change is recorded, and one of the two ways a note split's own output
        /// is recorded (the other, by its address alone:
        /// `a_split_built_and_not_mined_is_not_an_outgoing_payment`).
        own: Vec<(i64, u64, bool)>,
        /// A received note without any `sent_notes` row (funds that arrived).
        received_only: Option<u64>,
    }

    /// Writes `txs` into a fresh wallet database, with the columns the stored rows really have
    /// (pool 4 is Ironwood, 3 is Orchard). Returns the wallet.
    fn sends_fixture(dir: &Path, txs: &[Tx]) -> Wallet {
        use zcash_client_backend::data_api::chain::ChainState;
        let seed = test_seed(dir);
        let w = Wallet::open(dir, NetworkKind::Testnet).unwrap();
        let mut w = w;
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                consensus::BlockHeight::from_u32(4_600_000),
                zcash_primitives::block::BlockHash([0u8; 32]),
            ),
            None,
        );
        w.db.create_account("fixture", seed.as_secret(), &birthday, None)
            .unwrap();
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let account_id: i64 = conn
            .query_row("SELECT id FROM accounts", [], |r| r.get(0))
            .unwrap();
        let mut seen_blocks = std::collections::BTreeSet::new();
        for t in txs {
            let txid = vec![t.id as u8; 32];
            if let Some((height, time)) = t.mined {
                if seen_blocks.insert(height) {
                    conn.execute(
                        "INSERT INTO blocks (height, hash, time, sapling_tree,
                             sapling_commitment_tree_size, orchard_commitment_tree_size,
                             ironwood_commitment_tree_size, sapling_output_count,
                             orchard_action_count, ironwood_action_count)
                         VALUES (?1, ?2, ?3, x'00', 0, 0, 0, 0, 0, 0)",
                        rusqlite::params![height, [height as u8; 32].to_vec(), time as i64],
                    )
                    .unwrap();
                }
            }
            conn.execute(
                "INSERT INTO transactions (id_tx, txid, created, block, mined_height, fee,
                                           expiry_height, min_observed_height)
                 VALUES (?1, ?2,
                         -- As the library stores it: the date and time, then a fraction and an offset.
                         CASE WHEN ?3 IS NULL THEN NULL
                              ELSE datetime(?3, 'unixepoch') || '.123456789 +00:00' END,
                         ?4, ?4, ?5, ?6, 1)",
                rusqlite::params![
                    t.id,
                    txid,
                    t.created.map(|c| c as i64),
                    t.mined.map(|m| m.0),
                    t.fee.map(|f| f as i64),
                    t.expiry
                ],
            )
            .unwrap();
            for (pool, index, to, value) in &t.paid {
                conn.execute(
                    "INSERT INTO sent_notes (transaction_id, output_pool, output_index,
                                             from_account_id, to_address, value)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![t.id, pool, index, account_id, to, *value as i64],
                )
                .unwrap();
            }
            let received = |idx: i64, value: u64, change: bool, nf: u8| {
                conn.execute(
                    "INSERT INTO ironwood_received_notes
                        (transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                         nf, is_change, note_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 3)",
                    rusqlite::params![
                        t.id,
                        idx,
                        account_id,
                        [1u8; 11].to_vec(),
                        value as i64,
                        rho(nf).to_vec(),
                        [7u8; 32].to_vec(),
                        [t.id as u8, idx as u8].to_vec(),
                        change
                    ],
                )
                .unwrap();
            };
            for (index, value, change) in &t.own {
                conn.execute(
                    "INSERT INTO sent_notes (transaction_id, output_pool, output_index,
                                             from_account_id, to_address, to_account_id, value)
                     VALUES (?1, 4, ?2, ?3, 'utest1ownaddress', ?3, ?4)",
                    rusqlite::params![t.id, index, account_id, *value as i64],
                )
                .unwrap();
                received(*index, *value, *change, t.id as u8);
            }
            if let Some(value) = t.received_only {
                received(0, value, false, 100 + t.id as u8);
            }
        }
        drop(conn);
        w
    }

    const SENDS_NOW: u64 = 1_800_100_000;

    fn sends() -> Vec<Tx> {
        vec![
            // 1: mined send with change. Created long before its block time: the block time
            // is the one that counts.
            Tx {
                id: 1,
                mined: Some((4_600_010, 1_800_090_000)),
                created: Some(1_700_000_000),
                // Below the highest block the wallet has: only an UNMINED transaction counts as expired.
                expiry: 4_600_009,
                fee: Some(10_000),
                paid: vec![(4, 0, "utest1payee1", 1_000)],
                own: vec![(1, 90_000, true)],
                received_only: None,
            },
            // 2: unmined send, still valid: dated by its creation time.
            Tx {
                id: 2,
                mined: None,
                created: Some(1_800_095_000),
                // One above the highest block the wallet has: not expired yet.
                expiry: 4_600_012,
                fee: Some(12_000),
                paid: vec![(4, 0, "utest1payee2", 2_000)],
                own: vec![(1, 80_000, true)],
                received_only: None,
            },
            // 3: unmined and expired (the wallet has seen the block at its expiry height).
            Tx {
                id: 3,
                mined: None,
                created: Some(1_800_096_000),
                expiry: 4_600_011,
                fee: Some(10_000),
                paid: vec![(4, 0, "utest1payee3", 3_000)],
                own: vec![],
                received_only: None,
            },
            // 4: a note split: every output goes back to the wallet.
            Tx {
                id: 4,
                mined: None,
                created: Some(1_800_097_000),
                expiry: 5_000_000,
                fee: Some(10_000),
                paid: vec![],
                own: vec![(0, 1_000_000, false), (1, 1_000_000, true)],
                received_only: None,
            },
            // 5: funds that arrived: no sent row at all.
            Tx {
                id: 5,
                mined: Some((4_600_010, 1_800_090_000)),
                created: None,
                expiry: 0,
                fee: None,
                paid: vec![],
                own: vec![],
                received_only: Some(5_000_000),
            },
            // 6: a send from before the window.
            Tx {
                id: 6,
                mined: None,
                created: Some(1_799_000_000),
                expiry: 5_000_000,
                fee: Some(10_000),
                paid: vec![(4, 0, "utest1payee6", 6_000)],
                own: vec![],
                received_only: None,
            },
            // 7: one mined transaction paying two recipients: the fee repeats on each row.
            Tx {
                id: 7,
                mined: Some((4_600_011, 1_800_091_000)),
                created: Some(1_800_090_500),
                expiry: 5_000_000,
                fee: Some(15_000),
                paid: vec![
                    (4, 0, "utest1payee7a", 7_000),
                    (4, 1, "utest1payee7b", 7_100),
                ],
                own: vec![],
                received_only: None,
            },
            // 8: an Orchard-pool send with no recorded fee.
            Tx {
                id: 8,
                mined: None,
                created: Some(1_800_098_000),
                // Expiry 0 means none: it must not read as already expired.
                expiry: 0,
                fee: None,
                paid: vec![(3, 0, "utest1payee8", 8_000)],
                own: vec![],
                received_only: None,
            },
            // 9: no timestamp of any kind: counted at the caller's time (fail closed).
            Tx {
                id: 9,
                mined: None,
                created: None,
                expiry: 5_000_000,
                fee: Some(10_000),
                paid: vec![(4, 0, "utest1payee9", 9_000)],
                own: vec![],
                received_only: None,
            },
            // 10: mined, with no build time: dated by its block.
            Tx {
                id: 10,
                mined: Some((4_600_011, 1_800_091_000)),
                created: None,
                expiry: 5_000_000,
                fee: Some(10_000),
                paid: vec![(4, 0, "utest1payee10", 10_000)],
                own: vec![],
                received_only: None,
            },
        ]
    }

    /// The query behind the guard's wallet cross-check, read from a database that holds real
    /// hand-written rows in the shapes zcash_client_sqlite 0.24 writes them: what it reports (value, fee,
    /// time, txid), and what it must leave out (change, note splits, received funds, sends
    /// before the window, and, for budget accounting only, expired unmined transactions).
    #[test]
    fn outgoing_query_over_hand_written_send_rows_reports_sends_and_leaves_out_change_splits_and_receipts(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let w = sends_fixture(dir.path(), &sends());
        let since = SENDS_NOW - 86_400;
        let row = |to: &str, zats: u64, fee: Option<u64>, ts: u64, tx: u8| OutgoingPayment {
            ts,
            to: to.into(),
            zats,
            fee_zats: fee,
            txid: Some(TxId::from_bytes([tx; 32]).to_string()),
        };
        let mut expected = vec![
            row("utest1payee1", 1_000, Some(10_000), 1_800_090_000, 1),
            row("utest1payee2", 2_000, Some(12_000), 1_800_095_000, 2),
            row("utest1payee7a", 7_000, Some(15_000), 1_800_091_000, 7),
            row("utest1payee7b", 7_100, Some(15_000), 1_800_091_000, 7),
            row("utest1payee8", 8_000, None, 1_800_098_000, 8),
            row("utest1payee9", 9_000, Some(10_000), SENDS_NOW, 9),
            row("utest1payee10", 10_000, Some(10_000), 1_800_091_000, 10),
        ];
        let mut got = w
            .outgoing_since(since, SENDS_NOW, Expired::Exclude)
            .unwrap();
        got.sort_by_key(|p| p.zats);
        expected.sort_by_key(|p| p.zats);
        assert_eq!(got, expected, "budget accounting");

        // Reconciliation also sees the expired transaction: "no row" must mean "never built".
        expected.push(row("utest1payee3", 3_000, Some(10_000), 1_800_096_000, 3));
        expected.sort_by_key(|p| p.zats);
        let mut got = w
            .outgoing_since(since, SENDS_NOW, Expired::Include)
            .unwrap();
        got.sort_by_key(|p| p.zats);
        assert_eq!(got, expected, "reconciliation");

        // The window is a filter on the stored time, with the older send showing up when the
        // window reaches back to it.
        let all = w.outgoing_since(0, SENDS_NOW, Expired::Include).unwrap();
        assert_eq!(all.len(), expected.len() + 1);
        assert!(all.iter().any(|p| p.zats == 6_000 && p.ts == 1_799_000_000));
        // A window that starts after every dated row keeps only the row dated "now".
        let late = w
            .outgoing_since(SENDS_NOW, SENDS_NOW, Expired::Include)
            .unwrap();
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].zats, 9_000);
    }
}
