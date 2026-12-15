//! The pending-payment store (#74, ADR-0030).
//!
//! A payment the merchant has not accepted yet is kept as an entry, so that the same request
//! retried later, also after a restart, presents the same proof instead of paying again. The
//! entries live in memory and in `pending.json` in the data directory, a file the daemon
//! rewrites whole and atomically. `zenvoyd run` loads it after the spend ledger and before the
//! wallet; the flow records every payment it makes here (ADR-0030).
//!
//! File format 1 is an envelope of two lines:
//!
//! 1. the body: compact JSON, exactly as written;
//! 2. the lowercase hex HMAC-SHA256 of the exact bytes of line 1 under the store's MAC key.
//!
//! The load checks, in this order: a size bound on the read, the two-line shape, the MAC (in
//! constant time, before any parse), the format number (a minimal parse of authenticated
//! bytes), the strict parse, the network, the ledger's chain id, the shape of every entry
//! ([`validate_body`], the same function the writer runs before every write), that every
//! reservation is a payment `Reserve` of this ledger, and that every sealed blob opens under
//! its entry's associated data. The writer checks shapes and bounds only: it never writes a
//! file whose shapes or bounds the load would refuse, but it does not consult the ledger: the
//! reservation id of a new entry is a [`ReservationId`], which only the guard issues. Any
//! failure refuses the start with a typed [`PendingError`] naming the recovery command. The refusal is an integrity alarm against accidents and bugs;
//! a writer of the data directory can delete the file, which loads as an empty store.
//!
//! What the file holds per entry: a keyed id (HMAC of the request's method, URL, payee and
//! body digest), the reservation id, the txid, the amount, the creation and expiry times (wall
//! seconds), whether the payment went over Tor, and a sealed blob. The blob is
//! XChaCha20-Poly1305 over a fixed-length plaintext whose first byte is the kind. Kinds 0 and
//! 1 continue with `len (u16 BE) || content || zeros`; every other kind is opaque to this
//! binary (no usable proof, never a refusal). Every blob has the same length whatever the
//! proof's size. The URL, query, host, path,
//! method, body, payee and challenge are never stored in clear.
//!
//! An entry leaves the store on delivery of its own transaction ([`PendingStore::remove_if`]),
//! on expiry ([`PendingStore::sweep_report`] and the load), or by the operator's command. At
//! load, an entry's time left is the time to its expiry, at most its own lifetime; an entry
//! with none left is expired, even when the clock is behind its expiry.
//!
//! A failed write leaves the store degraded until a write succeeds: the in-memory map stays
//! the truth, the old file stays whole, and new payments are refused before reserving
//! ([`PendingStore::reserve_slot`]). An entry the file cannot hold stays in memory only, left
//! out of every write, and keeps the store degraded until it expires. A panic while the
//! store's lock is held leaves it refusing new payments until a restart; what is already
//! recorded keeps working, and each sweep rewrites the file.

use std::{
    collections::BTreeMap,
    fmt,
    fs::OpenOptions,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use base64::Engine;
use chacha20poly1305::{
    aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
pub use zenvoy_guard::ReservationOutcome;
use zenvoy_guard::{Guard, HoldsLedgerLock, Ledger, LedgerLock, ReservationId, LEDGER_FILE};
use zenvoy_wallet::NetworkKind;
use zenvoy_x402::{MAX_PAYMENT_PROOF_BYTES, MAX_TIMEOUT_SECS};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const PENDING_FILE: &str = "pending.json";
/// The format this binary writes and the newest it reads.
pub const PENDING_FORMAT: u32 = 1;
/// The most entries the store holds. Confirmed by the founders on 2026-11-23 against the
/// measured rewrite cost (results/20261120T1038Z-pending-store-write-cost.md).
pub const ENTRY_CAP: usize = 1024;
/// The largest `--max-wait` an entry's lifetime may include. Part of file format 1 (an entry
/// whose lifetime exceeds [`MAX_LIFETIME_SECS`] refuses the load), so it never shrinks: a lower
/// value would refuse files an earlier zenvoyd wrote. It is deliberately not an alias of the
/// CLI's `--max-wait` bound; `main.rs` asserts at compile time that the CLI bound stays at or
/// below it. The store clamps on its own anyway (see [`Slot::fill`]); the load never consults
/// the current `--max-wait`.
pub const MAX_ALLOWED_MAX_WAIT: u64 = 3600;
/// The longest lifetime an entry may record: the longest `maxTimeoutSeconds` the client
/// profile accepts plus the largest retry window.
pub const MAX_LIFETIME_SECS: u64 = MAX_TIMEOUT_SECS + MAX_ALLOWED_MAX_WAIT;
/// Bound on a stored txid (printable ASCII, no space). Not required to be 64 hex: an entry
/// without a usable proof may carry a txid that is not a valid one.
pub const MAX_TXID_BYTES: usize = 128;
/// An entry created further than this ahead of the store's clock is reported at load.
pub const CLOCK_AHEAD_SECS: u64 = 300;

const ID_LABEL: &[u8] = b"zenvoy402/pending-id/v1";
const SEAL_LABEL: &[u8] = b"zenvoy402/pending-seal/v1";
const MAC_LABEL: &[u8] = b"zenvoy402/pending-mac/v1";

/// Kind byte of the sealed content: no proof could be built (content empty).
const KIND_NO_PROOF: u8 = 0;
/// Kind byte of the sealed content: the `PAYMENT-SIGNATURE` value exactly as sent.
const KIND_PROOF: u8 = 1;
// Other kind values are reserved for a later format-1 writer; this binary keeps such entries
// as "no usable proof" ([`Opened::Unusable`]) and never refuses to start because of them.

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const PLAINTEXT_LEN: usize = 1 + 2 + MAX_PAYMENT_PROOF_BYTES;
/// Every sealed blob is exactly this long: nonce || ciphertext || tag.
const SEALED_LEN: usize = NONCE_LEN + PLAINTEXT_LEN + TAG_LEN;
const SEALED_B64_LEN: usize = SEALED_LEN.div_ceil(3) * 4;
/// Upper bound on one serialized entry plus its separating comma: field names and punctuation
/// (under 160 bytes), the id, four integers of at most 20 digits, a txid whose every byte may
/// be escaped, and the sealed blob.
const ENTRY_JSON_MAX: usize = 160 + 64 + 4 * 20 + 2 * MAX_TXID_BYTES + SEALED_B64_LEN;
/// The load reads at most this much; a larger file refuses the start.
const MAX_FILE_BYTES: usize = ENTRY_CAP * ENTRY_JSON_MAX + 4096;

const DISCARD_HINT: &str = "refusing to start: the operator may run `zenvoyd pending discard --confirm-may-pay-again` (a retry of those requests then pays again)";

/// Store errors. The load variants refuse the start and name the recovery command; none of
/// them carries a URL, a payee or a proof.
#[derive(Debug, thiserror::Error)]
pub enum PendingError {
    #[error("could not derive the pending-store keys")]
    Key,
    #[error("pending-payment store could not be read ({0}); {DISCARD_HINT}")]
    Read(std::io::Error),
    #[error("pending-payment store is larger than {limit} bytes; {DISCARD_HINT}")]
    Oversized { limit: usize },
    #[error("pending-payment store is malformed ({0}); {DISCARD_HINT}")]
    Malformed(&'static str),
    #[error(
        "pending-payment store failed its integrity check (edited, cut short, or written under another seed); {DISCARD_HINT}"
    )]
    Mac,
    #[error(
        "pending-payment store is format {found}, newer than this zenvoyd understands (format {supported}); upgrade zenvoyd, or {DISCARD_HINT}"
    )]
    UnsupportedFormat { found: u32, supported: u32 },
    #[error("pending-payment store is invalid ({0}); {DISCARD_HINT}")]
    Invalid(&'static str),
    #[error("pending-payment store belongs to the other network; {DISCARD_HINT}")]
    WrongNetwork,
    #[error("pending-payment store belongs to another spend ledger; {DISCARD_HINT}")]
    WrongChain,
    #[error(
        "pending-payment store cites reservation {0}, which is not a reservation in the spend ledger; {DISCARD_HINT}"
    )]
    UnknownReservation(u64),
    #[error("a sealed pending-payment entry does not open under its own entry; {DISCARD_HINT}")]
    Sealed,
    #[error(
        "pending-payment store is full ({cap} entries); no new payment until entries are delivered or expire"
    )]
    Full { cap: usize },
    #[error("pending-payment store could not be written; no new payment until a write succeeds")]
    Degraded,
    #[error("pending-payment store hit an internal error; no new payment until zenvoyd restarts")]
    Poisoned,
    #[error("pending-payment store write failed: {0}")]
    Write(std::io::Error),
    /// The file was written with every entry but one it cannot hold, which stays in memory
    /// until it expires; new payments are refused meanwhile.
    #[error(
        "pending-payment store written without an entry it cannot hold (kept in memory until it expires); no new payment until then"
    )]
    MemoryOnly,
    /// The store's path could not be inspected before a move: nothing was moved.
    #[error("pending-payment store could not be inspected ({0}); nothing was moved")]
    Inspect(std::io::Error),
    #[error("pending-payment entry refused: {0}")]
    Entry(&'static str),
    /// The ledger's lock could not be taken (a running daemon holds it): nothing was moved.
    #[error("{0}; nothing was moved")]
    Lock(zenvoy_guard::LedgerError),
    #[error(
        "a pending-payment backup already exists at {0}; nothing was moved (retry in a second)"
    )]
    BackupExists(PathBuf),
    /// The data directory's filesystem cannot give the store a second name (no hard links).
    #[error(
        "the data directory's filesystem cannot create the pending-payment backup (moving the store aside needs hard links: {0}); nothing was moved; with zenvoyd stopped, move {PENDING_FILE} out of the data directory by hand (a retry of those requests pays again)"
    )]
    CannotLink(std::io::Error),
}

macro_rules! secret_key {
    ($name:ident) => {
        /// A key derived from the wallet seed. Zeroized on drop; never logged, never cloned.
        pub struct $name(Zeroizing<[u8; 32]>);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

secret_key!(PendingIdKey);
secret_key!(PendingSealKey);
secret_key!(PendingMacKey);

/// HMAC-SHA256(key = seed, msg = label), like the ledger key.
fn derive_key(seed: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>, PendingError> {
    if seed.len() < 32 {
        return Err(PendingError::Key);
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(seed).map_err(|_| PendingError::Key)?;
    mac.update(label);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// The store's three keys. Derived next to the ledger key, before the seed moves into the
/// wallet task; the seed itself never reaches the store.
#[derive(Debug)]
pub struct PendingKeys {
    id: PendingIdKey,
    seal: PendingSealKey,
    mac: PendingMacKey,
}

impl PendingKeys {
    pub fn derive(seed: &[u8]) -> Result<Self, PendingError> {
        Ok(Self {
            id: PendingIdKey(derive_key(seed, ID_LABEL)?),
            seal: PendingSealKey(derive_key(seed, SEAL_LABEL)?),
            mac: PendingMacKey(derive_key(seed, MAC_LABEL)?),
        })
    }

    /// The entry id of a request: HMAC(k_id, a length-prefixed encoding of the upper-cased
    /// method, the URL, the payee and SHA-256(body)). Keyed, so a guessed request cannot be
    /// tested against a stored id without the seed.
    pub fn entry_id(&self, method: &str, url: &str, pay_to: &str, body: &[u8]) -> EntryId {
        let digest = Sha256::digest(body);
        let method = method.to_ascii_uppercase();
        let mut out = [0u8; 32];
        // A 32-byte key is always accepted by HMAC; the fallback is unreachable.
        if let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(self.id.0.as_ref()) {
            for field in [
                method.as_bytes(),
                url.as_bytes(),
                pay_to.as_bytes(),
                &digest,
            ] {
                mac.update(&(field.len() as u64).to_be_bytes());
                mac.update(field);
            }
            out.copy_from_slice(&mac.finalize().into_bytes());
        }
        EntryId(out)
    }

    fn mac_of(&self, body: &[u8]) -> Result<HmacSha256, PendingError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.mac.0.as_ref())
            .map_err(|_| PendingError::Key)?;
        mac.update(body);
        Ok(mac)
    }

    /// Lowercase hex MAC of the exact body bytes.
    fn mac_hex(&self, body: &[u8]) -> Result<String, PendingError> {
        Ok(hex::encode(self.mac_of(body)?.finalize().into_bytes()))
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, PendingError> {
        XChaCha20Poly1305::new_from_slice(self.seal.0.as_ref()).map_err(|_| PendingError::Key)
    }
}

/// A keyed request id. Its `Debug` shows nothing: the id is stable for the same request.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId([u8; 32]);

impl fmt::Debug for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EntryId([REDACTED])")
    }
}

/// What the store needs from the spend ledger. Read-only.
pub trait LedgerFacts {
    fn chain_id(&self) -> [u8; 32];
    fn is_reserve(&self, id: u64) -> bool;
    fn last_ts(&self) -> u64;
}

impl LedgerFacts for Ledger {
    fn chain_id(&self) -> [u8; 32] {
        Ledger::chain_id(self)
    }
    fn is_reserve(&self, id: u64) -> bool {
        Ledger::is_reserve(self, id)
    }
    fn last_ts(&self) -> u64 {
        Ledger::last_ts(self)
    }
}

impl LedgerFacts for Guard {
    fn chain_id(&self) -> [u8; 32] {
        self.ledger_chain_id()
    }
    fn is_reserve(&self, id: u64) -> bool {
        Guard::is_reserve(self, id)
    }
    fn last_ts(&self) -> u64 {
        self.ledger_last_ts()
    }
}

/// What the startup check needs from the guard. Read-only.
pub trait ReservationOutcomes {
    /// How payment reservation `id` was settled; `None` when it is not one of this ledger.
    fn reservation_outcome(&self, id: u64) -> Option<ReservationOutcome>;
    /// The time of the ledger's latest payment commit.
    fn last_commit_ts(&self) -> Option<u64>;
}

impl ReservationOutcomes for Guard {
    fn reservation_outcome(&self, id: u64) -> Option<ReservationOutcome> {
        Guard::reservation_outcome(self, id)
    }
    fn last_commit_ts(&self) -> Option<u64> {
        Guard::last_commit_ts(self)
    }
}

/// One entry in a row of the startup check: its reservation id and its txid. `Debug` hides
/// the txid; a log line shows it as a tag only.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedEntry {
    pub reservation: u64,
    pub txid: Option<String>,
}

impl fmt::Debug for CheckedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckedEntry")
            .field("reservation", &self.reservation)
            .field("txid", &self.txid.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// The startup check's rows: per row, the entries in it, for the caller's warnings (the count
/// of a row is its length). The check removes nothing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// Committed with the entry's own txid.
    pub committed_same: Vec<CheckedEntry>,
    /// Committed with another txid, the reconciliation's unknown marker included, or the
    /// entry records no txid.
    pub committed_other: Vec<CheckedEntry>,
    /// Still open.
    pub open: Vec<CheckedEntry>,
    pub released: Vec<CheckedEntry>,
    /// Not a payment reservation of this ledger (the load refuses such a file).
    pub unknown: Vec<CheckedEntry>,
}

/// A time on the store's clock. Only [`store_now`] issues one, so an entry's creation time
/// never runs behind the ledger's last time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StoreTime(u64);

impl StoreTime {
    pub fn get(self) -> u64 {
        self.0
    }

    /// A store time chosen by a test.
    #[cfg(test)]
    pub(crate) fn at(secs: u64) -> Self {
        Self(secs)
    }
}

/// The store's "now": never earlier than the last time recorded in the ledger, the floor the
/// guard already applies at commit.
pub fn store_now(wall: u64, ledger: &impl LedgerFacts) -> StoreTime {
    StoreTime(wall.max(ledger.last_ts()))
}

/// What a new entry seals.
pub enum Content<'a> {
    /// The `PAYMENT-SIGNATURE` value exactly as sent (at most `MAX_PAYMENT_PROOF_BYTES`).
    Proof(&'a [u8]),
    /// No proof could be built.
    NoProof,
}

/// A sealed blob, opened.
pub enum Opened {
    Proof(Zeroizing<Vec<u8>>),
    NoProof,
    /// A kind this binary does not know (written by a later format-1 writer): no usable proof.
    Unusable,
}

/// A payment to record. This binary always records a txid.
pub struct NewEntry<'a> {
    pub id: EntryId,
    /// The reservation the guard issued for this payment (never a bare integer).
    pub reservation: ReservationId,
    pub txid: &'a str,
    pub amount_zats: u64,
    /// The store's now ([`store_now`]) when the payment was made.
    pub created_at: StoreTime,
    /// `maxTimeoutSeconds` + `--max-wait`. Clamped to [`MAX_LIFETIME_SECS`].
    pub lifetime_secs: u64,
    pub tor: bool,
    pub content: Content<'a>,
}

/// An entry's clear fields. Its `Debug` leaves out the txid and the amount (payment metadata).
#[derive(Clone, PartialEq, Eq)]
pub struct EntryView {
    pub reservation: u64,
    pub txid: Option<String>,
    pub amount_zats: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub tor: bool,
    /// Time left before the entry expires in this run.
    pub remaining: Duration,
}

impl fmt::Debug for EntryView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryView")
            .field("reservation", &self.reservation)
            .field("txid", &self.txid.as_ref().map(|_| "[REDACTED]"))
            .field("amount_zats", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("tor", &self.tor)
            .field("remaining", &self.remaining)
            .finish()
    }
}

/// What the load did, for the caller's log lines (counts only).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoadReport {
    /// There was no file; an empty store was created.
    pub created: bool,
    /// Entries already expired at load, removed from the file.
    pub expired_dropped: usize,
    /// Entries created more than [`CLOCK_AHEAD_SECS`] ahead of the store's clock.
    pub clock_ahead: usize,
    /// The rewrite at load failed: the store starts degraded.
    pub write_failed: bool,
}

/// The shapes [`PendingStore::tamper_for_tests`] leaves.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum Tamper {
    /// No txid (a sealed proof that opens).
    NoTxid,
    /// A recorded proof that is not text.
    ProofNotText,
    /// An entry without a proof, to be rebuilt from its txid.
    NoProof,
    /// Sealed content that does not open.
    Unopenable,
}

/// What the last write on exit did ([`PendingStore::write_on_exit`]).
#[derive(Debug)]
pub enum ExitWrite {
    /// The file already held what memory holds.
    NotNeeded,
    /// The store was degraded and the write succeeded.
    Written,
    /// A panic happened while the store was locked; its memory is not trusted, the file is
    /// left as it is.
    Poisoned,
    /// The write failed again (or an entry kept only in memory could not be written).
    Failed(PendingError),
}

/// What one sweep did. Counts only.
#[derive(Debug)]
pub struct Swept {
    /// Expired entries removed.
    pub dropped: usize,
    /// The rewrite of the file, `Ok` when none was needed.
    pub write: Result<(), PendingError>,
}

/// The store reached 75 % of its cap on the way up. Counts only; the caller logs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crossing {
    pub entries: usize,
    pub cap: usize,
}

struct Entry {
    reservation: u64,
    txid: Option<String>,
    amount_zats: u64,
    created_at: u64,
    expires_at: u64,
    tor: bool,
    /// nonce || ciphertext || tag, the same bytes as on disk. Opened only to send the proof.
    sealed: Vec<u8>,
    /// Expiry in this run (monotonic clock).
    deadline: Instant,
    /// Recorded after a payment in a shape the file cannot hold (a txid out of shape, or no
    /// sealed content): kept in memory until it expires, left out of every write, and the
    /// store refuses new slots while it lives.
    memory_only: bool,
}

impl Entry {
    /// Whether the entry is still live at `at`. An entry whose deadline equals `at` has
    /// expired. The one expiry rule of the store: reads, proofs, the sweep and the cap use it.
    fn live_at(&self, at: Instant) -> bool {
        self.deadline > at
    }
}

struct Inner {
    entries: BTreeMap<EntryId, Entry>,
    /// Slots taken by payments in progress that have no entry yet.
    slots: usize,
    /// The last write failed: the file lags the map.
    degraded: bool,
    /// A thread panicked while holding the store's lock. The map is still used (lookup,
    /// recording, proof opening and removal keep working), but no new slot is given until a
    /// restart: a write that succeeds does not clear this.
    poisoned: bool,
    /// The 75 % mark was reported and the entries have not fallen below it since.
    watermark_fired: bool,
}

pub struct PendingStore {
    path: PathBuf,
    keys: PendingKeys,
    network: &'static str,
    chain: [u8; 32],
    cap: usize,
    inner: Mutex<Inner>,
}

impl fmt::Debug for PendingStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("PendingStore")
            .field("entries", &inner.entries.len())
            .field("slots", &inner.slots)
            .field("degraded", &inner.degraded)
            .field("poisoned", &inner.poisoned)
            .finish_non_exhaustive()
    }
}

/// A place in the store taken before the guard reserves. Dropped unused, it is returned.
#[must_use = "a slot is returned when dropped; fill it once the payment is made"]
pub struct Slot<'a> {
    store: &'a PendingStore,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut inner = self.store.lock();
        inner.slots = inner.slots.saturating_sub(1);
    }
}

impl Slot<'_> {
    /// Records a payment that was made. Called after the money moved, so it never refuses:
    /// whatever happens, the entry ends up in memory and a retry of the same request finds it.
    ///
    /// - The cap is never a reason (the slot holds the place).
    /// - A proof over the bound is recorded as an entry without a proof.
    /// - A txid out of shape, or a sealing failure (the entry then has no usable proof), is
    ///   recorded in memory only: every write leaves it out (the other entries still reach the
    ///   file), and the store stays degraded, refusing new payments, until the entry expires
    ///   and the sweep drops it.
    /// - A deadline past the monotonic clock is cut to the furthest instant the clock holds.
    ///
    /// `Err` therefore never means "not recorded": it means "in memory, not on disk" (the
    /// store is degraded). The caller logs it; it is never the answer to the call that paid.
    pub fn fill(self, e: NewEntry<'_>, at: Instant) -> Result<(), PendingError> {
        let (kind, content) = match e.content {
            Content::Proof(p) if p.len() <= MAX_PAYMENT_PROOF_BYTES => (KIND_PROOF, p),
            Content::Proof(_) | Content::NoProof => (KIND_NO_PROOF, &[][..]),
        };
        let lifetime = e.lifetime_secs.min(MAX_LIFETIME_SECS);
        let created_at = e.created_at.get();
        let expires_at = created_at.saturating_add(lifetime);
        let txid = Some(e.txid.to_string());
        // An empty blob is "no usable proof" in memory and a shape the file cannot hold.
        let sealed = seal(
            &self.store.keys,
            &ad(&e.id, e.reservation.get(), txid.as_deref()),
            kind,
            content,
        )
        .unwrap_or_default();
        let entry = Entry {
            reservation: e.reservation.get(),
            txid,
            amount_zats: e.amount_zats,
            created_at,
            expires_at,
            tor: e.tor,
            memory_only: check_txid(e.txid).is_err() || sealed.is_empty(),
            sealed,
            deadline: saturating_deadline(at, expires_at - created_at),
        };
        let mut inner = self.store.lock();
        inner.entries.insert(e.id, entry);
        // The slot becomes the entry; `drop(self)` then gives the count back under its own lock.
        let result = self.store.persist(&mut inner);
        drop(inner);
        result
    }
}

impl PendingStore {
    /// Loads (or creates) the store of this data directory. Runs after the ledger is open and
    /// before the wallet. `wall_now` is the wall clock in seconds; the store's clock is
    /// `max(wall_now, ledger.last_ts())`. Expired entries are dropped and the file rewritten;
    /// a failed rewrite starts the store degraded, it does not refuse the start.
    ///
    /// The time an entry has left is clamped to its own recorded lifetime (`expires_at -
    /// created_at`, authenticated and at most [`MAX_LIFETIME_SECS`]): a clock that went
    /// backwards gains an entry at most that much, and a shorter `--max-wait` in this run never
    /// shortens an entry written under a longer one. An entry left with no time, by the clock or
    /// by that clamp, is dropped as expired.
    pub fn load(
        dir: &Path,
        keys: PendingKeys,
        network: NetworkKind,
        ledger: &impl LedgerFacts,
        wall_now: u64,
        at: Instant,
    ) -> Result<(Self, LoadReport), PendingError> {
        let path = dir.join(PENDING_FILE);
        // A leftover of a write cut short. Safe to remove: only a holder of the ledger lock
        // touches these files. Never read.
        match std::fs::remove_file(tmp_path(&path)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PendingError::Read(e)),
        }
        let store = Self {
            path,
            keys,
            network: network_str(network),
            chain: ledger.chain_id(),
            cap: ENTRY_CAP,
            inner: Mutex::new(Inner {
                entries: BTreeMap::new(),
                slots: 0,
                degraded: false,
                poisoned: false,
                watermark_fired: false,
            }),
        };
        let mut report = LoadReport::default();
        let raw = match read_bounded(&store.path) {
            Ok(raw) => Some(raw),
            Err(PendingError::Read(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let now = store_now(wall_now, ledger).get();
        let mut inner = store.lock();
        let Some(raw) = raw else {
            report.created = true;
            report.write_failed = store.persist(&mut inner).is_err();
            drop(inner);
            return Ok((store, report));
        };
        let body = verify_envelope(&store.keys, &raw)?;
        let parsed = store.parse_checked(body, ledger)?;
        for (id, e) in parsed {
            // No time left, either by the clock or by the clamp to the entry's own lifetime
            // (a zero lifetime with the clock behind): dropped as expired, never kept.
            let left = e
                .expires_at
                .saturating_sub(now)
                .min(e.expires_at - e.created_at);
            if left == 0 {
                report.expired_dropped += 1;
                continue;
            }
            if e.created_at > now.saturating_add(CLOCK_AHEAD_SECS) {
                report.clock_ahead += 1;
            }
            inner.entries.insert(
                id,
                Entry {
                    deadline: deadline_after(at, left)?,
                    ..e
                },
            );
        }
        if report.expired_dropped > 0 {
            report.write_failed = store.persist(&mut inner).is_err();
        }
        drop(inner);
        Ok((store, report))
    }

    /// Everything after the MAC: format, strict parse, network, chain, shapes, reservations,
    /// and that every sealed blob opens under its own entry.
    fn parse_checked(
        &self,
        body: &[u8],
        ledger: &impl LedgerFacts,
    ) -> Result<Vec<(EntryId, Entry)>, PendingError> {
        #[derive(Deserialize)]
        struct FormatOnly {
            format: u64,
        }
        let f: FormatOnly =
            serde_json::from_slice(body).map_err(|_| PendingError::Invalid("no format number"))?;
        if f.format > u64::from(PENDING_FORMAT) {
            return Err(PendingError::UnsupportedFormat {
                found: u32::try_from(f.format).unwrap_or(u32::MAX),
                supported: PENDING_FORMAT,
            });
        }
        let file: FileBody =
            serde_json::from_slice(body).map_err(|_| PendingError::Invalid("unparseable body"))?;
        if file.network != self.network {
            return Err(PendingError::WrongNetwork);
        }
        if file.chain != hex::encode(self.chain) {
            return Err(PendingError::WrongChain);
        }
        let entries = validate_body(&file, self.cap).map_err(PendingError::Invalid)?;
        if let Some(e) = entries.iter().find(|e| !ledger.is_reserve(e.reservation)) {
            return Err(PendingError::UnknownReservation(e.reservation));
        }
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            open(
                &self.keys,
                &ad(&e.id, e.reservation, e.txid.as_deref()),
                &e.sealed,
            )?;
            out.push((
                e.id,
                Entry {
                    reservation: e.reservation,
                    txid: e.txid,
                    amount_zats: e.amount_zats,
                    created_at: e.created_at,
                    expires_at: e.expires_at,
                    tor: e.tor,
                    sealed: e.sealed,
                    deadline: Instant::now(),
                    memory_only: false,
                },
            ));
        }
        Ok(out)
    }

    /// The store's lock. A poisoned lock is taken anyway (refusing would lose what is already
    /// paid) and marks the store as unable to give new slots. The file is presumed to lag the
    /// map from then on, so the next sweep rewrites it.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| {
            let mut inner = e.into_inner();
            inner.poisoned = true;
            inner.degraded = true;
            inner
        })
    }

    /// Takes a place for a payment about to be made, before the guard reserves. The check and
    /// the take are one step under the store's lock. Refused while the store is degraded or
    /// full, or after a panic while it was locked; nothing is reserved and no money moves.
    ///
    /// The count is every entry in memory plus the slots taken, the same entries the writer
    /// validates against the cap. At the cap, entries expired by `at` are removed first (and
    /// the file rewritten), then the count is taken again; a failed rewrite leaves the store
    /// degraded and refuses.
    pub fn reserve_slot(&self, at: Instant) -> Result<Slot<'_>, PendingError> {
        let mut inner = self.lock();
        if inner.poisoned {
            return Err(PendingError::Poisoned);
        }
        if inner.degraded {
            return Err(PendingError::Degraded);
        }
        if inner.entries.len().saturating_add(inner.slots) >= self.cap {
            let before = inner.entries.len();
            inner.entries.retain(|_, e| e.live_at(at));
            if inner.entries.len() < before && self.persist(&mut inner).is_err() {
                return Err(PendingError::Degraded);
            }
            if inner.entries.len().saturating_add(inner.slots) >= self.cap {
                return Err(PendingError::Full { cap: self.cap });
            }
        }
        #[cfg(test)]
        self.in_slot_window();
        inner.slots += 1;
        Ok(Slot { store: self })
    }

    /// The entry id of a request under this store's id key ([`PendingKeys::entry_id`]); the
    /// keys live in the store.
    pub fn entry_id(&self, method: &str, url: &str, pay_to: &str, body: &[u8]) -> EntryId {
        self.keys.entry_id(method, url, pay_to, body)
    }

    /// The entry of `id` and its opened content, in one step under the store's lock: what a
    /// call that reuses a payment sends. `None` when there is no entry or it has expired by
    /// `at`. Content that does not open is [`Opened::Unusable`] (no proof to send).
    pub fn lookup(&self, id: &EntryId, at: Instant) -> Option<(EntryView, Opened)> {
        let inner = self.lock();
        let e = inner.entries.get(id)?;
        let v = view(e, at)?;
        let opened = if e.sealed.is_empty() {
            Opened::Unusable
        } else {
            open(
                &self.keys,
                &ad(id, e.reservation, e.txid.as_deref()),
                &e.sealed,
            )
            .unwrap_or(Opened::Unusable)
        };
        Some((v, opened))
    }

    /// Whether the entry of `id` would be found again after a restart with a proof to send:
    /// it is live, the file holds it (the store is not degraded and the entry is not
    /// memory-only) and its content opens as a proof. What the shutdown answer promises.
    pub fn survives_restart(&self, id: &EntryId, at: Instant) -> bool {
        let inner = self.lock();
        let Some(e) = inner.entries.get(id) else {
            return false;
        };
        if !e.live_at(at) || e.memory_only || inner.degraded || e.sealed.is_empty() {
            return false;
        }
        matches!(
            open(
                &self.keys,
                &ad(id, e.reservation, e.txid.as_deref()),
                &e.sealed,
            ),
            Ok(Opened::Proof(_))
        )
    }

    /// The entry of `id`, unless it has expired by `at` ([`PendingStore::lookup`]).
    #[cfg(test)]
    pub fn get(&self, id: &EntryId, at: Instant) -> Option<EntryView> {
        self.lookup(id, at).map(|(v, _)| v)
    }

    /// The opened content of `id`, unless it has expired by `at` ([`PendingStore::lookup`]).
    #[cfg(test)]
    pub fn open_proof(&self, id: &EntryId, at: Instant) -> Option<Opened> {
        self.lookup(id, at).map(|(_, o)| o)
    }

    /// Removes the entry of `id` only if it records `txid` (the transaction that was
    /// delivered), in memory and in the file. Returns whether it removed one.
    pub fn remove_if(&self, id: &EntryId, txid: &str) -> Result<bool, PendingError> {
        let mut inner = self.lock();
        if inner.entries.get(id).and_then(|e| e.txid.as_deref()) != Some(txid) {
            return Ok(false);
        }
        inner.entries.remove(id);
        self.persist(&mut inner)?;
        Ok(true)
    }

    /// Drops entries expired by `at` and rewrites the file when any were dropped or the last
    /// write failed. Run on every sync round. Returns how many were dropped and how the write
    /// went (`Ok` when none was needed).
    pub fn sweep_report(&self, at: Instant) -> Swept {
        let mut inner = self.lock();
        let before = inner.entries.len();
        inner.entries.retain(|_, e| e.live_at(at));
        let dropped = before - inner.entries.len();
        let write = if dropped > 0 || inner.degraded {
            self.persist(&mut inner)
        } else {
            Ok(())
        };
        Swept { dropped, write }
    }

    /// [`PendingStore::sweep_report`] as one result: how many were dropped, or the write error.
    #[cfg(test)]
    pub fn sweep(&self, at: Instant) -> Result<usize, PendingError> {
        let swept = self.sweep_report(at);
        swept.write.map(|()| swept.dropped)
    }

    /// Writes the current state to disk now (clears the degraded state on success).
    #[cfg(test)]
    pub fn retry_write(&self) -> Result<(), PendingError> {
        let mut inner = self.lock();
        self.persist(&mut inner)
    }

    /// The last write before the daemon exits, whatever stopped it: a store left degraded by a
    /// failed write holds entries the file does not, and they would be lost with the process.
    /// Skipped when the file is already up to date, and after a panic while the store was
    /// locked (its memory may be half updated; the file stays whole, ADR-0030).
    pub fn write_on_exit(&self) -> ExitWrite {
        let mut inner = self.lock();
        if inner.poisoned {
            return ExitWrite::Poisoned;
        }
        if !inner.degraded {
            return ExitWrite::NotNeeded;
        }
        match self.persist(&mut inner) {
            Ok(()) => ExitWrite::Written,
            Err(e) => ExitWrite::Failed(e),
        }
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// The store refuses new slots for a reason other than the cap: a write failed, or a panic
    /// happened while it was locked.
    #[cfg_attr(not(test), allow(dead_code))] // the daemon uses `lookup` and `sweep`
    pub fn is_degraded(&self) -> bool {
        let inner = self.lock();
        inner.degraded || inner.poisoned
    }

    #[cfg_attr(not(test), allow(dead_code))] // the daemon uses `lookup` and `sweep`
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Sorts every entry into the row of its reservation's ledger state, after startup
    /// reconciliation. Removes nothing and writes nothing: an entry leaves the store only on
    /// delivery of its own transaction, on expiry, or by the operator's command.
    pub fn check_against(&self, ledger: &impl ReservationOutcomes) -> CheckReport {
        let inner = self.lock();
        let mut report = CheckReport::default();
        for e in inner.entries.values() {
            let checked = CheckedEntry {
                reservation: e.reservation,
                txid: e.txid.clone(),
            };
            let row = match ledger.reservation_outcome(e.reservation) {
                None => &mut report.unknown,
                Some(ReservationOutcome::Committed(t)) if e.txid.as_deref() == Some(t.as_str()) => {
                    &mut report.committed_same
                }
                Some(ReservationOutcome::Committed(_)) => &mut report.committed_other,
                Some(ReservationOutcome::Open) => &mut report.open,
                Some(ReservationOutcome::Released) => &mut report.released,
            };
            row.push(checked);
        }
        report
    }

    /// `Some` once when the entries reach 75 % of the cap; quiet while they stay there, armed
    /// again once they fall below. The caller asks after each fill and each sweep.
    pub fn crossed_watermark(&self) -> Option<Crossing> {
        let mut inner = self.lock();
        let entries = inner.entries.len();
        let above = entries.saturating_mul(4) >= self.cap.saturating_mul(3);
        if !above {
            inner.watermark_fired = false;
            return None;
        }
        if inner.watermark_fired {
            return None;
        }
        inner.watermark_fired = true;
        Some(Crossing {
            entries,
            cap: self.cap,
        })
    }

    /// Serializes, validates shapes and bounds with the loader's own function, MACs and writes
    /// atomically. Any failure, a validation failure included (the daemon never writes a shape
    /// or bound the load would refuse), leaves the store degraded and the old file whole. An
    /// entry kept in memory only is left out of the file; while one lives the write still
    /// happens, but the result is an error and the store stays degraded.
    fn persist(&self, inner: &mut Inner) -> Result<(), PendingError> {
        let result = self
            .encode(inner)
            .and_then(|bytes| write_atomically(&self.path, &bytes).map_err(PendingError::Write))
            .and_then(|()| {
                if inner.entries.values().any(|e| e.memory_only) {
                    Err(PendingError::MemoryOnly)
                } else {
                    Ok(())
                }
            });
        inner.degraded = result.is_err();
        result
    }

    fn encode(&self, inner: &Inner) -> Result<Vec<u8>, PendingError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let file = FileBody {
            format: PENDING_FORMAT,
            network: self.network.to_string(),
            chain: hex::encode(self.chain),
            entries: inner
                .entries
                .iter()
                .filter(|(_, e)| !e.memory_only)
                .map(|(id, e)| FileEntry {
                    id: hex::encode(id.0),
                    reservation: e.reservation,
                    txid: e.txid.clone(),
                    amount_zats: e.amount_zats,
                    created_at: e.created_at,
                    expires_at: e.expires_at,
                    tor: e.tor,
                    sealed: b64.encode(&e.sealed),
                })
                .collect(),
        };
        validate_body(&file, self.cap).map_err(|why| {
            PendingError::Write(std::io::Error::other(format!(
                "refusing to write an entry whose shape the load would refuse: {why}"
            )))
        })?;
        let mut bytes = serde_json::to_vec(&file)
            .map_err(|e| PendingError::Write(std::io::Error::other(e.to_string())))?;
        let mac = self.keys.mac_hex(&bytes)?;
        bytes.push(b'\n');
        bytes.extend_from_slice(mac.as_bytes());
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Test hook between the room check and the take in [`PendingStore::reserve_slot`].
    #[cfg(test)]
    fn in_slot_window(&self) {
        if let Some(hook) = SLOT_WINDOW.with(std::cell::Cell::take) {
            hook(self);
        }
    }

    /// Whether the store's lock is free right now, without blocking. Inside the slot window it
    /// is held by the caller of the hook when the check and the take are one step.
    #[cfg(test)]
    fn lock_is_free(&self) -> bool {
        self.inner.try_lock().is_ok()
    }

    /// Puts an entry with an arbitrary plaintext into memory, as a later format-1 writer could.
    #[cfg(test)]
    fn inject_plaintext(&self, id: EntryId, reservation: u64, plain: &[u8]) {
        let txid = Some(TEST_TXID.to_string());
        let sealed = seal_plain(&self.keys, &ad(&id, reservation, txid.as_deref()), plain)
            .unwrap_or_default();
        self.lock().entries.insert(
            id,
            Entry {
                reservation,
                txid,
                amount_zats: 1,
                // The tests' clock: T0 + 20, live for 600 s.
                created_at: 1_800_000_020,
                expires_at: 1_800_000_620,
                tor: false,
                sealed,
                deadline: Instant::now() + Duration::from_secs(600),
                memory_only: false,
            },
        );
    }

    /// Rewrites every entry in memory into a shape a format-1 writer or a bug could leave
    /// (tests).
    #[cfg(test)]
    pub(crate) fn tamper_for_tests(&self, how: Tamper) {
        let mut inner = self.lock();
        for (id, e) in inner.entries.iter_mut() {
            match how {
                Tamper::NoTxid => {
                    e.txid = None;
                    e.sealed = seal(&self.keys, &ad(id, e.reservation, None), KIND_PROOF, b"p")
                        .unwrap_or_default();
                }
                Tamper::ProofNotText => {
                    e.sealed = seal(
                        &self.keys,
                        &ad(id, e.reservation, e.txid.as_deref()),
                        KIND_PROOF,
                        &[0xff, 0xfe],
                    )
                    .unwrap_or_default();
                }
                Tamper::NoProof => {
                    e.sealed = seal(
                        &self.keys,
                        &ad(id, e.reservation, e.txid.as_deref()),
                        KIND_NO_PROOF,
                        &[],
                    )
                    .unwrap_or_default();
                }
                Tamper::Unopenable => {
                    if let Some(b) = e.sealed.last_mut() {
                        *b ^= 1;
                    }
                }
            }
        }
    }

    /// Leaves the store's lock poisoned, as a bug that panics while holding it would (tests).
    #[cfg(test)]
    pub(crate) fn poison_for_tests(&self) {
        let _ = std::thread::scope(|sc| {
            sc.spawn(|| {
                let _held = self.inner.lock();
                panic!("injected: a bug while the store is locked");
            })
            .join()
        });
    }

    /// Every live entry's clear fields, in id order (tests).
    #[cfg(test)]
    pub(crate) fn views(&self, at: Instant) -> Vec<EntryView> {
        self.lock()
            .entries
            .values()
            .filter_map(|e| view(e, at))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn with_cap(mut self, cap: usize) -> Self {
        self.cap = cap;
        self
    }

    /// Puts an entry into memory without any check, as a bug elsewhere could.
    #[cfg(test)]
    fn inject_unvalidated(&self, id: EntryId, reservation: u64, txid: Option<String>) {
        let mut inner = self.lock();
        inner.entries.insert(
            id,
            Entry {
                reservation,
                txid,
                amount_zats: 1,
                created_at: 0,
                expires_at: 1,
                tor: false,
                sealed: vec![0; SEALED_LEN],
                deadline: Instant::now() + Duration::from_secs(1),
                memory_only: false,
            },
        );
    }

    /// Puts an entry into memory the way any format-1 writer could, including the shapes this
    /// binary never writes itself (no txid, a reserved kind). Not persisted.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn inject_raw(
        &self,
        id: EntryId,
        reservation: u64,
        txid: Option<String>,
        amount_zats: u64,
        created_at: u64,
        expires_at: u64,
        tor: bool,
        kind: u8,
        content: &[u8],
    ) {
        let sealed = seal(
            &self.keys,
            &ad(&id, reservation, txid.as_deref()),
            kind,
            content,
        )
        .unwrap_or_default();
        let mut inner = self.lock();
        inner.entries.insert(
            id,
            Entry {
                reservation,
                txid,
                amount_zats,
                created_at,
                expires_at,
                tor,
                sealed,
                deadline: Instant::now() + Duration::from_secs(expires_at - created_at),
                memory_only: false,
            },
        );
    }
}

/// The clear fields of `e`, unless it has expired by `at`.
fn view(e: &Entry, at: Instant) -> Option<EntryView> {
    if !e.live_at(at) {
        return None;
    }
    let remaining = e.deadline.duration_since(at);
    Some(EntryView {
        reservation: e.reservation,
        txid: e.txid.clone(),
        amount_zats: e.amount_zats,
        created_at: e.created_at,
        expires_at: e.expires_at,
        tor: e.tor,
        remaining,
    })
}

// ---------------------------------------------------------------------------------------------
// Operator commands: `zenvoyd pending discard` and `zenvoyd ledger reset`

/// How many entries a moved-aside file held, as far as can be told without trusting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// The file passed its MAC under this seed's key and held this many entries.
    Verified(usize),
    /// The file could not be read whole, failed its MAC, or did not parse after it.
    Unverified,
}

/// Where a moved-aside store went.
#[derive(Debug)]
pub struct MovedAside {
    pub backup: PathBuf,
    pub count: Count,
}

/// `pending.json.<ts>.bak` in `dir`.
pub fn backup_path(dir: &Path, ts: u64) -> PathBuf {
    dir.join(format!("{PENDING_FILE}.{ts}.bak"))
}

/// Moves the store of `dir` to [`backup_path`]`(dir, ts)`, as is: the operator's way out of a
/// store the load refuses (`zenvoyd pending discard`), and part of `zenvoyd ledger reset`. A
/// retry of a request whose entry was moved pays again. `None` when there is no store.
///
/// `_held` proves the caller holds the ledger's lock (no daemon is running). An existing path
/// at the backup's name, a dangling link included, is never replaced: the call fails and moves
/// nothing. The count comes from a bounded read checked with this seed's MAC key; the contents
/// are never printed, and the backup is never read again.
pub fn move_aside(
    dir: &Path,
    keys: &PendingKeys,
    ts: u64,
    _held: &impl HoldsLedgerLock,
) -> Result<Option<MovedAside>, PendingError> {
    let path = dir.join(PENDING_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PendingError::Inspect(e)),
    };
    let backup = backup_path(dir, ts);
    ensure_backup_free(&backup)?;
    // Only a regular file is counted; anything else is moved without being opened.
    let count = if meta.file_type().is_file() {
        count_entries(&path, keys)
    } else {
        Count::Unverified
    };
    #[cfg(test)]
    if let Some(hook) = BEFORE_MOVE.with(std::cell::Cell::take) {
        hook();
    }
    // A new name, then the old one goes: creating the link fails if anything appeared at
    // `backup` since the check above (another process of the same user included), so an
    // earlier backup is never replaced. The link is of the path itself (a symbolic link is
    // not followed); a directory in the store's place cannot be linked and is refused.
    match hard_link(&path, &backup) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(PendingError::BackupExists(backup));
        }
        Err(e) => return Err(PendingError::CannotLink(e)),
    }
    // Both names exist until this succeeds; if it fails or is lost to a crash, the store is
    // still in place and the next start reuses its entries, which pays nothing.
    std::fs::remove_file(&path).map_err(PendingError::Write)?;
    // The move happened; a failed directory sync is not reported as "nothing was moved".
    #[cfg(unix)]
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    Ok(Some(MovedAside { backup, count }))
}

/// A second name for `path` at `to`; fails if anything is at `to`.
fn hard_link(path: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_LINK.with(|f| f.replace(false)) {
        return Err(std::io::Error::from(std::io::ErrorKind::Unsupported));
    }
    std::fs::hard_link(path, to)
}

/// Name of the empty file [`ensure_can_link`] links and removes.
const LINK_PROBE: &str = ".pending-link-probe";

/// `Ok` when there is no store in `dir`, or when `dir`'s filesystem can give a file a second
/// name, which moving the store aside needs. Checked by `ledger reset` before the ledger is
/// touched, so a filesystem without hard links refuses the whole reset.
pub fn ensure_can_link(dir: &Path) -> Result<(), PendingError> {
    match std::fs::symlink_metadata(dir.join(PENDING_FILE)) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(PendingError::Inspect(e)),
    }
    let probe = dir.join(LINK_PROBE);
    let linked = dir.join(format!("{LINK_PROBE}.link"));
    // Left over by an earlier probe that crashed.
    for p in [&probe, &linked] {
        match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(PendingError::Inspect(e))
            }
            _ => {}
        }
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(PendingError::Inspect)?;
    let result = hard_link(&probe, &linked).map_err(PendingError::CannotLink);
    let _ = std::fs::remove_file(&linked);
    let _ = std::fs::remove_file(&probe);
    result
}

/// `Ok` only when nothing at all is at `backup`, a dangling link included; an existing path
/// is `BackupExists` and an error other than "not found" refuses too.
pub fn ensure_backup_free(backup: &Path) -> Result<(), PendingError> {
    match std::fs::symlink_metadata(backup) {
        Ok(_) => Err(PendingError::BackupExists(backup.to_path_buf())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PendingError::Inspect(e)),
    }
}

/// The entry count of the file at `path` if it passes its MAC under `keys`. Nothing else is
/// checked: the count is for the operator's line, not a reason to keep or refuse the file.
fn count_entries(path: &Path, keys: &PendingKeys) -> Count {
    #[derive(Deserialize)]
    struct EntriesOnly {
        entries: Vec<serde::de::IgnoredAny>,
    }
    let Ok(raw) = read_bounded(path) else {
        return Count::Unverified;
    };
    let Ok(body) = verify_envelope(keys, &raw) else {
        return Count::Unverified;
    };
    serde_json::from_slice::<EntriesOnly>(body)
        .map_or(Count::Unverified, |b| Count::Verified(b.entries.len()))
}

/// `zenvoyd pending discard`: takes the ledger's lock first (refused while a daemon runs; the
/// ledger itself need not be intact), then moves the store aside ([`move_aside`]).
pub fn discard(
    dir: &Path,
    keys: &PendingKeys,
    ts: u64,
) -> Result<Option<MovedAside>, PendingError> {
    let lock = LedgerLock::acquire(&dir.join(LEDGER_FILE)).map_err(PendingError::Lock)?;
    let moved = move_aside(dir, keys, ts, &lock)?;
    drop(lock);
    Ok(moved)
}

/// Splits the file into its two lines and checks the MAC over the exact body bytes.
fn verify_envelope<'r>(keys: &PendingKeys, raw: &'r [u8]) -> Result<&'r [u8], PendingError> {
    let text = raw
        .strip_suffix(b"\n")
        .ok_or(PendingError::Malformed("no final newline"))?;
    let mut lines = text.split(|b| *b == b'\n');
    let (Some(body), Some(mac), None) = (lines.next(), lines.next(), lines.next()) else {
        return Err(PendingError::Malformed("not exactly two lines"));
    };
    if body.is_empty() || mac.len() != 64 {
        return Err(PendingError::Malformed(
            "empty body or MAC of the wrong length",
        ));
    }
    if !mac
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(PendingError::Malformed("MAC is not lowercase hex"));
    }
    let given = hex::decode(mac).map_err(|_| PendingError::Malformed("MAC is not hex"))?;
    keys.mac_of(body)?
        .verify_slice(&given)
        .map_err(|_| PendingError::Mac)?;
    Ok(body)
}

/// `at` + `secs` on the monotonic clock, checked: callers pass at most [`MAX_LIFETIME_SECS`],
/// and an overflow is an error rather than a panic.
fn deadline_after(at: Instant, secs: u64) -> Result<Instant, PendingError> {
    at.checked_add(Duration::from_secs(secs))
        .ok_or(PendingError::Entry("expiry beyond the monotonic clock"))
}

/// `at` + `secs` on the monotonic clock, or the furthest instant it can hold after `at`: an
/// entry recorded after a payment is never lost to an overflow.
fn saturating_deadline(at: Instant, secs: u64) -> Instant {
    if let Some(d) = at.checked_add(Duration::from_secs(secs)) {
        return d;
    }
    let (mut lo, mut hi) = (0u64, secs);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if at.checked_add(Duration::from_secs(mid)).is_some() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    at.checked_add(Duration::from_secs(lo)).unwrap_or(at)
}

fn network_str(n: NetworkKind) -> &'static str {
    match n {
        NetworkKind::Testnet => "testnet",
        NetworkKind::Mainnet => "mainnet",
    }
}

// ---------------------------------------------------------------------------------------------
// File body and the one validation shared by the writer and the loader

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBody {
    format: u32,
    network: String,
    chain: String,
    entries: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntry {
    id: String,
    reservation: u64,
    /// Present in every entry, `null` allowed (a later writer's entry without a txid yet).
    #[serde(deserialize_with = "required_option")]
    txid: Option<String>,
    amount_zats: u64,
    created_at: u64,
    expires_at: u64,
    tor: bool,
    sealed: String,
}

/// Makes an `Option` field required (serde otherwise reads a missing one as `None`).
fn required_option<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

/// An entry as decoded by [`validate_body`].
struct Checked {
    id: EntryId,
    reservation: u64,
    txid: Option<String>,
    amount_zats: u64,
    created_at: u64,
    expires_at: u64,
    tor: bool,
    sealed: Vec<u8>,
}

/// Shapes and bounds only. Never depends on the current time or the current `--max-wait`:
/// expiry is applied after it, by clamping, never by refusing.
fn validate_body(file: &FileBody, cap: usize) -> Result<Vec<Checked>, &'static str> {
    if file.format != PENDING_FORMAT {
        return Err("unknown format");
    }
    if file.network != "testnet" && file.network != "mainnet" {
        return Err("unknown network");
    }
    if decode_hex32(&file.chain).is_none() {
        return Err("chain id is not 32 bytes of lowercase hex");
    }
    if file.entries.len() > cap {
        return Err("more entries than the cap");
    }
    let mut out: Vec<Checked> = Vec::with_capacity(file.entries.len());
    for e in &file.entries {
        let c = validate_entry(e)?;
        if out.last().is_some_and(|prev| prev.id >= c.id) {
            return Err("entry ids not strictly ascending");
        }
        out.push(c);
    }
    Ok(out)
}

fn validate_entry(e: &FileEntry) -> Result<Checked, &'static str> {
    let id = decode_hex32(&e.id).ok_or("id is not 32 bytes of lowercase hex")?;
    if let Some(t) = &e.txid {
        check_txid(t)?;
    }
    if e.created_at > e.expires_at {
        return Err("created after it expires");
    }
    if e.expires_at - e.created_at > MAX_LIFETIME_SECS {
        return Err("lifetime over the bound");
    }
    if e.sealed.len() != SEALED_B64_LEN {
        return Err("sealed content of the wrong length");
    }
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(&e.sealed)
        .map_err(|_| "sealed content is not base64")?;
    if sealed.len() != SEALED_LEN {
        return Err("sealed content of the wrong length");
    }
    Ok(Checked {
        id: EntryId(id),
        reservation: e.reservation,
        txid: e.txid.clone(),
        amount_zats: e.amount_zats,
        created_at: e.created_at,
        expires_at: e.expires_at,
        tor: e.tor,
        sealed,
    })
}

fn check_txid(t: &str) -> Result<(), &'static str> {
    if t.is_empty() || t.len() > MAX_TXID_BYTES || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("txid out of shape (1 to 128 printable ASCII bytes, no space)");
    }
    Ok(())
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Sealing

/// Associated data: id (32) || reservation (8, BE) || txid flag (1) || txid length (2, BE) ||
/// txid. A blob cannot move between entries, nor survive a change of its txid.
fn ad(id: &EntryId, reservation: u64, txid: Option<&str>) -> Vec<u8> {
    let t = txid.unwrap_or_default().as_bytes();
    let mut out = Vec::with_capacity(32 + 8 + 3 + t.len());
    out.extend_from_slice(&id.0);
    out.extend_from_slice(&reservation.to_be_bytes());
    out.push(u8::from(txid.is_some()));
    // The txid is bounded far below u16::MAX by validation; saturate rather than wrap.
    out.extend_from_slice(&u16::try_from(t.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(t);
    out
}

fn seal(keys: &PendingKeys, ad: &[u8], kind: u8, content: &[u8]) -> Result<Vec<u8>, PendingError> {
    seal_plain(keys, ad, &layout(kind, content)?)
}

/// The fixed-length plaintext of kinds 0 and 1: kind || len (u16 BE) || content || zeros.
fn layout(kind: u8, content: &[u8]) -> Result<Zeroizing<Vec<u8>>, PendingError> {
    let len = u16::try_from(content.len())
        .ok()
        .filter(|l| usize::from(*l) <= MAX_PAYMENT_PROOF_BYTES)
        .ok_or(PendingError::Entry("proof longer than the bound"))?;
    let mut plain = Zeroizing::new(vec![0u8; PLAINTEXT_LEN]);
    plain[0] = kind;
    plain[1..3].copy_from_slice(&len.to_be_bytes());
    plain[3..3 + content.len()].copy_from_slice(content);
    Ok(plain)
}

/// Seals a plaintext of [`PLAINTEXT_LEN`] bytes under a fresh random nonce.
fn seal_plain(keys: &PendingKeys, ad: &[u8], plain: &[u8]) -> Result<Vec<u8>, PendingError> {
    if plain.len() != PLAINTEXT_LEN {
        return Err(PendingError::Entry("plaintext of the wrong length"));
    }
    #[cfg(test)]
    if FAIL_SEAL.with(std::cell::Cell::get) {
        return Err(PendingError::Entry("the OS random source failed"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| PendingError::Entry("the OS random source failed"))?;
    let ct = keys
        .cipher()?
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: ad,
            },
        )
        .map_err(|_| PendingError::Entry("sealing failed"))?;
    let mut out = Vec::with_capacity(SEALED_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(keys: &PendingKeys, ad: &[u8], sealed: &[u8]) -> Result<Opened, PendingError> {
    if sealed.len() != SEALED_LEN {
        return Err(PendingError::Sealed);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let plain = Zeroizing::new(
        keys.cipher()?
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: ad })
            .map_err(|_| PendingError::Sealed)?,
    );
    // The kind decides the layout, so it is read first: a kind this binary does not know is
    // "no usable proof" whatever follows it, and never refuses the start.
    let Some(&kind) = plain.first() else {
        return Err(PendingError::Sealed);
    };
    if kind != KIND_PROOF && kind != KIND_NO_PROOF {
        return Ok(Opened::Unusable);
    }
    let Some(len) = plain.get(1..3) else {
        return Err(PendingError::Sealed);
    };
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let Some(content) = plain.get(3..3 + len) else {
        return Err(PendingError::Sealed);
    };
    if plain
        .get(3 + len..)
        .is_some_and(|pad| pad.iter().any(|b| *b != 0))
    {
        return Err(PendingError::Sealed);
    }
    match kind {
        KIND_PROOF => Ok(Opened::Proof(Zeroizing::new(content.to_vec()))),
        _ if len == 0 => Ok(Opened::NoProof),
        _ => Err(PendingError::Sealed),
    }
}

// ---------------------------------------------------------------------------------------------
// File I/O

fn tmp_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".new");
    PathBuf::from(p)
}

/// Opens `path` for reading only if it is a regular file: a link is not followed and the open
/// never waits (on Unix), and the type is checked on the opened handle.
fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// Reads at most [`MAX_FILE_BYTES`]; a larger file is refused before anything is parsed.
fn read_bounded(path: &Path) -> Result<Vec<u8>, PendingError> {
    let f = open_regular(path).map_err(PendingError::Read)?;
    let mut raw = Vec::new();
    f.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(PendingError::Read)?;
    if raw.len() > MAX_FILE_BYTES {
        return Err(PendingError::Oversized {
            limit: MAX_FILE_BYTES,
        });
    }
    Ok(raw)
}

/// `<file>.new` (created new, 0600 on Unix), written and fsynced, renamed over the file, and
/// the directory fsynced on Unix. The file is the old version or the new one, never a mix.
/// Durability is claimed for Linux only (ADR-0007); Windows has no directory fsync.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = tmp_path(path);
    // A leftover of an earlier failed write in this run; only the ledger-lock holder writes.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let result = (|| {
        let mut f = create_tmp(&tmp)?;
        write_and_sync(&mut f, bytes)?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(dir) = path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Creates the temporary file exclusively (`O_CREAT | O_EXCL`, 0600 on Unix): it fails on any
/// existing path, a symlink included (live or dangling), so nothing planted there is followed
/// or written through.
fn create_tmp(tmp: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(tmp)
}

#[cfg(not(test))]
fn write_and_sync(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    f.write_all(bytes)?;
    f.sync_all()
}

/// Test builds can make the write fail the way a full disk does.
#[cfg(test)]
#[derive(Clone, Copy)]
enum Fail {
    /// Half the bytes reach the temporary file, then the write errors.
    Write,
    /// Everything is written, then the fsync errors.
    Sync,
}

#[cfg(test)]
const TEST_TXID: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[cfg(test)]
type SlotHook = Box<dyn FnOnce(&PendingStore)>;

#[cfg(test)]
thread_local! {
    static SLOT_WINDOW: std::cell::Cell<Option<SlotHook>> = const { std::cell::Cell::new(None) };
    static FAIL: std::cell::Cell<Option<Fail>> = const { std::cell::Cell::new(None) };
    /// Makes the next sealings fail the way a broken OS random source does.
    static FAIL_SEAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static ON_WRITE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    static BEFORE_MOVE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    /// Makes the next hard link on this thread fail as on a filesystem without them.
    static FAIL_LINK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test builds: the next hard link on this thread fails as on a filesystem without them.
#[cfg(test)]
pub(crate) fn fail_next_link() {
    FAIL_LINK.with(|f| f.set(true));
}

/// Test builds: makes the next write on this thread fail the way a full disk does.
#[cfg(test)]
pub(crate) fn fail_next_write() {
    FAIL.with(|f| f.set(Some(Fail::Write)));
}

/// Test builds: makes the sealings on this thread fail (or work again).
#[cfg(test)]
pub(crate) fn fail_sealing(on: bool) {
    FAIL_SEAL.with(|f| f.set(on));
}

/// Test builds: runs `hook` on this thread just before the next move aside.
#[cfg(test)]
pub(crate) fn before_next_move(hook: Box<dyn FnOnce()>) {
    BEFORE_MOVE.with(|h| h.set(Some(hook)));
}

/// Test builds: runs `hook` at the start of the next write on this thread.
#[cfg(test)]
pub(crate) fn on_next_write(hook: Box<dyn FnOnce()>) {
    ON_WRITE.with(|h| h.set(Some(hook)));
}

#[cfg(test)]
fn write_and_sync(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(hook) = ON_WRITE.with(std::cell::Cell::take) {
        hook();
    }
    match FAIL.with(std::cell::Cell::take) {
        Some(Fail::Write) => {
            f.write_all(&bytes[..bytes.len() / 2])?;
            Err(std::io::Error::other("injected: disk full"))
        }
        Some(Fail::Sync) => {
            f.write_all(bytes)?;
            Err(std::io::Error::other("injected: fsync failed"))
        }
        None => {
            f.write_all(bytes)?;
            f.sync_all()
        }
    }
}

#[cfg(test)]
mod tests;
