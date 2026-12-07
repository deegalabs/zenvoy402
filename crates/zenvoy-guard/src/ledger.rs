//! Append-only, HMAC-chained spend ledger (ADR-0010).
//!
//! Each line is a JSON entry whose `mac` = HMAC-SHA256(key, prev_mac || canonical body).
//! The key is derived from the wallet seed, so an attacker without the seed can neither
//! edit, reorder, insert nor forge entries (including a fresh genesis). A missing ledger is
//! an error — callers must fail closed; only an operator with the passphrase may re-create it.

use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const LEDGER_FILE: &str = "ledger.jsonl";
/// The format this binary writes and the newest it reads (ADR-0021). A ledger whose genesis
/// carries no `format` is format 1 (everything written before ADR-0021) and still opens.
pub const LEDGER_FORMAT: u32 = 2;
const KEY_LABEL: &[u8] = b"zenvoy402/ledger-mac/v1";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error(
        "spend ledger missing at {0}: refusing to pay (operator must run `zenvoyd ledger reset`)"
    )]
    Missing(String),
    #[error("spend ledger already exists at {0}")]
    AlreadyExists(String),
    #[error("spend ledger integrity check failed at line {line}: {reason}")]
    Tampered { line: usize, reason: String },
    #[error(
        "spend ledger ends with an incomplete last line ({bytes} bytes, as after a crash during a write); \
         refusing to pay: the operator must run `zenvoyd ledger repair`"
    )]
    TornTail { bytes: usize },
    #[error(
        "spend ledger is format {found}, newer than this zenvoyd understands (format {supported}); \
         refusing to pay: upgrade zenvoyd, never edit the ledger"
    )]
    UnsupportedFormat { found: u32, supported: u32 },
    #[error(
        "spend ledger write failed earlier in this process; refusing further writes until zenvoyd is restarted (then `zenvoyd ledger repair` if it asks)"
    )]
    Poisoned,
    #[error("spend ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("spend ledger serialization error: {0}")]
    Serde(String),
    #[error("could not derive the ledger key")]
    Key,
    #[error(
        "spend ledger is in use by another zenvoyd process (stop it, or send it SIGUSR1 to pause)"
    )]
    Locked,
}

/// MAC key derived from the wallet seed. Zeroized on drop; never logged.
pub struct LedgerKey(Zeroizing<[u8; 32]>);

impl LedgerKey {
    /// Derives the ledger MAC key from the wallet seed (domain-separated by a fixed label).
    pub fn derive(seed: &[u8]) -> Result<Self, LedgerError> {
        if seed.len() < 32 {
            return Err(LedgerError::Key);
        }
        let mut mac = HmacSha256::new_from_slice(seed).map_err(|_| LedgerError::Key)?;
        mac.update(KEY_LABEL);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(Self(out))
    }

    fn mac(&self) -> Result<HmacSha256, LedgerError> {
        HmacSha256::new_from_slice(self.0.as_ref()).map_err(|_| LedgerError::Key)
    }
}

impl std::fmt::Debug for LedgerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LedgerKey([REDACTED])")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Genesis {
        created_at: u64,
        /// The ledger format (ADR-0021). Absent on ledgers written before that ADR (format 1).
        /// A binary from before the ADR refuses a ledger that carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<u32>,
    },
    Reserve {
        id: u64,
        ts: u64,
        host: String,
        pay_to: String,
        /// The price: what the merchant is paid.
        amount_zats: u64,
        resource: String,
        /// The network-fee ceiling reserved on top of the price (ADR-0019). Absent on lines
        /// written before that ADR; the guard then reads the policy's current ceiling.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fee_ceiling_zats: Option<u64>,
    },
    Commit {
        id: u64,
        ts: u64,
        txid: String,
    },
    Release {
        id: u64,
        ts: u64,
        reason: String,
    },
    Internal {
        id: u64,
        ts: u64,
        purpose: String,
        /// The fee ceiling this self-transfer is accounted for (ADR-0019). Absent on lines
        /// written before that ADR; the guard then reads the policy's current ceiling.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fee_ceiling_zats: Option<u64>,
    },
    /// Operator kill switch engaged: every payment and internal operation is denied.
    Pause {
        ts: u64,
        reason: String,
    },
    /// Operator released the kill switch.
    Resume {
        ts: u64,
    },
    /// The daemon loaded a policy file with this SHA-256 (recorded when it changes).
    PolicyLoaded {
        ts: u64,
        sha256: String,
    },
    /// A spend intent was denied (throttled: once per host+code per minute).
    Denied {
        ts: u64,
        host: String,
        code: String,
        /// Denials since the previous written one that were not written (the per-minute cap).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suppressed: Option<u64>,
    },
    /// The daemon started using the wallet database with this identity (ADR-0032): written
    /// when an account is first seen in a database other than the last one recorded. Startup
    /// reconciliation releases a reservation only when the record in effect at its `reserve`
    /// names the database it reconciles against. An empty `id` names no database (the
    /// daemon could not show which one it uses) and matches nothing. A binary from before
    /// ADR-0032 refuses a ledger that carries it (unknown kind, fail closed).
    WalletDatabase {
        ts: u64,
        id: String,
    },
}

impl Event {
    /// The entry's kind, as written in the file.
    pub fn kind(&self) -> &'static str {
        match self {
            Event::Genesis { .. } => "genesis",
            Event::Reserve { .. } => "reserve",
            Event::Commit { .. } => "commit",
            Event::Release { .. } => "release",
            Event::Internal { .. } => "internal",
            Event::Pause { .. } => "pause",
            Event::Resume { .. } => "resume",
            Event::PolicyLoaded { .. } => "policy_loaded",
            Event::Denied { .. } => "denied",
            Event::WalletDatabase { .. } => "wallet_database",
        }
    }

    pub fn ts(&self) -> u64 {
        match self {
            Event::Genesis { created_at, .. } => *created_at,
            Event::Reserve { ts, .. }
            | Event::Commit { ts, .. }
            | Event::Release { ts, .. }
            | Event::Internal { ts, .. }
            | Event::Pause { ts, .. }
            | Event::Resume { ts }
            | Event::PolicyLoaded { ts, .. }
            | Event::Denied { ts, .. }
            | Event::WalletDatabase { ts, .. } => *ts,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    seq: u64,
    event: Event,
    mac: String,
}

#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    event: &'a Event,
}

pub struct Ledger {
    path: PathBuf,
    key: LedgerKey,
    events: Vec<Event>,
    last_mac: [u8; 32],
    /// The MAC of entry 0 (see [`Ledger::chain_id`]).
    genesis_mac: [u8; 32],
    /// Set when an append failed part-way: the file may hold bytes this value does not know
    /// about, so no later append may land after them (I-119).
    poisoned: bool,
    /// Exclusive advisory lock on `<ledger>.lock`, held for the lifetime of this value so two
    /// processes can never append to (and fork) the same HMAC chain. Keep this the last field:
    /// fields drop in declaration order, and nothing that can still write the ledger may drop
    /// after the lock is released.
    _lock: LockFile,
}

/// The handle on `<ledger>.lock`. The lock belongs to the open file description, and a child
/// process started by any thread holds a copy of that description from its fork until its exec
/// closes it (the handle is close-on-exec, but not before the exec). Closing alone would leave
/// the lock held by that copy for a moment after the drop, so a reopen in the same process
/// right after the drop could see [`LedgerError::Locked`] (#107; no zenvoyd command that holds
/// the ledger starts a child today, a future helper could). The drop unlocks explicitly first,
/// which releases the lock whatever copies still exist. On a handle that never took the lock
/// (`load_locked`, while `reset` holds it through another description) the unlock does nothing.
///
/// Never wrap a copy of a held handle, and never fork this process without exec while a ledger
/// is alive: any copy that runs this drop releases the holder's lock.
///
/// Rejected (ADR-0021, amendment 2026-11-20): OFD `fcntl` locks follow the same last-close rule,
/// and classic `fcntl` locks belong to the process, so two ledgers in one process would not
/// exclude each other and closing any descriptor of the file (the second handle of `reset`)
/// would release the lock.
struct LockFile(std::fs::File);

impl Drop for LockFile {
    fn drop(&mut self) {
        // Nothing to do on failure: the close that follows releases the lock as before.
        let _ = self.0.unlock();
    }
}

fn acquire_lock(path: &Path) -> Result<LockFile, LedgerError> {
    let lock_path = path.with_extension("lock");
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(&lock_path)?;
    match f.try_lock() {
        Ok(()) => Ok(LockFile(f)),
        Err(std::fs::TryLockError::WouldBlock) => Err(LedgerError::Locked),
        Err(std::fs::TryLockError::Error(e)) => Err(LedgerError::Io(e)),
    }
}

/// The ledger's exclusive lock without the ledger: for operator commands on files that only a
/// holder of the lock may touch (the pending-payment store) and that need no intact ledger.
/// Taking it fails with [`LedgerError::Locked`] while any other process, a running daemon
/// included, holds the ledger. Nothing is read or written besides `<ledger>.lock`.
pub struct LedgerLock {
    _lock: LockFile,
}

impl LedgerLock {
    /// Takes the exclusive lock of the ledger at `path` (which need not exist).
    pub fn acquire(path: &Path) -> Result<Self, LedgerError> {
        Ok(Self {
            _lock: acquire_lock(path)?,
        })
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Ledger {}
    impl Sealed for super::LedgerLock {}
}

/// A value that holds the ledger's exclusive lock for as long as it lives: an open [`Ledger`]
/// or a [`LedgerLock`]. Functions that touch files guarded by the lock take one as proof that
/// the caller took the lock first. Sealed: no other type can claim it.
pub trait HoldsLedgerLock: sealed::Sealed {}
impl HoldsLedgerLock for Ledger {}
impl HoldsLedgerLock for LedgerLock {}

/// What `Ledger::reset` did, for the operator's log.
#[derive(Debug)]
pub struct ResetReport {
    /// Where the previous ledger was moved (`None` when there was none).
    pub backup: Option<PathBuf>,
    /// The kill-switch reason carried into the new ledger (the old one was paused, or could not
    /// be read and so could not be shown not to be).
    pub carried_pause: Option<String>,
    /// The digest of the last policy the operator accepted, carried into the new ledger
    /// (ADR-0039); `None` when the old ledger recorded none or could not be verified, and then
    /// the daemon refuses to spend until `policy-accept`.
    pub carried_policy: Option<String>,
}

/// How much of the file a load accepted.
struct Loaded {
    ledger: Ledger,
    /// Bytes after the last newline: an append that did not finish.
    torn_bytes: usize,
    /// Length of the verified part (up to and including the last newline).
    complete_len: usize,
    /// The incomplete last line when it is, in fact, a whole entry that verifies as the next
    /// one and only lacks its newline.
    tail_event: Option<Event>,
}

/// What `Ledger::repair_tail` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Repair {
    /// Nothing followed the last newline.
    Whole,
    /// The last line was a whole, valid entry missing only its newline: the newline was added
    /// and nothing was removed. Carries the entry's kind.
    Completed(&'static str),
    /// An incomplete last line was removed.
    Truncated { bytes: usize },
}

impl Ledger {
    /// Creates a new ledger with a genesis entry. Fails if one already exists.
    pub fn create(path: &Path, key: LedgerKey, now: u64) -> Result<Self, LedgerError> {
        let lock = acquire_lock(path)?;
        Self::create_locked(path, key, now, lock, Some(LEDGER_FORMAT))
    }

    fn create_locked(
        path: &Path,
        key: LedgerKey,
        now: u64,
        lock: LockFile,
        format: Option<u32>,
    ) -> Result<Self, LedgerError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                LedgerError::AlreadyExists(path.display().to_string())
            }
            _ => LedgerError::Io(e),
        })?;
        let mut ledger = Self {
            path: path.to_path_buf(),
            key,
            events: Vec::new(),
            last_mac: [0u8; 32],
            genesis_mac: [0u8; 32],
            poisoned: false,
            _lock: lock,
        };
        ledger.append(Event::Genesis {
            created_at: now,
            format,
        })?;
        Ok(ledger)
    }

    /// Opens and fully verifies an existing ledger. Missing file → [`LedgerError::Missing`]; a
    /// last line without its newline → [`LedgerError::TornTail`] (nothing is repaired here).
    pub fn open(path: &Path, key: LedgerKey) -> Result<Self, LedgerError> {
        let loaded = Self::load(path, key)?;
        if loaded.torn_bytes > 0 {
            return Err(LedgerError::TornTail {
                bytes: loaded.torn_bytes,
            });
        }
        Ok(loaded.ledger)
    }

    /// Operator recovery after a write was cut short. Verifies every complete line first (a
    /// complete line that fails verification is tampering, never repaired). Then: a last line
    /// that is a whole, valid next entry missing only its newline is completed (it was written
    /// by the key holder, so it is kept); anything else after the last newline is truncated (an
    /// append that never finished was never acknowledged to a caller).
    pub fn repair_tail(path: &Path, key: LedgerKey) -> Result<Repair, LedgerError> {
        let loaded = Self::load(path, key)?;
        if loaded.torn_bytes == 0 {
            return Ok(Repair::Whole);
        }
        if loaded.complete_len == 0 {
            return Err(LedgerError::Tampered {
                line: 0,
                reason: "no complete entry to keep (use `zenvoyd ledger reset`)".into(),
            });
        }
        if let Some(event) = &loaded.tail_event {
            let mut f = OpenOptions::new().append(true).open(path)?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            return Ok(Repair::Completed(event.kind()));
        }
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(loaded.complete_len as u64)?;
        f.sync_all()?;
        Ok(Repair::Truncated {
            bytes: loaded.torn_bytes,
        })
    }

    /// Operator reset: takes the lock first (so a running daemon makes this fail with
    /// [`LedgerError::Locked`] before anything moves) and starts a new ledger. An engaged kill
    /// switch is carried over; when the old ledger is missing, empty, ends in an incomplete
    /// line or cannot be verified, the new one starts paused, because it cannot be shown that
    /// the old one was not paused. The new ledger (genesis and pause) is written and synced
    /// under a temporary name first, then the old one is moved to `backup` and the new one
    /// renamed into place: a failure never leaves an unpaused ledger behind (at worst none,
    /// which refuses to pay).
    pub fn reset(
        path: &Path,
        backup: &Path,
        key: LedgerKey,
        now: u64,
    ) -> Result<(Self, ResetReport), LedgerError> {
        let lock = acquire_lock(path)?;
        let old_exists = path.exists();
        if old_exists && backup.exists() {
            return Err(LedgerError::AlreadyExists(backup.display().to_string()));
        }
        let (carried_pause, carried_policy) = if old_exists {
            let old_key = LedgerKey(Zeroizing::new(*key.0));
            match Self::load_locked(path, old_key) {
                Ok(l) if l.ledger.events.is_empty() => (
                    Some("ledger reset: the previous ledger had no complete entry".into()),
                    None,
                ),
                Ok(l) if l.torn_bytes > 0 => (
                    Some(l.ledger.pause_reason().map_or_else(
                        || "ledger reset: the previous ledger ended in an incomplete line".into(),
                        str::to_owned,
                    )),
                    l.ledger.accepted_policy().map(str::to_owned),
                ),
                Ok(l) => (
                    l.ledger.pause_reason().map(str::to_owned),
                    l.ledger.accepted_policy().map(str::to_owned),
                ),
                Err(LedgerError::Io(e)) => return Err(LedgerError::Io(e)),
                Err(_) => (
                    Some("ledger reset: the previous ledger could not be verified".into()),
                    None,
                ),
            }
        } else {
            (
                Some("ledger reset: there was no previous ledger".into()),
                None,
            )
        };
        let tmp = path.with_extension("new");
        // Leftover of an earlier failed reset: safe to replace, the lock is held.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(LedgerError::Io(e)),
        }
        let mut ledger = Self::create_locked(&tmp, key, now, lock, Some(LEDGER_FORMAT))?;
        if let Some(sha256) = &carried_policy {
            ledger.append(Event::PolicyLoaded {
                ts: now,
                sha256: sha256.clone(),
            })?;
        }
        if let Some(reason) = &carried_pause {
            ledger.append(Event::Pause {
                ts: now,
                reason: reason.clone(),
            })?;
        }
        if old_exists {
            std::fs::rename(path, backup)?;
        }
        std::fs::rename(&tmp, path)?;
        ledger.path = path.to_path_buf();
        let report = ResetReport {
            backup: old_exists.then(|| backup.to_path_buf()),
            carried_pause,
            carried_policy,
        };
        Ok((ledger, report))
    }

    /// The digest of the last `policy_loaded` entry: the policy the operator last accepted
    /// (ADR-0039; entries written before it record a policy that was loaded).
    pub fn accepted_policy(&self) -> Option<&str> {
        self.events.iter().rev().find_map(|e| match e {
            Event::PolicyLoaded { sha256, .. } => Some(sha256.as_str()),
            _ => None,
        })
    }

    /// The reason of the engaged kill switch, if the last pause/resume entry is a pause.
    pub fn pause_reason(&self) -> Option<&str> {
        self.events.iter().rev().find_map(|e| match e {
            Event::Pause { reason, .. } => Some(Some(reason.as_str())),
            Event::Resume { .. } => Some(None),
            _ => None,
        })?
    }

    fn load(path: &Path, key: LedgerKey) -> Result<Loaded, LedgerError> {
        if !path.exists() {
            return Err(LedgerError::Missing(path.display().to_string()));
        }
        let lock = acquire_lock(path)?;
        Self::load_with_lock(path, key, lock)
    }

    /// `reset` already holds the lock: the file is read through a fresh handle on the lock-free
    /// path, then the held lock is handed to the value.
    fn load_locked(path: &Path, key: LedgerKey) -> Result<Loaded, LedgerError> {
        let lock = OpenOptions::new()
            .write(true)
            .open(path.with_extension("lock"))?;
        Self::load_with_lock(path, key, LockFile(lock))
    }

    fn load_with_lock(path: &Path, key: LedgerKey, lock: LockFile) -> Result<Loaded, LedgerError> {
        let data = std::fs::read(path)?;
        let complete_len = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let torn_bytes = data.len() - complete_len;
        let mut ledger = Self {
            path: path.to_path_buf(),
            key,
            events: Vec::new(),
            last_mac: [0u8; 32],
            genesis_mac: [0u8; 32],
            poisoned: false,
            _lock: lock,
        };
        for (i, raw) in data[..complete_len]
            .split_inclusive(|b| *b == b'\n')
            .enumerate()
        {
            let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
            let (event, mac) =
                ledger
                    .check_line(i as u64, raw)
                    .map_err(|reason| LedgerError::Tampered {
                        line: i + 1,
                        reason: reason.into(),
                    })?;
            if let Event::Genesis { format, .. } = &event {
                // After the MAC: only the key holder can write a genesis that says this.
                let found = format.unwrap_or(1);
                if found > LEDGER_FORMAT {
                    return Err(LedgerError::UnsupportedFormat {
                        found,
                        supported: LEDGER_FORMAT,
                    });
                }
            }
            if i == 0 {
                ledger.genesis_mac = mac;
            }
            ledger.last_mac = mac;
            ledger.events.push(event);
        }
        let tail_event = if torn_bytes > 0 && !ledger.events.is_empty() {
            let tail = &data[complete_len..];
            ledger
                .check_line(ledger.events.len() as u64, tail)
                .ok()
                .map(|(event, _)| event)
        } else {
            None
        };
        if ledger.events.is_empty() && torn_bytes == 0 {
            return Err(LedgerError::Tampered {
                line: 0,
                reason: "empty ledger".into(),
            });
        }
        Ok(Loaded {
            ledger,
            torn_bytes,
            complete_len,
            tail_event,
        })
    }

    /// Parses and verifies one line as entry number `seq` on top of the entries already loaded.
    fn check_line(&self, seq: u64, raw: &[u8]) -> Result<(Event, [u8; 32]), &'static str> {
        let parsed: Line = serde_json::from_slice(raw).map_err(|_| "unparseable entry")?;
        if parsed.seq != seq {
            return Err("sequence gap or reordering");
        }
        match (seq, &parsed.event) {
            (0, Event::Genesis { .. }) => {}
            (0, _) => return Err("first entry is not genesis"),
            (_, Event::Genesis { .. }) => return Err("unexpected genesis"),
            _ => {}
        }
        let expected = self
            .compute_mac(parsed.seq, &parsed.event)
            .map_err(|_| "could not compute the MAC")?;
        let given = hex::decode(&parsed.mac).map_err(|_| "bad mac encoding")?;
        if !constant_time_eq(&expected, &given) {
            return Err("MAC mismatch (edited, forged, or wrong key)");
        }
        Ok((parsed.event, expected))
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn next_id(&self) -> u64 {
        self.events.len() as u64
    }

    pub fn last_ts(&self) -> u64 {
        self.events.iter().map(Event::ts).max().unwrap_or(0)
    }

    /// The MAC of the genesis entry: names this chain. Another ledger, even one under the same
    /// seed, has another genesis MAC unless it was created in the same second with the same
    /// format. Files that belong to one ledger (the pending-payment store, ADR-0030) record it.
    pub fn chain_id(&self) -> [u8; 32] {
        self.genesis_mac
    }

    /// True when entry `id` exists and is a payment `Reserve` with that id. Reservation ids are
    /// positions in the chain, so this is one lookup.
    pub fn is_reserve(&self, id: u64) -> bool {
        usize::try_from(id)
            .ok()
            .and_then(|i| self.events.get(i))
            .is_some_and(|e| matches!(e, Event::Reserve { id: r, .. } if *r == id))
    }

    /// Appends one event, fsyncing before returning.
    pub fn append(&mut self, event: Event) -> Result<(), LedgerError> {
        if self.poisoned {
            return Err(LedgerError::Poisoned);
        }
        let seq = self.events.len() as u64;
        let mac = self.compute_mac(seq, &event)?;
        let line = Line {
            seq,
            event: event.clone(),
            mac: hex::encode(mac),
        };
        let mut text =
            serde_json::to_string(&line).map_err(|e| LedgerError::Serde(e.to_string()))?;
        text.push('\n');
        let mut f = OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => {
                    LedgerError::Missing(self.path.display().to_string())
                }
                _ => LedgerError::Io(e),
            })?;
        let old_len = f.metadata()?.len();
        if let Err(e) = write_and_sync(&mut f, text.as_bytes()) {
            // Part of the line (or all of it, unsynced) may be in the file. Cut back to what
            // this value knows when possible, and refuse every later write either way: after
            // a restart the file is whole, or ends in an incomplete line `ledger repair` fixes.
            // Through a second handle that is not append-only: on Windows an append-only
            // handle lacks the right to truncate, and the cut-back would silently never happen.
            drop(f);
            if let Ok(g) = OpenOptions::new().write(true).open(&self.path) {
                let _ = g.set_len(old_len);
                let _ = g.sync_all();
            }
            self.poisoned = true;
            return Err(LedgerError::Io(e));
        }
        if seq == 0 {
            self.genesis_mac = mac;
        }
        self.last_mac = mac;
        self.events.push(event);
        Ok(())
    }

    fn compute_mac(&self, seq: u64, event: &Event) -> Result<[u8; 32], LedgerError> {
        let body = serde_json::to_vec(&Body { seq, event })
            .map_err(|e| LedgerError::Serde(e.to_string()))?;
        let mut mac = self.key.mac()?;
        mac.update(&self.last_mac);
        mac.update(&body);
        let mut out = [0u8; 32];
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(out)
    }
}

#[cfg(not(test))]
fn write_and_sync(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    f.write_all(bytes)?;
    f.sync_all()
}

/// Test builds can make the write fail the way a full disk does (see `Fail`).
#[cfg(test)]
#[derive(Clone, Copy)]
enum Fail {
    /// Half the line reaches the file, then the write errors.
    Partial,
    /// The whole line is written, then the fsync errors.
    SyncError,
}

#[cfg(test)]
thread_local! {
    static FAIL: std::cell::Cell<Option<Fail>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn write_and_sync(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    match FAIL.with(std::cell::Cell::take) {
        Some(Fail::Partial) => {
            f.write_all(&bytes[..bytes.len() / 2])?;
            Err(std::io::Error::other("injected: disk full"))
        }
        Some(Fail::SyncError) => {
            f.write_all(bytes)?;
            Err(std::io::Error::other("injected: fsync failed"))
        }
        None => {
            f.write_all(bytes)?;
            f.sync_all()
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> LedgerKey {
        LedgerKey::derive(&[7u8; 64]).unwrap()
    }

    fn reserve(id: u64, amount: u64) -> Event {
        Event::Reserve {
            id,
            ts: 1000 + id,
            host: "a.com".into(),
            pay_to: "utest1x".into(),
            amount_zats: amount,
            resource: "/r".into(),
            fee_ceiling_zats: None,
        }
    }

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let mut l = Ledger::create(&path, key(), 1000).unwrap();
        l.append(reserve(1, 500)).unwrap();
        l.append(Event::Commit {
            id: 1,
            ts: 1002,
            txid: "aa".into(),
        })
        .unwrap();
        l.append(reserve(3, 700)).unwrap();
        (dir, path)
    }

    #[test]
    fn roundtrip_verifies() {
        let (_d, path) = setup();
        let l = Ledger::open(&path, key()).unwrap();
        assert_eq!(l.events().len(), 4);
        assert_eq!(l.next_id(), 4);
    }

    #[test]
    fn missing_ledger_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Ledger::open(&dir.path().join(LEDGER_FILE), key()),
            Err(LedgerError::Missing(_))
        ));
    }

    #[test]
    fn create_refuses_existing() {
        let (_d, path) = setup();
        assert!(matches!(
            Ledger::create(&path, key(), 5),
            Err(LedgerError::AlreadyExists(_))
        ));
    }

    #[test]
    fn edited_amount_is_detected() {
        let (_d, path) = setup();
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\"amount_zats\":700", "\"amount_zats\":1");
        std::fs::write(&path, text).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Tampered { line: 4, .. })
        ));
    }

    #[test]
    fn deleted_middle_line_is_detected() {
        let (_d, path) = setup();
        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        let kept = [lines[0].clone(), lines[2].clone(), lines[3].clone()].join("\n") + "\n";
        std::fs::write(&path, kept).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Tampered { .. })
        ));
    }

    #[test]
    fn forged_ledger_without_seed_is_rejected() {
        let (_d, path) = setup();
        // Attacker replaces the ledger with a fresh one made with a different key.
        std::fs::remove_file(&path).unwrap();
        Ledger::create(&path, LedgerKey::derive(&[9u8; 64]).unwrap(), 1000).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Tampered { line: 1, .. })
        ));
    }

    #[test]
    fn appended_garbage_is_detected() {
        let (_d, path) = setup();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(
            f,
            "{{\"seq\":4,\"event\":{{\"kind\":\"genesis\",\"created_at\":1}},\"mac\":\"00\"}}"
        )
        .unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Tampered { line: 5, .. })
        ));
    }

    #[test]
    fn the_lock_only_handle_and_an_open_ledger_exclude_each_other() {
        let (_d, path) = setup();
        let ledger = Ledger::open(&path, key()).unwrap();
        assert!(matches!(
            LedgerLock::acquire(&path),
            Err(LedgerError::Locked)
        ));
        drop(ledger);
        let lock = LedgerLock::acquire(&path).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Locked)
        ));
        assert!(matches!(
            LedgerLock::acquire(&path),
            Err(LedgerError::Locked)
        ));
        drop(lock);
        assert!(Ledger::open(&path, key()).is_ok());
        // No ledger needed: the lock of a ledger that does not exist is still exclusive.
        let absent = path.with_file_name("absent.jsonl");
        let first = LedgerLock::acquire(&absent).unwrap();
        assert!(matches!(
            LedgerLock::acquire(&absent),
            Err(LedgerError::Locked)
        ));
        assert!(!absent.exists());
        drop(first);
    }

    #[test]
    fn second_opener_is_locked_out_until_first_drops() {
        let (_d, path) = setup();
        let first = Ledger::open(&path, key()).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Locked)
        ));
        drop(first);
        assert!(Ledger::open(&path, key()).is_ok());
    }

    /// A child process holds a copy of every descriptor from its fork until its exec closes
    /// the close-on-exec ones; the copy of the lock file shares the parent's open file
    /// description, so a lock released only by closing would outlive the parent's drop
    /// (#107). Here the copy is made directly: the drop must still release the lock.
    #[test]
    fn a_copy_of_the_lock_descriptor_does_not_outlive_the_drop() {
        let (_d, path) = setup();
        let first = Ledger::open(&path, key()).unwrap();
        let inherited = first._lock.0.try_clone().unwrap();
        drop(first);
        assert!(
            Ledger::open(&path, key()).is_ok(),
            "a copy of the descriptor kept the lock"
        );
        drop(inherited);
    }

    /// The same with real child processes started next to the drop and reopen, as other tests
    /// in the same binary do (#107).
    #[cfg(unix)]
    #[test]
    fn child_processes_started_meanwhile_never_keep_the_lock() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (_d, path) = setup();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let spawners: Vec<_> = (0..4)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = std::process::Command::new("true").status();
                    }
                })
            })
            .collect();
        let mut locked = 0;
        for _ in 0..2000 {
            match Ledger::open(&path, key()) {
                Ok(l) => drop(l),
                Err(LedgerError::Locked) => locked += 1,
                Err(e) => panic!("{e}"),
            }
        }
        stop.store(true, Ordering::Relaxed);
        for s in spawners {
            s.join().unwrap();
        }
        assert_eq!(
            locked, 0,
            "reopen right after a drop saw Locked {locked} times"
        );
    }

    fn create_format(path: &Path, format: Option<u32>) -> Ledger {
        let lock = acquire_lock(path).unwrap();
        Ledger::create_locked(path, key(), 1000, lock, format).unwrap()
    }

    #[test]
    fn a_format_one_ledger_still_opens_verifies_and_extends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let mut l = create_format(&path, None);
        l.append(reserve(1, 500)).unwrap();
        drop(l);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("format"),
            "legacy genesis bytes unchanged: {text}"
        );
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(reserve(2, 600)).unwrap();
        drop(l);
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 3);
    }

    // ADR-0032: the wallet database record is a chained entry like any other, so it cannot
    // be edited or dropped without the key, and a format 1 or 2 ledger takes it as is.
    #[test]
    fn a_wallet_database_record_is_chained_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        let mut l = create_format(&path, None);
        l.append(Event::WalletDatabase {
            ts: 1001,
            id: "db-1".into(),
        })
        .unwrap();
        l.append(reserve(1, 1002)).unwrap();
        drop(l);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"kind\":\"wallet_database\""), "{text}");
        let l = Ledger::open(&path, key()).unwrap();
        assert!(matches!(
            l.events().get(1),
            Some(Event::WalletDatabase { id, .. }) if id == "db-1"
        ));
        drop(l);
        std::fs::write(&path, text.replace("db-1", "db-2")).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Tampered { line: 2, .. })
        ));
    }

    #[test]
    fn a_new_ledger_records_its_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        drop(Ledger::create(&path, key(), 1).unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains(&format!("\"format\":{LEDGER_FORMAT}")),
            "{text}"
        );
    }

    #[test]
    fn a_newer_format_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEDGER_FILE);
        drop(create_format(&path, Some(LEDGER_FORMAT + 1)));
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::UnsupportedFormat { found, .. }) if found == LEDGER_FORMAT + 1
        ));
    }

    #[test]
    fn a_cut_short_last_line_is_named_and_nothing_is_accepted() {
        let (_d, path) = setup();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"seq\":4,\"event\":{\"kind\":\"co").unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::TornTail { bytes: 28 })
        ));
    }

    #[test]
    fn repair_removes_only_the_incomplete_line_and_the_chain_continues() {
        let (_d, path) = setup();
        let before = std::fs::read(&path).unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"seq\":4,\"ev").unwrap();
        assert_eq!(
            Ledger::repair_tail(&path, key()).unwrap(),
            Repair::Truncated { bytes: 12 }
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(reserve(4, 1)).unwrap();
        drop(l);
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 5);
        assert_eq!(Ledger::repair_tail(&path, key()).unwrap(), Repair::Whole);
    }

    #[test]
    fn a_valid_last_line_without_its_newline_is_incomplete_and_repair_keeps_it() {
        let (_d, path) = setup();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.pop();
        std::fs::write(&path, text).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::TornTail { .. })
        ));
        assert_eq!(
            Ledger::repair_tail(&path, key()).unwrap(),
            Repair::Completed("reserve")
        );
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 4);
    }

    #[test]
    fn repair_does_not_drop_a_pause_that_only_lacks_its_newline() {
        let (_d, path) = setup();
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(Event::Pause {
            ts: 2000,
            reason: "stop".into(),
        })
        .unwrap();
        drop(l);
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.pop();
        std::fs::write(&path, text).unwrap();
        assert_eq!(
            Ledger::repair_tail(&path, key()).unwrap(),
            Repair::Completed("pause")
        );
        assert_eq!(
            Ledger::open(&path, key()).unwrap().pause_reason(),
            Some("stop")
        );
    }

    #[test]
    fn a_last_line_that_ends_in_a_newline_but_does_not_parse_is_tampering_not_a_torn_tail() {
        let (_d, path) = setup();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"garbage\n").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Tampered { line: 5, .. })
        ));
        assert!(matches!(
            Ledger::repair_tail(&path, key()),
            Err(LedgerError::Tampered { line: 5, .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_newline_terminated_last_line_with_a_bad_mac_is_tampering() {
        let (_d, path) = setup();
        let text = std::fs::read_to_string(&path).unwrap();
        let last = text.lines().last().unwrap().to_string();
        let edited = text.replace(&last, &last.replace("700", "701"));
        std::fs::write(&path, &edited).unwrap();
        assert!(matches!(
            Ledger::repair_tail(&path, key()),
            Err(LedgerError::Tampered { line: 4, .. })
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    #[test]
    fn repair_never_touches_a_complete_line_that_fails_verification() {
        let (_d, path) = setup();
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\"amount_zats\":700", "\"amount_zats\":1");
        std::fs::write(&path, &text).unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"seq\"").unwrap();
        assert!(matches!(
            Ledger::repair_tail(&path, key()),
            Err(LedgerError::Tampered { line: 4, .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap().len(), text.len() + 6);
    }

    #[test]
    fn reset_refuses_while_another_process_holds_the_ledger_and_moves_nothing() {
        let (d, path) = setup();
        let held = Ledger::open(&path, key()).unwrap();
        let backup = d.path().join("old.bak");
        assert!(matches!(
            Ledger::reset(&path, &backup, key(), 9),
            Err(LedgerError::Locked)
        ));
        assert!(!backup.exists());
        drop(held);
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 4);
    }

    /// `reset` reads the old ledger through a second, unlocked handle on the lock file and
    /// drops it before returning; its unlock must not release the lock `reset` holds. This is
    /// the test that would catch the standard library moving `File::unlock` off `flock` to a
    /// lock owned by the process.
    #[test]
    fn the_ledger_returned_by_reset_still_holds_the_lock() {
        let (d, path) = setup();
        let (l, _) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::Locked)
        ));
        drop(l);
        assert!(Ledger::open(&path, key()).is_ok());
    }

    /// Whatever state the old ledger is in, the ledger `reset` returns holds the lock until it
    /// is dropped: the second handle `reset` reads through never releases it (it drops at the
    /// end of a match arm for a readable ledger, inside the load on an error path otherwise).
    #[test]
    fn reset_holds_the_lock_whatever_the_old_ledger_was() {
        for case in ["valid", "torn", "tampered", "empty", "missing", "paused"] {
            let (d, path) = setup();
            match case {
                "torn" => {
                    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
                    f.write_all(b"{\"seq\":4").unwrap();
                }
                "tampered" => {
                    let text = std::fs::read_to_string(&path)
                        .unwrap()
                        .replace("\"amount_zats\":700", "\"amount_zats\":1");
                    std::fs::write(&path, text).unwrap();
                }
                "empty" => std::fs::write(&path, b"").unwrap(),
                "missing" => std::fs::remove_file(&path).unwrap(),
                "paused" => {
                    let mut l = Ledger::open(&path, key()).unwrap();
                    l.append(Event::Pause {
                        ts: 2000,
                        reason: "stop".into(),
                    })
                    .unwrap();
                }
                _ => {}
            }
            let (mut l, _) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
            assert!(
                matches!(Ledger::open(&path, key()), Err(LedgerError::Locked)),
                "{case}"
            );
            // The returned ledger still writes under the lock.
            l.append(Event::Resume { ts: 3001 }).unwrap();
            assert!(
                matches!(Ledger::open(&path, key()), Err(LedgerError::Locked)),
                "{case}"
            );
            drop(l);
            assert!(Ledger::open(&path, key()).is_ok(), "{case}");
        }
    }

    #[test]
    fn reset_carries_an_engaged_pause_and_keeps_the_old_ledger() {
        let (d, path) = setup();
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(Event::Pause {
            ts: 2000,
            reason: "stop".into(),
        })
        .unwrap();
        drop(l);
        let backup = d.path().join("old.bak");
        let (l, report) = Ledger::reset(&path, &backup, key(), 3000).unwrap();
        assert_eq!(report.carried_pause.as_deref(), Some("stop"));
        assert_eq!(l.pause_reason(), Some("stop"));
        assert_eq!(l.events().len(), 2);
        drop(l);
        assert_eq!(Ledger::open(&backup, key()).unwrap().events().len(), 5);
        assert_eq!(
            Ledger::open(&path, key()).unwrap().pause_reason(),
            Some("stop")
        );
    }

    #[test]
    fn reset_carries_the_last_accepted_policy_and_only_from_a_verified_ledger() {
        let (d, path) = setup();
        let mut l = Ledger::open(&path, key()).unwrap();
        for (ts, sha) in [(2000, "first"), (2001, "second")] {
            l.append(Event::PolicyLoaded {
                ts,
                sha256: sha.into(),
            })
            .unwrap();
        }
        drop(l);
        let (l, report) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
        assert_eq!(report.carried_policy.as_deref(), Some("second"));
        assert_eq!(l.accepted_policy(), Some("second"));
        drop(l);
        assert_eq!(
            Ledger::open(&path, key()).unwrap().accepted_policy(),
            Some("second")
        );

        // A ledger that does not verify vouches for nothing: no acceptance is carried.
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("second", "forged");
        std::fs::write(&path, text).unwrap();
        let (l, report) = Ledger::reset(&path, &d.path().join("c"), key(), 4000).unwrap();
        assert!(report.carried_policy.is_none());
        assert_eq!(l.accepted_policy(), None);
    }

    #[test]
    fn reset_of_a_ledger_that_was_resumed_starts_unpaused() {
        let (d, path) = setup();
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(Event::Pause {
            ts: 2000,
            reason: "x".into(),
        })
        .unwrap();
        l.append(Event::Resume { ts: 2001 }).unwrap();
        drop(l);
        let (l, report) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
        assert!(report.carried_pause.is_none());
        assert_eq!(l.pause_reason(), None);
        assert_eq!(l.events().len(), 1);
    }

    #[test]
    fn reset_of_an_unreadable_ledger_starts_paused() {
        let (d, path) = setup();
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\"amount_zats\":700", "\"amount_zats\":1");
        std::fs::write(&path, text).unwrap();
        let (l, report) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
        assert!(report.carried_pause.is_some());
        assert!(l.pause_reason().is_some());
    }

    #[test]
    fn after_a_failed_append_the_ledger_refuses_more_writes_and_stays_recoverable() {
        for fail in [Fail::Partial, Fail::SyncError] {
            let (_d, path) = setup();
            let mut l = Ledger::open(&path, key()).unwrap();
            FAIL.with(|c| c.set(Some(fail)));
            assert!(l.append(reserve(4, 1)).is_err());
            // The next write must not land after leftover bytes (or repeat a sequence number).
            assert!(l.append(reserve(5, 2)).is_err());
            drop(l);
            match Ledger::open(&path, key()) {
                Ok(l) => assert_eq!(l.events().len(), 4),
                Err(LedgerError::TornTail { .. }) => {
                    Ledger::repair_tail(&path, key()).unwrap();
                    assert!(Ledger::open(&path, key()).is_ok());
                }
                Err(e) => panic!("must stay recoverable, got {e:?}"),
            }
        }
    }

    fn paused_ledger(dir: &Path) -> PathBuf {
        let path = dir.join(LEDGER_FILE);
        let mut l = Ledger::create(&path, key(), 1000).unwrap();
        l.append(Event::Pause {
            ts: 1001,
            reason: "stop".into(),
        })
        .unwrap();
        path
    }

    #[test]
    fn reset_of_a_missing_or_bytes_without_newline_ledger_starts_paused() {
        for content in [None, Some(&b"x"[..]), Some(&b""[..])] {
            let d = tempfile::tempdir().unwrap();
            let path = paused_ledger(d.path());
            match content {
                None => std::fs::remove_file(&path).unwrap(),
                Some(b) => std::fs::write(&path, b).unwrap(),
            }
            let (l, report) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
            assert!(report.carried_pause.is_some(), "{content:?}");
            assert!(l.pause_reason().is_some(), "{content:?}");
        }
    }

    #[test]
    fn reset_of_a_ledger_ending_in_an_incomplete_line_starts_paused() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(LEDGER_FILE);
        let mut l = Ledger::create(&path, key(), 1000).unwrap();
        l.append(Event::Pause {
            ts: 1001,
            reason: "stop".into(),
        })
        .unwrap();
        l.append(Event::Resume { ts: 1002 }).unwrap();
        drop(l);
        // The unverified tail could be a pause: the new ledger must not assume it is not.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"seq\":3").unwrap();
        let (l, _) = Ledger::reset(&path, &d.path().join("b"), key(), 3000).unwrap();
        assert!(l.pause_reason().is_some());
    }

    #[test]
    fn a_failed_reset_leaves_the_old_ledger_in_place_and_no_unpaused_one() {
        let d = tempfile::tempdir().unwrap();
        let path = paused_ledger(d.path());
        let backup = d.path().join("b");
        FAIL.with(|c| c.set(Some(Fail::Partial)));
        assert!(Ledger::reset(&path, &backup, key(), 3000).is_err());
        assert!(!backup.exists());
        assert_eq!(
            Ledger::open(&path, key()).unwrap().pause_reason(),
            Some("stop")
        );
        // A leftover temporary file does not stop the next attempt.
        let (l, _) = Ledger::reset(&path, &backup, key(), 3001).unwrap();
        assert_eq!(l.pause_reason(), Some("stop"));
    }

    #[test]
    fn reset_never_overwrites_an_existing_backup() {
        let (d, path) = setup();
        let backup = d.path().join("b");
        std::fs::write(&backup, b"older history").unwrap();
        assert!(matches!(
            Ledger::reset(&path, &backup, key(), 3000),
            Err(LedgerError::AlreadyExists(_))
        ));
        assert_eq!(std::fs::read(&backup).unwrap(), b"older history");
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 4);
    }

    #[test]
    fn short_seed_is_rejected() {
        assert!(matches!(
            LedgerKey::derive(&[1u8; 8]),
            Err(LedgerError::Key)
        ));
    }

    /// Pins the label: a changed label would orphan every ledger (and the pending store's
    /// vectors are checked against this one for distinctness). Computed independently with
    /// Python's `hmac` module: HMAC-SHA256(key = bytes 0..64, msg = label).
    #[test]
    fn the_ledger_key_matches_its_known_answer_vector() {
        let seed: Vec<u8> = (0u8..64).collect();
        let k = LedgerKey::derive(&seed).unwrap();
        assert_eq!(
            hex::encode(*k.0),
            "a31ff42096e5dd9b414cc1559b2f19b95a93ddc5b070122741955a862c70d090"
        );
    }

    #[test]
    fn the_chain_id_is_the_genesis_mac_and_survives_reopen_and_appends() {
        let (_d, path) = setup();
        let raw = std::fs::read_to_string(&path).unwrap();
        let genesis: serde_json::Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        let mut l = Ledger::open(&path, key()).unwrap();
        assert_eq!(hex::encode(l.chain_id()), genesis["mac"].as_str().unwrap());
        let before = l.chain_id();
        l.append(reserve(4, 1)).unwrap();
        assert_eq!(l.chain_id(), before);
    }

    #[test]
    fn two_ledgers_of_one_seed_have_different_chain_ids() {
        let dir = tempfile::tempdir().unwrap();
        let a = Ledger::create(&dir.path().join("a.jsonl"), key(), 1000).unwrap();
        let b = Ledger::create(&dir.path().join("b.jsonl"), key(), 1001).unwrap();
        assert_ne!(a.chain_id(), b.chain_id());
    }

    #[test]
    fn is_reserve_answers_only_for_reserve_entries_inside_the_chain() {
        let (_d, path) = setup();
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(Event::Internal {
            id: 4,
            ts: 1004,
            purpose: "split".into(),
            fee_ceiling_zats: None,
        })
        .unwrap();
        l.append(Event::Pause {
            ts: 1005,
            reason: "x".into(),
        })
        .unwrap();
        // 0 genesis, 1 reserve, 2 commit, 3 reserve, 4 internal, 5 pause.
        let answers: Vec<bool> = (0..8).map(|id| l.is_reserve(id)).collect();
        assert_eq!(
            answers,
            [false, true, false, true, false, false, false, false]
        );
        assert!(!l.is_reserve(u64::MAX));
    }

    #[test]
    fn key_debug_is_redacted() {
        assert_eq!(format!("{:?}", key()), "LedgerKey([REDACTED])");
    }
}
