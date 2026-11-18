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
}

impl Event {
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
            | Event::Denied { ts, .. } => *ts,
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
    /// Exclusive advisory lock on `<ledger>.lock`, held for the lifetime of this value so two
    /// processes can never append to (and fork) the same HMAC chain.
    _lock: std::fs::File,
}

fn acquire_lock(path: &Path) -> Result<std::fs::File, LedgerError> {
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
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(LedgerError::Locked),
        Err(std::fs::TryLockError::Error(e)) => Err(LedgerError::Io(e)),
    }
}

/// What `Ledger::reset` did, for the operator's log.
#[derive(Debug)]
pub struct ResetReport {
    /// Where the previous ledger was moved (`None` when there was none).
    pub backup: Option<PathBuf>,
    /// The kill-switch reason carried into the new ledger (the old one was paused, or could not
    /// be read and so could not be shown not to be).
    pub carried_pause: Option<String>,
}

/// How much of the file a load accepted.
struct Loaded {
    ledger: Ledger,
    /// Bytes after the last newline: an append that did not finish.
    torn_bytes: usize,
    /// Length of the verified part (up to and including the last newline).
    complete_len: usize,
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
        lock: std::fs::File,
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

    /// Operator recovery: verifies every complete line, then removes an incomplete last line
    /// (an append that was cut short; its event was never acknowledged to a caller). Returns
    /// the number of bytes removed (0 when the ledger was whole). A complete line that fails
    /// verification is never repaired: that is tampering, not a crash.
    pub fn repair_tail(path: &Path, key: LedgerKey) -> Result<usize, LedgerError> {
        let loaded = Self::load(path, key)?;
        if loaded.torn_bytes == 0 {
            return Ok(0);
        }
        if loaded.complete_len == 0 {
            return Err(LedgerError::Tampered {
                line: 0,
                reason: "no complete entry to keep (use `zenvoyd ledger reset`)".into(),
            });
        }
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(loaded.complete_len as u64)?;
        f.sync_all()?;
        Ok(loaded.torn_bytes)
    }

    /// Operator reset: takes the lock first (so a running daemon makes this fail with
    /// [`LedgerError::Locked`] before anything moves), moves the old ledger to `backup`, and
    /// starts a new one. An engaged kill switch is carried over; when the old ledger cannot be
    /// read the new one starts paused, because it cannot be shown that it was not.
    pub fn reset(
        path: &Path,
        backup: &Path,
        key: LedgerKey,
        now: u64,
    ) -> Result<(Self, ResetReport), LedgerError> {
        let lock = acquire_lock(path)?;
        let mut report = ResetReport {
            backup: None,
            carried_pause: None,
        };
        if path.exists() {
            let old_key = LedgerKey(Zeroizing::new(*key.0));
            report.carried_pause = match Self::load_locked(path, old_key) {
                Ok(l) => l.ledger.pause_reason().map(str::to_owned),
                Err(LedgerError::Io(e)) => return Err(LedgerError::Io(e)),
                Err(_) => Some("ledger reset: the previous ledger could not be verified".into()),
            };
            std::fs::rename(path, backup)?;
            report.backup = Some(backup.to_path_buf());
        }
        let mut ledger = Self::create_locked(path, key, now, lock, Some(LEDGER_FORMAT))?;
        if let Some(reason) = &report.carried_pause {
            ledger.append(Event::Pause {
                ts: now,
                reason: reason.clone(),
            })?;
        }
        Ok((ledger, report))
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
        Self::load_with_lock(path, key, lock)
    }

    fn load_with_lock(
        path: &Path,
        key: LedgerKey,
        lock: std::fs::File,
    ) -> Result<Loaded, LedgerError> {
        let data = std::fs::read(path)?;
        let complete_len = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let torn_bytes = data.len() - complete_len;
        let mut ledger = Self {
            path: path.to_path_buf(),
            key,
            events: Vec::new(),
            last_mac: [0u8; 32],
            _lock: lock,
        };
        for (i, raw) in data[..complete_len]
            .split_inclusive(|b| *b == b'\n')
            .enumerate()
        {
            let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
            let line_no = i + 1;
            let tampered = |reason: &str| LedgerError::Tampered {
                line: line_no,
                reason: reason.into(),
            };
            let parsed: Line =
                serde_json::from_slice(raw).map_err(|_| tampered("unparseable entry"))?;
            if parsed.seq != i as u64 {
                return Err(tampered("sequence gap or reordering"));
            }
            if i == 0 && !matches!(parsed.event, Event::Genesis { .. }) {
                return Err(tampered("first entry is not genesis"));
            }
            if i > 0 && matches!(parsed.event, Event::Genesis { .. }) {
                return Err(tampered("unexpected genesis"));
            }
            let expected = ledger.compute_mac(parsed.seq, &parsed.event)?;
            let given = hex::decode(&parsed.mac).map_err(|_| tampered("bad mac encoding"))?;
            if !constant_time_eq(&expected, &given) {
                return Err(tampered("MAC mismatch (edited, forged, or wrong key)"));
            }
            if let Event::Genesis { format, .. } = &parsed.event {
                // After the MAC: only the key holder can write a genesis that says this.
                let found = format.unwrap_or(1);
                if found > LEDGER_FORMAT {
                    return Err(LedgerError::UnsupportedFormat {
                        found,
                        supported: LEDGER_FORMAT,
                    });
                }
            }
            ledger.last_mac = expected;
            ledger.events.push(parsed.event);
        }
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
        })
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

    /// Appends one event, fsyncing before returning.
    pub fn append(&mut self, event: Event) -> Result<(), LedgerError> {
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
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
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
        assert_eq!(Ledger::repair_tail(&path, key()).unwrap(), 12);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut l = Ledger::open(&path, key()).unwrap();
        l.append(reserve(4, 1)).unwrap();
        drop(l);
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 5);
        assert_eq!(Ledger::repair_tail(&path, key()).unwrap(), 0);
    }

    #[test]
    fn a_valid_last_line_without_its_newline_is_treated_as_incomplete() {
        let (_d, path) = setup();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.pop();
        std::fs::write(&path, text).unwrap();
        assert!(matches!(
            Ledger::open(&path, key()),
            Err(LedgerError::TornTail { .. })
        ));
        Ledger::repair_tail(&path, key()).unwrap();
        assert_eq!(Ledger::open(&path, key()).unwrap().events().len(), 3);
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
    fn short_seed_is_rejected() {
        assert!(matches!(
            LedgerKey::derive(&[1u8; 8]),
            Err(LedgerError::Key)
        ));
    }

    #[test]
    fn key_debug_is_redacted() {
        assert_eq!(format!("{:?}", key()), "LedgerKey([REDACTED])");
    }
}
