//! Append-only, HMAC-chained spend ledger (ADR-0010).
//!
//! Each line is a JSON entry whose `mac` = HMAC-SHA256(key, prev_mac || canonical body).
//! The key is derived from the wallet seed, so an attacker without the seed can neither
//! edit, reorder, insert nor forge entries (including a fresh genesis). A missing ledger is
//! an error — callers must fail closed; only an operator with the passphrase may re-create it.

use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const LEDGER_FILE: &str = "ledger.jsonl";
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
            Event::Genesis { created_at } => *created_at,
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

impl Ledger {
    /// Creates a new ledger with a genesis entry. Fails if one already exists.
    pub fn create(path: &Path, key: LedgerKey, now: u64) -> Result<Self, LedgerError> {
        let lock = acquire_lock(path)?;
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
        ledger.append(Event::Genesis { created_at: now })?;
        Ok(ledger)
    }

    /// Opens and fully verifies an existing ledger. Missing file → [`LedgerError::Missing`].
    pub fn open(path: &Path, key: LedgerKey) -> Result<Self, LedgerError> {
        if !path.exists() {
            return Err(LedgerError::Missing(path.display().to_string()));
        }
        let lock = acquire_lock(path)?;
        let file = std::fs::File::open(path)?;
        let mut ledger = Self {
            path: path.to_path_buf(),
            key,
            events: Vec::new(),
            last_mac: [0u8; 32],
            _lock: lock,
        };
        for (i, line) in BufReader::new(file).lines().enumerate() {
            let line_no = i + 1;
            let text = line?;
            let tampered = |reason: &str| LedgerError::Tampered {
                line: line_no,
                reason: reason.into(),
            };
            let parsed: Line =
                serde_json::from_str(&text).map_err(|_| tampered("unparseable entry"))?;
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
            ledger.last_mac = expected;
            ledger.events.push(parsed.event);
        }
        if ledger.events.is_empty() {
            return Err(LedgerError::Tampered {
                line: 0,
                reason: "empty ledger".into(),
            });
        }
        Ok(ledger)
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
