//! Passphrase-encrypted storage for the wallet mnemonic (ADR-0008).
//!
//! Invariants enforced here:
//! - The mnemonic is only ever written to disk encrypted (age, scrypt passphrase recipient).
//! - The keystore file is created exclusively (never overwritten) with mode 0600 on Unix.
//! - Decrypted material is returned only inside types that zeroize on drop and redact `Debug`.
//! - Passphrases are accepted as [`Passphrase`] values; this crate never reads env vars or args.

use std::{
    fmt,
    fs::OpenOptions,
    io::{Read, Write},
    path::Path,
};

use age::secrecy::SecretString;
use bip0039::{Count, English, Mnemonic};
use secrecy::SecretVec;
use zeroize::{Zeroize, Zeroizing};

/// File name of the keystore inside the daemon's data directory.
pub const KEYSTORE_FILE: &str = "keystore.age";

const MIN_PASSPHRASE_CHARS: usize = 12;

/// Largest scrypt work factor (log2 N, r = 8) this crate will run when unlocking.
///
/// A fixed bound, so that whether the correct passphrase unlocks a file depends only on the
/// file (age's default limit is computed at runtime; see ADR-0008). Memory is 128 * N * r
/// bytes: 21 is about 2 GiB and takes about 5 s on the machine measured in ADR-0008 (where
/// age writes 18-19, 0.6-1.3 s). That leaves room for a keystore written on hardware about
/// 4x faster, while a larger value is refused instead of attempting a 4 GiB+ allocation.
/// A keystore above the bound fails closed with [`KeystoreError::UnsupportedWorkFactor`];
/// [`create`] never writes one.
pub const MAX_UNLOCK_WORK_FACTOR: u8 = 21;

/// Smallest scrypt work factor (log2 N, r = 8) that [`create`] writes in an optimized build.
/// Memory is 128 * N * r bytes: 18 is 256 MiB. See the 2026-11-13 creation amendment to
/// ADR-0008 for the measurements.
pub const MIN_CREATE_WORK_FACTOR: u8 = 18;

/// Whether [`create`] enforces [`MIN_CREATE_WORK_FACTOR`] in this build. A compile-time
/// property of the binary: nothing read at run time (environment, arguments, files, IPC)
/// can change it. Unoptimized builds keep age's benchmark-derived factor, which keeps test
/// suites fast; every shipped artifact is an optimized build.
const MINIMUM_APPLIES: bool = !cfg!(debug_assertions);

// A build with optimizations (no debug assertions) cannot have the minimum switched off.
const _: () = assert!(MINIMUM_APPLIES || cfg!(debug_assertions));

const _: () = assert!(MIN_CREATE_WORK_FACTOR <= MAX_UNLOCK_WORK_FACTOR);

/// The factor creation should use, given the one age's benchmark derived. Pure: the build
/// profile is an input so that both branches are testable in any profile.
fn creation_work_factor(benchmark: u8, minimum_applies: bool) -> u8 {
    if minimum_applies {
        benchmark.max(MIN_CREATE_WORK_FACTOR)
    } else {
        benchmark
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("a keystore already exists at {0}; refusing to overwrite")]
    AlreadyExists(String),
    #[error("no keystore found at {0}")]
    NotFound(String),
    #[error("wrong passphrase or corrupted keystore")]
    WrongPassphrase,
    #[error(
        "keystore was written with a scrypt work factor of {required}, above the supported \
         maximum of {max}; refusing to unlock"
    )]
    UnsupportedWorkFactor { required: u8, max: u8 },
    #[error("keystore file is malformed or in an unsupported format")]
    Malformed,
    #[error("passphrase too short: at least {MIN_PASSPHRASE_CHARS} characters required")]
    WeakPassphrase,
    #[error("keystore content is not a valid mnemonic")]
    InvalidMnemonic,
    #[error("keystore encryption failed: {0}")]
    Encrypt(String),
    #[error("keystore I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// A passphrase typed by a human. Constructed only from an already-read secret;
/// `Debug` is redacted and memory is zeroized on drop.
pub struct Passphrase(SecretString);

impl Passphrase {
    pub fn new(value: String) -> Self {
        Self(SecretString::from(value))
    }

    /// Writes the passphrase followed by a newline to `w`, without an intermediate copy.
    /// Only for handing it to a local zenvoyd over a root-only channel (ADR-0014).
    pub fn write_line_to(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        use age::secrecy::ExposeSecret;
        w.write_all(self.0.expose_secret().as_bytes())?;
        w.write_all(
            b"
",
        )?;
        w.flush()
    }

    fn secret(&self) -> SecretString {
        use age::secrecy::ExposeSecret;
        SecretString::from(self.0.expose_secret().to_owned())
    }

    fn char_len(&self) -> usize {
        use age::secrecy::ExposeSecret;
        self.0.expose_secret().chars().count()
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

/// Compares two passphrases in constant time with respect to their contents.
pub fn passphrases_match(a: &Passphrase, b: &Passphrase) -> bool {
    use age::secrecy::ExposeSecret;
    let (x, y) = (
        a.0.expose_secret().as_bytes(),
        b.0.expose_secret().as_bytes(),
    );
    if x.len() != y.len() {
        return false;
    }
    x.iter().zip(y).fold(0u8, |acc, (p, q)| acc | (p ^ q)) == 0
}

/// The BIP-39 seed derived from the stored mnemonic. Zeroized on drop; `Debug` redacted.
pub struct UnlockedSeed(SecretVec<u8>);

impl UnlockedSeed {
    /// Borrow the seed for key derivation. Callers must not copy it into plain buffers.
    pub fn as_secret(&self) -> &SecretVec<u8> {
        &self.0
    }
}

impl fmt::Debug for UnlockedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockedSeed([REDACTED])")
    }
}

/// Generates a fresh 24-word mnemonic, encrypts it under `passphrase`, and writes it to
/// `path` exclusively. Returns the unlocked seed so the caller can create the wallet account
/// without a second passphrase prompt.
pub fn create(path: &Path, passphrase: &Passphrase) -> Result<UnlockedSeed, KeystoreError> {
    if passphrase.char_len() < MIN_PASSPHRASE_CHARS {
        return Err(KeystoreError::WeakPassphrase);
    }
    if path.exists() {
        return Err(KeystoreError::AlreadyExists(path.display().to_string()));
    }
    let mnemonic: Mnemonic<English> = Mnemonic::generate(Count::Words24);
    let phrase = Zeroizing::new(mnemonic.phrase().to_owned());

    let ciphertext = encrypt_for_creation(passphrase, &phrase, MINIMUM_APPLIES)?;
    write_exclusive(path, &ciphertext)?;

    Ok(seed_from_mnemonic(&mnemonic))
}

/// Decrypts the keystore and returns the seed.
pub fn unlock(path: &Path, passphrase: &Passphrase) -> Result<UnlockedSeed, KeystoreError> {
    let phrase = decrypt_phrase(path, passphrase)?;
    let mnemonic = <Mnemonic<English>>::from_phrase(phrase.as_str())
        .map_err(|_| KeystoreError::InvalidMnemonic)?;
    Ok(seed_from_mnemonic(&mnemonic))
}

/// Decrypts and returns the mnemonic phrase itself. Only for an explicit, human-initiated
/// backup display on a terminal (and for tests that prove the phrase never leaks).
pub fn reveal_mnemonic(
    path: &Path,
    passphrase: &Passphrase,
) -> Result<Zeroizing<String>, KeystoreError> {
    let phrase = decrypt_phrase(path, passphrase)?;
    <Mnemonic<English>>::from_phrase(phrase.as_str())
        .map_err(|_| KeystoreError::InvalidMnemonic)?;
    Ok(phrase)
}

fn decrypt_phrase(
    path: &Path,
    passphrase: &Passphrase,
) -> Result<Zeroizing<String>, KeystoreError> {
    if !path.exists() {
        return Err(KeystoreError::NotFound(path.display().to_string()));
    }
    let mut ciphertext = Vec::new();
    std::fs::File::open(path)?.read_to_end(&mut ciphertext)?;

    let mut plaintext = Zeroizing::new(decrypt_bounded(
        &ciphertext,
        passphrase,
        MAX_UNLOCK_WORK_FACTOR,
    )?);
    let phrase = match std::str::from_utf8(&plaintext) {
        Ok(s) => Zeroizing::new(s.to_owned()),
        Err(_) => return Err(KeystoreError::InvalidMnemonic),
    };
    plaintext.zeroize();
    Ok(phrase)
}

/// Reads the scrypt work factor from the first stanza of an age file's header.
fn stanza_work_factor(ciphertext: &[u8]) -> Option<u8> {
    let head = &ciphertext[..ciphertext.len().min(512)];
    let text = String::from_utf8_lossy(head);
    let line = text.lines().find(|l| l.starts_with("-> scrypt "))?;
    line.split_whitespace().nth(3)?.parse().ok()
}

/// The work factor age's benchmark derives on this host, learned without encrypting any
/// secret: age reports it as `target` when a header asks for more work than it allows.
fn benchmark_work_factor() -> Result<u8, KeystoreError> {
    // A fixed, public passphrase: the factor does not depend on it, and nothing derived from
    // the operator's passphrase is produced at a work factor below the one the keystore uses.
    let secret = || SecretString::from("zenvoy benchmark probe".to_string());
    let fail = || KeystoreError::Encrypt("could not read the benchmark work factor".to_string());
    #[cfg(test)]
    if let Some(forced) = tests::FORCE_BENCHMARK.with(|c| c.get()) {
        return Ok(forced);
    }
    let mut recipient = age::scrypt::Recipient::new(secret());
    recipient.set_work_factor(1);
    let probe = age::encrypt(&recipient, b"").map_err(|e| KeystoreError::Encrypt(e.to_string()))?;
    #[cfg(test)]
    tests::PROBE_CIPHERTEXT.with(|c| *c.borrow_mut() = Some(probe.clone()));
    // The probe is a text header followed by binary data: rebuild it byte for byte, with the
    // stanza's work factor replaced by one far above any limit.
    let marker = b"-> scrypt ";
    let start = probe
        .windows(marker.len())
        .position(|w| w == marker)
        .ok_or_else(fail)?;
    let line_end = probe
        .get(start..)
        .and_then(|rest| rest.iter().position(|b| *b == b'\n'))
        .map(|i| start + i)
        .ok_or_else(fail)?;
    let line = probe.get(start..line_end).ok_or_else(fail)?;
    let sep = line.iter().rposition(|b| *b == b' ').ok_or_else(fail)?;
    let mut forged = probe.get(..start + sep + 1).ok_or_else(fail)?.to_vec();
    forged.extend_from_slice(b"99");
    forged.extend_from_slice(probe.get(line_end..).ok_or_else(fail)?);
    let identity = age::scrypt::Identity::new(secret());
    match age::decrypt(&identity, &forged[..]) {
        Err(age::DecryptError::ExcessiveWork { target, .. }) => Ok(target),
        _ => Err(fail()),
    }
}

/// Encrypts the new mnemonic once, at [`creation_work_factor`] of age's benchmark-derived
/// factor, never above [`MAX_UNLOCK_WORK_FACTOR`].
fn encrypt_for_creation(
    passphrase: &Passphrase,
    phrase: &str,
    minimum_applies: bool,
) -> Result<Vec<u8>, KeystoreError> {
    let target = benchmark_work_factor()?;
    encrypt_at_factor(passphrase, phrase, target, minimum_applies)
}

fn encrypt_at_factor(
    passphrase: &Passphrase,
    phrase: &str,
    benchmark: u8,
    minimum_applies: bool,
) -> Result<Vec<u8>, KeystoreError> {
    let wanted = creation_work_factor(benchmark, minimum_applies);
    encrypt_bounded(passphrase, phrase, Some(wanted), MAX_UNLOCK_WORK_FACTOR)
}

/// The scrypt work factor recorded in the keystore file at `path`, or `None` if the header
/// has none. The factor is not secret: it is stored in clear in the file.
pub fn work_factor(path: &Path) -> Result<Option<u8>, KeystoreError> {
    if !path.exists() {
        return Err(KeystoreError::NotFound(path.display().to_string()));
    }
    let mut head = Vec::new();
    std::fs::File::open(path)?
        .take(512)
        .read_to_end(&mut head)?;
    Ok(stanza_work_factor(&head))
}

/// Encrypts `phrase` so that [`decrypt_bounded`] with `bound` accepts the result. `explicit`
/// is a requested work factor (age's benchmark-derived one when `None`); the factor is capped
/// at `bound`, and the result is decrypted once before it is returned.
fn encrypt_bounded(
    passphrase: &Passphrase,
    phrase: &str,
    explicit: Option<u8>,
    bound: u8,
) -> Result<Vec<u8>, KeystoreError> {
    let encrypt = |factor: Option<u8>| {
        let mut recipient = age::scrypt::Recipient::new(passphrase.secret());
        if let Some(f) = factor {
            recipient.set_work_factor(f);
        }
        age::encrypt(&recipient, phrase.as_bytes())
            .map_err(|e| KeystoreError::Encrypt(e.to_string()))
    };
    let mut ciphertext = encrypt(explicit.map(|f| f.clamp(1, bound)))?;
    if stanza_work_factor(&ciphertext).is_none_or(|n| n > bound) {
        ciphertext = encrypt(Some(bound))?;
    }
    let check = Zeroizing::new(decrypt_bounded(&ciphertext, passphrase, bound)?);
    verify_round_trip(&check, phrase)?;
    Ok(ciphertext)
}

/// Fails unless what the bounded decrypt returned is exactly the plaintext that was encrypted.
fn verify_round_trip(decrypted: &[u8], phrase: &str) -> Result<(), KeystoreError> {
    #[cfg(test)]
    if tests::FORCE_MISMATCH.with(|c| c.get()) {
        return Err(KeystoreError::Encrypt(
            "round-trip check failed".to_string(),
        ));
    }
    if decrypted != phrase.as_bytes() {
        return Err(KeystoreError::Encrypt(
            "round-trip check failed".to_string(),
        ));
    }
    Ok(())
}

fn decrypt_bounded(
    ciphertext: &[u8],
    passphrase: &Passphrase,
    max_work_factor: u8,
) -> Result<Vec<u8>, KeystoreError> {
    #[cfg(test)]
    tests::LAST_MAX.with(|c| c.set(Some(max_work_factor)));
    let mut identity = age::scrypt::Identity::new(passphrase.secret());
    identity.set_max_work_factor(max_work_factor);
    age::decrypt(&identity, ciphertext).map_err(|e| map_decrypt_error(e, max_work_factor))
}

/// Maps an age decryption error to what actually happened. Only the variants that age
/// reports for a failed key or MAC check mean "wrong passphrase" (a corrupted header looks
/// the same by design); structural problems and the work-factor bound are reported apart.
fn map_decrypt_error(e: age::DecryptError, max_work_factor: u8) -> KeystoreError {
    use age::DecryptError as D;
    match e {
        D::ExcessiveWork { required, .. } => KeystoreError::UnsupportedWorkFactor {
            required,
            max: max_work_factor,
        },
        D::InvalidHeader | D::UnknownFormat => KeystoreError::Malformed,
        D::Io(io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            KeystoreError::Malformed
        }
        D::Io(io) => KeystoreError::Io(io),
        _ => KeystoreError::WrongPassphrase,
    }
}

fn seed_from_mnemonic(mnemonic: &Mnemonic<English>) -> UnlockedSeed {
    let mut seed = mnemonic.to_seed("");
    let secret = SecretVec::new(seed.to_vec());
    seed.zeroize();
    UnlockedSeed(secret)
}

fn write_exclusive(path: &Path, data: &[u8]) -> Result<(), KeystoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            KeystoreError::AlreadyExists(path.display().to_string())
        }
        _ => KeystoreError::Io(e),
    })?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    thread_local! {
        /// The maximum work factor most recently passed to `decrypt_bounded` on this thread.
        pub(super) static LAST_MAX: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
    }

    thread_local! {
        /// The probe ciphertext most recently produced by the benchmark on this thread.
        pub(super) static PROBE_CIPHERTEXT: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
    }

    thread_local! {
        /// Replaces the benchmark-derived work factor on this thread.
        pub(super) static FORCE_BENCHMARK: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
    }

    thread_local! {
        /// Makes the round-trip comparison report a mismatch on this thread.
        pub(super) static FORCE_MISMATCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn pass(s: &str) -> Passphrase {
        Passphrase::new(s.to_string())
    }

    #[test]
    fn create_then_unlock_yields_same_seed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let created = create(&path, &pass("correct horse battery")).unwrap();
        let unlocked = unlock(&path, &pass("correct horse battery")).unwrap();
        assert_eq!(
            created.as_secret().expose_secret(),
            unlocked.as_secret().expose_secret()
        );
        assert_eq!(unlocked.as_secret().expose_secret().len(), 64);
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        let err = unlock(&path, &pass("wrong horse battery!")).unwrap_err();
        assert!(matches!(err, KeystoreError::WrongPassphrase));
    }

    #[test]
    fn refuses_to_overwrite_existing_keystore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = create(&path, &pass("another passphrase!!")).unwrap_err();
        assert!(matches!(err, KeystoreError::AlreadyExists(_)));
        assert_eq!(
            before,
            std::fs::read(&path).unwrap(),
            "keystore must be untouched"
        );
    }

    #[test]
    fn weak_passphrase_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        assert!(matches!(
            create(&path, &pass("short")),
            Err(KeystoreError::WeakPassphrase)
        ));
        assert!(!path.exists());
    }

    #[test]
    fn ciphertext_does_not_contain_mnemonic_words() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        let phrase = reveal_mnemonic(&path, &pass("correct horse battery")).unwrap();
        let file = std::fs::read(&path).unwrap();
        let file_text = String::from_utf8_lossy(&file);
        for word in phrase.split_whitespace().filter(|w| w.len() >= 5) {
            assert!(
                !file_text.contains(word),
                "keystore file leaks a mnemonic word"
            );
        }
        assert_eq!(phrase.split_whitespace().count(), 24);
    }

    #[test]
    fn debug_output_is_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let p = pass("correct horse battery");
        let seed = create(&path, &p).unwrap();
        assert_eq!(format!("{p:?}"), "Passphrase([REDACTED])");
        assert_eq!(format!("{seed:?}"), "UnlockedSeed([REDACTED])");
        assert!(!format!("{p:?}").contains("horse"));
    }

    #[cfg(unix)]
    #[test]
    fn keystore_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    fn write_with_factor(path: &Path, phrase: &str, log_n: u8) {
        let mut r = age::scrypt::Recipient::new(pass("correct horse battery").secret());
        r.set_work_factor(log_n);
        std::fs::write(path, age::encrypt(&r, phrase.as_bytes()).unwrap()).unwrap();
    }

    fn read_ct(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    #[test]
    fn existing_format_keystore_still_unlocks() {
        // A keystore as written by age at a modest factor, independent of `create`.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let phrase = Mnemonic::<English>::generate(Count::Words24)
            .phrase()
            .to_owned();
        write_with_factor(&path, &phrase, 12);
        let revealed = reveal_mnemonic(&path, &pass("correct horse battery")).unwrap();
        assert_eq!(revealed.as_str(), phrase);
    }

    #[test]
    fn work_factor_above_the_bound_is_refused_with_its_own_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let phrase = Mnemonic::<English>::generate(Count::Words24)
            .phrase()
            .to_owned();
        write_with_factor(&path, &phrase, 10);
        // Cheap and exact: the work factor is a header field that is checked before any
        // scrypt work, so raise it past the bound by editing the header text.
        let mut ct = read_ct(&path);
        let at = ct.windows(7).position(|w| w == b"scrypt ").unwrap_or(0);
        let line_end = at + ct[at..].iter().position(|b| *b == b'\n').unwrap();
        assert_eq!(&ct[line_end - 2..line_end], b"10");
        ct.splice(line_end - 2..line_end, *b"22");
        assert_eq!(
            MAX_UNLOCK_WORK_FACTOR, 21,
            "rule: the unlock bound is 21 (ADR-0008); change the ADR with it"
        );
        std::fs::write(&path, &ct).unwrap();
        let err = unlock(&path, &pass("correct horse battery")).unwrap_err();
        assert!(
            matches!(
                err,
                KeystoreError::UnsupportedWorkFactor {
                    required: 22,
                    max: 21
                }
            ),
            "got {err:?}"
        );
        let text = err.to_string();
        assert!(
            !text.contains("horse") && !text.contains("abandon"),
            "rule: keystore errors must not contain secrets"
        );
        // The wrong passphrase does not change which error is reported for this file.
        let err = unlock(&path, &pass("wrong horse battery!")).unwrap_err();
        assert!(matches!(err, KeystoreError::UnsupportedWorkFactor { .. }));
    }

    #[test]
    fn bound_is_checked_against_the_given_maximum() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        write_with_factor(&path, "x", 11);
        let ct = read_ct(&path);
        let p = pass("correct horse battery");
        assert!(
            decrypt_bounded(&ct, &p, 11).is_ok(),
            "rule: a factor equal to the bound is accepted"
        );
        // age's own limit is at least 14 on any host (its benchmark starts at 10, plus 4), so
        // if the explicit bound call is removed this file is accepted and the test fails.
        assert!(
            matches!(
                decrypt_bounded(&ct, &p, 10),
                Err(KeystoreError::UnsupportedWorkFactor {
                    required: 11,
                    max: 10
                })
            ),
            "rule: a factor above the explicit bound is refused whatever the host benchmark says"
        );
    }

    #[test]
    fn corrupted_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        let good = read_ct(&path);
        let p = pass("correct horse battery");

        std::fs::write(&path, b"not an age file at all").unwrap();
        assert!(matches!(unlock(&path, &p), Err(KeystoreError::Malformed)));

        // Payload damaged after the header authenticated: reported as malformed.
        let mut flipped = good.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        std::fs::write(&path, &flipped).unwrap();
        assert!(matches!(unlock(&path, &p), Err(KeystoreError::Malformed)));

        // Truncated in the payload and in the header.
        std::fs::write(&path, &good[..good.len() - 8]).unwrap();
        assert!(matches!(unlock(&path, &p), Err(KeystoreError::Malformed)));
        std::fs::write(&path, &good[..good.len() / 2]).unwrap();
        assert!(matches!(unlock(&path, &p), Err(KeystoreError::Malformed)));

        // The wrong passphrase on a damaged payload still fails the key check first.
        std::fs::write(&path, &flipped).unwrap();
        assert!(matches!(
            unlock(&path, &pass("wrong horse battery!")),
            Err(KeystoreError::WrongPassphrase)
        ));
    }

    #[test]
    fn create_never_writes_above_the_unlock_bound() {
        let p = pass("correct horse battery");
        let phrase = "abandon art";
        // age's own benchmark-derived factor (14 in unoptimised builds) exceeds a bound of 10.
        let ct = encrypt_bounded(&p, phrase, None, 10).unwrap();
        assert_eq!(stanza_work_factor(&ct), Some(10));
        // An explicit request above the bound is capped as well.
        let ct = encrypt_bounded(&p, phrase, Some(30), 10).unwrap();
        assert_eq!(stanza_work_factor(&ct), Some(10));
        assert_eq!(decrypt_bounded(&ct, &p, 10).unwrap(), phrase.as_bytes());
        // A request of 0 is raised to the minimum instead of reaching age.
        let ct = encrypt_bounded(&p, phrase, Some(0), 10).unwrap();
        assert_eq!(stanza_work_factor(&ct), Some(1));
        // A request within the bound is kept.
        let ct = encrypt_bounded(&p, phrase, Some(9), 10).unwrap();
        assert_eq!(stanza_work_factor(&ct), Some(9));
        // What `create` writes is within the public bound.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &p).unwrap();
        assert!(stanza_work_factor(&read_ct(&path)).unwrap() <= MAX_UNLOCK_WORK_FACTOR);
    }

    #[test]
    fn creation_enforces_a_minimum_work_factor_when_it_applies() {
        for benchmark in [1, 10, 13, 14, MIN_CREATE_WORK_FACTOR - 1] {
            assert_eq!(
                creation_work_factor(benchmark, true),
                MIN_CREATE_WORK_FACTOR
            );
        }
    }

    #[test]
    fn creation_keeps_a_factor_at_or_above_the_minimum() {
        for benchmark in [MIN_CREATE_WORK_FACTOR, 19, 21, 40] {
            assert_eq!(creation_work_factor(benchmark, true), benchmark);
        }
    }

    #[test]
    fn creation_keeps_the_benchmark_factor_when_the_minimum_does_not_apply() {
        for benchmark in [1, 13, 14, MIN_CREATE_WORK_FACTOR, 30] {
            assert_eq!(creation_work_factor(benchmark, false), benchmark);
        }
    }

    #[test]
    fn this_build_takes_the_branch_its_profile_selects() {
        assert_eq!(MINIMUM_APPLIES, !cfg!(debug_assertions));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        let written = stanza_work_factor(&read_ct(&path)).unwrap();
        if MINIMUM_APPLIES {
            assert!(written >= MIN_CREATE_WORK_FACTOR);
        }
        assert!(written <= MAX_UNLOCK_WORK_FACTOR);
    }

    #[test]
    fn the_benchmark_probe_is_encrypted_to_the_fixed_value_not_the_operators_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let operator = "operator passphrase 7431";
        PROBE_CIPHERTEXT.with(|c| *c.borrow_mut() = None);
        create(&dir.path().join(KEYSTORE_FILE), &pass(operator)).unwrap();
        let probe = PROBE_CIPHERTEXT
            .with(|c| c.borrow().clone())
            .expect("the probe did not run");
        let open = |secret: &str| {
            let id = age::scrypt::Identity::new(SecretString::from(secret.to_string()));
            age::decrypt(&id, &probe[..])
        };
        assert!(open("zenvoy benchmark probe").is_ok());
        assert!(
            open(operator).is_err(),
            "the probe opens with the operator's passphrase"
        );
    }

    #[test]
    fn create_applies_the_profile_floor_whatever_the_host_benchmark_says() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        FORCE_BENCHMARK.with(|c| c.set(Some(10)));
        let created = create(&path, &pass("correct horse battery"));
        FORCE_BENCHMARK.with(|c| c.set(None));
        created.unwrap();
        let expected = if MINIMUM_APPLIES {
            MIN_CREATE_WORK_FACTOR
        } else {
            10
        };
        assert_eq!(work_factor(&path).unwrap(), Some(expected));
    }

    #[test]
    fn benchmark_work_factor_is_read_without_the_mnemonic() {
        let t = benchmark_work_factor().unwrap();
        assert!((10..=63).contains(&t), "target {t}");
    }

    #[test]
    fn work_factor_reads_the_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        assert!(matches!(
            work_factor(&path),
            Err(KeystoreError::NotFound(_))
        ));
        write_with_factor(&path, "abandon art", 11);
        assert_eq!(work_factor(&path).unwrap(), Some(11));
        std::fs::write(&path, b"not a keystore").unwrap();
        assert_eq!(work_factor(&path).unwrap(), None);
    }

    /// Optimized builds only (scrypt at the minimum takes tens of seconds unoptimized). Runs in
    /// CI as `cargo test -p zenvoy-keystore --release`.
    #[cfg(not(debug_assertions))]
    #[test]
    fn creation_path_writes_at_least_the_minimum_in_this_build() {
        let p = pass("correct horse battery");
        // A low benchmark factor is raised, whatever this host's benchmark says.
        let ct = encrypt_at_factor(&p, "abandon art", 10, MINIMUM_APPLIES).unwrap();
        assert_eq!(stanza_work_factor(&ct), Some(MIN_CREATE_WORK_FACTOR));
        // The real path, with the real benchmark.
        let ct = encrypt_for_creation(&p, "abandon art", MINIMUM_APPLIES).unwrap();
        let n = stanza_work_factor(&ct).unwrap();
        assert!((MIN_CREATE_WORK_FACTOR..=MAX_UNLOCK_WORK_FACTOR).contains(&n));
        assert_eq!(
            decrypt_bounded(&ct, &p, MAX_UNLOCK_WORK_FACTOR).unwrap(),
            b"abandon art"
        );
    }

    #[test]
    fn unlock_has_no_minimum_work_factor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let phrase = Mnemonic::<English>::generate(Count::Words24);
        write_with_factor(&path, phrase.phrase(), 10);
        assert_eq!(stanza_work_factor(&read_ct(&path)), Some(10));
        unlock(&path, &pass("correct horse battery")).unwrap();
        reveal_mnemonic(&path, &pass("correct horse battery")).unwrap();
    }

    #[test]
    fn error_mapping_table() {
        use age::DecryptError as D;
        let m = |e| map_decrypt_error(e, 21);
        assert!(matches!(
            m(D::DecryptionFailed),
            KeystoreError::WrongPassphrase
        ));
        assert!(matches!(
            m(D::KeyDecryptionFailed),
            KeystoreError::WrongPassphrase
        ));
        assert!(matches!(
            m(D::NoMatchingKeys),
            KeystoreError::WrongPassphrase
        ));
        assert!(matches!(m(D::InvalidMac), KeystoreError::WrongPassphrase));
        assert!(matches!(m(D::InvalidHeader), KeystoreError::Malformed));
        assert!(matches!(m(D::UnknownFormat), KeystoreError::Malformed));
        let io = |k| D::Io(std::io::Error::new(k, "x"));
        assert!(matches!(
            m(io(std::io::ErrorKind::InvalidData)),
            KeystoreError::Malformed
        ));
        assert!(matches!(
            m(io(std::io::ErrorKind::UnexpectedEof)),
            KeystoreError::Malformed
        ));
        assert!(matches!(
            m(io(std::io::ErrorKind::PermissionDenied)),
            KeystoreError::Io(_)
        ));
        assert!(matches!(
            m(D::ExcessiveWork {
                required: 30,
                target: 18
            }),
            KeystoreError::UnsupportedWorkFactor {
                required: 30,
                max: 21
            }
        ));
    }

    #[test]
    fn public_unlock_path_uses_exactly_the_fixed_bound() {
        // Independent of the host's benchmark: records what the public path passes down.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        create(&path, &pass("correct horse battery")).unwrap();
        for f in [
            |p: &Path| unlock(p, &pass("correct horse battery")).map(|_| ()),
            |p: &Path| reveal_mnemonic(p, &pass("correct horse battery")).map(|_| ()),
        ] {
            LAST_MAX.with(|c| c.set(None));
            f(&path).unwrap();
            assert_eq!(
                LAST_MAX.with(|c| c.get()),
                Some(MAX_UNLOCK_WORK_FACTOR),
                "rule: every unlock path must bound scrypt at MAX_UNLOCK_WORK_FACTOR, \
                 not at a benchmark-derived limit"
            );
        }
    }

    /// Every variant, built from non-secret inputs. The exhaustive match below stops
    /// compiling when a variant is added, so the leak test cannot silently miss it.
    fn every_variant() -> Vec<KeystoreError> {
        fn exhaustive(e: &KeystoreError) {
            match e {
                KeystoreError::AlreadyExists(_)
                | KeystoreError::NotFound(_)
                | KeystoreError::WrongPassphrase
                | KeystoreError::UnsupportedWorkFactor { .. }
                | KeystoreError::Malformed
                | KeystoreError::WeakPassphrase
                | KeystoreError::InvalidMnemonic
                | KeystoreError::Encrypt(_)
                | KeystoreError::Io(_) => {}
            }
        }
        let all = vec![
            KeystoreError::AlreadyExists("/data/keystore.age".into()),
            KeystoreError::NotFound("/data/keystore.age".into()),
            KeystoreError::WrongPassphrase,
            KeystoreError::UnsupportedWorkFactor {
                required: 22,
                max: 21,
            },
            KeystoreError::Malformed,
            KeystoreError::WeakPassphrase,
            KeystoreError::InvalidMnemonic,
            KeystoreError::Encrypt("round-trip check failed".into()),
            KeystoreError::Io(std::io::Error::other("disk full")),
        ];
        all.iter().for_each(exhaustive);
        all
    }

    /// A fixed, valid mnemonic (BIP-39 test vector), so the check below does not depend on
    /// which words a random one happens to contain.
    const LEAK_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const LEAK_PASSPHRASE: &str = "zq-distinct-passphrase-7731";

    fn whole_tokens(text: &str) -> Vec<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase)
            .collect()
    }

    /// Fails when `shown` contains the whole phrase, the passphrase, or any phrase word as a
    /// whole token.
    fn leaks(shown: &str) -> Option<String> {
        if shown.contains(LEAK_PHRASE) || shown.contains(LEAK_PASSPHRASE) {
            return Some("phrase or passphrase".to_string());
        }
        let tokens = whole_tokens(shown);
        LEAK_PHRASE
            .split_whitespace()
            .find(|w| tokens.iter().any(|t| t == w))
            .map(str::to_string)
    }

    #[test]
    fn no_error_variant_contains_the_passphrase_or_mnemonic() {
        // Fixed messages never contain a phrase word as a whole token (checked, not assumed).
        for e in every_variant() {
            let shown = format!("{e} {e:?}");
            assert_eq!(
                leaks(&shown),
                None,
                "rule: keystore errors must not contain secrets; {e:?}"
            );
        }
        // The detector itself works.
        assert!(leaks(&format!("failed: {LEAK_PHRASE}")).is_some());
        assert!(leaks(&format!("failed: {LEAK_PASSPHRASE}")).is_some());
        assert!(leaks("failed near the word Winner.").is_some());
        // Real failure paths, with the fixed passphrase and mnemonic in play.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        write_with_factor_pass(&path, LEAK_PHRASE, LEAK_PASSPHRASE, 10);
        let mut bad = read_ct(&path);
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        for err in [
            unlock(&path, &pass("wrong-passphrase-for-test")).unwrap_err(),
            unlock(&path, &pass(LEAK_PASSPHRASE)).unwrap_err(),
            reveal_mnemonic(&path, &pass(LEAK_PASSPHRASE)).unwrap_err(),
        ] {
            let shown = format!("{err} {err:?}");
            assert_eq!(leaks(&shown), None, "got {shown}");
        }
        let err = unlock(&path, &pass("wrong-passphrase-for-test")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "wrong passphrase or corrupted keystore",
            "rule: the wrong-passphrase message must stay exactly as documented"
        );
    }

    fn write_with_factor_pass(path: &Path, phrase: &str, passphrase: &str, log_n: u8) {
        let mut r = age::scrypt::Recipient::new(pass(passphrase).secret());
        r.set_work_factor(log_n);
        std::fs::write(path, age::encrypt(&r, phrase.as_bytes()).unwrap()).unwrap();
    }

    #[test]
    fn creation_and_unlock_bounds_are_pinned() {
        // A change of either value must be a deliberate edit of this test and of ADR-0008.
        assert_eq!(
            MIN_CREATE_WORK_FACTOR, 18,
            "see ADR-0008 (creation minimum)"
        );
        assert_eq!(MAX_UNLOCK_WORK_FACTOR, 21, "see ADR-0008 (unlock bound)");
    }

    #[test]
    fn verify_round_trip_compares_exact_bytes() {
        assert!(verify_round_trip(b"abandon art", "abandon art").is_ok());
        assert!(verify_round_trip(b"abandon ar", "abandon art").is_err());
        assert!(verify_round_trip(b"", "abandon art").is_err());
    }

    #[test]
    fn creation_writes_no_file_when_the_round_trip_check_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        FORCE_MISMATCH.with(|c| c.set(true));
        let result = create(&path, &pass("correct horse battery"));
        FORCE_MISMATCH.with(|c| c.set(false));
        assert!(matches!(result, Err(KeystoreError::Encrypt(_))));
        assert!(!path.exists(), "no keystore file may be written");
        // With the check restored the same call succeeds.
        create(&path, &pass("correct horse battery")).unwrap();
    }
}
