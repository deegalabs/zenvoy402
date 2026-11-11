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

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("a keystore already exists at {0}; refusing to overwrite")]
    AlreadyExists(String),
    #[error("no keystore found at {0}")]
    NotFound(String),
    #[error("wrong passphrase or corrupted keystore")]
    WrongPassphrase,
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

    let recipient = age::scrypt::Recipient::new(passphrase.secret());
    let ciphertext = age::encrypt(&recipient, phrase.as_bytes())
        .map_err(|e| KeystoreError::Encrypt(e.to_string()))?;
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

    let identity = age::scrypt::Identity::new(passphrase.secret());
    let mut plaintext = Zeroizing::new(
        age::decrypt(&identity, &ciphertext).map_err(|_| KeystoreError::WrongPassphrase)?,
    );
    let phrase = match std::str::from_utf8(&plaintext) {
        Ok(s) => Zeroizing::new(s.to_owned()),
        Err(_) => return Err(KeystoreError::InvalidMnemonic),
    };
    plaintext.zeroize();
    Ok(phrase)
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
}
