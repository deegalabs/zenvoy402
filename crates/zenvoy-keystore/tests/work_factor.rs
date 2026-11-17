#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Unlock accepts any work factor up to `MAX_UNLOCK_WORK_FACTOR` (ADR-0008, 2026-11-13 amendment).

use age::secrecy::SecretString;
use zenvoy_keystore::{unlock, Passphrase, KEYSTORE_FILE};

const PASS: &str = "correct horse battery";
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon abandon abandon art";

fn pass() -> Passphrase {
    Passphrase::new(PASS.to_string())
}

/// Writes a keystore the way `create` does, but with an explicit work factor.
fn write_keystore(path: &std::path::Path, log_n: u8) {
    let mut r = age::scrypt::Recipient::new(SecretString::from(PASS.to_string()));
    r.set_work_factor(log_n);
    std::fs::write(path, age::encrypt(&r, PHRASE.as_bytes()).unwrap()).unwrap();
}

/// The work factor age derives from its benchmark on this host right now: read it from the
/// `target` field of the error age reports for a header that asks for far too much work.
fn benchmark_target() -> u8 {
    let mut r = age::scrypt::Recipient::new(SecretString::from(PASS.to_string()));
    r.set_work_factor(1);
    let mut ct = age::encrypt(&r, b"x").unwrap();
    let header_end = ct.iter().position(|b| *b == b'\n').unwrap();
    let line_end = ct[header_end + 1..]
        .iter()
        .position(|b| *b == b'\n')
        .unwrap()
        + header_end
        + 1;
    assert_eq!(ct[line_end - 1], b'1');
    ct[line_end - 1] = b'9'; // "-> scrypt <salt> 1" becomes work factor 9 ...
    ct.splice(line_end..line_end, *b"9"); // ... then 99, above any limit
    let id = age::scrypt::Identity::new(SecretString::from(PASS.to_string()));
    match age::decrypt(&id, &ct) {
        Err(age::DecryptError::ExcessiveWork { target, .. }) => target,
        other => panic!("unexpected result: {other:?}"),
    }
}

/// Slow by construction: exceeding `target + 4` takes at least 32x age's 1 s target in each
/// direction (about 2 minutes, 1 GiB at factor 20, in a debug build). Run it in a debug build,
/// where the benchmark target is low enough for the factor to stay within the bound:
/// `cargo test -p zenvoy-keystore --test work_factor -- --ignored`. In a release build the
/// factor would exceed the bound, so the test reports that and returns.
#[test]
#[ignore = "slow: runs scrypt at 64x the benchmark target twice"]
fn unlock_accepts_any_factor_up_to_the_fixed_bound() {
    let target = benchmark_target();
    let log_n = target + 6;
    if log_n > zenvoy_keystore::MAX_UNLOCK_WORK_FACTOR {
        if cfg!(debug_assertions) {
            panic!("debug build with benchmark target {target}: the behaviour cannot be exercised");
        }
        eprintln!("skipped: benchmark target {target} is too high for this build profile; use a debug build");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(KEYSTORE_FILE);
    write_keystore(&path, log_n);
    unlock(&path, &pass()).expect("a keystore written at an affordable factor must unlock");
}
