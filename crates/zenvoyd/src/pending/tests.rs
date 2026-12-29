#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use base64::Engine;
use proptest::prelude::*;
use zenvoy_guard::{Event, Ledger, LedgerKey, LEDGER_FILE};
use zenvoy_wallet::NetworkKind;

use super::*;

const T0: u64 = 1_800_000_000;
const TXID: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const TXID2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn seed() -> Vec<u8> {
    (0u8..64).collect()
}

fn keys() -> PendingKeys {
    PendingKeys::derive(&seed()).unwrap()
}

/// A ledger holding Reserve entries at ids 1..=8, then a Commit (9), an Internal (10) and a
/// Pause (11). Its last time is `T0 + 11`.
fn ledger_at(path: &Path, created_at: u64) -> Ledger {
    let mut l = Ledger::create(path, LedgerKey::derive(&seed()).unwrap(), created_at).unwrap();
    for id in 1..=8 {
        l.append(Event::Reserve {
            id,
            ts: created_at + id,
            host: "a.example".into(),
            pay_to: "utest1x".into(),
            amount_zats: 1_000,
            resource: "/r".into(),
            fee_ceiling_zats: None,
        })
        .unwrap();
    }
    l.append(Event::Commit {
        id: 1,
        ts: created_at + 9,
        txid: TXID.into(),
    })
    .unwrap();
    l.append(Event::Internal {
        id: 10,
        ts: created_at + 10,
        purpose: "split".into(),
        fee_ceiling_zats: None,
    })
    .unwrap();
    l.append(Event::Pause {
        ts: created_at + 11,
        reason: "x".into(),
    })
    .unwrap();
    l
}

struct Fx {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    ledger: Ledger,
}

impl Fx {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let ledger = ledger_at(&dir.join(LEDGER_FILE), T0);
        Self {
            _dir: tmp,
            dir,
            ledger,
        }
    }

    fn file(&self) -> PathBuf {
        self.dir.join(PENDING_FILE)
    }

    fn load_at(&self, wall: u64) -> Result<(PendingStore, LoadReport), PendingError> {
        PendingStore::load(
            &self.dir,
            keys(),
            NetworkKind::Testnet,
            &self.ledger,
            wall,
            Instant::now(),
        )
    }

    fn load(&self) -> Result<(PendingStore, LoadReport), PendingError> {
        self.load_at(T0 + 20)
    }

    fn store(&self) -> PendingStore {
        self.load().unwrap().0
    }

    fn raw(&self) -> Vec<u8> {
        std::fs::read(self.file()).unwrap()
    }

    fn put_raw(&self, bytes: &[u8]) {
        std::fs::write(self.file(), bytes).unwrap();
    }
}

fn id_of(n: u8) -> EntryId {
    keys().entry_id(
        "POST",
        &format!("https://shop.example/item/{n}"),
        "utest1payee",
        b"",
    )
}

fn add(
    store: &PendingStore,
    id: EntryId,
    reservation: u64,
    txid: &str,
    proof: Option<&[u8]>,
) -> Result<(), PendingError> {
    let slot = store.reserve_slot(Instant::now())?;
    slot.fill(
        NewEntry {
            id,
            reservation: ReservationId::for_tests(reservation),
            txid,
            amount_zats: 1_000 + reservation,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: 600,
            tor: reservation.is_multiple_of(2),
            content: match proof {
                Some(p) => Content::Proof(p),
                None => Content::NoProof,
            },
        },
        Instant::now(),
    )
}

/// A store on disk with two entries (reservations 2 and 3).
fn two_entries(fx: &Fx) -> PendingStore {
    let s = fx.store();
    add(&s, id_of(1), 2, TXID, Some(b"proof-one")).unwrap();
    add(&s, id_of(2), 3, TXID2, Some(b"proof-two")).unwrap();
    s
}

fn split(raw: &[u8]) -> (serde_json::Value, String) {
    let text = std::str::from_utf8(raw).unwrap();
    let mut lines = text.split('\n');
    let body = serde_json::from_str(lines.next().unwrap()).unwrap();
    (body, lines.next().unwrap().to_string())
}

/// Re-serializes `body` and MACs it with the real key: a file the key holder could have
/// written. Used to reach the checks that come after the MAC.
fn remac(body: &serde_json::Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(body).unwrap();
    let mac = keys().mac_hex(&bytes).unwrap();
    let mut out = bytes;
    out.push(b'\n');
    out.extend_from_slice(mac.as_bytes());
    out.push(b'\n');
    out
}

fn load_err(fx: &Fx) -> PendingError {
    match fx.load() {
        Ok(_) => panic!("the load was expected to refuse"),
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------------------------
// Keys

/// HMAC-SHA256(key = bytes 0..64, msg = label), computed independently with Python's `hmac`.
const KAT_LEDGER: &str = "a31ff42096e5dd9b414cc1559b2f19b95a93ddc5b070122741955a862c70d090";
const KAT_ID: &str = "8a0580fe3888696ad294d9260c6392b40e3824df6a03321434dec86c200ca195";
const KAT_SEAL: &str = "0a9dc73ec839316641e4d632b8c5637b7ba5066d2bc0988624ad3470cefe19bb";
const KAT_MAC: &str = "c5922ec88c0c8724c358703729e278e1f29ce753c03e36692ab5545dccbc0627";

#[test]
fn the_three_keys_match_their_known_answer_vectors() {
    let k = keys();
    assert_eq!(hex::encode(*k.id.0), KAT_ID);
    assert_eq!(hex::encode(*k.seal.0), KAT_SEAL);
    assert_eq!(hex::encode(*k.mac.0), KAT_MAC);
}

#[test]
fn the_four_seed_derived_keys_are_pairwise_distinct() {
    // The ledger vector is pinned by zenvoy-guard's own known-answer test.
    let all = [KAT_LEDGER, KAT_ID, KAT_SEAL, KAT_MAC];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
    let k = keys();
    assert_ne!(*k.id.0, *k.seal.0);
    assert_ne!(*k.id.0, *k.mac.0);
    assert_ne!(*k.seal.0, *k.mac.0);
}

#[test]
fn the_entry_id_matches_its_known_answer_vector_and_upper_cases_the_method() {
    // HMAC(k_id, len64(method) || method || len64(url) || url || len64(payTo) || payTo ||
    // len64(32) || SHA-256(body)), computed independently with Python.
    let k = keys();
    let id = k.entry_id(
        "post",
        "https://shop.example/a?q=1",
        "utest1payee",
        br#"{"x":1}"#,
    );
    assert_eq!(
        hex::encode(id.0),
        "430feaf9908578fec00bfef623d768829ee8cc951fc9a2ce3b33b83694dc9b88"
    );
    assert_eq!(
        id,
        k.entry_id(
            "POST",
            "https://shop.example/a?q=1",
            "utest1payee",
            br#"{"x":1}"#
        )
    );
}

#[test]
fn the_entry_id_separates_every_field() {
    let k = keys();
    let base = k.entry_id("GET", "https://a.example/x", "utest1p", b"b");
    for other in [
        k.entry_id("POST", "https://a.example/x", "utest1p", b"b"),
        k.entry_id("GET", "https://a.example/y", "utest1p", b"b"),
        k.entry_id("GET", "https://a.example/x", "utest1q", b"b"),
        k.entry_id("GET", "https://a.example/x", "utest1p", b"c"),
        // Length prefixes: moving bytes between fields changes the id.
        k.entry_id("GET", "https://a.example/xutest1", "p", b"b"),
    ] {
        assert_ne!(base, other);
    }
    let other_seed = PendingKeys::derive(&[9u8; 64]).unwrap();
    assert_ne!(
        base,
        other_seed.entry_id("GET", "https://a.example/x", "utest1p", b"b")
    );
}

#[test]
fn a_short_seed_is_refused() {
    assert!(matches!(
        PendingKeys::derive(&[1u8; 8]),
        Err(PendingError::Key)
    ));
}

#[test]
fn key_types_and_the_store_have_redacted_debug() {
    let k = keys();
    assert_eq!(format!("{:?}", k.id), "PendingIdKey([REDACTED])");
    assert_eq!(format!("{:?}", k.seal), "PendingSealKey([REDACTED])");
    assert_eq!(format!("{:?}", k.mac), "PendingMacKey([REDACTED])");
    let all = format!("{k:?}");
    for kat in [KAT_ID, KAT_SEAL, KAT_MAC] {
        assert!(!all.contains(kat));
    }
    assert_eq!(format!("{:?}", id_of(1)), "EntryId([REDACTED])");
    let fx = Fx::new();
    let s = two_entries(&fx);
    let shown = format!("{s:?}");
    assert!(
        !shown.contains(TXID) && !shown.contains("proof-one"),
        "{shown}"
    );
}

#[test]
fn an_entry_view_debug_shows_neither_txid_nor_amount() {
    let fx = Fx::new();
    let s = fx.store();
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            id: id_of(1),
            reservation: ReservationId::for_tests(2),
            txid: TXID,
            amount_zats: 987_654_321,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: 600,
            tor: false,
            content: Content::Proof(b"proof-one"),
        },
        Instant::now(),
    )
    .unwrap();
    let view = s.get(&id_of(1), Instant::now()).unwrap();
    for shown in [format!("{view:?}"), format!("{view:#?}")] {
        assert!(!shown.contains(TXID), "{shown}");
        assert!(!shown.contains("987654321"), "{shown}");
        assert!(!shown.contains("proof-one"), "{shown}");
    }
}

#[test]
fn a_reservation_outcome_debug_does_not_show_the_txid() {
    let outcome = ReservationOutcome::Committed(TXID.to_string());
    for shown in [format!("{outcome:?}"), format!("{outcome:#?}")] {
        assert!(!shown.contains(TXID), "{shown}");
        assert!(shown.contains("Committed"), "{shown}");
    }
}

// ---------------------------------------------------------------------------------------------
// Round trip, load, missing file, leftovers

#[test]
fn every_field_round_trips_through_the_file() {
    let fx = Fx::new();
    let max = vec![b'p'; MAX_PAYMENT_PROOF_BYTES];
    {
        let s = fx.store();
        add(&s, id_of(1), 2, TXID, Some(&max)).unwrap();
        add(&s, id_of(2), 3, TXID2, Some(b"x")).unwrap();
        add(&s, id_of(3), 4, "not-a-txid", None).unwrap();
    }
    let (s, report) = fx.load().unwrap();
    assert!(!report.created);
    assert_eq!(s.len(), 3);
    let at = Instant::now();
    let e = s.get(&id_of(1), at).unwrap();
    assert_eq!(
        (e.reservation, e.txid.as_deref(), e.amount_zats, e.tor),
        (2, Some(TXID), 1_002, true)
    );
    assert_eq!((e.created_at, e.expires_at), (T0 + 20, T0 + 620));
    let e = s.get(&id_of(3), at).unwrap();
    assert_eq!(
        (e.reservation, e.txid.as_deref(), e.tor),
        (4, Some("not-a-txid"), true)
    );
    let e = s.get(&id_of(2), at).unwrap();
    assert!(!e.tor);
    match s.open_proof(&id_of(1), Instant::now()) {
        Some(Opened::Proof(p)) => assert_eq!(p.as_slice(), max.as_slice()),
        _ => panic!("the 4096-byte proof did not round-trip"),
    }
    match s.open_proof(&id_of(2), Instant::now()) {
        Some(Opened::Proof(p)) => assert_eq!(p.as_slice(), b"x"),
        _ => panic!("the 1-byte proof did not round-trip"),
    }
    assert!(matches!(
        s.open_proof(&id_of(3), Instant::now()),
        Some(Opened::NoProof)
    ));
    assert!(s.open_proof(&id_of(9), Instant::now()).is_none());
}

#[test]
fn a_proof_ending_in_zero_bytes_keeps_its_length() {
    // The explicit length field, not the padding, says where the content ends.
    let fx = Fx::new();
    let proof = b"proof\0\0\0";
    let full_of_zeros = vec![0u8; MAX_PAYMENT_PROOF_BYTES];
    {
        let s = fx.store();
        add(&s, id_of(1), 2, TXID, Some(proof)).unwrap();
        add(&s, id_of(2), 3, TXID, Some(&full_of_zeros)).unwrap();
        add(&s, id_of(3), 4, TXID, Some(b"")).unwrap();
    }
    let s = fx.store();
    for (n, want) in [(1, &proof[..]), (2, &full_of_zeros[..]), (3, &b""[..])] {
        match s.open_proof(&id_of(n), Instant::now()) {
            Some(Opened::Proof(p)) => assert_eq!(p.as_slice(), want, "entry {n}"),
            _ => panic!("entry {n} did not open as a proof"),
        }
    }
}

#[test]
fn a_missing_file_loads_empty_and_is_created() {
    let fx = Fx::new();
    let (s, report) = fx.load().unwrap();
    assert!(report.created);
    assert_eq!(s.len(), 0);
    assert!(fx.file().exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(fx.file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let (s, report) = fx.load().unwrap();
    assert!(!report.created);
    assert_eq!(s.len(), 0);
}

#[test]
fn a_leftover_new_file_is_removed_at_load_and_never_read() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let leftover = fx.dir.join(format!("{PENDING_FILE}.new"));
    std::fs::write(
        &leftover,
        b"garbage that would refuse the start if it were read",
    )
    .unwrap();
    let (s, _) = fx.load().unwrap();
    assert_eq!(s.len(), 2);
    assert!(!leftover.exists());
}

#[test]
fn the_file_is_two_lines_body_then_mac_over_its_exact_bytes() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let raw = fx.raw();
    let text = std::str::from_utf8(&raw).unwrap();
    let (body, mac) = text.trim_end_matches('\n').split_once('\n').unwrap();
    assert!(text.ends_with('\n') && text.matches('\n').count() == 2);
    assert_eq!(mac, keys().mac_hex(body.as_bytes()).unwrap());
    assert_eq!(mac.len(), 64);
    assert!(mac
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["format"], 1);
    assert_eq!(v["network"], "testnet");
    assert_eq!(v["chain"], hex::encode(fx.ledger.chain_id()));
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------------------------
// Tampering: every case refuses

#[test]
fn a_flipped_byte_in_any_field_or_in_the_mac_refuses() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let good = fx.raw();
    for key in [
        "\"format\":",
        "\"network\":\"",
        "\"chain\":\"",
        "\"id\":\"",
        "\"reservation\":",
        "\"txid\":\"",
        "\"amount_zats\":",
        "\"created_at\":",
        "\"expires_at\":",
        "\"tor\":",
        "\"sealed\":\"",
    ] {
        let pos = good
            .windows(key.len())
            .position(|w| w == key.as_bytes())
            .unwrap_or_else(|| panic!("{key} not in the file"));
        let mut bad = good.clone();
        bad[pos + key.len()] ^= 0x01;
        fx.put_raw(&bad);
        assert!(matches!(load_err(&fx), PendingError::Mac), "flip in {key}");
    }
    // A flip in the MAC line, kept a lowercase hex digit.
    let mut bad = good.clone();
    let mac_start = good.iter().position(|b| *b == b'\n').unwrap() + 1;
    bad[mac_start] = if good[mac_start] == b'0' { b'1' } else { b'0' };
    fx.put_raw(&bad);
    assert!(matches!(load_err(&fx), PendingError::Mac));
}

#[test]
fn the_mac_covers_the_stored_bytes_not_a_reserialization() {
    // Whitespace or a reordered key leaves the parsed value the same; the MAC still fails.
    let fx = Fx::new();
    drop(two_entries(&fx));
    let good = fx.raw();
    let nl = good.iter().position(|b| *b == b'\n').unwrap();
    let spaced = [&good[..1], b" ", &good[1..]].concat();
    fx.put_raw(&spaced);
    assert!(matches!(load_err(&fx), PendingError::Mac));
    let body = std::str::from_utf8(&good[..nl]).unwrap();
    let reordered = body.replacen(
        "\"format\":1,\"network\":\"testnet\"",
        "\"network\":\"testnet\",\"format\":1",
        1,
    );
    assert_ne!(reordered, body);
    fx.put_raw(&[reordered.as_bytes(), &good[nl..]].concat());
    assert!(matches!(load_err(&fx), PendingError::Mac));
}

#[test]
fn a_removed_or_swapped_entry_refuses() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (body, mac) = split(&fx.raw());
    let reframe = |v: &serde_json::Value| {
        let mut out = serde_json::to_vec(v).unwrap();
        out.push(b'\n');
        out.extend_from_slice(mac.as_bytes());
        out.push(b'\n');
        out
    };
    let mut removed = body.clone();
    removed["entries"].as_array_mut().unwrap().remove(0);
    fx.put_raw(&reframe(&removed));
    assert!(matches!(load_err(&fx), PendingError::Mac));
    let mut swapped = body.clone();
    swapped["entries"].as_array_mut().unwrap().swap(0, 1);
    fx.put_raw(&reframe(&swapped));
    assert!(matches!(load_err(&fx), PendingError::Mac));
}

#[test]
fn truncated_empty_extra_line_and_oversized_files_refuse() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let good = fx.raw();
    for (what, bytes) in [
        ("truncated", good[..good.len() / 2].to_vec()),
        ("without the final newline", good[..good.len() - 1].to_vec()),
        ("empty", Vec::new()),
        ("extra line", [good.as_slice(), b"x\n"].concat()),
        ("extra empty line", [good.as_slice(), b"\n"].concat()),
        (
            "body only",
            good[..good.iter().position(|b| *b == b'\n').unwrap() + 1].to_vec(),
        ),
    ] {
        fx.put_raw(&bytes);
        assert!(
            matches!(load_err(&fx), PendingError::Malformed(_)),
            "{what}: {}",
            load_err(&fx)
        );
    }
    let mut big = vec![b' '; MAX_FILE_BYTES + 1];
    big[MAX_FILE_BYTES] = b'\n';
    fx.put_raw(&big);
    assert!(matches!(load_err(&fx), PendingError::Oversized { .. }));
}

#[test]
fn a_file_written_under_another_seed_refuses() {
    let fx = Fx::new();
    let other = PendingKeys::derive(&[9u8; 64]).unwrap();
    let (s, _) = PendingStore::load(
        &fx.dir,
        other,
        NetworkKind::Testnet,
        &fx.ledger,
        T0 + 20,
        Instant::now(),
    )
    .unwrap();
    add(&s, id_of(1), 2, TXID, Some(b"p")).unwrap();
    drop(s);
    assert!(matches!(load_err(&fx), PendingError::Mac));
}

#[test]
fn a_newer_format_with_a_valid_mac_is_unsupported_not_tampering() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (mut body, _) = split(&fx.raw());
    body["format"] = 2.into();
    body["something_new"] = "x".into();
    fx.put_raw(&remac(&body));
    assert!(matches!(
        load_err(&fx),
        PendingError::UnsupportedFormat {
            found: 2,
            supported: 1
        }
    ));
    body["format"] = 0.into();
    fx.put_raw(&remac(&body));
    assert!(matches!(load_err(&fx), PendingError::Invalid(_)));
}

#[test]
fn unknown_or_missing_fields_with_a_valid_mac_refuse() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (body, _) = split(&fx.raw());
    let mut extra = body.clone();
    extra["entries"][0]["url"] = "https://shop.example/".into();
    fx.put_raw(&remac(&extra));
    assert!(matches!(load_err(&fx), PendingError::Invalid(_)));
    let mut missing = body.clone();
    missing["entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("txid");
    fx.put_raw(&remac(&missing));
    assert!(matches!(load_err(&fx), PendingError::Invalid(_)));
}

#[test]
fn a_sealed_blob_moved_to_another_entry_refuses_at_the_aead_step() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (mut body, _) = split(&fx.raw());
    let entries = body["entries"].as_array_mut().unwrap();
    let a = entries[0]["sealed"].clone();
    let b = entries[1]["sealed"].clone();
    entries[0]["sealed"] = b;
    entries[1]["sealed"] = a;
    fx.put_raw(&remac(&body));
    assert!(matches!(load_err(&fx), PendingError::Sealed));
}

#[test]
fn a_txid_changed_under_a_valid_mac_refuses_at_the_aead_step() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (mut body, _) = split(&fx.raw());
    body["entries"][0]["txid"] = TXID2.into();
    fx.put_raw(&remac(&body));
    assert!(matches!(load_err(&fx), PendingError::Sealed));
}

#[test]
fn a_file_of_another_ledger_under_the_same_seed_refuses_at_the_chain_check() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let other = ledger_at(&fx.dir.join("other.jsonl"), T0 + 1);
    let err = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Testnet,
        &other,
        T0 + 20,
        Instant::now(),
    )
    .err()
    .unwrap();
    assert!(matches!(err, PendingError::WrongChain), "{err}");
}

#[test]
fn a_file_of_the_other_network_refuses() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let err = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Mainnet,
        &fx.ledger,
        T0 + 20,
        Instant::now(),
    )
    .err()
    .unwrap();
    assert!(matches!(err, PendingError::WrongNetwork), "{err}");
}

#[test]
fn a_reservation_that_is_not_a_reserve_entry_refuses() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (body, _) = split(&fx.raw());
    // 0 genesis, 9 commit, 10 internal, 11 pause, 12 and beyond past the end.
    for bad in [0u64, 9, 10, 11, 12, 1_000, u64::MAX] {
        let mut b = body.clone();
        b["entries"][0]["reservation"] = bad.into();
        fx.put_raw(&remac(&b));
        assert!(
            matches!(load_err(&fx), PendingError::UnknownReservation(r) if r == bad),
            "reservation {bad}"
        );
    }
}

type Edit = Box<dyn Fn(&mut serde_json::Value)>;

#[test]
fn shape_violations_under_a_valid_mac_refuse() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (body, _) = split(&fx.raw());
    let cases: Vec<(&str, Edit)> = vec![
        (
            "short id",
            Box::new(|b| b["entries"][0]["id"] = "abcd".into()),
        ),
        (
            "upper-case id",
            Box::new(|b| {
                let id = b["entries"][0]["id"].as_str().unwrap().to_uppercase();
                b["entries"][0]["id"] = id.into();
            }),
        ),
        (
            "duplicate id",
            Box::new(|b| {
                let id = b["entries"][0]["id"].clone();
                b["entries"][1]["id"] = id;
            }),
        ),
        (
            "ids out of order",
            Box::new(|b| {
                let (x, y) = (b["entries"][0]["id"].clone(), b["entries"][1]["id"].clone());
                b["entries"][0]["id"] = y;
                b["entries"][1]["id"] = x;
            }),
        ),
        (
            "empty txid",
            Box::new(|b| b["entries"][0]["txid"] = "".into()),
        ),
        (
            "txid with a space",
            Box::new(|b| b["entries"][0]["txid"] = "a b".into()),
        ),
        (
            "txid over the bound",
            Box::new(|b| b["entries"][0]["txid"] = "a".repeat(MAX_TXID_BYTES + 1).into()),
        ),
        (
            "created after expiry",
            Box::new(|b| b["entries"][0]["created_at"] = (T0 + 10_000).into()),
        ),
        (
            "lifetime over the bound",
            Box::new(|b| {
                b["entries"][0]["expires_at"] = (T0 + 20 + MAX_LIFETIME_SECS + 1).into();
            }),
        ),
        (
            "sealed too short",
            Box::new(|b| b["entries"][0]["sealed"] = "AAAA".into()),
        ),
        (
            "sealed not base64",
            Box::new(|b| {
                let s = b["entries"][0]["sealed"]
                    .as_str()
                    .unwrap()
                    .replacen('A', "*", 1);
                b["entries"][0]["sealed"] = s.into();
            }),
        ),
    ];
    for (what, edit) in cases {
        let mut b = body.clone();
        edit(&mut b);
        fx.put_raw(&remac(&b));
        let err = load_err(&fx);
        assert!(matches!(err, PendingError::Invalid(_)), "{what}: {err}");
    }
}

#[test]
fn more_entries_than_the_cap_refuse() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (mut body, _) = split(&fx.raw());
    let one = body["entries"][0].clone();
    body["entries"] = serde_json::Value::Array(vec![one; ENTRY_CAP + 1]);
    fx.put_raw(&remac(&body));
    assert!(matches!(load_err(&fx), PendingError::Invalid(_)));
}

#[test]
fn every_load_refusal_names_the_discard_command() {
    for e in [
        PendingError::Oversized { limit: 1 },
        PendingError::Malformed("x"),
        PendingError::Mac,
        PendingError::UnsupportedFormat {
            found: 2,
            supported: 1,
        },
        PendingError::Invalid("x"),
        PendingError::WrongNetwork,
        PendingError::WrongChain,
        PendingError::UnknownReservation(3),
        PendingError::Sealed,
        PendingError::Read(std::io::Error::other("x")),
    ] {
        assert!(
            e.to_string()
                .contains("zenvoyd pending discard --confirm-may-pay-again"),
            "{e}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// `pending discard` and the move-aside of `ledger reset`

/// A store with two entries on disk and the ledger's lock released (no daemon running).
fn unlocked_with_two_entries() -> (tempfile::TempDir, PathBuf) {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let Fx { _dir, dir, ledger } = fx;
    drop(ledger);
    (_dir, dir)
}

#[test]
fn pending_discard_refuses_while_the_ledger_is_locked() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let before = fx.raw();
    // `fx.ledger` holds the lock, as a running daemon does.
    let err = discard(&fx.dir, &keys(), T0 + 30).unwrap_err();
    assert!(
        matches!(err, PendingError::Lock(zenvoy_guard::LedgerError::Locked)),
        "{err}"
    );
    assert!(err.to_string().contains("nothing was moved"), "{err}");
    assert_eq!(fx.raw(), before);
    assert!(!backup_path(&fx.dir, T0 + 30).exists());
}

#[test]
fn pending_discard_never_overwrites_a_bak() {
    let (_d, dir) = unlocked_with_two_entries();
    let live = std::fs::read(dir.join(PENDING_FILE)).unwrap();
    let bak = backup_path(&dir, T0 + 30);
    std::fs::write(&bak, b"an earlier backup").unwrap();
    let err = discard(&dir, &keys(), T0 + 30).unwrap_err();
    assert!(matches!(err, PendingError::BackupExists(_)), "{err}");
    assert_eq!(std::fs::read(&bak).unwrap(), b"an earlier backup");
    assert_eq!(std::fs::read(dir.join(PENDING_FILE)).unwrap(), live);
    // A dangling link at the backup's name is not replaced either.
    #[cfg(unix)]
    {
        let bak2 = backup_path(&dir, T0 + 31);
        std::os::unix::fs::symlink(dir.join("nowhere"), &bak2).unwrap();
        let err = discard(&dir, &keys(), T0 + 31).unwrap_err();
        assert!(matches!(err, PendingError::BackupExists(_)), "{err}");
        assert!(std::fs::symlink_metadata(&bak2).unwrap().is_symlink());
        assert_eq!(std::fs::read(dir.join(PENDING_FILE)).unwrap(), live);
    }
}

#[test]
fn a_backup_that_appears_after_the_check_is_not_replaced() {
    let (_d, dir) = unlocked_with_two_entries();
    let live = std::fs::read(dir.join(PENDING_FILE)).unwrap();
    let bak = backup_path(&dir, T0 + 30);
    // Another process of the same user writes a file at the backup's name between the check
    // and the move.
    let planted = bak.clone();
    before_next_move(Box::new(move || {
        std::fs::write(&planted, b"an earlier backup").unwrap();
    }));
    let err = discard(&dir, &keys(), T0 + 30).unwrap_err();
    assert!(matches!(err, PendingError::BackupExists(_)), "{err}");
    assert_eq!(std::fs::read(&bak).unwrap(), b"an earlier backup");
    assert_eq!(std::fs::read(dir.join(PENDING_FILE)).unwrap(), live);
}

// Where the filesystem has no hard links nothing is moved, and the error says how to move
// the file by hand.
#[test]
fn a_discard_without_hard_links_moves_nothing_and_says_what_to_do() {
    let (_d, dir) = unlocked_with_two_entries();
    let live = std::fs::read(dir.join(PENDING_FILE)).unwrap();
    fail_next_link();
    let err = discard(&dir, &keys(), T0 + 30).unwrap_err();
    assert!(matches!(err, PendingError::CannotLink(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("hard links"), "{text}");
    assert!(text.contains("move pending.json"), "{text}");
    assert!(text.contains("zenvoyd stopped"), "{text}");
    assert_eq!(std::fs::read(dir.join(PENDING_FILE)).unwrap(), live);
    assert!(!backup_path(&dir, T0 + 30).exists());
}

#[test]
fn pending_discard_counts_verified_and_unverified_files() {
    let (_d, dir) = unlocked_with_two_entries();
    let live = std::fs::read(dir.join(PENDING_FILE)).unwrap();
    let moved = discard(&dir, &keys(), T0 + 30).unwrap().unwrap();
    assert_eq!(moved.count, Count::Verified(2));
    assert_eq!(moved.backup, backup_path(&dir, T0 + 30));
    assert!(!dir.join(PENDING_FILE).exists());
    assert_eq!(std::fs::read(&moved.backup).unwrap(), live, "moved as is");

    // A tampered file is reported unverified and still moved.
    let mut tampered = live.clone();
    tampered[10] ^= 1;
    std::fs::write(dir.join(PENDING_FILE), &tampered).unwrap();
    let moved = discard(&dir, &keys(), T0 + 31).unwrap().unwrap();
    assert_eq!(moved.count, Count::Unverified);
    assert!(!dir.join(PENDING_FILE).exists());
    assert_eq!(std::fs::read(&moved.backup).unwrap(), tampered);

    // So is a file written under another seed, and one too large to read.
    let other = PendingKeys::derive(&[9u8; 64]).unwrap();
    std::fs::write(dir.join(PENDING_FILE), &live).unwrap();
    let moved = discard(&dir, &other, T0 + 32).unwrap().unwrap();
    assert_eq!(moved.count, Count::Unverified);
    std::fs::write(dir.join(PENDING_FILE), vec![b'x'; MAX_FILE_BYTES + 1]).unwrap();
    let moved = discard(&dir, &keys(), T0 + 33).unwrap().unwrap();
    assert_eq!(moved.count, Count::Unverified);
    assert!(!dir.join(PENDING_FILE).exists());
}

#[test]
fn pending_discard_without_a_file_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(discard(tmp.path(), &keys(), T0).unwrap().is_none());
    // Only the ledger's lock file appears; no backup is made.
    let names: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["ledger.lock"]);
}

/// Runs `discard` on another thread and gives it `limit` to return.
#[cfg(unix)]
fn discard_within(
    dir: &Path,
    ts: u64,
    limit: Duration,
) -> Result<Option<MovedAside>, PendingError> {
    let (tx, rx) = std::sync::mpsc::channel();
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(discard(&dir, &keys(), ts));
    });
    rx.recv_timeout(limit)
        .unwrap_or_else(|_| panic!("discard did not return within {limit:?}"))
}

#[cfg(unix)]
#[test]
fn pending_discard_counts_only_a_regular_file() {
    use std::os::unix::fs::FileTypeExt as _;
    // A FIFO in the store's place: moved, never opened, reported unverified.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let made = std::process::Command::new("mkfifo")
        .arg(dir.join(PENDING_FILE))
        .status()
        .unwrap();
    assert!(made.success());
    let moved = discard_within(dir, T0 + 30, Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert_eq!(moved.count, Count::Unverified);
    assert!(std::fs::symlink_metadata(dir.join(PENDING_FILE)).is_err());
    assert!(std::fs::symlink_metadata(&moved.backup)
        .unwrap()
        .file_type()
        .is_fifo());

    // A link to a valid store elsewhere: the target is not read, the link itself is moved.
    let (_other, other_dir) = unlocked_with_two_entries();
    let target = other_dir.join(PENDING_FILE);
    let target_bytes = std::fs::read(&target).unwrap();
    std::os::unix::fs::symlink(&target, dir.join(PENDING_FILE)).unwrap();
    let moved = discard_within(dir, T0 + 31, Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert_eq!(moved.count, Count::Unverified);
    assert!(std::fs::symlink_metadata(&moved.backup)
        .unwrap()
        .is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), target_bytes);
}

#[cfg(unix)]
#[test]
fn the_load_refuses_a_store_that_is_not_a_regular_file() {
    let fx = Fx::new();
    let made = std::process::Command::new("mkfifo")
        .arg(fx.file())
        .status()
        .unwrap();
    assert!(made.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let Fx { _dir, dir, ledger } = fx;
    std::thread::spawn(move || {
        let r = PendingStore::load(
            &dir,
            keys(),
            NetworkKind::Testnet,
            &ledger,
            T0 + 20,
            Instant::now(),
        )
        .map(|_| ());
        let _ = tx.send(r);
        drop(_dir);
    });
    let err = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the load did not return within 2 s")
        .unwrap_err();
    assert!(err.to_string().contains("pending discard"), "{err}");
}

// Windows reports a path below a regular file as "not found", so there is no failed inspection
// to provoke this way there.
#[cfg(unix)]
#[test]
fn a_failed_inspection_does_not_point_the_discard_command_at_itself() {
    let (_d, dir) = unlocked_with_two_entries();
    let lock = zenvoy_guard::LedgerLock::acquire(&dir.join(LEDGER_FILE)).unwrap();
    // A data directory that is a regular file: inspecting the store fails, not "not found".
    let not_a_dir = dir.join(PENDING_FILE);
    let err = move_aside(&not_a_dir, &keys(), T0 + 30, &lock).unwrap_err();
    let text = err.to_string();
    assert!(!text.contains("pending discard"), "{text}");
    assert!(!text.contains("refusing to start"), "{text}");
    assert!(text.contains("nothing was moved"), "{text}");
    assert!(matches!(err, PendingError::Inspect(_)), "{text}");
}

#[test]
fn a_backup_name_counts_as_free_only_when_nothing_is_there() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    ensure_backup_free(&backup_path(dir, T0)).unwrap();
    std::fs::write(backup_path(dir, T0), b"x").unwrap();
    let err = ensure_backup_free(&backup_path(dir, T0)).unwrap_err();
    assert!(matches!(err, PendingError::BackupExists(_)), "{err}");
    // A name that cannot be inspected is not free either. Windows reports a path below a
    // regular file as "not found", which is a free name.
    #[cfg(unix)]
    {
        let err = ensure_backup_free(&backup_path(&backup_path(dir, T0), T0)).unwrap_err();
        assert!(matches!(err, PendingError::Inspect(_)), "{err}");
    }
}

#[test]
fn after_a_discard_the_store_loads_empty() {
    let (_d, dir) = unlocked_with_two_entries();
    discard(&dir, &keys(), T0 + 30).unwrap().unwrap();
    let ledger = Ledger::open(&dir.join(LEDGER_FILE), LedgerKey::derive(&seed()).unwrap()).unwrap();
    let (s, report) = PendingStore::load(
        &dir,
        keys(),
        NetworkKind::Testnet,
        &ledger,
        T0 + 40,
        Instant::now(),
    )
    .unwrap();
    assert!(report.created);
    assert_eq!(s.len(), 0);
}

// ---------------------------------------------------------------------------------------------
// Expiry

#[test]
fn an_expired_entry_is_dropped_at_load_and_the_file_rewritten() {
    let fx = Fx::new();
    drop(two_entries(&fx)); // both expire at T0 + 620
    let s = fx.store();
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            id: id_of(3),
            reservation: ReservationId::for_tests(4),
            txid: TXID,
            amount_zats: 1,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: 5_000,
            tor: false,
            content: Content::NoProof,
        },
        Instant::now(),
    )
    .unwrap();
    drop(s);
    let (s, report) = fx.load_at(T0 + 620).unwrap();
    assert_eq!(report.expired_dropped, 2);
    assert_eq!(s.len(), 1);
    let (body, _) = split(&fx.raw());
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn downtime_counts_against_the_remaining_time() {
    let fx = Fx::new();
    drop(two_entries(&fx)); // expires at T0 + 620
    let at = Instant::now();
    let (s, _) = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Testnet,
        &fx.ledger,
        T0 + 220,
        at,
    )
    .unwrap();
    let e = s.get(&id_of(1), at).unwrap();
    assert_eq!(e.remaining, Duration::from_secs(400));
    assert!(s.get(&id_of(1), at + Duration::from_secs(400)).is_none());
}

#[test]
fn a_clock_that_went_backwards_is_clamped_to_the_entry_own_lifetime() {
    let fx = Fx::new();
    let s = fx.store();
    // Created at T0 + 20, live 600 s.
    add(&s, id_of(1), 2, TXID, None).unwrap();
    // The longest lifetime there is, to show the bound is the entry's own, not the format's.
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            lifetime_secs: MAX_LIFETIME_SECS,
            ..made(id_of(2), TXID, Content::NoProof)
        },
        Instant::now(),
    )
    .unwrap();
    drop(s);
    // The ledger's last time (T0 + 11) is the floor; the wall clock says much earlier. From
    // the floor, the first entry has 609 s left, more than its whole lifetime.
    let at = Instant::now();
    let (s, _) = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Testnet,
        &fx.ledger,
        T0 - 100_000,
        at,
    )
    .unwrap();
    assert_eq!(
        s.get(&id_of(1), at).unwrap().remaining,
        Duration::from_secs(600)
    );
    assert_eq!(
        s.get(&id_of(2), at).unwrap().remaining,
        Duration::from_secs(MAX_LIFETIME_SECS)
    );
}

#[test]
fn an_entry_with_no_time_left_is_dropped_at_load_even_when_the_clock_is_behind() {
    let fx = Fx::new();
    let s = fx.store();
    // Created and expiring at T0 + 20: a zero lifetime, which this daemon never writes
    // (x402 refuses a zero timeout) but which the file format allows.
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            lifetime_secs: 0,
            ..made(id_of(1), TXID, Content::NoProof)
        },
        Instant::now(),
    )
    .unwrap();
    // The smallest lifetime that leaves time: kept, and its proof still served.
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            lifetime_secs: 1,
            ..made(id_of(2), TXID, Content::Proof(b"proof-two"))
        },
        Instant::now(),
    )
    .unwrap();
    drop(s);
    // The store's clock is the ledger's T0 + 11, before both expiries: neither entry is
    // expired, but the clamp to its own lifetime leaves the first no time. It must not
    // linger, counted against the cap and never served.
    let at = Instant::now();
    let (s, report) = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Testnet,
        &fx.ledger,
        T0 - 1_000,
        at,
    )
    .unwrap();
    assert_eq!((s.len(), report.expired_dropped), (1, 1));
    assert!(s.get(&id_of(1), at).is_none());
    assert_eq!(
        s.get(&id_of(2), at).unwrap().remaining,
        Duration::from_secs(1)
    );
    match s.open_proof(&id_of(2), at).unwrap() {
        Opened::Proof(p) => assert_eq!(p.as_slice(), b"proof-two"),
        _ => panic!("the kept entry's proof did not open"),
    }
    // The file was rewritten without the first.
    drop(s);
    let (s, report) = fx.load_at(T0 - 1_000).unwrap();
    assert_eq!((s.len(), report.expired_dropped), (1, 0));
}

#[test]
fn a_lower_max_wait_between_runs_does_not_shorten_an_entry() {
    let fx = Fx::new();
    let s = fx.store();
    let slot = s.reserve_slot(Instant::now()).unwrap();
    // Written under a long retry window (600 s + 3_600 s); the next run may use a shorter
    // one, which the load does not consult: the entry keeps its own lifetime.
    slot.fill(
        NewEntry {
            lifetime_secs: 4_200,
            ..made(id_of(1), TXID, Content::NoProof)
        },
        Instant::now(),
    )
    .unwrap();
    drop(s);
    let at = Instant::now();
    let (s, _) = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Testnet,
        &fx.ledger,
        T0 + 20,
        at,
    )
    .unwrap();
    assert_eq!(
        s.get(&id_of(1), at).unwrap().remaining,
        Duration::from_secs(4_200)
    );
}

#[test]
fn the_store_clock_is_never_earlier_than_the_ledger_last_time() {
    let tmp = tempfile::tempdir().unwrap();
    // Every ledger entry is dated around T0 + 1_000.
    let ledger = ledger_at(&tmp.path().join(LEDGER_FILE), T0 + 1_000);
    let (s, _) = PendingStore::load(
        tmp.path(),
        keys(),
        NetworkKind::Testnet,
        &ledger,
        T0,
        Instant::now(),
    )
    .unwrap();
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            id: id_of(1),
            reservation: ReservationId::for_tests(2),
            txid: TXID,
            amount_zats: 1,
            created_at: StoreTime::at(T0),
            lifetime_secs: 500,
            tor: false,
            content: Content::NoProof,
        },
        Instant::now(),
    )
    .unwrap();
    drop(s);
    // The wall clock (T0 + 100) says the entry has 400 s left; the ledger's last time
    // (T0 + 1_011) says it expired.
    let (s, report) = PendingStore::load(
        tmp.path(),
        keys(),
        NetworkKind::Testnet,
        &ledger,
        T0 + 100,
        Instant::now(),
    )
    .unwrap();
    assert_eq!((s.len(), report.expired_dropped), (0, 1));
    assert_eq!(store_now(T0 + 100, &ledger).get(), T0 + 1_011);
    assert_eq!(store_now(T0 + 5_000, &ledger).get(), T0 + 5_000);
}

#[test]
fn a_creation_time_far_ahead_of_the_clock_is_reported() {
    let fx = Fx::new();
    drop(two_entries(&fx)); // created at T0 + 20
    let (_s, report) = fx.load_at(T0 - 1_000).unwrap();
    // The floor is the ledger's T0 + 11: 9 s ahead, not reported.
    assert_eq!(report.clock_ahead, 0);
    let tmp = tempfile::tempdir().unwrap();
    let ledger = ledger_at(&tmp.path().join(LEDGER_FILE), T0 - 10_000);
    let (s, _) = PendingStore::load(
        tmp.path(),
        keys(),
        NetworkKind::Testnet,
        &ledger,
        T0,
        Instant::now(),
    )
    .unwrap();
    add(&s, id_of(1), 2, TXID, None).unwrap(); // created at T0 + 20
    drop(s);
    let (_s, report) = PendingStore::load(
        tmp.path(),
        keys(),
        NetworkKind::Testnet,
        &ledger,
        T0 - 400,
        Instant::now(),
    )
    .unwrap();
    assert_eq!(report.clock_ahead, 1);
}

#[test]
fn the_sweep_removes_expired_entries_from_the_file() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    let at = Instant::now();
    assert_eq!(s.sweep(at).unwrap(), 0);
    assert_eq!(s.sweep(at + Duration::from_secs(601)).unwrap(), 2);
    assert_eq!(s.len(), 0);
    let (body, _) = split(&fx.raw());
    assert!(body["entries"].as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Startup check against the ledger

/// A ledger whose reserves are 1..=8, with a chosen outcome per reservation.
struct Outcomes(std::collections::BTreeMap<u64, ReservationOutcome>);

impl ReservationOutcomes for Outcomes {
    fn reservation_outcome(&self, id: u64) -> Option<ReservationOutcome> {
        (1..=8)
            .contains(&id)
            .then(|| self.0.get(&id).cloned().unwrap_or(ReservationOutcome::Open))
    }
    fn last_commit_ts(&self) -> Option<u64> {
        None
    }
}

#[test]
fn the_startup_check_sorts_every_entry_and_removes_none() {
    let fx = Fx::new();
    let s = fx.store();
    add(&s, id_of(1), 2, TXID, None).unwrap(); // committed, same txid
    add(&s, id_of(2), 3, TXID, None).unwrap(); // committed, another txid
    add(&s, id_of(3), 4, TXID, None).unwrap(); // committed, the unknown marker
    add(&s, id_of(4), 5, TXID, None).unwrap(); // open
    add(&s, id_of(5), 6, TXID, None).unwrap(); // released
    s.inject_unvalidated(id_of(6), 9, Some(TXID.into())); // not a reserve
    let outcomes = Outcomes(
        [
            (2, ReservationOutcome::Committed(TXID.into())),
            (3, ReservationOutcome::Committed(TXID2.into())),
            (
                4,
                ReservationOutcome::Committed("unknown (reconciled from wallet)".into()),
            ),
            (6, ReservationOutcome::Released),
        ]
        .into_iter()
        .collect(),
    );
    let before = fx.raw();
    let report = s.check_against(&outcomes);
    let ids = |v: &[CheckedEntry]| {
        let mut ids: Vec<u64> = v.iter().map(|c| c.reservation).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(ids(&report.committed_same), vec![2]);
    assert_eq!(ids(&report.committed_other), vec![3, 4]);
    assert_eq!(ids(&report.open), vec![5]);
    assert_eq!(ids(&report.released), vec![6]);
    assert_eq!(ids(&report.unknown), vec![9]);
    // Each row carries the entry's own txid, for the warning's tag.
    assert_eq!(report.open[0].txid.as_deref(), Some(TXID));
    for shown in [format!("{report:?}"), format!("{report:#?}")] {
        assert!(!shown.contains(TXID), "{shown}");
    }
    // Nothing removed, nothing written.
    assert_eq!(s.len(), 6);
    for n in 1..=5 {
        assert!(s.get(&id_of(n), Instant::now()).is_some());
    }
    assert_eq!(fx.raw(), before);
}

// ---------------------------------------------------------------------------------------------
// Removal

#[test]
fn an_expired_entry_is_neither_found_nor_opened() {
    let fx = Fx::new();
    let s = two_entries(&fx); // live 600 s
    let at = Instant::now();
    assert!(s.lookup(&id_of(1), at).is_some());
    for later in [600, 601, 10_000] {
        assert!(
            s.lookup(&id_of(1), at + Duration::from_secs(later))
                .is_none(),
            "the proof of an entry expired {later} s after it was recorded was opened"
        );
    }
}

#[test]
fn removal_needs_the_recorded_txid() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    assert!(!s.remove_if(&id_of(1), TXID2).unwrap());
    assert!(s.get(&id_of(1), Instant::now()).is_some());
    assert!(!s.remove_if(&id_of(9), TXID).unwrap());
    assert!(s.remove_if(&id_of(1), TXID).unwrap());
    assert!(s.get(&id_of(1), Instant::now()).is_none());
    drop(s);
    let s = fx.store();
    assert_eq!(s.len(), 1);
    assert!(s.get(&id_of(2), Instant::now()).is_some());
}

#[test]
fn a_new_entry_under_the_same_id_replaces_the_old_one() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    add(&s, id_of(1), 4, TXID2, Some(b"later")).unwrap();
    assert_eq!(s.len(), 2);
    assert!(
        !s.remove_if(&id_of(1), TXID).unwrap(),
        "the old txid no longer matches"
    );
    let e = s.get(&id_of(1), Instant::now()).unwrap();
    assert_eq!((e.reservation, e.txid.as_deref()), (4, Some(TXID2)));
}

// ---------------------------------------------------------------------------------------------
// Write failure: degraded until a write succeeds

#[test]
fn a_failed_write_degrades_the_store_keeps_the_old_file_and_recovers() {
    for fail in [Fail::Write, Fail::Sync] {
        let fx = Fx::new();
        let s = two_entries(&fx);
        let before = fx.raw();
        FAIL.with(|f| f.set(Some(fail)));
        let err = add(&s, id_of(3), 4, TXID, Some(b"p")).unwrap_err();
        assert!(matches!(err, PendingError::Write(_)), "{err}");
        assert!(s.is_degraded());
        assert_eq!(fx.raw(), before, "the old file stays whole");
        assert!(!fx.dir.join(format!("{PENDING_FILE}.new")).exists());
        // The entry is kept in memory: a retry within this run reuses it.
        assert!(s.get(&id_of(3), Instant::now()).is_some());
        // New payments are refused before reserving.
        assert!(matches!(
            s.reserve_slot(Instant::now()),
            Err(PendingError::Degraded)
        ));
        // The next sweep retries the whole-file write and clears the state.
        s.sweep(Instant::now()).unwrap();
        assert!(!s.is_degraded());
        assert!(s.reserve_slot(Instant::now()).is_ok());
        drop(s);
        assert_eq!(fx.store().len(), 3);
    }
}

#[test]
fn a_failed_write_on_removal_degrades_and_the_retry_removes_from_disk() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    let before = fx.raw();
    FAIL.with(|f| f.set(Some(Fail::Write)));
    assert!(matches!(
        s.remove_if(&id_of(1), TXID),
        Err(PendingError::Write(_))
    ));
    assert!(s.is_degraded());
    assert!(s.get(&id_of(1), Instant::now()).is_none());
    assert_eq!(fx.raw(), before);
    s.retry_write().unwrap();
    assert!(!s.is_degraded());
    drop(s);
    assert_eq!(fx.store().len(), 1);
}

#[test]
fn the_writer_never_writes_a_shape_the_load_refuses() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    let before = fx.raw();
    // A bug elsewhere put an entry into memory that the validator rejects.
    s.inject_unvalidated(id_of(7), 5, Some("a b".into()));
    assert!(matches!(s.retry_write(), Err(PendingError::Write(_))));
    assert!(s.is_degraded());
    assert_eq!(fx.raw(), before);
    assert!(fx.load().is_ok());
}

#[test]
fn a_store_whose_creation_write_fails_starts_degraded() {
    let fx = Fx::new();
    FAIL.with(|f| f.set(Some(Fail::Write)));
    let (s, report) = fx.load().unwrap();
    assert!(report.created && report.write_failed);
    assert!(s.is_degraded());
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Degraded)
    ));
    s.retry_write().unwrap();
    assert!(fx.file().exists());
}

#[test]
fn a_panic_while_the_store_is_locked_leaves_it_refusing_new_slots() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    let slot = s.reserve_slot(Instant::now()).unwrap(); // a payment already under way
    let crashed = std::thread::scope(|sc| {
        sc.spawn(|| {
            let _held = s.lock();
            panic!("injected: a bug while the store is locked");
        })
        .join()
    });
    assert!(crashed.is_err());
    assert!(s.is_degraded());
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Poisoned)
    ));
    // What is already paid keeps working: the payment under way is recorded, and lookup,
    // proof opening and removal still answer.
    slot.fill(made(id_of(3), TXID, Content::Proof(b"p")), Instant::now())
        .unwrap();
    assert!(s.get(&id_of(3), Instant::now()).is_some());
    assert!(matches!(
        s.open_proof(&id_of(1), Instant::now()),
        Some(Opened::Proof(p)) if p.as_slice() == b"proof-one"
    ));
    assert!(s.remove_if(&id_of(2), TXID2).unwrap());
    // Successful writes do not clear the state: only a restart does.
    s.retry_write().unwrap();
    s.sweep(Instant::now()).unwrap();
    assert!(s.is_degraded());
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Poisoned)
    ));
    drop(s);
    let s = fx.store();
    assert_eq!(s.len(), 2);
    assert!(s.reserve_slot(Instant::now()).is_ok());
}

#[test]
fn a_payment_recorded_when_the_store_broke_reaches_the_disk_on_the_next_sweep() {
    let fx = Fx::new();
    let s = fx.store();
    add(&s, id_of(1), 2, TXID, Some(b"proof-one")).unwrap();
    // A bug strikes while the second payment is being written: it is in memory only.
    let crashed = std::thread::scope(|sc| {
        sc.spawn(|| {
            on_next_write(Box::new(|| panic!("injected: a bug while writing")));
            let _ = add(&s, id_of(2), 3, TXID2, Some(b"proof-two"));
        })
        .join()
    });
    assert!(crashed.is_err());
    assert!(s.get(&id_of(2), Instant::now()).is_some());
    s.sweep(Instant::now()).unwrap();
    drop(s);
    // After a restart both payments are still known, so neither request is paid again.
    let s = fx.store();
    assert!(s.get(&id_of(1), Instant::now()).is_some());
    assert!(matches!(
        s.open_proof(&id_of(2), Instant::now()),
        Some(Opened::Proof(p)) if p.as_slice() == b"proof-two"
    ));
}

#[test]
fn an_entry_the_file_cannot_hold_does_not_keep_the_others_off_the_disk() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(made(id_of(3), "a b", Content::Proof(b"p")), Instant::now())
        .unwrap_err();
    // The delivered payment leaves the file even while the odd entry lives in memory.
    assert!(s.remove_if(&id_of(2), TXID2).is_err());
    assert!(s.get(&id_of(3), Instant::now()).is_some());
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Degraded)
    ));
    drop(s);
    let s = fx.store();
    assert!(s.get(&id_of(1), Instant::now()).is_some());
    assert!(
        s.get(&id_of(2), Instant::now()).is_none(),
        "the delivered entry left the disk"
    );
    assert!(s.get(&id_of(3), Instant::now()).is_none());
}

// ---------------------------------------------------------------------------------------------
// The cap

#[test]
fn a_slot_is_taken_atomically_and_returned_when_unused() {
    let fx = Fx::new();
    assert_eq!(fx.store().cap(), ENTRY_CAP);
    let s = fx.store().with_cap(3);
    add(&s, id_of(1), 2, TXID, None).unwrap();
    let a = s.reserve_slot(Instant::now()).unwrap();
    let b = s.reserve_slot(Instant::now()).unwrap();
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Full { cap: 3 })
    ));
    drop(a); // nothing was paid: the slot comes back
    let c = s.reserve_slot(Instant::now()).unwrap();
    // Filling at the cap never fails because of the cap.
    b.fill(
        NewEntry {
            id: id_of(2),
            reservation: ReservationId::for_tests(3),
            txid: TXID,
            amount_zats: 1,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: 60,
            tor: false,
            content: Content::NoProof,
        },
        Instant::now(),
    )
    .unwrap();
    c.fill(
        NewEntry {
            id: id_of(3),
            reservation: ReservationId::for_tests(4),
            txid: TXID,
            amount_zats: 1,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: 60,
            tor: false,
            content: Content::NoProof,
        },
        Instant::now(),
    )
    .unwrap();
    assert_eq!(s.len(), 3);
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Full { .. })
    ));
}

#[test]
fn a_store_at_the_cap_with_expired_entries_drops_them_and_gives_the_slot() {
    let fx = Fx::new();
    let s = fx.store().with_cap(3);
    let at = Instant::now();
    add(&s, id_of(1), 2, TXID, None).unwrap(); // live 600 s
    for n in [2, 3] {
        let slot = s.reserve_slot(at).unwrap();
        slot.fill(
            NewEntry {
                lifetime_secs: 1,
                ..made(id_of(n), TXID, Content::NoProof)
            },
            at,
        )
        .unwrap();
    }
    assert_eq!(s.len(), 3);
    // Two of the three have expired, but no sweep ran yet.
    let later = at + Duration::from_secs(2);
    let slot = s
        .reserve_slot(later)
        .expect("a store full of expired entries refused a new slot");
    slot.fill(made(id_of(4), TXID2, Content::NoProof), later)
        .expect("the entry was not written");
    assert!(!s.is_degraded());
    assert_eq!(s.len(), 2);
    let (body, _) = split(&fx.raw());
    assert_eq!(body["entries"].as_array().unwrap().len(), 2);
    // Live entries still count: the cap holds.
    assert!(s.reserve_slot(later).is_ok());
    let _held = s.reserve_slot(later).unwrap();
    assert!(matches!(
        s.reserve_slot(later),
        Err(PendingError::Full { cap: 3 })
    ));
}

#[test]
fn a_store_at_the_cap_whose_rewrite_fails_refuses_the_slot_until_the_retry() {
    let fx = Fx::new();
    let s = fx.store().with_cap(3);
    let at = Instant::now();
    for n in [1, 2, 3] {
        let slot = s.reserve_slot(at).unwrap();
        slot.fill(
            NewEntry {
                lifetime_secs: 1,
                ..made(id_of(n), TXID, Content::NoProof)
            },
            at,
        )
        .unwrap();
    }
    let before = fx.raw();
    let later = at + Duration::from_secs(2);
    FAIL.with(|f| f.set(Some(Fail::Write)));
    assert!(matches!(s.reserve_slot(later), Err(PendingError::Degraded)));
    assert!(s.is_degraded());
    assert_eq!(fx.raw(), before, "the file changed after a failed rewrite");
    s.retry_write().unwrap();
    assert!(!s.is_degraded());
    assert!(s.reserve_slot(later).is_ok());
}

#[test]
fn the_three_quarter_mark_fires_once_on_the_way_up_and_rearms_below() {
    let fx = Fx::new();
    let s = fx.store().with_cap(8);
    assert_eq!(s.crossed_watermark(), None);
    for n in 1..=5 {
        add(&s, id_of(n), 2, TXID, None).unwrap();
        assert_eq!(s.crossed_watermark(), None, "{n} of 8");
    }
    add(&s, id_of(6), 2, TXID, None).unwrap();
    assert_eq!(s.crossed_watermark(), Some(Crossing { entries: 6, cap: 8 }));
    assert_eq!(s.crossed_watermark(), None, "it fires once");
    add(&s, id_of(7), 2, TXID, None).unwrap();
    assert_eq!(s.crossed_watermark(), None, "still above the mark");
    assert!(s.remove_if(&id_of(7), TXID).unwrap());
    assert!(s.remove_if(&id_of(6), TXID).unwrap());
    assert_eq!(s.crossed_watermark(), None, "below the mark: armed again");
    add(&s, id_of(6), 2, TXID, None).unwrap();
    assert_eq!(s.crossed_watermark(), Some(Crossing { entries: 6, cap: 8 }));
}

#[test]
fn nobody_takes_a_slot_between_the_room_check_and_the_take() {
    // Deterministic: a hook runs in the window between the check and the take and probes the
    // store's lock. With one step under the lock nobody else can take it there.
    let fx = Fx::new();
    let s = fx.store().with_cap(2);
    add(&s, id_of(1), 2, TXID, None).unwrap();
    let got_in = std::rc::Rc::new(std::cell::Cell::new(None));
    let seen = std::rc::Rc::clone(&got_in);
    SLOT_WINDOW.with(|w| {
        w.set(Some(Box::new(move |store: &PendingStore| {
            seen.set(Some(store.lock_is_free()));
        })))
    });
    let slot = s.reserve_slot(Instant::now()).unwrap();
    assert_eq!(
        got_in.get(),
        Some(false),
        "the store's lock was free inside the window"
    );
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Full { cap: 2 })
    ));
    drop(slot);
}

#[test]
fn the_cap_holds_under_concurrent_slot_requests() {
    // No sleep: every thread tries once, then holds what it got until all have tried.
    let fx = Fx::new();
    let s = Arc::new(fx.store().with_cap(5));
    add(&s, id_of(1), 2, TXID, None).unwrap();
    let n = 32;
    let start = Arc::new(Barrier::new(n));
    let tried = Arc::new(Barrier::new(n));
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let (s, start, tried) = (Arc::clone(&s), Arc::clone(&start), Arc::clone(&tried));
            std::thread::spawn(move || {
                start.wait();
                let won = match s.reserve_slot(Instant::now()) {
                    Ok(slot) => Some(slot),
                    Err(PendingError::Full { .. }) => None,
                    Err(e) => panic!("{e}"),
                };
                tried.wait();
                won.is_some()
            })
        })
        .collect();
    let won = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|w| *w)
        .count();
    assert_eq!(won, 4);
    assert_eq!(s.len(), 1);
    assert!(s.reserve_slot(Instant::now()).is_ok());
}

// The next two tests are from the security review of #120 (confirmation), as written.

#[test]
fn the_cap_is_never_exceeded_under_contention() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let fx = Fx::new();
    let s = Arc::new(fx.store().with_cap(3));
    add(&s, id_of(1), 2, TXID, None).unwrap(); // room for two slots
    let held = Arc::new(AtomicUsize::new(0));
    let worst = Arc::new(AtomicUsize::new(0));
    let n = 8;
    let start = Arc::new(Barrier::new(n));
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let (s, held, worst, start) = (
                Arc::clone(&s),
                Arc::clone(&held),
                Arc::clone(&worst),
                Arc::clone(&start),
            );
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..20_000 {
                    if let Ok(slot) = s.reserve_slot(Instant::now()) {
                        // Counted after the take and uncounted before the return, so the
                        // count never exceeds the slots really held.
                        let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                        worst.fetch_max(now, Ordering::SeqCst);
                        std::thread::yield_now();
                        held.fetch_sub(1, Ordering::SeqCst);
                        drop(slot);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let worst = worst.load(Ordering::SeqCst);
    assert!(worst <= 2, "{worst} slots held at once");
    assert!(s.reserve_slot(Instant::now()).is_ok());
}

#[test]
fn the_sealed_blob_opens_under_the_known_answer_seal_key() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let fx = Fx::new();
    let s = fx.store();
    add(&s, id_of(1), 2, TXID, Some(b"proof")).unwrap();
    let (body, _) = split(&fx.raw());
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(body["entries"][0]["sealed"].as_str().unwrap())
        .unwrap();
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    // Built from the committed vector, not from the store's own key handling.
    let cipher =
        chacha20poly1305::XChaCha20Poly1305::new_from_slice(&hex::decode(KAT_SEAL).unwrap())
            .unwrap();
    let plain = cipher
        .decrypt(
            chacha20poly1305::XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &ad(&id_of(1), 2, Some(TXID)),
            },
        )
        .expect("the blob does not open under the derived seal key");
    assert_eq!(plain, layout(KIND_PROOF, b"proof").unwrap().as_slice());
}

/// A payment that was made, about to be recorded under `id` (reservation 2, live 600 s).
fn made<'a>(id: EntryId, txid: &'a str, content: Content<'a>) -> NewEntry<'a> {
    NewEntry {
        id,
        reservation: ReservationId::for_tests(2),
        txid,
        amount_zats: 1,
        created_at: StoreTime::at(T0 + 20),
        lifetime_secs: 600,
        tor: false,
        content,
    }
}

#[test]
fn a_payment_made_is_recorded_even_when_its_entry_cannot_be_written() {
    for bad_txid in ["", "a b", &"a".repeat(MAX_TXID_BYTES + 1)] {
        let fx = Fx::new();
        let s = two_entries(&fx);
        let before = fx.raw();
        let at = Instant::now();
        let slot = s.reserve_slot(Instant::now()).unwrap();
        let err = slot
            .fill(made(id_of(3), bad_txid, Content::Proof(b"p")), at)
            .unwrap_err();
        assert!(matches!(err, PendingError::MemoryOnly), "{err}");
        // The payment is in memory: a retry of the same request finds it and pays nothing.
        let e = s
            .get(&id_of(3), at)
            .expect("the payment made was not recorded");
        assert_eq!(e.txid.as_deref(), Some(bad_txid));
        assert!(matches!(
            s.open_proof(&id_of(3), Instant::now()),
            Some(Opened::Proof(p)) if p.as_slice() == b"p"
        ));
        // The file stays whole and new payments are refused until the entry is gone.
        assert_eq!(fx.raw(), before);
        assert!(s.is_degraded());
        assert!(matches!(
            s.reserve_slot(Instant::now()),
            Err(PendingError::Degraded)
        ));
        assert!(s.retry_write().is_err());
        // Once it expires the sweep drops it, the write succeeds and the store recovers.
        s.sweep(at + Duration::from_secs(601)).unwrap();
        assert!(!s.is_degraded());
        assert!(s.reserve_slot(Instant::now()).is_ok());
    }
}

#[test]
fn a_proof_over_the_bound_is_recorded_as_an_entry_without_a_proof() {
    let fx = Fx::new();
    let s = fx.store().with_cap(1);
    let too_long = vec![7u8; MAX_PAYMENT_PROOF_BYTES + 1];
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        made(id_of(1), TXID, Content::Proof(&too_long)),
        Instant::now(),
    )
    .unwrap();
    assert!(s.get(&id_of(1), Instant::now()).is_some());
    assert!(matches!(
        s.open_proof(&id_of(1), Instant::now()),
        Some(Opened::NoProof)
    ));
    assert!(!s.is_degraded());
    drop(s);
    let s = fx.store();
    assert!(matches!(
        s.open_proof(&id_of(1), Instant::now()),
        Some(Opened::NoProof)
    ));
}

#[test]
fn a_payment_made_is_recorded_even_when_sealing_fails() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    let before = fx.raw();
    FAIL_SEAL.with(|f| f.set(true));
    let slot = s.reserve_slot(Instant::now()).unwrap();
    let result = slot.fill(made(id_of(3), TXID, Content::Proof(b"p")), Instant::now());
    FAIL_SEAL.with(|f| f.set(false));
    assert!(result.is_err());
    let e = s
        .get(&id_of(3), Instant::now())
        .expect("the payment made was not recorded");
    assert_eq!(e.txid.as_deref(), Some(TXID));
    assert!(matches!(
        s.open_proof(&id_of(3), Instant::now()),
        Some(Opened::Unusable)
    ));
    assert_eq!(fx.raw(), before);
    assert!(s.is_degraded());
    assert!(matches!(
        s.reserve_slot(Instant::now()),
        Err(PendingError::Degraded)
    ));
}

/// An instant so late that adding `margin` to it overflows the monotonic clock.
fn instant_near_the_end(margin: Duration) -> Instant {
    let base = Instant::now();
    let (mut lo, mut hi) = (0u64, u64::MAX);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if base.checked_add(Duration::from_secs(mid)).is_some() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let at = base + Duration::from_secs(lo) - margin / 2;
    assert!(at.checked_add(margin).is_none());
    at
}

#[test]
fn a_payment_made_is_recorded_even_when_its_deadline_is_past_the_monotonic_clock() {
    let fx = Fx::new();
    let s = fx.store();
    let at = instant_near_the_end(Duration::from_secs(600));
    let slot = s.reserve_slot(Instant::now()).unwrap();
    let result = slot.fill(made(id_of(1), TXID, Content::Proof(b"p")), at);
    assert!(result.is_ok(), "{result:?}");
    let e = s
        .get(&id_of(1), at)
        .expect("the payment made was not recorded");
    assert!(!e.remaining.is_zero());
    assert_eq!(fx.store().len(), 1);
}

#[test]
fn a_lifetime_beyond_the_maximum_is_clamped_not_refused() {
    let fx = Fx::new();
    let s = fx.store();
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            id: id_of(1),
            reservation: ReservationId::for_tests(2),
            txid: TXID,
            amount_zats: 1,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: u64::MAX,
            tor: false,
            content: Content::NoProof,
        },
        Instant::now(),
    )
    .unwrap();
    let e = s.get(&id_of(1), Instant::now()).unwrap();
    assert_eq!(e.expires_at, T0 + 20 + MAX_LIFETIME_SECS);
    drop(s);
    assert_eq!(fx.store().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Privacy

#[test]
fn the_file_holds_no_url_body_payee_or_challenge_and_sealed_lengths_are_fixed() {
    let fx = Fx::new();
    let s = fx.store();
    let url = "https://needle-host-71.example/needle-path-q3?needle_query=k9#needle-frag-x2";
    let body = b"needle-body-55";
    let payee = "utest1needlepayee88";
    let nonce = "needle-nonce-31";
    let resource = "https://needle-host-71.example/needle-path-q3?needle_query=k9";
    let proof_json = format!(
        r#"{{"x402Version":2,"resource":{{"url":"{resource}"}},"accepted":{{"payTo":"{payee}","extra":{{"memoNonce":"{nonce}"}}}},"payload":{{"txid":"{TXID}"}}}}"#
    );
    let proof = base64::engine::general_purpose::STANDARD.encode(&proof_json);
    let id = keys().entry_id("POST", url, payee, body);
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            id,
            reservation: ReservationId::for_tests(2),
            txid: TXID,
            amount_zats: 1,
            created_at: StoreTime::at(T0 + 20),
            lifetime_secs: 60,
            tor: true,
            content: Content::Proof(proof.as_bytes()),
        },
        Instant::now(),
    )
    .unwrap();
    // The same request with a much shorter resource URL.
    let short = format!(r#"{{"resource":{{"url":"https://a.b/"}},"payload":{{"txid":"{TXID}"}}}}"#);
    add(&s, id_of(2), 3, TXID, Some(short.as_bytes())).unwrap();
    let raw = String::from_utf8(fx.raw()).unwrap();
    use sha2::{Digest, Sha256};
    let body_hash = hex::encode(Sha256::digest(body));
    for needle in [
        "needle",
        "needle-host-71",
        "needle-path-q3",
        "needle_query",
        "needle-frag-x2",
        "needle-body-55",
        payee,
        nonce,
        "memoNonce",
        "resource",
        "x402Version",
        "POST",
        &body_hash,
        &proof,
        &proof[..32],
    ] {
        assert!(!raw.contains(needle), "the file contains {needle:?}");
    }
    let (body_v, _) = split(raw.as_bytes());
    let lens: Vec<usize> = body_v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["sealed"].as_str().unwrap().len())
        .collect();
    assert_eq!(lens, [lens[0], lens[0]]);
    assert_eq!(lens[0], SEALED_B64_LEN);

    // Inside the sealed blob, opened with the key from the file's own bytes: exactly the
    // proof in its fixed layout, zero padding, nothing else. What the proof itself carries
    // (resource URL, payee, nonce, as the merchant's challenge put them) is by design; the
    // fragment, the body and its digest are not in the proof, so they must be nowhere.
    let entry = body_v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == hex::encode(id.0))
        .unwrap();
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(entry["sealed"].as_str().unwrap())
        .unwrap();
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    use chacha20poly1305::aead::{Aead, Payload};
    let plain = keys()
        .cipher()
        .unwrap()
        .decrypt(
            chacha20poly1305::XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &ad(&id, 2, Some(TXID)),
            },
        )
        .unwrap();
    assert_eq!(
        plain,
        layout(KIND_PROOF, proof.as_bytes()).unwrap().as_slice()
    );
    assert!(plain[3 + proof.len()..].iter().all(|b| *b == 0));
    let plain_text = String::from_utf8_lossy(&plain);
    for needle in [
        "needle",
        "needle-frag-x2",
        "needle-body-55",
        &body_hash,
        url,
    ] {
        assert!(
            !plain_text.contains(needle),
            "the plaintext contains {needle:?}"
        );
    }
}

#[test]
fn the_maximal_entry_fits_the_read_bound() {
    let fx = Fx::new();
    let s = fx.store();
    let max = vec![b'p'; MAX_PAYMENT_PROOF_BYTES];
    // A txid of escaped characters at its bound.
    let txid = "\"".repeat(MAX_TXID_BYTES);
    let slot = s.reserve_slot(Instant::now()).unwrap();
    slot.fill(
        NewEntry {
            id: id_of(1),
            reservation: ReservationId::for_tests(u64::MAX >> 1),
            txid: &txid,
            amount_zats: u64::MAX,
            created_at: StoreTime::at(u64::MAX - MAX_LIFETIME_SECS),
            lifetime_secs: MAX_LIFETIME_SECS,
            tor: false,
            content: Content::Proof(&max),
        },
        Instant::now(),
    )
    // The reservation is not a Reserve entry of the ledger: `fill` checks shapes and bounds
    // only, so the load would refuse this file (UnknownReservation). Only the size matters here.
    .unwrap();
    let (body, _) = split(&fx.raw());
    let entry = serde_json::to_vec(&body["entries"][0]).unwrap();
    assert!(
        entry.len() < ENTRY_JSON_MAX,
        "{} > {ENTRY_JSON_MAX}",
        entry.len()
    );
}

// ---------------------------------------------------------------------------------------------
// Pins asked for by the security review of #120

#[test]
fn every_sealing_draws_a_fresh_nonce() {
    let k = keys();
    let ad = ad(&id_of(1), 2, Some(TXID));
    let a = seal(&k, &ad, KIND_PROOF, b"same proof").unwrap();
    let b = seal(&k, &ad, KIND_PROOF, b"same proof").unwrap();
    assert_ne!(
        a[..NONCE_LEN],
        b[..NONCE_LEN],
        "two sealings reused a nonce"
    );
    assert_ne!(a, b);
    // The same through the store: recording the same entry twice stores different blobs.
    let fx = Fx::new();
    let s = fx.store();
    add(&s, id_of(1), 2, TXID, Some(b"p")).unwrap();
    let first = split(&fx.raw()).0["entries"][0]["sealed"].clone();
    add(&s, id_of(1), 2, TXID, Some(b"p")).unwrap();
    let second = split(&fx.raw()).0["entries"][0]["sealed"].clone();
    assert_ne!(first, second);
}

#[test]
fn another_valid_reservation_under_a_valid_mac_refuses_at_the_aead_step() {
    let fx = Fx::new();
    drop(two_entries(&fx)); // reservations 2 and 3
    let (mut body, _) = split(&fx.raw());
    // 5 is a Reserve entry of the ledger: only the associated data can tell.
    body["entries"][0]["reservation"] = 5.into();
    fx.put_raw(&remac(&body));
    assert!(matches!(load_err(&fx), PendingError::Sealed));
}

#[test]
fn a_newer_format_with_a_bad_mac_is_tampering_not_unsupported() {
    let fx = Fx::new();
    drop(two_entries(&fx));
    let (mut body, mac) = split(&fx.raw());
    body["format"] = 2.into();
    let mut raw = serde_json::to_vec(&body).unwrap();
    raw.push(b'\n');
    raw.extend_from_slice(mac.as_bytes());
    raw.push(b'\n');
    fx.put_raw(&raw);
    assert!(matches!(load_err(&fx), PendingError::Mac));
}

#[cfg(unix)]
#[test]
fn the_temporary_file_is_created_exclusively_and_never_followed() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let fx = Fx::new();
    let outside = fx.dir.join("outside");
    std::fs::write(&outside, b"not yours").unwrap();
    let tmp = fx.dir.join(format!("{PENDING_FILE}.new"));
    // An existing regular file, a live symlink and a dangling one are all refused.
    std::fs::write(&tmp, b"planted").unwrap();
    assert_eq!(
        create_tmp(&tmp).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&tmp).unwrap(), b"planted");
    std::fs::remove_file(&tmp).unwrap();
    symlink(&outside, &tmp).unwrap();
    assert_eq!(
        create_tmp(&tmp).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"not yours");
    std::fs::remove_file(&tmp).unwrap();
    let dangling = fx.dir.join("dangling-target");
    symlink(&dangling, &tmp).unwrap();
    assert!(create_tmp(&tmp).is_err());
    assert!(!dangling.exists());
    // A write over a planted symlink removes the link, writes a fresh 0600 file and leaves
    // the target alone.
    let s = two_entries(&fx);
    assert!(
        std::fs::symlink_metadata(&tmp).is_err(),
        "the write removed the dangling link"
    );
    assert!(!dangling.exists());
    symlink(&outside, &tmp).unwrap();
    s.retry_write().unwrap();
    assert_eq!(std::fs::read(&outside).unwrap(), b"not yours");
    let meta = std::fs::symlink_metadata(fx.file()).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    // A planted symlink at load is removed, never read and never followed.
    drop(s);
    symlink(&outside, &tmp).unwrap();
    let (s, _) = fx.load().unwrap();
    assert_eq!(s.len(), 2);
    assert!(std::fs::symlink_metadata(&tmp).is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"not yours");
}

#[test]
fn a_reserved_kind_is_unusable_whatever_its_layout_and_never_refuses_the_start() {
    let fx = Fx::new();
    let s = fx.store();
    // A later writer's kind 7, with a layout this binary does not know: a length field over
    // the bound and non-zero bytes everywhere.
    let mut odd = vec![0x5a_u8; PLAINTEXT_LEN];
    odd[0] = 7;
    s.inject_plaintext(id_of(1), 2, &odd);
    let mut odd2 = vec![0u8; PLAINTEXT_LEN];
    odd2[0] = 200;
    odd2[1..3].copy_from_slice(&1u16.to_be_bytes());
    odd2[PLAINTEXT_LEN - 1] = 1;
    s.inject_plaintext(id_of(2), 3, &odd2);
    s.retry_write().unwrap();
    drop(s);
    let s = fx.store();
    assert_eq!(s.len(), 2);
    for n in [1, 2] {
        assert!(matches!(
            s.open_proof(&id_of(n), Instant::now()),
            Some(Opened::Unusable)
        ));
    }
}

#[test]
fn kinds_zero_and_one_keep_their_strict_layout() {
    for (what, plain) in [
        ("kind 1, non-zero padding", {
            let mut p = layout(KIND_PROOF, b"abc").unwrap().to_vec();
            p[PLAINTEXT_LEN - 1] = 1;
            p
        }),
        ("kind 1, length over the bound", {
            let mut p = layout(KIND_PROOF, b"").unwrap().to_vec();
            p[1..3].copy_from_slice(&u16::MAX.to_be_bytes());
            p
        }),
        (
            "kind 0 with content",
            layout(KIND_NO_PROOF, b"x").unwrap().to_vec(),
        ),
    ] {
        let fx = Fx::new();
        let s = fx.store();
        s.inject_plaintext(id_of(1), 2, &plain);
        s.retry_write().unwrap();
        drop(s);
        assert!(matches!(load_err(&fx), PendingError::Sealed), "{what}");
    }
}

#[test]
fn a_deadline_past_the_monotonic_clock_is_an_error_not_a_panic() {
    let at = Instant::now();
    assert!(deadline_after(at, u64::MAX).is_err());
    assert_eq!(deadline_after(at, 5).unwrap(), at + Duration::from_secs(5));
}

#[test]
fn a_far_expiry_does_not_panic_at_load_and_keeps_the_entry_own_lifetime() {
    let fx = Fx::new();
    let s = fx.store();
    let far = u64::MAX - MAX_LIFETIME_SECS;
    s.inject_raw(
        id_of(1),
        2,
        Some(TXID.into()),
        1,
        far,
        u64::MAX,
        false,
        KIND_NO_PROOF,
        b"",
    );
    add(&s, id_of(2), 3, TXID, None).unwrap(); // also writes the file
    drop(s);
    let at = Instant::now();
    let (s, report) = PendingStore::load(
        &fx.dir,
        keys(),
        NetworkKind::Testnet,
        &fx.ledger,
        T0 + 20,
        at,
    )
    .unwrap();
    assert_eq!(report.clock_ahead, 1);
    let bound = Duration::from_secs(MAX_LIFETIME_SECS);
    assert_eq!(s.get(&id_of(1), at).unwrap().remaining, bound);
    assert_eq!(
        s.get(&id_of(2), at).unwrap().remaining,
        Duration::from_secs(600)
    );
}

// ---------------------------------------------------------------------------------------------
// Loads what it writes

fn arb_txid() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        Just(Some("x".repeat(MAX_TXID_BYTES))),
        "[!-~]{1,128}".prop_map(Some),
    ]
}

fn arb_content() -> impl Strategy<Value = (u8, Vec<u8>)> {
    prop_oneof![
        Just((KIND_PROOF, Vec::new())),
        Just((KIND_PROOF, vec![0xab; MAX_PAYMENT_PROOF_BYTES])),
        proptest::collection::vec(any::<u8>(), 1..MAX_PAYMENT_PROOF_BYTES)
            .prop_map(|v| (KIND_PROOF, v)),
        Just((KIND_NO_PROOF, Vec::new())),
        (2u8..=255, proptest::collection::vec(any::<u8>(), 0..64)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn the_daemon_loads_every_file_it_writes(
        entries in proptest::collection::vec(
            (any::<u8>(), 1u64..=8, arb_txid(), any::<u64>(), 0u64..=MAX_LIFETIME_SECS, any::<bool>(), arb_content()),
            0..6,
        ),
        // The next run's wall clock, from far behind the entries' creation to past the end of
        // the longest lifetime.
        load_shift in -(MAX_LIFETIME_SECS as i64) * 2..=MAX_LIFETIME_SECS as i64 + 10,
    ) {
        let fx = Fx::new();
        let now = T0 + 20;
        let s = fx.store();
        let mut expected = std::collections::BTreeMap::new();
        for (n, reservation, txid, amount, lifetime, tor, (kind, content)) in entries {
            let id = id_of(n);
            s.inject_raw(id, reservation, txid.clone(), amount, now, now + lifetime, tor, kind, &content);
            expected.insert(id, (reservation, txid, amount, lifetime, tor, kind, content));
        }
        s.retry_write().unwrap();
        prop_assert!(!s.is_degraded());
        drop(s);
        let at = Instant::now();
        let wall = now.saturating_add_signed(load_shift);
        let (s, _) = PendingStore::load(&fx.dir, keys(), NetworkKind::Testnet, &fx.ledger, wall, at).unwrap();
        // The ledger's last time (T0 + 11) is the floor of the store's clock.
        let load_now = wall.max(T0 + 11);
        // Time left: to the expiry, at most the entry's own lifetime; none left means dropped.
        let left_of = |lifetime: u64| (now + lifetime).saturating_sub(load_now).min(lifetime);
        let live: Vec<_> = expected.iter().filter(|(_, v)| left_of(v.3) > 0).collect();
        prop_assert_eq!(s.len(), live.len());
        for (id, (reservation, txid, amount, lifetime, tor, kind, content)) in live {
            let e = s.get(id, at).unwrap();
            prop_assert_eq!(e.reservation, *reservation);
            prop_assert_eq!(&e.txid, txid);
            prop_assert_eq!(e.amount_zats, *amount);
            prop_assert_eq!(e.expires_at, now + lifetime);
            prop_assert_eq!(e.tor, *tor);
            // Never more than the entry's own lifetime, whatever the clock did.
            prop_assert_eq!(e.remaining, Duration::from_secs(left_of(*lifetime)));
            match (s.open_proof(id, at).unwrap(), *kind) {
                (Opened::Proof(p), KIND_PROOF) => prop_assert_eq!(p.as_slice(), content.as_slice()),
                (Opened::NoProof, KIND_NO_PROOF) => {}
                (Opened::Unusable, k) if k > KIND_PROOF => {}
                _ => prop_assert!(false, "kind {} opened as something else", kind),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Measurement (run by hand: see results/*pending-store-write-cost.md)

#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn measure_the_whole_file_rewrite() {
    let fx = Fx::new();
    let s = fx.store();
    let proof = vec![b'p'; 1_200];
    let mut filled = 0usize;
    for (n, samples) in [(1usize, 200usize), (100, 100), (ENTRY_CAP, 50)] {
        while filled < n {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(filled as u64).to_be_bytes());
            s.inject_raw(
                EntryId(id),
                1 + (filled as u64 % 8),
                Some(TXID.into()),
                1_000,
                T0 + 20,
                T0 + 3_740,
                false,
                KIND_PROOF,
                &proof,
            );
            filled += 1;
        }
        s.retry_write().unwrap();
        let mut ms: Vec<f64> = (0..samples)
            .map(|_| {
                let t = Instant::now();
                s.retry_write().unwrap();
                t.elapsed().as_secs_f64() * 1_000.0
            })
            .collect();
        ms.sort_by(f64::total_cmp);
        let pct = |p: f64| ms[((ms.len() as f64 * p).ceil() as usize).saturating_sub(1)];
        let size = std::fs::metadata(fx.file()).unwrap().len();
        println!(
            "entries={n} samples={samples} file_bytes={size} p50_ms={:.3} p95_ms={:.3} max_ms={:.3}",
            pct(0.50),
            pct(0.95),
            ms[ms.len() - 1]
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The last write on exit

// A daemon that stops while its store is degraded writes the store once more, so an entry
// kept only in memory after a failed write is on disk at the next start and a retry of that
// request presents the same proof instead of paying again.
#[test]
fn the_exit_write_saves_an_entry_whose_earlier_write_failed() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    FAIL.with(|f| f.set(Some(Fail::Write)));
    add(&s, id_of(3), 4, TXID, Some(b"p")).unwrap_err();
    assert!(s.is_degraded());
    assert!(matches!(s.write_on_exit(), ExitWrite::Written));
    drop(s);
    let again = fx.store();
    let e = again
        .get(&id_of(3), Instant::now())
        .expect("the entry kept only in memory was lost on exit");
    assert_eq!((e.reservation, e.txid.as_deref()), (4, Some(TXID)));
}

// A store whose file already matches memory is not written again on exit.
#[test]
fn the_exit_write_skips_a_store_that_is_up_to_date() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    FAIL.with(|f| f.set(Some(Fail::Write)));
    assert!(matches!(s.write_on_exit(), ExitWrite::NotNeeded));
    FAIL.with(|f| f.set(None));
}

// After a panic while the store was locked its memory may be half updated: the exit leaves
// the file as it is rather than write that state.
#[test]
fn the_exit_write_leaves_the_file_alone_after_a_panic_in_the_store() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    FAIL.with(|f| f.set(Some(Fail::Write)));
    add(&s, id_of(3), 4, TXID, Some(b"p")).unwrap_err();
    let before = fx.raw();
    s.poison_for_tests();
    assert!(matches!(s.write_on_exit(), ExitWrite::Poisoned));
    assert_eq!(fx.raw(), before);
}

// A write that fails again on exit is reported, so `run` can end with an error.
#[test]
fn a_failed_exit_write_is_reported() {
    let fx = Fx::new();
    let s = two_entries(&fx);
    FAIL.with(|f| f.set(Some(Fail::Write)));
    add(&s, id_of(3), 4, TXID, Some(b"p")).unwrap_err();
    FAIL.with(|f| f.set(Some(Fail::Write)));
    assert!(matches!(s.write_on_exit(), ExitWrite::Failed(_)));
}
