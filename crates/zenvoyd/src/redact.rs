//! Payment metadata in logs, redacted by type (ADR-0022, amended 2026-11-20).
//!
//! Anything a log line says about a payment (the host paid, the amount, the payee, a refusal
//! text with its caps, balances) is wrapped in [`Meta`]. Its `Display` and `Debug` show the
//! fixed marker `<redacted>`, the same text for every value, unless the operator started the
//! daemon with `--log-payment-detail`. A fixed marker links nothing: a reader who can also
//! send requests cannot match the marker of their own request with another payment's (#88).
//!
//! The txid alone is wrapped in [`TxidTag`], which shows a short tag instead: a keyed hash
//! with a key drawn at process start. The same txid has the same tag within one run (so an
//! operator can follow one payment from the flow's lines to the wallet task's broadcast line),
//! the tag says nothing across runs, and a guess cannot be checked against it without the key,
//! which never leaves the process. Nobody outside the wallet chooses a txid.
//!
//! The switch is a process-wide flag set once at startup from a command-line flag. Nothing on
//! the agent API can reach it, and `RUST_LOG` does not: raising the log level shows more lines,
//! never more metadata.

use std::{
    collections::hash_map::RandomState,
    fmt,
    hash::BuildHasher,
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
};

static REVEAL: AtomicBool = AtomicBool::new(false);
static KEY: OnceLock<RandomState> = OnceLock::new();

/// Turns full payment detail in logs on or off. Called once at startup from the operator's
/// command line.
pub fn set_reveal(on: bool) {
    REVEAL.store(on, Ordering::Relaxed);
}

pub fn revealed() -> bool {
    #[cfg(test)]
    if let Some(on) = TEST_REVEAL.with(std::cell::Cell::get) {
        return on;
    }
    REVEAL.load(Ordering::Relaxed)
}

// Tests run in parallel in one process: a test that needs detail (or needs to prove there is
// none) sets it for its own thread only.
#[cfg(test)]
thread_local! {
    static TEST_REVEAL: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub fn reveal_on_this_thread(on: bool) {
    TEST_REVEAL.with(|c| c.set(Some(on)));
}

/// The key drawn once per process; it never leaves the process.
fn process_key() -> &'static RandomState {
    KEY.get_or_init(RandomState::new)
}

fn tag(rendered: &str) -> u32 {
    tag_with(process_key(), rendered)
}

fn tag_with(key: &RandomState, rendered: &str) -> u32 {
    let h = key.hash_one(rendered);
    (h >> 32) as u32 ^ (h as u32)
}

/// A value that is payment metadata. Shown as `<redacted>` unless the operator asked for
/// detail.
pub struct Meta<T>(pub T);

/// A txid in a log line. Shown as `<redacted:xxxxxxxx>` (a per-process tag) unless the
/// operator asked for detail. Use it for txids only; everything else is [`Meta`].
pub struct TxidTag<T>(pub T);

fn render<T: fmt::Display>(f: &mut fmt::Formatter<'_>, v: &T, reveal: bool) -> fmt::Result {
    if reveal {
        v.fmt(f)
    } else {
        f.write_str("<redacted>")
    }
}

fn render_tagged<T: fmt::Display>(f: &mut fmt::Formatter<'_>, v: &T, reveal: bool) -> fmt::Result {
    if reveal {
        v.fmt(f)
    } else {
        write!(f, "<redacted:{:08x}>", tag(&v.to_string()))
    }
}

impl<T: fmt::Display> fmt::Display for Meta<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        render(f, &self.0, revealed())
    }
}

impl<T: fmt::Display> fmt::Debug for Meta<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        render(f, &self.0, revealed())
    }
}

impl<T: fmt::Display> fmt::Display for TxidTag<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        render_tagged(f, &self.0, revealed())
    }
}

impl<T: fmt::Display> fmt::Debug for TxidTag<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        render_tagged(f, &self.0, revealed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct At<'a, T>(&'a T, bool);
    impl<T: fmt::Display> fmt::Display for At<'_, T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            render(f, self.0, self.1)
        }
    }

    // The process-wide switch is never flipped in tests (other tests read it); the renderer
    // takes the switch as an argument.
    #[test]
    fn values_are_hidden_by_default_and_shown_only_on_the_operator_switch() {
        assert!(!revealed());
        let hidden = format!("{} {:?}", Meta("shop.example"), Meta(50_000_u64));
        assert!(!hidden.contains("shop.example") && !hidden.contains("50000"));
        assert_eq!(At(&"shop.example", true).to_string(), "shop.example");
        assert!(!At(&"shop.example", false).to_string().contains("shop"));
    }

    // #88: host, amount, payee and the texts that carry them print one fixed marker, so a
    // reader who can also send requests cannot match the marker of their own request with
    // another payment's.
    #[test]
    fn metadata_prints_a_fixed_marker_with_no_tag() {
        assert!(!revealed());
        assert_eq!(Meta("a.example").to_string(), "<redacted>");
        assert_eq!(format!("{:?}", Meta(50_000_u64)), "<redacted>");
        assert_eq!(Meta("a.example").to_string(), Meta("b.example").to_string());
    }

    // The txid keeps a per-process tag: it follows one payment from the flow's line to the
    // wallet task's broadcast line, and nobody outside the wallet chooses it.
    #[test]
    fn a_txid_keeps_a_per_process_tag() {
        assert!(!revealed());
        let a = TxidTag("aa11").to_string();
        assert!(a.starts_with("<redacted:") && !a.contains("aa11"), "{a}");
        assert_eq!(a, TxidTag("aa11").to_string());
        assert_ne!(a, TxidTag("bb22").to_string());
    }

    // ZV-88-2: the tag is a keyed hash under the key drawn for this process. The same txid
    // under another key (another run) gets another tag, so a tag cannot be checked against a
    // guessed txid without this process's key.
    #[test]
    fn the_txid_tag_depends_on_the_process_key() {
        assert!(!revealed());
        let txid = "bb7f3c91d2e84a5600c1d9e3f4a7b2c8d5e6f1a0b9c8d7e6f5a4b3c2d1e0f9a8";
        assert_eq!(
            TxidTag(txid).to_string(),
            format!("<redacted:{:08x}>", tag_with(process_key(), txid))
        );
        // Two other keys: each differs from this process's tag and from the other (a 32-bit
        // tag collides by chance with probability 2^-32 per pair).
        let (k1, k2) = (RandomState::new(), RandomState::new());
        let ours = tag(txid);
        assert_ne!(tag_with(&k1, txid), ours);
        assert_ne!(tag_with(&k2, txid), ours);
        assert_ne!(tag_with(&k1, txid), tag_with(&k2, txid));
    }

    // ZV-88-4: with the operator's switch on, the txid prints as itself, like every other
    // value.
    #[test]
    fn the_txid_is_shown_when_the_operator_asks_for_detail() {
        reveal_on_this_thread(true);
        assert_eq!(TxidTag("aa11").to_string(), "aa11");
        assert_eq!(format!("{:?}", TxidTag("aa11")), "aa11");
        assert_eq!(Meta("shop.example").to_string(), "shop.example");
        reveal_on_this_thread(false);
    }

    // ZV-88-4: the run-path tests accept a tag only in a field named exactly `txid`.
    #[test]
    fn only_a_field_named_txid_may_carry_a_tag() {
        use super::test_logs::tags_outside_txid;
        let ok = "INFO zenvoyd: txid=<redacted:0badc0de> payment broadcast";
        assert!(tags_outside_txid(ok).is_empty());
        assert!(tags_outside_txid("txid=<redacted:0badc0de> x").is_empty());
        for bad in [
            "INFO zenvoyd: host_txid=<redacted:0badc0de> x",
            "INFO zenvoyd: txid=<redacted:0badc0de> host=<redacted:12345678> x",
            "INFO zenvoyd: detail=\"txid=<redacted:12345678>\" x",
        ] {
            assert_eq!(tags_outside_txid(bad).len(), 1, "{bad}");
        }
    }
}

/// Test support: log lines captured per test thread through one global subscriber.
#[cfg(test)]
pub mod test_logs {
    // One global subscriber (set once) is used because call-site interest is process-wide: a
    // thread-local subscriber misses events whose call sites other tests hit first. Each line
    // goes to a buffer of the thread that wrote it (`#[tokio::test]` runs a test on one
    // thread), so tests do not read each other's lines.
    thread_local! {
        static THREAD_LOGS: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    struct ThreadLog;

    impl std::io::Write for ThreadLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            THREAD_LOGS.with(|l| l.borrow_mut().extend_from_slice(buf));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Installs the shared subscriber (all levels: no line at any level may carry payment
    /// metadata) and clears this thread's buffer.
    pub fn start_logs() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(|| ThreadLog)
                .with_ansi(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        THREAD_LOGS.with(|l| l.borrow_mut().clear());
    }

    pub fn thread_logs() -> String {
        THREAD_LOGS.with(|l| String::from_utf8(l.borrow().clone()).unwrap())
    }

    /// Lines of `logs` holding a per-process tag in any field but one named exactly `txid`
    /// (#88): host, amount, payee and the texts that carry them must print the fixed marker.
    pub fn tags_outside_txid(logs: &str) -> Vec<String> {
        logs.lines()
            .filter(|l| {
                l.match_indices("<redacted:").any(|(i, _)| {
                    let before = &l[..i];
                    !(before == "txid=" || before.ends_with(" txid="))
                })
            })
            .map(str::to_owned)
            .collect()
    }

    /// The text of `logs` without what is random or incidental: the leading timestamp and the
    /// redaction tags (digits and hex that could contain a needle by chance).
    pub fn without_timestamps_and_tags(logs: &str) -> String {
        logs.lines()
            .map(|l| {
                let l = l.split_once("Z ").map_or(l, |(_, rest)| rest);
                let mut out = String::new();
                let mut rest = l;
                while let Some(i) = rest.find("<redacted:") {
                    out.push_str(&rest[..i]);
                    out.push_str("<redacted>");
                    rest = rest.get(i + "<redacted:xxxxxxxx>".len()..).unwrap_or("");
                }
                out.push_str(rest);
                out
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}
