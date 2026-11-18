//! Payment metadata in logs, redacted by type (ADR-0022).
//!
//! Anything a log line says about a payment (the host paid, the amount, the payee, the txid,
//! a refusal text with its caps, balances) is wrapped in [`Meta`]. Its `Display` and `Debug`
//! show a short tag instead of the value unless the operator started the daemon with
//! `--log-payment-detail`. The tag is a keyed hash with a key drawn at process start: the same
//! value has the same tag within one run (so an operator can follow one payment through its
//! lines), the tag says nothing across runs, and a guess of the value cannot be checked
//! against it without the key, which never leaves the process.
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

fn tag(rendered: &str) -> u32 {
    let h = KEY.get_or_init(RandomState::new).hash_one(rendered);
    (h >> 32) as u32 ^ (h as u32)
}

/// A value that is payment metadata. Shown as `<redacted:xxxxxxxx>` unless the operator asked
/// for detail.
pub struct Meta<T>(pub T);

fn render<T: fmt::Display>(f: &mut fmt::Formatter<'_>, v: &T, reveal: bool) -> fmt::Result {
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
        assert_eq!(hidden.matches("<redacted:").count(), 2);
        // Same value, same tag inside one run; different values differ.
        assert_eq!(Meta("a.example").to_string(), Meta("a.example").to_string());
        assert_ne!(Meta("a.example").to_string(), Meta("b.example").to_string());
        assert_eq!(At(&"shop.example", true).to_string(), "shop.example");
        assert!(!At(&"shop.example", false).to_string().contains("shop"));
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
