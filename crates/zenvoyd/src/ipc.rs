//! Local agent API (ADR-0011): newline-delimited JSON over a Unix domain socket (0600, in the
//! 0700 data dir) or, on Windows, a named pipe. No TCP listener. Responses never contain
//! secrets, caps, balances or operator-level error detail.
//!
//! Resource limits (#21, ADR-0017): concurrent connections are capped, each request line is
//! bounded in size, requests are rate-limited per connection and across all connections, and a
//! connection is closed when it goes `io_timeout` without a non-empty request or cannot take a
//! response within `io_timeout`. The limits are daemon constants ([`LIMITS`]); no agent-API
//! method reads or changes them (invariant 2). Before closing a connection it refused early
//! (`busy`, an oversized line) the daemon reads and discards the rest of the refused request,
//! bounded in bytes and time, so a client still writing it reads the refusal (#133).

use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    sync::Semaphore,
    time::{timeout, timeout_at, Instant},
};
use tracing::{debug, info, warn};
use zenvoy_guard::Guard;
use zenvoy_x402::ZcashNetwork;

use crate::{
    flow::{AgentError, DryRunOutcome, FetchOutcome, Fetcher, Flow, HttpRequest, Payer},
    http::{MerchantFetcher, ResponseLimit},
    level::Level,
    service::WalletHandle,
    wire::{self, Call},
};

pub const SOCKET_FILE: &str = "zenvoyd.sock";

/// Agent-side resource limits. Daemon constants: nothing on the agent API can read or raise them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Connections served at the same time; more are answered `busy` and closed.
    pub max_connections: usize,
    /// `busy` replies being written at the same time; beyond this, extra connections are
    /// closed without a reply so a connect flood cannot pile up tasks.
    pub max_refusals_in_flight: usize,
    /// Longest request line accepted (base64 request bodies travel inside it).
    pub max_request_bytes: usize,
    /// Sustained requests per second on one connection (blank lines count).
    pub requests_per_second: u32,
    /// Requests one connection may send back to back before the sustained rate applies.
    pub burst: u32,
    /// Sustained requests per second across all connections, so reconnecting does not reset
    /// the budget.
    pub global_requests_per_second: u32,
    /// Requests all connections together may send back to back.
    pub global_burst: u32,
    /// A connection is closed when this long passes without a non-empty request (blank lines
    /// and partial lines do not extend it), or when one response cannot be written in time.
    pub io_timeout: Duration,
    /// After an early refusal (`busy`, an oversized request line), at most this many bytes of
    /// the rest of the refused request are read and discarded before the close, so a client
    /// still writing it reads the refusal instead of a reset (#133).
    pub refusal_drain_bytes: usize,
    /// ... and for at most this long.
    pub refusal_drain_timeout: Duration,
}

pub(crate) const LIMITS: Limits = Limits {
    max_connections: 16,
    max_refusals_in_flight: 64,
    max_request_bytes: 1024 * 1024,
    requests_per_second: 20,
    burst: 20,
    global_requests_per_second: 50,
    global_burst: 50,
    io_timeout: Duration::from_secs(30),
    refusal_drain_bytes: 8 * 1024 * 1024,
    refusal_drain_timeout: Duration::from_secs(1),
};

/// Longest answer line the bundled agent clients read: 64 MiB (`zenvoyd agent`, and
/// `MAX_RESPONSE_BYTES` in the Python and TypeScript SDKs). A `pay_and_fetch` answer carries the
/// merchant's body as base64 on one line, so this follows the largest response limit an
/// operator can set (#122, ADR-0017 amendment); checked at compile time below.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024 * 1024;

/// What an answer line holds besides the body's base64, bounded: the echoed `id` (`wire.rs`
/// accepts only null, an integer, or a string of at most `wire::MAX_ID_BYTES`, 256 bytes, which
/// JSON escaping makes at most 6 times longer), the merchant's `content-type` (inside the
/// response head, which hyper's HTTP/1 client caps at its default read buffer of 408 KiB on both
/// fetchers; JSON escaping at most doubles it, since the value is visible ASCII) and the fixed
/// fields (status, payment, verdict: under 1 KiB). Together under 1 MiB; 2 MiB leaves room.
const ANSWER_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;

/// Length of the standard (padded) base64 of `n` bytes.
const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

// The answer for a body at the largest settable limit fits the clients' line limit:
// 44,739,244 bytes of base64 for 32 MiB, plus the envelope, under 64 MiB (67,108,864).
const _: () = assert!(
    base64_len(ResponseLimit::MAX_BYTES as usize) + ANSWER_ENVELOPE_BYTES <= MAX_ANSWER_BYTES
);

const GIB: u64 = 1024 * 1024 * 1024;

/// The memory limit of the bundled deployments (ADR-0024): `MemoryMax=` in
/// deploy/systemd/zenvoyd.service and the daemon's `mem_limit` in deploy/docker/compose.yaml.
/// A test and deploy/docker/lint.sh check that the unit says the same.
pub const DEPLOYMENT_MEMORY_BYTES: u64 = 3 * GIB;

/// Memory kept for everything but agent answers (wallet, proving, Arti, sync; ADR-0024).
const MEMORY_RESERVE_BYTES: u64 = GIB;

/// Peak bytes one connection holds per body byte while it answers: the body, its base64 and
/// the copy `serde_json`'s `json!` makes of it, 11/3 (measured by the #122 security review,
/// 2026-11-21; the answer line it then holds until the agent reads it is 8/3).
const ANSWER_PEAK_PER_BODY_BYTE: (u64, u64) = (11, 3);

// Every connection answering a body at the largest settable limit at once, plus the reserve,
// fits the bundled memory limit: 16 x 11/3 x 32 MiB = 1,877 MiB, + 1,024 MiB = 2,901 MiB of
// 3,072 MiB.
const _: () = assert!(
    LIMITS.max_connections as u64 * ResponseLimit::MAX_BYTES * ANSWER_PEAK_PER_BODY_BYTE.0
        / ANSWER_PEAK_PER_BODY_BYTE.1
        + MEMORY_RESERVE_BYTES
        <= DEPLOYMENT_MEMORY_BYTES
);

/// Minimum gap between two log lines about refused or closed agent connections; the lines
/// in between are counted and reported with the next one, so a flood cannot flood the log.
const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// How long a `busy` reply may take before the refused connection is just dropped.
const REFUSAL_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
/// Pause after a failed `accept` (e.g. out of file descriptors) before trying again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

pub struct Api {
    pub flow: Flow<MerchantFetcher, WalletHandle>,
    pub wallet: WalletHandle,
    pub guard: Arc<Mutex<Guard>>,
}

/// Where the agent connects: a socket path on Unix, a pipe name on Windows.
pub fn endpoint(dir: &Path, network_name: &str, explicit: Option<&str>) -> PathBuf {
    if let Some(p) = explicit {
        return PathBuf::from(p);
    }
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\zenvoyd-{network_name}"))
    } else {
        dir.join(SOCKET_FILE)
    }
}

impl Api {
    pub async fn handle(&self, line: &str) -> Value {
        let req = match wire::parse_request(line) {
            Ok(r) => r,
            Err(rej) => {
                return error_response(rej.id, &AgentError::coarse("invalid_request", rej.message))
            }
        };
        let result = match req.call {
            Call::PayAndFetch(p) => self.pay_and_fetch(p).await,
            Call::Status => self.status().await,
        };
        match result {
            Ok(v) => ok_response(req.id, v),
            Err(e) => error_response(req.id, &e),
        }
    }

    async fn pay_and_fetch(&self, p: wire::PayAndFetch) -> Result<Value, AgentError> {
        call_pay_and_fetch(&self.flow, p).await
    }

    async fn status(&self) -> Result<Value, AgentError> {
        let paused = self
            .guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_paused();
        let s = self.wallet.status().await.map_err(|detail| {
            log_status_unavailable(&detail);
            AgentError::coarse("unavailable", "wallet status unavailable")
        })?;
        Ok(status_json(paused, self.flow.config.network, &s))
    }
}

/// The wallet could not report its status. The text can carry wallet values, so it is payment
/// metadata.
fn log_status_unavailable(detail: &str) {
    warn!(detail = %crate::redact::Meta(detail), "status unavailable");
}

/// Version of the agent API. It changes only when a field or method is removed or changes
/// meaning; adding a field or method does not bump it. Defined here and nowhere else.
pub const API_VERSION: &str = "1";

/// Optional behaviours of the agent API this daemon offers. A client asks for one only when it is
/// listed here. A daemon from #79 on refuses a request field it does not read (`wire.rs`); the
/// list matters against builds from before #79, never released, which ignore an unknown field
/// and so handle a `dry_run` call as a real payment. Adding a feature adds a name.
pub const FEATURES: &[&str] = &["dry_run"];

/// Network spelling used across the agent API, policy.toml and the CLI (not CAIP-2).
fn network_name(n: ZcashNetwork) -> &'static str {
    match n {
        ZcashNetwork::Testnet => "testnet",
        ZcashNetwork::Mainnet => "mainnet",
    }
}

/// The coarse status the agent sees. `spendable_notes` counts only notes a payment could spend
/// now; notes still waiting for confirmations are left out (#24).
fn status_json(paused: bool, network: ZcashNetwork, s: &zenvoy_wallet::WalletStatus) -> Value {
    json!({
        "api_version": API_VERSION,
        "network": network_name(network),
        "paused": paused,
        "synced": s.fully_scanned >= s.chain_tip,
        "chain_tip": s.chain_tip,
        "spendable_notes": s.ironwood_spendable_notes,
        "features": FEATURES,
    })
}

/// What a connection hands each request line to. `Api` in production, fakes in tests.
pub(crate) trait Handler: Send + Sync + 'static {
    fn handle_line(&self, line: &str) -> impl Future<Output = Value> + Send;
}

impl Handler for Api {
    fn handle_line(&self, line: &str) -> impl Future<Output = Value> + Send {
        self.handle(line)
    }
}

impl AgentError {
    pub fn coarse(code: &'static str, message: impl Into<String>) -> Self {
        AgentError::new(code, message)
    }
}

/// One parsed `pay_and_fetch` call, routed: a dry run goes to [`Flow::dry_run`], which never
/// pays; every other call to [`Flow::pay_and_fetch`]. Generic so the routing is tested with the
/// flow's fakes (#79).
pub(crate) async fn call_pay_and_fetch<F: Fetcher, P: Payer>(
    flow: &Flow<F, P>,
    p: wire::PayAndFetch,
) -> Result<Value, AgentError> {
    let req = HttpRequest {
        url: p.url,
        method: p.method,
        headers: p.headers,
        body: p.body,
    };
    if p.dry_run {
        let out = flow.dry_run(req).await?;
        return Ok(dry_run_json(&out));
    }
    let out = flow.pay_and_fetch(req).await?;
    Ok(outcome_json(&out))
}

/// The result of a `pay_and_fetch`.
fn outcome_json(out: &FetchOutcome) -> Value {
    json!({
        "status": out.status,
        "content_type": out.content_type,
        "body_base64": STANDARD.encode(&out.body),
        "payment": out.payment.as_ref().map(|p| json!({
            "txid": p.txid, "amount_zats": p.amount_zats, "settlement_success": p.settlement_success,
        })),
    })
}

/// The result of a dry run (#79): the merchant's answer as `pay_and_fetch` returns it and, when
/// it was a 402 with a compatible Zcash option, `verdict`: `allowed`, the coarse `code` when
/// not allowed, and the merchant's `amount_zats`. Without a challenge there is no `verdict`.
fn dry_run_json(out: &DryRunOutcome) -> Value {
    let mut v = outcome_json(&out.response);
    if let Some(verdict) = &out.verdict {
        let mut answer = json!({ "allowed": verdict.allowed, "amount_zats": verdict.amount_zats });
        if let Some(code) = verdict.code {
            answer["code"] = json!(code);
        }
        v["verdict"] = answer;
    }
    v
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({ "id": id, "ok": true, "result": result })
}

pub(crate) fn error_response(id: Value, e: &AgentError) -> Value {
    let mut err = json!({
        "code": e.code,
        "message": e.message,
        "retryable": e.contract.retryable,
        "owner_action": e.contract.owner_action,
    });
    if let Some(t) = &e.txid {
        err["txid"] = json!(t);
    }
    json!({ "id": id, "ok": false, "error": err })
}

/// A request line longer than the limit; the rest of it is still unread.
#[derive(Debug)]
struct LineTooLong(usize);

impl std::fmt::Display for LineTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line exceeds {} bytes", self.0)
    }
}

impl std::error::Error for LineTooLong {}

/// Reads one line of at most `max` bytes; `Ok(None)` on EOF. A longer line is [`LineTooLong`]
/// and is left partly unread.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = r.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8(buf)?))
            };
        }
        let (chunk, done) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (&available[..i], Some(i + 1)),
            None => (available, None),
        };
        if buf.len() + chunk.len() > max {
            return Err(LineTooLong(max).into());
        }
        buf.extend_from_slice(chunk);
        let consumed = done.unwrap_or(available.len());
        r.consume(consumed);
        if done.is_some() {
            return Ok(Some(String::from_utf8(buf)?));
        }
    }
}

/// Request budget: `burst` requests at once, refilled at `per_second`.
struct TokenBucket {
    capacity: f64,
    tokens: f64,
    per_second: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(per_second: u32, burst: u32, now: Instant) -> Self {
        let capacity = f64::from(burst.max(1));
        TokenBucket {
            capacity,
            tokens: capacity,
            per_second: f64::from(per_second),
            last: now,
        }
    }

    fn try_take(&mut self, now: Instant) -> bool {
        // Callers sharing the global bucket may pass slightly older instants; never go back.
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Lets one log line through per `LOG_INTERVAL`, counting the ones it holds back.
struct LogThrottle {
    next: Mutex<Option<Instant>>,
    suppressed: AtomicU64,
}

impl LogThrottle {
    fn new() -> Self {
        LogThrottle {
            next: Mutex::new(None),
            suppressed: AtomicU64::new(0),
        }
    }

    /// `Some(n)` when a line may be logged now (`n` lines were held back since the last one).
    fn allow(&self, now: Instant) -> Option<u64> {
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        if next.is_some_and(|t| now < t) {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *next = Some(now + LOG_INTERVAL);
        Some(self.suppressed.swap(0, Ordering::Relaxed))
    }
}

/// State shared by every connection of one listener.
struct Shared {
    global: Mutex<TokenBucket>,
    log: LogThrottle,
}

impl Shared {
    fn take_global(&self, now: Instant) -> bool {
        self.global
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_take(now)
    }

    fn warn(&self, reason: &'static str) {
        if let Some(suppressed) = self.log.allow(Instant::now()) {
            warn!(reason, suppressed, "agent connection refused or closed");
        }
    }
}

/// Reads and discards what the peer still sends of a request refused before it was read
/// whole, so that closing does not reset a connection with unread input and the peer, still
/// writing, reads the refusal (#133). Stops at the end of that request line, at EOF, after
/// `max_bytes` or after `limit`, whichever comes first; the bytes go into one fixed buffer and
/// are never parsed or handled. Called with the connection's slot (oversized line) or a drain
/// slot (`busy`) held, so the number of drains is bounded.
async fn drain_refused<R: AsyncRead + Unpin>(rd: &mut R, max_bytes: usize, limit: Duration) {
    let mut buf = vec![0u8; 8192];
    let mut left = max_bytes;
    let _ = timeout(limit, async {
        while left > 0 {
            let want = buf.len().min(left);
            let Some(window) = buf.get_mut(..want) else {
                return;
            };
            match rd.read(window).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    left = left.saturating_sub(n);
                    if window.get(..n).is_some_and(|got| got.contains(&b'\n')) {
                        return;
                    }
                }
            }
        }
    })
    .await;
}

/// Writes one JSON line within `limit`; false if the peer is gone or not reading.
async fn write_line<W: AsyncWrite + Unpin>(wr: &mut W, v: &Value, limit: Duration) -> bool {
    matches!(
        timeout(limit, wr.write_all(format!("{v}\n").as_bytes())).await,
        Ok(Ok(()))
    )
}

async fn serve_connection<H: Handler, S: AsyncRead + AsyncWrite + Unpin>(
    handler: Arc<H>,
    stream: S,
    limits: Limits,
    shared: Arc<Shared>,
    stop: Arc<Level>,
) {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);
    let mut bucket = TokenBucket::new(limits.requests_per_second, limits.burst, Instant::now());
    // Only a handled, non-empty request moves this deadline; blank lines or a dripped partial
    // line cannot keep a connection (and its slot) alive.
    let mut idle_deadline = Instant::now() + limits.io_timeout;
    loop {
        // After the shutdown signal no further request is read: an idle connection closes at
        // once, one with an answer in progress closes after writing it (ADR-0030).
        if stop.is_set() {
            break;
        }
        let read = tokio::select! {
            biased;
            () = stop.wait() => break,
            r = timeout_at(
                idle_deadline,
                read_bounded_line(&mut rd, limits.max_request_bytes),
            ) => r,
        };
        let line = match read {
            Ok(Ok(Some(l))) => l,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                debug!(error = %e, "invalid agent request line");
                shared.warn("request too large or not UTF-8");
                let resp = error_response(
                    Value::Null,
                    &AgentError::coarse("invalid_request", "request too large or not UTF-8"),
                );
                // Only an oversized line is left partly unread; a line that is not UTF-8 was
                // read to its end.
                if write_line(&mut wr, &resp, limits.io_timeout).await && e.is::<LineTooLong>() {
                    let _ = timeout(REFUSAL_WRITE_TIMEOUT, wr.shutdown()).await;
                    drain_refused(
                        &mut rd,
                        limits.refusal_drain_bytes,
                        limits.refusal_drain_timeout,
                    )
                    .await;
                }
                break;
            }
            Err(_) => {
                debug!("closing agent connection: idle past the I/O timeout");
                break;
            }
        };
        // Blank lines spend the budget too.
        let now = Instant::now();
        if !bucket.try_take(now) || !shared.take_global(now) {
            shared.warn("request rate limit");
            let resp = error_response(
                Value::Null,
                &AgentError::coarse("too_many_requests", "too many requests; slow down"),
            );
            let _ = write_line(&mut wr, &resp, limits.io_timeout).await;
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let resp = handler.handle_line(&line).await;
        if !write_line(&mut wr, &resp, limits.io_timeout).await {
            break;
        }
        idle_deadline = Instant::now() + limits.io_timeout;
    }
}

/// How the daemon's shutdown reaches the agent API (ADR-0030, shutdown): stops the accept loop
/// and the connection loops, and waits until every answer in progress is written. Cheap to
/// clone; the clone held by the shutdown path shares the listener's connection slots.
#[derive(Clone)]
pub struct Control {
    stop: Arc<Level>,
    connections: Arc<Semaphore>,
    max_connections: usize,
}

impl Control {
    /// The daemon's own: sized by [`LIMITS`].
    pub fn daemon() -> Self {
        Self::new(&LIMITS)
    }

    pub(crate) fn new(limits: &Limits) -> Self {
        Control {
            stop: Arc::new(Level::default()),
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            max_connections: limits.max_connections,
        }
    }

    /// Sets the signal: no connection is accepted and no further request is read. Never
    /// cleared. An answer being written is not cut.
    pub fn stop(&self) {
        self.stop.set();
    }

    /// Waits until every connection slot is back, which means every answer in progress is
    /// written (a write is bounded by `io_timeout`) and every idle connection is closed, or
    /// until `limit`. True if all slots came back.
    pub async fn drained(&self, limit: Duration) -> bool {
        let all = u32::try_from(self.max_connections).unwrap_or(u32::MAX);
        matches!(
            timeout(limit, self.connections.acquire_many(all)).await,
            Ok(Ok(_))
        )
    }
}

/// Admission control shared by the Unix-socket and named-pipe accept loops.
pub(crate) struct Gate<H> {
    handler: Arc<H>,
    control: Control,
    connections: Arc<Semaphore>,
    refusals: Arc<Semaphore>,
    /// Drains after a written `busy`, separate from `refusals` so a drain never delays the
    /// next refusal; when none is free the refused connection is closed at once.
    drains: Arc<Semaphore>,
    limits: Limits,
    shared: Arc<Shared>,
}

impl<H: Handler> Gate<H> {
    #[cfg_attr(not(test), allow(dead_code))] // the daemon builds its gate with `with_control`
    pub(crate) fn new(handler: Arc<H>, limits: Limits) -> Self {
        Self::with_control(handler, limits, Control::new(&limits))
    }

    pub(crate) fn with_control(handler: Arc<H>, limits: Limits, control: Control) -> Self {
        Gate {
            handler,
            connections: control.connections.clone(),
            control,
            refusals: Arc::new(Semaphore::new(limits.max_refusals_in_flight)),
            drains: Arc::new(Semaphore::new(limits.max_refusals_in_flight)),
            limits,
            shared: Arc::new(Shared {
                global: Mutex::new(TokenBucket::new(
                    limits.global_requests_per_second,
                    limits.global_burst,
                    Instant::now(),
                )),
                log: LogThrottle::new(),
            }),
        }
    }

    /// Serves `stream` if a connection slot is free; otherwise answers `busy` and closes it.
    /// Never waits, so the accept loop keeps draining connections during a flood.
    pub(crate) fn admit<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(&self, stream: S) {
        match self.connections.clone().try_acquire_owned() {
            Ok(permit) => {
                let handler = self.handler.clone();
                let limits = self.limits;
                let shared = self.shared.clone();
                let stop = self.control.stop.clone();
                tokio::spawn(async move {
                    serve_connection(handler, stream, limits, shared, stop).await;
                    drop(permit);
                });
            }
            Err(_) => {
                self.shared.warn("connection limit reached");
                let Ok(permit) = self.refusals.clone().try_acquire_owned() else {
                    return; // dropping the stream closes it without a reply
                };
                let limits = self.limits;
                let drains = self.drains.clone();
                tokio::spawn(async move {
                    let mut stream = stream;
                    let resp = error_response(
                        Value::Null,
                        &AgentError::coarse("busy", "too many agent connections; retry shortly"),
                    );
                    if write_line(&mut stream, &resp, REFUSAL_WRITE_TIMEOUT).await {
                        let _ = timeout(REFUSAL_WRITE_TIMEOUT, stream.shutdown()).await;
                        // The refusal slot covers only the write: the next caller can still be
                        // told `busy` while this connection drains. The drain takes a slot of
                        // its own, and without one the connection is closed now.
                        drop(permit);
                        if let Ok(_drain) = drains.try_acquire_owned() {
                            drain_refused(
                                &mut stream,
                                limits.refusal_drain_bytes,
                                limits.refusal_drain_timeout,
                            )
                            .await;
                        }
                    }
                });
            }
        }
    }
}

#[cfg(unix)]
pub async fn serve(api: Arc<Api>, endpoint: &Path, mode: u32, control: Control) -> Result<()> {
    let listener = bind_unix(endpoint, mode)?;
    info!(socket = %endpoint.display(), mode = %format!("{mode:o}"), "agent API listening");
    accept_unix(listener, Gate::with_control(api, LIMITS, control)).await
}

/// Accept errors (e.g. EMFILE) are transient: back off and keep serving instead of stopping
/// the daemon.
#[cfg(unix)]
async fn accept_unix<H: Handler>(listener: tokio::net::UnixListener, gate: Gate<H>) -> Result<()> {
    let stop = gate.control.stop.clone();
    loop {
        if stop.is_set() {
            return Ok(());
        }
        let accepted = tokio::select! {
            biased;
            () = stop.wait() => return Ok(()),
            a = listener.accept() => a,
        };
        match accepted {
            Ok((stream, _)) => gate.admit(stream),
            Err(e) => {
                warn!(error = %e, "agent API accept failed; retrying");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

/// Binds the agent socket with exactly `mode` (world bits refused). Replaces only a stale
/// socket; any other file at the path is left alone and reported.
#[cfg(unix)]
pub(crate) fn bind_unix(endpoint: &Path, mode: u32) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if mode & 0o007 != 0 {
        return Err(anyhow!(
            "socket mode {mode:o} grants access to all users; use 600 or 660 (with a group-owned directory)"
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(endpoint) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(endpoint)?; // stale socket from a previous run
        } else {
            return Err(anyhow!(
                "{} exists and is not a socket; refusing to replace it",
                endpoint.display()
            ));
        }
    }
    let listener = tokio::net::UnixListener::bind(endpoint)?;
    std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

#[cfg(windows)]
pub async fn serve(api: Arc<Api>, endpoint: &Path, _mode: u32, control: Control) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let name = endpoint.to_string_lossy().to_string();
    // Only the first instance may fail the call: it proves no other process owns the name.
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&name)?;
    info!(pipe = %name, "agent API listening");
    let gate = Gate::with_control(api, LIMITS, control);
    let stop = gate.control.stop.clone();
    loop {
        let connected = tokio::select! {
            biased;
            () = stop.wait() => return Ok(()),
            c = server.connect() => c,
        };
        // Always have the next instance listening before handing this one off. Errors here
        // (a client that vanished, resource exhaustion) are transient: back off and retry
        // instead of stopping the agent API.
        let next = loop {
            match ServerOptions::new()
                .reject_remote_clients(true)
                .create(&name)
            {
                Ok(next) => break next,
                Err(e) => {
                    warn!(error = %e, "agent API pipe instance creation failed; retrying");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        };
        let current = std::mem::replace(&mut server, next);
        match connected {
            Ok(()) => gate.admit(current),
            Err(e) => {
                warn!(error = %e, "agent API pipe connect failed; retrying");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

/// How long `zenvoyd agent` waits for the daemon's answer by default: 1200 s, the SDKs' default,
/// above the worst case of a paid call under `--tor` with the daemon's defaults (derived in
/// docs/API.md, "How long a call can take"; #118).
pub const DEFAULT_AGENT_TIMEOUT: Duration = Duration::from_secs(1200);

/// The SDKs' fixed message for a `pay_and_fetch` whose request reached zenvoyd but whose answer
/// was lost (ADR-0029): the daemon may have paid, so it is not "retry later".
pub const LOST_ANSWER_MESSAGE: &str = "the request reached zenvoyd but its answer was lost; a payment may have been made; do not retry, ask the operator to check the daemon's log and ledger";

/// The error [`request`] returns for a `pay_and_fetch` whose request reached zenvoyd but whose
/// answer was lost: the daemon may have paid. Its text is [`LOST_ANSWER_MESSAGE`];
/// `zenvoyd agent` exits with its own code for it (3), so a script does not take it for a
/// daemon that is not running.
#[derive(Debug)]
pub struct LostAnswer;

impl std::fmt::Display for LostAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(LOST_ANSWER_MESSAGE)
    }
}

impl std::error::Error for LostAnswer {}

/// Client side (used by `zenvoyd agent …`): sends one request, returns the response, waiting
/// at most `limit` in total.
pub async fn request(endpoint: &Path, req: &Value, limit: Duration) -> Result<Value> {
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(endpoint)
        .await
        .map_err(|e| {
            anyhow!(
                "cannot reach zenvoyd at {} ({e}); is `zenvoyd run` active?",
                endpoint.display()
            )
        })?;
    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new()
        .open(endpoint.to_string_lossy().as_ref())
        .map_err(|e| {
            anyhow!(
                "cannot reach zenvoyd at {} ({e}); is `zenvoyd run` active?",
                endpoint.display()
            )
        })?;
    exchange(stream, req, limit).await
}

/// One request and its answer over a connected stream. An answer the daemon sent before it
/// read the whole request (`busy`, `invalid_request` for an oversized line) is returned even
/// when the write fails; only a `pay_and_fetch` with no answer after the write started is a
/// lost answer (#118).
async fn exchange<S: AsyncRead + AsyncWrite>(
    stream: S,
    req: &Value,
    limit: Duration,
) -> Result<Value> {
    // Nothing is written yet, so a limit too large for the clock is a plain error.
    let deadline = Instant::now()
        .checked_add(limit)
        .ok_or_else(|| anyhow!("timeout of {} s is too large", limit.as_secs()))?;
    let lost = |detail: String| {
        if req.get("method").and_then(Value::as_str) == Some("pay_and_fetch") {
            anyhow::Error::new(LostAnswer)
        } else {
            anyhow!("{detail}")
        }
    };
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);
    // The request may reach the daemon from the first byte written: the client cannot tell how
    // much of a failed or timed-out write the daemon read, so a write cut short with no
    // answer is a lost answer (tested).
    let write_error = match timeout_at(deadline, wr.write_all(format!("{req}\n").as_bytes())).await
    {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => return Err(lost("timed out sending the request to zenvoyd".into())),
    };
    // Bounded: an answer line longer than any the daemon sends is not read on (#122).
    match timeout_at(deadline, read_bounded_line(&mut rd, MAX_ANSWER_BYTES)).await {
        Ok(Ok(line)) if line.as_deref().is_none_or(|l| l.trim().is_empty()) => {
            Err(lost(match write_error {
                Some(e) => format!("zenvoyd closed the connection: {e}"),
                None => "zenvoyd closed the connection without answering".into(),
            }))
        }
        Ok(Ok(line)) => serde_json::from_str::<Value>(line.as_deref().unwrap_or_default())
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| lost("invalid response from zenvoyd".into())),
        Ok(Err(e)) => Err(lost(format!("reading zenvoyd's answer: {e}"))),
        Err(_) => Err(lost("timed out waiting for zenvoyd".into())),
    }
}

#[cfg(test)]
mod tests {
    /// ZV-B5R-10, #88: the status failure line carries the fixed marker, not the wallet's text.
    #[test]
    fn the_status_unavailable_line_carries_no_wallet_values() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        log_status_unavailable("InsufficientFunds { available: 7654321 }");
        let logs = thread_logs();
        assert!(logs.contains("status unavailable"), "{logs}");
        assert!(logs.contains("detail=<redacted>"), "{logs}");
        assert!(
            !logs.contains("7654321") && !logs.contains("Insufficient"),
            "{logs}"
        );
    }

    use super::*;

    #[test]
    fn a_dry_run_result_carries_the_verdict_only_for_a_challenge() {
        let response = FetchOutcome {
            status: 402,
            content_type: None,
            body: vec![],
            payment: None,
        };
        let allowed = dry_run_json(&DryRunOutcome {
            response: response.clone(),
            verdict: Some(crate::flow::Verdict {
                allowed: true,
                code: None,
                amount_zats: 50_000,
            }),
        });
        assert_eq!(
            allowed["verdict"],
            json!({ "allowed": true, "amount_zats": 50_000 })
        );
        assert_eq!(
            (&allowed["status"], &allowed["payment"]),
            (&json!(402), &Value::Null)
        );
        let refused = dry_run_json(&DryRunOutcome {
            response: response.clone(),
            verdict: Some(crate::flow::Verdict {
                allowed: false,
                code: Some("payee_mismatch"),
                amount_zats: 50_000,
            }),
        });
        assert_eq!(
            refused["verdict"],
            json!({ "allowed": false, "code": "payee_mismatch", "amount_zats": 50_000 })
        );
        let free = FetchOutcome {
            status: 200,
            ..response
        };
        let dry = dry_run_json(&DryRunOutcome {
            response: free.clone(),
            verdict: None,
        });
        assert_eq!(
            dry,
            outcome_json(&free),
            "a free resource: the pay_and_fetch answer"
        );
        assert!(dry.get("verdict").is_none());
    }

    #[test]
    fn status_reports_only_notes_spendable_now() {
        // Four notes exist, but only one has enough confirmations (#24).
        let s = zenvoy_wallet::WalletStatus {
            chain_tip: 10,
            fully_scanned: 10,
            ironwood_spendable: 1_500_000,
            ironwood_total: 6_000_000,
            orchard_total: 0,
            sapling_total: 0,
            ironwood_notes_above_min: 4,
            ironwood_spendable_notes: 1,
        };
        let v = status_json(false, ZcashNetwork::Testnet, &s);
        // #79: clients ask for a dry run only when the daemon lists it; an older daemon would
        // ignore the flag and pay.
        assert_eq!(v["features"], json!(["dry_run"]));
        assert_eq!(v["spendable_notes"], 1);
        assert_eq!(v["synced"], true);
        assert_eq!(v["paused"], false);
    }

    #[test]
    fn status_key_set_is_exact() {
        let s = zenvoy_wallet::WalletStatus {
            chain_tip: 10,
            fully_scanned: 10,
            ironwood_spendable: 1_500_000,
            ironwood_total: 6_000_000,
            orchard_total: 0,
            sapling_total: 0,
            ironwood_notes_above_min: 4,
            ironwood_spendable_notes: 1,
        };
        let t = status_json(false, ZcashNetwork::Testnet, &s);
        assert_eq!(t["api_version"], "1");
        assert_eq!(t["network"], "testnet");
        let m = status_json(true, ZcashNetwork::Mainnet, &s);
        assert_eq!(m["api_version"], "1");
        assert_eq!(m["network"], "mainnet");
        let mut keys: Vec<_> = t.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "api_version",
                "chain_tip",
                "features",
                "network",
                "paused",
                "spendable_notes",
                "synced"
            ]
        );
    }

    // #36: every error on the wire carries `retryable` and `owner_action` as booleans, next to
    // the fields an older client reads; nothing else is added.
    #[test]
    fn every_error_response_carries_retryable_and_owner_action() {
        let cases = [
            ("payee_mismatch", false, true),
            ("rate_limited", true, false),
            ("invalid_request", false, false),
            ("busy", true, false),
            ("unavailable", true, true),
            ("response_too_large", false, true),
        ];
        for (code, retryable, owner_action) in cases {
            let v = error_response(json!(1), &AgentError::coarse(code, "m"));
            let err = &v["error"];
            assert_eq!(err["code"], code);
            assert_eq!(err["retryable"], retryable, "{code}");
            assert_eq!(err["owner_action"], owner_action, "{code}");
            let mut keys: Vec<_> = err.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            assert_eq!(keys, ["code", "message", "owner_action", "retryable"]);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zenvoyd.sock");

        let l = bind_unix(&path, 0o600).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(l);
        // A stale socket is replaced; group mode is honored.
        let l = bind_unix(&path, 0o660).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        drop(l);

        assert!(
            bind_unix(&dir.path().join("w.sock"), 0o666).is_err(),
            "world access must be refused"
        );
        assert!(
            bind_unix(&dir.path().join("o.sock"), 0o604).is_err(),
            "other-read must be refused"
        );

        let regular = dir.path().join("not-a-socket");
        std::fs::write(&regular, b"keep me").unwrap();
        assert!(bind_unix(&regular, 0o600).is_err());
        assert_eq!(
            std::fs::read(&regular).unwrap(),
            b"keep me",
            "non-socket file must be left untouched"
        );
    }

    #[tokio::test]
    async fn bounded_line_reader_rejects_oversized_requests() {
        let max = LIMITS.max_request_bytes;
        let big = vec![b'a'; max + 10];
        let mut r = BufReader::new(&big[..]);
        assert!(read_bounded_line(&mut r, max).await.is_err());
        let mut ok = BufReader::new(&b"{\"x\":1}\nnext"[..]);
        assert_eq!(
            read_bounded_line(&mut ok, max).await.unwrap().as_deref(),
            Some("{\"x\":1}")
        );
        assert_eq!(
            read_bounded_line(&mut ok, max).await.unwrap().as_deref(),
            Some("next")
        );
        assert_eq!(read_bounded_line(&mut ok, max).await.unwrap(), None);
    }

    // ---- resource limits (#21) ----

    use std::sync::atomic::AtomicUsize;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    /// Counts calls and concurrency; when `hold` is set, each call waits for one permit
    /// (simulating a slow payment) before answering.
    #[derive(Default)]
    struct Fake {
        calls: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        hold: Option<Arc<Semaphore>>,
    }

    impl Handler for Fake {
        fn handle_line(&self, line: &str) -> impl Future<Output = Value> + Send {
            let line = line.to_string();
            async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(now, Ordering::SeqCst);
                if let Some(h) = &self.hold {
                    h.acquire().await.unwrap().forget();
                }
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                json!({ "ok": true, "echo": line })
            }
        }
    }

    struct Client {
        rd: BufReader<ReadHalf<DuplexStream>>,
        wr: WriteHalf<DuplexStream>,
    }

    impl Client {
        fn connect<H: Handler>(gate: &Gate<H>) -> Client {
            Client::connect_with_buffer(gate, 64 * 1024)
        }
        fn connect_with_buffer<H: Handler>(gate: &Gate<H>, buffer: usize) -> Client {
            let (client, server) = tokio::io::duplex(buffer);
            gate.admit(server);
            let (rd, wr) = tokio::io::split(client);
            Client {
                rd: BufReader::new(rd),
                wr,
            }
        }
        async fn send(&mut self, raw: &str) {
            self.send_bytes(raw.as_bytes()).await;
        }
        async fn send_bytes(&mut self, raw: &[u8]) {
            // The server may already have closed; the test checks what comes back.
            let _ = self.wr.write_all(raw).await;
        }
        /// Next response, or None on EOF. Fails the test instead of hanging.
        async fn recv(&mut self) -> Option<Value> {
            let mut line = String::new();
            let n = timeout(Duration::from_secs(5), self.rd.read_line(&mut line))
                .await
                .expect("no answer within 5 s")
                .unwrap_or(0);
            (n > 0).then(|| serde_json::from_str(&line).unwrap())
        }
    }

    fn test_limits() -> Limits {
        Limits {
            max_connections: 2,
            max_refusals_in_flight: 8,
            max_request_bytes: 1024,
            requests_per_second: 1000,
            burst: 1000,
            global_requests_per_second: 1000,
            global_burst: 1000,
            io_timeout: Duration::from_secs(5),
            refusal_drain_bytes: LIMITS.refusal_drain_bytes,
            refusal_drain_timeout: Duration::from_secs(2),
        }
    }

    const STATUS: &str = "{\"method\":\"status\"}\n";

    fn code(v: &Value) -> &str {
        v["error"]["code"].as_str().unwrap_or("")
    }

    async fn wait_until(cond: impl Fn() -> bool) {
        timeout(Duration::from_secs(5), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition not reached within 5 s");
    }

    // ---- shutdown (ADR-0030) ----

    #[tokio::test]
    async fn the_shutdown_answer_is_written_before_the_drain_ends() {
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let gate = Gate::new(fake.clone(), test_limits());
        let control = gate.control.clone();
        let mut c = Client::connect(&gate);
        c.send(STATUS).await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;

        control.stop();
        assert!(
            !control.drained(Duration::from_millis(100)).await,
            "an answer in progress holds the drain"
        );
        hold.add_permits(1);
        assert!(control.drained(Duration::from_secs(2)).await);
        // The slot came back only after the answer was written: it is there to read now.
        let resp = timeout(Duration::from_millis(500), c.recv())
            .await
            .expect("written before the drain ended")
            .expect("an answer, not a close");
        assert_eq!(resp["ok"], true);
        assert!(c.recv().await.is_none(), "closed after the answer");
    }

    #[tokio::test]
    async fn an_idle_kept_open_connection_does_not_hold_up_shutdown() {
        let fake = Arc::new(Fake::default());
        let gate = Gate::new(fake.clone(), test_limits());
        let control = gate.control.clone();
        let mut c = Client::connect(&gate);
        c.send(STATUS).await;
        assert_eq!(c.recv().await.expect("answer")["ok"], true);
        // The client keeps the connection open and says nothing.
        let start = Instant::now();
        control.stop();
        assert!(control.drained(Duration::from_secs(3)).await);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "closed at once, not after the idle timeout"
        );
        assert!(c.recv().await.is_none());
    }

    #[tokio::test]
    async fn no_request_is_read_after_the_signal() {
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let gate = Gate::new(fake.clone(), test_limits());
        let control = gate.control.clone();
        let mut c = Client::connect(&gate);
        c.send(STATUS).await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        control.stop();
        // A second line is already on the wire when the first answer is written.
        c.send(STATUS).await;
        hold.add_permits(2);
        assert_eq!(c.recv().await.expect("the answer in progress")["ok"], true);
        assert!(
            c.recv().await.is_none(),
            "closed without handling the second"
        );
        assert!(control.drained(Duration::from_secs(2)).await);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_connection_made_after_the_signal_is_closed_unread() {
        let fake = Arc::new(Fake::default());
        let gate = Gate::new(fake.clone(), test_limits());
        gate.control.stop();
        let mut c = Client::connect(&gate);
        c.send(STATUS).await;
        assert!(c.recv().await.is_none());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_accept_loop_ends_on_the_signal_and_the_socket_refuses_new_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let gate = Gate::new(Arc::new(Fake::default()), test_limits());
        let control = gate.control.clone();
        let server = tokio::spawn(accept_unix(bind_unix(&path, 0o600).unwrap(), gate));
        control.stop();
        let ended = timeout(Duration::from_secs(2), server)
            .await
            .expect("the accept loop ends")
            .unwrap();
        assert!(ended.is_ok());
        assert!(tokio::net::UnixStream::connect(&path).await.is_err());
    }

    #[tokio::test]
    async fn connection_flood_beyond_the_cap_is_refused_and_a_normal_client_is_served() {
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let gate = Gate::new(fake.clone(), test_limits());

        // Two clients occupy both slots with slow requests.
        let mut busy_a = Client::connect(&gate);
        let mut busy_b = Client::connect(&gate);
        busy_a.send("{\"method\":\"status\"}\n").await;
        busy_b.send("{\"method\":\"status\"}\n").await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 2).await;

        // A flood beyond the cap: every extra connection is told `busy` and closed,
        // and none of its requests reach the handler.
        for _ in 0..6 {
            let mut c = Client::connect(&gate);
            c.send("{\"method\":\"status\"}\n").await;
            let resp = c.recv().await.expect("a refusal, not a silent close");
            assert_eq!(code(&resp), "busy");
            assert!(
                c.recv().await.is_none(),
                "refused connection must be closed"
            );
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        assert_eq!(fake.max_in_flight.load(Ordering::SeqCst), 2);

        // The slow requests finish and their clients leave; a normal client is then served.
        hold.add_permits(2);
        assert_eq!(busy_a.recv().await.unwrap()["ok"], true);
        assert_eq!(busy_b.recv().await.unwrap()["ok"], true);
        drop(busy_a);
        drop(busy_b);
        hold.add_permits(1);
        let mut normal = Client::connect(&gate);
        // Slots are released asynchronously when the connection task ends.
        let mut served = false;
        for _ in 0..50 {
            normal.send("{\"method\":\"status\"}\n").await;
            match normal.recv().await {
                Some(v) if v["ok"] == true => {
                    served = true;
                    break;
                }
                _ => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    normal = Client::connect(&gate);
                }
            }
        }
        assert!(served, "a normal client must be served once slots are free");
    }

    #[tokio::test]
    async fn refusals_in_flight_are_bounded_too() {
        let fake = Arc::new(Fake {
            hold: Some(Arc::new(Semaphore::new(0))),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            max_refusals_in_flight: 0,
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        let mut holder = Client::connect(&gate);
        holder.send("{}\n").await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        let mut c = Client::connect(&gate);
        assert!(
            c.recv().await.is_none(),
            "no refusal budget: closed without a reply"
        );
    }

    #[tokio::test]
    async fn oversized_request_line_is_refused_and_never_handled() {
        let fake = Arc::new(Fake::default());
        let gate = Gate::new(fake.clone(), test_limits());
        let mut c = Client::connect(&gate);
        c.send(&format!("{}\n", "a".repeat(2000))).await;
        let resp = c.recv().await.unwrap();
        assert_eq!(code(&resp), "invalid_request");
        assert!(c.recv().await.is_none());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn request_rate_cap_per_connection_is_enforced() {
        let fake = Arc::new(Fake::default());
        // No refill, so the result does not depend on how fast the runner is.
        let limits = Limits {
            requests_per_second: 0,
            burst: 3,
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        let mut c = Client::connect(&gate);
        c.send(&"{\"method\":\"status\"}\n".repeat(10)).await;
        for _ in 0..3 {
            assert_eq!(c.recv().await.unwrap()["ok"], true);
        }
        let resp = c.recv().await.unwrap();
        assert_eq!(code(&resp), "too_many_requests");
        assert!(
            c.recv().await.is_none(),
            "connection closed after the refusal"
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);

        // Blank lines spend the budget as well.
        let mut c = Client::connect(&gate);
        c.send("\n\n\n{\"method\":\"status\"}\n").await;
        assert_eq!(code(&c.recv().await.unwrap()), "too_many_requests");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);

        // A different connection has its own budget.
        let mut other = Client::connect(&gate);
        other.send("{\"method\":\"status\"}\n").await;
        assert_eq!(other.recv().await.unwrap()["ok"], true);
    }

    #[tokio::test]
    async fn idle_or_dripping_connections_release_their_slot() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            max_connections: 1,
            io_timeout: Duration::from_millis(500),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);

        // Holds the only slot, sending nothing.
        let mut idle = Client::connect(&gate);
        let mut refused = Client::connect(&gate);
        assert_eq!(code(&refused.recv().await.unwrap()), "busy");
        assert!(
            idle.recv().await.is_none(),
            "idle connection closed by the timeout"
        );

        // Drips a request one byte at a time, never finishing within the timeout.
        let mut drip = Client::connect(&gate);
        let dripping = async {
            for b in "{\"method\":\"status\"}".bytes() {
                drip.send(std::str::from_utf8(&[b]).unwrap()).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let _ = timeout(Duration::from_millis(1500), dripping).await;
        assert!(
            drip.recv().await.is_none(),
            "slow request closed by the timeout"
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);

        wait_until(|| gate.connections.available_permits() == 1).await;
        let mut normal = Client::connect(&gate);
        normal.send("{\"method\":\"status\"}\n").await;
        assert_eq!(normal.recv().await.unwrap()["ok"], true);
    }

    #[test]
    fn token_bucket_refills_at_the_sustained_rate() {
        let t0 = Instant::now();
        let limits = Limits {
            requests_per_second: 2,
            burst: 2,
            ..test_limits()
        };
        let mut b = TokenBucket::new(limits.requests_per_second, limits.burst, t0);
        assert!(b.try_take(t0));
        assert!(b.try_take(t0));
        assert!(!b.try_take(t0));
        assert!(b.try_take(t0 + Duration::from_millis(500)));
        assert!(!b.try_take(t0 + Duration::from_millis(500)));
        // Idle time refills only up to the burst.
        let later = t0 + Duration::from_secs(60);
        assert!(b.try_take(later) && b.try_take(later));
        assert!(!b.try_take(later));
    }

    #[tokio::test]
    async fn blank_lines_do_not_keep_a_connection_alive() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            max_connections: 1,
            io_timeout: Duration::from_millis(500),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        let mut c = Client::connect(&gate);
        // Keep sending blank lines for up to 4 s; the slot must be freed while they still flow.
        let mut freed_while_sending = false;
        for _ in 0..40 {
            c.send("\n").await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            if gate.connections.available_permits() == 1 {
                freed_while_sending = true;
                break;
            }
        }
        assert!(
            freed_while_sending,
            "blank lines must not extend the deadline"
        );
        assert!(c.recv().await.is_none());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_client_sending_requests_stays_connected_past_the_timeout() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            io_timeout: Duration::from_secs(1),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        let mut c = Client::connect(&gate);
        // 6 × 300 ms is well past the 1 s timeout; each request restarts it.
        for _ in 0..6 {
            c.send(STATUS).await;
            assert_eq!(c.recv().await.unwrap()["ok"], true);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    #[tokio::test]
    async fn reconnecting_does_not_reset_the_global_request_budget() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            global_requests_per_second: 0,
            global_burst: 3,
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        for _ in 0..3 {
            let mut c = Client::connect(&gate);
            c.send(STATUS).await;
            assert_eq!(c.recv().await.unwrap()["ok"], true);
        }
        let mut c = Client::connect(&gate);
        c.send(STATUS).await;
        assert_eq!(code(&c.recv().await.unwrap()), "too_many_requests");
        assert!(c.recv().await.is_none());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_client_that_never_reads_releases_its_slot() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            max_connections: 1,
            io_timeout: Duration::from_millis(300),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        // The echoed response (~900 bytes) cannot fit in a 16-byte pipe nobody drains.
        let mut stuck = Client::connect_with_buffer(&gate, 16);
        stuck.send(&format!("{}\n", "a".repeat(900))).await;
        wait_until(|| fake.calls.load(Ordering::SeqCst) == 1).await;
        wait_until(|| gate.connections.available_permits() == 1).await;
        drop(stuck);
    }

    #[tokio::test]
    async fn a_refused_client_that_never_reads_releases_the_refusal_slot() {
        let fake = Arc::new(Fake {
            hold: Some(Arc::new(Semaphore::new(0))),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            max_refusals_in_flight: 1,
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        let mut holder = Client::connect(&gate);
        holder.send(STATUS).await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        // The `busy` line does not fit in 8 bytes; the refusal must give up, not hang.
        let stuck = Client::connect_with_buffer(&gate, 8);
        wait_until(|| gate.refusals.available_permits() == 1).await;
        let mut next = Client::connect(&gate);
        assert_eq!(code(&next.recv().await.unwrap()), "busy");
        drop(stuck);
    }

    #[tokio::test]
    async fn request_line_size_boundary_and_invalid_utf8() {
        let fake = Arc::new(Fake::default());
        let gate = Gate::new(fake.clone(), test_limits()); // max_request_bytes: 1024

        let mut at_limit = Client::connect(&gate);
        at_limit.send(&format!("{}\n", "a".repeat(1024))).await;
        assert_eq!(at_limit.recv().await.unwrap()["ok"], true);

        let mut over = Client::connect(&gate);
        over.send(&format!("{}\n", "a".repeat(1025))).await;
        assert_eq!(code(&over.recv().await.unwrap()), "invalid_request");
        assert!(over.recv().await.is_none());

        let mut garbage = Client::connect(&gate);
        garbage.send_bytes(&[0xff, 0xfe, b'\n']).await;
        assert_eq!(code(&garbage.recv().await.unwrap()), "invalid_request");
        assert!(garbage.recv().await.is_none());

        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

        // A line that is not UTF-8 was read to its end: nothing is drained after it, so the
        // connection is closed at once though the client stays connected and the drain
        // deadline is long.
        let gate = Gate::new(
            fake.clone(),
            Limits {
                max_connections: 1,
                refusal_drain_timeout: Duration::from_secs(30),
                ..test_limits()
            },
        );
        let mut garbage = Client::connect(&gate);
        garbage.send_bytes(&[0xff, 0xfe, b'\n']).await;
        assert_eq!(code(&garbage.recv().await.unwrap()), "invalid_request");
        wait_for_close(&mut garbage).await;
        wait_until(|| gate.connections.available_permits() == 1).await;
    }

    #[test]
    fn the_production_refusal_drain_bounds() {
        assert_eq!(LIMITS.refusal_drain_bytes, 8 * 1024 * 1024);
        assert_eq!(LIMITS.refusal_drain_timeout, Duration::from_secs(1));
        // One drain slot per refusal slot.
        let gate = Gate::new(Arc::new(Fake::default()), LIMITS);
        assert_eq!(
            gate.drains.available_permits(),
            gate.refusals.available_permits()
        );
        assert_eq!(gate.refusals.available_permits(), 64);
        assert_eq!(gate.connections.available_permits(), 16);
    }

    #[test]
    fn log_throttle_lets_one_line_through_per_interval() {
        let t0 = Instant::now();
        let log = LogThrottle::new();
        assert_eq!(log.allow(t0), Some(0));
        assert_eq!(log.allow(t0), None);
        assert_eq!(log.allow(t0 + Duration::from_secs(1)), None);
        assert_eq!(log.allow(t0 + LOG_INTERVAL), Some(2));
    }

    /// One client request that fails the test instead of hanging.
    #[cfg(unix)]
    async fn request_within(path: &Path) -> Value {
        timeout(
            Duration::from_secs(5),
            request(path, &json!({"method": "status"}), DEFAULT_AGENT_TIMEOUT),
        )
        .await
        .expect("no answer within 5 s")
        .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_accept_loop_applies_the_connection_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zenvoyd.sock");
        let listener = bind_unix(&path, 0o600).unwrap();
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            ..test_limits()
        };
        let server = tokio::spawn(accept_unix(listener, Gate::new(fake.clone(), limits)));

        let first = tokio::spawn({
            let path = path.clone();
            async move { request_within(&path).await }
        });
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        let refused = request_within(&path).await;
        assert_eq!(code(&refused), "busy");
        hold.add_permits(2);
        assert_eq!(first.await.unwrap()["ok"], true);
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 0).await;
        let mut served = false;
        for _ in 0..50 {
            let v = request_within(&path).await;
            if v["ok"] == true {
                served = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(served);
        server.abort();
    }

    // An agent that disconnects while its request runs does not cancel it: the call runs on as
    // if the agent were still connected, and a payment it makes is recorded like any other
    // (ADR-0030).
    #[tokio::test]
    async fn a_disconnect_does_not_cancel_the_request_in_progress() {
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let gate = Gate::new(fake.clone(), test_limits());
        let mut client = Client::connect(&gate);
        client.send("{\"method\":\"pay_and_fetch\"}\n").await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        drop(client);
        tokio::time::sleep(Duration::from_millis(50)).await;
        hold.add_permits(1);
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 0).await;
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    // ---- the drain before closing a refused connection (#133) ----

    /// A client like Node's, which loses unread input once a write fails: it writes the whole
    /// request and only then reads, with no wait before the write. Without the daemon's drain
    /// a refused connection makes the write fail.
    #[cfg(unix)]
    async fn write_whole_then_read(path: &Path, payload: &[u8]) -> Result<Value, String> {
        let mut conn = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        timeout(Duration::from_secs(10), conn.write_all(payload))
            .await
            .map_err(|_| "write timed out".to_string())?
            .map_err(|e| format!("write failed: {e}"))?;
        let mut rd = BufReader::new(conn);
        let mut line = String::new();
        timeout(Duration::from_secs(10), rd.read_line(&mut line))
            .await
            .map_err(|_| "read timed out".to_string())?
            .map_err(|e| format!("read failed: {e}"))?;
        serde_json::from_str(&line).map_err(|e| format!("no answer line ({e}): {line:?}"))
    }

    /// Runs `runs` large requests against `path`; the errors of those that did not read
    /// `expected`.
    #[cfg(unix)]
    async fn refusal_misses(path: &Path, runs: usize, expected: &str) -> Vec<String> {
        // 4 MiB of request line, far above the socket buffer, and above the 1 MiB line limit.
        let payload = format!(
            "{{\"method\":\"status\",\"pad\":\"{}\"}}\n",
            "a".repeat(4 * 1024 * 1024)
        );
        let mut misses = Vec::new();
        for _ in 0..runs {
            match write_whole_then_read(path, payload.as_bytes()).await {
                Ok(v) if code(&v) == expected => {}
                Ok(v) => misses.push(format!("answer {v}")),
                Err(e) => misses.push(e),
            }
        }
        misses
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_client_writing_a_large_request_reads_the_refusal_without_waiting() {
        const RUNS: usize = 20;
        let dir = tempfile::tempdir().unwrap();

        // `busy`: the only slot is held, so every large request is refused unread.
        let busy_path = dir.path().join("busy.sock");
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            max_request_bytes: LIMITS.max_request_bytes,
            ..test_limits()
        };
        let busy_server = tokio::spawn(accept_unix(
            bind_unix(&busy_path, 0o600).unwrap(),
            Gate::new(fake.clone(), limits),
        ));
        let mut holder = tokio::net::UnixStream::connect(&busy_path).await.unwrap();
        holder.write_all(STATUS.as_bytes()).await.unwrap();
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        let misses = refusal_misses(&busy_path, RUNS, "busy").await;
        assert!(
            misses.is_empty(),
            "{} of {RUNS} lost: {misses:?}",
            misses.len()
        );
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            1,
            "only the holder handled"
        );
        hold.add_permits(1);
        busy_server.abort();

        // An oversized line: refused after 1 MiB, while the client is still writing.
        let big_path = dir.path().join("big.sock");
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            max_connections: 16,
            max_request_bytes: LIMITS.max_request_bytes,
            ..test_limits()
        };
        let big_server = tokio::spawn(accept_unix(
            bind_unix(&big_path, 0o600).unwrap(),
            Gate::new(fake.clone(), limits),
        ));
        let misses = refusal_misses(&big_path, RUNS, "invalid_request").await;
        assert!(
            misses.is_empty(),
            "{} of {RUNS} lost: {misses:?}",
            misses.len()
        );
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            0,
            "drained bytes are never handled"
        );
        big_server.abort();
    }

    /// Writes `a` without a newline until the daemon closes; the bytes written.
    async fn write_until_closed(c: &mut Client, within: Duration) -> usize {
        let chunk = [b'a'; 4096];
        let mut written = 0;
        timeout(within, async {
            while c.wr.write_all(&chunk).await.is_ok() {
                written += chunk.len();
            }
        })
        .await
        .expect("the daemon kept reading past its drain cap");
        written
    }

    #[tokio::test]
    async fn the_refusal_drain_stops_at_the_end_of_the_line_or_its_byte_cap() {
        const CAP: usize = 64 * 1024;
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            refusal_drain_bytes: CAP,
            // Long, so only the cap can end these drains within the test's wait.
            refusal_drain_timeout: Duration::from_secs(30),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);

        // An oversized line that never ends: refused after 1 KiB, then drained up to the cap.
        let mut big = Client::connect_with_buffer(&gate, 4096);
        let n = write_until_closed(&mut big, Duration::from_secs(5)).await;
        assert!(n >= CAP, "closed after {n} bytes, before draining {CAP}");
        // Line limit, the read buffer, the cap, the pipe and one chunk.
        assert!(n <= 1024 + 8192 + CAP + 4096 + 4096, "{n} bytes read");
        assert_eq!(code(&big.recv().await.unwrap()), "invalid_request");
        assert!(big.recv().await.is_none());
        wait_until(|| gate.connections.available_permits() == 1).await;

        // `busy`, with a client that writes forever.
        let mut holder = Client::connect(&gate);
        holder.send(STATUS).await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;
        let mut refused = Client::connect_with_buffer(&gate, 4096);
        let n = write_until_closed(&mut refused, Duration::from_secs(5)).await;
        assert!(n >= CAP, "closed after {n} bytes, before draining {CAP}");
        assert!(n <= CAP + 4096 + 4096, "{n} bytes read");
        assert_eq!(code(&refused.recv().await.unwrap()), "busy");
        assert!(refused.recv().await.is_none());
        wait_until(|| gate.drains.available_permits() == limits.max_refusals_in_flight).await;

        // A refused request that ends its line is closed at once, though the client stays
        // connected: the drain stops at the newline, not at its 30 s deadline. (Reading EOF
        // shows only the shutdown of the daemon's side; the freed slot shows the close.)
        let mut whole = Client::connect(&gate);
        whole.send(STATUS).await;
        assert_eq!(code(&whole.recv().await.unwrap()), "busy");
        wait_until(|| gate.drains.available_permits() == limits.max_refusals_in_flight).await;
        let mut big = Client::connect(&gate);
        big.send(&format!("{}\n", "a".repeat(2000))).await;
        assert_eq!(code(&big.recv().await.unwrap()), "busy");
        wait_until(|| gate.drains.available_permits() == limits.max_refusals_in_flight).await;
        hold.add_permits(1);
        assert_eq!(holder.recv().await.unwrap()["ok"], true);
        drop(holder);
        wait_until(|| gate.connections.available_permits() == 1).await;
        let mut over = Client::connect(&gate);
        over.send(&format!("{}\n", "a".repeat(2000))).await;
        assert_eq!(code(&over.recv().await.unwrap()), "invalid_request");
        wait_until(|| gate.connections.available_permits() == 1).await;
        drop((whole, big, over));
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            1,
            "only the holder handled"
        );
    }

    #[tokio::test]
    async fn the_refusal_drain_stops_at_its_deadline() {
        const DEADLINE: Duration = Duration::from_millis(300);
        // Well past the deadline, well short of the I/O timeout (5 s).
        const BOUND: Duration = Duration::from_millis(1500);
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            refusal_drain_timeout: DEADLINE,
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);

        // An oversized line, then a stall with the connection open.
        let start = Instant::now();
        let mut big = Client::connect(&gate);
        big.send(&"a".repeat(2000)).await;
        assert_eq!(code(&big.recv().await.unwrap()), "invalid_request");
        // EOF shows the shutdown of the daemon's side; the freed slot shows the close.
        wait_until(|| gate.connections.available_permits() == 1).await;
        assert!(start.elapsed() < BOUND, "held {:?}", start.elapsed());
        drop(big);

        let mut holder = Client::connect(&gate);
        holder.send(STATUS).await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;

        // `busy`, then a stall.
        let start = Instant::now();
        let mut stalled = Client::connect(&gate);
        stalled.send("{\"method\"").await;
        assert_eq!(code(&stalled.recv().await.unwrap()), "busy");
        wait_until(|| gate.drains.available_permits() == limits.max_refusals_in_flight).await;
        assert!(start.elapsed() < BOUND, "held {:?}", start.elapsed());
        drop(stalled);

        // `busy`, with a client that keeps dripping bytes and never ends the line.
        let start = Instant::now();
        let mut drip = Client::connect(&gate);
        let dripping = async {
            while drip.wr.write_all(b"a").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(5), dripping)
            .await
            .expect("the daemon kept a dripping refused client past its deadline");
        assert!(start.elapsed() < BOUND, "held {:?}", start.elapsed());
        assert_eq!(code(&drip.recv().await.unwrap()), "busy");
        wait_until(|| gate.drains.available_permits() == limits.max_refusals_in_flight).await;
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            1,
            "only the holder handled"
        );
        hold.add_permits(1);
    }

    #[tokio::test]
    async fn refused_clients_that_stay_connected_do_not_cost_the_next_caller_its_busy() {
        let hold = Arc::new(Semaphore::new(0));
        let fake = Arc::new(Fake {
            hold: Some(hold.clone()),
            ..Fake::default()
        });
        let limits = Limits {
            max_connections: 1,
            max_refusals_in_flight: 2,
            refusal_drain_timeout: Duration::from_secs(30),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);
        let mut holder = Client::connect(&gate);
        holder.send(STATUS).await;
        wait_until(|| fake.in_flight.load(Ordering::SeqCst) == 1).await;

        // As many refused clients as there are refusal slots, each told `busy` and then
        // connected without writing anything.
        let mut quiet = Vec::new();
        for _ in 0..limits.max_refusals_in_flight {
            let mut c = Client::connect(&gate);
            assert_eq!(code(&c.recv().await.unwrap()), "busy");
            quiet.push(c);
        }
        // The next caller is still told `busy`, not closed without a reply.
        let mut next = Client::connect(&gate);
        next.send(STATUS).await;
        assert_eq!(
            code(&next.recv().await.expect("a refusal, not a silent close")),
            "busy"
        );
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            1,
            "only the holder handled"
        );
        hold.add_permits(1);
        drop(quiet);
    }

    /// Writes one byte at a time until the daemon has closed the connection (a write fails),
    /// which a shutdown of its side alone does not cause. Fails the test after 5 s.
    async fn wait_for_close(c: &mut Client) {
        timeout(Duration::from_secs(5), async {
            while c.wr.write_all(b"a").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the daemon did not close the connection within 5 s");
    }

    #[tokio::test]
    async fn refusal_drains_are_bounded_by_their_own_slots() {
        let fake = Arc::new(Fake::default());
        let limits = Limits {
            max_connections: 1,
            max_refusals_in_flight: 1,
            refusal_drain_timeout: Duration::from_secs(30),
            ..test_limits()
        };
        let gate = Gate::new(fake.clone(), limits);

        // An oversized line whose client stalls: the daemon shuts down its side, and its
        // drain keeps the only connection slot.
        let mut big = Client::connect(&gate);
        big.send(&"a".repeat(2000)).await;
        assert_eq!(code(&big.recv().await.unwrap()), "invalid_request");
        assert!(big.recv().await.is_none(), "the daemon's side is shut down");
        assert_eq!(gate.connections.available_permits(), 0);
        let mut refused = Client::connect(&gate);
        refused.send("{\"method\"").await;
        assert_eq!(
            code(&refused.recv().await.unwrap()),
            "busy",
            "a draining connection still holds its slot"
        );
        assert!(
            refused.recv().await.is_none(),
            "the daemon's side is shut down"
        );
        // That refusal's drain keeps the only drain slot and frees its refusal slot.
        wait_until(|| gate.refusals.available_permits() == 1).await;
        assert_eq!(gate.drains.available_permits(), 0);

        // The next one is still told `busy`, and with no drain slot free it is closed at once.
        let mut next = Client::connect(&gate);
        next.send("{\"method\"").await;
        assert_eq!(code(&next.recv().await.unwrap()), "busy");
        wait_for_close(&mut next).await;
        wait_until(|| gate.refusals.available_permits() == 1).await;
        assert_eq!(gate.drains.available_permits(), 0, "still the first drain");

        // The clients leave; the slots come back and a normal client is served.
        drop(big);
        drop(refused);
        wait_until(|| gate.connections.available_permits() == 1).await;
        wait_until(|| gate.drains.available_permits() == 1).await;
        let mut normal = Client::connect(&gate);
        normal.send(STATUS).await;
        assert_eq!(normal.recv().await.unwrap()["ok"], true);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    /// #118: a daemon that reads at most `read_bytes` of the request, writes `answer` (or
    /// nothing) and closes with the rest unread, as zenvoyd did for an oversized request
    /// (`invalid_request`) or a connection over its cap (`busy`, nothing read) before #133, and
    /// still does past its drain bounds (8 MiB, 1 s) or with a daemon older than that.
    #[cfg(unix)]
    async fn early_close(answer: Option<Value>, read_bytes: usize, method: &str) -> Result<Value> {
        early_close_raw(answer.map(|a| format!("{a}\n")), read_bytes, method).await
    }

    /// [`early_close`] with the answer's exact bytes, which need not be a whole line.
    #[cfg(unix)]
    async fn early_close_raw(
        answer: Option<String>,
        read_bytes: usize,
        method: &str,
    ) -> Result<Value> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SOCKET_FILE);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 65536];
            let mut got = 0;
            while got < read_bytes {
                let n = tokio::io::AsyncReadExt::read(&mut conn, &mut buf)
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            if let Some(a) = answer {
                conn.write_all(a.as_bytes()).await.unwrap();
            }
        });
        let body = STANDARD.encode(vec![0u8; 4 * 1024 * 1024]);
        let req = json!({"id": 1, "method": method, "params": {"url": "https://x/", "method": "POST", "body_base64": body}});
        let out = timeout(
            Duration::from_secs(20),
            request(&path, &req, Duration::from_secs(5)),
        )
        .await
        .expect("the client did not give up within 20 s");
        server.await.unwrap();
        out
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_agent_client_returns_an_answer_sent_before_the_request_was_read() {
        for (code, read_bytes) in [("invalid_request", 1024 * 1024), ("busy", 0)] {
            let answer = error_response(Value::Null, &AgentError::coarse(code, "refused"));
            let resp = early_close(Some(answer), read_bytes, "pay_and_fetch")
                .await
                .unwrap_or_else(|e| panic!("{code}: {e:#}"));
            assert_eq!(resp["error"]["code"], code);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_agent_client_calls_a_cut_short_pay_and_fetch_a_lost_answer() {
        // The written mark is set before the write: a write the daemon cut short with no
        // answer may have reached it. A status call says only that the daemon did not answer.
        for read_bytes in [0, 64 * 1024] {
            let e = early_close(None, read_bytes, "pay_and_fetch")
                .await
                .unwrap_err();
            assert!(
                format!("{e:#}").contains("a payment may have been made"),
                "{e:#}"
            );
            let e = early_close(None, read_bytes, "status").await.unwrap_err();
            assert!(
                !format!("{e:#}").contains("a payment may have been made"),
                "{e:#}"
            );
        }
    }

    /// ZV-118-4: a partial or garbled answer after a write the daemon cut short may follow a
    /// request it read: a lost answer for `pay_and_fetch`, never the refusal it resembles.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_agent_client_calls_a_partial_or_garbled_answer_after_a_failed_write_lost() {
        let busy = format!(
            "{}",
            error_response(Value::Null, &AgentError::coarse("busy", "refused"))
        );
        let half = busy[..busy.len() / 2].to_string();
        for answer in [half, "not json\n".into(), "[]\n".into(), "null\n".into()] {
            for read_bytes in [0, 64 * 1024] {
                let e = early_close_raw(Some(answer.clone()), read_bytes, "pay_and_fetch")
                    .await
                    .unwrap_err();
                assert!(
                    e.is::<LostAnswer>(),
                    "{answer:?} after {read_bytes} bytes: {e:#}"
                );
                assert!(
                    format!("{e:#}").contains("a payment may have been made"),
                    "{e:#}"
                );
            }
        }
    }

    /// #122: answers a `pay_and_fetch` with a paid 200 whose body is `body_len` bytes, through
    /// the daemon's own answer serialization (`outcome_json`, `ok_response`); the id is echoed.
    /// Unix only, like the one test that uses it.
    #[cfg(unix)]
    struct BigAnswer {
        body_len: usize,
    }

    #[cfg(unix)]
    impl Handler for BigAnswer {
        fn handle_line(&self, line: &str) -> impl Future<Output = Value> + Send {
            let id = serde_json::from_str::<Value>(line)
                .map(|v| v["id"].clone())
                .unwrap_or(Value::Null);
            let out = FetchOutcome {
                status: 200,
                // A long content type of characters JSON escapes, so the envelope is not tiny.
                content_type: Some(format!("text/plain; x=\"{}\"", "\\".repeat(200 * 1024))),
                body: vec![0xA5; self.body_len],
                payment: Some(crate::flow::PaymentInfo {
                    txid: "ab".repeat(32),
                    amount_zats: 50_000,
                    settlement_success: Some(true),
                }),
            };
            std::future::ready(ok_response(id, outcome_json(&out)))
        }
    }

    // #122: the answer for a body at the largest response limit an operator can set (32 MiB,
    // 42.7 MiB of base64 on one line) is written by the daemon's connection loop and read whole
    // by the agent client, over the Unix socket. With the client's line limit below the line,
    // the call is a lost answer instead.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_answer_with_a_body_at_the_largest_response_limit_reaches_the_agent_client() {
        let body_len = ResponseLimit::MAX_BYTES as usize;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SOCKET_FILE);
        let listener = bind_unix(&path, 0o600).unwrap();
        let limits = Limits {
            io_timeout: Duration::from_secs(60),
            ..test_limits()
        };
        let server = tokio::spawn(accept_unix(
            listener,
            Gate::new(Arc::new(BigAnswer { body_len }), limits),
        ));
        let req =
            json!({"id": "call-1", "method": "pay_and_fetch", "params": {"url": "https://x/"}});
        let resp = timeout(
            Duration::from_secs(120),
            request(&path, &req, Duration::from_secs(100)),
        )
        .await
        .expect("no answer within 120 s")
        .unwrap();
        server.abort();
        assert_eq!(resp["id"], "call-1");
        assert_eq!(resp["ok"], true);
        let b64 = resp["result"]["body_base64"].as_str().unwrap();
        assert_eq!(b64.len(), base64_len(body_len));
        let body = STANDARD.decode(b64).unwrap();
        assert_eq!(body.len(), body_len);
        assert!(body.iter().all(|b| *b == 0xA5));
        assert_eq!(resp["result"]["payment"]["txid"], "ab".repeat(32));
    }

    // #122: the agent client stops reading an answer line at its limit instead of buffering
    // whatever a peer sends; red before the bound (the client read on and timed out).
    #[cfg(unix)]
    #[tokio::test]
    async fn the_agent_client_stops_reading_an_answer_over_its_line_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SOCKET_FILE);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut rd = BufReader::new(conn);
            let mut line = String::new();
            rd.read_line(&mut line).await.unwrap();
            let mut conn = rd.into_inner();
            let chunk = vec![b'a'; 1024 * 1024];
            let mut sent = 0;
            while sent <= MAX_ANSWER_BYTES {
                if conn.write_all(&chunk).await.is_err() {
                    return;
                }
                sent += chunk.len();
            }
            std::future::pending::<()>().await;
        });
        // A status call, so the client's own reason is in the error (a pay_and_fetch maps
        // every read failure to the lost answer, tested above).
        let e = timeout(
            Duration::from_secs(60),
            request(
                &path,
                &json!({"id": 1, "method": "status"}),
                Duration::from_secs(30),
            ),
        )
        .await
        .expect("the client did not give up within 60 s")
        .unwrap_err();
        assert!(format!("{e:#}").contains("exceeds"), "{e:#}");
        server.abort();
    }

    // #122, ZV-122-1: the memory limit the compile-time check uses is the one the bundled
    // systemd unit sets (lint.sh checks that the Compose daemon limit equals the unit's).
    #[test]
    fn the_memory_bound_is_the_bundled_unit_limit() {
        let unit = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/systemd/zenvoyd.service"),
        )
        .unwrap();
        let max: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("MemoryMax="))
            .collect();
        assert_eq!(max.len(), 1, "{max:?}");
        let (n, unit_suffix) = max[0].split_at(max[0].len() - 1);
        let mult = match unit_suffix {
            "K" => 1024,
            "M" => 1024 * 1024,
            "G" => GIB,
            other => panic!("MemoryMax suffix {other}"),
        };
        assert_eq!(n.parse::<u64>().unwrap() * mult, DEPLOYMENT_MEMORY_BYTES);
    }

    /// ZV-118-8: the SDKs' default, pinned (derivation in docs/API.md).
    #[test]
    fn the_agent_client_waits_1200_s_by_default() {
        assert_eq!(DEFAULT_AGENT_TIMEOUT, Duration::from_secs(1200));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_agent_client_gives_up_after_its_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SOCKET_FILE);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            // Reads the request and never answers, keeping the connection open.
            let mut held = Vec::new();
            loop {
                let (conn, _) = listener.accept().await.unwrap();
                let mut rd = BufReader::new(conn);
                let mut line = String::new();
                rd.read_line(&mut line).await.unwrap();
                held.push(rd);
            }
        });
        for (method, lost) in [("pay_and_fetch", true), ("status", false)] {
            let started = Instant::now();
            // The outer limit turns a missing client timeout into a failure, not a hung job.
            let e = timeout(
                Duration::from_secs(5),
                request(
                    &path,
                    &json!({"id": 1, "method": method}),
                    Duration::from_millis(200),
                ),
            )
            .await
            .expect("the client did not give up within 5 s")
            .unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(5));
            assert_eq!(
                format!("{e:#}").contains("a payment may have been made"),
                lost,
                "{e:#}"
            );
            assert_eq!(e.is::<LostAnswer>(), lost, "{e:#}");
        }
        server.abort();
    }
}
