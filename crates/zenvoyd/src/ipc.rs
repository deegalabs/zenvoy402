//! Local agent API (ADR-0011): newline-delimited JSON over a Unix domain socket (0600, in the
//! 0700 data dir) or, on Windows, a named pipe. No TCP listener. Responses never contain
//! secrets, caps, balances or operator-level error detail.
//!
//! Resource limits (#21, ADR-0017): concurrent connections are capped, each request line is
//! bounded in size, requests are rate-limited per connection and across all connections, and a
//! connection is closed when it goes `io_timeout` without a non-empty request or cannot take a
//! response within `io_timeout`. The limits are daemon constants ([`LIMITS`]); no agent-API
//! method reads or changes them (invariant 2).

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
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Semaphore,
    time::{timeout, timeout_at, Instant},
};
use tracing::{debug, info, warn};
use zenvoy_guard::{Guard, SpendIntent};
use zenvoy_x402::ZcashNetwork;

use crate::{
    flow::{parse_url, AgentError, Flow, HttpRequest},
    http::MerchantFetcher,
    service::WalletHandle,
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
};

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
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                return error_response(
                    Value::Null,
                    &AgentError::coarse("invalid_request", "request is not valid JSON"),
                )
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = match req.get("method").and_then(Value::as_str) {
            Some("pay_and_fetch") => self.pay_and_fetch(&params).await,
            Some("check") => self.check(&params),
            Some("status") => self.status().await,
            _ => Err(AgentError::coarse("invalid_request", "unknown method")),
        };
        match result {
            Ok(v) => json!({ "id": id, "ok": true, "result": v }),
            Err(e) => error_response(id, &e),
        }
    }

    async fn pay_and_fetch(&self, p: &Value) -> Result<Value, AgentError> {
        let url = p
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::coarse("invalid_request", "missing url"))?;
        let method = p
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_string();
        let mut headers = Vec::new();
        if let Some(map) = p.get("headers").and_then(Value::as_object) {
            for (k, v) in map {
                let v = v.as_str().ok_or_else(|| {
                    AgentError::coarse("invalid_request", "header values must be strings")
                })?;
                headers.push((k.clone(), v.to_string()));
            }
        }
        let body =
            match p.get("body_base64").and_then(Value::as_str) {
                Some(b) => Some(STANDARD.decode(b).map_err(|_| {
                    AgentError::coarse("invalid_request", "body_base64 is not base64")
                })?),
                None => None,
            };
        let out = self
            .flow
            .pay_and_fetch(HttpRequest {
                url: url.to_string(),
                method,
                headers,
                body,
            })
            .await?;
        Ok(json!({
            "status": out.status,
            "content_type": out.content_type,
            "body_base64": STANDARD.encode(&out.body),
            "payment": out.payment.map(|p| json!({
                "txid": p.txid, "amount_zats": p.amount_zats, "settlement_success": p.settlement_success,
            })),
        }))
    }

    /// Dry run for a payment a merchant has just asked for (a `402` seen by this daemon).
    fn check(&self, p: &Value) -> Result<Value, AgentError> {
        let url = p
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::coarse("invalid_request", "missing url"))?;
        let pay_to = p
            .get("pay_to")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::coarse("invalid_request", "missing pay_to"))?;
        let amount = p
            .get("amount_zats")
            .and_then(Value::as_u64)
            .ok_or_else(|| AgentError::coarse("invalid_request", "missing amount_zats"))?;
        let target = parse_url(url).map_err(|m| AgentError::coarse("invalid_request", m))?;
        let guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        Ok(check_verdict(
            &guard,
            &target,
            pay_to,
            amount,
            crate::unix_now(),
        ))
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
        AgentError {
            code,
            message: message.into(),
            txid: None,
        }
    }
}

/// The answer to `check`: the verdict a payment would get, but only for a payee and a price a
/// merchant has just asked for; `no_challenge` for anything else, alike for every host.
fn check_verdict(
    guard: &Guard,
    target: &crate::flow::UrlTarget,
    pay_to: &str,
    amount: u64,
    now: u64,
) -> Value {
    let intent = SpendIntent {
        https: target.https,
        host: &target.host,
        resource: &target.resource,
        pay_to,
        amount_zats: amount,
    };
    match guard.check_challenge(&intent, now) {
        Some(Ok(())) => json!({ "allowed": true }),
        Some(Err(d)) => json!({ "allowed": false, "code": d.code() }),
        None => json!({ "allowed": false, "code": "no_challenge" }),
    }
}

fn error_response(id: Value, e: &AgentError) -> Value {
    let mut err = json!({ "code": e.code, "message": e.message });
    if let Some(t) = &e.txid {
        err["txid"] = json!(t);
    }
    json!({ "id": id, "ok": false, "error": err })
}

/// Reads one line of at most `max` bytes; `Ok(None)` on EOF.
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
            return Err(anyhow!("request exceeds {max} bytes"));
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
) {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);
    let mut bucket = TokenBucket::new(limits.requests_per_second, limits.burst, Instant::now());
    // Only a handled, non-empty request moves this deadline; blank lines or a dripped partial
    // line cannot keep a connection (and its slot) alive.
    let mut idle_deadline = Instant::now() + limits.io_timeout;
    loop {
        let read = timeout_at(
            idle_deadline,
            read_bounded_line(&mut rd, limits.max_request_bytes),
        )
        .await;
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
                let _ = write_line(&mut wr, &resp, limits.io_timeout).await;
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

/// Admission control shared by the Unix-socket and named-pipe accept loops.
pub(crate) struct Gate<H> {
    handler: Arc<H>,
    connections: Arc<Semaphore>,
    refusals: Arc<Semaphore>,
    limits: Limits,
    shared: Arc<Shared>,
}

impl<H: Handler> Gate<H> {
    pub(crate) fn new(handler: Arc<H>, limits: Limits) -> Self {
        Gate {
            handler,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            refusals: Arc::new(Semaphore::new(limits.max_refusals_in_flight)),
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
                tokio::spawn(async move {
                    serve_connection(handler, stream, limits, shared).await;
                    drop(permit);
                });
            }
            Err(_) => {
                self.shared.warn("connection limit reached");
                let Ok(permit) = self.refusals.clone().try_acquire_owned() else {
                    return; // dropping the stream closes it without a reply
                };
                tokio::spawn(async move {
                    let mut stream = stream;
                    let resp = error_response(
                        Value::Null,
                        &AgentError::coarse("busy", "too many agent connections; retry shortly"),
                    );
                    if write_line(&mut stream, &resp, REFUSAL_WRITE_TIMEOUT).await {
                        let _ = timeout(REFUSAL_WRITE_TIMEOUT, stream.shutdown()).await;
                    }
                    drop(permit);
                });
            }
        }
    }
}

#[cfg(unix)]
pub async fn serve(api: Arc<Api>, endpoint: &Path, mode: u32) -> Result<()> {
    let listener = bind_unix(endpoint, mode)?;
    info!(socket = %endpoint.display(), mode = %format!("{mode:o}"), "agent API listening");
    accept_unix(listener, Gate::new(api, LIMITS)).await
}

/// Accept errors (e.g. EMFILE) are transient: back off and keep serving instead of stopping
/// the daemon.
#[cfg(unix)]
async fn accept_unix<H: Handler>(listener: tokio::net::UnixListener, gate: Gate<H>) -> Result<()> {
    loop {
        match listener.accept().await {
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
pub async fn serve(api: Arc<Api>, endpoint: &Path, _mode: u32) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let name = endpoint.to_string_lossy().to_string();
    // Only the first instance may fail the call: it proves no other process owns the name.
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&name)?;
    info!(pipe = %name, "agent API listening");
    let gate = Gate::new(api, LIMITS);
    loop {
        let connected = server.connect().await;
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

/// Client side (used by `zenvoyd agent …`): sends one request, returns the response.
pub async fn request(endpoint: &Path, req: &Value) -> Result<Value> {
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
    let (rd, mut wr) = tokio::io::split(stream);
    wr.write_all(format!("{req}\n").as_bytes()).await?;
    let mut rd = BufReader::new(rd);
    let mut line = String::new();
    rd.read_line(&mut line).await?;
    Ok(serde_json::from_str(&line)?)
}

#[cfg(test)]
mod tests {
    /// ZV-B5R-10: the status failure line carries a tag, not the wallet's text.
    #[test]
    fn the_status_unavailable_line_carries_no_wallet_values() {
        use crate::redact::test_logs::{start_logs, thread_logs};
        start_logs();
        crate::redact::reveal_on_this_thread(false);
        log_status_unavailable("InsufficientFunds { available: 7654321 }");
        let logs = thread_logs();
        assert!(logs.contains("status unavailable"), "{logs}");
        assert!(
            !logs.contains("7654321") && !logs.contains("Insufficient"),
            "{logs}"
        );
    }

    use super::*;

    const PAY_TO: &str = "utest1merchant";

    fn guard_with_cap(dir: &Path, cap: u64) -> Guard {
        let policy = zenvoy_guard::Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 1000000\ndaily_budget_zats = 5000000\nmax_payments_per_minute = 10\nmax_fee_zats = 10000\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = {cap}\n"),
            "testnet",
        )
        .unwrap();
        let ledger = zenvoy_guard::Ledger::create(
            &dir.join(zenvoy_guard::LEDGER_FILE),
            zenvoy_guard::LedgerKey::derive(&[5u8; 64]).unwrap(),
            1,
        )
        .unwrap();
        Guard::new(policy, ledger).with_observed_spends(vec![])
    }

    /// Bisects the largest amount `check` allows for a pinned payee (what the agent can learn
    /// without any challenge). `None` when the answers never change with the amount.
    fn bisect_cap(guard: &Guard) -> Option<u64> {
        let target = parse_url("https://api.example.com/x").unwrap();
        let allowed = |amount: u64| {
            check_verdict(guard, &target, PAY_TO, amount, 1_800_000_000)["allowed"] == true
        };
        if !allowed(1) || allowed(1_000_000) {
            return None;
        }
        let (mut lo, mut hi) = (1u64, 1_000_000u64);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if allowed(mid) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Some(lo)
    }

    #[test]
    fn check_does_not_reveal_the_price_cap_without_a_challenge() {
        let dir = tempfile::tempdir().unwrap();
        let guard = guard_with_cap(dir.path(), 54_321);
        assert_eq!(bisect_cap(&guard), None);
    }

    #[test]
    fn check_answers_alike_for_unlisted_hosts_and_unseen_amounts() {
        let dir = tempfile::tempdir().unwrap();
        let guard = guard_with_cap(dir.path(), 54_321);
        let unlisted = parse_url("https://nobody.example.net/x").unwrap();
        let listed = parse_url("https://api.example.com/x").unwrap();
        let a = check_verdict(&guard, &unlisted, PAY_TO, 5, 1_800_000_000);
        let b = check_verdict(&guard, &listed, "utest1elsewhere", 9_999_999, 1_800_000_000);
        assert_eq!(a, b);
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
                "network",
                "paused",
                "spendable_notes",
                "synced"
            ]
        );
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
            request(path, &json!({"method": "status"})),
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
}
