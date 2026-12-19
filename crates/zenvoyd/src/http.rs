//! Merchant fetchers used by `pay_and_fetch`: https only, no redirects, bounded time and size,
//! over clearnet or Tor (ADR-0013).

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;

use crate::flow::{is_bodyless, FetchError, Fetcher, HttpRequest, HttpResponse};
use crate::merchant_addr::{self, AddressPolicy};

/// The most a merchant response body may hold, set by the operator with `zenvoyd run
/// --max-response-bytes` (#122) and never by the agent: the agent API has no command that reads
/// or changes it (the value is not confidential, only out of the agent's reach). Bounded on
/// both sides so a setting cannot disable the limit: below 64 KiB a typical paid answer would
/// not fit; the 32 MiB maximum keeps 16 connections, each holding its answer, inside the bundled
/// memory limit with margin (`ipc::DEPLOYMENT_MEMORY_BYTES`, checked at compile time) and the
/// answer line inside the agent clients' line limit (`ipc::MAX_ANSWER_BYTES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseLimit(usize);

impl ResponseLimit {
    /// The smallest accepted setting: 64 KiB.
    pub const MIN_BYTES: u64 = 64 * 1024;
    /// The largest accepted setting: 32 MiB.
    pub const MAX_BYTES: u64 = 32 * 1024 * 1024;
    /// The accepted range, inclusive: `MIN_BYTES..=MAX_BYTES`.
    pub const BOUNDS: (u64, u64) = (Self::MIN_BYTES, Self::MAX_BYTES);
    /// The default: 10 MiB, the fixed limit before #122.
    pub const DEFAULT_BYTES: u64 = 10 * 1024 * 1024;
    /// The default limit.
    pub const DEFAULT: ResponseLimit = ResponseLimit(Self::DEFAULT_BYTES as usize);

    /// The limit of `bytes`, or `None` outside `MIN_BYTES..=MAX_BYTES` (fail closed: no
    /// setting means "unlimited").
    pub fn new(bytes: u64) -> Option<Self> {
        if !(Self::MIN_BYTES..=Self::MAX_BYTES).contains(&bytes) {
            return None;
        }
        usize::try_from(bytes).ok().map(ResponseLimit)
    }

    /// The limit in bytes: a body of exactly this size is delivered, one byte more is not.
    pub fn bytes(self) -> usize {
        self.0
    }
}

impl Default for ResponseLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The parser of `zenvoyd run --max-response-bytes`: whole bytes within the limit's bounds.
fn response_limit_parser() -> clap::builder::RangedU64ValueParser<u64> {
    crate::u64_within(ResponseLimit::BOUNDS)
}

/// `zenvoyd run --max-response-bytes`, flattened into the `run` command. The merchant fetcher is
/// built from it ([`ResponseLimitArg::fetcher`]), so the value parsed is the value the fetchers
/// use, with no hand-off in between that a test would not see (#122).
#[derive(clap::Args, Debug, Clone, Copy)]
pub struct ResponseLimitArg {
    /// Largest merchant response body delivered to the agent, in bytes: 65536 (64 KiB) to
    /// 33554432 (32 MiB), default 10485760 (10 MiB). A larger answer is `response_too_large`.
    /// Operator setting only; the largest value fits the bundled 3 GiB memory limit with margin
    /// for 16 agent connections (#122). The fetch time limits do not grow with it (#144): at
    /// 10 MiB a merchant must send at least 2.8 Mbit/s clearnet, 1.4 over Tor; at 32 MiB, 9.0
    /// and 4.5 (the whole clearnet fetch has 30 s, the Tor body 60 s).
    #[arg(long, default_value_t = ResponseLimit::DEFAULT_BYTES, value_parser = response_limit_parser())]
    pub max_response_bytes: u64,
}

impl ResponseLimitArg {
    /// The limit, checked again (the parser already bounds it): no path builds an unbounded one.
    pub fn limit(&self) -> anyhow::Result<ResponseLimit> {
        ResponseLimit::new(self.max_response_bytes).ok_or_else(|| {
            anyhow::anyhow!("--max-response-bytes must be 65536 (64 KiB) to 33554432 (32 MiB)")
        })
    }

    /// The merchant fetcher over `transport`, with this limit.
    pub fn fetcher(&self, transport: MerchantTransport) -> anyhow::Result<MerchantFetcher> {
        Ok(MerchantFetcher::new(transport, self.limit()?))
    }
}
/// Clearnet merchant fetch: time to connect (TCP and TLS).
pub const CLEARNET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Clearnet merchant fetch: the whole request, connect and headers and body (reqwest's
/// `timeout`). It does not grow with the response limit (#144, ADR-0029 amendment 2026-11-23):
/// the per-step limits are what docs/API.md "How long a call can take" adds up.
pub const CLEARNET_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Tor merchant fetch: time to read the response body once its headers arrived. Not set here:
/// it is `zcash_client_backend` 0.26 `tor::Timeouts::default()`'s `response_body`, which the
/// Tor client is created with; a test fails if the crate's value differs from this one. Only
/// the tests read it (the help text and the docs quote it), hence test-only.
#[cfg(test)]
pub const TOR_RESPONSE_BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// The only request headers an agent may pass to a merchant (case-insensitive); everything else
/// is dropped. A merchant API needs these; the rest identifies or fingerprints the agent's stack
/// (ADR-0013 amendment, 2026-11-13). The agent's `user-agent`, `cookie`, `referer`, `origin`, `from`, `via`,
/// `x-forwarded-*`, hop-by-hop headers and the payment headers are deliberately absent.
const FORWARDED_REQUEST_HEADERS: &[&str] = &[
    // Content negotiation the API may require; a fixed `*/*` is sent when the agent gives none.
    "accept",
    // Language of the response body; only sent if the agent asks for it.
    "accept-language",
    // Describes the request body; without it POST bodies are ambiguous to the merchant.
    "content-type",
    // Credentials the merchant API itself issued to this agent (not an identifier we invent).
    "authorization",
];
/// Headers the daemon's own payment flow adds to a request (`flow.rs` adds `PAYMENT-SIGNATURE`
/// on the paid retry and nothing else). They are not agent-settable: the flow strips the agent's
/// copies before the request reaches a fetcher, so whatever arrives here is the daemon's. A typed
/// field on `HttpRequest` would make that structural; it waits for `flow.rs` to be free (#37).
const DAEMON_OWNED_HEADERS: &[&str] = &["payment-signature"];
/// The same on clearnet and Tor, never agent-settable. No product name and no version, and not a
/// browser string either (the TLS fingerprint would contradict it). Still distinctive as a
/// literal; it narrows nothing to a release, but it is not a common value.
const USER_AGENT: &str = "http-client";
const DEFAULT_ACCEPT: &str = "*/*";
const MAX_HEADER_VALUE_BYTES: usize = 2048;
/// Cap on the daemon-owned `PAYMENT-SIGNATURE`: the largest proof the x402 client will send.
/// `select_option` refuses, before anything is paid, an option whose proof would exceed it, using
/// the same function that builds the real proof, so a proof that reaches this check always fits.
/// The cap stays as the fail-closed backstop. The tests tie the two together.
const MAX_DAEMON_HEADER_VALUE_BYTES: usize = zenvoy_x402::MAX_PAYMENT_PROOF_BYTES;

/// Visible ASCII plus space and tab; no CR, LF, NUL, DEL or non-ASCII; not empty; at most `max`.
fn header_value_ok(v: &str, max: usize) -> bool {
    !v.is_empty() && v.len() <= max && v.bytes().all(|c| c == b'\t' || (0x20..=0x7e).contains(&c))
}

/// The one rule for both fetchers, in this order: the fixed `user-agent`; the daemon-owned
/// headers (exactly one of each, more than one is an error; an invalid value is an error, never a silent
/// drop, because paying and then presenting no proof is the failure to avoid); the agent's
/// allowlisted headers (the first valid occurrence of each name is sent, a bad value drops only
/// that occurrence); `accept: */*` when the agent gave none. Nothing else reaches the merchant
/// from the agent; `plan_request` adds the framing (`content-length`) and the HTTP stack the
/// `host` of the URL.
fn outgoing_headers(headers: &[(String, String)]) -> Result<Vec<(&'static str, String)>, String> {
    let mut out: Vec<(&'static str, String)> = vec![("user-agent", USER_AGENT.to_string())];
    for name in DAEMON_OWNED_HEADERS {
        let mut copies = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
        if let Some((_, v)) = copies.next() {
            if copies.next().is_some() {
                // The flow adds exactly one; a second means the agent's copy got past its strip.
                return Err(format!("more than one {name} header; request not sent"));
            }
            if !header_value_ok(v, MAX_DAEMON_HEADER_VALUE_BYTES) {
                return Err(format!("invalid {name} header value; request not sent"));
            }
            out.push((name, v.clone()));
        }
    }
    for (k, v) in headers {
        let Some(name) = FORWARDED_REQUEST_HEADERS
            .iter()
            .find(|a| k.eq_ignore_ascii_case(a))
        else {
            continue;
        };
        if !header_value_ok(v, MAX_HEADER_VALUE_BYTES) || out.iter().any(|(n, _)| n == name) {
            continue;
        }
        out.push((name, v.clone()));
    }
    if !out.iter().any(|(n, _)| *n == "accept") {
        out.push(("accept", DEFAULT_ACCEPT.to_string()));
    }
    Ok(out)
}

/// The body both fetchers send, by one rule (#108): none for GET or HEAD (a non-empty one is an
/// error, never dropped, so what is sent is what the pending key describes; the flow refuses it
/// earlier with `invalid_request`), the given bytes for any other method.
fn request_body(req: &HttpRequest) -> Result<Option<&[u8]>, String> {
    let body = req.body.as_deref();
    if is_bodyless(&req.method) {
        if body.is_some_and(|b| !b.is_empty()) {
            return Err("a GET or HEAD request cannot carry a body; request not sent".into());
        }
        return Ok(None);
    }
    Ok(body)
}

/// Whether a method defines a meaning for a request body (RFC 9110 section 9.3): POST, PUT and
/// PATCH, in any case.
fn carries_body(method: &str) -> bool {
    ["POST", "PUT", "PATCH"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
}

/// The `content-length` both fetchers send, by one rule (#123): always for a method that carries
/// a body, `0` when the body is absent or empty, as RFC 9110 section 8.6 has a user agent do;
/// for any other method only when there are body bytes (never for GET or HEAD, whose bodies
/// `request_body` refuses). Set explicitly so the framing does not depend on how either HTTP
/// stack frames an empty body.
fn content_length(method: &str, body: Option<&[u8]>) -> Option<usize> {
    let len = body.map_or(0, <[u8]>::len);
    (carries_body(method) || len > 0).then_some(len)
}

/// What a fetcher puts on the wire besides the URL: the method, the headers in order and the
/// body bytes (`None` when there are none). Both fetchers send exactly this (#123).
#[derive(Debug, PartialEq, Eq)]
struct PlannedRequest<'a> {
    method: hyper::Method,
    headers: Vec<(&'static str, String)>,
    body: Option<&'a [u8]>,
}

/// The one plan for both fetchers: the methods the daemon fetches, the body by `request_body`,
/// the headers by `outgoing_headers` plus the framing by `content_length`. An empty body is
/// sent as no body bytes. The Tor path narrows the methods further (`plan_tor_request`).
fn plan_request(req: &HttpRequest) -> Result<PlannedRequest<'_>, String> {
    // The guard's list (#200): a policy's `methods` and the fetchers name the same methods.
    let upper = req.method.to_ascii_uppercase();
    let method = zenvoy_guard::FETCH_METHODS
        .contains(&upper.as_str())
        .then(|| hyper::Method::from_bytes(upper.as_bytes()).ok())
        .flatten()
        .ok_or_else(|| format!("method {upper} not supported"))?;
    let body = request_body(req)?;
    let mut headers = outgoing_headers(&req.headers)?;
    if let Some(len) = content_length(method.as_str(), body) {
        headers.push(("content-length", len.to_string()));
    }
    Ok(PlannedRequest {
        method,
        headers,
        body: body.filter(|b| !b.is_empty()),
    })
}

pub struct HttpsFetcher {
    client: reqwest::Client,
}

impl HttpsFetcher {
    /// `extra_root_ca`: optional PEM file with an additional trusted root (operator-only, for
    /// private merchants or the demo merchant). Public web PKI roots stay trusted.
    /// `addresses`: which domains may resolve to non-public addresses (ADR-0034).
    pub fn new(
        extra_root_ca: Option<&std::path::Path>,
        addresses: AddressPolicy,
    ) -> anyhow::Result<Self> {
        Self::with_lookup(extra_root_ca, addresses, merchant_addr::system_lookup())
    }

    /// Like `new`, with the name lookup given (tests answer with fixed addresses).
    pub fn with_lookup(
        extra_root_ca: Option<&std::path::Path>,
        addresses: AddressPolicy,
        lookup: merchant_addr::Lookup,
    ) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CLEARNET_CONNECT_TIMEOUT)
            .timeout(CLEARNET_FETCH_TIMEOUT)
            // No proxy from the environment: a proxy would be the address connected to and
            // would resolve the merchant's name itself, outside the address check (ADR-0034).
            .no_proxy()
            // The only resolver: every connection's addresses come from it, checked (ADR-0034).
            .dns_resolver(Arc::new(merchant_addr::CheckedResolver {
                policy: Arc::new(addresses),
                lookup,
            }));
        if let Some(path) = extra_root_ca {
            let pem = std::fs::read(path)?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
            tracing::warn!(ca = %path.display(), "trusting an additional root CA (operator setting)");
        }
        Ok(Self {
            client: builder.build()?,
        })
    }
}

/// Whether a client error was the merchant address policy's refusal.
fn is_address_refusal(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if err.is::<merchant_addr::AddressRefused>() {
            return true;
        }
        cur = err.source();
    }
    false
}

/// A fetcher that reads at most `limit` bytes of a response body. Only [`MerchantFetcher`] calls
/// it, with its one limit, for both transports.
#[async_trait]
trait LimitedFetcher: Send + Sync {
    async fn fetch_limited(
        &self,
        req: &HttpRequest,
        limit: ResponseLimit,
    ) -> Result<HttpResponse, FetchError>;
}

#[async_trait]
impl LimitedFetcher for HttpsFetcher {
    async fn fetch_limited(
        &self,
        req: &HttpRequest,
        limit: ResponseLimit,
    ) -> Result<HttpResponse, FetchError> {
        let plan = plan_request(req)?;
        // An address literal is connected to without the resolver, so it is checked here, by
        // the same rule (the guard already refuses literals; this keeps the fetcher closed on
        // its own).
        let url = reqwest::Url::parse(&req.url).map_err(|_| "invalid URL".to_string())?;
        if let Some(host) = url.host_str() {
            AddressPolicy::check_literal(host).map_err(|_| FetchError::AddressRefused)?;
        }
        let mut builder = self.client.request(plan.method, url);
        for (k, v) in plan.headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = plan.body {
            builder = builder.body(body.to_vec());
        }
        let mut resp = builder.send().await.map_err(|e| {
            if is_address_refusal(&e) {
                FetchError::AddressRefused
            } else {
                FetchError::Failed(e.to_string())
            }
        })?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_string(), v.to_string()))
            })
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            if body.len() + chunk.len() > limit.bytes() {
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Merchant hosts with a remembered isolated Tor circuit; beyond this the map is reset.
const MAX_CIRCUIT_HOSTS: usize = 256;

/// Adds the already-validated planned headers to a hyper request builder (Tor path).
fn apply_headers(
    mut b: hyper::http::request::Builder,
    headers: &[(&'static str, String)],
) -> hyper::http::request::Builder {
    for (k, v) in headers {
        b = b.header(*k, v.as_str());
    }
    b
}

/// The merchant transport selected at startup: clearnet HTTPS or Tor (ADR-0013).
pub enum MerchantTransport {
    Direct(HttpsFetcher),
    Tor(TorFetcher),
}

/// The merchant-side fetcher: a transport and the operator's response limit (#122). The limit
/// is held here once and handed to whichever transport fetches, by one call.
pub struct MerchantFetcher {
    transport: MerchantTransport,
    limit: ResponseLimit,
}

impl MerchantFetcher {
    /// Private: outside this module a fetcher is built only by [`ResponseLimitArg::fetcher`],
    /// so `run` cannot build one with another limit than the flag's.
    fn new(transport: MerchantTransport, limit: ResponseLimit) -> Self {
        Self { transport, limit }
    }
}

#[async_trait]
impl Fetcher for MerchantFetcher {
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
        let transport: &dyn LimitedFetcher = match &self.transport {
            MerchantTransport::Direct(f) => f,
            MerchantTransport::Tor(f) => f,
        };
        transport.fetch_limited(req, self.limit).await
    }
}

/// One isolated client per merchant host, so merchants cannot be linked to each other (or to
/// lightwalletd) by circuit. Bounded: the map is cleared when it would exceed `cap` hosts.
struct CircuitMap<C: Clone> {
    cap: usize,
    clients: std::sync::Mutex<std::collections::HashMap<String, C>>,
}

impl<C: Clone> CircuitMap<C> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            clients: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn get(&self, host: &str, isolate: impl FnOnce() -> C) -> C {
        let host = host.to_ascii_lowercase();
        let mut map = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&host) && map.len() >= self.cap {
            map.clear();
        }
        map.entry(host).or_insert_with(isolate).clone()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TorMethod {
    Get,
    Post,
}

/// A request validated for the Tor path: where it goes and what `plan_request` says to send.
#[derive(Debug)]
struct TorPlan<'a> {
    uri: hyper::Uri,
    host: String,
    method: TorMethod,
    planned: PlannedRequest<'a>,
}

/// Validates a request before any Tor traffic: https only, GET/POST only, a host present, and
/// the clearnet plan (`plan_request`: body rule, headers, framing), so both paths send the same.
fn plan_tor_request(req: &HttpRequest) -> Result<TorPlan<'_>, String> {
    let planned = plan_request(req)?;
    let (uri, host) = crate::wire::tor_target(&req.url)?;
    let method = match planned.method {
        hyper::Method::GET => TorMethod::Get,
        hyper::Method::POST => TorMethod::Post,
        ref other => {
            return Err(format!(
                "method {other} is not supported over Tor (GET and POST only)"
            ))
        }
    };
    Ok(TorPlan {
        uri,
        host,
        method,
        planned,
    })
}

/// What the Tor path hands the Tor client besides the URL: the step that puts the planned
/// headers on the request, and the body of a POST (the planned bytes, empty when there are
/// none). `TorFetcher::fetch` takes both from here and adds nothing, and so does the wire test,
/// so the test encodes what the fetcher sends (#123).
fn tor_request_parts(
    planned: PlannedRequest<'_>,
) -> (
    impl Fn(hyper::http::request::Builder) -> hyper::http::request::Builder,
    http_body_util::Full<hyper::body::Bytes>,
) {
    let body = http_body_util::Full::new(hyper::body::Bytes::copy_from_slice(
        planned.body.unwrap_or_default(),
    ));
    let headers = planned.headers;
    (move |b| apply_headers(b, &headers), body)
}

/// A response body read over Tor: whole, or over the limit (reading stopped there).
/// A value rather than an error, so the flow can tell it from a failure (#116).
#[derive(Debug, PartialEq, Eq)]
enum Capped {
    Body(Vec<u8>),
    TooLarge,
}

/// Reads a response body, stopping once it would hold more than `limit` bytes.
async fn read_capped(
    mut body: hyper::body::Incoming,
    limit: ResponseLimit,
) -> Result<Capped, zcash_client_backend::tor::Error> {
    use http_body_util::BodyExt;
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(std::io::Error::other)?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > limit.bytes() {
                return Ok(Capped::TooLarge);
            }
            out.extend_from_slice(data);
        }
    }
    Ok(Capped::Body(out))
}

/// Fetches merchant URLs over Tor: https only, GET/POST only, no redirects, no retries, the
/// operator's response limit (#122), Arti timeouts (30 s connect, 60 s headers, 60 s body).
/// Never falls back to clearnet.
pub struct TorFetcher {
    tor: zcash_client_backend::tor::Client,
    circuits: CircuitMap<zcash_client_backend::tor::Client>,
}

impl TorFetcher {
    pub fn new(tor: zcash_client_backend::tor::Client) -> Self {
        Self {
            tor,
            circuits: CircuitMap::new(MAX_CIRCUIT_HOSTS),
        }
    }
}

#[async_trait]
impl LimitedFetcher for TorFetcher {
    async fn fetch_limited(
        &self,
        req: &HttpRequest,
        limit: ResponseLimit,
    ) -> Result<HttpResponse, FetchError> {
        let TorPlan {
            uri,
            host,
            method,
            planned,
        } = plan_tor_request(req)?;
        let (set_headers, body) = tor_request_parts(planned);
        let client = self.circuits.get(&host, || self.tor.isolated_client());
        let read = move |b| read_capped(b, limit);
        let resp = match method {
            TorMethod::Get => client.http_get(uri, set_headers, read, 0, |_| None).await,
            TorMethod::Post => {
                client
                    .http_post(uri, set_headers, body, read, 0, |_| None)
                    .await
            }
        }
        .map_err(|e| FetchError::Failed(format!("tor: {e}")))?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_string(), v.to_string()))
            })
            .collect();
        match resp.into_body() {
            Capped::Body(body) => Ok(HttpResponse {
                status,
                headers,
                body,
            }),
            Capped::TooLarge => Err(FetchError::TooLarge),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::Payer;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The default limit, which the tests written before #122 were written against.
    const MAX_BODY_BYTES: usize = ResponseLimit::DEFAULT_BYTES as usize;

    /// Local TLS server (test CA) that answers every request with `response`.
    async fn tls_server(
        response: &'static [u8],
    ) -> (tempfile::TempDir, u16, tokio::task::JoinHandle<()>) {
        let (dir, port, task, _) = tls_server_capture(response).await;
        (dir, port, task)
    }

    /// Raw bytes of every request the test server received, oldest first.
    type Captured = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    fn last(cap: &Captured) -> Vec<u8> {
        cap.lock().unwrap().last().cloned().unwrap_or_default()
    }

    /// Like `tls_server`, and also records the raw bytes of each request it received.
    async fn tls_server_capture(
        response: &'static [u8],
    ) -> (
        tempfile::TempDir,
        u16,
        tokio::task::JoinHandle<()>,
        Captured,
    ) {
        tls_server_dyn(Arc::new(move |_| response.to_vec())).await
    }

    type Responder = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

    /// Reads one whole request: headers up to the blank line, then `content-length` body bytes.
    async fn read_request<S: AsyncReadExt + Unpin>(tls: &mut S) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = tls.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return buf;
            }
            buf.extend_from_slice(&chunk[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let want = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + want {
                return buf;
            }
        }
    }

    /// TLS test server whose answer is computed from the raw request bytes.
    async fn tls_server_dyn(
        respond: Responder,
    ) -> (
        tempfile::TempDir,
        u16,
        tokio::task::JoinHandle<()>,
        Captured,
    ) {
        let (dir, port, task, cap, _) = tls_server_full("127.0.0.1:0", respond).await;
        (dir, port, task, cap)
    }

    /// TCP connections a test server accepted, counted before any TLS byte.
    type Conns = Arc<std::sync::atomic::AtomicUsize>;

    /// Like `tls_server_dyn`, bound to `bind`, also counting every accepted TCP connection. Its
    /// certificate is valid for `localhost` and `api.example.com`.
    async fn tls_server_full(
        bind: &str,
        respond: Responder,
    ) -> (
        tempfile::TempDir,
        u16,
        tokio::task::JoinHandle<()>,
        Captured,
        Conns,
    ) {
        let (dir, port, task, cap, conns, _) =
            tls_server_with(bind, respond, Arc::new(crate::tls::product_provider())).await;
        (dir, port, task, cap, conns)
    }

    /// Key-exchange groups the test server negotiated, one per handshake, oldest first.
    type Groups = Arc<std::sync::Mutex<Vec<Option<rustls::NamedGroup>>>>;

    /// `tls_server_full` on the given server provider, passed explicitly (never installed), also
    /// recording the key-exchange group of each handshake as the server saw it (ADR-0040).
    async fn tls_server_with(
        bind: &str,
        respond: Responder,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (
        tempfile::TempDir,
        u16,
        tokio::task::JoinHandle<()>,
        Captured,
        Conns,
        Groups,
    ) {
        // The client side (reqwest) takes the process default.
        crate::tls::ensure_test_provider();
        let conns: Conns = Arc::default();
        let accepted = conns.clone();
        let captured: Captured = Arc::default();
        let cap = captured.clone();
        let groups: Groups = Arc::default();
        let seen = groups.clone();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf_params = rcgen::CertificateParams::new(vec![
            "localhost".to_string(),
            "api.example.com".to_string(),
        ])
        .unwrap();
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), ca_cert.pem()).unwrap();

        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let group = tls.get_ref().1.negotiated_key_exchange_group();
                    if let Ok(mut g) = seen.lock() {
                        g.push(group.map(|k| k.name()));
                    }
                    let req = read_request(&mut tls).await;
                    let response = respond(&req);
                    if let Ok(mut g) = cap.lock() {
                        g.push(req);
                    }
                    let _ = tls.write_all(&response).await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        (dir, port, task, captured, conns, groups)
    }

    /// The address policy of the local test merchant: the policy key set for `localhost`,
    /// the name the local test server's certificate is for (#73: tests set the key, the rule
    /// is not weakened).
    fn local_addresses() -> AddressPolicy {
        AddressPolicy::from_policy(
            &zenvoy_guard::Policy::from_toml(
                "network = \"testnet\"\nmax_per_call_zats = 10\ndaily_budget_zats = 100\n\
                 max_payments_per_minute = 1\nmax_fee_zats = 10\n\
                 [domains.\"localhost\"]\npay_to = \"utest1a\"\nmax_price_zats = 5\n\
                 allow_private_addresses = true\n",
                "testnet",
            )
            .unwrap(),
        )
    }

    /// A clearnet fetcher trusting the local test CA, with the key set for `localhost`.
    fn local_fetcher(dir: &tempfile::TempDir) -> MerchantFetcher {
        local_fetcher_with(dir, ResponseLimit::DEFAULT)
    }

    /// `local_fetcher` with the response limit given.
    fn local_fetcher_with(dir: &tempfile::TempDir, limit: ResponseLimit) -> MerchantFetcher {
        MerchantFetcher::new(
            MerchantTransport::Direct(
                HttpsFetcher::new(Some(&dir.path().join("ca.pem")), local_addresses()).unwrap(),
            ),
            limit,
        )
    }

    /// The clearnet transport as the daemon uses it, with the default limit.
    fn direct(f: HttpsFetcher) -> MerchantFetcher {
        MerchantFetcher::new(MerchantTransport::Direct(f), ResponseLimit::DEFAULT)
    }

    fn get(url: String) -> HttpRequest {
        HttpRequest {
            url,
            method: "GET".into(),
            headers: vec![],
            body: None,
        }
    }

    #[tokio::test]
    async fn the_merchant_client_negotiates_the_hybrid_group_when_offered() {
        let ok: Responder = Arc::new(|_| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        });
        // A server on the product provider (aws-lc-rs, X25519MLKEM768 offered).
        let (dir, port, task, _, _, groups) = tls_server_with(
            "127.0.0.1:0",
            ok.clone(),
            Arc::new(crate::tls::product_provider()),
        )
        .await;
        let resp = local_fetcher(&dir)
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            groups.lock().unwrap().as_slice(),
            [Some(rustls::NamedGroup::X25519MLKEM768)]
        );
        task.abort();

        // A ring-only server: no ML-KEM, so the client falls back to X25519 with no error.
        let (dir, port, task, _, _, groups) = tls_server_with(
            "127.0.0.1:0",
            ok,
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .await;
        let resp = local_fetcher(&dir)
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            groups.lock().unwrap().as_slice(),
            [Some(rustls::NamedGroup::X25519)]
        );
        task.abort();
    }

    #[tokio::test]
    async fn redirects_are_returned_not_followed() {
        let (dir, port, task) = tls_server(
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let fetcher = local_fetcher(&dir);
        let resp = fetcher
            .fetch(&get(format!("https://localhost:{port}/paid")))
            .await
            .unwrap();
        assert_eq!(resp.status, 302);
        assert_eq!(resp.header("location"), Some("https://evil.example/steal"));
        task.abort();
    }

    // #73: a name that the system resolver answers with loopback (`localhost`: 127.0.0.1 and,
    // where configured, ::1) gets no TCP connection when the policy does not allow private
    // addresses for it. The local listener sees nothing.
    #[tokio::test]
    async fn a_name_resolving_to_loopback_gets_no_connection_through_the_system_resolver() {
        let (dir, port, task, cap, conns) =
            tls_server_full("127.0.0.1:0", Arc::new(|_| OK.to_vec())).await;
        let fetcher = direct(
            HttpsFetcher::new(Some(&dir.path().join("ca.pem")), AddressPolicy::strict()).unwrap(),
        );
        let err = fetcher
            .fetch(&get(format!("https://localhost:{port}/x")))
            .await
            .unwrap_err();
        task.abort();
        assert_eq!(
            conns.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the listener saw a connection"
        );
        assert!(cap.lock().unwrap().is_empty(), "the listener saw a request");
        assert!(matches!(err, FetchError::AddressRefused), "{err}");
    }

    #[tokio::test]
    async fn untrusted_certificates_are_refused_without_the_extra_ca() {
        let (_dir, port, task) =
            tls_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        let fetcher = direct(HttpsFetcher::new(None, local_addresses()).unwrap());
        assert!(fetcher
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .is_err());
        task.abort();
    }

    #[tokio::test]
    async fn plain_http_is_refused_by_the_client() {
        let fetcher = direct(HttpsFetcher::new(None, local_addresses()).unwrap());
        assert!(fetcher
            .fetch(&get("http://127.0.0.1:9/".into()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        // Declares and sends just over 10 MiB.
        let (dir, port, task) = tls_server(oversized_ok()).await;
        let fetcher = local_fetcher(&dir);
        let err = fetcher
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .unwrap_err();
        assert_eq!(err, FetchError::TooLarge, "{err}");
        task.abort();
    }

    /// A 200 that declares and sends one byte over the fetchers' limit.
    fn oversized_ok() -> &'static [u8] {
        static BIG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        BIG.get_or_init(|| {
            let n = MAX_BODY_BYTES + 1;
            let mut v =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
                    .into_bytes();
            v.extend(std::iter::repeat_n(b'a', n));
            v
        })
    }

    // #116: a paid response over the 10 MiB limit, through the real clearnet fetcher, is
    // `response_too_large` with the txid, not retryable and for the operator, never a
    // retryable `fetch_failed` saying the merchant could not be reached. Paid once.
    #[tokio::test]
    async fn an_oversized_paid_response_is_a_clear_non_retryable_error_with_the_txid() {
        let ch = challenge_header();
        let responder: Responder = Arc::new(move |req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_ascii_lowercase();
            if text.contains("\r\npayment-signature:") {
                oversized_ok().to_vec()
            } else {
                format!("HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {ch}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
            }
        });
        let (out, calls, _cap) = paid_flow_with_responder(vec![], responder).await;
        let err = out.unwrap_err();
        assert_eq!(err.code, "response_too_large");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert!(!err.contract.retryable, "a retry meets the same limit");
        assert!(err.contract.owner_action);
        assert!(
            err.message.contains("response size limit"),
            "{}",
            err.message
        );
        assert!(
            !err.message.contains("could not be reached"),
            "{}",
            err.message
        );
        assert_eq!(calls, 1);
    }

    // #116: the same limit on the first, unpaid answer: the same code, no txid, nothing paid by
    // this call.
    #[tokio::test]
    async fn an_oversized_unpaid_response_is_response_too_large_and_pays_nothing() {
        let responder: Responder = Arc::new(|_: &[u8]| oversized_ok().to_vec());
        let (out, calls, _cap) = paid_flow_with_responder(vec![], responder).await;
        let err = out.unwrap_err();
        assert_eq!(err.code, "response_too_large");
        assert_eq!(err.message, crate::flow::TOO_LARGE_UNPAID);
        assert_eq!(err.txid, None);
        assert!(!err.contract.retryable && err.contract.owner_action);
        assert_eq!(calls, 0);
    }

    // #116: the clearnet reader stops at the limit instead of reading the whole body. The
    // server declares three times the limit, sends one byte over it and closes: a reader that
    // stops at the limit says TooLarge; one that reads to the end meets a broken body.
    #[tokio::test]
    async fn the_clearnet_reader_stops_at_the_limit() {
        let responder: Responder = Arc::new(|_: &[u8]| {
            let mut v = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                3 * MAX_BODY_BYTES
            )
            .into_bytes();
            v.extend(std::iter::repeat_n(b'a', MAX_BODY_BYTES + 1));
            v
        });
        let (dir, port, task, _cap) = tls_server_dyn(responder).await;
        let fetcher = local_fetcher(&dir);
        let err = fetcher
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .unwrap_err();
        assert_eq!(err, FetchError::TooLarge, "{err}");
        task.abort();
    }

    /// hyper's I/O traits over a tokio stream, for the tests only.
    struct Io<T>(T);

    impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for Io<T> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut tmp = [0u8; 16 * 1024];
            let cap = tmp.len().min(buf.remaining());
            let mut rb = tokio::io::ReadBuf::new(&mut tmp[..cap]);
            match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut rb) {
                std::task::Poll::Ready(Ok(())) => {
                    buf.put_slice(rb.filled());
                    std::task::Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for Io<T> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// The body of a response a local peer sends over an in-memory stream: `declared` in
    /// `content-length`, `sent` bytes written, then the stream is left open. The sender is
    /// returned so the connection outlives the call.
    async fn incoming(
        declared: usize,
        sent: usize,
    ) -> (
        hyper::body::Incoming,
        hyper::client::conn::http1::SendRequest<http_body_util::Empty<hyper::body::Bytes>>,
    ) {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut head = [0u8; 1024];
            let _ = server.read(&mut head).await;
            let _ = server
                .write_all(
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {declared}\r\n\r\n").as_bytes(),
                )
                .await;
            let chunk = vec![b'a'; 64 * 1024];
            let mut left = sent;
            while left > 0 {
                let n = left.min(chunk.len());
                if server.write_all(&chunk[..n]).await.is_err() {
                    return;
                }
                left -= n;
            }
            std::future::pending::<()>().await;
        });
        let (mut sender, conn) = hyper::client::conn::http1::handshake(Io(client))
            .await
            .unwrap();
        tokio::spawn(conn);
        let req = hyper::Request::builder()
            .uri("/")
            .header("host", "merchant.test")
            .body(http_body_util::Empty::<hyper::body::Bytes>::new())
            .unwrap();
        let body = sender.send_request(req).await.unwrap().into_body();
        (body, sender)
    }

    // #116: the Tor body reader, without a Tor circuit. The peer declares three times the
    // limit, sends one byte over it and stalls: a reader that stops at the limit answers at
    // once; one that reads on never does. A body of exactly the limit is returned whole.
    #[tokio::test]
    async fn the_tor_reader_stops_at_the_limit() {
        let (body, _keep) = incoming(3 * MAX_BODY_BYTES, MAX_BODY_BYTES + 1).await;
        let got = tokio::time::timeout(
            Duration::from_secs(20),
            read_capped(body, ResponseLimit::DEFAULT),
        )
        .await
        .expect("the reader went on past the limit");
        assert!(matches!(got, Ok(Capped::TooLarge)));
        let (body, _keep) = incoming(MAX_BODY_BYTES, MAX_BODY_BYTES).await;
        let got = tokio::time::timeout(
            Duration::from_secs(20),
            read_capped(body, ResponseLimit::DEFAULT),
        )
        .await
        .expect("a body at the limit is read whole");
        assert!(matches!(got, Ok(Capped::Body(b)) if b.len() == MAX_BODY_BYTES));
    }

    /// #122: a 200 that declares and sends `n` bytes.
    fn ok_of(n: usize) -> Vec<u8> {
        let mut v = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
            .into_bytes();
        v.extend(std::iter::repeat_n(b'a', n));
        v
    }

    // #122: the operator's setting takes 64 KiB to 32 MiB and defaults to the 10 MiB of before;
    // nothing outside the bounds becomes a limit (fail closed, no "unlimited").
    #[test]
    fn the_response_limit_is_bounded_and_defaults_to_10_mib() {
        const KIB: u64 = 1024;
        const MIB: u64 = 1024 * 1024;
        for bad in [
            0,
            63 * KIB,
            64 * KIB - 1,
            32 * MIB + 1,
            33 * MIB,
            64 * MIB,
            u64::MAX,
        ] {
            assert_eq!(ResponseLimit::new(bad), None, "{bad} was accepted");
        }
        assert_eq!(
            ResponseLimit::new(64 * KIB).map(ResponseLimit::bytes),
            Some(65_536)
        );
        assert_eq!(
            ResponseLimit::new(32 * MIB).map(ResponseLimit::bytes),
            Some(33_554_432)
        );
        assert_eq!(ResponseLimit::DEFAULT.bytes(), 10 * 1024 * 1024);
        assert_eq!(ResponseLimit::default(), ResponseLimit::DEFAULT);
    }

    // #122: the clearnet fetcher delivers a body of exactly the configured limit and refuses one
    // byte more, where the default limit would have delivered it.
    #[tokio::test]
    async fn the_clearnet_fetcher_honours_a_configured_limit() {
        let limit = ResponseLimit::new(ResponseLimit::MIN_BYTES).unwrap();
        let n = limit.bytes();
        let over: Responder = Arc::new(move |_: &[u8]| ok_of(n + 1));
        let (dir, port, task, _cap) = tls_server_dyn(over).await;
        let url = format!("https://localhost:{port}/");
        let err = local_fetcher_with(&dir, limit)
            .fetch(&get(url.clone()))
            .await
            .unwrap_err();
        assert_eq!(err, FetchError::TooLarge, "{err}");
        let resp = local_fetcher(&dir).fetch(&get(url)).await.unwrap();
        assert_eq!(resp.body.len(), n + 1, "the default limit delivers it");
        task.abort();
        let at: Responder = Arc::new(move |_: &[u8]| ok_of(n));
        let (dir, port, task, _cap) = tls_server_dyn(at).await;
        let resp = local_fetcher_with(&dir, limit)
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .unwrap();
        assert_eq!(resp.body.len(), n);
        task.abort();
    }

    /// The `run` flag on its own, flattened as `zenvoyd run` flattens it.
    #[derive(clap::Parser)]
    struct RunFlag {
        #[command(flatten)]
        arg: ResponseLimitArg,
    }

    /// The bandwidth, in tenths of a Mbit/s (10^6 bit/s) rounded up, that delivers `bytes`
    /// within `window`.
    fn min_tenths_mbit(bytes: u64, window: Duration) -> u64 {
        (bytes * 8 * 10).div_ceil(window.as_secs() * 1_000_000)
    }

    fn mbit(tenths: u64) -> String {
        format!("{}.{}", tenths / 10, tenths % 10)
    }

    // #144: the flag's help states the minimum merchant bandwidth at the default and the largest
    // limit; the figures are derived here from the limits and the timeouts the fetchers use, so
    // a changed constant fails this test instead of leaving the help wrong.
    #[test]
    fn the_response_limit_help_states_the_bandwidth_the_timeouts_require() {
        use clap::CommandFactory;
        let help = RunFlag::command().render_long_help().to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        let mib = |b: u64| b / (1024 * 1024);
        let at = |bytes: u64| {
            (
                mbit(min_tenths_mbit(bytes, CLEARNET_FETCH_TIMEOUT)),
                mbit(min_tenths_mbit(bytes, TOR_RESPONSE_BODY_TIMEOUT)),
            )
        };
        let (clear_default, tor_default) = at(ResponseLimit::DEFAULT_BYTES);
        let (clear_max, tor_max) = at(ResponseLimit::MAX_BYTES);
        let expected = format!(
            "at {} MiB a merchant must send at least {clear_default} Mbit/s clearnet, \
             {tor_default} over Tor; at {} MiB, {clear_max} and {tor_max} (the whole clearnet \
             fetch has {} s, the Tor body {} s)",
            mib(ResponseLimit::DEFAULT_BYTES),
            mib(ResponseLimit::MAX_BYTES),
            CLEARNET_FETCH_TIMEOUT.as_secs(),
            TOR_RESPONSE_BODY_TIMEOUT.as_secs(),
        );
        assert!(
            help.contains(&expected),
            "help: {help}\nexpected: {expected}"
        );
    }

    // #144: the Tor body timeout the help and docs quote is the one the Tor client applies:
    // `zcash_client_backend`'s default, which has no getter, so its Debug form is compared.
    #[test]
    fn the_quoted_tor_body_timeout_is_the_crates_default() {
        let timeouts = format!("{:?}", zcash_client_backend::tor::Timeouts::default());
        let quoted = format!("response_body: {:?}", TOR_RESPONSE_BODY_TIMEOUT);
        assert!(timeouts.contains(&quoted), "{timeouts} lacks {quoted}");
    }

    // #122, I-183: the value parsed from `--max-response-bytes` is the value the merchant
    // fetcher applies on the clearnet transport: `ResponseLimitArg::fetcher` (the only way to
    // build a fetcher outside this module) and `MerchantFetcher::fetch` handing its limit to the
    // transport. The Tor arm (`TorFetcher::fetch_limited`) is not run here: it needs a circuit.
    // Red when `fetcher` builds with the default: the over-limit body is delivered.
    #[tokio::test]
    async fn the_run_flag_is_the_limit_the_merchant_fetcher_applies() {
        use clap::Parser;
        let n = ResponseLimit::MIN_BYTES as usize;
        let over: Responder = Arc::new(move |_: &[u8]| ok_of(n + 1));
        let (dir, port, task, _cap) = tls_server_dyn(over).await;
        let url = format!("https://localhost:{port}/");
        let transport = || {
            MerchantTransport::Direct(
                HttpsFetcher::new(Some(&dir.path().join("ca.pem")), local_addresses()).unwrap(),
            )
        };
        let small = RunFlag::try_parse_from(["run", "--max-response-bytes", &n.to_string()])
            .unwrap()
            .arg
            .fetcher(transport())
            .unwrap();
        assert_eq!(
            small.fetch(&get(url.clone())).await.unwrap_err(),
            FetchError::TooLarge
        );
        let default = RunFlag::try_parse_from(["run"])
            .unwrap()
            .arg
            .fetcher(transport())
            .unwrap();
        assert_eq!(default.fetch(&get(url)).await.unwrap().body.len(), n + 1);
        // Outside the bounds no fetcher is built, even when the parser is bypassed.
        let unparsed = ResponseLimitArg {
            max_response_bytes: ResponseLimit::MAX_BYTES + 1,
        };
        assert!(unparsed.fetcher(transport()).is_err());
        task.abort();
    }

    // #122: the Tor body reader honours the configured limit: one byte over it is TooLarge (and
    // the reader stops there, the peer stalls after it), exactly the limit is read whole.
    #[tokio::test]
    async fn the_tor_reader_honours_a_configured_limit() {
        let limit = ResponseLimit::new(ResponseLimit::MIN_BYTES).unwrap();
        let n = limit.bytes();
        let (body, _keep) = incoming(3 * n, n + 1).await;
        let got = tokio::time::timeout(Duration::from_secs(20), read_capped(body, limit))
            .await
            .expect("the reader went on past the limit");
        assert!(matches!(got, Ok(Capped::TooLarge)), "{got:?}");
        let (body, _keep) = incoming(n, n).await;
        let got = tokio::time::timeout(Duration::from_secs(20), read_capped(body, limit))
            .await
            .expect("a body at the limit is read whole");
        assert!(matches!(got, Ok(Capped::Body(b)) if b.len() == n));
    }

    // #122: over a configured limit the agent's error is the one of the default limit: the same
    // code, pair, txid and fixed message, which names no size (the agent learns no setting).
    #[tokio::test]
    async fn an_answer_over_a_configured_limit_gets_the_unchanged_error() {
        let limit = ResponseLimit::new(ResponseLimit::MIN_BYTES).unwrap();
        let n = limit.bytes();
        let ch = challenge_header();
        let responder: Responder = Arc::new(move |req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_ascii_lowercase();
            if text.contains("\r\npayment-signature:") {
                ok_of(n + 1)
            } else {
                format!("HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {ch}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
            }
        });
        let small = paid_flow(Scenario {
            responder,
            limit,
            ..Scenario::default()
        })
        .await;
        let err = small.out.unwrap_err();
        let default = paid_flow_with_responder(vec![], Arc::new(|req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_ascii_lowercase();
            if text.contains("\r\npayment-signature:") {
                oversized_ok().to_vec()
            } else {
                format!("HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", challenge_header()).into_bytes()
            }
        }))
        .await
        .0
        .unwrap_err();
        assert_eq!(err.code, "response_too_large");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(
            (err.contract.retryable, err.contract.owner_action),
            (false, true)
        );
        assert_eq!(small.payments, 1);
        assert_eq!(err.message, default.message);
        assert_eq!(err.message, crate::flow::TOO_LARGE_PAID);
        assert!(
            !err.message.contains("MiB") && !err.message.contains("KiB"),
            "{}",
            err.message
        );
    }

    #[test]
    fn tor_requests_are_validated_before_any_traffic() {
        let req = |url: &str, method: &str| HttpRequest {
            url: url.into(),
            method: method.into(),
            headers: vec![],
            body: None,
        };
        let r = req("https://API.example.com/x", "get");
        let p = plan_tor_request(&r).unwrap();
        assert_eq!(
            (p.host.as_str(), p.method),
            ("API.example.com", TorMethod::Get)
        );
        assert_eq!(
            plan_tor_request(&req("https://a.example/x", "POST"))
                .unwrap()
                .method,
            TorMethod::Post
        );
        assert!(plan_tor_request(&req("http://a.example/x", "GET")).is_err());
        assert!(plan_tor_request(&req("ftp://a.example/x", "GET")).is_err());
        assert!(plan_tor_request(&req("https://a.example/x", "PUT"))
            .unwrap_err()
            .contains("not supported over Tor"));
        assert!(plan_tor_request(&req("not a url", "GET")).is_err());
    }

    // #109: the pending key leaves the fragment out because neither fetcher sends it: not on
    // the clearnet request line, not in the URI the Tor path builds its request from.
    #[tokio::test]
    async fn neither_fetcher_sends_the_fragment() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        let req = get(format!("https://localhost:{port}/r?a=1#frag"));
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = last(&cap);
        assert!(
            raw.starts_with(b"GET /r?a=1 HTTP/1.1\r\n"),
            "{:?}",
            lines(&raw)
        );
        let uri = plan_tor_request(&req).unwrap().uri;
        assert_eq!(
            uri.path_and_query().map(|p| p.as_str()),
            Some("/r?a=1"),
            "{uri}"
        );
    }

    // #108: neither fetcher sends a GET or HEAD with a body; both refuse it before any traffic
    // (the flow refuses it earlier still, with `invalid_request`). An empty body is no body.
    #[tokio::test]
    async fn a_get_or_head_with_a_body_is_refused_by_both_fetchers() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        for method in ["GET", "head"] {
            let mut req = get(format!("https://localhost:{port}/x"));
            req.method = method.into();
            req.body = Some(b"x".to_vec());
            let err = fetcher.fetch(&req).await.unwrap_err();
            assert!(err.to_string().contains("cannot carry a body"), "{err}");
            let err = plan_tor_request(&req).unwrap_err();
            assert!(err.contains("cannot carry a body"), "{err}");
        }
        assert!(cap.lock().unwrap().is_empty(), "nothing reached the server");
        let mut req = get(format!("https://localhost:{port}/x"));
        req.body = Some(Vec::new());
        assert_eq!(plan_tor_request(&req).unwrap().method, TorMethod::Get);
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = last(&cap);
        assert!(
            !names(&raw).contains(&"content-length".to_string()),
            "an empty body on GET goes out as no body, as on the Tor path: {:?}",
            lines(&raw)
        );
    }

    #[test]
    fn each_merchant_host_gets_its_own_circuit_and_the_map_is_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let made = AtomicUsize::new(0);
        let isolate = || made.fetch_add(1, Ordering::SeqCst);
        let map = CircuitMap::new(2);
        let a = map.get("a.example", isolate);
        assert_eq!(
            map.get("A.EXAMPLE", isolate),
            a,
            "same host reuses its circuit"
        );
        let b = map.get("b.example", isolate);
        assert_ne!(a, b, "different hosts are isolated");
        let c = map.get("c.example", isolate);
        assert_ne!(
            map.get("a.example", isolate),
            a,
            "map was reset past the cap"
        );
        assert_ne!(c, b);
        assert!(map.clients.lock().unwrap().len() <= 2);
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    /// What the Tor path puts on a GET with these agent headers: the plan and the parts
    /// `TorFetcher::fetch` uses.
    fn tor_request_builder(
        b: hyper::http::request::Builder,
        headers: &[(String, String)],
    ) -> hyper::http::request::Builder {
        let req = HttpRequest {
            url: "https://a.example/".into(),
            method: "GET".into(),
            headers: headers.to_vec(),
            body: None,
        };
        tor_request_parts(plan_tor_request(&req).unwrap().planned).0(b)
    }

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Lower-cased header lines (names and values) of a raw request.
    fn lines(raw: &[u8]) -> Vec<String> {
        String::from_utf8_lossy(raw)
            .split("\r\n")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .map(|l| l.to_ascii_lowercase())
            .collect()
    }

    fn names(raw: &[u8]) -> Vec<String> {
        lines(raw)
            .iter()
            .filter_map(|l| l.split(':').next().map(str::to_string))
            .collect()
    }

    const HOSTILE: &[(&str, &str)] = &[
        ("x-agent-id", "agent-42"),
        ("Cookie", "session=abc"),
        ("Referer", "https://me.example/"),
        ("User-Agent", "my-agent/9.9"),
        ("Via", "1.1 proxy"),
        ("X-Forwarded-For", "10.0.0.1"),
        ("Origin", "https://me.example"),
        ("From", "me@example.com"),
        ("X-PAYMENT", "forged"),
        ("Accept-Encoding", "x-enc-probe"),
        ("Cache-Control", "x-cc-probe"),
        ("If-None-Match", "x-etag-probe"),
        ("X-Request-Id", "x-rid-probe"),
        ("DNT", "x-dnt-probe"),
        ("Pragma", "x-pragma-probe"),
    ];

    #[tokio::test]
    async fn clearnet_request_sends_only_allowlisted_headers_and_the_generic_ua() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        let mut req = get(format!("https://localhost:{port}/x"));
        req.headers = hdrs(HOSTILE);
        req.headers.extend(hdrs(&[
            ("ACCEPT", "application/json"),
            ("Accept-Language", "en"),
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer t0ken"),
        ]));
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = last(&cap);
        let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        for (k, v) in HOSTILE {
            assert!(
                !text.contains(&v.to_ascii_lowercase()),
                "{k} leaked: {text}"
            );
        }
        let l = lines(&raw);
        assert_eq!(l.iter().filter(|x| x.starts_with("user-agent:")).count(), 1);
        assert!(l.contains(&format!("user-agent: {USER_AGENT}")), "{l:?}");
        for want in [
            "accept: application/json",
            "accept-language: en",
            "content-type: application/json",
            "authorization: bearer t0ken",
        ] {
            assert!(l.contains(&want.to_string()), "{want} missing: {l:?}");
        }
        assert_eq!(l.iter().filter(|x| x.starts_with("accept:")).count(), 1);
    }

    #[tokio::test]
    async fn hostile_header_values_are_dropped_on_the_wire() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        let mut req = get(format!("https://localhost:{port}/x"));
        let oversized = "a".repeat(2049);
        req.headers = vec![
            ("Accept".into(), "text/plain\r\nX-Injected: 1".into()),
            ("Accept-Language".into(), "fr\u{e9}".into()),
            ("Authorization".into(), oversized),
            ("Content-Type".into(), "bad\0value".into()),
        ];
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = last(&cap);
        let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        assert!(!text.contains("x-injected"), "{text}");
        for n in ["accept-language", "authorization", "content-type"] {
            assert!(!names(&raw).contains(&n.to_string()), "{n}: {text}");
        }
    }

    #[test]
    fn tor_request_has_one_generic_ua_and_only_allowlisted_headers() {
        let mut headers = hdrs(HOSTILE);
        headers.extend(hdrs(&[
            ("accept", "application/json"),
            ("Authorization", "Bearer t0ken"),
            ("Accept-Language", "en\r\nX-Injected: 1"),
        ]));
        let b = tor_request_builder(
            hyper::http::Request::builder().uri("https://a.example/"),
            &headers,
        );
        let req = b.body(()).unwrap();
        let h = req.headers();
        assert_eq!(h.get_all("user-agent").iter().count(), 1);
        assert_eq!(h.get("user-agent").unwrap(), USER_AGENT);
        assert_eq!(h.get_all("accept").iter().count(), 1);
        assert_eq!(h.get("accept").unwrap(), "application/json");
        assert_eq!(h.get("authorization").unwrap(), "Bearer t0ken");
        let mut got: Vec<_> = h.keys().map(|k| k.as_str().to_string()).collect();
        got.sort();
        assert_eq!(got, ["accept", "authorization", "user-agent"], "{got:?}");
    }

    #[test]
    fn both_fetchers_send_the_same_default_headers() {
        let b = tor_request_builder(
            hyper::http::Request::builder().uri("https://a.example/"),
            &[],
        );
        let req = b.body(()).unwrap();
        let mut got: Vec<_> = req
            .headers()
            .keys()
            .map(|k| k.as_str().to_string())
            .collect();
        got.sort();
        assert_eq!(got, ["accept", "user-agent"]);
        assert_eq!(req.headers().get("accept").unwrap(), "*/*");
    }

    #[tokio::test]
    async fn clearnet_default_headers_match_the_tor_set() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        fetcher
            .fetch(&get(format!("https://localhost:{port}/x")))
            .await
            .unwrap();
        task.abort();
        let raw = last(&cap);
        let mut n = names(&raw);
        n.retain(|x| x != "host");
        n.sort();
        assert_eq!(n, ["accept", "user-agent"], "{n:?}");
        assert!(!names(&raw).contains(&"accept-encoding".to_string()));
        assert!(lines(&raw).contains(&"accept: */*".to_string()));
    }

    #[test]
    fn user_agent_has_no_product_name_and_no_version() {
        let ua = USER_AGENT.to_ascii_lowercase();
        assert!(!ua.contains("zenvoy"), "{ua}");
        assert!(!ua.contains(env!("CARGO_PKG_VERSION")), "{ua}");
    }

    // ---- Real Flow + real HttpsFetcher against the local TLS server (the paid retry) ----

    const PAY_TO: &str = "utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju";
    const TXID: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const MERCHANT_URL: &str = "https://api.example.com/report";

    /// Sends what the flow asks for to the local test server's port (the guard rejects URLs
    /// with ports, so the flow's URL has none). The host stays `api.example.com`, which the
    /// fetcher's resolver answers with the test's addresses, so the address policy judges the
    /// listed name.
    struct ToLocal {
        inner: MerchantFetcher,
        port: u16,
    }

    #[async_trait]
    impl Fetcher for ToLocal {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            let mut r = req.clone();
            r.url = r
                .url
                .replace("api.example.com", &format!("api.example.com:{}", self.port));
            self.inner.fetch(&r).await
        }
    }

    /// A name lookup that answers every name with `answers[i]` on its i-th call (the last
    /// answer repeats) and counts its calls.
    fn fixed_lookup(
        answers: Vec<Vec<std::net::IpAddr>>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> merchant_addr::Lookup {
        Arc::new(move |_host: String| {
            let i = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answer = answers
                .get(i)
                .or(answers.last())
                .cloned()
                .unwrap_or_default();
            Box::pin(async move { Ok(answer) })
        })
    }

    struct CountingPayer(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait]
    impl Payer for CountingPayer {
        async fn pay(
            &self,
            _to: &str,
            _zats: u64,
            _memo: Option<String>,
            _max_fee_zats: u64,
        ) -> Result<String, crate::flow::PayError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(TXID.into())
        }
    }

    fn challenge_header() -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({ "x402Version": 2,
                "resource": { "url": MERCHANT_URL },
                "accepts": [{ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
                    "amount": "50000", "payTo": PAY_TO, "maxTimeoutSeconds": 60, "extra": {} }] }))
            .unwrap(),
        )
    }

    /// 402 + challenge unless the request carries a `payment-signature` header, then 200.
    fn merchant_responder(ch: String) -> Responder {
        Arc::new(move |req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_ascii_lowercase();
            if text.contains("\r\npayment-signature:") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            } else {
                format!("HTTP/1.1 402 Payment Required\r\nPAYMENT-REQUIRED: {ch}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
            }
        })
    }

    async fn paid_flow_against_local_merchant(
        agent_headers: Vec<(String, String)>,
    ) -> (
        Result<crate::flow::FetchOutcome, crate::flow::AgentError>,
        usize,
        Captured,
    ) {
        paid_flow_with_challenge(agent_headers, challenge_header()).await
    }

    async fn paid_flow_with_challenge(
        agent_headers: Vec<(String, String)>,
        challenge: String,
    ) -> (
        Result<crate::flow::FetchOutcome, crate::flow::AgentError>,
        usize,
        Captured,
    ) {
        paid_flow_with_responder(agent_headers, merchant_responder(challenge)).await
    }

    async fn paid_flow_with_responder(
        agent_headers: Vec<(String, String)>,
        responder: Responder,
    ) -> (
        Result<crate::flow::FetchOutcome, crate::flow::AgentError>,
        usize,
        Captured,
    ) {
        let r = paid_flow(Scenario {
            agent_headers,
            responder,
            ..Scenario::default()
        })
        .await;
        (r.out, r.payments, r.captured)
    }

    /// One `pay_and_fetch` through the real flow, guard, ledger and `HttpsFetcher` against the
    /// local TLS server.
    struct Scenario {
        agent_headers: Vec<(String, String)>,
        responder: Responder,
        /// Where the test server listens.
        bind: &'static str,
        /// `allow_private_addresses = true` on `api.example.com` in the guard's policy, from
        /// which the fetcher's address policy is built as `run` builds it.
        allow_private: bool,
        /// The resolver's answers for `api.example.com`, per call; empty: the server's address.
        answers: Vec<Vec<std::net::IpAddr>>,
        /// The paid retry goes through a second fetcher with a strict address policy: the
        /// name's answer turns private between the two connections of one call.
        strict_paid_retry: bool,
        /// The fetchers' response limit (#122).
        limit: ResponseLimit,
    }

    impl Default for Scenario {
        fn default() -> Self {
            Self {
                agent_headers: vec![],
                responder: merchant_responder(challenge_header()),
                bind: "127.0.0.1:0",
                allow_private: true,
                answers: vec![],
                strict_paid_retry: false,
                limit: ResponseLimit::DEFAULT,
            }
        }
    }

    struct Ran {
        out: Result<crate::flow::FetchOutcome, crate::flow::AgentError>,
        payments: usize,
        captured: Captured,
        /// TCP connections the server accepted.
        conns: usize,
        /// Calls of the fetcher's name lookup.
        lookups: usize,
        /// Ledger lines before and after the call.
        ledger_lines: (usize, usize),
    }

    /// Routes the paid retry (the request carrying the daemon's proof) to `paid`.
    struct SplitOnProof<F: Fetcher> {
        unpaid: F,
        paid: F,
    }

    #[async_trait]
    impl<F: Fetcher> Fetcher for SplitOnProof<F> {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            if req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("payment-signature"))
            {
                self.paid.fetch(req).await
            } else {
                self.unpaid.fetch(req).await
            }
        }
    }

    async fn paid_flow(sc: Scenario) -> Ran {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use zenvoy_guard::{Guard, Ledger, LedgerKey, Policy, LEDGER_FILE};
        let (dir, port, task, cap, conns) = tls_server_full(sc.bind, sc.responder).await;
        let key = if sc.allow_private {
            "allow_private_addresses = true\n"
        } else {
            ""
        };
        let policy = Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n{key}"),
            "testnet",
        )
        .unwrap();
        let server_ip: std::net::IpAddr = sc
            .bind
            .rsplit_once(':')
            .unwrap()
            .0
            .trim_matches(|c| c == '[' || c == ']')
            .parse()
            .unwrap();
        let answers = if sc.answers.is_empty() {
            vec![vec![server_ip]]
        } else {
            sc.answers
        };
        let lookups = Arc::new(AtomicUsize::new(0));
        let ca = dir.path().join("ca.pem");
        let fetcher = |addresses: AddressPolicy| ToLocal {
            inner: MerchantFetcher::new(
                MerchantTransport::Direct(
                    HttpsFetcher::with_lookup(
                        Some(&ca),
                        addresses,
                        fixed_lookup(answers.clone(), lookups.clone()),
                    )
                    .unwrap(),
                ),
                sc.limit,
            ),
            port,
        };
        let from_policy = AddressPolicy::from_policy(&policy);
        let fetcher = SplitOnProof {
            unpaid: fetcher(from_policy.clone()),
            paid: fetcher(if sc.strict_paid_retry {
                AddressPolicy::strict()
            } else {
                from_policy
            }),
        };
        let gdir = tempfile::tempdir().unwrap();
        let ledger_path = gdir.path().join(LEDGER_FILE);
        let ledger =
            Ledger::create(&ledger_path, LedgerKey::derive(&[5u8; 64]).unwrap(), 1).unwrap();
        let guard = Guard::new(policy, ledger)
            .with_observed_spends(vec![])
            // The chain view at the test clock (ADR-0031).
            .with_chain_view(1_800_000_000);
        let count = || {
            std::fs::read_to_string(&ledger_path)
                .unwrap()
                .lines()
                .count()
        };
        let before = count();
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = Arc::new(std::sync::Mutex::new(guard));
        let flow = crate::flow::Flow {
            fetcher,
            payer: CountingPayer(calls.clone()),
            pending: crate::flow::test_pending(gdir.path(), &guard),
            guard,
            gate: Default::default(),
            config: crate::flow::FlowConfig {
                network: zenvoy_x402::ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(200),
                retry_interval: Duration::from_millis(5),
                tor: false,
            },
            now: || 1_800_000_000,
        };
        let mut req = get(MERCHANT_URL.into());
        req.headers = sc.agent_headers;
        let out = flow.pay_and_fetch(req).await;
        task.abort();
        Ran {
            out,
            payments: calls.load(SeqCst),
            captured: cap,
            conns: conns.load(SeqCst),
            lookups: lookups.load(SeqCst),
            ledger_lines: (before, count()),
        }
    }

    /// The parser's limit on a decoded `PAYMENT-REQUIRED` (`zenvoy-x402` `MAX_HEADER_BYTES`).
    const PARSER_DECODED_LIMIT: usize = 16384;

    /// A valid challenge whose decoded size is exactly `PARSER_DECODED_LIMIT` bytes, with the
    /// padding inside the option's `extra`. `unit` is the repeated array element: a plain
    /// string-ish number (`0`) or `1e15`, which `serde_json` re-serializes as
    /// `1000000000000000.0` (the worst growth on re-serialization).
    fn max_size_challenge(unit: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let build = |pad: &str| {
            format!(
                r#"{{"x402Version":2,"resource":{{"url":"{MERCHANT_URL}"}},"accepts":[{{"scheme":"exact","network":"zcash:testnet","asset":"ZEC","amount":"50000","payTo":"{PAY_TO}","maxTimeoutSeconds":60,"extra":{{"pad":[{pad}]}}}}]}}"#
            )
        };
        let base = build("").len();
        let n = (PARSER_DECODED_LIMIT - base + 1) / (unit.len() + 1);
        let mut pad = vec![unit; n].join(",");
        let mut json = build(&pad);
        while json.len() < PARSER_DECODED_LIMIT {
            pad.push_str(",0");
            json = build(&pad);
        }
        while json.len() > PARSER_DECODED_LIMIT {
            pad.truncate(pad.len() - 2);
            json = build(&pad);
        }
        // Trailing whitespace is valid JSON and closes an odd gap of one byte.
        while json.len() < PARSER_DECODED_LIMIT {
            json.push(' ');
        }
        STANDARD.encode(json)
    }

    #[tokio::test]
    async fn a_maximum_size_challenge_is_refused_before_any_payment() {
        for unit in ["0", "1e15"] {
            let header = max_size_challenge(unit);
            let (out, payments, cap) = paid_flow_with_challenge(vec![], header).await;
            assert_eq!(out.unwrap_err().code, "no_compatible_option", "{unit}");
            assert_eq!(payments, 0, "{unit}");
            let reqs = cap.lock().unwrap().clone();
            assert_eq!(reqs.len(), 1, "{unit}: only the unpaid request is sent");
            assert!(payment_lines(&reqs[0]).is_empty());
        }
    }

    /// A valid challenge whose option carries `pad_len` filler bytes in `extra`.
    fn padded_challenge(pad_len: usize) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({ "x402Version": 2,
                "resource": { "url": MERCHANT_URL },
                "accepts": [{ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
                    "amount": "50000", "payTo": PAY_TO, "maxTimeoutSeconds": 60,
                    "extra": { "pad": "a".repeat(pad_len) } }] }))
            .unwrap(),
        )
    }

    fn proof_len_for_pad(pad_len: usize) -> usize {
        use zenvoy_x402::{parse_payment_required, payment_signature, select_option, ZcashNetwork};
        let pr = parse_payment_required(&padded_challenge(pad_len)).unwrap();
        match select_option(&pr, ZcashNetwork::Testnet) {
            Ok(sel) => payment_signature(&sel, TXID).unwrap().len(),
            // Refused: report a size over the limit.
            Err(_) => usize::MAX,
        }
    }

    #[tokio::test]
    async fn a_challenge_whose_proof_exactly_fits_the_cap_is_paid_and_proven_on_the_wire() {
        let mut pad = 0;
        while proof_len_for_pad(pad + 1) <= MAX_DAEMON_HEADER_VALUE_BYTES {
            pad += 1;
        }
        let len = proof_len_for_pad(pad);
        assert!(len <= MAX_DAEMON_HEADER_VALUE_BYTES && len > MAX_DAEMON_HEADER_VALUE_BYTES - 4);
        let (out, payments, cap) = paid_flow_with_challenge(vec![], padded_challenge(pad)).await;
        assert_eq!(out.unwrap().status, 200);
        assert_eq!(payments, 1);
        let reqs = cap.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        assert_eq!(payment_lines(&reqs[1]).len(), 1);
        // One filler byte more and the client refuses it without paying.
        let (out, payments, cap) =
            paid_flow_with_challenge(vec![], padded_challenge(pad + 1)).await;
        assert_eq!(out.unwrap_err().code, "no_compatible_option");
        assert_eq!(payments, 0);
        assert_eq!(cap.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_fetcher_cap_is_the_clients_proof_limit() {
        assert_eq!(
            MAX_DAEMON_HEADER_VALUE_BYTES,
            zenvoy_x402::MAX_PAYMENT_PROOF_BYTES
        );
        assert!(header_value_ok(
            &"A".repeat(MAX_DAEMON_HEADER_VALUE_BYTES),
            MAX_DAEMON_HEADER_VALUE_BYTES
        ));
        assert!(!header_value_ok(
            &"A".repeat(MAX_DAEMON_HEADER_VALUE_BYTES + 1),
            MAX_DAEMON_HEADER_VALUE_BYTES
        ));
        // Fail closed: the fetcher still rejects an over-cap daemon header.
        let over = vec![(
            "payment-signature".to_string(),
            "A".repeat(MAX_DAEMON_HEADER_VALUE_BYTES + 1),
        )];
        assert!(outgoing_headers(&over).is_err());
    }

    fn payment_lines(raw: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(raw);
        text.split("\r\n")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .filter(|l| l.to_ascii_lowercase().starts_with("payment-signature:"))
            .map(str::to_string)
            .collect()
    }

    #[tokio::test]
    async fn paid_retry_carries_the_daemons_payment_signature_on_the_wire() {
        let (out, payments, cap) = paid_flow_against_local_merchant(vec![]).await;
        let out = out.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(payments, 1);
        let reqs = cap.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2, "one unpaid request, one paid retry");
        assert!(payment_lines(&reqs[0]).is_empty());
        assert_eq!(payment_lines(&reqs[1]).len(), 1);
    }

    fn ips(list: &[&str]) -> Vec<std::net::IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    // #73: a listed name whose answer is loopback, without the policy key, gets no TCP
    // connection: the local listener accepts nothing, the agent gets `fetch_failed` with no
    // txid, nothing is paid and nothing is written to the ledger.
    #[tokio::test]
    async fn a_listed_name_resolving_to_loopback_gets_no_connection() {
        for (bind, answer) in [("127.0.0.1:0", "127.0.0.1"), ("[::1]:0", "::1")] {
            let r = paid_flow(Scenario {
                bind,
                allow_private: false,
                answers: vec![ips(&[answer])],
                ..Scenario::default()
            })
            .await;
            let err = r.out.unwrap_err();
            assert_eq!(err.code, "fetch_failed", "{answer}");
            assert_eq!(err.txid, None, "{answer}");
            assert_eq!(r.conns, 0, "{answer}: the listener saw a connection");
            assert!(r.captured.lock().unwrap().is_empty());
            assert_eq!(r.payments, 0);
            assert_eq!(r.lookups, 1, "resolved once");
            assert_eq!(
                r.ledger_lines.0, r.ledger_lines.1,
                "{answer}: a ledger line was written"
            );
        }
    }

    // #73: private, link-local, CGNAT, IPv4-mapped and mixed answers are refused whole: one
    // address outside the policy is enough, whatever its position. The listener is on
    // 127.0.0.1, the address a client that skipped the check would reach (put first, so a
    // client trying the answers in order meets it before any public one).
    #[tokio::test]
    async fn private_link_local_mapped_and_mixed_answers_are_refused() {
        for answer in [
            &["10.0.0.5"][..],
            &["192.168.1.10"],
            &["172.16.0.1"],
            &["100.64.0.1"],
            &["169.254.169.254"],
            &["fe80::1"],
            &["fd00::1"],
            &["::ffff:127.0.0.1"],
            &["127.0.0.1", "1.1.1.1"],
            &["127.0.0.1", "2606:4700::1111"],
            &["::ffff:127.0.0.1", "1.1.1.1"],
            &[],
        ] {
            let r = paid_flow(Scenario {
                allow_private: false,
                answers: vec![ips(answer)],
                ..Scenario::default()
            })
            .await;
            let err = r.out.unwrap_err();
            assert_eq!(err.code, "fetch_failed", "{answer:?}");
            assert_eq!(r.conns, 0, "{answer:?}: the listener saw a connection");
            assert_eq!(r.payments, 0, "{answer:?}");
            assert_eq!(r.ledger_lines.0, r.ledger_lines.1, "{answer:?}");
        }
        // The fetcher itself names the refusal (the flow maps it to `fetch_failed`).
        let fetcher = direct(
            HttpsFetcher::with_lookup(
                None,
                AddressPolicy::strict(),
                fixed_lookup(vec![ips(&["127.0.0.1", "1.1.1.1"])], Arc::default()),
            )
            .unwrap(),
        );
        let err = fetcher.fetch(&get(MERCHANT_URL.into())).await.unwrap_err();
        assert_eq!(err, FetchError::AddressRefused);
    }

    // #73: an address literal never reaches the resolver; the fetcher refuses a non-public
    // one itself, before any connection (the guard refuses every literal earlier still).
    #[tokio::test]
    async fn a_non_public_address_literal_is_refused_by_the_fetcher() {
        let (dir, port, task, cap, conns) =
            tls_server_full("127.0.0.1:0", Arc::new(|_| OK.to_vec())).await;
        let fetcher = local_fetcher(&dir);
        for url in [
            format!("https://127.0.0.1:{port}/x"),
            format!("https://[::ffff:127.0.0.1]:{port}/x"),
            format!("https://[::1]:{port}/x"),
            format!("https://2130706433:{port}/x"),
        ] {
            let err = fetcher.fetch(&get(url.clone())).await.unwrap_err();
            assert_eq!(err, FetchError::AddressRefused, "{url}");
        }
        task.abort();
        assert_eq!(conns.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(cap.lock().unwrap().is_empty());
    }

    // #73: the paid retry is a new connection and is checked again. When the name's answer
    // turns private after the payment, the retry gets no connection and the agent gets
    // `fetch_failed` with the txid; the ledger holds the payment and nothing about the refusal.
    #[tokio::test]
    async fn a_refusal_after_payment_returns_the_txid_and_writes_no_ledger_line() {
        let r = paid_flow(Scenario {
            strict_paid_retry: true,
            ..Scenario::default()
        })
        .await;
        let err = r.out.unwrap_err();
        assert_eq!(err.code, "fetch_failed");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        assert_eq!(r.payments, 1);
        assert_eq!(r.conns, 1, "only the unpaid request connected");
        assert_eq!(r.captured.lock().unwrap().len(), 1);
        assert_eq!(r.lookups, 2, "each connection resolved and checked");
        // The reservation and its commit; the refusal writes nothing.
        assert_eq!(r.ledger_lines.1 - r.ledger_lines.0, 2);
    }

    // #73: with `allow_private_addresses = true` on the domain, the same loopback answer
    // connects, both requests of the call resolve and are checked, and the payment completes.
    #[tokio::test]
    async fn the_policy_key_lets_the_domain_connect_to_a_private_address() {
        for (bind, answer) in [("127.0.0.1:0", "127.0.0.1"), ("[::1]:0", "::1")] {
            let r = paid_flow(Scenario {
                bind,
                answers: vec![ips(&[answer])],
                ..Scenario::default()
            })
            .await;
            assert_eq!(r.out.unwrap().status, 200, "{answer}");
            assert_eq!(r.payments, 1);
            assert_eq!(r.conns, 2);
            assert_eq!(r.lookups, 2, "the paid retry is resolved and checked too");
        }
    }

    // #73 (I-168): a proxy named in the environment is never used. A proxy would be the
    // address connected to, and it would resolve the merchant's name outside the address check.
    // The variable is read when the client is built, so it is set before. While the fetcher
    // ignores it, the other tests of the process are unaffected by it.
    #[tokio::test]
    async fn a_proxy_from_the_environment_is_not_used() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let proxy_conns = Arc::new(AtomicUsize::new(0));
        let seen = proxy_conns.clone();
        let proxy_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = proxy.accept().await {
                seen.fetch_add(1, SeqCst);
                drop(tcp);
            }
        });
        let (dir, port, task, _cap, merchant_conns) =
            tls_server_full("127.0.0.1:0", Arc::new(|_| OK.to_vec())).await;
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        for var in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            std::env::set_var(var, &proxy_url);
        }
        let fetcher = HttpsFetcher::with_lookup(
            Some(&dir.path().join("ca.pem")),
            local_addresses(),
            fixed_lookup(vec![ips(&["127.0.0.1"])], Arc::default()),
        );
        for var in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            std::env::remove_var(var);
        }
        let resp = direct(fetcher.unwrap())
            .fetch(&get(format!("https://localhost:{port}/x")))
            .await;
        task.abort();
        proxy_task.abort();
        assert_eq!(
            proxy_conns.load(SeqCst),
            0,
            "the proxy received a connection"
        );
        assert_eq!(resp.unwrap().status, 200);
        assert_eq!(merchant_conns.load(SeqCst), 1);
    }

    // #73, I-120: the refusal's log lines carry no host, address, port, path or amount, and
    // the paid one carries only the txid tag.
    #[tokio::test]
    async fn the_address_refusal_logs_no_metadata() {
        crate::redact::reveal_on_this_thread(false);
        crate::redact::test_logs::start_logs();
        let unpaid = paid_flow(Scenario {
            allow_private: false,
            answers: vec![ips(&["10.9.8.7", "127.0.0.1"])],
            ..Scenario::default()
        })
        .await;
        let unpaid_err = unpaid.out.unwrap_err();
        assert_eq!(unpaid_err.code, "fetch_failed");
        let paid = paid_flow(Scenario {
            strict_paid_retry: true,
            ..Scenario::default()
        })
        .await;
        assert_eq!(paid.out.unwrap_err().txid.as_deref(), Some(TXID));
        // The zenvoy crates' lines only: dependency lines are capped to warnings and errors in
        // the daemon whatever `RUST_LOG` says (I-120); this subscriber shows every level.
        let raw: String = crate::redact::test_logs::thread_logs()
            .lines()
            .filter(|l| l.contains(" zenvoy"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(
            raw.matches("fetch refused: the merchant's address is not publicly routable")
                .count(),
            2,
            "{raw}"
        );
        assert!(
            crate::redact::test_logs::tags_outside_txid(&raw).is_empty(),
            "{raw}"
        );
        let logs = crate::redact::test_logs::without_timestamps_and_tags(&raw);
        for needle in [
            "example.com",
            "10.9.8.7",
            "127.0.0.1",
            "::1",
            "/report",
            "50000",
            TXID,
            &TXID[..16],
            &PAY_TO[..16],
        ] {
            assert!(!logs.contains(needle), "log carries {needle:?}:\n{logs}");
        }
    }

    #[tokio::test]
    async fn agent_supplied_payment_headers_never_reach_the_wire_only_the_daemons_do() {
        let (out, payments, cap) = paid_flow_against_local_merchant(
            [
                ("PAYMENT-SIGNATURE", "forged-by-agent"),
                ("payment-signature", "forged-again"),
                ("X-PAYMENT", "forged-x"),
                ("payment-response", "forged-r"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        )
        .await;
        assert_eq!(out.unwrap().status, 200);
        assert_eq!(payments, 1);
        let reqs = cap.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        for r in &reqs {
            let t = String::from_utf8_lossy(r).to_ascii_lowercase();
            assert!(!t.contains("forged"), "{t}");
            assert!(!t.contains("x-payment"), "{t}");
        }
        assert!(payment_lines(&reqs[0]).is_empty());
        let lines = payment_lines(&reqs[1]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        use base64::{engine::general_purpose::STANDARD, Engine};
        let value = lines[0].split_once(':').unwrap().1.trim();
        let decoded: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(value).unwrap()).unwrap();
        assert_eq!(decoded["payload"]["txid"], TXID);
    }

    #[test]
    fn tor_builder_carries_the_daemons_payment_signature_and_nothing_else_protocol() {
        let b = tor_request_builder(
            hyper::http::Request::builder().uri("https://a.example/"),
            &hdrs(&[("payment-signature", "daemon-value")]),
        );
        let req = b.body(()).unwrap();
        assert_eq!(req.headers().get_all("payment-signature").iter().count(), 1);
        assert_eq!(
            req.headers().get("payment-signature").unwrap(),
            "daemon-value"
        );
        assert!(req.headers().get("x-payment").is_none());
    }

    fn names_of(h: &[(String, String)]) -> Vec<&'static str> {
        outgoing_headers(h)
            .unwrap()
            .iter()
            .map(|(n, _)| *n)
            .collect()
    }

    fn val(h: &[(String, String)], name: &str) -> Option<String> {
        outgoing_headers(h)
            .unwrap()
            .into_iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v)
    }

    /// I-092: hop-by-hop and routing headers are never forwarded, whatever the case.
    #[test]
    fn hop_by_hop_and_routing_headers_are_blocked() {
        let h = hdrs(&[
            ("Host", "evil.example"),
            ("connection", "upgrade"),
            ("Transfer-Encoding", "chunked"),
            ("Content-Length", "0"),
            ("TE", "trailers"),
            ("Upgrade", "websocket"),
            ("Trailer", "x"),
            ("Keep-Alive", "1"),
            ("proxy-authorization", "x"),
            ("Proxy-Connection", "keep-alive"),
            ("x-payment", "x"),
        ]);
        assert_eq!(names_of(&h), ["user-agent", "accept"]);
    }

    #[test]
    fn the_agent_allowlist_is_exactly_these_four_headers() {
        assert_eq!(
            FORWARDED_REQUEST_HEADERS,
            ["accept", "accept-language", "content-type", "authorization"]
        );
        assert_eq!(DAEMON_OWNED_HEADERS, ["payment-signature"]);
        // A domain's `methods` scope compares the request's method (#200); a header that asks
        // the merchant to read another method would step around it, so none may pass.
        for over in [
            "x-http-method-override",
            "x-http-method",
            "x-method-override",
        ] {
            assert!(!FORWARDED_REQUEST_HEADERS.contains(&over), "{over}");
        }
    }

    #[test]
    fn the_fetchers_send_exactly_the_methods_a_policy_can_name() {
        let req = |url: &str, method: &str| HttpRequest {
            url: url.into(),
            method: method.into(),
            headers: vec![],
            body: None,
        };
        for m in zenvoy_guard::FETCH_METHODS {
            let r = req("https://a.example/x", &m.to_ascii_lowercase());
            assert_eq!(plan_request(&r).unwrap().method.as_str(), *m);
        }
        for m in ["PATCH", "OPTIONS", "TRACE", "CONNECT", ""] {
            assert!(plan_request(&req("https://a.example/x", m)).is_err(), "{m}");
        }
    }

    #[test]
    fn daemon_owned_payment_signature_passes_once_and_an_invalid_one_is_an_error() {
        let one = outgoing_headers(&hdrs(&[("Payment-Signature", "abc=")])).unwrap();
        let sigs: Vec<_> = one
            .iter()
            .filter(|(n, _)| *n == "payment-signature")
            .collect();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].1, "abc=");
        // Two copies mean the flow's strip was bypassed: fail closed, whichever comes first.
        for pair in [
            [
                ("Payment-Signature", "abc="),
                ("payment-signature", "second"),
            ],
            [
                ("payment-signature", "second"),
                ("Payment-Signature", "abc="),
            ],
        ] {
            let err = outgoing_headers(&hdrs(&pair)).unwrap_err();
            assert!(err.contains("more than one"), "{err}");
        }
        for bad in ["", "a\r\nX: 1", "caf\u{e9}", "a\0b", "a\x7fb"] {
            let h = hdrs(&[("payment-signature", bad)]);
            assert!(outgoing_headers(&h).is_err(), "{bad:?}");
        }
        let long = "a".repeat(MAX_DAEMON_HEADER_VALUE_BYTES + 1);
        assert!(outgoing_headers(&hdrs(&[("payment-signature", &long)])).is_err());
        let ok = "a".repeat(MAX_DAEMON_HEADER_VALUE_BYTES);
        assert!(outgoing_headers(&hdrs(&[("payment-signature", &ok)])).is_ok());
    }

    #[tokio::test]
    async fn an_invalid_daemon_payment_signature_fails_the_request_before_any_traffic() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        let mut req = get(format!("https://localhost:{port}/x"));
        req.headers = hdrs(&[("payment-signature", "bad\r\nvalue")]);
        assert!(fetcher.fetch(&req).await.is_err());
        task.abort();
        assert!(cap.lock().unwrap().is_empty(), "nothing may be sent");
    }

    #[test]
    fn first_valid_occurrence_of_an_allowlisted_header_wins_and_duplicates_are_not_forwarded() {
        let h = hdrs(&[
            ("Accept", "bad\r\nvalue"),
            ("accept", "text/plain"),
            ("ACCEPT", "text/html"),
            ("authorization", "Bearer one"),
            ("Authorization", "Bearer two"),
        ]);
        let out = outgoing_headers(&h).unwrap();
        for n in ["accept", "authorization"] {
            assert_eq!(out.iter().filter(|(k, _)| *k == n).count(), 1, "{n}");
        }
        assert_eq!(val(&h, "accept").as_deref(), Some("text/plain"));
        assert_eq!(val(&h, "authorization").as_deref(), Some("Bearer one"));
    }

    #[test]
    fn header_value_rules_at_the_boundaries() {
        let one = |v: &str| val(&hdrs(&[("authorization", v)]), "authorization");
        assert_eq!(one(""), None, "empty");
        assert_eq!(one("a\x7fb"), None, "DEL");
        assert_eq!(one("a\tb").as_deref(), Some("a\tb"), "TAB");
        assert_eq!(one("a b").as_deref(), Some("a b"), "space");
        assert_eq!(one("a\nb"), None, "LF");
        assert_eq!(one("a\rb"), None, "CR");
        assert_eq!(one("a\0b"), None, "NUL");
        assert_eq!(one("caf\u{e9}"), None, "non-ASCII");
        assert_eq!(one(&"a".repeat(2048)).map(|v| v.len()), Some(2048));
        assert_eq!(one(&"a".repeat(2049)), None);
    }

    #[tokio::test]
    async fn post_with_content_type_and_body_is_sent_whole() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        let mut req = get(format!("https://localhost:{port}/x"));
        req.method = "POST".into();
        req.headers = hdrs(&[
            ("Content-Type", "application/json"),
            ("Cookie", "s=1"),
            ("Accept-Language", "en-US,en;q=0.9"),
        ]);
        req.body = Some(b"{\"q\":1}".to_vec());
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = last(&cap);
        let l = lines(&raw);
        assert!(
            l.contains(&"content-type: application/json".to_string()),
            "{l:?}"
        );
        assert!(
            l.contains(&"accept-language: en-us,en;q=0.9".to_string()),
            "{l:?}"
        );
        assert!(!names(&raw).contains(&"cookie".to_string()));
        assert!(!names(&raw).contains(&"accept-encoding".to_string()));
        assert!(raw.ends_with(b"{\"q\":1}"), "body sent whole");
    }

    // ---- #123: one body framing rule for both fetchers ----

    /// The body shapes of the #123 matrix: absent, empty, small.
    const BODIES: &[Option<&[u8]>] = &[None, Some(b""), Some(b"{\"q\":1}")];

    /// Framing and routing headers an agent may try to set: none of them reaches the wire.
    const AGENT_FRAMING: &[(&str, &str)] = &[
        ("Content-Length", "999"),
        ("content-length", "1"),
        ("Transfer-Encoding", "chunked"),
        ("Host", "evil.example"),
    ];

    fn with_body(url: String, method: &str, body: Option<&[u8]>) -> HttpRequest {
        HttpRequest {
            url,
            method: method.into(),
            headers: hdrs(AGENT_FRAMING),
            body: body.map(<[u8]>::to_vec),
        }
    }

    /// The framing and routing lines of a raw request, in order: every `content-length`,
    /// `transfer-encoding` and `host`.
    fn framing(raw: &[u8]) -> Vec<String> {
        lines(raw)
            .into_iter()
            .filter(|l| {
                ["content-length:", "transfer-encoding:", "host:"]
                    .iter()
                    .any(|p| l.starts_with(p))
            })
            .collect()
    }

    /// The request hyper writes for what the Tor path sends, without the circuit: the parts
    /// `TorFetcher::fetch` hands the Tor client (`tor_request_parts`), put together as
    /// `zcash_client_backend` 0.26.0 puts them together (`tor/http.rs`, `make_http_request`:
    /// the caller's headers, the method, the whole URL, the body, then `host` set from the
    /// URL), through hyper's http1 encoder over a local pipe.
    async fn tor_wire(req: &HttpRequest) -> Vec<u8> {
        let TorPlan {
            uri,
            method,
            planned,
            ..
        } = plan_tor_request(req).unwrap();
        let (set_headers, body) = tor_request_parts(planned);
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(Io(client))
            .await
            .unwrap();
        tokio::spawn(conn);
        let host = uri.authority().unwrap().as_str().to_string();
        let b = set_headers(hyper::Request::builder()).uri(uri);
        let mut request = match method {
            TorMethod::Get => b
                .method("GET")
                .body(http_body_util::Either::Left(http_body_util::Empty::<
                    hyper::body::Bytes,
                >::new()))
                .unwrap(),
            TorMethod::Post => b
                .method("POST")
                .body(http_body_util::Either::Right(body))
                .unwrap(),
        };
        request.headers_mut().insert(
            hyper::header::HOST,
            hyper::header::HeaderValue::from_str(&host).unwrap(),
        );
        let send = tokio::spawn(sender.send_request(request));
        // A body shorter than its `content-length` would be waited for without end.
        let raw = tokio::time::timeout(Duration::from_secs(5), read_request(&mut server))
            .await
            .expect("the Tor request was not written whole");
        send.abort();
        raw
    }

    /// Header names of a raw request, sorted, without `host` (each path sets its own).
    fn sorted_names(raw: &[u8]) -> Vec<String> {
        let mut n = names(raw);
        n.retain(|x| x != "host");
        n.sort();
        n
    }

    // #123: an empty or absent body goes out the same on both paths, and on the wire: a
    // body-carrying method (POST, PUT) always says `content-length`, `0` when there is no body;
    // GET and HEAD say nothing. Checked against the local server (clearnet) and hyper's encoder
    // on the Tor path's request (Tor fetches GET and POST only).
    #[tokio::test]
    async fn both_fetchers_frame_an_empty_or_absent_body_alike_on_the_wire() {
        let (dir, port, task, cap) = tls_server_capture(OK).await;
        let fetcher = local_fetcher(&dir);
        for method in ["GET", "HEAD", "POST", "PUT"] {
            for body in BODIES {
                if is_bodyless(method) && body.is_some_and(|b| !b.is_empty()) {
                    continue; // refused by both (`a_get_or_head_with_a_body_is_refused_by_both_fetchers`)
                }
                let req = with_body(format!("https://localhost:{port}/x"), method, *body);
                fetcher.fetch(&req).await.unwrap();
                let clear = last(&cap);
                // Exactly these lines, whatever the agent sent: one computed `content-length`
                // (none on GET and HEAD), no `transfer-encoding`, the `host` of the URL.
                let mut want: Vec<String> = (!is_bodyless(method))
                    .then(|| format!("content-length: {}", body.unwrap_or_default().len()))
                    .into_iter()
                    .collect();
                want.push(format!("host: localhost:{port}"));
                want.sort();
                let sorted_framing = |raw: &[u8]| {
                    let mut f = framing(raw);
                    f.sort();
                    f
                };
                assert_eq!(
                    sorted_framing(&clear),
                    want,
                    "{method} {body:?}: {:?}",
                    lines(&clear)
                );
                if matches!(method, "GET" | "POST") {
                    let tor = tor_wire(&req).await;
                    assert_eq!(
                        sorted_names(&clear),
                        sorted_names(&tor),
                        "{method} {body:?}: clearnet {:?} / tor {:?}",
                        lines(&clear),
                        lines(&tor)
                    );
                    assert_eq!(
                        sorted_framing(&tor),
                        want,
                        "{method} {body:?}: {:?}",
                        lines(&tor)
                    );
                    let sent = |raw: &[u8]| raw.ends_with(body.unwrap_or_default());
                    assert!(sent(&clear) && sent(&tor), "{method} {body:?}: body bytes");
                }
            }
        }
        task.abort();
    }

    // #123: both fetchers send what one function plans. For every method and body shape the
    // Tor plan is the clearnet plan (or Tor refuses the method before any traffic), and the
    // framing is the one rule: `content-length` always on POST and PUT (`0` without a body),
    // never on GET or HEAD; an empty body is sent as no body bytes.
    #[test]
    fn both_fetchers_plan_the_same_request_for_every_body_shape() {
        for method in ["GET", "head", "POST", "put"] {
            for body in BODIES {
                let req = with_body("https://a.example/x".into(), method, *body);
                let tor = plan_tor_request(&req);
                let clear = plan_request(&req);
                if is_bodyless(method) && body.is_some_and(|b| !b.is_empty()) {
                    assert!(clear.unwrap_err().contains("cannot carry a body"));
                    assert!(tor.unwrap_err().contains("cannot carry a body"));
                    continue;
                }
                let clear = clear.unwrap();
                match tor {
                    Ok(t) => assert_eq!(t.planned, clear, "{method} {body:?}"),
                    Err(e) => {
                        assert!(e.contains("not supported over Tor"), "{method}: {e}");
                        assert!(
                            matches!(method, "head" | "put"),
                            "{method} refused over Tor"
                        );
                    }
                }
                let len: Vec<_> = clear
                    .headers
                    .iter()
                    .filter(|(k, _)| *k == "content-length")
                    .map(|(_, v)| v.as_str())
                    .collect();
                let want = body.unwrap_or_default().len().to_string();
                let want: Vec<&str> = if is_bodyless(method) {
                    vec![]
                } else {
                    vec![want.as_str()]
                };
                assert_eq!(len, want, "{method} {body:?}");
                assert!(
                    !clear
                        .headers
                        .iter()
                        .any(|(k, _)| matches!(*k, "transfer-encoding" | "host")),
                    "{method} {body:?}: {:?}",
                    clear.headers
                );
                assert_eq!(
                    clear.body,
                    body.filter(|b| !b.is_empty()),
                    "{method} {body:?}"
                );
            }
        }
    }

    #[test]
    fn content_length_rule_by_method() {
        for m in ["POST", "put", "PATCH"] {
            assert_eq!(content_length(m, None), Some(0), "{m}");
            assert_eq!(content_length(m, Some(b"")), Some(0), "{m}");
            assert_eq!(content_length(m, Some(b"abc")), Some(3), "{m}");
        }
        for m in ["GET", "HEAD", "DELETE"] {
            assert_eq!(content_length(m, None), None, "{m}");
            assert_eq!(content_length(m, Some(b"")), None, "{m}");
        }
        assert_eq!(content_length("DELETE", Some(b"abc")), Some(3));
    }
}
