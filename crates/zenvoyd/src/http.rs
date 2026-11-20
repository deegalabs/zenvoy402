//! Merchant fetchers used by `pay_and_fetch`: https only, no redirects, bounded time and size,
//! over clearnet or Tor (ADR-0013).

use std::time::Duration;

use async_trait::async_trait;

use crate::flow::{is_bodyless, FetchError, Fetcher, HttpRequest, HttpResponse};

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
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
/// that occurrence); `accept: */*` when the agent gave none. Nothing else reaches the merchant.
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

pub struct HttpsFetcher {
    client: reqwest::Client,
}

impl HttpsFetcher {
    /// `extra_root_ca`: optional PEM file with an additional trusted root (operator-only, for
    /// private merchants or the demo merchant). Public web PKI roots stay trusted.
    pub fn new(extra_root_ca: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30));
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

#[async_trait]
impl Fetcher for HttpsFetcher {
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
        let method = match req.method.to_ascii_uppercase().as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE,
            "HEAD" => reqwest::Method::HEAD,
            other => return Err(format!("method {other} not supported").into()),
        };
        let body = request_body(req)?;
        let mut builder = self.client.request(method, &req.url);
        for (k, v) in outgoing_headers(&req.headers)? {
            builder = builder.header(k, v);
        }
        if let Some(body) = body {
            builder = builder.body(body.to_vec());
        }
        let mut resp = builder.send().await.map_err(|e| e.to_string())?;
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
            if body.len() + chunk.len() > MAX_BODY_BYTES {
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

/// Adds the already-validated `outgoing_headers` to a hyper request builder (Tor path).
fn apply_headers(
    mut b: hyper::http::request::Builder,
    headers: &[(&'static str, String)],
) -> hyper::http::request::Builder {
    for (k, v) in headers {
        b = b.header(*k, v.as_str());
    }
    b
}

/// The merchant-side fetcher selected at startup: clearnet HTTPS or Tor (ADR-0013).
pub enum MerchantFetcher {
    Direct(HttpsFetcher),
    Tor(TorFetcher),
}

#[async_trait]
impl Fetcher for MerchantFetcher {
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
        match self {
            MerchantFetcher::Direct(f) => f.fetch(req).await,
            MerchantFetcher::Tor(f) => f.fetch(req).await,
        }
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

/// Validates a request before any Tor traffic: https only, GET/POST only, a host present, no
/// body on a GET (`request_body`, the clearnet rule; the GET path sends none).
fn plan_tor_request(req: &HttpRequest) -> Result<(hyper::Uri, String, TorMethod), String> {
    request_body(req)?;
    let uri: hyper::Uri = req.url.parse().map_err(|_| "invalid URL".to_string())?;
    if uri.scheme_str() != Some("https") {
        return Err("only https URLs are fetched".into());
    }
    let host = uri.host().ok_or("URL has no host")?.to_string();
    let method = match req.method.to_ascii_uppercase().as_str() {
        "GET" => TorMethod::Get,
        "POST" => TorMethod::Post,
        other => {
            return Err(format!(
                "method {other} is not supported over Tor (GET and POST only)"
            ))
        }
    };
    Ok((uri, host, method))
}

/// A response body read over Tor: whole, or over `MAX_BODY_BYTES` (reading stopped there).
/// A value rather than an error, so the flow can tell it from a failure (#116).
#[derive(Debug, PartialEq, Eq)]
enum Capped {
    Body(Vec<u8>),
    TooLarge,
}

/// Reads a response body, stopping at `MAX_BODY_BYTES`.
async fn read_capped(
    mut body: hyper::body::Incoming,
) -> Result<Capped, zcash_client_backend::tor::Error> {
    use http_body_util::BodyExt;
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(std::io::Error::other)?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > MAX_BODY_BYTES {
                return Ok(Capped::TooLarge);
            }
            out.extend_from_slice(data);
        }
    }
    Ok(Capped::Body(out))
}

/// Fetches merchant URLs over Tor: https only, GET/POST only, no redirects, no retries, 10 MiB
/// cap, Arti timeouts (30 s connect, 60 s headers, 60 s body). Never falls back to clearnet.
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
impl Fetcher for TorFetcher {
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
        let (uri, host, method) = plan_tor_request(req)?;
        let headers = outgoing_headers(&req.headers)?;
        let set_headers = move |b: hyper::http::request::Builder| apply_headers(b, &headers);
        let client = self.circuits.get(&host, || self.tor.isolated_client());
        let resp = match method {
            TorMethod::Get => {
                client
                    .http_get(uri, set_headers, read_capped, 0, |_| None)
                    .await
            }
            TorMethod::Post => {
                let body = http_body_util::Full::new(hyper::body::Bytes::from(
                    req.body.clone().unwrap_or_default(),
                ));
                client
                    .http_post(uri, set_headers, body, read_capped, 0, |_| None)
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
        let captured: Captured = Arc::default();
        let cap = captured.clone();
        let _ = rustls::crypto::ring::default_provider().install_default();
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
        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), ca_cert.pem()).unwrap();

        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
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
        (dir, port, task, captured)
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
    async fn redirects_are_returned_not_followed() {
        let (dir, port, task) = tls_server(
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
        let resp = fetcher
            .fetch(&get(format!("https://localhost:{port}/paid")))
            .await
            .unwrap();
        assert_eq!(resp.status, 302);
        assert_eq!(resp.header("location"), Some("https://evil.example/steal"));
        task.abort();
    }

    #[tokio::test]
    async fn untrusted_certificates_are_refused_without_the_extra_ca() {
        let (_dir, port, task) =
            tls_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        let fetcher = HttpsFetcher::new(None).unwrap();
        assert!(fetcher
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .is_err());
        task.abort();
    }

    #[tokio::test]
    async fn plain_http_is_refused_by_the_client() {
        let fetcher = HttpsFetcher::new(None).unwrap();
        assert!(fetcher
            .fetch(&get("http://127.0.0.1:9/".into()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        // Declares and sends just over 10 MiB.
        let (dir, port, task) = tls_server(oversized_ok()).await;
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
        assert!(err.message.contains("10 MiB"), "{}", err.message);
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
        let got = tokio::time::timeout(Duration::from_secs(20), read_capped(body))
            .await
            .expect("the reader went on past the limit");
        assert!(matches!(got, Ok(Capped::TooLarge)));
        let (body, _keep) = incoming(MAX_BODY_BYTES, MAX_BODY_BYTES).await;
        let got = tokio::time::timeout(Duration::from_secs(20), read_capped(body))
            .await
            .expect("a body at the limit is read whole");
        assert!(matches!(got, Ok(Capped::Body(b)) if b.len() == MAX_BODY_BYTES));
    }

    #[test]
    fn tor_requests_are_validated_before_any_traffic() {
        let req = |url: &str, method: &str| HttpRequest {
            url: url.into(),
            method: method.into(),
            headers: vec![],
            body: None,
        };
        let (_, host, m) = plan_tor_request(&req("https://API.example.com/x", "get")).unwrap();
        assert_eq!((host.as_str(), m), ("API.example.com", TorMethod::Get));
        assert_eq!(
            plan_tor_request(&req("https://a.example/x", "POST"))
                .unwrap()
                .2,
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
        let req = get(format!("https://localhost:{port}/r?a=1#frag"));
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = last(&cap);
        assert!(
            raw.starts_with(b"GET /r?a=1 HTTP/1.1\r\n"),
            "{:?}",
            lines(&raw)
        );
        let (uri, _, _) = plan_tor_request(&req).unwrap();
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
        assert_eq!(plan_tor_request(&req).unwrap().2, TorMethod::Get);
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

    /// What the Tor path would put on the request: the same two steps `TorFetcher::fetch` runs.
    fn tor_request_builder(
        b: hyper::http::request::Builder,
        headers: &[(String, String)],
    ) -> hyper::http::request::Builder {
        apply_headers(b, &outgoing_headers(headers).unwrap())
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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

    /// Sends what the flow asks for to the local test server instead of `api.example.com`
    /// (the guard rejects URLs with ports), through the real `HttpsFetcher`.
    struct ToLocal {
        inner: HttpsFetcher,
        port: u16,
    }

    #[async_trait]
    impl Fetcher for ToLocal {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, FetchError> {
            let mut r = req.clone();
            r.url = r
                .url
                .replace("api.example.com", &format!("localhost:{}", self.port));
            self.inner.fetch(&r).await
        }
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
        use zenvoy_guard::{Guard, Ledger, LedgerKey, Policy, LEDGER_FILE};
        let (dir, port, task, cap) = tls_server_dyn(responder).await;
        let policy = Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = 60000\n"),
            "testnet",
        )
        .unwrap();
        let gdir = tempfile::tempdir().unwrap();
        let ledger = Ledger::create(
            &gdir.path().join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
            1,
        )
        .unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flow = crate::flow::Flow {
            fetcher: ToLocal {
                inner: HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap(),
                port,
            },
            payer: CountingPayer(calls.clone()),
            guard: Arc::new(std::sync::Mutex::new(
                Guard::new(policy, ledger)
                    .with_observed_spends(vec![])
                    // A chain view ahead of the test clock (ADR-0031).
                    .with_chain_view(u64::MAX / 2),
            )),
            pending: Default::default(),
            gate: Default::default(),
            config: crate::flow::FlowConfig {
                network: zenvoy_x402::ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(200),
                retry_interval: Duration::from_millis(5),
            },
            now: || 1_800_000_000,
        };
        let mut req = get(MERCHANT_URL.into());
        req.headers = agent_headers;
        let out = flow.pay_and_fetch(req).await;
        task.abort();
        (out, calls.load(std::sync::atomic::Ordering::SeqCst), cap)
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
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
}
