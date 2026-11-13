//! Merchant fetchers used by `pay_and_fetch`: https only, no redirects, bounded time and size,
//! over clearnet or Tor (ADR-0013).

use std::time::Duration;

use async_trait::async_trait;

use crate::flow::{Fetcher, HttpRequest, HttpResponse};

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// The only request headers an agent may pass to a merchant (case-insensitive); everything else
/// is dropped. A merchant API needs these; the rest identifies or fingerprints the agent's stack
/// (ADR-0013 amendment, 2026-11-13). `user-agent`, `cookie`, `referer`, `origin`, `from`, `via`,
/// `x-forwarded-*`, hop-by-hop headers and the payment headers are deliberately absent.
const FORWARDED_REQUEST_HEADERS: &[&str] = &[
    // Content negotiation the API may require; a fixed `*/*` is sent when the agent gives none.
    "accept",
    // Locale of the response body; one coarse tag, only if the agent asks for it.
    "accept-language",
    // Describes the request body; without it POST bodies are ambiguous to the merchant.
    "content-type",
    // Credentials the merchant API itself issued to this agent (not an identifier we invent).
    "authorization",
];
/// The same on clearnet and Tor, never agent-settable. No product name and no version, and not a
/// browser string either (the TLS fingerprint would contradict it).
const USER_AGENT: &str = "http-client";
const DEFAULT_ACCEPT: &str = "*/*";
const MAX_HEADER_VALUE_BYTES: usize = 2048;

/// Visible ASCII plus space and tab; no CR, LF, NUL or non-ASCII; bounded; not empty.
fn header_value_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_HEADER_VALUE_BYTES
        && v.bytes().all(|c| c == b'\t' || (0x20..=0x7e).contains(&c))
}

/// The one rule for both fetchers: the daemon's `user-agent`, then the agent's allowlisted and
/// valid headers (first occurrence wins; a bad value drops that header), then `accept: */*`
/// when the agent gave none. Nothing else reaches the merchant.
fn outgoing_headers(agent_headers: &[(String, String)]) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = vec![("user-agent", USER_AGENT.to_string())];
    for (k, v) in agent_headers {
        let Some(name) = FORWARDED_REQUEST_HEADERS
            .iter()
            .find(|a| k.eq_ignore_ascii_case(a))
        else {
            continue;
        };
        if !header_value_ok(v) || out.iter().any(|(n, _)| n == name) {
            continue;
        }
        out.push((name, v.clone()));
    }
    if !out.iter().any(|(n, _)| *n == "accept") {
        out.push(("accept", DEFAULT_ACCEPT.to_string()));
    }
    out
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
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let method = match req.method.to_ascii_uppercase().as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE,
            "HEAD" => reqwest::Method::HEAD,
            other => return Err(format!("method {other} not supported")),
        };
        let mut builder = self.client.request(method, &req.url);
        for (k, v) in outgoing_headers(&req.headers) {
            builder = builder.header(k, v);
        }
        if let Some(body) = &req.body {
            builder = builder.body(body.clone());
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
                return Err("response body exceeds 10 MiB".into());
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

/// Adds the request headers for the Tor path to a hyper request builder.
fn tor_request_builder(
    mut b: hyper::http::request::Builder,
    agent_headers: &[(String, String)],
) -> hyper::http::request::Builder {
    for (k, v) in outgoing_headers(agent_headers) {
        b = b.header(k, v);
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
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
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

/// Validates a request before any Tor traffic: https only, GET/POST only, a host present.
fn plan_tor_request(req: &HttpRequest) -> Result<(hyper::Uri, String, TorMethod), String> {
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

/// Reads a response body, refusing anything over `MAX_BODY_BYTES`.
async fn read_capped(
    mut body: hyper::body::Incoming,
) -> Result<Vec<u8>, zcash_client_backend::tor::Error> {
    use http_body_util::BodyExt;
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(std::io::Error::other)?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > MAX_BODY_BYTES {
                return Err(std::io::Error::other("response body exceeds 10 MiB").into());
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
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
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let (uri, host, method) = plan_tor_request(req)?;
        let headers = req.headers.clone();
        let set_headers = move |b: hyper::http::request::Builder| tor_request_builder(b, &headers);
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
        .map_err(|e| format!("tor: {e}"))?;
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
        Ok(HttpResponse {
            status,
            headers,
            body: resp.into_body(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Local TLS server (test CA) that answers every request with `response`.
    async fn tls_server(
        response: &'static [u8],
    ) -> (tempfile::TempDir, u16, tokio::task::JoinHandle<()>) {
        let (dir, port, task, _) = tls_server_capture(response).await;
        (dir, port, task)
    }

    type Captured = Arc<std::sync::Mutex<Vec<u8>>>;

    /// Like `tls_server`, and also records the raw bytes of the last request it received.
    async fn tls_server_capture(
        response: &'static [u8],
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
                    let mut buf = [0u8; 4096];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    if let Ok(mut g) = cap.lock() {
                        *g = buf[..n].to_vec();
                    }
                    let _ = tls.write_all(response).await;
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
        static BIG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let body = BIG.get_or_init(|| {
            let n = MAX_BODY_BYTES + 1;
            let mut v =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
                    .into_bytes();
            v.extend(std::iter::repeat_n(b'a', n));
            v
        });
        let (dir, port, task) = tls_server(body.as_slice()).await;
        let fetcher = HttpsFetcher::new(Some(&dir.path().join("ca.pem"))).unwrap();
        let err = fetcher
            .fetch(&get(format!("https://localhost:{port}/")))
            .await
            .unwrap_err();
        assert!(err.contains("10 MiB"), "{err}");
        task.abort();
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
        ("PAYMENT-SIGNATURE", "forged"),
        ("X-PAYMENT", "forged"),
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
        let raw = cap.lock().unwrap().clone();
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
        let oversized = "a".repeat(MAX_HEADER_VALUE_BYTES + 1);
        req.headers = vec![
            ("Accept".into(), "text/plain\r\nX-Injected: 1".into()),
            ("Accept-Language".into(), "fr\u{e9}".into()),
            ("Authorization".into(), oversized),
            ("Content-Type".into(), "bad\0value".into()),
        ];
        fetcher.fetch(&req).await.unwrap();
        task.abort();
        let raw = cap.lock().unwrap().clone();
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
        let raw = cap.lock().unwrap().clone();
        let mut n = names(&raw);
        n.retain(|x| x != "host");
        n.sort();
        assert_eq!(n, ["accept", "user-agent"], "{n:?}");
        assert!(lines(&raw).contains(&"accept: */*".to_string()));
    }

    #[test]
    fn user_agent_is_generic() {
        let ua = USER_AGENT.to_ascii_lowercase();
        assert!(!ua.contains("zenvoy"), "{ua}");
        assert!(!ua.contains(env!("CARGO_PKG_VERSION")), "{ua}");
    }

    #[test]
    fn protocol_and_hop_by_hop_headers_cannot_be_set_by_the_agent() {
        let h = hdrs(&[
            ("Host", "evil.example"),
            ("connection", "upgrade"),
            ("Transfer-Encoding", "chunked"),
            ("Content-Length", "0"),
            ("proxy-authorization", "x"),
            ("PAYMENT-SIGNATURE", "x"),
            ("x-payment", "x"),
        ]);
        let names: Vec<_> = outgoing_headers(&h).iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["user-agent", "accept"]);
    }
}
