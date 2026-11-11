//! Merchant fetchers used by `pay_and_fetch`: https only, no redirects, bounded time and size,
//! over clearnet or Tor (ADR-0013).

use std::time::Duration;

use async_trait::async_trait;

use crate::flow::{Fetcher, HttpRequest, HttpResponse};

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// Request headers the agent may not set (hop-by-hop, routing, or owned by the protocol).
const BLOCKED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "proxy-authorization",
    "proxy-connection",
    "keep-alive",
];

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
            .timeout(Duration::from_secs(30))
            .user_agent(USER_AGENT);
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
        for (k, v) in &req.headers {
            if is_blocked_header(k) {
                continue;
            }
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

const USER_AGENT: &str = concat!("zenvoy402/", env!("CARGO_PKG_VERSION"));
/// Merchant hosts with a remembered isolated Tor circuit; beyond this the map is reset.
const MAX_CIRCUIT_HOSTS: usize = 256;

fn is_blocked_header(name: &str) -> bool {
    BLOCKED_REQUEST_HEADERS
        .iter()
        .any(|b| name.eq_ignore_ascii_case(b))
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
        let headers: Vec<(String, String)> = req
            .headers
            .iter()
            .filter(|(k, _)| !is_blocked_header(k))
            .cloned()
            .collect();
        let set_headers = move |mut b: hyper::http::request::Builder| {
            b = b.header("user-agent", USER_AGENT);
            for (k, v) in &headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b
        };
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
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.write_all(response).await;
                    let _ = tls.shutdown().await;
                }
            }
        });
        (dir, port, task)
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

    #[test]
    fn hop_by_hop_and_routing_headers_are_blocked() {
        for h in [
            "Host",
            "connection",
            "Transfer-Encoding",
            "proxy-authorization",
        ] {
            assert!(is_blocked_header(h), "{h}");
        }
        assert!(!is_blocked_header("accept"));
    }
}
