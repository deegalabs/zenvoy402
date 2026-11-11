//! HTTPS fetcher used by `pay_and_fetch`: https only, no redirects, bounded time and size.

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
            .user_agent(concat!("zenvoy402/", env!("CARGO_PKG_VERSION")));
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
            if BLOCKED_REQUEST_HEADERS
                .iter()
                .any(|b| k.eq_ignore_ascii_case(b))
            {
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
