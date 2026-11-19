//! What the untrusted agent sends, parsed: one request line of the agent API (ADR-0011) and
//! the URL inside it. Pure functions of their input, with no dependency on the rest of the
//! daemon, so the fuzz targets (`fuzz/`, #41) and the corpus replay test include this file by
//! path and run the same code the daemon runs. Keep it that way: no `crate::` imports.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

/// A request line that is not a well-formed call. The agent gets `invalid_request` and
/// `message`; `id` is echoed so it can match the answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Reject {
    pub id: Value,
    pub message: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PayAndFetch {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub url: String,
    pub pay_to: String,
    pub amount_zats: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    PayAndFetch(PayAndFetch),
    Check(Check),
    Status,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: Value,
    pub call: Call,
}

/// Parses one request line. Every refusal is a [`Reject`]; nothing here can fail otherwise.
pub fn parse_request(line: &str) -> Result<Request, Reject> {
    let req: Value = serde_json::from_str(line).map_err(|_| Reject {
        id: Value::Null,
        message: "request is not valid JSON",
    })?;
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let reject = |message| Reject {
        id: id.clone(),
        message,
    };
    let empty = Value::Object(Default::default());
    let params = req.get("params").unwrap_or(&empty);
    let text = |key: &str, missing: &'static str| {
        params
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| reject(missing))
    };
    let call = match req.get("method").and_then(Value::as_str) {
        Some("pay_and_fetch") => {
            let url = text("url", "missing url")?;
            let method = params
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_string();
            let mut headers = Vec::new();
            if let Some(map) = params.get("headers").and_then(Value::as_object) {
                for (k, v) in map {
                    let v = v
                        .as_str()
                        .ok_or_else(|| reject("header values must be strings"))?;
                    headers.push((k.clone(), v.to_string()));
                }
            }
            let body = match params.get("body_base64").and_then(Value::as_str) {
                Some(b) => Some(
                    STANDARD
                        .decode(b)
                        .map_err(|_| reject("body_base64 is not base64"))?,
                ),
                None => None,
            };
            Call::PayAndFetch(PayAndFetch {
                url,
                method,
                headers,
                body,
            })
        }
        Some("check") => {
            let url = text("url", "missing url")?;
            let pay_to = text("pay_to", "missing pay_to")?;
            let amount_zats = params
                .get("amount_zats")
                .and_then(Value::as_u64)
                .ok_or_else(|| reject("missing amount_zats"))?;
            Call::Check(Check {
                url,
                pay_to,
                amount_zats,
            })
        }
        Some("status") => Call::Status,
        _ => return Err(reject("unknown method")),
    };
    Ok(Request { id, call })
}

pub struct UrlTarget {
    pub https: bool,
    pub host: String,
    pub resource: String,
}

/// Strict URL split: scheme, authority, path. Userinfo is rejected (`https://ok.com@evil.com`);
/// ports and odd hosts are passed through and rejected by the guard's host normalization.
pub fn parse_url(url: &str) -> Result<UrlTarget, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with https:// or http://".into());
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') {
        return Err("URLs with userinfo are not allowed".into());
    }
    if authority.is_empty() {
        return Err("URL has no host".into());
    }
    let resource = if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    };
    Ok(UrlTarget {
        https,
        host: authority.to_string(),
        resource,
    })
}
