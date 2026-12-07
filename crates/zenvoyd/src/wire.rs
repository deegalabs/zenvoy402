//! What the untrusted agent sends, parsed: one request line of the agent API (ADR-0011), the
//! URL inside it, and the Tor fetcher's reading of that URL. Pure functions of their input, with
//! no dependency on the rest of the daemon, so the fuzz targets (`fuzz/`, #41) and the corpus
//! replay test include this file by path and run the same code the daemon runs. Keep it that
//! way: no `crate::` imports, and no crate the fuzz tree lacks (`serde`, `serde_json`,
//! `base64`, `hyper`).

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
    /// Stop at the challenge and return the guard's verdict; never pay (#79).
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    PayAndFetch(PayAndFetch),
    Status,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: Value,
    pub call: Call,
}

/// The longest string `id` accepted, in bytes. The id is echoed in the answer, so it is bounded
/// to keep the answer line's size known (#122); a client needs no more to match answers.
pub const MAX_ID_BYTES: usize = 256;

/// The refusal of an `id` that is not null, an integer or a short string.
pub const BAD_ID: &str = "id must be null, an integer or a string of at most 256 bytes";

/// Whether `id` may be echoed: absent or null, an integer (no fraction or exponent), or a string
/// of at most [`MAX_ID_BYTES`] bytes.
fn id_ok(id: &Value) -> bool {
    match id {
        Value::Null => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::String(t) => t.len() <= MAX_ID_BYTES,
        _ => false,
    }
}

/// Keys a request line may carry at its top level.
const TOP_LEVEL_KEYS: &[&str] = &["id", "method", "params"];
/// Parameters `pay_and_fetch` reads; any other is refused.
const PAY_AND_FETCH_KEYS: &[&str] = &["url", "method", "headers", "body_base64", "dry_run"];

/// Deserializes any JSON value and fails on an object that repeats a key, at any depth.
/// `serde_json::Value` keeps the last of repeated keys; the parser refuses them instead.
struct NoRepeatedKeys;

impl<'de> serde::Deserialize<'de> for NoRepeatedKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoRepeatedKeysVisitor)
    }
}

struct NoRepeatedKeysVisitor;

impl<'de> serde::de::Visitor<'de> for NoRepeatedKeysVisitor {
    type Value = NoRepeatedKeys;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(NoRepeatedKeys)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(NoRepeatedKeys)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(NoRepeatedKeys)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(NoRepeatedKeys)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(NoRepeatedKeys)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoRepeatedKeys)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<NoRepeatedKeys>()?.is_some() {}
        Ok(NoRepeatedKeys)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("repeated key"));
            }
            map.next_value::<NoRepeatedKeys>()?;
        }
        Ok(NoRepeatedKeys)
    }
}

/// Whether `v`, when an object, has only keys from `allowed`. Anything but an object passes.
fn only_keys(v: &Value, allowed: &[&str]) -> bool {
    v.as_object()
        .is_none_or(|m| m.keys().all(|k| allowed.contains(&k.as_str())))
}

/// Parses one request line. Every refusal is a [`Reject`]; nothing here can fail otherwise.
/// The dry_run flag is parsed strictly on every route: a line with a repeated key, a key
/// other than `id`, `method` and `params`, or a parameter the method does not read is refused.
pub fn parse_request(line: &str) -> Result<Request, Reject> {
    let req: Value = serde_json::from_str(line).map_err(|_| Reject {
        id: Value::Null,
        message: "request is not valid JSON",
    })?;
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    // An id that may not be echoed is not echoed: the refusal carries null.
    if !id_ok(&id) {
        return Err(Reject {
            id: Value::Null,
            message: BAD_ID,
        });
    }
    let reject = |message| Reject {
        id: id.clone(),
        message,
    };
    if serde_json::from_str::<NoRepeatedKeys>(line).is_err() {
        return Err(reject("repeated key in request"));
    }
    if !only_keys(&req, TOP_LEVEL_KEYS) {
        return Err(reject("unknown field in request"));
    }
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
            if !only_keys(params, PAY_AND_FETCH_KEYS) {
                return Err(reject("unknown parameter"));
            }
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
            // Absent is false. Any value other than a JSON boolean is refused, never read as
            // false: a dry run spelled `"true"` must not turn into a payment (#79).
            let dry_run = match params.get("dry_run") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| reject("dry_run must be a boolean"))?,
            };
            Call::PayAndFetch(PayAndFetch {
                url,
                method,
                headers,
                body,
                dry_run,
            })
        }
        Some("status") => {
            if !only_keys(params, &[]) {
                return Err(reject("unknown parameter"));
            }
            Call::Status
        }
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

/// The URI the Tor fetcher sends and the host it connects to. `zcash_client_backend`'s Tor
/// client connects to `uri.host()` and `uri.port_u16()` of this `hyper::Uri`, a different parser
/// from the `url` crate the clearnet client uses, so the fuzz target `url_host` compares this
/// function, not a copy of it, with the guard (#91, I-139). https only; a refusal happens before
/// any Tor traffic.
pub fn tor_target(url: &str) -> Result<(hyper::Uri, String), String> {
    let uri: hyper::Uri = url.parse().map_err(|_| "invalid URL".to_string())?;
    if uri.scheme_str() != Some("https") {
        return Err("only https URLs are fetched".into());
    }
    let host = uri.host().ok_or("URL has no host")?.to_string();
    Ok((uri, host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Every refusal of a request line: the message the agent gets and the id echoed with it.
    /// The messages are part of the agent API (docs/API.md); a change here is a change there.
    #[test]
    fn refusals_carry_the_documented_message_and_the_requests_id() {
        let table: &[(&str, Value, &str)] = &[
            ("not json", Value::Null, "request is not valid JSON"),
            ("", Value::Null, "request is not valid JSON"),
            (r#"{"id":7,"method":"nope"}"#, json!(7), "unknown method"),
            (r#"{"id":"a"}"#, json!("a"), "unknown method"),
            (r#"[1,2]"#, Value::Null, "unknown method"),
            (
                r#"{"id":1,"method":"pay_and_fetch"}"#,
                json!(1),
                "missing url",
            ),
            (
                r#"{"id":1,"method":"pay_and_fetch","params":{"url":5}}"#,
                json!(1),
                "missing url",
            ),
            (
                r#"{"id":2,"method":"pay_and_fetch","params":{"url":"https://a.example","headers":{"x":1}}}"#,
                json!(2),
                "header values must be strings",
            ),
            (
                r#"{"id":"k1","method":"pay_and_fetch","params":{"url":"https://a.example","body_base64":"***"}}"#,
                json!("k1"),
                "body_base64 is not base64",
            ),
            // #122: an id that may not be echoed is refused, and the refusal carries null.
            (r#"{"id":{"k":1},"method":"status"}"#, Value::Null, BAD_ID),
            (r#"{"id":[1,2],"method":"status"}"#, Value::Null, BAD_ID),
            (r#"{"id":1.5,"method":"status"}"#, Value::Null, BAD_ID),
            (r#"{"id":1e15,"method":"status"}"#, Value::Null, BAD_ID),
            (r#"{"id":true,"method":"status"}"#, Value::Null, BAD_ID),
            (
                r#"{"id":3,"method":"check","params":[]}"#,
                json!(3),
                "unknown method",
            ),
            (
                r#"{"id":4,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run":"true"}}"#,
                json!(4),
                "dry_run must be a boolean",
            ),
            (
                r#"{"id":4,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run":1}}"#,
                json!(4),
                "dry_run must be a boolean",
            ),
            (
                r#"{"id":4,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run":null}}"#,
                json!(4),
                "dry_run must be a boolean",
            ),
            // #79: the dry_run flag is parsed strictly on every route.
            (
                r#"{"id":5,"method":"pay_and_fetch","params":{"url":"https://a.example","dryRun":true}}"#,
                json!(5),
                "unknown parameter",
            ),
            (
                r#"{"id":5,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run ":true}}"#,
                json!(5),
                "unknown parameter",
            ),
            (
                r#"{"id":5,"method":"pay_and_fetch","dry_run":true,"params":{"url":"https://a.example"}}"#,
                json!(5),
                "unknown field in request",
            ),
            (
                r#"{"id":5,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run":true,"dry_run":false}}"#,
                json!(5),
                "repeated key in request",
            ),
            (
                r#"{"id":5,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run":"true","dry_run":false}}"#,
                json!(5),
                "repeated key in request",
            ),
            (
                r#"{"id":5,"method":"pay_and_fetch","params":{"url":"https://a.example","dry_run":true},"params":{"url":"https://a.example"}}"#,
                json!(5),
                "repeated key in request",
            ),
            (
                r#"{"id":5,"method":"pay_and_fetch","params":{"url":"https://a.example","headers":{"Accept":"a","Accept":"b"}}}"#,
                json!(5),
                "repeated key in request",
            ),
            (
                // In an object inside an array: the repeated-key check reads the whole line
                // before the field check (an array id is refused on its own, #122).
                r#"{"id":5,"x":[{"a":1,"a":2}],"method":"status"}"#,
                json!(5),
                "repeated key in request",
            ),
            (
                r#"{"id":5,"id":6,"method":"status"}"#,
                json!(6),
                "repeated key in request",
            ),
            (
                r#"{"id":5,"method":"status","params":{"dry_run":true}}"#,
                json!(5),
                "unknown parameter",
            ),
            // #79: `check` was removed before the first release; it is an unknown method now.
            (
                r#"{"id":3,"method":"check","params":{"url":"https://a.example","pay_to":"u","amount_zats":1}}"#,
                json!(3),
                "unknown method",
            ),
        ];
        for (line, id, message) in table {
            let rej = parse_request(line).expect_err(line);
            assert_eq!((&rej.id, rej.message), (id, *message), "{line}");
        }
    }

    // #122: the id is echoed, so it is bounded: null, an integer or a string of at
    // most 256 bytes. A refused id never comes back, and an accepted one comes back no longer
    // than six times its bytes (JSON escaping), whatever the request line's size.
    #[test]
    fn the_echoed_id_is_bounded() {
        let line = |id: &Value| json!({"id": id, "method": "status"}).to_string();
        for id in [
            Value::Null,
            json!(0),
            json!(-9_223_372_036_854_775_808_i64),
            json!(18_446_744_073_709_551_615_u64),
            json!("a".repeat(MAX_ID_BYTES)),
            json!("\u{1}".repeat(MAX_ID_BYTES)),
        ] {
            let r = parse_request(&line(&id)).unwrap();
            assert_eq!(r.id, id);
            assert!(r.id.to_string().len() <= 6 * MAX_ID_BYTES + 2);
        }
        let long = json!("a".repeat(MAX_ID_BYTES + 1));
        let many = json!(vec![1e15; 60_000]);
        for id in [long, many] {
            let rej = parse_request(&line(&id)).unwrap_err();
            assert_eq!((rej.id, rej.message), (Value::Null, BAD_ID));
        }
        // An absent id is null.
        assert_eq!(
            parse_request(r#"{"method":"status"}"#).unwrap().id,
            Value::Null
        );
    }

    #[test]
    fn accepted_lines_keep_their_id_and_defaults() {
        let r = parse_request(
            r#"{"id":9,"method":"pay_and_fetch","params":{"url":"https://a.example"}}"#,
        )
        .unwrap();
        assert_eq!(r.id, json!(9));
        assert_eq!(
            r.call,
            Call::PayAndFetch(PayAndFetch {
                url: "https://a.example".into(),
                method: "GET".into(),
                headers: vec![],
                body: None,
                dry_run: false,
            })
        );
        // Every key the clients send is accepted, and an escaped spelling of a key is that key.
        let full = parse_request(
            r#"{"id":1,"method":"pay_and_fetch","params":{"url":"https://a.example","method":"POST","headers":{"Accept":"a"},"body_base64":"e30=","dry\u005frun":true}}"#,
        )
        .unwrap();
        match full.call {
            Call::PayAndFetch(p) => assert!(p.dry_run && p.method == "POST"),
            other => panic!("{other:?}"),
        }
        assert!(parse_request(r#"{"id":1,"method":"status","params":{}}"#).is_ok());
        for (flag, want) in [("true", true), ("false", false)] {
            let line = format!(
                r#"{{"id":1,"method":"pay_and_fetch","params":{{"url":"https://a.example","dry_run":{flag}}}}}"#
            );
            match parse_request(&line).unwrap().call {
                Call::PayAndFetch(p) => assert_eq!(p.dry_run, want, "{line}"),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            parse_request(r#"{"method":"status"}"#).unwrap().id,
            Value::Null
        );
    }

    /// Name of a call, by an exhaustive match: a new `Call` variant does not compile here until
    /// it is named, which sends the author to the lists below and to docs/API.md (I-188).
    fn method_name(call: &Call) -> &'static str {
        match call {
            Call::PayAndFetch(_) => "pay_and_fetch",
            Call::Status => "status",
        }
    }

    /// The agent surface is exactly these methods (invariant 2: nothing on it changes policy).
    /// `agent check` of the reference client is a `pay_and_fetch` with `dry_run: true`, not a
    /// method; the `check` method was removed in #79 (docs/API.md, Versioning).
    const AGENT_METHODS: &[&str] = &["pay_and_fetch", "status"];

    /// Names the agent must never reach: operator commands of `zenvoyd`, the removed `check`,
    /// and near spellings of the two real methods.
    const NOT_AGENT_METHODS: &[&str] = &[
        "check",
        "pause",
        "resume",
        "send",
        "split",
        "ledger",
        "export",
        "policy",
        "policy-check",
        "reset",
        "unlock",
        "backup",
        "init",
        "run",
        "address",
        "set_policy",
        "set_limit",
        "reload",
        "shutdown",
        "PAY_AND_FETCH",
        "Status",
        "status ",
        "pay-and-fetch",
        "",
    ];

    #[test]
    fn the_agent_surface_is_exactly_the_listed_methods_and_nothing_an_operator_does() {
        for m in AGENT_METHODS {
            let line = if *m == "status" {
                r#"{"id":1,"method":"status"}"#.to_string()
            } else {
                format!(r#"{{"id":1,"method":"{m}","params":{{"url":"https://a.example"}}}}"#)
            };
            let req = parse_request(&line).expect("a listed method parses");
            assert_eq!(method_name(&req.call), *m);
        }
        for m in NOT_AGENT_METHODS {
            for params in [
                "",
                r#","params":{}"#,
                r#","params":{"url":"https://a.example"}"#,
            ] {
                let line = format!(r#"{{"id":9,"method":"{m}"{params}}}"#);
                let rej = parse_request(&line).expect_err("an operator name is not a method");
                assert_eq!(rej.message, "unknown method", "{line}");
                assert_eq!(rej.id, json!(9));
            }
        }
    }

    #[test]
    fn every_agent_method_is_documented_and_no_other_is() {
        let api = include_str!("../../../docs/API.md");
        let methods = api
            .split("\n## Methods\n")
            .nth(1)
            .expect("API.md has Methods");
        let methods = methods.split("\n## ").next().unwrap_or("");
        for m in AGENT_METHODS {
            assert!(
                methods.contains(&format!("\n### `{m}`\n")),
                "{m} undocumented"
            );
        }
        for m in NOT_AGENT_METHODS.iter().filter(|m| !m.is_empty()) {
            assert!(
                !methods.contains(&format!("\n### `{m}`\n")),
                "{m} documented as a method"
            );
        }
    }

    // #200: a path the guard's scope grammar accepts is the path both fetchers send. The Tor
    // fetcher builds its request from `tor_target`'s `hyper::Uri`, the clearnet one from
    // reqwest's `Url`; both must read the path as written, and the guard must see the same path.
    mod scope_paths {
        use super::super::{parse_url, tor_target};
        use proptest::prelude::*;
        use zenvoy_guard::path_in_scope_grammar;

        proptest! {
            #[test]
            fn an_accepted_path_reaches_both_fetchers_unchanged(
                path in "/[A-Za-z0-9._~/:@+,=%;\\\\ \t\r\n#-]{0,24}",
                query in "(\\?[a-z0-9=&./%]{0,8})?",
            ) {
                if path_in_scope_grammar(&path) {
                    let url = format!("https://h.example{path}{query}");
                    let (uri, host) = tor_target(&url).unwrap();
                    prop_assert_eq!(uri.path(), path.as_str());
                    prop_assert_eq!(host.as_str(), "h.example");
                    let parsed = reqwest::Url::parse(&url).unwrap();
                    prop_assert_eq!(parsed.path(), path.as_str());
                    let target = parse_url(&url).unwrap();
                    prop_assert!(target.resource.starts_with(path.as_str()));
                }
            }
        }
    }
}
