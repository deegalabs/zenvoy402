//! Local agent API (ADR-0011): newline-delimited JSON over a Unix domain socket (0600, in the
//! 0700 data dir) or, on Windows, a named pipe. No TCP listener. Requests are bounded in size;
//! responses never contain secrets, caps, balances or operator-level error detail.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{info, warn};
use zenvoy_guard::{Guard, SpendIntent};

use crate::{
    flow::{parse_url, AgentError, Flow, HttpRequest},
    http::MerchantFetcher,
    service::WalletHandle,
};

pub const SOCKET_FILE: &str = "zenvoyd.sock";
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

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

    /// Dry run: would a payment of `amount_zats` to `pay_to` for `url` be allowed now?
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
        let verdict = guard.check(
            &SpendIntent {
                https: target.https,
                host: &target.host,
                resource: &target.resource,
                pay_to,
                amount_zats: amount,
            },
            crate::unix_now(),
        );
        Ok(match verdict {
            Ok(()) => json!({ "allowed": true }),
            Err(d) => json!({ "allowed": false, "code": d.code() }),
        })
    }

    async fn status(&self) -> Result<Value, AgentError> {
        let paused = self
            .guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_paused();
        let s = self.wallet.status().await.map_err(|detail| {
            warn!(detail = %detail, "status unavailable");
            AgentError::coarse("unavailable", "wallet status unavailable")
        })?;
        Ok(json!({
            "paused": paused,
            "synced": s.fully_scanned >= s.chain_tip,
            "chain_tip": s.chain_tip,
            "spendable_notes": s.ironwood_notes_above_min,
        }))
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

fn error_response(id: Value, e: &AgentError) -> Value {
    let mut err = json!({ "code": e.code, "message": e.message });
    if let Some(t) = &e.txid {
        err["txid"] = json!(t);
    }
    json!({ "id": id, "ok": false, "error": err })
}

/// Reads one line of at most `MAX_REQUEST_BYTES`; `Ok(None)` on EOF.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Option<String>> {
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
        if buf.len() + chunk.len() > MAX_REQUEST_BYTES {
            return Err(anyhow!("request exceeds {MAX_REQUEST_BYTES} bytes"));
        }
        buf.extend_from_slice(chunk);
        let consumed = done.unwrap_or(available.len());
        r.consume(consumed);
        if done.is_some() {
            return Ok(Some(String::from_utf8(buf)?));
        }
    }
}

async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(api: Arc<Api>, stream: S) {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);
    loop {
        let line = match read_bounded_line(&mut rd).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                warn!(error = %e, "closing agent connection");
                let resp = error_response(
                    Value::Null,
                    &AgentError::coarse("invalid_request", "request too large or not UTF-8"),
                );
                let _ = wr.write_all(format!("{resp}\n").as_bytes()).await;
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = api.handle(&line).await;
        if wr.write_all(format!("{resp}\n").as_bytes()).await.is_err() {
            break;
        }
    }
}

#[cfg(unix)]
pub async fn serve(api: Arc<Api>, endpoint: &Path, mode: u32) -> Result<()> {
    let listener = bind_unix(endpoint, mode)?;
    info!(socket = %endpoint.display(), mode = %format!("{mode:o}"), "agent API listening");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(serve_connection(api.clone(), stream));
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
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&name)?;
    info!(pipe = %name, "agent API listening");
    loop {
        server.connect().await?;
        let connected = server;
        server = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&name)?;
        tokio::spawn(serve_connection(api.clone(), connected));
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
    use super::*;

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
        let big = vec![b'a'; MAX_REQUEST_BYTES + 10];
        let mut r = BufReader::new(&big[..]);
        assert!(read_bounded_line(&mut r).await.is_err());
        let mut ok = BufReader::new(&b"{\"x\":1}\nnext"[..]);
        assert_eq!(
            read_bounded_line(&mut ok).await.unwrap().as_deref(),
            Some("{\"x\":1}")
        );
        assert_eq!(
            read_bounded_line(&mut ok).await.unwrap().as_deref(),
            Some("next")
        );
        assert_eq!(read_bounded_line(&mut ok).await.unwrap(), None);
    }
}
