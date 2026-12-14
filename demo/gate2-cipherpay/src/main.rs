//! DEMO ONLY — read-only explorer shim for the gate 2 run (demo/gate2-cipherpay/run.sh).
//!
//! CipherPay's self-hosted facilitator (cipherpay-api) reads the chain through an explorer HTTP
//! API (`ZECBLOCK_API_URL`). For the gate 2 run that URL points here, and this shim answers the
//! routes the facilitator calls from lightwalletd, so no CipherPay, ZecBlock or CipherScan service
//! is contacted. The response shapes follow the facilitator's client code and test fixtures at the
//! pinned commit (`src/scanner/{api,blocks,mempool}.rs`); the real explorer was never observed.
//!
//! What the facilitator trusts from this shim: the confirmation count and the transaction bytes.
//! It does not check that the bytes hash to the txid, so this shim could make it accept anything.
//! That is why the run's evidence says the facilitator's chain view came from us.
//!
//! Routes (all wrapped as `{data, meta}`):
//! - `GET /v1/network/blockchain-info` → `{blocks: tip}`
//! - `GET /v1/transactions/{txid}` → `{txid, confirmations, blockHeight?}`; `confirmations` is
//!   always present (0 unless mined on the main chain), `blockHeight` only when mined
//! - `GET /v1/transactions/{txid}/raw` → `{hex}`
//! - `GET /v1/mempool` → `{transactions: []}` (valid for the facilitator's scanner)
//! - `GET /v1/blocks/{h}` → 501: compact blocks cannot list every transaction, and the x402 path
//!   never asks for blocks; a call is logged so the transcript shows it
//!
//! Every lightwalletd call is bounded by `--timeout-secs` (default 5 s) so a slow upstream fails
//! fast instead of racing the 30 s timeouts of zenvoyd, the middleware and the facilitator.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{
    extract::{Path, State},
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use clap::Parser;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::{info, warn};
use zenvoy_demo_merchant::chain::{self, Lookup, LookupError};

#[derive(Parser)]
#[command(about = "DEMO ONLY read-only explorer shim over lightwalletd (gate 2)")]
struct Cli {
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    #[arg(long, default_value = "https://testnet.zec.rocks:443")]
    lightwalletd: String,
    /// Upper bound for each lightwalletd call, in seconds.
    #[arg(long, default_value_t = 5)]
    timeout_secs: u64,
}

struct Shim {
    lightwalletd: String,
    timeout: Duration,
    client: Mutex<Option<zenvoy_wallet::Client>>,
}

impl Shim {
    async fn client(&self) -> Result<zenvoy_wallet::Client, LookupError> {
        let mut slot = self.client.lock().await;
        if let Some(c) = slot.as_ref() {
            return Ok(c.clone());
        }
        let c = tokio::time::timeout(self.timeout, zenvoy_wallet::connect(&self.lightwalletd))
            .await
            .map_err(|_| LookupError::Timeout(self.timeout))?
            .map_err(|e| LookupError::Upstream(e.to_string()))?;
        *slot = Some(c.clone());
        Ok(c)
    }

    /// Drops the cached connection after an upstream failure so the next call reconnects.
    async fn forget(&self) {
        *self.client.lock().await = None;
    }

    async fn lookup(&self, txid: &str) -> Result<Lookup, LookupError> {
        chain::txid_to_filter_hash(txid)?;
        let mut c = self.client().await?;
        let r = chain::lookup(&mut c, txid, self.timeout).await;
        if matches!(r, Err(LookupError::Upstream(_) | LookupError::Timeout(_))) {
            self.forget().await;
        }
        r
    }

    async fn tip(&self) -> Result<u32, LookupError> {
        let mut c = self.client().await?;
        let r = tokio::time::timeout(self.timeout, zenvoy_wallet::latest_height(&mut c))
            .await
            .map_err(|_| LookupError::Timeout(self.timeout))
            .and_then(|r| r.map_err(|e| LookupError::Upstream(e.to_string())));
        if r.is_err() {
            self.forget().await;
        }
        r
    }
}

/// The explorer's `{data, meta}` wrapper; the facilitator requires `meta` to be an object.
fn envelope(data: Value) -> Value {
    json!({ "data": data, "meta": { "source": "zenvoy-gate2-shim (DEMO ONLY)" } })
}

/// `GET /v1/transactions/{txid}` body. `confirmations` is always a number, so the facilitator
/// never falls back to `blockHeight`; `blockHeight` appears only for a main-chain block.
fn transaction_body(txid: &str, found: &Lookup) -> Value {
    let mut data = json!({ "txid": txid, "confirmations": found.confirmations() });
    if let Some(h) = found.mined {
        data["blockHeight"] = json!(h);
    }
    envelope(data)
}

fn raw_body(found: &Lookup) -> Value {
    envelope(json!({ "hex": hex::encode(&found.data) }))
}

fn error_status(e: &LookupError) -> StatusCode {
    match e {
        LookupError::BadTxid => StatusCode::BAD_REQUEST,
        LookupError::NotFound => StatusCode::NOT_FOUND,
        LookupError::Upstream(_) | LookupError::Timeout(_) => StatusCode::BAD_GATEWAY,
    }
}

fn error_response(route: &str, txid: &str, e: &LookupError) -> Response {
    let status = error_status(e);
    warn!(route, txid, status = status.as_u16(), error = %e, "shim answer");
    (status, Json(json!({ "error": e.to_string() }))).into_response()
}

async fn blockchain_info(State(s): State<Arc<Shim>>) -> Response {
    match s.tip().await {
        Ok(tip) => {
            info!(route = "blockchain-info", tip, status = 200, "shim answer");
            Json(envelope(json!({ "blocks": tip }))).into_response()
        }
        Err(e) => error_response("blockchain-info", "", &e),
    }
}

async fn transaction(State(s): State<Arc<Shim>>, Path(txid): Path<String>) -> Response {
    match s.lookup(&txid).await {
        Ok(found) => {
            info!(
                route = "transaction",
                txid,
                mined = ?found.mined,
                tip = found.tip,
                confirmations = found.confirmations(),
                status = 200,
                "shim answer"
            );
            Json(transaction_body(&txid, &found)).into_response()
        }
        Err(e) => error_response("transaction", &txid, &e),
    }
}

async fn transaction_raw(State(s): State<Arc<Shim>>, Path(txid): Path<String>) -> Response {
    match s.lookup(&txid).await {
        Ok(found) => {
            info!(
                route = "transaction-raw",
                txid,
                mined = ?found.mined,
                tip = found.tip,
                confirmations = found.confirmations(),
                bytes = found.data.len(),
                sha256 = %hex::encode(Sha256::digest(&found.data)),
                status = 200,
                "shim answer"
            );
            Json(raw_body(&found)).into_response()
        }
        Err(e) => error_response("transaction-raw", &txid, &e),
    }
}

async fn mempool() -> Response {
    info!(
        route = "mempool",
        status = 200,
        "shim answer (always empty)"
    );
    Json(envelope(json!({ "transactions": [] }))).into_response()
}

async fn blocks(Path(height): Path<String>) -> Response {
    warn!(
        route = "blocks",
        height,
        status = 501,
        "shim answer: not served"
    );
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({ "error": "blocks are not served by the gate 2 shim" })),
    )
        .into_response()
}

async fn fallback(uri: Uri) -> Response {
    warn!(route = "unknown", path = %uri.path(), status = 404, "shim answer");
    StatusCode::NOT_FOUND.into_response()
}

fn app(shim: Arc<Shim>) -> Router {
    Router::new()
        .route("/v1/network/blockchain-info", get(blockchain_info))
        .route("/v1/transactions/{txid}", get(transaction))
        .route("/v1/transactions/{txid}/raw", get(transaction_raw))
        .route("/v1/mempool", get(mempool))
        .route("/v1/blocks/{height}", get(blocks))
        .fallback(fallback)
        .with_state(shim)
}

#[tokio::main]
async fn main() -> Result<()> {
    // ADR-0040 amendment 2026-12-14 (#224): aws-lc-rs, hybrid X25519MLKEM768 first, like
    // zenvoyd and the demo merchant; one install site per binary. Demo code.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a TLS provider was already installed"))?;
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "info,zcash_client_backend=warn",
        ))
        .with_ansi(false)
        .init();
    let cli = Cli::parse();
    let shim = Arc::new(Shim {
        lightwalletd: cli.lightwalletd.clone(),
        timeout: Duration::from_secs(cli.timeout_secs),
        client: Mutex::new(None),
    });
    let listener = tokio::net::TcpListener::bind(cli.listen).await?;
    info!(listen = %cli.listen, lightwalletd = %cli.lightwalletd, timeout_secs = cli.timeout_secs, "gate 2 explorer shim listening (DEMO ONLY)");
    axum::serve(listener, app(shim)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(raw_height: u64, tip: u32) -> Lookup {
        Lookup {
            data: vec![0x05, 0x00],
            mined: chain::mined_height(raw_height),
            tip,
        }
    }

    #[test]
    fn mempool_transaction_has_zero_confirmations_and_no_block_height() {
        let b = transaction_body("ab", &found(0, 100));
        assert_eq!(b["data"]["confirmations"], 0);
        assert!(b["data"].get("blockHeight").is_none());
        assert!(b["meta"].is_object());
    }

    #[test]
    fn orphaned_transaction_has_zero_confirmations_and_no_block_height() {
        let b = transaction_body("ab", &found(u64::MAX, 100));
        assert_eq!(b["data"]["confirmations"], 0);
        assert!(b["data"].get("blockHeight").is_none());
    }

    #[test]
    fn block_above_the_tip_is_not_confirmed() {
        let b = transaction_body("ab", &found(101, 100));
        assert_eq!(b["data"]["confirmations"], 0);
    }

    #[test]
    fn mined_at_the_tip_has_one_confirmation() {
        let b = transaction_body("ab", &found(100, 100));
        assert_eq!(b["data"]["confirmations"], 1);
        assert_eq!(b["data"]["blockHeight"], 100);
        assert_eq!(b["data"]["txid"], "ab");
    }

    #[test]
    fn raw_body_is_hex_of_the_served_bytes() {
        assert_eq!(raw_body(&found(100, 100))["data"]["hex"], "0500");
    }

    #[test]
    fn errors_map_to_statuses_the_facilitator_treats_as_unconfirmed() {
        assert_eq!(error_status(&LookupError::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(error_status(&LookupError::BadTxid), StatusCode::BAD_REQUEST);
        assert_eq!(
            error_status(&LookupError::Timeout(Duration::from_secs(5))),
            StatusCode::BAD_GATEWAY
        );
    }
}
