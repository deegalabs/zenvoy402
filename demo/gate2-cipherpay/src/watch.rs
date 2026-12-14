//! DEMO ONLY — mempool and block watcher for the end-to-end payment time baseline
//! (demo/gate2-cipherpay/run.sh, stages `watch` and `latency`). Never imported by product crates.
//!
//! It reads public chain data from one lightwalletd and prints one JSON line per event on stdout,
//! each with the watcher's clock in UTC milliseconds (`t_ms`, Unix epoch, and `t`, ISO 8601):
//!
//! - `{"event":"mempool","txid",…}` the first time a txid arrives on `GetMempoolStream`
//!   (the stream ends at every new block; it is reopened at once and a txid is reported once)
//! - `{"event":"block","height","hash","block_time","txids",…}` the first time a block is seen:
//!   `t_ms` is when `GetLatestBlock` first returned a tip at or above it (polled every
//!   `--poll-ms`), `fetched_ms` when its compact form arrived from `GetBlockRange`
//! - `{"event":"tip-start"|"tip-went-back"|"stream"|"error",…}` bookkeeping
//!
//! What it does not show: when other lightwalletd servers or nodes saw the transaction, and
//! anything finer than the poll interval for blocks.

use std::{
    collections::HashSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use clap::Parser;
use serde_json::{json, Value};
use zcash_client_backend::proto::service::{self, PoolType};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId, Network};

const PARAMS: Network = Network::TestNetwork;
/// At most this many blocks per `GetBlockRange` call (a long stall is caught up in steps).
const MAX_RANGE: u32 = 50;
/// A mempool stream that stays silent this long is reopened (blocks come every ~25 s).
const STREAM_IDLE: Duration = Duration::from_secs(300);

#[derive(Parser)]
#[command(about = "DEMO ONLY mempool and block watcher over lightwalletd (testnet)")]
struct Cli {
    #[arg(long, default_value = "https://testnet.zec.rocks:443")]
    lightwalletd: String,
    /// How often to ask for the chain tip, in milliseconds.
    #[arg(long, default_value_t = 1000)]
    poll_ms: u64,
    /// Upper bound for each unary lightwalletd call, in seconds.
    #[arg(long, default_value_t = 10)]
    timeout_secs: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` for a Unix time in milliseconds (proleptic Gregorian, UTC).
fn iso_ms(ms: u64) -> String {
    let secs = ms / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ms % 1000
    )
}

/// Days since 1970-01-01 to (year, month, day); H. Hinnant's algorithm for non-negative days.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// Protocol-order hash bytes (as `CompactTx.txid` and `CompactBlock.hash` carry them) to the
/// display order explorers, x402 and zenvoyd use: reversed, lowercase hex.
fn display_hex(protocol_order: &[u8]) -> String {
    let mut b = protocol_order.to_vec();
    b.reverse();
    hex::encode(b)
}

/// The next `GetBlockRange` bounds after `last` up to `tip`, at most `MAX_RANGE` blocks.
fn next_range(last: u32, tip: u32) -> Option<(u32, u32)> {
    if tip <= last {
        return None;
    }
    let start = last.saturating_add(1);
    Some((start, tip.min(start.saturating_add(MAX_RANGE - 1))))
}

/// Remembers which txids were reported, so each is reported once (its first sighting).
#[derive(Default)]
struct FirstSeen(HashSet<String>);

impl FirstSeen {
    fn first(&mut self, txid: &str) -> bool {
        self.0.insert(txid.to_string())
    }
}

fn event(kind: &str, t_ms: u64, mut fields: Value) -> Value {
    if let Some(m) = fields.as_object_mut() {
        m.insert("event".into(), json!(kind));
        m.insert("t_ms".into(), json!(t_ms));
        m.insert("t".into(), json!(iso_ms(t_ms)));
    }
    fields
}

fn emit(v: &Value) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

fn emit_error(what: &str, detail: &str) {
    emit(&event(
        "error",
        now_ms(),
        json!({ "what": what, "detail": detail }),
    ));
}

async fn connect(server: &str, timeout: Duration) -> Option<zenvoy_wallet::Client> {
    match tokio::time::timeout(timeout, zenvoy_wallet::connect(server)).await {
        Ok(Ok(c)) => Some(c),
        Ok(Err(e)) => {
            emit_error("connect", &e.to_string());
            None
        }
        Err(_) => {
            emit_error("connect", "timeout");
            None
        }
    }
}

async fn tip(client: &mut zenvoy_wallet::Client, timeout: Duration) -> Option<u32> {
    match tokio::time::timeout(timeout, zenvoy_wallet::latest_height(client)).await {
        Ok(Ok(h)) => Some(h),
        Ok(Err(e)) => {
            emit_error("tip", &e.to_string());
            None
        }
        Err(_) => {
            emit_error("tip", "timeout");
            None
        }
    }
}

fn txid_of(raw: &[u8], tip: u32) -> Option<String> {
    let branch = BranchId::for_height(&PARAMS, BlockHeight::from_u32(tip.saturating_add(1)));
    Transaction::read(raw, branch)
        .ok()
        .map(|tx| tx.txid().to_string())
}

async fn mempool_loop(server: String, timeout: Duration) {
    let mut seen = FirstSeen::default();
    let mut client: Option<zenvoy_wallet::Client> = None;
    loop {
        let Some(c) = client.as_mut() else {
            client = connect(&server, timeout).await;
            if client.is_none() {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            continue;
        };
        let Some(h) = tip(c, timeout).await else {
            client = None;
            continue;
        };
        let opened = tokio::time::timeout(timeout, c.get_mempool_stream(service::Empty {})).await;
        let mut stream = match opened {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(s)) => {
                emit_error("mempool-open", &s.code().to_string());
                client = None;
                continue;
            }
            Err(_) => {
                emit_error("mempool-open", "timeout");
                client = None;
                continue;
            }
        };
        emit(&event(
            "stream",
            now_ms(),
            json!({ "what": "mempool-open", "tip": h }),
        ));
        loop {
            match tokio::time::timeout(STREAM_IDLE, stream.message()).await {
                Ok(Ok(Some(raw))) => {
                    let t = now_ms();
                    match txid_of(&raw.data, h) {
                        Some(txid) if seen.first(&txid) => emit(&event(
                            "mempool",
                            t,
                            json!({ "txid": txid, "bytes": raw.data.len(), "tip": h }),
                        )),
                        Some(_) => {}
                        None => emit_error("mempool-parse", &format!("{} bytes", raw.data.len())),
                    }
                }
                Ok(Ok(None)) => {
                    emit(&event(
                        "stream",
                        now_ms(),
                        json!({ "what": "mempool-closed" }),
                    ));
                    break;
                }
                Ok(Err(s)) => {
                    emit_error("mempool-stream", &s.code().to_string());
                    client = None;
                    break;
                }
                Err(_) => {
                    emit(&event(
                        "stream",
                        now_ms(),
                        json!({ "what": "mempool-idle-reopen" }),
                    ));
                    break;
                }
            }
        }
    }
}

async fn fetch_blocks(
    client: &mut zenvoy_wallet::Client,
    start: u32,
    end: u32,
    timeout: Duration,
) -> Result<Vec<zcash_client_backend::proto::compact_formats::CompactBlock>, String> {
    let range = service::BlockRange {
        start: Some(service::BlockId {
            height: u64::from(start),
            hash: vec![],
        }),
        end: Some(service::BlockId {
            height: u64::from(end),
            hash: vec![],
        }),
        pool_types: vec![
            PoolType::Transparent as i32,
            PoolType::Sapling as i32,
            PoolType::Orchard as i32,
            PoolType::Ironwood as i32,
        ],
    };
    let work = async {
        let mut stream = client
            .get_block_range(range)
            .await
            .map_err(|s| s.code().to_string())?
            .into_inner();
        let mut blocks = Vec::new();
        while let Some(b) = stream.message().await.map_err(|s| s.code().to_string())? {
            blocks.push(b);
        }
        Ok::<_, String>(blocks)
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| "timeout".to_string())?
}

async fn block_loop(server: String, poll: Duration, timeout: Duration) {
    let mut client: Option<zenvoy_wallet::Client> = None;
    let mut last: Option<u32> = None;
    let mut ticker = tokio::time::interval(poll);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let Some(c) = client.as_mut() else {
            client = connect(&server, timeout).await;
            continue;
        };
        let Some(h) = tip(c, timeout).await else {
            client = None;
            continue;
        };
        let seen_ms = now_ms();
        let Some(prev) = last else {
            emit(&event("tip-start", seen_ms, json!({ "height": h })));
            last = Some(h);
            continue;
        };
        if h < prev {
            emit(&event(
                "tip-went-back",
                seen_ms,
                json!({ "from": prev, "to": h }),
            ));
            last = Some(h);
            continue;
        }
        let Some((start, end)) = next_range(prev, h) else {
            continue;
        };
        match fetch_blocks(c, start, end, timeout).await {
            Ok(blocks) => {
                let fetched = now_ms();
                for b in &blocks {
                    let txids: Vec<String> = b.vtx.iter().map(|tx| display_hex(&tx.txid)).collect();
                    emit(&event(
                        "block",
                        seen_ms,
                        json!({
                            "height": b.height,
                            "hash": display_hex(&b.hash),
                            "block_time": b.time,
                            "fetched_ms": fetched,
                            "tip": h,
                            "txids": txids,
                        }),
                    ));
                }
                last = Some(end);
            }
            Err(e) => {
                emit_error("block-range", &e);
                client = None;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // ADR-0040 amendment 2026-12-14 (#224): aws-lc-rs, hybrid X25519MLKEM768 first, like
    // zenvoyd and the demo merchant; one install site per binary. Demo code.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a TLS provider was already installed"))?;
    let cli = Cli::parse();
    let timeout = Duration::from_secs(cli.timeout_secs);
    let poll = Duration::from_millis(cli.poll_ms.max(200));
    emit(&event(
        "start",
        now_ms(),
        json!({ "lightwalletd": cli.lightwalletd, "poll_ms": poll.as_millis() as u64, "network": "testnet", "note": "DEMO ONLY" }),
    ));
    let m = tokio::spawn(mempool_loop(cli.lightwalletd.clone(), timeout));
    let b = tokio::spawn(block_loop(cli.lightwalletd, poll, timeout));
    let _ = tokio::try_join!(m, b)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_ms_formats_utc_with_milliseconds() {
        assert_eq!(iso_ms(0), "1970-01-01T00:00:00.000Z");
        // 2026-11-20T01:15:20.975Z (a gate 2 log line)
        assert_eq!(iso_ms(1_795_137_320_975), "2026-11-20T01:15:20.975Z");
        // leap day
        assert_eq!(iso_ms(1_709_164_800_001), "2024-02-29T00:00:00.001Z");
    }

    #[test]
    fn hashes_are_shown_in_display_order() {
        assert_eq!(display_hex(&[0x01, 0x02, 0xab]), "ab0201");
    }

    #[test]
    fn ranges_start_after_the_last_block_and_are_capped() {
        assert_eq!(next_range(100, 100), None);
        assert_eq!(next_range(100, 99), None);
        assert_eq!(next_range(100, 101), Some((101, 101)));
        assert_eq!(next_range(100, 1000), Some((101, 150)));
    }

    #[test]
    fn a_txid_is_reported_once() {
        let mut s = FirstSeen::default();
        assert!(s.first("ab"));
        assert!(!s.first("ab"));
        assert!(s.first("cd"));
    }

    #[test]
    fn events_carry_kind_and_both_time_forms() {
        let e = event("mempool", 1_795_137_320_975, json!({ "txid": "ab" }));
        assert_eq!(e["event"], "mempool");
        assert_eq!(e["t_ms"], 1_795_137_320_975u64);
        assert_eq!(e["t"], "2026-11-20T01:15:20.975Z");
        assert_eq!(e["txid"], "ab");
    }

    #[test]
    fn garbage_is_not_a_transaction() {
        assert_eq!(txid_of(&[0x05, 0x00], 4_641_056), None);
    }
}
