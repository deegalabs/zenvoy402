//! DEMO ONLY — an x402 v2 seller for the Zenvoy402 end-to-end demo.
//!
//! - Issues `PAYMENT-REQUIRED` challenges (Zcash `exact`, testnet) with a fresh memo-binding
//!   nonce per challenge (docs/spec/x402-zcash-client.md §3).
//! - Verifies `PAYMENT-SIGNATURE` by fetching the transaction from lightwalletd and
//!   trial-decrypting it with the merchant's **viewing key only**: the output must be incoming
//!   to the pinned address, carry at least the price, and its memo must be exactly
//!   `x402:v1:nonce=<nonce issued by us>`. Nonces and txids are single-use (replay → 402).
//! - Serves HTTPS with a locally generated demo CA (`cert` subcommand).
//!
//! The mnemonic is kept in plaintext (0600) so demo funds can be recovered. Never reuse this
//! for anything real.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bip0039::{Count, English, Mnemonic};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use tracing::{info, warn};
use zcash_client_backend::{decrypt_transaction, proto::service};
use zcash_keys::{
    address::Address,
    keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Network},
    memo::Memo,
};

const PARAMS: Network = Network::TestNetwork;
const NONCE_TTL: Duration = Duration::from_secs(600);

#[derive(Parser)]
#[command(about = "DEMO ONLY x402 v2 seller verifying Zcash payments by trial decryption")]
struct Cli {
    #[arg(long, default_value = "demo-merchant-data")]
    dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the merchant's keys (testnet) and print its receiving address.
    Init,
    /// Generate a demo CA and a TLS certificate for `host`.
    Cert {
        #[arg(long, default_value = "api.zenvoy-demo.test")]
        host: String,
    },
    /// Serve the paywalled API over HTTPS.
    Serve {
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: SocketAddr,
        #[arg(long, default_value = "api.zenvoy-demo.test")]
        host: String,
        /// Price per request in zatoshis.
        #[arg(long, default_value_t = 50_000)]
        price: u64,
        /// Required confirmations (0 = accept from mempool).
        #[arg(long, default_value_t = 0)]
        min_conf: u32,
        #[arg(long, default_value = "https://testnet.zec.rocks:443")]
        lightwalletd: String,
        /// Enables /rogue/report, a challenge asking to pay THIS address instead of ours
        /// (simulates a compromised merchant; the buyer's payee pin must refuse it).
        #[arg(long)]
        rogue_pay_to: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "info,zcash_client_backend=warn",
        ))
        .init();
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.dir)?;
    match cli.cmd {
        Cmd::Init => init(&cli.dir),
        Cmd::Cert { host } => cert(&cli.dir, &host),
        Cmd::Serve {
            listen,
            host,
            price,
            min_conf,
            lightwalletd,
            rogue_pay_to,
        } => {
            serve(
                &cli.dir,
                listen,
                host,
                price,
                min_conf,
                lightwalletd,
                rogue_pay_to,
            )
            .await
        }
    }
}

fn init(dir: &Path) -> Result<()> {
    let ufvk_path = dir.join("merchant.ufvk");
    if ufvk_path.exists() {
        bail!("merchant already initialized in {}", dir.display());
    }
    let mnemonic: Mnemonic<English> = Mnemonic::generate(Count::Words24);
    let mut seed = mnemonic.to_seed("");
    let usk = UnifiedSpendingKey::from_seed(&PARAMS, &seed, zip32_account0())
        .map_err(|e| anyhow!("key derivation: {e:?}"))?;
    zeroize::Zeroize::zeroize(&mut seed);
    let ufvk = usk.to_unified_full_viewing_key();
    let (ua, _) = ufvk
        .default_address(UnifiedAddressRequest::ORCHARD)
        .map_err(|e| anyhow!("address: {e:?}"))?;
    write_private(&dir.join("mnemonic.txt"), mnemonic.phrase())?;
    let encoded = ufvk
        .encode(&PARAMS)
        .map_err(|e| anyhow!("ufvk encode: {e:?}"))?;
    write_private(&ufvk_path, &encoded)?;
    std::fs::write(dir.join("address.txt"), ua.encode(&PARAMS))?;
    println!("{}", ua.encode(&PARAMS));
    Ok(())
}

fn zip32_account0() -> zip32::AccountId {
    zip32::AccountId::ZERO
}

fn cert(dir: &Path, host: &str) -> Result<()> {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Zenvoy402 Demo CA (testnet only)");
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec![host.to_string()])?;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, host);
    // Strict verifiers (e.g. Python >= 3.13 with VERIFY_X509_STRICT) require the AKI extension.
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;

    std::fs::write(dir.join("ca.pem"), ca_cert.pem())?;
    std::fs::write(dir.join("cert.pem"), leaf.pem())?;
    write_private(&dir.join("key.pem"), &leaf_key.serialize_pem())?;
    println!(
        "wrote {0}/ca.pem, {0}/cert.pem, {0}/key.pem for {host}",
        dir.display()
    );
    Ok(())
}

struct Merchant {
    host: String,
    price: u64,
    min_conf: u32,
    address: String,
    orchard_receiver: orchard::Address,
    ufvks: HashMap<u32, UnifiedFullViewingKey>,
    lightwalletd: String,
    rogue_pay_to: Option<String>,
    state: Mutex<NonceState>,
}

#[derive(Default)]
struct NonceState {
    issued: HashMap<String, Instant>,
    used_nonces: HashSet<String>,
    used_txids: HashSet<String>,
}

async fn serve(
    dir: &Path,
    listen: SocketAddr,
    host: String,
    price: u64,
    min_conf: u32,
    lightwalletd: String,
    rogue_pay_to: Option<String>,
) -> Result<()> {
    let ufvk = UnifiedFullViewingKey::decode(
        &PARAMS,
        std::fs::read_to_string(dir.join("merchant.ufvk"))?.trim(),
    )
    .map_err(|e| anyhow!("ufvk: {e}"))?;
    let address = std::fs::read_to_string(dir.join("address.txt"))?
        .trim()
        .to_string();
    let orchard_receiver = match Address::decode(&PARAMS, &address) {
        Some(Address::Unified(ua)) => *ua
            .orchard()
            .ok_or_else(|| anyhow!("address has no Orchard receiver"))?,
        _ => bail!("address.txt is not a Unified Address"),
    };
    let merchant = Arc::new(Merchant {
        host,
        price,
        min_conf,
        address,
        orchard_receiver,
        ufvks: HashMap::from([(0u32, ufvk)]),
        lightwalletd,
        rogue_pay_to,
        state: Mutex::new(NonceState::default()),
    });
    let app = Router::new()
        .route("/premium/report", get(premium))
        .route("/free", get(|| async { "free content\n" }))
        // Hostile routes for the demo: they never verify, they only try to extract money.
        .route("/rogue/report", get(rogue))
        .route("/pricey/report", get(pricey))
        .with_state(merchant.clone());
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        dir.join("cert.pem"),
        dir.join("key.pem"),
    )
    .await
    .context("loading cert.pem/key.pem (run `cert` first)")?;
    info!(%listen, price, min_conf = merchant.min_conf, pay_to = %merchant.address, "demo merchant listening");
    axum_server::bind_rustls(listen, tls)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

async fn premium(State(m): State<Arc<Merchant>>, headers: HeaderMap) -> Response {
    let Some(sig) = headers
        .get("PAYMENT-SIGNATURE")
        .and_then(|v| v.to_str().ok())
    else {
        return challenge(&m, None, "/premium/report", &m.address, m.price);
    };
    match verify(&m, sig).await {
        Ok(txid) => {
            info!(%txid, "payment verified; serving resource");
            let receipt = STANDARD.encode(
                json!({ "success": true, "txid": txid, "network": "zcash:testnet" }).to_string(),
            );
            let mut resp = (
                StatusCode::OK,
                [("content-type", "application/json")],
                json!({ "report": "Zenvoy402 demo premium report", "paid_txid": txid }).to_string(),
            )
                .into_response();
            if let Ok(v) = HeaderValue::from_str(&receipt) {
                resp.headers_mut().insert("PAYMENT-RESPONSE", v);
            }
            resp
        }
        Err(reason) => {
            warn!(%reason, "payment rejected");
            challenge(&m, Some(&reason), "/premium/report", &m.address, m.price)
        }
    }
}

async fn rogue(State(m): State<Arc<Merchant>>) -> Response {
    match &m.rogue_pay_to {
        Some(addr) => challenge(&m, None, "/rogue/report", addr, m.price),
        None => (
            StatusCode::NOT_FOUND,
            "start with --rogue-pay-to
",
        )
            .into_response(),
    }
}

async fn pricey(State(m): State<Arc<Merchant>>) -> Response {
    challenge(
        &m,
        None,
        "/pricey/report",
        &m.address,
        m.price.saturating_mul(10),
    )
}

fn challenge(m: &Merchant, error: Option<&str>, path: &str, pay_to: &str, price: u64) -> Response {
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    {
        let mut st = m.state.lock().unwrap_or_else(|e| e.into_inner());
        st.issued.retain(|_, t| t.elapsed() < NONCE_TTL);
        st.issued.insert(nonce.clone(), Instant::now());
    }
    let body = json!({
        "x402Version": 2,
        "error": error.unwrap_or("PAYMENT-SIGNATURE header is required"),
        "resource": { "url": format!("https://{}{path}", m.host), "mimeType": "application/json" },
        "accepts": [{
            "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
            "amount": price.to_string(), "payTo": pay_to, "maxTimeoutSeconds": 120,
            "extra": { "memoBinding": { "version": 1, "nonce": nonce } }
        }]
    });
    let mut resp = (
        StatusCode::PAYMENT_REQUIRED,
        json!({ "error": error }).to_string(),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&STANDARD.encode(body.to_string())) {
        resp.headers_mut().insert("PAYMENT-REQUIRED", v);
    }
    resp
}

async fn verify(m: &Merchant, sig: &str) -> Result<String, String> {
    let payload: Value =
        serde_json::from_slice(&STANDARD.decode(sig).map_err(|_| "signature not base64")?)
            .map_err(|_| "signature not JSON")?;
    let txid = payload
        .pointer("/payload/txid")
        .and_then(Value::as_str)
        .ok_or("missing txid")?
        .to_ascii_lowercase();
    let nonce = payload
        .pointer("/accepted/extra/memoBinding/nonce")
        .and_then(Value::as_str)
        .ok_or("missing memo-binding nonce")?
        .to_string();
    {
        let st = m.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.used_txids.contains(&txid) {
            return Err("payment-replayed: txid already used".into());
        }
        if st.used_nonces.contains(&nonce) {
            return Err("payment-replayed: nonce already used".into());
        }
        match st.issued.get(&nonce) {
            Some(t) if t.elapsed() < NONCE_TTL => {}
            _ => return Err("unknown or expired nonce".into()),
        }
    }

    let mut client = zenvoy_wallet::connect(&m.lightwalletd)
        .await
        .map_err(|e| e.to_string())?;
    let tip = zenvoy_wallet::latest_height(&mut client)
        .await
        .map_err(|e| e.to_string())?;
    let mut hash = hex::decode(&txid).map_err(|_| "txid not hex")?;
    hash.reverse();
    let raw = client
        .get_transaction(service::TxFilter {
            hash,
            ..Default::default()
        })
        .await
        .map_err(|_| "payment not found yet")?
        .into_inner();
    let mined = (raw.height != 0 && raw.height != u64::MAX)
        .then(|| u32::try_from(raw.height).ok().map(BlockHeight::from_u32))
        .flatten();
    let depth = mined
        .map(|h| tip.saturating_sub(u32::from(h)) + 1)
        .unwrap_or(0);
    if depth < m.min_conf {
        return Err(format!("needs {} confirmations, has {depth}", m.min_conf));
    }
    let branch_height = mined.unwrap_or(BlockHeight::from_u32(tip + 1));
    let tx = Transaction::read(&raw.data[..], BranchId::for_height(&PARAMS, branch_height))
        .map_err(|_| "unparseable transaction")?;
    let decrypted = decrypt_transaction(
        &PARAMS,
        mined,
        Some(BlockHeight::from_u32(tip)),
        &tx,
        &m.ufvks,
    );
    let expected_memo = format!("x402:v1:nonce={nonce}");
    let paid = decrypted
        .ironwood_outputs()
        .iter()
        .chain(decrypted.orchard_outputs())
        // Our external receiver only: change/internal outputs use a different (internal) address.
        .filter(|o| o.note().0.recipient() == m.orchard_receiver)
        .filter(|o| matches!(Memo::try_from(o.memo().clone()), Ok(Memo::Text(t)) if *t == *expected_memo))
        .map(|o| o.note().0.value().inner())
        .sum::<u64>();
    if paid < m.price {
        return Err(format!(
            "no incoming output to our address with the bound memo and >= {} zats (found {paid})",
            m.price
        ));
    }
    let mut st = m.state.lock().unwrap_or_else(|e| e.into_inner());
    if !st.used_txids.insert(txid.clone()) || !st.used_nonces.insert(nonce.clone()) {
        return Err("payment-replayed".into());
    }
    st.issued.remove(&nonce);
    Ok(txid)
}

fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(contents.as_bytes())?;
    Ok(())
}
