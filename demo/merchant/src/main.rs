//! DEMO ONLY — an x402 v2 seller for the Zenvoy402 end-to-end demo.
//!
//! - Issues `PAYMENT-REQUIRED` challenges (Zcash `exact`, testnet) with a fresh memo-binding
//!   nonce per challenge, and keeps with each nonce the request, `payTo` and `amount` it was
//!   issued with (docs/spec/x402-zcash-client.md §3.2). At most `MAX_ISSUED` are outstanding.
//! - Verifies `PAYMENT-SIGNATURE` (§3.3): the nonce in the proof only selects that record; the
//!   request must be the one it was issued for, and every checked value comes from the record.
//!   It then fetches the transaction from lightwalletd and trial-decrypts it with the
//!   merchant's **viewing key only**: outputs to the recorded address whose memo is exactly
//!   `x402:v1:nonce=<nonce>` must add up to the recorded amount. Nonces and txids are
//!   single-use (a second use answers 402).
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
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bip0039::{Count, English, Mnemonic};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use tracing::{info, warn};
use zcash_client_backend::decrypt_transaction;
use zcash_keys::{
    address::Address,
    keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Network},
    memo::Memo,
};
use zenvoy_demo_merchant::chain;

const PARAMS: Network = Network::TestNetwork;
const NONCE_TTL: Duration = Duration::from_secs(600);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Most challenges outstanding at once; a challenge beyond it is answered 503.
const MAX_ISSUED: usize = 10_000;
/// Longest request target (path and query) a challenge is issued for; longer ones get 414.
const MAX_TARGET_BYTES: usize = 2048;
/// `maxTimeoutSeconds` of every challenge.
const MAX_TIMEOUT_SECONDS: u64 = 120;
/// Highest `--min-conf`: waiting that many 25 s blocks after `maxTimeoutSeconds` still ends
/// before the nonce expires (spec rule S3).
const MAX_MIN_CONF: u32 = 18;
const _: () = assert!(MAX_MIN_CONF as u64 * 25 + MAX_TIMEOUT_SECONDS < NONCE_TTL.as_secs());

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
        /// Required confirmations (0 = accept from mempool; at most 18, so a nonce outlives them).
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=i64::from(MAX_MIN_CONF)))]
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
    // The one install site (ADR-0040): aws-lc-rs, hybrid X25519MLKEM768 first, so the local
    // playground shows the post-quantum group. Demo code.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow!("a TLS provider was already installed"))?;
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

/// What the server issued a nonce with (docs/spec/x402-zcash-client.md, rule S2).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issued {
    at: Instant,
    method: String,
    target: String,
    pay_to: String,
    amount: u64,
}

#[derive(Default)]
struct NonceState {
    issued: HashMap<String, Issued>,
    used_nonces: HashSet<String>,
    used_txids: HashSet<String>,
}

impl NonceState {
    /// Records a nonce with what it was issued with. Expired entries are dropped first; when
    /// `MAX_ISSUED` are still outstanding the nonce is not issued.
    fn issue(&mut self, nonce: String, rec: Issued) -> Result<(), String> {
        let now = rec.at;
        self.issued
            .retain(|_, r| now.saturating_duration_since(r.at) < NONCE_TTL);
        if self.issued.len() >= MAX_ISSUED {
            return Err("too many outstanding challenges".into());
        }
        self.issued.insert(nonce, rec);
        Ok(())
    }
}

/// The nonce check (spec rules V0, V1, V2 and the payee of V3), without network access and
/// without changing state (V7). Returns the record every later check uses. It does not look at
/// the txid: without a nonce issued for this request, the answer is the same for any txid.
fn claim(
    st: &NonceState,
    our_pay_to: &str,
    nonce: &str,
    method: &str,
    target: &str,
    now: Instant,
) -> Result<Issued, String> {
    if st.used_nonces.contains(nonce) {
        return Err("payment-replayed: nonce already used".into());
    }
    let rec = match st.issued.get(nonce) {
        Some(r) if now.saturating_duration_since(r.at) < NONCE_TTL => r,
        _ => return Err("unknown or expired nonce".into()),
    };
    if rec.method != method || rec.target != target {
        return Err("nonce was issued for another request".into());
    }
    if rec.pay_to != our_pay_to {
        return Err("nonce was issued for another payee".into());
    }
    Ok(rec.clone())
}

/// The value paid for one nonce: outputs to `receiver` whose memo is `memo`, and no other.
fn paid_for<R: PartialEq>(outputs: &[(R, Option<String>, u64)], receiver: &R, memo: &str) -> u64 {
    outputs
        .iter()
        .filter(|(to, _, _)| to == receiver)
        .filter(|(_, m, _)| m.as_deref() == Some(memo))
        .fold(0u64, |acc, (_, _, v)| acc.saturating_add(*v))
}

fn memo_for(nonce: &str) -> String {
    format!("x402:v1:nonce={nonce}")
}

impl Merchant {
    /// Rules V3 and V4 against the record: outputs to the record's `payTo` with the bound memo,
    /// and no other, must add up to the record's `amount`.
    fn check_paid(
        &self,
        rec: &Issued,
        nonce: &str,
        outputs: &[(orchard::Address, Option<String>, u64)],
    ) -> Result<u64, String> {
        // `claim` accepts only records issued for our address, whose receiver this is.
        if rec.pay_to != self.address {
            return Err("nonce was issued for another payee".into());
        }
        let paid = paid_for(outputs, &self.orchard_receiver, &memo_for(nonce));
        if paid < rec.amount {
            return Err(format!(
                "no incoming output to our address with the bound memo and >= {} zats (found {paid})",
                rec.amount
            ));
        }
        Ok(paid)
    }
}

/// The target of a request as the server saw it: path and query.
fn request_target(uri: &Uri) -> String {
    uri.path_and_query()
        .map_or_else(|| uri.path().to_string(), |p| p.as_str().to_string())
}

/// The Orchard receiver of `address`, when the address is a Unified Address of this network and
/// that receiver is one the viewing key derives for receiving (any diversifier, not only the
/// default one). The shop verifies payments by decrypting with the key: an address of another
/// key would be advertised and never seen paid. The errors name neither the key nor the address.
fn own_receiver(ufvk: &UnifiedFullViewingKey, address: &str) -> Result<orchard::Address> {
    let receiver = match Address::decode(&PARAMS, address) {
        Some(Address::Unified(ua)) => *ua
            .orchard()
            .ok_or_else(|| anyhow!("address has no Orchard receiver"))?,
        _ => bail!("address.txt is not a Unified Address of this network"),
    };
    let fvk = ufvk
        .orchard()
        .ok_or_else(|| anyhow!("merchant.ufvk has no Orchard key"))?;
    if fvk.scope_for_address(&receiver) != Some(orchard::keys::Scope::External) {
        bail!("address.txt is not an address of the key in merchant.ufvk");
    }
    Ok(receiver)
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
    let orchard_receiver = own_receiver(&ufvk, &address)?;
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

async fn premium(
    State(m): State<Arc<Merchant>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let target = request_target(&uri);
    let Some(sig) = headers
        .get("PAYMENT-SIGNATURE")
        .and_then(|v| v.to_str().ok())
    else {
        return challenge(&m, None, method.as_str(), &target, &m.address, m.price);
    };
    match verify(&m, sig, method.as_str(), &target).await {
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
        Err(refusal) => {
            warn!(reason = %refusal.reason, "payment rejected");
            match refusal.still_valid {
                // The nonce still holds for this request: repeat its challenge, issue nothing.
                Some(valid) => challenge_response(&m, Some(&refusal.reason), &valid.0, &valid.1),
                None => challenge(
                    &m,
                    Some(&refusal.reason),
                    method.as_str(),
                    &target,
                    &m.address,
                    m.price,
                ),
            }
        }
    }
}

async fn rogue(State(m): State<Arc<Merchant>>, method: Method, uri: Uri) -> Response {
    match &m.rogue_pay_to {
        Some(addr) => challenge(
            &m,
            None,
            method.as_str(),
            &request_target(&uri),
            addr,
            m.price,
        ),
        None => (StatusCode::NOT_FOUND, "start with --rogue-pay-to\n").into_response(),
    }
}

async fn pricey(State(m): State<Arc<Merchant>>, method: Method, uri: Uri) -> Response {
    challenge(
        &m,
        None,
        method.as_str(),
        &request_target(&uri),
        &m.address,
        m.price.saturating_mul(10),
    )
}

/// A 402 for the request `method target` with a new nonce, recording what it was issued with.
/// A target over `MAX_TARGET_BYTES` gets 414 and a full table 503; neither records anything.
fn challenge(
    m: &Merchant,
    error: Option<&str>,
    method: &str,
    target: &str,
    pay_to: &str,
    price: u64,
) -> Response {
    if target.len() > MAX_TARGET_BYTES {
        return (StatusCode::URI_TOO_LONG, "request target too long\n").into_response();
    }
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let rec = Issued {
        at: Instant::now(),
        method: method.to_string(),
        target: target.to_string(),
        pay_to: pay_to.to_string(),
        amount: price,
    };
    let issued = m
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .issue(nonce.clone(), rec.clone());
    if let Err(reason) = issued {
        warn!(%reason, "challenge not issued");
        return (StatusCode::SERVICE_UNAVAILABLE, "try again later\n").into_response();
    }
    challenge_response(m, error, &nonce, &rec)
}

/// The 402 for a nonce and the record it was issued with.
fn challenge_response(m: &Merchant, error: Option<&str>, nonce: &str, rec: &Issued) -> Response {
    let body = json!({
        "x402Version": 2,
        "error": error.unwrap_or("PAYMENT-SIGNATURE header is required"),
        "resource": { "url": format!("https://{}{}", m.host, rec.target), "mimeType": "application/json" },
        "accepts": [{
            "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
            "amount": rec.amount.to_string(), "payTo": rec.pay_to, "maxTimeoutSeconds": MAX_TIMEOUT_SECONDS,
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

/// The txid and the nonce of a payment proof. Every other field of the proof is the payer's
/// and is not read (rule V0).
fn parse_proof(sig: &str) -> Result<(String, String), String> {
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
    Ok((txid, nonce))
}

/// Why a proof was not accepted. `still_valid` carries the nonce and its record when the nonce
/// check passed and a later check failed: the nonce is still good for this request.
struct Refusal {
    reason: String,
    still_valid: Option<Box<(String, Issued)>>,
}

impl Refusal {
    fn plain(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            still_valid: None,
        }
    }
}

async fn verify(m: &Merchant, sig: &str, method: &str, target: &str) -> Result<String, Refusal> {
    let (txid, nonce) = parse_proof(sig).map_err(Refusal::plain)?;
    let rec = {
        let st = m.state.lock().unwrap_or_else(|e| e.into_inner());
        claim(&st, &m.address, &nonce, method, target, Instant::now()).map_err(Refusal::plain)?
    };
    if let Err(reason) = check_on_chain(m, &rec, &nonce, &txid).await {
        return Err(Refusal {
            reason,
            still_valid: Some(Box::new((nonce, rec))),
        });
    }
    let mut st = m.state.lock().unwrap_or_else(|e| e.into_inner());
    consume(&mut st, &nonce, &txid).map_err(Refusal::plain)?;
    Ok(txid)
}

/// Rules V3 to V5 for the transaction `txid` on testnet (the only network of the demo).
async fn check_on_chain(m: &Merchant, rec: &Issued, nonce: &str, txid: &str) -> Result<(), String> {
    let mut client = zenvoy_wallet::connect(&m.lightwalletd)
        .await
        .map_err(|e| e.to_string())?;
    // Mined height and depth come from the rule shared with the gate 2 explorer shim
    // (orphaned and mempool transactions have no height and zero confirmations).
    let found = chain::lookup(&mut client, txid, LOOKUP_TIMEOUT)
        .await
        .map_err(|e| match e {
            chain::LookupError::NotFound => "payment not found yet".to_string(),
            other => other.to_string(),
        })?;
    let (tip, mined) = (found.tip, found.mined.map(BlockHeight::from_u32));
    let depth = found.confirmations();
    if depth < m.min_conf {
        return Err(format!("needs {} confirmations, has {depth}", m.min_conf));
    }
    let branch_height = mined.unwrap_or(BlockHeight::from_u32(tip + 1));
    let tx = Transaction::read(
        &found.data[..],
        BranchId::for_height(&PARAMS, branch_height),
    )
    .map_err(|_| "unparseable transaction")?;
    let decrypted = decrypt_transaction(
        &PARAMS,
        mined,
        Some(BlockHeight::from_u32(tip)),
        &tx,
        &m.ufvks,
    );
    // Our external receiver only: change/internal outputs use a different (internal) address.
    let outputs: Vec<(orchard::Address, Option<String>, u64)> = decrypted
        .ironwood_outputs()
        .iter()
        .chain(decrypted.orchard_outputs())
        .map(|o| {
            let memo = match Memo::try_from(o.memo().clone()) {
                Ok(Memo::Text(t)) => Some((*t).to_owned()),
                _ => None,
            };
            (o.note().0.recipient(), memo, o.note().0.value().inner())
        })
        .collect();
    m.check_paid(rec, nonce, &outputs).map(|_| ())
}

/// Marks the nonce and the txid as used (rule V6), in the step that decides to serve.
/// A refusal marks nothing (V7). The demo also uses each txid once, which is stricter than V4.
fn consume(st: &mut NonceState, nonce: &str, txid: &str) -> Result<(), String> {
    if st.used_nonces.contains(nonce) {
        return Err("payment-replayed: nonce already used".into());
    }
    if st.used_txids.contains(txid) {
        return Err("payment-replayed: txid already used".into());
    }
    st.used_nonces.insert(nonce.to_string());
    st.used_txids.insert(txid.to_string());
    st.issued.remove(nonce);
    Ok(())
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

#[cfg(test)]
mod tests {
    //! Offline tests of the server rules in docs/spec/x402-zcash-client.md §3.2 and §3.3
    //! (conformance vectors in §3.4). No test reaches a network: lightwalletd points at a closed
    //! local port, and every refusal asserted here happens before it would be used.

    use super::*;

    /// Tests take the same provider as `main`, through this one helper (ADR-0040).
    fn install_test_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    const TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const PREMIUM: &str = "/premium/report";

    fn receiver_and_address(seed: u8) -> (orchard::Address, String, UnifiedFullViewingKey) {
        let usk =
            UnifiedSpendingKey::from_seed(&PARAMS, &[seed; 32], zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let (ua, _) = ufvk
            .default_address(UnifiedAddressRequest::ORCHARD)
            .unwrap();
        (*ua.orchard().unwrap(), ua.encode(&PARAMS), ufvk)
    }

    /// `serve` on a directory that holds `ufvk`'s key and `address`, and no certificate: the
    /// error it stops with.
    async fn serve_error(name: &str, ufvk: &UnifiedFullViewingKey, address: &str) -> String {
        let dir = std::env::temp_dir().join(format!("zenvoy-shop-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("merchant.ufvk"), ufvk.encode(&PARAMS).unwrap()).unwrap();
        std::fs::write(dir.join("address.txt"), address).unwrap();
        let err = serve(
            &dir,
            "127.0.0.1:0".parse().unwrap(),
            "shop.test".into(),
            1_000,
            1,
            "https://lightwalletd.invalid".into(),
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        std::fs::remove_dir_all(&dir).unwrap();
        err
    }

    /// The shop does not start with an address of another key: `serve` stops with the refusal
    /// before it reads its certificate. With an address of its own key it gets past the check
    /// (and stops at the certificate this directory does not have).
    #[tokio::test]
    async fn the_shop_does_not_start_with_an_address_of_another_key() {
        const REFUSAL: &str = "address.txt is not an address of the key in merchant.ufvk";
        let (_, own, ours) = receiver_and_address(7);
        let (_, theirs, _) = receiver_and_address(8);
        assert_eq!(serve_error("other", &ours, &theirs).await, REFUSAL);
        assert_ne!(serve_error("own", &ours, &own).await, REFUSAL);
        assert_ne!(
            serve_error("later", &ours, &address_at(&ours, 5)).await,
            REFUSAL
        );
    }

    /// The address of `ufvk` at diversifier index `index`, Orchard receiver only.
    fn address_at(ufvk: &UnifiedFullViewingKey, index: u32) -> String {
        ufvk.address(index.into(), UnifiedAddressRequest::ORCHARD)
            .unwrap()
            .encode(&PARAMS)
    }

    #[test]
    fn the_shop_refuses_an_address_of_another_key() {
        let (_, _, ours) = receiver_and_address(7);
        let (_, theirs, _) = receiver_and_address(8);
        let err = own_receiver(&ours, &theirs).unwrap_err().to_string();
        assert_eq!(
            err,
            "address.txt is not an address of the key in merchant.ufvk"
        );
    }

    #[test]
    fn the_shop_accepts_the_default_and_a_later_address_of_its_own_key() {
        let (receiver, default, ufvk) = receiver_and_address(7);
        assert_eq!(own_receiver(&ufvk, &default).unwrap(), receiver);
        for index in [1u32, 2, 1000] {
            let later = address_at(&ufvk, index);
            assert_ne!(later, default);
            let Some(Address::Unified(ua)) = Address::decode(&PARAMS, &later) else {
                panic!("the fixture address is a Unified Address");
            };
            let got = own_receiver(&ufvk, &later).unwrap();
            assert_eq!(got, *ua.orchard().unwrap());
            assert_ne!(got, receiver);
        }
    }

    #[test]
    fn the_shop_refuses_its_own_key_s_change_address() {
        let (_, _, ufvk) = receiver_and_address(7);
        let internal = ufvk
            .orchard()
            .unwrap()
            .address_at(0u32, orchard::keys::Scope::Internal);
        let ua = zcash_keys::address::UnifiedAddress::from_receivers(
            Some(internal),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let err = own_receiver(&ufvk, &ua.encode(&PARAMS)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "address.txt is not an address of the key in merchant.ufvk"
        );
    }

    #[test]
    fn the_shop_refuses_an_address_of_another_network_or_another_kind() {
        let (_, _, ufvk) = receiver_and_address(7);
        let mainnet = ufvk
            .default_address(UnifiedAddressRequest::ORCHARD)
            .unwrap()
            .0
            .encode(&zcash_protocol::consensus::MAIN_NETWORK);
        // A valid address of this network that is not a Unified Address.
        let tex = Address::Tex([7u8; 20]).encode(&PARAMS);
        assert!(matches!(
            Address::decode(&PARAMS, &tex),
            Some(Address::Tex(_))
        ));
        for bad in [mainnet.as_str(), tex.as_str(), "", "not an address"] {
            let err = own_receiver(&ufvk, bad).unwrap_err().to_string();
            assert_eq!(err, "address.txt is not a Unified Address of this network");
        }
    }

    fn merchant() -> Merchant {
        let (orchard_receiver, address, ufvk) = receiver_and_address(7);
        Merchant {
            host: "api.zenvoy-demo.test".into(),
            price: 50_000,
            min_conf: 0,
            address,
            orchard_receiver,
            ufvks: HashMap::from([(0u32, ufvk)]),
            lightwalletd: "https://127.0.0.1:1".into(),
            rogue_pay_to: None,
            state: Mutex::new(NonceState::default()),
        }
    }

    fn nonce_of(resp: &Response) -> String {
        let header = resp.headers().get("PAYMENT-REQUIRED").unwrap();
        let body: Value =
            serde_json::from_slice(&STANDARD.decode(header.as_bytes()).unwrap()).unwrap();
        body.pointer("/accepts/0/extra/memoBinding/nonce")
            .and_then(Value::as_str)
            .unwrap()
            .to_string()
    }

    /// A payment proof whose payer-supplied fields are whatever the caller says.
    fn proof(nonce: Option<&str>, amount: &str, pay_to: &str, url: &str) -> String {
        proof_naming(TXID, nonce, amount, pay_to, url)
    }

    /// A payment proof naming `txid`.
    fn proof_naming(
        txid: &str,
        nonce: Option<&str>,
        amount: &str,
        pay_to: &str,
        url: &str,
    ) -> String {
        let extra = match nonce {
            Some(n) => json!({ "memoBinding": { "version": 1, "nonce": n } }),
            None => json!({}),
        };
        STANDARD.encode(
            json!({
                "x402Version": 2,
                "resource": { "url": url, "mimeType": "application/json" },
                "accepted": { "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
                    "amount": amount, "payTo": pay_to, "maxTimeoutSeconds": 120, "extra": extra },
                "payload": { "txid": txid }
            })
            .to_string(),
        )
    }

    fn claim_now(m: &Merchant, nonce: &str, method: &str, target: &str) -> Result<Issued, String> {
        let st = m.state.lock().unwrap();
        claim(&st, &m.address, nonce, method, target, Instant::now())
    }

    #[tokio::test]
    async fn a_nonce_issued_for_another_route_is_refused_before_any_network_access() {
        install_test_provider();
        let m = merchant();
        let resp = challenge(&m, None, "GET", "/pricey/report", &m.address, 500_000);
        let nonce = nonce_of(&resp);

        assert!(claim_now(&m, &nonce, "GET", PREMIUM).is_err());
        // The whole verification path stops at the nonce check, not at the (closed) network.
        let sig = proof(
            Some(&nonce),
            "500000",
            &m.address,
            "https://api.zenvoy-demo.test/pricey/report",
        );
        let err = verify(&m, &sig, "GET", PREMIUM).await.unwrap_err().reason;
        assert_eq!(err, "nonce was issued for another request");
        // A refused check does not use the nonce up (rule V7).
        assert!(claim_now(&m, &nonce, "GET", "/pricey/report").is_ok());
    }

    #[test]
    fn a_nonce_is_refused_when_the_method_or_the_query_differs() {
        let m = merchant();
        let nonce = nonce_of(&challenge(
            &m,
            None,
            "GET",
            "/premium/report?day=1",
            &m.address,
            m.price,
        ));
        for (method, target) in [
            ("POST", "/premium/report?day=1"),
            ("HEAD", "/premium/report?day=1"),
            ("GET", "/premium/report"),
            ("GET", "/premium/report?day=2"),
            ("GET", "/premium/report?day=1&x=1"),
        ] {
            assert_eq!(
                claim_now(&m, &nonce, method, target).unwrap_err(),
                "nonce was issued for another request",
                "{method} {target}"
            );
        }
        assert!(claim_now(&m, &nonce, "GET", "/premium/report?day=1").is_ok());
        // The target recorded and compared is the path with its query, as received.
        let uri: Uri = "/premium/report?day=1".parse().unwrap();
        assert_eq!(request_target(&uri), "/premium/report?day=1");
        let uri: Uri = "https://api.zenvoy-demo.test/premium/report?day=1"
            .parse()
            .unwrap();
        assert_eq!(request_target(&uri), "/premium/report?day=1");
    }

    #[test]
    fn the_amount_checked_is_the_one_issued_with_the_nonce() {
        let m = merchant();
        let nonce = nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, 70_000));
        let rec = claim_now(&m, &nonce, "GET", PREMIUM).unwrap();
        let memo = Some(memo_for(&nonce));

        // The configured price is less than what this nonce was issued for.
        let short = [(m.orchard_receiver, memo.clone(), m.price)];
        assert!(m.check_paid(&rec, &nonce, &short).is_err());
        let exact = [(m.orchard_receiver, memo, 70_000)];
        assert_eq!(m.check_paid(&rec, &nonce, &exact), Ok(70_000));
    }

    #[test]
    fn echoed_fields_do_not_change_what_is_checked() {
        let m = merchant();
        let (_, other_address, _) = receiver_and_address(8);
        let nonce = nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, m.price));
        let sig = proof(
            Some(&nonce),
            "1",
            &other_address,
            "https://elsewhere.test/other",
        );

        let (txid, parsed) = parse_proof(&sig).unwrap();
        assert_eq!((txid.as_str(), parsed.as_str()), (TXID, nonce.as_str()));
        let rec = claim_now(&m, &parsed, "GET", PREMIUM).unwrap();
        assert_eq!(
            (rec.amount, rec.pay_to.as_str()),
            (m.price, m.address.as_str())
        );
        // Paying what the proof claims, rather than what was issued, is not enough.
        let one = [(m.orchard_receiver, Some(memo_for(&nonce)), 1)];
        assert!(m.check_paid(&rec, &nonce, &one).is_err());
    }

    #[test]
    fn a_nonce_issued_for_another_payee_is_refused() {
        let m = merchant();
        let (_, other_address, _) = receiver_and_address(8);
        let nonce = nonce_of(&challenge(
            &m,
            None,
            "GET",
            PREMIUM,
            &other_address,
            m.price,
        ));
        assert_eq!(
            claim_now(&m, &nonce, "GET", PREMIUM).unwrap_err(),
            "nonce was issued for another payee"
        );
    }

    #[test]
    fn an_earlier_nonce_stays_valid_after_a_newer_challenge_for_the_same_request() {
        let m = merchant();
        let first = nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, m.price));
        let second = nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, m.price));
        assert_ne!(first, second);
        assert!(claim_now(&m, &first, "GET", PREMIUM).is_ok());
        assert!(claim_now(&m, &second, "GET", PREMIUM).is_ok());
    }

    #[test]
    fn an_expired_or_used_nonce_is_refused() {
        let m = merchant();
        let nonce = nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, m.price));
        let mut st = m.state.lock().unwrap();
        let at = st.issued.get(&nonce).unwrap().at;
        let check = |st: &NonceState, now| claim(st, &m.address, &nonce, "GET", PREMIUM, now);
        assert!(check(&st, at + NONCE_TTL - Duration::from_secs(1)).is_ok());
        assert_eq!(
            check(&st, at + NONCE_TTL).unwrap_err(),
            "unknown or expired nonce"
        );
        consume(&mut st, &nonce, TXID).unwrap();
        assert_eq!(
            check(&st, at).unwrap_err(),
            "payment-replayed: nonce already used"
        );
    }

    #[tokio::test]
    async fn a_proof_without_a_nonce_is_refused() {
        let m = merchant();
        let sig = proof(
            None,
            "50000",
            &m.address,
            "https://api.zenvoy-demo.test/premium/report",
        );
        assert_eq!(parse_proof(&sig).unwrap_err(), "missing memo-binding nonce");
        assert_eq!(
            verify(&m, &sig, "GET", PREMIUM).await.unwrap_err().reason,
            "missing memo-binding nonce"
        );
    }

    #[test]
    fn only_outputs_with_the_bound_memo_count_towards_the_amount() {
        let a = Some("x402:v1:nonce=a".to_string());
        let b = Some("x402:v1:nonce=b".to_string());
        let outputs = [
            ("us", a.clone(), 100_000),
            ("us", b, 1),
            ("us", None, 5_000),
            ("us", Some("x402:v1:nonce=a ".to_string()), 9),
            ("them", a, 7),
        ];
        assert_eq!(paid_for(&outputs, &"us", "x402:v1:nonce=a"), 100_000);
        assert_eq!(paid_for(&outputs, &"us", "x402:v1:nonce=b"), 1);
        assert_eq!(paid_for(&outputs, &"us", "x402:v1:nonce=c"), 0);
        let huge = [
            ("us", Some("m".to_string()), u64::MAX),
            ("us", Some("m".to_string()), 1),
        ];
        assert_eq!(paid_for(&huge, &"us", "m"), u64::MAX);
    }

    fn sig_headers(sig: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("PAYMENT-SIGNATURE", HeaderValue::from_str(sig).unwrap());
        h
    }

    #[tokio::test]
    async fn a_refused_proof_whose_nonce_still_holds_gets_its_own_challenge_back() {
        install_test_provider();
        let m = Arc::new(merchant());
        let uri: Uri = PREMIUM.parse().unwrap();
        let first = premium(State(m.clone()), Method::GET, uri.clone(), HeaderMap::new()).await;
        let nonce = nonce_of(&first);
        let sig = proof(
            Some(&nonce),
            "50000",
            &m.address,
            "https://api.zenvoy-demo.test/premium/report",
        );
        {
            let mut st = m.state.lock().unwrap();
            let at = Instant::now();
            for i in 1..MAX_ISSUED {
                let rec = Issued {
                    at,
                    method: "GET".into(),
                    target: "/free".into(),
                    pay_to: m.address.clone(),
                    amount: 1,
                };
                st.issue(format!("filler{i}"), rec).unwrap();
            }
            assert_eq!(st.issued.len(), MAX_ISSUED);
        }
        // Verification cannot finish (lightwalletd is closed): the answer is a 402 that repeats
        // the challenge the nonce was issued with, whether or not the table has room.
        let resp = premium(State(m.clone()), Method::GET, uri, sig_headers(&sig)).await;
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(nonce_of(&resp), nonce);
        let header = resp.headers().get("PAYMENT-REQUIRED").unwrap();
        let body: Value =
            serde_json::from_slice(&STANDARD.decode(header.as_bytes()).unwrap()).unwrap();
        assert_eq!(body.pointer("/accepts/0/amount"), Some(&json!("50000")));
        assert_eq!(body.pointer("/accepts/0/payTo"), Some(&json!(m.address)));
        assert_eq!(m.state.lock().unwrap().issued.len(), MAX_ISSUED);
    }

    #[test]
    fn a_target_longer_than_the_limit_creates_no_record() {
        let m = merchant();
        let long = format!("/premium/report?{}", "a".repeat(MAX_TARGET_BYTES));
        let resp = challenge(&m, None, "GET", &long, &m.address, m.price);
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
        assert!(resp.headers().get("PAYMENT-REQUIRED").is_none());
        assert!(m.state.lock().unwrap().issued.is_empty());
        let at_limit = format!(
            "/premium/report?{}",
            "a".repeat(MAX_TARGET_BYTES - "/premium/report?".len())
        );
        let resp = challenge(&m, None, "GET", &at_limit, &m.address, m.price);
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(m.state.lock().unwrap().issued.len(), 1);
    }

    #[test]
    fn consuming_marks_a_nonce_and_a_txid_once_and_a_refusal_marks_nothing() {
        let m = merchant();
        let n: Vec<String> = (0..3)
            .map(|_| nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, m.price)))
            .collect();
        let t2 = "ab".repeat(32);
        let mut st = m.state.lock().unwrap();
        assert_eq!(consume(&mut st, &n[0], TXID), Ok(()));
        // The same nonce, or the same txid, is never consumed twice.
        assert!(consume(&mut st, &n[0], &t2).is_err());
        assert!(consume(&mut st, &n[1], TXID).is_err());
        // Those refusals marked neither the other nonce nor the other txid.
        assert!(claim(&st, &m.address, &n[1], "GET", PREMIUM, Instant::now()).is_ok());
        assert_eq!(consume(&mut st, &n[2], &t2), Ok(()));
        // A consumed nonce is refused by the nonce check.
        assert_eq!(
            claim(&st, &m.address, &n[0], "GET", PREMIUM, Instant::now()).unwrap_err(),
            "payment-replayed: nonce already used"
        );
    }

    #[tokio::test]
    async fn a_failure_after_the_nonce_check_leaves_the_nonce_unused() {
        install_test_provider();
        let m = merchant();
        let nonce = nonce_of(&challenge(&m, None, "GET", PREMIUM, &m.address, m.price));
        let sig = proof(
            Some(&nonce),
            "50000",
            &m.address,
            "https://api.zenvoy-demo.test/premium/report",
        );
        let err = verify(&m, &sig, "GET", PREMIUM).await.unwrap_err().reason;
        assert!(err.starts_with("lightwalletd"), "{err}");
        assert!(claim_now(&m, &nonce, "GET", PREMIUM).is_ok());
        let st = m.state.lock().unwrap();
        assert!(st.used_nonces.is_empty() && st.used_txids.is_empty());
    }

    #[tokio::test]
    async fn without_a_valid_nonce_the_answer_does_not_depend_on_the_txid() {
        install_test_provider();
        let m = Arc::new(merchant());
        let accepted = "ab".repeat(32);
        m.state.lock().unwrap().used_txids.insert(accepted.clone());
        let url = "https://api.zenvoy-demo.test/premium/report";
        let seen = proof_naming(&accepted, Some("never-issued"), "50000", &m.address, url);
        let other = proof_naming(TXID, Some("never-issued"), "50000", &m.address, url);

        let a = verify(&m, &seen, "GET", PREMIUM).await.unwrap_err();
        let b = verify(&m, &other, "GET", PREMIUM).await.unwrap_err();
        assert_eq!(a.reason, b.reason);
        assert!(a.still_valid.is_none() && b.still_valid.is_none());

        // The requester's view: the error carried in the 402 is the same too.
        let error_of = |resp: &Response| -> Value {
            let header = resp.headers().get("PAYMENT-REQUIRED").unwrap();
            let body: Value =
                serde_json::from_slice(&STANDARD.decode(header.as_bytes()).unwrap()).unwrap();
            body["error"].clone()
        };
        let uri: Uri = PREMIUM.parse().unwrap();
        let ra = premium(
            State(m.clone()),
            Method::GET,
            uri.clone(),
            sig_headers(&seen),
        )
        .await;
        let rb = premium(State(m.clone()), Method::GET, uri, sig_headers(&other)).await;
        assert_eq!((ra.status(), error_of(&ra)), (rb.status(), error_of(&rb)));
    }

    #[test]
    fn min_conf_is_bounded_so_a_nonce_outlives_the_confirmations() {
        let parse = |n: &str| Cli::try_parse_from(["merchant", "serve", "--min-conf", n]);
        assert!(parse("18").is_ok());
        assert!(parse("19").is_err());
    }

    #[test]
    fn issued_nonces_are_bounded() {
        let m = merchant();
        let at = Instant::now();
        let rec = |at| Issued {
            at,
            method: "GET".into(),
            target: PREMIUM.into(),
            pay_to: m.address.clone(),
            amount: m.price,
        };
        {
            let mut st = m.state.lock().unwrap();
            for i in 0..MAX_ISSUED {
                st.issue(format!("n{i}"), rec(at)).unwrap();
            }
            assert!(st.issue("one-more".into(), rec(at)).is_err());
            assert_eq!(st.issued.len(), MAX_ISSUED);
        }
        let resp = challenge(&m, None, "GET", PREMIUM, &m.address, m.price);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().get("PAYMENT-REQUIRED").is_none());
        // Expired entries make room again.
        let mut st = m.state.lock().unwrap();
        st.issue("later".into(), rec(at + NONCE_TTL)).unwrap();
        assert_eq!(st.issued.len(), 1);
    }
}
