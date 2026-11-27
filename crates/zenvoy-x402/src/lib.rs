//! x402 v2 wire types and strict buyer-side validation for the Zcash `exact` scheme.
//! Spec: docs/spec/x402-zcash-client.md. Pure: no I/O, no clocks, no keys.

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Value};

pub const HEADER_PAYMENT_REQUIRED: &str = "PAYMENT-REQUIRED";
pub const HEADER_PAYMENT_SIGNATURE: &str = "PAYMENT-SIGNATURE";
pub const HEADER_PAYMENT_RESPONSE: &str = "PAYMENT-RESPONSE";

const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Largest payment proof (the encoded `PAYMENT-SIGNATURE` value) the client will send: 4 KiB.
/// Common server defaults limit one header line, name included, to about 8 KiB, and some limit
/// all request headers together to 8 KiB; 4 KiB leaves room for the header name and the other
/// request headers. The client keeps every proof within this size: `select_option` skips an
/// option whose proof would exceed it. (Server defaults UNVERIFIED against vendor documentation
/// as of 2026-11-13.)
pub const MAX_PAYMENT_PROOF_BYTES: usize = 4 * 1024;
/// Largest `maxTimeoutSeconds` the client profile accepts (spec section 2). zenvoyd derives
/// the bound of `run --max-wait` and of `agent --timeout` from it (#141, #142), and it also
/// bounds how long the daemon keeps a pending payment (#74).
pub const MAX_TIMEOUT_SECS: u64 = 3600;
const MAX_NONCE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum X402Error {
    #[error("malformed x402 header: {0}")]
    Malformed(String),
    #[error("unsupported x402 version {0} (only v2 is supported)")]
    UnsupportedVersion(u64),
    #[error("no compatible Zcash payment option ({0})")]
    NoCompatibleOption(String),
}

/// Zcash network as named in CAIP-2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZcashNetwork {
    Testnet,
    Mainnet,
}

impl ZcashNetwork {
    pub fn caip2(self) -> &'static str {
        match self {
            ZcashNetwork::Testnet => "zcash:testnet",
            ZcashNetwork::Mainnet => "zcash:mainnet",
        }
    }

    fn ua_prefix(self) -> &'static str {
        match self {
            ZcashNetwork::Testnet => "utest1",
            ZcashNetwork::Mainnet => "u1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// The decoded `PAYMENT-REQUIRED` object. `accepts` is kept raw so options for other
/// schemes/chains are tolerated and the chosen one can be echoed verbatim.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    pub x402_version: u64,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub resource: Option<ResourceInfo>,
    #[serde(default)]
    pub accepts: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZcashOption {
    scheme: String,
    network: String,
    asset: String,
    amount: String,
    pay_to: String,
    max_timeout_seconds: u64,
    #[serde(default)]
    extra: Map<String, Value>,
}

/// A validated, payable Zcash option.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedOption {
    pub amount_zats: u64,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    /// Present when the server uses the memo-binding extension.
    pub memo_nonce: Option<String>,
    /// The option exactly as received, echoed back in `PaymentPayload.accepted`.
    pub raw: Value,
    pub resource: Option<ResourceInfo>,
}

impl SelectedOption {
    /// The memo text the payment must carry, if the server asked for memo binding.
    pub fn memo(&self) -> Option<String> {
        self.memo_nonce.as_ref().map(|n| memo_for_nonce(n))
    }
}

/// `x402:v1:nonce=<nonce>` — see the memo-binding extension in the spec.
pub fn memo_for_nonce(nonce: &str) -> String {
    format!("x402:v1:nonce={nonce}")
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    pub x402_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    pub accepted: Value,
    pub payload: TxidPayload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxidPayload {
    pub txid: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettlementResponse {
    pub success: bool,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub error_reason: Option<String>,
}

fn decode_b64_json<T: DeserializeOwned>(header: &str) -> Result<T, X402Error> {
    let trimmed = header.trim();
    if trimmed.len() > MAX_HEADER_BYTES * 2 {
        return Err(X402Error::Malformed("header too large".into()));
    }
    let bytes = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|_| X402Error::Malformed("not base64".into()))?;
    if bytes.len() > MAX_HEADER_BYTES {
        return Err(X402Error::Malformed("decoded header too large".into()));
    }
    serde_json::from_slice(&bytes).map_err(|e| X402Error::Malformed(format!("invalid JSON: {e}")))
}

/// Decodes a `PAYMENT-REQUIRED` header and checks the protocol version.
pub fn parse_payment_required(header: &str) -> Result<PaymentRequired, X402Error> {
    let pr: PaymentRequired = decode_b64_json(header)?;
    if pr.x402_version != 2 {
        return Err(X402Error::UnsupportedVersion(pr.x402_version));
    }
    Ok(pr)
}

/// Picks the first Zcash `exact` option that passes every client-side rule for `network`,
/// including that its payment proof fits `MAX_PAYMENT_PROOF_BYTES`.
pub fn select_option(
    pr: &PaymentRequired,
    network: ZcashNetwork,
) -> Result<SelectedOption, X402Error> {
    let mut reasons = Vec::new();
    for raw in &pr.accepts {
        match validate_option(raw, network) {
            Ok(mut sel) => {
                sel.resource = pr.resource.clone();
                match check_proof_size(&sel) {
                    Ok(()) => return Ok(sel),
                    Err(r) => reasons.push(r),
                }
            }
            Err(r) => reasons.push(r),
        }
    }
    let summary = if reasons.is_empty() {
        "no options offered".to_string()
    } else {
        reasons.join("; ")
    };
    Err(X402Error::NoCompatibleOption(summary))
}

/// Builds the proof with a placeholder txid of the real length through `payment_signature`
/// (the same code path as the real proof), so the size is known before anything is paid.
fn check_proof_size(sel: &SelectedOption) -> Result<(), String> {
    let proof = payment_signature(sel, &"0".repeat(64)).map_err(|e| e.to_string())?;
    if proof.len() > MAX_PAYMENT_PROOF_BYTES {
        return Err(format!(
            "payment proof would exceed {MAX_PAYMENT_PROOF_BYTES} bytes"
        ));
    }
    Ok(())
}

fn validate_option(raw: &Value, network: ZcashNetwork) -> Result<SelectedOption, String> {
    let opt: ZcashOption =
        serde_json::from_value(raw.clone()).map_err(|_| "not a Zcash exact option".to_string())?;
    if opt.scheme != "exact" {
        return Err(format!("scheme {:?}", opt.scheme));
    }
    if opt.network != network.caip2() {
        return Err(format!("network {:?}", opt.network));
    }
    if opt.asset != "ZEC" {
        return Err(format!("asset {:?}", opt.asset));
    }
    if opt.amount.is_empty() || !opt.amount.bytes().all(|b| b.is_ascii_digit()) {
        return Err("amount is not a decimal integer".into());
    }
    let amount_zats: u64 = opt
        .amount
        .parse()
        .map_err(|_| "amount out of range".to_string())?;
    if amount_zats == 0 || amount_zats > i64::MAX as u64 {
        return Err("amount out of range".into());
    }
    if !opt.pay_to.starts_with(network.ua_prefix())
        || !opt.pay_to.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err("payTo is not a Unified Address for this network".into());
    }
    if opt.max_timeout_seconds == 0 || opt.max_timeout_seconds > MAX_TIMEOUT_SECS {
        return Err("maxTimeoutSeconds out of range".into());
    }
    let memo_nonce = match opt.extra.get("memoBinding") {
        None => None,
        Some(binding) => Some(validate_memo_binding(binding)?),
    };
    Ok(SelectedOption {
        amount_zats,
        pay_to: opt.pay_to,
        max_timeout_seconds: opt.max_timeout_seconds,
        memo_nonce,
        raw: raw.clone(),
        resource: None,
    })
}

fn validate_memo_binding(binding: &Value) -> Result<String, String> {
    let version = binding.get("version").and_then(Value::as_u64);
    if version != Some(1) {
        return Err("unsupported memoBinding version".into());
    }
    let nonce = binding
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or("memoBinding.nonce missing")?;
    let ok = !nonce.is_empty()
        && nonce.len() <= MAX_NONCE_LEN
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return Err("memoBinding.nonce has invalid length or characters".into());
    }
    Ok(nonce.to_string())
}

/// Builds the base64 `PAYMENT-SIGNATURE` header value for a broadcast payment.
pub fn payment_signature(selected: &SelectedOption, txid: &str) -> Result<String, X402Error> {
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(X402Error::Malformed(
            "txid must be 64 hex characters".into(),
        ));
    }
    let payload = PaymentPayload {
        x402_version: 2,
        resource: selected.resource.clone(),
        accepted: selected.raw.clone(),
        payload: TxidPayload {
            txid: txid.to_ascii_lowercase(),
        },
    };
    let json = serde_json::to_vec(&payload).map_err(|e| X402Error::Malformed(e.to_string()))?;
    Ok(STANDARD.encode(json))
}

/// Decodes a `PAYMENT-RESPONSE` header.
pub fn parse_settlement_response(header: &str) -> Result<SettlementResponse, X402Error> {
    decode_b64_json(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const UA_TEST: &str = "utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju";
    const TXID: &str = "7f3a9b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f00";

    fn zcash_opt(extra: Value) -> Value {
        json!({ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC", "amount": "100000",
                "payTo": UA_TEST, "maxTimeoutSeconds": 120, "extra": extra })
    }

    fn header(v: &Value) -> String {
        STANDARD.encode(serde_json::to_vec(v).unwrap())
    }

    fn required(accepts: Vec<Value>) -> String {
        header(
            &json!({ "x402Version": 2, "error": "PAYMENT-SIGNATURE header is required",
            "resource": { "url": "https://api.example.com/data", "mimeType": "application/json" },
            "accepts": accepts }),
        )
    }

    /// Option whose `extra` carries `pad_len` filler bytes.
    fn padded_opt(pad_len: usize) -> Value {
        zcash_opt(json!({ "pad": "a".repeat(pad_len) }))
    }

    fn proof_len_of(opt: &Value) -> usize {
        let mut sel = validate_option(opt, ZcashNetwork::Testnet).unwrap();
        sel.resource = None;
        payment_signature(&sel, TXID).unwrap().len()
    }

    /// Largest filler length whose proof is still within the limit (literal boundary).
    fn largest_fitting_pad() -> usize {
        let mut pad = 0;
        while proof_len_of(&padded_opt(pad + 1)) <= MAX_PAYMENT_PROOF_BYTES {
            pad += 1;
        }
        pad
    }

    fn select_with_resource_free_challenge(
        accepts: Vec<Value>,
    ) -> Result<SelectedOption, X402Error> {
        let h = header(&json!({ "x402Version": 2, "accepts": accepts }));
        select_option(&parse_payment_required(&h).unwrap(), ZcashNetwork::Testnet)
    }

    #[test]
    fn option_whose_proof_is_just_under_the_limit_is_selected() {
        let pad = largest_fitting_pad();
        assert!(proof_len_of(&padded_opt(pad)) <= MAX_PAYMENT_PROOF_BYTES);
        assert!(select_with_resource_free_challenge(vec![padded_opt(pad)]).is_ok());
    }

    #[test]
    fn option_whose_proof_is_just_over_the_limit_is_refused_with_the_reason() {
        let pad = largest_fitting_pad() + 1;
        assert!(proof_len_of(&padded_opt(pad)) > MAX_PAYMENT_PROOF_BYTES);
        match select_with_resource_free_challenge(vec![padded_opt(pad)]) {
            Err(X402Error::NoCompatibleOption(r)) => {
                assert!(r.contains("payment proof would exceed 4096 bytes"), "{r}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_normal_option_after_an_oversized_one_is_selected() {
        let big = padded_opt(largest_fitting_pad() + 1);
        let sel = select_with_resource_free_challenge(vec![big, zcash_opt(json!({}))]).unwrap();
        assert_eq!(sel.raw, zcash_opt(json!({})));
    }

    #[test]
    fn the_size_check_counts_the_resource_the_proof_carries() {
        let pad = largest_fitting_pad();
        let h = header(&json!({ "x402Version": 2,
            "resource": { "url": format!("https://api.example.com/{}", "r".repeat(64)) },
            "accepts": [padded_opt(pad)] }));
        let pr = parse_payment_required(&h).unwrap();
        assert!(select_option(&pr, ZcashNetwork::Testnet).is_err());
    }

    #[test]
    fn the_proof_limit_is_four_kib_and_the_whole_header_line_fits_an_eight_kib_line() {
        assert_eq!(MAX_PAYMENT_PROOF_BYTES, 4096);
        assert!(HEADER_PAYMENT_SIGNATURE.len() + 2 + MAX_PAYMENT_PROOF_BYTES + 2 <= 8190);
    }

    #[test]
    fn large_unselected_options_do_not_count_against_the_selected_proof() {
        let big = padded_opt(largest_fitting_pad());
        let sel = select_with_resource_free_challenge(vec![
            big.clone(),
            big.clone(),
            zcash_opt(json!({})),
            big,
        ]);
        // The first option fits on its own and is selected; its proof excludes the others.
        let sel = sel.unwrap();
        let proof = payment_signature(&sel, TXID).unwrap();
        assert!(proof.len() <= MAX_PAYMENT_PROOF_BYTES);
        assert_eq!(sel.raw, padded_opt(largest_fitting_pad()));
    }

    #[test]
    fn parses_cipherpay_style_challenge() {
        let pr = parse_payment_required(&required(vec![zcash_opt(json!({}))])).unwrap();
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        assert_eq!(sel.amount_zats, 100_000);
        assert_eq!(sel.pay_to, UA_TEST);
        assert_eq!(sel.memo(), None);
        assert_eq!(sel.resource.unwrap().url, "https://api.example.com/data");
    }

    #[test]
    fn picks_zcash_among_other_chains() {
        let evm = json!({ "scheme": "exact", "network": "eip155:84532", "amount": "10000",
            "asset": "0x036C", "payTo": "0x2096", "maxTimeoutSeconds": 60, "extra": {} });
        let pr = parse_payment_required(&required(vec![evm, zcash_opt(json!({}))])).unwrap();
        assert_eq!(
            select_option(&pr, ZcashNetwork::Testnet)
                .unwrap()
                .amount_zats,
            100_000
        );
    }

    #[test]
    fn rejects_v1_and_garbage() {
        let v1 = header(&json!({ "x402Version": 1, "accepts": [] }));
        assert_eq!(
            parse_payment_required(&v1),
            Err(X402Error::UnsupportedVersion(1))
        );
        assert!(matches!(
            parse_payment_required("%%%"),
            Err(X402Error::Malformed(_))
        ));
        assert!(matches!(
            parse_payment_required(&STANDARD.encode("not json")),
            Err(X402Error::Malformed(_))
        ));
    }

    #[test]
    fn accepts_url_safe_base64_without_padding() {
        let raw =
            serde_json::to_vec(&json!({ "x402Version": 2, "accepts": [zcash_opt(json!({}))] }))
                .unwrap();
        assert!(parse_payment_required(&URL_SAFE_NO_PAD.encode(raw)).is_ok());
    }

    fn reject(opt: Value) {
        let pr = parse_payment_required(&required(vec![opt])).unwrap();
        assert!(matches!(
            select_option(&pr, ZcashNetwork::Testnet),
            Err(X402Error::NoCompatibleOption(_))
        ));
    }

    #[test]
    fn rejects_wrong_network_asset_scheme() {
        let mut o = zcash_opt(json!({}));
        o["network"] = json!("zcash:mainnet");
        reject(o);
        let mut o = zcash_opt(json!({}));
        o["asset"] = json!("USDC");
        reject(o);
        let mut o = zcash_opt(json!({}));
        o["scheme"] = json!("upto");
        reject(o);
    }

    #[test]
    fn rejects_bad_amounts() {
        for bad in [
            "",
            "abc",
            "-5",
            "+5",
            "1.5",
            "0",
            "18446744073709551616",
            "9223372036854775808",
        ] {
            let mut o = zcash_opt(json!({}));
            o["amount"] = json!(bad);
            reject(o);
        }
    }

    #[test]
    fn rejects_non_unified_or_wrong_network_pay_to() {
        for bad in [
            "tmQXQ3Ff3vq2gzbHzL6xCvoP1VuyEY6Wm3c",
            "ztestsapling1abc",
            "u1mainnetaddress",
            "utest1 bad",
        ] {
            let mut o = zcash_opt(json!({}));
            o["payTo"] = json!(bad);
            reject(o);
        }
    }

    #[test]
    fn rejects_out_of_range_timeouts() {
        for bad in [0u64, 3601] {
            let mut o = zcash_opt(json!({}));
            o["maxTimeoutSeconds"] = json!(bad);
            reject(o);
        }
    }

    #[test]
    fn memo_binding_is_honored() {
        let pr = parse_payment_required(&required(vec![zcash_opt(
            json!({ "memoBinding": { "version": 1, "nonce": "abc_DEF-123" } }),
        )]))
        .unwrap();
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        assert_eq!(sel.memo().as_deref(), Some("x402:v1:nonce=abc_DEF-123"));
    }

    #[test]
    fn invalid_memo_binding_refuses_option_instead_of_paying_unbound() {
        for binding in [
            json!({ "version": 2, "nonce": "abc" }),
            json!({ "version": 1 }),
            json!({ "version": 1, "nonce": "" }),
            json!({ "version": 1, "nonce": "has space" }),
            json!({ "version": 1, "nonce": "https://evil/inject" }),
            json!({ "version": 1, "nonce": "a".repeat(65) }),
        ] {
            reject(zcash_opt(json!({ "memoBinding": binding })));
        }
    }

    #[test]
    fn payment_signature_echoes_accepted_verbatim() {
        let opt =
            zcash_opt(json!({ "memoBinding": { "version": 1, "nonce": "n1" }, "vendorField": 7 }));
        let pr = parse_payment_required(&required(vec![opt.clone()])).unwrap();
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        let hdr = payment_signature(&sel, &TXID.to_uppercase()).unwrap();
        let decoded: Value = serde_json::from_slice(&STANDARD.decode(hdr).unwrap()).unwrap();
        assert_eq!(decoded["x402Version"], 2);
        assert_eq!(
            decoded["accepted"], opt,
            "accepted must be echoed byte-for-byte as JSON"
        );
        assert_eq!(decoded["payload"]["txid"], TXID);
        assert_eq!(decoded["resource"]["url"], "https://api.example.com/data");
    }

    #[test]
    fn payment_signature_rejects_bad_txid() {
        let pr = parse_payment_required(&required(vec![zcash_opt(json!({}))])).unwrap();
        let sel = select_option(&pr, ZcashNetwork::Testnet).unwrap();
        assert!(payment_signature(&sel, "abc").is_err());
        assert!(payment_signature(&sel, &"g".repeat(64)).is_err());
    }

    #[test]
    fn parses_settlement_response() {
        let ok = header(&json!({ "success": true, "txid": TXID, "network": "zcash:testnet" }));
        assert!(parse_settlement_response(&ok).unwrap().success);
        let fail = header(&json!({ "success": false, "errorReason": "insufficient_funds" }));
        assert_eq!(
            parse_settlement_response(&fail)
                .unwrap()
                .error_reason
                .as_deref(),
            Some("insufficient_funds")
        );
    }

    #[test]
    fn oversized_header_is_rejected() {
        let big =
            json!({ "x402Version": 2, "accepts": [], "error": "x".repeat(MAX_HEADER_BYTES + 1) });
        assert!(matches!(
            parse_payment_required(&header(&big)),
            Err(X402Error::Malformed(_))
        ));
    }
}
