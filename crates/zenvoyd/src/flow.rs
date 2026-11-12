//! `pay_and_fetch` orchestration (ADR-0011): fetch → on 402 parse the challenge → guard
//! decides and reserves → pay → commit → retry with PAYMENT-SIGNATURE until accepted or
//! timeout. Network and wallet are behind traits so the whole flow is testable offline.

use std::{
    collections::HashMap,
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tracing::{info, warn};
use zenvoy_guard::{Guard, SpendIntent};
use zenvoy_x402::{
    parse_payment_required, parse_settlement_response, payment_signature, select_option,
    ZcashNetwork, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE,
};

/// Longest piece of agent- or merchant-supplied text written to one log field. A request line
/// may be up to 1 MiB, so logging it whole would let the agent inflate the log (#21).
const LOG_FIELD_MAX: usize = 256;

/// `s` made safe for one log field: control characters (newlines included) are escaped so the
/// text cannot forge log lines, and the result is cut to about `LOG_FIELD_MAX` bytes on a
/// character boundary, with the original length noted.
fn clip(s: &str) -> std::borrow::Cow<'_, str> {
    if s.len() <= LOG_FIELD_MAX && !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(LOG_FIELD_MAX + 32);
    let mut truncated = false;
    for c in s.chars() {
        if out.len() >= LOG_FIELD_MAX {
            truncated = true;
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if truncated {
        out.push_str(&format!("...[{} bytes]", s.len()));
    }
    std::borrow::Cow::Owned(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[async_trait]
pub trait Fetcher: Send + Sync {
    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, String>;
}

/// Why a payment returned no txid, split by whether money may have moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayError {
    /// Failed before any transaction was handed to the network: the reservation is released.
    NotSent(String),
    /// Failed at or after broadcast (or the wallet task stopped mid-payment): the payment may
    /// be on the network, so the reservation stays open and keeps counting until startup
    /// reconciliation settles it against the wallet (issue #22).
    MaybeSent(String),
}

impl fmt::Display for PayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayError::NotSent(d) => write!(f, "payment not sent: {d}"),
            PayError::MaybeSent(d) => write!(f, "payment may have been sent: {d}"),
        }
    }
}

impl std::error::Error for PayError {}

#[async_trait]
pub trait Payer: Send + Sync {
    /// Builds, proves and broadcasts a payment; returns the txid.
    async fn pay(&self, to: &str, zats: u64, memo: Option<String>) -> Result<String, PayError>;
}

/// Lets shutdown stop new payments and wait for the ones in flight (issue #22). A payment
/// holds a ticket from before the guard reserves until its reservation is committed or
/// released, so "no tickets" means no reservation of this process is unsettled by its flow.
#[derive(Default)]
pub struct PaymentGate {
    closing: AtomicBool,
    active: AtomicUsize,
    idle: tokio::sync::Notify,
}

impl PaymentGate {
    /// `None` once shutdown has begun. Counts first, then checks, so `close_and_wait` either
    /// sees this payment or this payment sees the gate closed.
    fn enter(&self) -> Option<GateTicket<'_>> {
        self.active.fetch_add(1, Ordering::SeqCst);
        let ticket = GateTicket(self);
        if self.closing.load(Ordering::SeqCst) {
            return None;
        }
        Some(ticket)
    }

    /// Payments currently between reservation and settlement.
    pub fn in_flight(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Refuses new payments, then waits up to `limit` for in-flight ones to settle.
    /// Returns false if some were still in flight when the limit expired.
    pub async fn close_and_wait(&self, limit: Duration) -> bool {
        self.closing.store(true, Ordering::SeqCst);
        tokio::time::timeout(limit, async {
            loop {
                let idle = self.idle.notified();
                tokio::pin!(idle);
                idle.as_mut().enable();
                if self.in_flight() == 0 {
                    return;
                }
                idle.await;
            }
        })
        .await
        .is_ok()
    }
}

struct GateTicket<'a>(&'a PaymentGate);

impl Drop for GateTicket<'_> {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Agent-facing error: `code` is stable and coarse; `message` is safe to show the agent.
/// Operator detail goes to logs only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError {
    pub code: &'static str,
    pub message: String,
    /// Present when money already moved (so the agent/operator can reconcile).
    pub txid: Option<String>,
}

impl AgentError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            txid: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentInfo {
    pub txid: String,
    pub amount_zats: u64,
    pub settlement_success: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOutcome {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub payment: Option<PaymentInfo>,
}

pub struct FlowConfig {
    pub network: ZcashNetwork,
    /// Upper bound on how long we keep retrying after paying (also capped by the challenge).
    pub max_wait: Duration,
    pub retry_interval: Duration,
}

/// Payments broadcast but not yet accepted, keyed by URL + challenge option, so a retried
/// `pay_and_fetch` for the same challenge reuses the txid instead of paying twice.
#[derive(Default)]
pub struct PendingPayments(Mutex<HashMap<String, (String, u64, Instant)>>);

impl PendingPayments {
    fn get(&self, key: &str) -> Option<(String, u64)> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, _, exp)| *exp > Instant::now());
        map.get(key).map(|(t, a, _)| (t.clone(), *a))
    }
    fn put(&self, key: String, txid: String, amount: u64, ttl: Duration) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(key, (txid, amount, Instant::now() + ttl));
    }
    fn remove(&self, key: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }
}

pub struct Flow<F: Fetcher, P: Payer> {
    pub fetcher: F,
    pub payer: P,
    pub guard: Arc<Mutex<Guard>>,
    pub pending: PendingPayments,
    pub gate: PaymentGate,
    pub config: FlowConfig,
    pub now: fn() -> u64,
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

impl<F: Fetcher, P: Payer> Flow<F, P> {
    pub async fn pay_and_fetch(&self, mut req: HttpRequest) -> Result<FetchOutcome, AgentError> {
        let target = parse_url(&req.url).map_err(|m| AgentError::new("invalid_request", m))?;
        if !target.https {
            return Err(AgentError::new(
                "invalid_request",
                "only https URLs are supported",
            ));
        }
        // The agent may not inject protocol headers; we own the payment conversation.
        req.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE)
                && !k.eq_ignore_ascii_case("X-PAYMENT")
        });

        let first = self.fetch(&req).await?;
        if first.status != 402 {
            return Ok(outcome(first, None));
        }

        let header = first.header(HEADER_PAYMENT_REQUIRED).ok_or_else(|| {
            AgentError::new(
                "unsupported_challenge",
                "402 without an x402 v2 PAYMENT-REQUIRED header",
            )
        })?;
        let required = parse_payment_required(header).map_err(|e| {
            warn!(error = %clip(&e.to_string()), url = %clip(&req.url), "unparseable challenge");
            AgentError::new(
                "unsupported_challenge",
                "the payment challenge could not be parsed",
            )
        })?;
        let option = select_option(&required, self.config.network).map_err(|e| {
            warn!(error = %clip(&e.to_string()), url = %clip(&req.url), "no compatible option");
            AgentError::new(
                "no_compatible_option",
                "the merchant offers no compatible Zcash payment option",
            )
        })?;

        let key = format!("{}\n{}", req.url, option.raw);
        let (txid, amount) = match self.pending.get(&key) {
            Some(prev) => {
                info!(txid = %prev.0, "reusing pending payment for identical challenge");
                prev
            }
            None => {
                let txid = self.pay(&target, &option).await?;
                let ttl = Duration::from_secs(option.max_timeout_seconds) + self.config.max_wait;
                self.pending
                    .put(key.clone(), txid.clone(), option.amount_zats, ttl);
                (txid, option.amount_zats)
            }
        };

        let signature = payment_signature(&option, &txid).map_err(|_| AgentError {
            code: "payment_failed",
            message: "invalid txid".into(),
            txid: Some(txid.clone()),
        })?;
        let mut paid_req = req.clone();
        paid_req
            .headers
            .push((HEADER_PAYMENT_SIGNATURE.to_string(), signature));

        let wait = Duration::from_secs(option.max_timeout_seconds).min(self.config.max_wait);
        let deadline = Instant::now() + wait;
        loop {
            let resp = self.fetch(&paid_req).await.map_err(|mut e| {
                e.txid = Some(txid.clone());
                e
            })?;
            if resp.status != 402 {
                self.pending.remove(&key);
                let settlement = resp
                    .header(HEADER_PAYMENT_RESPONSE)
                    .and_then(|h| parse_settlement_response(h).ok())
                    .map(|s| s.success);
                info!(txid = %txid, status = resp.status, "merchant accepted payment");
                return Ok(outcome(
                    resp,
                    Some(PaymentInfo {
                        txid,
                        amount_zats: amount,
                        settlement_success: settlement,
                    }),
                ));
            }
            if Instant::now() >= deadline {
                warn!(txid = %txid, "merchant did not accept the payment before the deadline");
                return Err(AgentError {
                    code: "not_accepted",
                    message: "payment broadcast but not yet accepted by the merchant; retry the same request later (it will not pay again)".into(),
                    txid: Some(txid),
                });
            }
            tokio::time::sleep(self.config.retry_interval).await;
        }
    }

    async fn pay(
        &self,
        target: &UrlTarget,
        option: &zenvoy_x402::SelectedOption,
    ) -> Result<String, AgentError> {
        // Held until the reservation is settled below; shutdown waits for it.
        let _ticket = self.gate.enter().ok_or_else(|| {
            AgentError::new("unavailable", "the daemon is shutting down; retry later")
        })?;
        let now = (self.now)();
        let reservation = {
            let mut guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            guard.evaluate(
                &SpendIntent {
                    https: target.https,
                    host: &target.host,
                    resource: &target.resource,
                    pay_to: &option.pay_to,
                    amount_zats: option.amount_zats,
                },
                now,
            )
        }
        .map_err(|d| {
            warn!(detail = %clip(&d.to_string()), host = %clip(&target.host), "guard denied payment");
            AgentError::new(
                d.code(),
                "payment refused by the operator's spending policy",
            )
        })?;

        match self
            .payer
            .pay(&option.pay_to, option.amount_zats, option.memo())
            .await
        {
            Ok(txid) => {
                let mut guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = guard.commit(reservation, &txid, (self.now)()) {
                    // Money moved; the reservation keeps counting, which is the safe direction.
                    warn!(error = %e, txid = %txid, "could not record commit");
                }
                info!(txid = %txid, zats = option.amount_zats, host = %clip(&target.host), "payment broadcast");
                Ok(txid)
            }
            Err(PayError::NotSent(detail)) => {
                warn!(detail = %clip(&detail), "payment failed; releasing reservation");
                let mut guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.release(reservation, &detail, (self.now)());
                Err(AgentError::new(
                    "payment_failed",
                    "the wallet could not make the payment",
                ))
            }
            Err(PayError::MaybeSent(detail)) => {
                // Fail closed: never release what may have left; reconciliation settles it.
                warn!(detail = %clip(&detail), id = reservation.id, "payment outcome unknown; reservation stays open until reconciled");
                Err(AgentError::new(
                    "payment_failed",
                    "the wallet could not confirm the payment",
                ))
            }
        }
    }

    async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, AgentError> {
        self.fetcher.fetch(req).await.map_err(|detail| {
            warn!(detail = %clip(&detail.to_string()), url = %clip(&req.url), "fetch failed");
            AgentError::new("fetch_failed", "the merchant could not be reached")
        })
    }
}

fn outcome(resp: HttpResponse, payment: Option<PaymentInfo>) -> FetchOutcome {
    FetchOutcome {
        status: resp.status,
        content_type: resp.header("content-type").map(str::to_string),
        body: resp.body,
        payment,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zenvoy_guard::{Ledger, LedgerKey, Policy, LEDGER_FILE};

    const PAY_TO: &str = "utest1qsfx2y8kf5jsw250jfxfkhvv3mtv68vk90c87urthkrdhm5tzg7ecxu0n4t58ntqp83aht3k34t0wdyg4x20hanz6cx6wde3zqstqvju";
    const TXID: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const URL: &str = "https://api.example.com/report";

    #[test]
    fn log_fields_are_clipped_to_a_bounded_length() {
        assert_eq!(clip("short"), "short");
        let huge = format!("https://x/{}", "a".repeat(1024 * 1024));
        let c = clip(&huge);
        assert!(c.len() <= LOG_FIELD_MAX + 32, "{} bytes", c.len());
        assert!(c.ends_with(&format!("[{} bytes]", huge.len())));
        // Never splits a multi-byte character.
        let wide = "é".repeat(LOG_FIELD_MAX);
        assert!(clip(&wide).starts_with('é'));
        assert!(clip(&wide).len() <= LOG_FIELD_MAX + 32);
        // Control characters cannot start a new log line.
        let forged = "x\n2026-11-12T00:00:00Z  INFO zenvoyd: payment broadcast\r\u{1b}[2J";
        let c = clip(forged);
        assert!(!c.chars().any(char::is_control), "{c}");
        assert!(c.contains("\\n"));
        let many = "\n".repeat(10_000);
        assert!(!clip(&many).contains('\n'));
        assert!(clip(&many).len() <= LOG_FIELD_MAX + 32);
    }

    fn challenge(pay_to: &str, amount: &str, extra: serde_json::Value) -> String {
        STANDARD.encode(
            serde_json::to_vec(&json!({ "x402Version": 2, "resource": { "url": URL },
                "accepts": [{ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC",
                    "amount": amount, "payTo": pay_to, "maxTimeoutSeconds": 60, "extra": extra }] }))
            .unwrap(),
        )
    }

    /// Fake merchant: returns 402 until it sees a PAYMENT-SIGNATURE, then (after
    /// `accept_after` paid requests) 200 with a body.
    struct FakeMerchant {
        challenge: String,
        accept_after: usize,
        paid_requests: AtomicUsize,
        seen_signatures: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Fetcher for Arc<FakeMerchant> {
        async fn fetch(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
            match req
                .headers
                .iter()
                .find(|(k, _)| k == HEADER_PAYMENT_SIGNATURE)
            {
                None => Ok(HttpResponse {
                    status: 402,
                    headers: vec![(HEADER_PAYMENT_REQUIRED.into(), self.challenge.clone())],
                    body: vec![],
                }),
                Some((_, sig)) => {
                    self.seen_signatures.lock().unwrap().push(sig.clone());
                    let n = self.paid_requests.fetch_add(1, Ordering::SeqCst) + 1;
                    if n >= self.accept_after {
                        Ok(HttpResponse {
                            status: 200,
                            headers: vec![("content-type".into(), "application/json".into())],
                            body: b"{\"data\":42}".to_vec(),
                        })
                    } else {
                        Ok(HttpResponse {
                            status: 402,
                            headers: vec![(HEADER_PAYMENT_REQUIRED.into(), self.challenge.clone())],
                            body: vec![],
                        })
                    }
                }
            }
        }
    }

    struct FakePayer {
        calls: AtomicUsize,
        memos: Mutex<Vec<Option<String>>>,
        fail: bool,
    }

    #[async_trait]
    impl Payer for Arc<FakePayer> {
        async fn pay(
            &self,
            _to: &str,
            _zats: u64,
            memo: Option<String>,
        ) -> Result<String, PayError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.memos.lock().unwrap().push(memo);
            if self.fail {
                Err(PayError::NotSent("insufficient funds".into()))
            } else {
                Ok(TXID.into())
            }
        }
    }

    fn policy(max_price: u64) -> Policy {
        Policy::from_toml(
            &format!("network = \"testnet\"\nmax_per_call_zats = 100000\ndaily_budget_zats = 1000000\nmax_payments_per_minute = 10\n\n[domains.\"api.example.com\"]\npay_to = \"{PAY_TO}\"\nmax_price_zats = {max_price}\n"),
            "testnet",
        ).unwrap()
    }

    fn guard(dir: &std::path::Path, max_price: u64) -> Arc<Mutex<Guard>> {
        let policy = policy(max_price);
        let ledger = Ledger::create(
            &dir.join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
            1,
        )
        .unwrap();
        Arc::new(Mutex::new(
            Guard::new(policy, ledger).with_observed_spends(vec![]),
        ))
    }

    type Setup = (
        tempfile::TempDir,
        Arc<FakeMerchant>,
        Arc<FakePayer>,
        Flow<Arc<FakeMerchant>, Arc<FakePayer>>,
    );

    fn setup(challenge: String, accept_after: usize, fail: bool, max_price: u64) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let merchant = Arc::new(FakeMerchant {
            challenge,
            accept_after,
            paid_requests: AtomicUsize::new(0),
            seen_signatures: Mutex::new(vec![]),
        });
        let payer = Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            fail,
        });
        let flow = Flow {
            fetcher: merchant.clone(),
            payer: payer.clone(),
            guard: guard(dir.path(), max_price),
            pending: PendingPayments::default(),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(50),
                retry_interval: Duration::from_millis(1),
            },
            now: || 1_800_000_000,
        };
        (dir, merchant, payer, flow)
    }

    fn get(url: &str) -> HttpRequest {
        HttpRequest {
            url: url.into(),
            method: "GET".into(),
            headers: vec![],
            body: None,
        }
    }

    #[tokio::test]
    async fn pays_and_returns_resource() {
        let (_d, merchant, payer, flow) = setup(
            challenge(
                PAY_TO,
                "50000",
                json!({ "memoBinding": { "version": 1, "nonce": "n42" } }),
            ),
            1,
            false,
            60_000,
        );
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"{\"data\":42}");
        assert_eq!(out.payment.unwrap().txid, TXID);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            payer.memos.lock().unwrap()[0].as_deref(),
            Some("x402:v1:nonce=n42")
        );
        let sig = merchant.seen_signatures.lock().unwrap()[0].clone();
        let decoded: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
        assert_eq!(decoded["payload"]["txid"], TXID);
    }

    #[tokio::test]
    async fn retries_until_merchant_accepts_without_paying_twice() {
        let (_d, merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 3, false, 60_000);
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(merchant.paid_requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn timeout_returns_txid_and_a_second_call_reuses_it() {
        let (_d, _merchant, payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 10_000, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "not_accepted");
        assert_eq!(err.txid.as_deref(), Some(TXID));
        let _ = flow.pay_and_fetch(get(URL)).await;
        assert_eq!(
            payer.calls.load(Ordering::SeqCst),
            1,
            "identical challenge must not be paid twice"
        );
    }

    #[tokio::test]
    async fn payee_swap_in_challenge_is_refused_before_paying() {
        let attacker = "utest1ksj9xh8902883qam6amxxvwnmtxaj3zfs3vpug5zu020v5uzurdxkmx2v2e90twrpyupzpcw9z2hevd3m9835rjjmjk8twrvccrj50r7";
        let (_d, _m, payer, flow) =
            setup(challenge(attacker, "50000", json!({})), 1, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "payee_mismatch");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn inflated_price_is_refused_before_paying() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "90000", json!({})), 1, false, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "price_not_allowed");
        assert!(
            !err.message.contains("90000") && !err.message.contains("60000"),
            "agent must not learn caps"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unlisted_merchant_is_refused() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "1000", json!({})), 1, false, 60_000);
        let err = flow
            .pay_and_fetch(get("https://other.example.com/x"))
            .await
            .unwrap_err();
        assert_eq!(err.code, "merchant_not_allowed");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn wallet_failure_releases_reservation() {
        let (_d, _m, payer, flow) = setup(challenge(PAY_TO, "50000", json!({})), 1, true, 60_000);
        let err = flow.pay_and_fetch(get(URL)).await.unwrap_err();
        assert_eq!(err.code, "payment_failed");
        assert_eq!(payer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            flow.guard.lock().unwrap().usage(1_800_000_000).total,
            0,
            "failed payment must not count"
        );
    }

    #[tokio::test]
    async fn non_402_is_passed_through_without_payment() {
        struct Plain;
        #[async_trait]
        impl Fetcher for Plain {
            async fn fetch(&self, _r: &HttpRequest) -> Result<HttpResponse, String> {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"free".to_vec(),
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let payer = Arc::new(FakePayer {
            calls: AtomicUsize::new(0),
            memos: Mutex::new(vec![]),
            fail: false,
        });
        let flow = Flow {
            fetcher: Plain,
            payer: payer.clone(),
            guard: guard(dir.path(), 60_000),
            pending: PendingPayments::default(),
            gate: PaymentGate::default(),
            config: FlowConfig {
                network: ZcashNetwork::Testnet,
                max_wait: Duration::from_millis(10),
                retry_interval: Duration::from_millis(1),
            },
            now: || 1,
        };
        let out = flow.pay_and_fetch(get(URL)).await.unwrap();
        assert_eq!((out.status, out.payment), (200, None));
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn plain_http_and_unsupported_challenges_are_refused() {
        let (_d, _m, payer, flow) = setup("bm90IGpzb24=".into(), 1, false, 60_000);
        assert_eq!(
            flow.pay_and_fetch(get("http://api.example.com/x"))
                .await
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            flow.pay_and_fetch(get(URL)).await.unwrap_err().code,
            "unsupported_challenge"
        );
        assert_eq!(payer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn agent_cannot_inject_payment_headers() {
        let (_d, merchant, _p, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let mut req = get(URL);
        req.headers
            .push((HEADER_PAYMENT_SIGNATURE.into(), "forged".into()));
        let _ = flow.pay_and_fetch(req).await.unwrap();
        assert!(merchant
            .seen_signatures
            .lock()
            .unwrap()
            .iter()
            .all(|s| s != "forged"));
    }

    /// A wallet that blocks mid-payment until the test lets it finish (with `outcome`), so a
    /// shutdown can arrive while the reservation is open.
    struct SlowPayer {
        started: tokio::sync::Notify,
        finish: tokio::sync::Notify,
        outcome: Result<String, PayError>,
    }

    #[async_trait]
    impl Payer for Arc<SlowPayer> {
        async fn pay(&self, _: &str, _: u64, _: Option<String>) -> Result<String, PayError> {
            self.started.notify_one();
            self.finish.notified().await;
            self.outcome.clone()
        }
    }

    type SlowSetup = (
        tempfile::TempDir,
        Arc<SlowPayer>,
        Arc<Flow<Arc<FakeMerchant>, Arc<SlowPayer>>>,
    );

    fn slow_setup(outcome: Result<String, PayError>) -> SlowSetup {
        let (dir, merchant, _payer, flow) =
            setup(challenge(PAY_TO, "50000", json!({})), 1, false, 60_000);
        let payer = Arc::new(SlowPayer {
            started: tokio::sync::Notify::new(),
            finish: tokio::sync::Notify::new(),
            outcome,
        });
        let flow = Arc::new(Flow {
            fetcher: merchant,
            payer: payer.clone(),
            guard: flow.guard,
            pending: PendingPayments::default(),
            gate: PaymentGate::default(),
            config: flow.config,
            now: flow.now,
        });
        (dir, payer, flow)
    }

    // Issue #22 (a): shutdown waits for a payment in flight and lets it commit.
    #[tokio::test]
    async fn shutdown_waits_for_an_in_flight_payment_to_settle() {
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        assert_eq!(flow.gate.in_flight(), 1);

        let mut closing = tokio::spawn({
            let flow = flow.clone();
            async move { flow.gate.close_and_wait(Duration::from_secs(5)).await }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut closing)
                .await
                .is_err(),
            "shutdown must wait for the payment"
        );
        payer.finish.notify_one();

        assert!(closing.await.unwrap(), "settled within the limit");
        let out = task.await.unwrap().unwrap();
        assert_eq!(out.payment.unwrap().txid, TXID);
        let g = flow.guard.lock().unwrap();
        assert_eq!(g.usage(1_800_000_000).total, 50_000);
        // Settled: a fresh instance has nothing stale to reconcile.
        assert_eq!(g.open_reservations(), Vec::<u64>::new());
    }

    #[tokio::test]
    async fn no_payment_starts_once_shutdown_began() {
        let (_d, _payer, flow) = slow_setup(Ok(TXID.into()));
        assert!(flow.gate.close_and_wait(Duration::from_millis(10)).await);
        // Bounded: if the gate let it through, the slow wallet would block it forever.
        let err = tokio::time::timeout(Duration::from_secs(2), flow.pay_and_fetch(get(URL)))
            .await
            .expect("refused without reaching the wallet")
            .unwrap_err();
        assert_eq!(err.code, "unavailable");
        let g = flow.guard.lock().unwrap();
        assert_eq!(
            g.usage(1_800_000_000).payments_last_minute,
            0,
            "nothing reserved"
        );
        assert_eq!(flow.gate.in_flight(), 0);
    }

    // Issue #22 (d): the wait is bounded; the payment's reservation stays open (counting), and
    // the next start can settle it.
    #[tokio::test]
    async fn shutdown_timeout_leaves_the_reservation_open_and_counting() {
        let (d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        assert!(!flow.gate.close_and_wait(Duration::from_millis(20)).await);
        let id = {
            let g = flow.guard.lock().unwrap();
            assert_eq!(g.usage(1_800_000_000).total, 50_000, "still counts");
            match g.open_reservations().as_slice() {
                [id] => *id,
                other => panic!("expected one open reservation, got {other:?}"),
            }
        };

        // The process exits: the payment task dies with it. The next start opens an intact
        // ledger and settles the reservation (here the wallet never built it).
        task.abort();
        let _ = task.await;
        drop(flow);
        let ledger = Ledger::open(
            &d.path().join(LEDGER_FILE),
            LedgerKey::derive(&[5u8; 64]).unwrap(),
        )
        .expect("the ledger left by the timed-out shutdown verifies");
        let mut next = Guard::new(policy(60_000), ledger).with_observed_spends(vec![]);
        let later = 1_800_003_600;
        let window = zenvoy_guard::WalletWindow {
            since: later - 86_400,
            spends: vec![],
        };
        let report = next.reconcile_stale(&window, later, later).unwrap();
        assert_eq!(report.released, vec![id]);
        assert!(next.open_reservations().is_empty());
    }

    // The daemon's shutdown sequence keeps the wallet task alive until the payment settles.
    #[tokio::test]
    async fn shutdown_stops_the_wallet_task_only_after_payments_settle() {
        let (_d, payer, flow) = slow_setup(Ok(TXID.into()));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        let (alive, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let wallet_task = tokio::spawn(async move {
            let _alive = alive;
            std::future::pending::<()>().await;
        });
        let shutdown = tokio::spawn({
            let flow = flow.clone();
            async move {
                crate::service::shutdown(
                    &flow.gate,
                    &flow.guard,
                    Duration::from_secs(5),
                    wallet_task,
                )
                .await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut stopped)
                .await
                .is_err(),
            "wallet task must keep running while a payment is in flight"
        );
        payer.finish.notify_one();
        assert!(shutdown.await.unwrap());
        assert!(stopped.await.is_err(), "wallet task stopped after the wait");
        assert!(task.await.unwrap().is_ok());
        assert!(flow.guard.lock().unwrap().open_reservations().is_empty());
    }

    // A broadcast error does not prove the payment never left: keep counting it.
    #[tokio::test]
    async fn an_uncertain_payment_failure_keeps_the_reservation_open() {
        let (_d, payer, flow) = slow_setup(Err(PayError::MaybeSent("broadcast timed out".into())));
        let task = tokio::spawn({
            let flow = flow.clone();
            async move { flow.pay_and_fetch(get(URL)).await }
        });
        payer.started.notified().await;
        payer.finish.notify_one();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, "payment_failed");
        let g = flow.guard.lock().unwrap();
        assert_eq!(g.open_reservations().len(), 1);
        assert_eq!(g.usage(1_800_000_000).total, 50_000);
        assert_eq!(flow.gate.in_flight(), 0);
    }
}
