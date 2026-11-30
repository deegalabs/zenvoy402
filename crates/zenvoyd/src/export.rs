//! `zenvoyd ledger export` (issue #184, ADR-0037): the ledger's decisions and the wallet's
//! spends, classified by `zenvoy_guard::audit`, written to a file the operator names. This
//! module only formats and writes; the classification lives in the guard.
//!
//! Operator only and stopped-daemon only: the ledger is opened with its exclusive lock, so a
//! running daemon makes the command refuse. Nothing is appended to the ledger (the policy
//! change is reported, never recorded). Rows go only to the file: created exclusively, mode
//! 0600, never through a link, never overwritten.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use anyhow::{bail, Context, Result};
use zenvoy_guard::audit::{self, Classification, Row, Settlement, SpendClass};
use zenvoy_guard::{ClockState, Guard, Ledger, LedgerKey, Policy, WalletWindow, LEDGER_FILE};

/// Version of the export layout, written in its header.
pub const EXPORT_FORMAT: &str = "zenvoy-ledger-export/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Csv,
    Json,
}

/// The command found at least one wallet spend the guard did not authorise: the export was
/// written, and the process exits with status 2.
#[derive(Debug, thiserror::Error)]
#[error("{0} wallet spend(s) that no guard decision accounts for: see the rows with class \"unauthorised\" in the export")]
pub struct UnauthorisedSpends(pub usize);

/// Opens and verifies the ledger, taking its exclusive lock: a running daemon, a broken chain,
/// a torn last line or a wrong key refuse here, before anything is read from the wallet or
/// written. Appends nothing.
pub fn open_ledger(dir: &Path, key: LedgerKey) -> Result<Ledger> {
    Ledger::open(&dir.join(LEDGER_FILE), key).context(
        "ledger export refused: the ledger could not be opened and verified (is `zenvoyd run` still running? `zenvoyd ledger verify` names the problem); nothing was written",
    )
}

/// Everything the export reads besides the ledger.
pub struct Inputs<'a> {
    pub network: &'a str,
    pub policy: Policy,
    /// SHA-256 of the policy file as it is now.
    pub policy_sha256: String,
    /// The wallet's spends from `since` minus the match slack, expired ones included.
    pub wallet: WalletWindow,
    /// The time of the newest block the wallet scanned, as last synced.
    pub chain_time: Option<u64>,
    pub now: u64,
    /// Rows and spends dated before this are left out (`--since`, default 0).
    pub since: u64,
    pub format: Format,
}

/// What the command tells the operator once the file is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub rows: usize,
    pub spends: usize,
    pub unauthorised: usize,
    pub unconfirmed: usize,
    pub complete: bool,
    pub clock: Option<ClockState>,
    pub policy_changed: bool,
    pub policy_sha256: String,
}

/// Classifies, renders and writes the export to `out`. The file is created only after every
/// read succeeded; a write that fails removes it.
pub fn write(ledger: Ledger, inputs: Inputs<'_>, out: &Path) -> Result<Summary> {
    let fee = inputs.policy.max_fee_zats;
    let mut guard = Guard::new(inputs.policy, ledger);
    guard.set_chain_view(inputs.chain_time);
    let clock = guard.clock_state(inputs.now);
    let events = guard.ledger_events();
    let classification = audit::classify(events, &inputs.wallet);
    let rows: Vec<Row> = audit::rows(events, fee)
        .into_iter()
        .filter(|r| r.ts() >= inputs.since)
        .collect();
    let recorded = audit::last_policy(events).map(str::to_string);
    let doc = Document {
        network: inputs.network,
        now: inputs.now,
        genesis: audit::genesis_time(events),
        since: inputs.since,
        chain_time: inputs.chain_time,
        clock,
        policy_sha256: &inputs.policy_sha256,
        policy_recorded: recorded.as_deref(),
        rows: &rows,
        classification: &classification,
    };
    let bytes = match inputs.format {
        Format::Csv => doc.csv(),
        Format::Json => doc.json()?,
    };
    write_new_file(out, &bytes)?;
    Ok(Summary {
        rows: rows.len(),
        spends: doc.spends().count(),
        unauthorised: doc
            .spends()
            .filter(|s| s.class == SpendClass::Unauthorised)
            .count(),
        unconfirmed: classification.unconfirmed.len(),
        complete: clock == Some(ClockState::Agrees),
        clock,
        policy_changed: recorded.as_deref() != Some(inputs.policy_sha256.as_str()),
        policy_sha256: inputs.policy_sha256,
    })
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`, 0600 on Unix): an existing
/// file, or a link planted there (live or dangling), is refused and never written through.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32);
    }
    let mut f = opts.open(path).with_context(|| {
        format!(
            "ledger export refused: cannot create {} as a new file (it must not exist yet, and a link is never followed)",
            path.display()
        )
    })?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        bail!(
            "ledger export failed while writing {}: {e}; the partial file was removed",
            path.display()
        );
    }
    Ok(())
}

struct Document<'a> {
    network: &'a str,
    now: u64,
    genesis: u64,
    since: u64,
    chain_time: Option<u64>,
    clock: Option<ClockState>,
    policy_sha256: &'a str,
    policy_recorded: Option<&'a str>,
    rows: &'a [Row],
    classification: &'a Classification,
}

/// One line of the export, before formatting: every field a kind can carry, `None` when it does
/// not apply. CSV writes them as columns in this order, JSON as an object without the `None`s.
#[derive(Default)]
struct Line {
    kind: &'static str,
    ts: Option<u64>,
    id: Option<u64>,
    host: Option<String>,
    pay_to: Option<String>,
    amount_zats: Option<u64>,
    fee_zats: Option<u64>,
    fee_from_current_policy: Option<bool>,
    resource: Option<String>,
    settled_ts: Option<u64>,
    txid: Option<String>,
    class: Option<&'static str>,
    reservation: Option<u64>,
    wallet: Option<&'static str>,
    code: Option<String>,
    suppressed: Option<u64>,
    reason: Option<String>,
    purpose: Option<String>,
    policy_sha256: Option<String>,
}

const COLUMNS: &[&str] = &[
    "kind",
    "ts",
    "id",
    "host",
    "pay_to",
    "amount_zats",
    "fee_zats",
    "fee_from_current_policy",
    "resource",
    "settled_ts",
    "txid",
    "class",
    "reservation",
    "wallet",
    "code",
    "suppressed",
    "reason",
    "purpose",
    "policy_sha256",
];

impl Line {
    fn fields(&self) -> [(&'static str, Option<String>); 19] {
        let n = |v: Option<u64>| v.map(|v| v.to_string());
        [
            ("kind", Some(self.kind.to_string())),
            ("ts", n(self.ts)),
            ("id", n(self.id)),
            ("host", self.host.clone()),
            ("pay_to", self.pay_to.clone()),
            ("amount_zats", n(self.amount_zats)),
            ("fee_zats", n(self.fee_zats)),
            (
                "fee_from_current_policy",
                self.fee_from_current_policy.map(|b| b.to_string()),
            ),
            ("resource", self.resource.clone()),
            ("settled_ts", n(self.settled_ts)),
            ("txid", self.txid.clone()),
            ("class", self.class.map(str::to_string)),
            ("reservation", n(self.reservation)),
            ("wallet", self.wallet.map(str::to_string)),
            ("code", self.code.clone()),
            ("suppressed", n(self.suppressed)),
            ("reason", self.reason.clone()),
            ("purpose", self.purpose.clone()),
            ("policy_sha256", self.policy_sha256.clone()),
        ]
    }
}

impl Document<'_> {
    fn complete(&self) -> bool {
        self.clock == Some(ClockState::Agrees)
    }

    fn window_start(&self) -> u64 {
        self.since.max(self.genesis)
    }

    /// The classified wallet spends inside the export's range.
    fn spends(&self) -> impl Iterator<Item = &audit::ClassifiedSpend> {
        self.classification
            .spends
            .iter()
            .filter(|s| s.spend.ts >= self.since)
    }

    /// What the wallet shows for a committed payment.
    fn wallet_status(&self, id: u64) -> &'static str {
        if self.classification.unconfirmed.contains(&id) {
            "unconfirmed"
        } else if self
            .classification
            .spends
            .iter()
            .any(|s| s.class.reservation() == Some(id))
        {
            "held"
        } else {
            "not_checked"
        }
    }

    fn header(&self) -> Vec<(&'static str, String)> {
        let clock = match self.clock {
            Some(ClockState::Agrees) => "agrees",
            Some(ClockState::ClockAhead) => "clock_ahead",
            Some(ClockState::ClockBehind) => "clock_behind",
            Some(ClockState::LedgerAhead) => "ledger_ahead",
            None => "no_chain_view",
        };
        let unauthorised = self
            .spends()
            .filter(|s| s.class == SpendClass::Unauthorised)
            .count();
        vec![
            ("format", EXPORT_FORMAT.to_string()),
            ("network", self.network.to_string()),
            ("generated_at", self.now.to_string()),
            ("ledger_genesis", self.genesis.to_string()),
            ("window_start", self.window_start().to_string()),
            (
                "wallet_chain_view",
                self.chain_time.map_or("none".into(), |t| t.to_string()),
            ),
            ("clock_state", clock.to_string()),
            (
                "result",
                if self.complete() {
                    "complete".into()
                } else {
                    "incomplete: the wallet's chain view is not within 2 h of the clock (or the ledger); sync the wallet (start zenvoyd run, then stop it) and export again".into()
                },
            ),
            ("policy_sha256", self.policy_sha256.to_string()),
            (
                "policy_recorded_sha256",
                self.policy_recorded.unwrap_or("none").to_string(),
            ),
            (
                "policy_changed_since_recorded",
                (self.policy_recorded != Some(self.policy_sha256)).to_string(),
            ),
            ("unauthorised_spends", unauthorised.to_string()),
            (
                "unconfirmed_payments",
                self.classification.unconfirmed.len().to_string(),
            ),
            ("note_refusals", "refusals are throttled: one row per host and code per minute; `suppressed` counts the refusals not written".into()),
            ("note_fee", "a row with fee_from_current_policy=true was written before fee ceilings were stored; it shows the current policy's max_fee_zats, as the guard counts it".into()),
            ("note_wallet", "the command does not sync: wallet spends are as last synced; spends dated before ledger_genesis are before_ledger; self-transfers never appear, so one the guard did not authorise is not detected".into()),
            ("note_integrity", "this file carries no MAC: a transaction missing from it can be found against the wallet's history, a row added to it cannot be checked without the passphrase".into()),
        ]
    }

    fn lines(&self) -> Vec<Line> {
        let mut out: Vec<Line> = self.rows.iter().map(|r| self.line(r)).collect();
        out.extend(self.spends().map(|s| Line {
            kind: "wallet_spend",
            ts: Some(s.spend.ts),
            pay_to: Some(s.spend.pay_to.clone()),
            amount_zats: Some(s.spend.amount_zats),
            fee_zats: Some(s.spend.fee_zats),
            txid: s.spend.txid.clone(),
            class: Some(s.class.label()),
            reservation: s.class.reservation(),
            ..Line::default()
        }));
        out
    }

    fn line(&self, row: &Row) -> Line {
        match row {
            Row::Payment {
                id,
                ts,
                host,
                pay_to,
                amount_zats,
                resource,
                fee_ceiling,
                settlement,
                policy_sha256,
            } => {
                let base = Line {
                    ts: Some(*ts),
                    id: Some(*id),
                    host: Some(host.clone()),
                    pay_to: Some(pay_to.clone()),
                    amount_zats: Some(*amount_zats),
                    fee_zats: Some(fee_ceiling.zats),
                    fee_from_current_policy: Some(fee_ceiling.from_current_policy),
                    resource: Some(resource.clone()),
                    policy_sha256: policy_sha256.clone(),
                    ..Line::default()
                };
                match settlement {
                    Settlement::Paid { ts, txid } => Line {
                        kind: "paid",
                        settled_ts: Some(*ts),
                        txid: Some(txid.clone()),
                        class: Some("matched"),
                        wallet: Some(self.wallet_status(*id)),
                        ..base
                    },
                    Settlement::PaidMatchedByAmount { ts } => Line {
                        kind: "paid",
                        settled_ts: Some(*ts),
                        class: Some("matched_by_amount"),
                        wallet: Some(self.wallet_status(*id)),
                        ..base
                    },
                    Settlement::Released { ts, reason } => Line {
                        kind: "released",
                        settled_ts: Some(*ts),
                        reason: Some(reason.clone()),
                        ..base
                    },
                    Settlement::Open => Line {
                        kind: "open",
                        ..base
                    },
                }
            }
            Row::Internal {
                id,
                ts,
                purpose,
                fee_ceiling,
                policy_sha256,
            } => Line {
                kind: "internal",
                ts: Some(*ts),
                id: Some(*id),
                fee_zats: Some(fee_ceiling.zats),
                fee_from_current_policy: Some(fee_ceiling.from_current_policy),
                purpose: Some(purpose.clone()),
                policy_sha256: policy_sha256.clone(),
                ..Line::default()
            },
            Row::Refused {
                ts,
                host,
                code,
                suppressed,
                policy_sha256,
                ..
            } => Line {
                kind: "refused",
                ts: Some(*ts),
                host: Some(host.clone()),
                code: Some(code.clone()),
                suppressed: Some(*suppressed),
                policy_sha256: policy_sha256.clone(),
                ..Line::default()
            },
            Row::Pause { ts, reason } => Line {
                kind: "pause",
                ts: Some(*ts),
                reason: Some(reason.clone()),
                ..Line::default()
            },
            Row::Resume { ts } => Line {
                kind: "resume",
                ts: Some(*ts),
                ..Line::default()
            },
            Row::PolicyLoaded { ts, sha256 } => Line {
                kind: "policy_loaded",
                ts: Some(*ts),
                policy_sha256: Some(sha256.clone()),
                ..Line::default()
            },
        }
    }

    /// Header as `# key: value` lines, then one column line and one line per row.
    fn csv(&self) -> Vec<u8> {
        let mut s = String::new();
        for (k, v) in self.header() {
            s.push_str("# ");
            s.push_str(k);
            s.push_str(": ");
            s.push_str(&v.replace(['\n', '\r'], " "));
            s.push('\n');
        }
        s.push_str(&COLUMNS.join(","));
        s.push('\n');
        for line in self.lines() {
            let cells: Vec<String> = line
                .fields()
                .into_iter()
                .map(|(_, v)| csv_cell(v.as_deref().unwrap_or("")))
                .collect();
            s.push_str(&cells.join(","));
            s.push('\n');
        }
        s.into_bytes()
    }

    fn json(&self) -> Result<Vec<u8>> {
        let header: serde_json::Map<String, serde_json::Value> = self
            .header()
            .into_iter()
            .map(|(k, v)| (k.to_string(), serde_json::Value::String(v)))
            .collect();
        let rows: Vec<serde_json::Value> = self
            .lines()
            .into_iter()
            .map(|line| {
                serde_json::Value::Object(
                    line.fields()
                        .into_iter()
                        .filter_map(|(k, v)| Some((k.to_string(), serde_json::Value::String(v?))))
                        .collect(),
                )
            })
            .collect();
        let mut v = serde_json::to_vec_pretty(&serde_json::json!({
            "header": header,
            "rows": rows,
        }))?;
        v.push(b'\n');
        Ok(v)
    }
}

/// One CSV cell (RFC 4180 quoting). A cell a spreadsheet would read as a formula (it starts
/// with `=`, `+`, `-`, `@`, a tab or a carriage return) gets a leading `'`: hosts, resources
/// and reasons come from merchants and the network.
fn csv_cell(v: &str) -> String {
    let guarded = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{v}")
    } else {
        v.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use zenvoy_guard::{Event, ObservedSpend, SpendIntent};

    const T0: u64 = 1_800_000_000;
    const PAY_TO: &str = "utest1merchant";

    fn key() -> LedgerKey {
        LedgerKey::derive(&[7u8; 64]).unwrap()
    }

    fn policy() -> Policy {
        Policy::from_toml(
            &format!(
                r#"
network = "testnet"
max_per_call_zats = 100000
daily_budget_zats = 300000
max_payments_per_minute = 10
max_internal_per_day = 2
max_fee_zats = 10000

[domains."api.example.com"]
pay_to = "{PAY_TO}"
max_price_zats = 60000
"#
            ),
            "testnet",
        )
        .unwrap()
    }

    /// A ledger at `dir` with a recorded policy "p1", one committed payment (txid "aa11") and
    /// one refusal. Returns the committed reservation id.
    fn ledger_with_payment(dir: &Path) -> u64 {
        let ledger = Ledger::create(&dir.join(LEDGER_FILE), key(), T0).unwrap();
        let mut g = Guard::new(policy(), ledger)
            .with_observed_spends(vec![])
            .with_chain_view(T0);
        g.record_policy("p1", T0).unwrap();
        let r = g
            .evaluate(
                &SpendIntent {
                    https: true,
                    host: "api.example.com",
                    resource: "/data",
                    pay_to: PAY_TO,
                    amount_zats: 50_000,
                },
                T0 + 1,
            )
            .unwrap();
        let id = r.id();
        g.commit(r, "aa11", T0 + 2).unwrap();
        let _ = g.evaluate(
            &SpendIntent {
                https: true,
                host: "=evil.example.net",
                resource: "/x",
                pay_to: PAY_TO,
                amount_zats: 1,
            },
            T0 + 3,
        );
        id
    }

    fn spend(ts: u64, amount: u64, txid: &str) -> ObservedSpend {
        ObservedSpend {
            ts,
            pay_to: PAY_TO.into(),
            amount_zats: amount,
            fee_zats: 10_000,
            txid: Some(txid.into()),
        }
    }

    fn inputs(
        spends: Vec<ObservedSpend>,
        chain_time: Option<u64>,
        format: Format,
    ) -> Inputs<'static> {
        Inputs {
            network: "testnet",
            policy: policy(),
            policy_sha256: "p2".into(),
            wallet: WalletWindow {
                since: 0,
                spends,
                database: None,
            },
            chain_time,
            now: T0 + 60,
            since: 0,
            format,
        }
    }

    fn export(
        dir: &Path,
        spends: Vec<ObservedSpend>,
        chain_time: Option<u64>,
        format: Format,
    ) -> (Summary, String) {
        let out = dir.join("out");
        let ledger = open_ledger(dir, key()).unwrap();
        let s = write(ledger, inputs(spends, chain_time, format), &out).unwrap();
        (s, std::fs::read_to_string(out).unwrap())
    }

    #[test]
    fn every_kind_and_the_wallet_classification_reach_the_file() {
        let d = tempfile::tempdir().unwrap();
        let id = ledger_with_payment(d.path());
        let (s, csv) = export(
            d.path(),
            vec![spend(T0 + 30, 50_000, "aa11"), spend(T0 + 40, 9, "zz99")],
            Some(T0),
            Format::Csv,
        );
        assert_eq!(s.unauthorised, 1);
        assert!(s.complete && s.policy_changed);
        assert!(csv.contains("# result: complete\n"), "{csv}");
        assert!(csv.contains("# policy_changed_since_recorded: true\n"));
        assert!(csv.contains(&format!("\n{}\n", COLUMNS.join(","))));
        assert!(csv.contains("\npolicy_loaded,"));
        assert!(csv.contains(&format!(
            "\npaid,{},{id},api.example.com,{PAY_TO},50000,10000,false,/data,{},aa11,matched,,held,,,,,p1\n",
            T0 + 1,
            T0 + 2
        )), "{csv}");
        // The refusal is listed; the host it named never reaches the file as a bare formula.
        assert!(csv.contains(&format!("\nrefused,{},", T0 + 3)), "{csv}");
        assert!(!csv.contains(",=evil"), "{csv}");
        assert!(
            csv.contains(&format!(
                "\nwallet_spend,{},,,{PAY_TO},50000,10000,,,,aa11,matched,{id},",
                T0 + 30
            )),
            "{csv}"
        );
        assert!(csv.contains(",zz99,unauthorised,,"));
    }

    #[test]
    fn json_carries_the_same_rows() {
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let (_, json) = export(
            d.path(),
            vec![spend(T0 + 40, 9, "zz99")],
            Some(T0),
            Format::Json,
        );
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["header"]["format"], EXPORT_FORMAT);
        let rows = v["rows"].as_array().unwrap();
        // The wallet holds no spend with the committed txid: the payment is unconfirmed.
        assert!(
            rows.iter().any(|r| r["kind"] == "paid"
                && r["txid"] == "aa11"
                && r["wallet"] == "unconfirmed"),
            "{json}"
        );
        assert!(rows
            .iter()
            .all(|r| r.get("reason").is_none() || r["kind"] != "paid"));
        assert!(rows
            .iter()
            .any(|r| r["kind"] == "wallet_spend" && r["class"] == "unauthorised"));
        assert!(rows.iter().any(|r| r["kind"] == "refused"));
    }

    #[test]
    fn without_a_chain_view_in_agreement_the_result_is_labelled_incomplete() {
        for chain in [None, Some(T0 - 10 * 3_600)] {
            let d = tempfile::tempdir().unwrap();
            ledger_with_payment(d.path());
            let (s, csv) = export(d.path(), vec![], chain, Format::Csv);
            assert!(!s.complete, "{chain:?}");
            assert!(csv.contains("# result: incomplete"), "{csv}");
        }
    }

    #[test]
    fn the_ledger_is_byte_identical_after_an_export_with_a_changed_policy() {
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let path = d.path().join(LEDGER_FILE);
        let before = std::fs::read(&path).unwrap();
        let (s, _) = export(d.path(), vec![], Some(T0), Format::Csv);
        assert!(
            s.policy_changed,
            "the policy hash differs from the recorded one"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // And the ledger still opens with nothing appended.
        let events = Ledger::open(&path, key()).unwrap().events().to_vec();
        assert!(!events
            .iter()
            .any(|e| matches!(e, Event::PolicyLoaded { sha256, .. } if sha256 == "p2")));
    }

    #[test]
    fn a_broken_or_truncated_ledger_or_a_held_lock_refuses_before_anything_is_written() {
        // Held lock: a running daemon holds the ledger open.
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let held = Ledger::open(&d.path().join(LEDGER_FILE), key()).unwrap();
        assert!(open_ledger(d.path(), key()).is_err());
        drop(held);
        assert!(open_ledger(d.path(), key()).is_ok());

        // Tampered line: the chain does not verify.
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let path = d.path().join(LEDGER_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("50000", "50001", 1)).unwrap();
        assert!(open_ledger(d.path(), key()).is_err());

        // Torn last line.
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let path = d.path().join(LEDGER_FILE);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"seq\":9").unwrap();
        drop(f);
        assert!(open_ledger(d.path(), key()).is_err());

        // Wrong key.
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let before: Vec<_> = std::fs::read_dir(d.path()).unwrap().collect();
        assert!(open_ledger(d.path(), LedgerKey::derive(&[8u8; 64]).unwrap()).is_err());
        assert_eq!(
            std::fs::read_dir(d.path()).unwrap().count(),
            before.len(),
            "a refused open creates no file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_new_private_and_never_written_through_a_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let out = d.path().join("out");
        write(
            open_ledger(d.path(), key()).unwrap(),
            inputs(vec![], Some(T0), Format::Csv),
            &out,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // An existing file is never overwritten.
        let before = std::fs::read(&out).unwrap();
        assert!(write(
            open_ledger(d.path(), key()).unwrap(),
            inputs(vec![], Some(T0), Format::Json),
            &out
        )
        .is_err());
        assert_eq!(std::fs::read(&out).unwrap(), before);

        // A planted link, live or dangling, is refused and its target untouched.
        let target = d.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        for (name, to) in [
            ("live", target.clone()),
            ("dangling", d.path().join("missing")),
        ] {
            let link = d.path().join(name);
            std::os::unix::fs::symlink(&to, &link).unwrap();
            assert!(
                write(
                    open_ledger(d.path(), key()).unwrap(),
                    inputs(vec![], Some(T0), Format::Csv),
                    &link
                )
                .is_err(),
                "{name}"
            );
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(!d.path().join("missing").exists());
    }

    #[test]
    fn rows_before_since_are_left_out() {
        let d = tempfile::tempdir().unwrap();
        ledger_with_payment(d.path());
        let ledger = open_ledger(d.path(), key()).unwrap();
        let out = d.path().join("out");
        let s = write(
            ledger,
            Inputs {
                since: T0 + 2,
                ..inputs(vec![spend(T0 + 1, 50_000, "aa11")], Some(T0), Format::Csv)
            },
            &out,
        )
        .unwrap();
        let csv = std::fs::read_to_string(out).unwrap();
        assert!(
            !csv.contains("\npaid,") && !csv.contains("\npolicy_loaded,"),
            "{csv}"
        );
        assert!(csv.contains("\nrefused,"));
        assert_eq!(s.spends, 0);
        assert!(csv.contains(&format!("# window_start: {}\n", T0 + 2)));
    }

    #[test]
    fn csv_cells_are_quoted_and_formulas_neutralised() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=1+1"), "'=1+1");
        assert_eq!(csv_cell("-2"), "'-2");
        assert_eq!(csv_cell("@x,y"), "\"'@x,y\"");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
    }
}
