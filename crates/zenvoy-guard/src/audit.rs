//! Read-only audit view of the ledger against the wallet (issue #184, ADR-0037).
//!
//! [`classify`] answers, for each spend the wallet recorded, whether a decision of the guard
//! accounts for it, and, for each committed payment, whether the wallet holds it. [`rows`]
//! lists the ledger's decisions one row per payment or event. Both take the ledger's events and
//! append nothing, so the stopped-daemon export and a running daemon (#186) can call them alike.
//! The match rule is the one [`crate::Guard::reconcile_stale`] uses (`could_be_payment`,
//! `assign_spends`): a spend reconciliation would commit to a reservation is `MatchedByAmount`
//! here, and the reverse.

use std::collections::{HashMap, HashSet};

use crate::{
    assign_spends, claimed_by_commits, commit_in_window, same_payee, Event, ObservedSpend,
    PaymentCandidate, WalletWindow, UNKNOWN_TXID, UNLISTED_HOST_LABEL,
};

/// What accounts for one wallet spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendClass {
    /// A committed reservation records this spend's txid.
    Matched { reservation: u64 },
    /// No commit records its txid, but a reservation matches it by amount and payee under the
    /// reconciliation rule: a reservation committed with the unknown-txid marker, or one still
    /// open that reconciliation would commit to it.
    MatchedByAmount { reservation: u64 },
    /// Dated before the ledger's genesis (a reset ledger or a rescanned wallet): the ledger
    /// cannot say anything about it.
    BeforeLedger,
    /// Nothing in the ledger accounts for it: the guard did not authorise this spend.
    Unauthorised,
}

impl SpendClass {
    /// The name written in the export.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Matched { .. } => "matched",
            Self::MatchedByAmount { .. } => "matched_by_amount",
            Self::BeforeLedger => "before_ledger",
            Self::Unauthorised => "unauthorised",
        }
    }

    /// The reservation that accounts for the spend, if any.
    pub fn reservation(&self) -> Option<u64> {
        match self {
            Self::Matched { reservation } | Self::MatchedByAmount { reservation } => {
                Some(*reservation)
            }
            Self::BeforeLedger | Self::Unauthorised => None,
        }
    }
}

/// One wallet spend and its class, in the order of the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedSpend {
    pub spend: ObservedSpend,
    pub class: SpendClass,
    /// The spend's txid is one a commit in the ledger records, whatever the spend's date.
    pub committed: bool,
}

/// The result of [`classify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Classification {
    pub spends: Vec<ClassifiedSpend>,
    /// Reservation ids committed with a txid inside the window that the wallet does not hold.
    pub unconfirmed: Vec<u64>,
}

impl Classification {
    /// How many spends nothing in the ledger accounts for.
    pub fn unauthorised(&self) -> usize {
        self.spends
            .iter()
            .filter(|s| s.class == SpendClass::Unauthorised)
            .count()
    }
}

/// The ledger's genesis time, `0` for an empty event list.
pub fn genesis_time(events: &[Event]) -> u64 {
    match events.first() {
        Some(Event::Genesis { created_at, .. }) => *created_at,
        _ => 0,
    }
}

/// Classifies every spend of `wallet` against `events`. Read-only; linear in the number of
/// events and spends (a running daemon calls it under the guard's lock, #186).
///
/// Order: a spend whose txid a `Commit` records is `Matched` when it pays that reservation's
/// payee its price (the same payee by `same_payee`: what the address decodes to; an empty payee, which
/// the wallet shows for some outputs, is accepted);
/// each commit accounts for one spend only. A spend whose txid a commit records but which
/// does not fit it (another payee, another amount, a second output) is never matched by
/// amount either: it is unauthorised. The remaining spends are then assigned, with the
/// reconciliation rule, first to the reservations still open (exactly as
/// [`crate::Guard::reconcile_stale`] would assign them, so the two agree), then to
/// reservations committed with the unknown-txid marker. A spend left over is `BeforeLedger`
/// when dated before the genesis, otherwise `Unauthorised`. Released reservations account for
/// nothing: a payment the ledger released that the wallet nonetheless shows is unauthorised.
pub fn classify(events: &[Event], wallet: &WalletWindow) -> Classification {
    let mut claimed = claimed_by_commits(events, &wallet.spends);
    // First settlement of each reservation: `Some(txid)` for a commit, `None` for a release.
    let mut settled: HashMap<u64, Option<&str>> = HashMap::new();
    // The reservation the first commit of each txid settles.
    let mut by_txid: HashMap<&str, u64> = HashMap::new();
    let mut reserves: HashMap<u64, PaymentCandidate<'_>> = HashMap::new();
    for e in events {
        match e {
            Event::Commit { id, txid, .. } => {
                settled.entry(*id).or_insert(Some(txid.as_str()));
                by_txid.entry(txid.as_str()).or_insert(*id);
            }
            Event::Release { id, .. } => {
                settled.entry(*id).or_insert(None);
            }
            Event::Reserve {
                id,
                ts,
                pay_to,
                amount_zats,
                ..
            } => {
                reserves.entry(*id).or_insert(PaymentCandidate {
                    reserved_at: *ts,
                    pay_to,
                    amount_zats: *amount_zats,
                });
            }
            _ => {}
        }
    }
    // (reservation id, candidate) for reservations still open, then for unknown-txid commits,
    // in ledger order.
    let mut open: Vec<(u64, PaymentCandidate<'_>)> = Vec::new();
    let mut by_amount: Vec<(u64, PaymentCandidate<'_>)> = Vec::new();
    for e in events {
        if let Event::Reserve { id, .. } = e {
            let Some(candidate) = reserves.get(id) else {
                continue;
            };
            match settled.get(id) {
                None => open.push((*id, *candidate)),
                Some(Some(UNKNOWN_TXID)) => by_amount.push((*id, *candidate)),
                Some(_) => {}
            }
        }
    }
    let mut used: HashSet<u64> = HashSet::new();
    let mut class: Vec<Option<SpendClass>> = wallet
        .spends
        .iter()
        .map(|s| {
            let id = *by_txid.get(s.txid.as_deref()?)?;
            let fits = reserves.get(&id).is_some_and(|r| {
                s.amount_zats == r.amount_zats
                    && (s.pay_to.is_empty() || same_payee(&s.pay_to, r.pay_to))
            });
            // A spend under a committed txid that does not fit is unauthorised whatever its
            // date: the ledger names its txid, so it is never `before_ledger`.
            Some(if fits && used.insert(id) {
                SpendClass::Matched { reservation: id }
            } else {
                SpendClass::Unauthorised
            })
        })
        .collect();
    for group in [&open, &by_amount] {
        let candidates: Vec<PaymentCandidate<'_>> = group.iter().map(|(_, c)| *c).collect();
        for ((id, _), slot) in
            group
                .iter()
                .zip(assign_spends(&wallet.spends, &mut claimed, &candidates))
        {
            if let Some(c) = slot.and_then(|i| class.get_mut(i)) {
                *c = Some(SpendClass::MatchedByAmount { reservation: *id });
            }
        }
    }
    let genesis = genesis_time(events);
    let spends = wallet
        .spends
        .iter()
        .zip(class)
        .map(|(s, c)| ClassifiedSpend {
            committed: s.txid.as_deref().is_some_and(|t| by_txid.contains_key(t)),
            spend: s.clone(),
            class: c.unwrap_or(if s.ts < genesis {
                SpendClass::BeforeLedger
            } else {
                SpendClass::Unauthorised
            }),
        })
        .collect();
    let held: HashSet<&str> = wallet
        .spends
        .iter()
        .filter_map(|s| s.txid.as_deref())
        .collect();
    let unconfirmed = events
        .iter()
        .filter_map(|e| match e {
            Event::Commit { id, ts, txid }
                if commit_in_window(*ts, txid, wallet.since) && !held.contains(txid.as_str()) =>
            {
                Some(*id)
            }
            _ => None,
        })
        .collect();
    Classification {
        spends,
        unconfirmed,
    }
}

/// What the ledger says happened to a payment reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settlement {
    /// Committed with a known txid.
    Paid {
        ts: u64,
        txid: String,
    },
    /// Committed by reconciliation against a wallet spend with no known txid.
    PaidMatchedByAmount {
        ts: u64,
    },
    Released {
        ts: u64,
        reason: String,
    },
    /// Neither committed nor released (the process stopped in between; the next start
    /// reconciles it).
    Open,
}

/// The fee ceiling of a row: as stored, or the policy's current one for a line written before
/// ADR-0019 (as the guard reads it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeCeiling {
    pub zats: u64,
    /// `true` when the line stored none and `zats` is the current policy's ceiling.
    pub from_current_policy: bool,
}

fn fee_ceiling(stored: Option<u64>, current: u64) -> FeeCeiling {
    FeeCeiling {
        zats: stored.unwrap_or(current),
        from_current_policy: stored.is_none(),
    }
}

/// One row of the export, in ledger order. `policy_sha256` on each row is the digest of the
/// last `policy_loaded` entry before it (`None` before the first one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Payment {
        id: u64,
        ts: u64,
        host: String,
        pay_to: String,
        amount_zats: u64,
        resource: String,
        fee_ceiling: FeeCeiling,
        settlement: Settlement,
        policy_sha256: Option<String>,
    },
    Internal {
        id: u64,
        ts: u64,
        purpose: String,
        fee_ceiling: FeeCeiling,
        policy_sha256: Option<String>,
    },
    Refused {
        ts: u64,
        /// The host, or the fixed label for a host outside the policy.
        host: String,
        /// `true` when `host` is the label for a host outside the policy.
        unlisted: bool,
        code: String,
        suppressed: u64,
        policy_sha256: Option<String>,
    },
    Pause {
        ts: u64,
        reason: String,
    },
    Resume {
        ts: u64,
    },
    PolicyLoaded {
        ts: u64,
        sha256: String,
    },
}

impl Row {
    /// The row's time: the reservation's for a payment.
    pub fn ts(&self) -> u64 {
        match self {
            Row::Payment { ts, .. }
            | Row::Internal { ts, .. }
            | Row::Refused { ts, .. }
            | Row::Pause { ts, .. }
            | Row::Resume { ts }
            | Row::PolicyLoaded { ts, .. } => *ts,
        }
    }
}

/// The ledger's decisions as rows, one per payment (reserve plus its commit or release),
/// internal operation, refusal, pause, resume and policy change. The genesis and wallet
/// database records are not rows. `current_fee_ceiling` is the policy's `max_fee_zats`, for
/// lines written before ADR-0019. Read-only.
pub fn rows(events: &[Event], current_fee_ceiling: u64) -> Vec<Row> {
    // First commit or release of each reservation, in one pass.
    let mut settlements: HashMap<u64, Settlement> = HashMap::new();
    for e in events {
        match e {
            Event::Commit { id, ts, txid } => {
                settlements.entry(*id).or_insert_with(|| {
                    if txid == UNKNOWN_TXID {
                        Settlement::PaidMatchedByAmount { ts: *ts }
                    } else {
                        Settlement::Paid {
                            ts: *ts,
                            txid: txid.clone(),
                        }
                    }
                });
            }
            Event::Release { id, ts, reason } => {
                settlements
                    .entry(*id)
                    .or_insert_with(|| Settlement::Released {
                        ts: *ts,
                        reason: reason.clone(),
                    });
            }
            _ => {}
        }
    }
    let settlement = |id: u64| settlements.get(&id).cloned().unwrap_or(Settlement::Open);
    let mut policy: Option<String> = None;
    let mut out = Vec::new();
    for e in events {
        let row = match e {
            Event::Reserve {
                id,
                ts,
                host,
                pay_to,
                amount_zats,
                resource,
                fee_ceiling_zats,
            } => Row::Payment {
                id: *id,
                ts: *ts,
                host: host.clone(),
                pay_to: pay_to.clone(),
                amount_zats: *amount_zats,
                resource: resource.clone(),
                fee_ceiling: fee_ceiling(*fee_ceiling_zats, current_fee_ceiling),
                settlement: settlement(*id),
                policy_sha256: policy.clone(),
            },
            Event::Internal {
                id,
                ts,
                purpose,
                fee_ceiling_zats,
            } => Row::Internal {
                id: *id,
                ts: *ts,
                purpose: purpose.clone(),
                fee_ceiling: fee_ceiling(*fee_ceiling_zats, current_fee_ceiling),
                policy_sha256: policy.clone(),
            },
            Event::Denied {
                ts,
                host,
                code,
                suppressed,
            } => Row::Refused {
                ts: *ts,
                host: host.clone(),
                unlisted: host == UNLISTED_HOST_LABEL,
                code: code.clone(),
                suppressed: suppressed.unwrap_or(0),
                policy_sha256: policy.clone(),
            },
            Event::Pause { ts, reason } => Row::Pause {
                ts: *ts,
                reason: reason.clone(),
            },
            Event::Resume { ts } => Row::Resume { ts: *ts },
            Event::PolicyLoaded { ts, sha256 } => {
                policy = Some(sha256.clone());
                Row::PolicyLoaded {
                    ts: *ts,
                    sha256: sha256.clone(),
                }
            }
            Event::Genesis { .. }
            | Event::Commit { .. }
            | Event::Release { .. }
            | Event::WalletDatabase { .. } => continue,
        };
        out.push(row);
    }
    out
}

/// The digest of the last `policy_loaded` entry, if any.
pub fn last_policy(events: &[Event]) -> Option<&str> {
    events.iter().rev().find_map(|e| match e {
        Event::PolicyLoaded { sha256, .. } => Some(sha256.as_str()),
        _ => None,
    })
}
