//! The error contract of the agent API (ADR-0029, docs/API.md): every error carries
//! `retryable` and `owner_action` next to its code. The list of codes and of the pairs each
//! code may carry lives in `crates/zenvoyd/agent-error-codes.json`, shared with the SDKs; the tests
//! below keep this table and that file equal.
//!
//! The two booleans are a function of what the agent already gets (the code, the fixed
//! message and whether a txid is attached), so they tell it nothing about the operator's
//! policy that the code did not already tell it: which cap, budget or pin refused stays in the
//! operator's log (ADR-0010, ADR-0011).

/// What the agent may do about an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contract {
    /// Retrying the same request later can succeed with nobody changing anything.
    pub retryable: bool,
    /// The operator has to act, or at least look, before the request can succeed.
    pub owner_action: bool,
}

/// A refusal that a retry will meet again until the operator acts.
pub const NEEDS_OPERATOR: Contract = Contract {
    retryable: false,
    owner_action: true,
};

/// A retry of the same request reuses the payment already made and can succeed.
pub const RETRY_REUSES_PAYMENT: Contract = Contract {
    retryable: true,
    owner_action: false,
};

/// The pair each code carries unless its construction site says otherwise (`payment_failed`
/// and `not_accepted` have other cases, listed in the shared file).
const CODES: &[(&str, Contract)] = &[
    ("invalid_request", c(false, false)),
    ("unsupported_challenge", c(false, false)),
    ("no_compatible_option", c(false, false)),
    ("merchant_not_allowed", c(false, true)),
    ("payee_mismatch", c(false, true)),
    ("price_not_allowed", c(false, true)),
    ("rate_limited", c(true, false)),
    ("budget_exhausted", c(true, false)),
    ("paused", c(false, true)),
    ("policy_expired", c(false, true)),
    ("payment_failed", c(true, true)),
    ("not_accepted", c(true, false)),
    ("fetch_failed", c(true, false)),
    ("response_too_large", c(false, true)),
    ("unavailable", c(true, true)),
    ("busy", c(true, false)),
    ("too_many_requests", c(true, false)),
];

const fn c(retryable: bool, owner_action: bool) -> Contract {
    Contract {
        retryable,
        owner_action,
    }
}

/// The pair `code` carries by default. A code missing from the table (none is; a test checks
/// every code the guard can give the agent) is treated as needing the operator.
pub fn default_contract(code: &str) -> Contract {
    CODES
        .iter()
        .find(|(known, _)| *known == code)
        .map(|(_, contract)| *contract)
        .unwrap_or(NEEDS_OPERATOR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeSet;
    use zenvoy_guard::Denial;

    const SHARED: &str = include_str!("../agent-error-codes.json");

    fn shared() -> Vec<Value> {
        let v: Value = serde_json::from_str(SHARED).unwrap();
        v["codes"].as_array().unwrap().clone()
    }

    /// The pairs the daemon may send for `code`: the shared file's cases, SDK-only ones left out.
    fn cases(code: &str) -> Vec<Contract> {
        let entry = shared()
            .into_iter()
            .find(|e| e["code"] == code)
            .unwrap_or_else(|| panic!("{code} missing from the shared file"));
        entry["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| k["sdk_only"] != true)
            .map(|k| {
                c(
                    k["retryable"].as_bool().unwrap(),
                    k["owner_action"].as_bool().unwrap(),
                )
            })
            .collect()
    }

    /// The pairs the daemon sends are the shared file's cases without the SDK-only ones: an SDK
    /// may raise `invalid_request` with (false, true) for a dry run a daemon does not offer, the
    /// daemon never does (#79).
    #[test]
    fn sdk_only_cases_are_not_daemon_pairs() {
        assert_eq!(cases("invalid_request"), vec![c(false, false)]);
        assert_eq!(cases("unavailable"), vec![c(true, true)]);
    }

    #[test]
    fn the_table_is_the_shared_list_of_error_codes() {
        let file: BTreeSet<String> = shared()
            .iter()
            .map(|e| e["code"].as_str().unwrap().to_string())
            .collect();
        let table: BTreeSet<String> = CODES.iter().map(|(k, _)| k.to_string()).collect();
        assert_eq!(table, file);
        assert_eq!(table.len(), CODES.len(), "no code listed twice");
        for (code, contract) in CODES {
            assert!(
                cases(code).contains(contract),
                "{code}: default not a listed case"
            );
        }
    }

    #[test]
    fn every_other_pair_the_daemon_sends_is_a_listed_case() {
        for code in ["payment_failed", "not_accepted"] {
            let listed = cases(code);
            for pair in [NEEDS_OPERATOR, RETRY_REUSES_PAYMENT] {
                assert!(listed.contains(&pair), "{code} {pair:?}");
            }
        }
        assert!(cases("payment_failed").contains(&RETRY_REUSES_PAYMENT));
    }

    #[test]
    fn every_code_the_guard_gives_the_agent_is_listed() {
        let denials = [
            Denial::HttpsRequired,
            Denial::InvalidHost,
            Denial::DomainNotAllowed("a.example".into()),
            Denial::PayToMismatch {
                host: "a.example".into(),
            },
            Denial::ZeroAmount,
            Denial::ExceedsPerCall { amount: 2, cap: 1 },
            Denial::ExceedsResourcePrice { amount: 2, cap: 1 },
            Denial::RateLimited { per_minute: 1 },
            Denial::ExceedsDomainBudget {
                host: "a.example".into(),
            },
            Denial::ExceedsDailyBudget,
            Denial::Paused,
            Denial::Ledger("x".into()),
            Denial::UnknownReservation(1),
        ];
        for d in denials {
            assert!(
                CODES.iter().any(|(k, _)| *k == d.code()),
                "{} not in the table",
                d.code()
            );
        }
    }

    #[test]
    fn an_unlisted_code_needs_the_operator() {
        assert_eq!(default_contract("something_new"), NEEDS_OPERATOR);
        assert_eq!(default_contract("internal_limit"), NEEDS_OPERATOR);
    }

    /// I-143: where money may have moved and the daemon has a case that must not be retried,
    /// the fallback for an older daemon is that case (`not_accepted` excepted: the SDKs read its
    /// message). Pins `payment_failed` and `response_too_large` (#116) at (false, true).
    #[test]
    fn a_fallback_where_money_may_have_moved_is_the_cautious_case() {
        let mut checked = Vec::new();
        for e in shared() {
            let code = e["code"].as_str().unwrap();
            if e["money_moved"] == "no" || code == "not_accepted" {
                continue;
            }
            let cautious: Vec<_> = e["cases"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|k| k["sdk_only"] != true && k["retryable"] == false)
                .collect();
            if cautious.is_empty() {
                continue;
            }
            assert_eq!(e["fallback"]["retryable"], false, "{code}");
            assert_eq!(e["fallback"]["owner_action"], true, "{code}");
            checked.push(code.to_string());
        }
        assert_eq!(checked, ["payment_failed", "response_too_large"]);
    }

    /// The fallback an SDK uses for a daemon that omits the fields is one of the code's cases.
    #[test]
    fn every_fallback_is_a_listed_case() {
        for e in shared() {
            let f = c(
                e["fallback"]["retryable"].as_bool().unwrap(),
                e["fallback"]["owner_action"].as_bool().unwrap(),
            );
            assert!(
                cases(e["code"].as_str().unwrap()).contains(&f),
                "{}",
                e["code"]
            );
        }
    }
}
