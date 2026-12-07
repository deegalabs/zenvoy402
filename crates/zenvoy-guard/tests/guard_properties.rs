//! Property tests for the guard's stateful rules (ADR-0010, ADR-0019; #41). Public API only.
//!
//! A random sequence of operations (evaluate, commit, release, internal authorize / release,
//! pause / resume, time passing, the clock jumping ahead of the wallet's chain view and the
//! chain view catching up) is applied to a real guard on a real ledger file, and after every
//! step the guard is compared with an independent model:
//!
//! - the 24 h usage equals the model's sum of open or committed `price + fee ceiling` (and of
//!   internal fee ceilings), in total and per host, and never exceeds the configured budgets
//!   (global and per domain): approved payments cannot outspend the budget in any order;
//! - a release gives back exactly what its reservation held, nothing more or less;
//! - at most `max_payments_per_minute` approvals fall in any 60 s window;
//! - denials written to the ledger stay under the per-minute cap, and no unlisted host name
//!   is ever written (the agent's text does not grow the ledger);
//! - the HMAC chain verifies after any sequence, and a reopened ledger gives the same usage;
//! - the clock floor (ADR-0031): nothing is approved while the clock is more than the tolerance
//!   ahead of the chain view, and a clock ahead of the chain view drops at most the spends of
//!   one tolerance slice out of the 24 h usage the chain view supports;
//! - the payee pin: a host spelled with other case or a trailing dot is the same pinned host,
//!   any other spelling (port, userinfo, whitespace, path) is refused, and no `pay_to` other
//!   than the pinned one is ever approved.
//!
//! Replaying a failure: each test prints its seed; re-run with
//! `PROPTEST_RNG_SEED=<seed> cargo test -p zenvoy-guard --test guard_properties <name>`.
//! Failure persistence is off so CI never reads or writes regression files.
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use zenvoy_guard::{
    Denial, Event, Guard, Ledger, LedgerKey, Policy, Reservation, SpendIntent,
    CLOCK_TOLERANCE_SECS as TOL, LEDGER_FILE,
};

const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const FEE: u64 = 500;
const BUDGET: u64 = 6_000;
const DOMAIN_BUDGET: u64 = 2_500;
const PAY_TO_A: &str = "utest1payeea";
const PAY_TO_B: &str = "utest1payeeb";
const PAY_TO_C: &str = "utest1payeec";
/// `max_price_zats` of the three listed domains (see `policy`).
const PRICE_CAPS: [u64; 3] = [1000, 700, 1000];
const HOSTS: [&str; 3] = ["a.example.com", "b.example.com", "c.example.com"];
const PAYEES: [&str; 3] = [PAY_TO_A, PAY_TO_B, PAY_TO_C];
/// Listed domains of the flood policy: more than the global denial cap.
const FLOOD_HOSTS: usize = 40;

fn cfg() -> ProptestConfig {
    let mut c = ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    if std::env::var("PROPTEST_CASES").is_err() {
        c.cases = 64;
    }
    if matches!(c.rng_seed, RngSeed::Random) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let seed = nanos ^ u64::from(std::process::id()).rotate_left(40);
        eprintln!("proptest seed {seed}: replay with PROPTEST_RNG_SEED={seed}");
        c.rng_seed = RngSeed::Fixed(seed);
    }
    c
}

fn policy(rate: u32) -> Policy {
    Policy::from_toml(
        &format!(
            "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = {BUDGET}\n\
             max_payments_per_minute = {rate}\nmax_internal_per_day = 3\nmax_fee_zats = {FEE}\n\
             [domains.\"a.example.com\"]\npay_to = \"{PAY_TO_A}\"\nmax_price_zats = 1000\n\
             daily_budget_zats = {DOMAIN_BUDGET}\n\
             [domains.\"b.example.com\"]\npay_to = \"{PAY_TO_B}\"\nmax_price_zats = 700\n\
             [domains.\"c.example.com\"]\npay_to = \"{PAY_TO_C}\"\nmax_price_zats = 1000\n"
        ),
        "testnet",
    )
    .unwrap()
}

fn key() -> LedgerKey {
    LedgerKey::derive(&[9u8; 64]).unwrap()
}

fn new_guard(rate: u32) -> (tempfile::TempDir, Guard) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key(), T0).unwrap();
    (
        dir,
        Guard::new(policy(rate), ledger)
            .with_observed_spends(vec![])
            .with_chain_view(T0),
    )
}

#[derive(Debug, Clone)]
enum Op {
    /// Seconds to advance, host index (3 = an unlisted host), whether the payee is wrong,
    /// amount.
    Eval(u64, usize, bool, u64),
    /// Settle the n-th open reservation (modulo the count): commit or release.
    Commit(usize),
    Release(usize),
    Internal(u64, u64),
    /// Fill the global budget with one payment to within `k` zats of it, then ask for an
    /// internal operation whose fee ceiling is `k + extra` (`extra >= 1`): it must be refused.
    Squeeze(u64, u64),
    ReleaseInternal(usize),
    Pause,
    Resume,
    Wait(u64),
    /// The clock jumps this many seconds ahead; the chain does not move.
    Skew(u64),
    /// The wallet's sync brings the chain view up to the clock.
    CatchUp,
}

fn dt() -> impl Strategy<Value = u64> {
    prop_oneof![
        10 => 0u64..5,
        3 => 5u64..120,
        1 => 3_600u64..(DAY + 5_000),
    ]
}

/// Mostly large amounts, so the budgets are reached within a few approvals; some tiny ones
/// and some above every cap.
fn amount() -> impl Strategy<Value = u64> {
    prop_oneof![
        5 => 400u64..1_000,
        2 => 1u64..60,
        1 => 0u64..1_300,
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        10 => (dt(), 0usize..4, prop_oneof![9 => Just(false), 1 => Just(true)], amount())
            .prop_map(|(t, h, wrong, a)| Op::Eval(t, h, wrong, a)),
        3 => (0usize..8).prop_map(Op::Commit),
        3 => (0usize..8).prop_map(Op::Release),
        2 => (0u64..3, 0u64..(FEE + 100)).prop_map(|(t, f)| Op::Internal(t, f)),
        3 => (0u64..100, 1u64..=100).prop_map(|(k, e)| Op::Squeeze(k, e)),
        1 => (0usize..8).prop_map(Op::ReleaseInternal),
        1 => Just(Op::Pause),
        2 => Just(Op::Resume),
        2 => dt().prop_map(Op::Wait),
        1 => prop_oneof![
            3 => 0u64..=TOL,
            2 => (TOL + 1)..(26 * 3_600),
        ]
        .prop_map(Op::Skew),
        1 => Just(Op::CatchUp),
    ]
}

/// What the model remembers of an approved payment or internal operation.
#[derive(Clone)]
struct Held {
    id: u64,
    ts: u64,
    host: Option<usize>,
    outflow: u64,
    released: bool,
}

struct Open {
    r: Reservation,
    idx: usize,
}

struct Run {
    _dir: tempfile::TempDir,
    g: Guard,
    /// The wall clock passed to the guard.
    now: u64,
    /// The wallet's chain view: moves with real time, never with a clock jump.
    chain: u64,
    held: Vec<Held>,
    open: Vec<Open>,
    internal_open: Vec<u64>,
    approvals: Vec<u64>,
    paused: bool,
}

impl Run {
    fn new(rate: u32) -> Self {
        let (dir, g) = new_guard(rate);
        Run {
            _dir: dir,
            g,
            now: T0,
            chain: T0,
            held: vec![],
            open: vec![],
            internal_open: vec![],
            approvals: vec![],
            paused: false,
        }
    }

    /// Real time passes: the clock and the chain view move together.
    fn advance(&mut self, t: u64) {
        self.now += t;
        self.chain += t;
        self.g.set_chain_view(Some(self.chain));
    }

    /// The time the model counts the 24 h window at: the clock, never more than the tolerance
    /// beyond the chain view (both only move forward here, so the ledger never holds it back).
    fn eff(&self) -> u64 {
        self.now.min(self.chain + TOL)
    }

    fn model_usage(&self) -> (u64, [u64; 3]) {
        self.model_usage_at(self.eff())
    }

    fn model_usage_at(&self, at: u64) -> (u64, [u64; 3]) {
        let start = at.saturating_sub(DAY);
        let mut total = 0;
        let mut per = [0u64; 3];
        for h in self.held.iter().filter(|h| !h.released && h.ts > start) {
            total += h.outflow;
            if let Some(i) = h.host {
                per[i] += h.outflow;
            }
        }
        (total, per)
    }

    /// Compares the guard with the model and checks the budgets.
    fn check(&self) {
        let u = self.g.usage(self.now);
        let (total, per) = self.model_usage();
        assert_eq!(u.total, total, "total usage");
        assert!(u.total <= BUDGET, "global budget exceeded: {}", u.total);
        for (i, host) in HOSTS.iter().enumerate() {
            let used = u
                .per_host
                .iter()
                .find(|(h, _)| h == host)
                .map_or(0, |(_, v)| *v);
            assert_eq!(used, per[i], "usage of {host}");
        }
        assert!(
            per[0] <= DOMAIN_BUDGET,
            "domain budget exceeded: {}",
            per[0]
        );
        // ADR-0031: whatever the clock says, the guard counts at least what the chain view
        // supports, less the spends of one tolerance slice (dated in the tolerance after the
        // chain view's window start).
        let (at_chain, _) = self.model_usage_at(self.chain);
        let slice_start = self.chain.saturating_sub(DAY);
        let slice: u64 = self
            .held
            .iter()
            .filter(|h| !h.released && h.ts > slice_start && h.ts <= slice_start + TOL)
            .map(|h| h.outflow)
            .sum();
        assert!(
            u.total + slice >= at_chain,
            "a clock ahead dropped more than one tolerance slice: {} + {slice} < {at_chain}",
            u.total
        );
    }

    fn apply(&mut self, op: &Op, rate: u32) {
        match op {
            Op::Eval(t, h, wrong, amount) => {
                self.advance(*t);
                let host = if *h < 3 {
                    HOSTS[*h]
                } else {
                    "unlisted.example.org"
                };
                let pay_to = if *wrong || *h > 2 {
                    "utest1attacker"
                } else {
                    PAYEES[*h]
                };
                let before = self.g.usage(self.now);
                let intent = SpendIntent {
                    https: true,
                    host,
                    resource: "/r",
                    method: None,
                    pay_to,
                    amount_zats: *amount,
                };
                match self.g.evaluate(&intent, self.now) {
                    Ok(r) => {
                        // Only a listed host with its own payee and a price within its cap.
                        assert!(*h < 3 && !*wrong && *amount >= 1, "approved {op:?}");
                        assert!(*amount <= PRICE_CAPS[*h], "price above the cap: {op:?}");
                        assert!(!self.paused, "approved while paused");
                        assert!(
                            self.now <= self.chain + TOL,
                            "approved with the clock ahead"
                        );
                        assert_eq!(r.amount_zats(), *amount);
                        assert_eq!(r.fee_ceiling_zats(), FEE);
                        let after = self.g.usage(self.now);
                        assert_eq!(after.total, before.total + amount + FEE, "reserve adds");
                        self.approvals.push(self.now);
                        let recent = self
                            .approvals
                            .iter()
                            .filter(|t| **t > self.now.saturating_sub(60))
                            .count();
                        assert!(recent as u64 <= u64::from(rate), "rate limit: {recent}");
                        self.held.push(Held {
                            id: r.id(),
                            ts: self.now,
                            host: Some(*h),
                            outflow: amount + FEE,
                            released: false,
                        });
                        self.open.push(Open {
                            r,
                            idx: self.held.len() - 1,
                        });
                    }
                    Err(d) => {
                        // A refusal changes no usage.
                        assert_eq!(self.g.usage(self.now), before, "{d}");
                    }
                }
            }
            Op::Commit(n) => {
                if self.open.is_empty() {
                    return;
                }
                let o = self.open.remove(n % self.open.len());
                let before = self.g.usage(self.now);
                self.g.commit(o.r, "txid", self.now).unwrap();
                // A commit keeps the amount counting.
                assert_eq!(self.g.usage(self.now), before);
            }
            Op::Release(n) => {
                if self.open.is_empty() {
                    return;
                }
                let o = self.open.remove(n % self.open.len());
                let held = self.held[o.idx].clone();
                let before = self.g.usage(self.now);
                self.g.release(o.r, "test", self.now).unwrap();
                self.held[o.idx].released = true;
                let after = self.g.usage(self.now);
                if held.ts > self.eff().saturating_sub(DAY) {
                    // Exactly what the reservation held comes back: the total, and the host's.
                    assert_eq!(before.total - after.total, held.outflow, "release restores");
                } else {
                    assert_eq!(before.total, after.total);
                }
            }
            Op::Internal(t, fee) => {
                self.advance(*t);
                let before = self.g.usage(self.now).total;
                match self.g.authorize_internal("split", *fee, self.now) {
                    Ok(id) => {
                        assert!(*fee >= 1 && *fee <= FEE && !self.paused);
                        assert!(
                            self.now <= self.chain + TOL,
                            "approved with the clock ahead"
                        );
                        assert_eq!(self.g.usage(self.now).total, before + fee);
                        self.held.push(Held {
                            id,
                            ts: self.eff(),
                            host: None,
                            outflow: *fee,
                            released: false,
                        });
                        self.internal_open.push(id);
                    }
                    Err(_) => assert_eq!(self.g.usage(self.now).total, before),
                }
            }
            Op::Squeeze(k, extra) => {
                let room = BUDGET.saturating_sub(self.model_usage().0);
                // Host c has no domain budget and a 1000 price cap.
                let amount = room.saturating_sub(FEE + k).min(1000);
                if amount >= 1 && room >= FEE + k + amount {
                    self.apply(&Op::Eval(0, 2, false, amount), rate);
                    // Whatever the payment did, an internal fee that does not fit is refused.
                    let total = self.model_usage().0;
                    let fee = (k + extra).min(FEE);
                    if total + fee > BUDGET {
                        let before = self.g.usage(self.now).total;
                        assert!(
                            self.g.authorize_internal("split", fee, self.now).is_err(),
                            "internal fee {fee} approved with {total} of {BUDGET} used"
                        );
                        assert_eq!(self.g.usage(self.now).total, before);
                    }
                }
            }
            Op::ReleaseInternal(n) => {
                if self.internal_open.is_empty() {
                    return;
                }
                let id = self.internal_open.remove(n % self.internal_open.len());
                self.g.release_internal(id, "test", self.now).unwrap();
                if let Some(h) = self.held.iter_mut().find(|h| h.id == id) {
                    h.released = true;
                }
            }
            Op::Pause => {
                self.g.pause("test", self.now).unwrap();
                self.paused = true;
            }
            Op::Resume => {
                self.g.resume(self.now).unwrap();
                self.paused = false;
            }
            Op::Wait(t) => self.advance(*t),
            Op::Skew(j) => {
                self.now += j;
                if self.now > self.chain + TOL && !self.paused {
                    // A valid payment is refused as `unavailable` while the clock is ahead.
                    let intent = SpendIntent {
                        https: true,
                        host: HOSTS[2],
                        resource: "/r",
                        method: None,
                        pay_to: PAYEES[2],
                        amount_zats: 1,
                    };
                    let before = self.g.usage(self.now);
                    let refused = self.g.evaluate(&intent, self.now);
                    assert_eq!(refused, Err(Denial::ClockAhead));
                    assert_eq!(self.g.usage(self.now), before);
                }
            }
            Op::CatchUp => {
                self.chain = self.chain.max(self.now);
                self.g.set_chain_view(Some(self.chain));
            }
        }
        self.check();
    }
}

fn denied_in_window(events: &[Event], ts: u64) -> usize {
    events
        .iter()
        .filter(
            |e| matches!(e, Event::Denied { ts: t, .. } if *t <= ts && *t > ts.saturating_sub(60)),
        )
        .count()
}

proptest! {
    #![proptest_config(cfg())]

    /// Budgets, release, rate limit and the model hold after every step, with a rate limit
    /// loose enough to reach the budgets and with a tight one.
    #[test]
    fn usage_follows_the_model_and_never_exceeds_the_budgets(
        ops in proptest::collection::vec(op(), 1..60),
        rate in prop_oneof![Just(1000u32), Just(3), Just(1)],
    ) {
        let mut run = Run::new(rate);
        for o in &ops {
            run.apply(o, rate);
        }
    }

    /// The ledger's own bounds hold whatever the agent sends, and the chain verifies after
    /// any sequence; a reopened ledger accounts the same usage.
    #[test]
    fn ledger_stays_bounded_and_verifies_after_any_sequence(
        ops in proptest::collection::vec(op(), 1..80),
        rate in prop_oneof![Just(1000u32), Just(5)],
    ) {
        let mut run = Run::new(rate);
        for o in &ops {
            run.apply(o, rate);
        }
        let usage = run.g.usage(run.now);
        let Run { _dir, g, now, chain, .. } = run;
        drop(g);
        let ledger = Ledger::open(&_dir.path().join(LEDGER_FILE), key()).unwrap();
        let events = ledger.events().to_vec();
        // Denials: at most the global cap in any minute, plus one payee-swap line per listed
        // domain that the cap does not hold back.
        for e in &events {
            if let Event::Denied { ts, host, .. } = e {
                prop_assert!(denied_in_window(&events, *ts) <= 20 + HOSTS.len());
                prop_assert!(HOSTS.contains(&host.as_str()) || host == "<unlisted>", "{host}");
            }
        }
        // Timestamps never run backwards.
        let ts: Vec<u64> = events.iter().map(Event::ts).collect();
        prop_assert!(ts.windows(2).all(|w| w[0] <= w[1]));
        let reopened = Guard::new(policy(rate), ledger)
            .with_observed_spends(vec![])
            .with_chain_view(chain);
        prop_assert_eq!(reopened.usage(now), usage);
    }
}

fn flood_guard() -> (tempfile::TempDir, Guard) {
    let mut toml = String::from(
        "network = \"testnet\"\nmax_per_call_zats = 1000\ndaily_budget_zats = 6000\n\
         max_payments_per_minute = 1000\nmax_fee_zats = 500\n",
    );
    for i in 0..FLOOD_HOSTS {
        toml.push_str(&format!(
            "[domains.\"h{i}.example.com\"]\npay_to = \"utest1flood\"\nmax_price_zats = 100\n"
        ));
    }
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::create(&dir.path().join(LEDGER_FILE), key(), T0).unwrap();
    let g = Guard::new(Policy::from_toml(&toml, "testnet").unwrap(), ledger)
        .with_observed_spends(vec![])
        .with_chain_view(T0);
    (dir, g)
}

proptest! {
    #![proptest_config(cfg())]

    /// A flood of refused intents over many listed and unlisted hosts writes at most 20
    /// denial lines a minute apart from payee swaps (one per listed host a minute), writes no
    /// agent-chosen host name, and the chain still verifies.
    #[test]
    fn a_denial_flood_is_capped_per_minute(
        flood in proptest::collection::vec(
            (0u64..4, 0usize..(FLOOD_HOSTS + 10), 0u8..4), 30..160),
    ) {
        let (dir, mut g) = flood_guard();
        let mut now = T0;
        for (dt, h, kind) in &flood {
            now += dt;
            let host = if *h < FLOOD_HOSTS { format!("h{h}.example.com") } else { format!("x{h}.evil.example") };
            let (pay_to, amount) = match kind {
                0 => ("utest1flood", 5_000),   // over the price cap
                1 => ("utest1attacker", 50),   // payee swap
                2 => ("utest1flood", 0),       // zero amount
                _ => ("utest1flood", 100_000), // over the per-call cap
            };
            let _ = g.evaluate(&SpendIntent { https: true, host: &host, resource: "/r", method: None, pay_to, amount_zats: amount }, now);
        }
        drop(g);
        let ledger = Ledger::open(&dir.path().join(LEDGER_FILE), key()).unwrap();
        let events = ledger.events();
        for e in events {
            if let Event::Denied { ts, host, .. } = e {
                let in_window = |x: &&Event| matches!(x, Event::Denied { ts: t, .. } if *t <= *ts && *t > ts.saturating_sub(60));
                let (swaps, others): (Vec<_>, Vec<_>) = events.iter().filter(in_window).partition(
                    |x| matches!(x, Event::Denied { code, .. } if code == "payee_mismatch"));
                prop_assert!(others.len() <= 20, "{} non-swap denials in a minute", others.len());
                prop_assert!(swaps.len() <= FLOOD_HOSTS, "{} swap lines in a minute", swaps.len());
                prop_assert!(host.starts_with('h') && host.ends_with(".example.com") || host == "<unlisted>", "{host}");
            }
        }
    }
}

// ---- payee pin ----

fn spelling() -> impl Strategy<Value = (String, bool)> {
    // (host as the agent spells it, whether it must be the pinned host `a.example.com`).
    let flips = proptest::collection::vec(any::<bool>(), 13);
    (flips, 0u8..9).prop_map(|(flips, kind)| {
        let cased: String = "a.example.com"
            .chars()
            .zip(flips.iter().cycle())
            .map(|(c, up)| if *up { c.to_ascii_uppercase() } else { c })
            .collect();
        match kind {
            0 => (cased, true),
            1 => (format!("{cased}."), true),
            2 => (format!("{cased}:443"), false),
            3 => (format!("{cased}:8443"), false),
            4 => (format!("{cased}:"), false),
            5 => (format!("user@{cased}"), false),
            6 => (format!(" {cased}"), false),
            7 => (format!("{cased}/x"), false),
            _ => (format!("{cased}.."), false),
        }
    })
}

fn pin_intent<'a>(host: &'a str, pay_to: &'a str, amount: u64) -> SpendIntent<'a> {
    SpendIntent {
        https: true,
        host,
        resource: "/r",
        method: None,
        pay_to,
        amount_zats: amount,
    }
}

proptest! {
    #![proptest_config(cfg())]

    /// A host spelled with other case or one trailing dot is the pinned host and gets the
    /// pinned decision; every other spelling is refused as an invalid host, never approved
    /// and never treated as another listed host.
    #[test]
    fn host_spelling_cannot_bypass_or_confuse_the_pin((host, same) in spelling()) {
        let (_d, g) = new_guard(1000);
        let verdict = g.check(&pin_intent(&host, PAY_TO_A, 10), T0);
        if same {
            prop_assert_eq!(verdict, Ok(()), "{}", host);
            // The wrong payee for the same host is the payee mismatch, whatever the spelling.
            prop_assert_eq!(
                g.check(&pin_intent(&host, PAY_TO_B, 10), T0),
                Err(Denial::PayToMismatch { host: "a.example.com".into() })
            );
            prop_assert_eq!(g.host_allowed(&host, T0), Ok(()));
        } else {
            prop_assert_eq!(verdict, Err(Denial::InvalidHost), "{}", host);
            prop_assert_eq!(g.host_allowed(&host, T0), Err(Denial::InvalidHost));
        }
    }

    /// No payee other than the pinned one is approved for a listed host, however close.
    #[test]
    fn only_the_pinned_payee_is_ever_approved(
        other in prop_oneof![
            "[ -~]{0,24}",
            Just(PAY_TO_A.to_uppercase()),
            Just(format!("{PAY_TO_A} ")),
            Just(format!(" {PAY_TO_A}")),
            Just(format!("{PAY_TO_A}x")),
            Just(PAY_TO_A[..PAY_TO_A.len() - 1].to_string()),
            Just(String::new()),
        ],
        amount in 1u64..1_000,
    ) {
        let (_d, g) = new_guard(1000);
        let verdict = g.check(&pin_intent("a.example.com", &other, amount), T0);
        if other == PAY_TO_A {
            prop_assert_eq!(verdict, Ok(()));
        } else {
            prop_assert_eq!(verdict, Err(Denial::PayToMismatch { host: "a.example.com".into() }));
        }
    }
}
