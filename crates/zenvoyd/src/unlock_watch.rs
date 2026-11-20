//! After `unlock-service` hands the passphrase over, wait until the unit says whether the daemon
//! unlocked or died (issue #89, ADR-0027).
//!
//! The unit is `Type=notify`: it stays `activating` until the daemon sends `READY=1` (after the
//! keystore unlocked and the guard opened), then turns `active`. A daemon killed during the
//! unlock (for example by its memory limit) leaves the unit `failed` with a `Result=` such as
//! `oom-kill` or `signal`. This module only reads `systemctl show` properties; it sees no secret
//! and needs no privilege beyond what `systemctl start` already needed.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

/// Properties read from `systemctl show`.
pub const PROPERTIES: &str = "Type,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus";

/// The unit properties the watcher looks at. Missing properties stay empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitState {
    pub service_type: String,
    pub active_state: String,
    pub sub_state: String,
    pub result: String,
    pub exec_main_code: String,
    pub exec_main_status: String,
}

impl UnitState {
    /// Parses `KEY=VALUE` lines as printed by `systemctl show -p ...`. Unknown keys are ignored.
    pub fn parse(text: &str) -> Self {
        let mut s = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().to_string();
            match key.trim() {
                "Type" => s.service_type = value,
                "ActiveState" => s.active_state = value,
                "SubState" => s.sub_state = value,
                "Result" => s.result = value,
                "ExecMainCode" => s.exec_main_code = value,
                "ExecMainStatus" => s.exec_main_status = value,
                _ => {}
            }
        }
        s
    }
}

/// Reads the current state of a unit.
pub trait UnitObserver {
    fn show(&mut self, unit: &str) -> Result<UnitState>;
}

/// The real observer: `systemctl show <unit> -p <PROPERTIES>`.
pub struct Systemctl;

impl UnitObserver for Systemctl {
    fn show(&mut self, unit: &str) -> Result<UnitState> {
        let out = std::process::Command::new("systemctl")
            .args(["show", "-p", PROPERTIES, "--", unit])
            .output()
            .context("running systemctl show")?;
        if !out.status.success() {
            bail!("systemctl show {unit} failed ({})", out.status);
        }
        Ok(UnitState::parse(&String::from_utf8_lossy(&out.stdout)))
    }
}

/// How the wait ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The daemon sent `READY=1`: the keystore unlocked and the guard opened.
    Unlocked,
    /// The unit left `activating` without becoming active: the daemon stopped during unlock.
    Failed(UnitState),
    /// The unit is not `Type=notify`, so its state cannot say whether the unlock finished.
    NotNotify(UnitState),
    /// Still `activating` when the wait ran out.
    TimedOut(UnitState),
}

/// Polls `observer` until the unit is active, has stopped, or `timeout` passes. `now` and
/// `sleep` are injected so tests run on a fake clock.
pub fn wait_for_unlock(
    observer: &mut dyn UnitObserver,
    unit: &str,
    timeout: Duration,
    poll: Duration,
    now: &mut dyn FnMut() -> Instant,
    sleep: &mut dyn FnMut(Duration),
) -> Result<Outcome> {
    let deadline = now() + timeout;
    loop {
        let s = observer.show(unit)?;
        // Under Type=simple the unit is `active` from the moment the process starts, so
        // `active` would say nothing about the unlock: refuse to claim success.
        if !matches!(s.service_type.as_str(), "notify" | "notify-reload") {
            return Ok(Outcome::NotNotify(s));
        }
        match s.active_state.as_str() {
            "active" | "reloading" | "refreshing" => return Ok(Outcome::Unlocked),
            "failed" | "inactive" | "deactivating" => return Ok(Outcome::Failed(s)),
            // `activating`, or a state this code does not know: keep waiting, within the bound.
            _ => {}
        }
        let t = now();
        if t >= deadline {
            return Ok(Outcome::TimedOut(s));
        }
        sleep(poll.min(deadline.saturating_duration_since(t)));
    }
}

/// Waits on the real unit (polling `systemctl show` twice a second) and returns the line to print,
/// or the actionable error.
pub fn watch(unit: &str, timeout: Duration) -> Result<String> {
    let outcome = wait_for_unlock(
        &mut Systemctl,
        unit,
        timeout,
        Duration::from_millis(500),
        &mut Instant::now,
        &mut std::thread::sleep,
    )?;
    report(&outcome, unit, timeout)
}

/// The operator-facing result: `Ok(line)` to print on success, an actionable error otherwise.
pub fn report(outcome: &Outcome, unit: &str, timeout: Duration) -> Result<String> {
    match outcome {
        Outcome::Unlocked => Ok(format!("{unit} unlocked")),
        Outcome::Failed(s) => bail!(
            "{unit} stopped during unlock (state {}/{}, result {}, main process code {} status {}): \
             check `journalctl -u {unit}` (policy and ledger errors are logged there) and, for \
             result oom-kill or status 9, the unit's memory limit (MemoryMax, ADR-0024); \
             the unit does not restart, run unlock-service again once fixed",
            s.active_state,
            s.sub_state,
            s.result,
            s.exec_main_code,
            s.exec_main_status
        ),
        Outcome::NotNotify(s) => bail!(
            "cannot confirm that {unit} unlocked: it is Type={}, not Type=notify (ADR-0027); \
             install the current deploy/systemd/zenvoyd.service and check `systemctl status {unit}`",
            if s.service_type.is_empty() { "unknown" } else { &s.service_type }
        ),
        Outcome::TimedOut(s) => bail!(
            "{unit} was still {} after {} s: check `systemctl status {unit}` and \
             `journalctl -u {unit}`",
            s.active_state,
            timeout.as_secs()
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::{cell::Cell, collections::VecDeque, rc::Rc};

    const UNIT: &str = "zenvoyd.service";

    fn state(active: &str, sub: &str, result: &str, code: &str, status: &str) -> UnitState {
        UnitState {
            service_type: "notify".into(),
            active_state: active.into(),
            sub_state: sub.into(),
            result: result.into(),
            exec_main_code: code.into(),
            exec_main_status: status.into(),
        }
    }

    fn activating() -> UnitState {
        state("activating", "start", "success", "0", "0")
    }

    /// Replays a script of states; the last one repeats.
    struct Script(VecDeque<UnitState>, usize);

    impl UnitObserver for Script {
        fn show(&mut self, unit: &str) -> Result<UnitState> {
            assert_eq!(unit, UNIT);
            self.1 += 1;
            if self.0.len() > 1 {
                Ok(self.0.pop_front().unwrap())
            } else {
                Ok(self.0.front().cloned().unwrap())
            }
        }
    }

    fn run(states: Vec<UnitState>, timeout: Duration) -> (Outcome, usize, Duration) {
        let start = Instant::now();
        let elapsed = Rc::new(Cell::new(Duration::ZERO));
        let mut obs = Script(states.into(), 0);
        let e1 = elapsed.clone();
        let e2 = elapsed.clone();
        let outcome = wait_for_unlock(
            &mut obs,
            UNIT,
            timeout,
            Duration::from_millis(500),
            &mut move || start + e1.get(),
            &mut move |d| e2.set(e2.get() + d),
        )
        .unwrap();
        (outcome, obs.1, elapsed.get())
    }

    #[test]
    fn a_unit_killed_during_unlock_is_reported_as_failed() {
        let killed = state("failed", "failed", "oom-kill", "killed", "9");
        let (outcome, _, _) = run(
            vec![activating(), activating(), killed.clone()],
            Duration::from_secs(60),
        );
        assert_eq!(outcome, Outcome::Failed(killed));
    }

    #[test]
    fn a_unit_that_turns_active_is_reported_as_unlocked() {
        let (outcome, polls, _) = run(
            vec![
                activating(),
                state("active", "running", "success", "0", "0"),
            ],
            Duration::from_secs(60),
        );
        assert_eq!(outcome, Outcome::Unlocked);
        assert_eq!(polls, 2);
    }

    #[test]
    fn a_unit_already_inactive_is_a_failure_not_success() {
        let gone = state("inactive", "dead", "exit-code", "exited", "1");
        let (outcome, _, _) = run(vec![gone.clone()], Duration::from_secs(60));
        assert_eq!(outcome, Outcome::Failed(gone));
    }

    #[test]
    fn a_unit_stopping_during_unlock_is_a_failure() {
        let stopping = state("deactivating", "stop-sigterm", "success", "0", "0");
        let (outcome, _, _) = run(
            vec![activating(), stopping.clone()],
            Duration::from_secs(60),
        );
        assert_eq!(outcome, Outcome::Failed(stopping));
    }

    #[test]
    fn a_simple_unit_cannot_confirm_the_unlock() {
        let mut simple = state("active", "running", "success", "0", "0");
        simple.service_type = "simple".into();
        let (outcome, _, _) = run(vec![simple.clone()], Duration::from_secs(60));
        assert_eq!(outcome, Outcome::NotNotify(simple));
    }

    #[test]
    fn the_wait_is_bounded() {
        let (outcome, _, elapsed) = run(vec![activating()], Duration::from_secs(10));
        assert_eq!(outcome, Outcome::TimedOut(activating()));
        assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
        assert!(elapsed <= Duration::from_secs(11), "{elapsed:?}");
    }

    #[test]
    fn the_failure_message_names_the_cause_and_the_way_out() {
        let killed = state("failed", "failed", "oom-kill", "killed", "9");
        let err = report(&Outcome::Failed(killed), UNIT, Duration::from_secs(60))
            .unwrap_err()
            .to_string();
        assert!(err.contains("stopped during unlock"), "{err}");
        assert!(err.contains("oom-kill"), "{err}");
        assert!(err.contains("MemoryMax"), "{err}");
        assert!(err.contains("journalctl -u zenvoyd.service"), "{err}");

        let err = report(
            &Outcome::NotNotify(state("active", "running", "success", "0", "0")),
            UNIT,
            Duration::from_secs(60),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Type=notify"), "{err}");

        let err = report(
            &Outcome::TimedOut(activating()),
            UNIT,
            Duration::from_secs(60),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("60 s"), "{err}");

        assert_eq!(
            report(&Outcome::Unlocked, UNIT, Duration::from_secs(60)).unwrap(),
            "zenvoyd.service unlocked"
        );
    }

    #[test]
    fn systemctl_show_output_is_parsed() {
        let s = UnitState::parse(
            "Type=notify\nActiveState=failed\nSubState=failed\nResult=oom-kill\n\
             ExecMainCode=2\nExecMainStatus=9\nUnrelated=x\nnoequals\n",
        );
        assert_eq!(s, state("failed", "failed", "oom-kill", "2", "9"));
    }
}
