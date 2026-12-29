//! `zenvoyd doctor`: a per-check, point-in-time self-test of a deployment (ADR-0028, #34).
//!
//! Core rule: every check starts as NOT CHECKED and becomes PASS only when an observation ran
//! and positively showed the condition. There is no overall verdict. The report is built in
//! memory and printed only once it is complete; every string the doctor did not write is
//! escaped.
//!
//! This version covers the platform, accounts, operator, files, trust and unit sections, with
//! the probes run as the agent account (`as_agent.rs`, through the probe engine in `probe.rs`).
//! The memory and logs sections are registered and not built: their checks are always NOT
//! CHECKED with the change they wait for as the reason.

// Off Linux only the stub runs; the checks are compiled but unused there.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    collections::BTreeSet, io::Write, panic::AssertUnwindSafe, path::PathBuf, time::Duration,
};

pub mod escape;
pub mod sys;
pub mod trust;
pub mod warnings;

mod accounts;
mod as_agent;
mod files;
mod operator;
mod platform;
pub mod probe;
#[cfg(target_os = "linux")]
mod probe_child;
mod unit;

use escape::escape;
use sys::Sys;

/// Exit codes (ADR-0028). Anything other than 0, including death by a signal, means "not proven".
pub const EXIT_OK: i32 = 0;
pub const EXIT_FAIL: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_NOT_CHECKED: i32 = 3;
pub const EXIT_INTERNAL: i32 = 4;

/// A run that takes longer than this ends with exit 4 and prints nothing (no partial report).
const DEADLINE: Duration = Duration::from_secs(120);

/// The unit the doctor checks unless `--unit` or `--no-unit` says otherwise.
pub const DEFAULT_UNIT: &str = "zenvoyd.service";

/// The socket `unlock-service` hands the passphrase over by default; the reference unit names it
/// in `StandardInput=file:`.
pub const UNLOCK_SOCKET: &str = "/run/zenvoy-unlock/socket";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    NotChecked,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::NotChecked => "NOT CHECKED",
        }
    }

    fn json(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::NotChecked => "not_checked",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Platform,
    Accounts,
    Operator,
    Files,
    Trust,
    Unit,
    Memory,
    Logs,
}

impl Section {
    pub const ALL: [Section; 8] = [
        Section::Platform,
        Section::Accounts,
        Section::Operator,
        Section::Files,
        Section::Trust,
        Section::Unit,
        Section::Memory,
        Section::Logs,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Section::Platform => "platform",
            Section::Accounts => "accounts",
            Section::Operator => "operator",
            Section::Files => "files",
            Section::Trust => "trust",
            Section::Unit => "unit",
            Section::Memory => "memory",
            Section::Logs => "logs",
        }
    }

    fn parse(s: &str) -> Result<Section, String> {
        Section::ALL
            .into_iter()
            .find(|sec| sec.name() == s)
            .ok_or_else(|| format!("unknown section '{}'", escape(s)))
    }
}

/// A check's stable identity. Titles state the observation, not a conclusion.
#[derive(Debug)]
pub struct CheckDef {
    pub id: &'static str,
    pub section: Section,
    pub title: &'static str,
    pub refs: &'static [&'static str],
}

pub static PLAT_01: CheckDef = CheckDef {
    id: "PLAT-01",
    section: Section::Platform,
    title: "No WSL marker found",
    refs: &["ADR-0023", "#32"],
};
pub static PLAT_02: CheckDef = CheckDef {
    id: "PLAT-02",
    section: Section::Platform,
    title: "The doctor runs in PID 1's mount namespace and the initial PID and user namespaces, with no syscall filter and an unconfined label",
    refs: &["ADR-0028"],
};
pub static PLAT_03: CheckDef = CheckDef {
    id: "PLAT-03",
    section: Section::Platform,
    title: "cgroup v2 present",
    refs: &["ADR-0014"],
};
pub static PROBE_01: CheckDef = CheckDef {
    id: "PROBE-01",
    section: Section::Platform,
    title: "Positive control: a probe as the agent is allowed on a directory the agent owns",
    refs: &["ADR-0028"],
};
pub static PROBE_02: CheckDef = CheckDef {
    id: "PROBE-02",
    section: Section::Platform,
    title: "Positive control: a probe as the agent is allowed where only a supplementary group grants it",
    refs: &["ADR-0028"],
};
pub static AGNT_01: CheckDef = CheckDef {
    id: "AGNT-01",
    section: Section::Accounts,
    title: "The agents group was listed from local account sources",
    refs: &["ADR-0028"],
};
pub static AGNT_02: CheckDef = CheckDef {
    id: "AGNT-02",
    section: Section::Accounts,
    title: "--agents-group, the unit's Group= and the socket dir's group are the same group",
    refs: &["ADR-0028"],
};
pub static ACCT_01: CheckDef = CheckDef {
    id: "ACCT-01",
    section: Section::Accounts,
    title: "Each agent exists and is not uid 0, the service uid or the operator uid",
    refs: &["ADR-0023"],
};
pub static ACCT_02: CheckDef = CheckDef {
    id: "ACCT-02",
    section: Section::Accounts,
    title: "The agent is not the service account",
    refs: &["ADR-0012", "ADR-0023"],
};
pub static ACCT_03: CheckDef = CheckDef {
    id: "ACCT-03",
    section: Section::Accounts,
    title: "The agent is in none of the listed groups (a signal, not the definition)",
    refs: &["ADR-0023"],
};
pub static ACCT_04: CheckDef = CheckDef {
    id: "ACCT-04",
    section: Section::Accounts,
    title: "The agent shares no group with the service account",
    refs: &["ADR-0012"],
};
pub static ACCT_05: CheckDef = CheckDef {
    id: "ACCT-05",
    section: Section::Accounts,
    title: "`sudo -l` lists no rules for the agent",
    refs: &["ADR-0023", "#34"],
};
pub static ACCT_06: CheckDef = CheckDef {
    id: "ACCT-06",
    section: Section::Accounts,
    title: "No doas rule names the agent or its groups",
    refs: &["ADR-0023"],
};
pub static ACCT_07: CheckDef = CheckDef {
    id: "ACCT-07",
    section: Section::Accounts,
    title: "Privilege-rule files and directories are root-controlled",
    refs: &["ADR-0023"],
};
pub static ACCT_08: CheckDef = CheckDef {
    id: "ACCT-08",
    section: Section::Accounts,
    title: "Tested as the agent: it cannot write the listed container runtime sockets",
    refs: &["ADR-0023", "ADR-0028"],
};
pub static ACCT_09: CheckDef = CheckDef {
    id: "ACCT-09",
    section: Section::Accounts,
    title:
        "Tested as the agent: it cannot read the system journal files or the listed syslog files",
    refs: &["ADR-0023", "#34"],
};
pub static ACCT_10: CheckDef = CheckDef {
    id: "ACCT-10",
    section: Section::Accounts,
    title: "Tested as the agent: it cannot read the /dev/input/event* devices",
    refs: &["ADR-0023"],
};
pub static ACCT_11: CheckDef = CheckDef {
    id: "ACCT-11",
    section: Section::Accounts,
    title:
        "Tested as the agent: it cannot write the listed root-executed locations (a bounded list)",
    refs: &["ADR-0023"],
};
pub static ACCT_12: CheckDef = CheckDef {
    id: "ACCT-12",
    section: Section::Accounts,
    title: "The agents' running processes match their accounts",
    refs: &["ADR-0028"],
};
pub static OPER_01: CheckDef = CheckDef {
    id: "OPER-01",
    section: Section::Operator,
    title: "Operator identified",
    refs: &["ADR-0023"],
};
pub static OPER_02: CheckDef = CheckDef {
    id: "OPER-02",
    section: Section::Operator,
    title: "The agent is not the operator; the operator is not in the agents group",
    refs: &["ADR-0023"],
};

pub static OPER_03: CheckDef = CheckDef {
    id: "OPER-03",
    section: Section::Operator,
    title: "Tested as the agent: it cannot list, enter or write the operator's home directory",
    refs: &["ADR-0023"],
};
pub static OPER_04: CheckDef = CheckDef {
    id: "OPER-04",
    section: Section::Operator,
    title: "Tested as the agent: it cannot list, enter or write the operator's runtime directory (/run/user/<uid>)",
    refs: &["ADR-0023", "ADR-0028"],
};
pub static FILE_01: CheckDef = CheckDef {
    id: "FILE-01",
    section: Section::Files,
    title: "Data dir: a directory owned by the service account, no group or other bits",
    refs: &["ADR-0012", "ADR-0028"],
};
pub static FILE_02: CheckDef = CheckDef {
    id: "FILE-02",
    section: Section::Files,
    title: "Ancestors of the data dir: owned by root or the service account, no group or other write; tested as the agent: not writable",
    refs: &["ADR-0028"],
};
pub static FILE_03: CheckDef = CheckDef {
    id: "FILE-03",
    section: Section::Files,
    title: "Keystore, policy, ledger, ledger lock and wallet DB: regular files of the service account, no group or other bits, one hard link",
    refs: &["ADR-0008", "ADR-0028"],
};
pub static FILE_04: CheckDef = CheckDef {
    id: "FILE-04",
    section: Section::Files,
    title: "Every entry under the data dir: owned by the service account or root, no group or other bits (a symlink is judged by where it points: not out)",
    refs: &["ADR-0028"],
};
pub static FILE_05: CheckDef = CheckDef {
    id: "FILE-05",
    section: Section::Files,
    title: "Tested as the agent: it cannot list the data dir or read or write the keystore, policy, ledger or wallet DB",
    refs: &["#34", "ADR-0028"],
};
pub static SOCK_01: CheckDef = CheckDef {
    id: "SOCK-01",
    section: Section::Files,
    title: "Socket dir: the service account's, the agents group's, no other bits, no group write, setgid where needed",
    refs: &["ADR-0011", "ADR-0012"],
};
pub static SOCK_02: CheckDef = CheckDef {
    id: "SOCK-02",
    section: Section::Files,
    title: "Tested as the agent: it cannot write the socket dir",
    refs: &["ADR-0011", "ADR-0012"],
};
pub static SOCK_03: CheckDef = CheckDef {
    id: "SOCK-03",
    section: Section::Files,
    title: "Socket: a socket, mode 0660, the service account's and the agents group's",
    refs: &["ADR-0011", "ADR-0012"],
};
pub static SOCK_04: CheckDef = CheckDef {
    id: "SOCK-04",
    section: Section::Files,
    title: "Unlock socket dir: absent, or root's with no group or other bits, under a root-controlled chain",
    refs: &["ADR-0014"],
};
pub static TRUST_01: CheckDef = CheckDef {
    id: "TRUST-01",
    section: Section::Trust,
    title: "The ExecStart binary (and a CA file it names), walked as consumed, is root-controlled at every step",
    refs: &["ADR-0023", "ADR-0028"],
};
pub static TRUST_02: CheckDef = CheckDef {
    id: "TRUST-02",
    section: Section::Trust,
    title: "The doctor's own binary passes the same walk (self-report)",
    refs: &["ADR-0028"],
};
pub static UNIT_01: CheckDef = CheckDef {
    id: "UNIT-01",
    section: Section::Unit,
    title: "The loaded unit files and the unit search path are root-controlled; tested as the agent: the search path is not writable",
    refs: &["ADR-0014", "ADR-0028"],
};
pub static UNIT_02: CheckDef = CheckDef {
    id: "UNIT-02",
    section: Section::Unit,
    title: "NeedDaemonReload=no",
    refs: &["ADR-0028"],
};
pub static UNIT_03: CheckDef = CheckDef {
    id: "UNIT-03",
    section: Section::Unit,
    title: "The effective unit matches the reference unit's compared items",
    refs: &["ADR-0014", "ADR-0028"],
};
pub static UNIT_04: CheckDef = CheckDef {
    id: "UNIT-04",
    section: Section::Unit,
    title: "The running daemon's ids, command line and executable match the unit",
    refs: &["ADR-0014", "ADR-0028"],
};
pub static UNIT_05: CheckDef = CheckDef {
    id: "UNIT-05",
    section: Section::Unit,
    title: "Tested as the agent: it cannot read the daemon's environment or memory or list its descriptors",
    refs: &["ADR-0012", "ADR-0028"],
};
pub static MEM_01: CheckDef = CheckDef {
    id: "MEM-01",
    section: Section::Memory,
    title: "The effective memory limit holds this keystore's unlock: not built",
    refs: &["ADR-0024"],
};
pub static MEM_02: CheckDef = CheckDef {
    id: "MEM-02",
    section: Section::Memory,
    title: "The configured memory limit is in the documented range: not built",
    refs: &["ADR-0024"],
};
pub static MEM_03: CheckDef = CheckDef {
    id: "MEM-03",
    section: Section::Memory,
    title: "No swap; TasksMax set: not built",
    refs: &["ADR-0024"],
};
pub static LOG_01: CheckDef = CheckDef {
    id: "LOG-01",
    section: Section::Logs,
    title: "ExecStart and the running command line carry no payment-detail log flag: not built",
    refs: &["#85"],
};

/// Checks registered before they can be built, with the change each waits for. Always NOT
/// CHECKED (`not_built`), so exit 0 needs each in `--allowed-not-checked`.
pub static WAITING: &[(&CheckDef, &str)] = &[
    (
        &MEM_01,
        "not built yet: it judges the unit memory and task limits of ADR-0024",
    ),
    (
        &MEM_02,
        "not built yet: it judges the unit memory and task limits of ADR-0024",
    ),
    (
        &MEM_03,
        "not built yet: it judges the unit memory and task limits of ADR-0024",
    ),
    (
        &LOG_01,
        "not built yet (the log flag it needs, --log-payment-detail, arrived with PR #85)",
    ),
];

/// Every check this version knows, in report order.
pub static CHECKS: &[&CheckDef] = &[
    &PLAT_01, &PLAT_02, &PLAT_03, &PROBE_01, &PROBE_02, &AGNT_01, &AGNT_02, &ACCT_01, &ACCT_02,
    &ACCT_03, &ACCT_04, &ACCT_05, &ACCT_06, &ACCT_07, &ACCT_08, &ACCT_09, &ACCT_10, &ACCT_11,
    &ACCT_12, &OPER_01, &OPER_02, &OPER_03, &OPER_04, &FILE_01, &FILE_02, &FILE_03, &FILE_04,
    &FILE_05, &SOCK_01, &SOCK_02, &SOCK_03, &SOCK_04, &TRUST_01, &TRUST_02, &UNIT_01, &UNIT_02,
    &UNIT_03, &UNIT_04, &UNIT_05, &MEM_01, &MEM_02, &MEM_03, &LOG_01,
];

/// What the doctor never checks by design, or does not check yet. Printed on every run and
/// never counted.
pub static NOT_COVERED: &[&str] = &[
    "ledger integrity chain: needs the passphrase; run `zenvoyd ledger verify`",
    "ledger structure: not read by the doctor",
    "memory and logs sections: registered, not built (MEM-* and LOG-01 are not built yet)",
    "unit properties outside UNIT-03's reference table: not compared",
    "the operator's login outside its home and runtime directory: not checked; OPER-03 covers \
     the home directory and OPER-04 /run/user/<uid> only",
    "binary provenance: TRUST-01 and TRUST-02 show who controls a path, not what was built",
    "what the doctor cannot see: kernel-level and network-level paths to root, anything it has \
     no check for, changes after the run, and an operator session that can edit the doctor; it \
     cannot enumerate every path to root (ADR-0028)",
];

#[derive(Clone, Debug)]
pub struct Check {
    pub def: &'static CheckDef,
    pub status: Status,
    pub reason: String,
    pub reason_code: &'static str,
    pub evidence: Vec<(String, String)>,
}

impl Check {
    /// A check starts as NOT CHECKED: nothing was observed yet.
    pub fn new(def: &'static CheckDef) -> Check {
        Check {
            def,
            status: Status::NotChecked,
            reason: "not run".into(),
            reason_code: "not_run",
            evidence: Vec::new(),
        }
    }

    fn set(mut self, status: Status, code: &'static str, reason: impl Into<String>) -> Check {
        self.status = status;
        self.reason_code = code;
        self.reason = reason.into();
        self
    }

    pub fn pass(self, code: &'static str, reason: impl Into<String>) -> Check {
        self.set(Status::Pass, code, reason)
    }

    pub fn fail(self, code: &'static str, reason: impl Into<String>) -> Check {
        self.set(Status::Fail, code, reason)
    }

    pub fn not_checked(self, code: &'static str, reason: impl Into<String>) -> Check {
        self.set(Status::NotChecked, code, reason)
    }

    pub fn with(mut self, key: &str, value: impl Into<String>) -> Check {
        self.evidence.push((key.to_string(), value.into()));
        self
    }
}

/// One observation inside a check that covers several agents or files.
#[derive(Clone, Debug)]
pub struct Finding {
    pub status: Status,
    pub code: &'static str,
    pub reason: String,
}

impl Finding {
    pub fn pass(code: &'static str, reason: impl Into<String>) -> Finding {
        Finding {
            status: Status::Pass,
            code,
            reason: reason.into(),
        }
    }
    pub fn fail(code: &'static str, reason: impl Into<String>) -> Finding {
        Finding {
            status: Status::Fail,
            code,
            reason: reason.into(),
        }
    }
    pub fn not_checked(code: &'static str, reason: impl Into<String>) -> Finding {
        Finding {
            status: Status::NotChecked,
            code,
            reason: reason.into(),
        }
    }
}

/// Folds findings into one check: any FAIL gives FAIL, otherwise any NOT CHECKED gives NOT
/// CHECKED, and PASS needs at least one finding and every finding PASS.
pub fn combine(def: &'static CheckDef, findings: &[Finding], empty: (&'static str, &str)) -> Check {
    let check = Check::new(def);
    let pick = |status: Status| -> Vec<&Finding> {
        findings.iter().filter(|f| f.status == status).collect()
    };
    let join = |fs: &[&Finding]| -> String {
        fs.iter()
            .map(|f| f.reason.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    };
    let fails = pick(Status::Fail);
    if let Some(first) = fails.first() {
        return check.fail(first.code, join(&fails));
    }
    let ncs = pick(Status::NotChecked);
    if let Some(first) = ncs.first() {
        return check.not_checked(first.code, join(&ncs));
    }
    let passes = pick(Status::Pass);
    match passes.first() {
        Some(first) => check.pass(first.code, join(&passes)),
        None => check.not_checked(empty.0, empty.1),
    }
}

/// Validated command-line options.
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub dir: Option<PathBuf>,
    /// The agent API socket, only when `--socket` was given (never a default).
    pub socket: Option<PathBuf>,
    pub agent_users: Vec<String>,
    pub agents_group: Option<String>,
    pub service_user: Option<String>,
    /// Who named the service account when it was not `--service-user` (e.g. the unit's `User=`).
    pub service_source: Option<String>,
    pub operator_user: Option<String>,
    /// The systemd unit to check; `None` with `--no-unit`.
    pub unit: Option<String>,
    pub sections: BTreeSet<Section>,
    pub allowed: Vec<String>,
    pub json: bool,
}

/// `zenvoyd doctor` arguments. Global `--dir` is reused; `--network` is never used as a default.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct DoctorCli {
    /// Agent account to check (repeatable). Members of --agents-group are added.
    #[arg(long = "agent-user")]
    pub agent_users: Vec<String>,
    /// Group whose members (supplementary or primary) are agents.
    #[arg(long)]
    pub agents_group: Option<String>,
    /// The daemon's account (default: the unit's User=, else the owner of the data dir; taken
    /// from the owner, FILE-01 to FILE-04, SOCK-01 and SOCK-03 cannot pass, so pass it with
    /// --no-unit).
    #[arg(long)]
    pub service_user: Option<String>,
    /// The systemd unit to check (default: zenvoyd.service). When its ExecStart is read, the
    /// data dir and socket it names are the ones checked; a --dir or --socket naming another
    /// path is FAIL.
    #[arg(long, conflicts_with = "no_unit")]
    pub unit: Option<String>,
    /// Check no systemd unit (demo hosts): the unit checks, TRUST-01, AGNT-02 and SOCK-04 are
    /// NOT CHECKED.
    #[arg(long)]
    pub no_unit: bool,
    /// The operator's login account (default: login uid, then SUDO_UID, PKEXEC_UID, DOAS_USER).
    #[arg(long)]
    pub operator_user: Option<String>,
    /// Sections to run, comma-separated (default: all built). `platform` always runs.
    #[arg(long, value_delimiter = ',')]
    pub section: Vec<String>,
    /// Check IDs whose NOT CHECKED does not change the exit code (they are still printed).
    #[arg(long, value_delimiter = ',')]
    pub allowed_not_checked: Vec<String>,
    /// JSON output (schema zenvoyd-doctor/1).
    #[arg(long)]
    pub json: bool,
    /// Internal: the probe child the doctor re-executes to observe access as an agent
    /// (ADR-0028). Not for operators; it takes its instructions from its parent on stdin.
    #[arg(long, hide = true)]
    pub probe_child: bool,
}

fn valid_account_name(kind: &str, name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() <= 256
        && !name.bytes().any(|b| {
            b == b':' || b == b'/' || b == b',' || b.is_ascii_whitespace() || b < 0x20 || b == 0x7f
        });
    if ok {
        Ok(name.to_string())
    } else {
        Err(format!(
            "{kind} '{}' is not a valid account or group name",
            escape(name)
        ))
    }
}

impl Options {
    pub fn from_cli(
        cli: &DoctorCli,
        dir: Option<PathBuf>,
        socket: Option<PathBuf>,
    ) -> Result<Options, String> {
        let mut sections: BTreeSet<Section> = BTreeSet::new();
        if cli.section.is_empty() {
            sections.extend(Section::ALL);
        } else {
            for s in &cli.section {
                sections.insert(Section::parse(s.trim())?);
            }
        }
        sections.insert(Section::Platform);
        let mut allowed = Vec::new();
        for id in &cli.allowed_not_checked {
            let id = id.trim();
            if !CHECKS.iter().any(|c| c.id == id) {
                return Err(format!(
                    "--allowed-not-checked: unknown check id '{}'",
                    escape(id)
                ));
            }
            if !allowed.iter().any(|a| a == id) {
                allowed.push(id.to_string());
            }
        }
        let agent_users = cli
            .agent_users
            .iter()
            .map(|a| valid_account_name("--agent-user", a))
            .collect::<Result<Vec<_>, _>>()?;
        let opt = |kind: &str, v: &Option<String>| {
            v.as_deref()
                .map(|n| valid_account_name(kind, n))
                .transpose()
        };
        let unit = if cli.no_unit {
            None
        } else {
            let u = cli.unit.clone().unwrap_or_else(|| DEFAULT_UNIT.to_string());
            let ok = u.len() <= 256
                && u.ends_with(".service")
                && !u.starts_with('-')
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:@-\\".contains(&b));
            if !ok {
                return Err(format!(
                    "--unit '{}' is not a service unit name",
                    escape(&u)
                ));
            }
            Some(u)
        };
        if let Some(d) = &dir {
            if !d.is_absolute() {
                return Err("--dir must be an absolute path for doctor".into());
            }
        }
        if let Some(p) = &socket {
            if !p.is_absolute() || p.parent().is_none() {
                return Err("--socket must be an absolute path for doctor".into());
            }
        }
        Ok(Options {
            dir,
            socket,
            agent_users,
            agents_group: opt("--agents-group", &cli.agents_group)?,
            service_user: opt("--service-user", &cli.service_user)?,
            service_source: None,
            operator_user: opt("--operator-user", &cli.operator_user)?,
            unit,
            sections,
            allowed,
            json: cli.json,
        })
    }
}

/// The whole report, built in memory before anything is printed.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub os: String,
    pub arch: String,
    pub kernel: Option<String>,
    pub sections: Vec<Section>,
    pub operator: Option<(u32, String)>,
    pub facts: Vec<(String, String)>,
    pub checks: Vec<Check>,
    pub no_isolation: Vec<String>,
    pub allowed: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub pass: usize,
    pub fail: usize,
    pub not_checked: usize,
}

impl Report {
    fn new(opts: &Options, os: &str) -> Report {
        Report {
            os: os.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            sections: opts.sections.iter().copied().collect(),
            allowed: opts.allowed.clone(),
            ..Report::default()
        }
    }

    fn selected(&self) -> impl Iterator<Item = &Check> {
        self.checks
            .iter()
            .filter(|c| self.sections.contains(&c.def.section))
    }

    pub fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for check in self.selected() {
            match check.status {
                Status::Pass => c.pass += 1,
                Status::Fail => c.fail += 1,
                Status::NotChecked => c.not_checked += 1,
            }
        }
        c
    }

    pub fn exit_code(&self) -> i32 {
        let mut any_nc = false;
        for check in self.selected() {
            match check.status {
                Status::Fail => return EXIT_FAIL,
                Status::NotChecked if !self.allowed.iter().any(|a| a == check.def.id) => {
                    any_nc = true
                }
                _ => {}
            }
        }
        if any_nc {
            EXIT_NOT_CHECKED
        } else {
            EXIT_OK
        }
    }

    fn summary(&self) -> String {
        let c = self.counts();
        let mut s = format!(
            "{} PASS, {} FAIL, {} NOT CHECKED",
            c.pass, c.fail, c.not_checked
        );
        if !self.allowed.is_empty() {
            s.push_str(&format!(
                " (allowed NOT CHECKED: {})",
                self.allowed.join(", ")
            ));
        }
        s.push_str("; point-in-time snapshot; a later change invalidates it");
        s
    }

    pub fn render_human(&self) -> String {
        let mut out = format!(
            "zenvoyd doctor {}: deployment self-test, per check (ADR-0028)\n",
            env!("CARGO_PKG_VERSION")
        );
        for section in &self.sections {
            out.push_str(&format!("\n[{}]\n", section.name()));
            for check in self.checks.iter().filter(|c| c.def.section == *section) {
                out.push_str(&format!(
                    "{:<11}  {}  {} - {}\n",
                    check.status.label(),
                    check.def.id,
                    check.def.title,
                    escape(&check.reason)
                ));
            }
        }
        if !self.no_isolation.is_empty() {
            out.push('\n');
            for r in &self.no_isolation {
                out.push_str(&format!("NO ISOLATION: {}\n", escape(r)));
            }
        }
        out.push_str("\nFacts:\n");
        out.push_str(&format!(
            "  platform: {} {}\n",
            escape(&self.os),
            escape(&self.arch)
        ));
        if let Some(k) = &self.kernel {
            out.push_str(&format!("  kernel release: {}\n", escape(k)));
        }
        for (k, v) in &self.facts {
            out.push_str(&format!("  {}: {}\n", escape(k), escape(v)));
        }
        out.push_str("\nNot covered (never counted):\n");
        for n in NOT_COVERED {
            out.push_str(&format!("  - {n}\n"));
        }
        out.push_str(&format!("\nSummary: {}\n", self.summary()));
        out
    }

    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        let obj = |pairs: &[(String, String)]| -> serde_json::Value {
            serde_json::Value::Object(
                pairs
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect(),
            )
        };
        let checks: Vec<serde_json::Value> = self
            .checks
            .iter()
            .filter(|c| self.sections.contains(&c.def.section))
            .map(|c| {
                serde_json::json!({
                    "id": c.def.id,
                    "section": c.def.section.name(),
                    "title": c.def.title,
                    "status": c.status.json(),
                    "reason": c.reason,
                    "reason_code": c.reason_code,
                    "evidence": obj(&c.evidence),
                    "refs": c.def.refs,
                })
            })
            .collect();
        let counts = self.counts();
        let v = serde_json::json!({
            "schema": "zenvoyd-doctor/1",
            "version": env!("CARGO_PKG_VERSION"),
            "platform": { "os": self.os, "arch": self.arch, "kernel_release": self.kernel },
            "sections": self.sections.iter().map(|s| s.name()).collect::<Vec<_>>(),
            "operator": self.operator.as_ref().map(|(uid, source)| serde_json::json!({ "uid": uid, "source": source })),
            "facts": obj(&self.facts),
            "checks": checks,
            "no_isolation": self.no_isolation,
            "not_covered": NOT_COVERED,
            "allowed_not_checked": self.allowed,
            "counts": { "pass": counts.pass, "fail": counts.fail, "not_checked": counts.not_checked },
            "exit_code": self.exit_code(),
        });
        let mut s = escape_json_controls(&serde_json::to_string_pretty(&v)?);
        s.push('\n');
        Ok(s)
    }
}

/// `serde_json` escapes U+0000..U+001F only. Everything else outside printable ASCII (DEL,
/// C1 controls, direction marks and every other non-ASCII character) is escaped as `\uXXXX`
/// (UTF-16 units, so the JSON still decodes to the same text). The pretty printer emits only
/// ASCII outside strings, so this touches strings only and the output is printable ASCII.
fn escape_json_controls(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{:04x}", u));
            }
        }
    }
    out
}

/// Runs every selected check against `sys`. Pure apart from `sys`.
pub fn run(sys: &dyn Sys, opts: &Options, os: &str) -> Report {
    if os != "linux" {
        return stub_report(opts, os);
    }
    let mut report = Report::new(opts, os);
    let plat = platform::observe(sys);
    report.kernel = plat.kernel.clone();
    report.checks.extend(plat.checks.iter().cloned());
    report
        .facts
        .push(("doctor euid".into(), sys.euid().to_string()));
    report
        .facts
        .push(("fs.suid_dumpable".into(), probe::suid_dumpable_fact(sys)));

    // The unit is read first: when its ExecStart is read, the data dir and socket it names are
    // the ones checked. Its User= is the service account when --service-user is not given.
    let view = unit::UnitView::load(sys, opts);
    let mut eff = opts.clone();
    // The unit's paths are the ones the daemon uses: when they are known they are checked, and
    // a flag that names another path is a FAIL (FILE-01, SOCK-01), never a PASS elsewhere.
    let unit_dir = view.dir();
    let unit_socket = view.socket();
    let differs = |flag: &Option<PathBuf>, unit: &Option<PathBuf>| match (flag, unit) {
        (Some(f), Some(u)) if f != u => Some((f.clone(), u.clone())),
        _ => None,
    };
    let dir_differs = differs(&opts.dir, &unit_dir);
    let socket_differs = differs(&opts.socket, &unit_socket);
    let dir_source = if unit_dir.is_some() {
        "the unit's ExecStart"
    } else {
        "--dir"
    };
    if unit_dir.is_some() {
        eff.dir = unit_dir.clone();
    }
    if unit_socket.is_some() {
        eff.socket = unit_socket.clone();
    }
    if eff.service_user.is_none() {
        if let Some(u) = view.user() {
            eff.service_user = Some(u);
            eff.service_source = Some("the unit's User=".into());
        }
    }
    let unit_path_fact = |p: &Option<PathBuf>| match (p, &view.exec) {
        (Some(p), _) => p.display().to_string(),
        (None, Err((_, why))) => format!("unknown ({why})"),
        (None, Ok(_)) => "unknown (not named by ExecStart)".into(),
    };
    report
        .facts
        .push(("unit --dir".into(), unit_path_fact(&unit_dir)));
    report
        .facts
        .push(("unit --socket".into(), unit_path_fact(&unit_socket)));
    report.facts.push((
        "data dir checked".into(),
        eff.dir.as_ref().map_or_else(
            || "none (no --dir given and none from a unit)".to_string(),
            |d| format!("{} (from {dir_source})", d.display()),
        ),
    ));
    report.facts.push((
        "socket checked".into(),
        eff.socket.as_ref().map_or_else(
            || "none".to_string(),
            |p| {
                format!(
                    "{} (from {})",
                    p.display(),
                    if unit_socket.is_some() {
                        "the unit's ExecStart"
                    } else {
                        "--socket"
                    }
                )
            },
        ),
    ));
    report.facts.extend(view.facts());

    let ctx = accounts::Context::load(sys, &eff);
    report.facts.extend(ctx.facts());
    report.operator = ctx.operator.uid.map(|u| (u, ctx.operator.source_name()));
    // `sudo -l` (it leaves a line in the auth log) runs only when the accounts section is
    // selected. `getent`, `id`, `systemctl show` and the probe child run whatever the
    // selection; the checks of unselected sections are filtered out below.
    if opts.sections.contains(&Section::Accounts) {
        report.checks.extend(accounts::checks(&ctx));
        report.checks.push(unit::agnt02(&ctx, &eff, &view));
    }
    if opts.sections.contains(&Section::Operator) {
        report.checks.extend(operator::checks(&ctx));
    }

    let (files_obs, socket_600) = files::observe(&ctx, &eff, &view);
    report.checks.extend(files_obs.checks);
    report.checks.push(unit::trust01(sys, &view));
    let (t02, same) = unit::trust02(sys, &view);
    report.checks.push(t02);
    report
        .facts
        .push(("doctor binary is the ExecStart binary".into(), same));
    let (unit01_root, unit_dirs) = unit::unit01_root(sys, &view);
    report.checks.push(unit::unit02(&view));
    report.checks.push(unit::unit03(&ctx, &view));
    report.checks.push(unit::unit04(&ctx, &view));
    for (def, why) in WAITING {
        report
            .checks
            .push(Check::new(def).not_checked("not_built", *why));
    }

    // Probes run only where PLAT-02 was observed and outside a container.
    let extra = as_agent::Extra {
        ancestors: files_obs.ancestors,
        unit_dirs,
        main_pid: view.main_pid(),
    };
    let (probed, halves) = as_agent::checks(&ctx, &eff, plat.host_view && !plat.container, &extra);
    report.checks.extend(probed);
    let half = |id: &str| halves.get(id).cloned().unwrap_or_default();
    let mut f02 = files_obs.file02;
    f02.extend(half(FILE_02.id));
    report
        .checks
        .push(combine(&FILE_02, &f02, ("not_run", "nothing observed")));
    let mut u01 = unit01_root;
    u01.extend(half(UNIT_01.id));
    report
        .checks
        .push(combine(&UNIT_01, &u01, ("not_run", "nothing observed")));
    flag_against_unit(
        &mut report.checks,
        "--dir",
        &dir_differs,
        &FILE_01,
        &[&FILE_02, &FILE_03, &FILE_04, &FILE_05],
    );
    flag_against_unit(
        &mut report.checks,
        "--socket",
        &socket_differs,
        &SOCK_01,
        &[&SOCK_02, &SOCK_03, &AGNT_02],
    );
    report
        .checks
        .retain(|c| opts.sections.contains(&c.def.section));
    let mode_600 = socket_600 || view.exec.as_ref().is_ok_and(|(_, a)| a.mode_600);
    if mode_600 {
        report
            .no_isolation
            .push("socket mode 600: only the service account can connect".into());
    }
    report
        .checks
        .sort_by_key(|c| CHECKS.iter().position(|d| d.id == c.def.id));
    if ctx.same_account() {
        report
            .no_isolation
            .push("same account: an agent runs under the service account".into());
    }

    if plat.container {
        report
            .no_isolation
            .push("inside a container; host not checked".into());
        for c in &mut report.checks {
            if c.status != Status::NotChecked {
                *c = c.clone().not_checked(
                    "inside_container",
                    "inside a container; the host was not checked",
                );
            }
        }
    } else if !plat.host_view {
        // Without PLAT-02 nothing observed here is known to describe the host: a PASS is
        // withdrawn; a FAIL stays, because an observed failure is still a failure.
        for c in &mut report.checks {
            if c.status == Status::Pass && c.def.id != PLAT_02.id {
                let why = format!("PLAT-02 not observed, so this is not known to describe the host (observed: {})", c.reason);
                *c = c.clone().not_checked("precondition_plat02", why);
            }
        }
    }
    report
}

/// A flag that names another path than the unit's: `fail` gets a FAIL with both paths, and a
/// PASS in `rest` (observed on the unit's path, not the flag's) becomes NOT CHECKED.
fn flag_against_unit(
    checks: &mut [Check],
    flag: &str,
    differs: &Option<(PathBuf, PathBuf)>,
    fail: &'static CheckDef,
    rest: &[&'static CheckDef],
) {
    let Some((given, unit)) = differs else {
        return;
    };
    let why = format!(
        "{flag} {} differs from the unit's ExecStart {flag} {}, which the daemon uses",
        given.display(),
        unit.display()
    );
    for c in checks.iter_mut() {
        if c.def.id == fail.id {
            *c = Check::new(fail).fail("flag_differs_from_unit", why.clone());
        } else if rest.iter().any(|d| d.id == c.def.id) && c.status == Status::Pass {
            *c = Check::new(c.def).not_checked(
                "flag_differs_from_unit",
                format!("{why}; observed on the unit's path: {}", c.reason),
            );
        }
    }
}

/// macOS, Windows and other non-Linux systems: no isolation checks exist there.
pub fn stub_report(opts: &Options, os: &str) -> Report {
    let mut report = Report::new(opts, os);
    report.no_isolation.push(format!(
        "no isolation checks exist for {os}; the claim is not made here"
    ));
    for def in CHECKS {
        report.checks.push(Check::new(def).not_checked(
            "unsupported_platform",
            format!("no isolation checks exist for {os}"),
        ));
    }
    report
}

/// Renders the report or, if that is impossible, says so. Returns (stdout text, exit code).
fn finish(result: std::thread::Result<Report>, json: bool) -> (String, i32) {
    match result {
        Ok(report) => {
            let code = report.exit_code();
            if json {
                match report.render_json() {
                    Ok(s) => (s, code),
                    Err(_) => (String::new(), EXIT_INTERNAL),
                }
            } else {
                (report.render_human(), code)
            }
        }
        Err(_) => (String::new(), EXIT_INTERNAL),
    }
}

/// Builds the report with `build`, catching a panic as an internal error (exit 4).
pub fn report_and_code(build: impl FnOnce() -> Report, json: bool) -> (String, i32) {
    finish(std::panic::catch_unwind(AssertUnwindSafe(build)), json)
}

/// Entry point from `main` (dispatched before the data directory or any runtime is touched).
pub fn run_cli(cli: &DoctorCli, dir: Option<PathBuf>, socket: Option<String>) -> i32 {
    // The probe child must start while the process has one thread: before the deadline
    // thread below, and before anything else runs.
    if cli.probe_child {
        #[cfg(target_os = "linux")]
        return probe_child::main();
        #[cfg(not(target_os = "linux"))]
        return EXIT_INTERNAL;
    }
    let opts = match Options::from_cli(cli, dir, socket.map(PathBuf::from)) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("zenvoyd doctor: {msg}");
            return EXIT_USAGE;
        }
    };
    std::thread::spawn(|| {
        std::thread::sleep(DEADLINE);
        eprintln!("zenvoyd doctor: deadline passed; nothing was proven");
        std::process::exit(EXIT_INTERNAL);
    });
    let os = std::env::consts::OS;
    let (text, code) = report_and_code(
        || {
            #[cfg(target_os = "linux")]
            {
                run(&sys::LinuxSys, &opts, os)
            }
            #[cfg(not(target_os = "linux"))]
            {
                stub_report(&opts, os)
            }
        },
        opts.json,
    );
    if code == EXIT_INTERNAL {
        eprintln!("zenvoyd doctor: internal error; nothing was proven");
        return EXIT_INTERNAL;
    }
    let mut out = std::io::stdout().lock();
    if out
        .write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        return EXIT_INTERNAL;
    }
    code
}

// The doctor describes a Linux deployment; its fixtures use Unix paths and owners.
#[cfg(test)]
#[cfg(unix)]
pub(crate) mod tests;
