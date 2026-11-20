//! `zenvoyd doctor`: a per-check, point-in-time self-test of a deployment (ADR-0028, #34).
//!
//! Core rule: every check starts as NOT CHECKED and becomes PASS only when an observation ran
//! and positively showed the condition. There is no overall verdict. The report is built in
//! memory and printed only once it is complete; every string the doctor did not write is
//! escaped.
//!
//! This version covers the platform, accounts and operator sections, the probes run as the
//! agent account (`as_agent.rs`, through the probe engine in `probe.rs`), and of the files
//! section only FILE-05 and SOCK-02. The rest of the files section and the trust, unit, memory
//! and logs sections are not built yet (#34); the report says so in its "Not covered" block,
//! and asking for those sections is a usage error.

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
mod operator;
mod platform;
pub mod probe;
#[cfg(target_os = "linux")]
mod probe_child;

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
}

impl Section {
    pub const ALL: [Section; 4] = [
        Section::Platform,
        Section::Accounts,
        Section::Operator,
        Section::Files,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Section::Platform => "platform",
            Section::Accounts => "accounts",
            Section::Operator => "operator",
            Section::Files => "files",
        }
    }

    fn parse(s: &str) -> Result<Section, String> {
        match s {
            "platform" => Ok(Section::Platform),
            "accounts" => Ok(Section::Accounts),
            "operator" => Ok(Section::Operator),
            "files" => Ok(Section::Files),
            "trust" | "unit" | "memory" | "logs" => {
                Err(format!("section '{s}' is not built in this version (#34)"))
            }
            other => Err(format!("unknown section '{}'", escape(other))),
        }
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
    title: "The operator's other session resources: not built",
    refs: &["ADR-0023"],
};
pub static FILE_05: CheckDef = CheckDef {
    id: "FILE-05",
    section: Section::Files,
    title: "Tested as the agent: it cannot list the data dir or read or write the keystore, policy, ledger or wallet DB",
    refs: &["#34", "ADR-0028"],
};
pub static SOCK_02: CheckDef = CheckDef {
    id: "SOCK-02",
    section: Section::Files,
    title: "Tested as the agent: it cannot write the socket dir",
    refs: &["ADR-0011", "ADR-0012"],
};

/// Every check this version knows, in report order.
pub static CHECKS: &[&CheckDef] = &[
    &PLAT_01, &PLAT_02, &PLAT_03, &PROBE_01, &PROBE_02, &AGNT_01, &ACCT_01, &ACCT_02, &ACCT_03,
    &ACCT_04, &ACCT_05, &ACCT_06, &ACCT_07, &ACCT_08, &ACCT_09, &ACCT_10, &ACCT_11, &ACCT_12,
    &OPER_01, &OPER_02, &OPER_03, &OPER_04, &FILE_05, &SOCK_02,
];

/// What the doctor never checks by design, or does not check yet. Printed on every run and
/// never counted.
pub static NOT_COVERED: &[&str] = &[
    "ledger integrity chain: needs the passphrase; run `zenvoyd ledger verify`",
    "ledger structure: not read by the doctor",
    "files section: only FILE-05 and SOCK-02 are built in this version (#34)",
    "trust, unit, memory and logs sections: not built in this version (#34)",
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
    pub operator_user: Option<String>,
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
    /// The daemon's account (default: the owner of an explicit --dir).
    #[arg(long)]
    pub service_user: Option<String>,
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
            operator_user: opt("--operator-user", &cli.operator_user)?,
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
    report.facts.push((
        "data dir given".into(),
        opts.dir.as_ref().map_or_else(
            || "none (no --dir given)".to_string(),
            |d| {
                format!(
                    "{} (from --dir; only its owner is read, to find the service account)",
                    d.display()
                )
            },
        ),
    ));

    let ctx = accounts::Context::load(sys, opts);
    report.facts.extend(ctx.facts());
    report.operator = ctx.operator.uid.map(|u| (u, ctx.operator.source_name()));
    if opts.sections.contains(&Section::Accounts) {
        report.checks.extend(accounts::checks(&ctx));
    }
    if opts.sections.contains(&Section::Operator) {
        report.checks.extend(operator::checks(&ctx));
    }
    // Probes run only where PLAT-02 was observed and outside a container.
    report.checks.extend(
        as_agent::checks(&ctx, opts, plat.host_view && !plat.container)
            .into_iter()
            .filter(|c| opts.sections.contains(&c.def.section)),
    );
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

#[cfg(test)]
pub(crate) mod tests;
