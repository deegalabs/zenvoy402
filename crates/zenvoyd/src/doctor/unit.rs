//! The unit and trust sections (ADR-0028): what systemd loaded for the daemon's unit, compared
//! with the reference unit `deploy/systemd/zenvoyd.service`, the running daemon compared with
//! that unit, and who controls the binaries. Also AGNT-02, which needs the unit's `Group=`.
//!
//! Everything about the unit comes from `systemctl show` (key=value, one property per line),
//! run by absolute path after the trust walk. Every call asks for a property that is always
//! present (`Id` for the unit, `Version` for the manager); an expected property that is missing
//! is NOT CHECKED. systemd omits an empty command list (`ExecStartPre=` and the like) even with
//! `--all` (seen with systemd 255 on the development machine, 2026-11-20 UTC), so for command
//! properties only, absent reads as empty: a command property systemd does not know cannot be
//! set in a unit it loaded either.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

use super::{
    accounts::{parse_proc_status, trusted_tool, uid_key, Context, Lookup, Pw, Tool},
    combine,
    sys::{Kind, Sys, SysError},
    trust::{walk_consumed, walk_owned, Walk},
    Check, Finding, Options, AGNT_02, TRUST_01, TRUST_02, UNIT_02, UNIT_03, UNIT_04,
};

pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
const TOOL_TIMEOUT: Duration = Duration::from_secs(10);
const TOOL_MAX: usize = 1024 * 1024;
const FILE_MAX: usize = 1024 * 1024;
const PROC_MAX: usize = 64 * 1024;

/// The daemon's default socket file name inside its data dir (`ipc::SOCKET_FILE`).
const DEFAULT_SOCKET_FILE: &str = crate::ipc::SOCKET_FILE;

/// Properties UNIT-03 compares with the reference unit, as `systemctl show` prints them, with
/// every accepted value. `Type` and `NotifyAccess` accept both the current reference unit
/// (`Type=simple`) and the one that reports readiness (`Type=notify`, `NotifyAccess=main`).
/// `StandardInput` prints only the input type; the file it names is read from the unit files
/// (see `stdin_file`). The show formats were observed for some of these properties only; the
/// rest are as recalled and are confirmed by the first live run on a native host.
pub const REFERENCE: &[(&str, &[&str])] = &[
    ("Type", &["simple", "notify"]),
    ("NotifyAccess", &["none", "main"]),
    ("DynamicUser", &["no"]),
    ("UMask", &["0077"]),
    ("StandardInput", &["file"]),
    ("StandardOutput", &["journal"]),
    ("StandardError", &["journal"]),
    ("Restart", &["no"]),
    ("LimitCORE", &["0"]),
    ("LimitCORESoft", &["0"]),
    ("NoNewPrivileges", &["yes"]),
    ("CapabilityBoundingSet", &[""]),
    ("AmbientCapabilities", &[""]),
    ("SupplementaryGroups", &[""]),
    ("Environment", &[""]),
    ("EnvironmentFiles", &[""]),
    ("PassEnvironment", &[""]),
    ("ImportCredential", &[""]),
    ("ProtectProc", &["invisible"]),
    ("ProcSubset", &["pid"]),
    ("RuntimeDirectory", &["zenvoy"]),
    ("RuntimeDirectoryMode", &["0750"]),
    ("ProtectSystem", &["strict"]),
    ("ProtectHome", &["yes"]),
    ("PrivateTmp", &["yes"]),
    ("PrivateDevices", &["yes"]),
    ("ProtectKernelTunables", &["yes"]),
    ("ProtectKernelModules", &["yes"]),
    ("ProtectKernelLogs", &["yes"]),
    ("ProtectControlGroups", &["yes"]),
    ("ProtectClock", &["yes"]),
    ("ProtectHostname", &["yes"]),
    ("RestrictSUIDSGID", &["yes"]),
    ("LockPersonality", &["yes"]),
    ("MemoryDenyWriteExecute", &["yes"]),
    ("RestrictRealtime", &["yes"]),
    ("RemoveIPC", &["yes"]),
    ("SystemCallArchitectures", &["native"]),
];

/// `[Service]` settings of the reference unit that UNIT-03 does not compare, because their
/// `systemctl show` format is not known well enough to compare without false results. A test
/// keeps this list and `REFERENCE` together covering every `[Service]` key of the shipped unit.
/// `TimeoutStartSec` is left out because the two accepted units differ in it. `MemoryMax`,
/// `MemorySwapMax` and `TasksMax` are judged by MEM-01 to MEM-03, not built yet (ADR-0024).
pub const NOT_COMPARED: &[&str] = &[
    "ReadWritePaths",
    "SystemCallFilter",
    "RestrictAddressFamilies",
    "RestrictNamespaces",
    "TimeoutStartSec",
    "MemoryMax",
    "MemorySwapMax",
    "TasksMax",
];

/// Properties systemd omits when empty, even with `--all`, so absent reads as empty (seen with
/// systemd 255, 2026-11-20 UTC). The unit files are searched for the setting as well, so the
/// absence is never the only observation.
pub const ABSENT_IS_EMPTY: &[&str] = &["EnvironmentFiles"];

/// The opt-in IP filter of the shipped unit (ADR-0034, decision 6). It is off there: the block
/// is commented, because it breaks a local lightwalletd and local merchants. UNIT-03 accepts
/// each of these properties empty (absent reads as empty, as for `EnvironmentFiles`; both are
/// arrays of structs) or holding exactly these prefixes, compared as a set of normalized
/// prefixes whatever order and address notation `systemctl show` uses (per the systemd v255
/// source: one line, `address/length` words in set order, host bits masked, the mapped prefix
/// in dotted form; read 2026-11-20, not yet observed live, #32). Anything
/// else is FAIL. A test ties these values to the commented block of the shipped unit.
pub const IP_FILTER: &[(&str, &[&str])] = &[
    // The systemd-resolved stub, so name lookups keep working where /etc/resolv.conf names it.
    ("IPAddressAllow", &["127.0.0.53/32"]),
    (
        "IPAddressDeny",
        &[
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ],
    ),
];

/// A prefix list as `systemctl show` or a unit file writes it, as a set of (masked address,
/// length). `None` if any word is not an address with an optional `/length`.
pub fn prefix_set(text: &str) -> Option<std::collections::BTreeSet<(std::net::IpAddr, u8)>> {
    use std::net::IpAddr;
    text.split_whitespace()
        .map(|w| {
            let (addr, len) = match w.split_once('/') {
                Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l.parse::<u8>().ok()?)),
                None => (w.parse::<IpAddr>().ok()?, None),
            };
            Some(match addr {
                IpAddr::V4(v4) => {
                    let len = len.unwrap_or(32);
                    if len > 32 {
                        return None;
                    }
                    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                    (IpAddr::V4((u32::from(v4) & mask).into()), len)
                }
                IpAddr::V6(v6) => {
                    let len = len.unwrap_or(128);
                    if len > 128 {
                        return None;
                    }
                    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                    (IpAddr::V6((u128::from(v6) & mask).into()), len)
                }
            })
        })
        .collect()
}

/// Whether `value` of an `IP_FILTER` property is accepted: empty, or the opt-in prefixes.
fn ip_filter_accepted(value: &str, reference: &[&str]) -> bool {
    value.trim().is_empty() || prefix_set(value) == prefix_set(&reference.join(" "))
}

/// Command properties other than `ExecStart`: the reference unit sets none.
pub const COMMANDS: &[&str] = &[
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
];

/// Credential settings. `systemctl show` prints them as `[unprintable]`, so the unit files are
/// read for them instead (`ImportCredential` prints and is in `REFERENCE`).
pub const CREDENTIAL_KEYS: &[&str] = &[
    "LoadCredential",
    "LoadCredentialEncrypted",
    "SetCredential",
    "SetCredentialEncrypted",
];

const OTHER_PROPS: &[&str] = &[
    "Id",
    "LoadState",
    "FragmentPath",
    "DropInPaths",
    "NeedDaemonReload",
    "MainPID",
    "User",
    "Group",
    "ExecStart",
    "ExecStartEx",
    "TimeoutStartUSec",
];

/// The arguments of `systemctl show` for `unit`.
pub fn show_args(unit: &str) -> Vec<String> {
    let props: Vec<&str> = OTHER_PROPS
        .iter()
        .copied()
        .chain(REFERENCE.iter().map(|(k, _)| *k))
        .chain(IP_FILTER.iter().map(|(k, _)| *k))
        .chain(COMMANDS.iter().copied())
        .collect();
    vec![
        "show".into(),
        "--all".into(),
        "--no-pager".into(),
        format!("--property={}", props.join(",")),
        "--".into(),
        unit.to_string(),
    ]
}

/// The arguments of `systemctl show` for the manager itself.
pub fn manager_args() -> Vec<String> {
    vec![
        "show".into(),
        "--all".into(),
        "--no-pager".into(),
        "--property=Version,UnitPath".into(),
    ]
}

/// A reason code and why an observation is missing; it becomes a NOT CHECKED.
pub type Why = (&'static str, String);

/// `systemctl show` output: every value of every key, in output order.
#[derive(Clone, Debug, Default)]
pub struct Props(BTreeMap<String, Vec<String>>);

impl Props {
    /// Parses key=value lines. A line without `=`, a key that is not alphanumeric, or a key that
    /// repeats (other than a command property, printed once per command) is not understood.
    pub fn parse(text: &str) -> Result<Props, String> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("systemctl show: line without '=': {line}"))?;
            if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(format!("systemctl show: unexpected key {k}"));
            }
            let entry = map.entry(k.to_string()).or_default();
            if !entry.is_empty() && !k.starts_with("Exec") {
                return Err(format!("systemctl show: {k} printed twice"));
            }
            entry.push(v.to_string());
        }
        Ok(Props(map))
    }

    pub fn one(&self, key: &str) -> Result<&str, String> {
        match self.0.get(key).map(Vec::as_slice) {
            Some([v]) => Ok(v.as_str()),
            Some(_) => Err(format!("{key} has more than one value")),
            None => Err(format!("property {key} is missing from systemctl show")),
        }
    }

    pub fn all(&self, key: &str) -> &[String] {
        self.0.get(key).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// One command of a command property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exec {
    pub path: String,
    pub argv: Vec<String>,
    /// `flags=` of the `...Ex` form (privilege prefixes and the like); `None` in the plain form.
    pub flags: Option<String>,
}

/// The fields that follow `argv[]=` in a command value, in order. The first is
/// `ignore_errors=` in the plain form and `flags=` in the `...Ex` form.
const FOOTER: [&str; 5] = ["start_time=", "stop_time=", "pid=", "code=", "status="];
const SEP: &str = " ; ";

/// Parses `{ path=P ; argv[]=A ; ignore_errors=... | flags=... ; start_time=... ; stop_time=... ;
/// pid=... ; code=... ; status=... }`. The fixed footer is matched from the end with its exact
/// number of fields, and neither the path nor the argument text may contain the field
/// separator: a separator inside an argument cannot shorten the list. `ex` says which form is
/// expected; a field of the other form is refused. `systemctl show` joins the arguments with
/// single spaces and no quotes, so these words are only as good as their boundaries; the caller
/// confirms them against the unit file (`exec_words`).
pub fn parse_exec(v: &str, ex: bool) -> Result<Exec, String> {
    let bad = || "ExecStart is not in the form the doctor reads".to_string();
    let inner = v
        .strip_prefix("{ path=")
        .and_then(|r| r.strip_suffix(" }"))
        .ok_or_else(bad)?;
    let mut fields: Vec<&str> = inner.rsplitn(FOOTER.len() + 2, SEP).collect();
    fields.reverse();
    // [path ; argv[]=A, first, start_time, stop_time, pid, code, status]
    let (head, tail) = fields.split_first().ok_or_else(bad)?;
    if tail.len() != FOOTER.len() + 1 {
        return Err(bad());
    }
    for (field, key) in tail.iter().skip(1).zip(FOOTER) {
        if !field.starts_with(key) {
            return Err(bad());
        }
    }
    let first = tail.first().copied().unwrap_or_default();
    let flags = match (
        ex,
        first.strip_prefix("flags="),
        first.starts_with("ignore_errors="),
    ) {
        (true, Some(f), _) => Some(f.to_string()),
        (false, None, true) => None,
        _ => return Err(bad()),
    };
    let (path, argv_text) = head.split_once(" ; argv[]=").ok_or_else(bad)?;
    if path.contains(SEP) || argv_text.contains(SEP) {
        return Err(bad());
    }
    let argv: Vec<String> = argv_text.split(' ').map(str::to_string).collect();
    if argv.iter().any(|w| unclear(w)) || path.is_empty() || path.chars().any(char::is_control) {
        return Err(
            "an ExecStart word is empty or has a quote, a backslash, '$', ';' or a control character, so the arguments cannot be compared word by word"
                .into(),
        );
    }
    Ok(Exec {
        path: path.to_string(),
        argv,
        flags,
    })
}

fn unclear(w: &str) -> bool {
    w.is_empty()
        || w.chars()
            .any(|c| c == '"' || c == '\'' || c == '\\' || c == '$' || c == ';' || c.is_control())
}

/// The single `key` assignment of the loaded unit files, counted in every section, an empty
/// assignment counting as a line. The doctor does not reproduce systemd's unit-file parser:
/// with one candidate line there is nothing to choose. More than one assignment, or any line
/// that ends in a backslash once trailing blanks are removed (a continuation), cannot be read.
/// `Ok(None)`: never assigned.
pub fn one_assignment(files: &[(PathBuf, String)], key: &str) -> Result<Option<String>, Why> {
    let mut found = Vec::new();
    for (path, text) in files {
        if text.lines().any(|l| l.trim_end().ends_with('\\')) {
            return Err((
                "continuation",
                format!(
                    "{} has a line continued onto the next, so its {key}= lines are not read",
                    path.display()
                ),
            ));
        }
        found.extend(assignments(text, key));
    }
    match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.clone())),
        many => Err((
            "several_assignments",
            format!(
                "the unit files hold {} {key}= lines, not one, so the one systemd uses is not known",
                many.len()
            ),
        )),
    }
}

/// The argument boundaries from a source that keeps them: the single `ExecStart=` line of the
/// loaded unit files (`one_assignment`). A command prefix on it is a difference from the
/// reference (`command_prefix`, FAIL in UNIT-03); a quote, a backslash, `$`, `%` or `;` means
/// its words cannot be read.
pub fn exec_words(files: &[(PathBuf, String)]) -> Result<Vec<String>, Why> {
    let line = match one_assignment(files, "ExecStart")? {
        Some(l) if !l.is_empty() => l,
        _ => {
            return Err((
                "unparseable",
                "the unit files hold no ExecStart= line with a command".into(),
            ))
        }
    };
    if line.starts_with(['-', '@', '+', '!', ':', '|']) {
        return Err((
            "command_prefix",
            "the unit file's ExecStart= line carries a command prefix; the reference has none"
                .into(),
        ));
    }
    if line
        .chars()
        .any(|c| matches!(c, '"' | '\'' | '\\' | '$' | '%' | ';') || c.is_control())
    {
        return Err((
            "unparseable",
            "the unit file's ExecStart= line has a quote, a backslash, '$', '%' or ';', so its words cannot be read".into(),
        ));
    }
    Ok(line.split_whitespace().map(str::to_string).collect())
}

/// How an `ExecStart` argument is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// The operator's choice: printed as a fact.
    Choice,
    /// Only these values: anything else is FAIL.
    Fixed(&'static [&'static str]),
    /// The operator's choice within the bounds `zenvoyd run` itself parses it with (inclusive,
    /// judged by the daemon's parser, `crate::u64_within`): a value the daemon refuses at start
    /// is FAIL, any other is printed as a fact (#141).
    Within((u64, u64)),
    /// Never in the unit: FAIL.
    Forbidden,
}

struct ArgDef {
    name: &'static str,
    takes_value: bool,
    /// An option of `run`; before the subcommand it would be refused.
    run_only: bool,
    rule: Rule,
}

const fn arg(name: &'static str, takes_value: bool, run_only: bool, rule: Rule) -> ArgDef {
    ArgDef {
        name,
        takes_value,
        run_only,
        rule,
    }
}

/// Every argument the reference `ExecStart` may carry, and how each is judged. Anything not
/// listed is FAIL.
const ARGS: &[ArgDef] = &[
    arg("--dir", true, false, Rule::Choice),
    arg("--socket", true, false, Rule::Choice),
    arg(
        "--network",
        true,
        false,
        Rule::Fixed(&["testnet", "mainnet"]),
    ),
    arg("--server", true, false, Rule::Choice),
    arg("--log-json", false, false, Rule::Choice),
    arg("--allow-mainnet", false, false, Rule::Choice),
    arg("--tor", false, false, Rule::Choice),
    arg("--socket-mode", true, true, Rule::Fixed(&["660", "0660"])),
    arg(
        "--interval",
        true,
        true,
        Rule::Within(crate::SYNC_INTERVAL_BOUNDS),
    ),
    arg(
        "--target-notes",
        true,
        true,
        Rule::Within(crate::TARGET_NOTES_BOUNDS),
    ),
    arg(
        "--min-note-zats",
        true,
        true,
        Rule::Within(crate::MIN_NOTE_ZATS_BOUNDS),
    ),
    arg(
        "--max-wait",
        true,
        true,
        Rule::Within(crate::MAX_WAIT_BOUNDS),
    ),
    arg(
        "--shutdown-wait",
        true,
        true,
        Rule::Within(crate::SHUTDOWN_WAIT_BOUNDS),
    ),
    arg(
        "--max-response-bytes",
        true,
        true,
        Rule::Within(crate::http::ResponseLimit::BOUNDS),
    ),
    arg("--extra-root-ca", true, true, Rule::Choice),
    arg("--once", false, true, Rule::Forbidden),
];

/// What the doctor read from the `ExecStart` arguments.
#[derive(Clone, Debug, Default)]
pub struct ExecArgs {
    pub values: BTreeMap<&'static str, String>,
    pub findings: Vec<Finding>,
    /// `--socket-mode` is 600 (or absent, which means 600).
    pub mode_600: bool,
}

impl ExecArgs {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }
}

pub fn parse_args(argv: &[String]) -> ExecArgs {
    let mut out = ExecArgs::default();
    let mut sub: Option<&str> = None;
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        i += 1;
        if !word.starts_with("--") {
            if sub.is_none() && word == "run" {
                sub = Some("run");
            } else {
                out.findings.push(Finding::fail(
                    "unexpected_argument",
                    format!("ExecStart argument {word} is not in the reference (expected the subcommand run once)"),
                ));
            }
            continue;
        }
        let (name, inline) = match word.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (word, None),
        };
        let Some(def) = ARGS.iter().find(|d| d.name == name) else {
            out.findings.push(Finding::fail(
                "unknown_argument",
                format!("ExecStart argument {name} is not in the reference table of this build"),
            ));
            continue;
        };
        let value = if def.takes_value {
            match inline {
                Some(v) if v.starts_with('-') => {
                    out.findings.push(Finding::fail(
                        "value_looks_like_option",
                        format!(
                            "ExecStart argument {name}={v} has a value that looks like an option"
                        ),
                    ));
                    continue;
                }
                Some(v) => v,
                None => match argv.get(i) {
                    // Not taken as the value: it is read as the next argument.
                    Some(v) if v.starts_with('-') => {
                        out.findings.push(Finding::fail(
                            "value_looks_like_option",
                            format!("ExecStart argument {name} is followed by {v}, which looks like an option, not a value"),
                        ));
                        continue;
                    }
                    Some(v) => {
                        i += 1;
                        v.clone()
                    }
                    None => {
                        out.findings.push(Finding::fail(
                            "missing_value",
                            format!("ExecStart argument {name} has no value"),
                        ));
                        continue;
                    }
                },
            }
        } else if inline.is_some() {
            out.findings.push(Finding::fail(
                "unexpected_value",
                format!("ExecStart flag {name} takes no value"),
            ));
            continue;
        } else {
            String::new()
        };
        if def.run_only && sub.is_none() {
            out.findings.push(Finding::fail(
                "before_subcommand",
                format!("ExecStart option {name} appears before the subcommand"),
            ));
        }
        if out.values.contains_key(def.name) {
            out.findings.push(Finding::fail(
                "repeated_argument",
                format!("ExecStart argument {name} is given twice"),
            ));
            continue;
        }
        match def.rule {
            Rule::Choice => {}
            Rule::Fixed(allowed) if allowed.contains(&value.as_str()) => {}
            Rule::Fixed(allowed) => {
                if def.name == "--socket-mode" {
                    out.mode_600 = value == "600" || value == "0600";
                }
                out.findings.push(Finding::fail(
                    "argument_differs",
                    format!(
                        "ExecStart {name} {value} differs from the reference ({})",
                        allowed.join(" or ")
                    ),
                ));
            }
            Rule::Within(bounds) => {
                let parsed = clap::builder::TypedValueParser::parse_ref(
                    &crate::u64_within(bounds),
                    &clap::Command::new("zenvoyd"),
                    None,
                    std::ffi::OsStr::new(&value),
                );
                if parsed.is_err() {
                    out.findings.push(Finding::fail(
                        "argument_out_of_range",
                        format!(
                            "ExecStart {name} {value} is not a whole number from {} to {}, so zenvoyd run refuses it at start",
                            bounds.0, bounds.1
                        ),
                    ));
                }
            }
            Rule::Forbidden => out.findings.push(Finding::fail(
                "forbidden_argument",
                format!("ExecStart carries {name}, which the reference never does"),
            )),
        }
        out.values.insert(def.name, value);
    }
    if sub != Some("run") {
        out.findings.push(Finding::fail(
            "not_run",
            "ExecStart does not run the daemon (no run subcommand)",
        ));
    }
    if !out.has("--socket-mode") {
        out.mode_600 = true;
        out.findings.push(Finding::fail(
            "argument_differs",
            "ExecStart has no --socket-mode, so the socket is 600 (reference: 660)",
        ));
    }
    for name in ["--dir", "--socket"] {
        match out.get(name) {
            None => out.findings.push(Finding::fail(
                "missing_argument",
                format!("ExecStart has no {name} (the reference names it)"),
            )),
            Some(v) if !v.starts_with('/') => out.findings.push(Finding::fail(
                "argument_differs",
                format!("ExecStart {name} {v} is not an absolute path"),
            )),
            Some(_) => {}
        }
    }
    out
}

/// Everything the doctor read about the unit, once.
pub struct UnitView {
    /// The unit name; `None` with `--no-unit`.
    pub name: Option<String>,
    pub tool: Option<Tool>,
    pub props: Result<Props, Why>,
    pub manager: Result<Props, Why>,
    pub exec: Result<(Exec, ExecArgs), Why>,
    /// The loaded unit files (fragment first, then drop-ins), each as listed and the text read
    /// at the end of its walk.
    pub files: Result<Vec<(PathBuf, String)>, Why>,
}

fn run_show(sys: &dyn Sys, args: &[String], always: &str) -> Result<Props, Why> {
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = sys
        .run(Path::new(SYSTEMCTL), &argv, TOOL_MAX, TOOL_TIMEOUT)
        .map_err(|e| {
            (
                "systemctl_failed",
                format!("systemctl show: {}", e.describe()),
            )
        })?;
    if out.code != Some(0) {
        return Err((
            "systemctl_failed",
            format!(
                "systemctl show exited with {:?}: {}",
                out.code,
                // Cut, as the probe child's refusal reason is.
                String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>()
            ),
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| ("unparseable", "systemctl show: output is not UTF-8".into()))?;
    let props = Props::parse(&text).map_err(|e| ("unparseable", e))?;
    // The property-presence rule: an always-present property must be there.
    props
        .one(always)
        .map_err(|e| ("unparseable", format!("{e}; the output is not understood")))?;
    Ok(props)
}

fn read_unit_files(sys: &dyn Sys, props: &Props) -> Result<Vec<(PathBuf, String)>, Why> {
    let mut paths = Vec::new();
    let fragment = props
        .one("FragmentPath")
        .map_err(|e| ("property_missing", e))?;
    if fragment.is_empty() {
        return Err((
            "no_fragment",
            "the unit has no unit file (FragmentPath is empty)".into(),
        ));
    }
    paths.push(fragment.to_string());
    let dropins = props
        .one("DropInPaths")
        .map_err(|e| ("property_missing", e))?;
    paths.extend(
        dropins
            .split(' ')
            .filter(|p| !p.is_empty())
            .map(str::to_string),
    );
    let mut out = Vec::new();
    for p in paths {
        if !p.starts_with('/') {
            return Err((
                "unparseable",
                format!("unit file path {p} is not absolute (a path with a space cannot be read from systemctl show)"),
            ));
        }
        // A file whose walk did not end trusted is not read at all (UNIT-01 reports why).
        let w = walk_owned(sys, Path::new(&p), &[0]);
        if w.walk != Walk::Trusted {
            return Err((
                "untrusted_unit_file",
                format!("{p} is not read: {}", w.walk.describe()),
            ));
        }
        let at = w.end;
        let text = sys
            .read_file(&at, FILE_MAX)
            .map_err(|e| ("unreadable", format!("{}: {}", at.display(), e.describe())))?;
        let text =
            String::from_utf8(text).map_err(|_| ("unreadable", format!("{p}: not UTF-8")))?;
        out.push((PathBuf::from(p), text));
    }
    Ok(out)
}

impl UnitView {
    pub fn load(sys: &dyn Sys, opts: &Options) -> UnitView {
        let mut view = UnitView {
            name: opts.unit.clone(),
            tool: None,
            props: Err(("no_unit", "no unit checked (--no-unit)".into())),
            manager: Err(("no_unit", "no unit checked (--no-unit)".into())),
            exec: Err(("no_unit", "no unit checked (--no-unit)".into())),
            files: Err(("no_unit", "no unit checked (--no-unit)".into())),
        };
        let Some(unit) = opts.unit.clone() else {
            return view;
        };
        let tool = trusted_tool(sys, SYSTEMCTL);
        view.tool = Some(tool.clone());
        if !matches!(tool, Tool::Trusted(_)) {
            let why = ("tool_untrusted", format!("{SYSTEMCTL} {}", tool.describe()));
            view.props = Err(why.clone());
            view.manager = Err(why.clone());
            view.exec = Err(why.clone());
            view.files = Err(why);
            return view;
        }
        view.manager = run_show(sys, &manager_args(), "Version");
        view.props =
            run_show(sys, &show_args(&unit), "Id").and_then(|p| match p.one("LoadState") {
                Ok("loaded") => Ok(p),
                Ok(other) => Err((
                    "unit_not_loaded",
                    format!("{unit} is not loaded (LoadState={other})"),
                )),
                Err(e) => Err(("property_missing", e)),
            });
        let props = match &view.props {
            Ok(p) => p.clone(),
            Err(w) => {
                view.exec = Err(w.clone());
                view.files = Err(w.clone());
                return view;
            }
        };
        view.files = read_unit_files(sys, &props);
        view.exec = match (props.all("ExecStart"), &view.files) {
            ([], _) => Err(("property_missing", "the unit has no ExecStart".into())),
            ([one], Ok(files)) => match (parse_exec(one, false), exec_words(files)) {
                (Err(e), _) => Err(("unparseable", e)),
                (_, Err(w)) => Err(w),
                (Ok(e), Ok(words)) if words != e.argv => Err((
                    "unparseable",
                    "the words of ExecStart in systemctl show differ from the unit file's ExecStart= line, so the argument boundaries are not known".into(),
                )),
                (Ok(e), Ok(_)) => {
                    let args = parse_args(e.argv.get(1..).unwrap_or(&[]));
                    Ok((e, args))
                }
            },
            ([_], Err(w)) => Err(w.clone()),
            (many, _) => Err((
                "several_execstart",
                format!("the unit has {} ExecStart commands", many.len()),
            )),
        };
        view
    }

    fn arg(&self, name: &str) -> Option<String> {
        self.exec
            .as_ref()
            .ok()
            .and_then(|(_, a)| a.get(name).map(str::to_string))
    }

    /// The data dir named by `ExecStart --dir`.
    pub fn dir(&self) -> Option<PathBuf> {
        self.arg("--dir")
            .filter(|d| d.starts_with('/'))
            .map(PathBuf::from)
    }

    /// The agent socket: `ExecStart --socket`, else the daemon's default inside `--dir`.
    pub fn socket(&self) -> Option<PathBuf> {
        match self.arg("--socket") {
            Some(s) if s.starts_with('/') => Some(PathBuf::from(s)),
            Some(_) => None,
            None => self.dir().map(|d| d.join(DEFAULT_SOCKET_FILE)),
        }
    }

    pub fn user(&self) -> Option<String> {
        let p = self.props.as_ref().ok()?;
        p.one("User")
            .ok()
            .filter(|u| !u.is_empty())
            .map(str::to_string)
    }

    pub fn group(&self) -> Option<String> {
        let p = self.props.as_ref().ok()?;
        p.one("Group")
            .ok()
            .filter(|g| !g.is_empty())
            .map(str::to_string)
    }

    pub fn main_pid(&self) -> Result<u32, Why> {
        let p = self.props.as_ref().map_err(Clone::clone)?;
        let v = p.one("MainPID").map_err(|e| ("property_missing", e))?;
        match v.parse::<u32>() {
            Ok(0) => Err((
                "not_running",
                "the unit has no main process (the daemon is not running)".into(),
            )),
            Ok(pid) => Ok(pid),
            Err(_) => Err(("unparseable", format!("MainPID={v} is not a number"))),
        }
    }

    /// The file the unit reads as stdin (`StandardInput=file:<path>`), from the unit files.
    /// The path is read only when it is literal: systemd expands specifiers (`%t`, `%T`, `%p`,
    /// ...) and simplifies the path before it opens it, so a value with a `%`, or with a `.` or
    /// `..` component, is not read (NOT CHECKED), never compared as written.
    pub fn stdin_file(&self) -> Result<PathBuf, Why> {
        let files = self.files.as_ref().map_err(Clone::clone)?;
        match one_assignment(files, "StandardInput")?.filter(|v| !v.is_empty()) {
            Some(v) => match v.strip_prefix("file:") {
                Some(p) if p.contains('%') || p.split('/').any(|c| c == "." || c == "..") => {
                    Err((
                        "unparseable",
                        format!("StandardInput={v} in the unit files holds a specifier or a '.' or '..' component, which systemd expands or simplifies; the path is read only when literal"),
                    ))
                }
                Some(p) if p.starts_with('/') && !p.contains(char::is_whitespace) => {
                    Ok(PathBuf::from(p))
                }
                _ => Err((
                    "stdin_not_file",
                    format!("StandardInput={v} in the unit files is not file:<absolute path>"),
                )),
            },
            None => Err((
                "stdin_not_file",
                "the unit files set no StandardInput=file:".into(),
            )),
        }
    }

    /// Facts: the unit, systemd's version, the network and the other choices in `ExecStart`.
    pub fn facts(&self) -> Vec<(String, String)> {
        let mut f = Vec::new();
        f.push((
            "unit".into(),
            self.name
                .clone()
                .unwrap_or_else(|| "none (--no-unit)".into()),
        ));
        if let Some(t) = &self.tool {
            f.push((format!("tool {SYSTEMCTL}"), t.describe()));
        }
        if let Ok(m) = &self.manager {
            if let Ok(v) = m.one("Version") {
                f.push(("systemd version".into(), v.to_string()));
            }
        }
        f.push((
            "unit settings UNIT-03 does not compare".into(),
            NOT_COMPARED.join(", "),
        ));
        if let Ok(p) = &self.props {
            let deny = p.all("IPAddressDeny").concat();
            f.push((
                "IP filter (from the unit)".into(),
                if deny.trim().is_empty() {
                    "off (opt-in, ADR-0034)".into()
                } else {
                    "IPAddressDeny set".into()
                },
            ));
        }
        if let Ok(p) = &self.props {
            for key in ["FragmentPath", "DropInPaths", "TimeoutStartUSec", "Type"] {
                if let Ok(v) = p.one(key) {
                    f.push((format!("unit {key}"), v.to_string()));
                }
            }
        }
        match &self.exec {
            Ok((e, a)) => {
                f.push(("unit ExecStart binary".into(), e.path.clone()));
                f.push((
                    "network (from the unit)".into(),
                    format!(
                        "{}; --allow-mainnet {}",
                        a.get("--network").unwrap_or("testnet (default)"),
                        if a.has("--allow-mainnet") {
                            "given"
                        } else {
                            "not given"
                        }
                    ),
                ));
                f.push((
                    "Tor (from the unit)".into(),
                    if a.has("--tor") {
                        "on (--tor); its state dir under the data dir is covered by FILE-04".into()
                    } else {
                        "off".into()
                    },
                ));
                f.push((
                    "lightwalletd scheme (from the unit)".into(),
                    match a.get("--server") {
                        Some(s) => s.split_once("://").map_or_else(
                            || "not understood".to_string(),
                            |(scheme, _)| scheme.to_string(),
                        ),
                        None => "default endpoint".into(),
                    },
                ));
                f.push((
                    "--log-json (from the unit)".into(),
                    if a.has("--log-json") {
                        "given"
                    } else {
                        "not given"
                    }
                    .into(),
                ));
                for def in ARGS
                    .iter()
                    .filter(|d| matches!(d.rule, Rule::Choice | Rule::Within(_)) && d.run_only)
                {
                    if let Some(v) = a.get(def.name) {
                        f.push((format!("unit ExecStart {}", def.name), v.to_string()));
                    }
                }
            }
            Err((_, why)) => f.push(("unit ExecStart".into(), format!("not read: {why}"))),
        }
        f
    }
}

/// Values of `key=` lines in a unit file (comments skipped; whitespace around `=` allowed).
/// A continuation line that happens to start with the key is read as an assignment too, which
/// can only add a FAIL.
pub fn assignments(text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some(rest) = t.strip_prefix(key) {
            if let Some(v) = rest.trim_start().strip_prefix('=') {
                out.push(v.trim().to_string());
            }
        }
    }
    out
}

/// Keys of assignments in a unit file that start with `Exec` and are neither `ExecStart` nor in
/// `COMMANDS`. `systemctl show` is asked only for the properties the doctor knows, so a command
/// setting it does not know (another systemd version's, or any other) is found here, whatever
/// the version. Like `assignments`, a continuation line can only add to this list.
pub fn unknown_exec_keys(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let Some((key, _)) = t.split_once('=') else {
            continue;
        };
        let key = key.trim_end();
        if key.starts_with("Exec")
            && key != "ExecStart"
            && !COMMANDS.contains(&key)
            && !out.iter().any(|k| k == key)
        {
            out.push(key.to_string());
        }
    }
    out
}

fn nc(def: &'static super::CheckDef, why: &Why) -> Check {
    Check::new(def).not_checked(why.0, why.1.clone())
}

fn walk_finding(sys: &dyn Sys, what: &str, path: &str) -> Finding {
    match walk_consumed(sys, Path::new(path)) {
        Walk::Trusted => Finding::pass(
            "root_controlled",
            format!("{what} {path}: root-controlled at every step"),
        ),
        Walk::Untrusted(why) => Finding::fail(
            "untrusted_path",
            format!(
                "{what} {path}: {why}; make every directory on the path, and the directory of each link, root-owned without group or other write"
            ),
        ),
        Walk::Missing(why) => Finding::not_checked("missing", format!("{what}: {why}")),
        Walk::NotChecked(why) => {
            Finding::not_checked("walk_incomplete", format!("{what}: {why}"))
        }
    }
}

/// TRUST-01: the `ExecStart` binary, and a CA file it names, walked as consumed.
pub fn trust01(sys: &dyn Sys, view: &UnitView) -> Check {
    let (exec, args) = match &view.exec {
        Ok(e) => e,
        Err(w) => return nc(&TRUST_01, w),
    };
    let mut findings = vec![walk_finding(sys, "ExecStart binary", &exec.path)];
    if let Some(ca) = args.get("--extra-root-ca") {
        findings.push(walk_finding(sys, "--extra-root-ca file", ca));
    }
    combine(&TRUST_01, &findings, ("not_run", "nothing walked"))
}

const SELF_EXE: &str = "/proc/self/exe";

/// Whether two paths are the same file (device and inode, links followed).
fn same_file(sys: &dyn Sys, a: &Path, b: &Path) -> Result<bool, String> {
    let ma = sys
        .stat(a)
        .map_err(|e| format!("{}: {}", a.display(), e.describe()))?;
    let mb = sys
        .stat(b)
        .map_err(|e| format!("{}: {}", b.display(), e.describe()))?;
    Ok(ma.dev == mb.dev && ma.ino == mb.ino)
}

/// TRUST-02: the doctor's own binary passes the same walk (self-report). Also returns whether
/// it is the `ExecStart` binary, as a fact: the walk is the check, the comparison is context.
pub fn trust02(sys: &dyn Sys, view: &UnitView) -> (Check, String) {
    let check = Check::new(&TRUST_02);
    let same = match &view.exec {
        Ok((e, _)) => match same_file(sys, Path::new(SELF_EXE), Path::new(&e.path)) {
            Ok(true) => format!("yes, the same file as ExecStart's {}", e.path),
            Ok(false) => format!("no, a different file from ExecStart's {}", e.path),
            Err(why) => format!("not compared ({why})"),
        },
        Err((_, why)) => format!("not compared ({why})"),
    };
    let me = match sys.read_link(Path::new(SELF_EXE)) {
        Ok(p) => p,
        Err(e) => {
            return (
                check.not_checked("unreadable", format!("{SELF_EXE}: {}", e.describe())),
                same,
            )
        }
    };
    let me_text = me.display().to_string();
    if me_text.ends_with(" (deleted)") {
        return (
            check.not_checked(
                "deleted",
                format!("the doctor's own binary {me_text} was replaced or removed while it runs"),
            ),
            same,
        );
    }
    let f = walk_finding(sys, "the doctor's own binary", &me_text);
    let reason = format!(
        "{} (self-report: a binary vouching for itself proves nothing on its own)",
        f.reason
    );
    let c = match f.status {
        super::Status::Pass => check.pass("root_controlled", reason),
        super::Status::Fail => check.fail(f.code, reason),
        super::Status::NotChecked => check.not_checked(f.code, reason),
    };
    (c.with("same_file_as_execstart", same.clone()), same)
}

/// UNIT-01 root half: the loaded unit files walked as consumed, and every unit search-path
/// directory (or, where one does not exist, its nearest existing ancestor) root-controlled.
/// Also returns the directories the probes test for write access.
pub fn unit01_root(sys: &dyn Sys, view: &UnitView) -> (Vec<Finding>, super::as_agent::Targets) {
    let props = match &view.props {
        Ok(p) => p,
        Err(w) => return (vec![Finding::not_checked(w.0, w.1.clone())], Err(w.clone())),
    };
    let mut findings = Vec::new();
    match props.one("FragmentPath") {
        Ok("") => findings.push(Finding::not_checked(
            "no_fragment",
            "the unit has no unit file (FragmentPath is empty)",
        )),
        Ok(f) => findings.push(walk_finding(sys, "unit file", f)),
        Err(e) => findings.push(Finding::not_checked("property_missing", e)),
    }
    match props.one("DropInPaths") {
        Ok(d) => {
            for p in d.split(' ').filter(|p| !p.is_empty()) {
                findings.push(walk_finding(sys, "drop-in", p));
            }
        }
        Err(e) => findings.push(Finding::not_checked("property_missing", e)),
    }
    let manager = match &view.manager {
        Ok(m) => m,
        Err(w) => {
            findings.push(Finding::not_checked(w.0, w.1.clone()));
            return (findings, Err(w.clone()));
        }
    };
    let unit_path = match manager.one("UnitPath") {
        Ok(u) => u,
        Err(e) => {
            findings.push(Finding::not_checked("property_missing", e.clone()));
            return (findings, Err(("property_missing", e)));
        }
    };
    let mut targets = Vec::new();
    for dir in unit_path.split(' ').filter(|p| !p.is_empty()) {
        let mut at = PathBuf::from(dir);
        if !at.is_absolute() {
            findings.push(Finding::not_checked(
                "unparseable",
                format!("unit search path entry {dir} is not absolute"),
            ));
            continue;
        }
        // For a directory that does not exist, its nearest existing ancestor is judged instead.
        let listed = at.clone();
        loop {
            match sys.lstat(&at) {
                Err(SysError::NotFound) if at.pop() => {}
                // Present, or an error the walk below reports.
                _ => break,
            }
        }
        let what = if at == Path::new(dir) {
            "unit search-path directory".to_string()
        } else {
            format!("nearest existing ancestor of unit search-path directory {dir},")
        };
        let f = walk_finding(sys, &what, &at.display().to_string());
        let present = at == listed;
        if !targets.contains(&at) {
            targets.push(at);
        }
        findings.push(f);
        // The drop-in directories systemd reads for this unit, loaded files or not.
        if present {
            for name in view.name.as_deref().map(dropin_dirs).unwrap_or_default() {
                let d = listed.join(&name);
                match sys.lstat(&d) {
                    Err(SysError::NotFound) => {}
                    Err(e) => findings.push(Finding::not_checked(
                        "unobservable",
                        format!("{}: {}", d.display(), e.describe()),
                    )),
                    Ok(_) => {
                        findings.push(walk_finding(
                            sys,
                            "drop-in directory",
                            &d.display().to_string(),
                        ));
                        if !targets.contains(&d) {
                            targets.push(d);
                        }
                    }
                }
            }
        }
    }
    (findings, Ok(targets))
}

/// The drop-in directory names systemd reads for `unit`: systemd.unit(5), section
/// "Description", the paragraphs on drop-in directories (`<unit>.d`, the template's
/// `<prefix>@.<type>.d`, the names cut after each dash, `foo-.service.d`, and the per-type
/// `service.d`). The order and the details follow systemd's `unit_file_expand_dropin_names`
/// (src/shared/dropin.c on main; in v255 the same steps are in `unit_file_find_dirs`; read 2026-11-20): the name; for an
/// instance, its template, expanded the same way; then the prefix (the part before `@`) cut
/// after its last dash (a trailing dash is cut once first, a leading dash ends the chain), with
/// the instance kept, expanded the same way. The instance's own dashes are never cut. Names that
/// come from the unit's aliases are not derived.
pub fn dropin_dirs(unit: &str) -> Vec<String> {
    let Some((_, kind)) = unit.rsplit_once('.') else {
        return Vec::new();
    };
    let mut names = Vec::new();
    expand_dropin_names(unit, &mut names);
    names.push(kind.to_string());
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let d = format!("{n}.d");
        if !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

fn expand_dropin_names(name: &str, out: &mut Vec<String>) {
    out.push(name.to_string());
    let Some((stem, kind)) = name.rsplit_once('.') else {
        return;
    };
    let (prefix, instance) = match stem.split_once('@') {
        Some((p, i)) => (p, Some(i).filter(|i| !i.is_empty())),
        None => (stem, None),
    };
    if instance.is_some() {
        expand_dropin_names(&format!("{prefix}@.{kind}"), out);
    }
    let mut cut = prefix.to_string();
    let mut chopped = false;
    loop {
        let Some(n) = cut.rfind('-') else {
            return;
        };
        if n == 0 {
            return;
        }
        if n + 1 != cut.len() || chopped {
            cut.truncate(n + 1);
            break;
        }
        cut.truncate(n);
        chopped = true;
    }
    let built = match instance {
        Some(i) => format!("{cut}@{i}.{kind}"),
        None => format!("{cut}.{kind}"),
    };
    expand_dropin_names(&built, out);
}

/// UNIT-02: systemd has no pending reload for the unit.
pub fn unit02(view: &UnitView) -> Check {
    let check = Check::new(&UNIT_02);
    let props = match &view.props {
        Ok(p) => p,
        Err(w) => return nc(&UNIT_02, w),
    };
    match props.one("NeedDaemonReload") {
        Ok("no") => check.pass("no_reload_pending", "NeedDaemonReload=no"),
        Ok("yes") => check.fail(
            "reload_pending",
            "NeedDaemonReload=yes: the unit files changed since systemd loaded them, so what runs is not what the files say; run systemctl daemon-reload",
        ),
        Ok(v) => check.not_checked("unparseable", format!("NeedDaemonReload={v} is not understood")),
        Err(e) => check.not_checked("property_missing", e),
    }
}

/// UNIT-03: the effective unit matches the reference, one finding per difference.
pub fn unit03(ctx: &Context, view: &UnitView) -> Check {
    let props = match &view.props {
        Ok(p) => p,
        Err(w) => return nc(&UNIT_03, w),
    };
    let version = view
        .manager
        .as_ref()
        .ok()
        .and_then(|m| m.one("Version").ok())
        .unwrap_or("unknown")
        .to_string();
    let mut findings = Vec::new();
    let mut compared = 0usize;
    for (key, allowed) in REFERENCE {
        let value = match props.one(key) {
            Err(_) if ABSENT_IS_EMPTY.contains(key) && props.all(key).is_empty() => Ok(""),
            v => v,
        };
        match value {
            Ok("[unprintable]") => findings.push(Finding::not_checked(
                "unprintable",
                format!("{key} is printed as [unprintable] by systemctl show"),
            )),
            Ok(v) if allowed.contains(&v) => compared += 1,
            Ok(v) => findings.push(Finding::fail(
                "property_differs",
                format!(
                    "{key}={v}, reference {}",
                    allowed
                        .iter()
                        .map(|a| if a.is_empty() {
                            "empty".to_string()
                        } else {
                            (*a).to_string()
                        })
                        .collect::<Vec<_>>()
                        .join(" or ")
                ),
            )),
            Err(e) => findings.push(Finding::not_checked(
                "property_missing",
                format!("{e} (systemd {version})"),
            )),
        }
    }
    for (key, reference) in IP_FILTER {
        let value = match props.one(key) {
            Err(_) if props.all(key).is_empty() => Ok(""),
            v => v,
        };
        match value {
            Ok(v) if ip_filter_accepted(v, reference) => compared += 1,
            Ok(v) => findings.push(Finding::fail(
                "property_differs",
                format!("{key}={v}, reference empty or the opt-in filter of the shipped unit (ADR-0034)"),
            )),
            Err(e) => findings.push(Finding::not_checked(
                "property_missing",
                format!("{e} (systemd {version})"),
            )),
        }
    }
    match props.one("User") {
        Ok("") => findings.push(Finding::fail(
            "no_user",
            "User= is empty, so the daemon would run as root (reference: the service account)",
        )),
        Ok("root") | Ok("0") => findings.push(Finding::fail(
            "root_user",
            "User= is root (reference: the service account)",
        )),
        Ok(u) => {
            // `User=` counts only when the service account resolved: the comparison and the
            // uid-0 rule need its entry.
            match ctx.service.as_ref().map(|s| (&s.lookup, &s.source)) {
                Some((Lookup::Found(_), _)) => {}
                Some((Lookup::Unknown(e), source)) => findings.push(Finding::not_checked(
                    "lookup_failed",
                    format!("User={u} is not counted: the service account (from {source}) could not be looked up: {e}"),
                )),
                Some((Lookup::Absent, source)) => findings.push(Finding::not_checked(
                    "unknown_service",
                    format!("User={u} is not counted: the service account (from {source}) does not exist"),
                )),
                None => findings.push(Finding::not_checked(
                    "no_service",
                    format!("User={u} is not counted: the service account is not identified"),
                )),
            }
            if let Some(svc) = ctx.service_pw() {
                let same = user_names(u, svc);
                if svc.uid == 0 && same {
                    findings.push(Finding::fail(
                        "root_user",
                        format!("User={u} is uid 0 (reference: the service account)"),
                    ));
                } else if !same {
                    findings.push(Finding::fail(
                        "user_differs",
                        format!("User={u}, but the service account is {}", svc.name),
                    ));
                }
            }
            compared += 1;
        }
        Err(e) => findings.push(Finding::not_checked("property_missing", e)),
    }
    match props.one("Group") {
        Ok("") => findings.push(Finding::fail(
            "no_group",
            "Group= is empty (reference: the agents group, which gives the socket its group)",
        )),
        Ok(_) => compared += 1,
        Err(e) => findings.push(Finding::not_checked("property_missing", e)),
    }
    for key in COMMANDS {
        let n = props.all(key).len();
        if n > 0 {
            findings.push(Finding::fail(
                "extra_command",
                format!("{key} is set, commands: {n}; the reference sets no command other than ExecStart"),
            ));
        }
    }
    match (&view.exec, props.all("ExecStartEx")) {
        (Err(w), _) if w.0 == "command_prefix" => findings.push(Finding::fail(w.0, w.1.clone())),
        (Err(w), _) => findings.push(Finding::not_checked(w.0, w.1.clone())),
        (Ok(_), []) => findings.push(Finding::not_checked(
            "property_missing",
            format!("property ExecStartEx is missing from systemctl show (systemd {version}), so privilege prefixes are not seen"),
        )),
        (Ok((exec, args)), [ex]) => {
            match parse_exec(ex, true) {
                Ok(e) if e.path != exec.path || e.argv != exec.argv => findings.push(
                    Finding::not_checked("unparseable", "ExecStart and ExecStartEx disagree"),
                ),
                Ok(e) => match e.flags.as_deref() {
                    Some("") => compared += 1,
                    Some(f) => findings.push(Finding::fail(
                        "exec_flags",
                        format!("ExecStart carries flags={f} (a privilege prefix or another flag; the reference has none)"),
                    )),
                    None => findings.push(Finding::not_checked(
                        "unparseable",
                        "ExecStartEx has no flags= field",
                    )),
                },
                Err(why) => findings.push(Finding::not_checked("unparseable", why)),
            }
            if exec.argv.first().map(String::as_str) != Some(exec.path.as_str()) {
                findings.push(Finding::fail(
                    "argv0_differs",
                    format!("ExecStart runs {} with a different argv[0]", exec.path),
                ));
            }
            findings.extend(args.findings.iter().cloned());
        }
        (Ok(_), many) => findings.push(Finding::fail(
            "several_execstart",
            format!("the unit has {} ExecStartEx commands", many.len()),
        )),
    }
    match &view.files {
        Ok(files) => {
            for (path, text) in files {
                if !assignments(text, "EnvironmentFile").is_empty() {
                    findings.push(Finding::fail(
                        "environment_file",
                        format!(
                            "{} sets EnvironmentFile= (the reference reads no environment file)",
                            path.display()
                        ),
                    ));
                }
            }
            for (path, text) in files {
                for key in unknown_exec_keys(text) {
                    findings.push(Finding::fail(
                        "unknown_exec_setting",
                        format!(
                            "{} sets {key}=, an Exec setting the doctor does not know (the reference sets only ExecStart)",
                            path.display()
                        ),
                    ));
                }
            }
            for key in CREDENTIAL_KEYS {
                for (path, text) in files {
                    if !assignments(text, key).is_empty() {
                        findings.push(Finding::fail(
                            "credential_set",
                            format!(
                                "{} sets {key}= (the reference passes no credential)",
                                path.display()
                            ),
                        ));
                    }
                }
            }
            compared += 1;
        }
        Err(w) => findings.push(Finding::not_checked(w.0, w.1.clone())),
    }
    match view.stdin_file() {
        Ok(_) => compared += 1,
        Err((code, why)) if code == "stdin_not_file" => findings.push(Finding::fail(code, why)),
        Err((code, why)) => findings.push(Finding::not_checked(code, why)),
    }
    if findings.is_empty() {
        findings.push(Finding::pass(
            "matches_reference",
            format!(
                "{compared} reference items match (properties, commands, ExecStart arguments, credentials, the stdin file); properties outside the reference table are not compared"
            ),
        ));
    }
    combine(&UNIT_03, &findings, ("not_run", "nothing compared"))
}

/// Whether a unit's `User=` value names `svc`: a value in a uid's canonical digits is a uid
/// (systemd.exec(5)), so it names the account only by that uid, never by an account so named;
/// any other value names it by name (#240, ADR-0028 decision 68).
fn user_names(user: &str, svc: &Pw) -> bool {
    match uid_key(user) {
        Some(uid) => svc.uid == uid,
        None => svc.name == user,
    }
}

/// UNIT-04: the running daemon matches the unit: ids, command line and executable.
pub fn unit04(ctx: &Context, view: &UnitView) -> Check {
    let check = Check::new(&UNIT_04);
    let pid = match view.main_pid() {
        Ok(p) => p,
        Err(w) => return nc(&UNIT_04, &w),
    };
    let (exec, _) = match &view.exec {
        Ok(e) => e,
        Err(w) => return nc(&UNIT_04, w),
    };
    let (Some(user), Some(group)) = (view.user(), view.group()) else {
        return check.not_checked(
            "no_user_group",
            "the unit sets no User= or no Group= to compare with",
        );
    };
    let uid = match ctx.db.service_user(&user) {
        Lookup::Found(p) => p.uid,
        Lookup::Absent => {
            return check.not_checked("unknown_user", format!("User={user} has no account"))
        }
        Lookup::Unknown(e) => return check.not_checked("lookup_failed", e),
    };
    let gid = match ctx.db.service_group(&group) {
        Lookup::Found(g) => g.gid,
        Lookup::Absent => {
            return check.not_checked("unknown_group", format!("Group={group} does not exist"))
        }
        Lookup::Unknown(e) => return check.not_checked("lookup_failed", e),
    };
    let sys = ctx.sys;
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let read = |name: &str| {
        let p = proc.join(name);
        sys.read_file(&p, PROC_MAX)
            .map_err(|e| format!("{}: {}", p.display(), e.describe()))
    };
    let mut findings = Vec::new();
    match read("status").map(|b| parse_proc_status(&String::from_utf8_lossy(&b))) {
        Ok(Some(st)) => {
            if st.uids.iter().any(|u| *u != uid) || st.gids.iter().any(|g| *g != gid) {
                findings.push(Finding::fail(
                    "ids_differ",
                    format!(
                        "process {pid} runs with uids {:?} and gids {:?}; the unit says {user} ({uid}) and {group} ({gid})",
                        st.uids, st.gids
                    ),
                ));
            }
        }
        Ok(None) => findings.push(Finding::not_checked(
            "unparseable",
            format!("/proc/{pid}/status is not understood"),
        )),
        Err(e) => findings.push(Finding::not_checked("unreadable", e)),
    }
    match read("cmdline") {
        Ok(b) => {
            let mut words: Vec<String> = b
                .split(|c| *c == 0)
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect();
            if words.last().is_some_and(String::is_empty) {
                words.pop();
            }
            if words != exec.argv {
                findings.push(Finding::fail(
                    "cmdline_differs",
                    format!(
                        "process {pid} runs '{}', the unit's ExecStart is '{}'",
                        words.join(" "),
                        exec.argv.join(" ")
                    ),
                ));
            }
        }
        Err(e) => findings.push(Finding::not_checked("unreadable", e)),
    }
    let exe = proc.join("exe");
    match sys.read_link(&exe) {
        Ok(target) if target.display().to_string().ends_with(" (deleted)") => {
            findings.push(Finding::fail(
                "exe_deleted",
                format!(
                    "process {pid} runs {}: the file it started from was replaced or removed; restart the daemon",
                    target.display()
                ),
            ))
        }
        Ok(_) => match same_file(sys, &exe, Path::new(&exec.path)) {
            Ok(true) => {}
            Ok(false) => findings.push(Finding::fail(
                "exe_differs",
                format!("process {pid} does not run the file at {} (device and inode differ)", exec.path),
            )),
            Err(e) => findings.push(Finding::not_checked("unreadable", e)),
        },
        Err(e) => findings.push(Finding::not_checked(
            "unreadable",
            format!("{}: {}", exe.display(), e.describe()),
        )),
    }
    if findings.is_empty() {
        findings.push(Finding::pass(
            "matches_unit",
            format!(
                "process {pid}: every uid {uid} and gid {gid} as the unit says, the command line equals ExecStart, and the executable is the file at {}",
                exec.path
            ),
        ));
    }
    combine(&UNIT_04, &findings, ("not_run", "nothing compared"))
}

/// AGNT-02: `--agents-group`, the unit's `Group=` and the socket directory's group agree.
pub fn agnt02(ctx: &Context, opts: &Options, view: &UnitView) -> Check {
    let check = Check::new(&AGNT_02);
    let Some((name, lookup)) = &ctx.agents_group else {
        return check.not_checked("no_agents_group", "no --agents-group given");
    };
    let given = match lookup {
        Lookup::Found(g) => g.gid,
        Lookup::Absent => {
            return check.not_checked(
                "unknown_group",
                format!("agents group {name} does not exist"),
            )
        }
        Lookup::Unknown(e) => return check.not_checked("lookup_failed", e.clone()),
    };
    let unit_gid = match (&view.props, view.group()) {
        (Err(w), _) => return nc(&AGNT_02, w),
        (Ok(_), None) => return check.not_checked("no_group", "the unit sets no Group="),
        (Ok(_), Some(g)) => match ctx.db.service_group(&g) {
            Lookup::Found(gr) => (g, gr.gid),
            Lookup::Absent => {
                return check.not_checked("unknown_group", format!("Group={g} does not exist"))
            }
            Lookup::Unknown(e) => return check.not_checked("lookup_failed", e),
        },
    };
    let Some(dir) = opts.socket.as_deref().and_then(Path::parent) else {
        return check.not_checked("no_socket", "socket path unknown; pass --socket");
    };
    let dir_gid = match ctx.sys.lstat(dir) {
        Ok(m) if m.kind == Kind::Dir => m.gid,
        Ok(_) => return check.not_checked("not_a_directory", format!("{} is not a directory (root lstat)", dir.display())),
        Err(SysError::NotFound) => return check.not_checked(
            "socket_dir_missing",
            format!("{} does not exist (root lstat); with the systemd unit it exists only while the daemon runs", dir.display()),
        ),
        Err(e) => return check.not_checked("unobservable", format!("{}: {}", dir.display(), e.describe())),
    };
    if given == unit_gid.1 && given == dir_gid {
        check.pass(
            "agree",
            format!(
                "--agents-group {name}, the unit's Group={} and {}'s group are all gid {given}",
                unit_gid.0,
                dir.display()
            ),
        )
    } else {
        check.fail(
            "disagree",
            format!(
                "--agents-group {name} is gid {given}, the unit's Group={} is gid {}, {}'s group is gid {dir_gid}",
                unit_gid.0,
                unit_gid.1,
                dir.display()
            ),
        )
    }
}

// The doctor describes a Linux deployment; its fixtures use Unix paths and owners.
#[cfg(test)]
#[cfg(unix)]
mod tests;
