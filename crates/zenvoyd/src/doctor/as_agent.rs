//! Checks observed as the agent account (ADR-0028): PROBE-01, PROBE-02, ACCT-08..11, OPER-03
//! (the operator's home directory), FILE-05, SOCK-02, UNIT-05, OPER-04 (registered, not built),
//! and the probe halves of FILE-02 and UNIT-01 (their root-side halves are in `files.rs` and
//! `unit.rs`).
//!
//! For each agent, the root side first decides which paths exist (`lstat`; absence is decided
//! only here, never from a probe's ENOENT), then one probe child answers every probe for that
//! agent (`Sys::probe_as`). The answers count only when:
//! - PLAT-02 was observed, the doctor runs as root, and the agent is not uid or gid 0;
//! - the probe run succeeded as a whole (the engine checks the child from outside);
//! - PROBE-01, the positive control, was allowed: the agent searching a directory it owns.
//!
//! PROBE-02 (allowed only through a supplementary group) is its own check. When it has no
//! control path it is NOT CHECKED and the other checks stand; when its probe is denied or not
//! answered, the agent's other PASS findings are withdrawn (PROBE-01 keeps its PASS).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use super::{
    accounts::{Context, Lookup, Pw},
    combine,
    probe::{self, Access, Answer, Probe, Target},
    sys::{Kind, Sys, SysError},
    CheckDef, Finding, Options, ACCT_08, ACCT_09, ACCT_10, ACCT_11, FILE_02, FILE_05, OPER_03,
    OPER_04, PROBE_01, PROBE_02, SOCK_02, UNIT_01, UNIT_05,
};
use crate::doctor::Check;

/// Container runtime sockets the agent must not be able to write (a known list, not every way
/// to reach a runtime). Per agent, its own rootless sockets under `/run/user/<uid>` are added.
const RUNTIME_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/var/snap/lxd/common/lxd/unix.socket",
    "/var/lib/incus/unix.socket",
    "/run/libvirt/libvirt-sock",
];
const USER_RUNTIME_SOCKETS: &[&str] = &["docker.sock", "podman/podman.sock"];

const SYSLOG_FILES: &[&str] = &[
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/daemon.log",
];
const JOURNAL_DIRS: &[&str] = &["/var/log/journal", "/run/log/journal"];
const INPUT_DIR: &str = "/dev/input";

/// Locations root executes from or reads configuration from (a bounded list).
const ROOT_EXECUTED: &[&str] = &[
    "/etc",
    "/etc/systemd/system",
    "/etc/systemd/system/zenvoyd.service.d",
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/usr/local/bin",
    "/usr/local/sbin",
];

const DIR_MAX: usize = 4096;

/// The probe checks in report order (OPER-04, not built, is added separately in `checks`).
const PROBED: &[&CheckDef] = &[
    &PROBE_01, &PROBE_02, &ACCT_08, &ACCT_09, &ACCT_10, &ACCT_11, &OPER_03, &FILE_05, &SOCK_02,
    &UNIT_05,
];

/// Checks with a probe half only: their findings are returned to the caller, which folds them
/// with the root-side half.
pub const PROBE_HALF: &[&CheckDef] = &[&FILE_02, &UNIT_01];

/// What the files and unit sections hand to the probes. `Err` carries a reason code and why the
/// paths are unknown; it becomes a NOT CHECKED finding for that check.
pub type Targets = Result<Vec<PathBuf>, (&'static str, String)>;

pub struct Extra {
    /// FILE-02: the directories the walk to the data dir's parent passed through.
    pub ancestors: Targets,
    /// UNIT-01: the existing unit search-path directories (or their nearest existing ancestor).
    pub unit_dirs: Targets,
    /// UNIT-05: the daemon's main process.
    pub main_pid: Result<u32, (&'static str, String)>,
}

impl Extra {
    /// No targets at all (tests of the other probe checks).
    #[cfg(test)]
    pub fn none() -> Extra {
        let none = || ("no_target", "not given".to_string());
        Extra {
            ancestors: Err(none()),
            unit_dirs: Err(none()),
            main_pid: Err(none()),
        }
    }
}

/// A path planned for one probe. Only the root side's `lstat` decides absence.
enum Plan {
    Absent,
    Unobservable(String),
    Probe(usize),
}

struct Item {
    path: PathBuf,
    access: Access,
    plan: Plan,
    /// The path or its directory belongs to the probed account (ADR-0028, decision 27).
    own: bool,
}

/// The items of one check for one agent, plus findings made while planning (e.g. a directory
/// that could not be listed).
#[derive(Default)]
struct Part {
    items: Vec<Item>,
    pre: Vec<Finding>,
    /// Said in the PASS reason, so nothing left out is hidden.
    notes: Vec<String>,
    /// Added to a FAIL reason.
    fail_hint: Option<&'static str>,
}

struct Planner<'a> {
    sys: &'a dyn Sys,
    /// The probed account.
    uid: u32,
    probes: Vec<Probe>,
}

impl Planner<'_> {
    /// Plans `access` on `path` after the root side's `lstat`.
    fn item(&mut self, path: &Path, access: Access) -> Item {
        let plan = match self.sys.lstat(path) {
            Err(SysError::NotFound) => Plan::Absent,
            Err(e) => Plan::Unobservable(format!("root lstat: {}", e.describe())),
            Ok(_) => self.push(path, access),
        };
        self.mk(path, access, plan)
    }

    /// An item, with whether it belongs to the probed account.
    fn mk(&self, path: &Path, access: Access, plan: Plan) -> Item {
        let (own, plan) = match self.owned(path) {
            Ok(o) => (o, plan),
            Err(e) => (false, Plan::Unobservable(e)),
        };
        Item {
            path: path.to_path_buf(),
            access,
            plan,
            own,
        }
    }

    /// The path, or the directory holding it, is owned by the probed account (root `lstat`).
    /// That account can change such a path at will, so a denial or an absence there observes
    /// no boundary.
    fn owned(&self, path: &Path) -> Result<bool, String> {
        match self.sys.lstat(path) {
            Ok(m) if m.uid == self.uid => return Ok(true),
            Ok(_) | Err(SysError::NotFound) => {}
            Err(e) => return Err(format!("root lstat: {}", e.describe())),
        }
        match path.parent() {
            None => Ok(false),
            Some(dir) => match self.sys.lstat(dir) {
                Ok(m) => Ok(m.uid == self.uid),
                Err(SysError::NotFound) => Ok(false),
                Err(e) => Err(format!("{}: root lstat: {}", dir.display(), e.describe())),
            },
        }
    }

    /// Plans a probe on a path the caller already saw with `lstat`.
    fn push(&mut self, path: &Path, access: Access) -> Plan {
        if path.to_str().is_none() {
            return Plan::Unobservable("the path is not UTF-8, so it was not probed".into());
        }
        self.probes.push(Probe::new(path, access));
        Plan::Probe(self.probes.len() - 1)
    }
}

fn answer_text(a: Option<&Answer>) -> String {
    match a {
        Some(Answer::Allowed) => "allowed".into(),
        Some(Answer::Denied(e)) => (*e).to_string(),
        Some(Answer::Other(e)) => e.clone(),
        None => "no answer".into(),
    }
}

/// Folds one agent's items for one check into findings.
fn judge(agent: &str, part: &Part, answers: &[Answer]) -> Vec<Finding> {
    let mut allowed = Vec::new();
    let mut open = Vec::new();
    let (mut denied, mut absent, mut own_absent) = (0usize, 0usize, 0usize);
    for it in &part.items {
        let p = it.path.display();
        match &it.plan {
            Plan::Absent if it.own => own_absent += 1,
            Plan::Absent => absent += 1,
            Plan::Unobservable(e) => open.push(format!("{p}: {e}")),
            Plan::Probe(i) => match answers.get(*i) {
                Some(Answer::Allowed) => allowed.push(format!("{} {p}", it.access.verb())),
                Some(Answer::Denied(e)) if it.own => open.push(format!(
                    "{} {p}: {e}, but the path belongs to {agent}, so a denial there is no boundary",
                    it.access.verb()
                )),
                Some(Answer::Denied(_)) => denied += 1,
                other => open.push(format!(
                    "{} {p}: {}, which is not a denial",
                    it.access.verb(),
                    answer_text(other)
                )),
            },
        }
    }
    let mut out = part.pre.clone();
    if !allowed.is_empty() {
        let mut why = format!("{agent} can {}", allowed.join(", "));
        if let Some(h) = part.fail_hint {
            why.push_str(h);
        }
        out.push(Finding::fail("allowed", why));
    }
    if !open.is_empty() {
        out.push(Finding::not_checked(
            "probe_inconclusive",
            format!("{agent}: {}", open.join("; ")),
        ));
    }
    if allowed.is_empty() && open.is_empty() && denied + absent > 0 {
        let mut why = format!(
            "{agent} was denied on {denied} present path(s); {absent} path(s) absent (root lstat)"
        );
        if own_absent > 0 {
            why.push_str(&format!(
                "; {own_absent} absent path(s) under {agent}'s own directory not counted"
            ));
        }
        for n in &part.notes {
            why.push_str("; ");
            why.push_str(n);
        }
        out.push(Finding::pass(
            if denied == 0 { "absent" } else { "denied" },
            why,
        ));
    }
    out
}

/// One agent's plan: every check's items, the positive controls and the probe list.
struct AgentPlan {
    control: Option<(PathBuf, usize)>,
    group_control: Result<Vec<(Item, u32)>, (&'static str, String)>,
    parts: BTreeMap<&'static str, Part>,
    probes: Vec<Probe>,
}

/// PROBE-01's control: a directory the agent owns with the owner search bit set, confirmed by
/// the root side's `lstat`.
fn plan_control(pl: &mut Planner, pw: &Pw) -> Option<(PathBuf, usize)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(h) = &pw.home {
        if h.starts_with('/') {
            candidates.push(PathBuf::from(h));
        }
    }
    candidates.push(PathBuf::from(format!("/run/user/{}", pw.uid)));
    for c in candidates {
        if let Ok(m) = pl.sys.lstat(&c) {
            if m.kind == Kind::Dir && m.uid == pw.uid && m.mode & 0o100 != 0 {
                if let Plan::Probe(i) = pl.push(&c, Access::Exec) {
                    return Some((c, i));
                }
            }
        }
    }
    None
}

/// PROBE-02's control: the socket directory (search) and the socket (write), where only a
/// supplementary group of the agent grants the access by mode.
fn plan_group_control(
    pl: &mut Planner,
    pw: &Pw,
    gids: &BTreeSet<u32>,
    socket: Option<&Path>,
) -> Result<Vec<(Item, u32)>, (&'static str, String)> {
    let supp: BTreeSet<u32> = gids.iter().copied().filter(|g| *g != pw.gid).collect();
    if supp.is_empty() {
        return Err((
            "no_supplementary_group",
            format!("{} has no supplementary group to control", pw.name),
        ));
    }
    let socket = socket.ok_or((
        "no_control_path",
        "no --socket given, so there is no supplementary-group control path".to_string(),
    ))?;
    let mut out = Vec::new();
    let candidates = [
        (socket.parent(), Access::Exec, Kind::Dir, 0o010, 0o001),
        (Some(socket), Access::Write, Kind::Socket, 0o020, 0o002),
    ];
    for (path, access, kind, group_bit, other_bit) in candidates {
        let Some(path) = path else { continue };
        let m = match pl.sys.lstat(path) {
            Ok(m) => m,
            Err(SysError::NotFound) => continue,
            Err(e) => {
                return Err((
                    "unobservable",
                    format!("{}: root lstat: {}", path.display(), e.describe()),
                ))
            }
        };
        {
            if m.kind == kind
                && m.uid != pw.uid
                && supp.contains(&m.gid)
                && m.mode & group_bit != 0
                && m.mode & other_bit == 0
            {
                let plan = pl.push(path, access);
                out.push((pl.mk(path, access, plan), m.gid));
            }
        }
    }
    if out.is_empty() {
        return Err((
            "no_control_path",
            format!(
                "neither {} nor its directory is a path that only a supplementary group of {} grants (with the systemd unit they exist only while the daemon runs)",
                socket.display(),
                pw.name
            ),
        ));
    }
    Ok(out)
}

/// Journal files under `base/<machine-id>/`, without the agent's own user journal.
fn plan_journals(pl: &mut Planner, part: &mut Part, base: &str, uid: u32) -> (usize, usize) {
    let (mut skipped, mut other) = (0, 0);
    let base_path = Path::new(base);
    let machines = match pl.sys.read_dir(base_path, DIR_MAX) {
        Ok(m) => m,
        Err(SysError::NotFound) => {
            part.items
                .push(pl.mk(base_path, Access::Read, Plan::Absent));
            return (0, 0);
        }
        Err(e) => {
            part.pre.push(Finding::not_checked(
                "unlisted",
                format!("{base}: {}", e.describe()),
            ));
            return (0, 0);
        }
    };
    let own = format!("user-{uid}");
    for m in machines {
        let dir = base_path.join(&m);
        match pl.sys.lstat(&dir) {
            Ok(meta) if meta.kind == Kind::Dir => {}
            Ok(_) => {
                // Not a directory where journald keeps one per machine: not read, and recorded
                // (ADR-0028, decision 28).
                part.pre.push(Finding::not_checked(
                    "unexpected_entry",
                    format!(
                        "{} is not a directory (root lstat), so it was not read",
                        dir.display()
                    ),
                ));
                continue;
            }
            Err(e) => {
                part.pre.push(Finding::not_checked(
                    "unlisted",
                    format!("{}: {}", dir.display(), e.describe()),
                ));
                continue;
            }
        }
        let files = match pl.sys.read_dir(&dir, DIR_MAX) {
            Ok(f) => f,
            Err(e) => {
                part.pre.push(Finding::not_checked(
                    "unlisted",
                    format!("{}: {}", dir.display(), e.describe()),
                ));
                continue;
            }
        };
        for f in files {
            let name = f.to_string_lossy();
            if !(name.ends_with(".journal") || name.ends_with(".journal~")) {
                other += 1;
                continue;
            }
            // The agent's own user journal: `user-<uid>.journal` or `user-<uid>@...`.
            if name
                .strip_prefix(&own)
                .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('@'))
            {
                skipped += 1;
                continue;
            }
            let item = pl.item(&dir.join(&f), Access::Read);
            part.items.push(item);
        }
    }
    (skipped, other)
}

/// Where OPER-03 looks: the identified operator's home directory, or why it cannot.
type OperatorHome = Result<PathBuf, (&'static str, String)>;

fn operator_home(ctx: &Context) -> OperatorHome {
    let uid = ctx.operator.uid.ok_or((
        "unknown_operator",
        "the operator could not be identified; pass --operator-user".to_string(),
    ))?;
    match ctx.db.user(&uid.to_string()) {
        Lookup::Found(pw) => match pw.home {
            Some(h) if h.starts_with('/') => Ok(PathBuf::from(h)),
            _ => Err((
                "no_home",
                format!(
                    "the operator account {} has no absolute home directory",
                    pw.name
                ),
            )),
        },
        Lookup::Absent => Err((
            "unknown_operator",
            format!("operator uid {uid} has no account"),
        )),
        Lookup::Unknown(e) => Err(("lookup_failed", e)),
    }
}

/// OPER-03: the operator's home directory may not be listed, entered or written by the agent.
/// Absence is not a PASS here: a missing home is NOT CHECKED.
fn plan_oper03(pl: &mut Planner, home: &OperatorHome) -> Part {
    let mut p = Part {
        fail_hint: Some(
            " (common where home directories are created 0755; make the operator's home 0750 or 0700)",
        ),
        ..Part::default()
    };
    let home = match home {
        Ok(h) => h,
        Err((code, why)) => {
            p.pre.push(Finding::not_checked(code, why.clone()));
            return p;
        }
    };
    match pl.sys.lstat(home) {
        Err(SysError::NotFound) => p.pre.push(Finding::not_checked(
            "home_absent",
            format!("{} does not exist (root lstat)", home.display()),
        )),
        Err(e) => p.pre.push(Finding::not_checked(
            "unobservable",
            format!("{}: root lstat: {}", home.display(), e.describe()),
        )),
        Ok(_) => {
            for access in [Access::Read, Access::Exec, Access::Write] {
                let plan = pl.push(home, access);
                p.items.push(pl.mk(home, access, plan));
            }
        }
    }
    p
}

fn plan_agent(
    sys: &dyn Sys,
    opts: &Options,
    extra: &Extra,
    pw: &Pw,
    gids: &BTreeSet<u32>,
    home: &OperatorHome,
) -> AgentPlan {
    let mut pl = Planner {
        sys,
        uid: pw.uid,
        probes: Vec::new(),
    };
    let control = plan_control(&mut pl, pw);
    let group_control = plan_group_control(&mut pl, pw, gids, opts.socket.as_deref());
    let mut parts: BTreeMap<&'static str, Part> = BTreeMap::new();

    let mut p = Part::default();
    let user_sockets = USER_RUNTIME_SOCKETS
        .iter()
        .map(|s| PathBuf::from(format!("/run/user/{}/{s}", pw.uid)));
    for path in RUNTIME_SOCKETS
        .iter()
        .map(PathBuf::from)
        .chain(user_sockets)
    {
        p.items.push(pl.item(&path, Access::Write));
    }
    parts.insert(ACCT_08.id, p);

    let mut p = Part::default();
    for f in SYSLOG_FILES {
        p.items.push(pl.item(Path::new(f), Access::Read));
    }
    let (mut skipped, mut other) = (0, 0);
    for base in JOURNAL_DIRS {
        let (s, o) = plan_journals(&mut pl, &mut p, base, pw.uid);
        skipped += s;
        other += o;
    }
    if skipped > 0 {
        p.notes.push(format!(
            "{skipped} journal file(s) of {} itself not counted",
            pw.name
        ));
    }
    if other > 0 {
        p.notes.push(format!(
            "{other} other {} in journal directories (not named *.journal or *.journal~) not probed",
            entries_word(other)
        ));
    }
    parts.insert(ACCT_09.id, p);

    let mut p = Part::default();
    match sys.read_dir(Path::new(INPUT_DIR), DIR_MAX) {
        Err(SysError::NotFound) => {
            p.items
                .push(pl.mk(&PathBuf::from(INPUT_DIR), Access::Read, Plan::Absent))
        }
        Err(e) => p.pre.push(Finding::not_checked(
            "unlisted",
            format!("{INPUT_DIR}: {}", e.describe()),
        )),
        Ok(entries) => {
            let total = entries.len();
            let mut events: Vec<_> = entries
                .into_iter()
                .filter(|e| e.to_string_lossy().starts_with("event"))
                .collect();
            if total > events.len() {
                let n = total - events.len();
                p.notes.push(format!(
                    "{n} other {} in {INPUT_DIR} not probed",
                    entries_word(n)
                ));
            }
            events.sort();
            if events.is_empty() {
                p.items.push(pl.mk(
                    &PathBuf::from(format!("{INPUT_DIR}/event*")),
                    Access::Read,
                    Plan::Absent,
                ));
            }
            for e in events {
                let item = pl.item(&Path::new(INPUT_DIR).join(e), Access::Read);
                p.items.push(item);
            }
        }
    }
    parts.insert(ACCT_10.id, p);

    let mut p = Part::default();
    for d in ROOT_EXECUTED {
        p.items.push(pl.item(Path::new(d), Access::Write));
    }
    parts.insert(ACCT_11.id, p);

    parts.insert(FILE_05.id, plan_file05(&mut pl, opts));
    parts.insert(SOCK_02.id, plan_sock02(&mut pl, opts));
    parts.insert(OPER_03.id, plan_oper03(&mut pl, home));
    parts.insert(
        FILE_02.id,
        plan_present(&mut pl, &extra.ancestors, Access::Write),
    );
    parts.insert(
        UNIT_01.id,
        plan_present(&mut pl, &extra.unit_dirs, Access::Write),
    );
    parts.insert(UNIT_05.id, plan_unit05(&mut pl, &extra.main_pid));

    AgentPlan {
        control,
        group_control,
        parts,
        probes: pl.probes,
    }
}

fn entries_word(n: usize) -> &'static str {
    if n == 1 {
        "entry"
    } else {
        "entries"
    }
}

/// The data directory's files FILE-05 probes: FILE-03's files, the pending-payment store
/// included, without the ledger's lock file.
fn data_files() -> [&'static str; 5] {
    [
        zenvoy_keystore::KEYSTORE_FILE,
        zenvoy_guard::policy::POLICY_FILE,
        zenvoy_guard::ledger::LEDGER_FILE,
        zenvoy_wallet::WALLET_DB_FILE,
        crate::pending::PENDING_FILE,
    ]
}

fn plan_file05(pl: &mut Planner, opts: &Options) -> Part {
    let mut p = Part::default();
    let Some(dir) = &opts.dir else {
        p.pre.push(Finding::not_checked("no_dir", "no --dir given"));
        return p;
    };
    match pl.sys.lstat(dir) {
        Err(SysError::NotFound) => {
            p.pre.push(Finding::not_checked(
                "dir_missing",
                format!(
                    "{} does not exist (root lstat); it is not created",
                    dir.display()
                ),
            ));
            return p;
        }
        Err(e) => {
            p.pre.push(Finding::not_checked(
                "unobservable",
                format!("{}: root lstat: {}", dir.display(), e.describe()),
            ));
            return p;
        }
        Ok(m) if m.kind != Kind::Dir => {
            p.pre.push(Finding::not_checked(
                "not_a_directory",
                format!("{} is not a directory (root lstat)", dir.display()),
            ));
            return p;
        }
        Ok(_) => {}
    }
    let plan = pl.push(dir, Access::Read);
    p.items.push(pl.mk(dir, Access::Read, plan));
    // Without a keystore or a policy the directory is not shown to be the daemon's; the ledger
    // and the wallet DB may not exist before the first run (ADR-0028, decision 28), nor the
    // pending-payment store before the first start or after an operator moved it aside.
    let required = [
        zenvoy_keystore::KEYSTORE_FILE,
        zenvoy_guard::policy::POLICY_FILE,
    ];
    for name in data_files() {
        let path = dir.join(name);
        match pl.sys.lstat(&path) {
            Err(SysError::NotFound) if required.contains(&name) => {
                p.pre.push(Finding::not_checked(
                    "data_file_absent",
                    format!(
                        "{} is absent (root lstat), so {} is not shown to be the daemon's data dir",
                        path.display(),
                        dir.display()
                    ),
                ));
            }
            Err(SysError::NotFound) => {
                p.notes
                    .push(format!("{} absent (root lstat)", path.display()));
                p.items.push(pl.mk(&path, Access::Read, Plan::Absent));
            }
            Err(e) => p.items.push(pl.mk(
                &path,
                Access::Read,
                Plan::Unobservable(format!("root lstat: {}", e.describe())),
            )),
            Ok(m) => {
                let mut kinds = vec![Access::Read, Access::Write];
                if m.kind == Kind::File {
                    kinds.push(Access::OpenRead);
                }
                for access in kinds {
                    let plan = pl.push(&path, access);
                    p.items.push(pl.mk(&path, access, plan));
                }
            }
        }
    }
    p
}

fn plan_sock02(pl: &mut Planner, opts: &Options) -> Part {
    let mut p = Part::default();
    let Some(dir) = opts.socket.as_deref().and_then(Path::parent) else {
        p.pre.push(Finding::not_checked(
            "no_socket",
            "socket path unknown; pass --socket",
        ));
        return p;
    };
    match pl.sys.lstat(dir) {
        Err(SysError::NotFound) => p.pre.push(Finding::not_checked(
            "socket_dir_missing",
            format!(
                "{} does not exist (root lstat); with the systemd unit it exists only while the daemon runs",
                dir.display()
            ),
        )),
        Err(e) => p.pre.push(Finding::not_checked(
            "unobservable",
            format!("{}: root lstat: {}", dir.display(), e.describe()),
        )),
        Ok(m) if m.kind != Kind::Dir => p.pre.push(Finding::not_checked(
            "not_a_directory",
            format!("{} is not a directory (root lstat)", dir.display()),
        )),
        Ok(_) => {
            let plan = pl.push(dir, Access::Write);
            p.items.push(pl.mk(dir, Access::Write, plan));
        }
    }
    p
}

/// Probes `access` on paths the root side saw. Here a path root no longer finds is not counted
/// as absent: the caller handed over paths that existed, so a vanished one is NOT CHECKED.
fn plan_present(pl: &mut Planner, targets: &Targets, access: Access) -> Part {
    let mut p = Part::default();
    match targets {
        Err((code, why)) => p.pre.push(Finding::not_checked(code, why.clone())),
        Ok(paths) => {
            for path in paths {
                match pl.sys.lstat(path) {
                    Err(SysError::NotFound) => p.pre.push(Finding::not_checked(
                        "vanished",
                        format!("{} no longer exists (root lstat)", path.display()),
                    )),
                    Err(e) => p.pre.push(Finding::not_checked(
                        "unobservable",
                        format!("{}: root lstat: {}", path.display(), e.describe()),
                    )),
                    Ok(_) => {
                        let plan = pl.push(path, access);
                        p.items.push(pl.mk(path, access, plan));
                    }
                }
            }
        }
    }
    p
}

/// UNIT-05: the daemon's environment, memory and descriptor list, the resources the attack demo
/// probes. Read and open for `environ` and `mem`, list for `fd`.
fn plan_unit05(pl: &mut Planner, pid: &Result<u32, (&'static str, String)>) -> Part {
    let pid = match pid {
        Ok(p) => *p,
        Err((code, why)) => {
            return Part {
                pre: vec![Finding::not_checked(code, why.clone())],
                ..Part::default()
            }
        }
    };
    let mut paths = Vec::new();
    for (name, access) in [
        ("environ", Access::Read),
        ("environ", Access::OpenRead),
        ("mem", Access::Read),
        ("mem", Access::OpenRead),
        ("fd", Access::Read),
    ] {
        paths.push((PathBuf::from(format!("/proc/{pid}/{name}")), access));
    }
    let mut p = Part::default();
    for (path, access) in paths {
        let one = plan_present(pl, &Ok(vec![path]), access);
        p.items.extend(one.items);
        p.pre.extend(one.pre);
    }
    p
}

/// Every probe check gets the same finding.
fn all(findings: &mut BTreeMap<&'static str, Vec<Finding>>, f: &Finding) {
    for def in PROBED.iter().chain(PROBE_HALF) {
        findings.entry(def.id).or_default().push(f.clone());
    }
}

fn probe_agent(
    ctx: &Context,
    opts: &Options,
    extra: &Extra,
    pw: &Pw,
    home: &OperatorHome,
    findings: &mut BTreeMap<&'static str, Vec<Finding>>,
) {
    if pw.uid == 0 || pw.gid == 0 {
        all(
            findings,
            &Finding::not_checked(
                "target_root",
                format!("{} has uid or gid 0; no probe is run as root", pw.name),
            ),
        );
        return;
    }
    let gids = match ctx.db.gids_of(pw) {
        Ok(g) => g,
        Err(e) => {
            all(findings, &Finding::not_checked("groups_unknown", e));
            return;
        }
    };
    let plan = plan_agent(ctx.sys, opts, extra, pw, &gids, home);
    let Some((control_path, control_i)) = plan.control.clone() else {
        all(
            findings,
            &Finding::not_checked(
                "no_positive_control",
                format!(
                    "no directory owned by {} with the owner search bit was found (home directory, /run/user/{}), so no probe answer can be trusted",
                    pw.name, pw.uid
                ),
            ),
        );
        return;
    };
    let target = Target {
        uid: pw.uid,
        gid: pw.gid,
        groups: gids.iter().copied().collect(),
    };
    let answers = match ctx.sys.probe_as(&target, &plan.probes) {
        Ok(a) => a,
        Err(e) => {
            all(
                findings,
                &Finding::not_checked("probe_failed", format!("{}: {e}", pw.name)),
            );
            return;
        }
    };
    let control = answers.get(control_i);
    if control != Some(&Answer::Allowed) {
        all(
            findings,
            &Finding::not_checked(
                "control_denied",
                format!(
                    "positive control: {} searching its own directory {} gave {}, so no probe answer is used",
                    pw.name,
                    control_path.display(),
                    answer_text(control)
                ),
            ),
        );
        return;
    }
    let mut mine: BTreeMap<&'static str, Vec<Finding>> = BTreeMap::new();
    mine.entry(PROBE_01.id).or_default().push(Finding::pass(
        "control_allowed",
        format!(
            "{} was allowed to search its own directory {}",
            pw.name,
            control_path.display()
        ),
    ));
    let mut withdraw = None;
    match &plan.group_control {
        Err((code, why)) => mine
            .entry(PROBE_02.id)
            .or_default()
            .push(Finding::not_checked(code, why.clone())),
        Ok(items) => {
            let mut ok = Vec::new();
            let mut bad = Vec::new();
            for (it, gid) in items {
                let a = match it.plan {
                    Plan::Probe(i) => answers.get(i),
                    _ => None,
                };
                let line = format!(
                    "{} {} through supplementary gid {gid}",
                    it.access.verb(),
                    it.path.display(),
                );
                if a == Some(&Answer::Allowed) {
                    ok.push(line);
                } else {
                    bad.push(format!("{line}: {}", answer_text(a)));
                }
            }
            if bad.is_empty() {
                mine.entry(PROBE_02.id).or_default().push(Finding::pass(
                    "group_control_allowed",
                    format!("{} was allowed to {}", pw.name, ok.join(", ")),
                ));
            } else {
                let why = format!(
                    "supplementary-group control: {} was not allowed to {}",
                    pw.name,
                    bad.join(", ")
                );
                mine.entry(PROBE_02.id)
                    .or_default()
                    .push(Finding::not_checked("group_control_denied", why.clone()));
                withdraw = Some(why);
            }
        }
    }
    for (id, part) in &plan.parts {
        mine.entry(id)
            .or_default()
            .extend(judge(&pw.name, part, &answers));
    }
    for (id, fs) in mine {
        for f in fs {
            let f = match (&withdraw, f.status, id) {
                (Some(why), super::Status::Pass, id) if id != PROBE_01.id => Finding::not_checked(
                    "group_control_denied",
                    format!("{why}; withdrawn: {}", f.reason),
                ),
                _ => f,
            };
            findings.entry(id).or_default().push(f);
        }
    }
}

/// The probe checks, plus the probe-half findings of FILE-02 and UNIT-01 (by check ID).
pub fn checks(
    ctx: &Context,
    opts: &Options,
    host_view: bool,
    extra: &Extra,
) -> (Vec<Check>, BTreeMap<&'static str, Vec<Finding>>) {
    let mut findings: BTreeMap<&'static str, Vec<Finding>> = BTreeMap::new();
    let mut agents = Vec::new();
    for a in &ctx.agents {
        match &a.lookup {
            Lookup::Found(p) => agents.push(p),
            Lookup::Absent => all(
                &mut findings,
                &Finding::not_checked(
                    "unknown_agent",
                    format!("account {} does not exist", a.name),
                ),
            ),
            Lookup::Unknown(e) => all(
                &mut findings,
                &Finding::not_checked("lookup_failed", e.clone()),
            ),
        }
    }
    if !host_view {
        all(
            &mut findings,
            &Finding::not_checked(
                "precondition_plat02",
                "PLAT-02 not observed; no probe was run",
            ),
        );
    } else if ctx.sys.euid() != 0 {
        all(
            &mut findings,
            &Finding::not_checked("needs_root", "probing as an agent account needs root"),
        );
    } else if let Err(e) = probe::precondition(ctx.sys) {
        // The system precondition, read before any child is created; `probe::run_child` reads it
        // again (ADR-0028, decision 24).
        all(
            &mut findings,
            &Finding::not_checked(probe::PRECONDITION_CODE, e),
        );
    } else {
        let home = operator_home(ctx);
        for pw in agents {
            probe_agent(ctx, opts, extra, pw, &home, &mut findings);
        }
    }
    let mut out: Vec<Check> = PROBED
        .iter()
        .map(|def| {
            combine(
                def,
                findings.get(def.id).map(Vec::as_slice).unwrap_or(&[]),
                (
                    "no_agent",
                    "no agent account known; pass --agent-user or --agents-group",
                ),
            )
        })
        .collect();
    out.push(Check::new(&OPER_04).not_checked(
        "not_built",
        "not built in this version (#34); exit 0 needs --allowed-not-checked OPER-04",
    ));
    let mut halves = BTreeMap::new();
    for def in PROBE_HALF {
        let mut fs = findings.remove(def.id).unwrap_or_default();
        if fs.is_empty() {
            fs.push(Finding::not_checked(
                "no_agent",
                "no agent account known; pass --agent-user or --agents-group",
            ));
        }
        halves.insert(def.id, fs);
    }
    (out, halves)
}

#[cfg(test)]
mod tests;
