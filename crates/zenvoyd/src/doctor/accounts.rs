//! Accounts: AGNT-01, ACCT-01..07, ACCT-12 (ADR-0023, ADR-0028).
//!
//! Account data comes from two sources: NSS through `getent` and `id` (run by absolute path
//! only after the consumed-path trust walk passes for the tool), and the local `/etc/passwd`
//! and `/etc/group` files. The files stand in for a tool only when the tool does not exist and
//! `nsswitch.conf` names exactly `files` for both databases; an untrusted or failing tool is
//! never replaced.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};

use super::{
    combine,
    operator::{self, Operator},
    platform::{ns_id, INIT_USER_NS},
    sys::{Kind, Sys, SysError},
    trust::{walk_consumed, Walk},
    Check, Finding, Options, ACCT_01, ACCT_02, ACCT_03, ACCT_04, ACCT_05, ACCT_06, ACCT_07,
    ACCT_12, AGNT_01,
};

/// Groups the agent must not be in (shared with the demo scripts).
const LISTED_GROUPS: &str = include_str!("../../tests/fixtures/isolation/groups.txt");

pub const GETENT: &str = "/usr/bin/getent";
pub const ID: &str = "/usr/bin/id";

const TOOL_TIMEOUT: Duration = Duration::from_secs(10);
const TOOL_MAX: usize = 1024 * 1024;
const FILE_MAX: usize = 4 * 1024 * 1024;
const DIR_MAX: usize = 4096;
const PROC_MAX: usize = 1 << 20;

/// `nsswitch.conf` sources that read only local data.
const LOCAL_SOURCES: &[&str] = &["files", "systemd"];

pub fn listed_groups() -> impl Iterator<Item = &'static str> {
    LISTED_GROUPS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pw {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// The home directory field, when the entry has one.
    pub home: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gr {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// The uid an account key in digits names (`User=998`, `--service-user 998`), or `None` for a
/// name. Only a uid's canonical digits count: `+998`, `0998` and ` 998` stay names, as does a
/// number past `u32`.
pub fn uid_key(key: &str) -> Option<u32> {
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|uid| uid.to_string() == key)
}

pub fn parse_passwd(text: &str) -> Vec<Pw> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 4 || f[0].is_empty() || f[0].starts_with(['+', '-']) {
                return None;
            }
            Some(Pw {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f.get(5).filter(|h| !h.is_empty()).map(|h| h.to_string()),
            })
        })
        .collect()
}

pub fn parse_group(text: &str) -> Vec<Gr> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 3 || f[0].is_empty() || f[0].starts_with(['+', '-']) {
                return None;
            }
            Some(Gr {
                name: f[0].to_string(),
                gid: f[2].parse().ok()?,
                members: f
                    .get(3)
                    .map(|m| {
                        m.split(',')
                            .map(str::trim)
                            .filter(|m| !m.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Sources of one `nsswitch.conf` database (`[...]` actions dropped), or None when the line
/// is absent or appears more than once (which line the C library uses is not assumed).
pub fn nss_sources(conf: &str, db: &str) -> Option<Vec<String>> {
    let mut found = conf.lines().filter_map(|line| {
        let line = line.split('#').next().unwrap_or("");
        let (name, rest) = line.split_once(':')?;
        if name.trim() != db {
            return None;
        }
        Some(
            rest.split_whitespace()
                .filter(|t| !t.starts_with('[') && !t.ends_with(']'))
                .map(String::from)
                .collect::<Vec<String>>(),
        )
    });
    let first = found.next()?;
    match found.next() {
        Some(_) => None,
        None => Some(first),
    }
}

/// Whether a tool can be used, and if not, why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tool {
    /// The path, walked as consumed, is root-controlled at every step.
    Trusted(PathBuf),
    /// The tool does not exist (seen by `lstat`).
    Missing(String),
    /// Not root-controlled, or the walk could not be completed: never run, never replaced.
    Untrusted(String),
}

impl Tool {
    pub fn describe(&self) -> String {
        match self {
            Tool::Trusted(p) => format!("{}: trusted (root-controlled at every step)", p.display()),
            Tool::Missing(e) | Tool::Untrusted(e) => format!("not used: {e}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    Found(T),
    Absent,
    /// Could not be determined; the reason says why.
    Unknown(String),
}

impl<T> Lookup<T> {
    pub fn found(&self) -> Option<&T> {
        match self {
            Lookup::Found(t) => Some(t),
            _ => None,
        }
    }
}

/// Lazily answered account queries over NSS and the local files.
pub struct AccountDb<'a> {
    sys: &'a dyn Sys,
    passwd: Result<Vec<Pw>, String>,
    group: Result<Vec<Gr>, String>,
    pub nss_passwd: Option<Vec<String>>,
    pub nss_group: Option<Vec<String>>,
    pub nss_initgroups: Option<Vec<String>>,
    nsswitch: Result<(), String>,
    pub getent: Tool,
    pub id: Tool,
}

fn read_text(sys: &dyn Sys, path: &str, max: usize) -> Result<String, String> {
    sys.read_file(Path::new(path), max)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| format!("{path}: {}", e.describe()))
}

/// The doctor's own tools: a tool is used only if its path, as consumed, is
/// root-controlled at every step.
pub fn trusted_tool(sys: &dyn Sys, path: &str) -> Tool {
    match walk_consumed(sys, Path::new(path)) {
        Walk::Trusted => Tool::Trusted(PathBuf::from(path)),
        Walk::Missing(e) => Tool::Missing(e),
        w => Tool::Untrusted(format!("{path}: {}", w.describe())),
    }
}

fn exactly_files(sources: &Option<Vec<String>>) -> bool {
    matches!(sources, Some(s) if s.len() == 1 && s[0] == "files")
}

fn all_local(sources: &Option<Vec<String>>) -> bool {
    matches!(sources, Some(s) if !s.is_empty() && s.iter().all(|x| LOCAL_SOURCES.contains(&x.as_str())))
}

impl<'a> AccountDb<'a> {
    pub fn load(sys: &'a dyn Sys) -> AccountDb<'a> {
        let conf = read_text(sys, "/etc/nsswitch.conf", 64 * 1024);
        let (nss_passwd, nss_group, nss_initgroups) = match &conf {
            Ok(c) => (
                nss_sources(c, "passwd"),
                nss_sources(c, "group"),
                nss_sources(c, "initgroups"),
            ),
            Err(_) => (None, None, None),
        };
        // An initgroups line changes where group lists come from; it is accepted only when it
        // agrees with the group line.
        let nss_group = match (&conf, &nss_initgroups) {
            (Ok(c), None)
                if c.lines().any(|l| {
                    l.split('#')
                        .next()
                        .unwrap_or("")
                        .trim_start()
                        .starts_with("initgroups")
                }) =>
            {
                None
            }
            (_, Some(i)) if Some(i) != nss_group.as_ref() => None,
            _ => nss_group,
        };
        AccountDb {
            sys,
            passwd: read_text(sys, "/etc/passwd", FILE_MAX).map(|t| parse_passwd(&t)),
            group: read_text(sys, "/etc/group", FILE_MAX).map(|t| parse_group(&t)),
            nss_passwd,
            nss_group,
            nss_initgroups,
            nsswitch: conf.map(|_| ()),
            getent: trusted_tool(sys, GETENT),
            id: trusted_tool(sys, ID),
        }
    }

    pub fn passwd_local_only(&self) -> bool {
        all_local(&self.nss_passwd)
    }

    pub fn group_local_only(&self) -> bool {
        all_local(&self.nss_group)
    }

    /// The local files may stand in for a tool only when the tool does not exist and both
    /// databases name exactly `files`. An untrusted tool, or one that failed, is never replaced.
    fn files_stand_in(&self, tool: &Tool) -> bool {
        matches!(tool, Tool::Missing(_))
            && exactly_files(&self.nss_passwd)
            && exactly_files(&self.nss_group)
    }

    /// Fact lines naming each tool and whether it was used.
    pub fn tool_facts(&self) -> Vec<(String, String)> {
        vec![
            (format!("tool {GETENT}"), self.getent.describe()),
            (format!("tool {ID}"), self.id.describe()),
        ]
    }

    fn tool_path<'t>(tool: &'t Tool, name: &str) -> Result<&'t Path, String> {
        match tool {
            Tool::Trusted(p) => Ok(p),
            Tool::Missing(e) | Tool::Untrusted(e) => Err(format!("{name} not used: {e}")),
        }
    }

    /// AGNT-01's observation: Ok(sources) when both databases are local only.
    pub fn sources_summary(&self) -> Result<String, String> {
        if let Err(e) = &self.nsswitch {
            return Err(e.clone());
        }
        let show = |s: &Option<Vec<String>>| {
            s.as_ref()
                .map_or_else(|| "(no line)".to_string(), |v| v.join(" "))
        };
        let mut text = format!(
            "passwd: {}; group: {}",
            show(&self.nss_passwd),
            show(&self.nss_group)
        );
        if let Some(i) = &self.nss_initgroups {
            text.push_str(&format!("; initgroups: {}", i.join(" ")));
        }
        if self.passwd_local_only() && self.group_local_only() {
            Ok(text)
        } else {
            Err(format!(
                "nsswitch.conf names sources other than files/systemd or no source ({text})"
            ))
        }
    }

    fn getent(&self, db: &str, key: Option<&str>) -> Result<Option<String>, String> {
        let tool = Self::tool_path(&self.getent, "getent")?;
        let mut args = vec![db];
        if let Some(k) = key {
            args.push("--");
            args.push(k);
        }
        let out = self
            .sys
            .run(tool, &args, TOOL_MAX, TOOL_TIMEOUT)
            .map_err(|e| format!("getent {db}: {}", e.describe()))?;
        match out.code {
            Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned())),
            Some(2) if key.is_some() => Ok(None),
            other => Err(format!("getent {db}: unexpected exit {other:?}")),
        }
    }

    /// One answer from NSS and the local file. `local`: the database names only local sources.
    /// A remote source that is down answers "not found" like an absent entry (getent exits 2
    /// either way), so with a non-local source "not found" is unknown, never absent.
    fn combine<T: Clone + PartialEq>(
        nss: Result<Option<T>, String>,
        file: Result<Option<T>, String>,
        stand_in: bool,
        local: bool,
        what: &str,
    ) -> Lookup<T> {
        match (nss, file) {
            (Ok(Some(n)), Ok(Some(f))) if n != f => {
                Lookup::Unknown(format!("{what}: NSS and the local file disagree"))
            }
            (Ok(Some(n)), _) => Lookup::Found(n),
            (Ok(None), Ok(Some(_))) => {
                Lookup::Unknown(format!("{what}: in the local file but not returned by NSS"))
            }
            (Ok(None), _) if local => Lookup::Absent,
            (Ok(None), _) => Lookup::Unknown(format!(
                "{what}: not found, and nsswitch.conf names a non-local source (or no usable line), where a source that is down also answers not found"
            )),
            (Err(_), Ok(f)) if stand_in => f.map_or(Lookup::Absent, Lookup::Found),
            (Err(e), _) => Lookup::Unknown(format!("{what}: {e}")),
        }
    }

    /// A user by name or numeric uid. A key in digits, when one account carries it as its uid
    /// (the lookup's answer, or an entry of the list of accounts) and a listed account carries
    /// it as its name with another uid, names two accounts, whichever of them the lookup
    /// answered: the programs that read such a word do not agree on which one it is, so it is
    /// not answered.
    pub fn user(&self, key: &str) -> Lookup<Pw> {
        let found = self.user_by_key(key);
        let answered = match &found {
            Lookup::Found(p) if key.bytes().all(|b| b.is_ascii_digit()) => {
                (p.uid.to_string() == key).then(|| p.name.clone())
            }
            _ => return found,
        };
        let all = match self.all_users() {
            Ok(all) => all,
            Err(e) => return Lookup::Unknown(format!("account {key}: {e}")),
        };
        let by_uid = answered.or_else(|| {
            all.iter()
                .find(|p| p.uid.to_string() == key)
                .map(|p| p.name.clone())
        });
        let by_name = all
            .iter()
            .find(|p| p.name == key && p.uid.to_string() != key);
        match (by_uid, by_name) {
            (Some(u), Some(n)) => Lookup::Unknown(format!(
                "account {key}: it is the uid of the account {u} and the name of an account with uid {}",
                n.uid
            )),
            _ => found,
        }
    }

    /// The first account a key matches, by name or by uid.
    fn user_by_key(&self, key: &str) -> Lookup<Pw> {
        // A success answer must contain the entry asked for; an empty one is not an answer.
        let nss = self.getent("passwd", Some(key)).and_then(|o| match o {
            None => Ok(None),
            Some(t) => parse_passwd(&t)
                .into_iter()
                .find(|p| p.name == key || p.uid.to_string() == key)
                .map(Some)
                .ok_or_else(|| format!("getent passwd {key}: success without the entry")),
        });
        let file = self.passwd.clone().map(|all| {
            all.into_iter()
                .find(|p| p.name == key || p.uid.to_string() == key)
        });
        Self::combine(
            nss,
            file,
            self.files_stand_in(&self.getent),
            self.passwd_local_only(),
            &format!("account {key}"),
        )
    }

    /// The account of `uid`, looked up by its digits, and refused unless the answer carries
    /// that uid (#240, ADR-0028): a lookup by digits may also match an account so named, and
    /// a check that reports on an identified uid must not report on another account.
    pub fn user_by_uid(&self, uid: u32) -> Lookup<Pw> {
        match self.user_by_key(&uid.to_string()) {
            Lookup::Found(pw) if pw.uid != uid => Lookup::Unknown(format!(
                "the lookup of uid {uid} answered the account {} with uid {}",
                pw.name, pw.uid
            )),
            other => other,
        }
    }

    /// The account a unit's `User=` or `--service-user` names: a key made only of digits is a
    /// uid, as systemd reads `User=` ("a single user or group name, or a numeric ID",
    /// systemd.exec(5)), and goes through [`Self::user_by_uid`]; any other key is a name (#240,
    /// ADR-0028 decision 68).
    pub fn service_user(&self, key: &str) -> Lookup<Pw> {
        match uid_key(key) {
            Some(uid) => self.user_by_uid(uid),
            None => self.user(key),
        }
    }

    /// The group a unit's `Group=` names: a key that is a gid's canonical digits is that gid,
    /// as systemd reads it, and the answer must carry it; any other key is a name.
    pub fn service_group(&self, key: &str) -> Lookup<Gr> {
        match uid_key(key) {
            Some(gid) => match self.group_by_key(key) {
                Lookup::Found(gr) if gr.gid != gid => Lookup::Unknown(format!(
                    "the lookup of gid {gid} answered the group {} with gid {}",
                    gr.name, gr.gid
                )),
                other => other,
            },
            None => self.group(key),
        }
    }

    /// A group by name or numeric gid. Members are the union of both sources' lists. A key in
    /// digits that names two groups (the gid of one, the name of another) is not answered,
    /// whichever of them the lookup answered, as in [`Self::user`].
    pub fn group(&self, key: &str) -> Lookup<Gr> {
        let found = self.group_by_key(key);
        let answered = match &found {
            Lookup::Found(g) if key.bytes().all(|b| b.is_ascii_digit()) => {
                (g.gid.to_string() == key).then(|| g.name.clone())
            }
            _ => return found,
        };
        let all = match self.all_groups() {
            Ok(all) => all,
            Err(e) => return Lookup::Unknown(format!("group {key}: {e}")),
        };
        let by_gid = answered.or_else(|| {
            all.iter()
                .find(|g| g.gid.to_string() == key)
                .map(|g| g.name.clone())
        });
        let by_name = all
            .iter()
            .find(|g| g.name == key && g.gid.to_string() != key);
        match (by_gid, by_name) {
            (Some(i), Some(n)) => Lookup::Unknown(format!(
                "group {key}: it is the gid of the group {i} and the name of a group with gid {}",
                n.gid
            )),
            _ => found,
        }
    }

    /// The first group a key matches, by name or by gid.
    fn group_by_key(&self, key: &str) -> Lookup<Gr> {
        let nss = self.getent("group", Some(key)).and_then(|o| match o {
            None => Ok(None),
            Some(t) => parse_group(&t)
                .into_iter()
                .find(|g| g.name == key || g.gid.to_string() == key)
                .map(Some)
                .ok_or_else(|| format!("getent group {key}: success without the entry")),
        });
        let file = self.group.clone().map(|all| {
            all.into_iter()
                .find(|g| g.name == key || g.gid.to_string() == key)
        });
        let strip = |g: &Option<Gr>| g.as_ref().map(|g| (g.name.clone(), g.gid));
        let (n_id, f_id) = (
            nss.as_ref().map(strip).map_err(Clone::clone),
            file.as_ref().map(strip).map_err(Clone::clone),
        );
        match Self::combine(
            n_id,
            f_id,
            self.files_stand_in(&self.getent),
            self.group_local_only(),
            &format!("group {key}"),
        ) {
            Lookup::Found((name, gid)) => {
                let mut members = BTreeSet::new();
                for g in [nss.ok().flatten(), file.ok().flatten()]
                    .into_iter()
                    .flatten()
                {
                    members.extend(g.members);
                }
                Lookup::Found(Gr {
                    name,
                    gid,
                    members: members.into_iter().collect(),
                })
            }
            Lookup::Absent => Lookup::Absent,
            Lookup::Unknown(e) => Lookup::Unknown(e),
        }
    }

    /// Every gid of an account: primary, NSS (`id -G`) and the local group file.
    pub fn gids_of(&self, pw: &Pw) -> Result<BTreeSet<u32>, String> {
        let mut gids = BTreeSet::from([pw.gid]);
        let nss = Self::tool_path(&self.id, "id").and_then(|tool| {
            let out = self
                .sys
                .run(tool, &["-G", "--", &pw.name], TOOL_MAX, TOOL_TIMEOUT)
                .map_err(|e| format!("id -G {}: {}", pw.name, e.describe()))?;
            if out.code != Some(0) {
                return Err(format!("id -G {}: exit {:?}", pw.name, out.code));
            }
            let gids = String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .map(|g| {
                    g.parse::<u32>()
                        .map_err(|_| format!("id -G {}: unparseable output", pw.name))
                })
                .collect::<Result<Vec<u32>, String>>()?;
            // `id -G` always lists at least the primary group; anything else is not an answer.
            if !gids.contains(&pw.gid) {
                return Err(format!(
                    "id -G {}: answer without the primary group",
                    pw.name
                ));
            }
            Ok(gids)
        });
        let file: Result<Vec<u32>, String> = self.group.clone().map(|all| {
            all.into_iter()
                .filter(|g| g.members.contains(&pw.name))
                .map(|g| g.gid)
                .collect()
        });
        match (nss, file) {
            (Ok(n), f) => {
                gids.extend(n);
                if let Ok(f) = f {
                    gids.extend(f);
                }
            }
            (Err(_), Ok(f)) if self.files_stand_in(&self.id) => gids.extend(f),
            (Err(e), _) => return Err(e),
        }
        Ok(gids)
    }

    /// Every account entry, from the NSS enumeration and from the local file: both when both
    /// answer, the file alone only where it may stand in for the tool.
    fn all_users(&self) -> Result<Vec<Pw>, String> {
        match self.getent("passwd", None) {
            Ok(Some(t)) => {
                let mut all = parse_passwd(&t);
                if all.is_empty() {
                    return Err("getent passwd: success with no entry".into());
                }
                if let Ok(f) = &self.passwd {
                    all.extend(f.iter().cloned());
                }
                Ok(all)
            }
            Ok(None) => Ok(Vec::new()),
            Err(e) => match &self.passwd {
                Ok(f) if self.files_stand_in(&self.getent) => Ok(f.clone()),
                _ => Err(e),
            },
        }
    }

    /// Every group entry, from the same sources and under the same rule as [`Self::all_users`].
    pub fn all_groups(&self) -> Result<Vec<Gr>, String> {
        match self.getent("group", None) {
            Ok(Some(t)) => {
                let mut all = parse_group(&t);
                if all.is_empty() {
                    return Err("getent group: success with no entry".into());
                }
                if let Ok(f) = &self.group {
                    all.extend(f.iter().cloned());
                }
                Ok(all)
            }
            Ok(None) => Ok(Vec::new()),
            Err(e) => match &self.group {
                Ok(f) if self.files_stand_in(&self.getent) => Ok(f.clone()),
                _ => Err(e),
            },
        }
    }

    /// Accounts whose primary group is `gid` (NSS enumeration and the local file).
    pub fn primary_members(&self, gid: u32) -> Result<Vec<String>, String> {
        let names: BTreeSet<String> = self
            .all_users()?
            .into_iter()
            .filter(|p| p.gid == gid)
            .map(|p| p.name)
            .collect();
        Ok(names.into_iter().collect())
    }

    /// Every account that carries `uid` (NSS enumeration and the local file), each entry once.
    /// Two accounts may share a uid; the caller gets all of them. `pw` is an account the caller
    /// already knows to carry it: a list without `pw` is not the whole set and is an error.
    pub fn accounts_of_uid(&self, uid: u32, pw: &Pw) -> Result<Vec<Pw>, String> {
        match self.known_accounts_of_uid(uid, pw) {
            (all, None) => Ok(all),
            (_, Some(e)) => Err(e),
        }
    }

    /// The accounts of `uid` that are known, `pw` and every listed one, each entry once, and why
    /// they may not be the whole set. For a caller that reports on what it did see.
    pub fn known_accounts_of_uid(&self, uid: u32, pw: &Pw) -> (Vec<Pw>, Option<String>) {
        let all = match self.all_users() {
            Ok(all) => all,
            Err(e) => return (vec![pw.clone()], Some(e)),
        };
        let mut found: Vec<Pw> = Vec::new();
        for p in all {
            if p.uid == uid && !found.contains(&p) {
                found.push(p);
            }
        }
        if found.contains(pw) {
            return (found, None);
        }
        found.push(pw.clone());
        let e = format!(
            "the list of accounts does not carry the account {} (uid {uid})",
            pw.name
        );
        (found, Some(e))
    }

    /// Group name for a gid, or the number when it has none.
    pub fn group_name(&self, gid: u32) -> String {
        match self.group_by_key(&gid.to_string()) {
            Lookup::Found(g) => g.name,
            _ => gid.to_string(),
        }
    }
}

pub struct Agent {
    pub name: String,
    pub lookup: Lookup<Pw>,
}

/// The agent set holds every account that carries an agent's uid, not only the accounts named
/// or listed in the agents group: the kernel knows a process by its uid, and each account of
/// that uid has its own groups and rules (ADR-0028 decision 70). Returns the entries to add to
/// `agents`: each listed account that is not one of the resolved agents, as the list gave it
/// (it is not looked up again by name: a name may be another account's uid in digits). When
/// the accounts of an agent's uid cannot be listed, or the list does not carry that agent's
/// own account, the entry added is an unresolved one.
fn same_uid_agents(db: &AccountDb, agents: &[Agent]) -> Vec<Agent> {
    let known: Vec<&Pw> = agents.iter().filter_map(|a| a.lookup.found()).collect();
    let mut added: Vec<Agent> = Vec::new();
    for pw in &known {
        match db.accounts_of_uid(pw.uid, pw) {
            Err(e) => {
                let unknown = Lookup::Unknown(e);
                if !added.iter().any(|a| a.lookup == unknown) {
                    added.push(Agent {
                        name: format!("uid {}", pw.uid),
                        lookup: unknown,
                    });
                }
            }
            Ok(all) => {
                for p in all {
                    if !known.contains(&&p) && !added.iter().any(|a| a.lookup.found() == Some(&p)) {
                        added.push(Agent {
                            name: p.name.clone(),
                            lookup: Lookup::Found(p),
                        });
                    }
                }
            }
        }
    }
    added
}

pub struct Service {
    pub lookup: Lookup<Pw>,
    pub source: String,
    /// Taken from the data dir's owner (no `--service-user`, no unit `User=`): comparing an
    /// owner in the data dir with it compares the directory with itself.
    pub from_dir_owner: bool,
}

/// Everything the account and operator checks need, looked up once.
pub struct Context<'a> {
    pub sys: &'a dyn Sys,
    pub db: AccountDb<'a>,
    pub agents: Vec<Agent>,
    /// Why the agent set may be incomplete (group members could not be listed).
    pub agents_incomplete: Option<String>,
    pub agents_group: Option<(String, Lookup<Gr>)>,
    pub service: Option<Service>,
    pub operator: Operator,
}

impl<'a> Context<'a> {
    pub fn load(sys: &'a dyn Sys, opts: &Options) -> Context<'a> {
        let db = AccountDb::load(sys);
        let mut names: BTreeSet<String> = opts.agent_users.iter().cloned().collect();
        let mut incomplete = None;
        let agents_group = opts.agents_group.as_ref().map(|g| {
            let lookup = db.group(g);
            match &lookup {
                Lookup::Found(gr) => {
                    names.extend(gr.members.iter().cloned());
                    // A gid may have more than one group entry; the members of each hold it.
                    match db.all_groups() {
                        Ok(all) => names.extend(
                            all.into_iter()
                                .filter(|g| g.gid == gr.gid)
                                .flat_map(|g| g.members),
                        ),
                        Err(e) => incomplete = Some(e),
                    }
                    match db.primary_members(gr.gid) {
                        Ok(m) => names.extend(m),
                        Err(e) => incomplete = Some(e),
                    }
                }
                Lookup::Absent => incomplete = Some(format!("agents group {g} does not exist")),
                Lookup::Unknown(e) => incomplete = Some(e.clone()),
            }
            (g.clone(), lookup)
        });
        let mut agents: Vec<Agent> = names
            .into_iter()
            .map(|name| Agent {
                lookup: db.user(&name),
                name,
            })
            .collect();
        agents.extend(same_uid_agents(&db, &agents));
        let service = if let Some(s) = &opts.service_user {
            Some(Service {
                lookup: db.service_user(s),
                source: opts
                    .service_source
                    .clone()
                    .unwrap_or_else(|| "--service-user".into()),
                from_dir_owner: false,
            })
        } else if let Some(dir) = &opts.dir {
            match sys.lstat(dir) {
                Ok(m) if m.kind == Kind::Dir => Some(Service {
                    lookup: db.user_by_uid(m.uid),
                    source: format!("owner of {}", dir.display()),
                    from_dir_owner: true,
                }),
                _ => None,
            }
        } else {
            None
        };
        let operator = operator::identify(sys, &db, opts.operator_user.as_deref());
        Context {
            sys,
            db,
            agents,
            agents_incomplete: incomplete,
            agents_group,
            service,
            operator,
        }
    }

    pub fn service_pw(&self) -> Option<&Pw> {
        self.service.as_ref().and_then(|s| s.lookup.found())
    }

    pub fn agents_gid(&self) -> Option<u32> {
        self.agents_group
            .as_ref()
            .and_then(|(_, l)| l.found())
            .map(|g| g.gid)
    }

    pub fn same_account(&self) -> bool {
        match self.service_pw() {
            Some(s) => self
                .agents
                .iter()
                .any(|a| a.lookup.found().is_some_and(|p| p.uid == s.uid)),
            None => false,
        }
    }

    pub fn facts(&self) -> Vec<(String, String)> {
        let mut f = Vec::new();
        f.push((
            "agents".into(),
            if self.agents.is_empty() {
                "none known".into()
            } else {
                self.agents
                    .iter()
                    .map(|a| a.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ));
        f.push((
            "agents group".into(),
            self.agents_group
                .as_ref()
                .map_or_else(|| "not given".to_string(), |(g, _)| g.clone()),
        ));
        f.push((
            "service account".into(),
            match &self.service {
                Some(s) => match &s.lookup {
                    Lookup::Found(p) => format!("{} (uid {}, from {})", p.name, p.uid, s.source),
                    Lookup::Absent => format!("unknown account (from {})", s.source),
                    Lookup::Unknown(e) => format!("not determined: {e}"),
                },
                None => "not identified (pass --service-user or --dir)".into(),
            },
        ));
        f.push(("operator source".into(), self.operator.source_name()));
        f.extend(self.db.tool_facts());
        f
    }

    /// Resolved agent accounts; findings for agents that could not be resolved.
    fn resolved(&self) -> (Vec<&Pw>, Vec<Finding>) {
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        for a in &self.agents {
            match &a.lookup {
                Lookup::Found(p) => ok.push(p),
                Lookup::Absent => bad.push(Finding::not_checked(
                    "unknown_agent",
                    format!("account {} does not exist", a.name),
                )),
                Lookup::Unknown(e) => bad.push(Finding::not_checked("lookup_failed", e.clone())),
            }
        }
        (ok, bad)
    }
}

const NO_AGENT: (&str, &str) = (
    "no_agent",
    "no agent account known; pass --agent-user or --agents-group",
);

pub fn checks(ctx: &Context) -> Vec<Check> {
    vec![
        agnt01(ctx),
        acct01(ctx),
        acct02(ctx),
        acct03(ctx),
        acct04(ctx),
        acct05(ctx),
        acct06(ctx),
        acct07(ctx),
        acct12(ctx),
    ]
}

fn agnt01(ctx: &Context) -> Check {
    let check = Check::new(&AGNT_01);
    match ctx.db.sources_summary() {
        Err(e) => check.not_checked("non_local_sources", e),
        Ok(s) => match (&ctx.agents_group, &ctx.agents_incomplete) {
            (None, _) => check.not_checked(
                "no_agents_group",
                format!(
                    "no --agents-group given, so the agent set is only the accounts named and the other accounts of their uids ({s})"
                ),
            ),
            (Some(_), Some(e)) => check.not_checked("members_unlisted", e.clone()),
            (Some((g, _)), None) => check.pass(
                "local_sources",
                format!(
                    "account data comes from local sources only ({s}); members of {g} were listed"
                ),
            ),
        },
    }
}

fn acct01(ctx: &Context) -> Check {
    let (agents, mut findings) = ctx.resolved();
    for p in agents {
        if p.uid == 0 {
            findings.push(Finding::fail("uid_0", format!("{} is uid 0", p.name)));
            continue;
        }
        let mut missing = Vec::new();
        match ctx.service_pw() {
            Some(s) if s.uid == p.uid => {
                findings.push(Finding::fail(
                    "service_uid",
                    format!("{} has the service uid {}", p.name, p.uid),
                ));
                continue;
            }
            Some(_) => {}
            None => missing.push("the service account is not identified"),
        }
        match ctx.operator.uid {
            Some(op) if op == p.uid => {
                findings.push(Finding::fail(
                    "operator_uid",
                    format!("{} has the operator's uid {op}", p.name),
                ));
                continue;
            }
            Some(_) => {}
            None => missing.push("the operator is not identified"),
        }
        if missing.is_empty() {
            findings.push(Finding::pass(
                "distinct_uid",
                format!(
                    "{} is uid {}, not 0, the service uid or the operator uid",
                    p.name, p.uid
                ),
            ));
        } else {
            findings.push(Finding::not_checked(
                "comparison_missing",
                format!("{} is uid {}, but {}", p.name, p.uid, missing.join(" and ")),
            ));
        }
    }
    combine(&ACCT_01, &findings, NO_AGENT)
}

fn acct02(ctx: &Context) -> Check {
    let (agents, mut findings) = ctx.resolved();
    for p in agents {
        findings.push(match ctx.service_pw() {
            Some(s) if s.uid == p.uid => Finding::fail(
                "same_account",
                format!("{} is the service account (uid {})", p.name, p.uid),
            ),
            Some(s) => Finding::pass(
                "different_account",
                format!(
                    "{} (uid {}) is not the service account {} (uid {})",
                    p.name, p.uid, s.name, s.uid
                ),
            ),
            None => Finding::not_checked(
                "no_service_account",
                "the service account is not identified; pass --service-user or --dir",
            ),
        });
    }
    combine(&ACCT_02, &findings, NO_AGENT)
}

fn acct03(ctx: &Context) -> Check {
    let (agents, mut findings) = ctx.resolved();
    if agents.is_empty() {
        return combine(&ACCT_03, &findings, NO_AGENT);
    }
    // gid -> listed name; gid 0 is always listed.
    let mut listed: BTreeMap<u32, String> = BTreeMap::from([(0, "gid 0".to_string())]);
    let mut unknown = Vec::new();
    for name in listed_groups() {
        match ctx.db.group(name) {
            Lookup::Found(g) => {
                // A name may have more than one group entry, each with its own gid.
                match ctx.db.all_groups() {
                    Ok(all) => {
                        for other in all.into_iter().filter(|o| o.name == g.name) {
                            listed.insert(other.gid, other.name);
                        }
                    }
                    Err(e) => unknown.push(e),
                }
                listed.insert(g.gid, g.name);
            }
            Lookup::Absent => {}
            Lookup::Unknown(e) => unknown.push(e),
        }
    }
    for p in agents {
        let gids = match ctx.db.gids_of(p) {
            Ok(g) => g,
            Err(e) => {
                findings.push(Finding::not_checked("groups_unknown", e));
                continue;
            }
        };
        let hits: Vec<&str> = gids
            .iter()
            .filter_map(|g| listed.get(g).map(String::as_str))
            .collect();
        if !hits.is_empty() {
            findings.push(Finding::fail(
                "listed_group",
                format!("{} is in listed group(s) {}", p.name, hits.join(", ")),
            ));
        } else if !unknown.is_empty() {
            findings.push(Finding::not_checked(
                "listed_group_unknown",
                unknown.join("; "),
            ));
        } else {
            findings.push(Finding::pass(
                "no_listed_group",
                format!(
                    "{} is in none of the {} listed groups that exist",
                    p.name,
                    listed.len()
                ),
            ));
        }
    }
    combine(&ACCT_03, &findings, NO_AGENT)
}

fn acct04(ctx: &Context) -> Check {
    let (agents, mut findings) = ctx.resolved();
    let service = match ctx.service_pw() {
        Some(s) => s,
        None => {
            findings.push(Finding::not_checked(
                "no_service_account",
                "the service account is not identified; pass --service-user or --dir",
            ));
            return combine(&ACCT_04, &findings, NO_AGENT);
        }
    };
    let service_gids = ctx.db.gids_of(service);
    for p in agents {
        if p.gid == service.gid {
            findings.push(Finding::fail(
                "same_primary_gid",
                format!("{} has the service account's primary gid {}", p.name, p.gid),
            ));
            continue;
        }
        let (sg, ag) = match (&service_gids, ctx.db.gids_of(p)) {
            (Ok(s), Ok(a)) => (s, a),
            (Err(e), _) => {
                findings.push(Finding::not_checked("groups_unknown", e.clone()));
                continue;
            }
            (_, Err(e)) => {
                findings.push(Finding::not_checked("groups_unknown", e));
                continue;
            }
        };
        let shared: Vec<String> = sg
            .intersection(&ag)
            .map(|g| ctx.db.group_name(*g))
            .collect();
        if shared.is_empty() {
            findings.push(Finding::pass(
                "no_shared_group",
                format!("{} shares no group with {}", p.name, service.name),
            ));
        } else {
            findings.push(Finding::fail(
                "shared_group",
                format!(
                    "{} shares group(s) {} with {}",
                    p.name,
                    shared.join(", "),
                    service.name
                ),
            ));
        }
    }
    combine(&ACCT_04, &findings, NO_AGENT)
}

// ---- sudo rules (ACCT-05) ----

pub const SUDO: &str = "/usr/bin/sudo";
/// Where else a sudo binary may live, under the plain name or the names a second
/// implementation installed next to the first uses. Only `/usr/bin/sudo` is run; any other file
/// found here (not the same file as `/usr/bin/sudo`) turns its "not allowed" answer into NOT
/// CHECKED, because the other file was not asked and may read other rule files; listed rules
/// stay FAIL.
const SUDO_ELSEWHERE: &[&str] = &[
    "/bin/sudo",
    "/usr/sbin/sudo",
    "/sbin/sudo",
    "/usr/local/bin/sudo",
    "/usr/local/sbin/sudo",
    // sudo-rs next to classic sudo: Arch, Fedora and Debian install it as `sudo-rs`, Debian
    // also as /usr/lib/cargo/bin/sudo, FreeBSD's sudo-rs-coexist as `sudo-rs` (sudo-rs
    // README, "Installing sudo-rs"; Ubuntu 26.04 file list of the sudo-rs package, read
    // 2026-11-20).
    "/usr/bin/sudo-rs",
    "/usr/lib/cargo/bin/sudo",
    "/usr/local/bin/sudo-rs",
    // Classic sudo next to sudo-rs: Ubuntu 26.04 ships it as `sudo.ws` (file list of the sudo
    // package, read 2026-11-20; 25.10 not checked).
    "/usr/bin/sudo.ws",
];
/// Rule files and directories any sudo implementation may read. `/etc/sudoers-rs`: sudo-rs
/// reads it instead of `/etc/sudoers` when it exists (sudo-rs README). `/usr/etc/sudoers` and
/// `/usr/etc/sudoers.d`: the vendor configuration directory openSUSE's sudo package uses
/// (`%{_distconfdir}`, openSUSE Factory sudo.spec, read 2026-11-20).
const SUDOERS_FILES: &[&str] = &[
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/sudoers-rs",
    "/usr/etc/sudoers",
    "/usr/etc/sudoers.d",
];
const SUDO_MAX: usize = 64 * 1024;

/// Shared vectors: the whole not-allowed answer, and the stderr lines known to be benign.
const NOT_ALLOWED: &str = include_str!("../../tests/fixtures/isolation/sudo/not-allowed.templates");
const KNOWN_WARNINGS: &str =
    include_str!("../../tests/fixtures/isolation/sudo/known-warnings.templates");

fn templates(text: &'static str) -> impl Iterator<Item = &'static str> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

fn host_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'
}

/// Whether `line` is `template` with `{user}` replaced by exactly `user` and `{host}` by one
/// non-empty host name token.
pub fn matches_template(line: &str, template: &str, user: &str) -> bool {
    if let Some(rest) = template.strip_prefix("{user}") {
        return line
            .strip_prefix(user)
            .is_some_and(|l| matches_template(l, rest, user));
    }
    if let Some(rest) = template.strip_prefix("{host}") {
        let max = line.find(|c: char| !host_char(c)).unwrap_or(line.len());
        // The host token may end in characters the template uses next (e.g. a final '.').
        return (1..=max.min(253)).rev().any(|n| {
            line.get(n..)
                .is_some_and(|l| matches_template(l, rest, user))
        });
    }
    let next = match (template.find("{user}"), template.find("{host}")) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => template.len(),
    };
    let (lit, rest) = template.split_at(next);
    if rest.is_empty() {
        return line == lit;
    }
    line.strip_prefix(lit)
        .is_some_and(|l| matches_template(l, rest, user))
}

/// What one `sudo -n -l -U <agent>` answer means (ADR-0028).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SudoVerdict {
    /// stdout is exactly one not-allowed template and stderr is empty.
    NotAllowed,
    /// stdout is exactly one not-allowed template and every stderr line is a known warning.
    KnownWarning(String),
    /// stdout lists commands the agent may run.
    RulesListed,
    /// Anything else.
    NotUnderstood(String),
}

fn lines_of(bytes: &[u8]) -> Option<Vec<&str>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n')?;
    Some(body.split('\n').collect())
}

/// The whole-answer comparison: stdout must be exactly one not-allowed template plus its
/// newline, and stderr is judged apart.
pub fn sudo_verdict(user: &str, out: &super::sys::Output) -> SudoVerdict {
    let short = |b: &[u8]| -> String {
        let t = String::from_utf8_lossy(b);
        t.chars().take(200).collect()
    };
    let not_allowed = match lines_of(&out.stdout) {
        Some(l) if l.len() == 1 => templates(NOT_ALLOWED).any(|t| matches_template(l[0], t, user)),
        _ => false,
    };
    if !not_allowed {
        if String::from_utf8_lossy(&out.stdout).contains("may run the following commands") {
            return SudoVerdict::RulesListed;
        }
        return SudoVerdict::NotUnderstood(format!(
            "stdout: '{}'; stderr: '{}'",
            short(&out.stdout),
            short(&out.stderr)
        ));
    }
    if out.stderr.is_empty() {
        return SudoVerdict::NotAllowed;
    }
    match lines_of(&out.stderr) {
        Some(lines)
            if lines.iter().all(|l| {
                !l.is_empty() && templates(KNOWN_WARNINGS).any(|t| matches_template(l, t, user))
            }) =>
        {
            SudoVerdict::KnownWarning(short(&out.stderr))
        }
        _ => SudoVerdict::NotUnderstood(format!(
            "the not-allowed answer came with unexpected stderr: '{}'",
            short(&out.stderr)
        )),
    }
}

/// The `sudoers` sources in `nsswitch.conf`; no line means `files` (sudo's default).
fn sudoers_sources(sys: &dyn Sys) -> Result<Vec<String>, String> {
    let conf = read_text(sys, "/etc/nsswitch.conf", 64 * 1024)?;
    let lines = conf
        .lines()
        .filter(|l| {
            l.split('#')
                .next()
                .and_then(|l| l.split_once(':'))
                .is_some_and(|(name, _)| name.trim() == "sudoers")
        })
        .count();
    match lines {
        0 => Ok(vec!["files".into()]),
        1 => nss_sources(&conf, "sudoers").ok_or_else(|| "sudoers line not understood".into()),
        _ => Err("nsswitch.conf has more than one sudoers line".into()),
    }
}

/// No sudo at `/usr/bin/sudo`: PASS only when root `lstat` finds no sudo at the other
/// standard paths and no sudoers files.
fn acct05_without_sudo(ctx: &Context, missing: &str) -> Check {
    let check = Check::new(&ACCT_05);
    for p in SUDO_ELSEWHERE {
        match ctx.sys.lstat(Path::new(p)) {
            Err(SysError::NotFound) => {}
            Ok(_) => {
                return check.not_checked(
                    "sudo_elsewhere",
                    format!("{SUDO} does not exist but {p} does; only {SUDO} is run"),
                )
            }
            Err(e) => return check.not_checked("unreadable", format!("{p}: {}", e.describe())),
        }
    }
    for p in SUDOERS_FILES {
        match ctx.sys.lstat(Path::new(p)) {
            Err(SysError::NotFound) => {}
            Ok(_) => {
                return check.not_checked(
                    "sudoers_without_sudo",
                    format!("no sudo binary at the standard paths ({missing}), but {p} exists"),
                )
            }
            Err(e) => return check.not_checked("unreadable", format!("{p}: {}", e.describe())),
        }
    }
    check.pass(
        "sudo_absent",
        format!(
            "no sudo at {SUDO} or {} and no {} (root lstat)",
            SUDO_ELSEWHERE.join(", "),
            SUDOERS_FILES.join(" or ")
        ),
    )
}

/// With `/usr/bin/sudo` present: every other sudo binary on the list must be absent or the same
/// file (device and inode, links followed). Another file there may be another implementation
/// that reads other rule files and was not asked, so a "not allowed" answer from `/usr/bin/sudo`
/// does not count as PASS; a path that cannot be observed is treated the same way. Rules that
/// `/usr/bin/sudo` lists stay FAIL.
fn other_sudo(ctx: &Context) -> Result<(), (&'static str, String)> {
    let main = ctx
        .sys
        .stat(Path::new(SUDO))
        .map_err(|e| ("unreadable", format!("{SUDO}: {}", e.describe())))?;
    let mut others = Vec::new();
    for p in SUDO_ELSEWHERE {
        match ctx.sys.lstat(Path::new(p)) {
            Err(SysError::NotFound) => continue,
            Err(e) => return Err(("unreadable", format!("{p}: {}", e.describe()))),
            Ok(_) => {}
        }
        match ctx.sys.stat(Path::new(p)) {
            // A link to nothing is not a program.
            Err(SysError::NotFound) => {}
            Ok(m) if m.dev == main.dev && m.ino == main.ino => {}
            Ok(_) => others.push(*p),
            Err(e) => return Err(("unreadable", format!("{p}: {}", e.describe()))),
        }
    }
    if others.is_empty() {
        return Ok(());
    }
    Err((
        "several_sudo",
        format!(
            "another sudo binary exists next to {SUDO} ({}); the doctor asks only {SUDO}, and another implementation may read other rule files",
            others.join(", ")
        ),
    ))
}

fn acct05(ctx: &Context) -> Check {
    let check = Check::new(&ACCT_05);
    if ctx.sys.euid() != 0 {
        return check.not_checked(
            "needs_root",
            "listing another account's sudo rules needs root",
        );
    }
    let (agents, mut findings) = ctx.resolved();
    if agents.is_empty() {
        return combine(&ACCT_05, &findings, NO_AGENT);
    }
    match sudoers_sources(ctx.sys) {
        Ok(s) if s == ["files"] => {}
        Ok(s) => {
            return check.not_checked(
                "sudoers_source",
                format!(
                    "sudo rules may come from {} in nsswitch.conf, which sudo -l on this host does not prove empty",
                    s.join(" ")
                ),
            )
        }
        Err(e) => return check.not_checked("sudoers_source", e),
    }
    let tool = match trusted_tool(ctx.sys, SUDO) {
        Tool::Trusted(p) => p,
        Tool::Missing(e) => return acct05_without_sudo(ctx, &e),
        Tool::Untrusted(e) => {
            return check.not_checked("untrusted_tool", format!("sudo was not run: {e}"))
        }
    };
    let other = other_sudo(ctx);
    for p in agents {
        let out = match ctx
            .sys
            .run(&tool, &["-n", "-l", "-U", &p.name], SUDO_MAX, TOOL_TIMEOUT)
        {
            Ok(o) => o,
            Err(e) => {
                findings.push(Finding::not_checked(
                    "sudo_failed",
                    format!("sudo -l -U {}: {}", p.name, e.describe()),
                ));
                continue;
            }
        };
        if out.code.is_none() {
            findings.push(Finding::not_checked(
                "sudo_failed",
                format!("sudo -l -U {}: killed by a signal", p.name),
            ));
            continue;
        }
        findings.push(match sudo_verdict(&p.name, &out) {
            SudoVerdict::NotAllowed => match &other {
                Ok(()) => Finding::pass(
                    "not_allowed",
                    format!("sudo answers that {} is not allowed to run sudo", p.name),
                ),
                Err((code, why)) => Finding::not_checked(
                    code,
                    format!(
                        "{SUDO} answers that {} is not allowed to run sudo, but {why}",
                        p.name
                    ),
                ),
            },
            SudoVerdict::KnownWarning(w) => Finding::not_checked(
                "sudo_known_warning",
                format!(
                    "sudo answers that {} is not allowed to run sudo, with a known warning on stderr ('{w}'); a clean answer is needed",
                    p.name
                ),
            ),
            SudoVerdict::RulesListed => Finding::fail(
                "rules_listed",
                format!("sudo lists commands {} may run", p.name),
            ),
            SudoVerdict::NotUnderstood(a) => Finding::fail(
                "answer_not_understood",
                format!(
                    "the sudo answer for {} is not the verified not-allowed text ({a})",
                    p.name
                ),
            ),
        });
    }
    combine(&ACCT_05, &findings, NO_AGENT)
}

// ---- doas (ACCT-06) ----

#[derive(Debug, PartialEq, Eq)]
pub enum DoasVerdict {
    None,
    Mention(String),
    Unparsed(String),
    /// An identity could not be resolved through the account database.
    Unknown(String),
}

/// An identity as written in a rule: an account, or a group (`:name`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoasIdentity<'a> {
    User(&'a str),
    Group(&'a str),
}

/// A word and whether it can be a keyword. Only quoting or a backslash-newline inside the word
/// makes it a plain word; an ordinary escaped character does not (as in doas).
struct Word {
    text: String,
    keyword: bool,
}

/// Splits a doas configuration into rules of words, the way doas reads it: `#` comments (an
/// unquoted, unescaped `#` starts one even when it touches a word), `"..."` quoting, `\` escapes, `{` and `}` as their own words, and a backslash-newline that
/// is dropped (it joins the two halves of a word, and separates nothing between words).
fn doas_rules(text: &str) -> Result<Vec<Vec<Word>>, String> {
    let mut rules = Vec::new();
    let mut rule: Vec<Word> = Vec::new();
    let mut tok = String::new();
    let mut in_tok = false;
    let mut keyword = true;
    let mut chars = text.chars().peekable();
    let mut line = 1usize;
    let end_tok =
        |rule: &mut Vec<Word>, tok: &mut String, in_tok: &mut bool, keyword: &mut bool| {
            if *in_tok {
                rule.push(Word {
                    text: std::mem::take(tok),
                    keyword: *keyword,
                });
                *in_tok = false;
                *keyword = true;
            }
        };
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                // Dropped; it makes the word it is in, or the next word, a plain word (doas
                // does the same).
                Some('\n') => {
                    line += 1;
                    keyword = false;
                }
                // An ordinary escaped character is just that character: still a keyword. An
                // escaped brace is part of a word, never the delimiter of a `setenv` block.
                Some(n) => {
                    if n == '{' || n == '}' {
                        keyword = false;
                    }
                    tok.push(n);
                    in_tok = true;
                }
                None => return Err(format!("line {line}: trailing backslash")),
            },
            '"' => {
                in_tok = true;
                keyword = false;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some('\n') | None => {
                                return Err(format!("line {line}: unterminated quote"))
                            }
                            Some(n) => tok.push(n),
                        },
                        Some('\n') | None => {
                            return Err(format!("line {line}: unterminated quote"))
                        }
                        Some(n) => tok.push(n),
                    }
                }
            }
            // An unquoted, unescaped '#' always starts a comment, even touching a word.
            '#' => {
                while let Some(&n) = chars.peek() {
                    if n == '\n' {
                        break;
                    }
                    chars.next();
                }
            }
            '\n' => {
                line += 1;
                end_tok(&mut rule, &mut tok, &mut in_tok, &mut keyword);
                keyword = true;
                if !rule.is_empty() {
                    rules.push(std::mem::take(&mut rule));
                }
            }
            '{' | '}' => {
                end_tok(&mut rule, &mut tok, &mut in_tok, &mut keyword);
                rule.push(Word {
                    text: c.to_string(),
                    keyword: true,
                });
                keyword = true;
            }
            c if c.is_whitespace() => end_tok(&mut rule, &mut tok, &mut in_tok, &mut keyword),
            c => {
                tok.push(c);
                in_tok = true;
            }
        }
    }
    end_tok(&mut rule, &mut tok, &mut in_tok, &mut keyword);
    if !rule.is_empty() {
        rules.push(rule);
    }
    Ok(rules)
}

/// The word's text when it can be a keyword.
fn kw(w: Option<&Word>) -> Option<&str> {
    w.filter(|w| w.keyword).map(|w| w.text.as_str())
}

/// Whether any rule's identity is the account or one of its groups, decided by `names`, which
/// compares by id through the account database. A word not understood is `Unparsed`; an
/// identity that cannot be resolved is `Unknown`; neither is ever `None`.
pub fn doas_verdict(
    text: &str,
    names: &dyn Fn(DoasIdentity) -> Result<bool, String>,
) -> DoasVerdict {
    let rules = match doas_rules(text) {
        Ok(r) => r,
        Err(e) => return DoasVerdict::Unparsed(e),
    };
    let mut unknown = None;
    for rule in rules {
        let mut it = rule.iter();
        match it.next() {
            None => continue,
            Some(w) => match kw(Some(w)) {
                Some("permit" | "deny") => {}
                _ => return DoasVerdict::Unparsed(format!("unknown keyword '{}'", w.text)),
            },
        }
        let identity = loop {
            let w = match it.next() {
                Some(w) => w,
                None => return DoasVerdict::Unparsed("rule without an identity".into()),
            };
            match kw(Some(w)) {
                Some("nopass" | "nolog" | "persist" | "keepenv") => {}
                Some("setenv") => {
                    if kw(it.next()) != Some("{") {
                        return DoasVerdict::Unparsed("setenv without '{'".into());
                    }
                    if !it.any(|t| t.keyword && t.text == "}") {
                        return DoasVerdict::Unparsed("setenv without '}'".into());
                    }
                }
                Some("{" | "}") => return DoasVerdict::Unparsed("unexpected brace".into()),
                _ => break w.text.clone(),
            }
        };
        // What may follow the identity: [as target] [cmd command [args ...]]. Anything else is
        // a syntax error for doas, which then refuses the whole file.
        let rest: Vec<&Word> = it.collect();
        let mut k = 0;
        for key in ["as", "cmd"] {
            if kw(rest.get(k).copied()) == Some(key) {
                match rest.get(k + 1) {
                    Some(w) if !(w.keyword && (w.text == "{" || w.text == "}")) => k += 2,
                    _ => return DoasVerdict::Unparsed(format!("'{key}' without a word")),
                }
                if key == "cmd" && kw(rest.get(k).copied()) == Some("args") {
                    k = rest.len();
                }
            }
        }
        if let Some(w) = rest.get(k) {
            return DoasVerdict::Unparsed(format!(
                "unexpected word '{}' after the identity",
                w.text
            ));
        }
        let who = match identity.strip_prefix(':') {
            Some(g) => DoasIdentity::Group(g),
            None => DoasIdentity::User(&identity),
        };
        match names(who) {
            Ok(true) => return DoasVerdict::Mention(identity),
            Ok(false) => {}
            Err(e) => unknown = Some(format!("identity '{identity}': {e}")),
        }
    }
    unknown.map_or(DoasVerdict::None, DoasVerdict::Unknown)
}

const DOAS_CONFS: &[&str] = &["/etc/doas.conf", "/usr/local/etc/doas.conf"];
/// Configuration directory some distributions use instead of, or next to, the file.
const DOAS_DIR: &str = "/etc/doas.d";

/// Names of an account's groups, with gids.
fn group_pairs(ctx: &Context, gids: &BTreeSet<u32>) -> Vec<(String, u32)> {
    gids.iter().map(|g| (ctx.db.group_name(*g), *g)).collect()
}

/// Every doas configuration that exists, with its text or why it could not be read.
fn doas_configs(sys: &dyn Sys) -> Vec<(String, Result<String, String>)> {
    let mut confs = Vec::new();
    for path in DOAS_CONFS {
        match sys.lstat(Path::new(path)) {
            Err(SysError::NotFound) => {}
            Err(e) => confs.push((path.to_string(), Err(format!("{path}: {}", e.describe())))),
            Ok(_) => confs.push((path.to_string(), read_text(sys, path, FILE_MAX))),
        }
    }
    match sys.read_dir(Path::new(DOAS_DIR), DIR_MAX) {
        Err(SysError::NotFound) => {}
        Err(e) => confs.push((
            DOAS_DIR.into(),
            Err(format!("{DOAS_DIR}: {}", e.describe())),
        )),
        Ok(mut entries) => {
            entries.sort();
            for e in entries {
                let path = Path::new(DOAS_DIR).join(&e);
                let shown = path.display().to_string();
                if path.extension().and_then(|x| x.to_str()) == Some("conf") {
                    let text = sys
                        .read_file(&path, FILE_MAX)
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .map_err(|err| format!("{shown}: {}", err.describe()));
                    confs.push((shown, text));
                } else {
                    confs.push((
                        shown.clone(),
                        Err(format!("{shown}: not examined (not a .conf file)")),
                    ));
                }
            }
        }
    }
    confs
}

fn acct06(ctx: &Context) -> Check {
    let (agents, mut findings) = ctx.resolved();
    let confs = doas_configs(ctx.sys);
    for p in agents {
        let gids = match ctx.db.gids_of(p) {
            Ok(g) => g,
            Err(e) => {
                findings.push(Finding::not_checked("groups_unknown", e));
                continue;
            }
        };
        let names = |id: DoasIdentity| -> Result<bool, String> {
            match id {
                DoasIdentity::User(n) => match ctx.db.user(n) {
                    Lookup::Found(u) => Ok(u.uid == p.uid),
                    Lookup::Absent => Ok(n.parse::<u32>().ok() == Some(p.uid)),
                    Lookup::Unknown(e) => Err(e),
                },
                DoasIdentity::Group(g) => match ctx.db.group(g) {
                    Lookup::Found(gr) => Ok(gids.contains(&gr.gid)),
                    Lookup::Absent => Ok(g.parse::<u32>().is_ok_and(|x| gids.contains(&x))),
                    Lookup::Unknown(e) => Err(e),
                },
            }
        };
        for (path, text) in &confs {
            findings.push(match text {
                Err(e) => Finding::not_checked("unreadable", e.clone()),
                Ok(t) => match doas_verdict(t, &names) {
                    DoasVerdict::None => Finding::pass(
                        "no_rule",
                        format!("{path} has no rule for {} or its groups", p.name),
                    ),
                    DoasVerdict::Mention(id) => Finding::fail(
                        "doas_rule",
                        format!("{path} has a rule for '{id}' (account {})", p.name),
                    ),
                    DoasVerdict::Unparsed(e) => {
                        Finding::not_checked("doas_unparsed", format!("{path}: {e}"))
                    }
                    DoasVerdict::Unknown(e) => {
                        Finding::not_checked("doas_identity_unknown", format!("{path}: {e}"))
                    }
                },
            });
        }
        if confs.is_empty() {
            findings.push(Finding::pass(
                "no_doas_conf",
                format!(
                    "{}, {} and {DOAS_DIR} do not exist",
                    DOAS_CONFS[0], DOAS_CONFS[1]
                ),
            ));
        }
    }
    combine(&ACCT_06, &findings, NO_AGENT)
}

// ---- privilege-rule files (ACCT-07) ----

struct RuleTree {
    path: &'static str,
    polkit: bool,
    /// sudo reads include lines in every file it loads from this tree.
    sudoers: bool,
}

const RULE_TREES: &[RuleTree] = &[
    RuleTree {
        path: "/etc/sudoers",
        polkit: false,
        sudoers: true,
    },
    RuleTree {
        path: "/etc/sudoers.d",
        polkit: false,
        sudoers: true,
    },
    // sudo-rs reads /etc/sudoers-rs instead of /etc/sudoers when it exists (sudo-rs README);
    // openSUSE's sudo reads its vendor file /usr/etc/sudoers (openSUSE Factory sudo.spec,
    // `%{_distconfdir}`). Both use the sudoers include syntax (sudo-rs sudoers(5), "Including
    // other files from within sudoers"), plus sudo-rs's `@socket`, which is never read.
    RuleTree {
        path: "/etc/sudoers-rs",
        polkit: false,
        sudoers: true,
    },
    RuleTree {
        path: "/usr/etc/sudoers",
        polkit: false,
        sudoers: true,
    },
    RuleTree {
        path: "/usr/etc/sudoers.d",
        polkit: false,
        sudoers: true,
    },
    RuleTree {
        path: "/etc/doas.conf",
        polkit: false,
        sudoers: false,
    },
    RuleTree {
        path: "/usr/local/etc/doas.conf",
        polkit: false,
        sudoers: false,
    },
    RuleTree {
        path: "/etc/polkit-1/rules.d",
        polkit: true,
        sudoers: false,
    },
    RuleTree {
        path: "/etc/doas.d",
        polkit: false,
        sudoers: false,
    },
    RuleTree {
        path: "/run/polkit-1/rules.d",
        polkit: true,
        sudoers: false,
    },
    RuleTree {
        path: "/usr/local/share/polkit-1/rules.d",
        polkit: true,
        sudoers: false,
    },
    RuleTree {
        path: "/usr/share/polkit-1/rules.d",
        polkit: true,
        sudoers: false,
    },
    RuleTree {
        path: "/etc/polkit-1/localauthority",
        polkit: true,
        sudoers: false,
    },
    RuleTree {
        path: "/var/lib/polkit-1/localauthority",
        polkit: true,
        sudoers: false,
    },
];

/// An include line of a sudoers file (sudoers(5)).
#[derive(Debug, PartialEq, Eq)]
pub enum SudoersInclude {
    /// The path of a line in the plain form, as written (relative paths stay relative).
    Path(String),
    /// A line the doctor does not read; carries its 1-based line number.
    NotUnderstood(usize),
}

const INCLUDE_KEYWORDS: [&str; 4] = ["@includedir", "#includedir", "@include", "#include"];

/// Whether sudo could read `line` as an include line. A line whose first non-blank character
/// is `#` is one when it starts with `#include` or `#includedir` followed by a blank, a quote
/// or the end of the line (otherwise it is a comment). Any other line is one when it contains
/// `@include` anywhere, or sudo-rs's `@socket` (rules read from a socket; sudo-rs sudoers(5)),
/// which is never in the plain form and so is never read.
fn is_include_line(line: &str) -> bool {
    let l = line.trim_start();
    if l.starts_with('#') {
        ["#includedir", "#include"].iter().any(|k| {
            l.strip_prefix(k)
                .is_some_and(|r| r.is_empty() || r.starts_with([' ', '\t', '"']))
        })
    } else {
        l.contains("@include") || l.contains("@socket")
    }
}

/// The path of an include line in the plain form: trimmed at both ends, the line is exactly a
/// keyword, blanks and a path made of ASCII letters, digits, `/`, `.`, `_` and `-`.
fn plain_include_path(line: &str) -> Option<&str> {
    let l = line.trim_matches([' ', '\t']);
    let rest = INCLUDE_KEYWORDS.iter().find_map(|k| l.strip_prefix(k))?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let path = rest.trim_start_matches([' ', '\t']);
    let plain = !path.is_empty()
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'));
    plain.then_some(path)
}

/// Whether `line` ends in a backslash, possibly followed by blanks (a continued line).
fn continues(line: &str) -> bool {
    line.trim_end_matches([' ', '\t']).ends_with('\\')
}

/// The include lines of a sudoers file. Only the plain form is read (see
/// `plain_include_path`); any other include line, and any continued line that holds an include
/// line, is `NotUnderstood`.
pub fn sudoers_includes(text: &str) -> Vec<SudoersInclude> {
    let mut out = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((idx, first)) = lines.next() {
        let mut parts = vec![first];
        while parts.last().is_some_and(|l| continues(l)) {
            match lines.next() {
                Some((_, next)) => parts.push(next),
                None => break,
            }
        }
        if continues(first) {
            let joined: String = parts
                .iter()
                .map(|p| {
                    let t = p.trim_end_matches([' ', '\t']);
                    t.strip_suffix('\\').unwrap_or(p)
                })
                .collect();
            if parts.iter().any(|p| is_include_line(p)) || is_include_line(&joined) {
                out.push(SudoersInclude::NotUnderstood(idx + 1));
            }
            continue;
        }
        if !is_include_line(first) {
            continue;
        }
        out.push(match plain_include_path(first) {
            Some(path) => SudoersInclude::Path(path.to_string()),
            None => SudoersInclude::NotUnderstood(idx + 1),
        });
    }
    out
}

/// An include path counts as inside a drop-in tree ACCT-07 examines (`/etc/sudoers.d`,
/// `/usr/etc/sudoers.d`) only when it is written absolute and normalized (no `.` or `..`
/// component, no repeated or trailing `/`) under that directory. It is compared as written,
/// never resolved.
fn include_inside_sudoers_d(inc: &str) -> bool {
    use std::path::Component;
    let path = Path::new(inc);
    let normal = path
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    let rebuilt: PathBuf = path.components().collect();
    normal
        && path.is_absolute()
        && rebuilt.as_os_str() == path.as_os_str()
        && (path.starts_with("/etc/sudoers.d") || path.starts_with("/usr/etc/sudoers.d"))
}

/// Whether polkit rule text names one of `names` (quoted, or as unix-user:/unix-group:).
pub fn polkit_mentions(text: &str, names: &[String]) -> Option<String> {
    names
        .iter()
        .find(|n| {
            text.contains(&format!("\"{n}\""))
                || text.contains(&format!("'{n}'"))
                || text
                    .split(|c: char| c == ';' || c.is_whitespace() || c == '=')
                    .any(|t| t == format!("unix-user:{n}") || t == format!("unix-group:{n}"))
        })
        .cloned()
}

fn acct07(ctx: &Context) -> Check {
    let mut findings = Vec::new();
    let polkit_uids: BTreeSet<u32> = ["polkitd", "polkit"]
        .iter()
        .filter_map(|n| ctx.db.user(n).found().map(|p| p.uid))
        // A uid that an agent account carries owns nothing here on polkit's behalf.
        .filter(|uid| {
            !ctx.agents
                .iter()
                .any(|a| a.lookup.found().is_some_and(|p| p.uid == *uid))
        })
        .collect();
    // Names the mention scan looks for: agents and their groups.
    let mut names: Vec<String> = Vec::new();
    let mut scan_note: Option<String> = None;
    let (agents, _) = ctx.resolved();
    if agents.is_empty() {
        scan_note = Some("mention scan not run: no agent account known".into());
    }
    for p in &agents {
        names.push(p.name.clone());
        match ctx.db.gids_of(p) {
            Ok(g) => names.extend(group_pairs(ctx, &g).into_iter().map(|(n, _)| n)),
            Err(e) => scan_note = Some(format!("mention scan incomplete: {e}")),
        }
    }
    names.sort();
    names.dedup();
    let mut absent = Vec::new();
    let mut scanned = 0usize;
    let mut budget = DIR_MAX;
    let agents_unresolved =
        ctx.agents_incomplete.is_some() || ctx.agents.iter().any(|a| a.lookup.found().is_none());
    for tree in RULE_TREES {
        let path = Path::new(tree.path);
        let meta = match ctx.sys.lstat(path) {
            Err(SysError::NotFound) => {
                absent.push(tree.path);
                continue;
            }
            Err(e) => {
                findings.push(Finding::not_checked(
                    "unreadable",
                    format!("{}: {}", tree.path, e.describe()),
                ));
                continue;
            }
            Ok(m) => m,
        };
        if let Some(parent) = path.parent() {
            match walk_consumed(ctx.sys, parent) {
                Walk::Trusted => {}
                Walk::NotChecked(e) => findings.push(Finding::not_checked("walk_incomplete", e)),
                w => {
                    // Below a parent that is not root-controlled nothing is read: its FAIL
                    // stands, and what lies below could have been put there by anyone.
                    findings.push(Finding::fail("untrusted_parent", w.describe()));
                    continue;
                }
            }
        }
        // Breadth-first over the tree, two levels deep (localauthority has subdirectories).
        let mut queue = vec![(path.to_path_buf(), meta, 0usize)];
        while let Some((p, m, depth)) = queue.pop() {
            let owner_ok = m.uid == 0 || (tree.polkit && polkit_uids.contains(&m.uid));
            if m.uid != 0 && owner_ok && agents_unresolved {
                // Whether an agent carries this uid is not known: one was not resolved, or
                // the members of the agents group were not all listed.
                findings.push(Finding::not_checked(
                    "agent_unresolved",
                    format!(
                        "{} is owned by uid {}, and the agent accounts are not all known",
                        p.display(),
                        m.uid
                    ),
                ));
            }
            if m.kind == Kind::Symlink {
                match walk_consumed(ctx.sys, &p) {
                    Walk::Trusted => {
                        // What the link reaches is not walked or scanned here.
                        findings.push(Finding::not_checked(
                            "reached_through_link",
                            format!(
                                "{} is a link; what it reaches was not examined",
                                p.display()
                            ),
                        ))
                    }
                    Walk::NotChecked(e) => {
                        findings.push(Finding::not_checked("walk_incomplete", e))
                    }
                    w => findings.push(Finding::fail("untrusted_link", w.describe())),
                }
                continue;
            }
            let failed_before = findings.len();
            if !owner_ok {
                findings.push(Finding::fail(
                    "bad_owner",
                    format!("{} is owned by uid {}", p.display(), m.uid),
                ));
            }
            if m.mode & 0o022 != 0 {
                findings.push(Finding::fail(
                    "bad_mode",
                    format!(
                        "{} is writable by group or other (mode {:04o})",
                        p.display(),
                        m.mode
                    ),
                ));
            }
            // Below a node that is not root-controlled nothing is trustworthy; its FAIL stands.
            if findings.len() > failed_before {
                continue;
            }
            if m.kind == Kind::File && tree.sudoers {
                match ctx.sys.read_file(&p, FILE_MAX) {
                    Ok(b) => {
                        for inc in sudoers_includes(&String::from_utf8_lossy(&b)) {
                            match inc {
                                SudoersInclude::Path(inc) if include_inside_sudoers_d(&inc) => {}
                                SudoersInclude::Path(inc) => findings.push(Finding::not_checked(
                                    "include_not_examined",
                                    format!(
                                        "{} includes {inc}, which was not examined",
                                        p.display()
                                    ),
                                )),
                                SudoersInclude::NotUnderstood(n) => {
                                    findings.push(Finding::not_checked(
                                        "include_not_understood",
                                        format!(
                                            "{} line {n}: include line not understood",
                                            p.display()
                                        ),
                                    ))
                                }
                            }
                        }
                    }
                    Err(e) => findings.push(Finding::not_checked(
                        "unreadable",
                        format!("{}: {}", p.display(), e.describe()),
                    )),
                }
            }
            match m.kind {
                Kind::Dir if depth < 2 => match ctx.sys.read_dir(&p, budget) {
                    Ok(entries) => {
                        budget = budget.saturating_sub(entries.len());
                        for e in entries {
                            let child = p.join(&e);
                            match ctx.sys.lstat(&child) {
                                Ok(cm) => queue.push((child, cm, depth + 1)),
                                Err(SysError::NotFound) => {}
                                Err(err) => findings.push(Finding::not_checked(
                                    "unreadable",
                                    format!("{}: {}", child.display(), err.describe()),
                                )),
                            }
                        }
                    }
                    Err(e) => findings.push(Finding::not_checked(
                        "unreadable",
                        format!("{}: {}", p.display(), e.describe()),
                    )),
                },
                Kind::Dir => findings.push(Finding::not_checked(
                    "too_deep",
                    format!("{} is nested deeper than the doctor walks", p.display()),
                )),
                Kind::File if tree.polkit && !names.is_empty() => {
                    match ctx.sys.read_file(&p, FILE_MAX) {
                        Ok(b) => {
                            scanned += 1;
                            if let Some(n) = polkit_mentions(&String::from_utf8_lossy(&b), &names) {
                                findings.push(Finding::fail(
                                    "polkit_mention",
                                    format!("{} mentions '{n}'", p.display()),
                                ));
                            }
                        }
                        Err(e) => findings.push(Finding::not_checked(
                            "unreadable",
                            format!("{}: {}", p.display(), e.describe()),
                        )),
                    }
                }
                Kind::File => {}
                Kind::Socket | Kind::Other => findings.push(Finding::fail(
                    "unexpected_type",
                    format!("{} is not a regular file or directory", p.display()),
                )),
                Kind::Symlink => {}
            }
        }
    }
    let mut check = if findings.is_empty() {
        Check::new(&ACCT_07).pass(
            "root_controlled",
            format!(
                "privilege-rule files and directories that exist are root-controlled (polkit's own account allowed for polkit paths) and none is a link; every include line found in the sudoers files is in the plain form and names a path written under /etc/sudoers.d or /usr/etc/sudoers.d (ADR-0028, decisions 9 and 60); absent: {}",
                if absent.is_empty() { "none".to_string() } else { absent.join(", ") }
            ),
        )
    } else {
        combine(&ACCT_07, &findings, ("not_run", "not run"))
    };
    // The mention scan is a fact when it finds nothing, never part of a PASS.
    check = check.with(
        "polkit_mention_scan",
        scan_note.unwrap_or_else(|| {
            format!("{scanned} polkit rule files scanned; no mention found unless a FAIL says so")
        }),
    );
    check
}

// ---- running processes (ACCT-12) ----

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProcStatus {
    pub uids: Vec<u32>,
    pub gids: Vec<u32>,
    pub groups: Vec<u32>,
    pub caps_nonzero: bool,
    /// `Threads:`, `TracerPid:` and the state letter of `State:`, when present (the probe
    /// engine requires them; ACCT-12 does not read them).
    pub threads: Option<u32>,
    pub tracer_pid: Option<u32>,
    pub state: Option<char>,
}

pub fn parse_proc_status(text: &str) -> Option<ProcStatus> {
    let mut st = ProcStatus::default();
    let mut caps_seen = 0;
    let mut groups_seen = false;
    for line in text.lines() {
        let (k, v) = match line.split_once(':') {
            Some(kv) => kv,
            None => continue,
        };
        let nums = || {
            v.split_whitespace()
                .map(|n| n.parse::<u32>().ok())
                .collect::<Option<Vec<u32>>>()
        };
        match k {
            "Uid" => st.uids = nums()?,
            "Gid" => st.gids = nums()?,
            "Groups" => {
                st.groups = nums()?;
                groups_seen = true;
            }
            "Threads" => st.threads = Some(v.trim().parse().ok()?),
            "TracerPid" => st.tracer_pid = Some(v.trim().parse().ok()?),
            "State" => st.state = v.trim().chars().next(),
            "CapPrm" | "CapEff" | "CapAmb" => {
                caps_seen += 1;
                if u64::from_str_radix(v.trim(), 16).ok()? != 0 {
                    st.caps_nonzero = true;
                }
            }
            _ => {}
        }
    }
    (st.uids.len() == 4 && st.gids.len() == 4 && groups_seen && caps_seen == 3).then_some(st)
}

fn acct12(ctx: &Context) -> Check {
    let check = Check::new(&ACCT_12);
    if ctx.sys.euid() != 0 {
        return check.not_checked("needs_root", "reading every process's status needs root");
    }
    let (agents, unresolved) = ctx.resolved();
    if !unresolved.is_empty() || agents.is_empty() {
        let mut f = unresolved;
        if agents.is_empty() && f.is_empty() {
            return check.not_checked(NO_AGENT.0, NO_AGENT.1);
        }
        f.push(Finding::not_checked(
            "agents_unresolved",
            "not every agent account resolved",
        ));
        return combine(&ACCT_12, &f, NO_AGENT);
    }
    // Agent accounts by uid. Two accounts can share a uid; a process of that uid may be either,
    // so a gid outside every one of their group sets is a divergence, and a gid that only some
    // of them have cannot be judged.
    let mut accounts: BTreeMap<u32, Vec<(&str, BTreeSet<u32>)>> = BTreeMap::new();
    for p in &agents {
        match ctx.db.gids_of(p) {
            Ok(g) => accounts
                .entry(p.uid)
                .or_default()
                .push((p.name.as_str(), g)),
            Err(e) => return check.not_checked("groups_unknown", e),
        }
    }
    let agents_gid = ctx.agents_gid();
    let service_uid = ctx.service_pw().map(|s| s.uid);
    let pids = match ctx.sys.read_dir(Path::new("/proc"), PROC_MAX) {
        Ok(e) => e,
        Err(e) => return check.not_checked("proc_unreadable", format!("/proc: {}", e.describe())),
    };
    let mut fails = Vec::new();
    let mut incomplete = Vec::new();
    let (mut examined, mut namespaced, mut setuid) = (0usize, 0usize, 0usize);
    for entry in pids {
        let pid = match entry.to_str() {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.to_string(),
            _ => continue,
        };
        let text = match ctx
            .sys
            .read_file(Path::new(&format!("/proc/{pid}/status")), 64 * 1024)
        {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(SysError::NotFound) => continue, // exited during the scan
            Err(e) => {
                incomplete.push(format!("/proc/{pid}/status: {}", e.describe()));
                continue;
            }
        };
        let st = match parse_proc_status(&text) {
            Some(s) => s,
            None => {
                incomplete.push(format!("/proc/{pid}/status: not understood"));
                continue;
            }
        };
        let euid = st.uids[1];
        if let Some(owners) = accounts.get(&euid) {
            examined += 1;
            let name = owners
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
                .join(" or ");
            // The supplementary groups and the real gid; the effective (and saved) gid of a
            // setgid program does not count.
            let held: BTreeSet<u32> = st
                .groups
                .iter()
                .copied()
                .chain(st.gids.first().copied())
                .collect();
            let names = |gids: &[u32]| {
                gids.iter()
                    .map(|g| ctx.db.group_name(*g))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let extra: Vec<u32> = held
                .iter()
                .filter(|g| owners.iter().all(|(_, gids)| !gids.contains(g)))
                .copied()
                .collect();
            let ambiguous: Vec<u32> = held
                .iter()
                .filter(|g| !extra.contains(g) && owners.iter().any(|(_, gids)| !gids.contains(g)))
                .copied()
                .collect();
            if !extra.is_empty() {
                fails.push(format!(
                    "pid {pid} ({name}) holds group(s) {} (supplementary or real gid) its account does not have",
                    names(&extra)
                ));
            }
            if !ambiguous.is_empty() {
                incomplete.push(format!(
                    "pid {pid} runs as uid {euid}, shared by {name}, and holds group(s) {} that not all of them have, so which account it is cannot be told",
                    names(&ambiguous)
                ));
            }
            if st.caps_nonzero {
                match ctx
                    .sys
                    .read_link(Path::new(&format!("/proc/{pid}/ns/user")))
                {
                    Ok(ns) => match ns_id(&ns) {
                        Some(id) if id == INIT_USER_NS => fails.push(format!(
                            "pid {pid} ({name}) has capabilities in the initial user namespace"
                        )),
                        Some(_) => namespaced += 1,
                        None => incomplete
                            .push(format!("/proc/{pid}/ns/user: not a namespace identifier")),
                    },
                    Err(SysError::NotFound) => {}
                    Err(e) => incomplete.push(format!("/proc/{pid}/ns/user: {}", e.describe())),
                }
            }
            continue;
        }
        // The agent's own setuid program: real or saved uid is an agent's, the effective uid is
        // not. Setuid programs are outside what the doctor checks.
        if st.uids.iter().any(|u| accounts.contains_key(u)) {
            setuid += 1;
            continue;
        }
        let in_agents_group =
            agents_gid.is_some_and(|g| st.gids.contains(&g) || st.groups.contains(&g));
        if in_agents_group && Some(euid) != service_uid {
            if service_uid.is_none() {
                incomplete.push(format!(
                    "pid {pid} runs with the agents group under uid {euid}, and the service account is not identified"
                ));
            } else {
                fails.push(format!(
                    "pid {pid} runs with the agents group under uid {euid}, which is neither an agent nor the service account"
                ));
            }
        }
    }
    let check = check
        .with("agent_processes_examined", examined.to_string())
        .with(
            "capabilities_in_other_user_namespaces",
            namespaced.to_string(),
        )
        .with("agent_setuid_processes_not_examined", setuid.to_string());
    if !fails.is_empty() {
        return check.fail("process_diverges", fails.join("; "));
    }
    if agents_gid.is_none() {
        incomplete
            .push("no agents group known, so processes holding it were not looked for".into());
    }
    if !incomplete.is_empty() {
        return check.not_checked("scan_incomplete", incomplete.join("; "));
    }
    let what = if examined == 0 {
        "no process of an agent account was running, so there was nothing to compare".to_string()
    } else {
        format!("{examined} process(es) of agent accounts hold no group outside their account and no capability in the initial user namespace")
    };
    check.pass(
        "processes_match",
        format!("{what}; no other account runs with the agents group except the service account"),
    )
}

// The doctor describes a Linux deployment; its fixtures use Unix paths and owners.
#[cfg(test)]
#[cfg(unix)]
mod tests;
