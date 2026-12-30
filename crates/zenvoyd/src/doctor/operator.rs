//! The operator: OPER-01 and OPER-02 (ADR-0023, ADR-0028).
//!
//! The operator is the human whose login runs ceremonies. Sources, in order: `--operator-user`,
//! `/proc/self/loginuid`, then the variables sudo, pkexec and doas set. A direct root login
//! with no login uid leaves the operator unknown, which is NOT CHECKED, never a pass.

use std::path::Path;

use super::{
    accounts::{AccountDb, Context, Gr, Lookup, Pw},
    combine,
    sys::{OperatorVar, Sys},
    Check, Finding, OPER_01, OPER_02,
};

/// The kernel's "unset" login uid ((uid_t)-1).
const LOGINUID_UNSET: u32 = u32::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Flag,
    LoginUid,
    Env(OperatorVar),
}

#[derive(Clone, Debug, Default)]
pub struct Operator {
    pub uid: Option<u32>,
    pub source: Option<Source>,
    /// Why the operator is unknown, when it is.
    pub note: Option<String>,
}

impl Operator {
    pub fn source_name(&self) -> String {
        match &self.source {
            Some(Source::Flag) => "--operator-user".into(),
            Some(Source::LoginUid) => "/proc/self/loginuid".into(),
            Some(Source::Env(v)) => v.name().into(),
            None => match &self.note {
                Some(n) => format!("unknown: {n}"),
                None => "unknown".into(),
            },
        }
    }
}

/// `/proc/self/loginuid` content to a uid: decimal digits only (one trailing newline allowed),
/// and not the unset value. Shared vector: `tests/fixtures/isolation/loginuid/manifest.tsv`.
pub fn parse_loginuid(content: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(content).ok()?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().filter(|u| *u != LOGINUID_UNSET)
}

pub fn identify(sys: &dyn Sys, db: &AccountDb, flag: Option<&str>) -> Operator {
    let by_name = |name: &str, source: Source| match db.user(name) {
        Lookup::Found(p) => Operator {
            uid: Some(p.uid),
            source: Some(source),
            note: None,
        },
        Lookup::Absent => Operator {
            note: Some(format!("account {name} does not exist")),
            ..Operator::default()
        },
        Lookup::Unknown(e) => Operator {
            note: Some(e),
            ..Operator::default()
        },
    };
    if let Some(name) = flag {
        return by_name(name, Source::Flag);
    }
    if let Ok(b) = sys.read_file(Path::new("/proc/self/loginuid"), 64) {
        if let Some(uid) = parse_loginuid(&b) {
            return Operator {
                uid: Some(uid),
                source: Some(Source::LoginUid),
                note: None,
            };
        }
    }
    // A variable naming root says root ran the elevation tool: the human is still unknown.
    let mut note = "direct root login with no login uid".to_string();
    for var in [OperatorVar::SudoUid, OperatorVar::PkexecUid] {
        if let Some(v) = sys.operator_env(var) {
            match v.parse::<u32>() {
                Ok(0) => note = format!("{} names root", var.name()),
                Ok(uid) => {
                    return Operator {
                        uid: Some(uid),
                        source: Some(Source::Env(var)),
                        note: None,
                    }
                }
                Err(_) => {}
            }
        }
    }
    if let Some(name) = sys.operator_env(OperatorVar::DoasUser) {
        if !name.is_empty() && !name.contains([':', '/', '\n']) {
            let op = by_name(&name, Source::Env(OperatorVar::DoasUser));
            if op.uid != Some(0) {
                return op;
            }
            note = "DOAS_USER names root".into();
        }
    }
    Operator {
        note: Some(note),
        ..Operator::default()
    }
}

pub fn checks(ctx: &Context) -> Vec<Check> {
    vec![oper01(ctx), oper02(ctx)]
}

fn oper01(ctx: &Context) -> Check {
    let check = Check::new(&OPER_01);
    match ctx.operator.uid {
        Some(uid) => check
            .pass(
                "operator_known",
                format!("operator uid {uid}, from {}", ctx.operator.source_name()),
            )
            .with("source", ctx.operator.source_name()),
        None => check.not_checked(
            "unknown_operator",
            format!(
                "the operator could not be identified ({}); pass --operator-user",
                ctx.operator.note.as_deref().unwrap_or("no source")
            ),
        ),
    }
}

fn oper02(ctx: &Context) -> Check {
    let op = match ctx.operator.uid {
        Some(u) => u,
        None => {
            return Check::new(&OPER_02).not_checked(
                "unknown_operator",
                "the operator could not be identified; pass --operator-user",
            )
        }
    };
    let mut findings = Vec::new();
    for a in &ctx.agents {
        findings.push(match &a.lookup {
            Lookup::Found(p) if p.uid == op => Finding::fail(
                "agent_is_operator",
                format!("agent {} is the operator's account (uid {op})", p.name),
            ),
            Lookup::Found(p) => Finding::pass(
                "agent_not_operator",
                format!(
                    "agent {} (uid {}) is not the operator (uid {op})",
                    p.name, p.uid
                ),
            ),
            Lookup::Absent => Finding::not_checked(
                "unknown_agent",
                format!("account {} does not exist", a.name),
            ),
            Lookup::Unknown(e) => Finding::not_checked("lookup_failed", e.clone()),
        });
    }
    if ctx.agents.is_empty() {
        findings.push(Finding::not_checked(
            "no_agent",
            "no agent account known; pass --agent-user or --agents-group",
        ));
    }
    findings.extend(match (&ctx.agents_group, ctx.db.user_by_uid(op)) {
        (None, _) => vec![Finding::not_checked(
            "no_agents_group",
            "no --agents-group given, so the operator's membership was not checked",
        )],
        (Some((g, Lookup::Found(gr))), Lookup::Found(pw)) => membership(ctx, op, &pw, g, gr),
        (Some(_), Lookup::Absent) => vec![Finding::not_checked(
            "operator_unnamed",
            format!(
                "operator uid {op} has no account name, so its group membership was not checked"
            ),
        )],
        (Some(_), Lookup::Unknown(e)) => vec![Finding::not_checked("lookup_failed", e)],
        (Some((g, Lookup::Absent)), _) => vec![Finding::not_checked(
            "no_agents_group",
            format!("agents group {g} does not exist"),
        )],
        (Some((_, Lookup::Unknown(e))), _) => {
            vec![Finding::not_checked("lookup_failed", e.clone())]
        }
    });
    combine(&OPER_02, &findings, ("not_run", "not run"))
}

/// One finding for each account of the operator's uid: is it in the agents group `gr`, given
/// as `g`? The operator is identified as a uid, and each account of that uid has its own
/// groups (ADR-0028 decision 71). `pw` is the account the lookup by uid answered. Every known
/// account is judged also when they may not be all, which is a finding of its own.
fn membership(ctx: &Context, op: u32, pw: &Pw, g: &str, gr: &Gr) -> Vec<Finding> {
    let (accounts, incomplete) = ctx.db.known_accounts_of_uid(op, pw);
    let member = |p: &Pw| {
        Finding::fail(
            "operator_in_agents_group",
            format!("the operator account {} is a member of {g}", p.name),
        )
    };
    let mut findings: Vec<Finding> = accounts
        .iter()
        .map(|p| {
            // What the account and group entries say needs no answer from `id`.
            if p.gid == gr.gid || gr.members.contains(&p.name) {
                return member(p);
            }
            match ctx.db.gids_of(p) {
                Ok(gids) if gids.contains(&gr.gid) => member(p),
                Ok(_) => Finding::pass(
                    "operator_not_in_agents_group",
                    format!("the operator account {} is not a member of {g}", p.name),
                ),
                Err(e) => Finding::not_checked("groups_unknown", e),
            }
        })
        .collect();
    findings.extend(incomplete.map(|e| Finding::not_checked("lookup_failed", e)));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_loginuid_vectors_parse_as_expected() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/isolation/loginuid/manifest.tsv"
        ))
        .unwrap();
        let mut n = 0;
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (raw, want) = line.split_once('\t').unwrap();
            let content = raw.replace("\\n", "\n");
            let got = parse_loginuid(content.as_bytes());
            let want = if want == "unset" {
                None
            } else {
                Some(want.parse().unwrap())
            };
            assert_eq!(got, want, "{raw:?}");
            n += 1;
        }
        assert!(n >= 8);
    }
}
