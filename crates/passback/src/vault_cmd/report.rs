//! `passback report health|expiry|breach`: security reports. They name items and
//! fields and say what is wrong; they never show a secret value.

use std::path::PathBuf;

use clap::Subcommand;
use passback_vault::{
    VaultError,
    reports::{
        ALL_CHECKS, CHECKS, DEFAULT_EXPIRY_DAYS, DEFAULT_OLD_DAYS, Finding, HealthOptions, Issue, PwnedError,
        PwnedFile, Report,
    },
};
use serde_json::{Value, json};

use super::{Failure, Input, Res, VaultArgs, line, now_ms, open, print_json, utc, write_out};

/// `report` subcommands.
#[derive(Subcommand, Debug)]
pub enum ReportCmd {
    /// Weak, reused and old passwords (in live items; trash is skipped).
    Health {
        /// Report passwords unchanged for this many days (0: don't check age).
        #[arg(long, value_name = "DAYS", default_value_t = DEFAULT_OLD_DAYS)]
        old_days: u32,
        #[command(flatten)]
        common: Common,
    },
    /// Items whose expiry date, or a card's expiry month, is past or due soon.
    Expiry {
        /// How many days ahead to look.
        #[arg(long, value_name = "DAYS", default_value_t = DEFAULT_EXPIRY_DAYS)]
        days: u32,
        #[command(flatten)]
        common: Common,
    },
    /// Passwords found in a Pwned Passwords SHA-1 file (the one "ordered by hash",
    /// from haveibeenpwned.com/Passwords). Searched locally; nothing is sent anywhere.
    Breach {
        /// The downloaded file (`HASH:COUNT` lines).
        #[arg(long, value_name = "FILE")]
        hibp_file: PathBuf,
        #[command(flatten)]
        common: Common,
    },
}

/// Options every report takes.
#[derive(clap::Args, Debug)]
pub struct Common {
    /// Only items in this vault (by name).
    #[arg(long = "in", value_name = "VAULT")]
    in_vault: Option<String>,
    /// Also list findings for items that excluded the check.
    #[arg(long)]
    show_excluded: bool,
}

/// A file that isn't a sorted Pwned Passwords file is a bad argument (exit 2); a
/// read failure is an operational one (exit 1).
fn pwned_failure(e: PwnedError) -> Failure {
    match e {
        PwnedError::Io(_) => Failure::other(e.to_string()),
        _ => Failure::usage(e.to_string()),
    }
}

/// `--exclude`/`--include` values must name a check (or `all`).
pub(super) fn check_names(names: &[String], flag: &str) -> Res<()> {
    for n in names {
        let n = n.trim().to_ascii_lowercase();
        if n != ALL_CHECKS && !CHECKS.contains(&n.as_str()) {
            return Err(Failure::usage(format!(
                "{flag} takes one of: {}, {ALL_CHECKS}",
                CHECKS.join(", ")
            )));
        }
    }
    Ok(())
}

pub(super) fn run(cmd: ReportCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let (common, title) = match &cmd {
        ReportCmd::Health { common, .. } => (common, "password(s)"),
        ReportCmd::Expiry { common, .. } => (common, "item(s)"),
        ReportCmd::Breach { common, .. } => (common, "password(s)"),
    };
    // The file is checked before the (slow) unlock: a wrong file fails at once.
    let mut pwned = match &cmd {
        ReportCmd::Breach { hibp_file, .. } => {
            // Regular files only, opened without blocking: a FIFO or device would hang.
            let f = passback_harden::fs::open_read(hibp_file, true)
                .map_err(|e| Failure::other(format!("cannot open the Pwned Passwords file: {e}")))?;
            Some(PwnedFile::new(std::io::BufReader::with_capacity(256, f)).map_err(pwned_failure)?)
        }
        _ => None,
    };
    let v = open(args, input)?;
    let only = common.in_vault.as_deref().map(|n| v.vault_named(n)).transpose()?;
    let report = match &cmd {
        ReportCmd::Health { old_days, .. } => v.health(
            only,
            HealthOptions {
                old_days: (*old_days > 0).then_some(*old_days),
                now_ms: now_ms(),
            },
        )?,
        ReportCmd::Expiry { days, .. } => v.expiry(only, *days, now_ms())?,
        ReportCmd::Breach { .. } => {
            let pwned = pwned.as_mut().expect("opened above");
            v.breach(only, pwned).map_err(|e| match e {
                // A file that turns out unsorted or malformed further in is still a bad argument.
                VaultError::Pwned(p) => pwned_failure(p),
                e => e.into(),
            })?
        }
    };
    if !report.unreadable.is_empty() {
        note!(
            "passback: {} item(s) can't be read by this version of Passback and weren't checked",
            report.unreadable.len()
        );
    }
    let titles: std::collections::BTreeMap<[u8; 16], String> =
        v.items()?.into_iter().map(|e| (e.id, e.item.title.clone())).collect();
    print(&report, common.show_excluded, json_out, title, &titles)
}

fn print(
    r: &Report,
    show_excluded: bool,
    json_out: bool,
    what: &str,
    titles: &std::collections::BTreeMap<[u8; 16], String>,
) -> Res<()> {
    let shown: Vec<&Finding> = r.findings.iter().filter(|f| show_excluded || !f.excluded).collect();
    let hidden = r.findings.len() - r.findings.iter().filter(|f| !f.excluded).count();
    let hidden = if show_excluded { 0 } else { hidden };
    let mut counts = serde_json::Map::new();
    for c in CHECKS {
        let n = r
            .findings
            .iter()
            .filter(|f| !f.excluded && f.issue.check() == c)
            .count();
        if n > 0 {
            counts.insert(c.into(), n.into());
        }
    }
    if json_out {
        let listed: std::collections::BTreeSet<usize> = shown
            .iter()
            .filter_map(|f| match f.issue {
                Issue::Reused { group, .. } => Some(group),
                _ => None,
            })
            .collect();
        return print_json(json!({
            "checked": r.checked,
            "findings": shown.iter().map(|f| to_json(f)).collect::<Vec<_>>(),
            "counts": counts,
            "excluded": r.findings.iter().filter(|f| f.excluded).count(),
            "unreadable": r.unreadable.iter().map(|(id, _)| hex::encode(id)).collect::<Vec<_>>(),
            // Only groups a shown finding refers to: exclusions hide the rest.
            "groups": r.groups.iter().enumerate().filter(|(i, _)| listed.contains(&(i + 1))).map(|(i, g)| json!({
                "group": i + 1,
                "members": g.iter().map(|(id, field)| json!({"id": hex::encode(id), "field_id": field})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }));
    }
    for f in &shown {
        let field = f
            .field
            .as_ref()
            .map_or_else(|| "expiry date".to_owned(), |(_, l)| l.clone());
        say!(
            "{:<7} {}  [{}]  {}: {}{}",
            f.issue.check(),
            line(&f.title),
            &hex::encode(f.id)[..8],
            line(&field),
            describe(f, &r.groups, titles),
            if f.excluded { "  (excluded)" } else { "" }
        );
    }
    let summary: Vec<String> = CHECKS
        .iter()
        .filter_map(|c| counts.get(*c).map(|n| format!("{n} {c}")))
        .collect();
    let mut tail = if summary.is_empty() {
        format!("no issues in {} {what}", r.checked)
    } else {
        format!("checked {} {what}: {}", r.checked, summary.join(", "))
    };
    if hidden > 0 {
        tail.push_str(&format!(" ({hidden} excluded; --show-excluded lists them)"));
    }
    say!("{tail}");
    Ok(())
}

/// Other items named in a reuse line; the rest are counted (`--json` lists them all).
const NAMED_OTHERS: usize = 3;

fn describe(
    f: &Finding,
    groups: &[Vec<([u8; 16], String)>],
    titles: &std::collections::BTreeMap<[u8; 16], String>,
) -> String {
    match &f.issue {
        Issue::Weak { score } => format!("strength {score} of 4"),
        Issue::Reused { group, size } => {
            let me = f.field.as_ref().map(|(id, _)| id.as_str());
            let names: Vec<String> = groups
                .get(group - 1)
                .into_iter()
                .flatten()
                .filter(|(id, field)| !(*id == f.id && Some(field.as_str()) == me))
                .take(NAMED_OTHERS)
                .map(|(id, _)| line(titles.get(id).map_or("?", String::as_str)).to_string())
                .collect();
            let more = (size - 1).saturating_sub(names.len());
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            format!("same value as {}{more} (group {group})", names.join(", "))
        }
        Issue::Old { days, since_ms } => format!("unchanged for {days} days (since {})", &utc(*since_ms)[..10]),
        Issue::Breached { count } => format!("found in breaches ({count} times)"),
        Issue::Expiring { date, days_left } => match *days_left {
            d if d < 0 => format!("expired {date} ({} days ago)", -d),
            0 => format!("expires today ({date})"),
            d => format!("expires {date} (in {d} days)"),
        },
    }
}

fn to_json(f: &Finding) -> Value {
    let mut o = json!({
        "check": f.issue.check(),
        "id": hex::encode(f.id),
        "vault": hex::encode(f.vault),
        "title": f.title,
        "type": f.kind.as_str(),
        "field_id": f.field.as_ref().map(|(id, _)| id),
        "field": f.field.as_ref().map(|(_, l)| l),
        "excluded": f.excluded,
    });
    let m = o.as_object_mut().expect("object");
    match &f.issue {
        Issue::Weak { score } => {
            m.insert("score".into(), (*score).into());
        }
        Issue::Reused { group, size } => {
            m.insert("group".into(), (*group).into());
            m.insert("size".into(), (*size).into());
        }
        Issue::Old { days, since_ms } => {
            m.insert("days".into(), (*days).into());
            m.insert("since".into(), (*since_ms).into());
        }
        Issue::Breached { count } => {
            m.insert("count".into(), (*count).into());
        }
        Issue::Expiring { date, days_left } => {
            m.insert("date".into(), date.clone().into());
            m.insert("days_left".into(), (*days_left).into());
        }
    }
    o
}
