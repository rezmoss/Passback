//! The audit log from the command line: what each command records, and `audit`
//! to read, verify and reset it.
//!
//! Every unlock is logged when it happens; a command that can't log its unlock
//! (log damaged) stops before it reads anything. Each command that uses the open
//! vault then logs one access per item it looked up (or one without an item) when
//! it is done. Failed unlocks are logged without a key.

use std::cell::RefCell;

use clap::Subcommand;
use passback_vault::{
    Vault,
    audit::{self, Logged},
};
use serde_json::json;

use super::{Held, Input, Res, VaultArgs, VaultCmd, line, now_ms, open, print_json, unlock_logged, utc, write_out};

/// `audit` subcommands.
#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    /// Show this device's log of the vault, verified (newest last).
    Show {
        /// Only the last N records.
        #[arg(long, value_name = "N")]
        last: Option<usize>,
    },
    /// Set a damaged log aside (kept, renamed) and start a new one.
    Reset,
}

thread_local! {
    /// What the running command does, for its audit entries.
    static ACCESS: RefCell<Option<(&'static str, String)>> = const { RefCell::new(None) };
}

thread_local! {
    /// Who the daemon is running the current command for.
    static REMOTE_CLIENT: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Name the client the daemon is running commands for on this thread (`None` when
/// done).
pub(crate) fn set_remote_client(name: Option<String>) {
    REMOTE_CLIENT.with(|c| *c.borrow_mut() = name);
}

/// Who is asking, for audit entries.
pub(super) fn client() -> String {
    if let Some(c) = REMOTE_CLIENT.with(|c| c.borrow().clone()) {
        return c;
    }
    match crate::held::holder() {
        Some(crate::held::Holder::Shell) => "shell".into(),
        Some(crate::held::Holder::Daemon) => "daemon".into(),
        None => "cli".into(),
    }
}

/// Log that the vault is being locked (`why`: idle, manual, exit...) by `client`.
/// Never reads the held slot (it is called with it locked).
pub(crate) fn log_lock(v: &mut Vault, why: &str, client: &str) {
    v.set_client(&clean(client));
    if let Err(e) = v.audit("lock", None, None, &clean(why), now_ms()) {
        note!(
            "passback: warning: the lock could not be written to the audit log: {}",
            line(&e.to_string())
        );
    }
}

/// Label and detail of `cmd`'s accesses. Details name fields or files, never values.
fn describe(cmd: &VaultCmd) -> (&'static str, String) {
    use VaultCmd as C;
    let (action, detail) = match cmd {
        C::Get {
            field: Some(f),
            qr: true,
            ..
        } => ("reveal", format!("field {f} (QR code)")),
        C::Get {
            field: Some(f),
            large: true,
            ..
        } => ("reveal", format!("field {f} (large type)")),
        C::Get { field: Some(f), .. } => ("reveal", format!("field {f}")),
        C::Get { reveal: true, .. } => ("reveal", String::new()),
        C::Get { .. } => ("view", String::new()),
        C::List { .. } | C::Folders | C::Tags => ("list", String::new()),
        C::Search { .. } => ("search", String::new()),
        C::Vaults(_) => ("vaults", String::new()),
        C::Move { .. } => ("move", String::new()),
        C::Attach { .. } => ("attach", String::new()),
        C::Detach { attachment, .. } => ("detach", attachment.clone()),
        C::Attachment { attachment, .. } => ("attachment-read", attachment.clone()),
        C::Add { .. } => ("add", String::new()),
        C::Edit { .. } => ("edit", String::new()),
        C::Rm { .. } => ("trash", String::new()),
        C::Restore { .. } => ("untrash", String::new()),
        C::Purge { .. } => ("purge", String::new()),
        C::History { restore: Some(n), .. } => ("history-restore", format!("version {n}")),
        C::History { .. } => ("history", String::new()),
        C::Totp { .. } => ("otp-code", String::new()),
        C::Generate { .. } => ("generate", String::new()),
        C::Report(_) => ("report", String::new()),
        C::Export(_) => ("export", String::new()),
        C::Import(_) => ("import", String::new()),
        C::Merge { .. } => ("merge", String::new()),
        C::Duplicates => ("duplicates", String::new()),
        C::MergeItems { .. } => ("merge-items", String::new()),
        C::ChangePassword => ("change-password", String::new()),
        C::Kdf(_) => ("kdf-upgrade", String::new()),
        C::Backup(_) => ("backup-restore", String::new()),
        C::Device(super::account::DeviceCmd::Bind) => ("device-bind", String::new()),
        C::Device(super::account::DeviceCmd::Status) => ("device-status", String::new()),
        C::Device(_) => ("device-reset", String::new()),
        C::SecretKey(_) => ("secret-key-show", String::new()),
        C::EmergencyKit { .. } => ("emergency-kit", String::new()),
        C::Audit(AuditCmd::Show { .. }) => ("audit-read", String::new()),
        C::Audit(AuditCmd::Reset) => ("audit-reset", String::new()),
        C::Ui { .. } => ("web-pair", String::new()),
        C::QuickUnlock(super::quick::QuickCmd::On { passkey: true, .. }) => ("quick-unlock-on", "passkey".into()),
        C::QuickUnlock(_) => ("quick-unlock-on", String::new()),
        C::Init { .. } | C::Strength => ("access", String::new()),
    };
    (action, clean(&detail))
}

/// A detail the log accepts: no control characters, bounded length.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(200)
        .collect()
}

/// Remember what `cmd` does for the entries [`log_access`] writes.
pub(super) fn begin(cmd: &VaultCmd) {
    let d = describe(cmd);
    ACCESS.with(|a| *a.borrow_mut() = Some(d));
}

/// Log the running command's accesses (called when its vault is put away).
pub(super) fn log_access(v: &mut Vault) {
    let (action, detail) = ACCESS.with(|a| a.borrow().clone()).unwrap_or(("access", String::new()));
    v.set_client(&client());
    let touched = v.take_touched();
    let now = now_ms();
    let result = if touched.is_empty() {
        v.audit(action, None, None, &detail, now)
    } else {
        touched
            .into_iter()
            .try_for_each(|(vault, item)| v.audit(action, Some(vault), Some(item), &detail, now))
    };
    if let Err(e) = result {
        note!(
            "passback: warning: this access could not be written to the audit log: {}",
            line(&e.to_string())
        );
    }
}

/// Log an unlock. A log that can't be written stops the command here, before it
/// reads anything.
pub(super) fn log_unlock(v: &mut Vault) -> Res<()> {
    v.set_client(&client());
    v.audit("unlock", None, None, "", now_ms())?;
    Ok(())
}

/// Log an unlock through quick unlock (Touch ID, PIN).
pub(super) fn log_quick_unlock(v: &mut Vault) -> Res<()> {
    v.set_client(&client());
    let how = if crate::io::quick_passkey() {
        "quick unlock (passkey)"
    } else {
        v.quick_kind().map_or("quick unlock", |k| match k {
            passback_vault::quick::Kind::TouchId => "quick unlock (Touch ID)",
            passback_vault::quick::Kind::Pin => "quick unlock (PIN)",
        })
    };
    v.audit("unlock", None, None, how, now_ms())?;
    Ok(())
}

/// Log a wrong password typed to use a vault that is already unlocked (shell,
/// daemon): nothing was accessed.
pub(super) fn log_refused(v: &mut Vault) {
    v.set_client(&client());
    if let Err(e) = v.audit("unlock-refused", None, None, "", now_ms()) {
        note!(
            "passback: warning: the refused attempt could not be written to the audit log: {}",
            line(&e.to_string())
        );
    }
}

/// Log a failed unlock of the vault at `paths` (best effort: the attempt already
/// failed; a log that can't take it is reported, not fatal).
pub(super) fn log_failed_unlock(paths: &passback_vault::paths::Paths) {
    if let Err(e) = audit::record_failed_unlock(paths, &client(), now_ms()) {
        note!(
            "passback: warning: the failed unlock could not be written to the audit log: {}",
            line(&e.to_string())
        );
    }
}

pub(super) fn run(cmd: AuditCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    match cmd {
        AuditCmd::Reset => {
            // Unlocked without logging (the log may be what is damaged); the unlock is
            // the first record of the new log, and the reset the second.
            // An already unlocked vault (daemon, shell) still needs the password: a
            // reset sets the log aside, so an unapproved client must not reach it.
            let mut v = match crate::held::take() {
                Some(mut v) => {
                    let checked = super::key_file(args).and_then(|kf| {
                        let password = input.secret("Master password: ")?;
                        Ok(v.check_password(&password, kf.as_deref().map(|k| k.as_slice()))?)
                    });
                    if let Err(e) = checked {
                        if e.code == 3 {
                            log_refused(&mut v);
                        }
                        crate::held::give_back_refused(v);
                        return Err(e);
                    }
                    if let Err(e) = super::locked_meanwhile() {
                        crate::held::give_back_refused(v);
                        return Err(e);
                    }
                    super::PASSWORD_NOW.with(|p| p.set(true));
                    crate::daemon::approve();
                    Held(Some(v))
                }
                None => Held(Some(unlock_logged(args, input, false)?.0)),
            };
            let kept = audit::reset(&mut v, now_ms())?;
            log_unlock(&mut v)?;
            let kept = kept.map(|p| p.display().to_string());
            if json_out {
                print_json(json!({"status": "reset", "kept_as": kept}))?;
            } else {
                match &kept {
                    Some(k) => say!("the old log is kept as {}", line(k)),
                    None => say!("there was no log to set aside"),
                }
            }
        }
        AuditCmd::Show { last } => {
            let v = open(args, input)?;
            let log = v.audit_log()?;
            let titles: std::collections::HashMap<_, _> = v
                .items()
                .map(|all| all.into_iter().map(|e| (e.id, e.item.title.clone())).collect())
                .unwrap_or_default();
            let skip = last.map_or(0, |n| log.records.len().saturating_sub(n));
            let shown = &log.records[skip..];
            if json_out {
                let rows: Vec<_> = shown
                    .iter()
                    .map(|r| match &r.record {
                        Logged::Event(e) => json!({
                            "seq": r.seq,
                            "time_ms": e.time_ms,
                            "action": e.action,
                            "vault": e.vault.map(hex::encode),
                            "item": e.item.map(hex::encode),
                            "title": e.item.and_then(|i| titles.get(&i).cloned()),
                            "client": e.client,
                            "detail": e.detail,
                            "confirmed": r.confirmed,
                        }),
                        Logged::Failed { time_ms, client } => json!({
                            "seq": r.seq,
                            "time_ms": time_ms,
                            "action": "unlock-failed",
                            "vault": null,
                            "item": null,
                            "title": null,
                            "client": client,
                            "detail": "",
                            "confirmed": r.confirmed,
                        }),
                    })
                    .collect();
                print_json(json!({
                    "verified": true,
                    "records": log.records.len(),
                    "checkpoints": log.checkpoints,
                    "log": rows,
                }))?;
            } else {
                say!(
                    "{} records, {} signed checkpoints, chain verified",
                    log.records.len(),
                    log.checkpoints
                );
                for r in shown {
                    let mark = if r.confirmed { " " } else { "?" };
                    match &r.record {
                        Logged::Event(e) => {
                            let what = e
                                .item
                                .map(|i| titles.get(&i).cloned().unwrap_or_else(|| hex::encode(&i[..4])))
                                .unwrap_or_default();
                            say!(
                                "{mark}{:>6} {} {:<16} {:<6} {} {}",
                                r.seq,
                                utc(e.time_ms),
                                e.action,
                                line(&e.client),
                                line(&what),
                                line(&e.detail)
                            );
                        }
                        Logged::Failed { time_ms, client } => say!(
                            "{mark}{:>6} {} {:<16} {:<6}",
                            r.seq,
                            utc(*time_ms),
                            "unlock-failed",
                            line(client)
                        ),
                    }
                }
                if shown.iter().any(|r| !r.confirmed) {
                    note!("passback: `?` marks records not yet covered by a signed checkpoint or this device's state");
                }
            }
        }
    }
    Ok(())
}
