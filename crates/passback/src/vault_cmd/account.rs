//! Protecting and recovering the vault: `change-password`, `kdf`, `backup`,
//! `device reset`, `secret-key show`, `emergency-kit`.
//!
//! stdin with `--password-stdin`: the master password; `change-password` reads the
//! current password, then the new one. `backup restore` and `device reset` move the
//! vault back to an older state on purpose, which rollback protection otherwise
//! refuses: they show what changes and ask for confirmation on the terminal (or take
//! `--yes`).

use std::path::PathBuf;

use clap::{Args, Subcommand};
use passback_crypto::kdf::KdfParams;
use passback_vault::backups::{self, Rewind, VaultChange};
use serde_json::json;

use super::{
    Factors, Failure, Input, Res, VaultArgs, line, now_ms, open_confirmed, paths, print_json, strength, utc, write_out,
};

/// `kdf` subcommands.
#[derive(Subcommand, Debug)]
pub enum KdfCmd {
    /// Show the vault's Argon2id parameters (no unlock needed).
    Show,
    /// Raise the vault's Argon2id parameters (default: the current defaults, 256 MiB,
    /// 3 iterations, 4 lanes). Unlocking gets slower, and so does guessing.
    Upgrade(KdfArgs),
}

/// Argon2id parameters for `kdf upgrade`.
#[derive(Args, Debug)]
pub struct KdfArgs {
    /// Memory in MiB.
    #[arg(long, value_name = "MIB")]
    memory_mib: Option<u32>,
    /// Iterations.
    #[arg(long, value_name = "N")]
    iterations: Option<u32>,
    /// Lanes.
    #[arg(long, value_name = "N")]
    parallelism: Option<u32>,
}

/// `backup` subcommands.
#[derive(Subcommand, Debug)]
pub enum BackupCmd {
    /// List this vault's backups, newest first (no unlock needed).
    List,
    /// Back up the vault file now (no unlock needed: the copy is encrypted as it is).
    Create,
    /// Delete one backup.
    Delete {
        /// Its name, as `backup list` shows it.
        name: String,
    },
    /// Put a backup's contents back as the vault: changes made since are undone, and
    /// items purged since come back. The current password stays; the vault as it is
    /// now is saved as a new backup first.
    Restore {
        /// A name from `backup list`, or the path of another copy of this vault's file.
        backup: String,
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

/// `device` subcommands.
#[derive(Subcommand, Debug)]
pub enum DeviceCmd {
    /// Bind the copy of the Secret Key this device keeps to its Secure Enclave
    /// (macOS): a copy of this device's state folder (a backup, another Mac set up
    /// from this one) then doesn't hold it, and opening the vault there needs the
    /// Secret Key from the emergency kit. Asks for the master password.
    Bind,
    /// Whether this device's copy of the Secret Key is bound to its hardware.
    Status,
    /// Trust the vault file as it is now on this device. Use it after a backup was
    /// restored on purpose on another device (this device then reports a rollback),
    /// or when this device's state for the vault was damaged. Never use it when you
    /// don't know why the vault went back: that is what rollback protection catches.
    Reset {
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

/// `secret-key` subcommands.
#[derive(Subcommand, Debug)]
pub enum SecretKeyCmd {
    /// Show the vault's Secret Key (asks for the master password).
    Show,
}

/// stdin lines a command of this module reads (`None`: none, it needs no unlock).
pub(super) fn stdin_lines(cmd: &super::VaultCmd) -> Option<usize> {
    use super::VaultCmd as C;
    match cmd {
        C::ChangePassword => Some(2),
        C::Device(DeviceCmd::Bind | DeviceCmd::Status) => Some(1),
        C::Kdf(KdfCmd::Show) | C::Backup(BackupCmd::List | BackupCmd::Create | BackupCmd::Delete { .. }) => None,
        _ => Some(1),
    }
}

/// Weak-password warning, judged on what unlocking uses (the NFKC form).
fn warn_if_weak(password: &str) {
    let normalized = passback_crypto::kdf::normalize_password(password);
    let st = strength::estimate(std::str::from_utf8(&normalized).unwrap_or_default(), &[]);
    if st.is_weak() {
        note!(
            "passback: warning: this master password is {} (strength {} of 4). It is the main protection \
             if the vault file is stolen; `passback generate passphrase` makes a strong one",
            st.label(),
            st.score
        );
    }
}

/// Move local backups to the new header after a change that is already saved: a
/// failure here never hides that the change happened. Returns the names not moved
/// and, if the folder couldn't be gone through at all, why.
fn reprotect(v: &passback_vault::Vault) -> (Vec<String>, Option<String>) {
    match v.reprotect_backups() {
        Ok(failed) => (failed, None),
        Err(e) => (vec![], Some(e.to_string())),
    }
}

fn report_backups(failed: &[String], error: Option<&str>) {
    if let Some(e) = error {
        note!(
            "passback: warning: the change is saved, but the backups couldn't be updated ({}); they may still \
             open with the old password: check the backups folder",
            line(e)
        );
    }
    if !failed.is_empty() {
        note!(
            "passback: warning: {} backup(s) couldn't be updated and may still open with the old password; \
             delete them with `passback backup delete NAME`:",
            failed.len()
        );
        for n in failed {
            note!("  {}", line(n));
        }
    }
    note!(
        "passback: copies of the vault file elsewhere (synced, on other disks, exports) still open with the old \
         password; a device that has seen this change refuses them as a rollback"
    );
}

pub(super) fn change_password(args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let (mut v, current, kf) = open_confirmed(args, input)?;
    let password = input.secret("New master password: ")?;
    if password.is_empty() {
        return Err(Failure::usage("the master password must not be empty"));
    }
    if input.stdin.is_none() {
        let again = input.secret("Repeat new master password: ")?;
        if *again != *password {
            return Err(Failure::usage("the passwords don't match"));
        }
    }
    // Compared as unlocking uses them (NFKC): "café" typed two ways is one password.
    let same = {
        let (a, b) = (
            passback_crypto::kdf::normalize_password(&password),
            passback_crypto::kdf::normalize_password(&current),
        );
        *a == *b
    };
    if same {
        return Err(Failure::usage("the new password is the same as the current one"));
    }
    warn_if_weak(&password);
    let kdf = v.account().header().unlock.kdf;
    v.change_unlock(&password, kf.as_deref().map(|k| k.as_slice()), kdf, now_ms())?;
    let (failed, error) = reprotect(&v);
    if json_out {
        print_json(json!({"status": "changed", "backups_not_updated": failed, "backups_error": error}))?;
    } else {
        say!("master password changed");
    }
    report_backups(&failed, error.as_deref());
    Ok(())
}

fn kdf_json(k: &KdfParams) -> serde_json::Value {
    json!({"m_mib": k.m_kib / 1024, "t": k.t, "p": k.p, "below_default": k.below_default()})
}

pub(super) fn kdf(cmd: KdfCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    match cmd {
        KdfCmd::Show => {
            let k = passback_vault::read_header(&paths(args, false)?)?.unlock.kdf;
            if json_out {
                print_json(kdf_json(&k))?;
            } else {
                say!("Argon2id m={} MiB t={} p={}", k.m_kib / 1024, k.t, k.p);
                if k.below_default() {
                    say!("below the current default; `passback kdf upgrade` raises it");
                }
            }
        }
        KdfCmd::Upgrade(a) => {
            let d = KdfParams::DEFAULT;
            let want = KdfParams {
                m_kib: a.memory_mib.map(|m| m.saturating_mul(1024)).unwrap_or(d.m_kib),
                t: a.iterations.unwrap_or(d.t),
                p: a.parallelism.unwrap_or(d.p),
            };
            want.validate()
                .map_err(|e| Failure::usage(format!("KDF parameters rejected: {e}")))?;
            let (mut v, password, kf) = open_confirmed(args, input)?;
            let now = v.account().header().unlock.kdf;
            if want.m_kib < now.m_kib || want.t < now.t {
                return Err(Failure::usage(format!(
                    "that would lower the cost (now m={} MiB t={}); give at least the current values",
                    now.m_kib / 1024,
                    now.t
                )));
            }
            if want == now {
                if json_out {
                    print_json(json!({"status": "unchanged", "kdf": kdf_json(&now)}))?;
                } else {
                    say!("already at m={} MiB t={} p={}", now.m_kib / 1024, now.t, now.p);
                }
                return Ok(());
            }
            v.change_unlock(&password, kf.as_deref().map(|k| k.as_slice()), want, now_ms())?;
            let (failed, error) = reprotect(&v);
            if json_out {
                print_json(json!({
                    "status": "changed", "kdf": kdf_json(&want), "backups_not_updated": failed, "backups_error": error,
                }))?;
            } else {
                say!("Argon2id now m={} MiB t={} p={}", want.m_kib / 1024, want.t, want.p);
            }
            report_backups(&failed, error.as_deref());
        }
    }
    Ok(())
}

/// Without a terminal to confirm on, `--yes` is required (checked before the unlock).
fn needs_yes(yes: bool, input: &Input, what: &str) -> Res<()> {
    if !yes && input.stdin.is_some() {
        return Err(Failure::usage(format!("{what} needs --yes with --password-stdin")));
    }
    Ok(())
}

/// Ask on the terminal before rewinding (never from stdin, which may carry the
/// password), unless `--yes`.
fn confirm(yes: bool, input: &Input, what: &str) -> Res<()> {
    needs_yes(yes, input, what)?;
    if yes {
        return Ok(());
    }
    let answer = input_terminal("Type yes to continue (typing is hidden): ")?;
    if answer.trim() != "yes" {
        return Err(Failure::other("cancelled; nothing was changed"));
    }
    Ok(())
}

fn input_terminal(prompt: &str) -> Res<zeroize::Zeroizing<String>> {
    crate::io::secret(prompt).map_err(|e| Failure::usage(format!("cannot read from the terminal ({e})")))
}

fn show_changes(changes: &[VaultChange], json_out: bool) -> serde_json::Value {
    let list: Vec<serde_json::Value> = changes
        .iter()
        .map(|c| json!({"vault": hex::encode(c.vault), "seen": c.seen, "after": c.after}))
        .collect();
    if !json_out {
        for c in changes {
            let id = hex::encode(&c.vault[..4]);
            let msg = match (c.seen, c.after) {
                (Some(s), Some(a)) if a < s => format!("goes back from version {s} to {a}"),
                (Some(s), Some(a)) if a > s => format!("goes from version {s} to {a}"),
                (Some(s), Some(_)) => format!("stays at version {s}"),
                (None, Some(a)) => format!("version {a} (not seen on this device before)"),
                (Some(s), None) => format!("version {s}, not in the restored file: removed"),
                (None, None) => continue,
            };
            note!("passback: vault {id}… {msg}");
        }
    }
    serde_json::Value::Array(list)
}

pub(super) fn backup(cmd: BackupCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    match cmd {
        BackupCmd::List => {
            let list = backups::list(&paths(args, false)?)?;
            if json_out {
                let l: Vec<_> = list
                    .iter()
                    .map(|b| json!({"name": b.name, "path": b.path.display().to_string(), "time_ms": b.time_ms, "size": b.size}))
                    .collect();
                print_json(json!({ "backups": l }))?;
            } else if list.is_empty() {
                say!("no backups yet");
            } else {
                for b in &list {
                    say!("{}  {}  {} KiB", line(&b.name), utc(b.time_ms), b.size.div_ceil(1024));
                }
            }
        }
        BackupCmd::Create => {
            let p = backups::create(&paths(args, false)?, now_ms())?;
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if json_out {
                print_json(json!({"name": name, "path": p.display().to_string()}))?;
            } else {
                say!("backed up as {}", line(&name));
            }
        }
        BackupCmd::Delete { name } => {
            backups::delete(&paths(args, false)?, &name)?;
            if json_out {
                print_json(json!({"name": name, "status": "deleted"}))?;
            } else {
                say!("deleted {}", line(&name));
            }
        }
        BackupCmd::Restore { backup, yes } => {
            needs_yes(yes, input, "restoring a backup")?;
            let mut f = Factors::read(args, input, true)?;
            let mut plan = f.with(input, |p, u| Rewind::prepare_restore(p, u, &backup, now_ms()))?;
            let changes = show_changes(plan.changes(), json_out);
            confirm(yes, input, "restoring a backup")?;
            plan.audit("backup-restore", &super::audit::client(), &backup, now_ms())?;
            let saved = plan.commit(now_ms())?;
            let saved = saved.and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
            if json_out {
                print_json(json!({"status": "restored", "vaults": changes, "previous_saved_as": saved}))?;
            } else {
                say!("restored");
                if let Some(s) = &saved {
                    say!("the vault as it was is saved as backup {}", line(s));
                }
            }
            note!(
                "passback: other devices that saw a newer state will report a rollback; run \
                 `passback device reset` there once you have checked why"
            );
        }
    }
    Ok(())
}

pub(super) fn device(cmd: DeviceCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let yes = match cmd {
        DeviceCmd::Reset { yes } => yes,
        DeviceCmd::Bind => {
            let (mut v, _, _) = open_confirmed(args, input)?;
            if v.secret_key().is_none() {
                return Err(Failure::usage(
                    "this vault doesn't use a Secret Key; there is nothing to bind",
                ));
            }
            v.bind_device()?;
            if json_out {
                print_json(json!({"status": "bound"}))?;
            } else {
                say!(
                    "this device's copy of the Secret Key is now sealed to its Secure Enclave; keep the emergency kit: \
                     on another machine (even one set up from this one) you'll need it"
                );
            }
            return Ok(());
        }
        DeviceCmd::Status => {
            let (v, _, _) = open_confirmed(args, input)?;
            let (bound, hw) = v.device_binding();
            if json_out {
                print_json(json!({"bound": bound, "hardware": hw}))?;
            } else if bound {
                say!(
                    "the Secret Key on this device is bound to its {}",
                    hw.as_deref().unwrap_or("hardware")
                );
            } else {
                say!("the Secret Key on this device is stored unbound (`passback device bind` binds it)");
            }
            return Ok(());
        }
    };
    needs_yes(yes, input, "resetting this device's checkpoints")?;
    let mut f = Factors::read(args, input, false)?;
    let mut plan = f.with(input, Rewind::prepare_reset)?;
    let changes = show_changes(plan.changes(), json_out);
    confirm(yes, input, "resetting this device's checkpoints")?;
    plan.audit("device-reset", &super::audit::client(), "", now_ms())?;
    plan.commit(now_ms())?;
    if json_out {
        print_json(json!({"status": "reset", "vaults": changes}))?;
    } else {
        say!("this device now trusts the vault as it is");
    }
    Ok(())
}

pub(super) fn secret_key(cmd: SecretKeyCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let SecretKeyCmd::Show = cmd;
    let (v, _, _) = open_confirmed(args, input)?;
    let text = v.secret_key().map(|k| k.to_display());
    if json_out {
        print_json(json!({"secret_key": text.as_ref().map(|t| t.as_str())}))?;
    } else {
        match &text {
            Some(t) => say!("{}", t.as_str()),
            None => note!("passback: this vault doesn't use a Secret Key"),
        }
    }
    Ok(())
}

pub(super) fn emergency_kit(out: PathBuf, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let to_stdout = out.as_os_str() == "-";
    if to_stdout && json_out {
        return Err(Failure::usage(
            "--json with --out -: the kit itself is the output; write it to a file to get JSON",
        ));
    }
    if !to_stdout && std::fs::symlink_metadata(&out).is_ok() {
        return Err(Failure::usage(
            "--out exists; give a new file name (it is never overwritten)",
        ));
    }
    let (v, _, kf) = open_confirmed(args, input)?;
    let sk = v.secret_key().map(|k| k.to_display());
    let mut kit = zeroize::Zeroizing::new(String::with_capacity(2048));
    kit.push_str(&format!(
        "PASSBACK EMERGENCY KIT\n\
         Made {}\n\n\
         Keep this somewhere safe and offline (printed, in a safe). With it and your master\n\
         password, your vault opens on any device. Whoever has both can open it too.\n\n\
         Account ID:       {}\n\
         Vault file:       {}\n",
        utc(now_ms()),
        hex::encode(v.account().account_id()),
        // A file name can hold terminal controls; the kit is meant to be displayed.
        line(&v.paths().vault.display().to_string()),
    ));
    match &sk {
        Some(k) => {
            kit.push_str("Secret Key:       ");
            kit.push_str(k);
            kit.push('\n');
        }
        None => kit.push_str("Secret Key:       none (this vault opens with the password alone)\n"),
    }
    kit.push_str(if kf.is_some() {
        "Key file:         needed (keep a copy of it apart from this kit)\n"
    } else {
        "Key file:         not used\n"
    });
    kit.push_str(
        "Master password:  ________________________________  (write it by hand, or remember it)\n\n\
         To open the vault on a new device: copy the vault file there, run any command\n\
         (e.g. `passback --vault FILE list`) and type the Secret Key when asked.\n",
    );
    let written = if to_stdout {
        say!("{}", kit.trim_end());
        None
    } else {
        super::write_new_file(&out, kit.as_bytes())?;
        Some(out.display().to_string())
    };
    if json_out {
        print_json(json!({"written": written}))?;
    } else if let Some(p) = &written {
        note!(
            "passback: emergency kit written to {} (owner-only); print it, then delete the file",
            line(p)
        );
    }
    Ok(())
}
