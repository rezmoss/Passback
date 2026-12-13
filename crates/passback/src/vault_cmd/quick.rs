//! Quick unlock on this device (Touch ID, PIN): `quick-unlock on|off|status`, and
//! trying it before the master password is asked for.
//!
//! Quick unlock is only offered where someone is there to touch the sensor or type
//! the PIN: never for `--password-stdin` (a script gives the password every time)
//! and never for steps that always want the password (Secret Key, emergency kit,
//! password change).

use clap::Subcommand;
use passback_vault::{
    Notice, Vault, VaultError,
    quick::{Kind, LIFETIME_MS, MAX_PIN, MIN_PIN, QuickError},
};
use serde_json::json;

use super::{Failure, Input, Res, VaultArgs, line, now_ms, open_confirmed, paths, print_json, utc, write_out};

/// The PIN prompt. The web page answers it from its own field (see `daemon`).
pub(crate) const PIN_PROMPT: &str = "Quick unlock PIN (empty for the master password): ";

/// The prompt for a passkey's PRF output (hex). Only the web page answers it.
pub(crate) const PASSKEY_PROMPT: &str = "Passkey PRF output (hex): ";

/// The text the Touch ID prompt shows.
const REASON: &str = "unlock your Passback vault";

/// `quick-unlock` subcommands.
#[derive(Subcommand, Debug)]
pub enum QuickCmd {
    /// Turn quick unlock on for this vault on this device (asks for the master
    /// password). It lasts 14 days, and ends with a password change, the kill switch
    /// or 5 wrong PINs. The vault file is unchanged: on any other device, or after
    /// that, the password and Secret Key are needed as always.
    On {
        /// Touch ID (a finger enrolled now; enrolling another one ends it).
        #[arg(long, group = "how", required_unless_present_any = ["pin", "passkey"])]
        touch_id: bool,
        /// A PIN of at least 6 characters, checked by the Secure Enclave.
        #[arg(long, group = "how")]
        pin: bool,
        /// A passkey (WebAuthn PRF): set up from the web UI's Access page, which
        /// runs this with the passkey's id and reads its PRF output (hex) after the
        /// master password.
        #[arg(long, group = "how", requires = "credential_id")]
        passkey: bool,
        /// The passkey's credential id (hex), with --passkey.
        #[arg(long, value_name = "HEX", requires = "passkey")]
        credential_id: Option<String>,
    },
    /// Turn quick unlock off for this vault on this device (no password needed):
    /// Touch ID / PIN, or with --passkey the passkey.
    Off {
        /// Turn the passkey off instead.
        #[arg(long)]
        passkey: bool,
    },
    /// Whether quick unlock is on here, and what this device can do.
    Status,
}

/// stdin lines with `--password-stdin` (`None`: reads nothing, no unlock).
pub(super) fn stdin_lines(cmd: &QuickCmd) -> Option<usize> {
    match cmd {
        QuickCmd::On { pin: true, .. } | QuickCmd::On { passkey: true, .. } => Some(2),
        QuickCmd::On { .. } => Some(1),
        QuickCmd::Off { .. } | QuickCmd::Status => None,
    }
}

pub(super) fn run(cmd: QuickCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    match cmd {
        QuickCmd::On {
            passkey: true,
            credential_id,
            ..
        } => {
            let id = credential_id
                .as_deref()
                .and_then(|h| hex::decode(h).ok())
                .filter(|b| !b.is_empty() && b.len() <= passback_vault::quick::MAX_CREDENTIAL_ID)
                .ok_or_else(|| Failure::usage("--credential-id must be the passkey's id in hex"))?;
            let (mut v, _, _) = open_confirmed(args, input)?;
            let prf = read_prf(input)?;
            let now = now_ms();
            v.enable_passkey(&id, &prf, now)?;
            let until = utc(now + LIFETIME_MS);
            if json_out {
                print_json(json!({"status": "on", "kind": "passkey", "expires": until}))?;
            } else {
                say!("passkey unlock on for this vault on this device, until {until}");
            }
        }
        QuickCmd::On { touch_id, .. } => {
            let kind = if touch_id { Kind::TouchId } else { Kind::Pin };
            // Before the password: say at once if this device can't do it.
            passback_vault::quick::available(kind).map_err(VaultError::from)?;
            let (mut v, _, _) = open_confirmed(args, input)?;
            let pin = match kind {
                Kind::Pin => {
                    let pin = input.secret(&format!("New quick unlock PIN (at least {MIN_PIN} characters): "))?;
                    if input.stdin.is_none() {
                        let again = input.secret("Repeat the PIN: ")?;
                        if *again != *pin {
                            return Err(Failure::usage("the PINs don't match"));
                        }
                    }
                    if pin.chars().count() < MIN_PIN || pin.len() > MAX_PIN {
                        return Err(Failure::usage(QuickError::BadPin.to_string()));
                    }
                    Some(pin)
                }
                Kind::TouchId => None,
            };
            let now = now_ms();
            v.enable_quick(kind, pin.as_deref().map(|p| p.as_str()), now)?;
            let until = utc(now + LIFETIME_MS);
            if json_out {
                print_json(json!({"status": "on", "kind": kind.as_str(), "expires": until}))?;
            } else {
                say!(
                    "quick unlock on: {} for this vault on this device, until {until}",
                    match kind {
                        Kind::TouchId => "Touch ID",
                        Kind::Pin => "PIN",
                    }
                );
            }
        }
        QuickCmd::Off { passkey } => {
            let paths = paths(args, false)?;
            let was = if passkey {
                passback_vault::disable_passkey(&paths)?
            } else {
                passback_vault::disable_quick(&paths)?
            };
            if json_out {
                print_json(json!({"status": if was { "off" } else { "was off" }}))?;
            } else {
                say!(
                    "{}",
                    if was {
                        "quick unlock off"
                    } else {
                        "quick unlock was not on"
                    }
                );
            }
        }
        QuickCmd::Status => {
            let paths = paths(args, false)?;
            let st = passback_vault::quick_status(&paths)?;
            let pk = passback_vault::passkey_info(&paths)?.status;
            let can = |k| passback_vault::quick::available(k).err().map(|e| e.to_string());
            let (touch, pin) = (can(Kind::TouchId), can(Kind::Pin));
            if json_out {
                print_json(json!({
                    "on": st.is_some(),
                    "kind": st.as_ref().map(|s| s.kind.clone()),
                    "backend": st.as_ref().map(|s| s.backend.clone()),
                    "enrolled": st.as_ref().map(|s| utc(s.created_ms)),
                    "expires": st.as_ref().map(|s| utc(s.expires_ms)),
                    "wrong_pins": st.as_ref().map(|s| s.fails),
                    "touch_id_available": touch.is_none(),
                    "pin_available": pin.is_none(),
                    "passkey": pk.as_ref().map(|s| json!({
                        "enrolled": utc(s.created_ms), "expires": utc(s.expires_ms), "failed_tries": s.fails,
                    })),
                }))?;
            } else {
                match &st {
                    Some(s) => say!(
                        "quick unlock on: {} ({}), since {}, until {}{}",
                        line(&s.kind),
                        line(&s.backend),
                        utc(s.created_ms),
                        utc(s.expires_ms),
                        if s.fails > 0 {
                            format!("; {} wrong PIN(s)", s.fails)
                        } else {
                            String::new()
                        }
                    ),
                    None => say!("quick unlock off"),
                }
                match &pk {
                    Some(s) => say!("passkey unlock on, until {}", utc(s.expires_ms)),
                    None => say!("passkey unlock off (set it up from the web UI's Access page)"),
                }
                say!("Touch ID: {}", touch.as_deref().map_or("available", |e| e));
                say!("PIN: {}", pin.as_deref().map_or("available", |e| e));
            }
        }
    }
    Ok(())
}

/// A passkey's 32-byte PRF output, given as hex.
fn read_prf(input: &mut Input) -> Res<zeroize::Zeroizing<[u8; 32]>> {
    let text = input.secret(PASSKEY_PROMPT)?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.trim(), &mut out[..])
        .map_err(|_| Failure::usage("the passkey's PRF output must be 32 bytes in hex"))?;
    Ok(out)
}

/// Whether to offer quick unlock to this command: someone is there (no
/// `--password-stdin`), and the terminal (or the page) wants it.
fn offered(input: &Input) -> bool {
    input.stdin.is_none() && crate::io::quick_allowed()
}

/// Ask for the PIN, or announce the Touch ID prompt. `None`: the user chose the
/// password instead (an empty PIN).
fn ask(kind: Kind, input: &mut Input) -> Res<Option<zeroize::Zeroizing<String>>> {
    match kind {
        Kind::Pin => {
            let pin = input.secret(PIN_PROMPT)?;
            Ok((!pin.is_empty()).then_some(pin))
        }
        Kind::TouchId => {
            if crate::io::stderr_is_terminal() {
                note!("passback: confirm with Touch ID (cancel to type the master password)");
            }
            Ok(Some(zeroize::Zeroizing::new(String::new())))
        }
    }
}

/// Unlock with quick unlock if it is on here and offered; `None` means "ask for
/// the password" (off, declined, cancelled, wrong PIN: each said on stderr).
pub(super) fn try_unlock(args: &VaultArgs, input: &mut Input) -> Res<Option<(Vault, Vec<Notice>)>> {
    if !offered(input) {
        return Ok(None);
    }
    let paths = paths(args, false)?;
    if crate::io::quick_passkey() {
        let prf = read_prf(input)?;
        return match Vault::open_passkey(paths.clone(), &prf, now_ms()) {
            Ok(r) => Ok(Some(r)),
            Err(VaultError::Quick(e)) => {
                if matches!(e, QuickError::WrongPasskey { .. } | QuickError::TooManyFails) {
                    super::audit::log_failed_unlock(&paths);
                }
                note!("passback: {}", line(&e.to_string()));
                Ok(None)
            }
            Err(e) => Err(e.into()),
        };
    }
    let Ok(Some(kind)) = passback_vault::quick_kind(&paths) else {
        return Ok(None);
    };
    let Some(pin) = ask(kind, input)? else {
        return Ok(None);
    };
    let pin = (kind == Kind::Pin).then_some(pin.as_str());
    match Vault::open_quick(paths.clone(), pin, REASON, now_ms()) {
        Ok(r) => Ok(Some(r)),
        Err(VaultError::Quick(e)) => {
            if matches!(e, QuickError::WrongPin { .. } | QuickError::TooManyFails) {
                super::audit::log_failed_unlock(&paths);
            }
            note!("passback: {}", line(&e.to_string()));
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Confirm the user with quick unlock on an open vault (a new terminal on an
/// unlocked daemon, an item that asks again). `false`: ask for the password.
pub(super) fn try_confirm(v: &mut Vault, input: &mut Input) -> Res<bool> {
    if !offered(input) {
        return Ok(false);
    }
    let Some(kind) = v.quick_kind() else {
        return Ok(false);
    };
    let Some(pin) = ask(kind, input)? else {
        return Ok(false);
    };
    let pin = (kind == Kind::Pin).then_some(pin.as_str());
    match v.check_quick(pin, REASON, now_ms()) {
        Ok(()) => Ok(true),
        Err(VaultError::Quick(e)) => {
            if matches!(e, QuickError::WrongPin { .. } | QuickError::TooManyFails) {
                super::audit::log_refused(v);
            }
            note!("passback: {}", line(&e.to_string()));
            Ok(false)
        }
        Err(VaultError::WrongFactors) => {
            note!("passback: quick unlock is for another vault; turn it on again");
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

/// The kill switch's part on this device: every quick-unlock wrap goes, so the
/// next unlock needs the password. Works without the daemon.
pub(crate) fn kill(device: &std::path::Path) -> Result<usize, Failure> {
    passback_vault::disable_all_quick(device).map_err(|e| Failure::other(e.to_string()))
}
