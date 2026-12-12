//! `passback shell`: one unlock for many commands, locked again after a while
//! without use.
//!
//! The unlocked vault lives in one process-wide slot between commands. A command
//! takes it out while it runs (so it can't be locked midway) and puts it back when
//! done. A watcher thread drops it (keys are wiped, the vault's file lock is
//! released) once nothing has used it for the idle time, also while the shell is
//! waiting for input. The next command asks for the master password again. Steps
//! that show or change secrets of the account itself (Secret Key, emergency kit,
//! password, KDF) ask for the master password even while unlocked.
//!
//! Command lines are read from the terminal (echo on: secrets are never typed on a
//! command line; they are refused there as everywhere else) and split like a shell
//! does: whitespace separates words, '…' quotes literally, "…" quotes with `\"` and
//! `\\` escapes, a backslash outside quotes escapes the next character.

use std::{
    io::{BufRead, IsTerminal, Read, Write},
    process::ExitCode,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use clap::Parser;
use passback_vault::Vault;

use crate::{Cli, Cmd, vault_cmd};

struct Session {
    vault: Option<Vault>,
    used: Instant,
    lock_after: Duration,
}

/// `None` outside a shell.
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn session() -> MutexGuard<'static, Option<Session>> {
    SESSION.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a shell session is running in this process.
pub(crate) fn active() -> bool {
    session().is_some()
}

/// The shell's unlocked vault, taken out for one command (`None` outside a shell, or
/// when it is locked).
pub(crate) fn take() -> Option<Vault> {
    session().as_mut().and_then(|s| s.vault.take())
}

/// Give a command's vault back to the shell (outside a shell: lock it now).
pub(crate) fn give_back(v: Vault) {
    let mut g = session();
    match g.as_mut() {
        Some(s) => {
            s.vault = Some(v);
            s.used = Instant::now();
        }
        None => {
            drop(g);
            drop(v);
        }
    }
}

/// Lock now (the vault is dropped under the session mutex, see [`watch`]). True if
/// it was unlocked.
fn lock_now() -> bool {
    let mut g = session();
    let was = g.as_ref().is_some_and(|s| s.vault.is_some());
    if let Some(s) = g.as_mut() {
        s.vault = None;
    }
    was
}

/// Longest command line accepted.
const MAX_LINE: u64 = 64 * 1024;

/// Split a command line into words (see the module doc). `Err` for an unclosed quote.
pub(crate) fn split(line: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if let Some(w) = word.take() {
                    words.push(w);
                }
            }
            '\'' => {
                let w = word.get_or_insert_with(String::new);
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => w.push(c),
                        None => return Err("unclosed '"),
                    }
                }
            }
            '"' => {
                let w = word.get_or_insert_with(String::new);
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(c @ ('"' | '\\')) => w.push(c),
                            Some(c) => {
                                w.push('\\');
                                w.push(c);
                            }
                            None => return Err("unclosed \""),
                        },
                        Some(c) => w.push(c),
                        None => return Err("unclosed \""),
                    }
                }
            }
            '\\' => match chars.next() {
                Some(c) => word.get_or_insert_with(String::new).push(c),
                None => return Err("a line can't end with \\"),
            },
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

const HELP: &str = "Type any passback command without `passback` (e.g. `list`, `get github`), or:\n  \
                    lock   lock now (the next command asks for the master password)\n  \
                    exit   leave the shell (also Ctrl-D)\n\
                    Options that choose the vault or unlock it (--vault, --key-file, --secret-key-file,\n\
                    --password-stdin) are given when starting the shell.";

/// Run the shell. `args` choose and unlock the vault for the whole session.
pub(crate) fn run(args: vault_cmd::VaultArgs, lock_after: Duration, hardening: &passback_harden::Report) -> ExitCode {
    if !std::io::stdin().is_terminal() {
        note!("passback: shell needs a terminal; scripts run single commands (with --password-stdin)");
        return ExitCode::from(2);
    }
    if args.password_stdin {
        note!("passback: shell reads the master password from the terminal; --password-stdin is for single commands");
        return ExitCode::from(2);
    }
    let vault = match vault_cmd::unlock_for_shell(&args) {
        Ok(v) => v,
        Err(f) => return crate::report_failure(&f),
    };
    *session() = Some(Session {
        vault: Some(vault),
        used: Instant::now(),
        lock_after,
    });
    std::thread::spawn(watch);
    note!(
        "passback: unlocked; locks after {} s without use. `help` lists what you can type, `exit` leaves",
        lock_after.as_secs()
    );

    let stdin = std::io::stdin();
    loop {
        {
            let mut err = std::io::stderr().lock();
            let locked = session().as_ref().is_none_or(|s| s.vault.is_none());
            let _ = write!(err, "{}", if locked { "passback (locked)> " } else { "passback> " });
            let _ = err.flush();
        }
        let mut buf = Vec::new();
        match stdin.lock().take(MAX_LINE + 1).read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                note!("passback: cannot read the command line: {e}");
                break;
            }
        }
        if buf.len() as u64 > MAX_LINE {
            note!("passback: line too long");
            // Drop the rest of it.
            let _ = stdin.lock().read_until(b'\n', &mut Vec::new());
            continue;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            note!("passback: the line is not UTF-8");
            continue;
        };
        let words = match split(text) {
            Ok(w) => w,
            Err(e) => {
                note!("passback: {e}");
                continue;
            }
        };
        match words.first().map(String::as_str) {
            None => continue,
            Some("exit" | "quit") if words.len() == 1 => break,
            Some("help") if words.len() == 1 => {
                note!("{HELP}");
                continue;
            }
            Some("lock") if words.len() == 1 => {
                lock_now();
                note!("passback: locked");
                continue;
            }
            _ => {}
        }
        let cli = match Cli::try_parse_from(std::iter::once("passback".to_owned()).chain(words)) {
            Ok(c) => c,
            Err(e) => {
                let _ = e.print();
                continue;
            }
        };
        let given = &cli.vault;
        if given.vault.is_some() || given.key_file.is_some() || given.secret_key_file.is_some() || given.password_stdin
        {
            note!(
                "passback: --vault, --key-file, --secret-key-file and --password-stdin are set when starting the shell"
            );
            continue;
        }
        if let Cmd::Shell { .. } = cli.cmd {
            note!("passback: already in a shell");
            continue;
        }
        if let Cmd::Vault(c) = &cli.cmd {
            match c.as_ref() {
                vault_cmd::VaultCmd::Init { .. } => {
                    note!("passback: init is not available in the shell");
                    continue;
                }
                // These take the vault's lock themselves.
                c if vault_cmd::needs_own_lock(c) => {
                    lock_now();
                }
                _ => {}
            }
        }
        let cli = Cli {
            vault: args.clone(),
            ..cli
        };
        let _ = crate::execute(cli, hardening);
    }
    // Lock, and stop the watcher.
    let _ = session().take();
    ExitCode::SUCCESS
}

/// Lock the shell's vault once it has gone unused for the idle time.
fn watch() {
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let mut g = session();
        let Some(s) = g.as_mut() else { return };
        if s.vault.is_some() && s.used.elapsed() >= s.lock_after {
            let secs = s.lock_after.as_secs();
            // Dropped while the session is still held: a command waits until the keys
            // are wiped and the vault's file lock is released, instead of finding the
            // slot empty while the lock is still taken (a spurious "in use").
            s.vault = None;
            drop(g);
            note!("\npassback: locked after {secs} s without use");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn command_lines_split_like_a_shell() {
        let ok = |l: &str| split(l).unwrap();
        assert_eq!(ok("  get   github  "), ["get", "github"]);
        assert_eq!(
            ok(r#"add login --title "My bank" --tag 'a b'"#),
            ["add", "login", "--title", "My bank", "--tag", "a b"]
        );
        assert_eq!(ok(r#"get "say \"hi\" \\ \n""#), ["get", r#"say "hi" \ \n"#]);
        assert_eq!(ok(r"get a\ b 'it''s' x"), ["get", "a b", "its", "x"]);
        assert_eq!(ok(r#"search -- "" x"#), ["search", "--", "", "x"]);
        assert_eq!(ok("get ünïcödé"), ["get", "ünïcödé"]);
        assert!(ok("").is_empty());
        for bad in ["get 'x", "get \"x", "get x\\", r#"get "x\"#] {
            assert!(split(bad).is_err(), "{bad:?}");
        }
    }
}
