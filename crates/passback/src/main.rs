//! The `passback` binary.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;

/// Write a line to stderr, ignoring failures: a closed or broken stderr must never
/// turn into a panic and change the exit code a script relies on.
macro_rules! note {
    ($($t:tt)*) => {{
        let mut text = format!($($t)*);
        text.push('\n');
        let _ = crate::io::err(text.as_bytes());
    }};
}

/// Every freed heap block is wiped first, so temporary copies of secrets made by
/// parsers, formatting or growing buffers don't stay behind in freed memory.
#[global_allocator]
static ALLOC: passback_harden::alloc::ZeroizeOnFree = passback_harden::alloc::ZeroizeOnFree::system();

mod build_info;
mod daemon;
mod held;
mod io;
mod shell;
mod vault_cmd;
mod web;

#[derive(Parser)]
#[command(
    name = "passback",
    version,
    about = "Open-source password and secrets manager",
    propagate_version = true
)]
struct Cli {
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    /// Run here even if a daemon (`passback serve`) serves this vault.
    #[arg(long, global = true)]
    no_daemon: bool,
    #[command(flatten)]
    vault: vault_cmd::VaultArgs,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(flatten)]
    Vault(Box<vault_cmd::VaultCmd>),
    /// Show version, build target and compiled-in features.
    Version,
    /// Run the cryptographic self-tests and report the result.
    Selftest,
    /// Show the security posture of this process and build: hardening, network, crypto suite.
    Security,
    /// Print the SHA-256 of this executable, to compare with the published release checksums.
    SelfHash,
    /// Unlock once and run commands until `exit`; the vault locks again after a while
    /// without use (default 5 minutes).
    Shell {
        /// Lock after this many seconds without use (1 to 86400).
        #[arg(long, value_name = "SECONDS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86_400))]
        lock_after: u64,
    },
    /// Keep the vault unlocked in a background service and run vault commands there,
    /// so a terminal unlocks once. Each terminal session is approved with the master
    /// password first. Locks after a while without use (default 10 minutes).
    Serve {
        /// Lock after this many seconds without use (1 to 86400).
        #[arg(long, value_name = "SECONDS", default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..=86_400))]
        lock_after: u64,
        /// Stay in the foreground (default: start in the background and return).
        #[arg(long)]
        foreground: bool,
    },
    /// Lock the daemon's vault now and revoke every approved terminal session.
    Lock,
    /// Kill switch: lock everything and revoke every approval at once. If the daemon
    /// doesn't answer, it is stopped.
    Kill,
    /// The background service.
    #[command(subcommand)]
    Daemon(DaemonCmd),
    /// Measure Argon2id on this machine and suggest parameters.
    BenchKdf {
        /// Memory in MiB.
        #[arg(long, default_value_t = 256)]
        memory_mib: u32,
        /// Target unlock time in milliseconds.
        #[arg(long, default_value_t = 1000)]
        target_ms: u64,
    },
}

/// `daemon` subcommands.
#[derive(Subcommand)]
enum DaemonCmd {
    /// Whether a daemon runs, which vault it serves, and its approved sessions.
    Status,
    /// Stop the daemon (locks first).
    Stop,
}

/// Print `value` as JSON or, through `human`, as text. Written in one go; if stdout
/// is closed or broken, exit 1 (never a panic, never exit 0 without the output).
fn emit<T: Serialize>(json: bool, value: &T, human: impl FnOnce(&T, &mut String)) {
    use std::io::Write as _;
    let mut text = String::new();
    if json {
        text = serde_json::to_string_pretty(value).expect("serializable");
        text.push('\n');
    } else {
        human(value, &mut text);
    }
    let mut out = std::io::stdout().lock();
    if out.write_all(text.as_bytes()).and_then(|()| out.flush()).is_err() {
        note!("passback: cannot write output");
        std::process::exit(1);
    }
}

/// Append a line to `emit`'s text.
macro_rules! line_to {
    ($o:expr, $($t:tt)*) => {{
        use std::fmt::Write as _;
        let _ = writeln!($o, $($t)*);
    }};
}

#[derive(Serialize)]
struct Security {
    selftest: &'static str,
    hardening_applied: Vec<&'static str>,
    hardening_missing: Vec<&'static str>,
    secure_memory_locked: bool,
    network: &'static str,
    telemetry: &'static str,
    /// Portable mode: vault and device state sit next to the binary.
    portable: bool,
    suite: Suite,
}

#[derive(Serialize)]
struct Suite {
    id: u8,
    kdf: &'static str,
    kdf_default: String,
    aead: &'static str,
    kem: &'static str,
    signature: &'static str,
    hash: &'static str,
}

fn suite() -> Suite {
    let d = passback_crypto::kdf::KdfParams::DEFAULT;
    Suite {
        id: passback_crypto::Suite::CURRENT.id(),
        kdf: "Argon2id",
        kdf_default: format!("m={} MiB, t={}, p={}", d.m_kib / 1024, d.t, d.p),
        aead: "XChaCha20-Poly1305 + HKDF-SHA256 key commitment",
        kem: "X-Wing (ML-KEM-768 + X25519)",
        signature: "Ed25519 + ML-DSA-65 (both required)",
        hash: "SHA-256, HKDF-SHA256, SHA3-256",
    }
}

fn main() -> ExitCode {
    let hardening = passback_harden::harden_process();
    let cli = Cli::parse();
    run(cli, hardening, passback_crypto::selftest::run)
}

/// Everything after argument parsing. `selftest` is a parameter only so unit tests
/// can exercise the failure path; `main` always passes the real self-test.
fn run(cli: Cli, hardening: passback_harden::Report, selftest: fn() -> passback_crypto::Result<()>) -> ExitCode {
    if let Err(e) = selftest() {
        note!("passback: {e}. This binary is not safe to use.");
        return ExitCode::from(70);
    }
    match cli.cmd {
        Cmd::Shell { lock_after } => {
            return shell::run(cli.vault, std::time::Duration::from_secs(lock_after), &hardening);
        }
        Cmd::Serve { lock_after, foreground } => {
            return daemon::serve(
                &cli.vault,
                std::time::Duration::from_secs(lock_after),
                foreground,
                &hardening,
            );
        }
        Cmd::Lock => return daemon::control(daemon::Control::Lock, &cli.vault, cli.json),
        Cmd::Kill => return daemon::control(daemon::Control::Kill, &cli.vault, cli.json),
        Cmd::Daemon(DaemonCmd::Status) => return daemon::control(daemon::Control::Status, &cli.vault, cli.json),
        Cmd::Daemon(DaemonCmd::Stop) => return daemon::control(daemon::Control::Stop, &cli.vault, cli.json),
        _ => {}
    }
    if let Cmd::Vault(c) = &cli.cmd
        && let vault_cmd::VaultCmd::Ui { no_open } = c.as_ref()
    {
        let no_open = *no_open;
        return daemon::ui(&cli, no_open);
    }
    if !cli.no_daemon
        && let Some(code) = daemon::forward(&cli)
    {
        return ExitCode::from(code);
    }
    execute(cli, &hardening)
}

/// Print a vault command's failure; its exit code.
fn report_failure(f: &vault_cmd::Failure) -> ExitCode {
    // Messages can quote vault text (titles, a query): escaped like any other vault
    // text shown on the terminal.
    note!("passback: {}", vault_cmd::line(&f.message));
    for d in &f.details {
        note!("  {}", vault_cmd::line(d));
    }
    ExitCode::from(f.code)
}

/// Run one command (from the command line, or a line typed in `shell`).
fn execute(cli: Cli, hardening: &passback_harden::Report) -> ExitCode {
    ExitCode::from(execute_code(cli, hardening))
}

/// [`execute`], with the exit code as a number (the daemon sends it to the client).
fn execute_code(cli: Cli, hardening: &passback_harden::Report) -> u8 {
    match cli.cmd {
        Cmd::Shell { .. } | Cmd::Serve { .. } | Cmd::Lock | Cmd::Kill | Cmd::Daemon(_) => return 2,
        Cmd::Vault(cmd) => {
            if let Err(f) = vault_cmd::run(*cmd, &cli.vault, cli.json) {
                report_failure(&f);
                return f.code;
            }
        }
        Cmd::Version => {
            let info = build_info::get();
            emit(cli.json, &info, |i, o| {
                line_to!(o, "passback {} ({}, {})", i.version, i.target, i.commit);
                line_to!(o, "features: {}", i.features.join(", "));
            });
        }
        Cmd::Selftest => emit(cli.json, &serde_json::json!({"selftest": "passed"}), |_, o| {
            line_to!(
                o,
                "self-tests passed: Argon2id, HKDF-SHA256, XChaCha20-Poly1305, Ed25519, X-Wing, composite signature, committing AEAD"
            );
        }),
        Cmd::Security => {
            let locked = passback_harden::SecureBuf::new(32).map(|b| b.locked()).unwrap_or(false);
            let s = Security {
                selftest: "passed",
                hardening_applied: hardening.applied.clone(),
                hardening_missing: hardening.missing.clone(),
                secure_memory_locked: locked,
                network: build_info::NETWORK,
                telemetry: "none",
                portable: passback_vault::paths::Paths::resolve(
                    cli.vault.vault.as_deref(),
                    &passback_vault::paths::Env::from_process(),
                )
                .is_ok_and(|p| p.portable),
                suite: suite(),
            };
            emit(cli.json, &s, |s, o| {
                line_to!(o, "self-test:   {}", s.selftest);
                for a in &s.hardening_applied {
                    line_to!(o, "hardening:   + {a}");
                }
                for m in &s.hardening_missing {
                    line_to!(o, "hardening:   - {m}");
                }
                line_to!(
                    o,
                    "memory lock: {}",
                    if s.secure_memory_locked {
                        "yes"
                    } else {
                        "no (raise RLIMIT_MEMLOCK)"
                    }
                );
                line_to!(o, "network:     {}", s.network);
                line_to!(o, "telemetry:   {}", s.telemetry);
                if s.portable {
                    line_to!(
                        o,
                        "storage:     portable (vault and device state next to the binary: whoever has the \
                         folder has both, so rollback protection is weaker)"
                    );
                }
                line_to!(
                    o,
                    "suite {}:     {} | {} | {} | {}",
                    s.suite.id,
                    s.suite.kdf,
                    s.suite.aead,
                    s.suite.kem,
                    s.suite.signature
                );
            });
        }
        Cmd::SelfHash => match build_info::self_hash() {
            Ok((path, hash)) => emit(cli.json, &serde_json::json!({"path": path, "sha256": hash}), |_, o| {
                line_to!(o, "{hash}  {}", vault_cmd::line(&path));
            }),
            Err(e) => {
                note!("passback: cannot read own executable: {e}");
                return 1;
            }
        },
        Cmd::BenchKdf { memory_mib, target_ms } => {
            let target = std::time::Duration::from_millis(target_ms);
            match passback_crypto::kdf::calibrate(memory_mib.saturating_mul(1024), 4, target) {
                Ok(p) => {
                    let start = std::time::Instant::now();
                    let _ = passback_crypto::kdf::derive("benchmark", &[0u8; 32], &p);
                    let ms = start.elapsed().as_millis();
                    emit(
                        cli.json,
                        &serde_json::json!({"m_mib": p.m_kib / 1024, "t": p.t, "p": p.p, "measured_ms": ms}),
                        |_, o| {
                            line_to!(o, "Argon2id m={} MiB t={} p={} -> {} ms", p.m_kib / 1024, p.t, p.p, ms);
                        },
                    );
                }
                Err(e) => {
                    note!("passback: {e}");
                    return 1;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_self_test_exits_70_before_running_any_command() {
        let cli = Cli::parse_from(["passback", "version"]);
        let code = run(cli, passback_harden::Report::default(), || {
            Err(passback_crypto::Error::SelfTest("forced"))
        });
        assert_eq!(code, ExitCode::from(70));
    }
}
