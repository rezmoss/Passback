//! `passback serve`: keep one vault unlocked for this user and run vault commands
//! for the CLI, so a terminal unlocks once instead of once per command.
//!
//! The daemon listens on a local endpoint only its user may use
//! (`passback_platform::ipc`: an owner-only Unix socket in the device-state
//! directory, or a named pipe with a user-only DACL on Windows) and only answers
//! processes of its own user, as the OS reports the peer. A vault command typed anywhere for the vault it serves goes to
//! it: the daemon runs the same command code against the vault it holds, with the
//! client's terminal and streams standing in for its own ([`crate::io::Term`]), one
//! command at a time, in the client's working directory.
//!
//! Each terminal session must be approved with the master password before it can
//! use the unlocked vault (`passback_daemon::approval`). The vault locks after the
//! idle time, on `passback lock`, or on the kill switch (`passback kill`, which also
//! revokes every approval and still works if the daemon hangs: then it is stopped).

pub(crate) use imp::*;

use std::cell::Cell;

/// Who the command running on this thread is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    /// This process's own terminal (a plain command, or `shell`).
    Local,
    /// A CLI client of the daemon, by approval key.
    Terminal(Option<u64>),
    /// A paired browser (its session cookie was checked before the command).
    Web,
}

thread_local! {
    static CURRENT: Cell<Caller> = const { Cell::new(Caller::Local) };
}

/// Whether the command running on this thread may use the held vault without the
/// password: the shell's own terminal and a paired browser may; a daemon client
/// only if its terminal session is approved.
pub(crate) fn approved() -> bool {
    match CURRENT.with(Cell::get) {
        Caller::Local | Caller::Web => true,
        Caller::Terminal(session) => state(|s| s.approvals.check(session, now_ms())),
    }
}

/// Approve the current client's session (the password was just typed there). A
/// password unlock also ends the kill switch's hold on quick unlock.
pub(crate) fn approve() {
    match CURRENT.with(Cell::get) {
        Caller::Local => {}
        Caller::Terminal(session) => state(|s| {
            s.approvals.approve(session, now_ms());
            s.killed = false;
        }),
        Caller::Web => state(|s| s.killed = false),
    }
}

/// A browser pairing code for `passback ui` (the command checked the terminal's
/// approval or the password first): the page's URL, or `None` outside the daemon.
pub(crate) fn pair_url() -> Option<String> {
    if !matches!(CURRENT.with(Cell::get), Caller::Terminal(_)) {
        return None;
    }
    let port = state(|s| s.web_port)?;
    let code = state(|s| s.web.new_pairing(now_ms()).ok())?;
    Some(format!("http://localhost:{port}/#code={code}"))
}

struct State {
    approvals: passback_daemon::approval::Approvals,
    killed: bool,
    web: crate::web::Sessions,
    web_port: Option<u16>,
}

/// What every web request needs to run a command like a CLI client would.
struct Context {
    args: crate::vault_cmd::VaultArgs,
    device: std::path::PathBuf,
    hardening: passback_harden::Report,
    vault: String,
    workdir: std::path::PathBuf,
}

static CONTEXT: std::sync::OnceLock<Context> = std::sync::OnceLock::new();

static STATE: std::sync::Mutex<Option<State>> = std::sync::Mutex::new(None);

pub(crate) fn web_state<R: Default>(f: impl FnOnce(&mut crate::web::Sessions, bool) -> R) -> R {
    state(|s| f(&mut s.web, s.killed))
}

/// The daemon's state for the web dashboard.
pub(crate) fn dashboard() -> serde_json::Value {
    let now = now_ms();
    let (sessions, killed, web) = state(|s| {
        (
            s.approvals
                .list(now)
                .into_iter()
                .map(|(session, approved, idle)| {
                    serde_json::json!({"session": session.to_string(), "approved_ms_ago": approved, "idle_ms": idle})
                })
                .collect::<Vec<_>>(),
            s.killed,
            s.web.count(now),
        )
    });
    serde_json::json!({
        "pid": std::process::id(),
        "vault": CONTEXT.get().map(|c| c.vault.clone()),
        "unlocked": crate::held::unlocked(),
        "lock_after_s": crate::held::lock_after().as_secs(),
        "killed": killed,
        "terminal_sessions": sessions,
        "browser_sessions": web,
        "quick_unlock": quick_kind(),
    })
}

/// What the page needs for passkey unlock: the WebAuthn relying party, the PRF
/// input, the user handle, and the enrolled passkey (all hex; nothing secret).
pub(crate) fn passkey_info() -> Option<serde_json::Value> {
    let ctx = CONTEXT.get()?;
    let env = passback_vault::paths::Env::from_process();
    let paths = passback_vault::paths::Paths::resolve(ctx.args.vault.as_deref(), &env).ok()?;
    let i = passback_vault::passkey_info(&paths).ok()?;
    Some(serde_json::json!({
        "rp_id": "localhost",
        "salt": hex::encode(i.salt),
        "user_id": hex::encode(i.account),
        "credential_id": i.credential_id.map(hex::encode),
        "expires_ms": i.status.map(|s| s.expires_ms),
    }))
}

/// The quick unlock on for the daemon's vault on this device (`touch-id`, `pin`), so
/// the page can offer it.
fn quick_kind() -> Option<&'static str> {
    let ctx = CONTEXT.get()?;
    let env = passback_vault::paths::Env::from_process();
    let paths = passback_vault::paths::Paths::resolve(ctx.args.vault.as_deref(), &env).ok()?;
    passback_vault::quick_kind(&paths).ok().flatten().map(|k| k.as_str())
}

/// Lock now and revoke every terminal approval (paired browsers stay paired: they
/// need the password to unlock again).
pub(crate) fn lock(who: &str) {
    crate::held::lock_now("manual", who);
    state(|st| st.approvals.revoke_all());
}

/// The kill switch: lock without waiting for a running command (it locks its copy
/// when done), revoke every terminal approval and every paired browser.
pub(crate) fn kill_switch(who: &str) {
    crate::held::lock_now("kill switch", who);
    if let Some(ctx) = CONTEXT.get()
        && let Err(e) = crate::vault_cmd::kill_quick(&ctx.device)
    {
        note!(
            "passback: kill switch: quick unlock could not be turned off: {}",
            e.message
        );
    }
    state(|st| {
        st.approvals.revoke_all();
        st.web.revoke_all();
        st.killed = true;
    });
}

/// Revoke one approved terminal session (from the web dashboard).
pub(crate) fn revoke_terminal(session: u64) -> bool {
    state(|s| s.approvals.revoke(session))
}

fn state<R: Default>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut g = STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    g.as_mut().map(f).unwrap_or_default()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// This build, as the daemon and the CLI compare it.
fn build() -> String {
    let i = crate::build_info::get();
    format!("{} {}", i.version, i.commit)
}

/// `lock`, `kill`, `daemon status`, `daemon stop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Control {
    Lock,
    Kill,
    Status,
    Stop,
}

mod imp {
    use std::{
        io::{IsTerminal, Read, Write},
        path::{Path, PathBuf},
        process::ExitCode,
        sync::Mutex,
        time::{Duration, Instant},
    };

    use passback_platform::ipc::{self, Conn, Endpoint};

    use clap::Parser;
    use passback_daemon::proto::{self, Bytes, ClientMsg, DaemonMsg, SecretLine, SessionInfo};
    use zeroize::Zeroizing;

    use super::{CURRENT, Control, STATE, State, build, now_ms, state};
    use crate::{
        Cli, Cmd,
        held::{self, Holder},
        vault_cmd::{self, VaultArgs, VaultCmd},
    };

    /// One command at a time: they share the held vault and the working directory.
    static COMMAND: Mutex<()> = Mutex::new(());

    /// How long the daemon waits for a client's next message (a prompt being typed).
    const CLIENT_WAIT: Duration = Duration::from_secs(10 * 60);

    struct Files {
        endpoint: Endpoint,
        pid: PathBuf,
        lock: PathBuf,
    }

    fn files(device: &Path) -> Files {
        let dir = device.parent().unwrap_or(Path::new("."));
        Files {
            endpoint: ipc::endpoint(dir),
            pid: dir.join("daemon.pid"),
            lock: dir.join("daemon.lock"),
        }
    }

    /// Run `f` on a helper thread and give up after `t` (a pipe read has no timeout
    /// on Windows, and a daemon that hangs must not hang the CLI with it).
    fn within<T: Send + 'static>(t: Duration, f: impl FnOnce() -> Option<T> + Send + 'static) -> Option<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(t).ok().flatten()
    }

    fn resolved(args: &VaultArgs) -> Result<passback_vault::paths::Paths, String> {
        let env = passback_vault::paths::Env::from_process();
        let p = passback_vault::paths::Paths::resolve(args.vault.as_deref(), &env).map_err(|e| e.to_string())?;
        p.prepare(false).map_err(|e| e.to_string())
    }

    /// Say hello; the daemon's welcome, or `None` (no daemon, another build, another
    /// vault, no answer within 5 s).
    fn hello(e: &Endpoint) -> Option<(Conn, String)> {
        let e = e.clone();
        within(Duration::from_secs(5), move || hello_now(&e))
    }

    fn hello_now(e: &Endpoint) -> Option<(Conn, String)> {
        let mut s = ipc::connect(e).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        proto::write(
            &mut s,
            &ClientMsg::Hello {
                v: proto::VERSION,
                build: build(),
            },
        )
        .ok()?;
        match proto::read::<DaemonMsg>(&mut s).ok()?? {
            DaemonMsg::Welcome { vault, .. } => {
                s.set_read_timeout(None).ok()?;
                Some((s, vault))
            }
            DaemonMsg::Error { message, .. } => {
                note!("passback: {}", crate::vault_cmd::line(&message));
                None
            }
            _ => None,
        }
    }

    // ---------------------------------------------------------------- client side

    /// Run this vault command in the daemon if one serves its vault: `Some(exit
    /// code)`, or `None` to run it here.
    pub(crate) fn forward(cli: &Cli) -> Option<u8> {
        let Cmd::Vault(c) = &cli.cmd else { return None };
        if !forwardable(c) {
            return None;
        }
        let paths = resolved(&cli.vault).ok()?;
        let f = files(&paths.device);
        let (mut s, vault) = hello(&f.endpoint)?;
        if Path::new(&vault) != paths.vault {
            return None;
        }
        let run = ClientMsg::Run {
            argv: std::env::args().skip(1).collect(),
            cwd: std::env::current_dir().ok()?.to_string_lossy().into_owned(),
            stderr_tty: std::io::stderr().is_terminal(),
        };
        proto::write(&mut s, &run).ok()?;
        Some(relay(&mut s, None))
    }

    /// `passback ui`: start the daemon if needed, get a one-time link from it (the
    /// command checks this terminal's approval or asks the password), open it.
    pub(crate) fn ui(cli: &Cli, no_open: bool) -> ExitCode {
        let paths = match resolved(&cli.vault) {
            Ok(p) => p,
            Err(e) => {
                note!("passback: {e}");
                return ExitCode::from(1);
            }
        };
        let f = files(&paths.device);
        if hello(&f.endpoint).is_none() {
            let code = start_background(&cli.vault, &paths, &f, Duration::from_secs(600));
            if code != ExitCode::SUCCESS {
                return code;
            }
        }
        let Some((mut s, vault)) = hello(&f.endpoint) else {
            note!("passback: the daemon does not answer");
            return ExitCode::from(1);
        };
        if Path::new(&vault) != paths.vault {
            note!(
                "passback: the daemon serves another vault ({}); `passback daemon stop` first",
                crate::vault_cmd::line(&vault)
            );
            return ExitCode::from(1);
        }
        let mut argv: Vec<String> = std::env::args().skip(1).collect();
        if !argv.iter().any(|a| a == "--json") {
            argv.push("--json".into());
        }
        let run = ClientMsg::Run {
            argv,
            cwd: std::env::current_dir()
                .map(|d| d.to_string_lossy().into_owned())
                .unwrap_or_default(),
            stderr_tty: std::io::stderr().is_terminal(),
        };
        if proto::write(&mut s, &run).is_err() {
            note!("passback: the daemon stopped answering");
            return ExitCode::from(1);
        }
        let mut out = Vec::new();
        let code = relay(&mut s, Some(&mut out));
        if code != 0 {
            return ExitCode::from(code);
        }
        let Some(url) = serde_json::from_slice::<serde_json::Value>(&out)
            .ok()
            .and_then(|v| v["url"].as_str().map(str::to_owned))
        else {
            note!("passback: unexpected answer from the daemon");
            return ExitCode::from(1);
        };
        if cli.json {
            print(&format!("{}\n", serde_json::json!({ "url": url, "opened": !no_open })));
        }
        if no_open {
            if !cli.json {
                print(&format!("{url}\n"));
            }
            note!("passback: the link works once, for a minute");
            return ExitCode::SUCCESS;
        }
        match open_browser(&url) {
            Ok(()) => {
                if !cli.json {
                    note!("passback: opened the web UI in your browser");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                note!("passback: cannot open a browser ({e}); open this link (works once, for a minute):");
                print(&format!("{url}\n"));
                ExitCode::SUCCESS
            }
        }
    }

    fn open_browser(url: &str) -> std::io::Result<()> {
        let mut c = if cfg!(target_os = "macos") {
            let mut c = std::process::Command::new("open");
            c.arg(url);
            c
        } else if cfg!(windows) {
            let mut c = std::process::Command::new("rundll32");
            c.arg("url.dll,FileProtocolHandler").arg(url);
            c
        } else {
            let mut c = std::process::Command::new("xdg-open");
            c.arg(url);
            c
        };
        let st = c
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if st.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("the browser opener failed"))
        }
    }

    /// Commands that use the vault's contents (the rest need no unlock and run here).
    fn forwardable(c: &VaultCmd) -> bool {
        use vault_cmd::account::{BackupCmd, KdfCmd};
        !matches!(
            c,
            VaultCmd::Init { .. }
                | VaultCmd::Strength
                | VaultCmd::Kdf(KdfCmd::Show)
                | VaultCmd::Backup(BackupCmd::List)
        ) && !matches!(c, VaultCmd::Generate { .. } if !vault_cmd::generate_saves(c))
    }

    /// Play the daemon's side of a command on this terminal until it is done.
    fn relay(s: &mut Conn, mut capture: Option<&mut Vec<u8>>) -> u8 {
        loop {
            let msg = match proto::read::<DaemonMsg>(s) {
                Ok(Some(m)) => m,
                _ => {
                    note!("passback: the daemon stopped answering");
                    return 1;
                }
            };
            let reply = match msg {
                DaemonMsg::Out { data } => {
                    if let Some(c) = capture.as_deref_mut() {
                        c.extend_from_slice(&data.0);
                        continue;
                    }
                    let mut o = std::io::stdout().lock();
                    if o.write_all(&data.0).and_then(|()| o.flush()).is_err() {
                        return 1;
                    }
                    continue;
                }
                DaemonMsg::Err { data } => {
                    let _ = std::io::stderr().lock().write_all(&data.0);
                    continue;
                }
                DaemonMsg::Prompt { label } => match passback_harden::tty::read_secret(&label) {
                    Ok(v) => ClientMsg::Line { value: SecretLine(v) },
                    Err(e) => ClientMsg::NoInput { reason: e.to_string() },
                },
                DaemonMsg::Stdin { limit } => {
                    let mut buf = Zeroizing::new(Vec::new());
                    match std::io::stdin().lock().take(limit + 1).read_to_end(&mut buf) {
                        Ok(_) => ClientMsg::Data { data: Bytes(buf) },
                        Err(e) => ClientMsg::NoInput { reason: e.to_string() },
                    }
                }
                DaemonMsg::Done { code } => return code,
                DaemonMsg::Error { code, message } => {
                    note!("passback: {}", crate::vault_cmd::line(&message));
                    return code;
                }
                _ => {
                    note!("passback: unexpected answer from the daemon");
                    return 1;
                }
            };
            if proto::write(s, &reply).is_err() {
                note!("passback: the daemon stopped answering");
                return 1;
            }
        }
    }

    /// `lock`, `kill`, `daemon status`, `daemon stop`.
    pub(crate) fn control(op: Control, args: &VaultArgs, json: bool) -> ExitCode {
        let paths = match resolved(args) {
            Ok(p) => p,
            Err(e) => {
                note!("passback: {e}");
                return ExitCode::from(1);
            }
        };
        let f = files(&paths.device);
        // The kill switch's part that needs no daemon: quick unlock off on this
        // device, before anything else can fail.
        if matches!(op, Control::Kill) {
            match crate::vault_cmd::kill_quick(&paths.device) {
                Ok(0) => {}
                Ok(_) => note!("passback: kill switch: quick unlock turned off on this device"),
                Err(e) => {
                    note!(
                        "passback: kill switch: quick unlock could not be turned off: {}",
                        e.message
                    );
                    return ExitCode::from(1);
                }
            }
        }
        let msg = match op {
            Control::Lock => ClientMsg::Lock,
            Control::Kill => ClientMsg::Kill,
            Control::Status => ClientMsg::Status,
            Control::Stop => ClientMsg::Stop,
        };
        let endpoint = f.endpoint.clone();
        let answer = within(Duration::from_secs(5), move || {
            let (mut s, _) = hello_now(&endpoint)?;
            s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
            proto::write(&mut s, &msg).ok()?;
            proto::read::<DaemonMsg>(&mut s).ok()?
        });
        let running = pid_of(&f).filter(|p| passback_platform::alive(*p));
        match (op, answer) {
            (
                Control::Status,
                Some(DaemonMsg::Status {
                    pid,
                    vault,
                    unlocked,
                    lock_after_s,
                    sessions,
                    killed,
                }),
            ) => {
                if json {
                    let v = serde_json::json!({
                        "running": true, "pid": pid, "vault": vault, "unlocked": unlocked,
                        "lock_after_s": lock_after_s, "killed": killed,
                        "sessions": sessions.iter().map(|s| serde_json::json!({
                            "session": s.session, "approved_ms_ago": s.approved_ms_ago, "idle_ms": s.idle_ms
                        })).collect::<Vec<_>>(),
                    });
                    print(&format!("{}\n", serde_json::to_string_pretty(&v).expect("json")));
                } else {
                    print(&format!(
                        "daemon running (pid {pid}) for {}\n{}; locks after {lock_after_s} s without use; {} approved \
                         terminal session(s){}\n",
                        crate::vault_cmd::line(&vault),
                        if unlocked { "unlocked" } else { "locked" },
                        sessions.len(),
                        if killed { "; kill switch used" } else { "" }
                    ));
                }
                ExitCode::SUCCESS
            }
            (Control::Status, _) => {
                if json {
                    print("{\n  \"running\": false\n}\n");
                } else {
                    print("no daemon running\n");
                }
                ExitCode::SUCCESS
            }
            (_, Some(DaemonMsg::Ok)) => {
                let what = match op {
                    Control::Lock => "locked",
                    Control::Kill => "kill switch: locked, every approval revoked",
                    _ => "stopped",
                };
                say_done(json, what);
                ExitCode::SUCCESS
            }
            (Control::Kill | Control::Stop, _) if running.is_some() => {
                // It doesn't answer: stop the process. Its keys go with its memory.
                let pid = running.expect("checked");
                match passback_platform::kill(pid) {
                    Ok(()) => {
                        #[cfg(unix)]
                        let _ = std::fs::remove_file(f.endpoint.path());
                        say_done(json, "the daemon did not answer and was stopped");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        note!("passback: cannot stop the daemon (pid {pid}): {e}");
                        ExitCode::from(1)
                    }
                }
            }
            (_, Some(DaemonMsg::Error { code, message })) => {
                note!("passback: {}", crate::vault_cmd::line(&message));
                ExitCode::from(code)
            }
            _ => {
                say_done(json, "no daemon running");
                ExitCode::SUCCESS
            }
        }
    }

    fn print(s: &str) {
        let _ = crate::io::out(s.as_bytes());
    }

    fn say_done(json: bool, what: &str) {
        if json {
            print(&format!("{}\n", serde_json::json!({ "status": what })));
        } else {
            print(&format!("{what}\n"));
        }
    }

    fn pid_of(f: &Files) -> Option<i32> {
        std::fs::read_to_string(&f.pid).ok()?.trim().parse().ok()
    }

    // ---------------------------------------------------------------- daemon side

    /// `passback serve`.
    pub(crate) fn serve(
        args: &VaultArgs,
        lock_after: Duration,
        foreground: bool,
        hardening: &passback_harden::Report,
    ) -> ExitCode {
        if args.password_stdin || args.secret_key_file.is_some() {
            note!("passback: serve unlocks when the first command needs it; give no password or Secret Key here");
            return ExitCode::from(2);
        }
        let paths = match resolved(args) {
            Ok(p) => p,
            Err(e) => {
                note!("passback: {e}");
                return ExitCode::from(1);
            }
        };
        let f = files(&paths.device);
        if !foreground {
            return start_background(args, &paths, &f, lock_after);
        }
        let lock = match passback_harden::fs::open_lock_private(&f.lock) {
            Ok(l) => l,
            Err(e) => {
                note!("passback: {e}");
                return ExitCode::from(1);
            }
        };
        if lock.try_lock().is_err() {
            note!("passback: a daemon is already running on this device (`passback daemon status`)");
            return ExitCode::from(1);
        }
        // Holding the lock: a socket left at the name is from a daemon that died.
        let listener = match ipc::Listener::bind(&f.endpoint) {
            Ok(l) => l,
            Err(e) => {
                note!("passback: cannot listen on {}: {e}", f.endpoint.describe());
                return ExitCode::from(1);
            }
        };
        if let Err(e) = write_pid(&f.pid) {
            note!("passback: cannot write {}: {e}", f.pid.display());
            return ExitCode::from(1);
        }
        let mut daemon_args = args.clone();
        daemon_args.vault = Some(paths.vault.clone());
        held::install(Holder::Daemon, lock_after);
        let web_port = match crate::web::start() {
            Ok(p) => Some(p),
            Err(e) => {
                note!("passback: the web UI is off: {e}");
                None
            }
        };
        *STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(State {
            approvals: Default::default(),
            killed: false,
            web: Default::default(),
            web_port,
        });
        let _ = super::CONTEXT.set(super::Context {
            args: daemon_args.clone(),
            device: paths.device.clone(),
            hardening: hardening.clone(),
            vault: paths.vault.to_string_lossy().into_owned(),
            workdir: paths.device.parent().unwrap_or(Path::new(".")).to_path_buf(),
        });
        std::thread::spawn(|| held::watch(|_| super::state(|s| s.approvals.revoke_all())));
        note!(
            "passback: daemon serving {} (pid {}); locks after {} s without use",
            paths.vault.display(),
            std::process::id(),
            lock_after.as_secs()
        );
        let vault = paths.vault.to_string_lossy().into_owned();
        // The daemon lock is held for the life of the process (the loop never ends).
        let _lock = lock;
        loop {
            let Ok((stream, peer)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            // Only this user's processes, as the OS reports them.
            if !peer.same_user {
                continue;
            }
            let (args, vault, hardening, files) = (
                daemon_args.clone(),
                vault.clone(),
                hardening.clone(),
                Files {
                    endpoint: f.endpoint.clone(),
                    pid: f.pid.clone(),
                    lock: f.lock.clone(),
                },
            );
            std::thread::spawn(move || {
                let _ = handle(stream, peer.session, &args, &vault, &hardening, &files);
            });
        }
    }
    fn write_pid(path: &Path) -> std::io::Result<()> {
        let mut f = passback_harden::fs::open_lock_private(path)?;
        f.set_len(0)?;
        f.write_all(format!("{}\n", std::process::id()).as_bytes())?;
        f.sync_all()
    }

    /// Start `serve --foreground` detached, wait until it answers.
    fn start_background(
        args: &VaultArgs,
        paths: &passback_vault::paths::Paths,
        f: &Files,
        lock_after: Duration,
    ) -> ExitCode {
        if hello(&f.endpoint).is_some() {
            note!("passback: a daemon is already running on this device (`passback daemon status`)");
            return ExitCode::from(1);
        }
        let Ok(exe) = std::env::current_exe() else {
            note!("passback: cannot find this program to start the daemon");
            return ExitCode::from(1);
        };
        let mut c = std::process::Command::new(exe);
        c.arg("serve")
            .arg("--foreground")
            .arg("--lock-after")
            .arg(lock_after.as_secs().to_string())
            .arg("--vault")
            .arg(&paths.vault);
        if let Some(k) = &args.key_file {
            c.arg("--key-file")
                .arg(std::fs::canonicalize(k).unwrap_or_else(|_| k.clone()));
        }
        c.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        passback_platform::detach(&mut c);
        let child = match c.spawn() {
            Ok(c) => c,
            Err(e) => {
                note!("passback: cannot start the daemon: {e}");
                return ExitCode::from(1);
            }
        };
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if hello(&f.endpoint).is_some() {
                note!("passback: daemon started (pid {})", child.id());
                return ExitCode::SUCCESS;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        note!("passback: the daemon did not start; run `passback serve --foreground` to see why");
        ExitCode::from(1)
    }

    /// One connection: hello, then one request.
    fn handle(
        mut s: Conn,
        session: Option<u64>,
        args: &VaultArgs,
        vault: &str,
        hardening: &passback_harden::Report,
        files: &Files,
    ) -> std::io::Result<()> {
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let Some(ClientMsg::Hello { v, build: theirs }) = proto::read(&mut s)? else {
            return Ok(());
        };
        if v != proto::VERSION || theirs != build() {
            return proto::write(
                &mut s,
                &DaemonMsg::Error {
                    code: 1,
                    message: "the daemon is another build of passback; restart it (`passback daemon stop`, then \
                              `passback serve`)"
                        .into(),
                },
            );
        }
        proto::write(
            &mut s,
            &DaemonMsg::Welcome {
                build: build(),
                vault: vault.to_owned(),
            },
        )?;
        s.set_read_timeout(Some(CLIENT_WAIT))?;
        let Some(req) = proto::read::<ClientMsg>(&mut s)? else {
            return Ok(());
        };
        match req {
            ClientMsg::Run { argv, cwd, stderr_tty } => {
                let code = run_for(&s, session, argv, &cwd, stderr_tty, args, hardening);
                proto::write(&mut s, &DaemonMsg::Done { code })
            }
            ClientMsg::Status => {
                let now = now_ms();
                let (sessions, killed) = state(|st| {
                    (
                        st.approvals
                            .list(now)
                            .into_iter()
                            .map(|(session, approved_ms_ago, idle_ms)| SessionInfo {
                                session,
                                approved_ms_ago,
                                idle_ms,
                            })
                            .collect(),
                        st.killed,
                    )
                });
                proto::write(
                    &mut s,
                    &DaemonMsg::Status {
                        pid: std::process::id(),
                        vault: vault.to_owned(),
                        unlocked: held::unlocked(),
                        lock_after_s: held::lock_after().as_secs(),
                        sessions,
                        killed,
                    },
                )
            }
            ClientMsg::Lock => {
                let _g = COMMAND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                super::lock("daemon: passback lock");
                proto::write(&mut s, &DaemonMsg::Ok)
            }
            ClientMsg::Kill => {
                // Not behind the command lock: the kill switch must not wait for a
                // command that hangs. Taking the vault out of the slot is enough to
                // lock it; a running command holding it finishes, then finds nothing
                // to give back to (the slot's next take is empty after the revoke).
                super::kill_switch("daemon: passback kill");
                proto::write(&mut s, &DaemonMsg::Ok)
            }
            ClientMsg::Stop => {
                let _g = COMMAND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                held::lock_now("daemon stopped", "daemon: passback daemon stop");
                held::uninstall();
                let _ = proto::write(&mut s, &DaemonMsg::Ok);
                #[cfg(unix)]
                let _ = std::fs::remove_file(files.endpoint.path());
                let _ = std::fs::remove_file(&files.pid);
                std::process::exit(0);
            }
            _ => proto::write(
                &mut s,
                &DaemonMsg::Error {
                    code: 2,
                    message: "unexpected request".into(),
                },
            ),
        }
    }

    /// The client's terminal and streams, over the socket.
    struct Remote {
        s: Conn,
        stderr_tty: bool,
    }

    impl Remote {
        fn ask(&mut self, msg: &DaemonMsg) -> std::io::Result<ClientMsg> {
            proto::write(&mut self.s, msg)?;
            proto::read(&mut self.s)?.ok_or_else(|| std::io::Error::other("the client went away"))
        }
    }

    impl crate::io::Term for Remote {
        fn out(&mut self, data: &[u8]) -> std::io::Result<()> {
            proto::write(
                &mut self.s,
                &DaemonMsg::Out {
                    data: Bytes(Zeroizing::new(data.to_vec())),
                },
            )
        }

        fn err(&mut self, data: &[u8]) -> std::io::Result<()> {
            proto::write(
                &mut self.s,
                &DaemonMsg::Err {
                    data: Bytes(Zeroizing::new(data.to_vec())),
                },
            )
        }

        fn secret(&mut self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
            match self.ask(&DaemonMsg::Prompt { label: prompt.into() })? {
                ClientMsg::Line { value } => Ok(value.0),
                ClientMsg::NoInput { reason } => Err(std::io::Error::other(reason)),
                _ => Err(std::io::Error::other("unexpected answer")),
            }
        }

        fn stdin_all(&mut self, limit: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
            match self.ask(&DaemonMsg::Stdin { limit })? {
                ClientMsg::Data { data } if data.0.len() as u64 <= limit + 1 => Ok(data.0),
                ClientMsg::Data { .. } => Err(std::io::Error::other("more input than asked for")),
                ClientMsg::NoInput { reason } => Err(std::io::Error::other(reason)),
                _ => Err(std::io::Error::other("unexpected answer")),
            }
        }

        fn stderr_is_terminal(&self) -> bool {
            self.stderr_tty
        }
    }

    /// Run one vault command for a client; its exit code.
    fn run_for(
        s: &Conn,
        session: Option<u64>,
        argv: Vec<String>,
        cwd: &str,
        stderr_tty: bool,
        args: &VaultArgs,
        hardening: &passback_harden::Report,
    ) -> u8 {
        let Ok(stream) = s.try_clone() else { return 1 };
        let term = Box::new(Remote { s: stream, stderr_tty });
        let _g = COMMAND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        CURRENT.with(|c| c.set(super::Caller::Terminal(session)));
        vault_cmd::set_remote_client(Some(match session {
            Some(id) => format!("daemon, session {id}"),
            None => "daemon".into(),
        }));
        let (code, _) = crate::io::with_term(term, || run_parsed(argv, cwd, args, hardening));
        vault_cmd::set_remote_client(None);
        CURRENT.with(|c| c.set(super::Caller::Local));
        code
    }

    /// Captures a command's output for the web; prompts get `password` once (an
    /// unlock from the page), then nothing.
    struct Capture {
        out: Zeroizing<Vec<u8>>,
        err: String,
        input: crate::web::WebInput,
    }

    impl crate::io::Term for Capture {
        fn out(&mut self, data: &[u8]) -> std::io::Result<()> {
            if self.out.len() + data.len() > 64 << 20 {
                return Err(std::io::Error::other("output too large for the web"));
            }
            self.out.extend_from_slice(data);
            Ok(())
        }
        fn err(&mut self, data: &[u8]) -> std::io::Result<()> {
            if self.err.len() < 16 * 1024 {
                self.err.push_str(&String::from_utf8_lossy(data));
            }
            Ok(())
        }
        fn secret(&mut self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
            if prompt == crate::vault_cmd::PIN_PROMPT || prompt == crate::vault_cmd::PASSKEY_PROMPT {
                // Empty (Touch ID, or no PIN): quick unlock steps aside.
                return Ok(self.input.quick.take().unwrap_or_default());
            }
            if prompt.starts_with("Master password") {
                return self
                    .input
                    .password
                    .take()
                    .ok_or_else(|| std::io::Error::other("the master password is needed"));
            }
            self.input
                .answers
                .pop_front()
                .ok_or_else(|| std::io::Error::other("a value is missing"))
        }
        fn stdin_all(&mut self, limit: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
            let data = self.input.stdin.take().unwrap_or_default();
            if data.len() as u64 > limit {
                return Err(std::io::Error::other("too large"));
            }
            Ok(data)
        }
        fn stderr_is_terminal(&self) -> bool {
            false
        }
        fn quick_allowed(&self) -> bool {
            self.input.quick.is_some()
        }
        fn quick_passkey(&self) -> bool {
            self.input.passkey
        }
    }

    /// Run a vault command for a paired browser: exit code, stdout, stderr. `argv`
    /// is built by the web server from checked values, never copied from a request.
    pub(crate) fn run_web(argv: Vec<String>, input: crate::web::WebInput) -> (u8, Zeroizing<Vec<u8>>, String) {
        let Some(ctx) = super::CONTEXT.get() else {
            return (1, Zeroizing::new(Vec::new()), "no daemon".into());
        };
        let term = Box::new(Capture {
            out: Zeroizing::new(Vec::new()),
            err: String::new(),
            input,
        });
        let _g = COMMAND.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        CURRENT.with(|c| c.set(super::Caller::Web));
        vault_cmd::set_remote_client(Some("web".into()));
        let workdir = ctx.workdir.to_string_lossy().into_owned();
        let (code, term) = crate::io::with_term(term, || run_parsed(argv, &workdir, &ctx.args, &ctx.hardening));
        vault_cmd::set_remote_client(None);
        CURRENT.with(|c| c.set(super::Caller::Local));
        (code, term.out, term.err)
    }

    fn run_parsed(argv: Vec<String>, cwd: &str, args: &VaultArgs, hardening: &passback_harden::Report) -> u8 {
        let cli = match Cli::try_parse_from(std::iter::once("passback".to_owned()).chain(argv)) {
            Ok(c) => c,
            Err(e) => {
                note!("{}", e.render());
                return 2;
            }
        };
        let Cmd::Vault(c) = &cli.cmd else {
            note!("passback: only vault commands run in the daemon");
            return 2;
        };
        if matches!(c.as_ref(), VaultCmd::Init { .. }) {
            note!("passback: init does not run in the daemon");
            return 2;
        }
        if cli.vault.key_file.is_some() || cli.vault.secret_key_file.is_some() {
            note!(
                "passback: --key-file and --secret-key-file are given when starting the daemon (`passback daemon \
                 stop`, or --no-daemon)"
            );
            return 2;
        }
        if vault_cmd::needs_own_lock(c) {
            held::lock_now("before a command that locks the vault itself", "daemon");
            state(|st| st.approvals.revoke_all());
        }
        if std::env::set_current_dir(cwd).is_err() {
            note!("passback: the daemon cannot use your working directory");
            return 1;
        }
        let cli = Cli {
            vault: VaultArgs {
                password_stdin: cli.vault.password_stdin,
                ..args.clone()
            },
            ..cli
        };
        crate::execute_code(cli, hardening)
    }
}
