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

thread_local! {
    /// The terminal session of the client the current command runs for: outer
    /// `None` when this thread isn't running a command for the daemon.
    static CURRENT: Cell<Option<Option<u64>>> = const { Cell::new(None) };
}

/// Whether the command running on this thread may use the held vault without the
/// password: always outside the daemon (the shell's own terminal); in the daemon,
/// if the client's session is approved.
pub(crate) fn approved() -> bool {
    match CURRENT.with(Cell::get) {
        None => true,
        Some(session) => state(|s| s.approvals.check(session, now_ms())),
    }
}

/// Approve the current client's session (the password was just typed there). A
/// password unlock also ends the kill switch's hold on quick unlock.
pub(crate) fn approve() {
    if let Some(session) = CURRENT.with(Cell::get) {
        state(|s| {
            s.approvals.approve(session, now_ms());
            s.killed = false;
        });
    }
}

struct State {
    approvals: passback_daemon::approval::Approvals,
    killed: bool,
}

static STATE: std::sync::Mutex<Option<State>> = std::sync::Mutex::new(None);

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
        Some(relay(&mut s))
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
    fn relay(s: &mut Conn) -> u8 {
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
        *STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(State {
            approvals: Default::default(),
            killed: false,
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
                held::lock_now("manual", "daemon: passback lock");
                state(|st| st.approvals.revoke_all());
                proto::write(&mut s, &DaemonMsg::Ok)
            }
            ClientMsg::Kill => {
                // Not behind the command lock: the kill switch must not wait for a
                // command that hangs. Taking the vault out of the slot is enough to
                // lock it; a running command holding it finishes, then finds nothing
                // to give back to (the slot's next take is empty after the revoke).
                held::lock_now("kill switch", "daemon: passback kill");
                state(|st| {
                    st.approvals.revoke_all();
                    st.killed = true;
                });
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
        CURRENT.with(|c| c.set(Some(session)));
        vault_cmd::set_remote_client(Some(match session {
            Some(id) => format!("daemon, session {id}"),
            None => "daemon".into(),
        }));
        let (code, _) = crate::io::with_term(term, || run_parsed(argv, cwd, args, hardening));
        vault_cmd::set_remote_client(None);
        CURRENT.with(|c| c.set(None));
        code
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
