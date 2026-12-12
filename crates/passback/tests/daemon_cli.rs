//! `passback serve`: vault commands run in the daemon for the processes of the
//! same user, each terminal session approved with the master password first; lock,
//! idle lock and the kill switch (also when the daemon hangs). Approval across
//! terminal sessions and a hung daemon are tested on Unix (`setsid`, `SIGSTOP`).

mod common;

#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    process::{Child, Output, Stdio},
    time::{Duration, Instant},
};

use common::{Home, PW, code, text};
use serde_json::Value;

const DEADLINE: Duration = Duration::from_secs(60);

/// A `serve --foreground` child, killed and reaped on drop.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn status(h: &Home) -> Value {
    let out = h.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn start(h: &Home, lock_after: &str) -> Daemon {
    let child = h
        .std_cmd(&["serve", "--foreground", "--lock-after", lock_after])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let d = Daemon(child);
    let start = Instant::now();
    while status(h)["running"] != true {
        assert!(start.elapsed() < DEADLINE, "the daemon never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
    d
}

fn seeded() -> Home {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-pw"],
        &["add", "login", "--title", "Mail", "--secret", "password"],
    );
    h
}

#[cfg(unix)]
/// Run `args` without any input, from a new terminal session (as from another
/// terminal window), so its approval is that session's.
fn from_new_session(h: &Home, args: &[&str]) -> Output {
    let mut c = h.std_cmd(args);
    c.stdin(Stdio::null());
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    c.output().unwrap()
}

/// Run `args` without any input from this test's own session.
fn from_here(h: &Home, args: &[&str]) -> Output {
    h.std_cmd(args).stdin(Stdio::null()).output().unwrap()
}

/// What breaks without it: commands keep unlocking for themselves (or get "in use"
/// while the daemon holds the vault), or a wrong password still gets a secret.
#[test]
fn commands_run_in_the_daemon_and_the_password_is_still_checked() {
    let h = seeded();
    let _d = start(&h, "600");
    assert_eq!(status(&h)["unlocked"], false, "starts locked");
    let out = h.run(&[PW], &["get", "Mail", "--field", "password"]);
    assert_eq!(
        (code(&out), text(&out.stdout)),
        (0, "PB-CANARY-pw\n".into()),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(status(&h)["unlocked"], true);
    // The daemon holds the vault: a command run here instead finds it in use.
    assert_eq!(code(&h.run(&[PW], &["list", "--no-daemon"])), 1);
    // A script gives the password every time, and it is checked every time.
    let wrong = h.run(&["nope"], &["get", "Mail", "--field", "password"]);
    assert_eq!(code(&wrong), 3);
    assert!(!text(&wrong.stdout).contains("CANARY"));
    // Changes made through the daemon are saved like any other.
    h.json(&[PW], &["add", "note", "--title", "Second"]);
    assert_eq!(h.json(&[PW], &["list"]).as_array().unwrap().len(), 2);
    let log = h.json(&[PW], &["audit", "show"]);
    let rows = log["log"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["action"] == "unlock-refused"),
        "the wrong password is logged"
    );
    assert!(
        rows.iter()
            .any(|r| r["action"] == "reveal" && r["client"].as_str().unwrap().starts_with("daemon, session ")),
        "accesses name the daemon and the client's session"
    );
}

/// What breaks without it: any program running as the user, in any terminal, reads
/// the unlocked vault without the password.
#[cfg(unix)]
#[test]
fn each_terminal_session_is_approved_with_the_password_first() {
    let h = seeded();
    let _d = start(&h, "600");
    // Unlock (and approve this session) with the password.
    h.json(&[PW], &["list"]);
    // This session may now run commands without it.
    let out = from_here(&h, &["get", "Mail", "--field", "password"]);
    assert_eq!(
        (code(&out), text(&out.stdout)),
        (0, "PB-CANARY-pw\n".into()),
        "{}",
        text(&out.stderr)
    );
    // Another session is asked for the password: here it has no terminal to type it.
    let other = from_new_session(&h, &["get", "Mail", "--field", "password"]);
    assert_ne!(code(&other), 0);
    assert!(
        !text(&other.stdout).contains("CANARY"),
        "another session got the secret"
    );
    assert!(text(&other.stderr).contains("terminal"), "{}", text(&other.stderr));
    // `lock` locks and revokes every approval.
    assert_eq!(code(&from_here(&h, &["lock"])), 0);
    assert_eq!(status(&h)["unlocked"], false);
    assert_eq!(status(&h)["sessions"].as_array().unwrap().len(), 0);
    let after = from_here(&h, &["get", "Mail", "--field", "password"]);
    assert_ne!(code(&after), 0);
    assert!(!text(&after.stdout).contains("CANARY"));
}

/// What breaks without it: the kill switch leaves the vault open or keeps approvals.
#[test]
fn the_kill_switch_locks_and_revokes() {
    let h = seeded();
    let _d = start(&h, "600");
    h.json(&[PW], &["list"]);
    assert_eq!(
        status(&h)["sessions"].as_array().unwrap().len(),
        1,
        "approved by the password"
    );
    assert_eq!(code(&from_here(&h, &["kill"])), 0);
    let s = status(&h);
    assert_eq!(
        (s["unlocked"].clone(), s["killed"].clone()),
        (Value::Bool(false), Value::Bool(true))
    );
    assert!(s["sessions"].as_array().unwrap().is_empty());
    // The vault's file lock is released.
    assert_eq!(code(&h.run(&[PW], &["list", "--no-daemon"])), 0);
    // A command without the password is refused again (no terminal to type it).
    let after = from_here(&h, &["get", "Mail", "--field", "password"]);
    assert_ne!(code(&after), 0);
    assert!(!text(&after.stdout).contains("CANARY"));
}

/// What breaks without it: the kill switch does nothing when the daemon hangs.
#[cfg(unix)]
#[test]
fn the_kill_switch_stops_a_daemon_that_hangs() {
    let h = seeded();
    let d = start(&h, "600");
    h.json(&[PW], &["list"]);
    let s = status(&h);
    // A daemon that stops answering is stopped.
    h.json(&[PW], &["list"]);
    let pid = s["pid"].as_i64().unwrap() as i32;
    // SAFETY: plain signal to our own child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let start = Instant::now();
    let out = from_here(&h, &["kill"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("stopped"), "{}", text(&out.stdout));
    assert!(start.elapsed() < Duration::from_secs(20));
    let mut d = d;
    let st = d.0.wait().unwrap();
    assert!(!st.success(), "the daemon was killed");
    assert_eq!(code(&h.run(&[PW], &["list"])), 0, "the vault works without it");
}

/// What breaks without it: an unused daemon keeps the keys forever.
#[test]
fn the_daemon_locks_after_the_idle_time_and_one_runs_per_device() {
    let h = seeded();
    let _d = start(&h, "1");
    h.json(&[PW], &["list"]);
    let start = Instant::now();
    while status(&h)["unlocked"] == true {
        assert!(start.elapsed() < DEADLINE, "never locked");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        status(&h)["sessions"].as_array().unwrap().is_empty(),
        "approvals go with the keys"
    );
    let second = from_here(&h, &["serve", "--foreground"]);
    assert_eq!(code(&second), 1);
    assert!(text(&second.stderr).contains("already running"));
    // The socket is owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock = find(h.dir.path(), "daemon.sock").expect("socket");
        assert_eq!(std::fs::metadata(sock).unwrap().permissions().mode() & 0o077, 0);
    }
    assert_eq!(code(&from_here(&h, &["daemon", "stop"])), 0);
    assert_eq!(status(&h)["running"], false);
}

#[cfg(unix)]
fn find(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    for e in std::fs::read_dir(dir).ok()? {
        let p = e.ok()?.path();
        if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
        if p.is_dir()
            && let Some(f) = find(&p, name)
        {
            return Some(f);
        }
    }
    None
}
