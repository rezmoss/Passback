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

#[cfg(unix)]
fn audit_log(h: &Home) -> std::path::PathBuf {
    fn walk(dir: &std::path::Path) -> Option<std::path::PathBuf> {
        for e in std::fs::read_dir(dir).ok()? {
            let p = e.ok()?.path();
            let n = p.file_name()?.to_string_lossy().into_owned();
            if n.starts_with("audit-") && n.ends_with(".log") {
                return Some(p);
            }
            if p.is_dir()
                && let Some(f) = walk(&p)
            {
                return Some(f);
            }
        }
        None
    }
    walk(h.dir.path()).expect("an audit log")
}

/// What breaks without it: a terminal never approved sets the audit log aside
/// without the password, or a log damaged after the unlock doesn't stop the daemon
/// from handing out secrets whose access it can no longer record.
#[cfg(unix)]
#[test]
fn the_daemon_guards_its_audit_log() {
    let h = seeded();
    let _d = start(&h, "600");
    h.json(&[PW], &["list"]);
    let log = audit_log(&h);
    // Another terminal, never approved: no reset without the password.
    let other = from_new_session(&h, &["audit", "reset"]);
    assert_ne!(code(&other), 0);
    // An approved terminal still needs the password: a wrong one is refused.
    assert_eq!(code(&h.run(&["nope"], &["audit", "reset"])), 3);
    let dir = log.parent().unwrap();
    let set_aside = || {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".damaged-"))
            .count()
    };
    assert_eq!(set_aside(), 0, "the log was reset without the password");
    // The log is cut short behind the daemon's back: the next access is refused.
    let bytes = std::fs::read(&log).unwrap();
    std::fs::write(&log, &bytes[..bytes.len() - 10]).unwrap();
    let out = from_here(&h, &["get", "Mail", "--field", "password"]);
    assert_ne!(code(&out), 0);
    assert!(!text(&out.stdout).contains("CANARY"));
    assert!(text(&out.stderr).contains("audit"), "{}", text(&out.stderr));
    // With the password the log is set aside and access works again.
    assert_eq!(code(&h.run(&[PW], &["audit", "reset"])), 0);
    assert_eq!(set_aside(), 1);
    let out = from_here(&h, &["get", "Mail", "--field", "password"]);
    assert_eq!(text(&out.stdout), "PB-CANARY-pw\n", "{}", text(&out.stderr));
}

/// What breaks without it: output or input larger than one protocol frame (a 1 MiB
/// attachment, long notes on stdin) fails through the daemon but works without it.
#[test]
fn large_input_and_output_cross_the_daemon_intact() {
    let h = seeded();
    let _d = start(&h, "600");
    // Notes near the stdin limit, given on stdin after the password.
    let notes: String = (0..900_000u32).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let out = h.run(&[PW, &notes], &["add", "note", "--title", "Long", "--notes-file", "-"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let out = h.run(&[PW], &["get", "Long", "--field", "notes"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim_end_matches('\n'), notes);
    // A 1 MiB attachment written to stdout.
    let files = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 253) as u8).collect();
    let src = files.path().join("blob.bin");
    std::fs::write(&src, &data).unwrap();
    h.json(&[PW], &["attach", "Mail", src.to_str().unwrap()]);
    let out = h.run(&[PW], &["attachment", "Mail", "blob.bin", "--out", "-"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(
        out.stdout == data,
        "the attachment came back changed ({} bytes)",
        out.stdout.len()
    );
}

/// What breaks without it: device state the kill switch can't write keeps the daemon
/// unlocked; a status nobody received counts as success; a huge command line makes
/// the daemon write more than a client that stops reading takes.
#[cfg(unix)]
#[test]
fn the_kill_switch_locks_even_when_device_state_is_damaged() {
    let h = seeded();
    let _d = start(&h, "600");
    h.json(&[PW], &["list"]);
    assert_eq!(status(&h)["unlocked"], true);
    // A command line over the daemon's limit is refused, not echoed back.
    let long = "x".repeat(40 * 1024);
    let out = from_here(&h, &["get", &long]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("--no-daemon"));
    // Output that can't be written: exit 1.
    let mut child = h
        .std_cmd(&["daemon", "status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    assert_eq!(child.wait().unwrap().code(), Some(1), "status with nowhere to write");
    // Device state that doesn't parse: quick unlock can't be turned off, the daemon
    // is locked anyway, and the exit code says something failed.
    let device = find(h.dir.path(), "device.json").expect("device state");
    let good = std::fs::read(&device).unwrap();
    std::fs::write(&device, b"{ not json").unwrap();
    let out = from_here(&h, &["kill"]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    std::fs::write(&device, &good).unwrap();
    let s = status(&h);
    assert_eq!(
        (s["unlocked"].clone(), s["killed"].clone()),
        (Value::Bool(false), Value::Bool(true))
    );
}

/// What breaks without it: an approved terminal exports everything, re-prompt items
/// included, without the master password.
#[cfg(unix)]
#[test]
fn an_export_from_an_approved_terminal_needs_the_password_again() {
    let h = seeded();
    let _d = start(&h, "600");
    h.json(&[PW], &["list"]);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("all.json");
    let o = from_here(
        &h,
        &[
            "export",
            "--out",
            out.to_str().unwrap(),
            "--format",
            "json",
            "--plaintext",
            "--i-understand",
        ],
    );
    assert_ne!(code(&o), 0, "{}", text(&o.stderr));
    assert!(!out.exists(), "exported without the password");
    let o = h.run(
        &[PW],
        &[
            "export",
            "--out",
            out.to_str().unwrap(),
            "--format",
            "json",
            "--plaintext",
            "--i-understand",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
}

/// What breaks without it: with the vault file moved away the kill switch can't find
/// the daemon and leaves it unlocked; a FIFO named by a client holds every command up.
#[cfg(unix)]
#[test]
fn the_kill_switch_works_without_the_vault_file_and_a_fifo_blocks_nothing() {
    let h = seeded();
    let _d = start(&h, "600");
    h.json(&[PW], &["list"]);
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a valid C path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let mut child = h
        .std_cmd(&["attach", "Mail", fifo.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    let st = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if t.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("the daemon waits on a FIFO");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!st.success());
    assert_eq!(code(&from_here(&h, &["list"])), 0, "commands still run");
    let moved = h.vault_file().with_extension("moved");
    std::fs::rename(h.vault_file(), &moved).unwrap();
    let out = from_here(&h, &["kill"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(status(&h)["unlocked"], false);
    std::fs::rename(&moved, h.vault_file()).unwrap();
}

/// What breaks without it: wrong passwords sent now and then keep the vault from ever
/// locking when idle.
#[test]
fn refused_attempts_dont_keep_the_vault_unlocked() {
    let h = seeded();
    let _d = start(&h, "3");
    h.json(&[PW], &["list"]);
    let t = Instant::now();
    while status(&h)["unlocked"] == true {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "kept unlocked by refused attempts"
        );
        assert_eq!(code(&h.run(&["nope"], &["list"])), 3);
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// What breaks without it: `serve --key-file ./key` reads the key file relative to
/// each client's directory; and `lock` on a daemon that doesn't answer says "no
/// daemon running" and leaves it unlocked.
#[cfg(unix)]
#[test]
fn a_relative_key_file_and_a_hung_daemon_on_lock() {
    let h = Home::new();
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(h.dir.path().join("data"))
            .unwrap();
        let key = h.dir.path().join("data").join("key.bin");
        std::fs::write(&key, [7u8; 64]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    h.init(&["--key-file", "data/key.bin"]);
    let child = h
        .std_cmd(&[
            "serve",
            "--foreground",
            "--lock-after",
            "600",
            "--key-file",
            "data/key.bin",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut d = Daemon(child);
    let t = Instant::now();
    while status(&h)["running"] != true {
        assert!(t.elapsed() < DEADLINE, "the daemon never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
    let elsewhere = tempfile::tempdir().unwrap();
    let out = h
        .cmd(&["list", "--json", "--password-stdin"])
        .current_dir(elsewhere.path())
        .write_stdin(format!("{PW}\n"))
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let pid = status(&h)["pid"].as_i64().unwrap() as i32;
    // SAFETY: plain signal to our own child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let out = from_here(&h, &["lock"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("stopped"), "{}", text(&out.stdout));
    assert!(!d.0.wait().unwrap().success(), "the daemon was stopped");
}

/// What breaks without it: a client never approved makes the daemon write more than
/// a pipe holds (escaped control characters grow a usage error six-fold), and a
/// client that then stops reading holds every command up.
#[cfg(unix)]
#[test]
fn an_unapproved_client_gets_little_output() {
    let h = seeded();
    let _d = start(&h, "600");
    let esc = "\u{1b}".repeat(16_000);
    let out = from_new_session(&h, &["add", &esc]);
    assert_ne!(code(&out), 0);
    assert!(
        out.stderr.len() + out.stdout.len() <= 16 * 1024,
        "{} bytes",
        out.stderr.len()
    );
}

/// What breaks without it: commands that lock the vault first (backups) or use it
/// for a confirmed step (device status) fail through the daemon with "locked while
/// unlocking" every time.
#[test]
fn backup_and_device_commands_work_through_the_daemon() {
    let h = seeded();
    let _d = start(&h, "600");
    h.json(&[PW], &["list"]);
    for args in [&["device", "status"][..], &["list"][..]] {
        let out = h.run(&[PW], &[args, &["--json"]].concat());
        assert_eq!(code(&out), 0, "{args:?}: {}", text(&out.stderr));
    }
    // Takes the vault's lock itself (the daemon locks first): needs no password.
    let out = from_here(&h, &["backup", "create", "--json"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
}

/// What breaks without it: a FIFO put in place of the daemon's pid or lock file makes
/// the kill switch's fallback wait forever on a daemon that doesn't answer.
#[cfg(unix)]
#[test]
fn fifos_at_the_daemon_files_dont_hang_the_kill_switch() {
    let h = seeded();
    let mut d = start(&h, "600");
    h.json(&[PW], &["list"]);
    let pid = status(&h)["pid"].as_i64().unwrap() as i32;
    for name in ["daemon.pid", "daemon.lock"] {
        let p = find(h.dir.path(), name).expect(name);
        std::fs::remove_file(&p).unwrap();
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: a valid C path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }
    // SAFETY: plain signal to our own child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let mut child = h
        .std_cmd(&["kill"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if t.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            // SAFETY: as above.
            unsafe { libc::kill(pid, libc::SIGCONT) };
            panic!("the kill switch hung on a FIFO");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // SAFETY: as above.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = d.0.wait();
}
