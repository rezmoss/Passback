//! `passback shell` through a real pseudo-terminal: one unlock for many commands,
//! the vault locked again after the idle time (and its file lock released),
//! account secrets behind the password even while unlocked, and options that
//! choose or unlock the vault refused inside.
#![cfg(unix)]

mod common;

use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use common::{Home, PW, code};

const DEADLINE: Duration = Duration::from_secs(60);

/// A `passback shell` whose stdin, stdout, stderr and controlling terminal are one
/// pseudo-terminal. Killed and reaped on drop.
struct Shell {
    child: std::process::Child,
    term: File,
    shown: Arc<Mutex<Vec<u8>>>,
    start: Instant,
}

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Shell {
    fn start(h: &Home, args: &[&str]) -> Self {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: valid out-pointers; null name, termios and window size are allowed.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        let mut c = h.std_cmd(&[&["shell"][..], args].concat());
        // SAFETY: `slave` is open; each Stdio takes its own duplicate.
        let io = || unsafe { Stdio::from_raw_fd(libc::dup(slave)) };
        c.stdin(io()).stdout(io()).stderr(io());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                libc::close(master);
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = c.spawn().unwrap();
        // SAFETY: the parent no longer needs `slave`; `master` becomes a File.
        unsafe { libc::close(slave) };
        let term = unsafe { File::from_raw_fd(master) };
        let shown = Arc::new(Mutex::new(Vec::new()));
        {
            let shown = shown.clone();
            let mut term = term.try_clone().unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n) = term.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    shown.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
        }
        let _ = term.as_raw_fd();
        Self {
            child,
            term,
            shown,
            start: Instant::now(),
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned()
    }

    /// Wait until `what` has been shown `times` times in all.
    fn wait_for(&mut self, what: &str, times: usize) {
        while self.text().matches(what).count() < times {
            assert!(
                self.start.elapsed() < DEADLINE,
                "never saw {what:?} x{times}; terminal:\n{}",
                self.text()
            );
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "ended before {what:?}; terminal:\n{}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn type_line(&mut self, line: &str) {
        self.term.write_all(line.as_bytes()).unwrap();
        self.term.write_all(b"\n").unwrap();
    }

    fn wait_exit(&mut self) -> i32 {
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                return st.code().unwrap_or(-1);
            }
            assert!(
                self.start.elapsed() < DEADLINE,
                "the shell never ended:\n{}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

const PROMPT: &str = "passback> ";
const ASK: &str = "Master password: ";

fn seeded() -> Home {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Alpha"]);
    h
}

#[test]
fn one_unlock_serves_many_commands_until_exit() {
    let h = seeded();
    let mut s = Shell::start(&h, &[]);
    s.wait_for(ASK, 1);
    s.type_line(PW);
    s.wait_for(PROMPT, 1);
    s.type_line("add note --title 'Beta two'");
    s.wait_for("added: Beta two", 1);
    s.wait_for(PROMPT, 2);
    s.type_line("list");
    s.wait_for("Alpha", 1);
    s.wait_for(PROMPT, 3);
    s.type_line("get nope");
    s.wait_for("no item matches", 1);
    s.wait_for(PROMPT, 4);
    // Another process can't use the vault while the shell holds it unlocked.
    let busy = h.run(&[PW], &["list"]);
    assert_eq!(code(&busy), 1);
    s.type_line("exit");
    assert_eq!(s.wait_exit(), 0);
    let t = s.text();
    assert_eq!(t.matches(ASK).count(), 1, "unlocked once:\n{t}");
    assert!(!t.contains(PW), "the password was echoed:\n{t}");
    // The change was saved (and backed up) like any other.
    assert_eq!(h.json(&[PW], &["list"]).as_array().unwrap().len(), 2);
}

#[test]
fn the_vault_locks_after_the_idle_time_and_asks_again() {
    let h = seeded();
    let mut s = Shell::start(&h, &["--lock-after", "1"]);
    s.wait_for(ASK, 1);
    s.type_line(PW);
    s.wait_for(PROMPT, 1);
    s.wait_for("locked after 1 s without use", 1);
    // Locked: the keys are gone and the file lock is released.
    assert_eq!(code(&h.run(&[PW], &["list"])), 0);
    s.type_line("list");
    s.wait_for(ASK, 2);
    s.type_line(PW);
    s.wait_for("Alpha", 1);
    s.type_line("lock");
    s.wait_for("passback: locked", 2);
    s.type_line("exit");
    assert_eq!(s.wait_exit(), 0);
}

#[test]
fn account_secrets_need_the_password_even_while_unlocked() {
    let h = seeded();
    let mut s = Shell::start(&h, &[]);
    s.wait_for(ASK, 1);
    s.type_line(PW);
    s.wait_for(PROMPT, 1);
    s.type_line("secret-key show");
    s.wait_for(ASK, 2);
    s.type_line("not the password");
    s.wait_for("wrong password", 1);
    s.wait_for(PROMPT, 2);
    s.type_line("secret-key show");
    s.wait_for(ASK, 3);
    s.type_line(PW);
    s.wait_for("PB1-", 1);
    s.wait_for(PROMPT, 3);
    // Options that choose or unlock the vault are fixed for the session.
    s.type_line("list --vault /tmp/elsewhere.pbv");
    s.wait_for("are set when starting the shell", 1);
    s.type_line("shell");
    s.wait_for("already in a shell", 1);
    s.type_line("get 'unclosed");
    s.wait_for("unclosed", 2);
    s.type_line("exit");
    assert_eq!(s.wait_exit(), 0);
}

#[test]
fn a_wrong_password_at_the_start_ends_the_shell_with_exit_3() {
    let h = seeded();
    let mut s = Shell::start(&h, &[]);
    s.wait_for(ASK, 1);
    s.type_line("nope");
    assert_eq!(s.wait_exit(), 3);
}
