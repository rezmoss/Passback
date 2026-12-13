//! The interactive password prompt, driven through a real pseudo-terminal: the
//! typed password is never echoed, line editing works, over-long input is refused
//! instead of hanging, and a wrong password is still exit 3.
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

use common::{Home, PW};

const DEADLINE: Duration = Duration::from_secs(60);

thread_local! {
    /// Run the binary with the debug-only software quick-unlock backend.
    static QUICK_SOFTWARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run `args` with a new pseudo-terminal as the controlling terminal; type `typed`
/// once the prompt appears. Returns the exit code and everything shown on the terminal.
fn with_tty(h: &Home, args: &[&str], typed: &[u8]) -> (i32, String) {
    with_tty_and_stdin(h, args, &[typed], None)
}

/// [`with_tty`], typing `typed` in chunks with a pause between them (the process
/// must still be waiting before each later chunk), and with `piped` (if any) on
/// stdin while the prompts use the terminal.
fn with_tty_and_stdin(h: &Home, args: &[&str], typed: &[&[u8]], piped: Option<&[u8]>) -> (i32, String) {
    run_tty(h, args, typed, &[], piped)
}

/// Answer prompts in order: each answer is typed once its prompt has appeared (as
/// many times as it is listed so far), since a prompt discards input typed early.
fn journey(h: &Home, args: &[&str], steps: &[(&str, &[u8])]) -> (i32, String) {
    let (waits, typed): (Vec<&str>, Vec<&[u8]>) = steps.iter().copied().unzip();
    run_tty(h, args, &typed, &waits, None)
}

fn run_tty(h: &Home, args: &[&str], typed: &[&[u8]], waits: &[&str], piped: Option<&[u8]>) -> (i32, String) {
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
    let mut c = h.std_cmd(args);
    let piped_file = piped.map(|bytes| {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(bytes).unwrap();
        std::io::Seek::rewind(&mut f).unwrap();
        f
    });
    match piped_file {
        Some(f) => c.stdin(f),
        None => c.stdin(Stdio::null()),
    };
    c.stdout(Stdio::null()).stderr(Stdio::null());
    if QUICK_SOFTWARE.with(std::cell::Cell::get) {
        c.env("PASSBACK_TEST_QUICK", "software");
    }
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(move || {
            libc::close(master);
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = KillOnDrop(c.spawn().unwrap());
    // SAFETY: the parent owns `slave` and no longer needs it; `master` becomes a File.
    unsafe { libc::close(slave) };
    let mut term = unsafe { File::from_raw_fd(master) };

    let shown = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done) = std::sync::mpsc::channel();
    {
        let shown = shown.clone();
        let mut term = term.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            // Ends at EOF (macOS) or EIO (Linux) once every slave descriptor is closed.
            while let Ok(n) = term.read(&mut buf) {
                if n == 0 {
                    break;
                }
                shown.lock().unwrap().extend_from_slice(&buf[..n]);
            }
            let _ = done_tx.send(());
        });
    }
    let start = Instant::now();
    let first = waits.first().copied().unwrap_or("password: ");
    while !String::from_utf8_lossy(&shown.lock().unwrap()).contains(first) {
        assert!(start.elapsed() < DEADLINE, "no prompt appeared");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, chunk) in typed.iter().enumerate() {
        if let Some(prompt) = waits.get(i) {
            let times = waits[..=i].iter().filter(|w| *w == prompt).count();
            while String::from_utf8_lossy(&shown.lock().unwrap()).matches(prompt).count() < times {
                assert!(start.elapsed() < DEADLINE, "prompt {prompt:?} never appeared");
                assert!(child.0.try_wait().unwrap().is_none(), "ended before prompt {prompt:?}");
                std::thread::sleep(Duration::from_millis(20));
            }
            // The prompt text comes just before echo goes off... and after: it is
            // written once echo is off, so typing now is never echoed or flushed.
        } else if i > 0 {
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "the prompt ended before the rest of the line was typed"
            );
        }
        term.write_all(chunk).unwrap();
    }
    let status = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st;
        }
        assert!(start.elapsed() < DEADLINE, "the prompt hung");
        std::thread::sleep(Duration::from_millis(20));
    };
    // However the prompt ended (input, refusal, wrong password, EOF), the terminal
    // has echo and line mode back. Read on the master side (the slave may be
    // revoked once its session leader exits).
    // SAFETY: zeroed termios is a valid out-parameter; `term` is open.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(term.as_raw_fd(), &mut t) }, 0);
    assert!(
        t.c_lflag & libc::ECHO != 0 && t.c_lflag & libc::ICANON != 0,
        "{args:?}: the terminal was left without echo or line mode"
    );
    // The child has exited and the parent closed its slave end: wait until the
    // reader has drained everything the terminal showed before inspecting it.
    done.recv_timeout(DEADLINE).expect("terminal output was not drained");
    drop(term);
    let shown = String::from_utf8_lossy(&shown.lock().unwrap()).into_owned();
    (status.code().unwrap_or(-1), shown)
}

#[test]
fn the_terminal_prompt_hides_input_edits_lines_and_bounds_length() {
    let h = Home::new();
    h.init(&[]);

    let (code, shown) = with_tty(&h, &["list"], format!("{PW}\n").as_bytes());
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains(PW), "the password was echoed: {shown:?}");

    // Each edit is tested on its own: only a working backspace (over a two-byte
    // UTF-8 character) or a working Ctrl-U leaves exactly the right password.
    let backspace = format!("{PW}\u{e9}\u{7f}\n");
    assert_eq!(with_tty(&h, &["list"], backspace.as_bytes()).0, 0, "backspace");
    let kill_line = format!("junk\u{15}{PW}\n");
    assert_eq!(with_tty(&h, &["list"], kill_line.as_bytes()).0, 0, "Ctrl-U");

    let mut long = vec![b'a'; 5000];
    long.push(b'\n');
    let (code, shown) = with_tty(&h, &["list"], &long);
    assert_eq!(code, 2, "over-long input must be refused, not hang: {shown}");

    assert_eq!(with_tty(&h, &["list"], b"wrong\n").0, 3);
    // The bound is exact, in bytes: 4096 are taken (a wrong password, exit 3), 4097
    // are refused (exit 2), also when the last character is two bytes long.
    for (prefix, last, want) in [(4096, "", 3), (4097, "", 2), (4094, "\u{e9}", 3), (4095, "\u{e9}", 2)] {
        let line = format!("{}{last}\n", "a".repeat(prefix));
        assert_eq!(with_tty(&h, &["list"], line.as_bytes()).0, want, "{prefix} + {last:?}");
    }
    // Ctrl-D (no password) and invalid UTF-8 are refused, never taken as input
    // (and, as every case here, leave the terminal restored).
    assert_ne!(with_tty(&h, &["list"], b"\x04").0, 0, "Ctrl-D");
    assert_eq!(with_tty(&h, &["list"], b"\xff\xfe\n").0, 2, "invalid UTF-8");

    // Over-long input arriving in pieces (a slow paste): the prompt keeps reading,
    // echo off, to the end of the line, so none of it reaches the terminal after.
    let first = vec![b'a'; 4097];
    let (code, shown) = with_tty_and_stdin(&h, &["list"], &[&first, b"SUFFIX-SECRET\n"], None);
    assert_eq!(code, 2, "{shown}");
    assert!(!shown.contains("SUFFIX-SECRET"), "{shown:?}");
}

#[test]
fn notes_can_be_piped_while_the_password_is_typed() {
    let h = Home::new();
    h.init(&[]);
    let notes = b"piped line 1\npiped line 2\n";
    let (code, shown) = with_tty_and_stdin(
        &h,
        &["add", "note", "--title", "P", "--notes-file", "-"],
        &[format!("{PW}\n").as_bytes()],
        Some(notes),
    );
    assert_eq!(code, 0, "{shown}");
    assert_eq!(
        h.json(&[PW], &["get", "P", "--reveal"])["notes"],
        "piped line 1\npiped line 2\n"
    );
}

#[test]
fn echo_and_line_mode_come_back_when_the_prompt_is_killed() {
    let h = Home::new();
    h.init(&[]);
    // The last case sends a second signal right behind the first: it must not end
    // the process halfway through the first one's restoring.
    let cases: [&[libc::c_int]; 5] = [
        &[libc::SIGTERM],
        &[libc::SIGINT],
        &[libc::SIGHUP],
        &[libc::SIGQUIT],
        &[libc::SIGTERM, libc::SIGINT],
    ];
    for sigs in cases {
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
        assert_eq!(rc, 0);
        let mut c = h.std_cmd(&["list"]);
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                libc::close(master);
                if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = KillOnDrop(c.spawn().unwrap());
        // SAFETY: the parent no longer needs `slave`; `master` becomes a File.
        unsafe { libc::close(slave) };
        let term = unsafe { File::from_raw_fd(master) };
        let shown = Arc::new(Mutex::new(Vec::new()));
        {
            let shown = shown.clone();
            let mut term = term.try_clone().unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                while let Ok(n) = term.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    shown.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
        }
        let start = Instant::now();
        while !String::from_utf8_lossy(&shown.lock().unwrap()).contains("password: ") {
            assert!(start.elapsed() < DEADLINE, "no prompt appeared");
            std::thread::sleep(Duration::from_millis(20));
        }
        // SAFETY: plain syscall on our own child.
        for &s in sigs {
            unsafe { libc::kill(child.0.id() as i32, s) };
        }
        let status = loop {
            if let Some(st) = child.0.try_wait().unwrap() {
                break st;
            }
            assert!(start.elapsed() < DEADLINE, "signals {sigs:?}: the process did not end");
            std::thread::sleep(Duration::from_millis(20));
        };
        // It ended by the signal itself, as it would have without the handler.
        let by = std::os::unix::process::ExitStatusExt::signal(&status);
        assert!(by.is_some_and(|b| sigs.contains(&b)), "{sigs:?}: ended by {by:?}");
        // The master side reports the terminal's modes (the slave may be revoked once
        // its session leader exits).
        // SAFETY: zeroed termios is a valid out-parameter; `master` is open.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(term.as_raw_fd(), &mut t) }, 0);
        assert!(
            t.c_lflag & libc::ECHO != 0 && t.c_lflag & libc::ICANON != 0,
            "signals {sigs:?}: the terminal was left without echo or line mode"
        );
        drop(term);
    }
}

#[test]
fn a_signal_the_caller_ignores_stays_ignored_during_the_prompt() {
    let h = Home::new();
    h.init(&[]);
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
    assert_eq!(rc, 0);
    let mut c = h.std_cmd(&["list"]);
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // SAFETY: only async-signal-safe calls between fork and exec. An ignored
    // disposition survives exec, as when started with `nohup` or by a shell script.
    unsafe {
        c.pre_exec(move || {
            libc::close(master);
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = KillOnDrop(c.spawn().unwrap());
    // SAFETY: the parent no longer needs `slave`; `master` becomes a File.
    unsafe { libc::close(slave) };
    let mut term = unsafe { File::from_raw_fd(master) };
    let shown = Arc::new(Mutex::new(Vec::new()));
    {
        let shown = shown.clone();
        let mut term = term.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            while let Ok(n) = term.read(&mut buf) {
                if n == 0 {
                    break;
                }
                shown.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
    }
    let start = Instant::now();
    while !String::from_utf8_lossy(&shown.lock().unwrap()).contains("password: ") {
        assert!(start.elapsed() < DEADLINE, "no prompt appeared");
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: plain syscall on our own child.
    unsafe { libc::kill(child.0.id() as i32, libc::SIGINT) };
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "an ignored SIGINT ended the prompt"
    );
    term.write_all(format!("{PW}\n").as_bytes()).unwrap();
    let status = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st;
        }
        assert!(start.elapsed() < DEADLINE, "the prompt hung");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
}

/// Several prompts in one command, each answered on the terminal: new password and
/// its confirmation; two `--secret` values; on another device, the Secret Key.
/// Every answer lands where it belongs, nothing typed is shown, and the terminal is
/// restored (checked for every run).
#[test]
fn journeys_with_several_prompts_put_each_answer_in_its_place() {
    let fresh = Home::new();
    let kdf = [
        "--kdf-memory-mib",
        "64",
        "--kdf-iterations",
        "2",
        "--kdf-parallelism",
        "1",
    ];
    let new_pw = b"tty-pass-123\n";
    let (code, shown) = journey(
        &fresh,
        &[&["init"][..], &kdf].concat(),
        &[("New master password: ", new_pw), ("Repeat master password: ", new_pw)],
    );
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("tty-pass-123"), "{shown:?}");
    let out = fresh
        .cmd(&["list", "--password-stdin"])
        .write_stdin("tty-pass-123\n")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "the password typed twice was the one set");
    // A confirmation that differs is refused.
    let (code, _) = journey(
        &Home::new(),
        &[&["init"][..], &kdf].concat(),
        &[
            ("New master password: ", new_pw),
            ("Repeat master password: ", b"other\n"),
        ],
    );
    assert_ne!(code, 0);

    let h = Home::new();
    let sk = h.init(&[]);
    let pw_line = format!("{PW}\n");
    let pw = pw_line.as_bytes();
    let (code, shown) = journey(
        &h,
        &[
            "add",
            "login",
            "--title",
            "T",
            "--secret",
            "api-token",
            "--secret",
            "pin",
        ],
        &[
            ("Master password: ", pw),
            ("api-token: ", b"first-SECRET\n"),
            ("pin: ", b"second-SECRET\n"),
        ],
    );
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("SECRET"), "{shown:?}");
    let field = |h: &Home, name: &str| {
        let out = h
            .cmd(&["get", "T", "--field", name, "--password-stdin"])
            .write_stdin(format!("{PW}\n"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    assert_eq!(field(&h, "api-token"), "first-SECRET");
    assert_eq!(field(&h, "pin"), "second-SECRET");

    // Another device: the Secret Key is asked for after the password.
    let other = h.other_device();
    let sk_line = format!("{sk}\n");
    let (code, shown) = journey(
        &other,
        &["list"],
        &[
            ("Master password: ", pw),
            ("Secret Key (PB1-...): ", sk_line.as_bytes()),
        ],
    );
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains(&sk), "the Secret Key was echoed: {shown:?}");
}

#[test]
fn strength_and_totp_seed_prompts_hide_what_is_typed() {
    let h = Home::new();
    let (code, shown) = journey(&h, &["strength"], &[("Check password: ", b"hidden-STRENGTH-input\n")]);
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("STRENGTH"), "{shown:?}");

    h.init(&[]);
    let pw_line = format!("{PW}\n");
    let (code, shown) = journey(
        &h,
        &["add", "login", "--title", "T", "--secret", "pin", "--totp"],
        &[
            ("Master password: ", pw_line.as_bytes()),
            ("pin: ", b"1234\n"),
            (
                "One-time password seed (otpauth:// URI or base32 secret): ",
                b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n",
            ),
        ],
    );
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("GEZDGNBV"), "the seed was echoed: {shown:?}");
    let out = h
        .cmd(&["get", "T", "--field", "one-time password", "--password-stdin"])
        .write_stdin(format!("{PW}\n"))
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    );
}

#[cfg(debug_assertions)]
const PIN_PROMPT: &str = "Quick unlock PIN (empty for the master password): ";

/// Quick unlock with a PIN at the terminal (software backend: debug builds only;
/// the Secure Enclave itself is tested in `passback-vault`). What breaks without
/// it: the PIN isn't offered, a wrong one opens the vault, the password isn't the
/// fallback, a script is asked for a PIN, or the kill switch leaves it on.
#[cfg(debug_assertions)]
#[test]
fn a_quick_unlock_pin_stands_in_for_the_password_at_the_terminal() {
    QUICK_SOFTWARE.with(|q| q.set(true));
    let h = Home::new();
    h.init(&[]);
    let quick = |args: &[&str], stdin: &str| {
        h.cmd(args)
            .env("PASSBACK_TEST_QUICK", "software")
            .write_stdin(stdin.to_owned())
            .output()
            .unwrap()
    };
    let out = quick(
        &["quick-unlock", "on", "--pin", "--password-stdin"],
        &format!("{PW}\n12345\n"),
    );
    assert_eq!(out.status.code(), Some(2), "a 5-character PIN is refused");
    let out = quick(
        &["quick-unlock", "on", "--pin", "--password-stdin"],
        &format!("{PW}\n246810\n"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", common::text(&out.stderr));
    let st: serde_json::Value =
        serde_json::from_slice(&quick(&["quick-unlock", "status", "--json"], "").stdout).unwrap();
    assert_eq!((st["on"].clone(), st["kind"].clone()), (true.into(), "pin".into()));

    // The PIN instead of the password.
    let (code, shown) = journey(&h, &["list"], &[(PIN_PROMPT, b"246810\n")]);
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains("Master password"), "{shown}");
    assert!(!shown.contains("246810"), "the PIN is not echoed");
    // A wrong PIN: said, counted, then the password.
    let pw = format!("{PW}\n");
    let (code, shown) = journey(
        &h,
        &["list"],
        &[(PIN_PROMPT, b"000000\n"), ("Master password: ", pw.as_bytes())],
    );
    assert_eq!(code, 0, "{shown}");
    let st: serde_json::Value =
        serde_json::from_slice(&quick(&["quick-unlock", "status", "--json"], "").stdout).unwrap();
    assert_eq!(st["wrong_pins"], 1, "the wrong PIN was counted");
    // An empty PIN goes straight to the password.
    let (code, shown) = journey(
        &h,
        &["list"],
        &[(PIN_PROMPT, b"\n"), ("Master password: ", pw.as_bytes())],
    );
    assert_eq!(code, 0, "{shown}");
    // A script is never asked for the PIN: stdin holds exactly the password.
    assert_eq!(common::code(&quick(&["list", "--password-stdin"], &pw)), 0);
    // Steps that always want the password don't take the PIN.
    let (code, shown) = journey(&h, &["secret-key", "show"], &[("Master password: ", pw.as_bytes())]);
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains(PIN_PROMPT), "{shown}");

    let log = h.json(&[PW], &["audit", "show"]);
    let details: Vec<&str> = log["log"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["detail"].as_str())
        .collect();
    assert!(details.contains(&"quick unlock (PIN)"), "{details:?}");

    // The kill switch turns it off, daemon or not.
    assert_eq!(common::code(&quick(&["kill"], "")), 0);
    let st: serde_json::Value =
        serde_json::from_slice(&quick(&["quick-unlock", "status", "--json"], "").stdout).unwrap();
    assert_eq!(st["on"], false);
    let (code, shown) = journey(&h, &["list"], &[("Master password: ", pw.as_bytes())]);
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains(PIN_PROMPT));
}
