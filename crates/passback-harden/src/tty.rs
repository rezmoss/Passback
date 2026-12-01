//! Reading a secret from the terminal without echo.
//!
//! Reads from the controlling terminal itself (`/dev/tty`, `CONIN$`), never from
//! stdin, so a secret can't be taken from a pipe by accident, and echo is always
//! restored: on error, and when Ctrl-C or a termination signal (Unix: SIGINT,
//! SIGTERM, SIGHUP, SIGQUIT; Windows: Ctrl-C, Ctrl-Break, closing the console) ends
//! the process during the prompt. Only an uncatchable kill (SIGKILL) skips it.

use std::io;

use zeroize::Zeroizing;

/// Longest accepted line: bytes on Unix, UTF-16 code units on Windows.
pub const MAX_LINE: usize = 4096;

/// Show `prompt` on the terminal and read one line with echo off. Fails if there is
/// no terminal (use an explicit stdin option instead).
pub fn read_secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    // One prompt at a time in the process: the terminal modes to put back (and the
    // signal or console handlers that do it) are process-wide.
    static PROMPT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = PROMPT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    imp::read_secret(prompt)
}

#[cfg(any(unix, test))]
fn finish(buf: Zeroizing<Vec<u8>>) -> io::Result<Zeroizing<String>> {
    let s = std::str::from_utf8(&buf).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "input is not UTF-8"))?;
    Ok(Zeroizing::new(s.to_owned()))
}

#[cfg(unix)]
mod imp {
    use std::{
        fs::OpenOptions,
        io::{self, Read, Write},
        os::fd::AsRawFd,
    };

    use std::{
        cell::UnsafeCell,
        sync::atomic::{AtomicI32, AtomicU8, Ordering},
    };

    use zeroize::{Zeroize, Zeroizing};

    /// Signals whose default action ends the process without running destructors.
    /// While the prompt is open they first put the terminal back, then end the
    /// process as they would have.
    const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

    /// The terminal and its modes to put back, for the signal handler, and who is
    /// restoring them. `FD` and `MODES` are written before `STATE` becomes `ARMED`
    /// (release) and read only by the one handler that moves it to `RESTORING`.
    /// Only one prompt exists at a time (the lock in [`super::read_secret`]).
    static FD: AtomicI32 = AtomicI32::new(-1);
    static STATE: AtomicU8 = AtomicU8::new(IDLE);
    const IDLE: u8 = 0;
    const ARMED: u8 = 1;
    const RESTORING: u8 = 2;
    const ACTIVATING: u8 = 3;
    /// A handler is ending the process (after putting the terminal back, if a prompt
    /// was open): never left, so no later prompt can turn echo off before it's gone.
    const ENDING: u8 = 4;
    struct Modes(UnsafeCell<std::mem::MaybeUninit<libc::termios>>);
    // SAFETY: written only while `STATE` is `ACTIVATING` (handlers wait), read only by
    // the handler that won `ARMED -> RESTORING`.
    unsafe impl Sync for Modes {}
    static MODES: Modes = Modes(UnsafeCell::new(std::mem::MaybeUninit::uninit()));

    /// Puts the terminal back, then ends the process with the signal as if it had
    /// never been caught. If another thread's handler is already putting it back,
    /// waits for that to finish first, so no signal can end the process midway.
    /// (On the handler's own thread the other handled signals are blocked.)
    extern "C" fn on_signal(sig: libc::c_int) {
        loop {
            match STATE.load(Ordering::Acquire) {
                // Echo is being turned off, or another thread's handler is putting it
                // back: wait for that to finish.
                ACTIVATING | RESTORING => std::hint::spin_loop(),
                ARMED => {
                    if STATE
                        .compare_exchange(ARMED, RESTORING, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        // SAFETY: async-signal-safe; this handler won the state, so
                        // `FD` is open and `MODES` initialized.
                        unsafe {
                            libc::tcsetattr(FD.load(Ordering::Acquire), libc::TCSAFLUSH, (*MODES.0.get()).as_ptr())
                        };
                        STATE.store(ENDING, Ordering::Release);
                        break;
                    }
                }
                // No prompt open (one just closed and its handlers aren't removed
                // yet): nothing to put back, but the process is ending all the same,
                // so no new prompt may start (activation only starts from `IDLE`).
                IDLE => {
                    if STATE
                        .compare_exchange(IDLE, ENDING, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        break;
                    }
                }
                _ => break, // ENDING: another handler is ending the process
            }
        }
        // SAFETY: async-signal-safe calls.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    /// Block (`SIG_BLOCK`) or restore the handled signals on this thread.
    fn mask_signals(how: libc::c_int, set: &libc::sigset_t, old: *mut libc::sigset_t) {
        // SAFETY: valid set pointers.
        unsafe { libc::pthread_sigmask(how, set, old) };
    }

    struct Restore {
        fd: i32,
        old: libc::termios,
        handlers: Vec<(libc::c_int, libc::sigaction)>,
    }

    impl Restore {
        /// Turn echo off (`quiet`) with everything in place to turn it back on: the
        /// guard, and handlers for signals that would end the process. While this
        /// runs, the handled signals are blocked on this thread and handlers on other
        /// threads wait (`ACTIVATING`), so no signal can come between the change and
        /// what undoes it. On error the guard is still returned, to put things back.
        fn activate(fd: i32, old: libc::termios, quiet: &libc::termios) -> (Self, io::Result<()>) {
            // SAFETY: zeroed sigsets are valid inputs for sigemptyset/sigaddset.
            let (mut set, mut before): (libc::sigset_t, libc::sigset_t) =
                unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
            // SAFETY: valid set pointer.
            unsafe {
                libc::sigemptyset(&mut set);
                for sig in SIGNALS {
                    libc::sigaddset(&mut set, sig);
                }
            }
            mask_signals(libc::SIG_BLOCK, &set, &mut before);
            // Start only from `IDLE` (one prompt at a time, see `super::read_secret`).
            // `ENDING` means a handler of the previous prompt is ending the process:
            // wait for that rather than turn echo off just before it does.
            while STATE
                .compare_exchange(IDLE, ACTIVATING, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                std::hint::spin_loop();
            }
            // SAFETY: `STATE` is `ACTIVATING`: handlers wait and don't read `MODES`.
            unsafe { (*MODES.0.get()).write(old) };
            FD.store(fd, Ordering::Release);
            let mut handlers = Vec::with_capacity(SIGNALS.len());
            for sig in SIGNALS {
                // SAFETY: zeroed sigaction with a valid handler; `prev` is a valid
                // out-pointer.
                unsafe {
                    let mut act: libc::sigaction = std::mem::zeroed();
                    act.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                    // While the handler runs, the other handled signals wait, so one
                    // can't end the process halfway through putting the terminal back.
                    act.sa_mask = set;
                    // Only signals left at their default action (ending the process)
                    // are taken over. One the process ignores stays ignored, and one it
                    // handles itself stays with its handler: looked up first, so there
                    // is never a moment either is replaced.
                    let mut prev: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(sig, std::ptr::null(), &mut prev) != 0 || prev.sa_sigaction != libc::SIG_DFL {
                        continue;
                    }
                    if libc::sigaction(sig, &act, std::ptr::null_mut()) == 0 {
                        handlers.push((sig, prev));
                    }
                }
            }
            // Echo goes off (discarding anything typed early) before the prompt
            // appears, so nothing typed in response to it can ever be echoed.
            // SAFETY: `fd` is valid; `quiet` is a fully initialized termios.
            let result = if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, quiet) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            };
            STATE.store(ARMED, Ordering::Release);
            // A signal that arrived meanwhile is delivered now, and finds `ARMED`.
            mask_signals(libc::SIG_SETMASK, &before, std::ptr::null_mut());
            (Self { fd, old, handlers }, result)
        }
    }

    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: `fd` is open for the lifetime of this guard; `old` came from
            // tcgetattr; the saved actions came from sigaction.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.old);
                // Disarm. If a handler on another thread is restoring or has
                // restored, it is ending the process: wait for that, here, so this
                // prompt never returns and no next one starts meanwhile.
                while STATE
                    .compare_exchange(ARMED, IDLE, Ordering::AcqRel, Ordering::Acquire)
                    .is_err_and(|s| s == RESTORING || s == ENDING)
                {
                    std::hint::spin_loop();
                }
                FD.store(-1, Ordering::Release);
                for (sig, prev) in &self.handlers {
                    libc::sigaction(*sig, prev, std::ptr::null_mut());
                }
            }
        }
    }

    pub fn read_secret(prompt: &str) -> io::Result<Zeroizing<String>> {
        let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        let fd = tty.as_raw_fd();
        // SAFETY: zeroed termios is a valid out-parameter for tcgetattr.
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a valid open descriptor; `old` is a valid pointer.
        if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Noncanonical mode: we read byte by byte and enforce the length limit
        // ourselves (the kernel's canonical line buffer can be shorter than MAX_LINE
        // and would block on long input). ISIG stays on, so Ctrl-C still interrupts.
        let mut quiet = old;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON);
        quiet.c_cc[libc::VMIN] = 1;
        quiet.c_cc[libc::VTIME] = 0;
        let (guard, activated) = Restore::activate(fd, old, &quiet);
        activated?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let mut buf = Zeroizing::new(Vec::with_capacity(super::MAX_LINE));
        let mut byte = [0u8; 1];
        // Too long: keep reading, with echo still off, up to the end of the line and
        // drop it, so no part of the secret reaches whatever reads the terminal
        // next (a shell). Ctrl-C still ends the prompt.
        let mut too_long = false;
        let result = loop {
            match tty.read(&mut byte) {
                Ok(0) if too_long => break Err(io::Error::new(io::ErrorKind::InvalidData, "input too long")),
                Ok(0) => break Ok(()),
                Ok(_) if too_long => {
                    if matches!(byte[0], b'\n' | b'\r') {
                        break Err(io::Error::new(io::ErrorKind::InvalidData, "input too long"));
                    }
                }
                Ok(_) => match byte[0] {
                    b'\n' | b'\r' => break Ok(()),
                    // Backspace / DEL: drop the last character (a whole UTF-8 sequence).
                    0x08 | 0x7f => {
                        while let Some(b) = buf.pop() {
                            if b & 0xc0 != 0x80 {
                                break;
                            }
                        }
                    }
                    // Ctrl-U: clear the line.
                    0x15 => (*buf).zeroize(),
                    // Ctrl-D on an empty line: end of input.
                    0x04 if buf.is_empty() => {
                        break Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
                    }
                    b => {
                        if buf.len() == super::MAX_LINE {
                            (*buf).zeroize();
                            too_long = true;
                        } else {
                            buf.push(b);
                        }
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        byte.zeroize();
        drop(guard);
        let _ = tty.write_all(b"\n");
        result?;
        super::finish(buf)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        extern "C" fn own_handler(_: libc::c_int) {}

        fn action(sig: libc::c_int) -> libc::sighandler_t {
            // SAFETY: query only; `now` is a valid out-pointer.
            unsafe {
                let mut now: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut now), 0);
                now.sa_sigaction
            }
        }

        #[test]
        fn handlers_the_process_set_itself_are_left_alone() {
            let own = own_handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
            // SAFETY: valid sigaction structs; the previous action is put back below.
            let before = unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = own;
                let mut before: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(libc::SIGHUP, &act, &mut before), 0);
                before
            };
            let quit_before = action(libc::SIGQUIT);
            // SAFETY: an all-zero termios is a valid value; fd -1 makes tcsetattr fail
            // harmlessly (no terminal is touched), after the handlers are in place.
            let modes: libc::termios = unsafe { std::mem::zeroed() };
            let (guard, result) = Restore::activate(-1, modes, &modes);
            assert!(result.is_err());
            assert_eq!(action(libc::SIGHUP), own, "the process's own handler was replaced");
            assert!(guard.handlers.iter().all(|(s, _)| *s != libc::SIGHUP));
            if quit_before == libc::SIG_DFL {
                assert_ne!(
                    action(libc::SIGQUIT),
                    libc::SIG_DFL,
                    "a default action was not taken over"
                );
            }
            drop(guard);
            assert_eq!(action(libc::SIGHUP), own);
            assert_eq!(action(libc::SIGQUIT), quit_before);
            // SAFETY: `before` came from sigaction.
            unsafe { libc::sigaction(libc::SIGHUP, &before, std::ptr::null_mut()) };
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::{io, ptr::null_mut};

    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
        System::Console::{
            CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, FlushConsoleInputBuffer,
            GetConsoleMode, ReadConsoleW, SetConsoleCtrlHandler, SetConsoleMode,
        },
    };
    use zeroize::{Zeroize, Zeroizing};

    use std::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};

    /// The console and its mode to put back, for the Ctrl-C / close handler (which
    /// Windows runs on its own thread, then ends the process without destructors),
    /// and who may touch them. Same protocol as on Unix: the handler waits while echo
    /// is being turned off, and only one party puts the mode back.
    static CON: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
    static MODE: AtomicU32 = AtomicU32::new(0);
    static STATE: AtomicU8 = AtomicU8::new(IDLE);
    const IDLE: u8 = 0;
    const ARMED: u8 = 1;
    const RESTORING: u8 = 2;
    const ACTIVATING: u8 = 3;

    unsafe extern "system" fn on_ctrl(_event: u32) -> i32 {
        loop {
            match STATE.load(Ordering::Acquire) {
                ACTIVATING | RESTORING => std::thread::yield_now(),
                ARMED => {
                    if STATE
                        .compare_exchange(ARMED, RESTORING, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        // SAFETY: the console handle stays open until the guard has
                        // seen this state end (its drop waits for it).
                        unsafe { SetConsoleMode(CON.load(Ordering::Acquire), MODE.load(Ordering::Acquire)) };
                        STATE.store(IDLE, Ordering::Release);
                        break;
                    }
                }
                _ => break,
            }
        }
        0 // Not handled: the default handler then ends the process as usual.
    }

    struct Console {
        h: HANDLE,
        old: Option<CONSOLE_MODE>,
        handler: bool,
    }

    impl Drop for Console {
        fn drop(&mut self) {
            // SAFETY: `h` is a valid console handle owned by this guard.
            unsafe {
                if let Some(m) = self.old {
                    SetConsoleMode(self.h, m);
                }
                // Disarm; if the handler is putting the mode back right now, let it
                // finish before the handle is closed.
                while STATE
                    .compare_exchange(ARMED, IDLE, Ordering::AcqRel, Ordering::Acquire)
                    .is_err_and(|s| s == RESTORING)
                {
                    std::thread::yield_now();
                }
                CON.store(null_mut(), Ordering::Release);
                if self.handler {
                    SetConsoleCtrlHandler(Some(on_ctrl), 0);
                }
                CloseHandle(self.h);
            }
        }
    }

    pub fn read_secret(prompt: &str) -> io::Result<Zeroizing<String>> {
        let name: Vec<u16> = "CONIN$\0".encode_utf16().collect();
        // SAFETY: NUL-terminated name; no security attributes or template.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut con = Console {
            h,
            old: None,
            handler: false,
        };
        let mut mode: CONSOLE_MODE = 0;
        // SAFETY: valid handle and out-pointer.
        if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        con.old = Some(mode);
        MODE.store(mode, Ordering::Release);
        CON.store(h, Ordering::Release);
        STATE.store(ACTIVATING, Ordering::Release);
        // SAFETY: `on_ctrl` is a valid handler for the life of the process.
        con.handler = unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) } != 0;
        let quiet = (mode & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
        // Echo goes off before the prompt appears. A Ctrl-C meanwhile waits for this,
        // then finds `ARMED` and puts the mode back.
        // SAFETY: valid handle.
        let quiet_ok = unsafe { SetConsoleMode(h, quiet) } != 0;
        let err = (!quiet_ok).then(io::Error::last_os_error);
        STATE.store(ARMED, Ordering::Release);
        if let Some(e) = err {
            return Err(e);
        }
        // Ignoring failures: a broken stderr must not panic with echo off.
        {
            use std::io::Write as _;
            let mut e = std::io::stderr();
            let _ = e.write_all(prompt.as_bytes()).and_then(|()| e.flush());
        }
        let mut wide: Vec<u16> = Vec::with_capacity(super::MAX_LINE);
        let mut chunk = [0u16; 256];
        let mut too_long = false;
        let result = loop {
            let mut n = 0u32;
            // SAFETY: `chunk` is writable for its full length; `n` is a valid out-pointer.
            let ok = unsafe {
                ReadConsoleW(
                    h,
                    chunk.as_mut_ptr().cast(),
                    chunk.len() as u32,
                    &mut n,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                break Err(io::Error::last_os_error());
            }
            let got = &chunk[..n as usize];
            let end = got.iter().position(|&c| c == b'\r' as u16 || c == b'\n' as u16);
            let take = &got[..end.unwrap_or(got.len())];
            // Checked before every append, so `wide` never reallocates (no stray copies).
            // Too long: keep reading to the end of the line and drop it, while echo is
            // still off (the line was already entered, so this doesn't wait), so no
            // part of the secret is left queued for whatever reads the console next.
            if too_long || wide.len() + take.len() > super::MAX_LINE {
                too_long = true;
                if end.is_some() || n == 0 {
                    // SAFETY: valid console handle.
                    unsafe { FlushConsoleInputBuffer(h) };
                    break Err(io::Error::new(io::ErrorKind::InvalidData, "input too long"));
                }
                continue;
            }
            wide.extend_from_slice(take);
            if end.is_some() || n == 0 {
                break Ok(());
            }
        };
        chunk.zeroize();
        drop(con);
        {
            use std::io::Write as _;
            let _ = std::io::stderr().write_all(b"\n");
        }
        let out = result.and_then(|()| {
            // Sized for the worst case (3 UTF-8 bytes per UTF-16 unit), so it never reallocates.
            let mut s = Zeroizing::new(String::with_capacity(wide.len() * 3));
            for c in char::decode_utf16(wide.iter().copied()) {
                s.push(c.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid input"))?);
            }
            Ok(s)
        });
        wide.zeroize();
        out
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn read_secret(_: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
        Err(std::io::Error::other("no terminal input on this platform"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn invalid_utf8_is_refused_and_valid_input_passes() {
        assert!(super::finish(zeroize::Zeroizing::new(vec![0xff, 0xfe])).is_err());
        assert_eq!(&*super::finish(zeroize::Zeroizing::new(b"pw".to_vec())).unwrap(), "pw");
    }
}
