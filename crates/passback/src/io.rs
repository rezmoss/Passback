//! Where a command's input and output go: this process's own terminal and standard
//! streams, or, while the daemon runs a command for a client, that client.
//!
//! Commands never touch stdin, stdout, stderr or the terminal directly: they call
//! the functions here. A thread running a command for someone else installs a
//! [`Term`] for the length of that command ([`with_term`]).

use std::{
    cell::RefCell,
    io::{self, IsTerminal, Read, Write},
};

use zeroize::Zeroizing;

/// A command's terminal and standard streams.
pub(crate) trait Term: std::any::Any {
    /// Write to standard output.
    fn out(&mut self, data: &[u8]) -> io::Result<()>;
    /// Write to standard error.
    fn err(&mut self, data: &[u8]) -> io::Result<()>;
    /// Ask for a secret on the terminal, without echo.
    fn secret(&mut self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// Ask for a value to store (a secret field, a seed), without echo. Its prompt
    /// holds a name the user chose: never taken for a password or PIN prompt.
    fn secret_value(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.secret(prompt)
    }
    /// All of standard input, at most `limit + 1` bytes (so the caller can tell
    /// "too large" from "exactly the limit").
    fn stdin_all(&mut self, limit: u64) -> io::Result<Zeroizing<Vec<u8>>>;
    /// Whether standard error is a terminal.
    fn stderr_is_terminal(&self) -> bool;
    /// Whether to offer quick unlock (Touch ID, PIN): a terminal yes; the web page
    /// only when it asked for it.
    fn quick_allowed(&self) -> bool {
        true
    }
    /// Whether the quick unlock asked for is a passkey (the web page's), not this
    /// device's Touch ID or PIN.
    fn quick_passkey(&self) -> bool {
        false
    }
}

/// This process's own terminal and streams.
struct Local;

impl Term for Local {
    fn out(&mut self, data: &[u8]) -> io::Result<()> {
        let mut o = io::stdout().lock();
        o.write_all(data).and_then(|()| o.flush())
    }

    fn err(&mut self, data: &[u8]) -> io::Result<()> {
        let mut e = io::stderr().lock();
        e.write_all(data).and_then(|()| e.flush())
    }

    fn secret(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        passback_harden::tty::read_secret(prompt)
    }

    fn stdin_all(&mut self, limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
        // One pre-sized buffer, never reallocated: no partial copies of a secret are
        // left in freed memory.
        let mut buf = Zeroizing::new(Vec::with_capacity(limit as usize + 1));
        io::stdin().lock().take(limit + 1).read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn stderr_is_terminal(&self) -> bool {
        io::stderr().is_terminal()
    }
}

thread_local! {
    static TERM: RefCell<Option<Box<dyn Term>>> = const { RefCell::new(None) };
}

/// Run `f` with `term` as this thread's terminal, then hand `term` back.
pub(crate) fn with_term<T: Term, R>(term: Box<T>, f: impl FnOnce() -> R) -> (R, Box<T>) {
    let previous = TERM.with(|t| t.borrow_mut().replace(term));
    let r = f();
    let term: Box<dyn std::any::Any> = TERM
        .with(|t| std::mem::replace(&mut *t.borrow_mut(), previous))
        .expect("installed above");
    (r, term.downcast::<T>().expect("the terminal installed above"))
}

fn on<R>(f: impl FnOnce(&mut dyn Term) -> R) -> R {
    TERM.with(|t| match t.borrow_mut().as_mut() {
        Some(term) => f(term.as_mut()),
        None => f(&mut Local),
    })
}

/// Write to this command's standard output.
pub(crate) fn out(data: &[u8]) -> io::Result<()> {
    on(|t| t.out(data))
}

/// Write to this command's standard error.
pub(crate) fn err(data: &[u8]) -> io::Result<()> {
    on(|t| t.err(data))
}

/// Ask for a secret on this command's terminal.
pub(crate) fn secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    on(|t| t.secret(prompt))
}

/// Ask for a value to store (see [`Term::secret_value`]).
pub(crate) fn secret_value(prompt: &str) -> io::Result<Zeroizing<String>> {
    on(|t| t.secret_value(prompt))
}

/// All of this command's standard input (at most `limit + 1` bytes).
pub(crate) fn stdin_all(limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    on(|t| t.stdin_all(limit))
}

/// Whether to offer quick unlock to this command (see [`Term::quick_allowed`]).
pub(crate) fn quick_allowed() -> bool {
    on(|t| t.quick_allowed())
}

/// Whether the quick unlock asked for is a passkey (see [`Term::quick_passkey`]).
pub(crate) fn quick_passkey() -> bool {
    on(|t| t.quick_passkey())
}

/// Whether this command's standard error is a terminal.
pub(crate) fn stderr_is_terminal() -> bool {
    on(|t| t.stderr_is_terminal())
}
