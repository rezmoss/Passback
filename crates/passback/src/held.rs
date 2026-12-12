//! An unlocked vault kept in this process between commands, by `shell` or the
//! daemon.
//!
//! The vault lives in one process-wide slot. A command takes it out while it runs
//! (so it can't be locked midway) and puts it back when done. A watcher thread drops
//! it (keys wiped, the vault's file lock released) once nothing has used it for the
//! idle time. Outside `shell` and the daemon there is no slot and every command
//! unlocks for itself.

use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use passback_vault::Vault;

/// Who keeps the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    /// `passback shell`.
    Shell,
    /// `passback serve`.
    Daemon,
}

struct Slot {
    vault: Option<Vault>,
    /// A command has the vault out right now (it is still unlocked).
    out: bool,
    used: Instant,
    lock_after: Duration,
    holder: Holder,
}

/// `None` unless this process is a shell or the daemon.
static SLOT: Mutex<Option<Slot>> = Mutex::new(None);

/// Moves on at every lock. A command that took the vault out before a lock (the
/// kill switch doesn't wait for running commands) finds it moved on when it is done,
/// and locks the vault instead of putting it back.
static EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

thread_local! {
    /// The epoch when this thread's command took the vault out.
    static TAKEN_AT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn epoch() -> u64 {
    EPOCH.load(std::sync::atomic::Ordering::SeqCst)
}

fn slot() -> MutexGuard<'static, Option<Slot>> {
    SLOT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Make this process keep vaults between commands (empty for now).
pub(crate) fn install(holder: Holder, lock_after: Duration) {
    *slot() = Some(Slot {
        vault: None,
        out: false,
        used: Instant::now(),
        lock_after,
        holder,
    });
}

/// Stop keeping vaults; the one held is locked.
pub(crate) fn uninstall() {
    let _ = slot().take();
}

/// Who keeps vaults in this process, if anyone.
pub(crate) fn holder() -> Option<Holder> {
    slot().as_ref().map(|s| s.holder)
}

/// Whether a vault is held unlocked now (in the slot, or out with a command).
pub(crate) fn unlocked() -> bool {
    slot().as_ref().is_some_and(|s| s.vault.is_some() || s.out)
}

/// Seconds without use before the vault locks.
pub(crate) fn lock_after() -> Duration {
    slot().as_ref().map_or(Duration::ZERO, |s| s.lock_after)
}

/// The held vault, taken out for one command (`None` outside a shell or daemon, or
/// when it is locked).
pub(crate) fn take() -> Option<Vault> {
    let mut g = slot();
    let s = g.as_mut()?;
    let v = s.vault.take();
    if v.is_some() {
        s.out = true;
        TAKEN_AT.with(|t| t.set(epoch()));
    }
    v
}

/// Give a command's vault back (outside a shell or daemon: lock it now).
pub(crate) fn give_back(v: Vault) {
    let mut g = slot();
    match g.as_mut() {
        // Locked while this command ran: lock this vault too.
        Some(s) if TAKEN_AT.with(|t| t.get()) != epoch() => {
            s.out = false;
            drop(g);
            drop(v);
        }
        Some(s) => {
            s.out = false;
            s.vault = Some(v);
            s.used = Instant::now();
        }
        None => {
            drop(g);
            drop(v);
        }
    }
}

/// Hold a freshly unlocked vault.
pub(crate) fn hold(v: Vault) {
    fresh();
    give_back(v);
}

/// A vault was just unlocked on this thread: when its command is done it is put back
/// unless a lock happens from now on.
pub(crate) fn fresh() {
    TAKEN_AT.with(|t| t.set(epoch()));
}

/// Lock now: the vault is logged as locked (`why`) and dropped under the slot's
/// mutex. True if it was unlocked.
pub(crate) fn lock_now(why: &str, client: &str) -> bool {
    EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut g = slot();
    let Some(s) = g.as_mut() else { return false };
    // A command that has the vault out locks it when done (the epoch moved).
    s.out = false;
    match s.vault.take() {
        Some(mut v) => {
            crate::vault_cmd::log_lock(&mut v, why, client);
            drop(v);
            true
        }
        None => false,
    }
}

/// Lock the held vault once it has gone unused for the idle time. Runs until the
/// slot is removed; `on_lock` is told the idle time when it locks.
pub(crate) fn watch(on_lock: fn(Duration)) {
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let mut g = slot();
        let Some(s) = g.as_mut() else { return };
        if s.vault.is_some() && s.used.elapsed() >= s.lock_after {
            let after = s.lock_after;
            EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Dropped while the slot is still held: a command waits until the keys
            // are wiped and the vault's file lock is released, instead of finding the
            // slot empty while the lock is still taken (a spurious "in use").
            let client = match s.holder {
                Holder::Shell => "shell",
                Holder::Daemon => "daemon",
            };
            if let Some(mut v) = s.vault.take() {
                crate::vault_cmd::log_lock(&mut v, "idle", client);
            }
            drop(g);
            on_lock(after);
        }
    }
}
