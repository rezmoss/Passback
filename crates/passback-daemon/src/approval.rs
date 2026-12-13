//! Which terminal sessions may use an unlocked daemon.
//!
//! Any program running as the user can connect to the daemon's socket. So a
//! terminal session (every command typed in one terminal window or tab) has to be
//! approved first, by typing the master password there; it then stays approved
//! while it keeps being used ([`IDLE`] between commands) up to [`MAX`] in all.
//! Locking, the kill switch, or an unlock with the password clear or reset the
//! list. A client whose session can't be told (`None`) is never approved: it is
//! asked every time.

use std::collections::BTreeMap;

/// Longest gap between two commands of an approved session.
pub const IDLE: u64 = 10 * 60 * 1000;
/// Longest an approval lasts, used or not.
pub const MAX: u64 = 12 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy)]
struct Entry {
    approved_ms: u64,
    used_ms: u64,
}

/// Approved sessions, with times in milliseconds from any fixed origin.
#[derive(Debug, Default)]
pub struct Approvals {
    by_session: BTreeMap<u64, Entry>,
}

impl Approvals {
    /// Whether `session` may run a command at `now_ms`. A yes counts as use.
    pub fn check(&mut self, session: Option<u64>, now_ms: u64) -> bool {
        self.expire(now_ms);
        let Some(s) = session else { return false };
        match self.by_session.get_mut(&s) {
            Some(e) => {
                e.used_ms = now_ms;
                true
            }
            None => false,
        }
    }

    /// Approve `session` from `now_ms` (after the password was typed there).
    pub fn approve(&mut self, session: Option<u64>, now_ms: u64) {
        if let Some(s) = session {
            self.by_session.insert(
                s,
                Entry {
                    approved_ms: now_ms,
                    used_ms: now_ms,
                },
            );
        }
    }

    /// Forget one session's approval. True if it was approved.
    pub fn revoke(&mut self, session: u64) -> bool {
        self.by_session.remove(&session).is_some()
    }

    /// Forget every approval (lock, kill switch).
    pub fn revoke_all(&mut self) {
        self.by_session.clear();
    }

    /// Approved sessions at `now_ms`: (session, ms since approved, ms idle).
    pub fn list(&mut self, now_ms: u64) -> Vec<(u64, u64, u64)> {
        self.expire(now_ms);
        self.by_session
            .iter()
            .map(|(s, e)| {
                (
                    *s,
                    now_ms.saturating_sub(e.approved_ms),
                    now_ms.saturating_sub(e.used_ms),
                )
            })
            .collect()
    }

    fn expire(&mut self, now_ms: u64) {
        // A clock that went backwards ends every approval rather than stretching one.
        self.by_session.retain(|_, e| {
            now_ms >= e.used_ms && now_ms.saturating_sub(e.used_ms) < IDLE && now_ms.saturating_sub(e.approved_ms) < MAX
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_approved_until_idle_or_too_old() {
        let mut a = Approvals::default();
        assert!(!a.check(Some(1), 0), "not before approval");
        a.approve(Some(1), 0);
        assert!(a.check(Some(1), IDLE - 1));
        assert!(!a.check(Some(2), IDLE - 1), "another session is not");
        // Kept alive by use, but never past MAX.
        let mut t = IDLE - 1;
        while t + IDLE - 1 < MAX {
            t += IDLE - 1;
            assert!(a.check(Some(1), t), "at {t}");
        }
        assert!(!a.check(Some(1), MAX), "past the maximum");
        a.approve(Some(1), MAX);
        assert!(!a.check(Some(1), MAX + IDLE), "idle too long");
    }

    #[test]
    fn unknown_sessions_lock_and_clock_jumps_never_approve() {
        let mut a = Approvals::default();
        a.approve(None, 0);
        assert!(!a.check(None, 0), "a client without a session is asked every time");
        a.approve(Some(1), 1_000);
        a.approve(Some(2), 1_000);
        assert_eq!(a.list(1_500).len(), 2);
        assert!(!a.check(Some(1), 999), "clock went back");
        a.revoke_all();
        assert!(!a.check(Some(2), 1_001));
        assert!(a.list(1_001).is_empty());
    }
}
