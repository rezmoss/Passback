//! OS services the local daemon needs: who is at the other end of a local socket
//! (user, process, terminal session), and stopping a process.
//!
//! Like `passback-harden`, this crate may use `unsafe` for OS calls; every block has
//! a `// SAFETY:` comment. Everything else in Passback forbids it.

#![deny(missing_docs)]

use std::io;

/// The process at the other end of a local socket, as the kernel reports it when
/// the connection was made (not what the client says about itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Its effective user id.
    pub uid: u32,
    /// Its process id, where the OS reports it.
    pub pid: Option<i32>,
}

/// This process's effective user id.
#[cfg(unix)]
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The peer of a connected Unix socket.
#[cfg(unix)]
pub fn peer(stream: &std::os::unix::net::UnixStream) -> io::Result<Peer> {
    use std::os::fd::AsRawFd;
    imp::peer(stream.as_raw_fd())
}

/// The terminal session a process belongs to (`getsid`): every command typed in one
/// terminal window or tab shares it; another window, an SSH login or a program
/// started detached has its own. `None` if the process is gone.
#[cfg(unix)]
pub fn session_of(pid: i32) -> Option<i32> {
    // SAFETY: getsid takes a plain pid and returns -1 on error.
    let s = unsafe { libc::getsid(pid) };
    (s >= 0).then_some(s)
}

/// This process's terminal session.
#[cfg(unix)]
pub fn own_session() -> Option<i32> {
    session_of(0)
}

/// Stop process `pid` at once (`SIGKILL`): for the kill switch when the daemon no
/// longer answers. Its memory, keys included, goes with it.
#[cfg(unix)]
pub fn kill(pid: i32) -> io::Result<()> {
    if pid <= 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a single process"));
    }
    // SAFETY: kill with a positive pid signals that one process only.
    if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Make `cmd` start in a new session with no controlling terminal (`setsid`), so it
/// keeps running after the terminal that started it closes.
#[cfg(unix)]
pub fn detach(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: only setsid, which is async-signal-safe, runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Whether process `pid` still exists (and may be signalled by us).
#[cfg(unix)]
pub fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 checks existence and permission without sending anything.
    pid > 0 && unsafe { libc::kill(pid, 0) } == 0
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::Peer;
    use std::{io, os::fd::RawFd};

    pub fn peer(fd: RawFd) -> io::Result<Peer> {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` are valid for writes and `len` is its size.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Peer {
            uid: cred.uid,
            pid: (cred.pid > 0).then_some(cred.pid),
        })
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod imp {
    use super::Peer;
    use std::{io, os::fd::RawFd};

    pub fn peer(fd: RawFd) -> io::Result<Peer> {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: both out-pointers are valid for writes.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `pid` and `len` are valid for writes and `len` is its size.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        Ok(Peer {
            uid,
            pid: (rc == 0 && pid > 0).then_some(pid),
        })
    }
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))
))]
mod imp {
    use super::Peer;
    use std::{io, os::fd::RawFd};

    pub fn peer(fd: RawFd) -> io::Result<Peer> {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: both out-pointers are valid for writes.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // No portable way to learn the pid here: every connection counts as its own
        // session, so approval is asked each time.
        Ok(Peer { uid, pid: None })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn the_peer_of_a_local_socket_is_this_process() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("s");
        let l = UnixListener::bind(&path).unwrap();
        let c = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let (s, _) = l.accept().unwrap();
        for end in [&s, &c] {
            let p = peer(end).unwrap();
            assert_eq!(p.uid, euid());
            assert_eq!(p.pid, Some(std::process::id() as i32));
        }
        let me = std::process::id() as i32;
        assert_eq!(session_of(me), own_session());
        assert!(alive(me));
        assert!(kill(0).is_err() && kill(-1).is_err(), "never a process group");
    }

    #[test]
    fn a_child_in_its_own_session_is_told_apart_and_can_be_killed() {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new("sleep");
        c.arg("30");
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = c.spawn().unwrap();
        let pid = child.id() as i32;
        let theirs = session_of(pid);
        assert!(theirs.is_some() && theirs != own_session());
        kill(pid).unwrap();
        child.wait().unwrap();
        assert!(!alive(pid));
    }
}
