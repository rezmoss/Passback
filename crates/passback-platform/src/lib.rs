//! OS services the local daemon needs: who is at the other end of a local socket
//! (user, process, terminal session), stopping a process, and hardware keys for
//! quick unlock (the macOS Secure Enclave).
//!
//! Like `passback-harden`, this crate may use `unsafe` for OS calls; every block has
//! a `// SAFETY:` comment. Everything else in Passback forbids it.

#![deny(missing_docs)]

use std::io;

pub mod ipc;

#[cfg(target_os = "macos")]
pub mod enclave;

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

/// When process `pid` started, in an OS-specific unit (only compared for
/// equality): with the pid, it names one process even after the pid is reused.
/// `None` if it is gone or can't be told.
#[cfg(target_os = "macos")]
pub fn started(pid: i32) -> Option<u64> {
    // `sysctl(KERN_PROC_PID)`, not `proc_pidinfo`: the latter is refused (EPERM) for
    // processes of other users, and a session leader is often root's (`login`, sshd).
    // The start time is `kp_proc.p_un.p_starttime`, the first field of `kinfo_proc`
    // (a `timeval`: i64 seconds, i32 microseconds). libc has no `kinfo_proc` for Apple.
    #[repr(C, align(8))]
    struct KinfoProc([u8; 648]);
    if pid <= 0 {
        return None;
    }
    let mut info = KinfoProc([0; 648]);
    let mut len = std::mem::size_of::<KinfoProc>();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    // SAFETY: `mib` names 4 valid ints; `info` is valid for `len` bytes of writes and
    // `len` is updated to the bytes written; no new value is set.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            4,
            (&raw mut info).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    // A pid that doesn't exist gives success with nothing written.
    if r != 0 || len != std::mem::size_of::<KinfoProc>() {
        return None;
    }
    let sec = i64::from_ne_bytes(info.0[0..8].try_into().ok()?);
    let usec = i32::from_ne_bytes(info.0[8..12].try_into().ok()?);
    Some((sec as u64).wrapping_mul(1_000_000).wrapping_add(usec as u64))
}

/// See the macOS `started`: field 22 of `/proc/<pid>/stat` (clock ticks since boot).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn started(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name (field 2) may hold spaces and parentheses: count from the last ')'.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Other Unix systems: not known (sessions are then keyed by id alone).
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux", target_os = "android"))))]
pub fn started(_pid: i32) -> Option<u64> {
    None
}

/// The approval key of the terminal session of process `pid`: the session id and
/// when its leader (the terminal's shell) started, so a new session that gets a reused
/// id is another key. `None` if the leader is gone (a session left without its shell
/// gets no approval).
#[cfg(unix)]
pub fn session_key(pid: i32) -> Option<u64> {
    let sid = session_of(pid)?;
    let start = started(sid);
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    let start = start?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    let start = start.unwrap_or(0);
    // FNV-1a over both (a key, not a secret).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in (sid as u64).to_le_bytes().into_iter().chain(start.to_le_bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    Some(h)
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

/// Stop process `pid` at once (`TerminateProcess`): for the kill switch when the
/// daemon no longer answers.
#[cfg(windows)]
pub fn kill(pid: i32) -> io::Result<()> {
    win::terminate(pid as u32)
}

/// Whether process `pid` is still running.
#[cfg(windows)]
pub fn alive(pid: i32) -> bool {
    win::running(pid as u32)
}

/// Make `cmd` start detached from this console, in its own process group, so it
/// keeps running after the console that started it closes.
#[cfg(windows)]
pub fn detach(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
}

#[cfg(windows)]
mod win {
    use std::{io, ptr};

    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME, HANDLE},
        Security::{GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
            },
            Threading::{
                GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, TerminateProcess,
            },
        },
    };

    /// Closes a handle on drop.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a handle this value owns, closed once.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn open(pid: u32, access: u32) -> io::Result<Owned> {
        // SAFETY: plain call; a null result is checked.
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Owned(h))
    }

    /// The user SID of a process's token, as bytes.
    fn sid_of(process: HANDLE) -> io::Result<Vec<u8>> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: `process` is a valid process handle; `token` receives a handle.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Owned(token);
        let mut len = 0u32;
        // SAFETY: size query with a null buffer.
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len) };
        if len == 0 || len > 4096 {
            return Err(io::Error::other("token user size"));
        }
        // u64 storage keeps the TOKEN_USER aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes.
        if unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the buffer now starts with a TOKEN_USER whose SID points into it.
        let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: `sid` is a valid SID inside `buf`.
        let n = unsafe { GetLengthSid(sid) } as usize;
        // SAFETY: `sid` points to `n` readable bytes inside `buf`.
        Ok(unsafe { std::slice::from_raw_parts(sid as *const u8, n) }.to_vec())
    }

    /// This process's user SID.
    pub fn own_sid() -> io::Result<Vec<u8>> {
        // SAFETY: the pseudo-handle needs no closing.
        sid_of(unsafe { GetCurrentProcess() })
    }

    /// Whether process `pid` runs as this process's user.
    pub fn same_user(pid: u32) -> io::Result<bool> {
        let p = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        Ok(sid_of(p.0)? == own_sid()?)
    }

    fn created(pid: u32) -> Option<u64> {
        let p = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        let z = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut c, mut e, mut k, mut u) = (z, z, z, z);
        // SAFETY: valid handle; four writable FILETIMEs.
        if unsafe { GetProcessTimes(p.0, &mut c, &mut e, &mut k, &mut u) } == 0 {
            return None;
        }
        Some((u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
    }

    /// The approval key of a client: its parent process (the shell it was typed in)
    /// and that process's start time, so a reused pid is another key.
    pub fn parent_key(pid: u32) -> Option<u64> {
        // SAFETY: snapshot of all processes; checked below.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap as isize == -1 {
            return None;
        }
        let snap = Owned(snap);
        // SAFETY: an all-zero PROCESSENTRY32W is valid; dwSize is set next.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut parent = None;
        // SAFETY: `e` is a valid, sized entry for each call.
        let mut more = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
        while more {
            if e.th32ProcessID == pid {
                parent = Some(e.th32ParentProcessID);
                break;
            }
            // SAFETY: as above.
            more = unsafe { Process32NextW(snap.0, &mut e) } != 0;
        }
        let ppid = parent?;
        let start = created(ppid)?;
        // Mixed into one key; collisions would need the same pid and start time.
        Some((u64::from(ppid) << 32) ^ start)
    }

    pub fn terminate(pid: u32) -> io::Result<()> {
        let p = open(pid, PROCESS_TERMINATE)?;
        // SAFETY: valid handle with terminate access.
        if unsafe { TerminateProcess(p.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn running(pid: u32) -> bool {
        const STILL_ACTIVE: u32 = 259;
        let Ok(p) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
            return false;
        };
        let mut code = 0u32;
        // SAFETY: valid handle; `code` is valid for writes.
        unsafe { GetExitCodeProcess(p.0, &mut code) != 0 && code == STILL_ACTIVE }
    }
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

    /// What breaks without it: a session whose leader belongs to another user (root's
    /// `login` or sshd, a CI runner) gets no key, so it can never be approved.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_start_of_another_users_process_is_known() {
        let me = std::process::id() as i32;
        assert!(started(me).is_some());
        assert_eq!(started(me), started(me), "stable");
        // pid 1 (launchd, init) is root's on every system we run on.
        assert!(started(1).is_some(), "pid 1");
        assert_ne!(started(1), started(me));
        assert_eq!(started(0), None);
        assert_eq!(started(i32::MAX), None, "no such process");
        assert!(session_key(me).is_some());
    }
}
