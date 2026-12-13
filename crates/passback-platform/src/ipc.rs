//! The daemon's local endpoint: a Unix socket (Linux, macOS) or a named pipe
//! (Windows), usable only by processes of the same user.
//!
//! - Unix: `<device dir>/daemon.sock`, mode 0600 inside the owner-only device
//!   directory; the peer's uid and pid come from the kernel.
//! - Windows: `\\.\pipe\passback-<hash of the device dir>`, created with a protected
//!   DACL that allows only the current user, remote clients rejected, and only as the
//!   first instance (so the daemon never joins a pipe someone else created). The
//!   client checks that the pipe's server runs as the same user before saying
//!   anything, and connects at identification level (the server can't act as it).
//!
//! [`Peer::session`] is what approval is keyed on: the terminal session on Unix
//! (`getsid`), the client's parent process (normally the shell it was typed in)
//! with that process's start time on Windows, so a reused process id doesn't
//! inherit an approval.

#[cfg(unix)]
use std::path::PathBuf;
use std::{
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};

/// Where the daemon listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    name: String,
}

/// The process at the other end of a connection, as the OS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// It runs as the same user as this process.
    pub same_user: bool,
    /// Its process id, where known.
    pub pid: Option<u32>,
    /// The approval key (see the module docs), where it can be told.
    pub session: Option<u64>,
}

/// The endpoint of the daemon for the device-state directory `device_dir`.
pub fn endpoint(device_dir: &Path) -> Endpoint {
    #[cfg(unix)]
    {
        Endpoint {
            path: device_dir.join("daemon.sock"),
        }
    }
    #[cfg(windows)]
    {
        // FNV-1a: a stable name per device directory (not a secret, not a check).
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in device_dir.as_os_str().as_encoded_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Endpoint {
            name: format!(r"\\.\pipe\passback-{h:016x}"),
        }
    }
}

impl Endpoint {
    /// For messages.
    pub fn describe(&self) -> String {
        #[cfg(unix)]
        {
            self.path.display().to_string()
        }
        #[cfg(windows)]
        {
            self.name.clone()
        }
    }

    /// The socket file (Unix), for checks and cleanup.
    #[cfg(unix)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// One connection.
pub struct Conn {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    inner: std::fs::File,
    /// Read timeout in ms (0 = none). Pipes here are synchronous and have no timeout
    /// of their own: a read first waits (polling) for data to arrive.
    #[cfg(windows)]
    timeout_ms: std::sync::atomic::AtomicU64,
}

impl Conn {
    #[cfg(unix)]
    fn new(inner: std::os::unix::net::UnixStream) -> Conn {
        Conn { inner }
    }

    #[cfg(windows)]
    fn new(inner: std::fs::File) -> Conn {
        Conn {
            inner,
            timeout_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A second handle to the same connection (with the same read timeout).
    pub fn try_clone(&self) -> io::Result<Conn> {
        let c = Conn::new(self.inner.try_clone()?);
        #[cfg(windows)]
        c.timeout_ms.store(
            self.timeout_ms.load(std::sync::atomic::Ordering::SeqCst),
            std::sync::atomic::Ordering::SeqCst,
        );
        Ok(c)
    }

    /// Fail reads that wait longer than `t` (`ErrorKind::WouldBlock` or `TimedOut`).
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_read_timeout(t)
        }
        #[cfg(windows)]
        {
            let ms = t.map_or(0, |t| (t.as_millis() as u64).max(1));
            self.timeout_ms.store(ms, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// Fail writes that wait longer than `t` (Unix; a Windows pipe write blocks only
    /// once the client's 64 KiB buffer is full, which callers keep from happening
    /// before a client is trusted).
    pub fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_write_timeout(t)
        }
        #[cfg(windows)]
        {
            let _ = t;
            Ok(())
        }
    }

    /// Windows: wait until data (or the end of the pipe) can be read, at most the
    /// read timeout. A client that never answers can't hold a daemon thread forever.
    #[cfg(windows)]
    fn wait_readable(&self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;
        let ms = self.timeout_ms.load(std::sync::atomic::Ordering::SeqCst);
        if ms == 0 {
            return Ok(());
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let mut avail = 0u32;
            // SAFETY: a valid pipe handle owned by `inner`; no buffer is read (size 0);
            // `avail` is valid for writes.
            let ok = unsafe {
                PeekNamedPipe(
                    self.inner.as_raw_handle() as _,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut avail,
                    std::ptr::null_mut(),
                )
            };
            // A broken or closed pipe: the read reports it.
            if ok == 0 || avail > 0 {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        self.wait_readable()?;
        self.inner.read(buf)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Connect to the daemon at `e`.
pub fn connect(e: &Endpoint) -> io::Result<Conn> {
    imp::connect(e)
}

/// A listening endpoint.
pub struct Listener {
    inner: imp::Listener,
}

impl Listener {
    /// Listen at `e`. The caller holds the daemon's lock: on Unix a socket file left
    /// at the name by a daemon that died is removed first.
    pub fn bind(e: &Endpoint) -> io::Result<Listener> {
        Ok(Listener {
            inner: imp::Listener::bind(e)?,
        })
    }

    /// The next connection and who made it.
    pub fn accept(&self) -> io::Result<(Conn, Peer)> {
        self.inner.accept()
    }
}

#[cfg(unix)]
mod imp {
    use std::{
        io,
        os::unix::{
            fs::{FileTypeExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::Path,
    };

    use super::{Conn, Endpoint, Peer};

    /// Unix socket paths are short (about 104 bytes on macOS): bind and connect from
    /// inside the directory with a relative name. Only called while no other thread
    /// depends on the working directory (daemon start, the CLI before it runs).
    fn in_dir<T>(path: &Path, f: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
        if path.as_os_str().len() < 100 {
            return f(path);
        }
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return f(path);
        };
        let back = std::env::current_dir()?;
        std::env::set_current_dir(dir)?;
        let r = f(Path::new(name));
        std::env::set_current_dir(back)?;
        r
    }

    pub fn connect(e: &Endpoint) -> io::Result<Conn> {
        if !e.path.exists() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no daemon"));
        }
        Ok(Conn::new(in_dir(&e.path, |p| UnixStream::connect(p))?))
    }

    pub struct Listener(UnixListener);

    impl Listener {
        pub fn bind(e: &Endpoint) -> io::Result<Self> {
            if std::fs::symlink_metadata(&e.path).is_ok_and(|m| m.file_type().is_socket()) {
                std::fs::remove_file(&e.path)?;
            }
            let l = in_dir(&e.path, |p| UnixListener::bind(p))?;
            std::fs::set_permissions(&e.path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self(l))
        }

        pub fn accept(&self) -> io::Result<(Conn, Peer)> {
            let (s, _) = self.0.accept()?;
            let p = crate::peer(&s)?;
            Ok((
                Conn::new(s),
                Peer {
                    same_user: p.uid == crate::euid(),
                    pid: p.pid.map(|x| x as u32),
                    session: p.pid.and_then(crate::session_key),
                },
            ))
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::{io, os::windows::io::FromRawHandle, ptr};

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
        },
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION},
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
            PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
            WaitNamedPipeW,
        },
    };

    use super::{Conn, Endpoint, Peer};
    use crate::win;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn connect(e: &Endpoint) -> io::Result<Conn> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        let name = wide(&e.name);
        for _ in 0..20 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                // The server may identify us but never act as us.
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&e.name)
            {
                Ok(f) => {
                    let mut pid = 0u32;
                    // SAFETY: `f` is an open pipe handle; `pid` is valid for writes.
                    if unsafe { GetNamedPipeServerProcessId(f.as_raw_handle() as HANDLE, &mut pid) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if !win::same_user(pid)? {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "the daemon's pipe belongs to another user",
                        ));
                    }
                    return Ok(Conn::new(f));
                }
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    // SAFETY: `name` is NUL-terminated UTF-16.
                    unsafe { WaitNamedPipeW(name.as_ptr(), 200) };
                }
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "the daemon is busy"))
    }

    pub struct Listener {
        name: Vec<u16>,
        /// Owned security descriptor (LocalFree on drop).
        sd: *mut core::ffi::c_void,
        first: std::sync::atomic::AtomicBool,
    }

    // SAFETY: `sd` is only read (passed to CreateNamedPipeW) and freed once on drop.
    unsafe impl Send for Listener {}
    // SAFETY: as above; `first` is atomic.
    unsafe impl Sync for Listener {}

    impl Drop for Listener {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.sd) };
        }
    }

    impl Listener {
        pub fn bind(e: &Endpoint) -> io::Result<Self> {
            let sid = win::own_sid()?;
            let mut text: *mut u16 = ptr::null_mut();
            // SAFETY: `sid` holds a valid SID; `text` receives a LocalAlloc'd string.
            if unsafe { ConvertSidToStringSidW(sid.as_ptr() as _, &mut text) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `text` is a NUL-terminated string from the call above.
            let sid_text = unsafe {
                let mut n = 0;
                while *text.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(text, n))
            };
            // SAFETY: freeing the string allocated above.
            unsafe { LocalFree(text as _) };
            // Protected DACL: full access for this user only, nothing inherited.
            let sddl = wide(&format!("D:P(A;;GA;;;{sid_text})"));
            let mut sd: *mut core::ffi::c_void = ptr::null_mut();
            // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                name: wide(&e.name),
                sd,
                first: std::sync::atomic::AtomicBool::new(true),
            })
        }

        pub fn accept(&self) -> io::Result<(Conn, Peer)> {
            let first = self.first.swap(false, std::sync::atomic::Ordering::SeqCst);
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd,
                bInheritHandle: 0,
            };
            let mut mode = PIPE_ACCESS_DUPLEX;
            if first {
                // Never share a name someone else created first.
                mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            // SAFETY: `name` is NUL-terminated; `attrs` lives across the call.
            let h = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &attrs,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `h` is our pipe instance; synchronous connect (no OVERLAPPED).
            let ok = unsafe { ConnectNamedPipe(h, ptr::null_mut()) } != 0;
            // SAFETY: GetLastError has no preconditions.
            if !ok && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                let e = io::Error::last_os_error();
                // SAFETY: closing the instance created above.
                unsafe { CloseHandle(h) };
                return Err(e);
            }
            // SAFETY: `h` is a valid handle we own from here on.
            let file = unsafe { std::fs::File::from_raw_handle(h as _) };
            let mut pid = 0u32;
            // SAFETY: `h` is a connected pipe; `pid` is valid for writes.
            let peer = if unsafe { GetNamedPipeClientProcessId(h, &mut pid) } != 0 {
                Peer {
                    same_user: win::same_user(pid).unwrap_or(false),
                    pid: Some(pid),
                    session: win::parent_key(pid),
                }
            } else {
                Peer {
                    same_user: false,
                    pid: None,
                    session: None,
                }
            };
            Ok((Conn::new(file), peer))
        }
    }
}
