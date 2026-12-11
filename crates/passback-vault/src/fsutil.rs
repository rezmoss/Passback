//! Crash-safe, owner-only file writes.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[cfg(test)]
thread_local! {
    /// Test-only fault seam: fail after the temp file is written, before the rename.
    pub static FAIL_BEFORE_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test-only seam: use this temp-file name instead of a random one.
    pub static FORCE_TEMP_NAME: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// A path's directory; `.` for a bare relative file name.
fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    let _ = dir;
    Ok(())
}

/// Ensure `dir` exists. Directories that already exist are left exactly as they are;
/// each directory we create is owner-only from creation, and its parent is fsynced
/// so the new entry survives a crash.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    let mut missing: Vec<&Path> = Vec::new();
    let mut p = dir;
    loop {
        if p.as_os_str().is_empty() || p.exists() {
            break;
        }
        missing.push(p);
        match p.parent() {
            Some(parent) => p = parent,
            None => break,
        }
    }
    for d in missing.into_iter().rev() {
        match passback_harden::fs::create_dir_private(d) {
            Ok(()) => sync_dir(dir_of(d))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether `a` and `b` are the same existing file or directory (symlinks followed),
/// by file-system identity (device and inode on Unix), whatever their spelling.
/// False if either doesn't exist. Text can't decide this everywhere: on Linux a
/// directory can be case-insensitive (ext4 casefold) while `realpath` keeps the
/// spelling it was given.
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!((fs::metadata(a), fs::metadata(b)), (Ok(x), Ok(y)) if x.dev() == y.dev() && x.ino() == y.ino())
    }
    #[cfg(not(unix))]
    {
        // Windows canonical paths carry the names as stored.
        matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
    }
}

/// The one real location of `path`: `..`, symlinks (a final one too) and, on macOS
/// and Windows, other spellings of a name (case, Unicode form, short names) all give
/// the same path, and with it the same lock, temp names and cleanup. Linux keeps the
/// spelling given, which on a case-insensitive directory can differ for one file;
/// checks that must not be fooled by that also compare identities ([`same_file`]). An existing
/// path is canonicalized (a dangling symlink is an error); a new one is its
/// canonical directory plus the name given, which the directory must exist for.
/// On Windows a name ending in a dot or space is refused: Win32 drops those, so the
/// file it makes would not be the one named.
pub fn canonical(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    if cfg!(windows) && matches!(name.as_encoded_bytes().last(), Some(b'.' | b' ')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file names ending in a dot or space are not supported",
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => fs::canonicalize(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(fs::canonicalize(dir_of(path))?.join(name)),
        Err(e) => Err(e),
    }
}

/// Length of the random part of a temp name, in hex digits.
const TEMP_HEX: usize = 16;

/// Named after `path` as given (callers pass the canonical path).
fn temp_name(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    #[cfg(test)]
    if let Some(forced) = FORCE_TEMP_NAME.with(|f| f.borrow().clone()) {
        return Ok(path.with_file_name(forced));
    }
    let rand: [u8; TEMP_HEX / 2] = passback_crypto::rand::array().map_err(io::Error::other)?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(format!(".{}.tmp", hex::encode(rand)));
    Ok(path.with_file_name(tmp))
}

/// True if `entry` is a name [`temp_name`] makes for a file stored as `name`.
fn is_temp_of(entry: &std::ffi::OsStr, name: &std::ffi::OsStr) -> bool {
    let (e, n) = (entry.as_encoded_bytes(), name.as_encoded_bytes());
    let tail = TEMP_HEX + ".tmp".len();
    e.len() == 1 + n.len() + 1 + tail
        && e[0] == b'.'
        && &e[1..1 + n.len()] == n
        && e[1 + n.len()] == b'.'
        && e[e.len() - 4..] == *b".tmp"
        && e[e.len() - tail..e.len() - 4].iter().all(u8::is_ascii_hexdigit)
}

/// The name a temp file was made for, if `entry` has the form [`temp_name`] makes.
pub(crate) fn temp_base(entry: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    let e = entry.as_encoded_bytes();
    let tail = 1 + TEMP_HEX + ".tmp".len();
    if e.len() <= 1 + tail || e[0] != b'.' {
        return None;
    }
    let (base, rest) = e[1..].split_at(e.len() - 1 - tail);
    if rest[0] != b'.' || !rest[1..=TEMP_HEX].iter().all(u8::is_ascii_hexdigit) || rest[1 + TEMP_HEX..] != *b".tmp" {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(std::ffi::OsStr::from_bytes(base).to_os_string())
    }
    // Native names, never lossy: the tail and the leading dot are ASCII, one unit
    // each in UTF-16 too, so the base is the same span of the wide name.
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let _ = base;
        let w: Vec<u16> = entry.encode_wide().collect();
        Some(std::ffi::OsString::from_wide(&w[1..w.len() - tail]))
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::str::from_utf8(base).ok().map(std::ffi::OsString::from)
    }
}

/// `path` with `.lock` appended: the lock its writers hold.
fn lock_of(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

/// Remove temp files [`write_atomic`] left next to `path` when a process died before
/// renaming them (they can hold a full copy: Secret Keys, or content since purged).
/// Only regular files named as temps of this file, each only while its writer's lock
/// is held:
/// - temps of `path`'s own name, under the lock the caller must hold (`path.lock`,
///   which every writer of `path` holds, so no live write is hit);
/// - temps of another name in the same directory that the file system resolves to
///   this file (another case or Unicode form, a symlink: how earlier versions named
///   temps when given such a path). Their writer held that name's lock, which may be
///   another lock file: it is taken here too (without waiting), and a temp whose lock
///   is held is left alone.
///
/// `path` must be the resolved location (`Paths::prepare`); it is not resolved again.
pub fn remove_abandoned_temps(path: &Path) -> io::Result<usize> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let dir = dir_of(path);
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let own_lock = lock_of(path);
    let mut removed = 0;
    for e in entries {
        let e = e?;
        let entry = e.file_name();
        // Held until the temp is removed.
        let mut _other_lock = None;
        let ours = if is_temp_of(&entry, name) {
            true
        } else if let Some(base) = temp_base(&entry) {
            let alias = dir.join(&base);
            // The same file by identity, not by spelling (see `same_file`).
            if !same_file(&alias, path) {
                false
            } else {
                let lock = lock_of(&alias);
                if same_file(&lock, &own_lock) {
                    true // the same lock file as ours, which the caller holds
                } else {
                    // Never blocks: a FIFO or anything but a regular file there is an
                    // error, and the temp is then left alone.
                    match passback_harden::fs::open_read(&lock, false) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => true, // nobody holds it
                        Err(_) => false,
                        Ok(f) => match f.try_lock() {
                            Ok(()) => {
                                _other_lock = Some(f);
                                true
                            }
                            Err(_) => false, // a live writer, or can't tell: leave it
                        },
                    }
                }
            }
        } else {
            false
        };
        if ours && e.file_type()?.is_file() {
            fs::remove_file(e.path())?;
            removed += 1;
        }
    }
    if removed > 0 {
        // Make the removals durable, like the writes they undo.
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// Create a fresh, uniquely named, owner-only temp file next to `path`. Retries a few
/// times on a name collision (never touching the existing file).
fn create_temp(path: &Path) -> io::Result<(PathBuf, fs::File)> {
    let mut last = None;
    for _ in 0..4 {
        let tmp = temp_name(path)?;
        match passback_harden::fs::create_file_private(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("could not create a temp file")))
}

/// Replace `path` with `bytes` atomically and durably: write a new, uniquely named,
/// owner-only temp file next to it, fsync it, rename it over `path` (write-through
/// on Windows), then fsync the directory. After a crash `path` holds either the old
/// or the new contents. On failure only a temp file this call created is removed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = dir_of(path);
    create_private_dir(dir)?;
    // `path` is used as given, never resolved again: callers resolve it once, before
    // checking and locking it ([`canonical`], `Paths::prepare`). A symlink put in its
    // place later is replaced by the rename, not followed.
    let (tmp, mut f) = create_temp(path)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(test)]
        if FAIL_BEFORE_RENAME.with(|c| c.get()) {
            return Err(io::Error::other("simulated crash before rename"));
        }
        passback_harden::fs::replace(&tmp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Read a whole file, refusing anything larger than `limit` bytes. Uses one open
/// handle, so the file can't be swapped for another between the size check and the read.
/// `Ok(None)` if the file doesn't exist. The buffer is allocated once at the file's
/// size and zeroized on drop (device state holds Secret Keys); a file that grows
/// while being read is refused instead of growing the buffer.
pub fn read_bounded(path: &Path, limit: u64) -> io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    read_opened(passback_harden::fs::open_read(path, true), limit)
}

/// [`read_bounded`], refusing a symlink (or Windows reparse point) at `path` itself
/// instead of reading what it points to.
pub fn read_bounded_no_link(path: &Path, limit: u64) -> io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    read_opened(passback_harden::fs::open_read(path, false), limit)
}

fn read_opened(opened: io::Result<fs::File>, limit: u64) -> io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    let f = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    if meta.len() > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    read_expecting(f, meta.len() as usize).map(Some)
}

/// Read everything from `r`, which should hold `size` bytes. One allocation, one
/// byte larger than that: if the extra byte gets filled, the source grew while being
/// read, and it is refused rather than growing the buffer (which would leave a copy
/// of what was read so far in freed memory).
fn read_expecting(mut r: impl Read, size: usize) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let cap = size + 1;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; cap]);
    let mut n = 0;
    loop {
        if n == cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file changed while being read",
            ));
        }
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_abandoned_temps_of_the_file_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("device.json");
        write_atomic(&p, b"state").unwrap();
        let abandoned = d.path().join(".device.json.0123456789abcdef.tmp");
        fs::write(&abandoned, b"secret key").unwrap();
        let keep = [
            ".device.json.0123456789abcdeg.tmp", // not hex
            ".device.json.0123.tmp",             // wrong length
            ".other.json.0123456789abcdef.tmp",  // another file's
            "device.json.bak",
        ];
        for k in keep {
            fs::write(d.path().join(k), b"x").unwrap();
        }
        fs::create_dir(d.path().join(".device.json.fedcba9876543210.tmp")).unwrap();
        assert_eq!(remove_abandoned_temps(&p).unwrap(), 1);
        assert!(!abandoned.exists());
        for k in keep {
            assert!(d.path().join(k).exists(), "{k}");
        }
        assert!(
            d.path().join(".device.json.fedcba9876543210.tmp").is_dir(),
            "directories are left alone"
        );
        assert_eq!(fs::read(&p).unwrap(), b"state");
    }

    #[test]
    fn temps_are_named_and_found_by_the_name_stored_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let stored = d.path().join("Vault.pbv");
        write_atomic(&stored, b"v").unwrap();
        let other_spelling = d.path().join("vault.pbv");
        if !other_spelling.exists() {
            return; // a case-sensitive file system: the two are different files
        }
        // Left by a writer that used the stored spelling; cleaned up through the other.
        let abandoned = d.path().join(".Vault.pbv.0123456789abcdef.tmp");
        fs::write(&abandoned, b"old ciphertext").unwrap();
        assert_eq!(remove_abandoned_temps(&canonical(&other_spelling).unwrap()).unwrap(), 1);
        assert!(!abandoned.exists());
        assert!(same_file(&other_spelling, &stored));
        // macOS and Windows resolve to the spelling stored on disk, so a writer using
        // the other spelling names its temp after the stored one. (Linux keeps the
        // given spelling; there, cleanup finds such temps by identity, as above.)
        if cfg!(any(target_os = "macos", windows)) {
            assert_eq!(canonical(&other_spelling).unwrap(), canonical(&stored).unwrap());
            let t = temp_name(&canonical(&other_spelling).unwrap()).unwrap();
            assert!(
                is_temp_of(t.file_name().unwrap(), std::ffi::OsStr::new("Vault.pbv")),
                "{t:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_resolves_to_its_target_under_any_spelling() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("vault.pbv");
        write_atomic(&target, b"v1").unwrap();
        let alias = d.path().join("Alias.pbv");
        std::os::unix::fs::symlink("vault.pbv", &alias).unwrap();
        let real = canonical(&target).unwrap();
        assert_eq!(canonical(&alias).unwrap(), real);
        let respelled = d.path().join("alias.pbv");
        if respelled.exists() {
            assert_eq!(canonical(&respelled).unwrap(), real);
        }
        let dangling = d.path().join("dangling.pbv");
        std::os::unix::fs::symlink("missing.pbv", &dangling).unwrap();
        assert!(canonical(&dangling).is_err());
    }

    /// Earlier versions named temps after the path as given: another case, or a
    /// symlink in the same directory. Cleanup through the real path finds them.
    #[cfg(unix)]
    #[test]
    fn temps_named_after_other_spellings_of_the_file_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("Vault.pbv");
        write_atomic(&target, b"v").unwrap();
        std::os::unix::fs::symlink("Vault.pbv", d.path().join("link.pbv")).unwrap();
        let mut left = vec![d.path().join(".link.pbv.0123456789abcdef.tmp")];
        if d.path().join("vault.pbv").exists() {
            left.push(d.path().join(".vault.pbv.0123456789abcdef.tmp"));
        }
        // Not ours: another file's temp, and one for a name that resolves nowhere.
        write_atomic(&d.path().join("other.pbv"), b"o").unwrap();
        let keep = [
            d.path().join(".other.pbv.0123456789abcdef.tmp"),
            d.path().join(".gone.pbv.0123456789abcdef.tmp"),
        ];
        for f in left.iter().chain(&keep) {
            fs::write(f, b"old ciphertext").unwrap();
        }
        let real = canonical(&target).unwrap();
        // As in use: the caller holds the file's own lock. Another case of the name
        // reaches that same lock file, which counts as held by the caller.
        let own = passback_harden::fs::open_lock_private(&lock_of(&real)).unwrap();
        own.try_lock().unwrap();
        assert_eq!(remove_abandoned_temps(&real).unwrap(), left.len());
        assert!(left.iter().all(|f| !f.exists()));
        assert!(keep.iter().all(|f| f.exists()));
    }

    #[test]
    fn temp_base_reads_back_native_names_exactly() {
        use std::ffi::{OsStr, OsString};
        assert_eq!(
            temp_base(OsStr::new(".v.pbv.0123456789abcdef.tmp")),
            Some(OsString::from("v.pbv"))
        );
        for not_temp in [
            ".v.pbv.0123456789abcdeg.tmp",
            "v.pbv.0123456789abcdef.tmp.",
            ".0123456789abcdef.tmp",
            ".v.pbv-0123456789abcdef.tmp",
            ".v.pbv.0123456789abcdef.tmx",
        ] {
            assert_eq!(temp_base(OsStr::new(not_temp)), None, "{not_temp}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let e = OsStr::from_bytes(b".v\xff.pbv.0123456789abcdef.tmp");
            assert_eq!(temp_base(e).unwrap().as_bytes(), b"v\xff.pbv");
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            // An unpaired surrogate: a valid Windows name, not valid Unicode.
            let mut w: Vec<u16> = ".v".encode_utf16().collect();
            w.push(0xD800);
            w.extend(".pbv.0123456789abcdef.tmp".encode_utf16());
            let base: Vec<u16> = {
                let mut b: Vec<u16> = "v".encode_utf16().collect();
                b.push(0xD800);
                b.extend(".pbv".encode_utf16());
                b
            };
            assert_eq!(temp_base(&OsString::from_wide(&w)), Some(OsString::from_wide(&base)));
        }
    }

    /// A temp named after a symlink that now points at this file belongs to that
    /// name's writer, which holds that name's lock: left alone while it is held.
    #[cfg(unix)]
    #[test]
    fn a_temp_whose_writer_holds_its_lock_is_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.pbv");
        write_atomic(&a, b"a").unwrap();
        let b = d.path().join("b.pbv");
        // Writer of b (a real file when it started) holds b's lock, writing a temp.
        let b_lock = passback_harden::fs::open_lock_private(&lock_of(&b)).unwrap();
        b_lock.try_lock().unwrap();
        let live = d.path().join(".b.pbv.0123456789abcdef.tmp");
        fs::write(&live, b"in progress").unwrap();
        // Meanwhile b is made a symlink to a, and a's cleanup runs.
        std::os::unix::fs::symlink("a.pbv", &b).unwrap();
        let a_real = canonical(&a).unwrap();
        assert_eq!(remove_abandoned_temps(&a_real).unwrap(), 0);
        assert!(live.exists(), "a live write under another lock was removed");
        drop(b_lock);
        assert_eq!(remove_abandoned_temps(&a_real).unwrap(), 1);
        assert!(!live.exists());
    }

    /// Another name for the same file found by identity, where its spelling can't
    /// tell (here a hard link; on Linux also another case in a case-insensitive
    /// directory): its abandoned temps are removed too.
    #[cfg(unix)]
    #[test]
    fn temps_of_another_name_for_the_same_file_are_found_by_identity() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("vault.pbv");
        write_atomic(&file, b"v").unwrap();
        fs::hard_link(&file, d.path().join("other.pbv")).unwrap();
        let temp = d.path().join(".other.pbv.0123456789abcdef.tmp");
        fs::write(&temp, b"old ciphertext").unwrap();
        let real = canonical(&file).unwrap();
        assert_ne!(canonical(&d.path().join("other.pbv")).unwrap(), real);
        assert_eq!(remove_abandoned_temps(&real).unwrap(), 1);
        assert!(!temp.exists());
    }

    /// Cleanup never waits on a FIFO planted where an alias's lock would be; the
    /// temp of that alias is left alone.
    #[cfg(unix)]
    #[test]
    fn a_fifo_as_an_alias_lock_never_blocks_cleanup() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.pbv");
        write_atomic(&a, b"a").unwrap();
        std::os::unix::fs::symlink("a.pbv", d.path().join("alias.pbv")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(d.path().join("alias.pbv.lock"))
                .status()
                .unwrap()
                .success()
        );
        let temp = d.path().join(".alias.pbv.0123456789abcdef.tmp");
        fs::write(&temp, b"x").unwrap();
        let real = canonical(&a).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(remove_abandoned_temps(&real).map_err(|e| e.to_string()));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("cleanup blocked on a FIFO");
        assert_eq!(r.unwrap(), 0);
        assert!(temp.exists());
    }

    /// A path is resolved once; a symlink put in its place afterwards is replaced by
    /// the write, never followed to where it points.
    #[cfg(unix)]
    #[test]
    fn a_write_never_follows_a_symlink_swapped_in() {
        let d = tempfile::tempdir().unwrap();
        let vault = d.path().join("vault.pbv");
        let elsewhere = d.path().join("device.json");
        write_atomic(&vault, b"v1").unwrap();
        fs::write(&elsewhere, b"secret keys").unwrap();
        fs::remove_file(&vault).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &vault).unwrap();
        write_atomic(&vault, b"v2").unwrap();
        assert_eq!(fs::read(&elsewhere).unwrap(), b"secret keys");
        assert!(!fs::symlink_metadata(&vault).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&vault).unwrap(), b"v2");
    }

    #[cfg(unix)]
    #[test]
    fn names_that_differ_only_in_non_utf8_bytes_never_share_temps() {
        use std::os::unix::ffi::OsStrExt;
        let (a, b) = (
            std::ffi::OsStr::from_bytes(b"v\xff"),
            std::ffi::OsStr::from_bytes(b"v\xfe"),
        );
        let mut t = b".v\xff.0123456789abcdef.tmp".to_vec();
        assert!(is_temp_of(std::ffi::OsStr::from_bytes(&t), a));
        assert!(!is_temp_of(std::ffi::OsStr::from_bytes(&t), b));
        t[2] = b'x';
        assert!(!is_temp_of(std::ffi::OsStr::from_bytes(&t), a));
    }

    #[test]
    fn atomic_write_replaces_contents_and_is_owner_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/deeper/state.json");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        for owner_only in [&p, &p.parent().unwrap().to_path_buf(), &d.path().join("sub")] {
            assert!(
                passback_harden::fs::is_owner_only(owner_only).unwrap(),
                "{}",
                owner_only.display()
            );
        }
        let leftovers: Vec<_> = fs::read_dir(p.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(leftovers.len(), 1, "temp files left behind: {leftovers:?}");
    }

    #[test]
    fn a_relative_path_is_written_in_the_current_directory() {
        assert_eq!(dir_of(Path::new("vault.pbv")), Path::new("."));
        assert_eq!(dir_of(Path::new("a/vault.pbv")), Path::new("a"));
    }

    #[cfg(unix)]
    #[test]
    fn existing_directories_keep_their_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let mine = d.path().join("user-dir");
        fs::create_dir(&mine).unwrap();
        fs::set_permissions(&mine, fs::Permissions::from_mode(0o755)).unwrap();
        write_atomic(&mine.join("vault.pbv"), b"x").unwrap();
        assert_eq!(fs::metadata(&mine).unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_at_a_predictable_name_is_not_used() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("vault.pbv");
        let elsewhere = d.path().join("attacker-file");
        fs::write(&elsewhere, b"untouched").unwrap();
        for name in ["vault.tmp", ".vault.pbv.tmp", "vault.pbv.tmp"] {
            std::os::unix::fs::symlink(&elsewhere, d.path().join(name)).unwrap();
        }
        write_atomic(&target, b"secret").unwrap();
        assert_eq!(fs::read(&elsewhere).unwrap(), b"untouched");
        assert_eq!(fs::read(&target).unwrap(), b"secret");
    }

    #[test]
    fn a_temp_name_collision_never_deletes_the_existing_file() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("vault.pbv");
        let existing = d.path().join(".collision.tmp");
        fs::write(&existing, b"someone else's file").unwrap();
        FORCE_TEMP_NAME.with(|f| *f.borrow_mut() = Some(".collision.tmp".into()));
        let r = write_atomic(&target, b"new");
        FORCE_TEMP_NAME.with(|f| *f.borrow_mut() = None);
        assert!(r.is_err(), "every retry collides with the forced name");
        assert_eq!(fs::read(&existing).unwrap(), b"someone else's file");
        assert!(!target.exists());
    }

    #[test]
    fn failure_before_rename_keeps_old_contents_and_removes_the_temp_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("vault.pbv");
        write_atomic(&p, b"old").unwrap();
        FAIL_BEFORE_RENAME.with(|c| c.set(true));
        assert!(write_atomic(&p, b"new").is_err());
        FAIL_BEFORE_RENAME.with(|c| c.set(false));
        assert_eq!(fs::read(&p).unwrap(), b"old");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1, "temp file left behind");
    }

    #[test]
    fn bounded_read_refuses_oversized_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, vec![0u8; 11]).unwrap();
        assert!(read_bounded(&p, 10).is_err());
        assert_eq!(read_bounded(&p, 11).unwrap().unwrap().len(), 11);
        assert!(read_bounded(&d.path().join("missing"), 10).unwrap().is_none());
        // A file that grows after its size was checked is refused, never read past.
        assert!(read_expecting(&b"0123456789AB"[..], 11).is_err());
        assert_eq!(&*read_expecting(&b"0123"[..], 11).unwrap(), b"0123");
        let cap = read_expecting(&b"0123456789A"[..], 11).unwrap().capacity();
        assert_eq!(cap, 12, "allocated once, never grown");
    }
}
