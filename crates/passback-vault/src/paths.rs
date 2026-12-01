//! Where the vault, device state and backups live.

use std::path::{Path, PathBuf};

/// File locations for one vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    /// The vault file (`.pbv`). Encrypted and signed; fine to copy or back up.
    pub vault: PathBuf,
    /// Device state: checkpoints and Secret Key. Must stay local, never synced.
    pub device: PathBuf,
    /// Automatic backups.
    pub backups: PathBuf,
    /// Portable mode: vault and device state sit next to the binary, so rollback
    /// protection is weaker (whoever has the folder has both).
    pub portable: bool,
}

/// Name of the marker file that enables portable mode when placed next to the binary.
pub const PORTABLE_MARKER: &str = "passback.portable";

/// Environment the resolver reads. A struct so tests can pass a fake environment.
#[derive(Clone, Debug, Default)]
pub struct Env {
    /// `PASSBACK_VAULT`.
    pub vault: Option<PathBuf>,
    /// `HOME` (Unix) or `USERPROFILE` (Windows).
    pub home: Option<PathBuf>,
    /// `XDG_DATA_HOME`.
    pub xdg_data: Option<PathBuf>,
    /// `XDG_STATE_HOME`.
    pub xdg_state: Option<PathBuf>,
    /// `APPDATA`.
    pub appdata: Option<PathBuf>,
    /// `LOCALAPPDATA`.
    pub local_appdata: Option<PathBuf>,
    /// Directory of the running executable.
    pub exe_dir: Option<PathBuf>,
}

impl Env {
    /// Read the real process environment.
    pub fn from_process() -> Self {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        Self {
            vault: var("PASSBACK_VAULT"),
            home: var("HOME").or_else(|| var("USERPROFILE")),
            xdg_data: var("XDG_DATA_HOME"),
            xdg_state: var("XDG_STATE_HOME"),
            appdata: var("APPDATA"),
            local_appdata: var("LOCALAPPDATA"),
            exe_dir: std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf)),
        }
    }
}

/// Error when no location can be determined.
#[derive(Debug, thiserror::Error)]
#[error("cannot determine where to store data: set HOME (or USERPROFILE on Windows), or pass --vault")]
pub struct NoHome;

impl Paths {
    /// Everything under one directory (portable mode and tests). Outside portable
    /// mode the vault and device state get separate subdirectories, as they must.
    pub fn under(dir: &Path, portable: bool) -> Self {
        let vault_dir = if portable { dir.to_path_buf() } else { dir.join("vault") };
        Self {
            vault: vault_dir.join("vault.pbv"),
            device: dir.join("device").join("device.json"),
            backups: vault_dir.join("backups"),
            portable,
        }
    }

    /// Resolve locations. Precedence: `--vault` (`explicit`), then `PASSBACK_VAULT`, then
    /// portable mode, then the platform default. Device state always uses the
    /// platform's local (non-roaming) state directory unless portable.
    pub fn resolve(explicit: Option<&Path>, env: &Env) -> Result<Self, NoHome> {
        if explicit.is_none()
            && env.vault.is_none()
            && let Some(exe) = &env.exe_dir
            && exe.join(PORTABLE_MARKER).exists()
        {
            return Ok(Self::under(&exe.join("data"), true));
        }
        let device = Self::device_dir(env)?.join("device.json");
        let vault = match explicit.map(Path::to_path_buf).or_else(|| env.vault.clone()) {
            Some(v) => v,
            None => Self::data_dir(env)?.join("vault.pbv"),
        };
        let backups = vault.parent().unwrap_or(Path::new(".")).join("backups");
        Ok(Self {
            vault,
            device,
            backups,
            portable: false,
        })
    }

    /// Reject locations that would make one file overwrite another: the vault at the
    /// device-state path (or its lock), or, outside portable mode, device state in the
    /// vault's own directory (it would be copied or synced along with the vault).
    /// Paths are compared by real location (absolute, symlinks and `..` resolved,
    /// case-insensitive on macOS and Windows) and, where they exist, by file-system
    /// identity (which also catches case-insensitive directories on Linux), not by
    /// spelling.
    pub fn validate(&self) -> Result<(), crate::VaultError> {
        let Some(name) = self.vault.file_name() else {
            return Err(crate::VaultError::BadPaths("the vault path has no file name"));
        };
        if reserved_name(name) {
            return Err(crate::VaultError::BadPaths(
                "the vault's file name has the form of a lock or temporary file (`*.lock`, `.*.<hex>.tmp`)",
            ));
        }
        let lock_of = |p: &Path| {
            let mut s = p.as_os_str().to_owned();
            s.push(".lock");
            PathBuf::from(s)
        };
        let (vault, device) = (real_location(&self.vault), real_location(&self.device));
        if same(&vault, &device)
            || same(&vault, &real_location(&lock_of(&self.device)))
            || same(&device, &real_location(&lock_of(&self.vault)))
        {
            return Err(crate::VaultError::BadPaths(
                "the vault and the device state use the same file",
            ));
        }
        let (vdir, ddir) = (dir(&vault), dir(&device));
        if !self.portable && (inside(&ddir, &vdir) || inside(&vdir, &ddir)) {
            return Err(crate::VaultError::BadPaths(
                "device state must not live in or around the vault's directory (it would be synced or backed up with it)",
            ));
        }
        Ok(())
    }

    /// Get ready to use these locations, before anything secret is read or written:
    /// check the vault exists (unless `init`), create the device-state directory
    /// (and on `init` the vault's), then replace every path by its one real location
    /// ([`crate::fsutil::canonical`]) and check them again. Everything after (locks,
    /// temp files, cleanup, the device-state move) works from those, so no two
    /// spellings of one file are ever treated as two files. Names of directories that
    /// don't exist yet can only be compared as text, which misses aliases; the check
    /// on the real locations catches them.
    pub fn prepare(&self, init: bool) -> Result<Self, crate::VaultError> {
        self.validate()?;
        if !init {
            match std::fs::metadata(&self.vault) {
                Ok(m) if m.is_file() => {}
                Ok(_) => return Err(crate::VaultError::BadPaths("the vault path is not a regular file")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(crate::VaultError::NotInitialized(self.vault.clone()));
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut dirs = vec![dir_of(&self.device)];
        if init {
            dirs.push(dir_of(&self.vault));
        }
        for d in dirs {
            crate::fsutil::create_private_dir(&d)?;
        }
        let real = |p: &Path| crate::fsutil::canonical(p);
        let vault = real(&self.vault)?;
        let prepared = Self {
            device: real(&self.device)?,
            // Always next to the vault (see `resolve` and `under`).
            backups: dir_of(&vault).join("backups"),
            vault,
            portable: self.portable,
        };
        prepared.validate()?;
        Ok(prepared)
    }

    fn data_dir(env: &Env) -> Result<PathBuf, NoHome> {
        if cfg!(windows) {
            return env.appdata.as_ref().map(|d| d.join("Passback")).ok_or(NoHome);
        }
        let home = env.home.as_ref().ok_or(NoHome);
        if cfg!(target_os = "macos") {
            return Ok(home?.join("Library/Application Support/Passback"));
        }
        Ok(match &env.xdg_data {
            Some(d) => d.join("passback"),
            None => home?.join(".local/share/passback"),
        })
    }

    fn device_dir(env: &Env) -> Result<PathBuf, NoHome> {
        // A directory of its own, never inside the vault's directory, so copying,
        // syncing or backing up the vault folder never takes the Secret Key and
        // checkpoints with it.
        if cfg!(windows) {
            return env
                .local_appdata
                .as_ref()
                .map(|d| d.join("Passback Device"))
                .ok_or(NoHome);
        }
        let home = env.home.as_ref().ok_or(NoHome);
        if cfg!(target_os = "macos") {
            return Ok(home?.join("Library/Application Support/Passback Device"));
        }
        Ok(match &env.xdg_state {
            Some(d) => d.join("passback-device"),
            None => home?.join(".local/state/passback-device"),
        })
    }

    /// Where earlier pre-releases kept device state (on macOS inside the vault's
    /// default directory).
    fn legacy_device_dir(env: &Env) -> Option<PathBuf> {
        if cfg!(windows) {
            return env.local_appdata.as_ref().map(|d| d.join("Passback").join("Device"));
        }
        if cfg!(target_os = "macos") {
            return env
                .home
                .as_ref()
                .map(|h| h.join("Library/Application Support/Passback/Device"));
        }
        match &env.xdg_state {
            Some(d) => Some(d.join("passback").join("device")),
            None => env.home.as_ref().map(|h| h.join(".local/state/passback/device")),
        }
    }

    /// Where earlier pre-releases kept this platform's device-state file.
    pub fn legacy_device_state(&self, env: &Env) -> Option<PathBuf> {
        Self::legacy_device_dir(env).map(|d| d.join("device.json"))
    }

    /// Move device state from where earlier pre-releases kept it to its own
    /// directory (see [`crate::device::move_state`]). Does nothing if there is
    /// nothing to move, in portable mode, or for a non-default device location.
    pub fn move_legacy_device_state(&self, env: &Env) -> Result<crate::device::Move, crate::device::DeviceError> {
        let nothing = Ok(crate::device::Move::Nothing);
        let (Some(old), Ok(default)) = (Self::legacy_device_dir(env), Self::device_dir(env)) else {
            return nothing;
        };
        let old = old.join("device.json");
        if self.portable
            || !same(
                &real_location(&default.join("device.json")),
                &real_location(&self.device),
            )
            || same(&real_location(&old), &real_location(&self.device))
        {
            return nothing;
        }
        crate::device::move_state(&old, &self.device)
    }
}

/// True if `a` and `b` name the same location (see [`Paths::validate`] for how).
pub(crate) fn same_location(a: &Path, b: &Path) -> bool {
    same(&real_location(a), &real_location(b))
}

fn dir_of(p: &Path) -> PathBuf {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn dir(p: &Path) -> PathBuf {
    p.parent().map(Path::to_path_buf).unwrap_or_default()
}

/// Absolute path with the longest existing prefix canonicalized (symlinks and `..`
/// resolved by the OS) and the rest normalized lexically.
fn real_location(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    // Walk component by component, resolving symlinks as soon as a prefix exists, so
    // a `..` after a symlink goes to the symlink target's parent (as the OS does),
    // and a `..` after a missing directory is resolved by text.
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::Prefix(_) | Component::RootDir => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                out.push(name);
                if let Ok(real) = std::fs::canonicalize(&out) {
                    out = real;
                }
            }
        }
    }
    out
}

/// How the platform's file system compares one name: macOS (APFS, HFS+) ignores
/// Unicode normalization and, by default, case; Windows ignores case; Linux
/// compares bytes. Folding more than the file system does only makes the checks
/// stricter, never lets two locations that are the same pass as different.
fn fold(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    // Lower, upper, lower: so final sigma (ς), σ and Σ agree, and ẞ, ß and "ss".
    // Not every alias a file system makes is caught by text; `Paths::prepare` checks
    // the real locations once the directories exist.
    let fold_case = |s: &str| s.to_lowercase().to_uppercase().to_lowercase();
    if cfg!(target_os = "macos") {
        fold_case(&name.nfd().collect::<String>()).nfd().collect()
    } else if cfg!(windows) {
        // Win32 drops trailing dots and spaces from a name it creates.
        fold_case(name.trim_end_matches(['.', ' ']))
    } else {
        name.to_owned()
    }
}

/// Names of the files kept next to a vault: its lock (`<name>.lock`) and temp files
/// (`.<name>.<hex>.tmp`). A vault with such a name would share another vault's lock,
/// or be removed by its cleanup. Compared as the file system compares names, and
/// ignoring case everywhere (Linux can mount case-insensitive file systems too):
/// `.LOCK`, or a Unicode letter that folds to one of these, counts. Refusing a
/// few more names than needed costs nothing.
fn reserved_name(name: &std::ffi::OsStr) -> bool {
    let folded = fold(&name.to_string_lossy())
        .to_lowercase()
        .to_uppercase()
        .to_lowercase();
    folded.ends_with(".lock") || crate::fsutil::temp_base(std::ffi::OsStr::new(&folded)).is_some()
}

/// True if `child` is `parent` or inside it, compared component by component (so
/// `Passback Device` is not inside `Passback`), as the file system compares names.
/// Also by identity where the directories exist: a case-insensitive directory on
/// Linux gives one directory two spellings that text can't match.
fn inside(child: &Path, parent: &Path) -> bool {
    inside_by_name(child, parent) || child.ancestors().any(|a| crate::fsutil::same_file(a, parent))
}

fn inside_by_name(child: &Path, parent: &Path) -> bool {
    let key = |p: &Path| -> Vec<String> { p.components().map(|c| fold(&c.as_os_str().to_string_lossy())).collect() };
    let (c, p) = (key(child), key(parent));
    c.len() >= p.len() && c[..p.len()] == p[..]
}

fn same(a: &Path, b: &Path) -> bool {
    (a.components().count() == b.components().count() && inside_by_name(a, b)) || crate::fsutil::same_file(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_names_of_lock_or_temp_files_are_refused() {
        let d = tempfile::tempdir().unwrap();
        for name in [
            "vault.pbv.lock",
            "vault.pbv.LOCK",
            "vault.pbv.loc\u{212a}", // Kelvin sign: folds to `k`
            ".vault.pbv.0123456789abcdef.tmp",
            ".vault.pbv.0123456789ABCDEF.TMP",
        ] {
            let p = Paths {
                vault: d.path().join("v").join(name),
                ..Paths::under(d.path(), false)
            };
            assert!(matches!(p.validate(), Err(crate::VaultError::BadPaths(_))), "{name}");
        }
        for fine in ["vault.pbv", "locked.pbv", "vault.lock.pbv", ".hidden.pbv"] {
            let p = Paths {
                vault: d.path().join("v").join(fine),
                ..Paths::under(d.path(), false)
            };
            assert!(p.validate().is_ok(), "{fine}");
        }
    }

    /// A vault path that only resolves to a reserved name (through a symlink) is
    /// refused too: the check runs again on the real location.
    #[cfg(unix)]
    #[test]
    fn a_vault_path_resolving_to_a_reserved_name_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::under(d.path(), false);
        let dir = p.vault.parent().unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("other.pbv.lock"), b"").unwrap();
        std::os::unix::fs::symlink("other.pbv.lock", &p.vault).unwrap();
        assert!(p.validate().is_ok(), "the name as given is fine");
        assert!(matches!(p.prepare(false), Err(crate::VaultError::BadPaths(_))));
    }

    /// Existing directories are compared by identity too, so a spelling text can't
    /// match (here a symlink, left unresolved on purpose; on Linux, a case-insensitive
    /// directory) still counts as the same place.
    #[cfg(unix)]
    #[test]
    fn existing_directories_are_compared_by_identity_not_spelling() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("vault");
        std::fs::create_dir(&real).unwrap();
        let other_name = d.path().join("other-name");
        std::os::unix::fs::symlink(&real, &other_name).unwrap();
        assert!(!inside_by_name(&other_name.join("device"), &real));
        assert!(inside(&other_name.join("device"), &real));
        assert!(same(&other_name, &real));
        assert!(!same(&d.path().join("missing"), &real));
    }

    #[test]
    fn precedence_and_device_state_stays_local() {
        let d = tempfile::tempdir().unwrap();
        let env = Env {
            home: Some(d.path().join("home")),
            xdg_data: Some(d.path().join("data")),
            xdg_state: Some(d.path().join("state")),
            appdata: Some(d.path().join("appdata")),
            local_appdata: Some(d.path().join("local")),
            exe_dir: Some(d.path().join("bin")),
            ..Env::default()
        };
        let default = Paths::resolve(None, &env).unwrap();
        assert!(!default.portable);
        assert_ne!(
            default.vault.parent(),
            default.device.parent(),
            "device state must not sit next to the vault"
        );

        let explicit = d.path().join("synced/vault.pbv");
        let p = Paths::resolve(Some(&explicit), &env).unwrap();
        assert_eq!(p.vault, explicit);
        assert_eq!(
            p.device, default.device,
            "a custom vault path doesn't move device state"
        );

        let p = Paths::resolve(
            None,
            &Env {
                vault: Some(explicit.clone()),
                ..env.clone()
            },
        )
        .unwrap();
        assert_eq!(p.vault, explicit);

        std::fs::create_dir_all(d.path().join("bin")).unwrap();
        std::fs::write(d.path().join("bin").join(PORTABLE_MARKER), b"").unwrap();
        let p = Paths::resolve(None, &env).unwrap();
        assert!(p.portable);
        assert!(p.vault.starts_with(d.path().join("bin/data")));
        // An explicit vault path wins over portable mode.
        assert!(!Paths::resolve(Some(&explicit), &env).unwrap().portable);

        assert!(Paths::resolve(None, &Env::default()).is_err());
    }

    #[test]
    fn same_data_and_state_roots_still_separate_device_state() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("same");
        let env = Env {
            home: Some(d.path().join("home")),
            xdg_data: Some(root.clone()),
            xdg_state: Some(root.clone()),
            appdata: Some(root.clone()),
            local_appdata: Some(root),
            ..Env::default()
        };
        let p = Paths::resolve(None, &env).unwrap();
        assert_ne!(p.vault.parent(), p.device.parent());
        p.validate().unwrap();
    }

    #[test]
    fn colliding_paths_are_rejected() {
        let d = tempfile::tempdir().unwrap();
        let ok = Paths::under(d.path(), false);
        ok.validate().unwrap();
        for bad in [
            Paths {
                vault: ok.device.clone(),
                ..ok.clone()
            },
            Paths {
                vault: PathBuf::from(format!("{}.lock", ok.device.display())),
                ..ok.clone()
            },
            Paths {
                device: ok.vault.with_file_name("device.json"),
                ..ok.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        // Different spellings of the same place are still caught.
        std::fs::create_dir_all(d.path().join("v")).unwrap();
        let alias = Paths {
            vault: d.path().join("x/../v/vault.pbv"),
            device: d.path().join("v/device.json"),
            backups: d.path().join("b"),
            portable: false,
        };
        assert!(alias.validate().is_err(), "`..` alias accepted");
        #[cfg(unix)]
        {
            // `link/../x` is in the parent of link's *target*, not next to `link`.
            std::fs::create_dir_all(d.path().join("synced/sub")).unwrap();
            std::os::unix::fs::symlink(d.path().join("synced/sub"), d.path().join("hop")).unwrap();
            let hop = Paths {
                vault: d.path().join("synced/vault.pbv"),
                device: d.path().join("hop/../device.json"),
                backups: d.path().join("b"),
                portable: false,
            };
            assert!(hop.validate().is_err(), "symlink + `..` alias accepted");

            std::os::unix::fs::symlink(d.path().join("v"), d.path().join("link")).unwrap();
            let linked = Paths {
                device: d.path().join("link/device.json"),
                ..alias.clone()
            };
            let linked = Paths {
                vault: d.path().join("v/vault.pbv"),
                ..linked
            };
            assert!(linked.validate().is_err(), "symlinked directory alias accepted");
        }
        if cfg!(any(windows, target_os = "macos")) {
            let cased = Paths {
                vault: d.path().join("V/vault.pbv"),
                ..alias.clone()
            };
            assert!(cased.validate().is_err(), "case alias accepted");
        }

        // Portable mode keeps both under one folder by design.
        Paths {
            device: ok.vault.with_file_name("device.json"),
            portable: true,
            ..ok
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn device_state_nested_in_or_around_the_vault_folder_is_rejected() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let p = |vault: &str, device: &str| Paths {
            vault: r.join(vault),
            device: r.join(device),
            backups: r.join("b"),
            portable: false,
        };
        for (vault, device) in [
            ("Passback/vault.pbv", "Passback/Device/device.json"),
            ("Passback/vault.pbv", "Passback/a/b/device.json"),
            ("v/sub/vault.pbv", "v/device.json"),
        ] {
            assert!(p(vault, device).validate().is_err(), "{vault} / {device}");
        }
        // Sibling folders, even with a shared name prefix, are separate.
        p("Passback/vault.pbv", "Passback Device/device.json")
            .validate()
            .unwrap();
        p("Passback/vault.pbv", "PassbackX/device.json").validate().unwrap();
        // `..` cannot hide nesting.
        assert!(
            p("Passback/vault.pbv", "x/../Passback/Device/device.json")
                .validate()
                .is_err()
        );
        if cfg!(any(windows, target_os = "macos")) {
            assert!(
                p("Passback/vault.pbv", "PASSBACK/Device/device.json")
                    .validate()
                    .is_err()
            );
        }
        if cfg!(target_os = "macos") {
            // Neither folder exists yet, and the names are spelled with different
            // Unicode normalization (and case): APFS treats them as one folder.
            for device in ["e\u{301}/device.json", "E\u{301}/device.json", "\u{c9}/x/device.json"] {
                assert!(p("\u{e9}/vault.pbv", device).validate().is_err(), "{device:?}");
            }
        }
        if cfg!(any(windows, target_os = "macos")) {
            for device in ["\u{3c3}/device.json", "\u{3c2}/device.json"] {
                assert!(p("\u{3a3}/vault.pbv", device).validate().is_err(), "{device:?}");
            }
            assert!(
                p("\u{1e9e}/vault.pbv", "\u{df}/device.json").validate().is_err(),
                "capital sharp s"
            );
        }
        if cfg!(windows) {
            for device in ["v./device.json", "v ./device.json", "v. . /device.json"] {
                assert!(p("v/vault.pbv", device).validate().is_err(), "{device:?}");
            }
        }

        // Platform defaults, also with every root set to the same place.
        for root in [None, Some(r.join("same"))] {
            let env = Env {
                home: Some(r.join("home")),
                xdg_data: root.clone().or(Some(r.join("data"))),
                xdg_state: root.clone().or(Some(r.join("state"))),
                appdata: root.clone().or(Some(r.join("appdata"))),
                local_appdata: root.clone().or(Some(r.join("local"))),
                ..Env::default()
            };
            Paths::resolve(None, &env).unwrap().validate().unwrap();
        }
    }

    #[test]
    fn device_state_from_earlier_versions_is_moved_on_every_platform() {
        use crate::device::{DeviceError, DeviceState, Move};
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let env = Env {
            home: Some(r.join("home")),
            xdg_state: Some(r.join("state")),
            local_appdata: Some(r.join("local")),
            appdata: Some(r.join("appdata")),
            ..Env::default()
        };
        let p = Paths::resolve(None, &env).unwrap();
        let old = Paths::legacy_device_dir(&env).unwrap().join("device.json");
        assert_ne!(old, p.device);
        assert_eq!(p.move_legacy_device_state(&env).unwrap(), Move::Nothing);

        let id = DeviceState::load(old.clone()).unwrap();
        let (acct, key) = ([7u8; 16], passback_crypto::keys::AccountKey::generate().unwrap());
        let mut id = id;
        id.commit_account(&acct, &key, &crate::device::AccountState::default(), &|_| true)
            .unwrap();
        assert_eq!(p.move_legacy_device_state(&env).unwrap(), Move::Moved);
        let now = DeviceState::load(p.device.clone()).unwrap();
        assert_eq!(now.device_id(), id.device_id());
        assert!(now.account(&acct, &key).unwrap().is_some());
        // Only a note is left; a session still using the old path fails, never writes.
        let note = std::fs::read_to_string(&old).unwrap();
        assert!(note.contains("moved_to") && !note.contains("device_id"));
        assert!(matches!(DeviceState::load(old.clone()), Err(DeviceError::Moved(_))));
        assert_eq!(p.move_legacy_device_state(&env).unwrap(), Move::Nothing, "runs once");

        // Portable mode never touches the default locations.
        let portable = Paths::under(&r.join("usb"), true);
        assert_eq!(portable.move_legacy_device_state(&env).unwrap(), Move::Nothing);
    }
}
