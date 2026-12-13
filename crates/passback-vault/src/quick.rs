//! Quick unlock on one device (Touch ID, PIN): the account key wrapped under a key
//! only this device's hardware gives back.
//!
//! Not a factor of the vault file: a stolen vault still needs the password and the
//! Secret Key. The wrap lives in device state ([`QuickEntry`]) and is useless
//! anywhere else: the hardware key (macOS Secure Enclave) is encrypted to the
//! Enclave of this Mac.
//!
//! ```text
//! shared   = ECDH(Enclave key, enrolment's ephemeral key)   (needs Touch ID or the PIN)
//! pin      = Argon2id(PIN, salt)                            (PIN only; also the Enclave's
//!                                                            application password)
//! wrap key = HKDF(shared || pin, salt, "passback/v1/quick-unlock" || device || account)
//! sealed   = AEAD(wrap key, "quick-unlock", aad = device, account, kind, backend,
//!                 created, header binding, salt, blob, peer; account key)
//! ```
//!
//! The header binding is a hash of the vault header the wrap was made under, so a
//! changed password (a new header) ends it. It expires after [`LIFETIME_MS`], after
//! [`MAX_FAILS`] wrong PINs, and on the kill switch. The PIN is stretched because the
//! Enclave doesn't limit guesses itself: malware running as the user could call it
//! directly (our fail counter only stops guesses through Passback), so each guess
//! costs an Argon2 run.

use passback_crypto::{
    Key32,
    aead::SealedBox,
    hash,
    kdf::{self, KdfParams},
    keys::{AccountKey, Id},
    wire::Writer,
};
use passback_format::account::Header;
use zeroize::Zeroizing;

use crate::{
    VaultError,
    device::{DeviceState, QuickEntry, Slot},
};

/// Wrong PINs before the enrolment is removed.
pub const MAX_FAILS: u32 = 5;
/// How long an enrolment lasts: after this the password is needed again.
pub const LIFETIME_MS: u64 = 14 * 24 * 3600 * 1000;
/// Shortest PIN accepted (characters).
pub const MIN_PIN: usize = 6;
/// Longest PIN accepted (bytes).
pub const MAX_PIN: usize = 256;

/// Argon2id for the PIN: the floor accepted anywhere (64 MiB), 3 passes.
const PIN_KDF: KdfParams = KdfParams {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

/// What a quick unlock asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A Touch ID touch.
    TouchId,
    /// A PIN.
    Pin,
}

impl Kind {
    /// Stored and shown name.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::TouchId => "touch-id",
            Kind::Pin => "pin",
        }
    }

    /// From [`Kind::as_str`].
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "touch-id" => Some(Kind::TouchId),
            "pin" => Some(Kind::Pin),
            _ => None,
        }
    }
}

/// Why quick unlock didn't work. The password always still does.
#[derive(Debug, thiserror::Error)]
pub enum QuickError {
    /// Nothing enrolled for this vault on this device.
    #[error("quick unlock isn't on for this vault on this device")]
    NotEnrolled,
    /// Enrolled too long ago (removed now).
    #[error("quick unlock expired (it lasts 14 days) and was turned off; unlock with the password")]
    Expired,
    /// The vault's password changed since (removed now).
    #[error("the master password changed since quick unlock was turned on, so it was turned off")]
    PasswordChanged,
    /// Wrong PIN.
    #[error("wrong PIN ({left} tries left)")]
    WrongPin {
        /// Tries before the enrolment is removed.
        left: u32,
    },
    /// The passkey gave another value (another passkey, or the enrolment changed).
    #[error("that passkey doesn't unlock this vault ({left} tries left)")]
    WrongPasskey {
        /// Tries before the enrolment is removed.
        left: u32,
    },
    /// The last allowed wrong PIN or passkey (removed now).
    #[error("too many failed tries: quick unlock was turned off; unlock with the password")]
    TooManyFails,
    /// The user cancelled the prompt.
    #[error("quick unlock cancelled")]
    Cancelled,
    /// No usable hardware here.
    #[error("quick unlock isn't available here: {0}")]
    Unavailable(String),
    /// The PIN is too short or too long.
    #[error("the PIN must be {MIN_PIN} to {MAX_PIN} characters")]
    BadPin,
    /// The enrolment doesn't open (edited, or its hardware key is gone).
    #[error("quick unlock failed: {0}")]
    Failed(String),
    /// The kill switch was used while it was being turned on.
    #[error(
        "the kill switch was used meanwhile: quick unlock stays off; unlock with the password and turn it on again"
    )]
    Killed,
}

/// Which hardware holds the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    /// The macOS Secure Enclave.
    Enclave,
    /// Debug builds only, for tests on machines without one: a random key kept in
    /// device state (no hardware protection at all).
    #[cfg(any(debug_assertions, test))]
    Software,
}

impl Backend {
    fn as_str(self) -> &'static str {
        match self {
            Backend::Enclave => "enclave",
            #[cfg(any(debug_assertions, test))]
            Backend::Software => "software",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "enclave" => Some(Backend::Enclave),
            #[cfg(any(debug_assertions, test))]
            "software" => Some(Backend::Software),
            _ => None,
        }
    }

    /// The backend for a new enrolment.
    fn pick(kind: Kind) -> Result<Self, QuickError> {
        #[cfg(any(debug_assertions, test))]
        if software_requested() {
            return Ok(Backend::Software);
        }
        #[cfg(target_os = "macos")]
        {
            if !passback_platform::enclave::available() {
                return Err(QuickError::Unavailable("this Mac has no usable Secure Enclave".into()));
            }
            if kind == Kind::TouchId && !passback_platform::enclave::touch_id_available() {
                return Err(QuickError::Unavailable(
                    "Touch ID isn't set up (no sensor, or no finger enrolled in System Settings)".into(),
                ));
            }
            Ok(Backend::Enclave)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = kind;
            Err(QuickError::Unavailable(
                "Touch ID and PIN unlock need the macOS Secure Enclave for now".into(),
            ))
        }
    }
}

/// Whether tests asked for the software backend (quick unlock and device binding):
/// unit tests by a thread-local, the CLI tests of debug builds by
/// `PASSBACK_TEST_QUICK=software`. Release builds never do.
pub(crate) fn software_requested() -> bool {
    #[cfg(test)]
    if tests::SOFTWARE.with(std::cell::Cell::get) {
        return true;
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("PASSBACK_TEST_QUICK").is_some_and(|v| v == "software") {
        return true;
    }
    false
}

/// Whether quick unlock of `kind` can be turned on here (and why not).
pub fn available(kind: Kind) -> Result<(), QuickError> {
    Backend::pick(kind).map(|_| ())
}

/// Hash of the header a wrap is made under: a new password (new header) ends it.
pub fn binding(header: &Header) -> [u8; 32] {
    hash::sha256_labeled("passback/v1/quick-binding", &[&header.encode()])
}

fn check_pin(pin: &str) -> Result<(), QuickError> {
    if pin.chars().count() < MIN_PIN || pin.len() > MAX_PIN {
        return Err(QuickError::BadPin);
    }
    Ok(())
}

fn stretch(pin: &str, salt: &[u8; 32]) -> Result<Key32, VaultError> {
    Ok(kdf::derive(pin, salt, &PIN_KDF)?)
}

/// The stretched PIN as the Enclave's application password.
#[cfg(target_os = "macos")]
fn app_password(p: &Key32) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(p.expose().to_vec())
}

fn aad(device: &Id, account: &Id, e: &QuickEntry) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(device)
        .fixed(account)
        .bytes(e.kind.as_bytes())
        .bytes(e.backend.as_bytes())
        .u64(e.created_ms)
        .fixed(&e.binding)
        .fixed(&e.salt)
        .bytes(&e.blob)
        .bytes(&e.peer);
    w.finish()
}

fn wrap_key(shared: &[u8; 32], pin: Option<&Key32>, salt: &[u8; 32], device: &Id, account: &Id) -> Key32 {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(shared);
    if let Some(p) = pin {
        ikm[32..].copy_from_slice(p.expose());
    }
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"passback/v1/quick-unlock");
    info.extend_from_slice(device);
    info.extend_from_slice(account);
    hash::hkdf_key(&ikm[..], salt, &info)
}

/// A new hardware key: its blob, the public key it agrees with, and the secret.
type HardwareKey = (Vec<u8>, Vec<u8>, Zeroizing<[u8; 32]>);

/// Turn quick unlock on for `account` (replacing an earlier enrolment). The caller
/// has just checked the master password.
pub(crate) fn enroll(
    device: &mut DeviceState,
    acct: &passback_format::account::Account,
    kind: Kind,
    pin: Option<&str>,
    now_ms: u64,
    seen_gen: u64,
) -> Result<(), VaultError> {
    let (account, ak, header) = (acct.account_id(), acct.account_key(), acct.header());
    let pin = match (kind, pin) {
        (Kind::Pin, Some(p)) => {
            check_pin(p)?;
            Some(p)
        }
        (Kind::Pin, None) => return Err(QuickError::BadPin.into()),
        (Kind::TouchId, _) => None,
    };
    let backend = Backend::pick(kind)?;
    let salt: [u8; 32] = passback_crypto::rand::array()?;
    let stretched = pin.map(|p| stretch(p, &salt)).transpose()?;
    let (blob, peer, shared) = match backend {
        Backend::Enclave => enclave_create(kind, stretched.as_ref())?,
        #[cfg(any(debug_assertions, test))]
        Backend::Software => {
            let seed: Zeroizing<[u8; 32]> = Zeroizing::new(passback_crypto::rand::array()?);
            (seed.to_vec(), Vec::new(), seed)
        }
    };
    let mut e = QuickEntry {
        kind: kind.as_str().into(),
        backend: backend.as_str().into(),
        blob,
        peer,
        salt,
        binding: binding(header),
        sealed: Vec::new(),
        created_ms: now_ms,
        fails: 0,
    };
    let device_id = device.device_id();
    let wk = wrap_key(&shared, stretched.as_ref(), &salt, &device_id, account);
    e.sealed = ak.wrap_quick(&wk, &aad(&device_id, account, &e))?.to_bytes();
    if !device.enroll_slot(Slot::Hardware, account, e, seen_gen)? {
        return Err(QuickError::Killed.into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn enclave_create(kind: Kind, pin: Option<&Key32>) -> Result<HardwareKey, QuickError> {
    use passback_platform::enclave::{self, Guard};
    let pw = pin.map(app_password);
    let guard = match kind {
        Kind::TouchId => Guard::TouchId,
        Kind::Pin => Guard::Pin,
    };
    let c = enclave::create(guard, pw.as_deref().map(|p| p.as_slice())).map_err(enclave_error)?;
    Ok((c.blob, c.peer, c.secret))
}

#[cfg(not(target_os = "macos"))]
fn enclave_create(_: Kind, _: Option<&Key32>) -> Result<HardwareKey, QuickError> {
    Err(QuickError::Unavailable("no Secure Enclave on this OS".into()))
}

#[cfg(target_os = "macos")]
fn enclave_error(e: passback_platform::enclave::EnclaveError) -> QuickError {
    use passback_platform::enclave::EnclaveError as E;
    match e {
        E::WrongPin => QuickError::WrongPin { left: 0 },
        E::Cancelled => QuickError::Cancelled,
        E::NoTouchId => QuickError::Unavailable(e.to_string()),
        E::Failed(m) => QuickError::Failed(m),
    }
}

/// The kind enrolled for `account`, if any.
pub(crate) fn kind_of(device: &DeviceState, account: &Id) -> Option<Kind> {
    device.quick(account).and_then(|e| Kind::parse(&e.kind))
}

/// The account key, through quick unlock. `pin` for a PIN enrolment; `reason` is
/// shown in the Touch ID prompt. Every way it can't work (expired, password
/// changed, too many wrong PINs) removes the enrolment where it won't work again.
pub(crate) fn unwrap(
    device: &mut DeviceState,
    header: &Header,
    pin: Option<&str>,
    reason: &str,
    now_ms: u64,
) -> Result<AccountKey, VaultError> {
    let account = *header.account_id();
    // As on disk now: an enrolment turned off (or killed) since this state was read,
    // say by a daemon holding the vault, must not work.
    device.reload()?;
    let e = device.quick(&account).ok_or(QuickError::NotEnrolled)?;
    let remove = |device: &mut DeviceState, why: QuickError| -> VaultError {
        match device.update_quick(|m| {
            m.insert(account, None);
        }) {
            Ok(()) => why.into(),
            Err(d) => d.into(),
        }
    };
    if e.fails >= MAX_FAILS {
        return Err(remove(device, QuickError::TooManyFails));
    }
    if now_ms >= e.created_ms.saturating_add(LIFETIME_MS) {
        return Err(remove(device, QuickError::Expired));
    }
    if e.binding != binding(header) {
        return Err(remove(device, QuickError::PasswordChanged));
    }
    let (Some(kind), Some(backend)) = (Kind::parse(&e.kind), Backend::parse(&e.backend)) else {
        return Err(QuickError::Failed("unknown enrolment kind".into()).into());
    };
    let pin = match kind {
        Kind::Pin => {
            let p = pin.ok_or(QuickError::BadPin)?;
            if check_pin(p).is_err() {
                return Err(wrong_pin(device, &account));
            }
            Some(stretch(p, &e.salt)?)
        }
        Kind::TouchId => None,
    };
    let device_id = device.device_id();
    let shared = match backend {
        Backend::Enclave => match enclave_open(&e, kind, pin.as_ref(), reason) {
            Ok(s) => s,
            Err(QuickError::WrongPin { .. }) => return Err(wrong_pin(device, &account)),
            Err(other) => return Err(other.into()),
        },
        #[cfg(any(debug_assertions, test))]
        Backend::Software => {
            let seed: [u8; 32] = e
                .blob
                .as_slice()
                .try_into()
                .map_err(|_| QuickError::Failed("malformed enrolment".into()))?;
            Zeroizing::new(seed)
        }
    };
    let wk = wrap_key(&shared, pin.as_ref(), &e.salt, &device_id, &account);
    let opened = SealedBox::from_bytes(&e.sealed)
        .and_then(|sealed| AccountKey::unwrap_quick(&wk, &aad(&device_id, &account, &e), &sealed));
    match opened {
        Ok(ak) => {
            #[cfg(test)]
            tests::DURING_AUTH.with(|h| h.borrow_mut().take().map(|mut f| f()));
            still_enrolled(device, Slot::Hardware, &account, &e)?;
            Ok(ak)
        }
        // With a PIN this is how a wrong one shows when the hardware doesn't check
        // it itself (the software backend); the Enclave refuses a wrong PIN before.
        Err(_) if kind == Kind::Pin && backend != Backend::Enclave => Err(wrong_pin(device, &account)),
        Err(_) => Err(QuickError::Failed("the stored wrap doesn't open (edited?)".into()).into()),
    }
}

/// After a successful try: under the device-state lock, the enrolment used must still
/// be the one on disk (not turned off, killed or replaced while the PIN was stretched
/// or Touch ID waited). Its fail count goes back to zero.
fn still_enrolled(device: &mut DeviceState, slot: Slot, account: &Id, used: &QuickEntry) -> Result<(), VaultError> {
    let current = device.update_slot(slot, |m| match m.get_mut(account) {
        Some(Some(cur)) if cur.sealed == used.sealed && cur.blob == used.blob && cur.salt == used.salt => {
            cur.fails = 0;
            true
        }
        _ => false,
    })?;
    if current {
        Ok(())
    } else {
        Err(QuickError::NotEnrolled.into())
    }
}

/// Count a wrong PIN; the last allowed one removes the enrolment.
fn wrong_pin(device: &mut DeviceState, account: &Id) -> VaultError {
    failed(device, account, Slot::Hardware)
}

/// Count a failed try in `slot`; the last allowed one removes the enrolment.
fn failed(device: &mut DeviceState, account: &Id, slot: Slot) -> VaultError {
    let r = device.update_slot(slot, |m| match m.get_mut(account) {
        Some(cell @ Some(_)) => {
            let e = cell.as_mut().expect("matched");
            e.fails = e.fails.saturating_add(1);
            if e.fails >= MAX_FAILS {
                *cell = None;
                QuickError::TooManyFails
            } else if slot == Slot::Passkey {
                QuickError::WrongPasskey {
                    left: MAX_FAILS - e.fails,
                }
            } else {
                QuickError::WrongPin {
                    left: MAX_FAILS - e.fails,
                }
            }
        }
        _ => QuickError::TooManyFails,
    });
    match r {
        Ok(q) => q.into(),
        Err(d) => d.into(),
    }
}

#[cfg(target_os = "macos")]
fn enclave_open(
    e: &QuickEntry,
    kind: Kind,
    pin: Option<&Key32>,
    reason: &str,
) -> Result<Zeroizing<[u8; 32]>, QuickError> {
    use passback_platform::enclave::{self, Guard};
    let pw = pin.map(app_password);
    let guard = match kind {
        Kind::TouchId => Guard::TouchId,
        Kind::Pin => Guard::Pin,
    };
    enclave::open(&e.blob, &e.peer, guard, pw.as_deref().map(|p| p.as_slice()), reason).map_err(enclave_error)
}

#[cfg(not(target_os = "macos"))]
fn enclave_open(_: &QuickEntry, _: Kind, _: Option<&Key32>, _: &str) -> Result<Zeroizing<[u8; 32]>, QuickError> {
    Err(QuickError::Unavailable("no Secure Enclave on this OS".into()))
}

/// Turn quick unlock off for `account`. Whether it was on.
pub(crate) fn disable(device: &mut DeviceState, account: &Id) -> Result<bool, VaultError> {
    Ok(device.update_quick(|m| m.insert(*account, None).flatten().is_some())?)
}

/// Turn passkey unlock off for `account`. Whether it was on.
pub(crate) fn disable_passkey(device: &mut DeviceState, account: &Id) -> Result<bool, VaultError> {
    Ok(device.update_slot(Slot::Passkey, |m| m.insert(*account, None).flatten().is_some())?)
}

/// Turn quick unlock (both slots) off for every account on this device (kill
/// switch). How many were on.
pub(crate) fn disable_all(device: &mut DeviceState) -> Result<usize, VaultError> {
    Ok(device.kill_quick()?)
}

// ---- passkeys (WebAuthn PRF, through the web UI) ---------------------------------

/// Longest credential id accepted (WebAuthn allows up to 1023 bytes).
pub const MAX_CREDENTIAL_ID: usize = 1023;

/// The input the page gives the passkey's PRF extension for `account` on `device`
/// (the browser hashes it again with its own label before the authenticator sees
/// it). Not secret: the output, which needs the passkey, is.
pub fn prf_salt(account: &Id, device: &Id) -> [u8; 32] {
    hash::sha256_labeled("passback/v1/prf", &[account, device])
}

/// Turn passkey unlock on for `account`: `prf` is the passkey's PRF output for
/// [`prf_salt`], `credential_id` the passkey to ask for. The caller has just checked
/// the master password.
pub(crate) fn enroll_passkey(
    device: &mut DeviceState,
    acct: &passback_format::account::Account,
    credential_id: &[u8],
    prf: &[u8; 32],
    now_ms: u64,
    seen_gen: u64,
) -> Result<(), VaultError> {
    let (account, ak, header) = (acct.account_id(), acct.account_key(), acct.header());
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID {
        return Err(QuickError::Failed("the passkey's id is empty or too long".into()).into());
    }
    let mut e = QuickEntry {
        kind: "passkey".into(),
        backend: "prf".into(),
        blob: credential_id.to_vec(),
        peer: Vec::new(),
        salt: passback_crypto::rand::array()?,
        binding: binding(header),
        sealed: Vec::new(),
        created_ms: now_ms,
        fails: 0,
    };
    let device_id = device.device_id();
    let wk = wrap_key(prf, None, &e.salt, &device_id, account);
    e.sealed = ak.wrap_quick(&wk, &aad(&device_id, account, &e))?.to_bytes();
    if !device.enroll_slot(Slot::Passkey, account, e, seen_gen)? {
        return Err(QuickError::Killed.into());
    }
    Ok(())
}

/// The account key from a passkey's PRF output. Expired, password-changed and (after
/// [`MAX_FAILS`] wrong outputs) failed enrolments are removed.
pub(crate) fn unwrap_passkey(
    device: &mut DeviceState,
    header: &Header,
    prf: &[u8; 32],
    now_ms: u64,
) -> Result<AccountKey, VaultError> {
    let account = *header.account_id();
    device.reload()?;
    let e = device
        .quick_in(Slot::Passkey, &account)
        .ok_or(QuickError::NotEnrolled)?;
    let remove = |device: &mut DeviceState, why: QuickError| -> VaultError {
        match device.update_slot(Slot::Passkey, |m| {
            m.insert(account, None);
        }) {
            Ok(()) => why.into(),
            Err(d) => d.into(),
        }
    };
    if e.fails >= MAX_FAILS {
        return Err(remove(device, QuickError::TooManyFails));
    }
    if now_ms >= e.created_ms.saturating_add(LIFETIME_MS) {
        return Err(remove(device, QuickError::Expired));
    }
    if e.binding != binding(header) {
        return Err(remove(device, QuickError::PasswordChanged));
    }
    if e.kind != "passkey" || e.backend != "prf" {
        return Err(QuickError::Failed("unknown enrolment kind".into()).into());
    }
    let device_id = device.device_id();
    let wk = wrap_key(prf, None, &e.salt, &device_id, &account);
    let opened = SealedBox::from_bytes(&e.sealed)
        .and_then(|sealed| AccountKey::unwrap_quick(&wk, &aad(&device_id, &account, &e), &sealed));
    match opened {
        Ok(ak) => {
            still_enrolled(device, Slot::Passkey, &account, &e)?;
            Ok(ak)
        }
        Err(_) => Err(failed(device, &account, Slot::Passkey)),
    }
}

/// What the web page needs for passkey unlock (see `crate::passkey_info`).
#[derive(Debug, Clone)]
pub struct PasskeyInfo {
    /// The PRF input ([`prf_salt`]).
    pub salt: [u8; 32],
    /// The account id (the passkey's user handle).
    pub account: Id,
    /// The enrolled passkey, if any.
    pub credential_id: Option<Vec<u8>>,
    /// Its enrolment.
    pub status: Option<Status>,
}

/// What `quick status` shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// What it asks for.
    pub kind: String,
    /// `enclave` or `software`.
    pub backend: String,
    /// Enrolled at (ms).
    pub created_ms: u64,
    /// Expires at (ms).
    pub expires_ms: u64,
    /// Wrong PINs so far.
    pub fails: u32,
}

pub(crate) fn status_of(device: &DeviceState, account: &Id) -> Option<Status> {
    status_in(device, Slot::Hardware, account)
}

pub(crate) fn status_in(device: &DeviceState, slot: Slot, account: &Id) -> Option<Status> {
    device.quick_in(slot, account).map(|e| Status {
        kind: e.kind,
        backend: e.backend,
        created_ms: e.created_ms,
        expires_ms: e.created_ms.saturating_add(LIFETIME_MS),
        fails: e.fails,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Paths, Unlock, Vault};

    thread_local! {
        /// Runs once, after a PIN opened the wrap and before it is accepted (as if
        /// another process acted while the PIN was being stretched).
        pub(crate) static DURING_AUTH: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
        pub(crate) static SOFTWARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    const DAY: u64 = 24 * 3600 * 1000;

    fn setup() -> (tempfile::TempDir, Paths) {
        SOFTWARE.with(|s| s.set(true));
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (mut v, _) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let id = v.vault_ids()[0];
        v.put(&id, &[7; 16], b"PB-CANARY-item", 2).unwrap();
        (d, paths)
    }

    fn enable(paths: &Paths, kind: Kind, pin: Option<&str>) {
        let unlock = Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        };
        let (mut v, _) = Vault::open(paths.clone(), unlock).unwrap();
        v.enable_quick(kind, pin, DAY).unwrap();
    }

    fn quick(paths: &Paths, pin: Option<&str>, now: u64) -> crate::Result<Vault> {
        Vault::open_quick(paths.clone(), pin, "test", now).map(|(v, _)| v)
    }

    fn device_bytes(paths: &Paths) -> Vec<u8> {
        std::fs::read(&paths.device).unwrap()
    }

    /// What breaks without it: quick unlock opens a different vault state, or a
    /// wrong PIN opens it.
    #[test]
    fn a_pin_opens_the_vault_and_a_wrong_one_does_not() {
        let (_d, paths) = setup();
        enable(&paths, Kind::Pin, Some("246810"));
        let v = quick(&paths, Some("246810"), DAY + 1).unwrap();
        let id = v.vault_ids()[0];
        assert_eq!(&*v.get(&id, &[7; 16]).unwrap().unwrap(), b"PB-CANARY-item");
        drop(v);
        assert!(matches!(
            quick(&paths, Some("135791"), DAY + 2),
            Err(VaultError::Quick(QuickError::WrongPin { left: 4 }))
        ));
        // A success resets the count.
        drop(quick(&paths, Some("246810"), DAY + 3).unwrap());
        assert!(matches!(
            quick(&paths, Some("135791"), DAY + 4),
            Err(VaultError::Quick(QuickError::WrongPin { left: 4 }))
        ));
    }

    /// What breaks without it: PINs can be guessed through Passback without end.
    #[test]
    fn five_wrong_pins_turn_quick_unlock_off() {
        let (_d, paths) = setup();
        enable(&paths, Kind::Pin, Some("246810"));
        for left in (1..MAX_FAILS).rev() {
            let r = quick(&paths, Some("000000"), DAY + 1);
            assert!(matches!(r, Err(VaultError::Quick(QuickError::WrongPin { left: l })) if l == left));
        }
        assert!(matches!(
            quick(&paths, Some("000000"), DAY + 1),
            Err(VaultError::Quick(QuickError::TooManyFails))
        ));
        // Gone: even the right PIN doesn't work now.
        assert!(matches!(
            quick(&paths, Some("246810"), DAY + 1),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
        assert_eq!(crate::quick_status(&paths).unwrap(), None);
    }

    /// What breaks without it: an old enrolment works forever, or past a password
    /// change.
    #[test]
    fn quick_unlock_expires_and_ends_with_a_password_change() {
        let (_d, paths) = setup();
        enable(&paths, Kind::TouchId, None);
        drop(quick(&paths, None, DAY + LIFETIME_MS - 1).unwrap());
        assert!(matches!(
            quick(&paths, None, DAY + LIFETIME_MS),
            Err(VaultError::Quick(QuickError::Expired))
        ));
        assert_eq!(crate::quick_status(&paths).unwrap(), None);

        enable(&paths, Kind::TouchId, None);
        let unlock = Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        };
        let (mut v, _) = Vault::open(paths.clone(), unlock).unwrap();
        v.change_unlock("pw2", None, KdfParams::MIN, DAY + 5).unwrap();
        drop(v);
        assert!(matches!(
            quick(&paths, None, DAY + 6),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
    }

    /// What breaks without it: a wrap made under the old password still opens a
    /// vault whose password changed some other way (a restored backup, another
    /// copy), or the enrolment's expiry can be pushed back by editing device state.
    #[test]
    fn a_wrap_is_bound_to_its_header_and_its_settings() {
        let (_d, paths) = setup();
        enable(&paths, Kind::TouchId, None);
        let account = *crate::read_header(&paths).unwrap().account_id();
        // Same account, another header: as after a password change elsewhere.
        let mut device = DeviceState::load(paths.device.clone()).unwrap();
        device
            .update_quick(|m| {
                let e = m.get_mut(&account).unwrap().as_mut().unwrap();
                e.binding[0] ^= 1;
            })
            .unwrap();
        assert!(matches!(
            quick(&paths, None, DAY + 1),
            Err(VaultError::Quick(QuickError::PasswordChanged))
        ));
        assert_eq!(crate::quick_status(&paths).unwrap(), None);

        enable(&paths, Kind::TouchId, None);
        let mut device = DeviceState::load(paths.device.clone()).unwrap();
        device
            .update_quick(|m| {
                let e = m.get_mut(&account).unwrap().as_mut().unwrap();
                e.created_ms += 30 * DAY;
            })
            .unwrap();
        let before = device_bytes(&paths);
        assert!(matches!(
            quick(&paths, None, DAY + 20 * DAY),
            Err(VaultError::Quick(QuickError::Failed(_)))
        ));
        assert_eq!(device_bytes(&paths), before, "a failed open writes nothing");
    }

    /// What breaks without it: the kill switch or `quick off` leaves a way in.
    #[test]
    fn turning_it_off_and_the_kill_switch_remove_the_wrap() {
        let (_d, paths) = setup();
        enable(&paths, Kind::Pin, Some("246810"));
        assert!(crate::disable_quick(&paths).unwrap());
        assert!(!crate::disable_quick(&paths).unwrap());
        assert!(matches!(
            quick(&paths, Some("246810"), DAY),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
        enable(&paths, Kind::Pin, Some("246810"));
        assert_eq!(crate::disable_all_quick(&paths.device).unwrap(), 1);
        assert!(!String::from_utf8(device_bytes(&paths)).unwrap().contains("\"quick\""));
        assert!(matches!(
            quick(&paths, Some("246810"), DAY),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
    }

    /// What breaks without it: a daemon holding the vault still accepts a PIN whose
    /// enrolment was turned off or killed since it unlocked; an enrolment typed while
    /// the kill switch is used puts quick unlock back on after it.
    #[test]
    fn revoked_and_killed_enrolments_stay_off_for_sessions_already_open() {
        let (_d, paths) = setup();
        let unlock = || Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        };
        let (mut held, _) = Vault::open(paths.clone(), unlock()).unwrap();
        held.enable_quick(Kind::Pin, Some("246810"), DAY).unwrap();
        held.check_quick(Some("246810"), "t", DAY).unwrap();
        // Turned off by another process: the held vault's copy of device state is old.
        assert!(crate::disable_quick(&paths).unwrap());
        assert!(matches!(
            held.check_quick(Some("246810"), "t", DAY),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
        drop(held);
        // The kill switch while this session was asking for a PIN to enroll.
        let (mut enrolling, _) = Vault::open(paths.clone(), unlock()).unwrap();
        crate::disable_all_quick(&paths.device).unwrap();
        assert!(matches!(
            enrolling.enable_quick(Kind::Pin, Some("246810"), DAY),
            Err(VaultError::Quick(QuickError::Killed))
        ));
        assert!(matches!(
            enrolling.enable_passkey(b"cred", &[9; 32], DAY),
            Err(VaultError::Quick(QuickError::Killed))
        ));
        // Device state read again after the kill (an audit entry does that) doesn't
        // make this session's unlock count as after it.
        enrolling.set_client("test");
        enrolling.audit("access", None, None, "", DAY).unwrap();
        assert!(matches!(
            enrolling.enable_quick(Kind::Pin, Some("246810"), DAY),
            Err(VaultError::Quick(QuickError::Killed))
        ));
        assert_eq!(crate::quick_status(&paths).unwrap(), None);
        drop(enrolling);
        // Unlocked with the password after the kill switch: it can be turned on again.
        enable(&paths, Kind::Pin, Some("246810"));
        drop(quick(&paths, Some("246810"), DAY + 1).unwrap());
        // Turned off while a PIN was being checked: that PIN isn't accepted.
        let p2 = paths.clone();
        DURING_AUTH.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                crate::disable_quick(&p2).unwrap();
            }))
        });
        assert!(matches!(
            quick(&paths, Some("246810"), DAY + 1),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
        enable(&paths, Kind::Pin, Some("246810"));
        // A count at the limit (edited, or a crash before the removal) is the end.
        let mut dev = DeviceState::load(paths.device.clone()).unwrap();
        dev.update_quick(|m| {
            for e in m.values_mut().flatten() {
                e.fails = MAX_FAILS;
            }
        })
        .unwrap();
        assert!(matches!(
            quick(&paths, Some("246810"), DAY + 2),
            Err(VaultError::Quick(QuickError::TooManyFails))
        ));
        assert_eq!(crate::quick_status(&paths).unwrap(), None);
    }

    /// What breaks without it: a Secret Key typed in (or opened from the device
    /// binding) stays in the daemon's memory after the vault is locked.
    #[test]
    fn secret_keys_kept_for_an_open_vault_go_with_it() {
        let (_d, paths) = setup();
        let account = *crate::read_header(&paths).unwrap().account_id();
        let sk = passback_crypto::secret_key::SecretKey::from_bytes([3; 16]);
        crate::binding::remember_given(&account, &sk);
        assert!(crate::binding::given(&account).is_some());
        let (v, _) = Vault::open(
            paths.clone(),
            Unlock {
                password: "pw",
                key_file: None,
                secret_key: None,
            },
        )
        .unwrap();
        drop(v);
        assert!(
            crate::binding::given(&account).is_none(),
            "kept after the vault was dropped"
        );
        // An unlock that fails keeps what was typed until the process says no vault is
        // open (the daemon after every command, lock and kill switch).
        crate::binding::remember_given(&account, &sk);
        let failed = Vault::open(
            paths.clone(),
            Unlock {
                password: "wrong",
                key_file: None,
                secret_key: None,
            },
        );
        assert!(failed.is_err());
        crate::forget_cached_secrets();
        assert!(crate::binding::given(&account).is_none());
    }

    /// What breaks without it: a short PIN is accepted, or a held vault is approved
    /// by a wrap of another account.
    #[test]
    fn short_pins_are_refused_and_check_quick_wants_this_account() {
        let (_d, paths) = setup();
        let unlock = || Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        };
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(matches!(
            v.enable_quick(Kind::Pin, Some("12345"), DAY),
            Err(VaultError::Quick(QuickError::BadPin))
        ));
        assert_eq!(v.quick_kind(), None);
        v.enable_quick(Kind::Pin, Some("123456"), DAY).unwrap();
        assert_eq!(v.quick_kind(), Some(Kind::Pin));
        v.check_quick(Some("123456"), "t", DAY).unwrap();
        assert!(v.check_quick(Some("654321"), "t", DAY).is_err());
        drop(v);
        // A second account's wrap copied over this one's entry: unwraps to another key.
        let d2 = tempfile::tempdir().unwrap();
        let other = Paths::under(d2.path(), false);
        drop(Vault::init(other.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap());
        let (mut o, _) = Vault::open(other.clone(), unlock()).unwrap();
        o.enable_quick(Kind::TouchId, None, DAY).unwrap();
        drop(o);
        let theirs = DeviceState::load(other.device.clone()).unwrap();
        let their_account = *crate::read_header(&other).unwrap().account_id();
        let entry = theirs.quick(&their_account).unwrap();
        let mine = *crate::read_header(&paths).unwrap().account_id();
        let mut device = DeviceState::load(paths.device.clone()).unwrap();
        device
            .update_quick(|m| {
                m.insert(mine, Some(entry));
            })
            .unwrap();
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(v.check_quick(None, "t", DAY).is_err());
    }

    /// The real Secure Enclave, where there is one (skipped on CI's virtual Macs and
    /// other OSes): PIN enrolment, unlock, a wrong PIN refused by the Enclave and
    /// counted.
    #[test]
    fn the_secure_enclave_backs_a_pin_where_there_is_one() {
        if Backend::pick(Kind::Pin).is_err() {
            eprintln!("no Secure Enclave here; skipped");
            return;
        }
        let (_d, paths) = setup();
        SOFTWARE.with(|s| s.set(false));
        enable(&paths, Kind::Pin, Some("246810"));
        assert_eq!(crate::quick_status(&paths).unwrap().unwrap().backend, "enclave");
        drop(quick(&paths, Some("246810"), DAY + 1).unwrap());
        assert!(matches!(
            quick(&paths, Some("135791"), DAY + 2),
            Err(VaultError::Quick(QuickError::WrongPin { left: 4 }))
        ));
        drop(quick(&paths, Some("246810"), DAY + 3).unwrap());
    }

    /// What breaks without it: a passkey's PRF output doesn't open the vault, another
    /// passkey's does, failures aren't limited, or the passkey slot clobbers (or is
    /// clobbered by) Touch ID / PIN, or survives the kill switch or a password change.
    #[test]
    fn a_passkey_prf_output_unlocks_next_to_a_pin_and_is_limited_like_one() {
        let (_d, paths) = setup();
        enable(&paths, Kind::Pin, Some("246810"));
        let unlock = || Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        };
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        v.enable_passkey(b"cred-1", &[5; 32], DAY).unwrap();
        drop(v);
        let info = crate::passkey_info(&paths).unwrap();
        assert_eq!(info.credential_id.as_deref(), Some(&b"cred-1"[..]));
        let device = DeviceState::load(paths.device.clone()).unwrap();
        assert_eq!(info.salt, prf_salt(&info.account, &device.device_id()));
        // Both work.
        let v = Vault::open_passkey(paths.clone(), &[5; 32], DAY + 1).unwrap().0;
        assert_eq!(
            &*v.get(&v.vault_ids()[0], &[7; 16]).unwrap().unwrap(),
            b"PB-CANARY-item"
        );
        drop(v);
        drop(quick(&paths, Some("246810"), DAY + 1).unwrap());
        // Another passkey's output: refused and counted, the PIN untouched.
        for left in (1..MAX_FAILS).rev() {
            let r = Vault::open_passkey(paths.clone(), &[6; 32], DAY + 2);
            assert!(matches!(r, Err(VaultError::Quick(QuickError::WrongPasskey { left: l })) if l == left));
        }
        assert!(matches!(
            Vault::open_passkey(paths.clone(), &[6; 32], DAY + 2),
            Err(VaultError::Quick(QuickError::TooManyFails))
        ));
        assert!(crate::passkey_info(&paths).unwrap().credential_id.is_none());
        drop(quick(&paths, Some("246810"), DAY + 3).unwrap());

        // Kill switch: both slots go.
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        v.enable_passkey(b"cred-2", &[5; 32], DAY).unwrap();
        drop(v);
        assert_eq!(crate::disable_all_quick(&paths.device).unwrap(), 2);
        assert!(Vault::open_passkey(paths.clone(), &[5; 32], DAY + 4).is_err());
        // A password change ends it too.
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        v.enable_passkey(b"cred-3", &[5; 32], DAY).unwrap();
        v.change_unlock("pw2", None, KdfParams::MIN, DAY + 5).unwrap();
        drop(v);
        assert!(matches!(
            Vault::open_passkey(paths.clone(), &[5; 32], DAY + 6),
            Err(VaultError::Quick(QuickError::NotEnrolled))
        ));
    }
}
