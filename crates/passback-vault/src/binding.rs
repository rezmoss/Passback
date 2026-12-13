//! Device binding: the Secret Keys this device keeps, sealed to a key in its
//! hardware (macOS Secure Enclave), so a copy of the device-state folder is useless
//! on any other machine.
//!
//! The binding key needs no prompt: any process of this user on this Mac can use
//! it, nothing anywhere else can. Sealing only needs its public half:
//!
//! ```text
//! secret = ECDH(fresh software key, binding public key)      (= ECDH(Enclave key, fresh public))
//! key    = HKDF(secret, salt = device_id, info = "passback/v1/device-binding" || account_id)
//! text   = "sealed1:" || hex(wire(fresh public) || wire(AEAD(key, "device-binding",
//!                                                           aad = device_id || account_id, Secret Key)))
//! ```
//!
//! The device-state MAC still covers the Secret Key itself, so sealing changes only
//! how it is stored. A binding that doesn't open here (device state copied from
//! another Mac, or its Enclave key gone) is dropped at the next save, and every
//! Secret Key sealed to it reads as [`DeviceError::Bound`].

use std::sync::Mutex;

use passback_crypto::{
    Key32,
    aead::{self, SealedBox},
    hash,
    keys::Id,
    secret_key::SecretKey,
    wire::{Reader, Writer},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::device::DeviceError;

/// How a sealed Secret Key's text starts.
pub(crate) const PREFIX: &str = "sealed1:";

/// What the check value holds (sealed for an all-zero account id).
const CHECK: &[u8] = b"passback device binding check";

/// The binding key, as kept in device state.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindingV1 {
    /// `enclave`, or `software` (debug builds, tests).
    backend: String,
    /// The Enclave key, encrypted by the Enclave to itself (hex).
    blob: String,
    /// Its public half (hex).
    public: String,
    /// [`CHECK`] sealed to it: whether it opens here.
    check: String,
}

impl BindingV1 {
    /// `enclave` or `software`.
    pub(crate) fn backend(&self) -> &str {
        &self.backend
    }
}

fn software() -> bool {
    crate::quick::software_requested()
}

/// Make a binding key on this device's hardware.
pub(crate) fn create(device: &Id) -> Result<BindingV1, DeviceError> {
    let unavailable = |m: String| DeviceError::Io(std::io::Error::other(m));
    let (backend, blob, public) = if software() {
        let seed: [u8; 32] = passback_crypto::rand::array().map_err(|e| unavailable(e.to_string()))?;
        ("software", seed.to_vec(), seed.to_vec())
    } else {
        enclave_create().map_err(unavailable)?
    };
    let mut b = BindingV1 {
        backend: backend.into(),
        blob: hex::encode(blob),
        public: hex::encode(public),
        check: String::new(),
    };
    b.check = seal_bytes(&b, device, &[0; 16], CHECK)?.to_string();
    Ok(b)
}

#[cfg(target_os = "macos")]
fn enclave_create() -> Result<(&'static str, Vec<u8>, Vec<u8>), String> {
    use passback_platform::enclave::{self, Guard};
    if !enclave::available() {
        return Err("this Mac has no usable Secure Enclave".into());
    }
    let c = enclave::create(Guard::Device, None).map_err(|e| e.to_string())?;
    let public = enclave::public_key(&c.blob).map_err(|e| e.to_string())?;
    Ok(("enclave", c.blob, public))
}

#[cfg(not(target_os = "macos"))]
fn enclave_create() -> Result<(&'static str, Vec<u8>, Vec<u8>), String> {
    Err("device binding needs the macOS Secure Enclave for now".into())
}

/// A fresh agreement with the binding's public half: (fresh public, secret).
fn agree(b: &BindingV1) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), DeviceError> {
    let public = hex::decode(&b.public).map_err(|_| DeviceError::Bound)?;
    match b.backend.as_str() {
        "software" if software_backend_built() => {
            let eph: [u8; 32] =
                passback_crypto::rand::array().map_err(|e| DeviceError::Io(std::io::Error::other(e)))?;
            let s = hash::sha256_labeled("passback/v1/test-binding", &[&public, &eph]);
            Ok((eph.to_vec(), Zeroizing::new(s)))
        }
        "enclave" => enclave_agree(&public),
        _ => Err(DeviceError::Bound),
    }
}

/// The secret for `peer`, from the binding key itself (the Enclave).
fn open_secret(b: &BindingV1, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, DeviceError> {
    let blob = hex::decode(&b.blob).map_err(|_| DeviceError::Bound)?;
    match b.backend.as_str() {
        "software" if software_backend_built() => Ok(Zeroizing::new(hash::sha256_labeled(
            "passback/v1/test-binding",
            &[&blob, peer],
        ))),
        "enclave" => enclave_open(&blob, peer),
        _ => Err(DeviceError::Bound),
    }
}

/// Whether the stored public half belongs to the stored hardware key.
fn public_matches(b: &BindingV1) -> bool {
    let (Ok(blob), Ok(public)) = (hex::decode(&b.blob), hex::decode(&b.public)) else {
        return false;
    };
    match b.backend.as_str() {
        "software" if software_backend_built() => blob == public,
        "enclave" => enclave_public(&blob).is_some_and(|p| p == public),
        _ => false,
    }
}

#[cfg(target_os = "macos")]
fn enclave_public(blob: &[u8]) -> Option<Vec<u8>> {
    passback_platform::enclave::public_key(blob).ok()
}

#[cfg(not(target_os = "macos"))]
fn enclave_public(_: &[u8]) -> Option<Vec<u8>> {
    None
}

/// The software backend exists in debug and test builds only.
fn software_backend_built() -> bool {
    cfg!(any(debug_assertions, test))
}

#[cfg(target_os = "macos")]
fn enclave_agree(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), DeviceError> {
    passback_platform::enclave::agree_with(public).map_err(|_| DeviceError::Bound)
}

#[cfg(target_os = "macos")]
fn enclave_open(blob: &[u8], peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, DeviceError> {
    use passback_platform::enclave::{self, Guard};
    enclave::open(blob, peer, Guard::Device, None, "").map_err(|_| DeviceError::Bound)
}

#[cfg(not(target_os = "macos"))]
fn enclave_agree(_: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), DeviceError> {
    Err(DeviceError::Bound)
}

#[cfg(not(target_os = "macos"))]
fn enclave_open(_: &[u8], _: &[u8]) -> Result<Zeroizing<[u8; 32]>, DeviceError> {
    Err(DeviceError::Bound)
}

fn key(secret: &[u8; 32], device: &Id, account: &Id) -> Key32 {
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"passback/v1/device-binding");
    info.extend_from_slice(account);
    hash::hkdf_key(secret, device, &info)
}

fn aad(device: &Id, account: &Id) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(device).fixed(account);
    w.finish()
}

fn seal_bytes(b: &BindingV1, device: &Id, account: &Id, plain: &[u8]) -> Result<Zeroizing<String>, DeviceError> {
    let (peer, secret) = agree(b)?;
    let sealed = aead::seal(
        &key(&secret, device, account),
        "device-binding",
        &aad(device, account),
        plain,
    )
    .map_err(|e| DeviceError::Io(std::io::Error::other(e)))?;
    let mut w = Writer::new();
    w.bytes(&peer).bytes(&sealed.to_bytes());
    let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + 2 * 256));
    text.push_str(PREFIX);
    text.push_str(&hex::encode(w.finish()));
    Ok(text)
}

fn open_bytes(b: &BindingV1, device: &Id, account: &Id, text: &str) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
    let body = text.strip_prefix(PREFIX).ok_or(DeviceError::Tampered)?;
    let raw = hex::decode(body).map_err(|_| DeviceError::Tampered)?;
    let mut r = Reader::new(&raw);
    let peer = r.bytes(128).map_err(|_| DeviceError::Tampered)?;
    let boxed = r.bytes(1024).map_err(|_| DeviceError::Tampered)?;
    r.finish().map_err(|_| DeviceError::Tampered)?;
    let sealed = SealedBox::from_bytes(boxed).map_err(|_| DeviceError::Tampered)?;
    let secret = open_secret(b, peer)?;
    aead::open(
        &key(&secret, device, account),
        "device-binding",
        &aad(device, account),
        &sealed,
    )
    .map_err(|_| DeviceError::Bound)
}

/// Seal a Secret Key for `account`.
pub(crate) fn seal(b: &BindingV1, device: &Id, account: &Id, sk: &SecretKey) -> Result<Zeroizing<String>, DeviceError> {
    seal_bytes(b, device, account, sk.expose())
}

/// Opened Secret Keys by sealed text: opening asks the Enclave (some ms), and one
/// command reads the same entry several times. Bounded; wiped when dropped.
/// (account, sealed text, Secret Key).
type Opened = (Id, String, Zeroizing<[u8; 16]>);

static OPENED: Mutex<Vec<Opened>> = Mutex::new(Vec::new());

/// Open a sealed Secret Key (`text` starts with [`PREFIX`]).
pub(crate) fn unseal(b: &BindingV1, device: &Id, account: &Id, text: &str) -> Result<SecretKey, DeviceError> {
    let mut cache = OPENED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, _, k)) = cache.iter().find(|(a, t, _)| a == account && t == text) {
        return Ok(SecretKey::from_bytes(**k));
    }
    let plain = open_bytes(b, device, account, text)?;
    let bytes: [u8; 16] = plain.as_slice().try_into().map_err(|_| DeviceError::Tampered)?;
    if cache.len() >= 16 {
        cache.remove(0);
    }
    cache.push((*account, text.to_owned(), Zeroizing::new(bytes)));
    Ok(SecretKey::from_bytes(bytes))
}

/// Secret Keys the user typed in this process (emergency kit), by account: a sealed
/// copy that doesn't open here (device state from another machine) can still have
/// its entry's MAC checked, so the way back (`device reset`) works. The MAC decides
/// whether the typed key is the stored one.
static GIVEN: Mutex<Vec<(Id, Zeroizing<[u8; 16]>)>> = Mutex::new(Vec::new());

/// Remember a Secret Key the user gave for `account`.
pub(crate) fn remember_given(account: &Id, sk: &SecretKey) {
    let mut g = GIVEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    g.retain(|(a, _)| a != account);
    g.push((*account, Zeroizing::new(*sk.expose())));
}

/// A Secret Key the user gave for `account` in this process.
pub(crate) fn given(account: &Id) -> Option<SecretKey> {
    let g = GIVEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    g.iter()
        .find(|(a, _)| a == account)
        .map(|(_, k)| SecretKey::from_bytes(**k))
}

/// Wipe the opened and the typed Secret Keys of `account` kept by this process. Run
/// whenever a vault of it is dropped (lock, idle lock, kill switch, end of a
/// command): they are only needed while it is open.
pub(crate) fn forget_secrets(account: &Id) {
    OPENED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(a, _, _)| a != account);
    GIVEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(a, _)| a != account);
}

/// Wipe every opened or typed Secret Key this process keeps (a lock, the kill
/// switch, a long-running process between commands with no vault open).
pub(crate) fn forget_all_secrets() {
    OPENED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    GIVEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
}

/// Usability of bindings by check value, decided once per process.
static USABLE: Mutex<Vec<(String, bool)>> = Mutex::new(Vec::new());

/// Whether `b` opens on this device (its check value opens).
pub(crate) fn usable(b: &BindingV1, device: &Id) -> bool {
    let mut cache = USABLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = format!(
        "{}:{}:{}:{}:{}",
        b.backend,
        b.blob,
        b.public,
        b.check,
        hex::encode(device)
    );
    if let Some((_, ok)) = cache.iter().find(|(c, _)| *c == id) {
        return *ok;
    }
    // Sealing uses the public half as stored: it must be the hardware key's own, or a
    // swapped one would get every Secret Key saved from then on.
    let ok = public_matches(b) && open_bytes(b, device, &[0; 16], &b.check).is_ok_and(|p| p.as_slice() == CHECK);
    cache.push((id, ok));
    ok
}

#[cfg(test)]
mod tests {
    use crate::{Paths, Unlock, Vault, VaultError, device::DeviceState};
    use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};

    fn unlock(sk: Option<SecretKey>) -> Unlock<'static> {
        Unlock {
            password: "pw",
            key_file: None,
            secret_key: sk,
        }
    }

    fn bound_vault() -> (tempfile::TempDir, Paths, SecretKey) {
        crate::quick::tests::SOFTWARE.with(|s| s.set(true));
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (mut v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let id = v.vault_ids()[0];
        v.put(&id, &[7; 16], b"item", 2).unwrap();
        assert!(v.bind_device().unwrap());
        assert_eq!(v.device_binding(), (true, Some("software".into())));
        (d, paths, sk.unwrap())
    }

    fn device_text(paths: &Paths) -> String {
        String::from_utf8(std::fs::read(&paths.device).unwrap()).unwrap()
    }

    /// What breaks without it: the Secret Key stays readable in the device-state file,
    /// or a bound one no longer opens the vault on its own device.
    #[test]
    fn a_bound_secret_key_is_sealed_on_disk_and_still_opens_the_vault() {
        let (_d, paths, sk) = bound_vault();
        let text = device_text(&paths);
        assert!(
            !text.contains(sk.to_display().as_str()),
            "the Secret Key is still in the clear"
        );
        assert!(text.contains(super::PREFIX));
        // Opening (and saving: a write re-seals) needs nothing but the password here.
        let (mut v, _) = Vault::open(paths.clone(), unlock(None)).unwrap();
        let id = v.vault_ids()[0];
        v.put(&id, &[8; 16], b"more", 3).unwrap();
        drop(v);
        let (v, _) = Vault::open(paths.clone(), unlock(None)).unwrap();
        assert_eq!(v.secret_key().unwrap().expose(), sk.expose());
        assert!(!device_text(&paths).contains(sk.to_display().as_str()));
    }

    /// What breaks without it: a public key swapped into device state (by anything
    /// running as the user) gets the Secret Key sealed to it at the next save; and a
    /// bound account can't restore or reset (its audit save re-sealed the key and
    /// looked like a concurrent change).
    #[test]
    fn a_swapped_public_key_is_never_sealed_to_and_bound_accounts_rewind() {
        let (_d, paths, sk) = bound_vault();
        // Rewind with the binding on: logged, then committed.
        let mut plan = crate::backups::Rewind::prepare_reset(&paths, unlock(None)).unwrap();
        plan.audit("device-reset", "test", "", 5).unwrap();
        plan.commit(5).unwrap();
        drop(Vault::open(paths.clone(), unlock(None)).unwrap());
        // Another public key in place of the binding's own.
        let mut json: serde_json::Value = serde_json::from_str(&device_text(&paths)).unwrap();
        let public = json["binding"]["public"].as_str().unwrap().to_owned();
        let other = if public.starts_with('0') { "1" } else { "0" }.to_owned() + &public[1..];
        json["binding"]["public"] = serde_json::Value::String(other);
        std::fs::write(&paths.device, json.to_string()).unwrap();
        // The binding no longer counts as usable: the kit's key gets in, the binding is
        // dropped, and the key is stored unsealed (never sealed to the swapped key).
        let (mut v, _) = Vault::open(paths.clone(), unlock(Some(SecretKey::from_bytes(*sk.expose())))).unwrap();
        let id = v.vault_ids()[0];
        v.put(&id, &[9; 16], b"after", 6).unwrap();
        drop(v);
        let device = DeviceState::load(paths.device.clone()).unwrap();
        assert!(device.binding().is_none());
        assert!(!device_text(&paths).contains(super::PREFIX), "sealed to a swapped key");
    }

    /// What breaks without it: device state copied to another machine still
    /// carries the Secret Key, or the emergency kit doesn't get back in there.
    #[test]
    fn copied_device_state_needs_the_secret_key_from_the_kit() {
        let (_d, paths, sk) = bound_vault();
        // Another machine: the binding key doesn't open there (simulated by changing
        // the hardware key; the check value no longer opens).
        let mut text = device_text(&paths);
        let blob_at = text.find("\"blob\": \"").unwrap() + 9;
        let c = if &text[blob_at..blob_at + 1] == "0" { "1" } else { "0" };
        text.replace_range(blob_at..blob_at + 1, c);
        std::fs::write(&paths.device, &text).unwrap();
        assert!(matches!(
            Vault::open(paths.clone(), unlock(None)),
            Err(VaultError::NeedSecretKey)
        ));
        // A wrong Secret Key gets nowhere and changes nothing.
        let before = std::fs::read(&paths.device).unwrap();
        let wrong = SecretKey::generate().unwrap();
        assert!(Vault::open(paths.clone(), unlock(Some(wrong))).is_err());
        assert_eq!(std::fs::read(&paths.device).unwrap(), before, "nothing written");
        // The emergency kit's Secret Key: the entry's checkpoints still verify with
        // it (no reset needed), and it is stored again, unbound on this machine.
        drop(Vault::open(paths.clone(), unlock(Some(SecretKey::from_bytes(*sk.expose())))).unwrap());
        let (v, _) = Vault::open(paths.clone(), unlock(None)).unwrap();
        assert_eq!(v.device_binding(), (false, None), "the foreign binding was dropped");
        let device = DeviceState::load(paths.device.clone()).unwrap();
        assert!(device.binding().is_none());
    }

    /// What breaks without it: an edited sealed Secret Key is taken as some other key.
    #[test]
    fn an_edited_sealed_secret_key_is_refused() {
        let (_d, paths, sk) = bound_vault();
        let mut text = device_text(&paths);
        let at = text.find(super::PREFIX).unwrap() + super::PREFIX.len() + 200;
        let c = if &text[at..at + 1] == "0" { "1" } else { "0" };
        text.replace_range(at..at + 1, c);
        std::fs::write(&paths.device, &text).unwrap();
        assert!(Vault::open(paths.clone(), unlock(None)).is_err());
        assert!(Vault::open(paths.clone(), unlock(Some(SecretKey::from_bytes(*sk.expose())))).is_err());
    }

    /// The real Secure Enclave, where there is one: bind, reopen, and the key on
    /// disk is sealed.
    #[test]
    fn the_secure_enclave_binds_where_there_is_one() {
        #[cfg(target_os = "macos")]
        let here = passback_platform::enclave::available();
        #[cfg(not(target_os = "macos"))]
        let here = false;
        if !here {
            eprintln!("no Secure Enclave here; skipped");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (mut v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        v.bind_device().unwrap();
        assert_eq!(v.device_binding(), (true, Some("enclave".into())));
        drop(v);
        assert!(!device_text(&paths).contains(sk.unwrap().to_display().as_str()));
        let (v, _) = Vault::open(paths.clone(), unlock(None)).unwrap();
        assert!(v.device_binding().0);
    }
}
