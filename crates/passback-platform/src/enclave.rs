//! macOS Secure Enclave keys for quick unlock, through Security.framework and
//! LocalAuthentication directly (no Swift, no entitlements).
//!
//! A key is a P-256 key generated inside the Secure Enclave and never stored in the
//! keychain (`kSecAttrIsPermanent = false`): the keychain would need a signed app
//! with a `keychain-access-groups` entitlement. Instead the Enclave hands back the
//! key encrypted to itself (the token object id, attribute `toid`, which CryptoKit's
//! `SecureEnclave.P256.*.dataRepresentation` also is). That blob is useless on any
//! other Mac, and on this one only usable under the key's access control: Touch ID
//! (the fingerprints enrolled now) or an application password (the PIN, checked
//! inside the Enclave).
//!
//! The secret it guards is an ECDH result: at enrolment an ephemeral software key
//! agrees with the Enclave key's public half and is thrown away; later the Enclave
//! key agrees with the ephemeral public key, which needs the Touch ID touch or the
//! PIN.

use std::ffi::{c_char, c_long, c_void};
use std::ptr;

use zeroize::Zeroizing;

/// What the Enclave key asks for before every use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// A Touch ID touch with one of the fingerprints enrolled when the key was made
    /// (enrolling another finger makes the key unusable).
    TouchId,
    /// An application password (the quick-unlock PIN), checked by the Enclave.
    Pin,
    /// Nothing: usable by any process of this user on this Mac, never elsewhere
    /// (binds data to this device without asking anyone).
    Device,
}

/// Why an Enclave operation failed.
#[derive(Debug)]
pub enum EnclaveError {
    /// The PIN was wrong.
    WrongPin,
    /// The user cancelled the Touch ID prompt (or it timed out).
    Cancelled,
    /// Touch ID isn't available: no sensor, or no finger enrolled.
    NoTouchId,
    /// Anything else, with the system's description.
    Failed(String),
}

impl std::fmt::Display for EnclaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongPin => f.write_str("wrong PIN"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::NoTouchId => f.write_str("Touch ID isn't set up on this Mac (no sensor or no finger enrolled)"),
            Self::Failed(m) => write!(f, "Secure Enclave: {m}"),
        }
    }
}

impl std::error::Error for EnclaveError {}

/// A new Enclave key: what to keep (`blob`, `peer`) and the secret it guards.
pub struct Created {
    /// The key, encrypted by the Enclave to itself.
    pub blob: Vec<u8>,
    /// The ephemeral public key (uncompressed P-256, 65 bytes) to agree with later.
    pub peer: Vec<u8>,
    /// The ECDH result (32 bytes).
    pub secret: Zeroizing<[u8; 32]>,
}

/// Whether Touch ID can be used now (a sensor and at least one finger enrolled).
pub fn touch_id_available() -> bool {
    // SAFETY: plain Objective-C messages on an object we create and release; the
    // error out-pointer may be null.
    unsafe {
        let ctx = la_context();
        if ctx.is_null() {
            return false;
        }
        let can: extern "C" fn(Id, Sel, c_long, *mut Id) -> i8 = std::mem::transmute(objc_msgSend as *const c_void);
        let ok = can(
            ctx,
            sel(c"canEvaluatePolicy:error:"),
            LA_POLICY_BIOMETRICS,
            ptr::null_mut(),
        );
        release(ctx);
        ok != 0
    }
}

/// Whether this Mac has a Secure Enclave that this process can use: makes (and
/// drops) a throwaway key with no access control.
pub fn available() -> bool {
    // SAFETY: CF/Security calls with dictionaries we build; every created object is
    // released by its `Cf` guard.
    unsafe {
        let Ok(ac) = access_control(0) else {
            return false;
        };
        let attrs = key_attrs(&ac, ptr::null());
        let mut err: CFErrorRef = ptr::null_mut();
        let key = SecKeyCreateRandomKey(attrs.0, &mut err);
        let _ = Cf(err);
        let ok = !key.is_null();
        let _ = Cf(key);
        ok
    }
}

/// Make an Enclave key guarded by `guard` (`pin` must be given for [`Guard::Pin`]).
pub fn create(guard: Guard, pin: Option<&[u8]>) -> Result<Created, EnclaveError> {
    if guard == Guard::TouchId && !touch_id_available() {
        return Err(EnclaveError::NoTouchId);
    }
    let flag = match guard {
        Guard::TouchId => ACCESS_BIOMETRY_CURRENT_SET,
        Guard::Pin => ACCESS_APPLICATION_PASSWORD,
        Guard::Device => 0,
    };
    // SAFETY: as in `available`; `ctx` is an LAContext we own until released below.
    unsafe {
        let ac = access_control(flag)?;
        let ctx = context(guard, pin, None)?;
        let attrs = key_attrs(&ac, ctx.0);
        let mut err: CFErrorRef = ptr::null_mut();
        let key = Cf(SecKeyCreateRandomKey(attrs.0, &mut err));
        if key.0.is_null() {
            return Err(error(err, guard));
        }
        let info = Cf(SecKeyCopyAttributes(key.0));
        let toid = CFDictionaryGetValue(info.0, cfstr(c"toid").0);
        if toid.is_null() {
            return Err(EnclaveError::Failed("the key came without its token data".into()));
        }
        let blob = data_bytes(toid).to_vec();
        let public = Cf(SecKeyCopyPublicKey(key.0));
        let eph = software_key()?;
        let peer = public_bytes(eph.0)?;
        let secret = exchange(eph.0, public.0, guard)?;
        Ok(Created { blob, peer, secret })
    }
}

/// The public half of an Enclave key from [`create`] (uncompressed P-256, 65
/// bytes), so data can be sealed to it without the Enclave (see [`agree_with`]).
pub fn public_key(blob: &[u8]) -> Result<Vec<u8>, EnclaveError> {
    // SAFETY: as in `open`.
    unsafe {
        let ctx = context(Guard::Device, None, None)?;
        let key = rebuild(blob, &ctx, Guard::Device)?;
        public_bytes(key.0)
    }
}

/// Agree with a public key (from [`public_key`]) using a fresh software key: the
/// secret and the fresh key's public half, which [`open`] needs to get the same
/// secret back from the Enclave.
pub fn agree_with(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), EnclaveError> {
    // SAFETY: as in `open`.
    unsafe {
        let public = public_from(public)?;
        let eph = software_key()?;
        let peer = public_bytes(eph.0)?;
        let secret = exchange(eph.0, public.0, Guard::Device)?;
        Ok((peer, secret))
    }
}

/// Use an Enclave key from [`create`]: the ECDH secret it guards. With
/// [`Guard::TouchId`] the system shows the Touch ID prompt with `reason`.
pub fn open(
    blob: &[u8],
    peer: &[u8],
    guard: Guard,
    pin: Option<&[u8]>,
    reason: &str,
) -> Result<Zeroizing<[u8; 32]>, EnclaveError> {
    // SAFETY: as in `create`; `blob` and `peer` are copied into CFData objects.
    unsafe {
        let ctx = context(guard, pin, Some(reason))?;
        let key = rebuild(blob, &ctx, guard)?;
        let public = public_from(peer)?;
        exchange(key.0, public.0, guard)
    }
}

// ---- helpers -------------------------------------------------------------------

/// The Enclave key in `blob`, under the access context `ctx`.
unsafe fn rebuild(blob: &[u8], ctx: &Cf, guard: Guard) -> Result<Cf, EnclaveError> {
    // SAFETY: CF dictionary and Security calls with live objects; results owned.
    unsafe {
        let attrs = dict();
        CFDictionarySetValue(attrs.0, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
        CFDictionarySetValue(attrs.0, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
        CFDictionarySetValue(attrs.0, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
        let toid = data(blob);
        CFDictionarySetValue(attrs.0, cfstr(c"toid").0, toid.0);
        CFDictionarySetValue(attrs.0, kSecUseAuthenticationContext, ctx.0);
        let empty = data(&[]);
        let mut err: CFErrorRef = ptr::null_mut();
        let key = Cf(SecKeyCreateWithData(empty.0, attrs.0, &mut err));
        if key.0.is_null() {
            return Err(error(err, guard));
        }
        Ok(key)
    }
}

/// A P-256 public key from its uncompressed bytes.
unsafe fn public_from(bytes: &[u8]) -> Result<Cf, EnclaveError> {
    // SAFETY: as in `rebuild`.
    unsafe {
        let attrs = dict();
        CFDictionarySetValue(attrs.0, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
        CFDictionarySetValue(attrs.0, kSecAttrKeyClass, kSecAttrKeyClassPublic);
        let d = data(bytes);
        let mut err: CFErrorRef = ptr::null_mut();
        let public = Cf(SecKeyCreateWithData(d.0, attrs.0, &mut err));
        if public.0.is_null() {
            let _ = Cf(err);
            return Err(EnclaveError::Failed("stored public key is malformed".into()));
        }
        Ok(public)
    }
}

type CFTypeRef = *const c_void;
type CFErrorRef = *mut c_void;
type Id = *mut c_void;
type Sel = *const c_void;

/// An owned Core Foundation object, released on drop (null is allowed).
struct Cf(CFTypeRef);

impl Drop for Cf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: we hold one reference from a Create/Copy call.
            unsafe { CFRelease(self.0) }
        }
    }
}

const ACCESS_BIOMETRY_CURRENT_SET: usize = 1 << 3;
const ACCESS_PRIVATE_KEY_USAGE: usize = 1 << 30;
const ACCESS_APPLICATION_PASSWORD: usize = 1 << 31;
const LA_POLICY_BIOMETRICS: c_long = 1;
const LA_CREDENTIAL_APPLICATION_PASSWORD: c_long = 0;
const UTF8: u32 = 0x0800_0100;

unsafe fn sel(name: &std::ffi::CStr) -> Sel {
    // SAFETY: a NUL-terminated selector name.
    unsafe { sel_registerName(name.as_ptr()) }
}

unsafe fn release(obj: Id) {
    // SAFETY: `obj` is an Objective-C object we own one reference to.
    unsafe {
        let f: extern "C" fn(Id, Sel) = std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(c"release"));
    }
}

unsafe fn la_context() -> Id {
    // SAFETY: `+[LAContext new]` returns an owned object (or nil if the class is
    // missing, which we check).
    unsafe {
        let class = objc_getClass(c"LAContext".as_ptr());
        if class.is_null() {
            return ptr::null_mut();
        }
        let new: extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
        new(class, sel(c"new"))
    }
}

/// An LAContext (toll-free bridged, so it can live in a `Cf` and go into a CF
/// dictionary): with the PIN as application password and no UI for a PIN key; with
/// the prompt text for a Touch ID key.
unsafe fn context(guard: Guard, pin: Option<&[u8]>, reason: Option<&str>) -> Result<Cf, EnclaveError> {
    // SAFETY: messages on the LAContext we create; CF objects passed are alive for
    // the call (`setCredential:` copies the data).
    unsafe {
        let ctx = la_context();
        if ctx.is_null() {
            return Err(EnclaveError::Failed("LocalAuthentication is not available".into()));
        }
        let ctx = Cf(ctx);
        match guard {
            Guard::Pin => {
                let pin = pin.ok_or_else(|| EnclaveError::Failed("no PIN given".into()))?;
                let d = data(pin);
                let set: extern "C" fn(Id, Sel, CFTypeRef, c_long) -> i8 =
                    std::mem::transmute(objc_msgSend as *const c_void);
                if set(
                    ctx.0 as Id,
                    sel(c"setCredential:type:"),
                    d.0,
                    LA_CREDENTIAL_APPLICATION_PASSWORD,
                ) == 0
                {
                    return Err(EnclaveError::Failed("cannot set the PIN".into()));
                }
                wipe_data(&d);
                let no_ui: extern "C" fn(Id, Sel, i8) = std::mem::transmute(objc_msgSend as *const c_void);
                no_ui(ctx.0 as Id, sel(c"setInteractionNotAllowed:"), 1);
            }
            Guard::Device => {
                let no_ui: extern "C" fn(Id, Sel, i8) = std::mem::transmute(objc_msgSend as *const c_void);
                no_ui(ctx.0 as Id, sel(c"setInteractionNotAllowed:"), 1);
            }
            Guard::TouchId => {
                if let Some(reason) = reason {
                    let s = string(reason);
                    let set: extern "C" fn(Id, Sel, CFTypeRef) = std::mem::transmute(objc_msgSend as *const c_void);
                    set(ctx.0 as Id, sel(c"setLocalizedReason:"), s.0);
                }
            }
        }
        Ok(ctx)
    }
}

unsafe fn access_control(flag: usize) -> Result<Cf, EnclaveError> {
    // SAFETY: plain call; the result is owned.
    unsafe {
        let mut err: CFErrorRef = ptr::null_mut();
        let ac = SecAccessControlCreateWithFlags(
            ptr::null(),
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ACCESS_PRIVATE_KEY_USAGE | flag,
            &mut err,
        );
        if ac.is_null() {
            return Err(error(err, Guard::Pin));
        }
        Ok(Cf(ac))
    }
}

/// Attributes for a new Enclave key (not saved in the keychain).
unsafe fn key_attrs(ac: &Cf, ctx: CFTypeRef) -> Cf {
    // SAFETY: CF dictionary calls with live keys and values (retained by the
    // dictionary).
    unsafe {
        let private = dict();
        CFDictionarySetValue(private.0, kSecAttrIsPermanent, kCFBooleanFalse);
        CFDictionarySetValue(private.0, kSecAttrAccessControl, ac.0);
        let attrs = dict();
        CFDictionarySetValue(attrs.0, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
        let bits = number(256);
        CFDictionarySetValue(attrs.0, kSecAttrKeySizeInBits, bits.0);
        CFDictionarySetValue(attrs.0, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave);
        CFDictionarySetValue(attrs.0, kSecPrivateKeyAttrs, private.0);
        if !ctx.is_null() {
            CFDictionarySetValue(attrs.0, kSecUseAuthenticationContext, ctx);
        }
        attrs
    }
}

/// An ordinary (software) P-256 key.
unsafe fn software_key() -> Result<Cf, EnclaveError> {
    // SAFETY: as in `key_attrs`.
    unsafe {
        let attrs = dict();
        CFDictionarySetValue(attrs.0, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
        let bits = number(256);
        CFDictionarySetValue(attrs.0, kSecAttrKeySizeInBits, bits.0);
        let mut err: CFErrorRef = ptr::null_mut();
        let key = SecKeyCreateRandomKey(attrs.0, &mut err);
        if key.is_null() {
            return Err(error(err, Guard::Pin));
        }
        Ok(Cf(key))
    }
}

unsafe fn public_bytes(private: CFTypeRef) -> Result<Vec<u8>, EnclaveError> {
    // SAFETY: `private` is a live SecKey; results are owned.
    unsafe {
        let public = Cf(SecKeyCopyPublicKey(private));
        let mut err: CFErrorRef = ptr::null_mut();
        let d = Cf(SecKeyCopyExternalRepresentation(public.0, &mut err));
        if d.0.is_null() {
            return Err(error(err, Guard::Pin));
        }
        Ok(data_bytes(d.0).to_vec())
    }
}

/// ECDH of `private` with `public`; the result's CF buffer is wiped before release.
unsafe fn exchange(private: CFTypeRef, public: CFTypeRef, guard: Guard) -> Result<Zeroizing<[u8; 32]>, EnclaveError> {
    // SAFETY: live SecKeys; the result is owned.
    unsafe {
        let params = dict();
        let mut err: CFErrorRef = ptr::null_mut();
        let d = Cf(SecKeyCopyKeyExchangeResult(
            private,
            kSecKeyAlgorithmECDHKeyExchangeStandard,
            public,
            params.0,
            &mut err,
        ));
        if d.0.is_null() {
            return Err(error(err, guard));
        }
        let bytes = data_bytes(d.0);
        let mut out = Zeroizing::new([0u8; 32]);
        if bytes.len() != 32 {
            wipe_data(&d);
            return Err(EnclaveError::Failed("unexpected key agreement length".into()));
        }
        out.copy_from_slice(bytes);
        wipe_data(&d);
        Ok(out)
    }
}

/// Map a CFError (taking ownership) to what happened.
unsafe fn error(err: CFErrorRef, guard: Guard) -> EnclaveError {
    if err.is_null() {
        return EnclaveError::Failed("unknown error".into());
    }
    // SAFETY: `err` is an owned CFError.
    unsafe {
        let err = Cf(err);
        let code = CFErrorGetCode(err.0);
        let desc = Cf(CFErrorCopyDescription(err.0));
        let text = cf_string(desc.0);
        // errSecUserCanceled; LocalAuthentication user/system/app cancel.
        if matches!(code, -128 | -2 | -4 | -9) {
            return EnclaveError::Cancelled;
        }
        // LAErrorBiometryNotAvailable / NotEnrolled / Lockout.
        if guard == Guard::TouchId && matches!(code, -6 | -7 | -8 | -1000) {
            return EnclaveError::NoTouchId;
        }
        // A wrong application password: CryptoTokenKit authentication failure
        // (-3) or errSecAuthFailed.
        if guard == Guard::Pin && matches!(code, -3 | -25293) {
            return EnclaveError::WrongPin;
        }
        EnclaveError::Failed(format!("{text} ({code})"))
    }
}

unsafe fn dict() -> Cf {
    // SAFETY: creates an empty mutable dictionary with CF retain callbacks.
    unsafe {
        Cf(CFDictionaryCreateMutable(
            ptr::null(),
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        ))
    }
}

unsafe fn data(b: &[u8]) -> Cf {
    // SAFETY: copies `b`.
    unsafe { Cf(CFDataCreate(ptr::null(), b.as_ptr(), b.len() as isize)) }
}

unsafe fn number(n: i32) -> Cf {
    // SAFETY: copies `n` (kCFNumberSInt32Type = 3).
    unsafe { Cf(CFNumberCreate(ptr::null(), 3, (&n as *const i32).cast())) }
}

unsafe fn string(s: &str) -> Cf {
    // SAFETY: copies the UTF-8 bytes.
    unsafe {
        Cf(CFStringCreateWithBytes(
            ptr::null(),
            s.as_ptr(),
            s.len() as isize,
            UTF8,
            0,
        ))
    }
}

unsafe fn cfstr(s: &std::ffi::CStr) -> Cf {
    // SAFETY: copies the bytes.
    unsafe { string(s.to_str().unwrap_or_default()) }
}

/// The bytes of a CFData, borrowed for as long as the object lives.
unsafe fn data_bytes<'a>(d: CFTypeRef) -> &'a [u8] {
    // SAFETY: `d` is a live CFData; pointer and length describe its buffer.
    unsafe {
        let len = CFDataGetLength(d);
        let p = CFDataGetBytePtr(d);
        if p.is_null() || len <= 0 {
            return &[];
        }
        std::slice::from_raw_parts(p, len as usize)
    }
}

/// Overwrite a CFData we hold the only reference to, before it is released (CF
/// frees through its own allocator, which our zeroizing allocator doesn't cover).
fn wipe_data(d: &Cf) {
    // SAFETY: the buffer is `len` bytes owned by the object; nobody else holds it
    // (we created it, or Security returned it to us as a fresh result).
    unsafe {
        let len = CFDataGetLength(d.0);
        let p = CFDataGetBytePtr(d.0) as *mut u8;
        if !p.is_null() {
            for i in 0..len.max(0) as usize {
                std::ptr::write_volatile(p.add(i), 0);
            }
        }
    }
}

unsafe fn cf_string(s: CFTypeRef) -> String {
    if s.is_null() {
        return String::new();
    }
    let mut buf = [0u8; 512];
    // SAFETY: `s` is a live CFString; the buffer is large enough for the call's limit.
    unsafe {
        if CFStringGetCString(s, buf.as_mut_ptr().cast(), buf.len() as isize, UTF8) == 0 {
            return String::new();
        }
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

#[repr(C)]
struct CallBacks {
    _private: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CallBacks;
    static kCFTypeDictionaryValueCallBacks: CallBacks;
    static kCFBooleanFalse: CFTypeRef;
    fn CFRelease(cf: CFTypeRef);
    fn CFDictionaryCreateMutable(a: CFTypeRef, cap: isize, k: *const CallBacks, v: *const CallBacks) -> CFTypeRef;
    fn CFDictionarySetValue(d: CFTypeRef, k: CFTypeRef, v: CFTypeRef);
    fn CFDictionaryGetValue(d: CFTypeRef, k: CFTypeRef) -> CFTypeRef;
    fn CFDataCreate(a: CFTypeRef, b: *const u8, len: isize) -> CFTypeRef;
    fn CFDataGetLength(d: CFTypeRef) -> isize;
    fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
    fn CFNumberCreate(a: CFTypeRef, kind: isize, v: *const c_void) -> CFTypeRef;
    fn CFStringCreateWithBytes(a: CFTypeRef, b: *const u8, len: isize, enc: u32, bom: u8) -> CFTypeRef;
    fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, len: isize, enc: u32) -> u8;
    fn CFErrorGetCode(e: CFTypeRef) -> isize;
    fn CFErrorCopyDescription(e: CFTypeRef) -> CFTypeRef;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrKeyType: CFTypeRef;
    static kSecAttrKeyTypeECSECPrimeRandom: CFTypeRef;
    static kSecAttrKeySizeInBits: CFTypeRef;
    static kSecAttrKeyClass: CFTypeRef;
    static kSecAttrKeyClassPrivate: CFTypeRef;
    static kSecAttrKeyClassPublic: CFTypeRef;
    static kSecAttrTokenID: CFTypeRef;
    static kSecAttrTokenIDSecureEnclave: CFTypeRef;
    static kSecAttrIsPermanent: CFTypeRef;
    static kSecAttrAccessControl: CFTypeRef;
    static kSecPrivateKeyAttrs: CFTypeRef;
    static kSecUseAuthenticationContext: CFTypeRef;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFTypeRef;
    static kSecKeyAlgorithmECDHKeyExchangeStandard: CFTypeRef;
    fn SecAccessControlCreateWithFlags(a: CFTypeRef, prot: CFTypeRef, flags: usize, err: *mut CFErrorRef) -> CFTypeRef;
    fn SecKeyCreateRandomKey(attrs: CFTypeRef, err: *mut CFErrorRef) -> CFTypeRef;
    fn SecKeyCreateWithData(data: CFTypeRef, attrs: CFTypeRef, err: *mut CFErrorRef) -> CFTypeRef;
    fn SecKeyCopyAttributes(key: CFTypeRef) -> CFTypeRef;
    fn SecKeyCopyPublicKey(key: CFTypeRef) -> CFTypeRef;
    fn SecKeyCopyExternalRepresentation(key: CFTypeRef, err: *mut CFErrorRef) -> CFTypeRef;
    fn SecKeyCopyKeyExchangeResult(
        key: CFTypeRef,
        alg: CFTypeRef,
        public: CFTypeRef,
        params: CFTypeRef,
        err: *mut CFErrorRef,
    ) -> CFTypeRef;
}

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real Enclave, where there is one (not in CI's virtual Macs): a PIN key
    /// gives the same secret back for the right PIN only, and keeps working after
    /// wrong ones. Touch ID needs a finger and is checked by hand.
    #[test]
    fn a_pin_key_opens_with_its_pin_only() {
        if !available() {
            eprintln!("no Secure Enclave here; skipped");
            return;
        }
        let c = create(Guard::Pin, Some(b"pin-123456")).unwrap();
        assert_eq!(c.peer.len(), 65);
        assert!(!c.blob.is_empty());
        let again = open(&c.blob, &c.peer, Guard::Pin, Some(b"pin-123456"), "test").unwrap();
        assert_eq!(*again, *c.secret);
        assert!(matches!(
            open(&c.blob, &c.peer, Guard::Pin, Some(b"pin-000000"), "test"),
            Err(EnclaveError::WrongPin)
        ));
        let mut other = c.blob.clone();
        let mid = other.len() / 2;
        other[mid] ^= 1;
        assert!(open(&other, &c.peer, Guard::Pin, Some(b"pin-123456"), "test").is_err());
        assert_eq!(
            *open(&c.blob, &c.peer, Guard::Pin, Some(b"pin-123456"), "test").unwrap(),
            *c.secret
        );
    }

    /// A device key: sealing needs only its public half, opening needs the Enclave,
    /// with no prompt.
    #[test]
    fn a_device_key_opens_what_was_agreed_with_its_public_half() {
        if !available() {
            eprintln!("no Secure Enclave here; skipped");
            return;
        }
        let c = create(Guard::Device, None).unwrap();
        let public = public_key(&c.blob).unwrap();
        let (peer, secret) = agree_with(&public).unwrap();
        assert_eq!(*open(&c.blob, &peer, Guard::Device, None, "").unwrap(), *secret);
        let other = create(Guard::Device, None).unwrap();
        assert_ne!(*open(&other.blob, &peer, Guard::Device, None, "").unwrap(), *secret);
    }
}
