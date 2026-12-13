//! One-time code seeds as stored in `totp` fields: `otpauth://` URIs (TOTP, HOTP,
//! Steam) or a bare base32 secret.
//!
//! The value is untrusted (typed, pasted, imported or written by another client),
//! so parsing is bounded and never echoes the input: the secret is in it.

use std::fmt;

use passback_crypto::otp::{self, Algorithm};
use zeroize::Zeroizing;

/// Longest accepted seed text.
pub const MAX_URI: usize = 4096;

/// Longest accepted secret, in bytes after base32 decoding.
pub const MAX_SECRET: usize = 1024;

/// Longest accepted TOTP period (one day).
pub const MAX_PERIOD: u64 = 86_400;

/// Why a seed was refused. Never quotes the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid one-time password seed: {0}")]
pub struct OtpError(pub &'static str);

/// What kind of code a seed produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpKind {
    /// Time-based (RFC 6238), with its period in seconds.
    Totp {
        /// Period in seconds.
        period: u64,
    },
    /// Counter-based (RFC 4226), with the counter of the next code.
    Hotp {
        /// Counter of the next code.
        counter: u64,
    },
    /// Steam Guard: time-based, 30 s, SHA-1, 5 characters.
    Steam,
}

/// A parsed seed.
pub struct Otp {
    /// Kind of code.
    pub kind: OtpKind,
    /// HMAC algorithm.
    pub algorithm: Algorithm,
    /// Decimal digits (ignored for Steam).
    pub digits: u32,
    /// Issuer, if given.
    pub issuer: Option<String>,
    secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Otp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Otp")
            .field("kind", &self.kind)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("issuer", &self.issuer)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// A code and, for time-based codes, the seconds it stays valid.
pub struct Code {
    /// The code.
    pub code: Zeroizing<String>,
    /// Seconds until it changes (time-based codes only).
    pub remaining: Option<u64>,
}

/// RFC 4648 base32, case-insensitive; spaces, dashes and `=` padding are ignored
/// (seeds are often shown in groups). The last character must end on a whole byte
/// with zero filler bits, as an encoder writes it: a stray or mistyped final
/// character is refused, never silently dropped.
fn base32(s: &str) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8 + 1));
    let (mut acc, mut bits) = (0u64, 0u32);
    let mut padding = false;
    for c in s.bytes() {
        let v = match c {
            b' ' | b'-' => continue,
            b'=' => {
                padding = true;
                continue;
            }
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(OtpError("the secret is not base32")),
        };
        if padding {
            return Err(OtpError("the secret is not base32"));
        }
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Leftover bits: fewer than 5 (a legal length: 0, 2, 4, 5 or 7 characters past a
    // multiple of 8) and all zero.
    let clean = bits < 5 && acc == 0;
    zeroize::Zeroize::zeroize(&mut acc);
    if !clean {
        return Err(OtpError(
            "the secret is not valid base32 (wrong length or last character)",
        ));
    }
    if out.is_empty() {
        return Err(OtpError("the secret is empty"));
    }
    if out.len() > MAX_SECRET {
        return Err(OtpError("the secret is too long"));
    }
    Ok(out)
}

/// Percent-decode a URI component (`+` is a space in query values). Invalid
/// escapes or non-UTF-8 results are refused.
fn unescape(s: &str, plus_is_space: bool) -> Result<Zeroizing<String>, OtpError> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = b.get(i + 1..i + 3).ok_or(OtpError("bad percent escape"))?;
                let hex = std::str::from_utf8(hex).map_err(|_| OtpError("bad percent escape"))?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| OtpError("bad percent escape"))?);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    let text = std::str::from_utf8(&out).map_err(|_| OtpError("not UTF-8"))?;
    let mut s = Zeroizing::new(String::with_capacity(text.len()));
    s.push_str(text);
    Ok(s)
}

fn number(v: &str, what: &'static str) -> Result<u64, OtpError> {
    if v.is_empty() || v.len() > 20 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return Err(OtpError(what));
    }
    v.parse().map_err(|_| OtpError(what))
}

impl Otp {
    /// Parse a seed: `otpauth://totp/…`, `otpauth://hotp/…`, `otpauth://steam/…`,
    /// `steam://SECRET`, or a bare base32 secret (TOTP, SHA-1, 6 digits, 30 s).
    pub fn parse(text: &str) -> Result<Self, OtpError> {
        let text = text.trim();
        if text.len() > MAX_URI {
            return Err(OtpError("too long"));
        }
        if text.chars().any(char::is_control) {
            return Err(OtpError("control characters"));
        }
        let lower = |n: usize| text.get(..n).map(str::to_ascii_lowercase);
        if lower(8).as_deref() == Some("steam://") {
            return Ok(Self::steam(base32(&text[8..])?, None));
        }
        if lower(10).as_deref() != Some("otpauth://") {
            if text.contains(':') || text.contains('/') || text.contains('?') {
                return Err(OtpError("expected an otpauth:// URI or a base32 secret"));
            }
            return Ok(Self {
                kind: OtpKind::Totp { period: 30 },
                algorithm: Algorithm::Sha1,
                digits: 6,
                issuer: None,
                secret: base32(text)?,
            });
        }
        let rest = &text[10..];
        let (kind, rest) = rest.split_once('/').ok_or(OtpError("missing label"))?;
        let (label, query) = rest.split_once('?').ok_or(OtpError("missing parameters"))?;
        if label.contains('#') {
            return Err(OtpError("bad label"));
        }
        let label = unescape(label, false)?;
        let query = query.split_once('#').map_or(query, |(q, _)| q);

        let (mut secret, mut issuer, mut algorithm, mut digits, mut period, mut counter, mut encoder) =
            (None, None, None, None, None, None, None);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = unescape(k, true)?.to_ascii_lowercase();
            let v = unescape(v, true)?;
            let slot = match k.as_str() {
                "secret" => {
                    let new = base32(&v)?;
                    if secret.replace(new).is_some() {
                        return Err(OtpError("duplicate parameter"));
                    }
                    continue;
                }
                "issuer" => &mut issuer,
                "algorithm" => &mut algorithm,
                "digits" => &mut digits,
                "period" => &mut period,
                "counter" => &mut counter,
                "encoder" => &mut encoder,
                // Other parameters (image, lock...) are allowed and kept in the stored text.
                _ => continue,
            };
            if slot.replace(v.to_string()).is_some() {
                return Err(OtpError("duplicate parameter"));
            }
        }
        let secret = secret.ok_or(OtpError("missing secret"))?;
        // The issuer parameter wins; else the label's "Issuer:" prefix.
        let issuer = issuer.or_else(|| label.split_once(':').map(|(i, _)| i.trim().to_owned()));
        let issuer = issuer.filter(|i| !i.is_empty());

        let kind = kind.to_ascii_lowercase();
        let steam = kind == "steam" || encoder.as_deref().is_some_and(|e| e.eq_ignore_ascii_case("steam"));
        if steam {
            if kind == "hotp" {
                return Err(OtpError("Steam codes are time-based"));
            }
            return Ok(Self::steam(secret, issuer));
        }
        let algorithm = match algorithm.as_deref().map(str::to_ascii_uppercase).as_deref() {
            None | Some("SHA1") => Algorithm::Sha1,
            Some("SHA256") => Algorithm::Sha256,
            Some("SHA512") => Algorithm::Sha512,
            Some(_) => return Err(OtpError("unsupported algorithm")),
        };
        let digits = match digits {
            None => 6,
            Some(d) => number(&d, "bad digits")?,
        };
        if digits > 8 || !otp::DIGITS.contains(&(digits as u32)) {
            return Err(OtpError("digits must be 6 to 8"));
        }
        let kind = match kind.as_str() {
            "totp" => {
                if counter.is_some() {
                    return Err(OtpError("counter is for hotp"));
                }
                let period = match period {
                    None => 30,
                    Some(p) => number(&p, "bad period")?,
                };
                if !(1..=MAX_PERIOD).contains(&period) {
                    return Err(OtpError("period must be 1 to 86400 seconds"));
                }
                OtpKind::Totp { period }
            }
            "hotp" => {
                if period.is_some() {
                    return Err(OtpError("period is for totp"));
                }
                let digits = counter.as_deref().ok_or(OtpError("hotp needs a counter"))?;
                // Room for the counter to grow to 20 digits when it is advanced, so an
                // accepted seed can always be rewritten (and the result accepted too).
                if text.len() - digits.len() + 20 > MAX_URI {
                    return Err(OtpError("too long"));
                }
                OtpKind::Hotp {
                    counter: number(digits, "bad counter")?,
                }
            }
            _ => return Err(OtpError("unknown type (totp, hotp or steam)")),
        };
        Ok(Self {
            kind,
            algorithm,
            digits: digits as u32,
            issuer,
            secret,
        })
    }

    fn steam(secret: Zeroizing<Vec<u8>>, issuer: Option<String>) -> Self {
        Self {
            kind: OtpKind::Steam,
            algorithm: Algorithm::Sha1,
            digits: otp::STEAM_DIGITS as u32,
            issuer,
            secret,
        }
    }

    /// The current code. For HOTP this is the code for the stored counter; the
    /// caller must then store [`with_counter`] with the counter advanced.
    pub fn code(&self, unix_secs: u64) -> Code {
        match self.kind {
            OtpKind::Totp { period } => {
                let (c, left) = otp::totp_counter(unix_secs, period);
                Code {
                    code: otp::hotp(self.algorithm, &self.secret, c, self.digits).expect("digits checked at parse"),
                    remaining: Some(left),
                }
            }
            OtpKind::Hotp { counter } => Code {
                code: otp::hotp(self.algorithm, &self.secret, counter, self.digits).expect("digits checked at parse"),
                remaining: None,
            },
            OtpKind::Steam => {
                let (c, left) = otp::totp_counter(unix_secs, 30);
                Code {
                    code: otp::steam(&self.secret, c),
                    remaining: Some(left),
                }
            }
        }
    }

    /// True if `other` produces the same codes apart from the HOTP counter: same
    /// secret, algorithm, digits and kind of code.
    pub fn same_seed(&self, other: &Otp) -> bool {
        use subtle::ConstantTimeEq;
        let kind = |k: OtpKind| match k {
            OtpKind::Hotp { .. } => OtpKind::Hotp { counter: 0 },
            k => k,
        };
        bool::from(self.secret.as_slice().ct_eq(other.secret.as_slice()))
            && self.algorithm == other.algorithm
            && self.digits == other.digits
            && kind(self.kind) == kind(other.kind)
    }

    /// Identifies the seed (secret, algorithm, digits) without revealing it; equal
    /// for seeds [`Otp::same_seed`] calls the same. Stored only inside the vault.
    pub(crate) fn fingerprint(&self) -> String {
        let alg = match self.algorithm {
            Algorithm::Sha1 => 1u8,
            Algorithm::Sha256 => 2,
            Algorithm::Sha512 => 3,
        };
        let kind = match self.kind {
            OtpKind::Totp { .. } => 1u8,
            OtpKind::Hotp { .. } => 2,
            OtpKind::Steam => 3,
        };
        let digits = self.digits.to_be_bytes();
        let h = passback_crypto::hash::sha256_labeled(
            "passback/v1/hotp-seed",
            &[&[kind, alg], &digits, self.secret.as_slice()],
        );
        hex::encode(h)
    }

    /// The seed as one `otpauth://` URI (what KeePass and KeePassXC store): a Steam
    /// seed as TOTP with `encoder=steam`, which [`Otp::parse`] reads back as Steam.
    pub fn to_otpauth(&self) -> Zeroizing<String> {
        const ABC: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut b32 = Zeroizing::new(String::with_capacity(self.secret.len().div_ceil(5) * 8));
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in self.secret.iter() {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                b32.push(ABC[((acc >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            b32.push(ABC[((acc << (5 - bits)) & 31) as usize] as char);
        }
        let alg = match self.algorithm {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        };
        let mut out = Zeroizing::new(String::with_capacity(b32.len() + 96));
        match self.kind {
            OtpKind::Totp { period } => {
                out.push_str("otpauth://totp/Passback?secret=");
                out.push_str(&b32);
                out.push_str(&format!("&algorithm={alg}&digits={}&period={period}", self.digits));
            }
            OtpKind::Hotp { counter } => {
                out.push_str("otpauth://hotp/Passback?secret=");
                out.push_str(&b32);
                out.push_str(&format!("&algorithm={alg}&digits={}&counter={counter}", self.digits));
            }
            OtpKind::Steam => {
                out.push_str("otpauth://totp/Steam?secret=");
                out.push_str(&b32);
                out.push_str("&encoder=steam");
            }
        }
        out
    }

    /// Name of the kind, for output.
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            OtpKind::Totp { .. } => "totp",
            OtpKind::Hotp { .. } => "hotp",
            OtpKind::Steam => "steam",
        }
    }
}

fn hotp_of(value: &str) -> Option<(Otp, u64)> {
    // Only otpauth URIs can be HOTP; skip parsing every other field value.
    if !value
        .trim_start()
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
    {
        return None;
    }
    let o = Otp::parse(value).ok()?;
    match o.kind {
        OtpKind::Hotp { counter } => Some((o, counter)),
        _ => None,
    }
}

/// True if any field of `item` holds an HOTP seed.
pub fn has_hotp(item: &crate::item::Item) -> bool {
    item.fields.iter().any(|f| hotp_of(&f.value).is_some())
}

/// The highest counter stored for `otp`'s seed in any field of `items`.
/// The highest HOTP counter stored per seed (by [`Otp::fingerprint`]) in `items`:
/// one pass, so many items can be raised against it without re-reading them all.
pub(crate) fn seed_counters<'a>(
    items: impl IntoIterator<Item = &'a crate::item::Item>,
) -> std::collections::HashMap<String, u64> {
    let mut out = std::collections::HashMap::new();
    for (o, c) in items
        .into_iter()
        .flat_map(|i| i.fields.iter())
        .filter_map(|g| hotp_of(&g.value))
    {
        let slot = out.entry(o.fingerprint()).or_insert(c);
        *slot = (*slot).max(c);
    }
    out
}

pub(crate) fn highest_counter<'a>(otp: &Otp, items: impl IntoIterator<Item = &'a crate::item::Item>) -> Option<u64> {
    items
        .into_iter()
        .flat_map(|i| i.fields.iter())
        .filter_map(|g| hotp_of(&g.value))
        .filter(|(o, _)| o.same_seed(otp))
        .map(|(_, c)| c)
        .max()
}

/// Raise every HOTP counter in `item` to the highest counter stored for the same seed
/// in `seen` (other items and versions), in another field of `item`, or given by
/// `floor` (counters already used), so restoring or re-entering an old version, or a
/// seed kept twice, never shows a code for a counter already used.
pub fn raise_hotp_counters(
    item: &mut crate::item::Item,
    seen: &[crate::item::Item],
    floor: &dyn Fn(&Otp) -> Option<u64>,
) -> Result<(), OtpError> {
    // Highest counter per seed in `seen` and in this item, indexed once: linear in
    // the fields however many hold a seed.
    let index = seed_counters(seen.iter().chain([&*item]));
    for f in &mut item.fields {
        let Some((otp, counter)) = hotp_of(&f.value) else {
            continue;
        };
        if let Some(h) = index.get(&otp.fingerprint()).copied().max(floor(&otp))
            && h > counter
        {
            f.value = with_counter(&f.value, h)?;
        }
    }
    Ok(())
}

/// The HOTP seed in `value` with its counter set to `counter` (for the code to show).
pub(crate) fn hotp_at(value: &str, counter: u64) -> Result<Otp, OtpError> {
    Otp::parse(&with_counter(value, counter)?)
}

pub(crate) fn parse_hotp(value: &str) -> Option<(Otp, u64)> {
    hotp_of(value)
}

/// `uri` (a valid `otpauth://hotp/` URI) with its counter parameter set to `counter`.
/// Everything else is kept byte for byte, so parameters this build doesn't know
/// survive. The result is parsed again before it is returned.
pub fn with_counter(uri: &str, counter: u64) -> Result<Zeroizing<String>, OtpError> {
    let uri = uri.trim();
    let (head, query) = uri.split_once('?').ok_or(OtpError("missing parameters"))?;
    let (query, frag) = match query.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query, None),
    };
    let mut out = Zeroizing::new(String::with_capacity(uri.len() + 20));
    out.push_str(head);
    out.push('?');
    let mut first = true;
    for pair in query.split('&') {
        if !first {
            out.push('&');
        }
        first = false;
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if unescape(key, true)?.eq_ignore_ascii_case("counter") {
            out.push_str("counter=");
            out.push_str(&counter.to_string());
        } else {
            out.push_str(pair);
        }
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    match Otp::parse(&out)?.kind {
        OtpKind::Hotp { counter: c } if c == counter => Ok(out),
        _ => Err(OtpError("not an hotp URI")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4226/6238 test key "12345678901234567890" in base32.
    const RFC_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn code(s: &str, t: u64) -> String {
        Otp::parse(s).unwrap().code(t).code.to_string()
    }

    #[test]
    fn uris_and_bare_secrets_give_the_rfc_codes() {
        // RFC 6238 T=59 (8 digits) and RFC 4226 count 0 (6 digits).
        assert_eq!(
            code(&format!("otpauth://totp/x?secret={RFC_B32}&digits=8"), 59),
            "94287082"
        );
        assert_eq!(
            code(&format!("OTPAUTH://TOTP/x?SECRET={RFC_B32}&Digits=8"), 59),
            "94287082"
        );
        assert_eq!(code(&RFC_B32.to_lowercase(), 59), "287082");
        assert_eq!(code("GEZD GNBV-GY3T QOJQ GEZD GNBV GY3T QOJQ====", 59), "287082");
        assert_eq!(
            code(&format!("otpauth://hotp/x?secret={RFC_B32}&counter=1"), 0),
            "287082"
        );
        // A 60 s period moves to the next counter later.
        let o = Otp::parse(&format!("otpauth://totp/x?secret={RFC_B32}&period=60")).unwrap();
        assert_eq!(o.code(59).remaining, Some(1));
        assert_eq!(o.code(0).code.as_str(), code(RFC_B32, 0));
    }

    #[test]
    fn sha256_and_sha512_seeds_use_their_rfc_keys() {
        // "12345678901234567890123456789012" and the 64-byte key, base32.
        let k32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let k64 =
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        assert_eq!(
            code(&format!("otpauth://totp/x?secret={k32}&algorithm=SHA256&digits=8"), 59),
            "46119246"
        );
        assert_eq!(
            code(&format!("otpauth://totp/x?secret={k64}&algorithm=sha512&digits=8"), 59),
            "90693936"
        );
    }

    #[test]
    fn steam_seeds_are_recognized_in_every_spelling() {
        for s in [
            format!("steam://{RFC_B32}"),
            format!("otpauth://steam/Steam:me?secret={RFC_B32}"),
            format!("otpauth://totp/Steam:me?secret={RFC_B32}&encoder=steam&digits=5"),
        ] {
            let o = Otp::parse(&s).unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(o.kind, OtpKind::Steam);
            // T = 0..29 is counter 0 (RFC count-0 value, Steam alphabet).
            assert_eq!(o.code(0).code.as_str(), "GG5F5");
        }
    }

    #[test]
    fn issuer_comes_from_the_parameter_then_the_label() {
        let o = Otp::parse(&format!("otpauth://totp/Ex%20Co:me%40x.example?secret={RFC_B32}")).unwrap();
        assert_eq!(o.issuer.as_deref(), Some("Ex Co"));
        let o = Otp::parse(&format!("otpauth://totp/A:me?secret={RFC_B32}&issuer=B+C")).unwrap();
        assert_eq!(o.issuer.as_deref(), Some("B C"));
    }

    #[test]
    fn malformed_seeds_are_refused_without_quoting_them() {
        let canary = "PBCANARYAAAAAAAA";
        let long = format!("otpauth://totp/x?secret={}", "A".repeat(MAX_URI));
        let bad = [
            String::new(),
            "   ".into(),
            "not base32!".into(),
            "https://example.com/?secret=AAAA".into(),
            format!("otpauth://totp/x?issuer=a&secret={canary}1"),
            format!("otpauth://totp/x?secret={canary}&secret={canary}"),
            format!("otpauth://totp/x?secret={canary}&digits=6&digits=8"),
            format!("otpauth://totp/x?secret={canary}&digits=5"),
            format!("otpauth://totp/x?secret={canary}&digits=9"),
            format!("otpauth://totp/x?secret={canary}&digits=+6"),
            format!("otpauth://totp/x?secret={canary}&period=0"),
            format!("otpauth://totp/x?secret={canary}&period=86401"),
            format!("otpauth://totp/x?secret={canary}&period=99999999999999999999999"),
            format!("otpauth://totp/x?secret={canary}&algorithm=MD5"),
            format!("otpauth://totp/x?secret={canary}&counter=1"),
            format!("otpauth://hotp/x?secret={canary}"),
            format!("otpauth://hotp/x?secret={canary}&counter=1&period=30"),
            format!("otpauth://hotp/x?secret={canary}&counter=1&encoder=steam"),
            format!("otpauth://xotp/x?secret={canary}"),
            format!("otpauth://totp/x?secret={canary}%zz"),
            format!("otpauth://totp/x?secret={canary}=A"),
            format!("otpauth://totp?secret={canary}"),
            "otpauth://totp/x".into(),
            format!("otpauth://totp/x?secret={canary}\u{1b}"),
            "otpauth://totp/x?secret=".into(),
            long,
        ];
        for b in &bad {
            let e = Otp::parse(b).expect_err(b).to_string();
            assert!(!e.contains(canary) && !e.contains("PBCANARY"), "{e}");
        }
    }

    #[test]
    fn a_stray_or_mistyped_last_base32_character_is_refused() {
        // The RFC seed plus one more character: 5 bits that would be dropped.
        assert!(Otp::parse(&format!("{RFC_B32}A")).is_err());
        // Lengths that can't end on a byte boundary (1, 3, 6 past a multiple of 8).
        for bad in ["GEZDGNBVG", "GEZDGNBVGEZ", "GEZDGNBVGEZDGN"] {
            assert!(Otp::parse(bad).is_err(), "{bad}");
        }
        // Legal lengths, but nonzero filler bits in the last character.
        for bad in ["GF", "GEZB", "GEZDH", "GEZDGNB"] {
            assert!(Otp::parse(bad).is_err(), "{bad}");
        }
        // The same lengths with zero filler bits are fine, padded or not.
        for ok in ["GE", "GEZA", "GEZDG", "GEZDGNA", "GE======", "GEZDGNA="] {
            assert!(Otp::parse(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn every_accepted_hotp_seed_can_have_its_counter_advanced() {
        let base = format!("otpauth://hotp/x?secret={RFC_B32}&counter=9&pad=");
        let fill = |n: usize| format!("{base}{}", "a".repeat(n - base.len()));
        // Longest accepted (one counter digit): advancing to a 20-digit counter fits
        // exactly, and the result is accepted and advances again.
        let longest = fill(MAX_URI - 19);
        let o = Otp::parse(&longest).unwrap();
        let big = with_counter(&longest, u64::MAX - 1).unwrap();
        assert_eq!(big.len(), MAX_URI);
        assert!(o.same_seed(&Otp::parse(&big).unwrap()));
        assert!(with_counter(&big, u64::MAX).is_ok());
        assert!(Otp::parse(&fill(MAX_URI - 18)).is_err());
        // TOTP seeds keep the full length.
        let totp = format!("otpauth://totp/x?secret={RFC_B32}&pad=");
        assert!(Otp::parse(&format!("{totp}{}", "a".repeat(MAX_URI - totp.len()))).is_ok());
    }

    #[test]
    fn counters_are_rewritten_in_place_and_other_parameters_kept() {
        let uri = format!("otpauth://hotp/A%3Ab?image=x%26y&counter=7&secret={RFC_B32}&lock=1#frag");
        let next = with_counter(&uri, 8).unwrap();
        assert_eq!(
            next.as_str(),
            format!("otpauth://hotp/A%3Ab?image=x%26y&counter=8&secret={RFC_B32}&lock=1#frag")
        );
        assert_eq!(Otp::parse(&next).unwrap().kind, OtpKind::Hotp { counter: 8 });
        assert!(with_counter(&format!("otpauth://totp/x?secret={RFC_B32}"), 1).is_err());
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let o = Otp::parse(RFC_B32).unwrap();
        let d = format!("{o:?}");
        assert!(
            d.contains("<redacted>") && !d.contains("49, 50") && !d.contains("12345"),
            "{d}"
        );
    }
}
