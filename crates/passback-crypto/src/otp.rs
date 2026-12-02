//! One-time codes: HOTP (RFC 4226), TOTP (RFC 6238) and Steam Guard codes.
//!
//! These are interoperability formats fixed by the sites that issue the seeds, so
//! they use the standard constructions (plain HMAC, no domain label).

use hmac::{Hmac, KeyInit, Mac};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

/// HMAC hash used by an OTP seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1 (the default almost everywhere).
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// Name as written in `otpauth://` URIs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }
}

/// Fewest and most decimal digits accepted for a code.
pub const DIGITS: std::ops::RangeInclusive<u32> = 6..=8;

/// Characters of a Steam Guard code.
const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

/// Length of a Steam Guard code.
pub const STEAM_DIGITS: usize = 5;

/// RFC 4226 dynamic truncation of `HMAC(key, msg)`. The MAC states are wiped on
/// drop (`zeroize` features) and the full MAC output here; temporaries inside the
/// HMAC key setup itself are not reachable from this code.
fn hmac_truncated(alg: Algorithm, key: &[u8], msg: &[u8]) -> u32 {
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail.
    fn run<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> u32 {
        let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
        m.update(msg);
        let mut mac = m.finalize().into_bytes();
        let b = mac.as_mut_slice();
        let off = (b[b.len() - 1] & 0x0f) as usize;
        let v = u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) & 0x7fff_ffff;
        b.zeroize();
        v
    }
    match alg {
        Algorithm::Sha1 => run::<Hmac<sha1::Sha1>>(key, msg),
        Algorithm::Sha256 => run::<Hmac<sha2::Sha256>>(key, msg),
        Algorithm::Sha512 => run::<Hmac<sha2::Sha512>>(key, msg),
    }
}

/// RFC 4226 dynamic truncation: a 31-bit value from the HMAC of `counter`.
pub fn truncated(alg: Algorithm, key: &[u8], counter: u64) -> u32 {
    hmac_truncated(alg, key, &counter.to_be_bytes())
}

/// A decimal HOTP code with `digits` digits (leading zeros kept).
pub fn hotp(alg: Algorithm, key: &[u8], counter: u64, digits: u32) -> Result<Zeroizing<String>> {
    if !DIGITS.contains(&digits) {
        return Err(Error::Malformed("OTP digits must be 6 to 8"));
    }
    let mut v = truncated(alg, key, counter) % 10u32.pow(digits);
    let mut out = Zeroizing::new(String::with_capacity(digits as usize));
    let mut div = 10u32.pow(digits - 1);
    while div > 0 {
        out.push(char::from(b'0' + (v / div % 10) as u8));
        div /= 10;
    }
    v.zeroize();
    Ok(out)
}

/// A Steam Guard code: SHA-1 HOTP value written in Steam's 26-character alphabet.
pub fn steam(key: &[u8], counter: u64) -> Zeroizing<String> {
    let mut v = truncated(Algorithm::Sha1, key, counter);
    let mut out = Zeroizing::new(String::with_capacity(STEAM_DIGITS));
    for _ in 0..STEAM_DIGITS {
        out.push(char::from(STEAM_ALPHABET[(v % 26) as usize]));
        v /= 26;
    }
    v.zeroize();
    out
}

/// The TOTP counter for `unix_secs` (T0 = 0) and the seconds left in its period.
/// `period` must be at least 1.
pub fn totp_counter(unix_secs: u64, period: u64) -> (u64, u64) {
    let period = period.max(1);
    (unix_secs / period, period - unix_secs % period)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY20: &[u8] = b"12345678901234567890";
    const KEY32: &[u8] = b"12345678901234567890123456789012";
    const KEY64: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn hotp_matches_rfc4226_appendix_d() {
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
        ];
        for (c, w) in want.iter().enumerate() {
            assert_eq!(
                hotp(Algorithm::Sha1, KEY20, c as u64, 6).unwrap().as_str(),
                *w,
                "count {c}"
            );
        }
    }

    #[test]
    fn totp_matches_rfc6238_appendix_b() {
        let rows: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in rows {
            let (c, _) = totp_counter(*t, 30);
            assert_eq!(hotp(Algorithm::Sha1, KEY20, c, 8).unwrap().as_str(), *s1, "{t}");
            assert_eq!(hotp(Algorithm::Sha256, KEY32, c, 8).unwrap().as_str(), *s256, "{t}");
            assert_eq!(hotp(Algorithm::Sha512, KEY64, c, 8).unwrap().as_str(), *s512, "{t}");
        }
    }

    #[test]
    fn digits_outside_6_to_8_are_refused() {
        for d in [0, 5, 9, 10, 11] {
            assert!(hotp(Algorithm::Sha1, KEY20, 0, d).is_err(), "{d}");
        }
    }

    #[test]
    fn steam_codes_use_the_steam_alphabet_from_the_truncated_value() {
        // RFC 4226 gives the count-0 truncated value 1284755224; the code was computed
        // from it independently (Python hmac, least significant base-26 digit first).
        assert_eq!(truncated(Algorithm::Sha1, KEY20, 0), 1_284_755_224);
        assert_eq!(steam(KEY20, 0).as_str(), "GG5F5");
    }

    #[test]
    fn seconds_left_counts_down_to_the_period_boundary() {
        assert_eq!(totp_counter(0, 30), (0, 30));
        assert_eq!(totp_counter(29, 30), (0, 1));
        assert_eq!(totp_counter(30, 30), (1, 30));
        assert_eq!(totp_counter(5, 0), (5, 1));
    }
}
