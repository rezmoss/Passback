//! Password, passphrase and username generators.
//!
//! Randomness comes from the OS CSPRNG only. Every choice is uniform: indices use
//! rejection sampling (no modulo bias), and a password with minimum counts per
//! character class is drawn uniformly from all strings that meet them (whole
//! candidates are redrawn until one does), so the reported entropy is exact.

use std::sync::OnceLock;

use zeroize::Zeroizing;

/// Shortest and longest generated password.
pub const PASSWORD_LENGTH: std::ops::RangeInclusive<usize> = 4..=1024;
/// Fewest and most passphrase words.
pub const PASSPHRASE_WORDS: std::ops::RangeInclusive<usize> = 3..=64;
/// Fewest and most words in a word-based username.
pub const USERNAME_WORDS: std::ops::RangeInclusive<usize> = 1..=8;
/// Shortest and longest random-character username.
pub const USERNAME_LENGTH: std::ops::RangeInclusive<usize> = 4..=64;
/// Longest separator.
pub const MAX_SEPARATOR: usize = 16;

/// Characters that are easy to confuse with each other when read or typed.
pub const AMBIGUOUS: &str = "Il1|O0";
/// Lowercase letters.
pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
/// Uppercase letters.
pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Digits.
pub const DIGITS: &str = "0123456789";
/// Printable ASCII punctuation.
pub const SYMBOLS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// Smallest accepted chance that a random candidate meets the per-class minimums.
/// Below it the settings leave too little freedom (and generation would be slow).
const MIN_ACCEPTANCE: f64 = 1e-4;

/// Why nothing was generated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenError {
    /// The settings can't produce a value.
    #[error("{0}")]
    Invalid(String),
    /// The system random generator failed.
    #[error("random generator failure")]
    Rng,
}

fn invalid(s: impl Into<String>) -> GenError {
    GenError::Invalid(s.into())
}

/// A source of random bytes. [`OsRng`] in production; tests inject a seeded one.
pub trait Source {
    /// Fill `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError>;
}

/// The operating system's CSPRNG.
pub struct OsRng;

impl Source for OsRng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError> {
        passback_crypto::rand::fill(buf).map_err(|_| GenError::Rng)
    }
}

/// Uniform indices from a byte source, buffered. The buffer decides secret
/// characters, so it is wiped on drop.
struct Picker<'a, S: Source + ?Sized> {
    src: &'a mut S,
    buf: Zeroizing<[u8; 256]>,
    pos: usize,
}

impl<'a, S: Source + ?Sized> Picker<'a, S> {
    fn new(src: &'a mut S) -> Self {
        Self {
            src,
            buf: Zeroizing::new([0; 256]),
            pos: 256,
        }
    }

    fn next_u32(&mut self) -> Result<u32, GenError> {
        if self.pos + 4 > self.buf.len() {
            self.src.fill(&mut self.buf[..])?;
            self.pos = 0;
        }
        let b = &self.buf[self.pos..self.pos + 4];
        self.pos += 4;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Uniform in `0..n` (`n` >= 1): values from the incomplete top block of the
    /// u32 range are drawn again, so no residue is favored.
    fn below(&mut self, n: usize) -> Result<usize, GenError> {
        let n = u64::try_from(n)
            .ok()
            .filter(|&n| (1..=1 << 32).contains(&n))
            .expect("1..=2^32");
        let limit = (1u64 << 32) / n * n;
        loop {
            let x = u64::from(self.next_u32()?);
            if x < limit {
                return Ok((x % n) as usize);
            }
        }
    }
}

/// A generated value and the exact entropy of the process that made it.
pub struct Generated {
    /// The value.
    pub value: Zeroizing<String>,
    /// Bits of entropy: log2 of the number of equally likely outputs.
    pub entropy_bits: f64,
}

/// One character class and how many of its characters a password must have.
#[derive(Clone, Debug, PartialEq)]
pub struct CharClass {
    /// Name, for messages.
    pub name: &'static str,
    /// Its characters (unique, and in no other class).
    pub chars: Vec<char>,
    /// Required count.
    pub min: usize,
}

/// Password generator settings.
#[derive(Clone, Debug, PartialEq)]
pub struct PasswordSpec {
    length: usize,
    classes: Vec<CharClass>,
}

/// Which built-in classes to use: `None` leaves a class out, `Some(n)` requires at
/// least `n` of its characters.
#[derive(Clone, Copy, Debug)]
pub struct Classes {
    /// Lowercase letters.
    pub lower: Option<usize>,
    /// Uppercase letters.
    pub upper: Option<usize>,
    /// Digits.
    pub digits: Option<usize>,
    /// Symbols.
    pub symbols: Option<usize>,
}

impl Default for Classes {
    fn default() -> Self {
        Self {
            lower: Some(1),
            upper: Some(1),
            digits: Some(1),
            symbols: Some(1),
        }
    }
}

fn check_set(s: &str, what: &str) -> Result<(), GenError> {
    if s.chars().any(|c| c.is_control()) {
        return Err(invalid(format!("{what} has control characters")));
    }
    Ok(())
}

impl PasswordSpec {
    /// Built-in classes, minus `AMBIGUOUS` if `avoid_ambiguous`, minus `exclude`.
    pub fn new(length: usize, classes: Classes, avoid_ambiguous: bool, exclude: &str) -> Result<Self, GenError> {
        check_set(exclude, "the excluded set")?;
        let keep = |c: &char| !exclude.contains(*c) && !(avoid_ambiguous && AMBIGUOUS.contains(*c));
        let mut out = Vec::new();
        for (name, set, min) in [
            ("lowercase", LOWER, classes.lower),
            ("uppercase", UPPER, classes.upper),
            ("digits", DIGITS, classes.digits),
            ("symbols", SYMBOLS, classes.symbols),
        ] {
            let Some(min) = min else { continue };
            let chars: Vec<char> = set.chars().filter(keep).collect();
            if chars.is_empty() {
                if min > 0 {
                    return Err(invalid(format!(
                        "every {name} character is excluded, but {min} are required"
                    )));
                }
                continue;
            }
            out.push(CharClass { name, chars, min });
        }
        Self::checked(length, out)
    }

    /// Exactly the characters of `charset` (duplicates ignored), no minimums.
    pub fn custom(length: usize, charset: &str) -> Result<Self, GenError> {
        check_set(charset, "the character set")?;
        let mut chars: Vec<char> = Vec::new();
        for c in charset.chars() {
            if !chars.contains(&c) {
                chars.push(c);
            }
        }
        Self::checked(
            length,
            vec![CharClass {
                name: "custom",
                chars,
                min: 0,
            }],
        )
    }

    fn checked(length: usize, classes: Vec<CharClass>) -> Result<Self, GenError> {
        if !PASSWORD_LENGTH.contains(&length) {
            return Err(invalid(format!(
                "the length must be {} to {}",
                PASSWORD_LENGTH.start(),
                PASSWORD_LENGTH.end()
            )));
        }
        let size: usize = classes.iter().map(|c| c.chars.len()).sum();
        if size < 2 {
            return Err(invalid("at least two different characters are needed"));
        }
        // Checked sum: minimums come from the command line and may be huge.
        let required = classes.iter().try_fold(0usize, |a, c| a.checked_add(c.min));
        match required {
            Some(r) if r <= length => {}
            Some(r) => {
                return Err(invalid(format!(
                    "{r} characters are required, more than the length {length}"
                )));
            }
            None => return Err(invalid("the required counts are larger than the length")),
        }
        let spec = Self { length, classes };
        if spec.acceptance() < MIN_ACCEPTANCE {
            return Err(invalid(
                "the required counts leave too little freedom for this length; lower them or make it longer",
            ));
        }
        Ok(spec)
    }

    /// The length.
    pub fn length(&self) -> usize {
        self.length
    }

    /// The classes in use.
    pub fn classes(&self) -> &[CharClass] {
        &self.classes
    }

    fn alphabet_size(&self) -> usize {
        self.classes.iter().map(|c| c.chars.len()).sum()
    }

    /// Chance that a uniformly random string over all classes' characters meets every
    /// minimum: the sum, over class counts that meet them, of the multinomial
    /// probability. Computed class by class; logarithms keep the binomials in range.
    fn acceptance(&self) -> f64 {
        let n = self.length;
        let total = self.alphabet_size() as f64;
        let mut ln_fact = vec![0.0f64; n + 1];
        for i in 1..=n {
            ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
        }
        // dp[j]: probability mass of filling j positions with the classes so far,
        // each meeting its minimum (always <= 1).
        let mut dp = vec![0.0f64; n + 1];
        dp[0] = 1.0;
        for class in &self.classes {
            let ln_q = (class.chars.len() as f64 / total).ln();
            let mut next = vec![0.0f64; n + 1];
            for (j, &mass) in dp.iter().enumerate() {
                if mass == 0.0 {
                    continue;
                }
                for c in class.min..=n - j {
                    let ln_binom = ln_fact[j + c] - ln_fact[j] - ln_fact[c];
                    next[j + c] += (mass.ln() + ln_binom + c as f64 * ln_q).exp();
                }
            }
            dp = next;
        }
        dp[n].min(1.0)
    }

    /// Exact entropy in bits: log2 of the number of strings that meet the minimums
    /// (every one of them is equally likely).
    pub fn entropy_bits(&self) -> f64 {
        self.length as f64 * (self.alphabet_size() as f64).log2() + self.acceptance().log2()
    }

    /// Generate with `src`.
    pub fn generate(&self, src: &mut (impl Source + ?Sized)) -> Result<Generated, GenError> {
        let alphabet: Vec<(char, usize)> = self
            .classes
            .iter()
            .enumerate()
            .flat_map(|(i, c)| c.chars.iter().map(move |&ch| (ch, i)))
            .collect();
        let mut picker = Picker::new(src);
        let mut value = Zeroizing::new(String::with_capacity(self.length * 4));
        let mut counts = Zeroizing::new(vec![0usize; self.classes.len()]);
        // With acceptance >= MIN_ACCEPTANCE, failing this many times in a row has
        // probability below e^-100: only a broken random source gets here.
        for _ in 0..(100.0 / MIN_ACCEPTANCE) as usize {
            value.clear();
            counts.iter_mut().for_each(|c| *c = 0);
            for _ in 0..self.length {
                let (ch, class) = alphabet[picker.below(alphabet.len())?];
                value.push(ch);
                counts[class] += 1;
            }
            if self.classes.iter().zip(counts.iter()).all(|(c, &n)| n >= c.min) {
                return Ok(Generated {
                    value,
                    entropy_bits: self.entropy_bits(),
                });
            }
        }
        Err(GenError::Rng)
    }
}

impl Default for PasswordSpec {
    /// 20 characters from all four classes, at least one of each.
    fn default() -> Self {
        Self::new(20, Classes::default(), false, "").expect("valid defaults")
    }
}

/// The EFF large wordlist (7776 words, five dice per word), as published.
const EFF_LARGE: &str = include_str!("../data/eff_large_wordlist.txt");

/// Words of the EFF large wordlist, in list order.
pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        EFF_LARGE
            .lines()
            .filter_map(|l| l.split_once('\t').map(|(_, w)| w.trim()))
            .collect()
    })
}

fn check_separator(s: &str) -> Result<(), GenError> {
    if s.len() > MAX_SEPARATOR {
        return Err(invalid(format!("the separator is longer than {MAX_SEPARATOR} bytes")));
    }
    check_set(s, "the separator")
}

/// Passphrase generator settings.
#[derive(Clone, Debug, PartialEq)]
pub struct PassphraseSpec {
    /// Number of words.
    pub words: usize,
    /// Text between words.
    pub separator: String,
    /// Capitalize each word.
    pub capitalize: bool,
    /// Append one random digit to one random word.
    pub number: bool,
}

impl Default for PassphraseSpec {
    /// Six words (about 77.5 bits), separated by `-`.
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".into(),
            capitalize: false,
            number: false,
        }
    }
}

fn push_word(out: &mut String, word: &str, capitalize: bool) {
    let mut chars = word.chars();
    if capitalize && let Some(first) = chars.next() {
        out.extend(first.to_uppercase());
    }
    out.push_str(chars.as_str());
}

impl PassphraseSpec {
    /// Entropy in bits.
    pub fn entropy_bits(&self) -> f64 {
        let per_word = (wordlist().len() as f64).log2();
        let extra = if self.number {
            (10.0 * self.words as f64).log2()
        } else {
            0.0
        };
        self.words as f64 * per_word + extra
    }

    /// Generate with `src`.
    pub fn generate(&self, src: &mut (impl Source + ?Sized)) -> Result<Generated, GenError> {
        if !PASSPHRASE_WORDS.contains(&self.words) {
            return Err(invalid(format!(
                "the word count must be {} to {}",
                PASSPHRASE_WORDS.start(),
                PASSPHRASE_WORDS.end()
            )));
        }
        check_separator(&self.separator)?;
        let list = wordlist();
        let mut p = Picker::new(src);
        let at = if self.number {
            Some((p.below(self.words)?, p.below(10)?))
        } else {
            None
        };
        let mut value = Zeroizing::new(String::with_capacity(self.words * (10 + self.separator.len()) + 1));
        for i in 0..self.words {
            if i > 0 {
                value.push_str(&self.separator);
            }
            push_word(&mut value, list[p.below(list.len())?], self.capitalize);
            if let Some((w, d)) = at
                && w == i
            {
                value.push(char::from(b'0' + d as u8));
            }
        }
        Ok(Generated {
            value,
            entropy_bits: self.entropy_bits(),
        })
    }
}

/// Username generator settings.
#[derive(Clone, Debug, PartialEq)]
pub enum UsernameSpec {
    /// Words from the EFF list, optionally followed by four digits.
    Words {
        /// Number of words.
        words: usize,
        /// Text between words (and before the number).
        separator: String,
        /// Append four random digits.
        number: bool,
    },
    /// A lowercase letter, then lowercase letters and digits.
    Random {
        /// Length.
        length: usize,
    },
}

impl Default for UsernameSpec {
    /// Two words and four digits, separated by `_`.
    fn default() -> Self {
        UsernameSpec::Words {
            words: 2,
            separator: "_".into(),
            number: true,
        }
    }
}

impl UsernameSpec {
    /// Entropy in bits.
    pub fn entropy_bits(&self) -> f64 {
        match self {
            UsernameSpec::Words { words, number, .. } => {
                *words as f64 * (wordlist().len() as f64).log2() + if *number { 10_000f64.log2() } else { 0.0 }
            }
            UsernameSpec::Random { length } => 26f64.log2() + (*length as f64 - 1.0) * 36f64.log2(),
        }
    }

    /// Generate with `src`.
    pub fn generate(&self, src: &mut (impl Source + ?Sized)) -> Result<Generated, GenError> {
        let mut p = Picker::new(src);
        let mut value = Zeroizing::new(String::new());
        match self {
            UsernameSpec::Words {
                words,
                separator,
                number,
            } => {
                if !USERNAME_WORDS.contains(words) {
                    return Err(invalid(format!(
                        "the word count must be {} to {}",
                        USERNAME_WORDS.start(),
                        USERNAME_WORDS.end()
                    )));
                }
                check_separator(separator)?;
                let list = wordlist();
                for i in 0..*words {
                    if i > 0 {
                        value.push_str(separator);
                    }
                    value.push_str(list[p.below(list.len())?]);
                }
                if *number {
                    value.push_str(separator);
                    for _ in 0..4 {
                        value.push(char::from(b'0' + p.below(10)? as u8));
                    }
                }
            }
            UsernameSpec::Random { length } => {
                if !USERNAME_LENGTH.contains(length) {
                    return Err(invalid(format!(
                        "the length must be {} to {}",
                        USERNAME_LENGTH.start(),
                        USERNAME_LENGTH.end()
                    )));
                }
                let rest: Vec<char> = LOWER.chars().chain(DIGITS.chars()).collect();
                value.push(LOWER.as_bytes()[p.below(26)?] as char);
                for _ in 1..*length {
                    value.push(rest[p.below(rest.len())?]);
                }
            }
        }
        Ok(Generated {
            value,
            entropy_bits: self.entropy_bits(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Deterministic source (splitmix64) so statistical assertions never flake.
    struct Seeded(u64);

    impl Source for Seeded {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError> {
            for chunk in buf.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
            }
            Ok(())
        }
    }

    /// Replays fixed u32 values.
    struct Script(Vec<u32>);

    impl Source for Script {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError> {
            for chunk in buf.chunks_mut(4) {
                let v = if self.0.is_empty() { 0 } else { self.0.remove(0) };
                chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
            }
            Ok(())
        }
    }

    struct Broken;

    impl Source for Broken {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), GenError> {
            Err(GenError::Rng)
        }
    }

    #[test]
    fn values_in_the_incomplete_top_block_are_redrawn_not_folded() {
        // n = 3 * 2^30: only 0..n is a complete block; u32::MAX % n would favor
        // small residues if it were kept.
        let n = 3usize << 30;
        let mut s = Script(vec![u32::MAX, (3 << 30) as u32, 5]);
        assert_eq!(Picker::new(&mut s).below(n).unwrap(), 5);
        // A value just below the limit is accepted.
        let mut s = Script(vec![((3u64 << 30) - 1) as u32]);
        assert_eq!(Picker::new(&mut s).below(n).unwrap(), n - 1);
    }

    /// Pearson chi-square statistic against a uniform expectation.
    fn chi2(counts: &[u64]) -> f64 {
        let total: u64 = counts.iter().sum();
        let e = total as f64 / counts.len() as f64;
        counts.iter().map(|&c| (c as f64 - e).powi(2) / e).sum()
    }

    #[test]
    fn every_character_of_the_alphabet_is_equally_likely() {
        let spec = PasswordSpec::new(64, Classes::default(), false, "").unwrap();
        let all: Vec<char> = spec.classes().iter().flat_map(|c| c.chars.clone()).collect();
        let mut counts = vec![0u64; all.len()];
        let mut src = Seeded(1);
        for _ in 0..2000 {
            for ch in spec.generate(&mut src).unwrap().value.chars() {
                counts[all.iter().position(|&c| c == ch).unwrap()] += 1;
            }
        }
        // 93 degrees of freedom: the 99.99th percentile is about 150.
        assert!(chi2(&counts) < 150.0, "chi2 {}", chi2(&counts));
    }

    #[test]
    fn strings_meeting_the_minimums_are_all_equally_likely() {
        // Alphabet {a,b} + {1,2,3}, length 4, at least one of each class: every
        // valid string must come up equally often (placing the required characters
        // first and shuffling would not do that).
        let spec = PasswordSpec::checked(
            4,
            vec![
                CharClass {
                    name: "x",
                    chars: vec!['a', 'b'],
                    min: 1,
                },
                CharClass {
                    name: "y",
                    chars: vec!['1', '2', '3'],
                    min: 1,
                },
            ],
        )
        .unwrap();
        let mut seen: BTreeMap<String, u64> = BTreeMap::new();
        let mut src = Seeded(7);
        for _ in 0..105_600 {
            *seen
                .entry(spec.generate(&mut src).unwrap().value.to_string())
                .or_default() += 1;
        }
        // Brute force: 5^4 strings, minus all-letter (16) and all-digit (81) = 528.
        assert_eq!(seen.len(), 528);
        let counts: Vec<u64> = seen.values().copied().collect();
        // 527 degrees of freedom: the 99.99th percentile is about 655.
        assert!(chi2(&counts) < 660.0, "chi2 {}", chi2(&counts));
        assert!((spec.entropy_bits() - 528f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn entropy_matches_a_brute_force_count() {
        // Classes of 2, 2 and 3 characters, length 5, minimums 2, 0, 1: count every
        // string over the 7 characters that meets them.
        let classes = vec![
            CharClass {
                name: "a",
                chars: vec!['a', 'b'],
                min: 2,
            },
            CharClass {
                name: "b",
                chars: vec!['c', 'd'],
                min: 0,
            },
            CharClass {
                name: "c",
                chars: vec!['1', '2', '3'],
                min: 1,
            },
        ];
        let class_of = |i: usize| match i {
            0 | 1 => 0,
            2 | 3 => 1,
            _ => 2,
        };
        let mut valid = 0u64;
        for n in 0..7u64.pow(5) {
            let mut counts = [0; 3];
            let mut x = n;
            for _ in 0..5 {
                counts[class_of((x % 7) as usize)] += 1;
                x /= 7;
            }
            if counts[0] >= 2 && counts[2] >= 1 {
                valid += 1;
            }
        }
        let spec = PasswordSpec::checked(5, classes).unwrap();
        assert!((spec.entropy_bits() - (valid as f64).log2()).abs() < 1e-9);
        // With no minimums it is simply length * log2(alphabet).
        let free = PasswordSpec::custom(16, "0123456789abcdef").unwrap();
        assert!((free.entropy_bits() - 64.0).abs() < 1e-9);
    }

    #[test]
    fn minimums_are_always_met_and_exclusions_never_appear() {
        let classes = Classes {
            lower: Some(2),
            upper: Some(3),
            digits: Some(4),
            symbols: None,
        };
        let spec = PasswordSpec::new(12, classes, true, "xyzXYZ").unwrap();
        let mut src = Seeded(3);
        for _ in 0..2000 {
            let v = spec.generate(&mut src).unwrap().value;
            assert_eq!(v.chars().count(), 12);
            let n = |set: &str| v.chars().filter(|c| set.contains(*c)).count();
            assert!(n(LOWER) >= 2 && n(UPPER) >= 3 && n(DIGITS) >= 4, "{}", v.as_str());
            assert_eq!(n(SYMBOLS), 0);
            assert!(!v.chars().any(|c| AMBIGUOUS.contains(c) || "xyzXYZ".contains(c)));
        }
    }

    #[test]
    fn impossible_or_degenerate_settings_are_refused() {
        let all = |n| Classes {
            lower: Some(n),
            upper: Some(n),
            digits: Some(n),
            symbols: Some(n),
        };
        for bad in [
            PasswordSpec::new(3, Classes::default(), false, ""),
            PasswordSpec::new(1025, Classes::default(), false, ""),
            PasswordSpec::new(8, all(3), false, ""),
            // Every digit excluded but two required.
            PasswordSpec::new(20, all(2), false, DIGITS),
            // Minimums whose sum overflows.
            PasswordSpec::new(
                20,
                Classes {
                    lower: Some(usize::MAX),
                    upper: Some(2),
                    ..Classes::default()
                },
                false,
                "",
            ),
            // Allowed to fit, but almost no string meets it.
            PasswordSpec::new(64, all(16), false, ""),
            PasswordSpec::new(
                10,
                Classes {
                    lower: None,
                    upper: None,
                    digits: None,
                    symbols: None,
                },
                false,
                "",
            ),
            PasswordSpec::custom(10, "aaaa"),
            PasswordSpec::custom(10, "ab\u{7}"),
            PasswordSpec::new(10, Classes::default(), false, "\n"),
        ] {
            assert!(matches!(bad, Err(GenError::Invalid(_))), "{bad:?}");
        }
        // A class excluded entirely with no minimum is simply dropped.
        let s = PasswordSpec::new(
            10,
            Classes {
                digits: Some(0),
                ..Classes::default()
            },
            false,
            DIGITS,
        )
        .unwrap();
        assert_eq!(s.classes().len(), 3);
    }

    #[test]
    fn a_failing_random_source_is_an_error_not_a_weak_value() {
        assert_eq!(PasswordSpec::default().generate(&mut Broken).err(), Some(GenError::Rng));
        assert!(PassphraseSpec::default().generate(&mut Broken).is_err());
        assert!(UsernameSpec::default().generate(&mut Broken).is_err());
    }

    #[test]
    fn the_embedded_wordlist_is_the_published_eff_large_list() {
        // SHA-256 of eff_large_wordlist.txt as published by the EFF (2016-07-18).
        assert_eq!(
            hex::encode(passback_crypto::hash::sha256(EFF_LARGE.as_bytes())),
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
        let w = wordlist();
        assert_eq!(w.len(), 7776);
        assert_eq!((w[0], w[7775]), ("abacus", "zoom"));
        let unique: std::collections::BTreeSet<_> = w.iter().collect();
        assert_eq!(unique.len(), 7776);
    }

    #[test]
    fn passphrases_have_the_requested_shape_and_entropy() {
        let spec = PassphraseSpec {
            words: 5,
            separator: " ".into(),
            capitalize: true,
            number: true,
        };
        let mut src = Seeded(11);
        for _ in 0..200 {
            let g = spec.generate(&mut src).unwrap();
            let words: Vec<&str> = g.value.split(' ').collect();
            assert_eq!(words.len(), 5);
            assert!(words.iter().all(|w| w.starts_with(|c: char| c.is_ascii_uppercase())));
            assert_eq!(g.value.chars().filter(char::is_ascii_digit).count(), 1);
        }
        let plain = PassphraseSpec::default();
        assert!((plain.entropy_bits() - 6.0 * 7776f64.log2()).abs() < 1e-9);
        assert!((spec.entropy_bits() - (5.0 * 7776f64.log2() + 50f64.log2())).abs() < 1e-9);
        for bad in [
            PassphraseSpec {
                words: 2,
                ..PassphraseSpec::default()
            },
            PassphraseSpec {
                separator: "x".repeat(17),
                ..PassphraseSpec::default()
            },
            PassphraseSpec {
                separator: "\t".into(),
                ..PassphraseSpec::default()
            },
        ] {
            assert!(bad.generate(&mut src).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn usernames_have_the_requested_shape() {
        let mut src = Seeded(5);
        for _ in 0..200 {
            let g = UsernameSpec::default().generate(&mut src).unwrap();
            let parts: Vec<&str> = g.value.rsplitn(2, '_').collect();
            assert!(parts[0].len() == 4 && parts[0].bytes().all(|b| b.is_ascii_digit()));
            let g = UsernameSpec::Random { length: 12 }.generate(&mut src).unwrap();
            assert_eq!(g.value.len(), 12);
            assert!(g.value.starts_with(|c: char| c.is_ascii_lowercase()));
            assert!(g.value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        }
        assert!(UsernameSpec::Random { length: 3 }.generate(&mut src).is_err());
        assert!(
            UsernameSpec::Words {
                words: 9,
                separator: "_".into(),
                number: false
            }
            .generate(&mut src)
            .is_err()
        );
    }
}
