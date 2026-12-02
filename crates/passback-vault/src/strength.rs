//! Password strength estimation (R064) with zxcvbn: pattern matching against common
//! passwords, names, words, keyboard walks, dates and repeats, the same approach
//! 1Password and Bitwarden use. Generated values report exact entropy instead (see
//! [`crate::generate`]).
//!
//! zxcvbn copies parts of the password while matching; those copies are freed
//! unwiped by this crate (the `passback` binary's global allocator wipes them).

/// Scores below this are weak (zxcvbn 0-2: guessable with under 10^10 guesses).
pub const WEAK_BELOW: u8 = 3;

/// zxcvbn's estimate.
#[derive(Clone, Debug, PartialEq)]
pub struct Strength {
    /// 0 (too guessable) to 4 (very unguessable).
    pub score: u8,
    /// log10 of the estimated number of guesses.
    pub guesses_log10: f64,
    /// Estimated time to guess it offline against a slow hash (10^4 guesses/s),
    /// in words.
    pub crack_time_offline_slow: String,
    /// What makes it weak, if anything stands out.
    pub warning: Option<String>,
    /// How to improve it.
    pub suggestions: Vec<String>,
}

impl Strength {
    /// True if the score is below [`WEAK_BELOW`].
    pub fn is_weak(&self) -> bool {
        self.score < WEAK_BELOW
    }

    /// The score in words.
    pub fn label(&self) -> &'static str {
        match self.score {
            0 => "very weak",
            1 => "weak",
            2 => "fair",
            3 => "strong",
            _ => "very strong",
        }
    }
}

/// Estimate `password`'s strength. `context` holds words an attacker would try
/// first for this user (name, email, site), matched like dictionary words.
/// Only the first 100 characters are examined; more only makes it stronger.
pub fn estimate(password: &str, context: &[&str]) -> Strength {
    let e = zxcvbn::zxcvbn(password, context);
    let feedback = e.feedback();
    Strength {
        score: u8::from(e.score()),
        guesses_log10: if e.guesses_log10().is_finite() {
            e.guesses_log10().max(0.0)
        } else {
            0.0
        },
        crack_time_offline_slow: e.crack_times().offline_slow_hashing_1e4_per_second().to_string(),
        warning: feedback.and_then(|f| f.warning()).map(|w| w.to_string()),
        suggestions: feedback
            .map(|f| f.suggestions().iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_and_patterned_passwords_are_weak_and_random_ones_strong() {
        for weak in [
            "",
            "password",
            "123456",
            "qwertyuiop",
            "P@ssw0rd",
            "iloveyou1",
            "abcabcabc",
            "2019-01-01",
        ] {
            let s = estimate(weak, &[]);
            assert!(s.is_weak(), "{weak:?} scored {}", s.score);
        }
        for strong in ["tFq8#vR2!mZ0wL9p", "correct-zebra-velvet-moose-pantry"] {
            assert_eq!(estimate(strong, &[]).score, 4, "{strong:?}");
        }
        // A strong-looking password built from the user's own details is not.
        assert!(estimate("rezmoss1984", &["rezmoss"]).score < estimate("rezmoss1984", &[]).score);
    }

    #[test]
    fn weak_results_explain_why() {
        let s = estimate("password", &[]);
        assert!(s.warning.is_some() && !s.suggestions.is_empty(), "{s:?}");
        assert_eq!(s.label(), "very weak");
        assert!(s.guesses_log10.is_finite() && estimate("", &[]).guesses_log10 == 0.0);
    }
}
