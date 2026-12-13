//! The local daemon's protocol and policy, kept apart from the binary so they can
//! be fuzzed and tested on their own.
//!
//! - [`proto`]: frames and messages between the CLI and the daemon.
//! - [`approval`]: which terminal sessions may use an unlocked daemon, and for how long.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod approval;
pub mod proto;
