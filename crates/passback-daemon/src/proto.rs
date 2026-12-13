//! Frames and messages between the CLI and the daemon over the local socket.
//!
//! A frame is `u32 length (big-endian) || JSON`, at most [`MAX_FRAME`] bytes. One
//! connection carries one request: the client says [`ClientMsg::Hello`], the daemon
//! answers [`DaemonMsg::Welcome`] (or an error), then the client sends its request.
//! While the daemon runs a command it streams output and asks for input
//! ([`DaemonMsg::Prompt`], [`DaemonMsg::Stdin`]); the client answers each ask, and
//! the command ends with [`DaemonMsg::Done`].
//!
//! Byte strings (output, stdin) travel as base64. Secrets (a typed password, a
//! revealed value) cross the socket only inside these messages, only between two
//! processes of the same user (checked by the daemon from the kernel's view of the
//! peer), never in error text.

use std::io::{self, Read, Write};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Protocol version; the daemon and the CLI must also be the same build.
pub const VERSION: u32 = 1;
/// Largest frame.
pub const MAX_FRAME: usize = 1 << 20;

/// Most data bytes in one `Out`, `Err` or stdin frame: base64 and JSON framing keep it
/// well under [`MAX_FRAME`]. Larger output and input go in several frames.
pub const CHUNK: usize = 256 << 10;

/// Bytes as base64 in JSON.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Bytes(pub Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytes({} bytes)", self.0.len())
    }
}

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let text = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&self.0[..]));
        s.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map(|b| Bytes(Zeroizing::new(b)))
            .map_err(|_| serde::de::Error::custom("invalid base64"))
    }
}

/// A secret line typed by the user; redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretLine(pub Zeroizing<String>);

impl std::fmt::Debug for SecretLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretLine(<redacted>)")
    }
}

/// From the CLI to the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMsg {
    /// First message: the client's build, which must equal the daemon's.
    Hello {
        /// Protocol version ([`VERSION`]).
        v: u32,
        /// The client's build (`version` + commit).
        build: String,
    },
    /// Run a vault command, exactly as typed (`argv` without the program name).
    Run {
        /// The arguments.
        argv: Vec<String>,
        /// The client's working directory (relative paths in `argv` are relative to it).
        cwd: String,
        /// Whether the client's stderr is a terminal (some notes are only for people).
        stderr_tty: bool,
    },
    /// The daemon's state.
    Status,
    /// Lock now: drop the keys and every approval.
    Lock,
    /// Kill switch: lock, revoke every approval, and refuse quick unlock until the
    /// next password unlock. The daemon keeps running.
    Kill,
    /// Stop the daemon (locks first).
    Stop,
    /// The answer to [`DaemonMsg::Prompt`]: what the user typed.
    Line {
        /// The line, without its newline.
        value: SecretLine,
    },
    /// The answer to [`DaemonMsg::Stdin`]: the client's standard input.
    Data {
        /// At most `limit + 1` bytes.
        data: Bytes,
    },
    /// The client can't answer the last ask (no terminal, stdin unreadable).
    NoInput {
        /// Why, for the error message.
        reason: String,
    },
}

/// One approved terminal session, for [`DaemonMsg::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    /// The approval key (terminal session on Unix, parent process on Windows).
    pub session: u64,
    /// Milliseconds since it was approved.
    pub approved_ms_ago: u64,
    /// Milliseconds since it last ran a command.
    pub idle_ms: u64,
}

/// From the daemon to the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonMsg {
    /// Answer to [`ClientMsg::Hello`].
    Welcome {
        /// The daemon's build.
        build: String,
        /// The vault file it serves.
        vault: String,
    },
    /// Standard output of the running command.
    Out {
        /// Bytes to write.
        data: Bytes,
    },
    /// Standard error of the running command.
    Err {
        /// Bytes to write.
        data: Bytes,
    },
    /// Ask the user for a secret on the client's terminal (no echo).
    Prompt {
        /// What to show.
        label: String,
    },
    /// Send the next part of the client's standard input: at most `limit` bytes,
    /// fewer only at its end. The daemon asks again until it has what it needs (a
    /// frame holds one part, see [`CHUNK`]).
    Stdin {
        /// Most bytes wanted in this answer.
        limit: u64,
    },
    /// The command finished.
    Done {
        /// Its exit code.
        code: u8,
    },
    /// Answer to [`ClientMsg::Status`].
    Status {
        /// The daemon's process id.
        pid: u32,
        /// The vault file it serves.
        vault: String,
        /// Whether the vault is unlocked.
        unlocked: bool,
        /// Seconds without use before it locks.
        lock_after_s: u64,
        /// Approved terminal sessions.
        sessions: Vec<SessionInfo>,
        /// Whether the kill switch was used since the last password unlock.
        killed: bool,
    },
    /// Answer to [`ClientMsg::Lock`], [`ClientMsg::Kill`] and [`ClientMsg::Stop`].
    Ok,
    /// The request was refused or failed.
    Error {
        /// Exit code the CLI should use.
        code: u8,
        /// For the user.
        message: String,
    },
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// Write one frame.
pub fn write<T: Serialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(msg).map_err(|_| bad("unencodable message"))?);
    if body.len() > MAX_FRAME {
        return Err(bad("message too large"));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + body.len()));
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame)?;
    w.flush()
}

/// Read one frame. `Ok(None)` if the other side closed cleanly before a frame.
pub fn read<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(bad("frame too large"));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body)?;
    decode(&body).map(Some)
}

/// Decode a frame body.
pub fn decode<T: for<'de> Deserialize<'de>>(body: &[u8]) -> io::Result<T> {
    if body.len() > MAX_FRAME {
        return Err(bad("frame too large"));
    }
    serde_json::from_slice(body).map_err(|_| bad("malformed message"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round<T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug>(m: T) {
        let mut buf = Vec::new();
        write(&mut buf, &m).unwrap();
        let back: T = read(&mut &buf[..]).unwrap().unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn messages_round_trip() {
        round(ClientMsg::Hello {
            v: VERSION,
            build: "x".into(),
        });
        round(ClientMsg::Run {
            argv: vec!["get".into(), "a b".into()],
            cwd: "/tmp".into(),
            stderr_tty: true,
        });
        round(ClientMsg::Line {
            value: SecretLine(Zeroizing::new("pw".into())),
        });
        round(ClientMsg::Data {
            data: Bytes(Zeroizing::new(vec![0, 255, 10])),
        });
        round(DaemonMsg::Out {
            data: Bytes(Zeroizing::new(b"\x00\xffbinary".to_vec())),
        });
        round(DaemonMsg::Status {
            pid: 1,
            vault: "/v.pbv".into(),
            unlocked: true,
            lock_after_s: 600,
            sessions: vec![SessionInfo {
                session: 7,
                approved_ms_ago: 1,
                idle_ms: 2,
            }],
            killed: false,
        });
        round(DaemonMsg::Error {
            code: 3,
            message: "wrong password".into(),
        });
    }

    #[test]
    fn bad_frames_are_refused_without_allocating_their_claimed_size() {
        let mut huge = ((MAX_FRAME + 1) as u32).to_be_bytes().to_vec();
        huge.extend_from_slice(b"{}");
        assert!(read::<ClientMsg>(&mut &huge[..]).is_err());
        assert!(read::<ClientMsg>(&mut &[0u8, 0, 0, 5, b'{'][..]).is_err(), "cut short");
        assert!(read::<ClientMsg>(&mut &[][..]).unwrap().is_none(), "clean close");
        for body in [
            &br#"{"t":"run","argv":[],"cwd":"/","stderr_tty":true,"extra":1}"#[..],
            br#"{"t":"nope"}"#,
            br#"{"t":"data","data":"!!"}"#,
            b"not json",
        ] {
            assert!(decode::<ClientMsg>(body).is_err(), "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let m = ClientMsg::Line {
            value: SecretLine(Zeroizing::new("PB-CANARY".into())),
        };
        assert!(!format!("{m:?}").contains("CANARY"));
        let d = Bytes(Zeroizing::new(b"PB-CANARY".to_vec()));
        assert!(!format!("{d:?}").contains("CANARY"));
    }
}
