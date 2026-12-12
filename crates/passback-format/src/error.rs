use thiserror::Error;

/// Format and state verification errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FormatError {
    /// Underlying crypto failure (decrypt, signature, malformed field).
    #[error(transparent)]
    Crypto(#[from] passback_crypto::Error),
    /// Not a Passback file, or an unsupported format version.
    #[error("not a Passback vault file or unsupported format version")]
    NotAVault,
    /// The header MAC did not verify after unlocking.
    #[error("vault header was modified")]
    HeaderTampered,
    /// The file belongs to another account.
    #[error("the file belongs to another account")]
    OtherAccount,
    /// The whole-file signature did not verify.
    #[error("vault file signature is invalid")]
    FileSignature,
    /// A commit does not extend the current head (wrong seq or prev hash).
    #[error("commit chain broken at seq {0}")]
    BrokenChain(u64),
    /// The commit was signed by a key that is not allowed to write this vault.
    #[error("commit signed by an unauthorized key")]
    UnauthorizedSigner,
    /// The state root in a commit does not match the replayed item set.
    #[error("state root mismatch at seq {0}")]
    RootMismatch(u64),
    /// An item version did not increase.
    #[error("item version did not increase")]
    VersionRegression,
    /// A change to an item that was deleted. Deletion is final.
    #[error("the item was deleted; deleted items cannot change")]
    ItemDeleted,
    /// The content of this version was erased (the item was purged).
    #[error("this version's content was erased")]
    Erased,
    /// An erased version of an item that is not deleted.
    #[error("an erased version belongs to an item that is not deleted")]
    ErasedLive,
    /// A record referenced by a commit is missing or does not match its hash.
    #[error("record missing or does not match commit")]
    RecordMismatch,
    /// The vault is older than one already seen on this device.
    #[error("rollback detected: seen seq {seen}, got seq {got}")]
    Rollback {
        /// Highest sequence number previously seen.
        seen: u64,
        /// Sequence number presented now.
        got: u64,
    },
    /// A vault this device has seen is missing (hidden or deleted by storage).
    #[error("vault {} is missing", hex_id(.0))]
    VaultMissing(passback_crypto::keys::Id),
    /// Two different histories exist for the same sequence number.
    #[error("fork detected at seq {0}")]
    Fork(u64),
    /// An audit log is damaged, out of order or not an audit log.
    #[error("audit log: {0}")]
    Audit(&'static str),
    /// A size or count limit was exceeded.
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Result alias.
pub type Result<T> = core::result::Result<T, FormatError>;
