//! Vault commands: init, add, get, list, search, folders, tags, vault, edit, rm,
//! restore, purge, history, totp, plus generate and strength (which need the vault only to save or show history).
//!
//! Secrets never come from argv or the environment. The master password and secret
//! field values are read from the terminal with echo off, or, with
//! `--password-stdin`, from stdin in a fixed order that never depends on what this
//! device already knows: one line for the master password, one line per
//! `--secret`/`--set-secret` in the order given, one line for `--totp`, then (with
//! `--notes-file -`) everything left, byte for byte, is the notes. `strength` reads
//! one line: the password to check. Any other input is refused before the vault is
//! opened. A Secret Key for a new device comes from the terminal or
//! `--secret-key-file`, never from this stream.

use std::{
    collections::VecDeque,
    io::Read,
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand};
use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
use passback_vault::{
    ErrorKind, Notice, Unlock, Vault, VaultError,
    device::Move,
    generate::{Classes, Generated, OsRng, PassphraseSpec, PasswordSpec, UsernameSpec},
    item::{FieldKind, Item, ItemType, ItemUrl, is_secret_label},
    items::Entry,
    otp::{Otp, OtpKind},
    paths::{Env, Paths},
    search::{Context as SearchContext, Query},
    strength,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Options shared by every vault command.
#[derive(Args, Clone, Debug, Default)]
pub struct VaultArgs {
    /// Vault file to use (default: PASSBACK_VAULT, then the platform data directory).
    #[arg(long, global = true, value_name = "FILE")]
    pub vault: Option<PathBuf>,
    /// Read the master password (and any other secrets) from stdin, one per line.
    #[arg(long, global = true)]
    pub password_stdin: bool,
    /// Key file used as an extra unlock factor.
    #[arg(long, global = true, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// File holding the vault's Secret Key (PB1-...), for a device that doesn't know
    /// it yet. Always used to unlock when given.
    #[arg(long, global = true, value_name = "FILE")]
    pub secret_key_file: Option<PathBuf>,
}

/// Vault commands.
#[derive(Subcommand, Debug)]
pub enum VaultCmd {
    /// Create a new vault. Shows the Secret Key once: keep it with your emergency kit.
    Init {
        /// Don't use a Secret Key (password and optional key file only). Weaker if the
        /// vault file is stolen.
        #[arg(long)]
        no_secret_key: bool,
        /// Argon2id memory in MiB (default 256).
        #[arg(long, value_name = "MIB")]
        kdf_memory_mib: Option<u32>,
        /// Argon2id iterations (default 3).
        #[arg(long, value_name = "N")]
        kdf_iterations: Option<u32>,
        /// Argon2id lanes (default 4).
        #[arg(long, value_name = "N")]
        kdf_parallelism: Option<u32>,
    },
    /// Add an item.
    Add {
        /// Item type: login, note, card, identity, ssh-key, api-credential, database,
        /// server, wifi, software-license, document, template.
        #[arg(value_name = "TYPE")]
        kind: String,
        #[command(flatten)]
        edit: ItemArgs,
        /// Start with the fields of this template (a `template` item).
        #[arg(long, value_name = "TEMPLATE")]
        from_template: Option<String>,
        /// Vault to add it to, by name (default: the default vault).
        #[arg(long = "in", value_name = "VAULT")]
        in_vault: Option<String>,
    },
    /// Show an item. Secret fields are masked unless --reveal or --field is given.
    Get {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// Print only this field's value (by label or id), unmasked.
        #[arg(long, value_name = "NAME")]
        field: Option<String>,
        /// Show secret field values.
        #[arg(long)]
        reveal: bool,
        /// Show cross-references as stored ({REF:...}) instead of resolving them.
        #[arg(long)]
        raw: bool,
        /// With --field: show the value as a QR code (to scan with a phone).
        #[arg(long, requires = "field", conflicts_with = "large")]
        qr: bool,
        /// With --field: show the value in large type, each character numbered.
        #[arg(long, requires = "field")]
        large: bool,
    },
    /// List items (no secret values).
    List {
        /// Only this type.
        #[arg(long = "type", value_name = "TYPE")]
        kind: Option<String>,
        /// Only this folder (and its subfolders).
        #[arg(long)]
        folder: Option<String>,
        /// Only items with this tag.
        #[arg(long)]
        tag: Option<String>,
        /// Only favorites.
        #[arg(long)]
        favorite: bool,
        /// Show the trash instead.
        #[arg(long)]
        trash: bool,
        /// Include archived items.
        #[arg(long)]
        archived: bool,
        /// Only this vault (by name).
        #[arg(long = "in", value_name = "VAULT")]
        in_vault: Option<String>,
    },
    /// Search items. Terms (all must match): words, "quoted phrases", /regex/,
    /// type:T, tag:T, folder:F (and subfolders), url:TEXT, field:LABEL[=TEXT],
    /// vault:NAME, is:favorite|archived|trash|expired|template; -TERM excludes (quote
    /// the query or put it after `--`, e.g. `search -- git -tag:old`).
    /// Secret values are never searched; notes only with --notes. Trashed and
    /// archived items are left out unless asked for with is:trash / is:archived.
    Search {
        /// The query (several arguments are joined with spaces).
        #[arg(value_name = "QUERY", num_args = 0..)]
        query: Vec<String>,
        /// Also search the notes (they are secret, so this is off by default).
        #[arg(long)]
        notes: bool,
    },
    /// List folders with how many items each holds (subfolders included).
    Folders,
    /// List tags with how many items have each.
    Tags,
    /// Manage vaults: list, create, rename, delete, choose the default.
    #[command(name = "vault", subcommand)]
    Vaults(VaultsCmd),
    /// Move an item to another vault (its history stays behind and is erased).
    #[command(name = "mv")]
    Move {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// Target vault (name or id prefix).
        #[arg(long, value_name = "VAULT")]
        to: String,
    },
    /// Attach a file to an item (at most 25 MiB; encrypted in the vault file).
    Attach {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// The file to attach.
        file: PathBuf,
        /// Name to store it under (default: the file's name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Remove an attachment from an item; its content is erased from the vault file.
    Detach {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// Attachment name or id.
        attachment: String,
    },
    /// Write an attachment's content to a new file (owner-only) or stdout.
    Attachment {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// Attachment name or id.
        attachment: String,
        /// Where to write it: a new file (never overwritten) or `-` for stdout.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Change an item.
    Edit {
        /// Item id (or unique prefix) or exact title.
        item: String,
        #[command(flatten)]
        edit: ItemArgs,
        /// Remove a field (by label or id).
        #[arg(long, value_name = "NAME")]
        unset: Vec<String>,
        /// Rename a field (by label or id), keeping its value, kind and id (references
        /// to it keep working) (repeatable).
        #[arg(long = "rename", value_name = "FIELD=NEW-NAME")]
        rename: Vec<String>,
        /// Change nothing unless the item is still at this version (what an editor
        /// showed): a newer change is never overwritten unseen.
        #[arg(long, value_name = "VERSION")]
        expect_version: Option<u64>,
        /// Remove a tag.
        #[arg(long, value_name = "TAG")]
        untag: Vec<String>,
        /// Remove a URL.
        #[arg(long, value_name = "URL")]
        remove_url: Vec<String>,
        /// Clear the favorite flag.
        #[arg(long, conflicts_with = "favorite")]
        unfavorite: bool,
        /// Archive (hide from default lists).
        #[arg(long)]
        archive: bool,
        /// Unarchive.
        #[arg(long, conflicts_with = "archive")]
        unarchive: bool,
        /// Put the item back into a security report check it was excluded from (or
        /// `all`: every check) (repeatable).
        #[arg(long = "include", value_name = "CHECK")]
        include: Vec<String>,
        /// Stop asking for the master password again for this item.
        #[arg(long, conflicts_with = "reprompt")]
        no_reprompt: bool,
        /// Remove a link (the linked item's id, unique prefix or exact title; an id
        /// also works for an item that is gone) (repeatable).
        #[arg(long = "unlink", value_name = "ITEM")]
        unlink: Vec<String>,
    },
    /// Move an item to the trash (restorable).
    Rm {
        /// Item id (or unique prefix) or exact title.
        item: String,
    },
    /// Take an item out of the trash.
    Restore {
        /// Item id (or unique prefix) or exact title.
        item: String,
    },
    /// Permanently delete an item that is in the trash. Its content, in every past
    /// version, is erased from the vault file; copies made earlier (backups, synced
    /// or older copies of the file) are not affected.
    Purge {
        /// Item id (or unique prefix) or exact title.
        item: String,
    },
    /// List an item's versions, or restore an old one as a new version.
    History {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// Write version N's content as a new version.
        #[arg(long, value_name = "N")]
        restore: Option<u64>,
    },
    /// Show an item's current one-time code (TOTP, HOTP or Steam). An HOTP counter
    /// is advanced and saved before the code is shown.
    Totp {
        /// Item id (or unique prefix) or exact title.
        item: String,
        /// The one-time password field (by label or id); default: the first one.
        #[arg(long, value_name = "NAME")]
        field: Option<String>,
    },
    /// Generate a password (default), passphrase or username. Works without a vault;
    /// --save also keeps the value in the vault's encrypted generator history.
    #[command(args_conflicts_with_subcommands = true)]
    Generate {
        #[command(subcommand)]
        what: Option<GenCmd>,
        #[command(flatten)]
        password: PasswordArgs,
        #[command(flatten)]
        out: GenOut,
    },
    /// Estimate how hard a password is to guess, exactly as typed (no Unicode
    /// normalization). The password is read from the terminal (or one line of stdin
    /// with --password-stdin), never from arguments.
    Strength,
    /// Security reports; never shows secret values. `health`: weak, reused and old
    /// passwords. `expiry`: items and card expiry dates due soon or past. `breach`:
    /// passwords found in a Pwned Passwords file you downloaded (nothing leaves this
    /// machine). Items opt out of a check with `edit --exclude CHECK`.
    #[command(subcommand)]
    Report(report::ReportCmd),
    /// Export items to a new encrypted .pbv file with its own password and Secret
    /// Key (the vault's own keys are never in it), or, with --format json
    /// --plaintext --i-understand, to a plaintext JSON file anyone could read.
    Export(transfer::ExportArgs),
    /// Import items from an export: passback (.pbv), passback-json, bitwarden (.json),
    /// keepass-xml, keepass-csv (KeePassXC), 1password (.1pux), proton (.zip or
    /// .json), lastpass, chrome, firefox, csv (any CSV with a header row). All items
    /// are written in one change, or none.
    Import(transfer::ImportArgs),
    /// Merge another copy of this vault file (a sync tool's conflicted copy, a copy
    /// changed on another device) into this one. Changes to different fields are all
    /// kept; when both copies changed the same thing, the newer edit wins, the other
    /// is kept in the item's history, and the item is tagged merge-conflict.
    Merge {
        /// The other copy.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
    /// Items that look like the same account saved more than once (the same site and
    /// username, or the same title and username).
    Duplicates,
    /// Merge a duplicate into the item to keep: fields, URLs, tags, links and notes it
    /// lacks are added (a field with the same name but another value is added under
    /// "NAME (from TITLE)"), then the duplicate goes to the trash with its history.
    MergeItems {
        /// The item to keep (id, unique prefix or exact title).
        keep: String,
        /// The duplicate (id, unique prefix or exact title).
        duplicate: String,
    },
    /// Change the master password. The Secret Key and key file stay. Backups in the
    /// vault's backups folder are moved to the new password too; other copies of the
    /// file keep the old one.
    ChangePassword,
    /// Show or raise the vault's Argon2id parameters.
    #[command(subcommand)]
    Kdf(account::KdfCmd),
    /// Backups of the vault file. One is made automatically after every command that
    /// changes the vault; the newest 10 are kept, plus the newest of each of the last
    /// 30 days.
    #[command(subcommand)]
    Backup(account::BackupCmd),
    /// This device's state for the vault (rollback checkpoints).
    #[command(subcommand)]
    Device(account::DeviceCmd),
    /// The vault's Secret Key.
    #[command(name = "secret-key", subcommand)]
    SecretKey(account::SecretKeyCmd),
    /// Write an emergency kit: the Secret Key and what else you need to open the vault
    /// on a new device, to print and keep offline.
    EmergencyKit {
        /// A new file (owner-only, never overwritten), or `-` for stdout.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// This device's audit log of the vault: every unlock, read, reveal and change.
    #[command(subcommand)]
    Audit(audit::AuditCmd),
    /// Quick unlock on this device: Touch ID or a PIN instead of the master password,
    /// for 14 days (macOS with a Secure Enclave).
    #[command(name = "quick-unlock", subcommand)]
    QuickUnlock(quick::QuickCmd),
    /// Open the web UI in the browser (starts the daemon if needed). The browser is
    /// paired with a one-time link; this terminal must be approved, or the master
    /// password is asked.
    Ui {
        /// Print the one-time link instead of opening the browser.
        #[arg(long)]
        no_open: bool,
    },
}

/// `vault` subcommands.
#[derive(Subcommand, Debug)]
pub enum VaultsCmd {
    /// List vaults (the default one first).
    List,
    /// Create a vault.
    Create {
        /// Its name.
        name: String,
    },
    /// Rename a vault.
    Rename {
        /// The vault (name or id prefix).
        #[arg(value_name = "VAULT")]
        target: String,
        /// Its new name.
        name: String,
    },
    /// Delete an empty vault (move or purge its items first).
    Delete {
        /// The vault (name or id prefix).
        #[arg(value_name = "VAULT")]
        target: String,
    },
    /// Make a vault the one new items go into.
    Default {
        /// The vault (name or id prefix).
        #[arg(value_name = "VAULT")]
        target: String,
    },
}

/// What `generate` makes.
#[derive(Subcommand, Debug)]
pub enum GenCmd {
    /// Random characters (the default).
    Password {
        #[command(flatten)]
        opts: PasswordArgs,
        #[command(flatten)]
        out: GenOut,
    },
    /// Words from the EFF Large Wordlist (eff.org/dice, CC BY 3.0 US).
    Passphrase {
        /// Number of words (3 to 64).
        #[arg(long, default_value_t = 6)]
        words: usize,
        /// Text between words.
        #[arg(long, default_value = "-", value_name = "TEXT")]
        separator: String,
        /// Capitalize each word.
        #[arg(long)]
        capitalize: bool,
        /// Append a random digit to one random word.
        #[arg(long)]
        number: bool,
        #[command(flatten)]
        out: GenOut,
    },
    /// A username: words and digits (default) or random characters.
    Username {
        /// Random lowercase letters and digits instead of words.
        #[arg(long)]
        random: bool,
        /// Number of words (1 to 8).
        #[arg(long, default_value_t = 2, conflicts_with = "random")]
        words: usize,
        /// Length with --random (4 to 64).
        #[arg(long, default_value_t = 12, requires = "random")]
        length: usize,
        /// Text between words and before the number.
        #[arg(long, default_value = "_", value_name = "TEXT", conflicts_with = "random")]
        separator: String,
        /// Leave out the four digits.
        #[arg(long, conflicts_with = "random")]
        no_number: bool,
        #[command(flatten)]
        out: GenOut,
    },
    /// List the generator history (values hidden unless --reveal). Unlocks the vault.
    History {
        /// Show the values.
        #[arg(long)]
        reveal: bool,
    },
    /// Erase the generator history from the vault. Unlocks the vault.
    ClearHistory,
}

/// Password generator options.
#[derive(Args, Debug, Default, Clone)]
pub struct PasswordArgs {
    /// Length (4 to 1024).
    #[arg(long, default_value_t = 20)]
    length: usize,
    /// No lowercase letters.
    #[arg(long)]
    no_lower: bool,
    /// No uppercase letters.
    #[arg(long)]
    no_upper: bool,
    /// No digits.
    #[arg(long)]
    no_digits: bool,
    /// No symbols.
    #[arg(long)]
    no_symbols: bool,
    /// At least N lowercase letters (default 1).
    #[arg(long, value_name = "N")]
    min_lower: Option<usize>,
    /// At least N uppercase letters (default 1).
    #[arg(long, value_name = "N")]
    min_upper: Option<usize>,
    /// At least N digits (default 1).
    #[arg(long, value_name = "N")]
    min_digits: Option<usize>,
    /// At least N symbols (default 1).
    #[arg(long, value_name = "N")]
    min_symbols: Option<usize>,
    /// Leave out look-alike characters (I l 1 | O 0).
    #[arg(long)]
    avoid_ambiguous: bool,
    /// Leave out these characters.
    #[arg(long, value_name = "CHARS", default_value = "")]
    exclude: String,
    /// Use exactly these characters instead of the classes above.
    #[arg(
        long,
        value_name = "CHARS",
        conflicts_with_all = ["no_lower", "no_upper", "no_digits", "no_symbols", "min_lower",
            "min_upper", "min_digits", "min_symbols", "avoid_ambiguous", "exclude"]
    )]
    charset: Option<String>,
}

/// Where a generated value goes besides stdout.
#[derive(Args, Debug, Default, Clone)]
pub struct GenOut {
    /// Also keep it in the vault's encrypted generator history (unlocks the vault).
    #[arg(long)]
    save: bool,
}

/// Item content options shared by `add` and `edit`.
#[derive(Args, Debug, Default)]
pub struct ItemArgs {
    /// Title.
    #[arg(long)]
    title: Option<String>,
    /// Set a non-secret field: LABEL=VALUE (repeatable).
    #[arg(long = "field", value_name = "LABEL=VALUE")]
    fields: Vec<String>,
    /// Set a secret field; the value is read from the terminal (or stdin) (repeatable).
    #[arg(long = "secret", visible_alias = "set-secret", value_name = "LABEL")]
    secrets: Vec<String>,
    /// Add a new non-secret field LABEL=VALUE: never changes an existing one, even one
    /// whose id is LABEL (refused if a field has that name or id). For the web UI.
    #[arg(long = "new-field", value_name = "LABEL=VALUE", hide = true)]
    new_fields: Vec<String>,
    /// [`ItemArgs::new_fields`] for a secret field; values read after the --secret ones.
    #[arg(long = "new-secret", value_name = "LABEL", hide = true)]
    new_secrets: Vec<String>,
    /// Add a URL (repeatable).
    #[arg(long = "url", value_name = "URL")]
    urls: Vec<String>,
    /// Read notes (Markdown) from FILE, or `-` for stdin (after any other stdin lines).
    /// Notes are treated as secret: never on the command line, hidden unless revealed.
    #[arg(long, value_name = "FILE")]
    notes_file: Option<PathBuf>,
    /// Folder path, `/`-separated.
    #[arg(long)]
    folder: Option<String>,
    /// Add a tag (repeatable).
    #[arg(long = "tag", value_name = "TAG")]
    tags: Vec<String>,
    /// Mark as favorite.
    #[arg(long)]
    favorite: bool,
    /// Expiry date (YYYY-MM-DD).
    #[arg(long, value_name = "DATE")]
    expires: Option<String>,
    /// Fill a secret field (`--generate`: password; `--generate=LABEL`) with a generated 20-character
    /// password; it is also kept in the generator history.
    #[arg(long, value_name = "LABEL", num_args = 0..=1, require_equals = true, default_missing_value = "password")]
    generate: Option<String>,
    /// Set the one-time password seed (otpauth:// URI or base32 secret); the value is
    /// read from the terminal (or stdin) after any --secret values.
    #[arg(long)]
    totp: bool,
    /// Make field LABEL a reference to another item's field, resolved when read:
    /// LABEL=ITEM:FIELD (ITEM: id, id prefix or title; FIELD: label, id, title, notes
    /// or url). Repeatable.
    #[arg(long = "ref", value_name = "LABEL=ITEM:FIELD")]
    refs: Vec<String>,
    /// For a template: a field items made from it start with, LABEL or LABEL:KIND
    /// (text, secret, url, email, phone, date, month-year, totp, multiline). Repeatable.
    #[arg(long = "template-field", value_name = "LABEL[:KIND]")]
    template_fields: Vec<String>,
    /// Put the fields this command sets (--field, --secret, --ref, --generate,
    /// --totp, --template-field) in this section (created if new).
    #[arg(long, value_name = "LABEL")]
    section: Option<String>,
    /// Leave the item out of a security report check: weak, reused, old, breach,
    /// expiry, or all (repeatable).
    #[arg(long = "exclude", value_name = "CHECK")]
    exclude: Vec<String>,
    /// Ask for the master password again before this item's secrets are revealed or
    /// copied, or its one-time code shown, even while the vault is unlocked.
    #[arg(long)]
    reprompt: bool,
    /// Link a related item (id, unique prefix or exact title) to this one: shown
    /// on both (repeatable).
    #[arg(long = "link", value_name = "ITEM")]
    links: Vec<String>,
}

/// A failure with its exit code.
pub struct Failure {
    pub code: u8,
    pub message: String,
    pub details: Vec<String>,
}

impl Failure {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
            details: vec![],
        }
    }
    fn other(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
            details: vec![],
        }
    }
}

impl From<VaultError> for Failure {
    fn from(e: VaultError) -> Self {
        let code = match e.kind() {
            ErrorKind::Auth => 3,
            ErrorKind::Integrity => 4,
            ErrorKind::NotFound => 5,
            ErrorKind::Other => 1,
        };
        let details = match &e {
            VaultError::Ambiguous(list) => list.clone(),
            VaultError::Integrity(
                passback_format::FormatError::Rollback { .. }
                | passback_format::FormatError::Fork(_)
                | passback_format::FormatError::VaultMissing(_),
            )
            | VaultError::Device(passback_vault::device::DeviceError::Tampered) => vec![
                "if you restored a backup of this vault on purpose (here or on another device), \
                 `passback device reset` makes this device trust the vault as it is now"
                    .into(),
            ],
            _ => vec![],
        };
        Self {
            code,
            message: e.to_string(),
            details,
        }
    }
}

type Res<T> = Result<T, Failure>;

/// Where secrets come from.
struct Input {
    stdin: Option<StdinInput>,
}

/// `--password-stdin` input, split up front into the expected lines and the rest.
struct StdinInput {
    lines: VecDeque<Zeroizing<String>>,
    rest: Option<Zeroizing<String>>,
}

/// Most stdin accepted with `--password-stdin`.
const MAX_STDIN: u64 = 1 << 20;

/// Read a bounded file or stream into one pre-sized buffer (never reallocated, so
/// no partial copies of a secret are left in freed memory).
/// Open a file the user named (key file, notes, an attachment, an import). In the
/// daemon only a regular file, opened without waiting: a FIFO or device named by a
/// client (maybe one not approved yet) must not hold every other command up. Run on
/// its own, a FIFO is a fine way to pass a secret.
fn open_user_file(p: &std::path::Path) -> std::io::Result<std::fs::File> {
    if crate::held::holder() == Some(crate::held::Holder::Daemon) {
        passback_harden::fs::open_read(p, true)
    } else {
        std::fs::File::open(p)
    }
}

fn read_bounded(mut r: impl Read, limit: u64, what: &str) -> Res<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    (&mut r)
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Failure::other(format!("cannot read {what}: {e}")))?;
    if buf.len() as u64 > limit {
        return Err(Failure::usage(format!("{what} is larger than {} KiB", limit / 1024)));
    }
    Ok(buf)
}

fn utf8(buf: Zeroizing<Vec<u8>>, what: &str) -> Res<Zeroizing<String>> {
    let s = std::str::from_utf8(&buf).map_err(|_| Failure::usage(format!("{what} is not UTF-8")))?;
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    out.push_str(s);
    Ok(out)
}

fn read_all_stdin() -> Res<Zeroizing<String>> {
    let buf = crate::io::stdin_all(MAX_STDIN).map_err(|e| Failure::other(format!("cannot read stdin: {e}")))?;
    if buf.len() as u64 > MAX_STDIN {
        return Err(Failure::usage(format!("stdin is larger than {} KiB", MAX_STDIN / 1024)));
    }
    utf8(buf, "stdin")
}

impl Input {
    /// `lines`: how many lines stdin must start with (master password, then one per
    /// secret). `notes`: whether everything after them is the notes. Any missing or
    /// extra input is a usage error, raised here, before anything is opened or written.
    fn new(from_stdin: bool, lines: usize, notes: bool) -> Res<Self> {
        if !from_stdin {
            return Ok(Self { stdin: None });
        }
        let text = read_all_stdin()?;
        let mut out = VecDeque::with_capacity(lines);
        let mut pos = 0;
        while out.len() < lines {
            if pos >= text.len() {
                return Err(Failure::usage(format!(
                    "--password-stdin: expected {lines} line(s) (the master password, then one per --secret), got {}",
                    out.len()
                )));
            }
            let end = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
            let line = &text[pos..end];
            // CR is part of a CRLF line end only, never of an unterminated last value.
            let line = if end < text.len() {
                line.strip_suffix('\r').unwrap_or(line)
            } else {
                line
            };
            out.push_back(Zeroizing::new(line.to_owned()));
            pos = (end + 1).min(text.len());
        }
        let left = &text[pos..];
        let rest = if notes {
            let mut r = Zeroizing::new(String::with_capacity(left.len()));
            r.push_str(left);
            Some(r)
        } else if left.is_empty() {
            None
        } else {
            return Err(Failure::usage(
                "--password-stdin: unexpected input after the master password and secret values \
                 (a Secret Key goes in --secret-key-file, notes need --notes-file -)",
            ));
        };
        Ok(Self {
            stdin: Some(StdinInput { lines: out, rest }),
        })
    }

    /// Everything after the expected lines, unchanged (for `--notes-file -`).
    fn rest(&mut self) -> Res<Zeroizing<String>> {
        match &mut self.stdin {
            Some(s) => Ok(s.rest.take().unwrap_or_default()),
            None => read_all_stdin(),
        }
    }

    fn secret(&mut self, prompt: &str) -> Res<Zeroizing<String>> {
        self.read_secret(prompt, false)
    }

    /// A value to store (secret field, seed): see [`crate::io::Term::secret_value`].
    fn secret_value(&mut self, prompt: &str) -> Res<Zeroizing<String>> {
        self.read_secret(prompt, true)
    }

    fn read_secret(&mut self, prompt: &str, value: bool) -> Res<Zeroizing<String>> {
        let ask = |p: &str| {
            if value {
                crate::io::secret_value(p)
            } else {
                crate::io::secret(p)
            }
        };
        match &mut self.stdin {
            Some(s) => s.lines.pop_front().ok_or_else(|| {
                Failure::usage(format!(
                    "--password-stdin: stdin has no line for {}",
                    prompt.trim_end_matches([':', ' '])
                ))
            }),
            None => ask(prompt).map_err(|e| {
                Failure::usage(format!(
                    "cannot read from the terminal ({e}); use --password-stdin in scripts"
                ))
            }),
        }
    }
}

/// `YYYY-MM-DD HH:MM UTC` from milliseconds since the epoch (civil-from-days).
fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Resolve and prepare the locations ([`Paths::prepare`]: checked, directories
/// created, real locations), then move device state left by earlier versions. The
/// move comes after the checks, so it never writes into a location that is refused.
fn paths(args: &VaultArgs, init: bool) -> Res<Paths> {
    let env = Env::from_process();
    let paths = Paths::resolve(args.vault.as_deref(), &env).map_err(|e| Failure::other(e.to_string()))?;
    let paths = paths.prepare(init)?;
    match paths.move_legacy_device_state(&env) {
        Ok(Move::Moved) => note!(
            "passback: moved device state to {}",
            line(&paths.device.parent().unwrap_or(&paths.device).display().to_string())
        ),
        // Refused, not warned: going on with either side alone could accept a rollback.
        Ok(Move::BothExist) => {
            return Err(Failure::other(format!(
                "device state exists both at {} (from an earlier version) and at {}, and they \
                 can't be merged safely; keep the one you trust and delete the other \
                 (the vault then treats this device as seen for the first time)",
                paths
                    .legacy_device_state(&env)
                    .map_or_else(String::new, |p| p.display().to_string()),
                paths.device.display()
            )));
        }
        Ok(Move::Nothing) => {}
        Err(e) => {
            return Err(Failure::other(format!(
                "cannot move device state to its new location: {e}"
            )));
        }
    }
    Ok(paths)
}

/// Largest key file accepted.
const MAX_KEY_FILE: u64 = 1 << 20;

fn key_file(args: &VaultArgs) -> Res<Option<Zeroizing<Vec<u8>>>> {
    let Some(p) = &args.key_file else { return Ok(None) };
    let f = open_user_file(p).map_err(|e| Failure::other(format!("cannot read key file: {e}")))?;
    let buf = read_bounded(f, MAX_KEY_FILE, "the key file")?;
    if buf.is_empty() {
        return Err(Failure::usage("the key file must be 1 byte to 1 MiB"));
    }
    Ok(Some(buf))
}

fn tell(notices: &[Notice]) {
    for n in notices {
        match n {
            Notice::FirstUse { vault, seq } => note!(
                "passback: first time this device opens vault {}; trusting its current state (version {seq})",
                hex::encode(vault)
            ),
            Notice::SecretKeySaved => note!("passback: Secret Key saved on this device"),
        }
    }
}

/// Largest Secret Key file accepted.
const MAX_SECRET_KEY_FILE: u64 = 4096;

fn bad_secret_key() -> Failure {
    Failure {
        code: 3,
        message: "that is not a valid Secret Key".into(),
        details: vec![],
    }
}

fn secret_key_file(args: &VaultArgs) -> Res<Option<SecretKey>> {
    let Some(p) = &args.secret_key_file else {
        return Ok(None);
    };
    if p.as_path() == Path::new("-") {
        return Err(Failure::usage(
            "--secret-key-file needs a file; stdin is reserved for --password-stdin",
        ));
    }
    let f = open_user_file(p).map_err(|e| Failure::other(format!("cannot read the Secret Key file: {e}")))?;
    let text = utf8(
        read_bounded(f, MAX_SECRET_KEY_FILE, "the Secret Key file")?,
        "the Secret Key file",
    )?;
    SecretKey::parse(text.trim()).map(Some).map_err(|_| bad_secret_key())
}

/// An unlocked vault, for one command. When the command is done (dropped), a
/// vault it changed is backed up; inside `shell` the vault then goes back to the
/// session instead of being locked.
pub(crate) struct Held(Option<Vault>);

impl std::ops::Deref for Held {
    type Target = Vault;
    fn deref(&self) -> &Vault {
        self.0.as_ref().expect("held until dropped")
    }
}

impl std::ops::DerefMut for Held {
    fn deref_mut(&mut self) -> &mut Vault {
        self.0.as_mut().expect("held until dropped")
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let Some(mut v) = self.0.take() else { return };
        audit::log_access(&mut v);
        if v.changed()
            && let Err(e) = v.backup(now_ms())
        {
            note!(
                "passback: warning: the change is saved, but backing up the vault failed: {}",
                line(&e.to_string())
            );
        }
        crate::held::give_back(v);
    }
}

fn open(args: &VaultArgs, input: &mut Input) -> Res<Held> {
    if let Some(mut v) = crate::held::take() {
        // The held vault (shell, daemon) without the password only for an approved
        // daemon client or the shell's own terminal. A script (`--password-stdin`)
        // gives the password on every run: it is checked, not skipped. A refusal goes
        // back untouched: nothing was accessed (only the failed attempt is logged).
        if input.stdin.is_some() || !crate::daemon::approved() {
            let confirmed = match quick::try_confirm(&mut v, input) {
                Ok(c) => c,
                Err(e) => {
                    crate::held::give_back_refused(v);
                    return Err(e);
                }
            };
            if !confirmed {
                let checked = key_file(args).and_then(|kf| {
                    let password = input.secret("Master password: ")?;
                    Ok(v.check_password(&password, kf.as_deref().map(|k| k.as_slice()))?)
                });
                if let Err(e) = checked {
                    if e.code == 3 {
                        audit::log_refused(&mut v);
                    }
                    crate::held::give_back_refused(v);
                    return Err(e);
                }
            }
            PASSWORD_NOW.with(|p| p.set(true));
            crate::daemon::approve();
        }
        // Unlocked earlier: a log damaged, removed or full since then stops this
        // command before it reads anything (its access couldn't be logged). A lock
        // while the password was being checked ends it too.
        if let Err(e) = locked_meanwhile().and_then(|()| Ok(v.check_audit()?)) {
            crate::held::give_back_refused(v);
            return Err(e);
        }
        return Ok(Held(Some(v)));
    }
    let v = Held(Some(unlock_quick_or_password(args, input)?));
    PASSWORD_NOW.with(|p| p.set(true));
    crate::daemon::approve();
    Ok(v)
}

/// A lock or the kill switch came while this command was unlocking: it ends here,
/// without the vault (dropped by the caller) and without approving anyone.
fn locked_meanwhile() -> Res<()> {
    if crate::held::still_current() {
        Ok(())
    } else {
        Err(Failure {
            code: 1,
            message: "the vault was locked while this command was unlocking it; run it again".into(),
            details: vec![],
        })
    }
}

/// Unlock with quick unlock where it is on and someone is there, else (or when it
/// doesn't work) with the password.
fn unlock_quick_or_password(args: &VaultArgs, input: &mut Input) -> Res<Vault> {
    if let Some((mut vault, notices)) = quick::try_unlock(args, input)? {
        tell(&notices);
        locked_meanwhile()?;
        audit::log_quick_unlock(&mut vault)?;
        return Ok(vault);
    }
    Ok(unlock(args, input)?.0)
}

/// [`open`] for a sensitive step (show the Secret Key, change the password): the
/// master password is always asked for and checked, even in a `shell` session that
/// is already unlocked. Returns it with the key file.
#[allow(clippy::type_complexity)]
fn open_confirmed(args: &VaultArgs, input: &mut Input) -> Res<(Held, Zeroizing<String>, Option<Zeroizing<Vec<u8>>>)> {
    if let Some(mut v) = crate::held::take() {
        let checked = key_file(args).and_then(|kf| {
            let password = input.secret("Master password: ")?;
            v.check_password(&password, kf.as_deref().map(|k| k.as_slice()))?;
            Ok((password, kf))
        });
        let (password, kf) = match checked {
            Ok(c) => c,
            Err(e) => {
                if e.code == 3 {
                    audit::log_refused(&mut v);
                }
                crate::held::give_back_refused(v);
                return Err(e);
            }
        };
        PASSWORD_NOW.with(|p| p.set(true));
        crate::daemon::approve();
        if let Err(e) = locked_meanwhile().and_then(|()| Ok(v.check_audit()?)) {
            crate::held::give_back_refused(v);
            return Err(e);
        }
        return Ok((Held(Some(v)), password, kf));
    }
    let (v, password, kf) = unlock(args, input)?;
    PASSWORD_NOW.with(|p| p.set(true));
    crate::daemon::approve();
    Ok((Held(Some(v)), password, kf))
}

/// The unlock inputs a command uses (key file, Secret Key file, master password).
struct Factors {
    paths: Paths,
    key_file: Option<Zeroizing<Vec<u8>>>,
    secret_key: Option<SecretKey>,
    password: Zeroizing<String>,
}

impl Factors {
    fn read(args: &VaultArgs, input: &mut Input, init: bool) -> Res<Self> {
        Ok(Self {
            paths: paths(args, init)?,
            key_file: key_file(args)?,
            secret_key: secret_key_file(args)?,
            password: input.secret("Master password: ")?,
        })
    }

    fn unlock(&self, sk: Option<SecretKey>) -> Unlock<'_> {
        Unlock {
            password: &self.password,
            key_file: self.key_file.as_deref().map(|v| v.as_slice()),
            secret_key: sk,
        }
    }

    /// Run `f` with these factors; if this device doesn't know the Secret Key, ask
    /// for it (terminal only) and run `f` again with it.
    fn with<T>(&mut self, input: &mut Input, f: impl Fn(&Paths, Unlock<'_>) -> passback_vault::Result<T>) -> Res<T> {
        let given = self.secret_key.take();
        match f(&self.paths, self.unlock(given)) {
            Err(VaultError::NeedSecretKey) if input.stdin.is_some() => Err(Failure {
                code: 3,
                message: "this device doesn't know the vault's Secret Key yet: pass --secret-key-file FILE, \
                          or run without --password-stdin to type it"
                    .into(),
                details: vec![],
            }),
            Err(VaultError::NeedSecretKey) => {
                let text = input.secret("Secret Key (PB1-...): ")?;
                let sk = SecretKey::parse(text.trim()).map_err(|_| bad_secret_key())?;
                Ok(f(&self.paths, self.unlock(Some(sk)))?)
            }
            Err(VaultError::SecretKeyNotUsed) => Err(Failure::usage(VaultError::SecretKeyNotUsed.to_string())),
            r => Ok(r?),
        }
    }
}

/// Whether a `generate` command keeps anything in the vault (and so unlocks it).
pub(crate) fn generate_saves(cmd: &VaultCmd) -> bool {
    match cmd {
        VaultCmd::Generate { what, out, .. } => match what {
            None => out.save,
            Some(GenCmd::Password { out, .. } | GenCmd::Passphrase { out, .. } | GenCmd::Username { out, .. }) => {
                out.save
            }
            Some(GenCmd::History { .. } | GenCmd::ClearHistory) => true,
        },
        _ => false,
    }
}

/// Unlock the vault at the start of `shell` (prompting on the terminal).
pub(crate) fn unlock_for_shell(args: &VaultArgs) -> Res<Vault> {
    let mut input = Input { stdin: None };
    unlock_quick_or_password(args, &mut input)
}

/// Commands that take the vault's lock themselves instead of using an open vault
/// (in `shell`, the session's vault is locked before they run).
pub(crate) fn needs_own_lock(cmd: &VaultCmd) -> bool {
    matches!(
        cmd,
        VaultCmd::Backup(
            account::BackupCmd::Create | account::BackupCmd::Delete { .. } | account::BackupCmd::Restore { .. }
        ) | VaultCmd::Device(account::DeviceCmd::Reset { .. })
    )
}

/// Unlock the vault (never the shell's), also returning the master password and
/// key file.
#[allow(clippy::type_complexity)]
fn unlock(args: &VaultArgs, input: &mut Input) -> Res<(Vault, Zeroizing<String>, Option<Zeroizing<Vec<u8>>>)> {
    unlock_logged(args, input, true)
}

/// [`unlock`]; with `log` false the unlock isn't written to the audit log (only for
/// `audit reset`, which must get past a damaged log and logs once it is replaced).
#[allow(clippy::type_complexity)]
fn unlock_logged(
    args: &VaultArgs,
    input: &mut Input,
    log: bool,
) -> Res<(Vault, Zeroizing<String>, Option<Zeroizing<Vec<u8>>>)> {
    let mut f = Factors::read(args, input, false)?;
    let (mut vault, notices) = match f.with(input, |p, u| Vault::open(p.clone(), u)) {
        Ok(r) => r,
        Err(e) => {
            if e.code == 3 {
                audit::log_failed_unlock(&f.paths);
            }
            return Err(e);
        }
    };
    tell(&notices);
    locked_meanwhile()?;
    if log {
        audit::log_unlock(&mut vault)?;
    } else {
        vault.set_client(&audit::client());
    }
    Ok((vault, std::mem::take(&mut f.password), f.key_file.take()))
}

/// Write one line to stdout. A failed write (closed pipe, full disk) is exit 1,
/// never a panic or a silent success.
fn write_out(args: std::fmt::Arguments<'_>) -> Res<()> {
    let mut text = Zeroizing::new(String::new());
    std::fmt::Write::write_fmt(&mut *text, args).map_err(|_| Failure::other("cannot format output"))?;
    text.push('\n');
    crate::io::out(text.as_bytes()).map_err(|e| Failure::other(format!("cannot write output: {e}")))
}

/// Text from a vault shown on the terminal: control characters (and, for notes,
/// all but newline and tab) and bidi controls are shown escaped (`\u{1b}`), so a
/// stored value can't move the cursor, set the clipboard (OSC 52) or reorder what is
/// displayed. `get --field` and JSON output stay exact, for scripts.
pub(crate) struct Shown<'a>(pub(crate) &'a str, pub(crate) bool);

impl std::fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        for c in self.0.chars() {
            let keep = self.1 && matches!(c, '\n' | '\t');
            let bidi =
                matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if (c.is_control() || bidi) && !keep {
                write!(f, "\\u{{{:x}}}", c as u32)?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// One line of vault text, escaped for the terminal.
pub(crate) fn line(s: &str) -> Shown<'_> {
    Shown(s, false)
}

macro_rules! say {
    ($($t:tt)*) => { write_out(format_args!($($t)*))? };
}

// After `say!`, which they use.
pub(crate) mod account;
mod audit;
pub(crate) use audit::{log_lock, set_remote_client};
mod quick;
pub(crate) use quick::{PASSKEY_PROMPT, PIN_PROMPT, kill as kill_quick};
mod report;
mod transfer;

/// Print JSON and wipe it (output may hold revealed secrets). A failed write is an
/// error: a script must never get exit 0 without the data.
fn print_json(mut v: Value) -> Res<()> {
    let out = passback_vault::item::to_json_zeroizing(&v, true);
    passback_vault::item::wipe(&mut v);
    let mut out = out.map_err(|e| Failure::other(e.to_string()))?;
    out.push(b'\n');
    crate::io::out(&out).map_err(|e| Failure::other(format!("cannot write output: {e}")))
}

fn parse_type(s: &str) -> Res<ItemType> {
    ItemType::parse_known(s).ok_or_else(|| {
        let known: Vec<&str> = ItemType::KNOWN.iter().map(|k| k.as_str()).collect();
        Failure::usage(format!("unknown item type {s:?}; one of: {}", known.join(", ")))
    })
}

fn split_field(arg: &str) -> Res<(&str, &str)> {
    let (label, value) = arg
        .split_once('=')
        .ok_or_else(|| Failure::usage("--field wants LABEL=VALUE"))?; // never echo: it may be a secret
    let label = label.trim();
    if label.is_empty() {
        return Err(Failure::usage("--field label is empty"));
    }
    if is_secret_label(label) {
        return Err(Failure::usage(format!(
            "{label:?} looks like a secret; command-line arguments are visible to other programs. \
             Use --secret {label:?} instead (it reads the value from the terminal or stdin)"
        )));
    }
    Ok((label, value))
}

fn split_ref(arg: &str) -> Res<(&str, &str, &str)> {
    let (label, target) = arg
        .split_once('=')
        .ok_or_else(|| Failure::usage("--ref wants LABEL=ITEM:FIELD"))?;
    let (item, field) = target
        .rsplit_once(':')
        .ok_or_else(|| Failure::usage("--ref wants LABEL=ITEM:FIELD"))?;
    let (label, item, field) = (label.trim(), item.trim(), field.trim());
    if label.is_empty() || item.is_empty() || field.is_empty() {
        return Err(Failure::usage("--ref wants LABEL=ITEM:FIELD, none of them empty"));
    }
    Ok((label, item, field))
}

/// LABEL and the kind given, if any.
fn split_template_field(arg: &str) -> Res<(&str, Option<FieldKind>)> {
    let (label, kind) = match arg.rsplit_once(':') {
        Some((l, k)) => (
            l.trim(),
            Some(
                FieldKind::parse_known(k.trim())
                    .filter(|k| *k != FieldKind::Reference)
                    .ok_or_else(|| Failure::usage(format!("--template-field: unknown kind {:?}", k.trim())))?,
            ),
        ),
        None => (arg.trim(), None),
    };
    if label.is_empty() || label.chars().any(char::is_control) {
        return Err(Failure::usage(
            "--template-field label is empty or has control characters",
        ));
    }
    Ok((label, kind))
}

/// Argument checks that need no vault: run before the (slow) unlock.
fn check_args(a: &ItemArgs) -> Res<()> {
    for f in a.fields.iter().chain(&a.new_fields) {
        split_field(f)?;
    }
    if a.new_secrets
        .iter()
        .any(|l| l.trim().is_empty() || l.chars().any(char::is_control))
    {
        return Err(Failure::usage("--new-secret label is empty or has control characters"));
    }
    for r in &a.refs {
        split_ref(r)?;
    }
    for t in &a.template_fields {
        split_template_field(t)?;
    }
    if let Some(sec) = &a.section
        && (sec.trim().is_empty() || sec.chars().any(char::is_control))
    {
        return Err(Failure::usage("--section label is empty or has control characters"));
    }
    report::check_names(&a.exclude, "--exclude")?;
    if a.secrets.iter().any(|l| l.trim().is_empty()) {
        return Err(Failure::usage("--secret label is empty"));
    }
    // Checked before any prompt shows the label.
    if a.secrets.iter().any(|l| l.chars().any(char::is_control)) {
        return Err(Failure::usage("--secret label has control characters"));
    }
    if let Some(g) = &a.generate {
        let g = g.trim();
        if g.is_empty() || g.chars().any(char::is_control) {
            return Err(Failure::usage("--generate label is empty or has control characters"));
        }
        let named = |l: &str| l.trim().eq_ignore_ascii_case(g);
        if a.secrets.iter().any(|l| named(l))
            || a.fields
                .iter()
                .any(|f| f.split_once('=').is_some_and(|(l, _)| named(l)))
        {
            return Err(Failure::usage(format!("{g:?} is both generated and given a value")));
        }
    }
    Ok(())
}

fn gen_err(e: passback_vault::generate::GenError) -> Failure {
    match e {
        passback_vault::generate::GenError::Invalid(m) => Failure::usage(m),
        e => Failure::other(e.to_string()),
    }
}

fn password_spec(a: &PasswordArgs) -> Res<PasswordSpec> {
    if let Some(cs) = &a.charset {
        return PasswordSpec::custom(a.length, cs).map_err(gen_err);
    }
    let class = |off: bool, min: Option<usize>, name: &str| -> Res<Option<usize>> {
        match (off, min) {
            (true, Some(m)) if m > 0 => Err(Failure::usage(format!("--no-{name} and --min-{name} {m} contradict"))),
            (true, _) => Ok(None),
            (false, m) => Ok(Some(m.unwrap_or(1))),
        }
    };
    let classes = Classes {
        lower: class(a.no_lower, a.min_lower, "lower")?,
        upper: class(a.no_upper, a.min_upper, "upper")?,
        digits: class(a.no_digits, a.min_digits, "digits")?,
        symbols: class(a.no_symbols, a.min_symbols, "symbols")?,
    };
    PasswordSpec::new(a.length, classes, a.avoid_ambiguous, &a.exclude).map_err(gen_err)
}

fn rng(e: passback_vault::item::ItemError) -> Failure {
    Failure::other(e.to_string())
}

/// Apply the non-secret options. A `--field` that targets a secret field (see
/// [`Item::needs_secret`], e.g. a card `number`, by label or field id) is refused:
/// its value would be on the command line.
/// A field that must be new: no field may have `label` as its name or its id
/// (otherwise a "new" field would land on an imported field whose id is that word).
fn add_new_field(item: &mut Item, label: &str, value: Zeroizing<String>, kind: FieldKind) -> Res<()> {
    if label.is_empty() || label.chars().any(char::is_control) {
        return Err(Failure::usage("a new field's name is empty or has control characters"));
    }
    if item
        .fields
        .iter()
        .any(|f| f.id == label || f.label.eq_ignore_ascii_case(label))
    {
        return Err(Failure::usage(format!(
            "the item already has a field named {:?} (or with that id)",
            line(label).to_string()
        )));
    }
    item.push_field(label, value, kind, Default::default()).map_err(rng)?;
    Ok(())
}

fn apply_plain(item: &mut Item, a: &ItemArgs) -> Res<()> {
    for f in &a.new_fields {
        let (label, value) = split_field(f)?;
        let label = label.trim();
        // As for --field: a name that is secret by itself (template, `password`...) is
        // never taken from the command line.
        if item.needs_secret(label) {
            return Err(Failure::usage(format!(
                "{label:?} is a secret field; command-line arguments are visible to other programs"
            )));
        }
        add_new_field(item, label, Zeroizing::new(value.to_owned()), FieldKind::Text)?;
    }
    for f in &a.fields {
        let (label, value) = split_field(f)?;
        if item.needs_secret(label) {
            return Err(Failure::usage(format!(
                "{label:?} is a secret field; command-line arguments are visible to other programs. \
                 Use --secret {label:?} instead"
            )));
        }
        item.set_field(label, Zeroizing::new(value.to_owned()), None)
            .map_err(rng)?;
    }
    if let Some(t) = &a.title {
        item.title = t.clone();
    }
    for u in &a.urls {
        if !item.urls.iter().any(|x| &x.url == u) {
            item.urls.push(ItemUrl {
                url: u.clone(),
                match_rule: None,
                extra: Default::default(),
            });
        }
    }
    if let Some(f) = &a.folder {
        let f = f.trim_matches('/');
        item.folder = (!f.is_empty()).then(|| f.to_owned());
    }
    for t in &a.tags {
        if !item.tags.contains(t) {
            item.tags.push(t.clone());
        }
    }
    if a.favorite {
        item.favorite = true;
    }
    if let Some(e) = &a.expires {
        item.expires = (!e.is_empty()).then(|| e.clone());
    }
    for x in &a.exclude {
        let x = x.trim().to_ascii_lowercase();
        if !item.exclude.contains(&x) {
            item.exclude.push(x);
        }
    }
    if a.reprompt {
        item.reprompt = true;
    }
    Ok(())
}

/// A QR code of `value`: its modules as rows of `0`/`1`.
fn qr_rows(value: &str) -> Res<(usize, Vec<String>)> {
    let code =
        qrcode::QrCode::new(value.as_bytes()).map_err(|_| Failure::usage("the value is too long for a QR code"))?;
    let w = code.width();
    let colors = code.to_colors();
    let rows = colors
        .chunks(w)
        .map(|r| {
            r.iter()
                .map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' })
                .collect()
        })
        .collect();
    Ok((w, rows))
}

/// `get --field F --qr` / `--large`: the value for eyes or a phone camera.
fn show_big(json_out: bool, e: &Entry, field: &str, value: &str, qr: bool) -> Res<()> {
    if qr {
        let (size, rows) = qr_rows(value)?;
        if json_out {
            return print_json(json!({"id": e.id_hex(), "field": field, "qr": {"size": size, "rows": rows}}));
        }
        // Two module rows per text line (upper/lower half blocks), with a quiet zone
        // of two modules, light on dark terminals as on light ones (explicit colours).
        let dark = |r: isize, c: isize| -> bool {
            r >= 0
                && c >= 0
                && (r as usize) < size
                && (c as usize) < size
                && rows[r as usize].as_bytes()[c as usize] == b'1'
        };
        let q = 2isize;
        let mut r = -q;
        while r < size as isize + q {
            let mut line = String::from("\x1b[30;47m");
            for c in -q..size as isize + q {
                line.push(match (dark(r, c), dark(r + 1, c)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
            }
            line.push_str("\x1b[0m");
            say!("{line}");
            r += 2;
        }
        return Ok(());
    }
    let chars: Vec<char> = value.chars().collect();
    if json_out {
        let mut o = json!({"id": e.id_hex(), "field": field});
        o.as_object_mut().expect("object").insert(
            "characters".into(),
            chars.iter().map(|c| Value::String(c.to_string())).collect(),
        );
        return print_json(o);
    }
    // Groups of 8: the characters spaced out, their positions under them.
    for (g, chunk) in chars.chunks(8).enumerate() {
        let top: String = chunk
            .iter()
            .map(|c| format!("{:^4}", line(&c.to_string()).to_string()))
            .collect();
        let pos: String = (0..chunk.len()).map(|i| format!("{:^4}", g * 8 + i + 1)).collect();
        say!("{top}");
        say!("\x1b[2m{pos}\x1b[0m");
    }
    Ok(())
}

/// `keep` with what `dup` has and it lacks (see `merge-items`).
fn merge_into(keep: &Entry, dup: &Entry) -> Res<Item> {
    let mut it = keep.item.clone();
    // The duplicate's values move here: so does its re-prompt.
    it.reprompt |= dup.item.reprompt;
    for f in &dup.item.fields {
        if it.fields.iter().any(|x| x.label == f.label && x.value == f.value) {
            continue;
        }
        let label = if it.field(&f.label).is_some() {
            let mut l = format!("{} (from {})", f.label, dup.item.title);
            l.truncate(l.char_indices().nth(200).map_or(l.len(), |(i, _)| i));
            l
        } else {
            f.label.clone()
        };
        // A label taken twice (by the same merge before) is left alone.
        if it.field(&label).is_some() {
            continue;
        }
        it.set_field(&label, f.value.clone(), Some(f.kind.clone()))
            .map_err(rng)?;
    }
    for u in &dup.item.urls {
        if !it.urls.iter().any(|x| x.url == u.url) {
            it.urls.push(u.clone());
        }
    }
    for t in &dup.item.tags {
        if !it.tags.contains(t) {
            it.tags.push(t.clone());
        }
    }
    let (kid, did) = (keep.id_hex(), dup.id_hex());
    for l in &dup.item.links {
        if *l != kid && *l != did && !it.links.contains(l) {
            it.links.push(l.clone());
        }
    }
    it.links.retain(|l| *l != did);
    match (&it.notes, &dup.item.notes) {
        (_, None) => {}
        (Some(a), Some(b)) if a == b => {}
        (None, Some(b)) => it.notes = Some(b.clone()),
        (Some(a), Some(b)) => {
            let mut n = zeroize::Zeroizing::new(String::with_capacity(a.len() + b.len() + 64));
            n.push_str(a);
            n.push_str("\n\n--- merged from ");
            n.push_str(&dup.item.title);
            n.push_str(" ---\n");
            n.push_str(b);
            it.notes = Some(n);
        }
    }
    it.favorite |= dup.item.favorite;
    it.reprompt |= dup.item.reprompt;
    Ok(it)
}

/// `--link`: each named item's id, once; never the item itself.
fn apply_links(item: &mut Item, a: &ItemArgs, v: &Vault, own: Option<&passback_crypto::keys::Id>) -> Res<()> {
    for l in &a.links {
        let target = v.find(l)?;
        if Some(&target.id) == own {
            return Err(Failure::usage("an item can't be linked to itself"));
        }
        let id = target.id_hex();
        if !item.links.contains(&id) {
            item.links.push(id);
        }
    }
    if item.links.len() > passback_vault::item::MAX_LINKS {
        return Err(Failure::usage(format!(
            "at most {} links per item",
            passback_vault::item::MAX_LINKS
        )));
    }
    Ok(())
}

thread_local! {
    /// Whether the master password was typed (and checked) in this command, as an
    /// item with re-prompt needs.
    static PASSWORD_NOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The running command checked the master password (or a quick confirmation): its
/// client is authenticated for this request even where no approval can be kept (a
/// terminal session that can't be told).
pub(crate) fn password_now() -> bool {
    PASSWORD_NOW.with(std::cell::Cell::get)
}

/// For an item with re-prompt: the master password, again, unless it was typed in
/// this command (a plain command unlocks with it; an unlocked `shell`, daemon client
/// or browser doesn't).
fn reprompt(v: &mut Vault, e: &Entry, args: &VaultArgs, input: &mut Input) -> Res<()> {
    if PASSWORD_NOW.with(|p| p.get()) {
        return Ok(());
    }
    // The item itself, or an item one of its references reads from.
    if !v.needs_reprompt(&e.id, &e.item)? {
        return Ok(());
    }
    confirm_again(v, args, input)
}

/// The master password again (or quick confirmation), unless it was typed in this
/// command: for a step that reveals or unprotects re-prompt items.
fn confirm_again(v: &mut Vault, args: &VaultArgs, input: &mut Input) -> Res<()> {
    if PASSWORD_NOW.with(|p| p.get()) {
        return Ok(());
    }
    if quick::try_confirm(v, input)? {
        PASSWORD_NOW.with(|p| p.set(true));
        return Ok(());
    }
    let kf = key_file(args)?;
    let password = input
        .secret("Master password (this item asks for it again): ")
        .map_err(|_| Failure::usage("this item asks for the master password again"))?;
    v.check_password(&password, kf.as_deref().map(|k| k.as_slice()))?;
    PASSWORD_NOW.with(|p| p.set(true));
    Ok(())
}

/// Read secret values (in argument order), then notes, from the terminal or stdin.
fn apply_secrets(item: &mut Item, a: &ItemArgs, input: &mut Input) -> Res<()> {
    for label in &a.secrets {
        let label = label.trim();
        let value = input.secret_value(&format!("{}: ", line(label)))?;
        // Keep a concealed kind the field already has (or its template gives it), e.g.
        // `totp` or a kind from a newer Passback; otherwise make it a secret.
        let keep = item.kind_for(label).is_some_and(|k| k.is_concealed());
        let kind = (!keep).then_some(FieldKind::Secret);
        item.set_field(label, value, kind).map_err(rng)?;
    }
    for label in &a.new_secrets {
        let label = label.trim();
        let value = input.secret_value(&format!("{}: ", line(label)))?;
        add_new_field(item, label, value, FieldKind::Secret)?;
    }
    if a.totp {
        let value = input.secret_value("One-time password seed (otpauth:// URI or base32 secret): ")?;
        // The error never quotes the value: it is the seed.
        Otp::parse(&value).map_err(|e| Failure::usage(e.to_string()))?;
        // Replaces the item's one-time password if it has one.
        let label = item
            .fields
            .iter()
            .find(|f| f.kind == FieldKind::Totp)
            .map_or_else(|| "one-time password".to_owned(), |f| f.id.clone());
        item.set_field(&label, value, Some(FieldKind::Totp)).map_err(rng)?;
    }
    if let Some(p) = &a.notes_file {
        let notes = if p.as_os_str() == "-" {
            input.rest()?
        } else {
            let f = open_user_file(p).map_err(|e| Failure::other(format!("cannot read notes file: {e}")))?;
            utf8(read_bounded(f, MAX_STDIN, "the notes file")?, "the notes file")?
        };
        item.notes = (!notes.is_empty()).then_some(notes);
    }
    Ok(())
}

/// `--field` on a stored field that is a reference: refused if the reference leads
/// to a secret, or can't be resolved (it might): the new value would then be a
/// secret typed on the command line.
fn refuse_secret_refs(v: &Vault, e: &Entry, a: &ItemArgs) -> Res<()> {
    for f in &a.fields {
        let (label, _) = split_field(f)?;
        let Some(field) = e.item.field(label) else { continue };
        if !passback_vault::refs::has_refs(&field.value) {
            continue;
        }
        if v.resolve(&e.id, &e.item, field).is_ok_and(|r| !r.secret) {
            continue;
        }
        return Err(Failure::usage(format!(
            "{label:?} refers to a secret field; command-line arguments are visible to other programs. \
             Use --secret {label:?} instead"
        )));
    }
    Ok(())
}

/// `--section`: the fields this command set go in the section.
fn apply_section(item: &mut Item, a: &ItemArgs) -> Res<()> {
    let Some(label) = &a.section else { return Ok(()) };
    let mut names: Vec<String> = a
        .fields
        .iter()
        .filter_map(|f| f.split_once('=').map(|(l, _)| l.trim().to_owned()))
        .collect();
    names.extend(a.secrets.iter().map(|l| l.trim().to_owned()));
    names.extend(
        a.refs
            .iter()
            .filter_map(|r| r.split_once('=').map(|(l, _)| l.trim().to_owned())),
    );
    names.extend(a.generate.iter().map(|g| g.trim().to_owned()));
    names.extend(
        a.template_fields
            .iter()
            .filter_map(|t| split_template_field(t).ok().map(|(l, _)| l.to_owned())),
    );
    if a.totp
        && let Some(f) = item.fields.iter().find(|f| f.kind == FieldKind::Totp)
    {
        names.push(f.id.clone());
    }
    if names.is_empty() {
        return Err(Failure::usage(
            "--section needs fields to put in it (--field, --secret, ...)",
        ));
    }
    let id = item.section_named(label).map_err(|e| Failure::usage(e.to_string()))?;
    // The same id-first resolution every edit uses, so the field set is the one moved.
    let targets: Vec<String> = names
        .iter()
        .filter_map(|name| item.field(name).map(|f| f.id.clone()))
        .collect();
    for f in item.fields.iter_mut().filter(|f| targets.contains(&f.id)) {
        f.section = Some(id.clone());
    }
    Ok(())
}

/// `--template-field`: fields of a template (values empty). Only templates have them.
fn apply_template_fields(item: &mut Item, a: &ItemArgs) -> Res<()> {
    if a.template_fields.is_empty() {
        return Ok(());
    }
    if item.kind != ItemType::Template {
        return Err(Failure::usage("--template-field is only for template items"));
    }
    for t in &a.template_fields {
        let (label, kind) = split_template_field(t)?;
        let Some(pos) = item.fields.iter().position(|f| f.label.eq_ignore_ascii_case(label)) else {
            let kind = kind.unwrap_or(FieldKind::Text);
            item.push_field(label, Zeroizing::new(String::new()), kind, Default::default())
                .map_err(rng)?;
            continue;
        };
        // Declaring a field again keeps its kind unless one is given; a kind that would
        // show a stored secret value in the clear is refused.
        let Some(kind) = kind else { continue };
        let f = &item.fields[pos];
        if item.is_secret(f) && !kind.is_concealed() && !f.value.is_empty() {
            return Err(Failure::usage(format!(
                "{label:?} holds a secret value; it can't become a {kind} field (clear it with --unset first)"
            )));
        }
        item.fields[pos].kind = kind;
    }
    Ok(())
}

/// `--from-template`: the template's fields (labels and kinds, empty values) for the
/// fields the item doesn't have yet.
fn apply_from_template(item: &mut Item, template: &Entry) -> Res<()> {
    if template.item.kind != ItemType::Template {
        return Err(Failure::usage(format!(
            "{:?} is not a template (add one with `add template`)",
            template.item.title
        )));
    }
    for f in &template.item.fields {
        if item.field(&f.label).is_none() {
            item.push_field(
                &f.label,
                Zeroizing::new(String::new()),
                f.kind.clone(),
                Default::default(),
            )
            .map_err(rng)?;
        }
    }
    item.extra.insert("template".into(), Value::String(template.id_hex()));
    Ok(())
}

/// `--ref`: fields that point at another item's field.
fn apply_refs(item: &mut Item, a: &ItemArgs, v: &Vault) -> Res<()> {
    for r in &a.refs {
        let (label, target, field) = split_ref(r)?;
        let t = v.find(target)?;
        let fid = match t.item.field(field) {
            Some(f) => f.id.clone(),
            None => match field.to_ascii_lowercase().as_str() {
                part @ ("title" | "notes" | "url") => part.to_owned(),
                _ => {
                    return Err(VaultError::NoSuchItem(format!("{} / field {}", t.item.title, field)).into());
                }
            },
        };
        if !passback_vault::refs::referable(&fid) {
            return Err(Failure::usage(format!(
                "field {field:?} has an id references can't name (imported?); copy its value instead"
            )));
        }
        let value = passback_vault::refs::reference(&t.id, &fid);
        item.set_field(label, Zeroizing::new(value), Some(FieldKind::Reference))
            .map_err(rng)?;
    }
    Ok(())
}

/// `--generate`: a new password for the field, kept in the generator history first,
/// so it isn't lost if saving the item then fails.
fn apply_generated(item: &mut Item, a: &ItemArgs, v: &mut Vault) -> Res<()> {
    let Some(label) = &a.generate else { return Ok(()) };
    let label = label.trim();
    let g = PasswordSpec::default().generate(&mut OsRng).map_err(gen_err)?;
    v.record_generated("password", &g.value, now_ms())?;
    let keep = item.kind_for(label).is_some_and(|k| k.is_concealed());
    item.set_field(label, g.value, (!keep).then_some(FieldKind::Secret))
        .map_err(rng)
}

/// Print a generated value: alone on stdout (so it pipes), details on stderr.
fn print_generated(json_out: bool, kind: &str, g: &Generated, saved: bool) -> Res<()> {
    if json_out {
        let mut o = json!({"type": kind, "entropy_bits": (g.entropy_bits * 100.0).round() / 100.0, "saved": saved});
        o.as_object_mut()
            .expect("object")
            .insert("value".into(), Value::String(g.value.to_string()));
        return print_json(o);
    }
    say!("{}", g.value.as_str());
    if crate::io::stderr_is_terminal() {
        note!("passback: {:.1} bits of entropy", g.entropy_bits);
    }
    if saved {
        note!("passback: kept in the generator history");
    }
    Ok(())
}

/// Write a new owner-only file: created in a private staging folder and linked into
/// place, so it is never readable by anyone else, not even for a moment, and never
/// replaces a file; refused where owner-only can't be kept (FAT, exFAT...).
fn write_new_file(out: &Path, data: &[u8]) -> Res<()> {
    passback_harden::fs::write_new_private(out, data).map_err(|err| match err.kind() {
        std::io::ErrorKind::AlreadyExists => {
            Failure::usage("--out exists; give a new file name (it is never overwritten)")
        }
        std::io::ErrorKind::PermissionDenied => Failure::other(
            "the file couldn't be made readable by you only (this file system may not support it); choose another location",
        ),
        _ => Failure::other(format!("cannot write the file: {err}")),
    })
}

/// Item rules (title, folder, dates...) broken by user input are usage errors.
fn validate(item: &Item) -> Res<()> {
    item.validate().map_err(|e| Failure::usage(e.to_string()))
}

/// The username shown in lists: a reference is resolved, and left out if it
/// resolves through a secret or can't be resolved.
fn list_username(v: &Vault, e: &Entry) -> Option<String> {
    let name = e.item.username()?;
    if !passback_vault::refs::has_refs(name) {
        return Some(name.to_owned());
    }
    let f = e.item.fields.iter().find(|f| f.value.as_str() == name)?;
    v.resolve(&e.id, &e.item, f)
        .ok()
        .filter(|r| !r.secret)
        .map(|r| r.value.to_string())
}

fn summary(v: &Vault, e: &Entry) -> Value {
    let it = &e.item;
    json!({
        "id": e.id_hex(),
        "title": it.title,
        "type": it.kind.as_str(),
        "folder": it.folder,
        "tags": it.tags,
        "favorite": it.favorite,
        "username": list_username(v, e),
        "url": it.urls.first().map(|u| &u.url),
        "trashed": it.trashed_at.is_some(),
        "archived": it.archived,
        "expires": it.expires,
        "version": e.version,
        "updated": it.updated,
    })
}

/// A field's value as shown: references resolved (unless `raw`), and whether it is
/// secret (its own rule, or anything it resolved through). An unresolvable reference
/// shows the stored text and the reason.
struct ShownField {
    value: Zeroizing<String>,
    secret: bool,
    ref_error: Option<String>,
}

fn shown_fields(v: &Vault, e: &Entry, raw: bool) -> Vec<ShownField> {
    e.item
        .fields
        .iter()
        .map(|f| {
            let own = e.item.is_secret(f);
            // `--raw` changes what is shown, never whether it is concealed: that is
            // still decided by where the reference leads (or concealed if it leads
            // nowhere).
            if raw && passback_vault::refs::has_refs(&f.value) {
                let secret = v.resolve(&e.id, &e.item, f).map_or(true, |r| r.secret);
                return ShownField {
                    value: f.value.clone(),
                    secret,
                    ref_error: None,
                };
            }
            if !passback_vault::refs::has_refs(&f.value) {
                return ShownField {
                    value: f.value.clone(),
                    secret: own,
                    ref_error: None,
                };
            }
            match v.resolve(&e.id, &e.item, f) {
                Ok(r) => ShownField {
                    value: r.value,
                    secret: r.secret,
                    ref_error: None,
                },
                // Unresolved, it might have led to a secret: hidden unless revealed.
                Err(err) => ShownField {
                    value: f.value.clone(),
                    secret: true,
                    ref_error: Some(err.to_string()),
                },
            }
        })
        .collect()
}

fn full(v: &Vault, e: &Entry, shown: &[ShownField], reveal: bool) -> Value {
    let it = &e.item;
    let fields: Vec<Value> = it
        .fields
        .iter()
        .zip(shown)
        .map(|(f, s)| {
            // The same rule that keeps it off the command line (`Item::is_secret`),
            // plus anything a reference resolved through.
            let hide = s.secret && !reveal;
            let mut o = json!({
                "id": f.id,
                "label": f.label,
                "kind": f.kind.as_str(),
                "concealed": s.secret,
            });
            let o_map = o.as_object_mut().expect("object");
            if let Some(sec) = f.section.as_deref().and_then(|id| it.section_label(id)) {
                o_map.insert("section".into(), sec.into());
            }
            if let Some(err) = &s.ref_error {
                o_map.insert("ref_error".into(), err.clone().into());
            }
            // Inserted directly (not through `json!`, which would clone it into a
            // temporary that is freed unwiped); `print_json` wipes this one copy.
            let value = if hide {
                Value::Null
            } else {
                Value::String(s.value.to_string())
            };
            o_map.insert("value".into(), value);
            o
        })
        .collect();
    let mut out = summary(v, e);
    let o = out.as_object_mut().expect("object");
    o.insert("vault".into(), hex::encode(e.vault).into());
    o.insert("fields".into(), fields.into());
    o.insert(
        "urls".into(),
        it.urls.iter().map(|u| u.url.clone()).collect::<Vec<_>>().into(),
    );
    o.insert(
        "notes".into(),
        it.notes.as_ref().filter(|_| reveal).map(|n| n.to_string()).into(),
    );
    o.insert("has_notes".into(), it.notes.is_some().into());
    o.insert("exclude".into(), it.exclude.clone().into());
    o.insert(
        "attachments".into(),
        it.attachments
            .iter()
            .map(|a| json!({"id": a.id, "name": a.name, "size": a.size, "present": v.attachment_present(e, a)}))
            .collect::<Vec<_>>()
            .into(),
    );
    o.insert("created".into(), it.created.into());
    o.insert("reprompt".into(), it.reprompt.into());
    let (links, linked_from) = links_of(v, e);
    o.insert("links".into(), links.into());
    o.insert("linked_from".into(), linked_from.into());
    out
}

/// An item's links (`{id, title}`, title `null` if the item is gone) and the items
/// that link to it.
fn links_of(v: &Vault, e: &Entry) -> (Vec<Value>, Vec<Value>) {
    let all = v.items().unwrap_or_default();
    let title = |id: &str| all.iter().find(|x| x.id_hex() == id).map(|x| x.item.title.clone());
    let links = e
        .item
        .links
        .iter()
        .map(|l| json!({"id": l, "title": title(l)}))
        .collect();
    let me = e.id_hex();
    let from = all
        .iter()
        .filter(|x| x.id != e.id && x.item.links.contains(&me))
        .map(|x| json!({"id": x.id_hex(), "title": x.item.title}))
        .collect();
    (links, from)
}

fn print_item(v: &Vault, e: &Entry, shown: &[ShownField], reveal: bool) -> Res<()> {
    let it = &e.item;
    say!("{}  ({})", line(&it.title), line(it.kind.as_str()));
    say!("id:       {}", e.id_hex());
    if let Some(f) = &it.folder {
        say!("folder:   {}", line(f));
    }
    if !it.tags.is_empty() {
        say!("tags:     {}", line(&it.tags.join(", ")));
    }
    for u in &it.urls {
        say!("url:      {}", line(&u.url));
    }
    // Fields without a section first, then each section's, in section order.
    let groups = std::iter::once(None).chain(it.sections.iter().map(Some));
    for group in groups {
        let in_group: Vec<(&passback_vault::item::Field, &ShownField)> = it
            .fields
            .iter()
            .zip(shown)
            .filter(|(f, _)| match group {
                None => f.section.as_deref().and_then(|id| it.section_label(id)).is_none(),
                Some(sec) => f.section.as_deref() == Some(sec.id.as_str()),
            })
            .collect();
        if in_group.is_empty() {
            continue;
        }
        if let Some(sec) = group {
            say!("[{}]", line(&sec.label));
        }
        for (f, s) in in_group {
            let value = if s.secret && !reveal {
                "******** (hidden; use --reveal or --field)"
            } else {
                s.value.as_str()
            };
            say!("{}: {}", line(&f.label), line(value));
            if let Some(err) = &s.ref_error {
                say!("  (unresolved: {})", line(err));
            }
        }
    }
    if let Some(x) = &it.expires {
        say!("expires:  {}", line(x));
    }
    if !it.exclude.is_empty() {
        say!("reports:  excluded from {}", line(&it.exclude.join(", ")));
    }
    if it.trashed_at.is_some() {
        say!("(in the trash)");
    }
    for a in &it.attachments {
        say!("attachment: {}  ({} bytes)", line(&a.name), a.size);
    }
    if it.reprompt {
        say!("(asks for the master password again before showing secrets)");
    }
    let (links, from) = links_of(v, e);
    for (what, list) in [("linked:  ", links), ("linked from:", from)] {
        for l in list {
            let id = l["id"].as_str().unwrap_or_default();
            match l["title"].as_str() {
                Some(t) => say!("{what} {} ({})", line(t), &id[..8.min(id.len())]),
                None => say!("{what} {} (gone)", &id[..8.min(id.len())]),
            }
        }
    }
    match &it.notes {
        Some(n) if reveal => say!("notes:\n{}", Shown(n.as_str(), true)),
        Some(_) => say!("notes:    (hidden; use --reveal or --field notes)"),
        None => {}
    }
    Ok(())
}

fn print_list(v: &Vault, json_out: bool, shown: &[Entry]) -> Res<()> {
    if json_out {
        return print_json(Value::Array(shown.iter().map(|e| summary(v, e)).collect()));
    }
    for e in shown {
        let user = list_username(v, e)
            .map(|u| format!("  {}", line(&u)))
            .unwrap_or_default();
        say!(
            "{}  {:<16} {}{user}",
            &e.id_hex()[..8],
            line(e.item.kind.as_str()).to_string(),
            line(&e.item.title)
        );
    }
    Ok(())
}

fn vault_changed(json_out: bool, id: &passback_crypto::keys::Id, name: &str, status: &str) -> Res<()> {
    if json_out {
        print_json(json!({"id": hex::encode(id), "name": name.trim(), "status": status}))
    } else {
        say!("{status}: vault {} ({})", line(name.trim()), hex::encode(id));
        Ok(())
    }
}

fn changed(json_out: bool, e: &Entry, status: &str) -> Res<()> {
    if json_out {
        print_json(json!({"id": e.id_hex(), "title": e.item.title, "version": e.version, "status": status}))?;
    } else {
        say!("{status}: {} ({})", line(&e.item.title), e.id_hex());
    }
    Ok(())
}

/// Run a vault command.
pub fn run(cmd: VaultCmd, args: &VaultArgs, json_out: bool) -> Res<()> {
    // Lines `--password-stdin` must hold, whether the notes follow; `None` for a
    // command that reads no secret at all.
    let stdin = match &cmd {
        VaultCmd::Add { edit, .. } | VaultCmd::Edit { edit, .. } => Some((
            1 + edit.secrets.len() + edit.new_secrets.len() + usize::from(edit.totp),
            edit.notes_file.as_deref() == Some(Path::new("-")),
        )),
        VaultCmd::Generate { what, out, .. } => match what {
            None => out.save.then_some((1, false)),
            Some(GenCmd::Password { out, .. } | GenCmd::Passphrase { out, .. } | GenCmd::Username { out, .. }) => {
                out.save.then_some((1, false))
            }
            Some(GenCmd::History { .. } | GenCmd::ClearHistory) => Some((1, false)),
        },
        VaultCmd::Export(a) => Some((transfer::export_lines(a), false)),
        VaultCmd::Import(a) => transfer::import_lines(a).map(|n| (n, false)),
        VaultCmd::ChangePassword
        | VaultCmd::Kdf(_)
        | VaultCmd::Backup(_)
        | VaultCmd::Device(_)
        | VaultCmd::SecretKey(_)
        | VaultCmd::EmergencyKit { .. } => account::stdin_lines(&cmd).map(|n| (n, false)),
        VaultCmd::QuickUnlock(c) => quick::stdin_lines(c).map(|n| (n, false)),
        _ => Some((1, false)),
    };
    if matches!(cmd, VaultCmd::Init { .. }) && args.secret_key_file.is_some() {
        return Err(Failure::usage(
            "init creates a new Secret Key; --secret-key-file is for opening",
        ));
    }
    let Some((lines, notes)) = stdin else {
        if args.password_stdin {
            let hint = if matches!(cmd, VaultCmd::Generate { .. }) {
                " (add --save to keep the value in the vault)"
            } else {
                ""
            };
            return Err(Failure::usage(format!(
                "--password-stdin: this command reads nothing{hint}"
            )));
        }
        let mut input = Input { stdin: None };
        return run_cmd(cmd, args, json_out, &mut input);
    };
    let mut input = Input::new(args.password_stdin, lines, notes)?;
    run_cmd(cmd, args, json_out, &mut input)
}

fn run_cmd(cmd: VaultCmd, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    audit::begin(&cmd);
    crate::held::begin_command();
    PASSWORD_NOW.with(|p| p.set(false));
    match cmd {
        VaultCmd::Init {
            no_secret_key,
            kdf_memory_mib,
            kdf_iterations,
            kdf_parallelism,
        } => {
            let d = KdfParams::DEFAULT;
            let kdf = KdfParams {
                m_kib: kdf_memory_mib.map(|m| m.saturating_mul(1024)).unwrap_or(d.m_kib),
                t: kdf_iterations.unwrap_or(d.t),
                p: kdf_parallelism.unwrap_or(d.p),
            };
            kdf.validate()
                .map_err(|e| Failure::usage(format!("KDF parameters rejected: {e}")))?;
            let paths = paths(args, true)?;
            if paths.vault.exists() {
                return Err(VaultError::AlreadyInitialized(paths.vault).into());
            }
            let kf = key_file(args)?;
            let password = input.secret("New master password: ")?;
            if password.is_empty() {
                return Err(Failure::usage("the master password must not be empty"));
            }
            if input.stdin.is_none() {
                let again = input.secret("Repeat master password: ")?;
                if *again != *password {
                    return Err(Failure::usage("the passwords don't match"));
                }
            }
            // Judge what unlocking uses: the NFKC form (full-width "ｐａｓｓ" is "pass").
            let normalized = passback_crypto::kdf::normalize_password(&password);
            let st = strength::estimate(std::str::from_utf8(&normalized).unwrap_or_default(), &[]);
            if st.is_weak() {
                note!(
                    "passback: warning: this master password is {} (strength {} of 4){}. It is the main \
                     protection if the vault file is stolen; `passback generate passphrase` makes a strong one",
                    st.label(),
                    st.score,
                    st.warning.as_deref().map(|w| format!(": {w}")).unwrap_or_default()
                );
            }
            let (vault, sk) = Vault::init(
                paths,
                &password,
                kf.as_deref().map(|v| v.as_slice()),
                !no_secret_key,
                kdf,
                now_ms(),
            )?;
            let sk_text = sk.as_ref().map(|k| k.to_display());
            let file = vault.paths().vault.display().to_string();
            if json_out {
                print_json(json!({
                    "vault_file": file,
                    "account_id": hex::encode(vault.account().account_id()),
                    "vault_id": hex::encode(vault.default_vault()?),
                    "secret_key": sk_text.as_ref().map(|s| s.as_str()),
                }))?;
            } else {
                say!("created {}", line(&file));
                if let Some(s) = &sk_text {
                    say!("Secret Key: {}", s.as_str());
                }
            }
            if sk_text.is_some() {
                note!(
                    "passback: write the Secret Key down and keep it safe. You need it, with your password, \
                     to open this vault on another device. It is shown only now."
                );
            }
            if kdf.below_default() {
                note!("passback: warning: KDF parameters are below the default; unlocking is cheaper to attack");
            }
        }
        VaultCmd::Add {
            kind,
            edit,
            from_template,
            in_vault,
        } => {
            let kind = parse_type(&kind)?;
            let title = edit.title.clone().ok_or_else(|| Failure::usage("add needs --title"))?;
            // Everything that needs no vault is checked before the (slow) unlock.
            check_args(&edit)?;
            let mut scratch = Item::new(kind.clone(), &title, 0);
            apply_template_fields(&mut scratch, &edit)?;
            apply_plain(&mut scratch, &edit)?;
            validate(&scratch)?;
            let mut v = open(args, input)?;
            let vault = match &in_vault {
                Some(name) => v.vault_named(name)?,
                None => v.default_vault()?,
            };
            let mut item = Item::new(kind, &title, 0);
            if let Some(t) = &from_template {
                let t = v.find(t)?;
                apply_from_template(&mut item, &t)?;
            }
            apply_template_fields(&mut item, &edit)?;
            apply_plain(&mut item, &edit)?;
            apply_secrets(&mut item, &edit, input)?;
            apply_refs(&mut item, &edit, &v)?;
            apply_generated(&mut item, &edit, &mut v)?;
            apply_section(&mut item, &edit)?;
            apply_links(&mut item, &edit, &v, None)?;
            validate(&item)?;
            let e = v.add_item(&vault, item, now_ms())?;
            changed(json_out, &e, "added")?;
        }
        VaultCmd::Get {
            item,
            field,
            reveal,
            raw,
            qr,
            large,
        } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            if field.is_some() || reveal {
                reprompt(&mut v, &e, args, input)?;
            }
            match field {
                Some(name) if e.item.field(&name).is_none() && name.eq_ignore_ascii_case("notes") => {
                    let notes = e.item.notes.as_ref().map(|n| n.as_str()).unwrap_or_default();
                    if qr || large {
                        show_big(json_out, &e, "notes", notes, qr)?;
                    } else if json_out {
                        print_json(json!({"id": e.id_hex(), "field": "notes", "value": notes}))?;
                    } else {
                        // Exactly as stored; a newline is added only if the notes lack one.
                        say!("{}", notes.strip_suffix('\n').unwrap_or(notes));
                    }
                }
                Some(name) => {
                    let f = e
                        .item
                        .field(&name)
                        .ok_or_else(|| VaultError::NoSuchItem(format!("{} / field {name}", e.item.title)))?;
                    // A reference that can't be resolved fails: a script must never
                    // get the stored `{REF:...}` text as if it were the value.
                    let value = if raw {
                        f.value.clone()
                    } else {
                        v.resolve(&e.id, &e.item, f)?.value
                    };
                    if qr || large {
                        show_big(json_out, &e, &f.id, &value, qr)?;
                    } else if json_out {
                        let mut o = json!({
                            "id": e.id_hex(), "field": f.id, "label": f.label, "kind": f.kind.as_str(),
                        });
                        o.as_object_mut()
                            .expect("object")
                            .insert("value".into(), Value::String(value.to_string()));
                        print_json(o)?;
                    } else {
                        say!("{}", value.as_str());
                    }
                }
                None => {
                    let shown = shown_fields(&v, &e, raw);
                    if json_out {
                        print_json(full(&v, &e, &shown, reveal))?;
                    } else {
                        print_item(&v, &e, &shown, reveal)?;
                    }
                }
            }
        }
        VaultCmd::List {
            kind,
            folder,
            tag,
            favorite,
            trash,
            archived,
            in_vault,
        } => {
            let kind = kind.as_deref().map(parse_type).transpose()?;
            let v = open(args, input)?;
            let only = in_vault.as_deref().map(|n| v.vault_named(n)).transpose()?;
            let folder = folder.map(|f| f.trim_matches('/').to_lowercase());
            let (all, unreadable) = v.items_and_unreadable()?;
            if !unreadable.is_empty() {
                note!(
                    "passback: {} item(s) can't be read by this version of Passback (upgrade to see them):",
                    unreadable.len()
                );
                for (id, why) in &unreadable {
                    note!("  {}  {}", hex::encode(id), line(why));
                }
            }
            let shown: Vec<Entry> = all
                .into_iter()
                .filter(|e| only.is_none_or(|o| e.vault == o))
                .filter(|e| e.item.trashed_at.is_some() == trash)
                .filter(|e| archived || trash || !e.item.archived)
                .filter(|e| kind.as_ref().is_none_or(|k| &e.item.kind == k))
                .filter(|e| !favorite || e.item.favorite)
                .filter(|e| {
                    tag.as_ref()
                        .is_none_or(|t| e.item.tags.iter().any(|x| x.eq_ignore_ascii_case(t)))
                })
                .filter(|e| {
                    folder.as_ref().is_none_or(|want| {
                        e.item.folder.as_ref().is_some_and(|f| {
                            let f = f.to_lowercase();
                            f == *want || f.starts_with(&format!("{want}/"))
                        })
                    })
                })
                .collect();
            print_list(&v, json_out, &shown)?;
        }
        VaultCmd::Search { query, notes } => {
            let q = query.join(" ");
            let parsed = Query::parse(&q).map_err(|e| Failure::usage(e.to_string()))?;
            let v = open(args, input)?;
            let names: Vec<(passback_crypto::keys::Id, String)> =
                v.vaults()?.into_iter().map(|x| (x.id, x.name.to_lowercase())).collect();
            let today = utc(now_ms())[..10].to_owned();
            let (all, unreadable) = v.items_and_unreadable()?;
            if !unreadable.is_empty() {
                note!(
                    "passback: {} item(s) can't be read by this version of Passback and weren't searched",
                    unreadable.len()
                );
            }
            let shown: Vec<Entry> = all
                .into_iter()
                .filter(|e| {
                    let vault_name = names.iter().find(|(id, _)| *id == e.vault).map_or("", |(_, n)| n);
                    let cx = SearchContext {
                        today: &today,
                        vault_name,
                        notes,
                    };
                    parsed.matches(&e.item, &cx)
                })
                .collect();
            print_list(&v, json_out, &shown)?;
        }
        VaultCmd::Folders => {
            let v = open(args, input)?;
            let mut counts: std::collections::BTreeMap<String, (String, usize)> = Default::default();
            for e in v.items()?.iter().filter(|e| e.item.trashed_at.is_none()) {
                let Some(folder) = &e.item.folder else { continue };
                // Each item counts in its folder and every parent folder.
                let mut path = String::new();
                for seg in folder.split('/') {
                    if !path.is_empty() {
                        path.push('/');
                    }
                    path.push_str(seg);
                    let slot = counts.entry(path.to_lowercase()).or_insert_with(|| (path.clone(), 0));
                    slot.1 += 1;
                }
            }
            if json_out {
                print_json(Value::Array(
                    counts.values().map(|(f, n)| json!({"folder": f, "items": n})).collect(),
                ))?;
            } else {
                for (f, n) in counts.values() {
                    say!("{n:>5}  {}", line(f));
                }
            }
        }
        VaultCmd::Tags => {
            let v = open(args, input)?;
            let mut counts: std::collections::BTreeMap<String, (String, usize)> = Default::default();
            for e in v.items()?.iter().filter(|e| e.item.trashed_at.is_none()) {
                let mut seen = std::collections::BTreeSet::new();
                for t in &e.item.tags {
                    if seen.insert(t.to_lowercase()) {
                        counts.entry(t.to_lowercase()).or_insert_with(|| (t.clone(), 0)).1 += 1;
                    }
                }
            }
            if json_out {
                print_json(Value::Array(
                    counts.values().map(|(t, n)| json!({"tag": t, "items": n})).collect(),
                ))?;
            } else {
                for (t, n) in counts.values() {
                    say!("{n:>5}  {}", line(t));
                }
            }
        }
        VaultCmd::Vaults(cmd) => {
            // Names are checked before the (slow) unlock.
            if let VaultsCmd::Create { name } | VaultsCmd::Rename { name, .. } = &cmd
                && (name.trim().is_empty()
                    || name.len() > passback_vault::item::MAX_NAME
                    || name.chars().any(char::is_control))
            {
                return Err(Failure::usage(
                    "a vault name must be non-empty, at most 1024 bytes, without control characters",
                ));
            }
            let mut v = open(args, input)?;
            match cmd {
                VaultsCmd::List => {
                    let all = v.vaults()?;
                    if json_out {
                        print_json(Value::Array(
                            all.iter()
                                .map(|x| {
                                    json!({"id": hex::encode(x.id), "name": x.name, "default": x.default, "items": x.items})
                                })
                                .collect(),
                        ))?;
                    } else {
                        for x in &all {
                            let mark = if x.default { "  (default)" } else { "" };
                            say!("{}  {:>5}  {}{mark}", &hex::encode(x.id)[..8], x.items, line(&x.name));
                        }
                    }
                }
                VaultsCmd::Create { name } => {
                    let id = v.create_named_vault(&name, now_ms())?;
                    vault_changed(json_out, &id, &name, "created")?;
                }
                VaultsCmd::Rename { target, name } => {
                    let id = v.vault_named(&target)?;
                    v.rename_vault(&id, &name, now_ms())?;
                    vault_changed(json_out, &id, &name, "renamed")?;
                }
                VaultsCmd::Delete { target } => {
                    let id = v.vault_named(&target)?;
                    let name = v
                        .vaults()?
                        .into_iter()
                        .find(|x| x.id == id)
                        .map(|x| x.name)
                        .unwrap_or_default();
                    v.delete_vault(&id, now_ms())?;
                    vault_changed(json_out, &id, &name, "deleted")?;
                }
                VaultsCmd::Default { target } => {
                    let id = v.vault_named(&target)?;
                    v.set_default_vault(&id, now_ms())?;
                    let name = v
                        .vaults()?
                        .into_iter()
                        .find(|x| x.id == id)
                        .map(|x| x.name)
                        .unwrap_or_default();
                    vault_changed(json_out, &id, &name, "default")?;
                }
            }
        }
        VaultCmd::Move { item, to } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            let target = v.vault_named(&to)?;
            let (moved, kept) = v.move_item(&e, &target, now_ms())?;
            if !kept {
                note!(
                    "passback: the item has a new id {} (the target vault used its old id before); references to it must be redone",
                    moved.id_hex()
                );
            }
            changed(json_out, &moved, "moved")?;
        }
        VaultCmd::Attach { item, file, name } => {
            let name = match name {
                Some(n) => n,
                None => file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .ok_or_else(|| Failure::usage("give --name: the path has no file name"))?,
            };
            if name.trim().is_empty() || name.chars().any(char::is_control) {
                return Err(Failure::usage("the attachment name is empty or has control characters"));
            }
            if name.len() > passback_vault::item::MAX_NAME {
                return Err(Failure::usage("the attachment name is too long"));
            }
            if file.as_os_str() == "-" {
                return Err(Failure::usage("attach reads a file, not stdin"));
            }
            let f = open_user_file(&file).map_err(|e| Failure::other(format!("cannot read the file: {e}")))?;
            let data = read_bounded(
                f,
                passback_vault::attachments::MAX_ATTACHMENT,
                "the file (25 MiB at most)",
            )?;
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            let e = v.attach(&e, &name, &data, now_ms())?;
            changed(json_out, &e, "attached")?;
        }
        VaultCmd::Detach { item, attachment } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            let e = v.detach(&e, &attachment, now_ms())?;
            changed(json_out, &e, "detached")?;
        }
        VaultCmd::Attachment { item, attachment, out } => {
            let to_stdout = out.as_os_str() == "-";
            if !to_stdout && std::fs::symlink_metadata(&out).is_ok() {
                return Err(Failure::usage(
                    "--out exists; give a new file name (it is never overwritten)",
                ));
            }
            if to_stdout && json_out {
                return Err(Failure::usage(
                    "--out - writes raw bytes; it can't be combined with --json",
                ));
            }
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            reprompt(&mut v, &e, args, input)?;
            let a = passback_vault::attachments::find_attachment(&e.item, &attachment)?;
            let data = v.read_attachment(&e, a)?;
            if to_stdout {
                crate::io::out(&data).map_err(|err| Failure::other(format!("cannot write to stdout: {err}")))?;
            } else {
                // Written in a private staging folder and linked into place: never
                // readable by anyone else, not even for a moment, and never replacing
                // a file; refused where owner-only can't be kept (FAT, exFAT...).
                write_new_file(&out, &data)?;
                if json_out {
                    print_json(
                        json!({"id": e.id_hex(), "attachment": a.id, "name": a.name, "size": a.size, "status": "written"}),
                    )?;
                } else {
                    note!("passback: wrote {} ({} bytes)", line(&a.name), a.size);
                }
            }
        }
        VaultCmd::Edit {
            item,
            edit,
            unset,
            rename,
            expect_version,
            untag,
            remove_url,
            unfavorite,
            archive,
            unarchive,
            include,
            no_reprompt,
            unlink,
        } => {
            check_args(&edit)?;
            report::check_names(&include, "--include")?;
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            if expect_version.is_some_and(|n| n != e.version) {
                return Err(VaultError::Conflict.into());
            }
            // Turning re-prompt off is guarded like what it protects: otherwise an
            // unlocked session (daemon client, browser) could switch it off and then
            // read the secret without the password.
            if no_reprompt {
                reprompt(&mut v, &e, args, input)?;
            }
            let mut it = e.item.clone();
            // Judge `--field` targets on the item as stored, before any `--unset`: removing
            // a secret field and re-adding it from argv must not turn it into plain text.
            apply_plain(&mut e.item.clone(), &edit)?;
            refuse_secret_refs(&v, &e, &edit)?;
            for name in &unset {
                if !it.remove_field(name) {
                    return Err(Failure::usage(format!("the item has no field {name:?}")));
                }
            }
            for r in &rename {
                let (name, new) = r
                    .split_once('=')
                    .ok_or_else(|| Failure::usage("--rename takes FIELD=NEW-NAME"))?;
                match it.rename_field(name, new) {
                    Ok(true) => {}
                    Ok(false) => return Err(Failure::usage(format!("the item has no field {name:?}"))),
                    Err(e) => return Err(Failure::usage(e.to_string())),
                }
            }
            apply_template_fields(&mut it, &edit)?;
            apply_plain(&mut it, &edit)?;
            apply_secrets(&mut it, &edit, input)?;
            apply_refs(&mut it, &edit, &v)?;
            apply_generated(&mut it, &edit, &mut v)?;
            apply_section(&mut it, &edit)?;
            apply_links(&mut it, &edit, &v, Some(&e.id))?;
            for l in &unlink {
                let gone = l.trim().to_ascii_lowercase();
                let id = if gone.len() == 32 && gone.bytes().all(|b| b.is_ascii_hexdigit()) {
                    gone
                } else {
                    v.find(l)?.id_hex()
                };
                if !it.links.contains(&id) {
                    return Err(Failure::usage(format!("the item has no link to {l:?}")));
                }
                it.links.retain(|x| *x != id);
            }
            if no_reprompt {
                it.reprompt = false;
            }
            it.tags.retain(|t| !untag.contains(t));
            it.urls.retain(|u| !remove_url.contains(&u.url));
            if unfavorite {
                it.favorite = false;
            }
            if archive {
                it.archived = true;
            }
            if unarchive {
                it.archived = false;
            }
            for x in &include {
                let x = x.trim().to_ascii_lowercase();
                if x == passback_vault::reports::ALL_CHECKS {
                    it.exclude.clear();
                    continue;
                }
                // `all` stands for every check: spell it out, then drop this one.
                if it.exclude.iter().any(|e| e == passback_vault::reports::ALL_CHECKS) {
                    it.exclude.retain(|e| e != passback_vault::reports::ALL_CHECKS);
                    for c in passback_vault::reports::CHECKS {
                        if !it.exclude.iter().any(|e| e == c) {
                            it.exclude.push(c.to_owned());
                        }
                    }
                }
                it.exclude.retain(|e| *e != x);
            }
            if it == e.item {
                return Err(Failure::usage("nothing to change"));
            }
            validate(&it)?;
            let e = v.update_item(&e, it, now_ms())?;
            changed(json_out, &e, "updated")?;
        }
        VaultCmd::Report(r) => report::run(r, args, json_out, input)?,
        VaultCmd::Export(a) => transfer::export(a, args, json_out, input)?,
        VaultCmd::Import(a) => transfer::import(a, args, json_out, input)?,
        VaultCmd::Merge { file } => transfer::merge(&file, args, json_out, input)?,
        VaultCmd::ChangePassword => account::change_password(args, json_out, input)?,
        VaultCmd::Kdf(c) => account::kdf(c, args, json_out, input)?,
        VaultCmd::Backup(c) => account::backup(c, args, json_out, input)?,
        VaultCmd::Device(c) => account::device(c, args, json_out, input)?,
        VaultCmd::SecretKey(c) => account::secret_key(c, args, json_out, input)?,
        VaultCmd::QuickUnlock(c) => quick::run(c, args, json_out, input)?,
        VaultCmd::EmergencyKit { out } => account::emergency_kit(out, args, json_out, input)?,
        VaultCmd::Audit(c) => audit::run(c, args, json_out, input)?,
        VaultCmd::Ui { .. } => {
            let v = open(args, input)?;
            drop(v);
            let url = crate::daemon::pair_url()
                .ok_or_else(|| Failure::other("the web UI runs in the daemon; start it with `passback serve`"))?;
            if json_out {
                print_json(json!({ "url": url }))?;
            } else {
                say!("{url}");
            }
        }
        VaultCmd::Duplicates => {
            let v = open(args, input)?;
            let groups = passback_vault::reports::duplicates(v.items()?);
            if json_out {
                let g: Vec<Value> = groups
                    .iter()
                    .map(|g| {
                        json!({"reason": g.reason.as_str(), "items": g.items.iter().map(|e| summary(&v, e)).collect::<Vec<_>>()})
                    })
                    .collect();
                print_json(json!({ "groups": g }))?;
            } else if groups.is_empty() {
                say!("no duplicates found");
            } else {
                for g in &groups {
                    say!("{}:", g.reason.as_str());
                    for e in &g.items {
                        say!(
                            "  {}  {}  {}",
                            &e.id_hex()[..8],
                            line(&e.item.title),
                            line(list_username(&v, e).as_deref().unwrap_or(""))
                        );
                    }
                }
                note!("passback: `passback merge-items KEEP DUPLICATE` merges one into the other");
            }
        }
        VaultCmd::MergeItems { keep, duplicate } => {
            let mut v = open(args, input)?;
            let k = v.find(&keep)?;
            let d = v.find(&duplicate)?;
            if k.id == d.id {
                return Err(Failure::usage("the item to keep and the duplicate are the same item"));
            }
            let merged = merge_into(&k, &d)?;
            validate(&merged)?;
            let kept = if merged == k.item {
                k
            } else {
                v.update_item(&k, merged, now_ms())?
            };
            let trashed = v.trash(&d, now_ms())?;
            if !trashed.item.attachments.is_empty() {
                note!("passback: the duplicate's attachments stay with it in the trash; move them before purging it");
            }
            if json_out {
                print_json(json!({"kept": kept.id_hex(), "version": kept.version, "trashed": trashed.id_hex()}))?;
            } else {
                say!(
                    "merged into {}; {} is in the trash",
                    line(&kept.item.title),
                    line(&trashed.item.title)
                );
            }
        }
        VaultCmd::Rm { item } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            let e = v.trash(&e, now_ms())?;
            changed(json_out, &e, "trashed")?;
        }
        VaultCmd::Restore { item } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            let e = v.untrash(&e, now_ms())?;
            changed(json_out, &e, "restored")?;
        }
        VaultCmd::Purge { item } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            let version = v.purge(&e, now_ms())?;
            changed(json_out, &Entry { version, ..e }, "purged")?;
            // The backup made after this command no longer holds it; earlier ones do.
            let earlier = v.backups().map_or(0, |b| b.len());
            if earlier > 0 {
                note!(
                    "passback: the {earlier} backup(s) made before still hold this item; delete them with \
                     `passback backup delete NAME` if it must be gone from this device"
                );
            }
        }
        VaultCmd::History { item, restore } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            if let Some(n) = restore {
                // An old version may predate re-prompt: bringing it back takes the
                // protection off, so it is guarded like a reveal.
                reprompt(&mut v, &e, args, input)?;
                let new = v.restore_version(&e, n, now_ms())?;
                if json_out {
                    print_json(json!({"id": new.id_hex(), "version": new.version, "restored_from": n}))?;
                } else {
                    say!(
                        "restored version {n} of {} as version {}",
                        line(&new.item.title),
                        new.version
                    );
                }
                return Ok(());
            }
            let versions = v.item_history(&e)?;
            if json_out {
                let list: Vec<Value> = versions
                    .iter()
                    .map(|(info, it)| {
                        json!({
                            "version": info.version,
                            "time_ms": info.time_ms,
                            "device": hex::encode(info.device),
                            "deleted": info.deleted,
                            "erased": info.erased,
                            "title": it.as_ref().map(|i| i.title.clone()),
                            "trashed": it.as_ref().is_some_and(|i| i.trashed_at.is_some()),
                        })
                    })
                    .collect();
                print_json(Value::Array(list))?;
            } else {
                for (info, it) in &versions {
                    let what = match it {
                        None if info.erased => "(erased)".to_owned(),
                        None => "(deleted)".to_owned(),
                        Some(i) if i.trashed_at.is_some() => format!("{} (in trash)", line(&i.title)),
                        Some(i) => line(&i.title).to_string(),
                    };
                    say!("v{:<4} {}  {what}", info.version, utc(info.time_ms));
                }
            }
        }
        VaultCmd::Totp { item, field } => {
            let mut v = open(args, input)?;
            let e = v.find(&item)?;
            reprompt(&mut v, &e, args, input)?;
            let f = match &field {
                Some(name) => e.item.field(name),
                None => e.item.fields.iter().find(|f| f.kind == FieldKind::Totp),
            }
            .ok_or_else(|| {
                VaultError::NoSuchItem(format!(
                    "{} / {}",
                    e.item.title,
                    field.as_deref().unwrap_or("one-time password")
                ))
            })?;
            let (fid, label) = (f.id.clone(), f.label.clone());
            // A reference to another item's seed is followed; an HOTP seed must be used
            // from the item that holds it (that is where its counter is saved).
            let seed = if passback_vault::refs::has_refs(&f.value) {
                v.resolve(&e.id, &e.item, f)?.value
            } else {
                f.value.clone()
            };
            let otp = Otp::parse(&seed).map_err(|err| Failure::other(format!("field {label}: {err}")))?;
            if matches!(otp.kind, OtpKind::Hotp { .. }) && passback_vault::refs::has_refs(&f.value) {
                return Err(Failure::other(
                    "this field refers to an HOTP seed in another item; get the code from that item",
                ));
            }
            let (otp, counter) = match otp.kind {
                // Saved before the code is shown (see `use_hotp`).
                OtpKind::Hotp { .. } => {
                    let (_, at, counter) = v.use_hotp(&e, &fid, now_ms())?;
                    (at, Some(counter))
                }
                _ => (otp, None),
            };
            let code = otp.code(now_ms() / 1000);
            if json_out {
                let mut o = json!({
                    "id": e.id_hex(), "field": fid, "type": otp.kind_name(),
                    "remaining": code.remaining, "counter": counter,
                    "period": match otp.kind { OtpKind::Totp { period } => Some(period), OtpKind::Steam => Some(30), OtpKind::Hotp { .. } => None },
                });
                o.as_object_mut()
                    .expect("object")
                    .insert("code".into(), Value::String(code.code.to_string()));
                print_json(o)?;
            } else {
                say!("{}", code.code.as_str());
                if let Some(left) = code.remaining
                    && crate::io::stderr_is_terminal()
                {
                    note!("passback: valid for {left} more second(s)");
                }
            }
        }
        VaultCmd::Generate { what, password, out } => {
            let (kind, g, out) = match what {
                None => ("password", password_spec(&password)?.generate(&mut OsRng), out),
                Some(GenCmd::Password { opts, out }) => ("password", password_spec(&opts)?.generate(&mut OsRng), out),
                Some(GenCmd::Passphrase {
                    words,
                    separator,
                    capitalize,
                    number,
                    out,
                }) => {
                    let spec = PassphraseSpec {
                        words,
                        separator,
                        capitalize,
                        number,
                    };
                    ("passphrase", spec.generate(&mut OsRng), out)
                }
                Some(GenCmd::Username {
                    random,
                    words,
                    length,
                    separator,
                    no_number,
                    out,
                }) => {
                    let spec = if random {
                        UsernameSpec::Random { length }
                    } else {
                        UsernameSpec::Words {
                            words,
                            separator,
                            number: !no_number,
                        }
                    };
                    ("username", spec.generate(&mut OsRng), out)
                }
                Some(GenCmd::History { reveal }) => {
                    let v = open(args, input)?;
                    let h = v.generator_history()?;
                    if json_out {
                        let list: Vec<Value> = h
                            .iter()
                            .map(|e| {
                                let mut o = json!({"type": e.kind, "time_ms": e.time_ms});
                                let value = if reveal {
                                    Value::String(e.value.to_string())
                                } else {
                                    Value::Null
                                };
                                o.as_object_mut().expect("object").insert("value".into(), value);
                                o
                            })
                            .collect();
                        print_json(Value::Array(list))?;
                    } else {
                        for e in &h {
                            let shown = if reveal {
                                e.value.as_str()
                            } else {
                                "******** (hidden; use --reveal)"
                            };
                            say!("{}  {:<10} {}", utc(e.time_ms), line(&e.kind).to_string(), line(shown));
                        }
                    }
                    return Ok(());
                }
                Some(GenCmd::ClearHistory) => {
                    let mut v = open(args, input)?;
                    let n = v.clear_generator_history(now_ms())?;
                    if json_out {
                        print_json(json!({"erased": n}))?;
                    } else {
                        say!("erased {n} value(s) from the generator history");
                    }
                    return Ok(());
                }
            };
            // Generated (and its settings checked) before the slow unlock.
            let g = g.map_err(gen_err)?;
            if out.save {
                let mut v = open(args, input)?;
                v.record_generated(kind, &g.value, now_ms())?;
            }
            print_generated(json_out, kind, &g, out.save)?;
        }
        VaultCmd::Strength => {
            let pw = input.secret("Check password: ")?;
            let st = strength::estimate(&pw, &[]);
            if json_out {
                print_json(json!({
                    "score": st.score,
                    "label": st.label(),
                    "weak": st.is_weak(),
                    "guesses_log10": (st.guesses_log10 * 100.0).round() / 100.0,
                    "crack_time_offline_slow": st.crack_time_offline_slow,
                    "warning": st.warning,
                    "suggestions": st.suggestions,
                }))?;
            } else {
                say!(
                    "{} ({} of 4): about 10^{:.1} guesses; offline against a slow hash: {}",
                    st.label(),
                    st.score,
                    st.guesses_log10,
                    st.crack_time_offline_slow
                );
                if let Some(w) = &st.warning {
                    say!("warning: {w}");
                }
                for x in &st.suggestions {
                    say!("suggestion: {x}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reads_take_exactly_the_limit_and_refuse_one_byte_more() {
        for limit in [MAX_STDIN, MAX_KEY_FILE, MAX_SECRET_KEY_FILE] {
            let at = vec![b'a'; limit as usize];
            assert_eq!(read_bounded(&at[..], limit, "x").ok().unwrap().len(), limit as usize);
            let over = vec![b'a'; limit as usize + 1];
            assert_eq!(read_bounded(&over[..], limit, "x").err().unwrap().code, 2, "{limit}");
        }
    }

    #[test]
    fn a_section_goes_to_the_field_an_edit_resolves_id_first() {
        let mut item = Item::new(ItemType::Login, "T", 1);
        item.push_field("a", Zeroizing::new("1".into()), FieldKind::Text, Default::default())
            .unwrap();
        item.push_field("b", Zeroizing::new("2".into()), FieldKind::Text, Default::default())
            .unwrap();
        // The first field's label is the second field's id.
        let second = item.fields[1].id.clone();
        item.fields[0].label = second.clone();
        let args = ItemArgs {
            fields: vec![format!("{second}=new")],
            section: Some("S".into()),
            ..Default::default()
        };
        apply_plain(&mut item, &args).ok().unwrap();
        apply_section(&mut item, &args).ok().unwrap();
        assert_eq!(item.fields[1].value.as_str(), "new");
        assert!(item.fields[1].section.is_some());
        assert!(
            item.fields[0].section.is_none(),
            "the field only named by label isn't moved"
        );
    }

    #[test]
    fn a_new_secret_value_keeps_the_fields_concealed_kind() {
        let json = br#"{"v":1,"type":"login","title":"t","created":1,"updated":1,"fields":[
            {"id":"a","label":"2fa","kind":"totp","value":"old"},
            {"id":"b","label":"seed","kind":"seed-phrase","value":"old"},
            {"id":"c","label":"note","kind":"text","value":"old"}]}"#;
        let mut item = Item::from_json(json).unwrap();
        let args = ItemArgs {
            secrets: vec!["2fa".into(), "seed".into(), "note".into(), "pin".into()],
            ..Default::default()
        };
        let lines = ["n1", "n2", "n3", "n4"].map(|l| Zeroizing::new(l.to_owned()));
        let mut input = Input {
            stdin: Some(StdinInput {
                lines: lines.into_iter().collect(),
                rest: None,
            }),
        };
        assert!(apply_secrets(&mut item, &args, &mut input).is_ok());
        let kinds: Vec<&str> = item.fields.iter().map(|f| f.kind.as_str()).collect();
        // Existing concealed kinds stay; a plain field and a new field become secret.
        assert_eq!(kinds, ["totp", "seed-phrase", "secret", "secret"]);
        assert_eq!(item.field("seed").unwrap().value.as_str(), "n2");
    }

    #[test]
    fn utc_dates_are_correct_across_leap_years_and_month_ends() {
        for (ms, want) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_782_400_000, "2000-02-29 00:00 UTC"),
            (1_709_251_199_000, "2024-02-29 23:59 UTC"),
            (4_102_444_800_000, "2100-01-01 00:00 UTC"),
        ] {
            assert_eq!(super::utc(ms), want);
        }
    }
}
