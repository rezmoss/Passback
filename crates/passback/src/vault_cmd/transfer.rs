//! `passback export` and `passback import`.
//!
//! stdin with `--password-stdin`: the vault's master password, then (an encrypted
//! export, or importing one) the export file's password. A `.pbv` export's Secret
//! Key comes from `--export-secret-key-file` or the terminal, never this stream.

use std::path::PathBuf;

use clap::Args;
use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
use passback_vault::{
    VaultError,
    transfer::{Format, ImportError, ImportSet, MAX_IMPORT, MAX_PBV_IMPORT, pbv_needs, read_pbv},
};
use serde_json::json;

use super::{
    Failure, Input, Res, VaultArgs, bad_secret_key, line, now_ms, open, print_json, read_bounded, strength,
    write_new_file, write_out,
};

/// `export` options.
#[derive(Args, Debug)]
pub struct ExportArgs {
    /// File to create (never overwritten).
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// `pbv` (encrypted, default), `kdbx` (a KeePass database, KDBX 4, its own
    /// password; opens in KeePass and KeePassXC), or `json` (plaintext; needs
    /// --plaintext --i-understand).
    #[arg(long, value_name = "FORMAT", default_value = "pbv")]
    format: String,
    /// Allow a plaintext export.
    #[arg(long)]
    plaintext: bool,
    /// Confirm that a plaintext export holds every secret readable by anyone with the file.
    #[arg(long)]
    i_understand: bool,
    /// Only this vault (by name); default: every vault.
    #[arg(long = "in", value_name = "VAULT")]
    in_vault: Option<String>,
    /// Protect the export with its password only (no Secret Key). Weaker if the file is stolen.
    #[arg(long)]
    no_secret_key: bool,
    /// Argon2id memory in MiB for the export (default 256).
    #[arg(long, value_name = "MIB")]
    kdf_memory_mib: Option<u32>,
    /// Argon2id iterations (default 3).
    #[arg(long, value_name = "N")]
    kdf_iterations: Option<u32>,
    /// Argon2id lanes (default 4).
    #[arg(long, value_name = "N")]
    kdf_parallelism: Option<u32>,
}

/// `import` options.
#[derive(Args, Debug)]
pub struct ImportArgs {
    /// Format of the file.
    #[arg(value_name = "FORMAT")]
    format: String,
    /// The export file.
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Vault to import into, by name (default: the default vault).
    #[arg(long = "in", value_name = "VAULT")]
    in_vault: Option<String>,
    /// Read and check the file, list what would be imported, change nothing.
    #[arg(long)]
    dry_run: bool,
    /// File holding a .pbv export's Secret Key (PB1-...).
    #[arg(long, value_name = "FILE")]
    export_secret_key_file: Option<PathBuf>,
    /// A KeePass database's key file (with `kdbx`). The database password is asked
    /// for first; leave it empty if the database uses the key file alone.
    #[arg(long, value_name = "FILE")]
    kdbx_key_file: Option<PathBuf>,
}

fn json_export(a: &ExportArgs) -> bool {
    a.format.eq_ignore_ascii_case("json")
}

fn kdbx_export(a: &ExportArgs) -> bool {
    a.format.eq_ignore_ascii_case("kdbx")
}

/// stdin lines `export` reads: the master password, plus the export password.
pub(super) fn export_lines(a: &ExportArgs) -> usize {
    if json_export(a) { 1 } else { 2 }
}

/// stdin lines `import` reads, `None` if none: a dry run opens no vault; a .pbv
/// export needs its own password (after the master password), a KeePass database
/// its own (before it: the file is opened and checked first).
pub(super) fn import_lines(a: &ImportArgs) -> Option<usize> {
    let own = matches!(Format::parse(&a.format), Some(Format::Passback | Format::Kdbx));
    match (a.dry_run, own) {
        (true, false) => None,
        (true, true) => Some(1),
        (false, own) => Some(1 + usize::from(own)),
    }
}

fn import_failure(e: ImportError) -> Failure {
    match e {
        ImportError::WrongKey => Failure {
            code: 3,
            message: e.to_string(),
            details: vec![],
        },
        e => Failure::usage(e.to_string()),
    }
}

/// Open a KeePass database with its password (asked for here) and key file.
fn read_kdbx(data: &[u8], key_file: Option<&std::path::Path>, input: &mut Input) -> Res<ImportSet> {
    if !passback_vault::transfer::kdbx::is_kdbx(data) {
        return Err(Failure::usage("not a KeePass database (.kdbx)"));
    }
    let kf = key_file
        .map(|p| {
            let f = super::open_user_file(p).map_err(|e| Failure::other(format!("cannot read the key file: {e}")))?;
            read_bounded(f, 1 << 20, "the KeePass key file")
        })
        .transpose()?;
    let password = input.secret("KeePass database password: ")?;
    // With a key file, an empty password means the database has none.
    let pw = (!(password.is_empty() && kf.is_some())).then_some(password.as_str());
    let set = passback_vault::transfer::kdbx::read(
        data,
        passback_vault::transfer::kdbx::KdbxKey {
            password: pw,
            key_file: kf.as_deref().map(|k| k.as_slice()),
        },
    )
    .map_err(import_failure)?;
    // Whatever a reader built must be a valid item (see `Format::read`).
    for (n, it) in set.items.iter().enumerate() {
        it.item
            .validate()
            .map_err(|e| Failure::usage(format!("item {}: {e}", n + 1)))?;
    }
    set.check().map_err(import_failure)?;
    Ok(set)
}

pub(super) fn export(a: ExportArgs, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let as_json = json_export(&a);
    let as_kdbx = kdbx_export(&a);
    if !as_json && !as_kdbx && !a.format.eq_ignore_ascii_case("pbv") {
        return Err(Failure::usage("--format is pbv, kdbx or json"));
    }
    if as_kdbx && a.no_secret_key {
        return Err(Failure::usage(
            "a KeePass database has no Secret Key; --no-secret-key is for pbv",
        ));
    }
    if as_json && !(a.plaintext && a.i_understand) {
        return Err(Failure::usage(
            "a JSON export is plaintext: every password and note in it is readable by anyone with the file. \
             Add --plaintext --i-understand to write it anyway, or use the encrypted default (--format pbv)",
        ));
    }
    if !as_json && (a.plaintext || a.i_understand) {
        return Err(Failure::usage("--plaintext and --i-understand go with --format json"));
    }
    let d = KdfParams::DEFAULT;
    let kdf = KdfParams {
        m_kib: a.kdf_memory_mib.map(|m| m.saturating_mul(1024)).unwrap_or(d.m_kib),
        t: a.kdf_iterations.unwrap_or(d.t),
        p: a.kdf_parallelism.unwrap_or(d.p),
    };
    kdf.validate()
        .map_err(|e| Failure::usage(format!("KDF parameters rejected: {e}")))?;
    if a.out.exists() {
        return Err(Failure::usage(
            "--out exists; give a new file name (it is never overwritten)",
        ));
    }
    let mut v = open(args, input)?;
    // Everything at once, re-prompt items included, under a password of the
    // exporter's choosing (or none): an unlocked session (daemon client, shell) gives
    // the master password again first.
    super::confirm_again(&mut v, args, input)?;
    let only = a.in_vault.as_deref().map(|n| v.vault_named(n)).transpose()?;
    let file = a.out.display().to_string();
    if as_json {
        let (data, count) = v.export_json(only)?;
        write_new_file(&a.out, &data)?;
        if json_out {
            print_json(json!({"file": file, "items": count, "format": "json"}))?;
        } else {
            say!(
                "exported {count} item(s) to {} (plaintext: delete it when done)",
                line(&file)
            );
        }
        return Ok(());
    }
    let password = input.secret(if as_kdbx {
        "KeePass database password: "
    } else {
        "Export password: "
    })?;
    if password.is_empty() {
        return Err(Failure::usage("the export password must not be empty"));
    }
    if input.stdin.is_none() {
        let again = input.secret("Repeat export password: ")?;
        if *again != *password {
            return Err(Failure::usage("the passwords don't match"));
        }
    }
    let normalized = passback_crypto::kdf::normalize_password(&password);
    if strength::estimate(std::str::from_utf8(&normalized).unwrap_or_default(), &[]).is_weak() {
        note!("passback: warning: this export password is weak; anyone who gets the file can try to guess it");
    }
    if as_kdbx {
        let (data, count) = v.export_kdbx(only, &password, kdf).map_err(|e| match e {
            VaultError::Import(i) => Failure::other(i.to_string()),
            e => e.into(),
        })?;
        write_new_file(&a.out, &data)?;
        if json_out {
            print_json(json!({"file": file, "items": count, "format": "kdbx"}))?;
        } else {
            say!("exported {count} item(s) to {} (KeePass KDBX 4)", line(&file));
        }
        note!(
            "passback: the KeePass file holds every exported secret under this password alone (no Secret Key); \
             trashed items, history and Passback-only settings are not in it"
        );
        return Ok(());
    }
    let (data, sk, count) = v.export_pbv(only, &password, !a.no_secret_key, kdf, now_ms())?;
    write_new_file(&a.out, &data)?;
    let sk_text = sk.as_ref().map(SecretKey::to_display);
    if json_out {
        print_json(json!({
            "file": file, "items": count, "format": "pbv",
            "secret_key": sk_text.as_ref().map(|s| s.as_str()),
        }))?;
    } else {
        say!("exported {count} item(s) to {}", line(&file));
        if let Some(s) = &sk_text {
            say!("Export Secret Key: {}", s.as_str());
        }
    }
    if sk_text.is_some() {
        note!(
            "passback: the export needs its password and this Secret Key to open; it is shown only now \
             and is not the vault's own Secret Key"
        );
    }
    Ok(())
}

pub(super) fn import(a: ImportArgs, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let format = Format::parse(&a.format).ok_or_else(|| {
        let names: Vec<&str> = Format::ALL.iter().map(|(n, _)| *n).collect();
        Failure::usage(format!("unknown import format; one of: {}", names.join(", ")))
    })?;
    if a.export_secret_key_file.is_some() && format != Format::Passback {
        return Err(Failure::usage("--export-secret-key-file is for a passback .pbv export"));
    }
    if a.kdbx_key_file.is_some() && format != Format::Kdbx {
        return Err(Failure::usage("--kdbx-key-file is for a KeePass database (kdbx)"));
    }
    if a.file.as_os_str() == "-" {
        return Err(Failure::usage("import reads a file, not stdin"));
    }
    let f = super::open_user_file(&a.file).map_err(|e| Failure::other(format!("cannot read the file: {e}")))?;
    // A .pbv export can be as large as a vault; other formats are parsed in memory.
    let limit = if format == Format::Passback {
        MAX_PBV_IMPORT
    } else {
        MAX_IMPORT
    };
    let data = read_bounded(f, limit, "the import file")?;
    // Everything but a .pbv export is read and checked before the (slow) unlock: a
    // malformed file never gets as far as the vault.
    let parsed = if format == Format::Passback {
        pbv_needs(&data).map_err(|_| Failure::usage("not a Passback .pbv file"))?;
        None
    } else if format == Format::Kdbx {
        Some(read_kdbx(&data, a.kdbx_key_file.as_deref(), input)?)
    } else {
        let set = format.read(&data).map_err(import_failure)?;
        set.check().map_err(import_failure)?;
        Some(set)
    };
    let open_pbv = |input: &mut Input| -> Res<ImportSet> {
        let (needs_sk, needs_kf) = pbv_needs(&data).map_err(|_| Failure::usage("not a Passback .pbv file"))?;
        if needs_kf {
            return Err(Failure::usage(
                "this export needs a key file; importing those isn't supported yet",
            ));
        }
        let password = input.secret("Export file password: ")?;
        let sk = if needs_sk {
            Some(match &a.export_secret_key_file {
                Some(p) => {
                    let f = super::open_user_file(p)
                        .map_err(|e| Failure::other(format!("cannot read the Secret Key file: {e}")))?;
                    let text = super::utf8(read_bounded(f, 4096, "the Secret Key file")?, "the Secret Key file")?;
                    SecretKey::parse(text.trim()).map_err(|_| bad_secret_key())?
                }
                None if input.stdin.is_some() => {
                    return Err(Failure::usage(
                        "this export has a Secret Key: pass --export-secret-key-file FILE",
                    ));
                }
                None => {
                    let text = input.secret("Export Secret Key (PB1-...): ")?;
                    SecretKey::parse(text.trim()).map_err(|_| bad_secret_key())?
                }
            })
        } else {
            None
        };
        let set = read_pbv(&data, &password, sk.as_ref(), None).map_err(|e| match e {
            VaultError::Import(i) => import_failure(i),
            e => e.into(),
        })?;
        set.check().map_err(import_failure)?;
        Ok(set)
    };
    if a.dry_run {
        let set = match parsed {
            Some(s) => s,
            None => open_pbv(input)?,
        };
        return report(&set, None, json_out, true);
    }
    let mut v = open(args, input)?;
    let set = match parsed {
        Some(s) => s,
        None => open_pbv(input)?,
    };
    let vault = match &a.in_vault {
        Some(n) => v.vault_named(n)?,
        None => v.default_vault()?,
    };
    let mut set = set;
    let skipped = std::mem::take(&mut set.skipped);
    // Anything the import refuses about its input is a usage error (2), even here.
    let imported = v.import(&vault, set, now_ms()).map_err(|e| match e {
        VaultError::Import(i) => import_failure(i),
        e => e.into(),
    })?;
    let shown = ImportSet { items: vec![], skipped };
    report(&shown, Some((&vault, &imported.entries)), json_out, false)
}

fn report(
    set: &ImportSet,
    done: Option<(&[u8; 16], &[passback_vault::items::Entry])>,
    json_out: bool,
    dry_run: bool,
) -> Res<()> {
    let items: Vec<serde_json::Value> = match done {
        Some((_, entries)) => entries
            .iter()
            .map(|e| json!({"id": e.id_hex(), "title": e.item.title, "type": e.item.kind.as_str()}))
            .collect(),
        None => set
            .items
            .iter()
            .map(|i| json!({"title": i.item.title, "type": i.item.kind.as_str()}))
            .collect(),
    };
    if json_out {
        let mut o = json!({
            "dry_run": dry_run,
            "count": items.len(),
            "items": items,
            "skipped": set.skipped,
        });
        if let Some((vault, _)) = done {
            o["vault"] = hex::encode(vault).into();
        }
        return print_json(o);
    }
    if dry_run {
        for i in &set.items {
            say!("{:<16} {}", line(i.item.kind.as_str()).to_string(), line(&i.item.title));
        }
        say!("would import {} item(s); nothing was changed", items.len());
    } else {
        say!("imported {} item(s)", items.len());
    }
    for s in &set.skipped {
        note!("passback: not imported: {}", line(s));
    }
    Ok(())
}

pub(super) fn merge(file: &std::path::Path, args: &VaultArgs, json_out: bool, input: &mut Input) -> Res<()> {
    let f = super::open_user_file(file).map_err(|e| Failure::other(format!("cannot read the file: {e}")))?;
    let other = read_bounded(f, passback_format::file::MAX_BODY as u64 + (1 << 20), "the other copy")?;
    passback_format::file::peek(&other).map_err(|_| Failure::usage("that file isn't a Passback vault"))?;
    let mut v = open(args, input)?;
    let r = v.merge(&other, now_ms())?;
    let ids = |l: &[[u8; 16]]| l.iter().map(hex::encode).collect::<Vec<_>>();
    if json_out {
        return print_json(json!({
            "added": ids(&r.added), "updated": ids(&r.updated), "merged": ids(&r.merged),
            "conflicts": ids(&r.conflicts), "deleted": ids(&r.deleted), "vaults_added": r.vaults_added,
        }));
    }
    if r.is_empty() {
        say!("nothing to merge: this vault already has every change in that copy");
        return Ok(());
    }
    say!(
        "merged: {} added, {} updated, {} combined, {} deleted, {} conflict(s){}",
        r.added.len(),
        r.updated.len(),
        r.merged.len(),
        r.deleted.len(),
        r.conflicts.len(),
        if r.vaults_added > 0 {
            format!(", {} vault(s) added", r.vaults_added)
        } else {
            String::new()
        }
    );
    if !r.conflicts.is_empty() {
        note!(
            "passback: conflicting edits were resolved by keeping the newer one; the other is in each item's \
             history. Review them with `passback search tag:merge-conflict`"
        );
    }
    Ok(())
}
