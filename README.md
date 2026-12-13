# Passback

Open-source password and secrets manager for people and AI agents. One binary for
every platform that works as a CLI, as a local service with a web UI, or as a
self-hosted sync server.

> Status: early development. The command-line password manager is complete: items,
> history, generators, one-time codes, search, cross-references, named vaults,
> templates, attachments, security reports, import, export (also KeePass `.kdbx`),
> merge, backups, an interactive shell and password changes. The local service is
> here too: a daemon with per-terminal approval, an embedded web UI, a tamper-evident
> audit log, a kill switch, and quick unlock (Touch ID or PIN on Macs, passkeys in
> the web UI). Windows Hello comes next. Not audited, so not ready for real secrets yet.

## Why I'm building this

For years I trusted LastPass with my passwords. Then LastPass was breached, and
attackers walked away with copies of customers' encrypted vaults. I moved to
1Password, which was the best option at the time. Recently I read that 1Password had
its own security incident. They said our passwords were not compromised, and that
may well be true. But I had seen enough.

Passwords and secrets are not like other data. When they leak, the damage is
immediate: your email, your bank, your servers, your company. And you can't undo
it. You can rotate a password, but you can't un-leak it, and you can't know what
someone already did with it. An apology email from a vendor doesn't fix that.

The common problem is the model. A large password company keeps millions of vaults
in one place, which makes it one of the most valuable targets on the internet.
However good their engineers are, they are defending a prize that attackers will
keep coming back for. And their users have to take the vendor's word for how well
it is protected.

I want the opposite:

- **My vault, under my control.** It lives on my devices, or on a server I run. No
  central company sits on millions of vaults, so there is no single honeypot worth
  breaking into.
- **Nothing to take on trust.** It's 100% open source, with a public design,
  reproducible builds and signed releases, so anyone can check that the binary I
  run is the code I read.
- **Security I can see.** Post-quantum encryption, tamper-evident vaults that detect a
  malicious server, and a full audit of every access, for me and for the AI agents
  I work with.
- **Works everywhere I work.** One binary on Linux, macOS and Windows, used from the
  terminal, a local web UI, or a self-hosted server.
- **Built in the open, with others.** I want the community to review it, break it
  and make it better.

A note on how it's made: I'm a software developer, and I'm building Passback
together with AI coding agents (Claude, Codex, Gemini). That is exactly why nothing
here asks for blind trust. Passback invents no cryptography: it uses only standard,
published algorithms from established open-source libraries. Every construction is
pinned to published test vectors, the protocol is checked with formal models,
parsers are fuzzed, and everything is open for anyone to review. Cryptographers and
Rust developers: please try to break it. If you find a problem,
[report it](SECURITY.md).

Passback is not audited yet. Until it is, treat it as what it is: early,
open, and getting better in public.

## Why not Bitwarden or KeePassXC?

If you need a password manager today, use one of them. KeePassXC is mature and
local-first; Bitwarden is polished, audited and easy to share with. Passback is
early and not audited yet.

Passback is for a narrower threat model: you shouldn't have to trust whatever
stores your vault. Every change is a signed, hash-chained commit with a Merkle
root, so a sync server, shared folder or backup disk can't swap, drop or roll back
items without your devices noticing. Around that: one self-contained binary instead
of a server stack, post-quantum encryption for sharing, and (coming in a later
release) a way for scripts and AI agents to use a secret without ever seeing it.

## Design

- **Zero-knowledge:** everything, including item names, URLs and tags, is encrypted on your device.
- **Two-secret key derivation:** Argon2id(password) combined with a 128-bit Secret Key, so stolen vault data can't be cracked by guessing passwords.
- **Post-quantum from day one:** X-Wing (ML-KEM-768 + X25519) for sharing, and Ed25519 + ML-DSA-65 signatures where both must verify.
- **Tamper-evident vaults:** every change is a signed, hash-chained commit with a Merkle root. A sync server can't alter, drop, hide or roll back items without detection.
- **Committing AEAD:** XChaCha20-Poly1305 with key commitment; every ciphertext is bound to its purpose, vault, item and version.
- **Hardened process:** no core dumps, anti-debugger, keys in locked and guarded memory, self-tests at every start.
- **Audit log from day one:** every access on a device is written to an encrypted, hash-chained, signed log; a log that was edited or cut short stops the vault from opening until you look.
- **No network unless you enable it:** the default binary links no networking code, and there is no telemetry.
- **Verifiable releases:** reproducible builds, Sigstore signatures, SLSA provenance and an SBOM.

## Build

```sh
cargo build --release -p passback
./target/release/passback security
```

## Commands

| Command | Purpose |
|---|---|
| `passback init` | Create a vault (shows the Secret Key once) |
| `passback add` / `get` / `edit` / `rm` / `restore` / `purge` | Work with items; secrets are read from the terminal or stdin, never from arguments. `--reprompt` makes an item ask for the master password again before showing secrets; `--link` relates items; `get --field F --qr` / `--large` shows a value as a QR code or in large type |
| `passback list` / `search` | Find items; secret values are never searched |
| `passback folders` / `tags` / `vault` / `mv` | Organize items; several named vaults in one file |
| `passback attach` / `attachment` / `detach` | Encrypted file attachments (up to 25 MiB each) |
| `passback history` | Past versions of an item; restore one |
| `passback duplicates` / `merge-items` | Find items saved twice (same site or title, same username) and merge one into the other |
| `passback generate` / `strength` | Passwords, passphrases, usernames; strength estimate |
| `passback totp` | Current one-time code (TOTP, HOTP, Steam) |
| `passback report health` / `expiry` / `breach` | Weak, reused and old passwords; expiring items; passwords in a downloaded Pwned Passwords file (checked offline) |
| `passback import` | Import from Bitwarden, 1Password (.1pux), KeePass (`.kdbx` 3.1/4.x with password and/or key file, XML, KeePassXC CSV), Proton Pass, LastPass, Chrome, Firefox, any CSV, or a Passback export; all items in one change or none |
| `passback export` | Encrypted `.pbv` export with its own password and Secret Key; a KeePass `.kdbx` (KDBX 4) that opens in KeePass and KeePassXC; plaintext JSON only on explicit request |
| `passback merge` | Merge another copy of the vault file changed on another device (field-level, conflicts kept in history) |
| `passback shell` | Unlock once and run many commands; locks again after a while without use |
| `passback ui` | Open the web UI in your browser, paired with a one-time link (starts the daemon if needed): search, add, edit, history, trash, reveal and copy, QR codes and large type, one-time codes, attachments, reports and duplicates, the audit log and who has access, with lock and kill switch buttons |
| `passback serve` / `lock` / `kill` / `daemon status` / `daemon stop` | A background service that keeps the vault unlocked for your user (a local socket or named pipe only your user can use); every terminal session is approved with the master password first; `kill` locks everything and revokes every approval at once |
| `passback device bind` / `status` / `reset` | Seal this Mac's copy of the Secret Key to its Secure Enclave, so a copy of the device state doesn't carry it elsewhere; trust the vault as it is after a restore elsewhere |
| `passback backup list` / `create` / `restore` / `delete` | Backups of the vault file, made automatically after every change; restoring one keeps your current password |
| `passback change-password` / `kdf upgrade` | New master password, or stronger Argon2id parameters; local backups follow |
| `passback secret-key show` / `emergency-kit` | Your Secret Key, and a page to print and keep offline for opening the vault on a new device |
| `passback quick-unlock on` / `off` / `status` | Touch ID or a PIN instead of the master password on this Mac, for 14 days (the key stays in the Secure Enclave; a password change, the kill switch or 5 wrong PINs turn it off). In the web UI, a passkey with the PRF extension (security key, iCloud Keychain, Android) can do the same, on any OS |
| `passback audit show` / `reset` | This device's audit log of the vault: every unlock (failed ones too), view, reveal and change, encrypted, hash-chained and signed |
| `passback device reset` | Trust the vault as it is now on this device, after a backup was restored on purpose elsewhere |
| `passback version` | Version, target, compiled-in features |
| `passback selftest` | Run the cryptographic self-tests |
| `passback security` | Hardening, network and crypto posture |
| `passback self-hash` | SHA-256 of the executable, for checking against release checksums |
| `passback bench-kdf` | Calibrate Argon2id for this machine |

Add `--json` to any command for machine-readable output. While `passback serve`
runs, vault commands for its vault run there; `--no-daemon` runs one here instead.

**Portable mode:** put an empty file named `passback.portable` next to the binary, and
the vault, its device state and backups live in `data/` beside it (a USB stick, say).
Rollback protection is weaker there, since whoever has the folder has both the vault
and the state that guards it; `passback security` says so.

## Workspace

| Crate | Purpose |
|---|---|
| `passback-crypto` | KDF, unlock keys, committing AEAD, X-Wing, composite signatures, key hierarchy, self-tests |
| `passback-format` | The `.pbv` vault file: account header, records, signed commits, Merkle state, rollback/fork checkpoints |
| `passback-vault` | The unlocked vault: one `.pbv` file, device state and rollback checkpoints, items, generators, one-time codes, search, reports, import/export, merge, backups |
| `passback-harden` | Process hardening and locked secret memory |
| `passback` | The binary |

## Verifying a release

Each release ships `SHA256SUMS`, a Sigstore bundle for it, GitHub build provenance
and a CycloneDX SBOM.

```sh
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/rezmoss/Passback/.github/workflows/release.yml@refs/tags/v'
gh attestation verify passback-x86_64-unknown-linux-musl --repo rezmoss/Passback
```

Linux binaries are reproducible: check out the tag and run
`TARGET=x86_64-unknown-linux-musl USE_ZIG=true ./scripts/build-release.sh`; the
result must match `SHA256SUMS`. `passback self-hash` prints the hash of the
installed binary.

## Assurance

`cargo test` runs published known-answer vectors (RFC 9106, RFC 5869, RFC 8032,
XChaCha20-Poly1305, X-Wing, RFC 4226, RFC 6238), pinned vectors, property and tamper tests.
`fuzz/` holds libFuzzer targets for every decoder. `formal/verify.sh` runs ProVerif
models of two-secret unlock, hybrid sharing and composite signatures, each with a
broken twin that must show an attack. `scripts/smoke.sh` checks a release binary end
to end; `scripts/web-journey/run.sh` drives the web UI in headless Chromium (Node 20+,
run by hand).

## Contributing

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Commits need a
`Signed-off-by` line (`git commit -s`).

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Passback is dual-licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.

The passphrase generator uses the [EFF Large Wordlist](https://www.eff.org/dice)
(CC BY 3.0 US); see [NOTICE](NOTICE).
