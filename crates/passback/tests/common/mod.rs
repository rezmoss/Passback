//! Shared harness for tests that run vault commands through the real binary.

#![allow(dead_code)]

use std::{
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};

use assert_cmd::Command;
use serde_json::Value;

pub const PW: &str = "correct horse battery";

/// An isolated home (HOME, XDG and Windows app-data dirs all inside it) with one
/// vault file. On drop, checks that everything the binary created is inside the
/// expected data and device-state directories and is owner-only.
pub struct Home {
    pub dir: tempfile::TempDir,
    vault: PathBuf,
}

impl Home {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("data").join("vault.pbv");
        Self { dir, vault }
    }

    /// Another device (its own home and device state) using this home's vault file.
    pub fn other_device(&self) -> Self {
        let mut h = Self::new();
        h.vault = self.vault.clone();
        h
    }

    pub fn vault_file(&self) -> &Path {
        &self.vault
    }

    /// A plain `std` command with the same isolated environment (for custom stdio).
    pub fn std_cmd(&self, args: &[&str]) -> std::process::Command {
        let mut c = std::process::Command::new(assert_cmd::cargo::cargo_bin("passback"));
        let h = self.dir.path();
        c.args(args)
            .arg("--vault")
            .arg(&self.vault)
            .current_dir(h)
            .env_clear()
            .env("HOME", h)
            .env("XDG_DATA_HOME", h.join("data-root"))
            .env("XDG_STATE_HOME", h.join("state"))
            .env("APPDATA", h.join("appdata"))
            .env("LOCALAPPDATA", h.join("localappdata"));
        if let Ok(root) = std::env::var("SystemRoot") {
            c.env("SystemRoot", root);
        }
        c
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::cargo_bin("passback").unwrap();
        let h = self.dir.path();
        c.args(args)
            .arg("--vault")
            .arg(&self.vault)
            .current_dir(h)
            .env_clear()
            .env("HOME", h)
            .env("XDG_DATA_HOME", h.join("data-root"))
            .env("XDG_STATE_HOME", h.join("state"))
            .env("APPDATA", h.join("appdata"))
            .env("LOCALAPPDATA", h.join("localappdata"))
            .timeout(Duration::from_secs(60));
        if let Ok(root) = std::env::var("SystemRoot") {
            c.env("SystemRoot", root);
        }
        c
    }

    /// Run with `--password-stdin`, feeding `lines` (one per line).
    pub fn run(&self, lines: &[&str], args: &[&str]) -> Output {
        let mut stdin = lines.join("\n");
        stdin.push('\n');
        self.cmd(args)
            .arg("--password-stdin")
            .write_stdin(stdin)
            .output()
            .unwrap()
    }

    /// Run, expect exit 0, parse stdout as JSON.
    pub fn json(&self, lines: &[&str], args: &[&str]) -> Value {
        let out = self.run(lines, &[args, &["--json"]].concat());
        assert_eq!(code(&out), 0, "{args:?} failed: {}", text(&out.stderr));
        serde_json::from_slice(&out.stdout).expect("stdout is one JSON document")
    }

    /// Create the vault with the cheapest accepted KDF. Returns the Secret Key.
    pub fn init(&self, extra: &[&str]) -> String {
        let args = [
            &[
                "init",
                "--kdf-memory-mib",
                "64",
                "--kdf-iterations",
                "2",
                "--kdf-parallelism",
                "1",
            ][..],
            extra,
        ]
        .concat();
        let j = self.json(&[PW], &args);
        j["secret_key"].as_str().unwrap_or_default().to_owned()
    }

    pub fn vault_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.vault).unwrap()
    }
}

pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

pub fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn walk(p: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(p).unwrap() {
        let path = e.unwrap().path();
        out.push(path.clone());
        if path.is_dir() {
            walk(&path, out);
        }
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let root = self.dir.path();
        // Data dir (the explicit vault), and the platform's device-state dir.
        let allowed = [
            root.join("data"),
            root.join("Library").join("Application Support").join("Passback Device"),
            root.join("state").join("passback-device"),
            root.join("localappdata").join("Passback Device"),
        ];
        let mut all = vec![];
        walk(root, &mut all);
        for p in &all {
            let inside = allowed.iter().any(|a| p.starts_with(a) || a.starts_with(p));
            assert!(inside, "wrote outside the data and device dirs: {}", p.display());
            assert!(
                passback_harden::fs::is_owner_only(p).unwrap(),
                "not owner-only: {}",
                p.display()
            );
        }
    }
}
