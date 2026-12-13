#!/usr/bin/env bash
# Smoke-tests one release binary on a machine that can run it natively.
#   scripts/smoke.sh <path-to-binary> <rust-target> <expected-version>
# Fails (non-zero) if the binary doesn't start, its self-tests fail, it reports the
# wrong version/target/features, network code is present, required hardening is
# missing, or a basic vault journey (init, add, get, generate, one-time code, search, reference, attachment, reports, import, export (pbv, kdbx), backups, password change, emergency kit, audit log, daemon, web UI and its Host check, wrong password) fails. All comparisons run inside jq so Windows CRLF output can't break them.
set -euo pipefail
bin=$1 target=$2 version=$3
chmod +x "$bin" 2>/dev/null || true

check() { # check <json> <jq filter> <message> [--arg name value]...
  local json=$1 filter=$2 msg=$3; shift 3
  jq -e "$@" "$filter" <<<"$json" >/dev/null || { echo "FAIL: $msg"; echo "$json"; exit 1; }
}

"$bin" selftest >/dev/null

v=$("$bin" version --json)
check "$v" '.version == $v' "version is not $version" --arg v "$version"
check "$v" '.target == $t' "target is not $target" --arg t "$target"
check "$v" '.features == ["cli", "daemon", "web-ui"]' "default features changed"

s=$("$bin" security --json)
check "$s" '.selftest == "passed"' "self-test not passed"
check "$s" '.network | startswith("none")' "network code present"

case "$target" in
  *-linux-*)   required=("core dumps disabled" "non-dumpable") ;;
  *-apple-*)   required=("core dumps disabled" "PT_DENY_ATTACH") ;;
  *-windows-*) required=("SetErrorMode")
               check "$s" '.hardening_missing | any(contains("debugger"))' "Windows debugger-blocking gap not reported" ;;
  *) echo "FAIL: unknown target $target"; exit 1 ;;
esac
for r in "${required[@]}"; do
  check "$s" '.hardening_applied | any(contains($r))' "missing hardening: $r" --arg r "$r"
done
# A real vault journey: create, add a secret, read it back, refuse a wrong password.
# Everything lives in a throwaway home; native paths on Windows (Git Bash).
work=$(mktemp -d)
# A failed check exits early: stop the daemon it may have started, then clean up.
trap '[ -n "${w:-}" ] && "$bin" daemon stop --vault "$w/data/vault.pbv" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
w=$(native "$work")
export HOME="$w" USERPROFILE="$w" XDG_DATA_HOME="$w/data" XDG_STATE_HOME="$w/state" \
  APPDATA="$w/appdata" LOCALAPPDATA="$w/localappdata"
pb() { "$bin" "$@" --vault "$w/data/vault.pbv" --password-stdin; }
printf 'smoke-pw\n' | pb init --kdf-memory-mib 64 --kdf-iterations 2 --kdf-parallelism 1 --json >/dev/null 2>&1 \
  || { echo "FAIL: init"; exit 1; }
printf 'smoke-pw\nPB-SMOKE-secret\n' | pb add login --title Smoke --field username=u --secret password --json >/dev/null \
  || { echo "FAIL: add"; exit 1; }
got=$(printf 'smoke-pw\n' | pb get Smoke --field password | tr -d '\r')
[ "$got" = "PB-SMOKE-secret" ] || { echo "FAIL: get returned the wrong value"; exit 1; }
masked=$(printf 'smoke-pw\n' | pb get Smoke --json)
check "$masked" '.fields[] | select(.label == "password") | .value == null' "secret not masked by default"
# Generators (OS random source) and a one-time code from the RFC 4226 test key.
gen=$("$bin" generate --json)
check "$gen" '.value | length == 20' "generated password has the wrong length"
printf 'smoke-pw\notpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0\n' \
  | pb add login --title Otp --totp --json >/dev/null || { echo "FAIL: add --totp"; exit 1; }
otp=$(printf 'smoke-pw\n' | pb totp Otp --json)
check "$otp" '.code == "755224"' "HOTP code does not match RFC 4226"
# Search (regex engine) never matches a secret; a reference resolves to its target.
found=$(printf 'smoke-pw\n' | pb search '/^smo+ke$/ -type:note' --json)
check "$found" 'length == 1 and .[0].title == "Smoke"' "search did not find the item"
none=$(printf 'smoke-pw\n' | pb search PB-SMOKE --json)
check "$none" 'length == 0' "search matched a secret value"
printf 'smoke-pw\n' | pb add login --title Alias --ref password=Smoke:password --json >/dev/null \
  || { echo "FAIL: add --ref"; exit 1; }
got=$(printf 'smoke-pw\n' | pb get Alias --field password | tr -d '\r')
[ "$got" = "PB-SMOKE-secret" ] || { echo "FAIL: reference did not resolve"; exit 1; }
# An attachment round-trips through the vault file byte for byte.
printf 'PB-SMOKE-attachment\001\377' > "$work/att.bin"
printf 'smoke-pw\n' | pb attach Smoke "$w/att.bin" --json >/dev/null || { echo "FAIL: attach"; exit 1; }
printf 'smoke-pw\n' | pb attachment Smoke att.bin --out "$w/att.out" >/dev/null 2>&1 \
  || { echo "FAIL: attachment"; exit 1; }
cmp -s "$work/att.bin" "$work/att.out" || { echo "FAIL: attachment content differs"; exit 1; }
# Reports: a weak password is found by health and in a Pwned Passwords file
# (SHA-1 of "password"), and the report never shows it.
printf 'smoke-pw\npassword\n' | pb add login --title Weak --secret password --json >/dev/null \
  || { echo "FAIL: add weak"; exit 1; }
health=$(printf 'smoke-pw\n' | pb report health --json)
check "$health" '[.findings[] | select(.check == "weak") | .title] == ["Weak"]' "health did not flag the weak password"
printf '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n' > "$work/pwned.txt"
breach=$(printf 'smoke-pw\n' | pb report breach --hibp-file "$w/pwned.txt" --json)
check "$breach" '[.findings[] | .title] == ["Weak"] and .findings[0].count == 9545824' "breach check failed"
# Import (CSV parser) and an encrypted export opened with its own password and Secret Key.
printf 'name,url,username,password\nCsv,https://c.example,u,PB-SMOKE-csv\n' > "$work/in.csv"
imp=$(printf 'smoke-pw\n' | pb import chrome "$w/in.csv" --json)
check "$imp" '.count == 1' "CSV import failed"
exp=$(printf 'smoke-pw\nexport-pw\n' | pb export --out "$w/out.pbv" --kdf-memory-mib 64 --kdf-iterations 2 --kdf-parallelism 1 --json)
check "$exp" '.items >= 3 and (.secret_key | startswith("PB1-"))' "export failed"
printf '%s' "$(printf '%s' "$exp" | jq -r .secret_key)" > "$work/export.sk"
dry=$("$bin" import passback "$w/out.pbv" --dry-run --password-stdin --export-secret-key-file "$w/export.sk" --json <<< 'export-pw')
check "$dry" '.count >= 3' "export did not open with its own password and Secret Key"
# A KeePass database (KDBX 4) that reads back with its own password.
kx=$(printf 'smoke-pw\nkdbx-pw\n' | pb export --format kdbx --out "$w/out.kdbx" --kdf-memory-mib 64 --kdf-iterations 2 --kdf-parallelism 1 --json)
check "$kx" '.format == "kdbx" and .items >= 1' "KDBX export"
kd=$("$bin" import kdbx "$w/out.kdbx" --dry-run --password-stdin --json --vault "$w/data/vault.pbv" <<< 'kdbx-pw')
check "$kd" '.count >= 1' "KDBX import of our own export"
# Backups are made after every change; a password change retires the old password;
# restoring a backup keeps the new one; the emergency kit holds the Secret Key.
bl=$("$bin" backup list --vault "$w/data/vault.pbv" --json)
check "$bl" '.backups | length >= 1' "no automatic backup"
first=$(printf '%s' "$bl" | jq -r '.backups[0].name')
kdf=$("$bin" kdf show --vault "$w/data/vault.pbv" --json)
check "$kdf" '.m_mib == 64 and .below_default' "kdf show"
printf 'smoke-pw\nsmoke-pw-2\n' | pb change-password --json >/dev/null || { echo "FAIL: change-password"; exit 1; }
set +e
printf 'smoke-pw\n' | pb list >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 3 ] || { echo "FAIL: old password after change exit $rc, want 3"; exit 1; }
rs=$(printf 'smoke-pw-2\n' | pb backup restore "$first" --yes --json)
check "$rs" '.status == "restored"' "backup restore"
got=$(printf 'smoke-pw-2\n' | pb get Smoke --field password | tr -d '\r')
[ "$got" = "PB-SMOKE-secret" ] || { echo "FAIL: restored vault does not open with the new password"; exit 1; }
printf 'smoke-pw-2\n' | pb emergency-kit --out "$w/kit.txt" --json >/dev/null || { echo "FAIL: emergency-kit"; exit 1; }
sk=$(printf 'smoke-pw-2\n' | pb secret-key show --json)
grep -q "$(printf '%s' "$sk" | jq -r .secret_key)" "$work/kit.txt" || { echo "FAIL: kit lacks the Secret Key"; exit 1; }
# The audit log verifies and holds the reveal from above.
aud=$(printf 'smoke-pw-2\n' | pb audit show --json)
check "$aud" '.verified and ([.log[] | select(.action == "reveal")] | length >= 1)' "audit log"
# The daemon (Unix): commands run there once it serves the vault; the kill switch
# locks it; stop ends it.
case "$target" in
  *-windows-*) ;;
  *)
    "$bin" serve --vault "$w/data/vault.pbv" 2>/dev/null || { echo "FAIL: serve"; exit 1; }
    got=$(printf 'smoke-pw-2\n' | pb get Smoke --field password | tr -d '\r')
    [ "$got" = "PB-SMOKE-secret" ] || { echo "FAIL: get through the daemon"; exit 1; }
    st=$("$bin" daemon status --json --vault "$w/data/vault.pbv")
    check "$st" '.running and .unlocked' "daemon status"
    # The web UI: a one-time link; the page is served, the API refuses a stranger.
    ui=$(printf 'smoke-pw-2\n' | pb ui --no-open --json)
    check "$ui" '.url | test("^http://localhost:[0-9]+/#code=[0-9a-f]{64}$")' "ui link"
    base=$(printf '%s' "$ui" | jq -r '.url | sub("/#code=.*$"; "")')
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$base/")" = 200 ] || { echo "FAIL: web page"; exit 1; }
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/items")" = 401 ] || { echo "FAIL: web API without pairing"; exit 1; }
    # Another Host name (DNS rebinding) or the bare address: refused.
    port=${base##*:}
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Host: evil.example:$port" "$base/")" = 421 ] || { echo "FAIL: web UI served another Host"; exit 1; }
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Host: 127.0.0.1:$port" "$base/")" = 421 ] || { echo "FAIL: web UI served the address Host"; exit 1; }
    "$bin" kill --vault "$w/data/vault.pbv" >/dev/null || { echo "FAIL: kill"; exit 1; }
    st=$("$bin" daemon status --json --vault "$w/data/vault.pbv")
    check "$st" '.running and (.unlocked | not) and .killed' "kill switch"
    "$bin" daemon stop --vault "$w/data/vault.pbv" >/dev/null || { echo "FAIL: daemon stop"; exit 1; }
    ;;
esac
set +e
printf 'wrong-pw\n' | pb list >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 3 ] || { echo "FAIL: wrong password exit $rc, want 3"; exit 1; }

echo "smoke ok: $target $version"
