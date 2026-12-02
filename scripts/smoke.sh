#!/usr/bin/env bash
# Smoke-tests one release binary on a machine that can run it natively.
#   scripts/smoke.sh <path-to-binary> <rust-target> <expected-version>
# Fails (non-zero) if the binary doesn't start, its self-tests fail, it reports the
# wrong version/target/features, network code is present, required hardening is
# missing, or a basic vault journey (init, add, get, generate, one-time code, wrong password) fails. All comparisons run inside jq so Windows CRLF output can't break them.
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
check "$v" '.features == ["cli"]' "default features changed"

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
trap 'rm -rf "$work"' EXIT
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
set +e
printf 'wrong-pw\n' | pb list >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 3 ] || { echo "FAIL: wrong password exit $rc, want 3"; exit 1; }

echo "smoke ok: $target $version"
