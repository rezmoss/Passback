#!/usr/bin/env bash
# Drives the web UI in headless Chromium through a throwaway vault: pairing,
# stored markup shown as text, add/reveal/edit/history/trash, re-prompt, QR,
# reports, audit log, passkey unlock (Chrome's virtual authenticator with the PRF
# extension), lock, kill switch. Run by hand before a release; not part of CI.
#   scripts/web-journey/run.sh [path-to-passback]      (default: target/debug/passback)
# Needs Node 20+; the first run installs Playwright and Chromium (pinned in
# package-lock.json). Screenshots of failed steps go to scripts/web-journey/out/.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$(dirname "${1:-target/debug/passback}")" && pwd)/$(basename "${1:-target/debug/passback}")
[ -x "$bin" ] || { echo "no passback binary at $bin (cargo build -p passback)"; exit 1; }
cd "$here"
[ -d node_modules/playwright ] || npm ci --no-audit --no-fund
npx playwright install chromium >/dev/null
work=$(mktemp -d)
out="$here/out"
mkdir -p "$out"
pw='pw-Journey-1'
pb() { env -i HOME="$work" PATH="$PATH" "$bin" "$@" --vault "$work/v/vault.pbv"; }
cleanup() { pb daemon stop >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
echo "$pw" | pb init --password-stdin --kdf-memory-mib 64 --kdf-iterations 2 --kdf-parallelism 1 >/dev/null 2>&1
printf '%s\ns1\n' "$pw" | pb add login --title GitHub --field username=me --url https://github.com --secret password --reprompt --password-stdin --no-daemon >/dev/null
printf '%s\ns2\n' "$pw" | pb add login --title 'gh old' --field username=me --url https://www.github.com/login --secret password --password-stdin --no-daemon >/dev/null
printf '%s\nPB-WEB-markup\n' "$pw" | pb add login --title '<img src=x onerror=alert(1)><script>alert(2)</script>' --secret password --password-stdin --no-daemon >/dev/null
echo "$pw" | pb add note --title Multi --field "$(printf 'lines=one\ntwo')" --password-stdin --no-daemon >/dev/null
pb serve >/dev/null
url=$(echo "$pw" | pb ui --no-open --json --password-stdin 2>/dev/null | sed -n 's/.*"url": *"\([^"]*\)".*/\1/p')
[ -n "$url" ] || { echo "no pairing link"; exit 1; }
PASSBACK_URL="$url" PASSBACK_PW="$pw" PASSBACK_OUT="$out" node journey.mjs
