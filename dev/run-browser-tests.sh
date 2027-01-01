#!/usr/bin/env bash
# Runs the in-browser test pages in headless Chrome (real wall-clock time) and prints results.
# Usage: bash dev/run-browser-tests.sh            (starts dev/serve.py itself)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
RES="$ROOT/dev/.results"
rm -rf "$RES"; mkdir -p "$RES"

python3 "$ROOT/dev/serve.py" >/dev/null 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null; kill $CPID 2>/dev/null' EXIT
sleep 1

FAIL=0
for name in import kdf totp webauthn login autolock ghost backups form; do
  PROFILE="$(mktemp -d /tmp/ks-chrome.XXXXXX)"
  "$CHROME" --headless=new --disable-gpu --no-first-run --user-data-dir="$PROFILE" \
    --remote-debugging-port=0 "http://127.0.0.1:8765/dev/${name}-tests.html" >/dev/null 2>&1 &
  CPID=$!
  for _ in $(seq 1 120); do
    [ -s "$RES/$name.txt" ] && break
    sleep 1
  done
  kill $CPID 2>/dev/null; wait $CPID 2>/dev/null
  rm -rf "$PROFILE"
  echo "===== $name ====="
  if [ -s "$RES/$name.txt" ]; then
    cat "$RES/$name.txt"; echo
    awk -F'[/ ]' 'NR == 1 { exit !($1 > 0 && $1 == $2 && $3 == "PASSED") }' "$RES/$name.txt" || FAIL=1
  else
    echo "NO RESULT (timeout)"; FAIL=1
  fi
done
exit $FAIL
