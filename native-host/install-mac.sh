#!/usr/bin/env bash
set -euo pipefail
set -o pipefail

HOST_NAME="com.nullvault.host"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOST_PY="$SCRIPT_DIR/nullvault_host.py"
BUILD_PY="$SCRIPT_DIR/../scripts/build.py"
chmod +x "$HOST_PY" "$SCRIPT_DIR/nullvault_watchdog.py"

if [[ "$(uname)" == "Darwin" ]] && [[ -f "$SCRIPT_DIR/touchid_helper.swift" ]]; then
  if command -v swiftc >/dev/null 2>&1; then
    echo "[..] Compiling macOS Touch ID & Secure Enclave helper..."
    swiftc -O "$SCRIPT_DIR/touchid_helper.swift" -o "$SCRIPT_DIR/nullvault-touchid" \
      -framework CryptoKit -framework LocalAuthentication -framework Security \
      -framework Vision -framework ImageIO -framework CoreImage -framework Metal
    chmod +x "$SCRIPT_DIR/nullvault-touchid"
    codesign --force --sign - "$SCRIPT_DIR/nullvault-touchid" 2>/dev/null || true
    echo "[OK] Touch ID & Secure Enclave ready."
  else
    echo "[..] swiftc not installed; skipping Touch ID helper (Falsefloor still works without it)."
  fi
fi

# Resolve Firefox addon id from build.py whenever available so signer+installer agree.
RESOLVED_FF_ID=""
if [[ -f "$BUILD_PY" ]]; then
  if RESOLVED_FF_ID="$(python3 "$BUILD_PY" --print-id 2>/dev/null | awk -F'\t' '{print $1}')"; then
    :
  else
    RESOLVED_FF_ID=""
  fi
fi

CHROME_EXT_ID="${1:-}"
CUSTOM_FF_ID="${FALSEFLOOR_FIREFOX_ID:-${KEYSTONE_FIREFOX_ID:-}}"
if [[ -n "$RESOLVED_FF_ID" ]]; then
  CUSTOM_FF_ID="$RESOLVED_FF_ID"
fi
if [[ -z "$CHROME_EXT_ID" ]]; then
  echo "============================================================"
  echo " Falsefloor Native Host Installer (macOS / Linux)"
  echo "============================================================"
  echo "Firefox is registered automatically for 'falsefloor@local.offline'."
  echo "If self-signing with a custom AMO ID, set FALSEFLOOR_FIREFOX_ID."
  echo "For Chrome / Brave / Edge, enter the 32-character Extension ID from chrome://extensions (optional)."
  read -r -p "Chrome/Brave/Edge Extension ID (optional): " CHROME_EXT_ID
fi

write_firefox_manifest() {
  local target_dir="$1"
  mkdir -p "$target_dir"
  local allowed_block
  # Always place the resolved id first; dedupe against the compat list.
  local defaults=("falsefloor@local.offline" "keystone@local.offline" "nullvault@local.offline")
  local ids=()
  if [[ -n "$CUSTOM_FF_ID" ]]; then
    ids+=("$CUSTOM_FF_ID")
  fi
  local d
  for d in "${defaults[@]}"; do
    local seen=0 x
    for x in ${ids[@]+"${ids[@]}"}; do
      if [[ "$x" == "$d" ]]; then seen=1; break; fi
    done
    if [[ $seen -eq 0 ]]; then ids+=("$d"); fi
  done
  allowed_block=""
  local i
  for ((i=0; i<${#ids[@]}; i++)); do
    if (( i < ${#ids[@]} - 1 )); then
      allowed_block+="    \"${ids[$i]}\","$'\n'
    else
      allowed_block+="    \"${ids[$i]}\""
    fi
  done
  cat > "$target_dir/$HOST_NAME.json" <<EOF
{
  "name": "$HOST_NAME",
  "description": "Falsefloor Local Encrypted Disk Vault Host",
  "path": "$HOST_PY",
  "type": "stdio",
  "allowed_extensions": [
$allowed_block
  ]
}
EOF
  echo "[OK] Firefox manifest written: $target_dir/$HOST_NAME.json"
}

write_chromium_manifest() {
  local target_dir="$1"
  if [[ -z "$CHROME_EXT_ID" ]]; then
    return
  fi
  mkdir -p "$target_dir"
  cat > "$target_dir/$HOST_NAME.json" <<EOF
{
  "name": "$HOST_NAME",
  "description": "Falsefloor Local Encrypted Disk Vault Host",
  "path": "$HOST_PY",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$CHROME_EXT_ID/"
  ]
}
EOF
  echo "[OK] Chromium manifest written: $target_dir/$HOST_NAME.json"
}

if [[ "$(uname)" == "Darwin" ]]; then
  write_firefox_manifest "$HOME/Library/Application Support/Mozilla/NativeMessagingHosts"
  write_chromium_manifest "$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
  write_chromium_manifest "$HOME/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  write_chromium_manifest "$HOME/Library/Application Support/Microsoft Edge/NativeMessagingHosts"
else
  write_firefox_manifest "$HOME/.mozilla/native-messaging-hosts"
  write_chromium_manifest "$HOME/.config/google-chrome/NativeMessagingHosts"
  write_chromium_manifest "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  write_chromium_manifest "$HOME/.config/microsoft-edge/NativeMessagingHosts"
fi

echo ""
echo "Installation complete! Encrypted vault path: ~/.nullvault/vault.bin"
echo "Restart your browser and open Falsefloor."
