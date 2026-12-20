<p align="center">
  <img src="extension/icons/logo.svg" alt="Falsefloor logo" width="84" height="84" />
</p>

<h1 align="center">Falsefloor</h1>

**Falsefloor** is a zero-network, local-only browser vault extension (Firefox MV3 & Chromium MV3) with a cross-platform Native Messaging Host for macOS, Windows, and Linux. It stores passwords, RFC 6238 TOTP 2FA codes, ES256 passkeys, secure notes, encrypted bookmarks, browser cookies/sessions, and browsing history inside a single fixed-size **2 MB dual-slot encrypted container** (`vault.bin`) inspired by VeraCrypt's hidden volumes.

| Lock Screen (Secure Enclave + Touch ID) | Vault & Active Site Match | Security & Device Binding |
| :---: | :---: | :---: |
| ![Falsefloor Lock Screen](docs/screenshots/lock.png) | ![Falsefloor Vault](docs/screenshots/vault.png) | ![Falsefloor Settings](docs/screenshots/settings.png) |

---

## Key Features

- **Zero-Network by Construction:** Extension pages enforce `connect-src 'none'` in CSP, load zero external resources, and register zero persistent `content_scripts`. All cryptography, favicons, brand icons, and QR scanning happen strictly on-device.
- **VeraCrypt-Style 2 MB Dual-Slot Container (`vault.bin`):**
  - **Slot A (1 MB):** Real vault, CSPRNG random-padded to full slot size.
  - **Slot B (1 MB):** Secondary / duress vault, cryptographically indistinguishable from Slot A on disk and evaluated in constant parallel time on every unlock.
  - **Hybrid Self-Destruct:** Entering the secondary password or exceeding the failed-attempt limit (tracked in a tamper-resistant disk `.state` file) overwrites Slot A (3-pass shred + `fsync` on disk) and opens the secondary vault with zero visual hint.
- **Modern Cryptography:**
  - **Argon2id** (`t=3`, `m=64 MiB`, `p=1`, 32-byte key) via unmodified vendored WebAssembly (`hash-wasm@4.13.0`, zero `eval`) + **AES-256-GCM** with fresh random 32-byte salt and 12-byte IV, transparent Gzip compression, and in-RAM session key caching (~1–3 ms autosaves).
  - **Optional macOS Apple Silicon Secure Enclave Device Binding:** Binds both slots of `vault.bin` to a hardware-protected P-256 key requiring Touch ID or macOS login password (`.userPresence`) on every unlock. A copied `vault.bin` cannot be opened or brute-forced on another machine.
- **Browser Session & History Vault:**
  - Real-time synchronization of browser cookies (supporting Firefox Total Cookie Protection `partitionKey` & Multi-Account Containers) and browsing history (up to 2,000 entries).
  - Automatic restore on unlock and clean wipe on lock.
  - **Sleep, Screen-Lock & Inactivity Auto-Lock:** Automatically locks on OS screen lock, sleep/wake, or 30 minutes of browser inactivity (configurable in Settings), atomically saving the encrypted vault before wiping browser cookies, history, downloads, form data, and cache.
  - **Ghost Tab (Zero-Trace Burner Mode):** Mark any tab (or open a dedicated Ghost Tab) so its cookies, history, favicons, and login prompts are never saved to `vault.bin` and are automatically burned from the browser (`cookies`, `history`, `localStorage`, `indexedDB`, `cache`, `serviceWorkers`) the instant the tab closes.
  - **OS-Level Smart Browser-Exit Watchdog:** Tracks the browser's main OS process PID (`ps` on macOS/Linux, Toolhelp32/`WaitForSingleObject` on Windows) so MV3 background unloads never prematurely lock your session, while quitting the browser (`Cmd+Q` / force-quit) cleanly wipes browser cookies and unbookmarked history SQLite records.
- **2FA TOTP, On-Screen QR Scanner & Auto-Prompt Card:** Live RFC 6238 countdown codes with an on-demand draggable square screen-QR overlay (isolated closed Shadow DOM, `captureVisibleTab` + `BarcodeDetector` / macOS Apple Vision `VNDetectBarcodesRequest`), plus automatic 2FA prompt detection that pops up a top-right floating Fill / Copy code card on matching sites when unlocked (supports single-input and 6/8-box split OTP forms; raw secrets never enter the page).
- **Auto-Fill, Save/Update Logins & Live WebAuthn Passkeys:** Detects login forms to offer one-click closed Shadow DOM autofill (passwords stay in background until clicked) and prompts to save or update credentials on submit/SPA login; intercepts website `navigator.credentials.create` / `.get` passkey requests with a top-right approval card (or falls back cleanly to browser/Mac passkeys); and includes a rejection-sampled CSPRNG password generator.
- **Offline Password Manager Importer:** Dedicated import window supporting Bitwarden (JSON/CSV), 1Password, Proton Pass, LastPass, KeePassXC, Dashlane, Chrome/Edge/Brave, and Firefox exports with preview, deduplication, and atomic rollback.
- **macOS Touch ID Quick Unlock:** Native Swift helper using `LocalAuthentication` + local-only macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), with single-prompt combined unlock (`bio-se-unlock`) when Secure Enclave Device Binding is also enabled.

---

## Repository Structure

```text
.
├── extension/                  # Browser extension source (MV3, zero build step)
│   ├── manifest.chrome.json    # Chrome / Edge / Brave / Opera manifest
│   ├── manifest.firefox.json   # Firefox 115+ manifest
│   ├── icons/                  # 16 / 48 / 128 px extension icons
│   └── src/                    # Vanilla ES modules, UI, crypto, importers
│       └── vendor/             # Vendored hash-wasm Argon2id WASM + LICENSE
├── native-host/                # Local disk host, exit watchdog & macOS Swift helper
│   ├── nullvault_host.py       # Pure stdlib Python 3 Native Messaging Host
│   ├── nullvault_watchdog.py   # Detached OS-level browser-exit SQLite cleaner
│   ├── touchid_helper.swift    # macOS Touch ID, Secure Enclave & Vision QR binary source
│   ├── install-mac.sh          # macOS / Linux Native Host + Swift compiler installer
│   ├── install-windows.ps1     # Windows 10/11 HKCU installer (no admin required)
│   └── install-windows.bat     # Double-click launcher for install-windows.ps1
├── scripts/
│   ├── build.py                # Builds dist/chrome and dist/firefox packages
│   └── sign-firefox-unlisted.py# Optional Mozilla AMO v5 private self-signing helper
├── tests/
│   └── test_host_and_build.py  # Build, manifest CSP, Native Host, SE & watchdog tests
├── dev/                        # Local dev/QA harness (never shipped in dist/)
│   ├── serve.py                # Local HTTP server enforcing exact extension CSP
│   ├── run-browser-tests.sh    # Runs import & KDF tests in headless Chrome
│   ├── kdf-tests.*             # Argon2id vectors, migration & device-binding tests
│   ├── import-tests.*          # 48 parser/format unit tests
│   ├── make-preview.py         # Generates mocked UI preview pages
│   └── fixtures/               # Synthetic import test fixtures
├── docs/screenshots/           # Preview screenshots
├── SECURITY.md                 # Cryptographic design & honest threat model
├── CONTRIBUTING.md             # Contribution guidelines & security invariants
├── CHANGELOG.md                # Release history
└── LICENSE                     # MIT License
```

> **Compatibility note:** Internal host/vault identifiers (`com.nullvault.host`, `~/.nullvault/vault.bin`, `%LOCALAPPDATA%\NullVault\vault.bin`, and Keychain service `com.nullvault.biometric`) retain their original internal naming so existing user vaults upgrade seamlessly across versions.

---

## Quick Start

### 1. Build the Extension

Requires Python 3.9+ (standard library only — zero Node.js or external packages):

```bash
python3 scripts/build.py
```

Outputs:
- `dist/chrome/` & `dist/falsefloor-chrome.zip` — Chrome, Edge, Brave, Opera
- `dist/firefox/` & `dist/falsefloor-firefox.xpi` — Firefox 115+

### 2. Install the Native Messaging Host (Recommended)

The extension works immediately in browser-storage fallback mode, or with the local Native Host for:
- Single shared `vault.bin` on disk across Firefox & Chromium browsers
- 3-pass cryptographic shredding on self-destruct
- OS-level browser-exit cookie/history cleanup
- macOS Touch ID, Apple Vision QR scanning, and Secure Enclave device binding

#### macOS / Linux
```bash
chmod +x native-host/install-mac.sh
./native-host/install-mac.sh
```
On macOS, this also compiles `native-host/touchid_helper.swift` into `native-host/nullvault-touchid` using Xcode Command Line Tools (`swiftc`). Vault path: `~/.nullvault/vault.bin`.

#### Windows 10 / 11 (No Administrator Rights Required)
```powershell
powershell -ExecutionPolicy Bypass -File .\native-host\install-windows.ps1
```
Vault path: `%LOCALAPPDATA%\NullVault\vault.bin`.

### 3. Load in Your Browser

- **Chrome / Edge / Brave:** Open `chrome://extensions`, enable **Developer Mode**, click **Load unpacked**, and select `dist/chrome/`. Copy the 32-character Extension ID and pass it to the Native Host installer if using disk storage.
- **Firefox (Temporary / Dev):** Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → select `dist/firefox/manifest.json`.
- **Firefox (Permanent Self-Signed Unlisted XPI):** Standard Firefox Release requires extensions to be signed by Mozilla. You can privately self-sign your own build (never publicly listed) using a free [AMO API key](https://addons.mozilla.org/developers/addon/api/key/):

```bash
# 1. Build with your own unique Firefox add-on ID
FALSEFLOOR_FIREFOX_ID=falsefloor-yourname@local.offline python3 scripts/build.py

# 2. Register your custom ID with the Native Host
FALSEFLOOR_FIREFOX_ID=falsefloor-yourname@local.offline ./native-host/install-mac.sh

# 3. Privately sign via Mozilla AMO Unlisted API
AMO_JWT_ISSUER="user:..." AMO_JWT_SECRET="..." python3 scripts/sign-firefox-unlisted.py
# Drag & drop dist/falsefloor-<version>-signed.xpi into Firefox
```

---

## Testing

```bash
# Build verification, zero-network CSP audit, chunked Native Host, Secure Enclave staging & watchdog tests
python3 tests/test_host_and_build.py

# In-browser Argon2id reference vectors, device-binding crypto & importer tests (requires Chrome)
bash dev/run-browser-tests.sh
```

---

## Security & Threat Model

Please read [SECURITY.md](SECURITY.md) before relying on Falsefloor for sensitive data. In short:

- **Strong against:** Cloud breaches (no cloud), offline disk theft (Argon2id + optional macOS Secure Enclave device binding), casual inspection of browser history/cookies after lock or quit, and coercion scenarios (plausible deniability dual-slot container).
- **Not magic against:** Active malware/keyloggers on an already-compromised OS, memory dumps while the vault is unlocked, or weak master passwords on unbound vaults copied offline.
- **Permissions transparency:** `host_permissions: ["<all_urls>"]` is required solely for browser `cookies` synchronization and on-demand `scripting` autofill / QR overlay capture; `connect-src 'none'` prevents extension pages from making any outbound network request.

---

## Third-Party Software

- [`hash-wasm`](https://www.npmjs.com/package/hash-wasm) `4.13.0` (MIT License) — unmodified `argon2.umd.min.js` vendored in `extension/src/vendor/` with verified SHA-512 / SHA-256 checksums (`extension/src/vendor/README.txt`).

---

## License

Released under the [MIT License](LICENSE).
