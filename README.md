<p align="center">
  <img src="extension/icons/logo.svg" alt="Falsefloor logo" width="84" height="84" />
</p>

<h1 align="center">Falsefloor</h1>

<p align="center">
  <strong>2.2.0 · Titanium Edition</strong><br>
  <a href="https://github.com/ardatarhan/falsefloor/releases/download/v2.2.0/falsefloor-2.2.0-signed.xpi">Download for Firefox (Mozilla-signed)</a> ·
  <a href="https://github.com/ardatarhan/falsefloor/releases/tag/v2.2.0">Release notes</a> ·
  <a href="#quick-start">Build from source</a>
</p>

**Falsefloor** is an offline password manager for Firefox and Chromium. Keep passwords, passkeys, 2FA codes, notes, cards and files in an encrypted vault on your device. The optional native host lets browsers on the same computer share one `vault.bin` on macOS, Windows or Linux.

![Titanium Library with local service logos, a searchable entry list and the selected login’s masked details](docs/screenshots/titanium-library.webp)

## Inside Titanium

Open the manager with `Alt+Shift+F`. Press `/` to search, then narrow the list by folder, tag or favorite. Select a login to copy a field, check its password health or review previous passwords without leaving the list. The service logos and mountain photograph ship with the extension, so displaying a login never contacts the site.

| Security center | Generator |
| :--- | :--- |
| ![Offline password health score, reminders and weak password review](docs/screenshots/titanium-security.webp) | ![Password generator with length, character groups and entropy estimate](docs/screenshots/titanium-generator.webp) |
| Review weak or reused passwords and see which accounts are due for a change. Touch ID-protected entries are excluded. | Press `G` in the manager to create a password, passphrase or PIN locally. Generated values are not automatically saved. |

*Screenshots use fictional records. The interface is available in English, Türkçe, Deutsch, Français, Español and Русский.*

<details>
<summary>Browser popup: unlock, site matching and settings</summary>

| Lock Screen (Secure Enclave + Touch ID) | Vault & Active Site Match | Security & Device Binding |
| :---: | :---: | :---: |
| ![Falsefloor Lock Screen](docs/screenshots/lock.png) | ![Falsefloor Vault](docs/screenshots/vault.png) | ![Falsefloor Settings](docs/screenshots/settings.png) |

</details>

---

## Key Features

- **Zero-Network by Construction:** Extension pages enforce `connect-src 'none'` in CSP, load zero external resources, and register zero persistent `content_scripts`. All cryptography, favicons, brand icons, and QR scanning happen strictly on-device.
- **Dual-slot container (`vault.bin`):**
  - Both halves use the same format, random padding and parallel unlock checks. A new 2 MiB file allocates 1 MiB per half, including encryption overhead.
  - **Hybrid Self-Destruct:** Entering the secondary password or exceeding the failed-attempt limit (tracked in a tamper-resistant disk `.state` file) overwrites Slot A (3-pass shred + `fsync` on disk) and opens the secondary vault with zero visual hint.
- **Modern Cryptography:**
  - **Argon2id** (`t=3`, `m=64 MiB`, `p=1`, 32-byte key) via unmodified vendored WebAssembly (`hash-wasm@4.13.0`, zero `eval`) + **AES-256-GCM** with fresh random 32-byte salt and 12-byte IV, transparent Gzip compression, and in-RAM session key caching (~1–3 ms autosaves).
  - **Optional macOS Apple Silicon Secure Enclave Device Binding:** Binds both slots of `vault.bin` to a hardware-protected P-256 key requiring Touch ID or macOS login password (`.userPresence`) on every unlock. A copied `vault.bin` cannot be opened or brute-forced on another machine.
- **Browser Session & History Vault:**
  - Real-time synchronization of browser cookies (supporting Firefox Total Cookie Protection `partitionKey` & Multi-Account Containers) and browsing history (up to 2,000 entries).
  - Unlock restores missing cookies without overwriting active ones. On lock, enabled sync features remove only matching records after an encrypted save. Changed cookies, repeated visits and uncaptured history may remain. Downloads, form data and cache are not part of automatic cleanup.
  - **Ghost Tab:** Opens a private window, leaving the original tab intact. Allow the extension in private windows. Private tabs can share a session until the last private window closes; closing one is not a secure erase.
  - **Sleep, screen lock and inactivity:** Automatic locking remains enabled. A crash or force-quit may leave browser records behind. Startup never clears them automatically.
- **2FA TOTP, On-Screen QR Scanner & Auto-Prompt Card:** Live RFC 6238 countdown codes with an on-demand draggable square screen-QR overlay (isolated closed Shadow DOM, `captureVisibleTab` + `BarcodeDetector` / macOS Apple Vision `VNDetectBarcodesRequest`), plus automatic 2FA prompt detection that pops up a top-right floating Fill / Copy code card on matching sites when unlocked (supports single-input and 6/8-box split OTP forms; raw secrets never enter the page).
- **Auto-Fill, Save/Update Logins & Live WebAuthn Passkeys:** Detects login forms to offer one-click closed Shadow DOM autofill (passwords stay in background until clicked) and prompts to save or update credentials on submit/SPA login; intercepts website `navigator.credentials.create` / `.get` passkey requests with a top-right approval card (or falls back cleanly to browser/Mac passkeys); and includes a rejection-sampled CSPRNG password generator.
- **Offline Password Manager Importer:** Dedicated import window supporting Bitwarden (JSON/CSV), 1Password, Proton Pass, LastPass, KeePassXC, Dashlane, Chrome/Edge/Brave, and Firefox exports with preview, deduplication, and atomic rollback.
- **macOS Touch ID Quick Unlock:** Native Swift helper using `LocalAuthentication` + local-only macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), with single-prompt combined unlock (`bio-se-unlock`) when Secure Enclave Device Binding is also enabled.
- **Offline TOTP QR Export:** Each 2FA entry can show its `otpauth://` QR code offline and download an SVG for another authenticator app. Nothing leaves the device.
- **Encrypted Single-Item Sharing:** Share one password, note, card, identity, bookmark, TOTP entry or passkey as an Argon2id + AES-256-GCM `.ffshare` file or compact `FFS1:` QR text, and import it from the manager or the on-screen QR scanner. Wrong passwords and tampered payloads are rejected before any record is returned.
- **Password-Confirmed Plain Export:** Export selected categories to CSV or JSON after confirming the master password. Touch ID-protected records are skipped, CSV cells are neutralized against spreadsheet formulas, and passkey private keys, files, cookies and history are never included.
- **Signup, Card & Identity Autofill:** Signup forms offer a local strong-password suggestion that fills both password fields. Payment and identity forms offer explicit Fill actions that fetch card or identity secrets only after a click. Context menus add Fill saved login, Generate & fill password and Fill & copy 2FA code.
- **Quick Search Everywhere:** A sidebar and the `ff` omnibox keyword search the vault and copy usernames, 2FA codes and other non-secret fields or open a record in the manager.
- **Native Clipboard Clearing:** Copied secrets arm a hash-only native clear (`SHA-256` fingerprint + expiry), and the host clears the clipboard only if it still matches on lock or browser exit.
- **Cross-Platform Quick Unlock & TPM 2.0 Device Binding:** Windows Hello and Linux Secret Service quick unlock, plus TPM-backed device binding on Linux (`tpm2-tools`) and Windows (Microsoft Platform Crypto Provider). Unsupported systems report an explicit error and never fake binding.
- **Passkey Management:** View passkey details, rename a passkey and share an encrypted backup copy.

---

## Repository Structure

```text
.
├── extension/                  # Browser extension source (MV3, zero build step)
│   ├── manifest.chrome.json    # Chrome / Edge / Brave / Opera manifest
│   ├── manifest.firefox.json   # Firefox 115+ manifest
│   ├── icons/                  # 16 / 48 / 128 px extension icons
│   └── src/                    # Vanilla ES modules, UI, crypto, importers
│       ├── share.js            # Argon2id + AES-GCM .ffshare envelope & FFS1 QR text
│       ├── export.js           # Password-confirmed CSV/JSON export
│       ├── qr.js               # Offline QR encoder + SVG renderer
│       ├── sidebar.html/.js    # Quick search side panel
│       └── vendor/             # Vendored hash-wasm Argon2id WASM + LICENSE
├── native-host/                # Local disk host, exit watchdog & macOS Swift helper
│   ├── nullvault_host.py       # Pure stdlib Python 3 Native Messaging Host
│   ├── nullvault_watchdog.py   # Per-browser exit monitor
│   ├── nullvault_clipboard.py  # Hash-armed native clipboard clearing
│   ├── nullvault_platform.py  # Windows Hello / Linux keyring & TPM binding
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

**Updating from 2.1?** Back up your vault, then install the [signed Firefox update](https://github.com/ardatarhan/falsefloor/releases/download/v2.2.0/falsefloor-2.2.0-signed.xpi) over the existing release with the same add-on ID. Do not uninstall or reset the vault. Falsefloor 2.2 keeps the same vault format and Native Host 2.0 protocol. Existing vaults open without migration; reinstall the updated Native Host (or run `install-mac.sh` / `install-windows.ps1` from this release) to enable the new native clipboard clearing and platform quick unlock/device binding. Without that reinstall, those native features report unavailable and the rest of 2.2 still works.

For a new installation of the signed Firefox release, use a matching Native Host package if you want disk storage. Extract it to a permanent folder and follow [the host instructions](#2-install-the-native-messaging-host-recommended) from that folder. For Chromium or a custom Firefox build, start below.

### 1. Build the Extension

Requires Python 3.9+ (standard library only — zero Node.js or external packages):

```bash
python3 scripts/build.py
```

Outputs:
- `dist/chrome/` & `dist/falsefloor-chrome.zip` — Chrome, Edge, Brave, Opera
- `dist/firefox/` & `dist/falsefloor-firefox.xpi` — Firefox 115+

### Language and appearance

Settings → Appearance → Language follows the browser by default. Choose English, Türkçe, Deutsch, Français, Español or Русский to override it for this browser profile. Unsupported browser languages fall back to English. The language changes in the popup without reloading the vault; reopen existing import and scanner windows to apply it there. Translations are bundled offline and never applied to your saved data.

Choose Gold, Sapphire, Titanium, Emerald or Violet in the same section. The interface respects your system's reduced-motion preference.

### Vault manager (2.1 — Titanium Edition)

The manager opens in Library. Use the sidebar for favorites, passwords and cards, or choose Overview for widgets. Press / to search, use the sliders to refine results, or open Settings in a separate tab. All service marks are bundled; loading a record never requests a logo from its website.

Click the popup logo or choose Open vault manager from the menu. Alt+Shift+F opens the manager, Alt+Shift+G opens its generator and Alt+Shift+L locks the vault (if the browser has not reserved the shortcut). Press ? in the manager for local shortcuts. Unlock via the regular popup. The same lock applies to every open view.

- Customize Overview. Use Library to add logins, cards, identities, bookmarks, notes or files (up to 16 MiB per file, subject to remaining capacity). Search, filter by folder, tag or favorite and sort. Files and recovery codes stay inside the encrypted vault. A downloaded file is a separate, unencrypted copy.
- Security checks nonprotected passwords locally for weakness, reuse, age and due dates. The score is a heuristic, not a breach check. Select a login to set its reminder, manage recovery codes or restore one of its last five distinct passwords. Review duplicate matches before merging; the selected record keeps its identity. Deleted library items stay in Trash for 30 days, counting toward capacity until purged. Activity shows up to 200 recent events, not a tamper-proof audit trail.
- With the updated macOS host and biometric helper, enable Touch ID on a login to require a fresh biometric check for manager access. Protected items cannot autofill. This is a UI access control, not a separate encryption key. Update all clients first. Changing the secondary password requires its current value.
- Backups compares the selected snapshot against the open vault or another selected backup. Provide the passwords used at the time. External copies are optional: choose an attached folder in the native chooser (macOS, Windows, or Linux with Zenity/KDialog). Daily and manual copies are mirrored separately, up to seven each. Use Load .vault to restore one. The local snapshot remains available if the drive is absent. Reconnect it to the same location and check backup status. External copies are **not** erased on panic, reset or disable; reset disconnects the folder. A bound backup still requires its original device key.

### Backups and capacity

- Under Settings, review the active vault's encoded payload and available space. Categories are estimates: compressing records together changes the result. Warnings begin at 80% and 95%.
- Update the extension **and host** on every browser sharing the file before expanding. Choose a 4, 8, 16, 32 or 64 MiB disk container, confirm and enter both passwords. Each half gets half of the total before overhead. The vault does not grow automatically. Older clients cannot open expanded files. Browser-only vaults remain 2 MiB.
- While the browser runs, the extension periodically checks for a daily snapshot of the last committed encrypted file. The first snapshot of a UTC day is kept, not every change. Make a manual backup after important changes. The seven latest daily snapshots, seven manual copies and seven safety copies are retained separately.
- Restore requires the password from the backup and the matching device key if bound. It replaces both halves, including their passwords and the previous size. A safety snapshot is required before replacing an existing file or expanding it. Verify the restored vault before relying on it. Old snapshots can become unusable after changing device binding.
- Panic wipes remove managed backups by default. Changing this policy requires both passwords. Choosing to keep them allows recovery but weakens panic protection. Copies you exported yourself are outside this policy. Local snapshots do not protect against disk loss, profile removal or extension removal: keep an independent encrypted copy.

### 2. Install the Native Messaging Host (Recommended)

Upgrade the extension in place with the same ID before upgrading the native host in all browsers. The previous host supports ordinary use with one writer at a time; it cannot guarantee atomic conflict detection. The new host rejects writes from older extensions. When another browser saves first, lock and reopen the vault before editing again. Never choose new local storage if an existing disk vault is unavailable.

The extension supports a separate browser-only vault or the local Native Host for:
- Single shared `vault.bin` on disk across Firefox & Chromium browsers
- 3-pass cryptographic shredding on self-destruct
- Revision checks and isolated uploads across browsers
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

#### Platform quick unlock and device binding
- **macOS:** Touch ID (compiled Swift helper) and Apple Silicon Secure Enclave device binding.
- **Windows:** Windows Hello prompt for quick unlock; TPM 2.0 device binding via the Microsoft Platform Crypto Provider. No admin rights are required for the host install.
- **Linux:** install `libsecret-tools`/`libsecret` for keyring quick unlock and `tpm2-tools` with a TPM device (`/dev/tpmrm0` or `/dev/tpm0`) for device binding. The installer reports which features are available.

### 3. Load in Your Browser

- **Chrome / Edge / Brave:** Open `chrome://extensions`, enable **Developer Mode**, click **Load unpacked**, and select `dist/chrome/`. Copy the 32-character Extension ID and pass it to the Native Host installer if using disk storage.
- **Firefox (Temporary / Dev):** Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → select `dist/firefox/manifest.json`.
- **Firefox (Permanent, custom build):** Standard Firefox Release requires Mozilla’s signature. To submit your own build for unlisted signing, use a free [AMO API key](https://addons.mozilla.org/developers/addon/api/key/):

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

# Node unit tests: QR, sharing, export, autofill, quick access, search and vault runtime
node --test tests/*.test.mjs

# Python unit tests: host transactions, backups, clipboard, platform backends and packaging
python3 -m unittest discover -s tests

# In-browser Argon2id reference vectors, device-binding crypto, autofill & importer tests (requires Chrome)
bash dev/run-browser-tests.sh
```

---

## Security & Threat Model

Please read [SECURITY.md](SECURITY.md) before relying on Falsefloor for sensitive data. In short:

- **Strong against:** Cloud breaches (no cloud), offline disk theft (Argon2id + optional macOS Secure Enclave device binding), casual inspection of browser history/cookies after lock or quit, and coercion scenarios (plausible deniability dual-slot container).
- **Not magic against:** Active malware/keyloggers on an already-compromised OS, memory dumps while the vault is unlocked, or weak master passwords on unbound vaults copied offline.
- **Permissions transparency:** `host_permissions: ["<all_urls>"]` is required solely for browser `cookies` synchronization and on-demand `scripting` autofill / QR overlay capture; `connect-src 'none'` prevents extension pages from making any outbound network request.
- **Offline-only by decision:** No online breach check (HIBP) and no cloud sync are included; the local password-health check and user-controlled encrypted `.vault` backups remain. `.ffshare` exports are encrypted with the share password, while CSV/JSON exports are plain text by design and should be handled accordingly.
- **Clipboard and sharing:** Native clipboard clearing is best effort and hash-gated so unrelated clipboard contents are left alone. The arm file stores only a SHA-256 fingerprint and expiry timestamp.

---

## Third-Party Software

- [`hash-wasm`](https://www.npmjs.com/package/hash-wasm) `4.13.0` (MIT License) — unmodified `argon2.umd.min.js` vendored in `extension/src/vendor/` with verified SHA-512 / SHA-256 checksums (`extension/src/vendor/README.txt`).

---

Manager artwork: [Lucide](https://lucide.dev/) 0.468.0 (license in extension/src/art/lucide.LICENSE), [Simple Icons](https://simpleicons.org/) v13, [Google G](https://www.gstatic.com/images/branding/product/2x/googleg_48dp.png) and [mountain photograph](https://images.unsplash.com/photo-1464822759023-fed622ff2c3b) ([Unsplash License](https://unsplash.com/license)). Brand marks belong to their respective owners.

## License

Released under the [MIT License](LICENSE).
