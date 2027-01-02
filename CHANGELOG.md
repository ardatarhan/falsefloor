# Changelog

All notable changes to Falsefloor are documented in this file.

## [2.2.0] - 2027-01-02

### Added
- **Offline TOTP QR export:** Each 2FA entry can show its `otpauth://` QR code offline and download an SVG; nothing leaves the device.
- **Encrypted single-item transfer:** Share one password, note, card, identity, bookmark, TOTP or passkey as an Argon2id + AES-256-GCM `.ffshare` file or compact `FFS1:` QR text, and import it from the manager or the on-screen QR scanner. Share passwords are verified with the item and wrong or tampered data is rejected.
- **Password-confirmed plain export:** Export selected categories to CSV or JSON after re-entering the master password. Touch ID-protected records are skipped, CSV cells are formula-neutralized, and passkey private keys, files, cookies and history are never included.
- **Signup, card and identity autofill:** Login forms now detect signup forms and offer a local strong-password suggestion that fills both password fields. Payment and identity forms offer explicit Fill actions that fetch card or identity secrets only after a click. Context menus add Fill saved login, Generate & fill password and Fill & copy 2FA code.
- **Native clipboard clearing:** Copied secrets arm a native clear that only wipes the clipboard when its SHA-256 fingerprint still matches, with best-effort clearing on vault lock and browser exit. The arm file stores only the hash and an expiry timestamp.
- **Sidebar, omnibox and quick search:** Search the vault from a sidebar or the `ff` omnibox keyword and copy usernames, 2FA codes and other non-secret fields or open a record in the manager.
- **Passkey management:** View passkey details, rename a passkey and share an encrypted backup copy.
- **Cross-platform quick unlock and TPM 2.0 device binding:** Windows Hello and Linux Secret Service quick unlock, plus TPM-backed device binding on Linux (`tpm2-tools`) and Windows (Microsoft Platform Crypto Provider). Unsupported systems report an explicit error and never fake binding.
- **Offline-only decision:** No online breach check (HIBP) and no cloud sync were added, preserving `connect-src 'none'`; the local password-health check and encrypted `.vault` backups remain the supported path.

### Platform requirements
- **Windows:** Quick unlock uses the built-in Windows Hello prompt; device binding uses a TPM 2.0 through the Microsoft Platform Crypto Provider.
- **Linux:** Install `libsecret-tools`/`libsecret` for keyring quick unlock and `tpm2-tools` with a TPM device for device binding.

## [2.1.1] - 2027-01-02

### Security
- Persist only an explicit allowlist of session fields in extension-only `storage.session` and keep a SHA-256 password digest instead of plaintext in the session key cache.

### Changed
- Password dialogs mask saved and new passwords by default and provide a Show/Hide toggle.
- Overlay prompts answer while a vault save is busy and no longer inject duplicate scripts on repeated tab updates.

### Fixed
- WebAuthn passkeys no longer advertise backup eligibility/state flags (`BE`/`BS`) for single-device vault credentials.

## [2.1.0] - 2026-12-27

- Titanium Edition opens directly in the library. Search from any manager page, select an entry to see its details and open full-page settings from the sidebar.
- Refreshed overview, security, generator, backups, activity and trash. The manager uses bundled service logos, photography and icons without contacting sites in your vault. The vault format and native host are unchanged.
## [2.0.0] - 2026-12-27

- Open the full-page manager from the popup logo or Alt+Shift+F. Customize the overview, filter and sort records by folder, tag or favorite, and use the password, phrase and PIN generator.
- Check password health locally, set rotation reminders, merge duplicates, save recovery codes and review the last five distinct passwords. Require Touch ID for individual logins on supported Macs.
- Store encrypted files, cards and identities. Recover deleted library records for 30 days and review recent activity. Changing the secondary password now requires the existing secondary password and preserves its data.
- Compare verified snapshots and optionally mirror encrypted backups to a chosen folder. Host 2.0 supports 16, 32 and 64 MiB disk vaults.

- Follow the browser language or choose English, Turkish, German, French, Spanish or Russian under Settings → Appearance. Translations are included offline.
- Refresh the vault, unlock screen, settings and navigation. Add Emerald and Violet accents and respect reduced motion.

## [1.11.0] - 2026-12-27

- Keep encrypted daily and manual backups locally. Verify backups before restore and take a safety copy before replacement. Choose whether a panic wipe removes managed backups.
- Show compressed usage, estimated category sizes and warnings at 80% and 95%.
- Optionally expand a disk vault to 4 or 8 MiB after upgrading every client and the native host. Existing vaults keep their size until explicitly expanded.

## [1.10.1] - 2026-12-27

- Preserve browser data after interrupted sync. Limit automatic cleanup to saved records and move Ghost tabs into private windows.
- Reject stale edits and invalid restores. Keep the existing storage backend and support legacy hosts alongside transactional v2 writes.
- Use the built Firefox extension ID for signing and native host registration.

## [1.10.0] - 2026-12-20

### Added
- **Ghost Tab (Zero-Trace Burner Mode) (`ghost.js`):** Toggle any tab into Ghost Mode (or open a new Ghost Tab from the topbar/menu) with a violet `GH` per-tab badge. Cookies, browsing history, favicons, and login-save prompts from Ghost Tabs are never written to `vault.bin` and are immediately erased when the tab closes (or on **Burn & Close** / vault lock), including partitioned cookies and origin-scoped storage (`localStorage`, `indexedDB`, `cache`, `serviceWorkers`). Multi-tab overlap protection ensures closing one Ghost Tab spares hosts still open in another Ghost Tab.
- **Bespoke Falsefloor Isometric SVG Logo & Expanded Offline Brand Icons:** Replaced the legacy logo with a custom dual-floor isometric `logo.svg` (and regenerated `icon16/48/128.png` + inline emblems across all popups and overlays), and expanded `brand-icons.js` with 22 upgraded/new offline vector brand icons (GitLab, Claude, Stripe, Slack, Vercel, Figma, Notion, Linear, Tailscale, Docker, Signal, Nextcloud, Tuta, Fastmail, Coinbase, Epic Games, Netflix, Amazon/AWS, PayPal, LinkedIn, Mullvad, Dashlane).

## [1.9.0] - 2026-12-19

### Added
- **OS Sleep & Screen-Lock Automatic Locking (`autolock.js`):** Automatically locks the vault when the OS screen locks (`idle` API) or upon waking from OS sleep/lid-close via 3-minute wake-gap detection, enabled by default.
- **30-Minute Browser-Inactivity Auto-Lock:** Defaults to locking after 30 minutes of browser inactivity (migrating older defaults while preserving custom timeouts), tracking real browser activity and active focused usage without false resets from passive background tab refreshes.
- **Mutex-Protected Atomic Save & Full Browser Trace Wipe on Lock:** Serializes lock execution so the latest cookies and history are captured and atomically encrypted to disk before wiping browser traces (`cookies`, `history`, `downloads`, `formData`, `cache`) — never wiping browser data unless the encrypted vault save succeeds.
- Added **Lock on sleep & screen lock** toggle and **Inactivity auto-lock** selector (`Until browser closes`, `5`, `15`, `30`, or `60` minutes) in Settings → Security.

## [1.7.0] - 2026-12-19

### Added
- **Automatic 2FA Prompt Detection & Floating Code Card (`totp-autofill-overlay.js`):** When unlocked on a site matching a saved TOTP account, automatically detects single-input (e.g., Discord, GitHub) and 6/8-box split OTP forms and displays a top-right closed Shadow DOM card with live countdown, account switcher, one-click Fill, and Copy.
- **Origin-scoped TOTP verification:** Tab requests are strictly validated against browser-supplied `sender.tab.url` (`totpMatchesHost`) and raw 2FA secrets never leave the background script. Zero persistent `content_scripts` in manifests.
- **Live WebAuthn Passkey Interception (`webauthn.js`, `passkey-page-hook.js`, `passkey-bridge.js`):** Intercepts website `navigator.credentials.create` and `.get` passkey flows when unlocked, displays a top-right closed Shadow DOM approval card (**Save in Falsefloor** / **Sign in** or **Use browser** fallback), builds spec-compliant ES256 CBOR `attestationObject` & ASN.1 DER assertions inside `background.js` with strict `rpId` anti-phishing checks, and keeps private keys strictly out of the webpage.
- **Auto-Fill & Save/Update Login Prompts (`login-autofill-overlay.js`):** Detects login forms on matching sites (with closed Shadow DOM **Fill login** card — passwords never sent to page until clicked) and automatically offers **Save password?** / **Update password?** cards on traditional or SPA logins (e.g. Discord) with RAM-only staged credentials.
- Added **Auto-detect 2FA prompts**, **Intercept website passkeys**, and **Auto-fill & save logins** toggles in Settings → Security.

## [1.6.0] - 2026-12-19

### Added
- **macOS Apple Silicon Secure Enclave Device Binding:** Optional hardware binding that locks both Slot A and Slot B of `vault.bin` to the Mac's Secure Enclave chip using P-256 ECDH + HKDF-SHA256 + `HMAC-SHA256` before Argon2id, requiring Touch ID or macOS login password (`.userPresence`) on every unlock.
- **Single-prompt combined unlock (`bio-se-unlock`):** When both Touch ID quick-unlock and Secure Enclave device binding are enabled, one hardware prompt unlocks both the Keychain secret and Secure Enclave device key.
- **Transactional two-phase binding (`se_prepare` / `write_commit` / `se_abort`):** Atomic commit and automatic rollback so vault re-encryption can never leave `.device_key` and `vault.bin` out of sync.
- **Open-source release preparation:** Renamed to **Falsefloor**, full English UI, generalized Firefox add-on ID (`falsefloor@local.offline`) with `FALSEFLOOR_FIREFOX_ID` override, synthetic test fixtures, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `.gitignore`, and GitHub Actions CI.

## [1.5.0] - 2026-12-19

### Added
- **Argon2id KDF:** Upgraded slot key derivation to memory-hard Argon2id (`t=3, m=64 MiB, p=1`) via vendored `hash-wasm@4.13.0` WebAssembly, with transparent in-place migration from legacy PBKDF2-SHA512 vaults, in-RAM session key caching, and `KdfUnavailableError` safety guard.

## [1.4.0] - 2026-12-19

### Added
- **Offline Password Manager Importer:** Dedicated import window supporting Bitwarden (JSON/CSV), 1Password, Proton Pass, LastPass, KeePassXC, Dashlane, Chrome/Edge/Brave, and Firefox exports with preview, deduplication, and atomic rollback on write failure.

## [1.3.0] - 2026-12-19

### Changed
- **UI Redesign:** Flat enterprise interface with custom select, stepper, sliding segmented control, bottom sheets, overflow menus, contextual empty states, 3 switchable themes (Gold / Sapphire / Titanium), 4× SSAA icons, and offline brand + local tab favicon rendering.
- Added in-app master and secondary password change modal.

## [1.2.0] - 2026-12-18

### Added
- **2FA TOTP & On-Screen QR Scanner:** RFC 6238 live TOTP codes with an on-demand draggable square screen-QR overlay (`screen-qr-overlay.js` in closed Shadow DOM) backed by `BarcodeDetector` and macOS Apple Vision (`VNDetectBarcodesRequest`).
- **Secure Notes** tab and **OS-level Smart Browser-Exit Watchdog** (`nullvault_watchdog.py`) for macOS, Windows, and Linux.

## [1.1.0] - 2026-12-18

### Added
- **ES256 Passkeys**, on-demand form autofill, real-time **Cookie & History Vault** synchronization (including Firefox Total Cookie Protection `partitionKey` and container stores), 2 MB chunked Native Messaging protocol, and macOS Touch ID quick-unlock.

## [1.0.0] - 2026-12-18

### Added
- Initial zero-network dual-slot VeraCrypt-style encrypted browser vault extension and cross-platform Native Messaging Host.
