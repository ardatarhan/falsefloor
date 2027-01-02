# Security Policy & Cryptographic Architecture

## Supported Versions

Only the latest minor release (`2.2.x`) receives security fixes.

Managed snapshots are encrypted container copies, not independent recovery keys. Dates, sizes and digests can reveal snapshot activity. Checksums detect accidental corruption, not a malicious rewrite of both data and metadata. Password changes do not re-encrypt old snapshots. Device binding requires the matching key. Keeping backups after a panic wipe leaves prior data recoverable; deletion cannot guarantee physical erasure on SSDs or removal from external backups. Upgrade all clients before increasing capacity.

Version 1.10.1 checks disk revisions atomically with the v2 host. Legacy hosts support only one writer at a time. Never use setup as a recovery tool. Restore requires a valid master password and, for bound backups, the matching device key. The browser does not provide atomic compare-and-delete for cookies or history. Normal lock cleanup is best effort, and a crash can leave browser data intact. Ghost tabs use browser private windows, not isolated profiles or forensic erasure.

---

## Cryptographic Design

### 1. Dual-Slot Fixed-Size Container (`vault.bin`)

- Total size: **2, 4, 8, 16, 32 or 64 MiB**, fixed regardless of item count. Each slot occupies half the file.
- Password history, recovery codes, attachments, trash and activity use the same encryption as their vault. Expired trash is hidden after 30 days and discarded on the next save. Old snapshots can retain deleted records. External encrypted copies survive panic and reset; the destination path and rotation ledger are stored locally outside the vault.
- Per-login Touch ID is an additional application prompt, not cryptographic separation. Earlier clients, someone who can independently decrypt an exported container, or a compromised extension runtime are outside that protection. A biometric-capable Mac with the updated helper is needed to access protected logins in the manager. Clipboard clearing is best effort; browser focus, permissions or closing the tab can prevent it.
- Default layout (2 MiB):
  - Bytes `0 .. 1,048,575` (**Slot A**, 1 MiB): Primary vault.
  - Bytes `1,048,576 .. 2,097,151` (**Slot B**, 1 MiB): Secondary / duress vault.
- Per-slot binary format (no plaintext version header or flags):
  - `salt`: 32 random bytes (`crypto.getRandomValues`)
  - `iv`: 12 random bytes (regenerated on every single save, even when reusing a cached session key)
  - `ciphertext + auth tag`: AES-256-GCM (128-bit tag) over the slot size minus 60 bytes:
    - Bytes `0..3`: 4-byte magic (`NVZ1` for gzip-compressed UTF-8 JSON, `NVLT` for uncompressed JSON)
    - Bytes `4..7`: big-endian `uint32` payload length
    - Bytes `8..8+len-1`: JSON payload
    - Remaining bytes: CSPRNG random padding up to full slot boundary
- Both slots are always evaluated in parallel (`openContainer`) so unlock latency does not reveal whether the primary password, secondary password, or an invalid password was entered.

### 2. Key Derivation

- **Primary KDF:** **Argon2id** (`iterations = 3`, `memorySize = 65536` [64 MiB], `parallelism = 1`, `hashLength = 32`), implemented via unmodified vendored `hash-wasm@4.13.0` WebAssembly under CSP `script-src 'self' 'wasm-unsafe-eval'`.
- **Legacy migration:** Pre-v1.5 PBKDF2-SHA512 (310,000 iterations) unbound slots decrypt transparently and re-encrypt to Argon2id on unlock.
- **KDF fault safety:** If WebAssembly/Argon2 fails to initialize, `KdfUnavailableError` is raised and **never** counted as a wrong password attempt (preventing accidental self-destruct).
- **Session key cache:** Non-extractable `CryptoKey` handles are cached in memory per `(kdf, bindTag, salt)` while unlocked so autosaves complete in ~1–3 ms while still generating a fresh 96-bit random GCM IV on every write. Cache entries are matched with a SHA-256 digest of the slot password instead of retaining an extra plaintext copy, and `clearKeyCache()` runs immediately on lock.

### 3. Optional macOS Secure Enclave Device Binding

When enabled in **Settings → Security → Bind to this Mac** (Apple Silicon Macs with Secure Enclave):

1. `touchid_helper.swift` creates a Secure Enclave private key (`SecureEnclave.P256.KeyAgreement.PrivateKey`) with `SecAccessControl` flags `[.privateKeyUsage, .userPresence]` and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
2. An ephemeral P-256 keypair performs ECDH with the Secure Enclave key; the ephemeral private key is discarded immediately after deriving a 32-byte `deviceSecret` via `HKDF-SHA256` (fixed domain salt + info `device-secret-32`).
3. Only the Secure Enclave-wrapped `dataRepresentation` blob and ephemeral public key are saved to `~/.nullvault/.device_key` (`0600`).
4. Before Argon2id runs, the password is combined with the 32-byte hardware secret via `HMAC-SHA256(key = deviceSecret, msg = domain || password)`.
5. Both **Slot A** and **Slot B** are atomically re-encrypted and committed alongside `.device_key` in a staged two-phase commit (`se_prepare` → `write_chunk` → `write_commit(deviceKeyAction="commit")`).
6. Every unlock requires hardware-enforced `.userPresence` (Touch ID or macOS login password). Cancelling authentication never increments the failed-attempt counter.
7. **Irreversibility:** By design, there is no recovery key. If the Mac is wiped, lost, or has its logic board replaced, the Secure Enclave UID key is permanently gone and bound `vault.bin` files cannot be decrypted.

### 4. Storage, Shredding & Watchdog Protections

- **Symlink defense:** `nullvault_host.py` rejects symlinks (`os.path.islink`) and uses `O_NOFOLLOW` on all file opens (`vault.bin`, `vault.bin.part`, `.state`, `.device_key`, `.watchdog.token`).
- **3-pass shredding:** Panic/self-destruct overwrites files in-place (`random`, `zeros`, `random` with `fsync` per pass). Note that on copy-on-write / wear-leveled SSD filesystems (such as APFS/NVMe), in-place overwrites are best-effort rather than physically guaranteed at the flash translation layer; full-disk encryption (FileVault / BitLocker) and Secure Enclave binding are strongly recommended alongside Falsefloor.
- **Browser session checkpoint:** While unlocked, `storage.session` keeps an allowlisted checkpoint so a background-worker restart can rehydrate: slot password and device secret (when bound), session metadata, ghost tab IDs, and unsaved browser-sync fields only; committed records are reloaded from the container. Access is restricted to extension trusted contexts (`setAccessLevel('TRUSTED_CONTEXTS')` where supported; Firefox restricts `storage.session` to extension pages), and the checkpoint is cleared on lock. It lives in browser session memory and is outside the threat model for compromised browser profiles or unlocked memory.
- **Zero-network enforcement:** `content_security_policy.extension_pages` sets `connect-src 'none'; object-src 'none'`. No remote fonts, CDNs, telemetry, or favicon fetches are performed (tab favicons are cached strictly from browser-supplied local `data:image/*` URIs).

### 5. Sharing, Plain Export, Clipboard and Platform Binding

- **Encrypted single-item share (`.ffshare` / `FFS1:` QR text):** One record is serialized as JSON (max 32,768 bytes) and encrypted with Argon2id (`t=3`, `m=64 MiB`, `p=1`) over a fresh 32-byte salt and 12-byte IV, using AES-256-GCM with AAD `falsefloor.share/v1`. The share password is never stored in the file or QR text; the recipient needs it to decrypt. The recipient should treat the share password as a separate transport secret and use a distinct one when possible. TOTP secrets, card numbers and passkey private JWKs inside a shared item are encrypted under that share password until imported. `FFS1:` QR text embeds only the ciphertext envelope, so a captured QR code is no more readable than the `.ffshare` file without the password.
- **Plain CSV/JSON export:** Requires re-entering the master password. Output is **unencrypted plain text by design** and is not protected by the vault container or device binding. Touch ID-protected records are skipped, the file is written by the browser download flow only after confirmation, and CSV cells that begin with `=`, `+`, `-` or `@` are prefixed with an apostrophe to prevent spreadsheet formula execution. Passkey private JWKs, files, cookies, history and trash are never included. CSV/JSON files are outside panic-wipe policies; delete them securely when no longer needed.
- **Native clipboard clearing:** Copying a secret arms a hash-only record at `<vault_dir>/.clipboard` containing the SHA-256 fingerprint and an expiry timestamp; the plaintext is never written to disk. On lock, browser exit or watchdog cleanup the host clears the clipboard only when the current clipboard content hashes to the armed fingerprint, leaving unrelated clipboard contents untouched. Clearing is best effort: on Linux X11/Wayland it shells out to `xclip`/`xsel`/`wl-copy` and `wl-paste` and may fail if the display or permission is unavailable; the extension still has an in-memory timer fallback. Clipboard managers/history tools may retain a copy outside Falsefloor's control.
- **Platform quick unlock:** Windows stores the quick-unlock secret DPAPI user-scope encrypted; Linux stores it via `secret-tool` (libsecret / Secret Service) under service `com.nullvault.biometric`. Linux keyring storage is OS keyring storage, not biometric verification (`entryVerification` is false). Anyone with your logged-in OS session may be able to trigger it depending on desktop policy. macOS uses the existing Touch ID helper.
- **TPM 2.0 device binding (Linux `tpm2-tools`, Windows Microsoft Platform Crypto Provider):** A random 32-byte device secret is sealed to the TPM and combined with the password before Argon2id, like macOS Secure Enclave binding. Only the TPM public/private blobs or key name are stored; deleting the binding removes the TPM key. A different machine or a cleared TPM yields an explicit error. The Windows path uses .NET/ctypes against CNG; under Constrained Language Mode or missing TPM it reports an error and never fakes binding. On Linux, `tpm2_create`/`tpm2_unseal` must be available and a `/dev/tpmrm0`/`/dev/tpm0` device must exist.
- **Zero-network decision:** No online breach check (HIBP) or cloud sync is implemented; the extension retains `connect-src 'none'` and performs all health checks locally. If online breach checks are ever wanted, that is a deliberate threat-model change, not a silent feature.

---

## Honest Threat Model (Non-Goals & Limitations)

Falsefloor **cannot** protect against:
- **Compromised host OS / root malware / keyloggers:** Malware running under your user account can capture keystrokes or read browser memory while the vault is unlocked.
- **Offline brute-force on weak passwords (without Device Binding):** The 3-attempt self-destruct limit protects the live extension UI, not an attacker who copies an unbound `vault.bin` off disk. Use a strong master password and/or enable macOS Secure Enclave Device Binding.
- **Coercion with forensic timeline analysis:** Plausible deniability protects the contents of Slot A from being proven present inside `vault.bin`, but OS metadata (timestamps, installed extension, `.device_key` presence) is visible on disk.
- **Unauthenticated ad-hoc macOS binary:** Because `nullvault-touchid` is locally compiled and ad-hoc signed rather than notarized with an Apple Developer ID, an attacker with write access to your local filesystem can replace the binary before execution. Protect your user account with FileVault and a strong login password.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) once the repository is hosted on GitHub, including:
- Affected component (`crypto.js`, `background.js`, `nullvault_host.py`, `touchid_helper.swift`, etc.)
- Steps to reproduce or proof-of-concept
- Estimated impact and any suggested remediation
