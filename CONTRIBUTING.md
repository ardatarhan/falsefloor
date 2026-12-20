# Contributing to Falsefloor

Contributions, security audits, bug reports, and translations are welcome.

## Development Setup

No Node.js toolchain or package manager is required. Only **Python 3.9+** (and Xcode Command Line Tools on macOS if working on `touchid_helper.swift`) is needed.

### Build
```bash
python3 scripts/build.py
```

### Run Automated Tests
```bash
# Build, manifest CSP checks, Native Host chunked protocol, Secure Enclave staging & watchdog
python3 tests/test_host_and_build.py

# In-browser Argon2id test vectors, device binding & password manager importer tests (Chrome)
bash dev/run-browser-tests.sh
```

### Local UI Preview (No Extension Reload Loop)
```bash
python3 dev/make-preview.py
python3 dev/serve.py
# Open:
#   http://127.0.0.1:8765/dev/preview.html?state=lock
#   http://127.0.0.1:8765/dev/preview.html?state=vault&tab=settings
#   http://127.0.0.1:8765/dev/preview-import.html
```

## Security & Architecture Rules for Pull Requests

Every PR must preserve these hard invariants:

1. **Zero network access:** Never relax `connect-src 'none'` in `extension/manifest.*.json`, and never fetch external URLs (favicons, fonts, analytics, updates) from extension code or the Native Host.
2. **No persistent content scripts:** Do not add `content_scripts` to manifests. Page interaction must stay strictly on-demand via `activeTab` + `scripting.executeScript`.
3. **Strict CSP & XSS safety:** Never add inline `<script>` or inline `style="..."` handlers; never pass user/vault data to `innerHTML` (construct DOM nodes with `document.createElement` + `textContent`).
4. **No unverified third-party bundles:** Avoid adding external dependencies. Any vendored asset under `extension/src/vendor/` must include its license file and verifiable SHA-256 / SHA-512 checksums.
5. **Preserve vault compatibility:** Do not change `CONTAINER_SIZE`, `SLOT_SIZE`, `com.nullvault.host`, `~/.nullvault/vault.bin`, or existing decryption compatibility without an explicit migration path.
6. **Keep `dev/` synthetic:** Never commit real emails, passwords, IPs, private keys, signed `.xpi` files, or personal paths into `dev/` or `tests/`.
