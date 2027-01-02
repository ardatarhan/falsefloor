#!/usr/bin/env python3
"""Automated verification tests for NullVault build & chunked cross-platform Native Host."""

import base64
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def isolated_script(home, script="nullvault_host.py"):
    for name in ("nullvault_host.py", "nullvault_watchdog.py", "nullvault_txn.py", "nullvault_backups.py", "nullvault_external.py", "nullvault_clipboard.py", "nullvault_platform.py"):
        shutil.copyfile(os.path.join(ROOT, "native-host", name), os.path.join(home, name))
    return os.path.join(home, script)


def close_host(proc):
    with proc:
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
BUILD_PY = os.path.join(ROOT, "scripts", "build.py")
CONTAINER_SIZE = 2097152
CHUNK_SIZE = 262144
NATIVE_MSG_LIMIT = 1048576  # 1 MB hard limit in Firefox & Chrome Native Messaging


def send_native_msg(proc, obj):
    raw = json.dumps(obj).encode("utf-8")
    assert len(raw) < NATIVE_MSG_LIMIT, f"Outgoing message exceeded 1 MB limit: {len(raw)}"
    proc.stdin.write(struct.pack("=I", len(raw)) + raw)
    proc.stdin.flush()
    hdr = proc.stdout.read(4)
    assert len(hdr) == 4, f"Expected 4-byte header, got {len(hdr)}"
    length = struct.unpack("=I", hdr)[0]
    assert length < NATIVE_MSG_LIMIT, f"Incoming message exceeded 1 MB limit: {length}"
    body = proc.stdout.read(length)
    return json.loads(body.decode("utf-8"))


def write_chunked(proc, data_bytes, shred_first=False, device_key_action=None,
                  transaction_id=None, expected_revision="__auto__"):
    if transaction_id is None:
        transaction_id = secrets.token_hex(16)
    if expected_revision == "__auto__":
        pr = send_native_msg(proc, {"cmd": "ping"})
        expected_revision = pr.get("revision")
    for offset in range(0, len(data_bytes), CHUNK_SIZE):
        chunk = data_bytes[offset : offset + CHUNK_SIZE]
        res = send_native_msg(
            proc,
            {
                "cmd": "write_chunk",
                "transactionId": transaction_id,
                "offset": offset,
                "data": base64.b64encode(chunk).decode("ascii"),
            },
        )
        assert res["ok"] is True, res
    commit = {
        "cmd": "write_commit",
        "transactionId": transaction_id,
        "expectedRevision": expected_revision,
        "shredFirst": shred_first,
    }
    if device_key_action:
        commit["deviceKeyAction"] = device_key_action
    return send_native_msg(proc, commit)


def read_chunked(proc):
    out = bytearray()
    for offset in range(0, CONTAINER_SIZE, CHUNK_SIZE):
        res = send_native_msg(
            proc,
            {"cmd": "read_chunk", "offset": offset, "length": min(CHUNK_SIZE, CONTAINER_SIZE - offset)},
        )
        assert res["ok"] is True and res["exists"] is True, res
        out.extend(base64.b64decode(res["data"]))
    return bytes(out)


def test_build_and_security_manifests():
    subprocess.run([sys.executable, BUILD_PY], check=True)
    for target in ("chrome", "firefox"):
        mpath = os.path.join(ROOT, "dist", target, "manifest.json")
        assert os.path.exists(mpath), f"Missing {mpath}"
        with open(mpath, "r", encoding="utf-8") as f:
            m = json.load(f)
        assert m["manifest_version"] == 3
        assert "cookies" in m["permissions"], "Must include cookies permission"
        assert "idle" in m["permissions"], "Must include idle permission"
        assert "contextMenus" in m["permissions"], "Must include contextMenus permission"
        assert m.get("omnibox", {}).get("keyword") == "ff", "Must register omnibox keyword ff"
        if target == "firefox":
            sidebar = m.get("sidebar_action", {})
            assert sidebar.get("default_panel") == "src/sidebar.html", "Firefox sidebar_action default_panel missing"
            assert sidebar.get("default_title"), "Firefox sidebar_action default_title missing"
            assert sidebar.get("default_icon"), "Firefox sidebar_action default_icon missing"
        else:
            assert m.get("side_panel", {}).get("default_path") == "src/sidebar.html", "Chrome side_panel default_path missing"
            assert "sidePanel" in m["permissions"], "Chrome must include sidePanel permission"
        assert "content_scripts" not in m, "Must have ZERO content_scripts"
        csp = m["content_security_policy"]["extension_pages"]
        assert "connect-src 'none'" in csp, "CSP must block all network connections"
        for req_file in ("src/autolock.js", "src/ghost.js", "src/totp.js", "src/totp-autofill-overlay.js", "src/login-autofill-overlay.js", "src/webauthn.js", "src/passkey-page-hook.js", "src/passkey-bridge.js", "src/brand-icons.js", "src/widgets.js", "src/importers.js", "src/search.js", "src/handlers/quick-access.js", "src/sidebar.html", "src/sidebar.js", "src/sidebar.css", "src/vendor/hash-wasm-argon2.umd.min.js", "src/vendor/hash-wasm.LICENSE", "src/import.html", "src/import.js", "src/import.css", "src/theme-boot.js", "src/scanner.html", "src/scanner.js", "src/scanner.css", "src/screen-qr-overlay.js"):
            assert os.path.exists(os.path.join(ROOT, "dist", target, req_file)), f"Missing {req_file}"
    print("[PASS] Build & zero-network manifest security checks")


def test_native_host_chunked_protocol_and_shredding():
    with tempfile.TemporaryDirectory() as tmpdir:
        env = os.environ.copy()
        env["HOME"] = tmpdir
        env["LOCALAPPDATA"] = tmpdir

        proc = subprocess.Popen(
            [sys.executable, "-I", isolated_script(tmpdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            # 1. Ping (protocol v2 returns storageProtocol + revision)
            res = send_native_msg(proc, {"cmd": "ping"})
            assert res["ok"] is True
            assert res["exists"] is False
            assert res["storageProtocol"] == 2
            assert res["revision"] is None
            vault_path = res["vaultPath"]
            assert tmpdir in vault_path

            # 2. Reject incomplete commit
            bad = write_chunked(proc, b"tiny")
            assert bad["ok"] is False

            # 3. Write valid 2 MB container in 256 KB chunks (each < 1 MB limit!)
            payload1 = os.urandom(CONTAINER_SIZE)
            w1 = write_chunked(proc, payload1, shred_first=False)
            assert w1["ok"] is True
            assert os.path.exists(vault_path)
            assert os.path.getsize(vault_path) == CONTAINER_SIZE

            # 4. Ping now reports exists=True + a lowercase hex revision
            p2 = send_native_msg(proc, {"cmd": "ping"})
            assert p2["exists"] is True
            assert isinstance(p2["revision"], str) and len(p2["revision"]) == 64

            # 5. Read back in 256 KB chunks and verify exact byte equality
            assert read_chunked(proc) == payload1

            # 6. Tamper-resistant disk state (.state)
            st_set = send_native_msg(proc, {"cmd": "set_state", "state": {"a": 2, "l": 3}})
            assert st_set["ok"] is True
            st_get = send_native_msg(proc, {"cmd": "get_state"})
            assert st_get["ok"] is True and st_get["state"]["a"] == 2

            # 7. Symlink attack rejection (vault.bin.part pointing to external victim file)
            victim = os.path.join(tmpdir, "victim.txt")
            with open(victim, "wb") as f:
                f.write(b"SAFE_VICTIM_CONTENT")
            tx_id = secrets.token_hex(16)
            part_path = vault_path + f".tx-{tx_id}.part"
            os.symlink(victim, part_path)
            sym_res = send_native_msg(
                proc, {"cmd": "write_chunk", "transactionId": tx_id, "offset": 0, "data": base64.b64encode(b"PWNED").decode("ascii")}
            )
            assert sym_res["ok"] is False, "Host MUST reject symlink writes"
            with open(victim, "rb") as f:
                assert f.read() == b"SAFE_VICTIM_CONTENT", "Victim file must remain untouched"
            os.unlink(part_path)

            # 8. Shred and write (simulating panic/self-destruct)
            payload2 = os.urandom(CONTAINER_SIZE)
            sw = write_chunked(proc, payload2, shred_first=True)
            assert sw["ok"] is True
            assert read_chunked(proc) == payload2

            # 9. Shred delete (removes vault.bin and .state)
            sd = send_native_msg(proc, {"cmd": "shred_delete", "expectedRevision": sw["revision"]})
            assert sd["ok"] is True
            assert not os.path.exists(vault_path)
            st_after = send_native_msg(proc, {"cmd": "get_state"})
            assert st_after["state"] is None

            # 9b. Secure Enclave status & atomic staged device-key commit/clear/shred
            se_st = send_native_msg(proc, {"cmd": "se_status"})
            assert se_st["ok"] is True and se_st["enabled"] is False, se_st
            assert se_st["available"] is False, se_st

            # Commit with deviceKeyAction="commit" MUST fail when the per-txid
            # staged device key file is missing.
            bad_dk = write_chunked(proc, os.urandom(CONTAINER_SIZE), device_key_action="commit")
            assert bad_dk["ok"] is False

            # Stage a valid device key for a fresh transaction, commit atomically
            # with the 2 MB container.
            vault_dir = os.path.dirname(vault_path)
            dk_path = os.path.join(vault_dir, ".device_key")
            tx_id = secrets.token_hex(16)
            dk_staged = os.path.join(vault_dir, f".device_key.tx-{tx_id}.staged")
            blob = b'{"v":1,"seKeyB64":"AAAA","peerPubB64":"BBBB"}'
            with open(dk_staged, "wb") as f:
                f.write(blob)
            with open(os.path.join(vault_dir, ".txn", tx_id + ".json"), "w") as f:
                json.dump({"pid": proc.pid, "started_at": time.time(),
                           "key_digest": hashlib.sha256(blob).hexdigest()}, f)
            ok_dk = write_chunked(
                proc, os.urandom(CONTAINER_SIZE),
                device_key_action="commit", transaction_id=tx_id,
            )
            assert ok_dk["ok"] is True, ok_dk
            assert os.path.exists(dk_path) and not os.path.exists(dk_staged)
            assert send_native_msg(proc, {"cmd": "se_status"})["enabled"] is True

            # Panic shredFirst MUST keep .device_key intact so bound decoy slot stays unlockable
            panic_res = write_chunked(proc, os.urandom(CONTAINER_SIZE), shred_first=True)
            assert panic_res["ok"] is True
            assert os.path.exists(dk_path)

            # Unbind commit (deviceKeyAction="clear") replaces vault.bin and shreds .device_key
            unbind_res = write_chunked(proc, os.urandom(CONTAINER_SIZE), device_key_action="clear")
            assert unbind_res["ok"] is True
            assert not os.path.exists(dk_path)
            assert send_native_msg(proc, {"cmd": "se_status"})["enabled"] is False

            # Full shred_delete also removes .device_key
            with open(dk_path, "w", encoding="utf-8") as f:
                json.dump({"v": 1, "seKeyB64": "AAAA", "peerPubB64": "BBBB"}, f)
            assert send_native_msg(proc, {"cmd": "shred_delete", "expectedRevision": unbind_res["revision"]})["ok"] is True
            assert not os.path.exists(dk_path)

            # 10. macOS Vision QR scan via Native Host
            if sys.platform == "darwin" and os.path.exists(os.path.join(ROOT, "native-host", "nullvault-touchid")):
                qr_png = os.path.join(tmpdir, "qr.png")
                expected_uri = "otpauth://totp/GitHub:test@nullvault?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
                swift_code = (
                    "import Foundation\nimport CoreImage\nimport ImageIO\n"
                    f'let s = "{expected_uri}"\n'
                    'let f = CIFilter(name: "CIQRCodeGenerator")!\n'
                    'f.setValue(s.data(using: .utf8), forKey: "inputMessage")\n'
                    "let ci = f.outputImage!.transformed(by: CGAffineTransform(scaleX: 10, y: 10))\n"
                    "let cg = CIContext().createCGImage(ci, from: ci.extent)!\n"
                    f'let d = CGImageDestinationCreateWithURL(URL(fileURLWithPath: "{qr_png}") as CFURL, "public.png" as CFString, 1, nil)!\n'
                    "CGImageDestinationAddImage(d, cg, nil)\nCGImageDestinationFinalize(d)\n"
                )
                subprocess.run(
                    ["swift", "-module-cache-path", "/tmp/nv-modcache", "-e", swift_code],
                    check=True,
                )
                with open(qr_png, "rb") as qf:
                    image = qf.read()
                helper = os.path.join(ROOT, "native-host", "nullvault-touchid")
                assert not os.path.islink(helper)
                qr_res = json.loads(subprocess.run(
                    [helper, "scan-qr"], input=image,
                    stdout=subprocess.PIPE, check=True, timeout=10, env=env,
                ).stdout)
                assert qr_res["ok"] is True, qr_res
                assert expected_uri in qr_res["codes"], qr_res
                print("[PASS] Native Host macOS Vision 2FA QR decoding")
        finally:
            close_host(proc)

    print("[PASS] Chunked 2 MB Native Host (< 1 MB/msg limit) & 3-pass shredding")


def test_smart_browser_exit_watchdog():
    """Verify OS-level browser PID watchdog ignores idle while alive, then wipes SQLite on exit."""
    with tempfile.TemporaryDirectory() as tmpdir:
        env = os.environ.copy()
        env["HOME"] = tmpdir
        env["LOCALAPPDATA"] = tmpdir

        vault_dir = os.path.join(tmpdir, "NullVault" if sys.platform == "win32" else ".nullvault")
        os.makedirs(vault_dir, exist_ok=True)
        # Create valid 2 MB vault.bin (watchdog refuses to wipe if vault.bin is missing!)
        with open(os.path.join(vault_dir, "vault.bin"), "wb") as f:
            f.write(os.urandom(CONTAINER_SIZE))

        # Launch a dummy "browser" process BEFORE writing the per-session token,
        # so we know the exact PID that scopes the token file.
        fake_browser = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        token = "test-watchdog-token"
        token_path = os.path.join(vault_dir, f".watchdog.{fake_browser.pid}.token")
        with open(token_path, "w", encoding="utf-8") as f:
            f.write(token)

        # Create realistic fake Firefox profile with cookies, history, AND a bookmark
        profiles_root = os.path.join(tmpdir, "fake_ff_profiles")
        prof_dir = os.path.join(profiles_root, "abcd1234.default-release")
        os.makedirs(prof_dir, exist_ok=True)

        cookies_db = os.path.join(prof_dir, "cookies.sqlite")
        conn = sqlite3.connect(cookies_db)
        conn.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT)")
        conn.execute("INSERT INTO moz_cookies VALUES (1, 'session_id', 'secret123', '.github.com')")
        conn.commit()
        conn.close()

        places_db = os.path.join(prof_dir, "places.sqlite")
        conn = sqlite3.connect(places_db)
        conn.execute("CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, host TEXT)")
        conn.execute(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER, last_visit_date INTEGER, frecency INTEGER, origin_id INTEGER)"
        )
        conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER)")
        conn.execute("CREATE TABLE moz_inputhistory (place_id INTEGER, input TEXT)")
        conn.execute("CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, fk INTEGER, title TEXT)")
        conn.execute("INSERT INTO moz_origins VALUES (1, 'secret-site.com'), (2, 'saved-bookmark.org')")
        conn.execute("INSERT INTO moz_places VALUES (1, 'https://secret-site.com/private', 3, 12345, 100, 1)")
        conn.execute("INSERT INTO moz_places VALUES (2, 'https://saved-bookmark.org/', 1, 12345, 50, 2)")
        conn.execute("INSERT INTO moz_historyvisits VALUES (1, 1), (2, 2)")
        conn.execute("INSERT INTO moz_bookmarks VALUES (1, 2, 'My Bookmark')")
        conn.commit()
        conn.close()

        watchdog = subprocess.Popen(
            [
                sys.executable,
                isolated_script(tmpdir, "nullvault_watchdog.py"),
                "--pid",
                str(fake_browser.pid),
                "--browser",
                "firefox",
                "--token",
                token,
                "--token-path",
                token_path,
                "--wipe-cookies",
                "1",
                "--wipe-history",
                "1",
                "--profile-root",
                prof_dir,
            ],
            env=env,
        )

        try:
            # While fake browser is STILL alive, watchdog must NOT touch anything!
            time.sleep(1.3)
            conn = sqlite3.connect(cookies_db)
            assert conn.execute("SELECT COUNT(*) FROM moz_cookies").fetchone()[0] == 1
            conn.close()

            # Simulate user quitting browser (Cmd+Q / Force-Quit)
            fake_browser.terminate()
            fake_browser.wait(timeout=5)

            # Watchdog should detect exit, wipe cookies & unbookmarked history, keep bookmark, and exit!
            watchdog.wait(timeout=10)
            assert watchdog.returncode == 0

            conn = sqlite3.connect(cookies_db)
            assert conn.execute("SELECT COUNT(*) FROM moz_cookies").fetchone()[0] == 0
            conn.close()

            conn = sqlite3.connect(places_db)
            assert conn.execute("SELECT COUNT(*) FROM moz_historyvisits").fetchone()[0] == 0
            remaining_urls = [r[0] for r in conn.execute("SELECT url FROM moz_places").fetchall()]
            assert "https://secret-site.com/private" not in remaining_urls
            assert "https://saved-bookmark.org/" in remaining_urls, "Bookmarks MUST be preserved!"
            conn.close()

            with open(os.path.join(vault_dir, ".state"), "r", encoding="utf-8") as f:
                st = json.load(f)
            assert st["pid"] == 0 and st["closed_at"] > 0
        finally:
            if fake_browser.poll() is None:
                fake_browser.kill()
                fake_browser.wait()
            if watchdog.poll() is None:
                watchdog.kill()
                watchdog.wait()

    print("[PASS] Smart OS-level browser-exit watchdog (zero false wipes + SQLite cleanup on exit)")


if __name__ == "__main__":
    test_build_and_security_manifests()
    test_native_host_chunked_protocol_and_shredding()
    test_smart_browser_exit_watchdog()
    print("\nAll NullVault tests passed!")
