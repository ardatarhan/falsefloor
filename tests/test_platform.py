#!/usr/bin/env python3
"""Tests for cross-platform quick unlock and TPM-backed device binding.

No real hardware, subprocess, keyring, PowerShell or TPM is ever touched: every
backend receives a mocked command runner / ``which`` lookup. The native-host
dispatch tests mock ``nullvault_platform`` module functions while running the
real host subprocess in an isolated temporary HOME, so macOS's Touch ID helper
path is never exercised on CI.
"""

import base64
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST_DIR = os.path.join(ROOT, "native-host")
if HOST_DIR not in sys.path:
    sys.path.insert(0, HOST_DIR)

import nullvault_platform as platform  # noqa: E402

HOST_COPY_FILES = (
    "nullvault_host.py",
    "nullvault_watchdog.py",
    "nullvault_txn.py",
    "nullvault_backups.py",
    "nullvault_external.py",
    "nullvault_clipboard.py",
    "nullvault_platform.py",
)
NATIVE_MSG_LIMIT = 1048576
CONTAINER_SIZE = 2097152
CHUNK_SIZE = 262144


class FakeProc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


class ScriptedRunner:
    """Maps command argv to scripted FakeProc responses and records calls."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, cmd, input_bytes=None, timeout=30):
        self.calls.append({"cmd": list(cmd), "input": input_bytes, "timeout": timeout})
        base = os.path.basename(cmd[0])
        for key, value in self.responses.items():
            key_list = list(key) if isinstance(key, (tuple, list)) else [key]
            if key_list == [base] or cmd[: len(key_list)] == key_list:
                return value(cmd, input_bytes) if callable(value) else value
        raise AssertionError(f"Unexpected command: {cmd!r}")


def which_factory(tools):
    tools = set(tools)

    def which(name):
        return f"/usr/bin/{name}" if name in tools else None

    return which


# ---------------------------------------------------------------------------
# Device key blob validation
# ---------------------------------------------------------------------------

class DeviceBlobValidationTests(unittest.TestCase):
    def test_legacy_blob_is_unchanged(self):
        blob = {"v": 1, "seKeyB64": "AAAA", "peerPubB64": "BBBB"}
        self.assertEqual(platform.validate_device_blob(blob), "se")

    def test_legacy_missing_or_invalid_fields_keep_messages(self):
        with self.assertRaisesRegex(ValueError, "Missing seKeyB64"):
            platform.validate_device_blob({"peerPubB64": "BBBB"})
        with self.assertRaisesRegex(ValueError, "Invalid seKeyB64"):
            platform.validate_device_blob({"seKeyB64": "%%%not-b64", "peerPubB64": "BBBB"})
        with self.assertRaisesRegex(ValueError, "Missing peerPubB64"):
            platform.validate_device_blob({"seKeyB64": "AAAA", "v": 1})
        with self.assertRaisesRegex(ValueError, "Missing seKeyB64"):
            platform.validate_device_blob([])

    def test_tpm2_blob_variants(self):
        blob = {
            "backend": "tpm2", "v": 1,
            "publicB64": base64.b64encode(b"PUB-OPAQUE").decode(),
            "privateB64": base64.b64encode(b"PRIV-OPAQUE").decode(),
            "primaryTemplate": "rsa2048",
        }
        self.assertEqual(platform.validate_device_blob(blob), "tpm2")
        # primaryTemplate is optional in the contract.
        blob.pop("primaryTemplate")
        self.assertEqual(platform.validate_device_blob(blob), "tpm2")

    def test_win_tpm_blob(self):
        blob = {"backend": "win-tpm", "v": 1, "keyName": "Falsefloor-abc_123",
                "blobB64": base64.b64encode(b"SEALED").decode()}
        self.assertEqual(platform.validate_device_blob(blob), "win-tpm")

    def test_rejects_unknown_or_malformed_platform_blobs(self):
        cases = [
            {"backend": "software", "v": 1, "publicB64": "AAAA", "privateB64": "AAAA"},
            {"backend": "tpm2", "v": 2, "publicB64": "AAAA", "privateB64": "AAAA"},
            {"backend": "tpm2", "v": "1", "publicB64": "AAAA", "privateB64": "AAAA"},
            {"backend": "tpm2", "v": 1, "publicB64": "AAAA"},
            {"backend": "tpm2", "v": 1, "publicB64": "!!!", "privateB64": "AAAA"},
            {"backend": "tpm2", "v": 1, "publicB64": "", "privateB64": "AAAA"},
            {"backend": "tpm2", "v": 1, "publicB64": "AAAA", "privateB64": "AAAA",
             "primaryTemplate": "rsa4096"},
            {"backend": "win-tpm", "v": 1, "keyName": "bad name with spaces", "blobB64": "AAAA"},
            {"backend": "win-tpm", "v": 1, "blobB64": "AAAA"},
            {"backend": "win-tpm", "v": 1, "keyName": "Falsefloor-1", "blobB64": ""},
        ]
        for blob in cases:
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                platform.validate_device_blob(blob)


# ---------------------------------------------------------------------------
# Linux quick unlock (secret-tool)
# ---------------------------------------------------------------------------

class LinuxKeyringTests(unittest.TestCase):
    def test_status_unavailable_without_secret_tool(self):
        res = platform.linux_bio_status(which=which_factory([]))
        self.assertTrue(res["ok"])
        self.assertFalse(res["available"])
        self.assertFalse(res["enrolled"])
        self.assertFalse(res["entryVerification"])
        self.assertEqual(res["label"], "System keyring")

    def test_enroll_and_unlock_use_secret_tool_store_and_lookup(self):
        stored = {}

        def runner(cmd, input_bytes=None, timeout=30):
            self.assertEqual(cmd[0], "secret-tool")
            if cmd[1] == "store":
                self.assertIn("service", cmd)
                self.assertIn(platform.BIO_SERVICE, cmd)
                self.assertIn(platform.BIO_ACCOUNT, cmd)
                stored["secret"] = input_bytes
                return FakeProc(0)
            if cmd[1] == "lookup":
                if "secret" not in stored:
                    return FakeProc(1, err=b"not found")
                return FakeProc(0, out=stored["secret"] + b"\n")
            raise AssertionError(cmd)

        which = which_factory(["secret-tool"])
        self.assertTrue(platform.linux_keyring_available(which))
        enroll = platform.linux_bio_enroll("correct horse battery staple", runner=runner, which=which)
        self.assertTrue(enroll["ok"], enroll)
        self.assertEqual(stored["secret"], b"correct horse battery staple")

        status = platform.linux_bio_status(runner=runner, which=which)
        self.assertTrue(status["available"])
        self.assertTrue(status["enrolled"])
        self.assertFalse(status["entryVerification"])

        unlocked = platform.linux_bio_unlock(runner=runner, which=which)
        self.assertTrue(unlocked["ok"])
        self.assertEqual(unlocked["secret"], "correct horse battery staple")

    def test_unlock_reports_error_when_keyring_empty(self):
        runner = ScriptedRunner({"secret-tool": lambda cmd, _inp: FakeProc(1, err=b"no item")})
        res = platform.linux_bio_unlock(runner=runner, which=which_factory(["secret-tool"]))
        self.assertFalse(res["ok"])
        self.assertIn("error", res)

    def test_enroll_rejected_without_tool(self):
        res = platform.linux_bio_enroll("pw", which=which_factory([]))
        self.assertFalse(res["ok"])
        self.assertFalse(platform.linux_bio_unlock(which=which_factory([]))["ok"])

    def test_clear_and_verify_entry(self):
        runner = ScriptedRunner({"secret-tool": FakeProc(0)})
        which = which_factory(["secret-tool"])
        self.assertEqual(platform.linux_bio_clear(runner=runner, which=which), {"ok": True})
        # secret-tool clear exits 1 for "no such item"; that is success.
        not_found = ScriptedRunner({"secret-tool": FakeProc(1, err=b"The secret item was not found")})
        self.assertEqual(platform.linux_bio_clear(runner=not_found, which=which),
                         {"ok": True, "removed": False})
        # libsecret exits 1 silently when the keyring has no matching item.
        silent = ScriptedRunner({"secret-tool": FakeProc(1)})
        self.assertEqual(platform.linux_bio_clear(runner=silent, which=which),
                         {"ok": True, "removed": False})
        # Any other failure is reported as an error.
        broken = ScriptedRunner({"secret-tool": FakeProc(1, err=b"Secret Service unavailable")})
        failed = platform.linux_bio_clear(runner=broken, which=which)
        self.assertFalse(failed["ok"])
        self.assertIn("Secret Service unavailable", failed["error"])
        verify = platform.bio_verify_entry(platform_name="linux", which=which, runner=runner)
        self.assertFalse(verify["ok"])
        self.assertFalse(verify["verified"])

    def test_status_lookup_uses_bounded_timeout(self):
        calls = []

        def runner(cmd, input_bytes=None, timeout=30):
            calls.append((cmd, timeout))
            return FakeProc(1, err=b"not found")

        platform.linux_bio_status(runner=runner, which=which_factory(["secret-tool"]))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][1], "lookup")
        self.assertLessEqual(calls[0][1], 5, "status must not wait on a keyring unlock prompt")


# ---------------------------------------------------------------------------
# Windows quick unlock (Windows Hello + DPAPI)
# ---------------------------------------------------------------------------

class WindowsHelloTests(unittest.TestCase):
    def _which(self):
        return which_factory(["powershell.exe"])

    def test_hello_availability_and_prompt(self):
        check_runner = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"availability":0}\n')})
        self.assertTrue(platform.win_hello_available(runner=check_runner, which=self._which()))
        self.assertFalse(platform.win_hello_available(runner=check_runner, which=which_factory([])))

        denied_runner = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"availability":1}\n')})
        self.assertFalse(platform.win_hello_available(runner=denied_runner, which=self._which()))

        ok_prompt = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"result":0,"verified":true}\n')})
        res = platform.win_hello_prompt("Unlock", runner=ok_prompt, which=self._which())
        self.assertTrue(res["ok"] and res["verified"])

        # The prompt command must be an encoded PowerShell UserConsentVerifier call.
        cmd = ok_prompt.calls[0]["cmd"]
        self.assertIn("-EncodedCommand", cmd)
        decoded = base64.b64decode(cmd[-1]).decode("utf-16-le")
        self.assertIn("UserConsentVerifier", decoded)
        self.assertIn("RequestVerificationAsync", decoded)
        # Windows PowerShell 5.1 writes redirected stdout as OEM code page text,
        # so JSON must be emitted as pure ASCII escapes.
        self.assertIn("function Write-Json", decoded)
        self.assertNotIn("Write-Output (ConvertTo-Json", decoded)
        self.assertIn("\\u{0:x4}", decoded)

        cancel_runner = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"result":6,"verified":false}\n')})
        cancel = platform.win_hello_prompt("Unlock", runner=cancel_runner, which=self._which())
        self.assertFalse(cancel["ok"])
        self.assertTrue(cancel["cancelled"])
        self.assertIn("cancel", cancel["error"].lower())

    def _hello_enroll_runner(self, *, availability=0, result=0):
        calls = {"prompt": 0}

        def handle(cmd, input_bytes, timeout=30):
            script = base64.b64decode(cmd[-1]).decode("utf-16-le")
            # The prompt script now performs the availability check itself.
            if "RequestVerificationAsync" in script:
                if availability != 0:
                    return FakeProc(0, out=json.dumps({
                        "ok": True, "availability": availability,
                        "result": -1, "verified": False, "cancelled": False,
                    }).encode())
                calls["prompt"] += 1
                return FakeProc(0, out=json.dumps({"ok": True, "availability": 0,
                                                   "result": result,
                                                   "verified": result == 0,
                                                   "cancelled": result == 6}).encode())
            if "CheckAvailabilityAsync" in script:
                return FakeProc(0, out=json.dumps({"ok": True, "availability": availability}).encode())
            raise AssertionError(script)

        return handle, calls

    def test_enroll_requires_hello_available_and_check_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            handler, calls = self._hello_enroll_runner(availability=2)
            res = platform.win_bio_enroll("pw", vault_dir=tmp, runner=handler, which=self._which())
            self.assertFalse(res["ok"])
            self.assertEqual(calls["prompt"], 0)

            handler, calls = self._hello_enroll_runner(result=6)
            res = platform.win_bio_enroll("pw", vault_dir=tmp, runner=handler, which=self._which())
            self.assertFalse(res["ok"])
            self.assertTrue(res["cancelled"])
            self.assertEqual(calls["prompt"], 1)
            self.assertFalse(os.path.exists(os.path.join(tmp, platform.BIO_FILE_NAME)))

    def test_enroll_never_writes_plaintext_secret_and_unlock_decrypts(self):
        with tempfile.TemporaryDirectory() as tmp:
            handler, _ = self._hello_enroll_runner()
            secret = "hunter2-super-secret-password"
            # Deterministic fake DPAPI ciphertext distinct from plaintext.
            protect = lambda raw: b"DPAPI-CIPHER:" + raw[::-1]  # noqa: E731
            res = platform.win_bio_enroll(secret, vault_dir=tmp, runner=handler,
                                          which=self._which(), protect=protect)
            self.assertTrue(res["ok"], res)
            bio_path = os.path.join(tmp, platform.BIO_FILE_NAME)
            with open(bio_path, "rb") as f:
                stored = f.read()
            self.assertNotIn(secret.encode(), stored)
            self.assertIn(b"DPAPI-CIPHER:", stored)

            status = platform.win_bio_status(vault_dir=tmp, runner=handler, which=self._which())
            self.assertTrue(status["available"])
            self.assertTrue(status["enrolled"])
            self.assertTrue(status["entryVerification"])
            self.assertEqual(status["label"], "Windows Hello")

            unprotect = lambda blob: blob[len(b"DPAPI-CIPHER:"):][::-1]  # noqa: E731
            unlocked = platform.win_bio_unlock(vault_dir=tmp, runner=handler,
                                               which=self._which(), unprotect=unprotect)
            self.assertTrue(unlocked["ok"], unlocked)
            self.assertEqual(unlocked["secret"], secret)

            cleared = platform.win_bio_clear(vault_dir=tmp)
            self.assertTrue(cleared["ok"])
            self.assertFalse(os.path.exists(bio_path))
            after = platform.win_bio_status(vault_dir=tmp, runner=handler, which=self._which())
            self.assertFalse(after["enrolled"])

    def test_unlock_prompts_before_decrypt_and_cancel_does_not_decrypt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, platform.BIO_FILE_NAME)
            with open(path, "wb") as f:
                f.write(b"DPAPI-CIPHER:blob")
            handler, calls = self._hello_enroll_runner(result=6)
            decrypt_called = []
            res = platform.win_bio_unlock(vault_dir=tmp, runner=handler, which=self._which(),
                                          unprotect=lambda raw: decrypt_called.append(raw) or b"pw")
            self.assertFalse(res["ok"])
            self.assertTrue(res["cancelled"])
            self.assertEqual(decrypt_called, [])
            # Missing enrollment never prompts.
            os.remove(path)
            handler2, calls2 = self._hello_enroll_runner()
            missing = platform.win_bio_unlock(vault_dir=tmp, runner=handler2, which=self._which())
            self.assertFalse(missing["ok"])
            self.assertEqual(calls2["prompt"], 0)

    def test_unavailable_returns_explicit_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(platform.win_bio_enroll("pw", vault_dir=tmp, which=which_factory([]))["ok"])
            self.assertFalse(platform.win_bio_unlock(vault_dir=tmp, which=which_factory([]))["ok"])
            self.assertFalse(platform.win_bio_status(vault_dir=tmp, which=which_factory([]))["available"])


# ---------------------------------------------------------------------------
# Darwin delegation
# ---------------------------------------------------------------------------

class DarwinDelegationTests(unittest.TestCase):
    def test_touchid_runner_delegation_and_failure(self):
        calls = []

        def runner(args, timeout=60, stdin_text=None):
            calls.append((list(args), stdin_text))
            if args == ["check"]:
                return {"ok": True, "available": True, "enrolled": True,
                        "label": "Touch ID", "entryVerification": True}
            if args == ["enroll"]:
                return {"ok": True}
            if args == ["unlock"]:
                return {"ok": True, "secret": stdin_text or "from-helper"}
            if args == ["verify-entry"]:
                return {"ok": True, "verified": True}
            return {"ok": True}

        namespace = dict(platform_name="darwin", touchid_runner=runner)
        status = platform.bio_status(**namespace)
        self.assertEqual(status, {"ok": True, "available": True, "enrolled": True,
                                  "label": "Touch ID", "entryVerification": True})
        self.assertTrue(platform.bio_enroll("pw", **namespace)["ok"])
        self.assertEqual(calls[-1], (["enroll"], "pw"))
        self.assertTrue(platform.bio_unlock(**namespace)["ok"])
        self.assertTrue(platform.bio_verify_entry(**namespace)["ok"])
        self.assertTrue(platform.bio_clear(**namespace)["ok"])

    def test_missing_helper_is_unavailable(self):
        status = platform.bio_status(platform_name="darwin", touchid_runner=None)
        self.assertFalse(status["available"])
        self.assertFalse(platform.bio_unlock(platform_name="darwin", touchid_runner=None)["ok"])


# ---------------------------------------------------------------------------
# Linux TPM2 device binding
# ---------------------------------------------------------------------------

class Tpm2Tests(unittest.TestCase):
    def _available_which(self):
        return which_factory(platform.TPM2_TOOLS)

    def test_availability_checks_tools_device_and_getcap(self):
        with mock.patch.object(platform, "_tpm2_device_present", return_value=False):
            self.assertFalse(platform.tpm2_available(which=self._available_which()))
        with mock.patch.object(platform, "_tpm2_device_present", return_value=True):
            self.assertFalse(platform.tpm2_available(which=which_factory(["tpm2_createprimary"])))
            runner = ScriptedRunner({"tpm2_getcap": FakeProc(0, out=b"TPM2_PT_FAMILY_INDICATOR")})
            self.assertTrue(platform.tpm2_available(runner=runner, which=self._available_which()))
            failing = ScriptedRunner({"tpm2_getcap": FakeProc(1)})
            self.assertFalse(platform.tpm2_available(runner=failing, which=self._available_which()))

    def test_create_and_derive_seal_32_byte_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            sealed = {}

            def handle_tpm(cmd, input_bytes, timeout=30):
                name = os.path.basename(cmd[0])
                if name == "tpm2_getcap":
                    return FakeProc(0)
                args = list(cmd)
                if name == "tpm2_createprimary":
                    Path(args[args.index("-c") + 1]).write_bytes(b"primary-ctx")
                    return FakeProc(0)
                if name == "tpm2_create":
                    secret_path = args[args.index("-i") + 1]
                    sealed["secret"] = Path(secret_path).read_bytes()
                    # Verify the temp secret file is private.
                    self.assertEqual(os.stat(secret_path).st_mode & 0o777, 0o600)
                    Path(args[args.index("-u") + 1]).write_bytes(b"TPM-PUB-BLOB")
                    Path(args[args.index("-r") + 1]).write_bytes(b"TPM-PRIV-BLOB")
                    return FakeProc(0)
                if name == "tpm2_load":
                    Path(args[args.index("-c") + 1]).write_bytes(b"key-ctx")
                    return FakeProc(0)
                if name == "tpm2_unseal":
                    out = args[args.index("-o") + 1]
                    Path(out).write_bytes(sealed["secret"])
                    return FakeProc(0)
                raise AssertionError(cmd)

            recorded = []

            def capture_runner(cmd, input_bytes=None, timeout=30):
                recorded.append(list(cmd))
                return handle_tpm(cmd, input_bytes, timeout)

            with mock.patch.object(platform, "_tpm2_device_present", return_value=True):
                created = platform.tpm2_create(runner=capture_runner, which=self._available_which())
            self.assertTrue(created["ok"], created)
            create_cmds = [c for c in recorded if c[0] == "tpm2_create"]
            self.assertEqual(len(create_cmds), 1)
            create_argv = create_cmds[0]
            if "-i" in create_argv:
                self.assertNotIn("-G", create_argv,
                                 "tpm2_create rejects -G together with -i in tpm2-tools 4.1.1+")
            self.assertIn("-u", create_argv)
            self.assertIn("-r", create_argv)
            secret = base64.b64decode(created["secret"])
            self.assertEqual(len(secret), 32)
            blob = created["blob"]
            self.assertEqual(blob["backend"], "tpm2")
            self.assertEqual(blob["v"], 1)
            self.assertEqual(base64.b64decode(blob["publicB64"]), b"TPM-PUB-BLOB")
            self.assertEqual(base64.b64decode(blob["privateB64"]), b"TPM-PRIV-BLOB")
            # The secret is never stored inside the persisted blob.
            self.assertNotIn(created["secret"], json.dumps(blob))
            platform.validate_device_blob(blob)

            raw_blob = json.dumps(blob).encode()
            with mock.patch.object(platform, "_tpm2_device_present", return_value=True):
                derived = platform.device_bind_derive(raw_blob, platform_name="linux",
                                                      runner=handle_tpm, which=self._available_which())
            self.assertTrue(derived["ok"], derived)
            self.assertEqual(derived["secret"], created["secret"])

    def test_create_fails_explicitly_when_unavailable(self):
        with mock.patch.object(platform, "_tpm2_device_present", return_value=False):
            res = platform.tpm2_create(which=self._available_which())
        self.assertFalse(res["ok"])
        self.assertIn("TPM", res["error"])

    def test_failed_step_returns_error_and_cleans_tempdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = set(os.listdir(tempfile.gettempdir()))

            def failing(cmd, input_bytes, timeout=30):
                name = os.path.basename(cmd[0])
                if name == "tpm2_createprimary":
                    out = cmd[cmd.index("-c") + 1]
                    Path(out).write_bytes(b"primary-ctx")
                    return FakeProc(0)
                if name == "tpm2_create":
                    return FakeProc(1, err=b"TPM_RC_BAD_AUTH")
                return FakeProc(0)

            with mock.patch.object(platform, "_tpm2_device_present", return_value=True):
                res = platform.tpm2_create(runner=failing, which=self._available_which())
            self.assertFalse(res["ok"])
            self.assertIn("TPM_RC_BAD_AUTH", res["error"])
            created_tmps = [n for n in set(os.listdir(tempfile.gettempdir())) - before
                            if n.startswith("nullvault-tpm-")]
            self.assertEqual(created_tmps, [])

    def test_derive_rejects_tampered_or_wrong_backend_blob(self):
        blob = {"backend": "tpm2", "v": 1, "publicB64": base64.b64encode(b"P").decode(),
                "privateB64": base64.b64encode(b"S").decode()}
        with mock.patch.object(platform, "_tpm2_device_present", return_value=True):
            res = platform.device_bind_derive(json.dumps(blob).encode(), platform_name="win32",
                                              which=self._available_which())
        self.assertFalse(res["ok"])
        bad = platform.device_bind_derive(b"{not json", platform_name="linux",
                                          which=self._available_which())
        self.assertFalse(bad["ok"])


# ---------------------------------------------------------------------------
# Windows TPM / CNG device binding
# ---------------------------------------------------------------------------

class WindowsTpmTests(unittest.TestCase):
    def _script(self, cmd):
        return base64.b64decode(cmd[-1]).decode("utf-16-le")

    def _action(self, cmd):
        script = self._script(cmd)
        marker = "$Action = '"
        self.assertIn(marker, script)
        return script.split(marker, 1)[1].split("'", 1)[0]

    def test_availability_checks_tbs_and_provider(self):
        runner = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"available":true}\n')})
        which = which_factory(["powershell.exe"])
        self.assertTrue(platform.win_tpm_available(runner=runner, which=which))
        self.assertFalse(platform.win_tpm_available(which=which_factory([])))
        unavailable = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"available":false}\n')})
        self.assertFalse(platform.win_tpm_available(runner=unavailable, which=which))

    def test_direct_ctypes_availability_without_powershell(self):
        # Production status calls must not spawn PowerShell or compile C#.
        with mock.patch.object(platform, "win_tpm_direct_available", return_value=True) as direct, \
                mock.patch.object(platform, "_run_powershell", side_effect=AssertionError("no PowerShell")) as ps:
            self.assertTrue(platform.win_tpm_available())
            self.assertTrue(platform.device_bind_status(platform_name="win32")["available"])
            direct.assert_called()
            ps.assert_not_called()
        with mock.patch.object(platform, "win_tpm_direct_available", return_value=False):
            self.assertFalse(platform.win_tpm_available())
            self.assertFalse(platform.device_bind_status(platform_name="win32")["available"])

    def test_direct_ctypes_decrypt_and_delete_without_powershell(self):
        with mock.patch.object(platform, "win_tpm_direct_available", return_value=True), \
                mock.patch.object(platform, "_win_tpm_direct_decrypt",
                                  return_value=(b"X" * 32, None)) as dec, \
                mock.patch.object(platform, "_win_tpm_direct_delete", return_value=True) as delete, \
                mock.patch.object(platform, "_run_powershell", side_effect=AssertionError("no PowerShell")) as ps:
            blob = {"backend": "win-tpm", "v": 1, "keyName": "Falsefloor-direct",
                    "blobB64": base64.b64encode(b"CIPH").decode()}
            res = platform._win_tpm_derive_parsed(blob)
            self.assertTrue(res["ok"], res)
            self.assertEqual(base64.b64decode(res["secret"]), b"X" * 32)
            self.assertTrue(platform.win_tpm_delete("Falsefloor-direct"))
            self.assertTrue(platform.device_key_cleanup(json.dumps(blob).encode(),
                                                        platform_name="win32")["deleted"])
            dec.assert_called_once()
            delete.assert_called()
            ps.assert_not_called()

    def test_tpm_script_uses_ascii_json_writer(self):
        script = platform._win_tpm_script("create", "Falsefloor-test")
        self.assertIn("function Write-Json", script)
        self.assertNotIn("Write-Output (ConvertTo-Json", script)

    def test_create_derive_and_cleanup_roundtrip(self):
        which = which_factory(["powershell.exe"])
        stored = {"cipher": None, "key": None, "deleted": []}

        def handle(cmd, input_bytes, timeout=30):
            script = self._script(cmd)
            if "NvTpm" not in script:
                raise AssertionError("Expected Platform Crypto Provider interop")
            self.assertIn("Microsoft Platform Crypto Provider", script)
            action = self._action(cmd)
            if action == "check":
                return FakeProc(0, out=b'{"ok":true,"available":true}\n')
            if action == "create":
                self.assertEqual(input_bytes is not None and len(input_bytes), 32)
                self.assertIn("CreateKey", script)
                name = script.split("$KeyName = '", 1)[1].split("'", 1)[0]
                stored["key"] = name
                stored["cipher"] = b"CIPH:" + input_bytes[::-1]
                return FakeProc(0, out=json.dumps({
                    "ok": True, "cipherB64": base64.b64encode(stored["cipher"]).decode()
                }).encode())
            if action == "decrypt":
                plain = input_bytes[len(b"CIPH:"):][::-1]
                return FakeProc(0, out=json.dumps({
                    "ok": True, "plainB64": base64.b64encode(plain).decode()
                }).encode())
            if action == "delete":
                name = script.split("$KeyName = '", 1)[1].split("'", 1)[0]
                stored["deleted"].append(name)
                return FakeProc(0, out=b'{"ok":true,"deleted":true}\n')
            raise AssertionError(script)

        created = platform.win_tpm_create(runner=handle, which=which)
        self.assertTrue(created["ok"], created)
        self.assertTrue(stored["key"].startswith(platform.WIN_TPM_KEY_PREFIX))
        self.assertEqual(base64.b64decode(created["secret"]).__len__(), 32)
        blob = created["blob"]
        self.assertEqual(blob["backend"], "win-tpm")
        self.assertEqual(blob["keyName"], stored["key"])
        self.assertEqual(base64.b64decode(blob["blobB64"]), stored["cipher"])
        self.assertNotIn(created["secret"], json.dumps(blob))
        platform.validate_device_blob(blob)

        derived = platform._win_tpm_derive_parsed(blob, runner=handle, which=which)
        self.assertTrue(derived["ok"], derived)
        self.assertEqual(derived["secret"], created["secret"])

        cleanup = platform.device_key_cleanup(json.dumps(blob).encode(),
                                              platform_name="win32", runner=handle, which=which)
        self.assertTrue(cleanup["deleted"])
        self.assertEqual(stored["deleted"], [stored["key"]])

    def test_create_rolls_back_key_when_verification_fails(self):
        which = which_factory(["powershell.exe"])
        deleted = []

        def handle(cmd, input_bytes, timeout=30):
            action = self._action(cmd)
            if action == "check":
                return FakeProc(0, out=b'{"ok":true,"available":true}\n')
            if action == "create":
                return FakeProc(0, out=json.dumps({
                    "ok": True, "cipherB64": base64.b64encode(b"CIPH:anything").decode()
                }).encode())
            if action == "decrypt":
                # Wrong plaintext length/content => round-trip verification fails.
                return FakeProc(0, out=json.dumps({
                    "ok": True, "plainB64": base64.b64encode(b"WRONG").decode()
                }).encode())
            if action == "delete":
                script = self._script(cmd)
                name = script.split("$KeyName = '", 1)[1].split("'", 1)[0]
                deleted.append(name)
                return FakeProc(0, out=b'{"ok":true,"deleted":true}\n')
            raise AssertionError(action)

        res = platform.win_tpm_create(runner=handle, which=which)
        self.assertFalse(res["ok"])
        self.assertEqual(len(deleted), 1)

    def test_unavailable_returns_explicit_failure(self):
        which = which_factory(["powershell.exe"])
        runner = ScriptedRunner({"powershell.exe": FakeProc(0, out=b'{"ok":true,"available":false}\n')})
        res = platform.win_tpm_create(runner=runner, which=which)
        self.assertFalse(res["ok"])
        self.assertIn("TPM", res["error"])
        # Cleanup is a no-op on non-Windows platforms.
        self.assertEqual(platform.device_key_cleanup(b'{"backend":"win-tpm","v":1,"keyName":"K","blobB64":"AAAA"}',
                                                     platform_name="linux"), {"ok": True})


# ---------------------------------------------------------------------------
# Combined quick unlock + device derive
# ---------------------------------------------------------------------------

class CombinedUnlockTests(unittest.TestCase):
    def test_windows_combined_uses_single_hello_prompt_then_tpm(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, platform.BIO_FILE_NAME), "wb") as f:
                f.write(b"CIPH:" + b"pw"[::-1])
            key_blob = {"backend": "win-tpm", "v": 1, "keyName": "Falsefloor-test",
                        "blobB64": base64.b64encode(b"CIPH:" + os.urandom(32)[::-1]).decode()}
            prompts = {"count": 0}
            which = which_factory(["powershell.exe"])

            def handle(cmd, input_bytes, timeout=30):
                script = base64.b64decode(cmd[-1]).decode("utf-16-le")
                if "RequestVerificationAsync" in script:
                    prompts["count"] += 1
                    return FakeProc(0, out=b'{"ok":true,"availability":0,"result":0,"verified":true,"cancelled":false}\n')
                if "NvTpm" not in script:
                    raise AssertionError(script)
                action = script.split("$Action = '", 1)[1].split("'", 1)[0]
                if action == "check":
                    return FakeProc(0, out=b'{"ok":true,"available":true}\n')
                if action == "decrypt":
                    return FakeProc(0, out=json.dumps({
                        "ok": True, "plainB64": base64.b64encode(b"X" * 32).decode()
                    }).encode())
                raise AssertionError(action)

            unprotect = lambda blob: blob[len(b"CIPH:"):][::-1]  # noqa: E731
            res = platform.quick_unlock_combined(
                json.dumps(key_blob).encode(), vault_dir=tmp, platform_name="win32",
                runner=handle, which=which, unprotect=unprotect,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["secret"], "pw")
            self.assertEqual(base64.b64decode(res["deviceSecret"]), b"X" * 32)
            self.assertEqual(prompts["count"], 1)

    def test_combined_failure_propagates_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = platform.quick_unlock_combined(
                b'{"backend":"tpm2","v":1,"publicB64":"AAAA","privateB64":"AAAA"}',
                vault_dir=tmp, platform_name="linux",
                runner=ScriptedRunner({"secret-tool": FakeProc(1, err=b"missing")}),
                which=which_factory(["secret-tool"]),
            )
            self.assertFalse(res["ok"])
            self.assertIn("error", res)


# ---------------------------------------------------------------------------
# Native host dispatch (with platform functions mocked)
# ---------------------------------------------------------------------------

def copy_host_files(dest):
    for name in HOST_COPY_FILES:
        shutil.copyfile(os.path.join(ROOT, "native-host", name), os.path.join(dest, name))


def send_native_msg(proc, obj):
    raw = json.dumps(obj).encode("utf-8")
    assert len(raw) < NATIVE_MSG_LIMIT
    proc.stdin.write(struct.pack("=I", len(raw)) + raw)
    proc.stdin.flush()
    hdr = proc.stdout.read(4)
    assert len(hdr) == 4, f"Expected 4-byte header, got {len(hdr)}"
    length = struct.unpack("=I", hdr)[0]
    return json.loads(proc.stdout.read(length).decode("utf-8"))


class HostDispatchTests(unittest.TestCase):
    def _proc(self, tmpdir, script):
        env = os.environ.copy()
        env["HOME"] = tmpdir
        env["LOCALAPPDATA"] = tmpdir
        return subprocess.Popen(
            [sys.executable, "-I", script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )

    def _close(self, proc):
        with proc:
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()

    def _run_driver(self, tmpdir, body):
        copy_host_files(tmpdir)
        driver = os.path.join(tmpdir, "driver.py")
        with open(driver, "w", encoding="utf-8") as f:
            f.write(body)
        env = os.environ.copy()
        env["HOME"] = tmpdir
        env["LOCALAPPDATA"] = tmpdir
        proc = subprocess.run(
            [sys.executable, "-I", driver],
            cwd=tmpdir, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
        )
        self.assertEqual(proc.returncode, 0,
                         f"driver failed\nstdout:\n{proc.stdout.decode()}\nstderr:\n{proc.stderr.decode()}")
        return json.loads(proc.stdout.decode().strip().splitlines()[-1])

    def test_non_darwin_dispatch_routes_to_platform_module(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            driver = """
import json, sys, os
sys.path.insert(0, os.getcwd())
import nullvault_host as host
import nullvault_platform as platform

calls = []
platform.bio_status = lambda **kw: calls.append(("bio_status", sorted(kw))) or {"ok": True, "available": True, "enrolled": False, "label": "Windows Hello", "entryVerification": True}
platform.bio_verify_entry = lambda **kw: calls.append(("bio_verify_entry", sorted(kw))) or {"ok": False, "verified": False, "error": "no"}
platform.bio_enroll = lambda secret, **kw: calls.append(("bio_enroll", secret)) or {"ok": True}
platform.bio_unlock = lambda **kw: calls.append(("bio_unlock", sorted(kw))) or {"ok": True, "secret": "pw"}
platform.bio_clear = lambda **kw: calls.append(("bio_clear", sorted(kw))) or {"ok": True}
platform.device_bind_status = lambda **kw: calls.append(("device_bind_status", sorted(kw))) or {"ok": True, "available": True}
platform.device_bind_create = lambda **kw: calls.append(("device_bind_create", sorted(kw))) or {"ok": False, "error": "no tpm", "cancelled": False}
platform.device_bind_derive = lambda raw, **kw: calls.append(("device_bind_derive", sorted(kw))) or {"ok": True, "secret": "ZGV2"}
platform.quick_unlock_combined = lambda raw, **kw: calls.append(("quick_unlock_combined", sorted(kw))) or {"ok": True, "secret": "pw", "deviceSecret": "ZGV2"}

real_platform = sys.platform
sys.platform = "linux"
try:
    out = {}
    out["bio_status"] = host.handle_request({"cmd": "bio_status"})
    out["bio_verify_entry"] = host.handle_request({"cmd": "bio_verify_entry"})
    out["bio_enroll"] = host.handle_request({"cmd": "bio_enroll", "secret": "pw"})
    out["bio_enroll_bad"] = host.handle_request({"cmd": "bio_enroll", "secret": ""})
    out["bio_unlock"] = host.handle_request({"cmd": "bio_unlock"})
    out["bio_clear"] = host.handle_request({"cmd": "bio_clear"})
    out["se_status"] = host.handle_request({"cmd": "se_status"})
    out["se_prepare"] = host.handle_request({"cmd": "se_prepare", "transactionId": "a" * 32})
    # se_derive / bio_se_unlock / se_status need an on-disk device key.
    vault_dir = host.get_vault_dir()
    with open(host.get_device_key_path(), "wb") as f:
        f.write(b'{"backend":"tpm2","v":1,"publicB64":"AAAA","privateB64":"AAAA"}')
    out["se_status_enabled"] = host.handle_request({"cmd": "se_status"})
    out["se_derive"] = host.handle_request({"cmd": "se_derive"})
    out["bio_se_unlock"] = host.handle_request({"cmd": "bio_se_unlock"})
finally:
    sys.platform = real_platform
out["calls"] = calls
print(json.dumps(out))
"""
            out = self._run_driver(tmpdir, driver)
            self.assertEqual(out["bio_status"]["label"], "Windows Hello")
            self.assertTrue(out["bio_status"]["available"])
            self.assertFalse(out["bio_verify_entry"]["verified"])
            self.assertTrue(out["bio_enroll"]["ok"])
            self.assertFalse(out["bio_enroll_bad"]["ok"])
            self.assertEqual(out["bio_unlock"]["secret"], "pw")
            self.assertTrue(out["bio_clear"]["ok"])
            self.assertEqual(out["se_status"], {"ok": True, "available": True, "enabled": False})
            self.assertFalse(out["se_prepare"]["ok"])
            self.assertTrue(out["se_prepare"]["error"])
            self.assertEqual(out["se_status_enabled"]["enabled"], True)
            self.assertEqual(out["se_derive"]["secret"], "ZGV2")
            self.assertEqual(out["bio_se_unlock"], {"ok": True, "secret": "pw", "deviceSecret": "ZGV2"})
            names = [name for name, *_ in out["calls"]]
            self.assertIn("bio_status", names)
            self.assertIn("device_bind_create", names)
            self.assertIn("quick_unlock_combined", names)

    def test_platform_se_prepare_stages_blob_and_commit_cleanup_removes_keys(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            driver = """
import base64, hashlib, json, os, secrets, struct, sys
sys.path.insert(0, os.getcwd())
import nullvault_host as host
import nullvault_platform as platform

events = []
created = {"ok": True, "secret": base64.b64encode(b"S" * 32).decode(),
           "blob": {"backend": "win-tpm", "v": 1, "keyName": "Falsefloor-test", "blobB64": "QUFBQQ=="}}
platform.device_bind_status = lambda **kw: {"ok": True, "available": True}
platform.device_bind_create = lambda **kw: (events.append("create"), created)[1]
platform.device_key_cleanup = lambda raw, **kw: events.append(("cleanup", json.loads(raw)["keyName"])) or {"ok": True}
platform.bio_clear = lambda **kw: events.append("bio_clear") or {"ok": True}

# Drive the host locked handler directly rather than over stdio.
vault_dir = host.get_vault_dir()
vault_path = host.get_vault_path()
real_platform = sys.platform
sys.platform = "win32"
try:
    # 1. se_prepare stages the platform blob in the transaction directory.
    txid = secrets.token_hex(16)
    prep = host._handle_locked({"cmd": "se_prepare", "transactionId": txid}, vault_dir, vault_path)
    staged = host.txn.txn_device_key_staged(vault_dir, txid)
    staged_blob = open(staged, "rb").read()
    # 2. se_abort removes the staged blob and cleans up any persisted TPM key.
    abort = host._handle_locked({"cmd": "se_abort", "transactionId": txid}, vault_dir, vault_path)
    staged_after_abort = os.path.exists(staged)
    # 3. Commit path: stage a blob, write .pending clear state and finish it.
    txid2 = secrets.token_hex(16)
    host._handle_locked({"cmd": "se_prepare", "transactionId": txid2}, vault_dir, vault_path)
    staged2 = host.txn.txn_device_key_staged(vault_dir, txid2)
    key_path = host.get_device_key_path()
    os.replace(staged2, key_path)
    # Simulate pending atomic rename of a fresh vault with action=clear.
    import nullvault_txn as txn
    old_bytes = os.urandom(host.CONTAINER_SIZE)
    new_bytes = os.urandom(host.CONTAINER_SIZE)
    with open(vault_path, "wb") as f:
        f.write(new_bytes)
    host.txn.write_record(os.path.join(vault_dir, ".pending"), {
        "txid": txid2, "before": hashlib.sha256(old_bytes).hexdigest(),
        "after": hashlib.sha256(new_bytes).hexdigest(),
        "action": "clear", "key_digest": None, "panic": False, "purge": False,
    })
    host._finish_pending(vault_dir, vault_path)
    key_exists_after = os.path.exists(key_path)
    events_after_unbind = list(events)
    # 4. shred_delete also cleans any remaining device key and clears quick unlock.
    with open(key_path, "wb") as f:
        f.write(json.dumps(created["blob"]).encode())
    rev = host.compute_revision(vault_path)
    shred = host._handle_locked({"cmd": "shred_delete", "expectedRevision": rev}, vault_dir, vault_path)
    # 5. Commit path replacing an old key deletes the replaced TPM key.
    txid3 = secrets.token_hex(16)
    host._handle_locked({"cmd": "se_prepare", "transactionId": txid3}, vault_dir, vault_path)
    staged3 = host.txn.txn_device_key_staged(vault_dir, txid3)
    old_blob = b'{"backend":"win-tpm","v":1,"keyName":"Falsefloor-old","blobB64":"QUFBQQ=="}'
    with open(key_path, "wb") as f:
        f.write(old_blob)
    with open(vault_path, "wb") as f:
        f.write(old_bytes)
    new_bytes2 = os.urandom(host.CONTAINER_SIZE)
    with open(vault_path, "wb") as f:
        f.write(new_bytes2)
    host.txn.write_record(os.path.join(vault_dir, ".pending"), {
        "txid": txid3, "before": hashlib.sha256(old_bytes).hexdigest(),
        "after": hashlib.sha256(new_bytes2).hexdigest(),
        "action": "commit", "key_digest": host._key_digest(staged3),
        "panic": False, "purge": False,
    })
    host._finish_pending(vault_dir, vault_path)
    replaced_key_name = json.loads(open(key_path, "rb").read())["keyName"]
finally:
    sys.platform = real_platform

print(json.dumps({
    "prep": prep, "abort": abort, "staged_exists": os.path.exists(staged),
    "staged_after_abort": staged_after_abort, "key_exists_after": key_exists_after,
    "shred": shred, "events": events, "events_after_unbind": events_after_unbind,
    "staged_blob": staged_blob.decode(), "replaced_key_name": replaced_key_name,
}))
"""
            out = self._run_driver(tmpdir, driver)
            self.assertTrue(out["prep"]["ok"], out["prep"])
            self.assertEqual(out["prep"]["secret"], base64.b64encode(b"S" * 32).decode())
            self.assertIn('"backend":"win-tpm"', out["staged_blob"])
            self.assertTrue(out["abort"]["ok"])
            self.assertFalse(out["staged_exists"])
            self.assertFalse(out["staged_after_abort"])
            self.assertFalse(out["key_exists_after"])
            self.assertTrue(out["shred"]["ok"])
            # Unbinding the device key preserves quick-unlock enrollment
            # (macOS parity: unbind does not clear Touch ID/Keychain).
            self.assertNotIn("bio_clear", out["events_after_unbind"])
            self.assertIn("bio_clear", out["events"])
            cleanup_events = [e for e in out["events"] if isinstance(e, list) and e[0] == "cleanup"]
            cleanup_keys = [e[1] for e in cleanup_events]
            self.assertGreaterEqual(len(cleanup_events), 4)
            self.assertIn("Falsefloor-old", cleanup_keys)
            self.assertEqual(out["replaced_key_name"], "Falsefloor-test")

    def test_darwin_legacy_path_and_validation_in_host(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            driver = """
import json, os, sys
sys.path.insert(0, os.getcwd())
import nullvault_host as host

out = {}
real_platform = sys.platform
sys.platform = "darwin"
try:
    out["se_status_none"] = host._handle_locked({"cmd": "se_status"}, host.get_vault_dir(), host.get_vault_path())
    # Legacy blob validation remains exact.
    dk = host.get_device_key_path()
    with open(dk, "wb") as f:
        f.write(b'{"v":1,"seKeyB64":"AAAA","peerPubB64":"BBBB"}')
    out["legacy_ok"] = host.read_device_key_blob() == b'{"v":1,"seKeyB64":"AAAA","peerPubB64":"BBBB"}'
    with open(dk, "wb") as f:
        f.write(b'{"seKeyB64":"AAAA"}')
    try:
        host.read_device_key_blob()
        out["legacy_missing"] = "no-error"
    except host.MalformedDeviceKey as exc:
        out["legacy_missing"] = str(exc)
    with open(dk, "wb") as f:
        f.write(b'{"backend":"tpm2","v":1,"publicB64":"AAAA","privateB64":"AAAA"}')
    out["platform_blob_ok"] = bool(host.read_device_key_blob())
    with open(dk, "wb") as f:
        f.write(b'{"backend":"bogus","v":1}')
    try:
        host.read_device_key_blob()
        out["bogus"] = "no-error"
    except host.MalformedDeviceKey as exc:
        out["bogus"] = str(exc)
    os.remove(dk)
finally:
    sys.platform = real_platform
print(json.dumps(out))
"""
            out = self._run_driver(tmpdir, driver)
            self.assertEqual(out["se_status_none"]["ok"], True)
            self.assertEqual(out["se_status_none"]["enabled"], False)
            self.assertTrue(out["legacy_ok"])
            self.assertEqual(out["legacy_missing"], "Missing peerPubB64")
            self.assertTrue(out["platform_blob_ok"])
            self.assertIn("Unsupported device key backend", out["bogus"])

    def test_isolated_copy_list_includes_platform_module(self):
        with open(os.path.join(ROOT, "tests", "test_host_and_build.py"), "r", encoding="utf-8") as f:
            source = f.read()
        self.assertIn("nullvault_platform.py", source, "isolated_script copy list must include nullvault_platform.py")


if __name__ == "__main__":
    unittest.main(verbosity=2)
