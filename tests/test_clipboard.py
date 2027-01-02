"""Unit tests for the native clipboard clearing backend, host commands and watchdog hooks."""

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-host"))
import nullvault_clipboard as clipboard
import nullvault_host as host
import nullvault_watchdog as watchdog

if __package__ in (None, ""):
    from test_host_and_build import close_host, isolated_script, send_native_msg
else:
    from .test_host_and_build import close_host, isolated_script, send_native_msg

NOW = 1_000_000
EXP = NOW + 5_000


class FakeClipboard:
    """In-memory clipboard backend that never touches the real system clipboard."""

    def __init__(self, text="", fail_read=False, fail_write=False):
        self.text = text
        self.fail_read = fail_read
        self.fail_write = fail_write
        self.calls = []
        self.commands = {
            "read": ["fake-clipboard", "read"],
            "write": ["fake-clipboard", "write"],
            "clear": ["fake-clipboard", "clear"],
        }

    def runner(self, cmd, input_bytes=None, timeout=5, capture=True):
        self.calls.append((tuple(cmd), input_bytes))
        operation = cmd[1]
        if operation == "read":
            if self.fail_read:
                return subprocess.CompletedProcess(cmd, 1, b"", b"read failed")
            return subprocess.CompletedProcess(cmd, 0, self.text.encode("utf-8"), b"")
        if operation in ("write", "clear"):
            if self.fail_write:
                return subprocess.CompletedProcess(cmd, 1, b"", b"write failed")
            self.text = (input_bytes or b"").decode("utf-8")
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        return subprocess.CompletedProcess(cmd, 1, b"", b"unknown")


class ClipboardTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.vault_dir = os.path.join(self.root, "vault")
        os.mkdir(self.vault_dir)
        self.arm_path = os.path.join(self.vault_dir, ".clipboard")
        self.fake = FakeClipboard()
        self.patch_backend(self.fake)

    def patch_backend(self, fake):
        cli = patch.object(clipboard, "_backend_commands", return_value=fake.commands)
        cli.start()
        self.addCleanup(cli.stop)
        run = patch.object(clipboard, "_runner", fake.runner)
        run.start()
        self.addCleanup(run.stop)

    def arm(self, text, expires=EXP, now=NOW):
        fp = clipboard.fingerprint(text)
        clipboard.arm_clipboard(self.vault_dir, fp, expires, now=now)
        return fp


class BackendTests(unittest.TestCase):
    def test_fingerprint_known_vectors(self):
        self.assertEqual(clipboard.fingerprint("hello"), hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(clipboard.fingerprint("şifre"), hashlib.sha256("şifre".encode("utf-8")).hexdigest())
        self.assertRegex(clipboard.fingerprint(""), r"^[a-f0-9]{64}$")
        with self.assertRaises(TypeError):
            clipboard.fingerprint(123)

    def test_macos_backend_uses_pbcopy_and_pbpaste(self):
        with patch.object(clipboard.sys, "platform", "darwin"), \
                patch.object(clipboard.shutil, "which", side_effect=lambda name: name):
            commands = clipboard._backend_commands()
        self.assertEqual(commands["read"], ["pbpaste"])
        self.assertEqual(commands["write"], ["pbcopy"])
        self.assertEqual(commands["clear"], ["pbcopy"])

    def test_windows_backend_uses_powershell_clipboard(self):
        with patch.object(clipboard.sys, "platform", "win32"), \
                patch.object(clipboard.shutil, "which", side_effect=lambda name: "/ps" if name == "powershell.exe" else None):
            commands = clipboard._backend_commands()
        self.assertIn("Get-Clipboard -Raw", commands["read"][-1])
        self.assertIn("Set-Clipboard", commands["write"][-1])
        self.assertEqual(commands["clear"][-1], "Set-Clipboard -Value ''")

    def test_linux_prefers_wayland_then_xclip_then_xsel(self):
        with patch.object(clipboard.sys, "platform", "linux"):
            def which(names):
                return lambda name: name if name in names else None

            with patch.object(clipboard.shutil, "which", side_effect=which({"wl-paste", "wl-copy", "xclip", "xsel"})):
                commands = clipboard._backend_commands()
            self.assertEqual(commands["read"], ["wl-paste", "--no-newline"])
            self.assertEqual(commands["write"], ["wl-copy"])

            with patch.object(clipboard.shutil, "which", side_effect=which({"xclip", "xsel"})):
                commands = clipboard._backend_commands()
            self.assertEqual(commands["read"], ["xclip", "-selection", "clipboard", "-out"])
            self.assertEqual(commands["write"], ["xclip", "-selection", "clipboard", "-in"])

            with patch.object(clipboard.shutil, "which", side_effect=which({"xsel"})):
                commands = clipboard._backend_commands()
            self.assertEqual(commands["read"], ["xsel", "--clipboard", "--output"])
            self.assertEqual(commands["write"], ["xsel", "--clipboard", "--input"])

            with patch.object(clipboard.shutil, "which", return_value=None):
                with self.assertRaises(clipboard.ClipboardError):
                    clipboard._backend_commands()


class ArmFileTests(ClipboardTestCase):
    def test_valid_fingerprint_and_expiry(self):
        fp = clipboard.fingerprint("ok")
        for bad_fp in ("", "A" * 64, "a" * 63, "a" * 65, "g" * 64, "a" * 64 + "\n", None, 123):
            with self.assertRaises(ValueError):
                clipboard.arm_clipboard(self.vault_dir, bad_fp, EXP, now=NOW)
        for bad_exp in (None, NOW, NOW - 1, True, False, "soon", float("nan"),
                        float("inf"), float("-inf"), 10 ** 400):
            with self.assertRaises(ValueError):
                clipboard.arm_clipboard(self.vault_dir, fp, bad_exp, now=NOW)
        self.assertFalse(os.path.exists(self.arm_path))

    def test_arm_file_contains_only_hash_and_is_private(self):
        fp = clipboard.fingerprint("top-secret")
        clipboard.arm_clipboard(self.vault_dir, fp, EXP, now=NOW)
        raw = Path(self.arm_path).read_bytes()
        self.assertNotIn(b"top-secret", raw)
        self.assertEqual(json.loads(raw.decode("utf-8")), {"fingerprint": fp, "expiresAt": EXP})
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir), {"fingerprint": fp, "expiresAt": EXP})
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.arm_path).st_mode), 0o600)
        self.assertEqual(sorted(os.listdir(self.vault_dir)), [".clipboard"])
        self.assertTrue(clipboard.remove_clipboard_arm(self.vault_dir))
        self.assertFalse(os.path.exists(self.arm_path))
        self.assertFalse(clipboard.remove_clipboard_arm(self.vault_dir))

    def test_malformed_or_extra_arm_records_load_as_none(self):
        for payload in (b"not json", b"[]", b'{"fingerprint":"' + b"a" * 64 + b'"}',
                        b'{"fingerprint":"' + b"a" * 64 + b'","expiresAt":1,"secret":"x"}',
                        b'{"fingerprint":"BAD","expiresAt":1}',
                        b'{"fingerprint":"' + b"a" * 64 + b'","expiresAt":true}'):
            Path(self.arm_path).write_bytes(payload)
            self.assertIsNone(clipboard.load_clipboard_arm(self.vault_dir))

    @unittest.skipIf(os.name == "nt", "symlink privileges vary on Windows")
    def test_symlink_arm_file_is_rejected_without_touching_target(self):
        victim = os.path.join(self.root, "victim")
        Path(victim).write_text("keep", encoding="utf-8")
        os.symlink(victim, self.arm_path)
        with self.assertRaises(ValueError):
            clipboard.arm_clipboard(self.vault_dir, "a" * 64, EXP, now=NOW)
        with self.assertRaises(ValueError):
            clipboard.load_clipboard_arm(self.vault_dir)
        with self.assertRaises(ValueError):
            clipboard.remove_clipboard_arm(self.vault_dir)
        with self.assertRaises(ValueError):
            clipboard.clear_expired_clipboard(self.vault_dir, now=EXP)
        result = clipboard.clipboard_write("secret", self.vault_dir, expires_at=EXP, now=NOW)
        self.assertFalse(result["ok"])
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(Path(victim).read_text(encoding="utf-8"), "keep")
        self.assertTrue(os.path.islink(self.arm_path))


class ClipboardBackendOperations(ClipboardTestCase):
    def test_read_returns_text_and_reports_backend_errors(self):
        self.fake.text = "hello ✓"
        self.assertEqual(clipboard.clipboard_read(), "hello ✓")
        self.fake.fail_read = True
        with self.assertRaises(clipboard.ClipboardError):
            clipboard.clipboard_read()

    def test_write_sets_clipboard_and_arms_hash_only(self):
        result = clipboard.clipboard_write("secret", self.vault_dir, expires_at=EXP, now=NOW)
        self.assertEqual(result, {"ok": True})
        self.assertEqual(self.fake.text, "secret")
        self.assertIn((("fake-clipboard", "write"), b"secret"), self.fake.calls)
        record = clipboard.load_clipboard_arm(self.vault_dir)
        self.assertEqual(record, {"fingerprint": clipboard.fingerprint("secret"), "expiresAt": EXP})
        self.assertNotIn(b"secret", Path(self.arm_path).read_bytes())

    def test_write_defaults_to_short_expiry(self):
        self.assertEqual(clipboard.clipboard_write("secret", self.vault_dir, now=NOW), {"ok": True})
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir)["expiresAt"], NOW + 20000)

    def test_write_rejects_oversized_or_non_string_text_before_backend(self):
        for text in ("x" * (clipboard.MAX_TEXT + 1), 123):
            result = clipboard.clipboard_write(text, self.vault_dir, expires_at=EXP, now=NOW)
            self.assertFalse(result["ok"])
            self.assertIn("error", result)
        self.assertEqual(self.fake.calls, [])
        self.assertFalse(os.path.exists(self.arm_path))

    def test_write_accepts_max_text(self):
        text = "x" * clipboard.MAX_TEXT
        self.assertEqual(clipboard.clipboard_write(text, self.vault_dir, expires_at=EXP, now=NOW), {"ok": True})
        self.assertEqual(self.fake.text, text)

    def test_write_rejects_invalid_expiry_before_backend(self):
        result = clipboard.clipboard_write("secret", self.vault_dir, expires_at=NOW, now=NOW)
        self.assertFalse(result["ok"])
        self.assertEqual(self.fake.calls, [])

    def test_write_backend_failure_does_not_arm(self):
        self.fake.fail_write = True
        result = clipboard.clipboard_write("secret", self.vault_dir, expires_at=EXP, now=NOW)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)
        self.assertFalse(os.path.exists(self.arm_path))

    def test_write_rolls_back_clipboard_if_arming_fails_after_write(self):
        with patch.object(clipboard, "arm_clipboard", side_effect=OSError("disk full")):
            result = clipboard.clipboard_write("secret", self.vault_dir, expires_at=EXP, now=NOW)
        self.assertFalse(result["ok"])
        self.assertEqual(self.fake.text, "")

    def test_clear_if_match_only_clears_matching_text(self):
        self.fake.text = "secret"
        fp = clipboard.fingerprint("secret")
        self.assertTrue(clipboard.clipboard_clear_if_match(fp))
        self.assertEqual(self.fake.text, "")
        self.assertEqual(self.fake.calls[-1], (("fake-clipboard", "clear"), b""))

        self.fake.text = "other"
        self.fake.calls.clear()
        self.assertFalse(clipboard.clipboard_clear_if_match(fp))
        self.assertEqual(self.fake.text, "other")
        self.assertEqual(len(self.fake.calls), 1)

    def test_clear_if_match_handles_invalid_fingerprint_and_backend_errors(self):
        self.fake.text = "secret"
        self.fake.calls.clear()
        for bad in ("", "A" * 64, "a" * 63, "z" * 64, None):
            self.assertFalse(clipboard.clipboard_clear_if_match(bad))
        self.assertEqual(self.fake.calls, [])

        self.fake.fail_read = True
        with self.assertRaises(clipboard.ClipboardError):
            clipboard.clipboard_clear_if_match(clipboard.fingerprint("secret"))
        self.assertEqual(self.fake.text, "secret")

        self.fake.fail_read = False
        self.fake.fail_write = True
        with self.assertRaises(clipboard.ClipboardError):
            clipboard.clipboard_clear_if_match(clipboard.fingerprint("secret"))
        self.assertEqual(self.fake.text, "secret")

    def test_daemonizing_selection_owner_writes_and_clears_do_not_hang(self):
        if os.name == "nt":
            self.skipTest("POSIX shell fake clipboard backend test")
        script = """#!/bin/sh
case "$*" in
  *--output*|*--no-newline*|*-out*) mode=read ;;
  *) mode=write ;;
esac
if [ "$mode" = "write" ]; then
  data=$(cat)
  printf '%s' "$data" > "$CLIP_OUT"
  sleep 10 &
  echo $! >> "$CLIP_OUT.pid"
  exit 0
fi
cat "$CLIP_OUT" 2>/dev/null || true
"""
        with tempfile.TemporaryDirectory() as tmp:
            vault = os.path.join(tmp, "vault")
            os.mkdir(vault)
            for tool, companions in (("xclip", ()), ("xsel", ()), ("wl-copy", ("wl-paste",))):
                for name in (tool,) + companions:
                    script_path = os.path.join(tmp, name)
                    Path(script_path).write_text(script, encoding="utf-8")
                    os.chmod(script_path, 0o755)
                # wl-paste is invoked only for reads and exits promptly (unlike writers).
                if companions:
                    paste = os.path.join(tmp, "wl-paste")
                    Path(paste).write_text(
                        '#!/bin/sh\ncat "$CLIP_OUT" 2>/dev/null || true\n', encoding="utf-8")
                    os.chmod(paste, 0o755)
                out = os.path.join(tmp, "clip-out-" + tool)
                pidfile = out + ".pid"
                env = {
                    "PATH": tmp + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
                    "CLIP_OUT": out,
                }

                def which(name, tool=tool, companions=companions):
                    return name if name == tool or name in companions else None

                first_text = "secret-" + tool
                try:
                    with patch.object(clipboard.sys, "platform", "linux"), \
                            patch.object(clipboard.shutil, "which", side_effect=which), \
                            patch.dict(os.environ, env), \
                            patch.object(clipboard, "COMMAND_TIMEOUT", 2):
                        started = time.monotonic()
                        result = clipboard.clipboard_write(first_text, vault, expires_at=EXP, now=NOW)
                        elapsed = time.monotonic() - started
                        self.assertEqual(result, {"ok": True})
                        self.assertLess(elapsed, 1.0)
                        self.assertEqual(clipboard.clipboard_read(), first_text)
                        self.assertTrue(clipboard.clipboard_clear_if_match(clipboard.fingerprint(first_text)))
                        self.assertEqual(clipboard.clipboard_read(), "")
                finally:
                    if os.path.exists(pidfile):
                        for pid_text in Path(pidfile).read_text(encoding="utf-8").split():
                            try:
                                os.kill(int(pid_text), 15)
                            except (OSError, ValueError):
                                pass
                    for name in (tool,) + companions:
                        try:
                            os.remove(os.path.join(tmp, name))
                        except OSError:
                            pass


class ClearExpiryTests(ClipboardTestCase):
    def test_no_arm_record_never_touches_backend(self):
        self.assertFalse(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW))
        self.assertFalse(clipboard.clear_armed_clipboard(self.vault_dir, now=NOW, force=True))
        self.assertEqual(self.fake.calls, [])

    def test_unexpired_record_is_kept_and_backend_untouched(self):
        fp = self.arm("secret", expires=NOW + 100)
        self.assertFalse(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW + 99))
        self.assertFalse(clipboard.clear_armed_clipboard(self.vault_dir, now=NOW + 99))
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir)["fingerprint"], fp)

    def test_expired_matching_clipboard_is_cleared_and_record_removed(self):
        self.fake.text = "secret"
        self.arm("secret", expires=NOW + 100)
        self.assertTrue(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW + 100))
        self.assertEqual(self.fake.text, "")
        self.assertFalse(os.path.exists(self.arm_path))

    def test_expired_mismatch_removes_record_without_clearing_clipboard(self):
        self.fake.text = "new text"
        self.arm("secret", expires=NOW + 100)
        self.assertFalse(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW + 200))
        self.assertEqual(self.fake.text, "new text")
        self.assertFalse(os.path.exists(self.arm_path))
        self.assertNotIn((("fake-clipboard", "clear"), b""), self.fake.calls)

    def test_expired_unreadable_or_clear_failure_preserves_record(self):
        fp = self.arm("secret", expires=NOW + 100)
        self.fake.text = "secret"
        self.fake.fail_read = True
        self.assertFalse(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW + 200))
        self.assertEqual(self.fake.text, "secret")
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir)["fingerprint"], fp)

        self.fake.fail_read = False
        self.assertTrue(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW + 200))
        self.assertEqual(self.fake.text, "")
        self.assertFalse(os.path.exists(self.arm_path))

        self.fake.text = "secret"
        self.arm("secret", expires=NOW + 100)
        self.fake.fail_write = True
        self.assertFalse(clipboard.clear_expired_clipboard(self.vault_dir, now=NOW + 200))
        self.assertEqual(self.fake.text, "secret")
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir)["fingerprint"], fp)

    def test_force_clears_unexpired_matching_clipboard_immediately(self):
        self.fake.text = "secret"
        self.arm("secret", expires=NOW + 60_000)
        self.assertTrue(clipboard.clear_armed_clipboard(self.vault_dir, now=NOW, force=True))
        self.assertEqual(self.fake.text, "")
        self.assertFalse(os.path.exists(self.arm_path))

    def test_force_mismatch_removes_record_but_backend_errors_preserve_record(self):
        fp = self.arm("secret", expires=NOW + 60_000)
        self.fake.text = "someone else"
        self.assertFalse(clipboard.clear_armed_clipboard(self.vault_dir, now=NOW, force=True))
        self.assertEqual(self.fake.text, "someone else")
        self.assertFalse(os.path.exists(self.arm_path))

        self.fake.text = "secret"
        self.fake.fail_read = True
        self.arm("secret", expires=NOW + 60_000)
        self.assertFalse(clipboard.clear_armed_clipboard(self.vault_dir, now=NOW, force=True))
        self.assertEqual(self.fake.text, "secret")
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir)["fingerprint"], fp)

        self.fake.fail_read = False
        self.fake.fail_write = True
        self.assertFalse(clipboard.clear_armed_clipboard(self.vault_dir, now=NOW, force=True))
        self.assertEqual(self.fake.text, "secret")
        self.assertEqual(clipboard.load_clipboard_arm(self.vault_dir)["fingerprint"], fp)


class HostClipboardCommands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        env = patch.dict(os.environ, HOME=self.home, LOCALAPPDATA=self.home)
        env.start()
        self.addCleanup(env.stop)
        self.vault = host.get_vault_dir()
        self.fake = FakeClipboard()
        for patcher in (
            patch.object(host.clipboard, "_backend_commands", return_value=self.fake.commands),
            patch.object(host.clipboard, "_runner", self.fake.runner),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.exp = int(time.time() * 1000) + 60_000

    def arm_via_host(self, text, expires=None):
        fp = clipboard.fingerprint(text)
        return host.handle_request({
            "cmd": "clipboard_arm",
            "fingerprint": fp,
            "expiresAt": self.exp if expires is None else expires,
        })

    def test_arm_command_writes_hash_only_arm_file(self):
        text = "host-secret"
        result = self.arm_via_host(text)
        self.assertEqual(result, {"ok": True})
        arm_path = os.path.join(self.vault, ".clipboard")
        raw = Path(arm_path).read_bytes()
        self.assertNotIn(text.encode("utf-8"), raw)
        record = clipboard.load_clipboard_arm(self.vault)
        self.assertEqual(record, {"fingerprint": clipboard.fingerprint(text), "expiresAt": self.exp})
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(arm_path).st_mode), 0o600)

    def test_arm_rejects_invalid_fields_strictly(self):
        fp = clipboard.fingerprint("secret")
        valid = {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": self.exp}
        bad_requests = [
            {"cmd": "clipboard_arm", "fingerprint": fp},
            {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": self.exp, "extra": 1},
            {"cmd": "clipboard_arm", "fingerprint": "A" * 64, "expiresAt": self.exp},
            {"cmd": "clipboard_arm", "fingerprint": "a" * 63, "expiresAt": self.exp},
            {"cmd": "clipboard_arm", "fingerprint": 123, "expiresAt": self.exp},
            {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": int(time.time() * 1000) - 1},
            {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": True},
            {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": "soon"},
            {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": float("nan")},
        ]
        for request in bad_requests:
            result = host.handle_request(request)
            self.assertFalse(result["ok"], request)
            self.assertIn("error", result)
            self.assertFalse(os.path.exists(os.path.join(self.vault, ".clipboard")))
        self.assertTrue(valid["fingerprint"])

    def test_write_command_validates_all_fields_before_backend(self):
        text = "hello"
        fp = clipboard.fingerprint(text)
        valid = {"cmd": "clipboard_write", "text": text, "fingerprint": fp, "expiresAt": self.exp}
        bad_requests = [
            {k: v for k, v in valid.items() if k != "text"},
            {k: v for k, v in valid.items() if k != "expiresAt"},
            {**valid, "text": "x" * 20001},
            {**valid, "text": 123},
            {**valid, "fingerprint": clipboard.fingerprint("other")},
            {**valid, "fingerprint": "not-a-hash"},
            {**valid, "fingerprint": 123},
            {**valid, "expiresAt": int(time.time() * 1000) - 1},
            {**valid, "expiresAt": True},
            {**valid, "expiresAt": "soon"},
            {**valid, "extra": True},
        ]
        with patch.object(host.clipboard, "clipboard_write", return_value={"ok": True}) as write:
            for request in bad_requests:
                result = host.handle_request(request)
                self.assertFalse(result["ok"], request)
                self.assertIn("error", result)
            write.assert_not_called()
            self.assertEqual(self.fake.calls, [])
            self.assertEqual(host.handle_request(valid), {"ok": True})
            write.assert_called_once()
            args, kwargs = write.call_args
            self.assertEqual(args, (text, self.vault))
            self.assertEqual(kwargs["expires_at"], self.exp)
            self.assertIsInstance(kwargs["now"], float)

    def test_write_accepts_omitted_fingerprint_and_reports_backend_errors(self):
        request = {"cmd": "clipboard_write", "text": "hello", "expiresAt": self.exp}
        with patch.object(host.clipboard, "clipboard_write", return_value={"ok": True}) as write:
            self.assertEqual(host.handle_request(request), {"ok": True})
            self.assertEqual(write.call_args.args, ("hello", self.vault))
            self.assertEqual(write.call_args.kwargs["expires_at"], self.exp)
            self.assertIsInstance(write.call_args.kwargs["now"], float)
        with patch.object(host.clipboard, "clipboard_write",
                          side_effect=clipboard.ClipboardError("backend down")):
            result = host.handle_request(request)
        self.assertFalse(result["ok"])
        self.assertIn("backend down", result["error"])

    def test_write_then_clear_flow_respects_expiry_unless_forced(self):
        text = "integration-secret"
        request = {
            "cmd": "clipboard_write",
            "text": text,
            "fingerprint": clipboard.fingerprint(text),
            "expiresAt": self.exp,
        }
        self.assertEqual(host.handle_request(request), {"ok": True})
        self.assertEqual(self.fake.text, text)
        arm_path = os.path.join(self.vault, ".clipboard")
        self.assertTrue(os.path.exists(arm_path))
        result = host.handle_request({"cmd": "clipboard_clear"})
        self.assertEqual(result, {"ok": True, "cleared": False})
        self.assertEqual(self.fake.text, text)
        self.assertTrue(os.path.exists(arm_path))
        result = host.handle_request({"cmd": "clipboard_clear", "force": False})
        self.assertEqual(result, {"ok": True, "cleared": False})
        self.assertEqual(self.fake.text, text)
        self.assertTrue(os.path.exists(arm_path))
        result = host.handle_request({"cmd": "clipboard_clear", "force": True})
        self.assertEqual(result, {"ok": True, "cleared": True})
        self.assertEqual(self.fake.text, "")
        self.assertFalse(os.path.exists(arm_path))

    def test_clear_without_force_clears_expired_armed_clipboard(self):
        text = "expired-secret"
        fp = clipboard.fingerprint(text)
        clipboard.arm_clipboard(self.vault, fp, int(time.time() * 1000) - 10, now=NOW)
        self.fake.text = text
        result = host.handle_request({"cmd": "clipboard_clear"})
        self.assertEqual(result, {"ok": True, "cleared": True})
        self.assertEqual(self.fake.text, "")
        self.assertFalse(os.path.exists(os.path.join(self.vault, ".clipboard")))

    def test_clear_without_arm_does_not_read_real_clipboard_and_rejects_extras(self):
        self.fake.calls.clear()
        self.assertEqual(host.handle_request({"cmd": "clipboard_clear"}),
                         {"ok": True, "cleared": False})
        self.assertEqual(self.fake.calls, [])

        self.assertTrue(self.arm_via_host("secret")["ok"])
        for bad_request in (
            {"cmd": "clipboard_clear", "extra": 1},
            {"cmd": "clipboard_clear", "force": 1},
            {"cmd": "clipboard_clear", "force": "true"},
            {"cmd": "clipboard_clear", "force": None},
        ):
            bad = host.handle_request(bad_request)
            self.assertFalse(bad["ok"], bad_request)
            self.assertIn("error", bad)
        self.assertTrue(os.path.exists(os.path.join(self.vault, ".clipboard")))

    def test_clear_mismatch_removes_arm_without_clearing_unrelated_clipboard(self):
        self.assertTrue(self.arm_via_host("secret")["ok"])
        self.fake.text = "unrelated"
        result = host.handle_request({"cmd": "clipboard_clear", "force": True})
        self.assertEqual(result, {"ok": True, "cleared": False})
        self.assertEqual(self.fake.text, "unrelated")
        self.assertFalse(os.path.exists(os.path.join(self.vault, ".clipboard")))

    def test_shred_delete_clears_armed_clipboard(self):
        self.fake.text = "secret"
        self.assertTrue(self.arm_via_host("secret")["ok"])
        result = host.handle_request({"cmd": "shred_delete", "expectedRevision": None})
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.fake.text, "")
        self.assertFalse(os.path.exists(os.path.join(self.vault, ".clipboard")))


class HostClipboardWire(unittest.TestCase):
    def test_clipboard_commands_over_native_protocol_without_touching_real_clipboard(self):
        with tempfile.TemporaryDirectory() as home:
            host_path = isolated_script(home)
            env = dict(os.environ, HOME=home, LOCALAPPDATA=home)
            proc = subprocess.Popen(
                [sys.executable, "-I", host_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            try:
                expires = int(time.time() * 1000) + 60_000
                fp = clipboard.fingerprint("wire-secret")
                invalid_requests = [
                    {"cmd": "clipboard_clear", "extra": 1},
                    {"cmd": "clipboard_clear", "force": "yes"},
                    {"cmd": "clipboard_arm", "fingerprint": "A" * 64, "expiresAt": expires},
                    {"cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": int(time.time() * 1000) - 1},
                    {"cmd": "clipboard_write", "text": "x" * 20001, "expiresAt": expires},
                    {"cmd": "clipboard_write", "text": "wire-secret",
                     "fingerprint": clipboard.fingerprint("other"), "expiresAt": expires},
                ]
                for request in invalid_requests:
                    res = send_native_msg(proc, request)
                    self.assertFalse(res["ok"], request)
                    self.assertIn("error", res)
                self.assertEqual(send_native_msg(proc, {"cmd": "clipboard_clear"}),
                                 {"ok": True, "cleared": False})
                self.assertEqual(send_native_msg(proc, {
                    "cmd": "clipboard_arm", "fingerprint": fp, "expiresAt": expires,
                }), {"ok": True})
                vault_dir = os.path.join(home, "NullVault" if sys.platform == "win32" else ".nullvault")
                arm_path = os.path.join(vault_dir, ".clipboard")
                raw = Path(arm_path).read_bytes()
                self.assertNotIn(b"wire-secret", raw)
                self.assertEqual(json.loads(raw.decode("utf-8")),
                                 {"fingerprint": fp, "expiresAt": expires})
            finally:
                close_host(proc)


class WatchdogClipboardTests(unittest.TestCase):
    def test_wait_loop_checks_expiry_every_iteration(self):
        if sys.platform == "win32":
            self.skipTest("POSIX wait loop test")
        with tempfile.TemporaryDirectory() as tmp:
            token_path = os.path.join(tmp, ".watchdog.1.token")
            Path(token_path).write_text("tok", encoding="utf-8")
            alive = iter([True, True, False])
            with patch.object(watchdog, "is_pid_alive", side_effect=lambda pid: next(alive)), \
                    patch.object(watchdog, "read_token", return_value="tok"), \
                    patch.object(watchdog.time, "sleep") as sleep, \
                    patch.object(watchdog.clipboard, "clear_expired_clipboard", return_value=False) as expire:
                self.assertTrue(watchdog.wait_for_browser_exit(1, token_path, "tok", vault_dir=tmp))
            self.assertEqual(expire.call_count, 3)
            self.assertEqual(sleep.call_count, 2)

    def test_wait_loop_stops_when_token_is_disarmed(self):
        if sys.platform == "win32":
            self.skipTest("POSIX wait loop test")
        with tempfile.TemporaryDirectory() as tmp:
            token_path = os.path.join(tmp, ".watchdog.1.token")
            Path(token_path).write_text("tok", encoding="utf-8")
            with patch.object(watchdog, "is_pid_alive", return_value=True), \
                    patch.object(watchdog, "read_token", side_effect=["tok", "changed"]), \
                    patch.object(watchdog.time, "sleep") as sleep, \
                    patch.object(watchdog.clipboard, "clear_expired_clipboard", return_value=False) as expire:
                self.assertFalse(watchdog.wait_for_browser_exit(1, token_path, "tok", vault_dir=tmp))
            self.assertEqual(expire.call_count, 2)
            self.assertEqual(sleep.call_count, 1)

    def test_wait_loop_clears_expired_armed_clipboard_through_mocked_backend(self):
        if sys.platform == "win32":
            self.skipTest("POSIX wait loop test")
        with tempfile.TemporaryDirectory() as tmp:
            token_path = os.path.join(tmp, ".watchdog.1.token")
            Path(token_path).write_text("tok", encoding="utf-8")
            fake = FakeClipboard(text="secret")
            arm_path = os.path.join(tmp, ".clipboard")
            Path(arm_path).write_text(json.dumps({
                "fingerprint": clipboard.fingerprint("secret"),
                "expiresAt": int(time.time() * 1000) - 1000,
            }), encoding="utf-8")
            alive = iter([True, False])
            with patch.object(clipboard, "_backend_commands", return_value=fake.commands), \
                    patch.object(clipboard, "_runner", fake.runner), \
                    patch.object(watchdog, "is_pid_alive", side_effect=lambda pid: next(alive)), \
                    patch.object(watchdog, "read_token", return_value="tok"), \
                    patch.object(watchdog.time, "sleep"):
                self.assertTrue(watchdog.wait_for_browser_exit(1, token_path, "tok", vault_dir=tmp))
            self.assertEqual(fake.text, "")
            self.assertFalse(os.path.exists(arm_path))

    def test_main_force_clears_armed_clipboard_on_browser_exit(self):
        with tempfile.TemporaryDirectory() as home:
            env = patch.dict(os.environ, HOME=home, LOCALAPPDATA=home)
            env.start()
            self.addCleanup(env.stop)
            vault_dir = os.path.join(home, "NullVault" if sys.platform == "win32" else ".nullvault")
            os.makedirs(vault_dir)
            token_path = os.path.join(vault_dir, ".watchdog.123.token")
            Path(token_path).write_text("tok", encoding="utf-8")
            fake = FakeClipboard(text="secret")
            clipboard.arm_clipboard(vault_dir, clipboard.fingerprint("secret"),
                                    int(time.time() * 1000) + 60_000)
            argv = ["nullvault_watchdog.py", "--pid", "123", "--browser", "firefox",
                    "--token", "tok", "--token-path", token_path]
            with patch.object(clipboard, "_backend_commands", return_value=fake.commands), \
                    patch.object(clipboard, "_runner", fake.runner), \
                    patch.object(watchdog, "wait_for_browser_exit", return_value=True), \
                    patch.object(sys, "argv", argv):
                watchdog.main()
            self.assertEqual(fake.text, "")
            self.assertFalse(os.path.exists(os.path.join(vault_dir, ".clipboard")))
            self.assertFalse(os.path.exists(token_path))

    def test_main_does_not_clear_when_token_no_longer_matches(self):
        with tempfile.TemporaryDirectory() as home:
            env = patch.dict(os.environ, HOME=home, LOCALAPPDATA=home)
            env.start()
            self.addCleanup(env.stop)
            vault_dir = os.path.join(home, "NullVault" if sys.platform == "win32" else ".nullvault")
            os.makedirs(vault_dir)
            token_path = os.path.join(vault_dir, ".watchdog.123.token")
            Path(token_path).write_text("different", encoding="utf-8")
            argv = ["nullvault_watchdog.py", "--pid", "123", "--browser", "firefox",
                    "--token", "tok", "--token-path", token_path]
            with patch.object(watchdog, "wait_for_browser_exit", return_value=True), \
                    patch.object(watchdog.clipboard, "clear_armed_clipboard") as clear, \
                    patch.object(sys, "argv", argv):
                watchdog.main()
            clear.assert_not_called()


if __name__ == "__main__":
    unittest.main()
