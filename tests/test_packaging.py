#!/usr/bin/env python3
"""Offline unit tests for scripts/build.py, scripts/sign-firefox-unlisted.py
and the native-host installer shells."""

import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import unittest
from contextlib import contextmanager
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
SIGNER_PATH = SCRIPTS / "sign-firefox-unlisted.py"
BUILD_PATH = SCRIPTS / "build.py"
MANIFEST_SRC = ROOT / "extension" / "manifest.firefox.json"
BUILT_MANIFEST = ROOT / "dist" / "firefox" / "manifest.json"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build = _load_module("ff_build", BUILD_PATH)
signer = _load_module("ff_signer", SIGNER_PATH)


@contextmanager
def _clean_env(**overrides):
    saved = {}
    keys = ("FALSEFLOOR_FIREFOX_ID", "KEYSTONE_FIREFOX_ID")
    for k in keys:
        saved[k] = os.environ.pop(k, None)
    for k, v in overrides.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    try:
        yield
    finally:
        for k in keys:
            os.environ.pop(k, None)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload).encode()

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


class BuildIdResolutionTests(unittest.TestCase):
    def test_build_default_firefox_id_is_source_manifest_value(self):
        with _clean_env():
            with open(MANIFEST_SRC, encoding="utf-8") as f:
                expected = json.load(f)["browser_specific_settings"]["gecko"]["id"]
            ident, source = build.resolve_firefox_id("", os.environ)
        self.assertEqual(ident, expected)
        self.assertEqual(source, "manifest")

    def test_build_env_override_wins_over_manifest(self):
        with _clean_env(FALSEFLOOR_FIREFOX_ID="env-chosen@example.test"):
            ident, source = build.resolve_firefox_id("", os.environ)
        self.assertEqual(ident, "env-chosen@example.test")
        self.assertEqual(source, "env")

    def test_build_cli_flag_wins_over_env(self):
        with _clean_env(FALSEFLOOR_FIREFOX_ID="env-chosen@example.test"):
            ident, source = build.resolve_firefox_id("cli-chosen@example.test", os.environ)
        self.assertEqual(ident, "cli-chosen@example.test")
        self.assertEqual(source, "cli")

    def test_print_id_subcommand_reports_source(self):
        env = {k: v for k, v in os.environ.items() if k not in ("FALSEFLOOR_FIREFOX_ID", "KEYSTONE_FIREFOX_ID")}
        env["FALSEFLOOR_FIREFOX_ID"] = "printed@example.test"
        out = subprocess.check_output(
            [sys.executable, str(BUILD_PATH), "--print-id"],
            env=env,
            text=True,
        )
        self.assertIn("printed@example.test\tenv", out)


class SignerManifestGuardTests(unittest.TestCase):
    def test_signer_refuses_without_built_manifest(self):
        with mock.patch.object(signer.os.path, "exists", return_value=False), \
             mock.patch.object(signer.urllib.request, "urlopen",
                               side_effect=AssertionError("network must not be touched")):
            with self.assertRaises(SystemExit) as cm:
                signer.resolve_identity()
            self.assertEqual(cm.exception.code, 1)


class SignerFetchTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = pathlib.Path(self.enterContext(_tempdir()))
        # Redirect signer output paths into tmpdir so we never touch the real dist/.
        self._orig_output_path_for = signer.output_path_for
        signer.output_path_for = lambda v: str(self.tmpdir / f"falsefloor-{v}-signed.xpi")
        self.addCleanup(lambda: setattr(signer, "output_path_for", self._orig_output_path_for))

    def test_signer_fetch_uses_requested_version_in_filename(self):
        calls = []

        def fake_api_json(method, url, *a, **kw):
            calls.append(url)
            return {"file": {"status": "public", "url": "https://example.test/signed.xpi"}}

        def fake_urlopen(req, timeout=60):
            return _FakeResponse(b"SIGNED-XPI-BYTES")

        with mock.patch.object(signer, "api_json", side_effect=fake_api_json), \
             mock.patch.object(signer.urllib.request, "urlopen", side_effect=fake_urlopen):
            signer.do_fetch("9.9.9", "iss", "sec", "addon@example", force=False)

        out = self.tmpdir / "falsefloor-9.9.9-signed.xpi"
        self.assertTrue(out.exists())
        self.assertEqual(out.read_bytes(), b"SIGNED-XPI-BYTES")
        self.assertTrue(any("/versions/9.9.9/" in u for u in calls))

    def test_signer_fetch_refuses_to_overwrite_without_force(self):
        existing = self.tmpdir / "falsefloor-9.9.9-signed.xpi"
        existing.write_bytes(b"OLD")
        with mock.patch.object(signer.urllib.request, "urlopen",
                               side_effect=AssertionError("network must not be touched")), \
             mock.patch.object(signer, "api_json",
                               side_effect=AssertionError("api_json must not be called")):
            with self.assertRaises(SystemExit) as cm:
                signer.do_fetch("9.9.9", "iss", "sec", "addon@example", force=False)
            self.assertEqual(cm.exception.code, 1)
        self.assertEqual(existing.read_bytes(), b"OLD")


class SignerSignLogicTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = pathlib.Path(self.enterContext(_tempdir()))
        self.fake_xpi = self.tmpdir / "falsefloor-firefox.xpi"
        self.fake_xpi.write_bytes(b"FAKEXPI")
        self._orig_xpi = signer.XPI_PATH
        signer.XPI_PATH = str(self.fake_xpi)
        self.addCleanup(lambda: setattr(signer, "XPI_PATH", self._orig_xpi))
        self._orig_output_path_for = signer.output_path_for
        signer.output_path_for = lambda v: str(self.tmpdir / f"falsefloor-{v}-signed.xpi")
        self.addCleanup(lambda: setattr(signer, "output_path_for", self._orig_output_path_for))
        # Skip real sleeping.
        self._orig_sleep = signer.time.sleep
        signer.time.sleep = lambda *_a, **_kw: None
        self.addCleanup(lambda: setattr(signer.time, "sleep", self._orig_sleep))

    def test_signer_validation_timeout_raises_before_version_create(self):
        calls = {"n": 0, "urls": []}

        def fake_api_json(method, url, *a, **kw):
            calls["n"] += 1
            calls["urls"].append(url)
            if url.endswith("/addons/upload/"):
                return {"uuid": "u-1"}
            if "/addons/upload/u-1/" in url:
                # Never becomes processed.
                return {"processed": False}
            raise AssertionError(f"unexpected endpoint: {url}")

        with mock.patch.object(signer, "api_json", side_effect=fake_api_json):
            with self.assertRaises(RuntimeError) as cm:
                signer.do_sign("iss", "sec", "addon@example", "1.0.0", force=True)
        self.assertIn("timed out", str(cm.exception).lower())
        # Exactly 1 upload + 40 poll iterations.
        self.assertEqual(calls["n"], 41)
        # Never reached version-create endpoint.
        self.assertFalse(any("/versions/" in u and u.endswith("/versions/") for u in calls["urls"]))
        self.assertFalse(any(u.endswith("/addons/addon/") for u in calls["urls"]))

    def test_signer_first_submission_fallback_only_on_404(self):
        attempted = {"addon_create": 0}

        def fake_api_json(method, url, *a, **kw):
            if url.endswith("/addons/upload/"):
                return {"uuid": "u-2"}
            if "/addons/upload/u-2/" in url:
                return {"processed": True, "valid": True}
            if url.endswith("/versions/") and "/addons/addon/" in url:
                exc = RuntimeError("AMO HTTP 500: server exploded")
                exc.status_code = 500
                raise exc
            if url.endswith("/addons/addon/"):
                attempted["addon_create"] += 1
                raise AssertionError("must not fall back to addon-create on non-404 error")
            raise AssertionError(f"unexpected endpoint: {url}")

        with mock.patch.object(signer, "api_json", side_effect=fake_api_json):
            with self.assertRaises(RuntimeError) as cm:
                signer.do_sign("iss", "sec", "addon@example", "1.0.0", force=True)
        self.assertIn("500", str(cm.exception))
        self.assertEqual(attempted["addon_create"], 0)


class InstallerFileTests(unittest.TestCase):
    def test_install_mac_sets_pipefail_and_resolves_id(self):
        text = (ROOT / "native-host" / "install-mac.sh").read_text(encoding="utf-8")
        self.assertIn("set -o pipefail", text)
        self.assertIn("scripts/build.py", text)
        self.assertIn("--print-id", text)
        # The old silent-swiftc-failure footgun must be gone from the compile line itself.
        self.assertNotIn("codesign --force --sign - \"$SCRIPT_DIR/nullvault-touchid\" 2>/dev/null || true\n  echo \"[OK]", text)

    def test_install_windows_writes_utf8_with_bom(self):
        text = (ROOT / "native-host" / "install-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("New-Object System.Text.UTF8Encoding $true", text)
        self.assertIn("chcp 65001", text)
        self.assertIn("$OutputEncoding = [System.Text.Encoding]::UTF8", text)
        # .bat is no longer written as plain ASCII.
        self.assertNotIn("[System.Text.Encoding]::ASCII", text)


@contextmanager
def _tempdir():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        yield d


if __name__ == "__main__":
    unittest.main(verbosity=2)
