#!/usr/bin/env python3
"""Offline tests for Firefox packaging and signing."""

import importlib.util
import shutil
import tempfile
import zipfile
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


class PackageIdentityTests(unittest.TestCase):
    def setUp(self):
        root = _tempdir(self)
        scripts = root / "scripts"
        scripts.mkdir()
        self.script = shutil.copy(BUILD_PATH, scripts)
        self.signer = _load_module("isolated_signer", shutil.copy(SIGNER_PATH, scripts))
        extension = root / "extension"
        (extension / "src").mkdir(parents=True)
        (extension / "icons").mkdir()
        shutil.copy(MANIFEST_SRC, extension)
        (extension / "manifest.chrome.json").write_text("{}")
        clean = _clean_env()
        clean.__enter__()
        self.addCleanup(clean.__exit__, None, None, None)

    def test_unbuilt_id_uses_environment_but_signer_requires_build(self):
        os.environ["FALSEFLOOR_FIREFOX_ID"] = "printed@example.test"
        out = subprocess.check_output([sys.executable, self.script, "--print-id"], text=True)
        self.assertEqual(out.strip(), "printed@example.test\tenv")
        with self.assertRaises(SystemExit):
            self.signer.resolve_identity()

    def test_cli_build_survives_new_process_and_rejects_conflicts(self):
        subprocess.check_call([sys.executable, self.script, "--firefox-id", "cli@example.test"])
        cmd = [sys.executable, self.script, "--print-id"]
        self.assertEqual(subprocess.check_output(cmd, text=True).strip(), "cli@example.test\tbuilt")
        self.assertEqual(self.signer.resolve_identity()[0], "cli@example.test")
        with _clean_env(FALSEFLOOR_FIREFOX_ID="other@example.test"):
            with self.assertRaises(SystemExit):
                self.signer.resolve_identity()
        self.assertNotEqual(subprocess.run(cmd + ["--firefox-id", "other@example.test"]).returncode, 0)
        with zipfile.ZipFile(self.signer.XPI_PATH, "w") as archive:
            archive.write(MANIFEST_SRC, "manifest.json")
        with self.assertRaises(SystemExit):
            self.signer.resolve_identity()


class SignerFetchTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = _tempdir(self)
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
        self.tmpdir = _tempdir(self)
        self.fake_xpi = self.tmpdir / "falsefloor-firefox.xpi"
        with zipfile.ZipFile(self.fake_xpi, "w") as archive:
            archive.writestr("manifest.json", json.dumps({
                "version": "1.0.0", "browser_specific_settings": {"gecko": {"id": "addon@example"}}
            }))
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
        calls = []

        def fake_api_json(method, url, *a, **kw):
            calls.append(url)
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
        # Never reached version-create endpoint.
        self.assertTrue(any(u.endswith("/addons/upload/u-1/") for u in calls))
        self.assertFalse(any(u.endswith(("/versions/", "/addons/addon/")) for u in calls))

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


def _tempdir(test):
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    return pathlib.Path(tmp.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
