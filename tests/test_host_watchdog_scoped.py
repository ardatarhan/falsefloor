#!/usr/bin/env python3
"""Regression tests for the Falsefloor scoped-watchdog behavior.

Covers:
  * Per-browser-PID watchdog token files (one disarm never silences another).
  * Watchdog default: NO browser-profile touching unless the caller explicitly
    opted in via ``--profile-root``.
  * Multi-candidate profile root requires ``--profile-match`` to disambiguate,
    otherwise exits 0 without opening a single SQLite file.
  * Explicit single-profile ``--profile-root`` wipes only that profile; sibling
    profiles sharing the same parent directory stay untouched.

All tests run inside a ``tempfile.TemporaryDirectory``; real browser profiles
and the real ``~/.nullvault`` are never consulted.
"""

import json
import os
import secrets
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest

if __package__:
    from .test_host_and_build import close_host, isolated_script
else:
    from test_host_and_build import close_host, isolated_script
CONTAINER_SIZE = 2097152


def _vault_dir_name():
    return "NullVault" if sys.platform == "win32" else ".nullvault"


# ---- A minimal host harness (only needed for the per-PID token test) -------

class HostFixture:
    def __init__(self, home):
        self.home = home
        self.vault_dir = os.path.join(home, _vault_dir_name())
        env = os.environ.copy()
        env["HOME"] = home
        env["LOCALAPPDATA"] = home
        env.pop("PYTHONPATH", None)
        self.proc = subprocess.Popen(
            [sys.executable, "-I", isolated_script(home)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )

    def send(self, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.proc.stdin.write(struct.pack("=I", len(raw)) + raw)
        self.proc.stdin.flush()
        hdr = self.proc.stdout.read(4)
        assert len(hdr) == 4, "host closed stdout prematurely"
        length = struct.unpack("=I", hdr)[0]
        return json.loads(self.proc.stdout.read(length).decode("utf-8"))

    def close(self):
        close_host(self.proc)


# ---- Firefox profile scaffolding -------------------------------------------

def _make_ff_profile(path):
    """Create a realistic-looking Firefox profile with one cookie + one bookmarked URL."""
    os.makedirs(path, exist_ok=True)
    cookies_db = os.path.join(path, "cookies.sqlite")
    conn = sqlite3.connect(cookies_db)
    conn.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT)")
    conn.execute("INSERT INTO moz_cookies VALUES (1, 'sid', 'secret123', '.example.com')")
    conn.commit()
    conn.close()

    places_db = os.path.join(path, "places.sqlite")
    conn = sqlite3.connect(places_db)
    conn.execute("CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, host TEXT)")
    conn.execute(
        "CREATE TABLE moz_places ("
        "id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER, "
        "last_visit_date INTEGER, frecency INTEGER, origin_id INTEGER)"
    )
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER)")
    conn.execute("CREATE TABLE moz_inputhistory (place_id INTEGER, input TEXT)")
    conn.execute("CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, fk INTEGER, title TEXT)")
    conn.execute("INSERT INTO moz_origins VALUES (1, 'secret.com'), (2, 'book.com')")
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://secret.com/p', 3, 1, 100, 1)")
    conn.execute("INSERT INTO moz_places VALUES (2, 'https://book.com/', 1, 1, 50, 2)")
    conn.execute("INSERT INTO moz_historyvisits VALUES (1, 1), (2, 2)")
    conn.execute("INSERT INTO moz_bookmarks VALUES (1, 2, 'Saved')")
    conn.commit()
    conn.close()
    return cookies_db, places_db


def _cookie_count(db):
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT COUNT(*) FROM moz_cookies").fetchone()[0]
    finally:
        conn.close()


def _history_count(db):
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT COUNT(*) FROM moz_historyvisits").fetchone()[0]
    finally:
        conn.close()


def _prepare_vault(vault_dir, size=CONTAINER_SIZE):
    os.makedirs(vault_dir, exist_ok=True)
    with open(os.path.join(vault_dir, "vault.bin"), "wb") as f:
        f.truncate(size)


def _spawn_fake_browser():
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])


def _spawn_watchdog(home, pid, token, token_path, extra_args=None, env=None):
    base_env = os.environ.copy()
    base_env["HOME"] = home
    base_env["LOCALAPPDATA"] = home
    if env:
        base_env.update(env)
    cmd = [
        sys.executable, isolated_script(home, "nullvault_watchdog.py"),
        "--pid", str(pid),
        "--browser", "firefox",
        "--token", token,
        "--token-path", token_path,
    ]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=base_env,
    )


class ScopedWatchdogTests(unittest.TestCase):

    def test_watchdog_token_is_scoped_per_browser_pid(self):
        with tempfile.TemporaryDirectory() as home:
            fx = HostFixture(home)
            try:
                os.makedirs(fx.vault_dir, exist_ok=True)
                # Simulate two concurrently-armed browser sessions by hand.
                pid1, pid2 = 11111, 22222
                token1_path = os.path.join(fx.vault_dir, f".watchdog.{pid1}.token")
                token2_path = os.path.join(fx.vault_dir, f".watchdog.{pid2}.token")
                with open(token1_path, "w") as f:
                    f.write("tok-one")
                with open(token2_path, "w") as f:
                    f.write("tok-two")

                # Disarm session 1 ONLY.
                r = fx.send({"cmd": "disarm_watchdog", "browserPid": pid1})
                self.assertEqual(r["ok"], True)

                self.assertFalse(os.path.exists(token1_path),
                                 "disarm must remove the targeted session's token")
                self.assertTrue(os.path.exists(token2_path),
                                "disarm must NOT touch another session's token")
                with open(token2_path, "r") as f:
                    self.assertEqual(f.read(), "tok-two")

                # Disarming session 2 then removes its token too.
                r2 = fx.send({"cmd": "disarm_watchdog", "browserPid": pid2})
                self.assertEqual(r2["ok"], True)
                self.assertFalse(os.path.exists(token2_path))
            finally:
                fx.close()

    def test_watchdog_default_does_not_touch_profile_db(self):
        with tempfile.TemporaryDirectory() as home:
            vault_dir = os.path.join(home, _vault_dir_name())
            _prepare_vault(vault_dir)

            prof_dir = os.path.join(home, "ff", "default.profile")
            cookies_db, places_db = _make_ff_profile(prof_dir)
            before_cookies = _cookie_count(cookies_db)
            before_visits = _history_count(places_db)
            self.assertEqual(before_cookies, 1)
            self.assertEqual(before_visits, 2)

            fake = _spawn_fake_browser()
            try:
                token = "tok-" + secrets.token_hex(4)
                token_path = os.path.join(vault_dir, f".watchdog.{fake.pid}.token")
                with open(token_path, "w") as f:
                    f.write(token)

                # NO --profile-root supplied → watchdog default path.
                wd = _spawn_watchdog(home, fake.pid, token, token_path)
                try:
                    fake.terminate()
                    fake.wait(timeout=5)
                    wd.wait(timeout=10)
                    self.assertEqual(wd.returncode, 0)
                finally:
                    if wd.poll() is None:
                        wd.kill()
                        wd.wait()

                # Profile databases are byte-for-byte untouched.
                self.assertEqual(_cookie_count(cookies_db), before_cookies,
                                 "watchdog default MUST NOT touch cookies.sqlite")
                self.assertEqual(_history_count(places_db), before_visits,
                                 "watchdog default MUST NOT touch places.sqlite")
            finally:
                if fake.poll() is None:
                    fake.kill()
                    fake.wait()

    def test_watchdog_requires_explicit_profile_match_when_multiple(self):
        with tempfile.TemporaryDirectory() as home:
            vault_dir = os.path.join(home, _vault_dir_name())
            _prepare_vault(vault_dir)

            profiles_root = os.path.join(home, "ff_profiles")
            prof_a = os.path.join(profiles_root, "aaa.default")
            prof_b = os.path.join(profiles_root, "bbb.default")
            cookies_a, places_a = _make_ff_profile(prof_a)
            cookies_b, places_b = _make_ff_profile(prof_b)

            fake = _spawn_fake_browser()
            try:
                token = "tok-" + secrets.token_hex(4)
                token_path = os.path.join(vault_dir, f".watchdog.{fake.pid}.token")
                with open(token_path, "w") as f:
                    f.write(token)

                # Ambiguous profile root (two candidates), NO --profile-match.
                wd = _spawn_watchdog(
                    home, fake.pid, token, token_path,
                    extra_args=[
                        "--profile-root", profiles_root,
                        "--wipe-cookies", "1", "--wipe-history", "1",
                    ],
                )
                try:
                    fake.terminate()
                    fake.wait(timeout=5)
                    wd.wait(timeout=10)
                    self.assertEqual(wd.returncode, 0)
                finally:
                    if wd.poll() is None:
                        wd.kill()
                        wd.wait()

                # Both profiles survived intact (nothing was opened for writes).
                for db in (cookies_a, cookies_b):
                    self.assertEqual(_cookie_count(db), 1,
                                     f"ambiguous root must not wipe {db}")
                for db in (places_a, places_b):
                    self.assertEqual(_history_count(db), 2,
                                     f"ambiguous root must not wipe {db}")
            finally:
                if fake.poll() is None:
                    fake.kill()
                    fake.wait()

    def test_absent_match_and_symlink_never_select_unrelated_profile(self):
        with tempfile.TemporaryDirectory() as home:
            vault_dir = os.path.join(home, _vault_dir_name())
            _prepare_vault(vault_dir)
            root = os.path.join(home, "profiles")
            cookie_db, _ = _make_ff_profile(os.path.join(root, "other"))
            for name in ("missing", "linked"):
                if name == "linked":
                    os.symlink(os.path.join(root, "other"), os.path.join(root, name),
                               target_is_directory=True)
                with _spawn_fake_browser() as fake:
                    path = os.path.join(vault_dir, f".watchdog.{fake.pid}.token")
                    with open(path, "w") as f:
                        f.write("token")
                    fake.terminate()
                    fake.wait(timeout=5)
                    with _spawn_watchdog(home, fake.pid, "token", path, [
                        "--profile-root", root, "--profile-match", name, "--wipe-cookies", "1",
                    ]) as wd:
                        self.assertEqual(wd.wait(timeout=10), 0)
                self.assertEqual(_cookie_count(cookie_db), 1)

    def test_watchdog_wipes_single_explicit_profile_only(self):
        with tempfile.TemporaryDirectory() as home:
            vault_dir = os.path.join(home, _vault_dir_name())
            _prepare_vault(vault_dir, 8388608)

            profiles_root = os.path.join(home, "ff_profiles")
            prof_target = os.path.join(profiles_root, "target.default")
            prof_other = os.path.join(profiles_root, "other.default")
            cookies_t, places_t = _make_ff_profile(prof_target)
            cookies_o, places_o = _make_ff_profile(prof_other)

            fake = _spawn_fake_browser()
            try:
                token = "tok-" + secrets.token_hex(4)
                token_path = os.path.join(vault_dir, f".watchdog.{fake.pid}.token")
                with open(token_path, "w") as f:
                    f.write(token)

                # Explicit single-profile override: --profile-root points at the
                # actual profile directory (not its parent).
                wd = _spawn_watchdog(
                    home, fake.pid, token, token_path,
                    extra_args=[
                        "--profile-root", prof_target,
                        "--wipe-cookies", "1", "--wipe-history", "1",
                    ],
                )
                try:
                    fake.terminate()
                    fake.wait(timeout=5)
                    wd.wait(timeout=10)
                    self.assertEqual(wd.returncode, 0)
                finally:
                    if wd.poll() is None:
                        wd.kill()
                        wd.wait()

                # Target profile wiped.
                self.assertEqual(_cookie_count(cookies_t), 0,
                                 "explicit target profile cookies should be wiped")
                self.assertEqual(_history_count(places_t), 0,
                                 "explicit target profile history should be wiped")
                # Sibling profile MUST remain untouched.
                self.assertEqual(_cookie_count(cookies_o), 1,
                                 "sibling profile cookies must not be touched")
                self.assertEqual(_history_count(places_o), 2,
                                 "sibling profile history must not be touched")
            finally:
                if fake.poll() is None:
                    fake.kill()
                    fake.wait()


if __name__ == "__main__":
    unittest.main()
