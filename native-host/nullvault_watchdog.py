#!/usr/bin/env python3
"""
NullVault Smart OS-Level Browser Watchdog (macOS / Windows / Linux)
Detached process that monitors the exact browser main PID (0% CPU on Windows via
WaitForSingleObject, ~0% CPU on macOS/Linux via lightweight PID probe).

Distinguishes MV3 background script sleep (browser PID still alive -> do nothing!)
from an actual browser exit (Cmd+Q, X, Alt+F4, Force-Quit, Crash -> browser PID dies).
Upon actual browser exit:
  1. Marks the session closed in ~/.nullvault/.state
  2. Waits briefly for browser SQLite locks to release
  3. Cleanly wipes unencrypted browser history & cookie SQLite tables right off disk
     (preserving Firefox bookmarks & settings!), then exits with zero lingering daemons.
"""

import argparse
import glob
import json
import os
import sqlite3
import sys
import time


def get_vault_dir():
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NullVault")
    return os.path.join(os.path.expanduser("~"), ".nullvault")


def is_pid_alive(pid):
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        SYNCHRONIZE = 0x00100000
        WAIT_TIMEOUT = 0x00000102
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
        if not handle:
            return False
        try:
            res = kernel32.WaitForSingleObject(handle, 0)
            return res == WAIT_TIMEOUT
        finally:
            kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True


def read_token(token_path):
    try:
        with open(token_path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def wait_for_browser_exit(pid, token_path, expected_token):
    """Block until browser PID exits OR watchdog is disarmed (e.g. manual Lock)."""
    if sys.platform == "win32":
        import ctypes

        SYNCHRONIZE = 0x00100000
        WAIT_OBJECT_0 = 0x00000000
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
        if not handle:
            return True
        try:
            while True:
                # 1-second kernel wait (0% CPU) so we also notice manual disarm
                res = kernel32.WaitForSingleObject(handle, 1000)
                if res == WAIT_OBJECT_0:
                    return True
                if read_token(token_path) != expected_token:
                    return False
        finally:
            kernel32.CloseHandle(handle)
    else:
        while True:
            if not is_pid_alive(pid):
                return True
            if read_token(token_path) != expected_token:
                return False
            time.sleep(1.0)


def mark_state_closed(vault_dir):
    state_path = os.path.join(vault_dir, ".state")
    if os.path.islink(state_path):
        return
    data = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}
    data["pid"] = 0
    data["closed_at"] = int(time.time())
    tmp = state_path + ".wd.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        os.replace(tmp, state_path)
    except OSError:
        pass


def exec_sqlite_with_retry(db_path, statements, retries=8):
    """Run SQL cleanup safely with retry while browser releases WAL/file locks."""
    if not os.path.exists(db_path) or os.path.islink(db_path):
        return False
    for attempt in range(retries):
        try:
            conn = sqlite3.connect(db_path, timeout=2.0)
            try:
                cur = conn.cursor()
                for sql in statements:
                    try:
                        cur.execute(sql)
                    except sqlite3.OperationalError:
                        # Table may not exist in all browser versions
                        pass
                conn.commit()
                try:
                    cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.OperationalError:
                    pass
                try:
                    cur.execute("VACUUM")
                except sqlite3.OperationalError:
                    pass
            finally:
                conn.close()
            return True
        except sqlite3.OperationalError:
            time.sleep(0.5)
        except Exception:
            return False
    return False


def find_firefox_profiles(override_root=None):
    roots = []
    if override_root:
        roots.append(override_root)
    elif sys.platform == "darwin":
        roots.append(os.path.expanduser("~/Library/Application Support/Firefox/Profiles"))
    elif sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or ""
        if appdata:
            roots.append(os.path.join(appdata, "Mozilla", "Firefox", "Profiles"))
    else:
        roots.append(os.path.expanduser("~/.mozilla/firefox"))

    profiles = []
    for r in roots:
        if not os.path.isdir(r):
            continue
        for entry in os.listdir(r):
            full = os.path.join(r, entry)
            if os.path.isdir(full) and (
                os.path.exists(os.path.join(full, "places.sqlite"))
                or os.path.exists(os.path.join(full, "cookies.sqlite"))
            ):
                profiles.append(full)
    return profiles


def find_chromium_profiles(browser_name, override_root=None):
    roots = []
    if override_root:
        roots.append(override_root)
    elif sys.platform == "darwin":
        mapping = {
            "chrome": "~/Library/Application Support/Google/Chrome",
            "brave": "~/Library/Application Support/BraveSoftware/Brave-Browser",
            "edge": "~/Library/Application Support/Microsoft Edge",
        }
        if browser_name in mapping:
            roots.append(os.path.expanduser(mapping[browser_name]))
    elif sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA") or ""
        mapping = {
            "chrome": os.path.join(local, "Google", "Chrome", "User Data"),
            "brave": os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data"),
            "edge": os.path.join(local, "Microsoft", "Edge", "User Data"),
        }
        if browser_name in mapping:
            roots.append(mapping[browser_name])
    else:
        mapping = {
            "chrome": "~/.config/google-chrome",
            "brave": "~/.config/BraveSoftware/Brave-Browser",
            "edge": "~/.config/microsoft-edge",
        }
        if browser_name in mapping:
            roots.append(os.path.expanduser(mapping[browser_name]))

    profiles = []
    for r in roots:
        if not os.path.isdir(r):
            continue
        candidates = [os.path.join(r, "Default")] + glob.glob(os.path.join(r, "Profile *"))
        for c in candidates:
            if os.path.isdir(c):
                profiles.append(c)
    return profiles


def wipe_firefox_disk_traces(wipe_cookies, wipe_history, override_root=None):
    for prof in find_firefox_profiles(override_root):
        if wipe_cookies:
            exec_sqlite_with_retry(
                os.path.join(prof, "cookies.sqlite"),
                ["DELETE FROM moz_cookies"],
            )
        if wipe_history:
            # Carefully preserve ALL Firefox bookmarks while erasing all unbookmarked history visits
            exec_sqlite_with_retry(
                os.path.join(prof, "places.sqlite"),
                [
                    "DELETE FROM moz_historyvisits",
                    "DELETE FROM moz_inputhistory",
                    "DELETE FROM moz_places_metadata",
                    "DELETE FROM moz_places_metadata_search_queries",
                    "DELETE FROM moz_places WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL)",
                    "UPDATE moz_places SET visit_count = 0, last_visit_date = NULL, frecency = -1",
                    "DELETE FROM moz_origins WHERE id NOT IN (SELECT origin_id FROM moz_places WHERE origin_id IS NOT NULL)",
                ],
            )


def wipe_chromium_disk_traces(browser_name, wipe_cookies, wipe_history, override_root=None):
    for prof in find_chromium_profiles(browser_name, override_root):
        if wipe_cookies:
            for rel in ("Cookies", os.path.join("Network", "Cookies")):
                exec_sqlite_with_retry(os.path.join(prof, rel), ["DELETE FROM cookies"])
        if wipe_history:
            exec_sqlite_with_retry(
                os.path.join(prof, "History"),
                [
                    "DELETE FROM visits",
                    "DELETE FROM visit_source",
                    "DELETE FROM urls",
                    "DELETE FROM keyword_search_terms",
                    "DELETE FROM segment_usage",
                    "DELETE FROM segments",
                ],
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--browser", type=str, default="unknown")
    parser.add_argument("--token", type=str, required=True)
    parser.add_argument("--wipe-cookies", type=int, default=1)
    parser.add_argument("--wipe-history", type=int, default=1)
    parser.add_argument("--profile-root", type=str, default=None)
    args = parser.parse_args()

    vault_dir = get_vault_dir()
    token_path = os.path.join(vault_dir, ".watchdog.token")
    vault_path = os.path.join(vault_dir, "vault.bin")

    browser_exited = wait_for_browser_exit(args.pid, token_path, args.token)
    if not browser_exited:
        # Watchdog was cleanly disarmed (e.g. manual Lock already wiped browser)
        return

    # Only wipe disk traces if the encrypted vault.bin is confirmed intact on disk!
    mark_state_closed(vault_dir)
    if not os.path.exists(vault_path) or os.path.getsize(vault_path) != 2097152:
        return

    # Give browser a moment to finish flushing SQLite WAL files on exit
    time.sleep(0.8)

    if args.browser == "firefox":
        wipe_firefox_disk_traces(bool(args.wipe_cookies), bool(args.wipe_history), args.profile_root)
    elif args.browser in ("chrome", "brave", "edge"):
        wipe_chromium_disk_traces(
            args.browser, bool(args.wipe_cookies), bool(args.wipe_history), args.profile_root
        )

    # Clean up token file if it's still ours
    if read_token(token_path) == args.token:
        try:
            os.remove(token_path)
        except OSError:
            pass


if __name__ == "__main__":
    main()
