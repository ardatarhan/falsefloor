#!/usr/bin/env python3
"""
NullVault scoped OS-level Browser Watchdog (macOS / Windows / Linux)

Detached process that watches a single browser main PID with ~0% CPU. When the
browser actually exits (as opposed to the extension service-worker sleeping):

  1. Mark the vault session closed in ``~/.nullvault/.state``.
  2. OPTIONAL: if (and only if) the caller supplied ``--profile-root`` plus an
     explicit ``--browser``, scrub the single targeted profile's SQLite cookie
     and history tables. Without that opt-in we touch NO browser files. This
     is the safety fix for the "wipes browser profile on quit by default" bug.

Each session uses its own token file (``--token-path``) so disarming one
browser does not disarm the watchdog guarding a concurrently open browser.
"""

import argparse
import fnmatch
import json
import os
import sqlite3
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import nullvault_clipboard as clipboard  # noqa: E402
import nullvault_txn as txn  # noqa: E402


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


def _clear_expired_clipboard(vault_dir):
    try:
        clipboard.clear_expired_clipboard(vault_dir)
    except (OSError, ValueError, clipboard.ClipboardError):
        pass


def wait_for_browser_exit(pid, token_path, expected_token, vault_dir=None):
    """Block until browser PID exits OR watchdog is disarmed (token missing/changed).

    While waiting, each loop iteration also clears an expired armed clipboard
    when its fingerprint still matches the current clipboard contents.
    """
    if vault_dir is None:
        vault_dir = get_vault_dir()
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
                _clear_expired_clipboard(vault_dir)
                res = kernel32.WaitForSingleObject(handle, 1000)
                if res == WAIT_OBJECT_0:
                    return True
                if read_token(token_path) != expected_token:
                    return False
        finally:
            kernel32.CloseHandle(handle)
    else:
        while True:
            _clear_expired_clipboard(vault_dir)
            if not is_pid_alive(pid):
                return True
            if read_token(token_path) != expected_token:
                return False
            time.sleep(1.0)


def mark_state_closed(vault_dir, pid):
    state_path = os.path.join(vault_dir, ".state")
    if os.path.islink(state_path):
        return
    data = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (ValueError, OSError):
            return
        if not isinstance(data, dict) or data.get("pid") not in (None, pid):
            return
    data["pid"] = 0
    data["closed_at"] = int(time.time())
    tmp = state_path + ".wd.tmp"
    try:
        with open(tmp, "x", encoding="utf-8") as f:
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
    if (not os.path.exists(db_path) or os.path.islink(db_path)
            or os.path.islink(os.path.dirname(db_path)) or os.stat(db_path).st_nlink != 1):
        return False
    for _ in range(retries):
        try:
            conn = sqlite3.connect(db_path, timeout=2.0)
            try:
                cur = conn.cursor()
                for sql in statements:
                    try:
                        cur.execute(sql)
                    except sqlite3.OperationalError:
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


# ---- Profile discovery (opt-in only) ----------------------------------------

FIREFOX_PROFILE_MARKERS = ("places.sqlite", "cookies.sqlite")
CHROMIUM_PROFILE_MARKERS = ("Cookies", "History", os.path.join("Network", "Cookies"))


def _looks_like_firefox_profile(path):
    return any(os.path.exists(os.path.join(path, m)) for m in FIREFOX_PROFILE_MARKERS)


def _looks_like_chromium_profile(path):
    return any(os.path.exists(os.path.join(path, m)) for m in CHROMIUM_PROFILE_MARKERS)


def _candidate_subprofiles(root, is_profile_fn):
    try:
        names = os.listdir(root)
    except OSError:
        return []
    candidates = []
    for name in sorted(names):
        full = os.path.join(root, name)
        if os.path.islink(full) or not os.path.isdir(full):
            continue
        if is_profile_fn(full):
            candidates.append(full)
    return candidates


def resolve_single_profile(profile_root, browser, profile_match):
    """Return the one profile directory to wipe, or ``None`` to skip wiping.

    Rules (strict):
      * ``profile_root`` MUST be provided and exist on disk.
      * ``browser`` MUST be in the explicit allowlist.
      * If ``profile_root`` itself looks like a profile, use it directly.
      * Otherwise enumerate direct subdirectories that look like profiles.
        - Exactly one candidate → use it.
        - Multiple candidates → ``profile_match`` (fnmatch glob against the
          subdirectory's basename) MUST pick exactly one, else return ``None``.
    """
    if not profile_root or not os.path.isdir(profile_root) or os.path.islink(profile_root):
        return None
    if browser not in ("firefox", "chrome", "brave", "edge"):
        return None
    is_profile_fn = _looks_like_firefox_profile if browser == "firefox" else _looks_like_chromium_profile
    candidates = ([os.path.normpath(profile_root)] if is_profile_fn(profile_root)
                  else _candidate_subprofiles(profile_root, is_profile_fn))
    matched = [c for c in candidates if not profile_match or fnmatch.fnmatch(os.path.basename(c), profile_match)]
    if len(matched) == 1:
        return matched[0]
    return None


def wipe_firefox_profile(profile_dir, wipe_cookies, wipe_history):
    if wipe_cookies:
        exec_sqlite_with_retry(
            os.path.join(profile_dir, "cookies.sqlite"),
            ["DELETE FROM moz_cookies"],
        )
    if wipe_history:
        exec_sqlite_with_retry(
            os.path.join(profile_dir, "places.sqlite"),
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


def wipe_chromium_profile(profile_dir, wipe_cookies, wipe_history):
    if wipe_cookies:
        for rel in ("Cookies", os.path.join("Network", "Cookies")):
            exec_sqlite_with_retry(os.path.join(profile_dir, rel), ["DELETE FROM cookies"])
    if wipe_history:
        exec_sqlite_with_retry(
            os.path.join(profile_dir, "History"),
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
    parser.add_argument(
        "--token-path",
        type=str,
        default=None,
        help="Absolute path to this session's watchdog token file.",
    )
    parser.add_argument("--wipe-cookies", type=int, default=0)
    parser.add_argument("--wipe-history", type=int, default=0)
    parser.add_argument(
        "--profile-root",
        type=str,
        default=None,
        help="Opt-in: explicit path to the single browser profile to scrub on exit.",
    )
    parser.add_argument(
        "--profile-match",
        type=str,
        default=None,
        help="fnmatch glob to disambiguate a profile root containing multiple candidate profiles.",
    )
    args = parser.parse_args()

    vault_dir = get_vault_dir()
    token_path = args.token_path or os.path.join(vault_dir, f".watchdog.{int(args.pid)}.token")
    vault_path = os.path.join(vault_dir, "vault.bin")

    browser_exited = wait_for_browser_exit(args.pid, token_path, args.token, vault_dir=vault_dir)
    if not browser_exited:
        return

    if os.path.islink(vault_dir) or not os.path.isdir(vault_dir):
        return
    with txn.locked_vault_dir(vault_dir):
        if not args.token or os.path.islink(token_path) or read_token(token_path) != args.token:
            return
        mark_state_closed(vault_dir, args.pid)
        os.remove(token_path)

    try:
        clipboard.clear_armed_clipboard(vault_dir, force=True)
    except (OSError, ValueError, clipboard.ClipboardError):
        pass

    if not args.profile_root or not (args.wipe_cookies or args.wipe_history):
        return
    if (os.path.islink(vault_path) or not os.path.isfile(vault_path)
            or os.path.getsize(vault_path) not in txn.CONTAINER_SIZES):
        return
    time.sleep(0.8)
    target_profile = resolve_single_profile(args.profile_root, args.browser, args.profile_match)
    if target_profile is not None:
        if args.browser == "firefox":
            wipe_firefox_profile(target_profile, bool(args.wipe_cookies), bool(args.wipe_history))
        else:
            wipe_chromium_profile(target_profile, bool(args.wipe_cookies), bool(args.wipe_history))



if __name__ == "__main__":
    main()
