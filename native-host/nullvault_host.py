#!/usr/bin/env python3
"""
Falsefloor Cross-Platform Native Messaging Host (Windows / macOS / Linux)
Stores the fixed-size 2 MB encrypted container directly on disk, shared between
Firefox and Chrome/Edge/Brave, with 3-pass cryptographic shredding, symlink
protection, and tamper-resistant failed-attempt tracking.

Uses chunked transfer (<= 256 KB raw / ~350 KB base64 per message) to stay strictly
under Firefox & Chrome's 1 MB Native Messaging per-message limit.
Zero network access. Pure Python 3 standard library.
"""

import base64
import hashlib
import json
import os
import platform
import secrets
import struct
import subprocess
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import nullvault_txn as txn  # noqa: E402

CONTAINER_SIZE = 2097152  # 2 MB fixed size (1 MB Slot A + 1 MB Slot B)
MAX_CHUNK_BYTES = 262144  # 256 KB raw -> ~349 KB base64 (well under 1 MB native limit)
STORAGE_PROTOCOL = 2
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TOUCHID_BIN = os.path.join(SCRIPT_DIR, "nullvault-touchid")
WATCHDOG_PY = os.path.join(SCRIPT_DIR, "nullvault_watchdog.py")


def classify_browser_name(proc_name):
    low = (proc_name or "").lower()
    if "firefox" in low or "librewolf" in low or "waterfox" in low or "zen" in low:
        return "firefox"
    if "brave" in low:
        return "brave"
    if "msedge" in low or "microsoft edge" in low:
        return "edge"
    if "chrome" in low or "chromium" in low:
        return "chrome"
    return "unknown"


def detect_browser_parent():
    """Walk up OS process hierarchy to locate the exact browser main PID (macOS/Linux/Windows)."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            TH32CS_SNAPPROCESS = 0x00000002

            class PROCESSENTRY32(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_char * 260),
                ]

            kernel32 = ctypes.windll.kernel32
            snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snap != -1:
                try:
                    entry = PROCESSENTRY32()
                    entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
                    parents = {}
                    names = {}
                    if kernel32.Process32First(snap, ctypes.byref(entry)):
                        while True:
                            pid = entry.th32ProcessID
                            parents[pid] = entry.th32ParentProcessID
                            names[pid] = entry.szExeFile.decode("utf-8", errors="ignore")
                            if not kernel32.Process32Next(snap, ctypes.byref(entry)):
                                break
                    cur = os.getpid()
                    for _ in range(8):
                        ppid = parents.get(cur, 0)
                        if not ppid or ppid == cur:
                            break
                        bname = classify_browser_name(names.get(ppid, ""))
                        if bname != "unknown":
                            return {"pid": int(ppid), "browser": bname}
                        cur = ppid
                finally:
                    kernel32.CloseHandle(snap)
        except Exception:
            pass
        return {"pid": int(os.getppid()), "browser": "unknown"}

    # POSIX (macOS / Linux): walk parent chain via ps
    cur = os.getppid()
    for _ in range(6):
        if cur <= 1:
            break
        try:
            out = subprocess.check_output(
                ["ps", "-o", "ppid=,comm=", "-p", str(cur)],
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).decode("utf-8", errors="ignore").strip()
            parts = out.split(None, 1)
            if len(parts) == 2:
                ppid = int(parts[0])
                comm = parts[1]
                bname = classify_browser_name(comm)
                if bname != "unknown":
                    return {"pid": int(cur), "browser": bname}
                cur = ppid
            else:
                break
        except Exception:
            break
    return {"pid": int(os.getppid()), "browser": "unknown"}


def watchdog_token_path(browser_pid):
    """Per-session watchdog token so concurrent browsers don't disarm each other."""
    path = os.path.join(get_vault_dir(), f".watchdog.{int(browser_pid)}.token")
    assert_not_symlink(path)
    return path


def disarm_watchdog(browser_pid=None):
    """Remove the watchdog token for ``browser_pid`` (default: own detected parent).

    Only the target session's file is touched; tokens belonging to other live
    browsers stay in place so their watchdogs keep guarding them.
    """
    if browser_pid is None:
        browser_pid = detect_browser_parent().get("pid")
    try:
        pid = int(browser_pid)
    except (TypeError, ValueError):
        return
    if pid <= 1:
        return
    token_path = watchdog_token_path(pid)
    if os.path.exists(token_path) and not os.path.islink(token_path):
        try:
            os.remove(token_path)
        except OSError:
            pass


def arm_watchdog(profile_override=None, browser_override=None,
                 profile_match=None, wipe_cookies=True, wipe_history=True):
    """Arm a per-session watchdog that marks state closed on browser exit.

    Without ``profile_override`` the spawned watchdog only waits for the
    browser process to die and marks ``.state`` closed; no browser profile
    SQLite file is ever touched. Supplying ``profile_override`` (plus an
    explicit ``browser_override``) opts in to the historic cookie/history
    scrub, scoped to that single profile directory. ``profile_match`` picks
    one subdir when the override points at a multi-profile root.
    """
    info = detect_browser_parent()
    pid = info["pid"]
    browser = browser_override or info["browser"]
    if pid <= 1 or not os.path.exists(WATCHDOG_PY) or os.path.islink(WATCHDOG_PY):
        return {"ok": False, "pid": pid, "browser": browser}

    token = secrets.token_hex(16)
    token_path = watchdog_token_path(pid)
    fd = open_secure(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token)
        f.flush()
    if sys.platform != "win32":
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass

    cmd = [
        sys.executable,
        WATCHDOG_PY,
        "--pid",
        str(pid),
        "--browser",
        browser,
        "--token",
        token,
        "--token-path",
        token_path,
    ]
    # Wipe arguments are only passed when the caller explicitly opted in with
    # a profile directory. Plain arming becomes a pure "wait + mark closed"
    # operation so browser cookies / history are never auto-wiped on quit.
    if profile_override:
        cmd += ["--profile-root", profile_override]
        if profile_match:
            cmd += ["--profile-match", profile_match]
        cmd += [
            "--wipe-cookies", "1" if wipe_cookies else "0",
            "--wipe-history", "1" if wipe_history else "0",
        ]
    popen_kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        DETACHED_PROCESS = 0x00000008
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        CREATE_NO_WINDOW = 0x08000000
        popen_kwargs["creationflags"] = (
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        )
    else:
        popen_kwargs["start_new_session"] = True

    subprocess.Popen(cmd, **popen_kwargs)
    return {"ok": True, "pid": pid, "browser": browser}


def run_touchid(args, stdin_text=None, stdin_bytes=None, timeout=60):
    if sys.platform != "darwin" or not os.path.exists(TOUCHID_BIN) or os.path.islink(TOUCHID_BIN):
        return {"ok": False, "available": False, "enrolled": False, "error": "Biometrics not supported"}
    try:
        raw_in = stdin_bytes if stdin_bytes is not None else (stdin_text.encode("utf-8") if stdin_text is not None else None)
        proc = subprocess.run(
            [TOUCHID_BIN] + list(args),
            input=raw_in,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        if out:
            for line in reversed(out.splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        return json.loads(line)
                    except json.JSONDecodeError:
                        continue
            err_tail = proc.stderr.decode("utf-8", errors="replace").strip()
            return {"ok": False, "error": f"Invalid helper output: {out[:200]} {err_tail[:200]}".strip()}
        return {"ok": False, "error": proc.stderr.decode("utf-8", errors="replace").strip() or "Touch ID error"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def clear_biometrics_silent():
    if sys.platform == "darwin" and os.path.exists(TOUCHID_BIN) and not os.path.islink(TOUCHID_BIN):
        try:
            subprocess.run([TOUCHID_BIN, "clear"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            pass


def setup_binary_stdio():
    if sys.platform == "win32":
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)


def assert_not_symlink(path):
    if os.path.islink(path):
        raise ValueError(f"Refusing to operate on symlink: {path}")


def get_vault_dir():
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        vault_dir = os.path.join(base, "NullVault")
    else:
        vault_dir = os.path.join(os.path.expanduser("~"), ".nullvault")
    assert_not_symlink(vault_dir)
    os.makedirs(vault_dir, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(vault_dir, 0o700)
        except OSError:
            pass
    return vault_dir


def get_vault_path():
    path = os.path.join(get_vault_dir(), "vault.bin")
    assert_not_symlink(path)
    return path


def get_state_path():
    path = os.path.join(get_vault_dir(), ".state")
    assert_not_symlink(path)
    return path


def get_device_key_path():
    path = os.path.join(get_vault_dir(), ".device_key")
    assert_not_symlink(path)
    return path


def get_device_key_staged_path():
    path = os.path.join(get_vault_dir(), ".device_key.staged")
    assert_not_symlink(path)
    return path


def shred_and_remove(path):
    if os.path.exists(path) and not os.path.islink(path):
        shred_file_in_place(path)
        try:
            os.remove(path)
        except OSError:
            pass


class MalformedDeviceKey(Exception):
    """.device_key exists on disk but its JSON is unreadable or missing fields."""


def read_device_key_blob():
    path = get_device_key_path()
    if not os.path.exists(path):
        return None
    fd = open_secure(path, os.O_RDONLY)
    with os.fdopen(fd, "rb") as f:
        raw = f.read(8192)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise MalformedDeviceKey(str(exc))
    if not (isinstance(parsed, dict) and parsed.get("seKeyB64") and parsed.get("peerPubB64")):
        raise MalformedDeviceKey("Missing seKeyB64 / peerPubB64")
    return raw


def device_key_exists():
    try:
        return read_device_key_blob() is not None
    except MalformedDeviceKey:
        return False
    except Exception:
        return False


def compute_revision(path):
    """Return lowercase hex SHA256 of the full 2 MiB container, or ``None`` if absent.

    Wrong-size files raise ``ValueError``; IO errors propagate as ``OSError``.
    The caller (``ping`` / ``read_chunk`` / ``write_commit``) translates
    exceptions into ``{ok:false,error}`` responses.
    """
    if not os.path.exists(path):
        return None
    if os.path.islink(path):
        raise ValueError(f"Refusing to hash symlink: {path}")
    size = os.path.getsize(path)
    if size != CONTAINER_SIZE:
        raise ValueError(f"Invalid container size: {size} != {CONTAINER_SIZE}")
    h = hashlib.sha256()
    fd = open_secure(path, os.O_RDONLY)
    with os.fdopen(fd, "rb") as f:
        while True:
            chunk = f.read(MAX_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def open_secure(path, flags, mode=0o600):
    assert_not_symlink(path)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags, mode)
    return fd


def shred_file_in_place(path):
    """Overwrite existing regular file in-place with 3 passes (random, zeros, random) + fsync."""
    if not os.path.exists(path) or os.path.islink(path):
        return
    try:
        size = os.path.getsize(path)
        if size <= 0:
            return
        fd = open_secure(path, os.O_RDWR)
        with os.fdopen(fd, "r+b") as f:
            for pattern in ("rand", "zero", "rand"):
                f.seek(0)
                if pattern == "zero":
                    f.write(b"\x00" * size)
                else:
                    f.write(os.urandom(size))
                f.flush()
                os.fsync(f.fileno())
    except OSError:
        pass


def read_message():
    raw_len = sys.stdin.buffer.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("=I", raw_len)[0]
    if msg_len > 4 * 1024 * 1024:
        raise ValueError("Message too large")
    data = sys.stdin.buffer.read(msg_len)
    if len(data) < msg_len:
        return None
    return json.loads(data.decode("utf-8"))


def send_message(obj):
    encoded = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("=I", len(encoded)))
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def _require_txid(req):
    txid = req.get("transactionId")
    if not txid:
        return None, {"ok": False, "error": "legacy client; upgrade required"}
    if not txn.is_valid_txid(txid):
        return None, {"ok": False, "error": "Invalid transactionId"}
    return txid, None


def _revision_response(vault_path):
    try:
        return compute_revision(vault_path), None
    except Exception as exc:
        return None, {"ok": False, "error": f"Vault unreadable: {exc}"}


def handle_request(req):
    cmd = req.get("cmd")
    vault_path = get_vault_path()
    vault_dir = os.path.dirname(vault_path)
    state_path = get_state_path()
    device_key_path = get_device_key_path()
    device_key_staged = get_device_key_staged_path()

    # Reap dead-owner transaction records on every request so stale temp files
    # never pile up. Only txns whose owning PID is gone AND older than 1h go.
    try:
        txn.reap_stale_txns(vault_dir, shred_file_in_place)
    except Exception:
        pass

    if cmd == "ping":
        # Observational: never delete staged uploads or device keys here.
        rev, err = _revision_response(vault_path)
        if err:
            return err
        return {
            "ok": True,
            "storageProtocol": STORAGE_PROTOCOL,
            "vaultPath": vault_path,
            "platform": platform.system(),
            "exists": rev is not None,
            "revision": rev,
            "containerSize": CONTAINER_SIZE,
            "chunkSize": MAX_CHUNK_BYTES,
        }

    if cmd == "get_state":
        if not os.path.exists(state_path):
            return {"ok": True, "state": None}
        fd = open_secure(state_path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            raw = f.read(4096)
        try:
            return {"ok": True, "state": json.loads(raw.decode("utf-8"))}
        except Exception:
            return {"ok": True, "state": None}

    if cmd == "set_state":
        st = req.get("state")
        if not isinstance(st, dict):
            return {"ok": False, "error": "Invalid state"}
        encoded = json.dumps(st, separators=(",", ":")).encode("utf-8")
        if len(encoded) > 4096:
            return {"ok": False, "error": "State too large"}
        st_tmp = state_path + ".tmp"
        assert_not_symlink(st_tmp)
        fd = open_secure(st_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        if sys.platform != "win32":
            try:
                os.chmod(st_tmp, 0o600)
            except OSError:
                pass
        os.replace(st_tmp, state_path)
        return {"ok": True}

    if cmd == "read_chunk":
        rev, err = _revision_response(vault_path)
        if err:
            return err
        if rev is None:
            return {"ok": True, "exists": False, "data": None, "revision": None}
        offset = int(req.get("offset", 0))
        length = min(int(req.get("length", MAX_CHUNK_BYTES)), MAX_CHUNK_BYTES)
        if offset < 0 or offset >= CONTAINER_SIZE or length <= 0:
            return {"ok": False, "error": "Invalid chunk range"}
        fd = open_secure(vault_path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            f.seek(offset)
            chunk = f.read(length)
        return {
            "ok": True,
            "exists": True,
            "offset": offset,
            "totalSize": CONTAINER_SIZE,
            "data": base64.b64encode(chunk).decode("ascii"),
            "revision": rev,
        }

    if cmd == "write_chunk":
        txid, err = _require_txid(req)
        if err:
            return err
        offset = int(req.get("offset", 0))
        b64 = req.get("data")
        if not b64:
            return {"ok": False, "error": "Missing chunk data"}
        raw = base64.b64decode(b64)
        if offset < 0 or offset + len(raw) > CONTAINER_SIZE:
            return {"ok": False, "error": "Chunk exceeds container size"}
        tx_part = txn.txn_vault_part(vault_dir, txid)
        if offset == 0:
            fd = open_secure(tx_part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
            txn.write_txn_state(vault_dir, txid, {
                "pid": os.getpid(),
                "started_at": int(time.time()),
                "last_chunk_at": int(time.time()),
            })
        else:
            if not os.path.exists(tx_part):
                return {"ok": False, "error": "Missing initial chunk for transaction"}
            fd = open_secure(tx_part, os.O_RDWR)
            with os.fdopen(fd, "r+b") as f:
                f.seek(offset)
                f.write(raw)
            txn.touch_txn_state(vault_dir, txid)
        return {"ok": True, "written": len(raw), "transactionId": txid}

    if cmd == "write_commit":
        txid, err = _require_txid(req)
        if err:
            return err
        tx_part = txn.txn_vault_part(vault_dir, txid)
        tx_dk_staged = txn.txn_device_key_staged(vault_dir, txid)
        expected_revision = req.get("expectedRevision", "__missing__")
        device_key_action = req.get("deviceKeyAction")

        if not os.path.exists(tx_part):
            return {"ok": False, "error": "No staged container for transaction"}
        staged_size = os.path.getsize(tx_part)
        if staged_size != CONTAINER_SIZE:
            txn.remove_txn_artifacts(vault_dir, txid, shred_file_in_place)
            return {
                "ok": False,
                "error": f"Invalid container size: {staged_size} != {CONTAINER_SIZE}",
            }

        if device_key_action == "commit":
            if not os.path.exists(tx_dk_staged) or os.path.islink(tx_dk_staged):
                txn.remove_txn_artifacts(vault_dir, txid, shred_file_in_place)
                return {"ok": False, "error": "Staged device key not found."}

        with txn.locked_vault_dir(vault_dir):
            # Re-read inside the lock so a concurrent commit that landed first
            # is caught by the expectedRevision check instead of overwritten.
            try:
                current_rev = compute_revision(vault_path)
            except Exception as exc:
                txn.remove_txn_artifacts(vault_dir, txid, shred_file_in_place)
                return {"ok": False, "error": f"Vault unreadable: {exc}"}
            if expected_revision != "__missing__" and expected_revision != current_rev:
                txn.remove_txn_artifacts(vault_dir, txid, shred_file_in_place)
                return {
                    "ok": False,
                    "error": "Stale revision",
                    "revision": current_rev,
                }

            if req.get("shredFirst") and os.path.exists(vault_path):
                shred_file_in_place(vault_path)
                clear_biometrics_silent()
                disarm_watchdog()

            fd = open_secure(tx_part, os.O_RDWR)
            with os.fdopen(fd, "r+b") as f:
                f.flush()
                os.fsync(f.fileno())
            if sys.platform != "win32":
                try:
                    os.chmod(tx_part, 0o600)
                except OSError:
                    pass

            if device_key_action == "commit":
                dk_fd = open_secure(tx_dk_staged, os.O_RDWR)
                with os.fdopen(dk_fd, "r+b") as f:
                    f.flush()
                    os.fsync(f.fileno())
                if sys.platform != "win32":
                    try:
                        os.chmod(tx_dk_staged, 0o600)
                    except OSError:
                        pass
                os.replace(tx_dk_staged, device_key_path)

            os.replace(tx_part, vault_path)

            if device_key_action == "clear":
                shred_and_remove(device_key_path)
                shred_and_remove(device_key_staged)
                shred_and_remove(tx_dk_staged)

            # Drop txn record (artifacts already consumed by os.replace).
            try:
                os.remove(txn.txn_state_path(vault_dir, txid))
            except OSError:
                pass

            try:
                new_rev = compute_revision(vault_path)
            except Exception:
                new_rev = None

        return {
            "ok": True,
            "vaultPath": vault_path,
            "revision": new_rev,
            "transactionId": txid,
        }

    if cmd == "write_abort":
        txid, err = _require_txid(req)
        if err:
            return err
        txn.remove_txn_artifacts(vault_dir, txid, shred_file_in_place)
        return {"ok": True, "transactionId": txid}

    if cmd == "shred_delete":
        with txn.locked_vault_dir(vault_dir):
            try:
                current_rev = compute_revision(vault_path)
            except Exception:
                current_rev = None
            expected = req.get("expectedRevision", "__missing__")
            if expected != "__missing__" and expected != current_rev:
                return {
                    "ok": False,
                    "error": "Stale revision",
                    "revision": current_rev,
                }
            clear_biometrics_silent()
            disarm_watchdog()
            paths = [
                vault_path,
                state_path,
                state_path + ".tmp",
                device_key_path,
                device_key_staged,
            ]
            for p in paths:
                shred_and_remove(p)
            # Sweep any lingering transaction-scoped temp files from prior
            # concurrent writers so panic really leaves nothing behind.
            try:
                for name in os.listdir(vault_dir):
                    full = os.path.join(vault_dir, name)
                    if os.path.islink(full):
                        continue
                    if name.startswith("vault.bin.tx-") and name.endswith(".part"):
                        shred_and_remove(full)
                    elif name.startswith(".device_key.tx-") and name.endswith(".staged"):
                        shred_and_remove(full)
                    elif name.startswith(".watchdog.") and name.endswith(".token"):
                        try:
                            os.remove(full)
                        except OSError:
                            pass
                txn_dir = os.path.join(vault_dir, txn.TXN_DIR_NAME)
                if os.path.isdir(txn_dir) and not os.path.islink(txn_dir):
                    for name in os.listdir(txn_dir):
                        try:
                            os.remove(os.path.join(txn_dir, name))
                        except OSError:
                            pass
            except OSError:
                pass
        return {"ok": True, "revision": None}

    if cmd == "browser_info":
        info = detect_browser_parent()
        return {"ok": True, **info}

    if cmd == "arm_watchdog":
        return arm_watchdog(
            profile_override=req.get("profileOverride"),
            browser_override=req.get("browserOverride"),
            profile_match=req.get("profileMatch"),
            wipe_cookies=bool(req.get("wipeCookies", True)),
            wipe_history=bool(req.get("wipeHistory", True)),
        )

    if cmd == "disarm_watchdog":
        disarm_watchdog(req.get("browserPid"))
        return {"ok": True}

    if cmd == "bio_status":
        res = run_touchid(["check"], timeout=10)
        return {
            "ok": True,
            "available": bool(res.get("available")),
            "enrolled": bool(res.get("enrolled")),
            "label": res.get("label") or "Touch ID",
        }

    if cmd == "bio_enroll":
        secret = req.get("secret")
        if not secret or not isinstance(secret, str):
            return {"ok": False, "error": "Invalid password"}
        return run_touchid(["enroll"], stdin_text=secret, timeout=60)

    if cmd == "bio_unlock":
        return run_touchid(["unlock"], timeout=60)

    if cmd == "bio_clear":
        clear_biometrics_silent()
        return {"ok": True}

    if cmd == "bio_se_unlock":
        try:
            raw_blob = read_device_key_blob()
        except MalformedDeviceKey as exc:
            return {"ok": False, "error": f"Malformed device key: {exc}"}
        if not raw_blob:
            return {"ok": False, "error": "Device key not found."}
        return run_touchid(["bio-se-unlock"], stdin_bytes=raw_blob, timeout=90)

    if cmd == "se_status":
        # Surface a malformed on-disk .device_key as an explicit error so the
        # UI can prompt the user to re-bind instead of silently claiming the
        # feature is disabled (which would hide a corrupted blob).
        try:
            exists = read_device_key_blob() is not None
        except MalformedDeviceKey as exc:
            return {"ok": False, "error": f"Malformed device key: {exc}"}
        except OSError as exc:
            return {"ok": False, "error": f"Device key unreadable: {exc}"}
        if sys.platform != "darwin" or not os.path.exists(TOUCHID_BIN) or os.path.islink(TOUCHID_BIN):
            return {"ok": True, "available": False, "enabled": exists}
        res = run_touchid(["se-check"], timeout=10)
        return {
            "ok": True,
            "available": bool(res.get("ok") and res.get("available")),
            "enabled": exists,
        }

    if cmd == "se_prepare":
        txid, err = _require_txid(req)
        if err:
            return err
        res = run_touchid(["se-create"], timeout=90)
        if not res.get("ok") or not res.get("secret") or not isinstance(res.get("blob"), dict):
            return {
                "ok": False,
                "cancelled": bool(res.get("cancelled")),
                "error": res.get("error") or "Could not create Secure Enclave key.",
                "transactionId": txid,
            }
        tx_dk_staged = txn.txn_device_key_staged(vault_dir, txid)
        blob_bytes = json.dumps(res["blob"], separators=(",", ":")).encode("utf-8")
        fd = open_secure(tx_dk_staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob_bytes)
            f.flush()
            os.fsync(f.fileno())
        if sys.platform != "win32":
            try:
                os.chmod(tx_dk_staged, 0o600)
            except OSError:
                pass
        rec = txn.load_txn_state(vault_dir, txid) or {
            "pid": os.getpid(),
            "started_at": int(time.time()),
        }
        rec["device_key_action"] = "prepared"
        rec["last_chunk_at"] = int(time.time())
        txn.write_txn_state(vault_dir, txid, rec)
        return {"ok": True, "secret": res["secret"], "transactionId": txid}

    if cmd == "se_abort":
        txid, err = _require_txid(req)
        if err:
            return err
        tx_dk_staged = txn.txn_device_key_staged(vault_dir, txid)
        shred_and_remove(tx_dk_staged)
        try:
            os.remove(txn.txn_state_path(vault_dir, txid))
        except OSError:
            pass
        return {"ok": True, "transactionId": txid}

    if cmd == "se_derive":
        try:
            raw_blob = read_device_key_blob()
        except MalformedDeviceKey as exc:
            return {"ok": False, "error": f"Malformed device key: {exc}"}
        if not raw_blob:
            return {"ok": False, "error": "Device key not found."}
        return run_touchid(["se-derive"], stdin_bytes=raw_blob, timeout=90)

    if cmd == "se_clear":
        shred_and_remove(device_key_path)
        shred_and_remove(device_key_staged)
        return {"ok": True}

    if cmd == "scan_qr":
        b64 = req.get("imageB64")
        if not b64 or not isinstance(b64, str):
            return {"ok": False, "codes": [], "error": "Missing image data"}
        try:
            img_bytes = base64.b64decode(b64)
        except Exception:
            return {"ok": False, "codes": [], "error": "Invalid image format"}
        if len(img_bytes) > 750000:
            return {"ok": False, "codes": [], "error": "Image too large"}
        return run_touchid(["scan-qr"], stdin_bytes=img_bytes, timeout=10)

    return {"ok": False, "error": f"Unknown command: {cmd}"}


def main():
    setup_binary_stdio()
    while True:
        try:
            req = read_message()
            if req is None:
                break
            res = handle_request(req)
            send_message(res)
        except Exception as exc:
            try:
                send_message({"ok": False, "error": str(exc)})
            except Exception:
                break


if __name__ == "__main__":
    main()
