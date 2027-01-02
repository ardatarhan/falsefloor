#!/usr/bin/env python3
"""
Falsefloor Cross-Platform Native Messaging Host (Windows / macOS / Linux)
Stores a 2–64 MiB encrypted container directly on disk, shared between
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

import nullvault_backups as backups  # noqa: E402
import nullvault_clipboard as clipboard  # noqa: E402
import nullvault_external as external  # noqa: E402
import nullvault_platform as platform_ops  # noqa: E402
import nullvault_txn as txn  # noqa: E402
from nullvault_txn import CONTAINER_SIZES, MAX_CHUNK_BYTES, open_secure  # noqa: E402

CONTAINER_SIZE = CONTAINER_SIZES[0]
STORAGE_PROTOCOL = 2
BACKUP_FIELDS = {
    "backup_create": {"cmd", "kind", "expectedRevision"},
    "backup_list": {"cmd"},
    "backup_read": {"cmd", "id", "offset", "length"},
    "backup_policy": {"cmd", "purgeOnPanic"},
    "backup_purge": {"cmd"},
}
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


def arm_watchdog():
    """Native messages may only arm a preserve-only watchdog."""
    info = detect_browser_parent()
    pid = info["pid"]
    browser = info["browser"]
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


def clear_biometrics_silent(vault_dir=None):
    if sys.platform == "darwin":
        if os.path.exists(TOUCHID_BIN) and not os.path.islink(TOUCHID_BIN):
            try:
                subprocess.run([TOUCHID_BIN, "clear"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            except Exception:
                pass
        return
    try:
        platform_ops.bio_clear(vault_dir=vault_dir or platform_ops.default_vault_dir())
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


def get_vault_dir(create=True):
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        vault_dir = os.path.join(base, "NullVault")
    else:
        vault_dir = os.path.join(os.path.expanduser("~"), ".nullvault")
    assert_not_symlink(vault_dir)
    if not create:
        return vault_dir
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


def read_device_key_blob(path=None):
    try:
        fd = open_secure(path or get_device_key_path(), os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        raw = f.read(8193)
    if len(raw) > 8192:
        raise MalformedDeviceKey("Oversized device key")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise MalformedDeviceKey(str(exc))
    try:
        platform_ops.validate_device_blob(parsed)
    except ValueError as exc:
        raise MalformedDeviceKey(str(exc)) from exc
    return raw


def _cleanup_device_key_blob(raw):
    """Remove external TPM key state tied to a device-key blob (no-op elsewhere)."""
    if not raw:
        return
    try:
        platform_ops.device_key_cleanup(raw)
    except Exception:
        pass


def _cleanup_device_key_path(path):
    if not path or not os.path.isfile(path) or os.path.islink(path):
        return
    try:
        raw = read_device_key_blob(path)
    except (MalformedDeviceKey, OSError, ValueError):
        return
    _cleanup_device_key_blob(raw)


def compute_revision(path):
    try:
        return txn.read_container(path)[0]
    except FileNotFoundError:
        return None


def shred_file_in_place(path):
    """Overwrite existing regular file in-place with 3 passes (random, zeros, random) + fsync."""
    if not os.path.exists(path) or os.path.islink(path):
        return
    try:
        size = os.path.getsize(path)
        if size <= 0 or os.stat(path).st_nlink != 1:
            return
        fd = open_secure(path, os.O_RDWR)
        with os.fdopen(fd, "r+b") as f:
            for pattern in ("rand", "zero", "rand"):
                f.seek(0)
                for offset in range(0, size, MAX_CHUNK_BYTES):
                    length = min(MAX_CHUNK_BYTES, size - offset)
                    f.write(bytes(length) if pattern == "zero" else os.urandom(length))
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


def _key_digest(path):
    blob = read_device_key_blob(path)
    return hashlib.sha256(blob).hexdigest() if blob else None


def _remove_txn_artifacts(vault_dir, txid):
    """Remove transaction artifacts, deleting any persisted Windows TPM key first."""
    try:
        staged = txn.txn_device_key_staged(vault_dir, txid)
    except (ValueError, OSError):
        staged = None
    _cleanup_device_key_path(staged)
    txn.remove_txn_artifacts(vault_dir, txid, shred_file_in_place)


def _finish_pending(vault_dir, vault_path):
    """The atomic vault rename decides which key must be active after a crash."""
    journal = os.path.join(vault_dir, ".pending")
    try:
        fd = open_secure(journal, os.O_RDONLY)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as f:
        record = json.load(f)
    txid = record["txid"]
    action = record["action"]
    if (not txn.is_valid_txid(txid) or action not in (None, "commit", "clear")
            or not record["after"] or record["after"] == record["before"]):
        raise ValueError("Invalid pending vault operation")
    current = compute_revision(vault_path)
    retired = os.path.join(vault_dir, ".retired")
    assert_not_symlink(retired)
    if current == record["after"]:
        txn.sync_dir(vault_dir)
        key = get_device_key_path()
        if action == "commit":
            staged = txn.txn_device_key_staged(vault_dir, txid)
            digest = record["key_digest"]
            if digest and _key_digest(staged) == digest:
                replaced = None
                if os.path.isfile(key) and not os.path.islink(key):
                    try:
                        replaced = read_device_key_blob(key)
                    except MalformedDeviceKey:
                        replaced = None
                os.replace(staged, key)
                _cleanup_device_key_blob(replaced)
            elif not digest or _key_digest(key) != digest:
                raise ValueError("Cannot recover matching device key")
        elif action == "clear":
            _cleanup_device_key_path(key)
            shred_and_remove(key)
            if os.path.lexists(key):
                raise OSError("Could not clear device key")
        if record.get("panic"):
            shred_and_remove(retired)
            clear_biometrics_silent(vault_dir)
            disarm_watchdog()
            try:
                clipboard.clear_armed_clipboard(vault_dir, force=True)
            except (OSError, ValueError, clipboard.ClipboardError):
                pass
            # A replay must honor the policy captured before the vault rename.
            purge = record.get("purge")
            if purge is None:
                purge = backups.purge_on_panic(vault_dir)
            if purge:
                backups.purge(vault_dir, shred_file_in_place)
    elif current == record["before"]:
        # Rename did not land. Never shred this extra link to the live vault.
        if record.get("panic") and os.path.lexists(retired):
            os.unlink(retired)
    else:
        raise ValueError("Vault changed during pending key operation")
    txn.sync_dir(vault_dir)
    os.unlink(journal)
    txn.sync_dir(vault_dir)


def handle_request(req):
    cmd = req.get("cmd")
    if cmd == "ping":
        vault_path = os.path.join(get_vault_dir(create=False), "vault.bin")
        # Observational: never delete staged uploads or device keys here.
        try:
            rev, size, _ = txn.read_container(vault_path)
        except FileNotFoundError:
            rev, size = None, CONTAINER_SIZE
        except (ValueError, OSError) as exc:
            return {"ok": False, "error": f"Vault unreadable: {exc}"}
        return {
            "ok": True,
            "storageProtocol": STORAGE_PROTOCOL,
            "vaultPath": vault_path,
            "platform": platform.system(),
            "exists": rev is not None,
            "externalBackups": True,
            "revision": rev,
            "containerSize": size,
            "maxContainerSize": max(CONTAINER_SIZES),
            "managedBackups": True,
            "chunkSize": MAX_CHUNK_BYTES,
        }

    vault_dir = get_vault_dir()
    if cmd in ("external_status", "external_choose", "external_disable"):
        if req.keys() != {"cmd"}:
            return {"ok": False, "error": "Invalid backup request"}
        try:
            # Do not keep another browser waiting on the vault lock during UI.
            selected = external.pick_folder() if cmd == "external_choose" else None
            with txn.locked_vault_dir(vault_dir):
                if selected:
                    external.choose(vault_dir, selected)
                elif cmd == "external_disable":
                    external.disable(vault_dir)
                return external.status(vault_dir)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return {**external.status(vault_dir), "warning": external.WARNING}

    with txn.locked_vault_dir(vault_dir):
        vault_path = get_vault_path()
        _finish_pending(vault_dir, vault_path)
        return _handle_locked(req, vault_dir, vault_path)


def _handle_locked(req, vault_dir, vault_path):
    cmd = req.get("cmd")
    state_path = get_state_path()
    device_key_path = get_device_key_path()
    device_key_staged = get_device_key_staged_path()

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

    if cmd in BACKUP_FIELDS:
        fields = BACKUP_FIELDS[cmd]
        if cmd == "backup_create" and "protectId" in req:
            fields = fields | {"protectId"}
        if req.keys() != fields:
            return {"ok": False, "error": "Invalid backup request"}

    if cmd == "backup_list":
        return {"ok": True, "items": backups.list_items(vault_dir, _key_digest(device_key_path), shred_file_in_place),
                "purgeOnPanic": backups.purge_on_panic(vault_dir)}

    if cmd == "backup_create":
        item = backups.create(vault_dir, vault_path, req.get("kind"), req.get("expectedRevision"),
                              _key_digest(device_key_path), shred_file_in_place, req.get("protectId"))
        result = {"ok": True, "item": item}
        warning = external.mirror(vault_dir, item)
        if warning:
            result["externalWarning"] = warning
        return result

    if cmd == "backup_policy":
        backups.set_policy(vault_dir, req.get("purgeOnPanic"))
        return {"ok": True, "purgeOnPanic": req["purgeOnPanic"]}

    if cmd == "backup_purge":
        backups.purge(vault_dir, shred_file_in_place)
        return {"ok": True}

    if cmd in ("read_chunk", "backup_read"):
        offset = req.get("offset", 0)
        length = req.get("length", MAX_CHUNK_BYTES)
        if (type(offset) is not int or type(length) is not int or offset < 0
                or not 0 < length <= MAX_CHUNK_BYTES or offset + length > max(CONTAINER_SIZES)):
            return {"ok": False, "error": "Invalid chunk range"}
        if cmd == "backup_read":
            rev, size, chunk = backups.read(vault_dir, req.get("id"), _key_digest(device_key_path),
                                            offset, length)
        else:
            try:
                rev, size, chunk = txn.read_container(vault_path, offset, length)
            except FileNotFoundError:
                return {"ok": True, "exists": False, "data": None, "revision": None,
                        "managedBackups": True, "externalBackups": True, "totalSize": CONTAINER_SIZE,
                        "maxContainerSize": max(CONTAINER_SIZES)}
        return {
            "ok": True,
            "exists": True,
            "offset": offset,
            "totalSize": size,
            "maxContainerSize": max(CONTAINER_SIZES),
            "managedBackups": True,
            "externalBackups": True,
            "data": base64.b64encode(chunk).decode("ascii"),
            "revision": rev,
        }

    if cmd in ("write_chunk", "write_commit"):
        size = req.get("totalSize", CONTAINER_SIZE)
        if type(size) is not int or size not in CONTAINER_SIZES:
            return {"ok": False, "error": "Invalid container size"}

    if cmd == "write_chunk":
        txid, err = _require_txid(req)
        if err:
            return err
        offset = req.get("offset")
        raw = base64.b64decode(req.get("data", ""), validate=True)
        if (type(offset) is not int or offset < 0 or not 0 < len(raw) <= MAX_CHUNK_BYTES
                or offset + len(raw) > size):
            return {"ok": False, "error": "Invalid chunk range"}
        if offset == 0:
            txn.reap_stale_txns(vault_dir, shred_file_in_place)
        tx_part = txn.txn_vault_part(vault_dir, txid)
        rec = txn.load_txn_state(vault_dir, txid) or {}
        if "written" in rec and rec.get("totalSize", CONTAINER_SIZE) != size:
            return {"ok": False, "error": "Staged container size mismatch"}
        if offset != rec.get("written", 0):
            return {"ok": False, "error": "Noncontiguous chunk"}
        flags = os.O_WRONLY | (os.O_CREAT | os.O_EXCL if offset == 0 else os.O_APPEND)
        fd = open_secure(tx_part, flags)
        with os.fdopen(fd, "wb") as f:
            stat = os.fstat(fd)
            if stat.st_size != offset or stat.st_nlink != 1:
                return {"ok": False, "error": "Staged container changed"}
            f.write(raw)
        now = int(time.time())
        rec.setdefault("started_at", now)
        rec.update(pid=os.getpid(), last_chunk_at=now, written=offset + len(raw), totalSize=size)
        txn.write_txn_state(vault_dir, txid, rec)
        return {"ok": True, "written": len(raw), "transactionId": txid}

    if cmd == "write_commit":
        txid, err = _require_txid(req)
        if err:
            return err
        tx_part = txn.txn_vault_part(vault_dir, txid)
        tx_dk_staged = txn.txn_device_key_staged(vault_dir, txid)
        if "expectedRevision" not in req:
            return {"ok": False, "error": "Missing expectedRevision"}
        current = compute_revision(vault_path)
        if current != req["expectedRevision"]:
            _remove_txn_artifacts(vault_dir, txid)
            return {"ok": False, "error": "Stale revision", "revision": current}

        rec = txn.load_txn_state(vault_dir, txid) or {}
        if rec.get("totalSize", CONTAINER_SIZE) != size or rec.get("written") != size:
            return {"ok": False, "error": "Incomplete staged container"}
        action = req.get("deviceKeyAction")
        if action == "keep":
            action = None
        digest = rec.get("key_digest")
        if action == "commit":
            if not digest or _key_digest(tx_dk_staged) != digest:
                return {"ok": False, "error": "Missing or mismatched staged device key"}
        elif action not in (None, "clear") or digest or os.path.lexists(tx_dk_staged):
            return {"ok": False, "error": "Invalid device key action for transaction"}

        with os.fdopen(open_secure(tx_part, os.O_RDWR), "r+b") as f:
            stat = os.fstat(f.fileno())
            if stat.st_nlink != 1 or stat.st_size != size:
                raise ValueError("Invalid staged container")
            os.fsync(f.fileno())
        new_rev = compute_revision(tx_part)
        panic = bool(req.get("shredFirst") and current)
        if action or panic:
            if new_rev == current:
                return {"ok": False, "error": "Key or panic operation requires a new container"}
            if panic and os.path.lexists(os.path.join(vault_dir, ".retired")):
                raise ValueError("Unresolved retired vault")
            txn.write_record(os.path.join(vault_dir, ".pending"), {
                "txid": txid, "before": current, "after": new_rev, "action": action,
                "key_digest": digest, "panic": panic,
                "purge": panic and backups.purge_on_panic(vault_dir),
            })
            txn.sync_dir(vault_dir)
            if panic:
                os.link(vault_path, os.path.join(vault_dir, ".retired"))
        os.replace(tx_part, vault_path)
        if action or panic:
            _finish_pending(vault_dir, vault_path)
        else:
            txn.sync_dir(vault_dir)
        _remove_txn_artifacts(vault_dir, txid)
        return {"ok": True, "vaultPath": vault_path, "revision": new_rev, "transactionId": txid}

    if cmd == "write_abort":
        txid, err = _require_txid(req)
        if err:
            return err
        _remove_txn_artifacts(vault_dir, txid)
        return {"ok": True, "transactionId": txid}

    if cmd == "shred_delete":
        current = compute_revision(vault_path)
        if "expectedRevision" not in req or req["expectedRevision"] != current:
            return {"ok": False, "error": "Stale revision", "revision": current}
        external.disable(vault_dir)
        backups.purge(vault_dir, shred_file_in_place, reset=True)
        shred_and_remove(vault_path)
        if os.path.lexists(vault_path):
            raise OSError("Could not remove vault")
        clear_biometrics_silent(vault_dir)
        disarm_watchdog()
        try:
            clipboard.clear_armed_clipboard(vault_dir, force=True)
        except (OSError, ValueError, clipboard.ClipboardError):
            pass
        for path in (state_path, state_path + ".tmp", device_key_path, device_key_staged):
            _cleanup_device_key_path(path)
            shred_and_remove(path)
        for name in os.listdir(txn.get_txn_dir(vault_dir)):
            if name.endswith(".json") and txn.is_valid_txid(name[:-5]):
                _remove_txn_artifacts(vault_dir, name[:-5])
        txn.sync_dir(vault_dir)
        return {"ok": True, "revision": None}

    if cmd == "browser_info":
        info = detect_browser_parent()
        return {"ok": True, **info}

    if cmd == "arm_watchdog":
        return arm_watchdog()

    if cmd == "disarm_watchdog":
        disarm_watchdog(req.get("browserPid"))
        return {"ok": True}

    if cmd == "clipboard_arm":
        if req.keys() != {"cmd", "fingerprint", "expiresAt"}:
            return {"ok": False, "error": "Invalid clipboard request"}
        fp = req.get("fingerprint")
        if not clipboard.is_valid_fingerprint(fp):
            return {"ok": False, "error": "Invalid clipboard fingerprint"}
        expires_at = req.get("expiresAt")
        now_ms = time.time() * 1000.0
        try:
            clipboard.validate_expires_at(expires_at, now=now_ms)
            clipboard.arm_clipboard(vault_dir, fp, expires_at, now=now_ms)
        except (OSError, ValueError, TypeError, clipboard.ClipboardError) as exc:
            return {"ok": False, "error": str(exc) or "Could not arm clipboard"}
        return {"ok": True}

    if cmd == "clipboard_write":
        allowed = {"cmd", "text", "fingerprint", "expiresAt"}
        if not req.keys() <= allowed or "text" not in req or "expiresAt" not in req:
            return {"ok": False, "error": "Invalid clipboard request"}
        text = req.get("text")
        if not isinstance(text, str):
            return {"ok": False, "error": "Invalid clipboard text"}
        if len(text) > clipboard.MAX_TEXT:
            return {"ok": False, "error": "Clipboard text too large"}
        now_ms = time.time() * 1000.0
        expires_at = req.get("expiresAt")
        try:
            clipboard.validate_expires_at(expires_at, now=now_ms)
            computed = clipboard.fingerprint(text)
            if "fingerprint" in req and req.get("fingerprint") != computed:
                return {"ok": False, "error": "Clipboard fingerprint mismatch"}
        except (OSError, ValueError, TypeError, clipboard.ClipboardError) as exc:
            return {"ok": False, "error": str(exc) or "Invalid clipboard request"}
        try:
            return clipboard.clipboard_write(text, vault_dir, expires_at=expires_at, now=now_ms)
        except (OSError, ValueError, TypeError, clipboard.ClipboardError) as exc:
            return {"ok": False, "error": str(exc) or "Clipboard write failed"}

    if cmd == "clipboard_clear":
        if not req.keys() <= {"cmd", "force"} or "cmd" not in req:
            return {"ok": False, "error": "Invalid clipboard request"}
        force = req.get("force", False)
        if not isinstance(force, bool):
            return {"ok": False, "error": "Invalid clipboard force flag"}
        try:
            cleared = clipboard.clear_armed_clipboard(vault_dir, force=force)
        except (OSError, ValueError, TypeError, clipboard.ClipboardError) as exc:
            return {"ok": False, "error": str(exc) or "Could not clear clipboard"}
        return {"ok": True, "cleared": bool(cleared)}

    if cmd == "bio_status":
        if sys.platform != "darwin":
            return platform_ops.bio_status(vault_dir=vault_dir)
        res = run_touchid(["check"], timeout=10)
        return {
            "ok": True,
            "available": bool(res.get("available")),
            "enrolled": bool(res.get("enrolled")),
            "label": res.get("label") or "Touch ID",
            "entryVerification": res.get("entryVerification") is True,
        }

    if cmd == "bio_verify_entry":
        if sys.platform != "darwin":
            return platform_ops.bio_verify_entry()
        res = run_touchid(["verify-entry"], timeout=60)
        verified = res.get("ok") is True and res.get("verified") is True
        return {"ok": verified, "verified": verified}

    if cmd == "bio_enroll":
        secret = req.get("secret")
        if not secret or not isinstance(secret, str):
            return {"ok": False, "error": "Invalid password"}
        if sys.platform != "darwin":
            return platform_ops.bio_enroll(secret, vault_dir=vault_dir)
        return run_touchid(["enroll"], stdin_text=secret, timeout=60)

    if cmd == "bio_unlock":
        if sys.platform != "darwin":
            return platform_ops.bio_unlock(vault_dir=vault_dir)
        return run_touchid(["unlock"], timeout=60)

    if cmd == "bio_clear":
        if sys.platform != "darwin":
            return platform_ops.bio_clear(vault_dir=vault_dir)
        clear_biometrics_silent()
        return {"ok": True}

    if cmd == "bio_se_unlock":
        try:
            raw_blob = read_device_key_blob()
        except MalformedDeviceKey as exc:
            return {"ok": False, "error": f"Malformed device key: {exc}"}
        if not raw_blob:
            return {"ok": False, "error": "Device key not found."}
        if sys.platform != "darwin":
            return platform_ops.quick_unlock_combined(raw_blob, vault_dir=vault_dir)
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
        if sys.platform != "darwin":
            status = platform_ops.device_bind_status()
            return {
                "ok": True,
                "available": bool(status.get("ok") and status.get("available")),
                "enabled": exists,
            }
        if not os.path.exists(TOUCHID_BIN) or os.path.islink(TOUCHID_BIN):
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
        if txn.load_txn_state(vault_dir, txid) is not None:
            return {"ok": False, "error": "Transaction already started"}
        if sys.platform == "darwin":
            res = run_touchid(["se-create"], timeout=90)
            secret_ok = bool(res.get("ok") and res.get("secret") and isinstance(res.get("blob"), dict))
            unavailable = "Could not create Secure Enclave key."
        else:
            res = platform_ops.device_bind_create()
            unavailable = "Could not create TPM device key."
            secret_ok = False
            if (res.get("ok") and isinstance(res.get("secret"), str) and res.get("secret")
                    and isinstance(res.get("blob"), dict)):
                try:
                    secret_ok = len(base64.b64decode(res["secret"], validate=True)) == 32
                except (ValueError, TypeError):
                    secret_ok = False
        if not secret_ok:
            return {
                "ok": False,
                "cancelled": bool(res.get("cancelled")),
                "error": res.get("error") or unavailable,
                "transactionId": txid,
            }
        tx_dk_staged = txn.txn_device_key_staged(vault_dir, txid)
        blob_bytes = json.dumps(res["blob"], separators=(",", ":")).encode("utf-8")
        fd = open_secure(tx_dk_staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob_bytes)
            f.flush()
            os.fsync(f.fileno())
        if sys.platform != "win32":
            try:
                os.chmod(tx_dk_staged, 0o600)
            except OSError:
                pass
        rec = {"pid": os.getpid(), "started_at": int(time.time())}
        rec["key_digest"] = _key_digest(tx_dk_staged)
        rec["last_chunk_at"] = int(time.time())
        txn.write_txn_state(vault_dir, txid, rec)
        return {"ok": True, "secret": res["secret"], "transactionId": txid}

    if cmd == "se_abort":
        txid, err = _require_txid(req)
        if err:
            return err
        _remove_txn_artifacts(vault_dir, txid)
        return {"ok": True, "transactionId": txid}

    if cmd == "se_derive":
        try:
            raw_blob = read_device_key_blob()
        except MalformedDeviceKey as exc:
            return {"ok": False, "error": f"Malformed device key: {exc}"}
        if not raw_blob:
            return {"ok": False, "error": "Device key not found."}
        if sys.platform != "darwin":
            return platform_ops.device_bind_derive(raw_blob)
        return run_touchid(["se-derive"], stdin_bytes=raw_blob, timeout=90)

    if cmd == "se_clear":
        return {"ok": False, "error": "Clear the device key via write_commit"}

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
