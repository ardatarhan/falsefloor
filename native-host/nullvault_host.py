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
import json
import os
import platform
import secrets
import struct
import subprocess
import sys

CONTAINER_SIZE = 2097152  # 2 MB fixed size (1 MB Slot A + 1 MB Slot B)
MAX_CHUNK_BYTES = 262144  # 256 KB raw -> ~349 KB base64 (well under 1 MB native limit)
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


def get_watchdog_token_path():
    path = os.path.join(get_vault_dir(), ".watchdog.token")
    assert_not_symlink(path)
    return path


def disarm_watchdog():
    token_path = get_watchdog_token_path()
    if os.path.exists(token_path) and not os.path.islink(token_path):
        try:
            os.remove(token_path)
        except OSError:
            pass


def arm_watchdog(wipe_cookies=True, wipe_history=True):
    info = detect_browser_parent()
    pid = info["pid"]
    browser = info["browser"]
    if pid <= 1 or not os.path.exists(WATCHDOG_PY) or os.path.islink(WATCHDOG_PY):
        return {"ok": False, "pid": pid, "browser": browser}

    token = secrets.token_hex(16)
    token_path = get_watchdog_token_path()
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
        "--wipe-cookies",
        "1" if wipe_cookies else "0",
        "--wipe-history",
        "1" if wipe_history else "0",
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


def read_device_key_blob():
    path = get_device_key_path()
    if not os.path.exists(path):
        return None
    fd = open_secure(path, os.O_RDONLY)
    with os.fdopen(fd, "rb") as f:
        raw = f.read(8192)
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict) and parsed.get("seKeyB64") and parsed.get("peerPubB64"):
            return raw
    except Exception:
        pass
    return None


def device_key_exists():
    try:
        return read_device_key_blob() is not None
    except Exception:
        return False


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


def handle_request(req):
    cmd = req.get("cmd")
    vault_path = get_vault_path()
    tmp_path = vault_path + ".part"
    state_path = get_state_path()
    device_key_path = get_device_key_path()
    device_key_staged = get_device_key_staged_path()
    assert_not_symlink(tmp_path)

    if cmd == "ping":
        # Clean up any stale interrupted partial write or staged device key
        if os.path.exists(tmp_path) and not os.path.islink(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        shred_and_remove(device_key_staged)
        valid_exists = (
            os.path.exists(vault_path)
            and not os.path.islink(vault_path)
            and os.path.getsize(vault_path) == CONTAINER_SIZE
        )
        return {
            "ok": True,
            "vaultPath": vault_path,
            "platform": platform.system(),
            "exists": valid_exists,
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
        if not os.path.exists(vault_path) or os.path.getsize(vault_path) != CONTAINER_SIZE:
            return {"ok": True, "exists": False, "data": None}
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
        }

    if cmd == "write_chunk":
        offset = int(req.get("offset", 0))
        b64 = req.get("data")
        if not b64:
            return {"ok": False, "error": "Missing chunk data"}
        raw = base64.b64decode(b64)
        if offset < 0 or offset + len(raw) > CONTAINER_SIZE:
            return {"ok": False, "error": "Chunk exceeds container size"}
        if offset == 0:
            fd = open_secure(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
        else:
            if not os.path.exists(tmp_path):
                return {"ok": False, "error": "Missing initial chunk"}
            fd = open_secure(tmp_path, os.O_RDWR)
            with os.fdopen(fd, "r+b") as f:
                f.seek(offset)
                f.write(raw)
        return {"ok": True, "written": len(raw)}

    if cmd == "write_commit":
        if not os.path.exists(tmp_path):
            return {"ok": False, "error": "No staged container to commit"}
        staged_size = os.path.getsize(tmp_path)
        if staged_size != CONTAINER_SIZE:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            return {
                "ok": False,
                "error": f"Invalid container size: {staged_size} != {CONTAINER_SIZE}",
            }

        device_key_action = req.get("deviceKeyAction")
        if device_key_action == "commit":
            if not os.path.exists(device_key_staged) or os.path.islink(device_key_staged):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                return {"ok": False, "error": "Staged device key not found."}

        if req.get("shredFirst") and os.path.exists(vault_path):
            shred_file_in_place(vault_path)
            # Always revoke Touch ID credential and disarm watchdog on panic / self-destruct
            clear_biometrics_silent()
            disarm_watchdog()

        fd = open_secure(tmp_path, os.O_RDWR)
        with os.fdopen(fd, "r+b") as f:
            f.flush()
            os.fsync(f.fileno())
        if sys.platform != "win32":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass

        if device_key_action == "commit":
            dk_fd = open_secure(device_key_staged, os.O_RDWR)
            with os.fdopen(dk_fd, "r+b") as f:
                f.flush()
                os.fsync(f.fileno())
            if sys.platform != "win32":
                try:
                    os.chmod(device_key_staged, 0o600)
                except OSError:
                    pass
            os.replace(device_key_staged, device_key_path)

        os.replace(tmp_path, vault_path)

        if device_key_action == "clear":
            shred_and_remove(device_key_path)
            shred_and_remove(device_key_staged)

        return {"ok": True, "vaultPath": vault_path}

    if cmd == "shred_delete":
        clear_biometrics_silent()
        disarm_watchdog()
        for p in (
            vault_path,
            tmp_path,
            state_path,
            state_path + ".tmp",
            device_key_path,
            device_key_staged,
        ):
            shred_and_remove(p)
        return {"ok": True}

    if cmd == "browser_info":
        info = detect_browser_parent()
        return {"ok": True, **info}

    if cmd == "arm_watchdog":
        return arm_watchdog(
            wipe_cookies=bool(req.get("wipeCookies", True)),
            wipe_history=bool(req.get("wipeHistory", True)),
        )

    if cmd == "disarm_watchdog":
        disarm_watchdog()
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
        raw_blob = read_device_key_blob()
        if not raw_blob:
            return {"ok": False, "error": "Device key not found."}
        return run_touchid(["bio-se-unlock"], stdin_bytes=raw_blob, timeout=90)

    if cmd == "se_status":
        if sys.platform != "darwin" or not os.path.exists(TOUCHID_BIN) or os.path.islink(TOUCHID_BIN):
            return {"ok": True, "available": False, "enabled": device_key_exists()}
        res = run_touchid(["se-check"], timeout=10)
        return {
            "ok": True,
            "available": bool(res.get("ok") and res.get("available")),
            "enabled": device_key_exists(),
        }

    if cmd == "se_prepare":
        res = run_touchid(["se-create"], timeout=90)
        if not res.get("ok") or not res.get("secret") or not isinstance(res.get("blob"), dict):
            return {
                "ok": False,
                "cancelled": bool(res.get("cancelled")),
                "error": res.get("error") or "Could not create Secure Enclave key.",
            }
        blob_bytes = json.dumps(res["blob"], separators=(",", ":")).encode("utf-8")
        fd = open_secure(device_key_staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob_bytes)
            f.flush()
            os.fsync(f.fileno())
        if sys.platform != "win32":
            try:
                os.chmod(device_key_staged, 0o600)
            except OSError:
                pass
        return {"ok": True, "secret": res["secret"]}

    if cmd == "se_abort":
        shred_and_remove(device_key_staged)
        return {"ok": True}

    if cmd == "se_derive":
        raw_blob = read_device_key_blob()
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
