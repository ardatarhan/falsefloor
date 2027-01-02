"""Native clipboard clearing backend with arms that store only a content hash.

The arm file lives at ``<vault_dir>/.clipboard`` and contains only the SHA-256
fingerprint of the copied text plus an expiry timestamp in milliseconds. The
plaintext secret is never written to disk. Clearing only proceeds when the
current clipboard content hashes to the armed fingerprint, so unrelated
clipboard contents are left alone.

Pure Python standard library; no network access.
"""

import hashlib
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

MAX_TEXT = 20000
DEFAULT_TTL_MS = 20000
ARM_FILE_NAME = ".clipboard"
FINGERPRINT_RE = re.compile(r"^[a-f0-9]{64}$")
COMMAND_TIMEOUT = 5


class ClipboardError(Exception):
    """Clipboard backend unavailable or command failed."""


def fingerprint(text):
    """Return the lowercase SHA-256 hex digest of ``text`` (UTF-8)."""
    if not isinstance(text, str):
        raise TypeError("Clipboard text must be a string")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_valid_fingerprint(value):
    return isinstance(value, str) and bool(FINGERPRINT_RE.fullmatch(value))


def _now_ms(now=None):
    if now is None:
        return time.time() * 1000.0
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError("Invalid clock value")
    try:
        value = float(now)
    except (OverflowError, ValueError):
        raise ValueError("Invalid clock value")
    if not math.isfinite(value):
        raise ValueError("Invalid clock value")
    return now


def validate_expires_at(expires_at, now=None):
    """Validate a finite millisecond timestamp strictly in the future."""
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        raise ValueError("Invalid clipboard expiry")
    try:
        as_float = float(expires_at)
    except (OverflowError, ValueError):
        raise ValueError("Invalid clipboard expiry")
    if not math.isfinite(as_float):
        raise ValueError("Invalid clipboard expiry")
    if expires_at <= _now_ms(now):
        raise ValueError("Clipboard expiry must be in the future")
    return expires_at


def _backend_commands():
    """Return ``read``/``write``/``clear`` argv lists for this platform."""
    if sys.platform == "darwin":
        if not shutil.which("pbcopy") or not shutil.which("pbpaste"):
            raise ClipboardError("Clipboard backend unavailable")
        return {
            "read": ["pbpaste"],
            "write": ["pbcopy"],
            "clear": ["pbcopy"],
        }
    if sys.platform == "win32":
        powershell = shutil.which("powershell.exe") or shutil.which("powershell")
        if not powershell:
            raise ClipboardError("Clipboard backend unavailable")
        base = [powershell, "-NoProfile", "-NonInteractive", "-Command"]
        return {
            "read": base + [
                "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                "[Console]::Out.Write((Get-Clipboard -Raw))"
            ],
            "write": base + [
                "[Console]::InputEncoding = [Text.UTF8Encoding]::new($false); "
                "Set-Clipboard -Value ([Console]::In.ReadToEnd())"
            ],
            "clear": base + ["Set-Clipboard -Value ''"],
        }
    if sys.platform.startswith("linux"):
        if shutil.which("wl-paste") and shutil.which("wl-copy"):
            return {
                "read": ["wl-paste", "--no-newline"],
                "write": ["wl-copy"],
                "clear": ["wl-copy"],
            }
        if shutil.which("xclip"):
            command = ["xclip", "-selection", "clipboard"]
            return {
                "read": command + ["-out"],
                "write": command + ["-in"],
                "clear": command + ["-in"],
            }
        if shutil.which("xsel"):
            command = ["xsel", "--clipboard"]
            return {
                "read": command + ["--output"],
                "write": command + ["--input"],
                "clear": command + ["--input"],
            }
        raise ClipboardError("Clipboard backend unavailable")
    raise ClipboardError("Clipboard backend unavailable")


def _runner(cmd, input_bytes=None, timeout=COMMAND_TIMEOUT, capture=True):
    stdout = subprocess.PIPE if capture else subprocess.DEVNULL
    stderr = subprocess.PIPE if capture else subprocess.DEVNULL
    return subprocess.run(
        cmd,
        input=input_bytes,
        stdout=stdout,
        stderr=stderr,
        timeout=timeout,
        check=False,
    )


def _is_daemonizing_write_command(operation, cmd):
    """xclip/xsel -in and wl-copy fork a selection owner inheriting open stdio pipes."""
    return bool(cmd) and operation in ("write", "clear") and os.path.basename(cmd[0]) in ("xclip", "xsel", "wl-copy")


def _run_command(operation, input_bytes=None):
    commands = _backend_commands()
    cmd = commands[operation]
    capture = not _is_daemonizing_write_command(operation, cmd)
    try:
        return _runner(cmd, input_bytes=input_bytes, timeout=COMMAND_TIMEOUT, capture=capture)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ClipboardError(str(exc) or "Clipboard backend failed") from exc


def _decode_error(proc):
    stderr = getattr(proc, "stderr", None)
    try:
        detail = stderr.decode("utf-8", errors="replace").strip()
    except Exception:
        detail = ""
    return detail or "Clipboard backend failed"


def clipboard_read():
    """Return current clipboard text or raise :class:`ClipboardError`."""
    proc = _run_command("read")
    if proc.returncode != 0:
        raise ClipboardError(_decode_error(proc))
    return proc.stdout.decode("utf-8", errors="replace")


def _write_clipboard(text):
    proc = _run_command("write", input_bytes=text.encode("utf-8"))
    if proc.returncode != 0:
        raise ClipboardError(_decode_error(proc))


def _clear_clipboard_backend():
    proc = _run_command("clear", input_bytes=b"")
    if proc.returncode != 0:
        raise ClipboardError(_decode_error(proc))


def clipboard_clear_if_match(expected):
    """Clear the clipboard only when its current content matches ``expected``.

    Backend read/clear failures raise :class:`ClipboardError` so callers know
    the arm record must be retained for a later retry.
    """
    if not is_valid_fingerprint(expected):
        return False
    current = clipboard_read()
    if fingerprint(current) != expected:
        return False
    _clear_clipboard_backend()
    return True


def _arm_path(vault_dir):
    if os.path.islink(vault_dir):
        raise ValueError(f"Refusing to operate on symlink: {vault_dir}")
    path = os.path.join(vault_dir, ARM_FILE_NAME)
    if os.path.islink(path):
        raise ValueError(f"Refusing to operate on symlink: {path}")
    return path


def _fsync_dir(path):
    if os.name == "nt":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def arm_clipboard(vault_dir, fp, expires_at, now=None):
    """Atomically store an arm record with private permissions and no plaintext."""
    if not is_valid_fingerprint(fp):
        raise ValueError("Invalid clipboard fingerprint")
    validate_expires_at(expires_at, now=now)
    _arm_path(vault_dir)
    if not os.path.isdir(vault_dir):
        raise ValueError("Vault directory does not exist")
    record = {"fingerprint": fp, "expiresAt": expires_at}
    encoded = json.dumps(record, separators=(",", ":")).encode("utf-8")
    path = _arm_path(vault_dir)
    tmp = os.path.join(vault_dir, f".clipboard.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
        _fsync_dir(vault_dir)
    finally:
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
    return record


def _valid_record(record):
    if not isinstance(record, dict) or set(record.keys()) != {"fingerprint", "expiresAt"}:
        return False
    if not is_valid_fingerprint(record.get("fingerprint")):
        return False
    expires = record.get("expiresAt")
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        return False
    try:
        return math.isfinite(float(expires))
    except (OverflowError, ValueError):
        return False


def load_clipboard_arm(vault_dir):
    """Return the arm record or ``None`` when absent/malformed."""
    path = _arm_path(vault_dir)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        if os.path.islink(path):
            raise ValueError(f"Refusing to operate on symlink: {path}")
        return None
    try:
        with os.fdopen(fd, "rb") as file:
            raw = file.read(4097)
    except OSError:
        return None
    if len(raw) > 4096:
        return None
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not _valid_record(record):
        return None
    return {"fingerprint": record["fingerprint"], "expiresAt": record["expiresAt"]}


def remove_clipboard_arm(vault_dir):
    """Remove the arm record (hash only). Return whether a file was removed."""
    path = _arm_path(vault_dir)
    try:
        os.remove(path)
    except FileNotFoundError:
        return False
    _fsync_dir(vault_dir)
    return True


def clear_expired_clipboard(vault_dir, now=None):
    """If an arm record exists and is due, clear a matching clipboard and remove it."""
    record = load_clipboard_arm(vault_dir)
    if record is None:
        return False
    current = _now_ms(now)
    if record["expiresAt"] > current:
        return False
    try:
        cleared = clipboard_clear_if_match(record["fingerprint"])
    except (ClipboardError, OSError, subprocess.SubprocessError):
        return False
    remove_clipboard_arm(vault_dir)
    return bool(cleared)


def clear_armed_clipboard(vault_dir, now=None, force=False):
    """Clear a matching armed clipboard when expired (or forced), then remove the record.

    The record is retained when the backend cannot be read or cleared so a
    transient failure never permanently disarms clearing.
    """
    record = load_clipboard_arm(vault_dir)
    if record is None:
        return False
    if not force and record["expiresAt"] > _now_ms(now):
        return False
    try:
        cleared = clipboard_clear_if_match(record["fingerprint"])
    except (ClipboardError, OSError, subprocess.SubprocessError):
        return False
    remove_clipboard_arm(vault_dir)
    return bool(cleared)


def clipboard_write(text, vault_dir, expires_at=None, now=None):
    """Write ``text`` to the clipboard and arm its hash; never persist plaintext."""
    try:
        if not isinstance(text, str):
            raise TypeError("Clipboard text must be a string")
        if len(text) > MAX_TEXT:
            raise ValueError("Clipboard text too large")
        current = _now_ms(now)
        if expires_at is None:
            expires_at = current + DEFAULT_TTL_MS
        validate_expires_at(expires_at, now=now)
        _arm_path(vault_dir)
        if not os.path.isdir(vault_dir):
            raise ValueError("Vault directory does not exist")
        fp = fingerprint(text)
        _write_clipboard(text)
        try:
            arm_clipboard(vault_dir, fp, expires_at, now=now)
        except Exception:
            try:
                clipboard_clear_if_match(fp)
            except Exception:
                pass
            raise
        return {"ok": True}
    except (ClipboardError, OSError, ValueError, TypeError) as exc:
        return {"ok": False, "error": str(exc) or "Clipboard write failed"}
