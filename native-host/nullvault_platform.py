#!/usr/bin/env python3
"""Cross-platform quick unlock and TPM-backed device binding for Falsefloor.

Pure Python 3 standard library. Every backend is a real implementation backed by
the operating system facility; when the facility is missing each function returns
an explicit ``ok: False`` / ``available: False`` result and never fakes binding.

Backends
--------
Quick unlock (``bio_*``):
* macOS   - caller keeps the existing Touch ID / Secure Enclave helper path; this
            module can delegate to an injected ``touchid_runner``.
* Windows - Windows Hello ``UserConsentVerifier.RequestVerificationAsync`` prompt;
            the enrolled password is stored DPAPI user-scope encrypted in
            ``%LOCALAPPDATA%\\NullVault\\.bio.dat`` (never plaintext).
* Linux   - ``secret-tool`` (libsecret / Secret Service) entry under service
            ``com.nullvault.biometric`` account ``vault``. This is OS keyring
            storage, not biometric verification: ``entryVerification`` is False.

Device binding (``device_bind_*``):
* Linux   - seals a random 32-byte secret inside a TPM 2.0 keyed-hash object
            using ``tpm2-tools``; only the TPM public/private blobs are stored.
* Windows - creates a per-binding persisted RSA key in the Microsoft Platform
            Crypto Provider (TPM 2.0) and stores the encrypted 32-byte secret
            alongside the key name; deletion removes the persisted TPM key.

The host keeps the macOS Secure Enclave blob ``{seKeyB64, peerPubB64}``
byte-for-byte compatible; legacy blob validation in :func:`validate_device_blob`
is preserved exactly.
"""

import base64
import binascii
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

BIO_SERVICE = "com.nullvault.biometric"
BIO_ACCOUNT = "vault"
BIO_FILE_NAME = ".bio.dat"
BIO_LABEL_WINDOWS = "Windows Hello"
BIO_LABEL_LINUX = "System keyring"
BIO_LABEL_DARWIN = "Touch ID"

BLOB_BACKENDS = ("tpm2", "win-tpm")
TPM_SECRET_BYTES = 32
TPM2_PRIMARY_TEMPLATES = ("rsa2048",)
TPM2_TOOLS = (
    "tpm2_createprimary",
    "tpm2_create",
    "tpm2_load",
    "tpm2_unseal",
    "tpm2_getcap",
)
TPM2_DEVICE_PATHS = ("/dev/tpmrm0", "/dev/tpm0")
KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
WIN_TPM_KEY_PREFIX = "Falsefloor-"


def _current_platform():
    return sys.platform


def default_vault_dir(platform_name=None):
    plat = platform_name or _current_platform()
    if plat == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NullVault")
    return os.path.join(os.path.expanduser("~"), ".nullvault")


# ---------------------------------------------------------------------------
# Device key blob validation (shared with the native host)
# ---------------------------------------------------------------------------

def _validate_b64_field(parsed, field):
    value = parsed.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError(f"Missing {field}")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Invalid {field}") from exc
    if not decoded:
        raise ValueError(f"Invalid {field}")
    return decoded


def validate_device_blob(parsed):
    """Validate a parsed device-key JSON object and return its backend name.

    Legacy ``{seKeyB64, peerPubB64}`` validation is unchanged. Platform blobs
    declare ``backend`` in ``BLOB_BACKENDS`` and ``v: 1`` with backend-specific
    required fields. Raises ``ValueError`` when malformed.
    """
    if not isinstance(parsed, dict):
        # Keep the historical legacy error text for a non-object file.
        raise ValueError("Missing seKeyB64")
    if "backend" in parsed:
        backend = parsed.get("backend")
        if backend not in BLOB_BACKENDS:
            raise ValueError(f"Unsupported device key backend: {backend!r}")
        if type(parsed.get("v")) is not int or parsed.get("v") != 1:
            raise ValueError("Missing or invalid v")
        if backend == "tpm2":
            _validate_b64_field(parsed, "publicB64")
            _validate_b64_field(parsed, "privateB64")
            template = parsed.get("primaryTemplate")
            if template is not None and (not isinstance(template, str)
                                         or template not in TPM2_PRIMARY_TEMPLATES):
                raise ValueError("Invalid primaryTemplate")
        else:  # win-tpm
            _validate_b64_field(parsed, "blobB64")
            key_name = parsed.get("keyName")
            if not isinstance(key_name, str) or not KEY_NAME_RE.fullmatch(key_name):
                raise ValueError("Invalid keyName")
        return backend
    for field in ("seKeyB64", "peerPubB64"):
        value = parsed.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"Missing {field}")
        try:
            base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"Invalid {field}") from exc
    return "se"


def _load_blob(raw):
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8")
    parsed = json.loads(raw)
    validate_device_blob(parsed)
    return parsed


# ---------------------------------------------------------------------------
# Shared subprocess/helpers
# ---------------------------------------------------------------------------

def _default_runner(cmd, input_bytes=None, timeout=30):
    return subprocess.run(
        cmd,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _call(runner, cmd, input_bytes=None, timeout=30):
    run = runner or _default_runner
    return run(cmd, input_bytes=input_bytes, timeout=timeout)


def _proc_text(data):
    if data is None:
        return ""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8", errors="replace")
    return str(data)


def _proc_error(proc, fallback):
    err = _proc_text(getattr(proc, "stderr", b"")).strip()
    out = _proc_text(getattr(proc, "stdout", b"")).strip()
    msg = err or out or fallback
    return msg[:300]


def _assert_not_symlink(path):
    if os.path.islink(path):
        raise ValueError(f"Refusing to operate on symlink: {path}")


def _write_private_file(path, data):
    _assert_not_symlink(path)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    _assert_not_symlink(tmp)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp) and not os.path.islink(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _shred_remove_file(path):
    if not path or not os.path.isfile(path) or os.path.islink(path):
        return
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            if size > 0:
                f.seek(0)
                f.write(os.urandom(size))
                f.flush()
                os.fsync(f.fileno())
        os.remove(path)
    except OSError:
        try:
            os.remove(path)
        except OSError:
            pass


def _shred_temp(paths):
    for path in paths:
        if path and os.path.isfile(path) and not os.path.islink(path):
            try:
                size = os.path.getsize(path)
                with open(path, "r+b") as f:
                    if size > 0:
                        f.seek(0)
                        f.write(os.urandom(size))
                        f.flush()
                        os.fsync(f.fileno())
            except OSError:
                pass
            try:
                os.remove(path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Darwin delegation (host keeps the existing direct helper path)
# ---------------------------------------------------------------------------

def _delegate_touchid(touchid_runner, args, timeout=60, stdin_text=None):
    if touchid_runner is None:
        return {"ok": False, "error": "Touch ID helper is not available."}
    call = touchid_runner
    try:
        if stdin_text is None:
            return call(args, timeout=timeout)
        return call(args, stdin_text=stdin_text, timeout=timeout)
    except TypeError:
        try:
            return call(args, timeout=timeout)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Linux quick unlock: Secret Service via secret-tool
# ---------------------------------------------------------------------------

def _secret_tool_path(which=None):
    finder = which or shutil.which
    return finder("secret-tool")


def linux_keyring_available(which=None):
    return bool(_secret_tool_path(which))


def _secret_tool(runner, args, input_bytes=None, timeout=20):
    try:
        return _call(runner, ["secret-tool"] + list(args), input_bytes=input_bytes, timeout=timeout), None
    except Exception as exc:
        return None, str(exc)


def _lookup_attributes():
    return ["lookup", "service", BIO_SERVICE, "account", BIO_ACCOUNT]


def _strip_trailing_newline(raw):
    if raw.endswith(b"\n"):
        raw = raw[:-1]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    return raw


def linux_keyring_lookup(runner=None, which=None, timeout=20):
    if not linux_keyring_available(which):
        return {"ok": False, "error": "System keyring (secret-tool) is not available."}
    # A locked keyring may raise a Secret Service unlock prompt; bound the wait
    # (status uses a shorter timeout) so the native host never hangs.
    proc, err = _secret_tool(runner, _lookup_attributes(), timeout=timeout)
    if proc is None:
        return {"ok": False, "error": err or "System keyring lookup failed."}
    if proc.returncode != 0:
        return {"ok": False, "notFound": True, "error": _proc_error(proc, "No enrolled secret in the system keyring.")}
    raw = _strip_trailing_newline(proc.stdout if isinstance(proc.stdout, (bytes, bytearray)) else _proc_text(proc.stdout).encode("utf-8"))
    if not raw:
        return {"ok": False, "notFound": True, "error": "No enrolled secret in the system keyring."}
    try:
        secret = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"ok": False, "error": "Invalid keyring secret encoding."}
    return {"ok": True, "secret": secret}


def linux_bio_status(runner=None, which=None):
    available = linux_keyring_available(which)
    enrolled = False
    if available:
        lookup = linux_keyring_lookup(runner=runner, which=which, timeout=5)
        enrolled = lookup.get("ok") is True
    return {
        "ok": True,
        "available": available,
        "enrolled": enrolled,
        "label": BIO_LABEL_LINUX,
        # The system keyring is OS-managed storage, not biometric verification.
        "entryVerification": False,
    }


def linux_bio_enroll(secret, runner=None, which=None):
    if not isinstance(secret, str) or not secret:
        return {"ok": False, "error": "Invalid password"}
    if not linux_keyring_available(which):
        return {"ok": False, "error": "System keyring (secret-tool) is not available."}
    args = [
        "store",
        "--label=Falsefloor quick unlock",
        "service", BIO_SERVICE,
        "account", BIO_ACCOUNT,
    ]
    proc, err = _secret_tool(runner, args, input_bytes=secret.encode("utf-8"), timeout=20)
    if proc is None:
        return {"ok": False, "error": err or "System keyring store failed."}
    if proc.returncode != 0:
        return {"ok": False, "error": _proc_error(proc, "System keyring store failed.")}
    return {"ok": True}


def linux_bio_unlock(runner=None, which=None):
    if not linux_keyring_available(which):
        return {"ok": False, "error": "System keyring (secret-tool) is not available."}
    lookup = linux_keyring_lookup(runner=runner, which=which)
    if lookup.get("ok") is True and lookup.get("secret"):
        return {"ok": True, "secret": lookup["secret"]}
    return {"ok": False, "error": lookup.get("error") or "No enrolled secret in the system keyring."}


def linux_bio_clear(runner=None, which=None):
    if not linux_keyring_available(which):
        return {"ok": True}
    args = ["clear", "service", BIO_SERVICE, "account", BIO_ACCOUNT]
    proc, err = _secret_tool(runner, args, timeout=20)
    if proc is None:
        return {"ok": False, "error": err or "System keyring clear failed."}
    if proc.returncode == 0:
        return {"ok": True}
    # libsecret's secret-tool clear exits 1 silently when no item matches.
    # That case is an "already clear" success; any other failure is reported.
    detail = _proc_error(proc, "")
    if proc.returncode == 1 and not detail:
        return {"ok": True, "removed": False}
    if "not found" in detail.lower() or "no such item" in detail.lower():
        return {"ok": True, "removed": False}
    return {"ok": False, "error": detail or "System keyring clear failed."}


# ---------------------------------------------------------------------------
# Windows quick unlock: Windows Hello + DPAPI user-scope encrypted secret
# ---------------------------------------------------------------------------

def _powershell_path(which=None):
    finder = which or shutil.which
    for name in ("powershell", "powershell.exe"):
        found = finder(name)
        if found:
            return found
    return None


def _encode_ps(script):
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _run_powershell(script, input_bytes=None, timeout=30, runner=None, which=None):
    exe = _powershell_path(which)
    if not exe:
        return None, "PowerShell is not available."
    cmd = [
        exe,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        _encode_ps(script),
    ]
    try:
        proc = _call(runner, cmd, input_bytes=input_bytes, timeout=timeout)
    except Exception as exc:
        return None, str(exc)
    out = _proc_text(getattr(proc, "stdout", b""))
    err = _proc_text(getattr(proc, "stderr", b""))
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed, None
    return None, f"PowerShell error: {(err.strip() or out.strip() or 'no output')[:300]}"


# Windows PowerShell 5.1 writes redirected stdout in the OEM code page, so
# localized error text would be mojibake when decoded as UTF-8. Emit pure ASCII
# JSON by escaping every non-ASCII character as \uXXXX (or a surrogate pair).
_PS_WRITE_JSON = """function Write-Json($obj) {
    $json = ConvertTo-Json $obj -Compress
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $json.ToCharArray()) {
        $code = [int]$ch
        if ($code -ge 0x20 -and $code -le 0x7e) {
            [void]$sb.Append($ch)
        } elseif ($code -le 0xffff) {
            [void]$sb.AppendFormat('\\u{0:x4}', $code)
        } else {
            $v = $code - 0x10000
            [void]$sb.AppendFormat('\\u{0:x4}\\u{1:x4}', 0xd800 + ($v -shr 10), 0xdc00 + ($v -band 0x3ff))
        }
    }
    [Console]::Out.WriteLine($sb.ToString())
}
"""

_HELLO_PREFIX = """$ErrorActionPreference = 'Stop'
""" + _PS_WRITE_JSON + """try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime] | Out-Null
    $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
"""
_HELLO_CHECK_BODY = """    $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()
    $netTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null, @($op))
    $netTask.Wait(-1) | Out-Null
    $availability = [int]$netTask.Result
    Write-Json @{ ok = $true; availability = $availability }
"""
_HELLO_PROMPT_BODY = """    $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()
    $netTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null, @($op))
    $netTask.Wait(-1) | Out-Null
    $availability = [int]$netTask.Result
    if ($availability -ne 0) {
        Write-Json @{ ok = $true; availability = $availability; result = -1; verified = $false; cancelled = $false }
    } else {
        $reason = '%REASON%'
        $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)
        $netTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerificationResult]).Invoke($null, @($op))
        $netTask.Wait(-1) | Out-Null
        $result = [int]$netTask.Result
        Write-Json @{ ok = $true; availability = 0; result = $result; verified = ($result -eq 0); cancelled = ($result -eq 6) }
    }
"""
_HELLO_SUFFIX = """} catch {
    Write-Json @{ ok = $false; error = $_.Exception.Message }
    exit 1
}
"""


def _win_hello_check_script():
    return _HELLO_PREFIX + _HELLO_CHECK_BODY + _HELLO_SUFFIX


def _win_hello_prompt_script(reason):
    safe = str(reason).replace("'", "''")
    return _HELLO_PREFIX + _HELLO_PROMPT_BODY.replace("%REASON%", safe) + _HELLO_SUFFIX


def win_hello_available(runner=None, which=None):
    if not _powershell_path(which):
        return False
    parsed, _err = _run_powershell(_win_hello_check_script(), timeout=20, runner=runner, which=which)
    if not parsed or parsed.get("ok") is not True:
        return False
    return parsed.get("availability") == 0


_HELLO_RESULT_MESSAGES = {
    1: "Windows Hello is not present on this device.",
    2: "Set up Windows Hello in Windows Settings first.",
    3: "Windows Hello is disabled by policy.",
    4: "Windows Hello is busy. Try again.",
    5: "Too many failed attempts. Verify with your Windows password.",
    6: "Authentication cancelled.",
}


def win_hello_prompt(reason, runner=None, which=None):
    if not _powershell_path(which):
        return {"ok": False, "verified": False, "error": "Windows Hello (PowerShell) is not available."}
    # Availability and the consent prompt share one PowerShell invocation so
    # enroll/unlock spawn PowerShell only once.
    parsed, err = _run_powershell(_win_hello_prompt_script(reason), timeout=120, runner=runner, which=which)
    if not parsed:
        return {"ok": False, "verified": False, "error": err or "Windows Hello failed."}
    if parsed.get("ok") is not True:
        return {"ok": False, "verified": False, "error": parsed.get("error") or "Windows Hello failed."}
    availability = parsed.get("availability")
    if isinstance(availability, int) and availability != 0:
        return {"ok": False, "verified": False,
                "error": _HELLO_RESULT_MESSAGES.get(availability, "Windows Hello is not available on this device.")}
    result = parsed.get("result")
    if parsed.get("verified") is True or result == 0:
        return {"ok": True, "verified": True}
    cancelled = parsed.get("cancelled") is True or result == 6
    return {
        "ok": False,
        "verified": False,
        "cancelled": cancelled,
        "error": _HELLO_RESULT_MESSAGES.get(result, "Windows Hello verification failed."),
    }


def _bio_file_path(vault_dir=None, platform_name="win32"):
    base = vault_dir or default_vault_dir(platform_name)
    path = os.path.join(base, BIO_FILE_NAME)
    _assert_not_symlink(path)
    return path


def _bio_file_exists(vault_dir=None, platform_name="win32"):
    try:
        path = _bio_file_path(vault_dir, platform_name)
    except ValueError:
        return False
    return os.path.isfile(path)


def _win_dpapi_libraries():
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return ctypes, wintypes, DATA_BLOB, crypt32, kernel32


def _dpapi_protect(data):
    """Encrypt ``data`` with DPAPI user scope (Windows only)."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("Empty secret")
    ctypes, wintypes, DATA_BLOB, crypt32, kernel32 = _win_dpapi_libraries()
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    raw = bytes(data)
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in), "Falsefloor quick unlock", None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    try:
        ptr = ctypes.cast(blob_out.pbData, ctypes.c_void_p)
        return ctypes.string_at(ptr, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _dpapi_unprotect(blob):
    """Decrypt a DPAPI user-scope blob (Windows only)."""
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        raise ValueError("Empty DPAPI blob")
    ctypes, wintypes, DATA_BLOB, crypt32, kernel32 = _win_dpapi_libraries()
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    raw = bytes(blob)
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    try:
        ptr = ctypes.cast(blob_out.pbData, ctypes.c_void_p)
        return ctypes.string_at(ptr, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def win_bio_status(vault_dir=None, runner=None, which=None):
    # Windows Hello is WinRT-only; honest availability requires one PowerShell
    # check (fails closed: unavailable under Constrained Language Mode or when
    # PowerShell is absent). TPM binding status/derive/cleanup avoid PowerShell
    # via direct ctypes.
    available = win_hello_available(runner=runner, which=which)
    enrolled = available and _bio_file_exists(vault_dir, "win32")
    return {
        "ok": True,
        "available": available,
        "enrolled": enrolled,
        "label": BIO_LABEL_WINDOWS,
        "entryVerification": True,
    }


def win_bio_enroll(secret, vault_dir=None, runner=None, which=None, protect=None):
    if not isinstance(secret, str) or not secret:
        return {"ok": False, "error": "Invalid password"}
    prompt = win_hello_prompt("Enable Windows Hello for Falsefloor", runner=runner, which=which)
    if prompt.get("ok") is not True or prompt.get("verified") is not True:
        return {"ok": False, "cancelled": bool(prompt.get("cancelled")),
                "error": prompt.get("error") or "Windows Hello verification failed."}
    protect_fn = protect or _dpapi_protect
    try:
        cipher = protect_fn(secret.encode("utf-8"))
        if not isinstance(cipher, (bytes, bytearray)) or not cipher:
            raise ValueError("DPAPI returned empty ciphertext")
        path = _bio_file_path(vault_dir, "win32")
        _write_private_file(path, bytes(cipher))
    except Exception:
        return {"ok": False, "error": "Could not store protected quick-unlock secret."}
    return {"ok": True}


def win_bio_unlock(vault_dir=None, runner=None, which=None, unprotect=None):
    try:
        path = _bio_file_path(vault_dir, "win32")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if not os.path.isfile(path):
        return {"ok": False, "error": "Windows Hello is not enrolled"}
    prompt = win_hello_prompt("Unlock Falsefloor", runner=runner, which=which)
    if prompt.get("ok") is not True or prompt.get("verified") is not True:
        return {"ok": False, "cancelled": bool(prompt.get("cancelled")),
                "error": prompt.get("error") or "Windows Hello verification failed."}
    unprotect_fn = unprotect or _dpapi_unprotect
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            raw = f.read(65537)
        if not raw or len(raw) > 65536:
            return {"ok": False, "error": "Protected quick-unlock secret is unreadable."}
        plain = unprotect_fn(raw)
        return {"ok": True, "secret": bytes(plain).decode("utf-8")}
    except UnicodeDecodeError:
        return {"ok": False, "error": "Protected quick-unlock secret is invalid."}
    except Exception:
        return {"ok": False, "error": "Could not decrypt quick-unlock secret."}


def win_bio_clear(vault_dir=None):
    try:
        path = _bio_file_path(vault_dir, "win32")
    except ValueError:
        return {"ok": False, "error": "Invalid quick-unlock path."}
    _shred_remove_file(path)
    return {"ok": True}


# ---------------------------------------------------------------------------
# Linux TPM 2.0 device binding via tpm2-tools
# ---------------------------------------------------------------------------

def _tpm2_device_present():
    return any(os.path.exists(path) for path in TPM2_DEVICE_PATHS)


def tpm2_available(runner=None, which=None):
    finder = which or shutil.which
    if not all(finder(tool) for tool in TPM2_TOOLS):
        return False
    if not _tpm2_device_present():
        return False
    for args in (["properties-fixed"], ["-c", "properties-fixed"]):
        try:
            proc = _call(runner, ["tpm2_getcap"] + args, timeout=10)
        except Exception:
            continue
        if getattr(proc, "returncode", 1) == 0:
            return True
    return False


def _tpm2_step(runner, cmd, timeout=60):
    try:
        proc = _call(runner, cmd, timeout=timeout)
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, _proc_error(proc, f"{cmd[0]} failed")
    return True, None


def _write_temp_secret(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _make_tpm2_tempdir():
    tmpdir = tempfile.mkdtemp(prefix="nullvault-tpm-")
    try:
        os.chmod(tmpdir, 0o700)
    except OSError:
        pass
    return tmpdir


def _tpm2_create_primary(runner, tmpdir, template="rsa2048"):
    primary_ctx = os.path.join(tmpdir, "primary.ctx")
    ok, err = _tpm2_step(runner, [
        "tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", template, "-c", primary_ctx,
    ])
    return primary_ctx, ok, err


def tpm2_create(runner=None, which=None):
    if not tpm2_available(runner=runner, which=which):
        return {"ok": False, "error": "TPM 2.0 (tpm2-tools) is not available."}
    tmpdir = _make_tpm2_tempdir()
    secret_path = os.path.join(tmpdir, "secret.bin")
    unsealed_path = os.path.join(tmpdir, "unsealed.bin")
    pub_path = os.path.join(tmpdir, "pub.blob")
    priv_path = os.path.join(tmpdir, "priv.blob")
    key_ctx = os.path.join(tmpdir, "key.ctx")
    secret = os.urandom(TPM_SECRET_BYTES)
    try:
        _write_temp_secret(secret_path, secret)
        primary_ctx, ok, err = _tpm2_create_primary(runner, tmpdir)
        if not ok:
            return {"ok": False, "error": err}
        # tpm2_create rejects -G together with -i (all tpm2-tools 4.1.1+); the
        # -i handler forces a keyedhash sealing object with empty auth/attributes.
        ok, err = _tpm2_step(runner, [
            "tpm2_create", "-C", primary_ctx, "-g", "sha256",
            "-u", pub_path, "-r", priv_path, "-i", secret_path,
        ])
        if not ok:
            return {"ok": False, "error": err}
        ok, err = _tpm2_step(runner, [
            "tpm2_load", "-C", primary_ctx, "-u", pub_path, "-r", priv_path, "-c", key_ctx,
        ])
        if not ok:
            return {"ok": False, "error": err}
        _write_temp_secret(unsealed_path, b"")
        ok, err = _tpm2_step(runner, ["tpm2_unseal", "-c", key_ctx, "-o", unsealed_path])
        if not ok:
            return {"ok": False, "error": err}
        try:
            with open(unsealed_path, "rb") as f:
                unsealed = f.read(TPM_SECRET_BYTES + 1)
            with open(pub_path, "rb") as f:
                pub = f.read(4097)
            with open(priv_path, "rb") as f:
                priv = f.read(4097)
        except OSError:
            return {"ok": False, "error": "TPM did not produce sealed key blobs."}
        if len(unsealed) != TPM_SECRET_BYTES or not hmac.compare_digest(unsealed, secret):
            return {"ok": False, "error": "TPM sealed-key verification failed."}
        if not pub or len(pub) > 4096 or not priv or len(priv) > 4096:
            return {"ok": False, "error": "TPM produced invalid sealed key blobs."}
        blob = {
            "backend": "tpm2",
            "v": 1,
            "publicB64": base64.b64encode(pub).decode("ascii"),
            "privateB64": base64.b64encode(priv).decode("ascii"),
            "primaryTemplate": "rsa2048",
        }
        return {
            "ok": True,
            "secret": base64.b64encode(secret).decode("ascii"),
            "blob": blob,
        }
    finally:
        _shred_temp([secret_path, unsealed_path])
        shutil.rmtree(tmpdir, ignore_errors=True)


def _tpm2_derive_parsed(parsed, runner=None, which=None):
    if not tpm2_available(runner=runner, which=which):
        return {"ok": False, "error": "TPM 2.0 (tpm2-tools) is not available."}
    try:
        pub = base64.b64decode(parsed["publicB64"], validate=True)
        priv = base64.b64decode(parsed["privateB64"], validate=True)
    except Exception:
        return {"ok": False, "error": "Malformed TPM device key."}
    if not pub or len(pub) > 4096 or not priv or len(priv) > 4096:
        return {"ok": False, "error": "Malformed TPM device key."}
    template = parsed.get("primaryTemplate") or "rsa2048"
    if template not in TPM2_PRIMARY_TEMPLATES:
        return {"ok": False, "error": "Unsupported TPM primary template."}
    tmpdir = _make_tpm2_tempdir()
    pub_path = os.path.join(tmpdir, "pub.blob")
    priv_path = os.path.join(tmpdir, "priv.blob")
    unsealed_path = os.path.join(tmpdir, "unsealed.bin")
    key_ctx = os.path.join(tmpdir, "key.ctx")
    try:
        _write_temp_secret(pub_path, pub)
        _write_temp_secret(priv_path, priv)
        primary_ctx, ok, err = _tpm2_create_primary(runner, tmpdir, template)
        if not ok:
            return {"ok": False, "error": err}
        ok, err = _tpm2_step(runner, [
            "tpm2_load", "-C", primary_ctx, "-u", pub_path, "-r", priv_path, "-c", key_ctx,
        ])
        if not ok:
            return {"ok": False, "error": err}
        _write_temp_secret(unsealed_path, b"")
        ok, err = _tpm2_step(runner, ["tpm2_unseal", "-c", key_ctx, "-o", unsealed_path])
        if not ok:
            return {"ok": False, "error": err}
        try:
            with open(unsealed_path, "rb") as f:
                unsealed = f.read(TPM_SECRET_BYTES + 1)
        except OSError:
            return {"ok": False, "error": "TPM did not unseal the device key."}
        if len(unsealed) != TPM_SECRET_BYTES:
            return {"ok": False, "error": "TPM unsealed an invalid device key."}
        return {"ok": True, "secret": base64.b64encode(unsealed).decode("ascii")}
    finally:
        _shred_temp([unsealed_path, pub_path, priv_path])
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Windows TPM 2.0 / CNG device binding via Microsoft Platform Crypto Provider
# ---------------------------------------------------------------------------

_WIN_TPM_CS = r"""
$ErrorActionPreference = 'Stop'
""" + _PS_WRITE_JSON + r"""
$Cs = @'
using System;
using System.Runtime.InteropServices;
public static class NvTpm {
    [StructLayout(LayoutKind.Sequential)]
    struct TPM_VERSION { public byte Major; public byte Minor; public byte RevMajor; public byte RevMinor; }
    [StructLayout(LayoutKind.Sequential)]
    struct TPM_DEVICE_INFO { public uint StructVersion; public TPM_VERSION TpmVersion; public uint TpmInterfaceType; public uint TpmImpRevision; }
    [DllImport("tbs.dll")]
    static extern uint Tbsi_GetDeviceInfo(uint size, out TPM_DEVICE_INFO info);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptCreatePersistedKey(IntPtr hProvider, out IntPtr phKey, string pszAlgId, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptOpenKey(IntPtr hProvider, out IntPtr phKey, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptSetProperty(IntPtr hObject, string pszProperty, byte[] pbInput, uint cbInput, uint dwFlags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptFinalizeKey(IntPtr hKey, uint dwFlags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptEncrypt(IntPtr hKey, byte[] pbInput, uint cbInput, IntPtr pPaddingInfo, byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptDecrypt(IntPtr hKey, byte[] pbInput, uint cbInput, IntPtr pPaddingInfo, byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptDeleteKey(IntPtr hKey, uint dwFlags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptFreeObject(IntPtr hObject);
    const string ProviderName = "Microsoft Platform Crypto Provider";
    const uint PadPkcs1 = 0x2;
    public static bool TpmPresent() {
        try {
            TPM_DEVICE_INFO info = new TPM_DEVICE_INFO();
            info.StructVersion = 1;
            return Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(TPM_DEVICE_INFO)), out info) == 0;
        } catch { return false; }
    }
    public static bool ProviderOpen() {
        IntPtr prov;
        int st = NCryptOpenStorageProvider(out prov, ProviderName, 0);
        if (st != 0) return false;
        NCryptFreeObject(prov);
        return true;
    }
    public static bool Available() { return TpmPresent() && ProviderOpen(); }
    static void Check(int status, string what) {
        if (status != 0) throw new InvalidOperationException(what + " failed (0x" + status.ToString("X8") + ")");
    }
    public static void CreateKey(string name) {
        IntPtr prov, key;
        Check(NCryptOpenStorageProvider(out prov, ProviderName, 0), "NCryptOpenStorageProvider");
        try {
            Check(NCryptCreatePersistedKey(prov, out key, "RSA", name, 0, 0), "NCryptCreatePersistedKey");
            try {
                byte[] len = BitConverter.GetBytes((uint)2048);
                Check(NCryptSetProperty(key, "Length", len, (uint)len.Length, 0), "NCryptSetProperty");
                Check(NCryptFinalizeKey(key, 0), "NCryptFinalizeKey");
            } finally { NCryptFreeObject(key); }
        } finally { NCryptFreeObject(prov); }
    }
    static IntPtr OpenKey(string name, out IntPtr prov) {
        Check(NCryptOpenStorageProvider(out prov, ProviderName, 0), "NCryptOpenStorageProvider");
        IntPtr key;
        int st = NCryptOpenKey(prov, out key, name, 0, 0);
        if (st != 0) { NCryptFreeObject(prov); prov = IntPtr.Zero; Check(st, "NCryptOpenKey"); }
        return key;
    }
    public static byte[] Encrypt(string name, byte[] data) {
        IntPtr prov;
        IntPtr key = OpenKey(name, out prov);
        try {
            byte[] output = new byte[1024];
            uint written;
            Check(NCryptEncrypt(key, data, (uint)data.Length, IntPtr.Zero, output, (uint)output.Length, out written, PadPkcs1), "NCryptEncrypt");
            byte[] result = new byte[written];
            Array.Copy(output, result, (int)written);
            return result;
        } finally { NCryptFreeObject(key); NCryptFreeObject(prov); }
    }
    public static byte[] Decrypt(string name, byte[] data) {
        IntPtr prov;
        IntPtr key = OpenKey(name, out prov);
        try {
            byte[] output = new byte[1024];
            uint written;
            Check(NCryptDecrypt(key, data, (uint)data.Length, IntPtr.Zero, output, (uint)output.Length, out written, PadPkcs1), "NCryptDecrypt");
            byte[] result = new byte[written];
            Array.Copy(output, result, (int)written);
            return result;
        } finally { NCryptFreeObject(key); NCryptFreeObject(prov); }
    }
    public static bool DeleteKey(string name) {
        IntPtr prov;
        int ps = NCryptOpenStorageProvider(out prov, ProviderName, 0);
        if (ps != 0) return false;
        try {
            IntPtr key;
            if (NCryptOpenKey(prov, out key, name, 0, 0) != 0) return false;
            int ds = NCryptDeleteKey(key, 0);
            if (ds != 0) { NCryptFreeObject(key); return false; }
            return true;
        } finally { NCryptFreeObject(prov); }
    }
}
'@
"""

_WIN_TPM_TAIL = r"""
Add-Type -TypeDefinition $Cs -Language CSharp
$Action = '%ACTION%'
$KeyName = '%KEYNAME%'
function Read-StdinBytes {
    $stream = [Console]::OpenStandardInput()
    $ms = New-Object System.IO.MemoryStream
    $stream.CopyTo($ms)
    return $ms.ToArray()
}
try {
    if ($Action -eq 'check') {
        $available = [NvTpm]::Available()
        Write-Json @{ ok = $true; available = $available }
    } elseif ($Action -eq 'create') {
        $data = Read-StdinBytes
        if ($data.Length -ne 32) { throw 'Expected 32-byte secret.' }
        [NvTpm]::CreateKey($KeyName)
        $cipher = [NvTpm]::Encrypt($KeyName, $data)
        Write-Json @{ ok = $true; cipherB64 = [Convert]::ToBase64String($cipher) }
    } elseif ($Action -eq 'decrypt') {
        $data = Read-StdinBytes
        $plain = [NvTpm]::Decrypt($KeyName, $data)
        Write-Json @{ ok = $true; plainB64 = [Convert]::ToBase64String($plain) }
    } elseif ($Action -eq 'delete') {
        $deleted = [NvTpm]::DeleteKey($KeyName)
        Write-Json @{ ok = $true; deleted = $deleted }
    } else {
        throw 'Unknown action.'
    }
} catch {
    Write-Json @{ ok = $false; error = $_.Exception.Message }
    exit 1
}
"""


def _win_direct_libraries():
    """Load ncrypt.dll / tbs.dll for direct ctypes TPM calls (no PowerShell)."""
    import ctypes
    from ctypes import wintypes

    class TPM_VERSION(ctypes.Structure):
        _fields_ = [("Major", ctypes.c_ubyte), ("Minor", ctypes.c_ubyte),
                    ("RevMajor", ctypes.c_ubyte), ("RevMinor", ctypes.c_ubyte)]

    class TPM_DEVICE_INFO(ctypes.Structure):
        _fields_ = [("StructVersion", wintypes.UINT), ("TpmVersion", TPM_VERSION),
                    ("TpmInterfaceType", wintypes.UINT), ("TpmImpRevision", wintypes.UINT)]

    tbs = ctypes.WinDLL("tbs.dll", use_last_error=True)
    tbs.Tbsi_GetDeviceInfo.argtypes = [wintypes.UINT, ctypes.POINTER(TPM_DEVICE_INFO)]
    tbs.Tbsi_GetDeviceInfo.restype = wintypes.UINT
    ncrypt = ctypes.WinDLL("ncrypt.dll", use_last_error=True)
    ncrypt.NCryptOpenStorageProvider.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.LPCWSTR, wintypes.DWORD]
    ncrypt.NCryptOpenStorageProvider.restype = ctypes.c_long
    ncrypt.NCryptFreeObject.argtypes = [wintypes.HANDLE]
    ncrypt.NCryptFreeObject.restype = ctypes.c_long
    return ctypes, wintypes, TPM_DEVICE_INFO, tbs, ncrypt


def _win_tpm_script(action, key_name=""):
    safe_name = str(key_name).replace("'", "''")
    return _WIN_TPM_CS + _WIN_TPM_TAIL.replace("%ACTION%", action).replace("%KEYNAME%", safe_name)


def win_tpm_direct_available():
    """Check TBS TPM presence + Platform Crypto Provider via direct ctypes."""
    try:
        ctypes, wintypes, TPM_DEVICE_INFO, tbs, ncrypt = _win_direct_libraries()
    except Exception:
        return False
    try:
        info = TPM_DEVICE_INFO()
        info.StructVersion = 1
        status = tbs.Tbsi_GetDeviceInfo(ctypes.sizeof(TPM_DEVICE_INFO), ctypes.byref(info))
        if status != 0:
            return False
    except Exception:
        return False
    provider = wintypes.HANDLE()
    try:
        if ncrypt.NCryptOpenStorageProvider(ctypes.byref(provider), "Microsoft Platform Crypto Provider", 0) != 0:
            return False
    except Exception:
        return False
    try:
        ncrypt.NCryptFreeObject(provider)
    except Exception:
        pass
    return True


def win_tpm_available(runner=None, which=None):
    # Direct ctypes avoids spawning PowerShell + compiling C# on every status
    # call and keeps availability working under Constrained Language Mode.
    # Runners are only used by mock-based tests, which pass ``which`` too;
    # production callers pass neither.
    if runner is None and which is None:
        try:
            return bool(win_tpm_direct_available())
        except Exception:
            return False
    if not _powershell_path(which):
        return False
    parsed, _err = _run_powershell(_win_tpm_script("check"), timeout=30, runner=runner, which=which)
    if not parsed or parsed.get("ok") is not True:
        return False
    return parsed.get("available") is True


def win_tpm_delete(key_name, runner=None, which=None):
    if not KEY_NAME_RE.fullmatch(key_name or ""):
        return False
    if runner is None:
        # Direct ctypes avoids a PowerShell + C# compile on cleanup paths and
        # still works under Constrained Language Mode.
        try:
            return bool(_win_tpm_direct_delete(key_name))
        except Exception:
            return False
    parsed, _err = _run_powershell(_win_tpm_script("delete", key_name), timeout=30, runner=runner, which=which)
    return bool(parsed and parsed.get("ok") is True and parsed.get("deleted") is True)


def _win_tpm_direct_decrypt(key_name, cipher):
    """Unseal with the persisted Platform Crypto Provider key via direct NCrypt calls."""
    if not KEY_NAME_RE.fullmatch(key_name or "") or not cipher:
        return None, "Malformed TPM device key."
    try:
        ctypes, wintypes, _info, _tbs, ncrypt = _win_direct_libraries()
        ncrypt.NCryptOpenKey.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE),
                                         wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        ncrypt.NCryptOpenKey.restype = ctypes.c_long
        ncrypt.NCryptDecrypt.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD,
                                         ctypes.c_void_p, ctypes.c_char_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
        ncrypt.NCryptDecrypt.restype = ctypes.c_long
        NCrypt_Pad_PKCS1 = 0x2
        provider = wintypes.HANDLE()
        if ncrypt.NCryptOpenStorageProvider(ctypes.byref(provider), "Microsoft Platform Crypto Provider", 0) != 0:
            return None, "TPM 2.0 (Microsoft Platform Crypto Provider) is not available."
        key = wintypes.HANDLE()
        try:
            if ncrypt.NCryptOpenKey(provider, ctypes.byref(key), key_name, 0, 0) != 0:
                return None, "TPM device key was not found."
            output = ctypes.create_string_buffer(4096)
            written = wintypes.DWORD(0)
            raw = bytes(cipher)
            status = ncrypt.NCryptDecrypt(key, raw, len(raw), None, output, len(output),
                                          ctypes.byref(written), NCrypt_Pad_PKCS1)
            if status != 0 or written.value <= 0:
                return None, "Could not unseal TPM secret."
            return output.raw[: written.value], None
        finally:
            try:
                ncrypt.NCryptFreeObject(key)
            except Exception:
                pass
            try:
                ncrypt.NCryptFreeObject(provider)
            except Exception:
                pass
    except Exception:
        return None, "TPM 2.0 (Microsoft Platform Crypto Provider) is not available."


def _win_tpm_direct_delete(key_name):
    """Delete the persisted Platform Crypto Provider key via direct NCrypt calls."""
    if not KEY_NAME_RE.fullmatch(key_name or ""):
        return False
    try:
        ctypes, wintypes, _info, _tbs, ncrypt = _win_direct_libraries()
        ncrypt.NCryptOpenKey.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE),
                                         wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        ncrypt.NCryptOpenKey.restype = ctypes.c_long
        ncrypt.NCryptDeleteKey.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        ncrypt.NCryptDeleteKey.restype = ctypes.c_long
    except Exception:
        return False
    provider = wintypes.HANDLE()
    try:
        if ncrypt.NCryptOpenStorageProvider(ctypes.byref(provider), "Microsoft Platform Crypto Provider", 0) != 0:
            return False
    except Exception:
        return False
    key = wintypes.HANDLE()
    try:
        if ncrypt.NCryptOpenKey(provider, ctypes.byref(key), key_name, 0, 0) != 0:
            return False
        status = ncrypt.NCryptDeleteKey(key, 0)
        if status != 0:
            try:
                ncrypt.NCryptFreeObject(key)
            except Exception:
                pass
            return False
        return True
    except Exception:
        return False
    finally:
        try:
            ncrypt.NCryptFreeObject(provider)
        except Exception:
            pass


def _win_tpm_decrypt_raw(key_name, cipher, runner=None, which=None):
    if runner is None:
        return _win_tpm_direct_decrypt(key_name, cipher)
    parsed, err = _run_powershell(
        _win_tpm_script("decrypt", key_name), input_bytes=cipher, timeout=60, runner=runner, which=which
    )
    if not parsed or parsed.get("ok") is not True:
        return None, (parsed or {}).get("error") or err or "Could not unseal TPM secret."
    try:
        plain = base64.b64decode(parsed.get("plainB64") or "", validate=True)
    except (ValueError, binascii.Error):
        return None, "TPM returned an invalid plaintext encoding."
    if not plain:
        return None, "TPM returned an empty plaintext."
    return plain, None


def win_tpm_create(runner=None, which=None):
    if not win_tpm_available(runner=runner, which=which):
        return {"ok": False, "error": "TPM 2.0 (Microsoft Platform Crypto Provider) is not available."}
    secret = os.urandom(TPM_SECRET_BYTES)
    key_name = WIN_TPM_KEY_PREFIX + secrets.token_hex(16)
    parsed, err = _run_powershell(
        _win_tpm_script("create", key_name), input_bytes=secret, timeout=60, runner=runner, which=which
    )
    if not parsed or parsed.get("ok") is not True:
        win_tpm_delete(key_name, runner=runner, which=which)
        return {"ok": False, "error": (parsed or {}).get("error") or err or "Could not create TPM key."}
    cipher_b64 = parsed.get("cipherB64")
    try:
        cipher = base64.b64decode(cipher_b64 or "", validate=True)
    except (ValueError, binascii.Error):
        cipher = b""
    if not cipher:
        win_tpm_delete(key_name, runner=runner, which=which)
        return {"ok": False, "error": "TPM returned invalid ciphertext."}
    plain, verr = _win_tpm_decrypt_raw(key_name, cipher, runner=runner, which=which)
    if plain is None or not hmac.compare_digest(plain, secret):
        win_tpm_delete(key_name, runner=runner, which=which)
        return {"ok": False, "error": verr or "TPM key round-trip verification failed."}
    blob = {
        "backend": "win-tpm",
        "v": 1,
        "keyName": key_name,
        "blobB64": cipher_b64,
    }
    return {
        "ok": True,
        "secret": base64.b64encode(secret).decode("ascii"),
        "blob": blob,
    }


def _win_tpm_derive_parsed(parsed, runner=None, which=None):
    if not win_tpm_available(runner=runner, which=which):
        return {"ok": False, "error": "TPM 2.0 (Microsoft Platform Crypto Provider) is not available."}
    try:
        cipher = base64.b64decode(parsed["blobB64"], validate=True)
    except Exception:
        return {"ok": False, "error": "Malformed TPM device key."}
    if not cipher:
        return {"ok": False, "error": "Malformed TPM device key."}
    plain, err = _win_tpm_decrypt_raw(parsed["keyName"], cipher, runner=runner, which=which)
    if plain is None:
        return {"ok": False, "error": err or "Could not unseal TPM secret."}
    if len(plain) != TPM_SECRET_BYTES:
        return {"ok": False, "error": "TPM unsealed an invalid device key."}
    return {"ok": True, "secret": base64.b64encode(plain).decode("ascii")}


# ---------------------------------------------------------------------------
# Platform-dispatched device binding API (used by the native host)
# ---------------------------------------------------------------------------

def device_bind_status(platform_name=None, runner=None, which=None):
    plat = platform_name or _current_platform()
    if plat == "win32":
        return {"ok": True, "available": win_tpm_available(runner=runner, which=which)}
    if plat == "linux":
        return {"ok": True, "available": tpm2_available(runner=runner, which=which)}
    return {"ok": True, "available": False}


def device_bind_create(platform_name=None, runner=None, which=None):
    plat = platform_name or _current_platform()
    if plat == "linux":
        return tpm2_create(runner=runner, which=which)
    if plat == "win32":
        return win_tpm_create(runner=runner, which=which)
    return {"ok": False, "error": "Device binding is not supported on this platform."}


def device_bind_derive(blob_raw, platform_name=None, runner=None, which=None):
    plat = platform_name or _current_platform()
    try:
        parsed = _load_blob(blob_raw)
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"Malformed device key: {exc}"}
    backend = parsed.get("backend")
    if backend == "tpm2":
        if plat != "linux":
            return {"ok": False, "error": "TPM2 device binding is only supported on Linux."}
        return _tpm2_derive_parsed(parsed, runner=runner, which=which)
    if backend == "win-tpm":
        if plat != "win32":
            return {"ok": False, "error": "Windows TPM device binding is only supported on Windows."}
        return _win_tpm_derive_parsed(parsed, runner=runner, which=which)
    return {"ok": False, "error": "Unsupported device key backend for this platform."}


def device_key_cleanup(blob_raw, platform_name=None, runner=None, which=None):
    """Delete external TPM key material associated with a device-key blob."""
    plat = platform_name or _current_platform()
    if plat != "win32":
        return {"ok": True}
    if (runner is not None or which is not None) and not _powershell_path(which):
        return {"ok": True}
    try:
        parsed = _load_blob(blob_raw)
    except Exception:
        return {"ok": True}
    if parsed.get("backend") != "win-tpm":
        return {"ok": True}
    try:
        deleted = win_tpm_delete(parsed["keyName"], runner=runner, which=which)
    except Exception:
        deleted = False
    return {"ok": True, "deleted": deleted}


# ---------------------------------------------------------------------------
# Top-level quick unlock API (used by the native host)
# ---------------------------------------------------------------------------

def bio_status(vault_dir=None, runner=None, which=None, platform_name=None, touchid_runner=None):
    plat = platform_name or _current_platform()
    if plat == "darwin":
        if touchid_runner is None:
            return {"ok": True, "available": False, "enrolled": False,
                    "label": BIO_LABEL_DARWIN, "entryVerification": False}
        res = _delegate_touchid(touchid_runner, ["check"], timeout=10)
        return {
            "ok": True,
            "available": bool(res.get("available")),
            "enrolled": bool(res.get("enrolled")),
            "label": res.get("label") or BIO_LABEL_DARWIN,
            "entryVerification": res.get("entryVerification") is True,
        }
    if plat == "win32":
        return win_bio_status(vault_dir=vault_dir, runner=runner, which=which)
    if plat == "linux":
        return linux_bio_status(runner=runner, which=which)
    return {"ok": True, "available": False, "enrolled": False,
            "label": "Quick unlock", "entryVerification": False}


def bio_verify_entry(runner=None, which=None, platform_name=None, touchid_runner=None):
    plat = platform_name or _current_platform()
    if plat == "darwin":
        res = _delegate_touchid(touchid_runner, ["verify-entry"], timeout=60)
        verified = res.get("ok") is True and res.get("verified") is True
        return {"ok": verified, "verified": verified}
    if plat == "win32":
        res = win_hello_prompt("Falsefloor \u00b7 Windows Hello", runner=runner, which=which)
        verified = res.get("ok") is True and res.get("verified") is True
        out = {"ok": verified, "verified": verified}
        if not verified:
            out["error"] = res.get("error") or "Windows Hello verification failed."
            if res.get("cancelled"):
                out["cancelled"] = True
        return out
    return {"ok": False, "verified": False,
            "error": "Touch ID verification is not available on this platform."}


def bio_enroll(secret, vault_dir=None, runner=None, which=None, platform_name=None,
               touchid_runner=None, protect=None):
    plat = platform_name or _current_platform()
    if not isinstance(secret, str) or not secret:
        return {"ok": False, "error": "Invalid password"}
    if plat == "darwin":
        return _delegate_touchid(touchid_runner, ["enroll"], timeout=60, stdin_text=secret)
    if plat == "win32":
        return win_bio_enroll(secret, vault_dir=vault_dir, runner=runner, which=which, protect=protect)
    if plat == "linux":
        return linux_bio_enroll(secret, runner=runner, which=which)
    return {"ok": False, "error": "Quick unlock is not supported on this platform."}


def bio_unlock(vault_dir=None, runner=None, which=None, platform_name=None,
               touchid_runner=None, unprotect=None):
    plat = platform_name or _current_platform()
    if plat == "darwin":
        return _delegate_touchid(touchid_runner, ["unlock"], timeout=60)
    if plat == "win32":
        return win_bio_unlock(vault_dir=vault_dir, runner=runner, which=which, unprotect=unprotect)
    if plat == "linux":
        return linux_bio_unlock(runner=runner, which=which)
    return {"ok": False, "error": "Quick unlock is not supported on this platform."}


def bio_clear(vault_dir=None, runner=None, which=None, platform_name=None, touchid_runner=None):
    plat = platform_name or _current_platform()
    if plat == "darwin":
        if touchid_runner is None:
            return {"ok": True}
        res = _delegate_touchid(touchid_runner, ["clear"], timeout=5)
        return {"ok": res.get("ok") is not False}
    if plat == "win32":
        return win_bio_clear(vault_dir=vault_dir)
    if plat == "linux":
        return linux_bio_clear(runner=runner, which=which)
    return {"ok": True}


def quick_unlock_combined(blob_raw, vault_dir=None, platform_name=None, runner=None, which=None,
                          touchid_runner=None, unprotect=None):
    """Single user-presence quick unlock plus TPM/Secure-Enclave device-key derive."""
    plat = platform_name or _current_platform()
    bio = bio_unlock(
        vault_dir=vault_dir, runner=runner, which=which, platform_name=plat,
        touchid_runner=touchid_runner, unprotect=unprotect,
    )
    if bio.get("ok") is not True or not bio.get("secret"):
        out = {"ok": False, "error": bio.get("error") or "Quick unlock verification failed."}
        if bio.get("cancelled"):
            out["cancelled"] = True
        return out
    derived = device_bind_derive(blob_raw, platform_name=plat, runner=runner, which=which)
    if derived.get("ok") is not True or not derived.get("secret"):
        return {"ok": False, "error": derived.get("error") or "Could not unseal device key."}
    return {"ok": True, "secret": bio["secret"], "deviceSecret": derived["secret"]}
