#!/usr/bin/env python3
"""Transaction bookkeeping and cross-process locking for the Falsefloor native host.

Each mutating caller allocates a 32-hex ``transactionId`` and threads it through
``write_chunk``/``write_commit``/``write_abort``/``se_prepare``/``se_abort``.
State and temp artifacts live under ``<vault_dir>/.txn/<txid>.json`` and the
sibling files ``vault.bin.tx-<txid>.part`` / ``.device_key.tx-<txid>.staged``
so two concurrent commits can never clobber each other's bytes.

``locked_vault_dir`` wraps destructive sections (``write_commit``,
``shred_delete``) with a cross-process advisory lock on ``<vault_dir>/.lock``
using fcntl on POSIX and msvcrt.locking on Windows. Stale transaction records
whose owning PID is gone are reaped at the top of every request.
"""

import contextlib
import json
import os
import re
import sys
import time

TXN_DIR_NAME = ".txn"
LOCK_FILE_NAME = ".lock"
TXN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
TXN_STALE_SECS = 3600  # one hour


def is_valid_txid(txid):
    return isinstance(txid, str) and bool(TXN_ID_RE.match(txid))


def _assert_not_symlink(path):
    if os.path.islink(path):
        raise ValueError(f"Refusing to operate on symlink: {path}")


def get_txn_dir(vault_dir):
    path = os.path.join(vault_dir, TXN_DIR_NAME)
    _assert_not_symlink(path)
    os.makedirs(path, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def txn_state_path(vault_dir, txid):
    path = os.path.join(get_txn_dir(vault_dir), f"{txid}.json")
    _assert_not_symlink(path)
    return path


def txn_vault_part(vault_dir, txid):
    path = os.path.join(vault_dir, f"vault.bin.tx-{txid}.part")
    _assert_not_symlink(path)
    return path


def txn_device_key_staged(vault_dir, txid):
    path = os.path.join(vault_dir, f".device_key.tx-{txid}.staged")
    _assert_not_symlink(path)
    return path


def _open_secure(path, flags, mode=0o600):
    _assert_not_symlink(path)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    return os.open(path, flags, mode)


def write_txn_state(vault_dir, txid, record):
    path = txn_state_path(vault_dir, txid)
    tmp = path + ".tmp"
    _assert_not_symlink(tmp)
    fd = _open_secure(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(record, f, separators=(",", ":"))
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    os.replace(tmp, path)


def load_txn_state(vault_dir, txid):
    path = txn_state_path(vault_dir, txid)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if isinstance(data, dict):
        return data
    return None


def touch_txn_state(vault_dir, txid, **updates):
    rec = load_txn_state(vault_dir, txid) or {}
    rec.update(updates)
    rec["last_chunk_at"] = int(time.time())
    write_txn_state(vault_dir, txid, rec)


def remove_txn_artifacts(vault_dir, txid, shred_fn):
    """Remove temp vault, staged device key and txn record for ``txid``.

    ``shred_fn`` is the host's in-place shredder so staged bytes are overwritten
    before unlink. Missing files are skipped silently.
    """

    for p in (txn_vault_part(vault_dir, txid), txn_device_key_staged(vault_dir, txid)):
        try:
            if os.path.exists(p) and not os.path.islink(p):
                try:
                    shred_fn(p)
                except OSError:
                    pass
                try:
                    os.remove(p)
                except OSError:
                    pass
        except OSError:
            pass
    path = txn_state_path(vault_dir, txid)
    try:
        if os.path.exists(path) and not os.path.islink(path):
            os.remove(path)
    except OSError:
        pass


def pid_is_alive(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        SYNCHRONIZE = 0x00100000
        WAIT_TIMEOUT = 0x00000102
        k = ctypes.windll.kernel32
        h = k.OpenProcess(SYNCHRONIZE, False, pid)
        if not h:
            return False
        try:
            return k.WaitForSingleObject(h, 0) == WAIT_TIMEOUT
        finally:
            k.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def reap_stale_txns(vault_dir, shred_fn, now=None, stale_secs=TXN_STALE_SECS):
    """Remove transaction records whose owner PID is dead AND older than stale."""

    now = now if now is not None else time.time()
    try:
        txn_dir = get_txn_dir(vault_dir)
    except (OSError, ValueError):
        return
    try:
        names = os.listdir(txn_dir)
    except OSError:
        return
    for name in names:
        if not name.endswith(".json"):
            continue
        txid = name[:-5]
        if not is_valid_txid(txid):
            continue
        rec = load_txn_state(vault_dir, txid)
        if rec is None:
            # Unreadable record: only remove once past the stale cutoff.
            p = os.path.join(txn_dir, name)
            try:
                age = now - os.path.getmtime(p)
            except OSError:
                continue
            if age >= stale_secs:
                remove_txn_artifacts(vault_dir, txid, shred_fn)
            continue
        last = rec.get("last_chunk_at") or rec.get("started_at") or 0
        try:
            last = float(last)
        except (TypeError, ValueError):
            last = 0.0
        if now - last < stale_secs:
            continue
        if pid_is_alive(rec.get("pid")):
            continue
        remove_txn_artifacts(vault_dir, txid, shred_fn)


@contextlib.contextmanager
def locked_vault_dir(vault_dir):
    """Cross-process exclusive lock held across destructive vault mutations."""

    lock_path = os.path.join(vault_dir, LOCK_FILE_NAME)
    _assert_not_symlink(lock_path)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o600)
    acquired = False
    try:
        if sys.platform == "win32":
            import msvcrt

            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                    acquired = True
                    break
                except OSError:
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            acquired = True
        yield
    finally:
        if acquired:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    os.lseek(fd, 0, 0)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass
