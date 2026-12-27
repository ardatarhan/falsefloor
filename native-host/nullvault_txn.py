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
whose owning PID is gone are reaped when a new upload begins.
"""

import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import time

CONTAINER_SIZES = tuple(mib * 1048576 for mib in (2, 4, 8, 16, 32, 64))
MAX_CHUNK_BYTES = 262144
TXN_DIR_NAME = ".txn"
LOCK_FILE_NAME = ".lock"
TXN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
TXN_STALE_SECS = 3600  # one hour


def is_valid_txid(txid):
    return isinstance(txid, str) and bool(TXN_ID_RE.fullmatch(txid))


def _assert_not_symlink(path):
    if os.path.islink(path):
        raise ValueError(f"Refusing to operate on symlink: {path}")


def open_secure(path, flags, mode=0o600):
    _assert_not_symlink(path)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, mode)


# One native port processes one request at a time. Keep only the next offset
# and digests, never vault bytes or an open descriptor between requests.
_sequential_read = None


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_container(path, offset=0, length=0, destination=None):
    """Hash a stable container, optionally collecting a range or streaming a copy."""
    global _sequential_read
    previous, _sequential_read = _sequential_read, None
    fd = open_secure(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        initial = os.fstat(fd)
        size = initial.st_size
        if not stat.S_ISREG(initial.st_mode) or size not in CONTAINER_SIZES:
            raise ValueError(f"Invalid container size: {size}")
        if offset < 0 or length < 0 or offset + length > size:
            raise ValueError("Invalid chunk range")
        identity = _identity(initial)
        # Rehash the whole file for the final frame, arbitrary ranges, copies
        # and all non-transfer operations (including CAS and backup validation).
        sequential = (destination is None and length == MAX_CHUNK_BYTES
                      and offset % MAX_CHUNK_BYTES == 0 and offset + length < size)
        if sequential and previous and previous[:3] == (path, identity, offset):
            revision, hashes = previous[3:]
            f.seek(offset)
            data = f.read(length)
            if len(data) != length or hashlib.sha256(data).digest() != hashes[offset // MAX_CHUNK_BYTES]:
                raise ValueError("Vault changed during read")
        else:
            digest = hashlib.sha256()
            hashes = []
            data = b""
            for start in range(0, size, MAX_CHUNK_BYTES):
                chunk = f.read(MAX_CHUNK_BYTES)
                if len(chunk) != MAX_CHUNK_BYTES:
                    raise ValueError("Incomplete vault read")
                digest.update(chunk)
                if sequential:
                    hashes.append(hashlib.sha256(chunk).digest())
                if destination is not None:
                    destination.write(chunk)
                if length and start < offset + length and start + len(chunk) > offset:
                    data += chunk[max(0, offset - start):offset + length - start]
            revision = digest.hexdigest()
        # Windows path stat and handle stat can report different device IDs.
        # Reopen the path so replacement detection compares like with like.
        if os.name == "nt":
            with os.fdopen(open_secure(path, os.O_RDONLY), "rb") as current:
                final = os.fstat(current.fileno())
        else:
            final = os.stat(path, follow_symlinks=False)
        if _identity(final) != identity:
            raise ValueError("Vault changed during read")
        if sequential:
            _sequential_read = path, identity, offset + length, revision, hashes
        return revision, size, data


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




def write_txn_state(vault_dir, txid, record):
    path = txn_state_path(vault_dir, txid)
    write_record(path, record)


def sync_dir(path):
    if sys.platform != "win32":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_record(path, record):
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(path),
                                     delete=False) as f:
        json.dump(record, f, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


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

            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            acquired = True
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
