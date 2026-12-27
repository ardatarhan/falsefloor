"""Managed encrypted snapshots. All operations run under locked_vault_dir.

One rename publishes both the encrypted bytes and their metadata. Only files
in this namespace are managed. No device key material is copied; a digest
identifies the binding that must still be active when reading a snapshot.
"""

import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import nullvault_txn as txn

KINDS = ('daily', 'manual', 'safety')
DAY_MS = 86400000
LIMIT = 7
NAME = re.compile(r'ff-([a-f0-9]{32})-(daily|manual|safety)-([0-9]{13})-([1-9][0-9]{6,7})-'
                  r'([a-f0-9]{64})-(none|[a-f0-9]{64})\.bin')
PART = re.compile(r'\.ff-[a-f0-9]{32}\.part')
POLICY = '.keep-on-panic'


def _directory(vault_dir):
    root = Path(vault_dir) / 'backups'
    try:
        info = root.lstat()
    except FileNotFoundError:
        root.mkdir(mode=0o700)
        txn.sync_dir(vault_dir)
    else:
        if (not stat.S_ISDIR(info.st_mode) or
                (os.name == 'nt' and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            raise ValueError('Unsafe backup directory')
    return root


def _regular(path):
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def purge_on_panic(vault_dir):
    # Only an intact, explicit opt-out disables the default.
    marker = _directory(vault_dir) / POLICY
    try:
        return not (_regular(marker) and marker.stat().st_size == 0)
    except FileNotFoundError:
        return True


def set_policy(vault_dir, enabled):
    if type(enabled) is not bool:
        raise ValueError('Expected boolean purgeOnPanic')
    root = _directory(vault_dir)
    marker = root / POLICY
    if enabled:
        if os.path.lexists(marker):
            marker.unlink()
    elif purge_on_panic(vault_dir):
        os.close(txn.open_secure(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    txn.sync_dir(root)


@dataclass(frozen=True)
class Snapshot:
    path: Path
    id: str
    kind: str
    created: int
    size: int
    revision: str
    binding: str

    def read(self, binding, offset=0, length=0):
        if self.binding != (binding or 'none'):
            raise ValueError('Backup requires a different device binding')
        if not _regular(self.path):
            raise ValueError('Unsafe backup file')
        revision, size, data = txn.read_container(self.path, offset, length)
        if revision != self.revision or size != self.size:
            raise ValueError('Backup integrity check failed')
        return revision, size, data

    def valid(self, binding):
        try:
            self.read(binding)
            return True
        except (ValueError, OSError):
            return False

    def item(self, valid):
        return dict(id=self.id, kind=self.kind, createdAt=self.created, size=self.size,
                    revision=self.revision, valid=valid)


def _snapshots(root):
    entries = []
    for path in root.iterdir():
        match = NAME.fullmatch(path.name)
        if match:
            ident, kind, created, size, revision, binding = match.groups()
            if int(size) in txn.CONTAINER_SIZES:
                entries.append(Snapshot(path, ident, kind, int(created), int(size), revision, binding))
    return sorted(entries, key=lambda s: s.created, reverse=True)


def list_items(vault_dir, binding, shred):
    root = _directory(vault_dir)
    entries = _snapshots(root)
    # A crash can leave a newly published snapshot alongside seven older ones.
    for kind in KINDS:
        group = [s for s in entries if s.kind == kind]
        if len(group) > LIMIT:
            _prune(root, group[0], group, shred)
            entries = _snapshots(root)
    return [s.item(s.valid(binding)) for s in entries]


def read(vault_dir, ident, binding, offset, length):
    if not isinstance(ident, str) or not re.fullmatch('[a-f0-9]{32}', ident):
        raise ValueError('Invalid backup ID')
    matches = [s for s in _snapshots(_directory(vault_dir)) if s.id == ident]
    if len(matches) != 1:
        raise ValueError('Missing or ambiguous backup')
    return matches[0].read(binding, offset, length)


def _remove(path, shred):
    # Never overwrite the target of a link, or allocate based on a bogus size.
    if _regular(path) and path.stat().st_size <= max(txn.CONTAINER_SIZES):
        shred(path)
    path.unlink()


def purge(vault_dir, shred, reset=False):
    root = _directory(vault_dir)
    for path in root.iterdir():
        if NAME.fullmatch(path.name) or PART.fullmatch(path.name):
            _remove(path, shred)
    if reset:
        set_policy(vault_dir, True)
    txn.sync_dir(root)


def _prune(root, newest, existing, shred):
    kept = 1
    days = {newest.created // DAY_MS}
    removed = False
    for old in existing:
        if old == newest:
            continue
        old_day = old.created // DAY_MS
        if kept >= LIMIT or (newest.kind == 'daily' and old_day in days):
            _remove(old.path, shred)
            removed = True
        else:
            days.add(old_day)
            kept += 1
    if removed:
        txn.sync_dir(root)


def create(vault_dir, vault_path, kind, expected, binding, shred, protect_id=None):
    if kind not in KINDS or not isinstance(expected, str) or not re.fullmatch('[a-f0-9]{64}', expected):
        raise ValueError('Invalid backup kind or revision')
    root = _directory(vault_dir)
    # The vault lock excludes other copies, so these can only be crash debris.
    for path in root.iterdir():
        if PART.fullmatch(path.name):
            _remove(path, shred)
    existing = [s for s in _snapshots(root) if s.kind == kind]
    if protect_id is not None:
        if kind != 'safety' or not txn.is_valid_txid(protect_id):
            raise ValueError('Invalid recovery snapshot')
        # Never evict the selected source while preparing a replacement.
        existing.sort(key=lambda s: s.id != protect_id)
    now = time.time_ns() // 1000000
    day = now // DAY_MS
    if kind == 'daily':
        for snapshot in existing:
            if snapshot.created // DAY_MS == day and snapshot.valid(binding):
                if txn.read_container(vault_path)[0] != expected:
                    raise ValueError('Stale revision')
                _prune(root, snapshot, existing, shred)
                return snapshot.item(True)
    elif existing:
        now = max(now, max(s.created for s in existing) + 1)

    ident = secrets.token_hex(16)
    part = root / f'.ff-{ident}.part'
    fd = txn.open_secure(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, 'wb') as out:
            revision, size, _ = txn.read_container(vault_path, destination=out)
            if revision != expected:
                raise ValueError('Stale revision')
            out.flush()
            os.fsync(out.fileno())
        if txn.read_container(part)[0] != expected:
            raise ValueError('Backup verification failed')
        key = binding or 'none'
        path = root / f'ff-{ident}-{kind}-{now}-{size}-{revision}-{key}.bin'
        snapshot = Snapshot(path, ident, kind, now, size, revision, key)
        os.replace(part, path)
        txn.sync_dir(root)
    finally:
        if os.path.lexists(part):
            _remove(part, shred)

    # Publish and sync first: a failed copy must never evict a usable backup.
    _prune(root, snapshot, existing, shred)
    return snapshot.item(True)
