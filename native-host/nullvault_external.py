"""Opt-in ciphertext mirrors. Only the native chooser supplies a destination.

The local ledger lives outside the encrypted container. Never discover files to
remove by scanning a user's disk. Only retire our recorded, intact copies.
"""

import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import nullvault_backups as backups
import nullvault_txn as txn

WARNING = 'External backup unavailable'
SETTINGS = 'external.json'
MARKER = '.falsefloor-volume'


def pick_folder():
    if sys.platform == 'darwin':
        command = ['/usr/bin/osascript', '-e', 'POSIX path of (choose folder)']
    elif sys.platform == 'win32':
        command = [os.path.join(os.environ['SystemRoot'], 'System32', 'WindowsPowerShell',
                                'v1.0', 'powershell.exe'), '-NoProfile', '-STA', '-Command',
                   '[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); '
                   'Add-Type -AssemblyName System.Windows.Forms; '
                   '$d = New-Object System.Windows.Forms.FolderBrowserDialog; '
                   'if ($d.ShowDialog() -eq "OK") { [Console]::WriteLine($d.SelectedPath) }']
    elif shutil.which('zenity'):
        command = ['zenity', '--file-selection', '--directory']
    else:
        command = ['kdialog', '--getexistingdirectory']
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    if result.returncode:
        if (sys.platform == 'darwin' and b'(-128)' in result.stderr) or (
                sys.platform.startswith('linux') and result.returncode == 1 and not result.stderr):
            return None
        raise OSError(WARNING)
    path = result.stdout.decode('utf-8')
    ending = '\r\n' if sys.platform == 'win32' else '\n'
    if path.endswith(ending):
        path = path[:-len(ending)]
    if not path and sys.platform == 'win32':
        return None
    if not os.path.isabs(path) or '\n' in path or '\r' in path:
        raise ValueError(WARNING)
    return path


def _save(vault_dir, settings):
    txn.write_record(Path(vault_dir) / SETTINGS, settings)
    txn.sync_dir(vault_dir)


def _load(vault_dir):
    try:
        fd = txn.open_secure(Path(vault_dir) / SETTINGS, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as file:
        settings = json.loads(file.read(65536))
    if not isinstance(settings, dict) or not isinstance(settings.get('copies'), list):
        raise ValueError(WARNING)
    return settings


def _destination(settings):
    root = Path(settings['path'])
    if (root.resolve(strict=True) != root or not root.is_dir() or
            root.stat().st_dev != root.parent.stat().st_dev):
        raise ValueError(WARNING)
    # Device numbers change across remounts. The random marker identifies the
    # exact folder, even when another volume reuses its previous mount point.
    marker = root / MARKER
    if not stat.S_ISREG(marker.lstat().st_mode):
        raise ValueError(WARNING)
    with os.fdopen(txn.open_secure(marker, os.O_RDONLY), 'rb') as file:
        if file.read(65) != settings['token'].encode('ascii'):
            raise ValueError(WARNING)
    return root


def choose(vault_dir, selected):
    parent = Path(selected).resolve(strict=True)
    vault = Path(vault_dir).resolve()
    if parent == vault or vault in parent.parents:
        raise ValueError(WARNING)
    root = parent / ('Falsefloor-' + secrets.token_hex(8))
    root.mkdir(mode=0o700)
    token = secrets.token_hex(32)
    fd = txn.open_secure(root / MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    with os.fdopen(fd, 'wb') as file:
        file.write(token.encode('ascii'))
        file.flush()
        os.fsync(file.fileno())
    txn.sync_dir(root)
    txn.sync_dir(parent)
    settings = dict(path=str(root), token=token, copies=[])
    _destination(settings)
    _save(vault_dir, settings)


def disable(vault_dir):
    try:
        (Path(vault_dir) / SETTINGS).unlink()
    except FileNotFoundError:
        return
    txn.sync_dir(vault_dir)


def status(vault_dir):
    response = dict(ok=True, enabled=False, path='', available=False, warning=None)
    try:
        settings = _load(vault_dir)
        if settings is None:
            response['available'] = bool(sys.platform in ('darwin','win32') or shutil.which('zenity') or shutil.which('kdialog'))
        else:
            response.update(enabled=True, path=settings['path'])
            root = _destination(settings)
            if not os.access(root, os.W_OK):
                raise OSError(WARNING)
            response['available'] = True
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        response['warning'] = WARNING
    return response


def _intact(root, entry):
    name = entry['name']
    if not re.fullmatch(r'(daily|manual)-[0-9]{13}-[a-f0-9]{32}\.vault', name):
        raise ValueError(WARNING)
    path = root / name
    try:
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == entry['size']:
            return txn.read_container(path)[0] == entry['revision']
    except FileNotFoundError:
        pass
    return False


def _publish(vault_dir, root, item, settings):
    # A reused daily snapshot may no longer match vault.bin. Stream that exact
    # managed snapshot instead; never export its binding or any other metadata.
    source, = (Path(vault_dir) / 'backups').glob(f"ff-{item['id']}-*.bin")
    stem = f"{item['kind']}-{item['createdAt']}-{secrets.token_hex(16)}"
    part = root / ('.' + stem + '.part')
    target = root / (stem + '.vault')
    fd = txn.open_secure(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, 'wb') as file:
            revision, size, _ = txn.read_container(source, destination=file)
            if revision != item['revision'] or size != item['size']:
                raise ValueError(WARNING)
            file.flush()
            os.fsync(file.fileno())
        if txn.read_container(part)[0] != revision:
            raise ValueError(WARNING)
        _destination(settings)
        if os.path.lexists(target):
            raise FileExistsError(WARNING)
        os.rename(part, target)
        txn.sync_dir(root)
    finally:
        try:
            part.unlink()
        except FileNotFoundError:
            pass
    return dict(name=target.name, id=item['id'], kind=item['kind'], size=size, revision=revision)


def mirror(vault_dir, item):
    if item['kind'] == 'safety':
        return None
    try:
        settings = _load(vault_dir)
        if settings is None:
            return None
        root = _destination(settings)
        copies = settings['copies']
        if not any(entry['id'] == item['id'] and _intact(root, entry) for entry in copies):
            newest = _publish(vault_dir, root, item, settings)
            copies = [newest] + [entry for entry in copies if entry['id'] != item['id']]
            # Record publication first: a failed prune must not make a retry
            # create another copy or forget which files belong to this vault.
            settings['copies'] = copies
            _save(vault_dir, settings)
        kept = []
        count = 0
        for entry in copies:
            if entry['kind'] == item['kind']:
                count += 1
                if count > backups.LIMIT:
                    if _intact(root, entry):
                        (root / entry['name']).unlink()
                        txn.sync_dir(root)
                    continue
            kept.append(entry)
        if len(kept) != len(copies):
            settings['copies'] = kept
            _save(vault_dir, settings)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return WARNING
    return None
