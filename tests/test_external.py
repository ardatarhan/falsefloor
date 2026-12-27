"""Exercise native external backups with a temporary home and no real picker."""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'native-host'))
import nullvault_host as host


class ExternalBackups(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        env = patch.dict(os.environ, HOME=home.name, LOCALAPPDATA=home.name)
        env.start()
        self.addCleanup(env.stop)
        self.disk = Path(home.name) / 'Portable Disk'
        self.disk.mkdir()
        picker = patch.object(host.external, 'pick_folder', return_value=str(self.disk))
        self.picker = picker.start()
        self.addCleanup(picker.stop)
        self.vault = Path(host.get_vault_dir()) / 'vault.bin'
        self.data = b'a' * host.CONTAINER_SIZE
        self.vault.write_bytes(self.data)

    def backup(self, kind):
        return host.handle_request(dict(cmd='backup_create', kind=kind,
                                        expectedRevision=hashlib.sha256(self.data).hexdigest()))

    def choose(self):
        result = host.handle_request({'cmd': 'external_choose'})
        self.assertTrue(result['available'], result)
        return Path(result['path'])

    def test_new_target_can_be_chosen_and_reset_detaches_without_removing_copies(self):
        with patch.object(host.external.shutil, 'which', return_value='/usr/bin/zenity'):
            self.assertTrue(host.handle_request({'cmd': 'external_status'})['available'])
        root = self.choose()
        self.backup('manual')
        with patch.object(host, 'clear_biometrics_silent'), patch.object(host, 'disarm_watchdog'):
            result = host.handle_request(dict(cmd='shred_delete', expectedRevision=hashlib.sha256(self.data).hexdigest()))
        self.assertTrue(result['ok'], result)
        self.assertFalse(host.handle_request({'cmd': 'external_status'})['enabled'])
        self.assertEqual(next(root.glob('*.vault')).read_bytes(), self.data)

    def test_only_picker_can_enable_and_disable_keeps_files(self):
        self.assertFalse(host.handle_request({'cmd': 'external_choose', 'path': str(self.disk)})['ok'])
        self.picker.assert_not_called()
        self.backup('daily')
        self.assertFalse(list(self.disk.iterdir()))
        root = self.choose()
        self.assertEqual(root.parent, self.disk.resolve())
        self.picker.return_value = None
        self.assertEqual(self.choose(), root)
        self.backup('safety')
        self.assertFalse(list(root.glob('*.vault')))
        self.backup('manual')
        self.assertFalse(host.handle_request({'cmd': 'external_disable'})['enabled'])
        self.backup('manual')
        self.assertEqual([p.read_bytes() for p in root.glob('*.vault')], [self.data])

    def test_same_day_reconnect_copies_managed_bytes_not_new_live_revision(self):
        root = self.choose()
        away = self.disk.rename(self.disk.with_name('offline'))
        first = self.backup('daily')
        self.assertTrue(first['ok'] and first['externalWarning'])
        self.assertFalse(self.disk.exists())
        root.mkdir(parents=True)
        self.assertFalse(host.handle_request({'cmd': 'external_status'})['available'])
        self.assertTrue(self.backup('daily')['externalWarning'])
        self.assertFalse(list(root.iterdir()))
        root.rmdir()
        self.disk.rmdir()
        away.rename(self.disk)
        original = self.data
        self.data = b'b' * host.CONTAINER_SIZE
        self.vault.write_bytes(self.data)
        self.assertEqual(self.backup('daily')['item'], first['item'])
        self.assertNotIn('externalWarning', self.backup('daily'))
        self.assertEqual([p.read_bytes() for p in root.glob('*.vault')], [original])

    def test_retention_ignores_foreign_and_replaced_files(self):
        root = self.choose()
        self.backup('manual')
        replaced, = root.glob('*.vault')
        replaced.write_bytes(b'personal file')
        foreign = root / 'personal.vault'
        foreign.write_bytes(b'another file')
        with patch.object(host.backups, 'LIMIT', 2):
            for _ in range(3):
                self.assertNotIn('externalWarning', self.backup('manual'))
        self.assertEqual(replaced.read_bytes(), b'personal file')
        self.assertEqual(foreign.read_bytes(), b'another file')
        self.assertEqual(len(list(root.glob('*.vault'))), 4)
