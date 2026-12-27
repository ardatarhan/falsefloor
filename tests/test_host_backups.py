"""Exercise managed snapshots and size negotiation through an isolated native host."""

import base64
import hashlib
import json
import os
import secrets
import unittest
from pathlib import Path

if __package__:
    from .test_host_transactions import HostFixture, _commit, _write_chunks, CHUNK_SIZE
else:
    from test_host_transactions import HostFixture, _commit, _write_chunks, CHUNK_SIZE


class ManagedBackups(unittest.TestCase):
    def setUp(self):
        self.fx = HostFixture()
        self.addCleanup(self.fx.close)
        self.root = Path(self.fx.vault_dir)
        self.root.mkdir()
        self.vault = self.root / 'vault.bin'
        self.copies = self.root / 'backups'
        self.original = b'A' * 2097152
        self.vault.write_bytes(self.original)
        self.rev = hashlib.sha256(self.original).hexdigest()

    def request(self, cmd, **fields):
        return self.fx.send(dict(cmd=cmd, **fields))

    def create(self, kind='manual'):
        response = self.request('backup_create', kind=kind, expectedRevision=self.rev)
        self.assertTrue(response['ok'], response)
        return response['item']

    def test_sizes_and_reading_older_smaller_snapshot(self):
        self.vault.unlink()
        self.assertTrue(self.request('read_chunk')['managedBackups'])
        self.vault.write_bytes(self.original)
        old = self.create()
        for size in (4194304, 8388608):
            tx = secrets.token_hex(16)
            payload = b'B' * size
            for offset in range(0, size, CHUNK_SIZE):
                chunk = base64.b64encode(payload[offset:offset + CHUNK_SIZE]).decode()
                r = self.request('write_chunk', transactionId=tx, offset=offset, data=chunk, totalSize=size)
                self.assertTrue(r['ok'], r)
            self.assertFalse(_commit(self.fx, tx, self.rev)['ok'])
            self.assertFalse(_commit(self.fx, tx, self.rev, totalSize=2097152)['ok'])
            self.assertTrue(_commit(self.fx, tx, self.rev, totalSize=size)['ok'])
            self.rev = hashlib.sha256(payload).hexdigest()
            ping = self.request('ping')
            self.assertTrue(ping['managedBackups'])
            self.assertEqual(ping['containerSize'], size)
            self.assertEqual(ping['revision'], self.rev)
            read = self.request('read_chunk', offset=size - 1, length=1)
            self.assertEqual(read['totalSize'], size)
            self.assertEqual(base64.b64decode(read['data']), b'B')
            self.assertFalse(self.request('read_chunk', offset=size, length=1)['ok'])
            self.assertEqual(self.create('safety')['size'], size)
        read = self.request('backup_read', id=old['id'], offset=2097151, length=1)
        self.assertEqual(read['totalSize'], 2097152)
        self.assertEqual(read['revision'], old['revision'])
        self.assertEqual(base64.b64decode(read['data']), b'A')
        self.assertFalse(self.request('backup_read', id=old['id'], offset=2097152, length=1)['ok'])

    def test_size_bound_to_transaction_and_checked_against_disk(self):
        tx = secrets.token_hex(16)
        fields = dict(transactionId=tx, offset=0, data='YQ==')
        for bad in (None, True, 4194304.0, 3145728, '2097152'):
            self.assertFalse(self.request('write_chunk', **fields, totalSize=bad)['ok'])
        self.assertTrue(self.request('write_chunk', **fields, totalSize=4194304)['ok'])
        fields['offset'] = 1
        self.assertFalse(self.request('write_chunk', **fields)['ok'])
        self.assertFalse(self.request('write_chunk', **fields, totalSize=8388608)['ok'])
        self.assertFalse(_commit(self.fx, tx, self.rev, totalSize=4194304)['ok'])
        tx = secrets.token_hex(16)
        _write_chunks(self.fx, tx, self.original)
        with (self.root / f'vault.bin.tx-{tx}.part').open('r+b') as staged:
            staged.truncate(4194304)
        self.assertFalse(_commit(self.fx, tx, self.rev)['ok'])
        self.assertEqual(self.vault.read_bytes(), self.original)

    def test_invalid_requests_and_integrity(self):
        self.assertFalse(self.request('backup_create', kind='manual')['ok'])
        self.assertFalse(self.request('backup_create', kind='manual', expectedRevision='0' * 64)['ok'])
        self.assertFalse(self.request('backup_create', kind='../', expectedRevision=self.rev)['ok'])
        self.assertFalse(self.request('backup_policy', purgeOnPanic=1)['ok'])
        self.assertFalse(self.request('backup_read', id='../vault.bin', offset=0, length=1)['ok'])
        item = self.create('daily')
        self.assertEqual(self.create('daily'), item)
        path = next(self.copies.glob('*.bin'))
        with path.open('r+b') as f:
            f.seek(-1, os.SEEK_END)
            f.write(b'X')
        self.assertFalse(self.request('backup_list')['items'][0]['valid'])
        self.assertFalse(self.request('backup_read', id=item['id'], offset=0, length=1)['ok'])
        repaired = self.create('daily')
        self.assertTrue(repaired['valid'])
        self.assertEqual(self.request('backup_list')['items'], [repaired])

    def test_daily_retry_cleans_interrupted_private_upload_only(self):
        item = self.create('daily')
        part = self.copies / ('.ff-' + 'a' * 32 + '.part')
        personal = self.copies / 'personal.part'
        part.write_bytes(b'partial')
        personal.write_bytes(b'personal')
        self.assertEqual(self.create('daily'), item)
        self.assertFalse(part.exists())
        self.assertEqual(personal.read_bytes(), b'personal')

    def test_device_key_changes_invalidate_bound_and_unbound_snapshots(self):
        unbound = self.create()
        key = self.root / '.device_key'
        key.write_bytes(b'{"seKeyB64":"AAAA","peerPubB64":"BBBB"}')
        bound = self.create()
        key.write_bytes(b'{"seKeyB64":"CCCC","peerPubB64":"BBBB"}')
        for item in (bound, unbound):
            self.assertFalse(self.request('backup_read', id=item['id'], offset=0, length=1)['ok'])
        self.assertFalse(any(i['valid'] for i in self.request('backup_list')['items']))
        key.unlink()
        self.assertTrue(self.request('backup_read', id=unbound['id'], offset=0, length=1)['ok'])
        self.assertFalse(self.request('backup_read', id=bound['id'], offset=0, length=1)['ok'])

    def test_daily_retention_spans_seven_distinct_utc_days(self):
        # Age the real on-disk records instead of sleeping or changing the host clock.
        for days_ago in range(7, 0, -1):
            item = self.create('daily')
            path = next(self.copies.glob(f"*{item['id']}*.bin"))
            earlier = (19000 - days_ago) * 86400000
            path.rename(path.with_name(path.name.replace(str(item['createdAt']), str(earlier))))
        latest = self.create('daily')
        today = latest['createdAt'] // 86400000
        days = [item['createdAt'] // 86400000 for item in self.request('backup_list')['items']]
        self.assertEqual(days, [today, 18999, 18998, 18997, 18996, 18995, 18994])

    def test_linked_snapshot_does_not_overwrite_personal_copy(self):
        item = self.create()
        personal = self.root / 'personal.bin'
        os.link(next(self.copies.glob('*.bin')), personal)
        self.assertFalse(self.request('backup_read', id=item['id'], offset=0, length=1)['ok'])
        self.assertTrue(self.request('backup_purge')['ok'])
        self.assertEqual(personal.read_bytes(), self.original)

    def test_pending_panic_cannot_be_rolled_back_by_changing_policy(self):
        self.create()
        self.assertTrue(self.request('backup_policy', purgeOnPanic=False)['ok'])
        journal = self.root / '.pending'
        record = dict(txid='b' * 32, before='0' * 64, after=self.rev, action=None,
                      panic=True, purge=True)
        journal.write_text(json.dumps(record))
        self.assertEqual(self.request('backup_list')['items'], [])
        self.assertFalse(journal.exists())

    def test_independent_retention_and_scoped_purge(self):
        retained = [self.create('daily')]
        for kind in ('manual', 'safety'):
            retained.extend([self.create(kind) for _ in range(8)][1:])
        self.assertCountEqual(self.request('backup_list')['items'], retained)
        personal = self.copies / 'personal.bin'
        personal.write_bytes(b'personal')
        self.assertFalse(self.request('backup_purge', id='../')['ok'])
        self.assertCountEqual(self.request('backup_list')['items'], retained)
        self.assertTrue(self.request('backup_purge')['ok'])
        self.assertEqual(self.request('backup_list')['items'], [])
        self.assertEqual(personal.read_bytes(), b'personal')
        self.assertEqual(self.vault.read_bytes(), self.original)

    def test_restore_rotation_protects_source_and_recovers_interrupted_pruning(self):
        oldest = self.create('safety')
        for _ in range(6):
            self.create('safety')
        copy = self.request('backup_create', kind='safety', expectedRevision=self.rev,
                            protectId=oldest['id'])
        self.assertTrue(copy['ok'], copy)
        self.assertTrue(self.request('backup_read', id=oldest['id'], offset=0, length=1)['ok'])
        # Simulate one more publication with a crash before pruning.
        path = next(self.copies.glob('*.bin'))
        extra = path.with_name(path.name.replace(path.name.split('-')[1], secrets.token_hex(16)))
        extra.write_bytes(self.original)
        self.assertEqual(len(self.request('backup_list')['items']), 7)

    def test_panic_recovery_only_purges_after_rename(self):
        item = self.create()
        self.assertTrue(self.request('backup_list')['purgeOnPanic'])
        journal = self.root / '.pending'
        record = dict(txid='b' * 32, before=self.rev, after='0' * 64, action=None, panic=True)
        journal.write_text(json.dumps(record))
        self.assertEqual(self.request('backup_list')['items'], [item])
        record.update(before='0' * 64, after=self.rev)
        journal.write_text(json.dumps(record))
        self.assertEqual(self.request('backup_list')['items'], [])
        self.assertFalse(journal.exists())

    def test_failed_purge_replays_before_new_backup(self):
        item = self.create()
        journal = self.root / '.pending'
        record = dict(txid='b' * 32, before='0' * 64, after=self.rev, action=None,
                      panic=True, purge=True)
        journal.write_text(json.dumps(record))
        hidden = self.root / 'temporarily-offline'
        self.copies.rename(hidden)
        self.copies.write_bytes(b'not a directory')
        self.assertFalse(self.request('backup_list')['ok'])
        self.assertTrue(journal.exists())
        self.copies.unlink()
        hidden.rename(self.copies)
        fresh = self.create()
        self.assertNotEqual(item['id'], fresh['id'])
        self.assertEqual(self.request('backup_list')['items'], [fresh])
        self.assertFalse(journal.exists())

    def test_panic_opt_out_does_not_disable_reset(self):
        item = self.create()
        self.assertTrue(self.request('backup_policy', purgeOnPanic=False)['ok'])
        tx = secrets.token_hex(16)
        _write_chunks(self.fx, tx, b'C' * 2097152)
        panic = _commit(self.fx, tx, self.rev, shredFirst=True)
        self.assertTrue(panic['ok'], panic)
        self.assertFalse(self.request('shred_delete', expectedRevision=self.rev)['ok'])
        self.assertEqual(self.request('backup_list')['items'], [item])
        self.assertTrue(self.request('shred_delete', expectedRevision=panic['revision'])['ok'])
        listing = self.request('backup_list')
        self.assertEqual(listing['items'], [])
        self.assertTrue(listing['purgeOnPanic'])

    @unittest.skipIf(os.name == 'nt', 'symlink permissions vary on Windows')
    def test_symlink_folder_never_redirects_purge_or_create(self):
        self.create()
        other = self.root / 'personal'
        self.copies.rename(other)
        self.copies.symlink_to(other, target_is_directory=True)
        self.assertFalse(self.request('backup_purge')['ok'])
        self.assertFalse(self.request('backup_create', kind='manual', expectedRevision=self.rev)['ok'])
        self.assertEqual(next(other.glob('*.bin')).read_bytes(), self.original)
