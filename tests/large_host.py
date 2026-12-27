"""Run with python3 tests/large_host.py; HostFixture isolates all native data."""
import base64
import unittest
from pathlib import Path

if __package__:
    from .test_host_transactions import HostFixture, CHUNK_SIZE
else:
    from test_host_transactions import HostFixture, CHUNK_SIZE


class LargeHost(unittest.TestCase):
    def test_expanded_vault_and_backup_ranges(self):
        host = HostFixture()
        self.addCleanup(host.close)
        size_limit = 64 * 1024 * 1024
        self.assertEqual(host.send(dict(cmd='ping'))['maxContainerSize'], size_limit)
        self.assertEqual(host.send(dict(cmd='read_chunk'))['maxContainerSize'], size_limit)
        path = Path(host.vault_dir) / 'vault.bin'
        for mib in (16, 32, 64):
            size = mib * 1024 * 1024
            with path.open('wb') as vault:
                vault.seek(size - 1)
                vault.write(bytes([mib]))
            first = host.send(dict(cmd='read_chunk'))
            self.assertEqual(first['totalSize'], size)
            self.assertEqual(first['maxContainerSize'], size_limit)
            second = host.send(dict(cmd='read_chunk', offset=CHUNK_SIZE))
            self.assertEqual(second['revision'], first['revision'])
            with path.open('r+b') as vault:
                vault.seek(CHUNK_SIZE * 2)
                vault.write(b'X')
            updated = host.send(dict(cmd='read_chunk', offset=CHUNK_SIZE * 2))
            self.assertNotEqual(updated['revision'], first['revision'])
            snapshot = host.send(dict(cmd='backup_create', expectedRevision=updated['revision'], kind='manual'))['item']
            last = host.send(dict(cmd='backup_read', id=snapshot['id'], offset=size - 1, length=1))
            self.assertEqual(base64.b64decode(last['data']), bytes([mib]))
            self.assertFalse(host.send(dict(cmd='read_chunk', offset=size, length=1))['ok'])
        for size in (12 * 1024 * 1024, size_limit + 1, 128 * 1024 * 1024):
            with path.open('wb') as vault:
                vault.truncate(size)
            self.assertFalse(host.send(dict(cmd='read_chunk'))['ok'])
            self.assertFalse(host.send(dict(cmd='write_chunk', transactionId='a' * 32, offset=0,
                                            data='YQ==', totalSize=size))['ok'])


if __name__ == '__main__':
    unittest.main()
