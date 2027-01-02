import test from 'node:test';
import assert from 'node:assert/strict';
import { searchVault, SEARCH_FIELDS, MAX_SEARCH_LIMIT } from '../extension/src/search.js';

const SECRETS = [
  'super-secret-password',
  'JBSWY3DPEHPK3PXP',
  '4111111111111111',
  'cvv-987',
  'note-private-content',
  'ID-PRIVATE-123',
  'private-jwk-d',
  'recovery-code-secret',
];

const vault = {
  passwords: [
    { id: 'p1', title: 'GitHub', username: 'alice', password: 'super-secret-password', url: 'https://github.com/login', notes: 'dev account', recoveryCodes: ['recovery-code-secret'] },
    { id: 'p2', title: 'GitLab', username: 'alice', password: 'other', url: 'https://gitlab.com', notes: '', touchRequired: true },
  ],
  totp: [
    { id: 't1', issuer: 'GitHub', account: 'alice@example.com', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1' },
  ],
  notes: [
    { id: 'n1', title: 'GitHub tokens', content: 'note-private-content' },
    { id: 'n2', title: 'Recovery', content: 'note-private-content' },
  ],
  bookmarks: [
    { id: 'b1', title: 'GitHub Docs', url: 'https://docs.github.com/', folder: 'Work' },
  ],
  cards: [
    { id: 'c1', title: 'Travel card', holder: 'Alice A', number: '4111111111111111', expiry: '12/30', cvv: 'cvv-987', notes: 'personal' },
  ],
  identities: [
    { id: 'i1', title: 'Home', name: 'Alice A', email: 'alice@example.com', phone: '+1555', address: '1 Main St', idNumber: 'ID-PRIVATE-123', notes: 'private' },
  ],
  passkeys: [
    { id: 'k1', title: 'GitHub passkey', rpId: 'github.com', userName: 'alice', privateJwk: { d: 'private-jwk-d' }, credentialId: 'cred-1' },
  ],
  files: [{ id: 'f1', title: 'Secret file', fileName: 'secret.txt', base64: 'RklMRQ==' }],
  history: [{ id: 'h1', title: 'GitHub visit', url: 'https://github.com' }],
  cookies: [{ name: 'sid', value: 'cookie-secret' }],
  trash: [{ id: 'tr1', field: 'notes', item: { title: 'GitHub trash', content: 'trash-secret' }, deletedAt: Date.now() }],
};

test('search matches case-insensitively across all supported fields and returns safe rows', () => {
  assert.deepEqual([...SEARCH_FIELDS], ['passwords', 'totp', 'notes', 'bookmarks', 'cards', 'identities', 'passkeys']);
  const results = searchVault(vault, 'github');
  const fields = new Set(results.map(row => row.field));
  for (const field of ['passwords', 'totp', 'notes', 'bookmarks', 'passkeys']) {
    assert.ok(fields.has(field), `expected a match in ${field}`);
  }
  assert.ok(!fields.has('files'), 'files are never searched');
  assert.ok(!fields.has('history') && !fields.has('cookies') && !fields.has('trash'));
  for (const row of results) {
    assert.deepEqual(Object.keys(row).sort(), ['detail', 'field', 'id', 'subtitle', 'title']);
    for (const value of Object.values(row)) assert.equal(typeof value, 'string');
  }
  // Case-insensitive: uppercase query matches too.
  assert.deepEqual(
    searchVault(vault, 'GITHUB').map(row => `${row.field}:${row.id}`),
    results.map(row => `${row.field}:${row.id}`),
  );
});

test('search output never contains secret values or key material', () => {
  const serialized = JSON.stringify(searchVault(vault, 'github', 100)) +
    JSON.stringify(searchVault(vault, 'alice', 100)) +
    JSON.stringify(searchVault(vault, 'travel', 100)) +
    JSON.stringify(searchVault(vault, 'card', 100)) +
    JSON.stringify(searchVault(vault, 'home', 100));
  assert.ok(serialized.includes('GitHub'));
  assert.ok(serialized.toLowerCase().includes('travel card'));
  for (const secret of SECRETS) {
    assert.ok(!serialized.includes(secret), `search leaked secret: ${secret}`);
  }
  assert.ok(!serialized.includes('411111'), 'card number prefix leaked');
  assert.ok(!serialized.includes('privateJwk'));
  // Notes content is never matched or returned.
  assert.deepEqual(searchVault(vault, 'note-private-content'), []);
  // Password values / card numbers / recovery codes are never searchable.
  assert.deepEqual(searchVault(vault, 'super-secret-password'), []);
  assert.deepEqual(searchVault(vault, '4111111111111111'), []);
  assert.deepEqual(searchVault(vault, 'recovery-code-secret'), []);
});

test('search is deterministic, capped, and respects limits', () => {
  const data = {
    passwords: Array.from({ length: 120 }, (_, i) => ({
      id: `p${i}`, title: `Service ${i}`, username: `user${i}`, password: `pw${i}`, url: `https://service${i}.example`,
    })),
  };
  const first = searchVault(data, 'service');
  const second = searchVault(data, 'service');
  assert.deepEqual(first, second);
  assert.equal(first.length, 20);
  assert.equal(searchVault(data, 'service', 5).length, 5);
  assert.equal(searchVault(data, 'service', 1000).length, MAX_SEARCH_LIMIT);
  assert.equal(MAX_SEARCH_LIMIT, 50);
  assert.equal(searchVault(data, 'service', 0).length, 1);
  assert.equal(searchVault(data, 'service', -3).length, 1);
  assert.equal(searchVault(data, 'service', Number.NaN).length, 20);
  // Empty or whitespace queries return no rows.
  for (const q of ['', '   ', null, undefined, 42]) assert.deepEqual(searchVault(data, q), []);
  // Non-object input is safe.
  for (const data of [null, undefined, 'x', []]) assert.deepEqual(searchVault(data, 'a'), []);
  // Malformed rows are skipped.
  const mixed = { passwords: [null, 'x', { id: '' }, { id: 'ok', title: 'Match', password: 'x' }] };
  assert.deepEqual(searchVault(mixed, 'match').map(r => r.id), ['ok']);
});

test('search ranks title prefix matches before secondary and multi-token queries require all tokens', () => {
  const data = {
    passwords: [
      { id: 'p1', title: 'My GitHub', username: 'bob', password: 'x', url: 'https://example.org' },
      { id: 'p2', title: 'GitHub', username: 'alice', password: 'x', url: 'https://github.com' },
    ],
  };
  const rows = searchVault(data, 'github');
  assert.equal(rows[0].id, 'p2');
  assert.equal(rows[1].id, 'p1');
  const multi = searchVault(vault, 'github alice');
  assert.ok(multi.length >= 2);
  assert.ok(multi.every(row => JSON.stringify(row).toLowerCase().includes('github')));
  assert.deepEqual(searchVault(vault, 'github nonexistenttoken'), []);
});

test('protected passwords search by metadata but never expose username in copy hint beyond safe fields', () => {
  const rows = searchVault(vault, 'gitlab');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, 'p2');
  assert.equal(rows[0].subtitle, 'Touch ID');
});
