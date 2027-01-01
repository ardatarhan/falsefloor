import test from 'node:test';
import assert from 'node:assert/strict';
import { EXPORT_CATEGORIES, exportVaultFiles } from '../extension/src/export.js';

const NOW = Date.UTC(2027, 0, 2, 15, 4, 5); // 2027-01-02T15:04:05.000Z
const DAY = '2027-01-02';
const CSV_MIME = 'text/csv;charset=utf-8';

const vault = {
  passwords: [
    { id: 'p1', title: 'Mail', username: 'alice', password: 'p=1+2', url: 'https://mail.example', notes: 'hello', touchRequired: false },
    { id: 'p2', title: 'Protected', username: 'bob', password: 'hidden-secret', url: 'https://bank.example', notes: 'nope', touchRequired: true },
    { id: 'p3', title: 'Bank', username: 'carol', password: 'pw,with"quotes', url: 'https://bank.example', notes: 'line1\nline2', touchRequired: false },
  ],
  notes: [
    { id: 'n1', title: 'Recovery', content: '=HYPERLINK("http://evil")' },
    { id: 'n2', title: 'Plain', content: 'normal note' },
  ],
  cards: [
    { id: 'c1', title: 'Visa', holder: 'Alice A', number: '4111111111111111', expiry: '12/30', cvv: '123', notes: 'personal' },
  ],
  identities: [
    { id: 'i1', title: 'Home', name: 'Alice A', email: 'a@example.org', phone: '+1555', address: '1 Main St', idNumber: 'ID-1', notes: 'n' },
  ],
  bookmarks: [
    { id: 'b1', title: 'Site', url: 'https://example.org' },
  ],
  totp: [
    { id: 't1', issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1', createdAt: 1 },
  ],
  passkeys: [
    {
      id: 'k1', title: 'GitHub passkey', rpId: 'github.com', userName: 'alice', algorithm: 'ES256',
      credentialId: 'cred-1', publicKeyPem: '-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----',
      createdAt: 1234567890, privateJwk: { d: 'PRIVATE-JWK-SECRET', kty: 'EC' }, signCount: 7,
    },
  ],
  files: [{ id: 'f1', title: 'Doc', fileName: 'secret.txt', mime: 'text/plain', base64: 'RklMRS1CQVNFNjQ=' }],
  cookies: [{ id: 'ck1', name: 'sid', value: 'COOKIE-SECRET' }],
  history: [{ id: 'h1', url: 'https://private.example/HISTORY-SECRET', visitedAt: 1 }],
  trash: [{ id: 'tr1', field: 'notes', item: { title: 'Deleted', content: 'TRASH-SECRET' }, deletedAt: NOW }],
  settings: { theme: 'dark' },
};

const splitCsv = text => {
  assert.equal(text.charCodeAt(0), 0xFEFF, 'CSV must begin with UTF-8 BOM');
  const body = text.slice(1);
  assert.ok(body.endsWith('\r\n'));
  const rows = [];
  let row = [], cell = '', quoted = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (quoted) {
      if (ch === '"') {
        if (body[i + 1] === '"') { cell += '"'; i++; } else quoted = false;
      } else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\r' && body[i + 1] === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; i++; }
    else cell += ch;
  }
  assert.equal(quoted, false);
  return rows;
};

test('EXPORT_CATEGORIES lists categories in canonical order without files', () => {
  assert.deepEqual(EXPORT_CATEGORIES, ['passwords', 'notes', 'cards', 'identities', 'bookmarks', 'totp', 'passkeys']);
  assert.equal(Object.isFrozen(EXPORT_CATEGORIES), true);
});

test('exportVaultFiles emits ordered JSON export with fixed rows and no secrets beyond selected data', () => {
  const { files, skipped } = exportVaultFiles(vault, { categories: EXPORT_CATEGORIES, format: 'json', now: NOW });
  assert.equal(skipped, 1);
  assert.equal(files.length, 1);
  const [file] = files;
  assert.equal(file.category, 'all');
  assert.equal(file.filename, `falsefloor-export-${DAY}.json`);
  assert.equal(file.mime, 'application/json');

  const json = JSON.parse(file.content);
  assert.deepEqual(Object.keys(json), ['format', 'version', 'exportedAt', 'categories']);
  assert.equal(json.format, 'falsefloor.plain-export');
  assert.equal(json.version, 1);
  assert.equal(json.exportedAt, new Date(NOW).toISOString());
  assert.deepEqual(Object.keys(json.categories), EXPORT_CATEGORIES);

  assert.deepEqual(json.categories.passwords, [
    { title: 'Mail', username: 'alice', password: 'p=1+2', url: 'https://mail.example', notes: 'hello' },
    { title: 'Bank', username: 'carol', password: 'pw,with"quotes', url: 'https://bank.example', notes: 'line1\nline2' },
  ]);
  assert.deepEqual(json.categories.notes, [
    { title: 'Recovery', content: '=HYPERLINK("http://evil")' },
    { title: 'Plain', content: 'normal note' },
  ]);
  assert.deepEqual(json.categories.cards, [
    { title: 'Visa', holder: 'Alice A', number: '4111111111111111', expiry: '12/30', cvv: '123', notes: 'personal' },
  ]);
  assert.deepEqual(json.categories.identities, [
    { title: 'Home', name: 'Alice A', email: 'a@example.org', phone: '+1555', address: '1 Main St', idNumber: 'ID-1', notes: 'n' },
  ]);
  assert.deepEqual(json.categories.bookmarks, [{ title: 'Site', url: 'https://example.org' }]);
  assert.deepEqual(json.categories.totp, [
    { issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1' },
  ]);
  assert.deepEqual(json.categories.passkeys, [
    {
      title: 'GitHub passkey', rpId: 'github.com', userName: 'alice', credentialId: 'cred-1',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----', algorithm: 'ES256', createdAt: 1234567890,
    },
  ]);

  const dump = JSON.stringify(json);
  for (const forbidden of [
    'hidden-secret', 'PRIVATE-JWK-SECRET', 'privateJwk', 'signCount', 'RklMRS1CQVNFNjQ=',
    'COOKIE-SECRET', 'HISTORY-SECRET', 'TRASH-SECRET', 'Deleted', 'secret.txt', 'theme',
  ]) {
    assert.ok(!dump.includes(forbidden), `JSON export must not contain ${forbidden}`);
  }
  // Row projection stays exact: only requested category rows appear.
  for (const [category, rows] of Object.entries(json.categories)) {
    for (const row of rows) {
      assert.ok(!('id' in row) && !('touchRequired' in row));
      if (category !== 'passkeys') assert.ok(!('createdAt' in row));
    }
  }
});

test('exportVaultFiles JSON honors category subset in canonical order and counts only selected skips', () => {
  const { files, skipped } = exportVaultFiles(vault, { categories: ['notes', 'passwords'], format: 'json', now: NOW });
  assert.equal(skipped, 1);
  const json = JSON.parse(files[0].content);
  assert.deepEqual(Object.keys(json.categories), ['passwords', 'notes']);
  assert.equal(json.categories.passwords.length, 2);

  const notesOnly = exportVaultFiles(vault, { categories: ['notes'], format: 'json', now: NOW });
  assert.equal(notesOnly.skipped, 0);
  assert.deepEqual(Object.keys(JSON.parse(notesOnly.files[0].content).categories), ['notes']);

  const empty = exportVaultFiles({}, { categories: ['cards'], format: 'json', now: NOW });
  assert.deepEqual(JSON.parse(empty.files[0].content).categories, { cards: [] });
  assert.equal(empty.skipped, 0);
});

test('exportVaultFiles emits RFC 4180 CSV per category with BOM, CRLF, fixed columns and formula neutralization', () => {
  const { files, skipped } = exportVaultFiles(vault, { categories: EXPORT_CATEGORIES, format: 'csv', now: NOW });
  assert.equal(skipped, 1);
  assert.deepEqual(files.map(f => f.category), EXPORT_CATEGORIES);
  for (const file of files) {
    assert.equal(file.filename, `falsefloor-${file.category}-${DAY}.csv`);
    assert.equal(file.mime, CSV_MIME);
  }
  const by = Object.fromEntries(files.map(f => [f.category, f]));

  const expectedHeaders = {
    passwords: ['title', 'username', 'password', 'url', 'notes'],
    notes: ['title', 'content'],
    cards: ['title', 'holder', 'number', 'expiry', 'cvv', 'notes'],
    identities: ['title', 'name', 'email', 'phone', 'address', 'idNumber', 'notes'],
    bookmarks: ['title', 'url'],
    totp: ['issuer', 'account', 'secret', 'digits', 'period', 'algorithm'],
    passkeys: ['title', 'rpId', 'userName', 'credentialId', 'publicKeyPem', 'algorithm', 'createdAt'],
  };
  for (const [category, header] of Object.entries(expectedHeaders)) {
    const rows = splitCsv(by[category].content);
    assert.deepEqual(rows[0], header, `${category} header`);
  }

  assert.deepEqual(splitCsv(by.passwords.content), [
    ['title', 'username', 'password', 'url', 'notes'],
    ['Mail', 'alice', 'p=1+2', 'https://mail.example', 'hello'],
    ['Bank', 'carol', 'pw,with"quotes', 'https://bank.example', 'line1\nline2'],
  ]);
  assert.deepEqual(splitCsv(by.notes.content), [
    ['title', 'content'],
    ['Recovery', '\'=HYPERLINK("http://evil")'],
    ['Plain', 'normal note'],
  ]);
  assert.deepEqual(splitCsv(by.cards.content), [
    ['title', 'holder', 'number', 'expiry', 'cvv', 'notes'],
    ['Visa', 'Alice A', '4111111111111111', '12/30', '123', 'personal'],
  ]);
  assert.deepEqual(splitCsv(by.identities.content), [
    ['title', 'name', 'email', 'phone', 'address', 'idNumber', 'notes'],
    ['Home', 'Alice A', 'a@example.org', "'+1555", '1 Main St', 'ID-1', 'n'],
  ]);
  // Leading + is neutralized in CSV cells, even when it is the only character class.
  assert.deepEqual(splitCsv(by.bookmarks.content), [
    ['title', 'url'],
    ['Site', 'https://example.org'],
  ]);
  assert.deepEqual(splitCsv(by.totp.content), [
    ['issuer', 'account', 'secret', 'digits', 'period', 'algorithm'],
    ['GitHub', 'alice', 'JBSWY3DPEHPK3PXP', '6', '30', 'SHA-1'],
  ]);
  assert.deepEqual(splitCsv(by.passkeys.content), [
    ['title', 'rpId', 'userName', 'credentialId', 'publicKeyPem', 'algorithm', 'createdAt'],
    // Leading '-' is neutralized like every formula prefix, even for PEM text.
    ['GitHub passkey', 'github.com', 'alice', 'cred-1', "'-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----", 'ES256', '1234567890'],
  ]);

  for (const file of files) {
    const dump = file.content;
    for (const forbidden of [
      'hidden-secret', 'PRIVATE-JWK-SECRET', 'privateJwk', 'signCount', 'RklMRS1CQVNFNjQ=',
      'COOKIE-SECRET', 'HISTORY-SECRET', 'TRASH-SECRET', 'Deleted', 'secret.txt',
    ]) {
      assert.ok(!dump.includes(forbidden), `${file.category} CSV must not contain ${forbidden}`);
    }
  }
});

test('CSV quotes fields containing commas, quotes and newlines and neutralizes all formula prefixes', () => {
  const data = {
    bookmarks: [
      { title: '=1+1', url: 'https://example.org' },
      { title: '+SUM(A1:A2)', url: 'https://example.org' },
      { title: '-2+3', url: 'https://example.org' },
      { title: '@cmd', url: 'https://example.org' },
      { title: 'safe=1', url: 'https://example.org' },
      { title: '\t=1', url: 'https://example.org' },
      { title: '=1,2', url: 'https://example.org' },
      { title: 'he said "=hi"', url: 'https://example.org' },
      { title: '', url: '' },
    ],
  };
  const { files } = exportVaultFiles(data, { categories: ['bookmarks'], format: 'csv', now: NOW });
  const content = files[0].content;
  assert.ok(content.startsWith('\uFEFFtitle,url\r\n'));
  assert.ok(content.includes("'=1+1,https://example.org\r\n"));
  assert.ok(content.includes("'+SUM(A1:A2),https://example.org\r\n"));
  assert.ok(content.includes("'-2+3,https://example.org\r\n"));
  assert.ok(content.includes("'@cmd,https://example.org\r\n"));
  assert.ok(content.includes('safe=1,https://example.org\r\n'));
  // Tab-leading cells are not among the requested formula prefixes; quote rules still apply.
  assert.ok(content.includes('"he said ""=hi""",https://example.org\r\n'));
  assert.ok(content.includes('"\'=1,2",https://example.org\r\n'));
  assert.ok(content.includes('"\'=hi"') === false);
  const rows = splitCsv(content);
  assert.deepEqual(rows.map(r => r[0]), [
    'title', "'=1+1", "'+SUM(A1:A2)", "'-2+3", "'@cmd", 'safe=1', '\t=1', "'=1,2", 'he said "=hi"', '',
  ]);
});

test('CSV handles empty categories with header and CRLF only', () => {
  const { files, skipped } = exportVaultFiles({}, { categories: ['cards', 'totp'], format: 'csv', now: NOW });
  assert.equal(skipped, 0);
  assert.equal(files.length, 2);
  assert.equal(files[0].content, '\uFEFFtitle,holder,number,expiry,cvv,notes\r\n');
  assert.equal(files[1].content, '\uFEFFissuer,account,secret,digits,period,algorithm\r\n');
  assert.equal(files[0].filename, `falsefloor-cards-${DAY}.csv`);
});

test('exportVaultFiles validates format, categories, timestamp and vault data', () => {
  const opts = { categories: ['notes'], format: 'json', now: NOW };
  for (const format of ['xml', '', null, undefined, 'CSV', 'JSON']) {
    assert.throws(() => exportVaultFiles(vault, { ...opts, format }), /format/i);
  }
  for (const categories of [
    [], null, undefined, 'notes', ['notes', 'notes'], ['files'], ['cookies'], ['history'],
    ['notes', 'unknown'], ['notes', 1], ['notes', ''], ['notes', '__proto__'], ['notes', '../x'],
  ]) {
    assert.throws(() => exportVaultFiles(vault, { ...opts, categories }), /categor|invalid/i);
  }
  assert.throws(() => exportVaultFiles(null, opts), /vault|data/i);
  assert.throws(() => exportVaultFiles('x', opts), /vault|data/i);
  assert.throws(() => exportVaultFiles(vault, { ...opts, now: NaN }), /time|date|now/i);
  assert.throws(() => exportVaultFiles(vault, { ...opts, now: '2027-01-02' }), /time|date|now/i);
  assert.throws(() => exportVaultFiles(vault, { ...opts, format: 'json', categories: undefined }), /categor/i);
});

test('exportVaultFiles skips touchRequired rows in every category and never mutates input', () => {
  const data = {
    passwords: [
      { title: 'Open', username: 'u', password: 'p', url: '', notes: '' },
      { title: 'Locked', username: 'u2', password: 'secret', url: '', notes: '', touchRequired: true },
    ],
    notes: [
      { title: 'Locked note', content: 'secret', touchRequired: true },
      { title: 'Visible note', content: 'ok' },
    ],
  };
  const snapshot = structuredClone(data);
  const json = exportVaultFiles(data, { categories: ['passwords', 'notes'], format: 'json', now: NOW });
  assert.equal(json.skipped, 2);
  const parsed = JSON.parse(json.files[0].content);
  assert.deepEqual(parsed.categories.passwords.map(r => r.title), ['Open']);
  assert.deepEqual(parsed.categories.notes.map(r => r.title), ['Visible note']);
  const csv = exportVaultFiles(data, { categories: ['passwords', 'notes'], format: 'csv', now: NOW });
  assert.equal(csv.skipped, 2);
  assert.ok(!csv.files.map(f => f.content).join('\n').includes('secret'));
  assert.deepEqual(data, snapshot);
});
