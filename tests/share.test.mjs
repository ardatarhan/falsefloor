import test from 'node:test';
import assert from 'node:assert/strict';
// The vendored UMD module registers as CommonJS in Node instead of a browser global.
import wasm from '../extension/src/vendor/hash-wasm-argon2.umd.min.js';
globalThis.hashwasm = wasm;
import {
  encryptShareItem, decryptShareItem, serializeShareFile, makeShareQrText, parseShareQrText,
} from '../extension/src/share.js';

const bytes = b64 => Buffer.from(b64, 'base64');
const toBase64Url = buf => buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

const sampleRecord = {
  type: 'passwords',
  item: {
    id: 'p1', title: 'Mail', username: 'alice', password: 's3cret-value',
    url: 'https://mail.example', notes: 'line1\nline2',
  },
};

test('encryptShareItem round trips through envelope, JSON file and FFS1 QR text', async () => {
  const envelope = await encryptShareItem(sampleRecord, 'correct horse');
  assert.deepEqual(Object.keys(envelope), ['format', 'version', 'kdf', 'salt', 'iv', 'ciphertext']);
  assert.equal(envelope.format, 'falsefloor.share');
  assert.equal(envelope.version, 1);
  assert.equal(envelope.kdf, 'argon2id');
  assert.ok(B64.test(envelope.salt) && bytes(envelope.salt).length === 32);
  assert.ok(B64.test(envelope.iv) && bytes(envelope.iv).length === 12);
  assert.ok(B64.test(envelope.ciphertext) && bytes(envelope.ciphertext).length > 16);
  for (const secret of ['s3cret-value', 'correct horse', 'alice']) {
    assert.ok(!JSON.stringify(envelope).includes(secret));
  }

  assert.deepEqual(await decryptShareItem(envelope, 'correct horse'), sampleRecord);
  assert.deepEqual(await decryptShareItem(structuredClone(envelope), 'correct horse'), sampleRecord);

  const json = serializeShareFile(envelope);
  assert.ok(json.startsWith('{\n  "format": "falsefloor.share"'));
  assert.ok(json.endsWith('\n'));
  assert.deepEqual(JSON.parse(json), envelope);
  assert.ok(!json.includes('s3cret-value'));
  assert.ok(!json.includes('correct horse'));
  assert.deepEqual(await decryptShareItem(json, 'correct horse'), sampleRecord);

  const qrText = await makeShareQrText(envelope);
  assert.match(qrText, /^FFS1:[A-Za-z0-9_-]+$/);
  assert.ok(!qrText.includes('='));
  assert.ok(!qrText.includes('s3cret-value'));
  assert.ok(!qrText.includes('correct horse'));
  const raw = Buffer.concat([bytes(envelope.salt), bytes(envelope.iv), bytes(envelope.ciphertext)]);
  assert.equal(qrText, 'FFS1:' + toBase64Url(raw));
  assert.equal(qrText.length, 'FFS1:'.length + toBase64Url(raw).length);

  const parsed = parseShareQrText(qrText);
  assert.deepEqual(parsed, envelope);
  assert.deepEqual(await decryptShareItem(qrText, 'correct horse'), sampleRecord);
  assert.equal(await makeShareQrText(parsed), qrText);
});

test('decryptShareItem rejects wrong passwords and tampered envelope fields', async () => {
  const envelope = await encryptShareItem(sampleRecord, 'correct horse');
  await assert.rejects(decryptShareItem(envelope, 'wrong password'), /password|corrupt|authenticat|decrypt/i);
  await assert.rejects(decryptShareItem(JSON.stringify(envelope), 'wrong password'), /password|corrupt|authenticat|decrypt/i);
  await assert.rejects(decryptShareItem(await makeShareQrText(envelope), 'wrong password'), /password|corrupt|authenticat|decrypt/i);

  for (const mutate of [
    (env) => {
      const raw = Buffer.from(env.ciphertext, 'base64');
      raw[0] ^= 0x01;
      env.ciphertext = raw.toString('base64');
    },
    (env) => env.iv = Buffer.from(Buffer.from(env.iv, 'base64').map((b, i) => i === 0 ? b ^ 1 : b)).toString('base64'),
    (env) => env.salt = Buffer.from(Buffer.from(env.salt, 'base64').map((b, i) => i === 0 ? b ^ 1 : b)).toString('base64'),
  ]) {
    const tampered = { ...envelope };
    mutate(tampered);
    await assert.rejects(decryptShareItem(tampered, 'correct horse'), /password|corrupt|authenticat|decrypt/i);
  }

  // Wrong AAD must fail authentication as well; encryption uses exact AAD falsefloor.share/v1.
  const tamperedQr = await makeShareQrText(envelope);
  const idx = tamperedQr.length - 10;
  const flipped = tamperedQr[idx] === 'A' ? 'B' : 'A';
  await assert.rejects(
    decryptShareItem(tamperedQr.slice(0, idx) + flipped + tamperedQr.slice(idx + 1), 'correct horse'),
    /password|corrupt|authenticat|decrypt/i,
  );
});

test('encryptShareItem validates record shape, type and password', async () => {
  class RecordLike {
    constructor() { this.type = 'notes'; this.item = { title: 'x', content: 'y' }; }
  }
  const badRecords = [
    null, undefined, 'x', 5, [],
    new RecordLike(),
    { item: { title: 'x', content: 'y' } },
    { type: 'files', item: { title: 'x', fileName: 'a', base64: 'YQ==' } },
    { type: 'unknown', item: { title: 'x' } },
    { type: 'notes' },
    { type: 'notes', item: null },
    { type: 'notes', item: 'text' },
    { type: 'notes', item: [] },
    { type: 'notes', item: new (class Note { constructor() { this.title = 'x'; } })() },
    { type: 'notes', item: { title: 'x', createdAt: new Date() } },
    { type: 'notes', item: { title: 'x', fn: () => {} } },
  ];
  for (const record of badRecords) {
    await assert.rejects(encryptShareItem(record, 'valid password'), /invalid|plain|record|type|item/i);
  }
  for (const password of ['', 'abc', '    ', '  a ', null, undefined, 12345, {}, ['pass']]) {
    await assert.rejects(encryptShareItem(sampleRecord, password), /password/i);
  }
  // Four characters are accepted.
  const envelope = await encryptShareItem({ type: 'notes', item: { title: 'x', content: 'y' } }, 'abcd');
  assert.equal(envelope.format, 'falsefloor.share');
});

test('encryptShareItem enforces the 32768-byte UTF-8 payload limit', async () => {
  const empty = { type: 'notes', item: { title: 'x', content: '' } };
  const overhead = Buffer.byteLength(JSON.stringify(empty));
  const exact = { type: 'notes', item: { title: 'x', content: 'a'.repeat(32768 - overhead) } };
  assert.equal(Buffer.byteLength(JSON.stringify(exact)), 32768);
  const envelope = await encryptShareItem(exact, 'abcd');
  assert.equal(bytes(envelope.ciphertext).length, 32768 + 16);

  const over = { type: 'notes', item: { title: 'x', content: 'a'.repeat(32769 - overhead) } };
  assert.equal(Buffer.byteLength(JSON.stringify(over)), 32769);
  await assert.rejects(encryptShareItem(over, 'abcd'), /32768|large|payload|size/i);

  // Multi-byte UTF-8 counts bytes, not UTF-16 code units.
  const utf8 = { type: 'notes', item: { title: 'x', content: 'é'.repeat(Math.ceil((32768 - overhead) / 2) + 1) } };
  assert.ok(utf8.item.content.length < 32768);
  assert.ok(Buffer.byteLength(JSON.stringify(utf8)) > 32768);
  await assert.rejects(encryptShareItem(utf8, 'abcd'), /32768|large|payload|size/i);
});

test('share validation rejects malformed envelopes, JSON and QR text', async () => {
  const envelope = await encryptShareItem(sampleRecord, 'correct horse');
  const validQr = await makeShareQrText(envelope);

  for (const text of [
    validQr.slice('FFS1:'.length),
    'ffs1:' + validQr.slice(5),
    'FFS2:' + validQr.slice(5),
    'FFS1:',
    'FFS1:AAAA',
    validQr + '=',
    validQr + '!',
    validQr.slice(0, 20) + '+' + validQr.slice(21),
    'FFS1:' + toBase64Url(Buffer.alloc(59, 7)),
    'FFS1:' + toBase64Url(Buffer.alloc(32829, 7)),
    'FFS1:A',
  ]) {
    assert.throws(() => parseShareQrText(text), /share|FFS1|QR|invalid|length|base64|payload/i, text.slice(0, 40));
  }
  assert.throws(() => parseShareQrText(null), /share|QR|invalid|text/i);
  assert.throws(() => parseShareQrText({}), /share|QR|invalid|text/i);

  const invalidEnvelopes = [
    null, undefined, 'x', [],
    { ...envelope, format: 'other' },
    { ...envelope, version: 2 },
    { ...envelope, kdf: 'pbkdf2' },
    { ...envelope, salt: bytes(envelope.salt).subarray(1).toString('base64') },
    { ...envelope, iv: bytes(envelope.iv).subarray(1).toString('base64') },
    { ...envelope, ciphertext: bytes(envelope.ciphertext).subarray(0, 15).toString('base64') },
    { ...envelope, ciphertext: 'not base64!' },
    { ...envelope, salt: 'AAAA' },
    { format: 'falsefloor.share', version: 1, kdf: 'argon2id', salt: envelope.salt, iv: envelope.iv },
  ];
  for (const bad of invalidEnvelopes) {
    await assert.rejects(decryptShareItem(bad, 'correct horse'), /invalid|share|envelope|field/i);
    assert.throws(() => serializeShareFile(bad), /invalid|share|envelope|field/i);
    await assert.rejects(makeShareQrText(bad), /invalid|share|envelope|field/i);
  }
  await assert.rejects(decryptShareItem('{not json', 'correct horse'), /invalid|share|json/i);
  await assert.rejects(decryptShareItem('{"format":"falsefloor.share"}', 'correct horse'), /invalid|share|field/i);
  await assert.rejects(decryptShareItem(envelope, 'abc'), /password/i);
  await assert.rejects(decryptShareItem(envelope, null), /password/i);

  // Oversized QR payload is rejected both when parsing and when building.
  const huge = Buffer.concat([bytes(envelope.salt), bytes(envelope.iv), Buffer.alloc(32785, 1)]).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.throws(() => parseShareQrText('FFS1:' + huge), /length|payload|large|invalid/i);

  const hugeEnvelope = { ...envelope, ciphertext: Buffer.alloc(32785, 1).toString('base64') };
  assert.throws(() => serializeShareFile(hugeEnvelope), /length|payload|large|invalid/i);
  await assert.rejects(makeShareQrText(hugeEnvelope), /length|payload|large|invalid/i);
});
