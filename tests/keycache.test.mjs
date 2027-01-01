import test from 'node:test';
import assert from 'node:assert/strict';
import wasm from '../extension/src/vendor/hash-wasm-argon2.umd.min.js';

globalThis.hashwasm = wasm;

const { keyPasswordDigest, encryptSlot, decryptSlot, clearKeyCache, KDF_PBKDF2 } = await import('../extension/src/crypto.js');

test('key cache password digest is a fixed SHA-256 fingerprint, never the password', async () => {
  const digest = await keyPasswordDigest('correct horse battery staple');
  assert.match(digest, /^[a-f0-9]{64}$/);
  assert.equal(digest, await keyPasswordDigest('correct horse battery staple'));
  assert.notEqual(digest, await keyPasswordDigest('correct horse battery staple!'));
  assert.ok(!digest.includes('correct'));
});

test('cached-key autosave still reuses the salt only for the same password', async () => {
  clearKeyCache();
  const slot = await encryptSlot('first-pass', { v: 1 }, { kdf: KDF_PBKDF2 });
  const same = await encryptSlot('first-pass', { v: 2 }, { kdf: KDF_PBKDF2, reuseFrom: slot });
  assert.deepEqual(same.subarray(0, 32), slot.subarray(0, 32));
  const other = await encryptSlot('other-pass', { v: 3 }, { kdf: KDF_PBKDF2, reuseFrom: slot });
  assert.notDeepEqual(other.subarray(0, 32), slot.subarray(0, 32));
  assert.deepEqual(await decryptSlot('first-pass', same), { v: 2 });
  clearKeyCache();
});
