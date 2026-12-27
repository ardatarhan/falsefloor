import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { measureCapacity, bytesToBase64, base64ToBytes } from '../extension/src/crypto.js';
import { backupItem, createLocalBackup } from '../extension/src/backups.js';

const MiB = 1048576;
const item = {id:'a'.repeat(32), kind:'manual', createdAt:1740000000000, revision:'b'.repeat(64), valid:true};

test('expanded backup sizes and slot capacity agree; unsupported intermediate and oversized sizes fail', async () => {
  for (const n of [2, 4, 8, 16, 32, 64]) {
    const {size} = backupItem({...item, size:n * MiB});
    assert.equal((await measureCapacity({}, size / 2)).limit, n * MiB / 2 - 68);
  }
  for (const size of [0, MiB, 12 * MiB, 64 * MiB + 1, 128 * MiB, '16777216']) {
    assert.throws(() => backupItem({...item, size}));
    if (typeof size === 'number') await assert.rejects(measureCapacity({}, size / 2), RangeError);
  }
  await assert.rejects(createLocalBackup({revision:item.revision, bytes:new Uint8Array(16 * MiB)}, 'manual'), /size/i);
});

test('base64 preserves unaligned views across multiple blocks including both padding lengths', () => {
  const source = Uint8Array.from({length:262150}, (_, i) => i % 256);
  for (const length of [262143, 262144, 262145]) {
    const bytes = source.subarray(3, length + 3);
    const encoded = bytesToBase64(bytes);
    assert.equal(encoded, Buffer.from(bytes).toString('base64'));
    assert.deepEqual(base64ToBytes(encoded), bytes);
  }
  assert.throws(() => base64ToBytes('AAAA===A'));
});

test('legacy host cannot expand past 8 MiB; capable host reads verified frames and rejects corrupted transfers', async t => {
  const previous = globalThis.browser;
  t.after(() => { if (previous === undefined) delete globalThis.browser; else globalThis.browser = previous; });
  const runtime = {sendNativeMessage:async () => ({ok:true, exists:false, revision:null, managedBackups:true})};
  globalThis.browser = {runtime, storage:{local:{async get() { return {}; }, async set() {}}}};
  const {loadContainer, saveContainer} = await import('../extension/src/storage.js');
  const legacy = await loadContainer();
  const size = 16 * MiB;
  const bytes = Buffer.alloc(size, 17);
  bytes[size - 1] = 67;
  await assert.rejects(saveContainer(bytes, {base:legacy}), /size/);
  const revision = createHash('sha256').update(bytes).digest('hex');
  let corrupt = false;
  function read({offset, length}) {
    const chunk = bytes.subarray(offset, offset + length);
    return {ok:true, exists:true, revision, offset, totalSize:size, maxContainerSize:64 * MiB,
      managedBackups:true, data:(corrupt && offset === length ? Buffer.alloc(length) : chunk).toString('base64')};
  }
  runtime.sendNativeMessage = async (_, request) => read(request);
  runtime.connectNative = () => {
    let receive;
    return {onMessage:{addListener(fn) { receive = fn; }}, onDisconnect:{addListener() {}},
      postMessage(request) { queueMicrotask(() => receive(read(request))); }, disconnect() {}};
  };
  const loaded = await loadContainer();
  assert.equal(loaded.maxContainerSize, 64 * MiB);
  assert.equal(loaded.bytes.at(-1), 67);
  corrupt = true;
  await assert.rejects(loadContainer(), /changed/);
});
