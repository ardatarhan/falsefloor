// Run with node --test, or import('/tests/backups.test.mjs') on a fresh isolated
// dev/serve.py origin for the real IndexedDB transaction and retention tests.
const size = 2097152;
let local;
const browser = globalThis.browser = {runtime:{}, storage:{local:{
  async get(keys) { return Object.fromEntries(keys.map(key => [key, local[key]])); },
  async set(data) { Object.assign(local, data); },
  async remove(keys) { for (const key of keys) delete local[key]; },
}}};
const storage = await import('../extension/src/storage.js');
function host(handler) {
  local = {};
  browser.runtime.sendNativeMessage = async (_, request) => handler(request);
}
if (typeof window !== 'undefined') await testIndexedDB();
else await testNative();

async function testNative() {
const {default:test} = await import('node:test');
const {default:assert} = await import('node:assert/strict');
const {createHash} = await import('node:crypto');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = Buffer.alloc(size * 2, 19);
const item = {id:'a'.repeat(32), kind:'safety', size:bytes.length, createdAt:1740000000000,
  valid:true, revision:digest(bytes)};
function part({offset, length}) {
  return {ok:true, exists:true, managedBackups:true, totalSize:item.size, offset,
    revision:item.revision, data:bytes.subarray(offset, offset + length).toString('base64')};
}

test('expanded snapshots preserve capability and verify bytes independently of live size', async () => {
  host(request => {
    switch (request.cmd) {
      case 'read_chunk': return part(request);
      case 'backup_create': return request.expectedRevision === item.revision && request.kind === 'safety'
        ? {ok:true, item} : {ok:false, error:'Conflict'};
      case 'backup_list': return {ok:true, items:[item], purgeOnPanic:false};
      case 'backup_read': return request.id === item.id ? part(request) : {ok:false};
      default: throw Error('Unsupported request');
    }
  });
  const base = await storage.getStorageStatus();
  assert.equal(base.size, bytes.length);
  assert.equal(base.managedBackups, true);
  assert.deepEqual(await storage.createBackup(base, 'safety'), item);
  await assert.rejects(storage.createBackup({...base, revision:'0'.repeat(64)}, 'safety'));
  assert.deepEqual(await storage.listBackups(base), {items:[item], purgeOnPanic:false});
  assert.deepEqual(await storage.readBackup({...base, size}, item.id), new Uint8Array(bytes));
  local.nv_backend = 'local';
  await assert.rejects(storage.listBackups(base));
  await assert.rejects(storage.readBackup(base, item.id));
});

test('mixed sizes, missing chunks, invalid digest and malformed catalog cannot be restored', async () => {
  const base = {mode:'native', protocol:2, managedBackups:true, revision:item.revision, size};
  for (const change of [{totalSize:size}, {data:'YQ=='}, {data:Buffer.alloc(262144).toString('base64')}]) {
    host(request => ({...part(request), ...(request.offset ? change : {})}));
    local.nv_backend = 'native';
    await assert.rejects(storage.readBackup(base, item.id));
  }
  host(() => ({ok:true, items:[{...item, size:size * 3}], purgeOnPanic:true}));
  local.nv_backend = 'native';
  await assert.rejects(storage.listBackups(base));
  await assert.rejects(storage.setBackupPolicy(base, 0));
  await assert.rejects(storage.readBackup(base, '../secret'));
});

test('expanded writes declare size through commit and abort failed transactions', async () => {
  let staged, fail = false;
  host(request => {
    if (request.cmd === 'read_chunk') return part(request);
    if (request.cmd === 'write_abort') { staged = null; return {ok:true}; }
    if (request.totalSize !== bytes.length) throw Error('Wrong size');
    if (request.cmd === 'write_chunk') {
      if (!request.offset) staged = Buffer.alloc(request.totalSize);
      Buffer.from(request.data, 'base64').copy(staged, request.offset);
      return {ok:true};
    }
    if (request.cmd === 'write_commit') return fail ? {ok:false, error:'Conflict'} : {ok:true, revision:digest(staged)};
    throw Error('Unsupported request');
  });
  const base = await storage.saveContainer(bytes, {base:await storage.loadContainer()});
  assert.equal(base.size, bytes.length);
  assert.equal(base.managedBackups, true);
  fail = true;
  await assert.rejects(storage.saveContainer(bytes, {base}), /Conflict/);
  assert.equal(staged, null);
});

test('old hosts cannot expand or substitute local backups; local saves reject stale data', async () => {
  host(() => ({ok:true, exists:false, revision:null, totalSize:size}));
  const old = await storage.loadContainer();
  assert.equal(old.managedBackups, false);
  await assert.rejects(storage.saveContainer(bytes, {base:old}));
  await assert.rejects(storage.listBackups(old));
  host(() => { throw Error('No such native application'); });
  const base = await storage.saveContainer(Buffer.alloc(size), {base:await storage.loadContainer()});
  assert.equal(base.size, size);
  await assert.rejects(storage.saveContainer(bytes, {base}));
  const fresh = await storage.saveContainer(Buffer.alloc(size, 2), {base});
  await assert.rejects(storage.createBackup(base, 'manual'), /changed/);
  await assert.rejects(storage.saveContainer(Buffer.alloc(size, 3), {base}), /changed/);
  assert.equal((await storage.getStorageStatus()).revision, fresh.revision);
});
}

async function testIndexedDB() {
  const check = (condition, message) => { if (!condition) throw Error(message); };
  const fails = async promise => {
    try { await promise; } catch { return; }
    throw Error('Unexpected successful backup operation');
  };
  host(() => { throw Error('No such native application'); });
  const originalNow = Date.now;
  const originalAdd = IDBObjectStore.prototype.add;
  let base = await storage.saveContainer(new Uint8Array(size).fill(17), {base:await storage.loadContainer()});
  const initial = await storage.listBackups(base);
  check(!initial.items.length && initial.purgeOnPanic, 'Use an isolated origin');
  try {
    const manual = [];
    for (let day = 0; day < 8; day++) {
      Date.now = () => Date.UTC(2026, 0, day + 1);
      const daily = await storage.createBackup(base, 'daily');
      check((await storage.createBackup(base, 'daily')).id === daily.id, 'Duplicate daily backup');
      manual.push(await storage.createBackup(base, 'manual'));
    }
    const oldest = await storage.createBackup(base, 'safety');
    for (let i=0; i<6; i++) await storage.createBackup(base, 'safety');
    await storage.createBackup(base, 'safety', oldest.id);
    check((await storage.readBackup(base, oldest.id))[0] === 17, 'Lost selected recovery copy');
    const safety = await storage.createBackup(base, 'safety');
    const {items, purgeOnPanic} = await storage.listBackups(base);
    check(purgeOnPanic && items.length === 21 && items.every(i => i.valid), 'Incorrect retention or verification');
    const daily = items.find(i=>i.kind==='daily');
    await fails(storage.readBackup(base, manual[0].id));
    IDBObjectStore.prototype.add = function (...args) {
      originalAdd.apply(this, args);
      throw new DOMException('Simulated quota failure', 'QuotaExceededError');
    };
    await fails(storage.createBackup(base, 'manual'));
    IDBObjectStore.prototype.add = originalAdd;
    check((await storage.readBackup(base, manual[1].id))[0] === 17, 'Aborted rotation lost data');
    await new Promise((resolve, reject) => {
      const request = indexedDB.open('nv_b');
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction('data', 'readwrite');
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onabort = () => { db.close(); reject(tx.error); };
        tx.objectStore('data').put(new Uint8Array(size), safety.id);
        tx.objectStore('data').delete(daily.id);
      };
    });
    check((await storage.listBackups(base)).items.find(i => i.id === safety.id)?.valid === false, 'Damage hidden');
    await fails(storage.readBackup(base, safety.id));
    const repaired = await storage.createBackup(base, 'daily');
    check(repaired.id !== daily.id && (await storage.readBackup(base, repaired.id))[0] === 17, 'Daily retry failed');
    await storage.setBackupPolicy(base, false);
    base = await storage.saveContainer(new Uint8Array(size), {base, shredPrevious:true});
    check((await storage.readBackup(base, manual[1].id))[0] === 17, 'Opt-out ignored');
    await storage.setBackupPolicy(base, true);
    const originalClear = IDBObjectStore.prototype.clear;
    try {
      IDBObjectStore.prototype.clear = () => { throw Error('Temporary database failure'); };
      base = await storage.saveContainer(new Uint8Array(size).fill(34), {base, shredPrevious:true});
      check((await storage.loadContainer()).bytes[0] === 34, 'Backup failure blocked live panic');
      await fails(storage.readBackup(base, manual[1].id));
    } finally {
      IDBObjectStore.prototype.clear = originalClear;
    }
    check(!(await storage.listBackups(base)).items.length, 'Panic left backups');
    await storage.createBackup(base, 'manual');
    await storage.setBackupPolicy(base, false);
    await storage.destroyAllContainers(base);
    base = await storage.saveContainer(new Uint8Array(size), {base:await storage.loadContainer()});
    const reset = await storage.listBackups(base);
    check(!reset.items.length && reset.purgeOnPanic, 'Reset exposed old backups');
  } finally {
    Date.now = originalNow;
    IDBObjectStore.prototype.add = originalAdd;
    await storage.destroyAllContainers(base);
  }
}
