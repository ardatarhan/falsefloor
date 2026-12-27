import { CONTAINER_SIZE, validContainerSize } from './crypto.js';

const DB = 'nv_b';
const LIMIT = 7;
const DAY = 86400000;
export const backupKinds = ['daily', 'manual', 'safety'];
export const validBackupId = id => typeof id === 'string' && /^[a-f0-9]{32}$/.test(id);

export async function revisionOf(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

// Only expose known metadata, never arbitrary host/database fields.
export function backupItem({id, kind, createdAt, size, revision, valid}) {
  if (!validBackupId(id) || !backupKinds.includes(kind) || !Number.isSafeInteger(createdAt) ||
      createdAt < 0 || !validContainerSize(size) || typeof revision !== 'string' ||
      !/^[a-f0-9]{64}$/.test(revision) || typeof valid !== 'boolean') {
    throw new Error('Invalid backup metadata.');
  }
  return {id, kind, createdAt, size, revision, valid};
}

export function backupCatalog({items, purgeOnPanic}) {
  if (!Array.isArray(items) || typeof purgeOnPanic !== 'boolean' || items.length > LIMIT * backupKinds.length ||
      new Set(items.map(item => item.id)).size !== items.length ||
      backupKinds.some(kind => items.filter(item => item.kind === kind).length > LIMIT)) {
    throw new Error('Invalid backup catalog.');
  }
  return {items:items.map(backupItem), purgeOnPanic};
}

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore('meta');
      request.result.createObjectStore('data');
    };
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });
}

// Queue all reads/writes synchronously in the request callback: awaiting WebCrypto
// here would let the browser commit before the catalog and data agree.
async function transact(mode, operation) {
  const db = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(['meta', 'data'], mode);
      const meta = tx.objectStore('meta');
      const request = meta.get('catalog');
      let result, failure;
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(failure || tx.error || new Error('Backup transaction aborted.'));
      request.onsuccess = () => {
        try {
          const catalog = request.result === undefined ? {items:[], purgeOnPanic:true} : backupCatalog(request.result);
          result = operation(catalog, tx.objectStore('data'));
          if (mode === 'readwrite') meta.put(catalog, 'catalog');
        } catch (error) {
          failure = error;
          tx.abort();
        }
      };
    });
  } finally {
    db.close();
  }
}

async function intact(item, bytes) {
  return item.size === CONTAINER_SIZE && bytes instanceof Uint8Array &&
    bytes.length === item.size && await revisionOf(bytes) === item.revision;
}

export async function listLocalBackups() {
  const {catalog, reads} = await transact('readonly', (catalog, data) =>
    ({catalog, reads:catalog.items.map(item => data.get(item.id))}));
  for (const [i, item] of catalog.items.entries()) item.valid = await intact(item, reads[i].result);
  return catalog;
}

export async function readLocalBackup(id) {
  const {item, read} = await transact('readonly', ({items}, data) =>
    ({item:items.find(entry => entry.id === id), read:data.get(id)}));
  if (!item || !await intact(item, read.result)) throw new Error('Missing or damaged backup.');
  return read.result;
}

export async function createLocalBackup({revision, bytes}, kind, protectId) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== CONTAINER_SIZE) throw new Error('Invalid browser vault size.');
  const createdAt = Date.now();
  const today = entry => entry.kind === 'daily' && Math.floor(entry.createdAt / DAY) === Math.floor(createdAt / DAY);
  let damagedId;
  if (kind === 'daily') {
    const prior = await transact('readonly', ({items}, data) => {
      const existing = items.find(today);
      return existing && {item:existing, read:data.get(existing.id)};
    });
    if (prior) {
      if (await intact(prior.item, prior.read.result)) return prior.item;
      damagedId = prior.item.id;
    }
  }
  return transact('readwrite', ({items}, data) => {
    const sameKind = items.filter(entry => entry.kind === kind);
    const existing = kind === 'daily' && sameKind.find(today);
    if (existing && existing.id !== damagedId) return existing;
    const item = backupItem({id:crypto.randomUUID().replaceAll('-', ''), kind, createdAt,
      size:bytes.length, revision, valid:true});
    data.add(bytes, item.id);
    items.unshift(item);
    if (existing || sameKind.length === LIMIT) {
      const victim = existing || sameKind.filter(entry => entry.id !== protectId).at(-1);
      items.splice(items.indexOf(victim), 1);
      data.delete(victim.id);
    }
    return item;
  });
}

export function setLocalBackupPolicy(purgeOnPanic) {
  return transact('readwrite', catalog => { catalog.purgeOnPanic = purgeOnPanic; });
}

export function purgeLocalOnPanic() {
  return transact('readwrite', (catalog, data) => {
    if (catalog.purgeOnPanic) {
      data.clear();
      catalog.items = [];
    }
  });
}

export function resetLocalBackups() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(DB);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve();
  });
}
