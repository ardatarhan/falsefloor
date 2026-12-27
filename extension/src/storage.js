import { base64ToBytes, bytesToBase64, CONTAINER_SIZE, validContainerSize } from './crypto.js';
import {
  revisionOf, backupCatalog, backupItem, backupKinds, validBackupId,
  listLocalBackups, readLocalBackup, createLocalBackup, setLocalBackupPolicy,
  purgeLocalOnPanic, resetLocalBackups,
} from './backups.js';

export const api = typeof browser !== 'undefined' ? browser : chrome;

export const NATIVE_HOST_NAME = 'com.nullvault.host';
const LOCAL_CONTAINER_KEY = 'nv_blob';
const LEGACY_CONTAINER_KEY = 'nullvault_container_b64';
const LOCAL_STATE_KEY = 'nv_s';
const LEGACY_META_KEY = 'nullvault_meta';
const NATIVE_CHUNK_SIZE = 262144; // 256 KB raw (~349 KB base64) — safely under 1 MB native messaging limit

const BACKEND_PIN_KEY = 'nv_backend';
const PENDING_PURGE = 'nv_pending_purge';
const CONFLICT = 'Vault changed in another session. Lock and reopen it before saving.';

function newTransactionId() {
  return crypto.randomUUID().replaceAll('-', '');
}

// Browser storage and IndexedDB cannot share a transaction. Keep local compare-and-set,
// snapshot creation and destructive operations ordered across timers and UI requests.
let localWrites = Promise.resolve();
function localWrite(operation) {
  const result = localWrites.then(operation);
  localWrites = result.catch(() => {});
  return result;
}

async function pinnedBackend() {
  return (await api.storage.local.get([BACKEND_PIN_KEY]))[BACKEND_PIN_KEY];
}

const DEFAULT_META = {
  failedAttempts: 0,
  maxFailedAttempts: 3,
  panicWipeRealVault: true,
  panicWipeBrowserData: true,
};

// Encode metadata with neutral opaque keys so inspecting browser storage never reveals keywords
function encodeOpaqueMeta(m) {
  return {
    a: Number(m.failedAttempts) || 0,
    l: Math.max(2, Math.min(10, Number(m.maxFailedAttempts) || 3)),
    w: m.panicWipeRealVault !== false ? 1 : 0,
    b: m.panicWipeBrowserData !== false ? 1 : 0,
  };
}

function decodeOpaqueMeta(raw) {
  if (!raw || typeof raw !== 'object') return null;
  if ('a' in raw || 'l' in raw) {
    return {
      failedAttempts: Number(raw.a) || 0,
      maxFailedAttempts: Math.max(2, Math.min(10, Number(raw.l) || 3)),
      panicWipeRealVault: raw.w !== 0,
      panicWipeBrowserData: raw.b !== 0,
    };
  }
  return { ...DEFAULT_META, ...raw };
}

async function sendNative(payload) {
  if (!api.runtime || typeof api.runtime.sendNativeMessage !== 'function') {
    throw new Error('nativeMessaging unavailable');
  }
  if (typeof browser !== 'undefined') return api.runtime.sendNativeMessage(NATIVE_HOST_NAME, payload);
  return new Promise((resolve, reject) => {
    api.runtime.sendNativeMessage(NATIVE_HOST_NAME, payload, response => {
      const err = api.runtime.lastError;
      if (err) reject(new Error(err.message));
      else resolve(response);
    });
  });
}

export {sendNative as sendHostCommand};

// One port per transfer, with exactly one outstanding request. Reusing the host
// lets it verify sequential reads without rescanning the file for every chunk.
async function transfer(maxContainerSize, operation) {
  // Older hosts may exit after each request. Preserve their one-shot protocol.
  if (maxContainerSize <= 4 * CONTAINER_SIZE || typeof api.runtime.connectNative !== 'function') {
    return operation(sendNative);
  }
  const port = api.runtime.connectNative(NATIVE_HOST_NAME);
  let pending, disconnected;
  port.onMessage.addListener(response => {
    pending?.resolve(response);
    pending = null;
  });
  port.onDisconnect.addListener(() => {
    disconnected = new Error(port.error?.message || api.runtime.lastError?.message || 'Native host disconnected.');
    pending?.reject(disconnected);
    pending = null;
  });
  try {
    return await operation(request => new Promise((resolve, reject) => {
      if (disconnected) return reject(disconnected);
      pending = {resolve, reject};
      port.postMessage(request);
    }));
  } finally {
    if (!disconnected) port.disconnect();
  }
}

function sizeLimit({mode, protocol, managedBackups, maxContainerSize}) {
  if (mode !== 'native' || protocol !== 2 || !managedBackups) return CONTAINER_SIZE;
  if (maxContainerSize === undefined) return 4 * CONTAINER_SIZE;
  if (!validContainerSize(maxContainerSize)) throw new Error('Invalid host vault size limit.');
  return maxContainerSize;
}

function checked(res) {
  if (!res?.ok) throw new Error(res?.error || 'Native host did not respond.');
  return res;
}

async function finishLocalPanic() {
  if ((await api.storage.local.get([PENDING_PURGE]))[PENDING_PURGE]) {
    await purgeLocalOnPanic();
    await api.storage.local.remove([PENDING_PURGE]);
  }
}

async function readLocal() {
  const data = await api.storage.local.get([LOCAL_CONTAINER_KEY, LEGACY_CONTAINER_KEY]);
  const raw = data[LOCAL_CONTAINER_KEY] ?? data[LEGACY_CONTAINER_KEY];
  const bytes = raw == null ? null : base64ToBytes(raw);
  if (bytes && bytes.length !== CONTAINER_SIZE) throw new Error('Invalid browser vault. Refusing replacement.');
  return {mode: 'local', bytes, revision: bytes ? await revisionOf(bytes) : null, protocol: 0,
    size:CONTAINER_SIZE, managedBackups:true, maxContainerSize:CONTAINER_SIZE};
}

async function readDisk(first, request) {
  const protocol = 'revision' in first ? 2 : 1;
  const managedBackups = protocol === 2 && (request.cmd === 'backup_read' || first.managedBackups === true);
  const externalBackups = managedBackups && first.externalBackups === true;
  const maxContainerSize = sizeLimit({mode:'native', protocol, managedBackups, maxContainerSize:first.maxContainerSize});
  if (first.exists === false) {
    if (request.cmd === 'backup_read' || (protocol === 2 && first.revision !== null)) throw new Error(CONFLICT);
    return {mode: 'native', bytes: null, revision: null, protocol, size:CONTAINER_SIZE, managedBackups, maxContainerSize, externalBackups};
  }
  const size = first.totalSize;
  if (!validContainerSize(size) || size > maxContainerSize ||
      (request.cmd === 'backup_read' && protocol !== 2)) throw new Error('Unsupported or invalid vault size or protocol.');
  const bytes = new Uint8Array(size);
  await transfer(maxContainerSize, async send => {
    for (let offset = 0; offset < size; offset += NATIVE_CHUNK_SIZE) {
      const part = offset === 0 ? first : checked(await send({...request, offset}));
      if (!part.exists || part.offset !== offset || part.totalSize !== size ||
          part.revision !== first.revision || typeof part.data !== 'string') throw new Error(CONFLICT);
      const chunk = base64ToBytes(part.data);
      if (chunk.length !== NATIVE_CHUNK_SIZE) throw new Error('Incomplete vault read.');
      bytes.set(chunk, offset);
    }
  });
  const revision = await revisionOf(bytes);
  if (protocol === 2 && revision !== first.revision) throw new Error(CONFLICT);
  return {mode: 'native', bytes, revision, protocol, size, managedBackups, maxContainerSize, externalBackups};
}

// A v1 ping deletes in-progress files. Probe with a read instead, including on upgrade.
export async function loadContainer(expected = null) {
  const pin = await pinnedBackend();
  const mode = expected?.mode || pin;
  if (expected && pin && mode !== pin) throw new Error(CONFLICT);
  let snapshot;
  if (mode !== 'local') {
    let first;
    const request = {cmd:'read_chunk', offset:0, length:NATIVE_CHUNK_SIZE};
    try {
      first = await sendNative(request);
    } catch (error) {
      if (mode === 'native' || !/no such native application|not found|not installed|nativeMessaging unavailable|does not exist|not registered/i.test(error.message)) throw error;
      snapshot = await readLocal();
    }
    if (!snapshot) {
      snapshot = await readDisk(checked(first), request);
      if (!pin && !expected && !snapshot.bytes) {
        const local = await readLocal();
        if (local.bytes) snapshot = local;
      }
    }
  } else {
    snapshot = await readLocal();
  }
  if (expected && (expected.revision !== snapshot.revision || expected.mode !== snapshot.mode)) {
    throw new Error(CONFLICT);
  }
  if (!snapshot.bytes) {
    const prior = await api.storage.local.get([LOCAL_STATE_KEY, LEGACY_META_KEY]);
    if (pin || prior[LOCAL_STATE_KEY] || prior[LEGACY_META_KEY]) {
      throw new Error('Stored vault is missing or unreadable. Check the host and vault path before continuing.');
    }
  }
  if (!pin && snapshot.bytes) await api.storage.local.set({[BACKEND_PIN_KEY]: snapshot.mode});
  return snapshot;
}

export async function getStorageStatus() {
  const {mode, revision, protocol, size, managedBackups, maxContainerSize} = await loadContainer();
  const native = mode === 'native';
  return {
    mode, revision, protocol, size, managedBackups, maxContainerSize, exists: revision !== null,
    vaultPath: native ? 'Local disk · vault.bin' : 'Browser Storage',
    platform: native ? 'native' : 'browser',
    warning: protocol === 1 ? 'Legacy host: use one browser at a time until the host is updated.' : null,
  };
}

export async function saveContainer(bytes, {base, shredPrevious = false, deviceKeyAction = null,
  transactionId = newTransactionId(), requireNative = false} = {}) {
  const size = bytes?.length;
  const maxContainerSize = base && sizeLimit(base);
  if (!base || !validContainerSize(size) || size > maxContainerSize) {
    throw new Error('Missing vault snapshot or invalid size.');
  }
  const {mode, protocol, revision: expectedRevision, managedBackups} = base;
  const revision = await revisionOf(bytes);
  if (mode === 'local') {
    if (requireNative || deviceKeyAction) throw new Error('Disk storage required.');
    await localWrite(async () => {
      await loadContainer(base);
      const update = {[LOCAL_CONTAINER_KEY]: bytesToBase64(bytes), [BACKEND_PIN_KEY]: mode};
      // Publish the replacement and cleanup obligation together. An unavailable
      // IndexedDB must neither prevent panic nor allow old backups to be restored.
      if (shredPrevious) update[PENDING_PURGE] = true;
      await api.storage.local.set(update);
      if (shredPrevious) await finishLocalPanic().catch(() => {
        // The durable marker forces a retry before any backup access.
      });
      await api.storage.local.remove([LEGACY_CONTAINER_KEY]).catch(() => {});
    });
  } else if (mode === 'native') {
    const pin = await pinnedBackend();
    if (pin && pin !== mode) throw new Error(CONFLICT);
    // v1 has no atomic CAS. Verify the baseline before upload and read back after commit.
    if (protocol === 1) await loadContainer(base);
    const tx = protocol === 2 ? {transactionId} : {};
    try {
      await transfer(maxContainerSize, async send => {
        for (let offset = 0; offset < size; offset += NATIVE_CHUNK_SIZE) {
          checked(await send({cmd: 'write_chunk', ...tx, offset, totalSize:size,
            data: bytesToBase64(bytes.subarray(offset, offset + NATIVE_CHUNK_SIZE))}));
        }
        const result = checked(await send({cmd: 'write_commit', ...tx, expectedRevision, totalSize:size,
          shredFirst: shredPrevious, deviceKeyAction}));
        if (protocol === 2 && result.revision !== revision) throw new Error(CONFLICT);
      });
    } catch (error) {
      if (protocol === 2) await sendNative({cmd:'write_abort', ...tx}).catch(() => {});
      throw error;
    }
    if (protocol === 1) await loadContainer({mode, revision});
    if (expectedRevision === null) await api.storage.local.set({[BACKEND_PIN_KEY]: mode});
  } else {
    throw new Error('Unknown storage backend.');
  }
  return {mode, protocol, revision, size, managedBackups, maxContainerSize, externalBackups:!!base.externalBackups};
}

async function backupBackend(base) {
  if (!base?.managedBackups || !base.revision ||
      !((base.mode === 'local' && base.protocol === 0) || (base.mode === 'native' && base.protocol === 2))) {
    throw new Error('Managed backups unavailable. Update the native host for disk backups.');
  }
  if (await pinnedBackend() !== base.mode) throw new Error(CONFLICT);
  if (base.mode === 'local') await finishLocalPanic();
  return base.mode;
}

export async function listBackups(base) {
  if (await backupBackend(base) === 'local') return listLocalBackups();
  return backupCatalog(checked(await sendNative({cmd:'backup_list'})));
}

export async function createBackup(base, kind, protectId) {
  if (!backupKinds.includes(kind)) throw new Error('Invalid backup kind.');
  if (protectId !== undefined && (kind !== 'safety' || !validBackupId(protectId))) {
    throw new Error('Invalid recovery snapshot.');
  }
  if (await backupBackend(base) === 'local') {
    return localWrite(async () => createLocalBackup(await loadContainer(base), kind, protectId));
  }
  const response = checked(await sendNative({cmd:'backup_create', kind, expectedRevision:base.revision,
    ...(protectId && {protectId})}));
  const item = backupItem(response.item);
  if (!item.valid || item.kind !== kind || (kind !== 'daily' && item.revision !== base.revision)) {
    throw new Error('Backup verification failed.');
  }
  if (typeof response.externalWarning === 'string') item.externalWarning = response.externalWarning;
  return item;
}

export async function readBackup(base, id) {
  if (!validBackupId(id)) throw new Error('Invalid backup ID.');
  if (await backupBackend(base) === 'local') return readLocalBackup(id);
  const request = {cmd:'backup_read', id, offset:0, length:NATIVE_CHUNK_SIZE};
  return (await readDisk(checked(await sendNative(request)), request)).bytes;
}

export async function setBackupPolicy(base, purgeOnPanic) {
  if (typeof purgeOnPanic !== 'boolean') throw new Error('Invalid backup policy.');
  if (await backupBackend(base) === 'local') {
    return localWrite(async () => {
      await backupBackend(base);
      await setLocalBackupPolicy(purgeOnPanic);
    });
  }
  checked(await sendNative({cmd:'backup_policy', purgeOnPanic}));
}

export async function destroyAllContainers(base) {
  return localWrite(() => resetContainers(base));
}

async function resetContainers(base) {
  const current = await loadContainer(base);
  if (!current.bytes) throw new Error('No vault to reset.');
  const keys = [LOCAL_STATE_KEY, LEGACY_META_KEY, BACKEND_PIN_KEY];
  if (current.mode === 'native') {
    checked(await sendNative({cmd: 'shred_delete', expectedRevision: current.revision}));
  } else {
    await resetLocalBackups();
    keys.push(LOCAL_CONTAINER_KEY, LEGACY_CONTAINER_KEY, PENDING_PURGE);
  }
  await api.storage.local.remove(keys);
}

export async function loadMeta() {
  const res = await api.storage.local.get([LOCAL_STATE_KEY, LEGACY_META_KEY]);
  const local = decodeOpaqueMeta(res[LOCAL_STATE_KEY] || res[LEGACY_META_KEY]) || {...DEFAULT_META};
  if (await pinnedBackend() !== 'native') return local;
  const disk = decodeOpaqueMeta(checked(await sendNative({cmd:'get_state'})).state);
  return disk ? {...disk, failedAttempts: Math.max(local.failedAttempts, disk.failedAttempts)} : local;
}

export async function saveMeta(partial) {
  const next = {...await loadMeta(), ...partial};
  const state = encodeOpaqueMeta(next);
  if (await pinnedBackend() === 'native') checked(await sendNative({cmd:'set_state', state}));
  await api.storage.local.set({[LOCAL_STATE_KEY]: state});
  await api.storage.local.remove([LEGACY_META_KEY]).catch(() => {});
  return next;
}

export async function getBiometricStatus() {
  if (await pinnedBackend() !== 'native') return {available:false, enrolled:false};
  try {
    const res = await sendNative({ cmd: 'bio_status' });
    if (res && res.ok) {
      return {
        available: Boolean(res.available),
        enrolled: Boolean(res.enrolled),
        label: res.label || 'Touch ID',
      };
    }
  } catch {
    // Not available
  }
  return { available: false, enrolled: false, label: 'Touch ID' };
}

export async function enrollBiometric(secret) {
  return sendNative({ cmd: 'bio_enroll', secret });
}

export async function unlockWithBiometric() {
  return sendNative({ cmd: 'bio_unlock' });
}

export async function unlockWithBiometricAndDevice() {
  return sendNative({ cmd: 'bio_se_unlock' });
}

export async function clearBiometric() {
  checked(await sendNative({cmd:'bio_clear'}));
}

export async function getDeviceBindStatus(mode = null) {
  if ((mode || await pinnedBackend()) !== 'native') return {available:false, enabled:false};
  const result = checked(await sendNative({cmd:'se_status'}));
  if (typeof result.enabled !== 'boolean') throw new Error('Cannot determine device binding.');
  return {available: Boolean(result.available), enabled: result.enabled};
}

export async function prepareDeviceBind() {
  const transactionId = newTransactionId();
  return {...await sendNative({cmd:'se_prepare', transactionId}), transactionId};
}

export async function abortDeviceBind(transactionId) {
  await sendNative({cmd:'se_abort', transactionId}).catch(() => {});
}

export async function deriveDeviceSecret() {
  return sendNative({cmd:'se_derive'});
}

export async function getBrowserProcessInfo() {
  try {
    const res = await sendNative({ cmd: 'browser_info' });
    if (res && res.ok) {
      return { pid: Number(res.pid) || 0, browser: res.browser || 'unknown' };
    }
  } catch {
    // Native host unavailable
  }
  return { pid: 0, browser: 'unknown' };
}

export async function armBrowserWatchdog() {
  try {
    const res = await sendNative({
      cmd: 'arm_watchdog',
      wipeCookies: false,
      wipeHistory: false,
    });
    if (res && res.ok) {
      return { ok: true, pid: Number(res.pid) || 0, browser: res.browser || 'unknown' };
    }
  } catch {
    // Native host unavailable
  }
  return { ok: false, pid: 0, browser: 'unknown' };
}

export async function disarmBrowserWatchdog() {
  try {
    await sendNative({ cmd: 'disarm_watchdog' });
  } catch {
    // Ignore
  }
}

export async function scanQrViaNative(imageB64) {
  try {
    const res = await sendNative({ cmd: 'scan_qr', imageB64 });
    if (res && res.ok) {
      return { ok: true, codes: res.codes || [] };
    }
    return { ok: false, codes: [], error: res?.error || 'Could not read QR code' };
  } catch (e) {
    return { ok: false, codes: [], error: e?.message || 'Native QR scanner unavailable' };
  }
}
