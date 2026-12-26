import { base64ToBytes, bytesToBase64, CONTAINER_SIZE } from './crypto.js';

export const api = typeof browser !== 'undefined' ? browser : chrome;

export const NATIVE_HOST_NAME = 'com.nullvault.host';
const LOCAL_CONTAINER_KEY = 'nv_blob';
const LEGACY_CONTAINER_KEY = 'nullvault_container_b64';
const LOCAL_STATE_KEY = 'nv_s';
const LEGACY_META_KEY = 'nullvault_meta';
const NATIVE_CHUNK_SIZE = 262144; // 256 KB raw (~349 KB base64) — safely under 1 MB native messaging limit

const BACKEND_PIN_KEY = 'nv_backend';
const CONFLICT = 'Vault changed in another session. Lock and reopen it before saving.';

function newTransactionId() {
  return crypto.randomUUID().replaceAll('-', '');
}

async function revisionOf(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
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

function checked(res) {
  if (!res?.ok) throw new Error(res?.error || 'Native host did not respond.');
  return res;
}

async function readLocal() {
  const data = await api.storage.local.get([LOCAL_CONTAINER_KEY, LEGACY_CONTAINER_KEY]);
  const raw = data[LOCAL_CONTAINER_KEY] ?? data[LEGACY_CONTAINER_KEY];
  const bytes = raw == null ? null : base64ToBytes(raw);
  if (bytes && bytes.length !== CONTAINER_SIZE) throw new Error('Invalid browser vault. Refusing replacement.');
  return {mode: 'local', bytes, revision: bytes ? await revisionOf(bytes) : null, protocol: 0};
}

async function readDisk(first) {
  const protocol = 'revision' in first ? 2 : 1;
  if (first.exists === false) {
    if (protocol === 2 && first.revision !== null) throw new Error(CONFLICT);
    return {mode: 'native', bytes: null, revision: null, protocol};
  }
  const bytes = new Uint8Array(CONTAINER_SIZE);
  for (let offset = 0; offset < CONTAINER_SIZE; offset += NATIVE_CHUNK_SIZE) {
    const part = offset === 0 ? first : checked(await sendNative({
      cmd: 'read_chunk', offset, length: NATIVE_CHUNK_SIZE,
    }));
    if (!part.exists || part.offset !== offset || part.totalSize !== CONTAINER_SIZE ||
        part.revision !== first.revision || !part.data) throw new Error(CONFLICT);
    const chunk = base64ToBytes(part.data);
    if (chunk.length !== NATIVE_CHUNK_SIZE) throw new Error('Incomplete vault read.');
    bytes.set(chunk, offset);
  }
  const revision = await revisionOf(bytes);
  if (protocol === 2 && revision !== first.revision) throw new Error(CONFLICT);
  return {mode: 'native', bytes, revision, protocol};
}

// A v1 ping deletes in-progress files. Probe with a read instead, including on upgrade.
export async function loadContainer(expected = null) {
  const pin = await pinnedBackend();
  const mode = expected?.mode || pin;
  if (expected && pin && mode !== pin) throw new Error(CONFLICT);
  let snapshot;
  if (mode !== 'local') {
    let first;
    try {
      first = await sendNative({cmd: 'read_chunk', offset: 0, length: NATIVE_CHUNK_SIZE});
    } catch (error) {
      if (mode === 'native' || !/no such native application|not found|not installed|nativeMessaging unavailable|does not exist|not registered/i.test(error.message)) throw error;
      snapshot = await readLocal();
    }
    if (!snapshot) {
      snapshot = await readDisk(checked(first));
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
  const {mode, revision, protocol} = await loadContainer();
  const native = mode === 'native';
  return {
    mode, revision, protocol, exists: revision !== null,
    vaultPath: native ? 'Local disk · vault.bin' : 'Browser Storage',
    platform: native ? 'native' : 'browser',
    warning: protocol === 1 ? 'Legacy host: use one browser at a time until the host is updated.' : null,
  };
}

export async function saveContainer(bytes, {base, shredPrevious = false, deviceKeyAction = null,
  transactionId = newTransactionId(), requireNative = false} = {}) {
  if (!base || bytes?.length !== CONTAINER_SIZE) throw new Error('Missing vault snapshot or invalid size.');
  const {mode, protocol, revision: expectedRevision} = base;
  const revision = await revisionOf(bytes);
  if (mode === 'local') {
    if (requireNative || deviceKeyAction) throw new Error('Disk storage required.');
    await loadContainer(base);
    await api.storage.local.set({[LOCAL_CONTAINER_KEY]: bytesToBase64(bytes), [BACKEND_PIN_KEY]: mode});
    await api.storage.local.remove([LEGACY_CONTAINER_KEY]).catch(() => {});
  } else if (mode === 'native') {
    // v1 has no atomic CAS. Verify the baseline before upload and read back after commit.
    if (protocol === 1) await loadContainer(base);
    const tx = protocol === 2 ? {transactionId} : {};
    try {
      for (let offset = 0; offset < CONTAINER_SIZE; offset += NATIVE_CHUNK_SIZE) {
        checked(await sendNative({cmd: 'write_chunk', ...tx, offset,
          data: bytesToBase64(bytes.subarray(offset, offset + NATIVE_CHUNK_SIZE))}));
      }
      const result = checked(await sendNative({cmd: 'write_commit', ...tx, expectedRevision,
        shredFirst: shredPrevious, deviceKeyAction}));
      if (protocol === 2 && result.revision !== revision) throw new Error(CONFLICT);
    } catch (error) {
      if (protocol === 2) await sendNative({cmd:'write_abort', ...tx}).catch(() => {});
      throw error;
    }
    if (protocol === 1) await loadContainer({mode, revision});
    if (expectedRevision === null) await api.storage.local.set({[BACKEND_PIN_KEY]: mode});
  } else {
    throw new Error('Unknown storage backend.');
  }
  return {mode, protocol, revision};
}

export async function destroyAllContainers(base) {
  const current = await loadContainer(base);
  if (!current.bytes) throw new Error('No vault to reset.');
  const keys = [LOCAL_STATE_KEY, LEGACY_META_KEY, BACKEND_PIN_KEY];
  if (current.mode === 'native') {
    checked(await sendNative({cmd: 'shred_delete', expectedRevision: current.revision}));
  } else {
    keys.push(LOCAL_CONTAINER_KEY, LEGACY_CONTAINER_KEY);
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
