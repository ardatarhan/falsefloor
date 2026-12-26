import { base64ToBytes, bytesToBase64, CONTAINER_SIZE } from './crypto.js';

export const api = typeof browser !== 'undefined' ? browser : chrome;

export const NATIVE_HOST_NAME = 'com.nullvault.host';
const LOCAL_CONTAINER_KEY = 'nv_blob';
const LEGACY_CONTAINER_KEY = 'nullvault_container_b64';
const LOCAL_STATE_KEY = 'nv_s';
const LEGACY_META_KEY = 'nullvault_meta';
const NATIVE_CHUNK_SIZE = 262144; // 256 KB raw (~349 KB base64) — safely under 1 MB native messaging limit

// Storage protocol: v2 hosts speak transactions + revisions (CAS); v1 hosts are legacy.
// We remember which backend actually holds the vault so a transient native failure can
// never silently fork the vault into browser storage (and vice versa).
const BACKEND_PIN_KEY = 'nv_backend'; // 'native' | 'local'
let nativeProtocol = 0; // 0 = unknown, 1 = legacy, 2 = transactional
let lastKnownRevision; // undefined = unknown; null = no vault; string = SHA-256 hex

export class StorageConflictError extends Error {
  constructor(message, revision) {
    super(message);
    this.name = 'StorageConflictError';
    this.revision = revision ?? null;
  }
}

function newTransactionId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function getLastKnownRevision() {
  return lastKnownRevision;
}

export async function getPinnedBackend() {
  const res = await api.storage.local.get([BACKEND_PIN_KEY]);
  const v = res?.[BACKEND_PIN_KEY];
  return v === 'native' || v === 'local' ? v : null;
}

export async function pinBackend(mode) {
  if (mode !== 'native' && mode !== 'local') return;
  await api.storage.local.set({ [BACKEND_PIN_KEY]: mode });
}

const DEFAULT_META = {
  failedAttempts: 0,
  maxFailedAttempts: 3,
  panicWipeRealVault: true,
  panicWipeBrowserData: true,
  autoWipeOnStartup: true,
};

// Encode metadata with neutral opaque keys so inspecting browser storage never reveals keywords
function encodeOpaqueMeta(m) {
  return {
    a: Number(m.failedAttempts) || 0,
    l: Math.max(2, Math.min(10, Number(m.maxFailedAttempts) || 3)),
    w: m.panicWipeRealVault !== false ? 1 : 0,
    b: m.panicWipeBrowserData !== false ? 1 : 0,
    u: m.autoWipeOnStartup !== false ? 1 : 0,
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
      autoWipeOnStartup: raw.u !== 0,
    };
  }
  return { ...DEFAULT_META, ...raw };
}

async function sendNative(payload) {
  if (!api.runtime || typeof api.runtime.sendNativeMessage !== 'function') {
    throw new Error('nativeMessaging unavailable');
  }
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = api.runtime.sendNativeMessage(NATIVE_HOST_NAME, payload, (response) => {
        const err = api.runtime.lastError;
        if (err) {
          reject(new Error(err.message || 'Native host error'));
        } else {
          resolve(response);
        }
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(resolve, reject);
      }
    } catch (e) {
      reject(e);
    }
  });
}

export async function getStorageStatus() {
  const pinned = await getPinnedBackend();
  try {
    const res = await sendNative({ cmd: 'ping' });
    if (res && res.ok) {
      nativeProtocol = Number(res.storageProtocol) === 2 ? 2 : 1;
      if (nativeProtocol === 2) {
        lastKnownRevision = typeof res.revision === 'string' ? res.revision : null;
      }
      return {
        mode: 'native',
        vaultPath: res.vaultPath || '~/.nullvault/vault.bin',
        platform: res.platform || 'unknown',
        exists: Boolean(res.exists),
        protocol: nativeProtocol,
        warning:
          nativeProtocol === 1
            ? 'Native host is outdated (protocol v1). Update it for concurrent-write protection.'
            : pinned === 'local'
            ? 'Vault was previously stored in browser storage; native host is now available. Storage stays in browser until you export/import.'
            : null,
      };
    }
    if (res && res.ok === false && res.error) {
      // Host reachable but vault unreadable (wrong size / IO error): surface, never mask as "no vault".
      return {
        mode: 'native',
        vaultPath: res.vaultPath || '~/.nullvault/vault.bin',
        platform: res.platform || 'unknown',
        exists: false,
        protocol: nativeProtocol || 2,
        error: res.error,
        warning: `Native vault error: ${res.error}`,
      };
    }
  } catch {
    // Native host not installed or not reachable
  }

  if (pinned === 'native') {
    // The vault lives on disk but the host is unreachable: do NOT silently present
    // browser storage as the vault — the UI must show the outage instead.
    return {
      mode: 'native',
      vaultPath: '~/.nullvault/vault.bin',
      platform: 'unknown',
      exists: false,
      protocol: 0,
      error: 'Native host unreachable',
      warning: 'Your vault is stored on disk but the native host is not responding. Restart the browser or reinstall the host.',
    };
  }

  const local = await api.storage.local.get([LOCAL_CONTAINER_KEY, LEGACY_CONTAINER_KEY]);
  const b64 = local[LOCAL_CONTAINER_KEY] || local[LEGACY_CONTAINER_KEY];
  let validLocal = false;
  if (b64) {
    try {
      validLocal = base64ToBytes(b64).length === CONTAINER_SIZE;
    } catch {
      validLocal = false;
    }
  }
  return {
    mode: 'local',
    vaultPath: 'Browser Storage',
    platform: 'browser',
    exists: validLocal,
  };
}

async function readContainerFromNative() {
  const first = await sendNative({ cmd: 'read_chunk', offset: 0, length: NATIVE_CHUNK_SIZE });
  if (!first || !first.ok) {
    throw new Error(first?.error || 'Native read failed');
  }
  if (!first.exists || !first.data) {
    if (nativeProtocol === 2) lastKnownRevision = null;
    return null;
  }
  const out = new Uint8Array(CONTAINER_SIZE);
  const firstChunk = base64ToBytes(first.data);
  out.set(firstChunk, 0);
  for (let offset = firstChunk.length; offset < CONTAINER_SIZE; offset += NATIVE_CHUNK_SIZE) {
    const res = await sendNative({
      cmd: 'read_chunk',
      offset,
      length: Math.min(NATIVE_CHUNK_SIZE, CONTAINER_SIZE - offset),
    });
    if (!res || !res.ok || !res.data) {
      throw new Error(res?.error || 'Chunk read failed');
    }
    out.set(base64ToBytes(res.data), offset);
  }
  if (nativeProtocol === 2 && typeof first.revision === 'string') {
    lastKnownRevision = first.revision;
  }
  return out;
}

export async function loadContainer() {
  const pinned = await getPinnedBackend();

  // Try Native Host first using 256 KB chunked reads (never exceeds 1 MB limit)
  if (pinned !== 'local') {
    try {
      const bytes = await readContainerFromNative();
      if (pinned !== 'native') await pinBackend('native');
      return { mode: 'native', bytes };
    } catch (err) {
      if (pinned === 'native') {
        // Vault lives on disk: a read failure must surface, never fall back to a
        // possibly stale browser copy (silent fork risk).
        throw new Error(`Native vault unreadable: ${err?.message || err}`);
      }
      // Backend not yet pinned (fresh install): fall through to browser storage.
    }
  }

  const local = await api.storage.local.get([LOCAL_CONTAINER_KEY, LEGACY_CONTAINER_KEY]);
  const b64 = local[LOCAL_CONTAINER_KEY] || local[LEGACY_CONTAINER_KEY];
  if (!b64) {
    return { mode: 'local', bytes: null };
  }
  const bytes = base64ToBytes(b64);
  if (bytes.length !== CONTAINER_SIZE) {
    return { mode: 'local', bytes: null };
  }
  return { mode: 'local', bytes };
}

async function saveContainerNative(containerBytes, { shredPrevious, deviceKeyAction }) {
  if (!nativeProtocol) {
    // Resolve protocol before first write
    const res = await sendNative({ cmd: 'ping' });
    if (!res || (!res.ok && !res.error)) throw new Error('Native host unreachable');
    nativeProtocol = Number(res.storageProtocol) === 2 ? 2 : 1;
    if (nativeProtocol === 2 && typeof res.revision !== 'undefined') {
      lastKnownRevision = typeof res.revision === 'string' ? res.revision : null;
    }
  }

  const txn = nativeProtocol === 2 ? newTransactionId() : null;

  for (let offset = 0; offset < CONTAINER_SIZE; offset += NATIVE_CHUNK_SIZE) {
    const slice = containerBytes.subarray(offset, Math.min(offset + NATIVE_CHUNK_SIZE, CONTAINER_SIZE));
    const payload = { cmd: 'write_chunk', offset, data: bytesToBase64(slice) };
    if (txn) payload.transactionId = txn;
    const res = await sendNative(payload);
    if (!res || !res.ok) {
      if (txn) {
        await sendNative({ cmd: 'write_abort', transactionId: txn }).catch(() => {});
      }
      throw new Error(res?.error || 'Chunk write failed');
    }
  }

  const commitPayload = { cmd: 'write_commit', shredFirst: Boolean(shredPrevious) };
  if (deviceKeyAction) commitPayload.deviceKeyAction = deviceKeyAction;
  if (txn) {
    commitPayload.transactionId = txn;
    commitPayload.expectedRevision = lastKnownRevision === undefined ? null : lastKnownRevision;
  }
  const commit = await sendNative(commitPayload);
  if (!commit || !commit.ok) {
    if (txn) {
      await sendNative({ cmd: 'write_abort', transactionId: txn }).catch(() => {});
    }
    if (txn && commit && typeof commit.revision !== 'undefined') {
      throw new StorageConflictError(
        commit?.error || 'Vault changed on disk (another browser saved first).',
        commit.revision
      );
    }
    throw new Error(commit?.error || 'Native commit failed');
  }
  if (txn && typeof commit.revision === 'string') {
    lastKnownRevision = commit.revision;
  }
  return { mode: 'native', vaultPath: commit.vaultPath };
}

export async function saveContainer(
  containerBytes,
  { shredPrevious = false, deviceKeyAction = null, requireNative = false } = {}
) {
  if (!containerBytes || containerBytes.length !== CONTAINER_SIZE) {
    throw new Error('Invalid container size');
  }

  const pinned = await getPinnedBackend();

  if (pinned !== 'local') {
    try {
      const out = await saveContainerNative(containerBytes, { shredPrevious, deviceKeyAction });
      if (pinned !== 'native') await pinBackend('native');
      return out;
    } catch (err) {
      if (err instanceof StorageConflictError) throw err;
      if (requireNative || pinned === 'native') {
        // Vault lives on disk: NEVER divert a failed disk write into browser storage —
        // that forks the vault. Surface the failure so the caller keeps data in RAM.
        throw err;
      }
      // Backend not yet pinned (fresh install, host absent): browser storage is the backend.
    }
  }

  await api.storage.local.set({ [LOCAL_CONTAINER_KEY]: bytesToBase64(containerBytes) });
  await api.storage.local.remove([LEGACY_CONTAINER_KEY]).catch(() => {});
  if (pinned !== 'local') await pinBackend('local');
  return { mode: 'local' };
}

export async function destroyAllContainers() {
  try {
    const payload = { cmd: 'shred_delete' };
    if (nativeProtocol === 2 && typeof lastKnownRevision === 'string') {
      payload.expectedRevision = lastKnownRevision;
    }
    await sendNative(payload);
  } catch {
    // Ignore if native host not installed
  }
  lastKnownRevision = undefined;
  await api.storage.local.remove([
    LOCAL_CONTAINER_KEY,
    LEGACY_CONTAINER_KEY,
    LOCAL_STATE_KEY,
    LEGACY_META_KEY,
    BACKEND_PIN_KEY,
  ]);
}

export async function loadMeta() {
  const res = await api.storage.local.get([LOCAL_STATE_KEY, LEGACY_META_KEY]);
  const localMeta = decodeOpaqueMeta(res[LOCAL_STATE_KEY] || res[LEGACY_META_KEY]) || { ...DEFAULT_META };

  // Migrate away from legacy plaintext key name
  if (res[LEGACY_META_KEY]) {
    await api.storage.local.set({ [LOCAL_STATE_KEY]: encodeOpaqueMeta(localMeta) });
    await api.storage.local.remove([LEGACY_META_KEY]).catch(() => {});
  }

  // Merge with Native Host disk state so clearing browser storage cannot bypass attempt limit
  try {
    const diskRes = await sendNative({ cmd: 'get_state' });
    if (diskRes && diskRes.ok && diskRes.state) {
      const diskMeta = decodeOpaqueMeta(diskRes.state);
      if (diskMeta) {
        return {
          ...diskMeta,
          failedAttempts: Math.max(localMeta.failedAttempts, diskMeta.failedAttempts),
        };
      }
    }
  } catch {
    // Native host not installed
  }

  return localMeta;
}

export async function saveMeta(partial) {
  const current = await loadMeta();
  const next = { ...current, ...partial };
  const opaque = encodeOpaqueMeta(next);
  await api.storage.local.set({ [LOCAL_STATE_KEY]: opaque });
  await api.storage.local.remove([LEGACY_META_KEY]).catch(() => {});
  try {
    await sendNative({ cmd: 'set_state', state: opaque });
  } catch {
    // Native host not installed
  }
  return next;
}

export async function getBiometricStatus() {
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
  try {
    await sendNative({ cmd: 'bio_clear' });
  } catch {
    // Ignore
  }
}

export async function getDeviceBindStatus() {
  try {
    const res = await sendNative({ cmd: 'se_status' });
    if (res && res.ok) {
      return {
        available: Boolean(res.available),
        enabled: Boolean(res.enabled),
      };
    }
  } catch {
    // Not available
  }
  return { available: false, enabled: false };
}

export async function prepareDeviceBind() {
  return sendNative({ cmd: 'se_prepare' });
}

export async function abortDeviceBind() {
  try {
    await sendNative({ cmd: 'se_abort' });
  } catch {
    // Ignore
  }
}

export async function deriveDeviceSecret() {
  return sendNative({ cmd: 'se_derive' });
}

export async function clearDeviceBind() {
  try {
    await sendNative({ cmd: 'se_clear' });
  } catch {
    // Ignore
  }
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

export async function armBrowserWatchdog({ wipeCookies = true, wipeHistory = true } = {}) {
  try {
    const res = await sendNative({
      cmd: 'arm_watchdog',
      wipeCookies: Boolean(wipeCookies),
      wipeHistory: Boolean(wipeHistory),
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
