import {
  base64ToBytes,
  bytesToBase64,
  clearKeyCache,
  CONTAINER_SIZE,
  measureCapacity,
  createContainer,
  decryptSlot,
  generateId,
  KDF_PBKDF2,
  KdfUnavailableError,
  openContainer,
  shredRealSlot,
  validContainerSize,
  updateContainerSlot,
} from './crypto.js';
import { createDefaultDecoyVaultData, createEmptyVaultData } from './decoy-defaults.js';
import {
  abortDeviceBind,
  api,
  armBrowserWatchdog,
  clearBiometric,
  createBackup,
  deriveDeviceSecret,
  destroyAllContainers,
  disarmBrowserWatchdog,
  enrollBiometric,
  getBiometricStatus,
  getBrowserProcessInfo,
  getDeviceBindStatus,
  getStorageStatus,
  listBackups,
  loadContainer,
  loadMeta,
  prepareDeviceBind,
  readBackup,
  setBackupPolicy,
  saveContainer,
  saveMeta,
  scanQrViaNative,
  unlockWithBiometric,
  unlockWithBiometricAndDevice,
} from './storage.js';
import { generateTotp, parseOtpAuthUri, totpMatchesHost } from './totp.js';
import {
  createWebAuthnCredential,
  isValidRpIdForHost,
  passkeyMatchesRpId,
  signWebAuthnAssertion,
} from './webauthn.js';
import { noteKey, passwordKey, totpKey } from './importers.js';
import {
  DEFAULT_AUTO_LOCK_MINUTES,
  SETTINGS_VERSION,
  computeNextAlarmDelayMinutes,
  evaluateAutoLock,
  migrateAutoLockSettings,
} from './autolock.js';
import { closePrivateTab, isGhostTab, openPrivateTab } from './ghost.js';
import { removeSavedCookies, removeSavedHistory } from './cleanup.js';
import { readLanguage } from './i18n.js';
import { managerRequest, popupData, popupPasswords } from './manager-service.js';
import { preparePatch } from './records.js';
import { registerTransfers } from './vault-transfer.js';

const AUTOLOCK_ALARM = 'nullvault_autolock';
const SYNC_ALARM = 'nullvault_live_sync';
const BACKUP_ALARM = 'nullvault_daily_backup';
const SESSION_RAM_KEY = 'nullvault_ram_session';
const MAX_HISTORY_ITEMS = 2000;
const MAX_FAVICONS = 100;
const MAX_FAVICON_LEN = 14000;

let session = {
  unlocked: false,
  slot: null, // 'real' | 'decoy'
  password: null,
  deviceSecretB64: null,
  data: null,
  ephemeralDecoy: false,
  browserPid: 0,
  lastActivityAt: 0,
  lastHeartbeatAt: 0,
  ghostTabs: {},
};

function getSessionDeviceSecretBytes() {
  if (!session.deviceSecretB64) return null;
  try {
    const bytes = base64ToBytes(session.deviceSecretB64);
    return bytes.length === 32 ? bytes : null;
  } catch {
    return null;
  }
}

async function armWatchdogForCurrentSession() {
  if (!session.unlocked || session.slot !== 'real') return;
  if (session.base?.mode !== 'native') return;
  if (session.base.protocol === 1) {
    await disarmBrowserWatchdog();
    return;
  }
  const res = await armBrowserWatchdog();
  if (res.ok && res.pid > 0) {
    session.browserPid = res.pid;
    await saveSessionToRam();
  }
}

let persistTimer = null;
let persistChain = Promise.resolve();
let lockInFlight = null;
let lastActivitySavedAt = 0;
let isRestoringHistory = false;
let isSuppressingCookieEvents = false;
const recentScannedTotpIds = new Set();
const pendingLoginByTab = new Map();
const PENDING_LOGIN_TTL_MS = 90000;
const USER_ACTIVITY_MESSAGES = new Set([
  'GET_STATUS',
  'MANAGER_CHANGE',
  'MANAGER_READ',
  'COMPARE_BACKUP',
  'EXTERNAL_CHOOSE',
  'EXTERNAL_DISABLE',
  'SAVE_DATA',
  'IMPORT_ITEMS',
  'CHANGE_PASSWORD',
  'CREATE_BACKUP',
  'RESTORE_BACKUP',
  'GROW_VAULT',
  'SET_BACKUP_POLICY',
  'CONFIRM_PENDING_LOGIN',
  'DISMISS_PENDING_LOGIN',
  'STAGE_PENDING_LOGIN',
  'GET_LOGIN_SECRET_FOR_TAB',
  'GET_TOTP_CODE',
  'WEBAUTHN_CREATE',
  'WEBAUTHN_GET',
  'ABSORB_HISTORY',
  'ABSORB_COOKIES',
  'RESTORE_HISTORY',
  'RESTORE_COOKIES',
  'START_SCREEN_QR_OVERLAY',
  'SCAN_SCREEN_QR_RECT',
  'SCAN_QR_AND_ADD_TOTP',
  'ENABLE_DEVICE_BIND',
  'DISABLE_DEVICE_BIND',
  'BIO_ENROLL',
  'BIO_CLEAR',
  'TOGGLE_GHOST_TAB',
  'OPEN_GHOST_TAB',
  'BURN_GHOST_TAB',
  'BURN_ALL_GHOST_TABS',
]);

async function saveSessionToRam() {
  if (!api.storage || !api.storage.session) return;
  try {
    if (session.unlocked) {
      // storage.session is quota-limited. Reload committed records by exact
      // revision on worker restart, keeping only unsaved browser changes here.
      const {history, cookies, favicons, settings, activity} = session.data;
      await api.storage.session.set({[SESSION_RAM_KEY]: {
        ...session, data:null, pending:{history,cookies,favicons,settings,activity},
      }});
    } else {
      await api.storage.session.remove([SESSION_RAM_KEY]);
    }
  } catch {
    // Never resurrect an older cached session after a failed checkpoint.
    await api.storage.session.remove([SESSION_RAM_KEY]).catch(() => {});
  }
}

let hydrating;
async function ensureSessionHydrated() {
  if (session.unlocked) return;
  hydrating ??= hydrateSession().finally(() => { hydrating = null; });
  return hydrating;
}

async function hydrateSession() {
  if (!api.storage || !api.storage.session) return;
  try {
    const res = await api.storage.session.get([SESSION_RAM_KEY]);
    const saved = res?.[SESSION_RAM_KEY];
    if (saved?.unlocked && saved.pending) {
      if (!saved.base?.revision || !validContainerSize(saved.base.size)) return clearSession();
      // Smart OS-level check: confirm the browser PID did not change (i.e. browser wasn't restarted)
      if (saved.browserPid && saved.browserPid > 0) {
        const current = await getBrowserProcessInfo();
        if (current.pid > 0 && current.pid !== saved.browserPid) {
          await clearSession();
          return;
        }
      }
      const {bytes, ...base} = await loadContainer(saved.base);
      const half = bytes.length / 2;
      const slot = saved.slot === 'real' ? bytes.subarray(0, half) : bytes.subarray(half);
      const data = await decryptSlot(saved.password, slot, {
        deviceSecret:saved.deviceSecretB64 ? base64ToBytes(saved.deviceSecretB64) : null,
      });
      if (!data) return clearSession();
      Object.assign(data, saved.pending);
      delete saved.pending;
      session = {...saved, base, data};
      session.lastActivityAt = saved.lastActivityAt || Date.now();
      session.lastHeartbeatAt = saved.lastHeartbeatAt || Date.now();
      if (!session.ghostTabs || typeof session.ghostTabs !== 'object') {
        session.ghostTabs = {};
      }
      updateBadge();
      await checkAutoLockAndSleep({ checkActiveBump: false });
    }
  } catch {
    // Ignore
  }
}

async function clearSession() {
  clearKeyCache();
  recentScannedTotpIds.clear();
  pendingLoginByTab.clear();
  lastActivitySavedAt = 0;
  if (persistTimer) {
    clearTimeout(persistTimer);
    persistTimer = null;
  }
  session = {
    unlocked: false,
    slot: null,
    password: null,
    deviceSecretB64: null,
    data: null,
    ephemeralDecoy: false,
    browserPid: 0,
    lastActivityAt: 0,
    lastHeartbeatAt: 0,
    ghostTabs: {},
  };
  api.runtime.sendMessage?.({type:'MANAGER_LOCKED'})?.catch(() => {});
  await saveSessionToRam();
  api.alarms.clear(AUTOLOCK_ALARM).catch(() => {});
  api.alarms.clear(SYNC_ALARM).catch(() => {});
  updateBadge();
}

function updateGhostBadgeForTab(tabId, active) {
  if (!tabId || !api.action || typeof api.action.setBadgeText !== 'function') return;
  try {
    if (active) {
      api.action.setBadgeText({ text: 'GH', tabId });
      api.action.setBadgeBackgroundColor({ color: '#8b6eff', tabId });
    } else {
      api.action.setBadgeText({ text: '', tabId });
    }
  } catch {
    // Ignore badge errors if tab already closed
  }
}

async function burnGhostTab(tabId, { closeTab = false } = {}) {
  const entries = session.ghostTabs;
  if (!isGhostTab(entries, tabId)) return {burned:false};
  if (closeTab) await closePrivateTab(api, entries, tabId);
  delete entries[tabId];
  await saveSessionToRam();
  return {burned:true};
}

async function burnAllGhostTabs() {
  let burnedTabs = 0;
  for (const id of Object.keys(session.ghostTabs)) {
    if ((await burnGhostTab(id, {closeTab:true})).burned) burnedTabs++;
  }
  return {burnedTabs};
}

function updateBadge() {
  try {
    if (!session.unlocked) {
      api.action.setBadgeText({ text: '' });
      return;
    }
    // Never visually reveal decoy vs real on badge — both look identically normal!
    if (session.data?.settings?.historyShieldEnabled) {
      api.action.setBadgeText({ text: 'ON' });
      api.action.setBadgeBackgroundColor({ color: '#c9a45c' });
    } else {
      api.action.setBadgeText({ text: '' });
    }
  } catch {
    // Ignore badge errors
  }
}

function queryIdleState(seconds = 60) {
  if (!api.idle || typeof api.idle.queryState !== 'function') {
    return Promise.resolve('active');
  }
  return new Promise((resolve) => {
    try {
      if (typeof browser !== 'undefined') {
        api.idle.queryState(seconds).then(resolve, () => resolve('idle'));
        return;
      }
      const maybePromise = api.idle.queryState(seconds, (state) => {
        resolve(state || 'active');
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((state) => resolve(state || 'active'), () => resolve('active'));
      }
    } catch {
      resolve('active');
    }
  });
}

async function isBrowserFocused() {
  if (!api.windows || typeof api.windows.getLastFocused !== 'function') {
    return false;
  }
  try {
    const win = await api.windows.getLastFocused({});
    return Boolean(win && win.focused);
  } catch {
    return false;
  }
}

function recordBrowserActivity({ force = false } = {}) {
  if (!session.unlocked || lockInFlight) return;
  const now = Date.now();
  session.lastActivityAt = now;
  session.lastHeartbeatAt = now;
  if (force || now - lastActivitySavedAt >= 15000) {
    lastActivitySavedAt = now;
    saveSessionToRam().catch(() => {});
    scheduleAutoLock();
  }
}

async function noteUserBrowserActivity() {
  if (!session.unlocked) return;
  const locked = await checkAutoLockAndSleep({ checkActiveBump: false });
  if (locked || !session.unlocked) return;
  recordBrowserActivity();
}

async function checkAutoLockAndSleep({ checkActiveBump = true, poll = false } = {}) {
  if (!session.unlocked) return false;
  if (lockInFlight) {
    await lockInFlight;
    return true;
  }
  const [idleState, browserFocused] = await Promise.all([
    queryIdleState(60),
    checkActiveBump ? isBrowserFocused() : Promise.resolve(false),
  ]);
  if (!session.unlocked) return false;
  if (lockInFlight) {
    await lockInFlight;
    return true;
  }
  const now = Date.now();
  const decision = evaluateAutoLock({
    now,
    lastActivityAt: session.lastActivityAt,
    lastHeartbeatAt: session.lastHeartbeatAt,
    autoLockMinutes: session.data?.settings?.autoLockMinutes ?? DEFAULT_AUTO_LOCK_MINUTES,
    lockOnSleepEnabled: session.data?.settings?.lockOnSleepEnabled !== false,
    idleState,
    browserFocused,
  });
  if (decision.shouldLock) {
    await lockVaultSafely();
    return true;
  }
  if (poll) return false;
  session.lastHeartbeatAt = now;
  if (decision.bumpActivity) {
    session.lastActivityAt = now;
    lastActivitySavedAt = now;
    scheduleAutoLock();
  }
  await saveSessionToRam();
  return false;
}

function scheduleAutoLock() {
  const raw = session.data?.settings?.autoLockMinutes;
  const mins = raw === undefined || raw === null ? DEFAULT_AUTO_LOCK_MINUTES : Number(raw);
  api.alarms.clear(AUTOLOCK_ALARM).catch(() => {});
  if (session.unlocked) {
    // Keep 1-minute alarm running for both real & decoy slots so sleep/inactivity checks
    // behave identically without leaking slot identity; syncLiveBrowserState stays real-only.
    api.alarms.create(SYNC_ALARM, { periodInMinutes: 1 });
    const delay = computeNextAlarmDelayMinutes(Date.now(), session.lastActivityAt, mins);
    if (delay > 0) {
      api.alarms.create(AUTOLOCK_ALARM, { delayInMinutes: delay });
    }
  } else {
    api.alarms.clear(SYNC_ALARM).catch(() => {});
  }
}

async function wipeBrowserTraces() {
  if (!api.browsingData || typeof api.browsingData.remove !== 'function') {
    return { wiped: false };
  }
  try {
    await api.browsingData.remove(
      { since: 0 },
      {
        history: true,
        downloads: true,
        cache: true,
        cookies: true,
        formData: true,
      }
    );
    return { wiped: true };
  } catch {
    // Fallback with minimal universally supported types
    try {
      await api.browsingData.remove({ since: 0 }, { history: true, cache: true });
      return { wiped: true };
    } catch {
      return { wiped: false };
    }
  }
}

function buildCookieUrl(domain, path, secure) {
  const cleanDomain = (domain || '').replace(/^\./, '');
  const proto = secure ? 'https://' : 'http://';
  return `${proto}${cleanDomain}${path || '/'}`;
}

function isPrivateStoreId(storeId) {
  if (!storeId) return false;
  return /private/i.test(storeId) || storeId === '1';
}

function cookieKeyFromCompact(c) {
  const pk = c.pk ? JSON.stringify(c.pk) : '';
  const fpd = c.fpd || '';
  const st = c.st || '';
  return `${c.d}|${c.p || '/'}|${c.n}|${pk}|${fpd}|${st}`;
}

function compactCookie(c) {
  const out = {
    n: c.name,
    v: c.value,
    d: c.domain,
    p: c.path || '/',
    s: Boolean(c.secure),
    h: Boolean(c.httpOnly),
    ho: Boolean(c.hostOnly),
    ss: c.sameSite || 'unspecified',
  };
  if (!c.session && typeof c.expirationDate === 'number') {
    out.e = Math.floor(c.expirationDate);
  }
  if (c.partitionKey && Object.keys(c.partitionKey).length > 0) {
    out.pk = c.partitionKey;
  }
  if (c.firstPartyDomain) {
    out.fpd = c.firstPartyDomain;
  }
  if (c.storeId && c.storeId !== 'firefox-default' && c.storeId !== '0') {
    out.st = c.storeId;
  }
  return out;
}

async function getAllBrowserCookies() {
  if (!api.cookies || typeof api.cookies.getAll !== 'function') return [];
  const seen = new Map();

  const addList = (list) => {
    for (const c of list || []) {
      if (!c || !c.domain || !c.name) continue;
      if (isPrivateStoreId(c.storeId)) continue;
      const pk = c.partitionKey ? JSON.stringify(c.partitionKey) : '';
      const fpd = c.firstPartyDomain || '';
      const key = `${c.storeId || ''}|${c.domain}|${c.path || '/'}|${c.name}|${pk}|${fpd}`;
      seen.set(key, c);
    }
  };

  // 1. Partitioned + unpartitioned cookies (critical for Firefox Total Cookie Protection!)
  try {
    addList(await api.cookies.getAll({ partitionKey: {} }));
  } catch {
    // Fallback for browsers without partitionKey filter
  }

  // A denied read is not an empty store.
  addList(await api.cookies.getAll({}));

  // 3. All non-private cookie stores (Firefox Multi-Account Containers, etc.)
  if (typeof api.cookies.getAllCookieStores === 'function') {
    try {
      const stores = await api.cookies.getAllCookieStores();
      for (const st of stores || []) {
        if (!st?.id || isPrivateStoreId(st.id)) continue;
        try {
          addList(await api.cookies.getAll({ storeId: st.id, partitionKey: {} }));
        } catch {
          try {
            addList(await api.cookies.getAll({ storeId: st.id }));
          } catch {
            // Ignore
          }
        }
      }
    } catch {
      // Ignore
    }
  }

  return Array.from(seen.values());
}

async function captureCookiesIntoVault({ wipeAfter = true, persist = true } = {}) {
  if (!api.cookies || typeof api.cookies.getAll !== 'function') {
    return { captured: 0, changed: false, error: 'Cookies API unavailable.' };
  }

  let browserCookies = [];
  try {
    browserCookies = await getAllBrowserCookies();
  } catch (err) {
    return { captured: 0, changed: false, error: err?.message || 'Cookie permission not granted.' };
  }

  if (!Array.isArray(session.data.cookies)) {
    session.data.cookies = [];
  }

  const nowSec = Date.now() / 1000;
  const byKey = new Map();
  let pruned = 0;
  for (const existing of session.data.cookies) {
    // Prune already-expired persistent cookies to keep vault clean and compact
    if (typeof existing.e === 'number' && existing.e < nowSec) {
      pruned++;
      continue;
    }
    byKey.set(cookieKeyFromCompact(existing), existing);
  }

  const records = [];
  let changed = pruned > 0;
  for (const c of browserCookies) {
    if (!c.domain || !c.name) continue;
    if (!c.session && typeof c.expirationDate === 'number' && c.expirationDate < nowSec) {
      continue;
    }
    const compact = compactCookie(c);
    const key = cookieKeyFromCompact(compact);
    const prev = byKey.get(key);
    if (!prev || prev.v !== compact.v || prev.e !== compact.e) {
      changed = true;
    }
    byKey.set(key, compact);
    records.push(compact);
  }

  session.data.cookies = Array.from(byKey.values());
  if (changed) {
    await saveSessionToRam();
  }
  if (persist) {
    await persistCurrentSession();
  }

  const skipped = wipeAfter && persist ? await cleanSavedRecords(records, []) : 0;
  return { captured: records.length, changed, totalInVault: session.data.cookies.length,
    warning: skipped ? 'Some cookies changed or could not be removed.' : null,
    ...(!persist && {records}) };
}

async function reloadMatchingTabs(domainsSet) {
  if (!domainsSet || domainsSet.size === 0 || !api.tabs || typeof api.tabs.query !== 'function') {
    return 0;
  }
  let reloaded = 0;
  try {
    const tabs = await api.tabs.query({});
    for (const t of tabs || []) {
      if (!t?.id || t.incognito || !t.url || !/^https?:\/\//i.test(t.url)) continue;
      let host = '';
      try {
        host = new URL(t.url).hostname.replace(/^www\./i, '').toLowerCase();
      } catch {
        continue;
      }
      let matched = false;
      for (const dom of domainsSet) {
        if (host === dom || host.endsWith(`.${dom}`) || dom.endsWith(`.${host}`)) {
          matched = true;
          break;
        }
      }
      if (matched) {
        api.tabs.reload(t.id).catch(() => {});
        reloaded++;
      }
    }
  } catch {
    // Ignore tab reload errors
  }
  return reloaded;
}

async function restoreCookieList(list, { reloadTabs = false } = {}) {
  if (!api.cookies || typeof api.cookies.set !== 'function') {
    return { requested: 0, restored: 0, expiredSkipped: 0, failed: 0, reloadedTabs: 0 };
  }
  if (!Array.isArray(list) || list.length === 0) {
    return { requested: 0, restored: 0, expiredSkipped: 0, failed: 0, reloadedTabs: 0 };
  }

  let restored = 0;
  let expiredSkipped = 0;
  let failed = 0;
  const restoredDomains = new Set();
  const nowSec = Date.now() / 1000;
  isSuppressingCookieEvents = true;
  try {
    const BATCH_SIZE = 30;
    for (let i = 0; i < list.length; i += BATCH_SIZE) {
      const batch = list.slice(i, i + BATCH_SIZE);
      await Promise.allSettled(
        batch.map(async (c) => {
          if (!c || !c.d || !c.n || isPrivateStoreId(c.st)) return;
          if (typeof c.e === 'number' && c.e < nowSec) {
            expiredSkipped++;
            return;
          }

          const isHostPrefix = c.n.startsWith('__Host-');
          const isSecurePrefix = c.n.startsWith('__Secure-');
          const secure = Boolean(c.s || isHostPrefix || isSecurePrefix || c.ss === 'no_restriction');
          const path = isHostPrefix ? '/' : c.p || '/';

          const details = {
            url: buildCookieUrl(c.d, path, secure),
            name: c.n,
            value: c.v ?? '',
            path,
            secure,
            httpOnly: Boolean(c.h),
          };

          if (!c.ho && !isHostPrefix) {
            details.domain = c.d;
          }
          if (typeof c.e === 'number') {
            details.expirationDate = c.e;
          }
          if (c.ss && ['no_restriction', 'lax', 'strict'].includes(c.ss)) {
            details.sameSite = c.ss;
          }
          if (c.pk) {
            details.partitionKey = c.pk;
          }
          if (c.fpd) {
            details.firstPartyDomain = c.fpd;
          }
          if (c.st) {
            details.storeId = c.st;
          }

          const markSuccess = () => {
            restored++;
            const cleanDom = c.d.replace(/^\./, '').toLowerCase();
            if (cleanDom) restoredDomains.add(cleanDom);
          };

          try {
            if (await api.cookies.set(details)) markSuccess();
            else failed++;
          } catch {
            // Never broaden a cookie's scope to work around an unsupported store.
            failed++;
          }
        })
      );
    }
  } finally {
    setTimeout(() => {
      isSuppressingCookieEvents = false;
    }, 1000);
  }

  let reloadedTabs = 0;
  if (reloadTabs && restoredDomains.size > 0) {
    reloadedTabs = await reloadMatchingTabs(restoredDomains);
  }

  let browserTotal = restored;
  try {
    browserTotal = (await getAllBrowserCookies()).length;
  } catch {
    // Ignore verification read failure
  }

  return {
    requested: list.length,
    restored,
    expiredSkipped,
    failed,
    reloadedTabs,
    browserTotal,
  };
}

async function restoreCookiesFromVault({ reloadTabs = false, missingOnly = false } = {}) {
  let list = session.data?.cookies || [];
  if (missingOnly) {
    const current = new Set((await getAllBrowserCookies()).map(c => cookieKeyFromCompact(compactCookie(c))));
    list = list.filter(c => !current.has(cookieKeyFromCompact(c)));
  }
  return restoreCookieList(list, { reloadTabs });
}

async function captureHistoryIntoVault({ wipeAfter = true, persist = true } = {}) {
  if (!api.history || typeof api.history.search !== 'function') {
    throw new Error('History access unavailable.');
  }

  const items = await api.history.search({ text: '', startTime: 0, maxResults: MAX_HISTORY_ITEMS });
  if (!Array.isArray(session.data.history)) {
    session.data.history = [];
  }

  const byUrl = new Map();
  for (const h of session.data.history) {
    if (h.url) byUrl.set(h.url, h);
  }

  let added = 0;
  for (const it of items) {
    if (!it.url) continue;
    if (
      it.url.startsWith('chrome://') ||
      it.url.startsWith('about:') ||
      it.url.startsWith('moz-extension://') ||
      it.url.startsWith('chrome-extension://') ||
      it.url.startsWith('edge://')
    ) {
      continue;
    }
    const existing = byUrl.get(it.url);
    if (!existing) added++;
    byUrl.set(it.url, {
      id: existing?.id || generateId(),
      title: it.title || existing?.title || it.url,
      url: it.url,
      visitedAt: Math.max(it.lastVisitTime || 0, existing?.visitedAt || 0) || Date.now(),
    });
  }

  session.data.history = Array.from(byUrl.values())
    .sort((a, b) => (b.visitedAt || 0) - (a.visitedAt || 0))
    .slice(0, MAX_HISTORY_ITEMS);

  if (persist) {
    await persistCurrentSession();
  }

  const kept = new Map(session.data.history.map(h => [h.url, h.visitedAt]));
  const records = items.filter(item => kept.get(item.url) === item.lastVisitTime && /^https?:\/\//i.test(item.url));
  const skipped = wipeAfter && persist ? await cleanSavedRecords([], records) : 0;
  return { added, totalInVault: session.data.history.length,
    warning: skipped || records.length !== items.length ? 'Some history entries were left in the browser.' : null,
    ...(!persist && {records}) };
}

async function restoreHistoryFromVault() {
  if (!api.history || typeof api.history.addUrl !== 'function') {
    return { requested: 0, restored: 0, failed: 0, browserTotal: 0 };
  }
  const list = session.data?.history || [];
  if (list.length === 0) return { requested: 0, restored: 0, failed: 0, browserTotal: 0 };

  let restored = 0;
  let failed = 0;
  const ordered = [...list].reverse().filter((h) => h && h.url && /^https?:\/\//i.test(h.url));
  isRestoringHistory = true;
  try {
    // Restore oldest-to-newest in parallel batches of 25 for fast, reliable Firefox/Chrome import
    const nowMs = Date.now();
    const BATCH_SIZE = 25;

    for (let i = 0; i < ordered.length; i += BATCH_SIZE) {
      const batch = ordered.slice(i, i + BATCH_SIZE);
      await Promise.allSettled(
        batch.map(async (h) => {
          const safeTime = Math.max(1000, Math.floor(Math.min(Number(h.visitedAt) || nowMs, nowMs)));
          try {
            await api.history.addUrl({
              url: h.url,
              title: h.title || h.url,
              transition: 'link',
              visitTime: safeTime,
            });
            restored++;
          } catch {
            // Chrome only accepts { url }
            try {
              await api.history.addUrl({ url: h.url });
              restored++;
            } catch {
              failed++;
            }
          }
        })
      );
    }
  } finally {
    setTimeout(() => {
      isRestoringHistory = false;
    }, 1000);
  }

  let browserTotal = restored;
  try {
    const check = await api.history.search({ text: '', startTime: 0, maxResults: MAX_HISTORY_ITEMS });
    browserTotal = check.length;
  } catch {
    // Ignore
  }

  return { requested: ordered.length, restored, failed, browserTotal };
}

async function getLiveBrowserStats() {
  let browserCookies = 0;
  let browserHistory = 0;
  try {
    const cookies = await getAllBrowserCookies();
    browserCookies = cookies.length;
  } catch {
    browserCookies = 0;
  }
  try {
    if (api.history && typeof api.history.search === 'function') {
      const items = await api.history.search({ text: '', startTime: 0, maxResults: MAX_HISTORY_ITEMS });
      browserHistory = items.filter(
        (it) => it.url && /^https?:\/\//i.test(it.url)
      ).length;
    }
  } catch {
    browserHistory = 0;
  }
  return { browserCookies, browserHistory };
}

async function cleanSavedRecords(cookies, history) {
  isSuppressingCookieEvents = true;
  isRestoringHistory = true;
  try {
    return await removeSavedCookies(api, cookies, compactCookie) + await removeSavedHistory(api, history);
  } finally {
    isSuppressingCookieEvents = false;
    isRestoringHistory = false;
  }
}

let lockWarning = null;
async function lockVaultSafely() {
  if (lockInFlight) return lockInFlight;
  if (!session.unlocked) return {ok:true};
  lockInFlight = (async () => {
    clearTimeout(persistTimer);
    persistTimer = null;
    lockWarning = null;
    try {
      await burnAllGhostTabs();
      if (session.slot === 'real') {
        const options = {wipeAfter:false, persist:false};
        const settings = session.data.settings;
        const cookies = settings.cookieVaultEnabled !== false ? await captureCookiesIntoVault(options) : {records:[]};
        const history = settings.historyVaultEnabled !== false ? await captureHistoryIntoVault(options) : {records:[]};
        if (!cookies.records || !history.records) throw new Error('Browser data could not be captured.');
        await persistCurrentSession();
        const skipped = await cleanSavedRecords(cookies.records, history.records);
        if (skipped || history.warning) lockWarning = 'Locked. Some browser records were preserved.';
      } else {
        await persistChain;
      }
      return {ok:true, warning:lockWarning};
    } catch (error) {
      lockWarning = `Locked without completing sync. ${error.message}`;
      return {ok:false, error:lockWarning};
    } finally {
      if (session.base?.mode === 'native') await disarmBrowserWatchdog();
      await clearSession();
    }
  })().finally(() => { lockInFlight = null; });
  return lockInFlight;
}

function persistCurrentSession({patch = null, action, expectedRevision} = {}) {
  const owner = session;
  const task = persistChain.then(async () => {
    if (owner !== session || !owner.unlocked || !owner.base || owner.ephemeralDecoy) {
      throw new Error('Vault is locked. Reopen it before saving.');
    }
    if (expectedRevision && expectedRevision !== owner.managerRevision) {
      throw new Error('This section changed. Refresh before editing.');
    }
    const base = await loadContainer(owner.base);
    if (!base.bytes) throw new Error('Vault unavailable.');
    const updatedAt = Date.now();
    patch = preparePatch(owner.data, patch, updatedAt, action);
    const updated = await updateContainerSlot(base.bytes, owner.slot, owner.password,
      {...owner.data, ...patch, updatedAt}, {deviceSecret:getSessionDeviceSecretBytes()});
    owner.base = await saveContainer(updated, {base});
    // Background browser sync changes the disk revision, not the editor's
    // records. The disk CAS above still guards against another writer.
    if (Object.keys(patch).some(field => !['history','cookies','favicons'].includes(field))) {
      owner.managerRevision = owner.base.revision;
    }
    Object.assign(owner.data, patch, {updatedAt});
    await saveSessionToRam();
    if (owner.slot === 'real' && lastBackupDay !== utcDay()) await dailyBackup(owner.base);
    if (owner.slot === 'real' && patch?.settings) {
      await saveMeta({
        maxFailedAttempts: Number(session.data.settings.maxFailedAttempts) || 3,
        panicWipeRealVault: Boolean(session.data.settings.panicWipeRealVault),
        panicWipeBrowserData: Boolean(session.data.settings.panicWipeBrowserData),
      });
    }
    return true;
  });
  persistChain = task.catch(() => {});
  return task;
}

function scheduleDebouncedPersist() {
  if (persistTimer) clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    persistTimer = null;
    persistCurrentSession().catch(err => { lockWarning = `Sync failed: ${err.message}`; });
  }, 1500);
}

// --- Real-Time Automatic History Recording (+ optional live wipe) ---
if (api.history && api.history.onVisited) {
  api.history.onVisited.addListener(async (item) => {
    if (isRestoringHistory) return;
    await ensureSessionHydrated();
    if (!session.unlocked) return;
    await noteUserBrowserActivity();
    if (!session.unlocked || session.slot !== 'real') return;
    const autoRecord = session.data?.settings?.historyVaultEnabled !== false;
    const liveShield = Boolean(session.data?.settings?.historyShieldEnabled);
    if (!autoRecord && !liveShield) return;
    if (!item || !item.url) return;

    const url = item.url;
    if (
      url.startsWith('chrome://') ||
      url.startsWith('chrome-extension://') ||
      url.startsWith('moz-extension://') ||
      url.startsWith('about:') ||
      url.startsWith('edge://')
    ) {
      return;
    }

    // Persist shielded visits before deleting their browser copy.
    if (!Array.isArray(session.data.history)) {
      session.data.history = [];
    }
    const existingIdx = session.data.history.findIndex((h) => h.url === url);
    if (existingIdx !== -1) {
      session.data.history.splice(existingIdx, 1);
    }
    session.data.history.unshift({
      id: generateId(),
      title: item.title || url,
      url,
      visitedAt: Date.now(),
    });
    if (session.data.history.length > MAX_HISTORY_ITEMS) {
      session.data.history.length = MAX_HISTORY_ITEMS;
    }
    await saveSessionToRam();
    if (liveShield) {
      try {
        await persistCurrentSession();
        await removeSavedHistory(api, [item]);
      } catch (err) {
        lockWarning = `History preserved: ${err.message}`;
      }
    } else scheduleDebouncedPersist();
  });
}

// --- Update History Titles When Page Finishes Loading ---
if (api.history && api.history.onTitleChanged) {
  api.history.onTitleChanged.addListener(async (changed) => {
    await ensureSessionHydrated();
    if (!session.unlocked || session.slot !== 'real') return;
    if (!changed?.url || !changed?.title) return;
    const hit = (session.data.history || []).find((h) => h.url === changed.url);
    if (hit && hit.title !== changed.title) {
      hit.title = changed.title;
      await saveSessionToRam();
      scheduleDebouncedPersist();
    }
  });
}

// --- Real-Time Automatic Cookie Recording ---
if (api.cookies && api.cookies.onChanged) {
  api.cookies.onChanged.addListener(async (changeInfo) => {
    if (isSuppressingCookieEvents) return;
    await ensureSessionHydrated();
    if (!session.unlocked || session.slot !== 'real') return;
    if (session.data?.settings?.cookieVaultEnabled === false) return;

    const c = changeInfo?.cookie;
    if (!c || !c.domain || !c.name) return;
    if (isPrivateStoreId(c.storeId)) return;

    if (!Array.isArray(session.data.cookies)) {
      session.data.cookies = [];
    }

    const compact = compactCookie(c);
    const key = cookieKeyFromCompact(compact);
    const matchIdx = session.data.cookies.findIndex((x) => cookieKeyFromCompact(x) === key);

    if (changeInfo.removed) {
      // Ignore 'overwrite' cause since an immediate add follows
      if (changeInfo.cause === 'overwrite') return;
      if (matchIdx !== -1) {
        session.data.cookies.splice(matchIdx, 1);
        await saveSessionToRam();
        scheduleDebouncedPersist();
      }
      return;
    }

    if (matchIdx !== -1) {
      session.data.cookies[matchIdx] = compact;
    } else {
      session.data.cookies.push(compact);
    }
    await saveSessionToRam();
    scheduleDebouncedPersist();
  });
}

// --- Auto-Wipe & Lock When Last Browser Window Closes ---
if (api.windows && api.windows.onRemoved) {
  api.windows.onRemoved.addListener(async () => {
    await ensureSessionHydrated();
    if (!session.unlocked || session.slot !== 'real') return;
    try {
      const remaining = await api.windows.getAll({});
      if (remaining.length === 0) {
        await lockVaultSafely();
      }
    } catch {
      // Ignore window query errors during shutdown
    }
  });
}

// --- Startup: never blanket-wipe. A leftover browser state after a crash means the
// --- data was NOT captured into the vault; deleting it would destroy the only copy.
if (api.runtime && api.runtime.onStartup) {
  api.runtime.onStartup.addListener(async () => {
    await ensureSessionHydrated();
    if (session.unlocked) await clearSession();
    await scheduleDailyBackup();
  });
}

function storeFaviconForTab(tab) {
  if (!session.unlocked || session.slot !== 'real' || !session.data) return false;
  if (tab?.incognito || isGhostTab(session.ghostTabs, tab?.id)) return false;
  if (!tab?.url || !/^https?:\/\//i.test(tab.url)) return false;
  const fav = tab.favIconUrl;
  // Strictly offline: ONLY store browser-provided local data:image/* URIs (never fetch over network!)
  if (!fav || typeof fav !== 'string' || !/^data:image\//i.test(fav) || fav.length > MAX_FAVICON_LEN) {
    return false;
  }
  let host = '';
  try {
    host = new URL(tab.url).hostname.replace(/^www\./i, '').toLowerCase();
  } catch {
    return false;
  }
  if (!host) return false;
  if (!session.data.favicons || typeof session.data.favicons !== 'object') {
    session.data.favicons = {};
  }
  if (session.data.favicons[host] === fav) return false;

  const keys = Object.keys(session.data.favicons);
  if (keys.length >= MAX_FAVICONS) {
    delete session.data.favicons[keys[0]];
  }
  session.data.favicons[host] = fav;
  return true;
}

async function captureOpenTabFavicons() {
  if (!session.unlocked || session.slot !== 'real' || !api.tabs || typeof api.tabs.query !== 'function') {
    return false;
  }
  let changed = false;
  try {
    const tabs = await api.tabs.query({});
    for (const t of tabs || []) {
      if (storeFaviconForTab(t)) changed = true;
    }
  } catch {
    // Ignore
  }
  return changed;
}

function extractTabHost(rawUrl) {
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return '';
  try {
    return new URL(rawUrl).hostname.replace(/^www\./i, '').toLowerCase();
  } catch {
    return '';
  }
}

function getMatchingTotpItemsForHost(host) {
  if (!session.unlocked || !session.data || !host) return [];
  const totps = session.data.totp || [];
  if (totps.length === 0) return [];

  // Also collect password titles whose saved URL matches this host (handles custom self-hosted domains)
  const linkedTitles = new Set();
  for (const p of session.data.passwords || []) {
    if (p.touchRequired) continue;
    const pHost = extractTabHost(p.url);
    if (!pHost) continue;
    if (host === pHost || host.endsWith(`.${pHost}`) || pHost.endsWith(`.${host}`)) {
      const t = (p.title || '').trim().toLowerCase();
      if (t.length >= 3) linkedTitles.add(t);
    }
  }

  return totps.filter((item) => {
    if (totpMatchesHost(item, host)) return true;
    const iss = (item.issuer || '').trim().toLowerCase();
    return Boolean(iss && linkedTitles.has(iss));
  });
}

async function maybeInjectTotpWatcher(tab) {
  if (!session.unlocked || !session.data) return;
  if (session.data?.settings?.autoTotpPromptEnabled === false) return;
  if (!tab?.id || !tab.url || !api.scripting || typeof api.scripting.executeScript !== 'function') return;
  const host = extractTabHost(tab.url);
  if (!host) return;
  if (getMatchingTotpItemsForHost(host).length === 0) return;
  try {
    await api.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['/src/overlay-messages.js', '/src/totp-autofill-overlay.js'],
    });
  } catch {
    // Ignore restricted pages (about:, chrome:, addons.mozilla.org, etc.)
  }
}

function isSecureWebAuthnUrl(rawUrl) {
  if (!rawUrl) return false;
  try {
    const u = new URL(rawUrl);
    return u.protocol === 'https:' || (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1'));
  } catch {
    return false;
  }
}

async function maybeInjectPasskeyInterceptor(tab) {
  if (!session.unlocked || !session.data) return;
  if (session.data?.settings?.passkeyAutoInterceptEnabled === false) return;
  if (!tab?.id || !isSecureWebAuthnUrl(tab.url)) return;
  if (!api.scripting || typeof api.scripting.executeScript !== 'function') return;
  try {
    await api.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['/src/overlay-messages.js', '/src/passkey-bridge.js'],
    });
    await api.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['/src/passkey-page-hook.js'],
      world: 'MAIN',
    });
  } catch {
    // Ignore restricted pages or browsers without MAIN world injection
  }
}

function getRegistrableHostLabel(host) {
  const parts = (host || '').split('.').filter(Boolean);
  if (parts.length < 2) return parts[0] || '';
  const last2 = parts.slice(-2).join('.');
  if (/^(com|net|org|gov|edu|co|ac)\.[a-z]{2}$/.test(last2) && parts.length >= 3) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

function hostsRelated(a, b) {
  if (!a || !b) return false;
  if (a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`)) return true;
  const ra = getRegistrableHostLabel(a);
  const rb = getRegistrableHostLabel(b);
  return ra.length >= 3 && ra === rb;
}

function getMatchingLoginsForHost(host) {
  if (!session.unlocked || !session.data || !host) return [];
  const reg = getRegistrableHostLabel(host);
  return (session.data.passwords || []).filter((item) => {
    if (!item || item.touchRequired || !item.password) return false;
    const itemHost = extractTabHost(item.url || '');
    if (itemHost) {
      return host === itemHost || host.endsWith(`.${itemHost}`) || itemHost.endsWith(`.${host}`);
    }
    const tLow = (item.title || '').trim().toLowerCase();
    return reg.length >= 4 && tLow === reg;
  });
}

async function maybeInjectLoginWatcher(tab) {
  if (!session.unlocked || !session.data) return;
  if (session.data?.settings?.autoLoginPromptEnabled === false) return;
  if (!tab?.id || !tab.url || !/^https?:\/\//i.test(tab.url)) return;
  if (!api.scripting || typeof api.scripting.executeScript !== 'function') return;
  try {
    await api.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['/src/overlay-messages.js', '/src/login-autofill-overlay.js'],
    });
  } catch {
    // Ignore restricted pages
  }
}

async function injectTotpWatcherInActiveTab() {
  if (!api.tabs || typeof api.tabs.query !== 'function') return;
  try {
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    if (tabs?.[0] && !tabs[0].incognito) {
      await maybeInjectTotpWatcher(tabs[0]);
      await maybeInjectPasskeyInterceptor(tabs[0]);
      await maybeInjectLoginWatcher(tabs[0]);
    }
  } catch {
    // Ignore
  }
}

// --- Real-Time Local Favicon Capture, 2FA Watcher, Passkey & Login Prompts (Zero Network) ---
if (api.tabs && api.tabs.onUpdated) {
  api.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (!changeInfo?.favIconUrl && !changeInfo?.url && changeInfo?.status !== 'complete' && changeInfo?.status !== 'loading') return;
    await ensureSessionHydrated();
    if (tab?.incognito) return;
    if (changeInfo?.favIconUrl || changeInfo?.status === 'complete') {
      if (storeFaviconForTab(tab)) {
        await saveSessionToRam();
        scheduleDebouncedPersist();
      }
    }
    if (changeInfo?.status === 'complete' || changeInfo?.url) {
      maybeInjectTotpWatcher(tab).catch(() => {});
      maybeInjectLoginWatcher(tab).catch(() => {});
    }
    if (changeInfo?.status === 'loading' || changeInfo?.status === 'complete') {
      maybeInjectPasskeyInterceptor(tab).catch(() => {});
    }
  });
}

if (api.tabs && api.tabs.onCreated) {
  api.tabs.onCreated.addListener(async () => {
    await ensureSessionHydrated();
    if (session.unlocked) await noteUserBrowserActivity();
  });
}

if (api.tabs && api.tabs.onActivated) {
  api.tabs.onActivated.addListener(async (activeInfo) => {
    await ensureSessionHydrated();
    if (!session.unlocked) return;
    await noteUserBrowserActivity();
    if (!session.unlocked || !activeInfo?.tabId) return;
    try {
      const tab = await api.tabs.get(activeInfo.tabId);
      if (tab?.incognito) return;
      await maybeInjectTotpWatcher(tab);
      await maybeInjectPasskeyInterceptor(tab);
      await maybeInjectLoginWatcher(tab);
    } catch {
      // Ignore
    }
  });
}

if (api.tabs && api.tabs.onRemoved) {
  api.tabs.onRemoved.addListener(async (tabId) => {
    pendingLoginByTab.delete(tabId);
    await ensureSessionHydrated();
    if (session.unlocked && isGhostTab(session.ghostTabs, tabId)) {
      await burnGhostTab(tabId, { closeTab: false }).catch(() => {});
    }
    if (session.unlocked) await noteUserBrowserActivity();
  });
}

if (api.windows && api.windows.onFocusChanged) {
  api.windows.onFocusChanged.addListener(async (windowId) => {
    const noneId = api.windows.WINDOW_ID_NONE ?? -1;
    if (windowId === noneId || windowId < 0) return;
    await ensureSessionHydrated();
    if (session.unlocked) await noteUserBrowserActivity();
  });
}

if (api.idle) {
  try {
    if (typeof api.idle.setDetectionInterval === 'function') {
      api.idle.setDetectionInterval(60);
    }
  } catch {
    // Ignore
  }
  if (api.idle.onStateChanged) {
    api.idle.onStateChanged.addListener(async (newState) => {
      await ensureSessionHydrated();
      if (!session.unlocked) return;
      if (newState === 'locked' && session.data?.settings?.lockOnSleepEnabled !== false) {
        await lockVaultSafely();
      }
    });
  }
}

async function syncLiveBrowserState() {
  if (!session.unlocked || session.slot !== 'real') return;
  let dirty = false;
  if (await captureOpenTabFavicons()) dirty = true;
  if (session.data?.settings?.cookieVaultEnabled !== false) {
    try {
      const cRes = await captureCookiesIntoVault({ wipeAfter: false, persist: false });
      if (cRes.changed) dirty = true;
    } catch {
      // Ignore
    }
  }
  if (session.data?.settings?.historyVaultEnabled !== false) {
    try {
      const hRes = await captureHistoryIntoVault({ wipeAfter: false, persist: false });
      if (hRes.added > 0) dirty = true;
    } catch {
      // Ignore
    }
  }
  if (dirty) {
    await saveSessionToRam();
    scheduleDebouncedPersist();
  }
}

// Snapshot the last committed ciphertext, even while locked. The backend enforces
// one snapshot per UTC day across worker restarts and multiple browsers.
let backupWarning = null;
let lastBackupDay = null;
const utcDay = () => Math.floor(Date.now() / 86400000);
async function dailyBackup(base) {
  try {
    base ??= await getStorageStatus();
    if (base.managedBackups && base.revision) {
      const item = await createBackup(base, 'daily');
      lastBackupDay = Math.floor(item.createdAt / 86400000);
      if (item.externalWarning) {
        backupWarning = item.externalWarning;
        return;
      }
    }
    backupWarning = null;
  } catch (error) {
    backupWarning = `Daily backup failed: ${error.message}`;
  }
}

async function scheduleDailyBackup() {
  api.alarms.create(BACKUP_ALARM, {periodInMinutes: 60});
  await dailyBackup();
}

api.runtime.onInstalled?.addListener(scheduleDailyBackup);

// --- Auto-lock, sleep check & periodic live-sync alarm listener ---
if (api.alarms && api.alarms.onAlarm) {
  api.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm.name === BACKUP_ALARM) {
      await dailyBackup();
    } else if (alarm.name === AUTOLOCK_ALARM) {
      await ensureSessionHydrated();
      if (session.unlocked) {
        const locked = await checkAutoLockAndSleep({ checkActiveBump: true });
        if (!locked) scheduleAutoLock();
      }
    } else if (alarm.name === SYNC_ALARM) {
      await ensureSessionHydrated();
      if (!session.unlocked) return;
      const locked = await checkAutoLockAndSleep({ checkActiveBump: true });
      if (!locked && session.slot === 'real') {
        await syncLiveBrowserState();
      }
    }
  });
}

function flattenBookmarks(nodes, folder = 'Browser', out = []) {
  for (const node of nodes) {
    if (node.url) {
      out.push({
        id: generateId(),
        browserId: node.id,
        title: node.title || node.url,
        url: node.url,
        folder,
        createdAt: node.dateAdded || Date.now(),
      });
    } else if (Array.isArray(node.children)) {
      flattenBookmarks(node.children, node.title || folder, out);
    }
  }
  return out;
}

async function decodeQrFromCanvas(offscreen) {
  if (typeof BarcodeDetector !== 'undefined') {
    try {
      const detector = new BarcodeDetector({ formats: ['qr_code'] });
      const hits = await detector.detect(offscreen);
      if (hits && hits.length > 0) {
        return hits.map((h) => h.rawValue).filter(Boolean);
      }
    } catch {
      // Fallback to native Vision decoder
    }
  }
  const blob = await offscreen.convertToBlob({ type: 'image/jpeg', quality: 0.92 });
  const buf = await blob.arrayBuffer();
  const b64 = bytesToBase64(new Uint8Array(buf));
  const res = await scanQrViaNative(b64);
  if (res && res.ok && Array.isArray(res.codes)) {
    return res.codes;
  }
  return [];
}

async function decodeQrFromTabScreenshot(dataUrl, rect, viewport) {
  const b64Data = dataUrl.split(',')[1] || '';
  const imgBytes = base64ToBytes(b64Data);
  const blob = new Blob([imgBytes], { type: 'image/png' });
  const bitmap = await createImageBitmap(blob);

  try {
    const iw = bitmap.width;
    const ih = bitmap.height;
    const scaleX = viewport?.width > 0 ? iw / viewport.width : 1;
    const scaleY = viewport?.height > 0 ? ih / viewport.height : 1;

    const tryCrop = async (padRatio) => {
      const padX = Math.round(rect.width * padRatio * scaleX);
      const padY = Math.round(rect.height * padRatio * scaleY);
      const sx = Math.max(0, Math.floor(rect.x * scaleX) - padX);
      const sy = Math.max(0, Math.floor(rect.y * scaleY) - padY);
      const sw = Math.min(iw - sx, Math.ceil(rect.width * scaleX) + padX * 2);
      const sh = Math.min(ih - sy, Math.ceil(rect.height * scaleY) + padY * 2);
      if (sw < 20 || sh < 20) return [];
      const maxDim = 900;
      const sc = Math.min(1, maxDim / Math.max(sw, sh));
      const canvas = new OffscreenCanvas(Math.max(1, Math.round(sw * sc)), Math.max(1, Math.round(sh * sc)));
      const ctx = canvas.getContext('2d');
      ctx.drawImage(bitmap, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
      return decodeQrFromCanvas(canvas);
    };

    // Pass 1: Exact square + 12% quiet zone padding
    let codes = await tryCrop(0.12);
    if (codes.length > 0) return codes;

    // Pass 2: Wider +40% margin in case user slightly clipped a QR edge
    codes = await tryCrop(0.4);
    if (codes.length > 0) return codes;

    // Pass 3: Full viewport scan fallback
    const fullScale = Math.min(1, 1280 / Math.max(iw, ih));
    const fullCanvas = new OffscreenCanvas(
      Math.max(1, Math.round(iw * fullScale)),
      Math.max(1, Math.round(ih * fullScale))
    );
    fullCanvas.getContext('2d').drawImage(bitmap, 0, 0, fullCanvas.width, fullCanvas.height);
    return decodeQrFromCanvas(fullCanvas);
  } finally {
    bitmap.close();
  }
}

// Concurrent popup, overlay and import requests must not derive edits from the same
// stale session. Browser event recording remains independent of this queue.
let requestQueue = Promise.resolve();

async function destination(msg) {
  const base = await loadContainer();
  if (base.mode !== msg.mode || base.revision !== msg.expectedRevision) {
    throw new Error('Vault changed. Refresh and confirm again.');
  }
  return base;
}

// Run migrations in the same queue as autosaves. No retry with newer bytes:
// confirmation and recovery snapshots both belong to the exact original revision.
function exclusiveWrite(operation) {
  const task = persistChain.then(operation);
  persistChain = task.catch(() => {});
  return task;
}

function canGrow(base) {
  return base.mode === 'native' && base.managedBackups && base.size < base.maxContainerSize && validContainerSize(base.size * 2);
}

async function verifyBoth(owner, {realPassword, decoyPassword}) {
  if (!realPassword || !decoyPassword) throw new Error('Both current passwords are required.');
  const base = await loadContainer(owner.base);
  const deviceSecret = getSessionDeviceSecretBytes();
  const half = base.bytes.length / 2;
  const [verified, secondary] = await Promise.all([
    decryptSlot(realPassword, base.bytes.subarray(0, half), {deviceSecret}),
    decryptSlot(decoyPassword, base.bytes.subarray(half), {deviceSecret}),
  ]);
  if (!verified || !secondary || owner !== session || lockInFlight || owner.slot !== 'real') {
    throw new Error('Could not verify both passwords. No changes were made.');
  }
  return {base, deviceSecret, secondary};
}

async function growVault({realPassword, decoyPassword, size, confirm}) {
  const owner = session;
  if (confirm !== true || !owner.unlocked || !canGrow(owner.base) ||
      !validContainerSize(size) || size <= owner.base.size || size > owner.base.maxContainerSize) {
    throw new Error('Choose a larger supported size and confirm the change.');
  }
  const {base, deviceSecret, secondary} = await verifyBoth(owner, {realPassword, decoyPassword});
  const bytes = await createContainer(realPassword, owner.data, decoyPassword, secondary,
    {deviceSecret, slotSize:size / 2});
  if (bytes.length !== size) throw new Error('Unexpected vault size.');
  await createBackup(base, 'safety');
  if (owner !== session || lockInFlight) throw new Error('Session changed. Reopen the vault.');
  owner.base = await saveContainer(bytes, {base, requireNative:true});
  await saveSessionToRam();
  return {ok:true};
}

async function restoreVault(msg, upload) {
  const base = await destination(msg);
  if (base.bytes && msg.confirm !== true) throw new Error('Confirm replacement first.');
  if (!msg.password) throw new Error('Enter the backup password.');
  const bytes = msg.type === 'RESTORE_BACKUP'
    ? await readBackup(base, msg.id) : upload ?? base64ToBytes(msg.b64 || '');
  if (!validContainerSize(bytes.length)) throw new Error('Invalid .vault file size.');
  if (bytes.length > base.maxContainerSize || (bytes.length > CONTAINER_SIZE && (base.mode !== 'native' || !base.managedBackups))) {
    throw new Error('Expanded backups require the updated native host.');
  }
  const binding = await getDeviceBindStatus(base.mode);
  let deviceSecret = null;
  if (binding.enabled) {
    const auth = await deriveDeviceSecret();
    if (!auth?.ok || !auth.secret) throw new Error('Device authentication failed.');
    deviceSecret = base64ToBytes(auth.secret);
  }
  let opened;
  try {
    opened = await openContainer(bytes, msg.password, {deviceSecret});
  } finally {
    clearKeyCache();
  }
  if (opened?.slot !== 'real') throw new Error('Backup or master password invalid. Current vault preserved.');
  if (base.bytes) {
    if (!base.managedBackups) throw new Error('Update the native host to create a safety backup before replacement.');
    await createBackup(base, 'safety', msg.type === 'RESTORE_BACKUP' ? msg.id : undefined);
  }
  if (lockInFlight) throw new Error('Session changed. Please retry.');
  await saveContainer(bytes, {base});
  await clearSession();
  backupWarning = null;
  try {
    if (base.mode === 'native') await clearBiometric();
    const settings = opened.data.settings || {};
    await saveMeta({failedAttempts:0, maxFailedAttempts:settings.maxFailedAttempts || 3,
      panicWipeRealVault:settings.panicWipeRealVault !== false,
      panicWipeBrowserData:settings.panicWipeBrowserData !== false});
  } catch (error) {
    return {ok:true, warning:`Backup restored. Check biometric and security settings: ${error.message}`};
  }
  return {ok:true};
}

function enqueue(msg, sender, upload) {
  const operation = requestQueue.then(() => handleMessage(msg, sender, upload));
  requestQueue = operation.catch(() => {});
  return operation;
}

if (api.runtime.onConnect) registerTransfers(api, {
  exportVault: () => enqueue({type:'DOWNLOAD_BYTES'}),
  importVault: (meta, bytes) => enqueue({...meta, type:'IMPORT_VAULT'}, null, bytes),
});

api.commands?.onCommand.addListener(command => {
  if (command === 'lock-vault') {
    enqueue({type:'LOCK'}).catch(() => {});
  } else if (command === 'open-manager' || command === 'open-generator') {
    const route = command === 'open-generator' ? '#generator' : '';
    api.tabs.create({url:api.runtime.getURL('src/manager.html') + route});
  }
});

// --- Message Router (strict sender verification) ---
api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender && sender.id && sender.id !== api.runtime.id) {
    sendResponse({ ok: false, error: 'Unauthorized sender.' });
    return false;
  }
  // An injected overlay may ask during executeScript. Do not wait on the
  // vault queue or count language lookup as user activity.
  if (msg?.type === 'GET_UI_LANGUAGE') {
    readLanguage(api).then(language => sendResponse({ok:true, language}));
    return true;
  }
  enqueue(msg, sender).then(sendResponse, err => sendResponse({ok:false, error:err?.message || String(err)})).catch(() => {});
  return true; // keep channel open for async response
});

async function performUnlock(password, prederivedDeviceSecretB64 = null, biometric = false) {
  if (!password) return { ok: false, error: 'Enter your password.' };

  if (session.unlocked) return {ok:false, error:'Lock the vault before opening it again.'};
  const {bytes, ...snapshot} = await loadContainer();
  if (!bytes) return {ok:false, error:'Vault not found.'};
  let base = snapshot;
  lockWarning = null;

  const deviceBind = await getDeviceBindStatus();
  let deviceSecretB64 = null;
  let deviceSecret = null;

  if (deviceBind.enabled) {
    if (prederivedDeviceSecretB64) {
      deviceSecretB64 = prederivedDeviceSecretB64;
    } else {
      const seRes = await deriveDeviceSecret();
      if (!seRes || !seRes.ok || !seRes.secret) {
        return {
          ok: false,
          error: seRes?.error || 'Mac hardware verification was cancelled.',
        };
      }
      deviceSecretB64 = seRes.secret;
    }
    try {
      deviceSecret = base64ToBytes(deviceSecretB64);
    } catch {
      deviceSecret = null;
    }
    if (!deviceSecret || deviceSecret.length !== 32) {
      return { ok: false, error: 'Could not read device key.' };
    }
  }

  const meta = await loadMeta();
  let opened;
  try {
    opened = await openContainer(bytes, password, { deviceSecret });
  } catch (err) {
    // A broken/unavailable KDF must NEVER be counted as a wrong password (self-destruct!)
    if (err instanceof KdfUnavailableError) {
      return {
        ok: false,
        error: 'Key derivation (Argon2) failed to start. Restart the browser and try again.',
      };
    }
    throw err;
  }
  // Legacy PBKDF2 slot opened successfully -> transparently re-encrypt it with Argon2id
  const needsKdfUpgrade = Boolean(opened && opened.kdf === KDF_PBKDF2);

  if (opened && opened.slot === 'real') {
    await saveMeta({ failedAttempts: 0 });
    // Ensure newer settings defaults apply cleanly (30-min inactivity + sleep lock on v3)
    const { settings, upgraded } = migrateAutoLockSettings(opened.data.settings || {});
    opened.data.settings = settings;
    const now = Date.now();
    Object.assign(opened.data, preparePatch(opened.data, null, now, 'unlock'));
    session = {
      unlocked: true,
      slot: 'real',
      password,
      base,
      deviceSecretB64,
      data: opened.data,
      ephemeralDecoy: false,
      browserPid: 0,
      lastActivityAt: now,
      lastHeartbeatAt: now,
      ghostTabs: {},
    };
    await saveSessionToRam();
    await dailyBackup(base);
    if (upgraded || needsKdfUpgrade) {
      persistCurrentSession().catch(() => {});
    }
    let restoredCookies = 0;
    let restoredHistory = 0;
    let reloadedTabs = 0;
    if (session.data.settings.cookieVaultEnabled !== false && (session.data.cookies?.length || 0) > 0) {
      const r = await restoreCookiesFromVault({
        missingOnly: true,
        reloadTabs: session.data.settings.autoReloadTabsOnUnlock !== false,
      });
      restoredCookies = r.restored;
      reloadedTabs = r.reloadedTabs || 0;
    }
    if (session.data.settings.historyVaultEnabled !== false && (session.data.history?.length || 0) > 0) {
      const h = await restoreHistoryFromVault();
      restoredHistory = h.restored;
    }
    await armWatchdogForCurrentSession();
    scheduleAutoLock();
    updateBadge();
    injectTotpWatcherInActiveTab().catch(() => {});
    const liveStats = await getLiveBrowserStats();
    return { ok: true, data: popupData(session.data), liveStats, restoredCookies, restoredHistory, reloadedTabs };
  }

  if (opened && opened.slot === 'decoy') {
    // Panic / Duress password entered!
    await saveMeta({ failedAttempts: 0 });
    if (meta.panicWipeRealVault) {
      const shredded = shredRealSlot(bytes);
      base = await saveContainer(shredded, {base, shredPrevious:true, requireNative:Boolean(deviceSecret)});
    }
    if (meta.panicWipeBrowserData) {
      await wipeBrowserTraces();
    }
    const now = Date.now();
    session = {
      unlocked: true,
      slot: 'decoy',
      password,
      base,
      deviceSecretB64,
      data: opened.data,
      ephemeralDecoy: false,
      browserPid: 0,
      lastActivityAt: now,
      lastHeartbeatAt: now,
      ghostTabs: {},
    };
    await saveSessionToRam();
    if (needsKdfUpgrade) {
      persistCurrentSession().catch(() => {});
    }
    scheduleAutoLock();
    updateBadge();
    // Return identical response shape — zero hint that this is the decoy vault!
    return { ok: true, data: popupData(session.data) };
  }

  // Wrong password
  if (biometric) return {ok:false, error:'Touch ID credential is stale. Use your password.'};
  // Never count a read racing a change of vault/device binding as an attempt.
  await loadContainer(base);
  const nextFails = (meta.failedAttempts || 0) + 1;
  const limit = meta.maxFailedAttempts || 3;

  if (nextFails >= limit) {
    // SELF-DESTRUCT: Shred Slot A, persist decoy into Slot B with the entered password
    // so the decoy vault remains genuinely persistent & indistinguishable afterwards.
    const fallbackDecoy = createDefaultDecoyVaultData();
    const shredded = shredRealSlot(bytes);
    const finalContainer = await updateContainerSlot(shredded, 'decoy', password, fallbackDecoy, {
      deviceSecret,
    });
    base = await saveContainer(finalContainer, {base, shredPrevious:true, requireNative:Boolean(deviceSecret)});
    await saveMeta({ failedAttempts: 0 });
    if (meta.panicWipeBrowserData) {
      await wipeBrowserTraces();
    }

    const now = Date.now();
    session = {
      unlocked: true,
      slot: 'decoy',
      password,
      base,
      deviceSecretB64,
      data: fallbackDecoy,
      ephemeralDecoy: false,
      browserPid: 0,
      lastActivityAt: now,
      lastHeartbeatAt: now,
      ghostTabs: {},
    };
    await saveSessionToRam();
    scheduleAutoLock();
    updateBadge();
    return { ok: true, data: popupData(session.data) };
  }

  await saveMeta({ failedAttempts: nextFails });
  // Progressive brute-force slowdown
  await new Promise((r) => setTimeout(r, Math.min(2500, nextFails * 600)));
  return {
    ok: false,
    error: 'Incorrect password. Try again.',
    failedAttempts: nextFails,
    maxFailedAttempts: limit,
  };
}

async function handleMessage(msg, sender = null, upload) {
  await ensureSessionHydrated();
  if (sender?.tab?.incognito && !sender.url?.startsWith(api.runtime.getURL(''))) {
    return {ok:false, error:'Private tabs are excluded from vault synchronization.'};
  }
  if (lockInFlight) await lockInFlight;
  if (session.unlocked && msg.type !== 'LOCK') {
    await checkAutoLockAndSleep({ checkActiveBump:false, poll:msg.type === 'MANAGER_STATUS' });
  }
  if (session.unlocked && USER_ACTIVITY_MESSAGES.has(msg.type)) {
    recordBrowserActivity();
  }
  switch (msg.type) {
    case 'MANAGER_GET':
    case 'MANAGER_STATUS':
    case 'MANAGER_READ':
    case 'MANAGER_CHANGE':
    case 'EXTERNAL_STATUS':
    case 'EXTERNAL_CHOOSE':
    case 'EXTERNAL_DISABLE':
    case 'COMPARE_BACKUP': {
      if (sender?.id !== api.runtime.id || sender.url?.split('#',1)[0] !== api.runtime.getURL('src/manager.html')) {
        throw new Error('Unauthorized sender.');
      }
      if (session.unlocked) session.managerRevision ??= session.base.revision;
      if (msg.type === 'MANAGER_STATUS') {
        return {ok:true, unlocked:session.unlocked, revision:session.managerRevision};
      }
      const owner = session;
      const check = () => {
        if (session !== owner || !owner.unlocked || lockInFlight) throw new Error('Vault is locked.');
      };
      check();
      if (msg.type === 'EXTERNAL_CHOOSE' || msg.type === 'EXTERNAL_DISABLE') {
        await verifyBoth(owner, msg);
        check();
      }
      return managerRequest(msg, owner, {check, persist:persistCurrentSession, deviceSecret:getSessionDeviceSecretBytes()});
    }

    case 'GET_STATUS': {
      // Live-sync fresh cookies & history whenever popup opens so UI is always 100% up-to-date
      if (session.unlocked && session.slot === 'real') {
        await syncLiveBrowserState();
      }
      const storage = await getStorageStatus();
      const [meta, biometrics, deviceBind, liveStats] = await Promise.all([
        loadMeta(),
        getBiometricStatus(),
        getDeviceBindStatus(),
        session.unlocked ? getLiveBrowserStats() : Promise.resolve({ browserCookies: 0, browserHistory: 0 }),
      ]);
      return {
        ok: true,
        initialized: storage.exists,
        warning: lockWarning || backupWarning || storage.warning,
        unlocked: session.unlocked,
        storage,
        biometrics,
        deviceBind,
        liveStats,
        // Never expose slot name to prevent accidental leaks; popup treats real & decoy identically
        data: session.unlocked ? popupData(session.data) : null,
        failedAttempts: meta.failedAttempts,
        maxFailedAttempts: meta.maxFailedAttempts,
      };
    }

    case 'GET_CAPACITY': {
      if (!session.unlocked) throw new Error('Vault is locked.');
      const {base, data} = session;
      const stats = await measureCapacity(data, base.size / 2);
      return {ok:true, ...stats, size:base.size, maxContainerSize:base.maxContainerSize,
        managedBackups:base.managedBackups, canGrow:canGrow(base)};
    }

    case 'GET_BACKUPS': {
      const base = session.unlocked ? session.base : await getStorageStatus();
      if (!base.managedBackups) throw new Error('Managed backups require a newer native host.');
      return {ok:true, ...await listBackups(base), warning:backupWarning};
    }

    case 'CREATE_BACKUP':
    case 'SET_BACKUP_POLICY': {
      if (!session.unlocked || !session.base.managedBackups) {
        throw new Error('Backup management is unavailable in this session.');
      }
      return exclusiveWrite(async () => {
        if (msg.type === 'CREATE_BACKUP') {
          const item = await createBackup(session.base, 'manual');
          return {ok:true, item, warning:item.externalWarning};
        }
        if (typeof msg.purgeOnPanic !== 'boolean') throw new Error('Select a backup policy.');
        const {base} = await verifyBoth(session, msg);
        await setBackupPolicy(base, msg.purgeOnPanic);
        return {ok:true};
      });
    }

    case 'GROW_VAULT':
      return exclusiveWrite(() => growVault(msg));

    case 'SETUP_VAULT': {
      const { realPassword, decoyPassword, maxFailedAttempts, panicWipeBrowserData } = msg;
      if (!realPassword || realPassword.length < 4) {
        return { ok: false, error: 'Master password must be at least 4 characters.' };
      }
      if (!decoyPassword || decoyPassword.length < 4) {
        return { ok: false, error: 'Secondary password must be at least 4 characters.' };
      }
      if (realPassword === decoyPassword) {
        return { ok: false, error: 'Master and secondary passwords must be different.' };
      }

      const maxAttempts = Math.max(2, Math.min(10, Number(maxFailedAttempts) || 3));
      const realData = createEmptyVaultData({
        settings: {
          settingsVersion: SETTINGS_VERSION,
          autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES,
          lockOnSleepEnabled: true,
          clipboardClearSeconds: 20,
          historyShieldEnabled: false,
          historyVaultEnabled: true,
          cookieVaultEnabled: true,
          panicWipeRealVault: true,
          panicWipeBrowserData: Boolean(panicWipeBrowserData),
          maxFailedAttempts: maxAttempts,
        },
      });
      const decoyData = createDefaultDecoyVaultData();

      await persistChain;
      const target = await destination(msg);
      if (target.bytes || session.unlocked || (await getDeviceBindStatus(target.mode)).enabled) {
        throw new Error('An existing vault or device binding was found. Setup cancelled.');
      }
      const container = await createContainer(realPassword, realData, decoyPassword, decoyData);
      const base = await saveContainer(container, {base:target});
      await saveMeta({
        failedAttempts: 0,
        maxFailedAttempts: maxAttempts,
        panicWipeRealVault: true,
        panicWipeBrowserData: Boolean(panicWipeBrowserData),
      });

      const now = Date.now();
      session = {
        unlocked: true,
        slot: 'real',
        password: realPassword,
        base,
        deviceSecretB64: null,
        data: realData,
        ephemeralDecoy: false,
        browserPid: 0,
        lastActivityAt: now,
        lastHeartbeatAt: now,
        ghostTabs: {},
      };
      await saveSessionToRam();
      lockWarning = null;
      try {
        await syncLiveBrowserState();
        clearTimeout(persistTimer);
        persistTimer = null;
        await persistCurrentSession();
      } catch (error) {
        lockWarning = `Vault created, initial sync incomplete: ${error.message}`;
      }
      await dailyBackup(session.base);
      await armWatchdogForCurrentSession();
      scheduleAutoLock();
      updateBadge();
      return { ok: true, data: popupData(session.data), warning:lockWarning || backupWarning };
    }

    case 'UNLOCK': {
      return performUnlock(msg.password, null);
    }

    case 'LOCK':
      return lockVaultSafely();

    case 'CHANGE_PASSWORD': {
      if (!session.unlocked || !session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const { target = 'primary', currentPassword, newPassword } = msg;
      if (!currentPassword || currentPassword !== session.password) {
        return { ok: false, error: 'Current password is incorrect.' };
      }
      if (!newPassword || newPassword.length < 4) {
        return { ok: false, error: 'New password must be at least 4 characters.' };
      }
      if (target === 'primary' && newPassword === currentPassword) {
        return { ok: false, error: 'New password cannot match the current password.' };
      }

      const { bytes } = await loadContainer(session.base);
      if (!bytes) {
        return { ok: false, error: 'Could not read vault file.' };
      }
      const deviceSecret = getSessionDeviceSecretBytes();

      if (target === 'primary') {
        // Prevent collision with the other slot's password
        const otherSlice =
          session.slot === 'real'
            ? bytes.subarray(bytes.length / 2)
            : bytes.subarray(0, bytes.length / 2);
        const collides = await decryptSlot(newPassword, otherSlice, { deviceSecret });
        if (collides) {
          return { ok: false, error: 'New password cannot match the other slot password.' };
        }

        // Verify current password genuinely decrypts the active slot on disk
        const activeSlice =
          session.slot === 'real'
            ? bytes.subarray(0, bytes.length / 2)
            : bytes.subarray(bytes.length / 2);
        const verified = await decryptSlot(currentPassword, activeSlice, { deviceSecret });
        if (!verified) {
          return { ok: false, error: 'Current password could not be verified against the vault file.' };
        }

        // Flush any pending timer and serialize through persistChain
        if (persistTimer) {
          clearTimeout(persistTimer);
          persistTimer = null;
        }
        const task = persistChain.then(async () => {
          const fresh = await loadContainer(session.base);
          if (!fresh.bytes) throw new Error('Could not read vault file.');
          session.data.updatedAt = Date.now();
          const updated = await updateContainerSlot(fresh.bytes, session.slot, newPassword, session.data, {
            deviceSecret,
          });
          session.base = await saveContainer(updated, {base:fresh, requireNative:Boolean(deviceSecret)});
          session.password = newPassword;
          await saveSessionToRam();
        });
        persistChain = task.catch(() => {});
        await task;

        // Clear stale Touch ID Keychain entry if enrolled so it doesn't hold the old password
        let bioCleared = false;
        if (session.slot === 'real') {
          const bio = await getBiometricStatus();
          if (bio.enrolled) {
            await clearBiometric();
            bioCleared = true;
          }
        }
        scheduleAutoLock();
        return { ok: true, bioCleared };
      }

      if (target === 'secondary') {
        if (newPassword === session.password) {
          return { ok: false, error: 'Secondary password cannot match the master password.' };
        }
        // Only modify Slot B when unlocked in Real Vault; in Decoy mode silently succeed
        if (session.slot === 'real') {
          const task = persistChain.then(async () => {
            const fresh = await loadContainer(session.base);
            if (!fresh.bytes) throw new Error('Could not read vault file.');
            const decoyData = msg.secondaryPassword && await decryptSlot(msg.secondaryPassword,
              fresh.bytes.subarray(fresh.bytes.length / 2), {deviceSecret});
            if (!decoyData) throw new Error('Secondary password is incorrect.');
            const updated = await updateContainerSlot(fresh.bytes, 'decoy', newPassword, decoyData, {
              deviceSecret,
            });
            session.base = await saveContainer(updated, {base:fresh, requireNative:Boolean(deviceSecret)});
            await saveSessionToRam();
          });
          persistChain = task.catch(() => {});
          await task;
        }
        scheduleAutoLock();
        return { ok: true, bioCleared: false };
      }

      return { ok: false, error: 'Invalid target.' };
    }

    case 'ENABLE_DEVICE_BIND': {
      if (!session.unlocked || !session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const { realPassword, decoyPassword } = msg;
      if (!realPassword || !decoyPassword) {
        return { ok: false, error: 'Enter both passwords.' };
      }
      if (realPassword === decoyPassword) {
        return { ok: false, error: 'Master and secondary passwords must be different.' };
      }
      const deviceBind = await getDeviceBindStatus();
      if (!deviceBind.available) {
        return { ok: false, error: 'Secure Enclave is not supported on this device.' };
      }
      if (deviceBind.enabled) {
        return { ok: false, error: 'Vault is already bound to this Mac.' };
      }

      if (persistTimer) {
        clearTimeout(persistTimer);
        persistTimer = null;
      }

      const task = persistChain.then(async () => {
        const fresh = await loadContainer(session.base);
        if (fresh.mode !== 'native' || !fresh.bytes) {
          throw new Error('Device binding requires the local disk vault (Native Host).');
        }
        if (session.slot !== 'real' || realPassword !== session.password) {
          throw new Error('Master password could not be verified.');
        }

        const slotA = fresh.bytes.subarray(0, fresh.bytes.length / 2);
        const slotB = fresh.bytes.subarray(fresh.bytes.length / 2);
        const [verifiedReal, decoyData] = await Promise.all([
          decryptSlot(realPassword, slotA, { deviceSecret: null }),
          decryptSlot(decoyPassword, slotB, { deviceSecret: null }),
        ]);
        if (!verifiedReal) {
          throw new Error('Master password could not be verified against the vault file.');
        }
        if (!decoyData) {
          throw new Error('Secondary password is incorrect.');
        }

        const seRes = await prepareDeviceBind();
        if (!seRes || !seRes.ok || !seRes.secret) {
          throw new Error(seRes?.error || 'Hardware verification was cancelled.');
        }
        const newSecretBytes = base64ToBytes(seRes.secret);
        if (newSecretBytes.length !== 32) {
          await abortDeviceBind(seRes.transactionId);
          throw new Error('Invalid device key generated.');
        }

        try {
          session.data.updatedAt = Date.now();
          const boundContainer = await createContainer(realPassword, session.data, decoyPassword, decoyData, {
            deviceSecret: newSecretBytes,
            slotSize: fresh.bytes.length / 2,
          });
          session.base = await saveContainer(boundContainer, {base:fresh,
            transactionId:seRes.transactionId, deviceKeyAction:'commit', requireNative:true});
        } catch (err) {
          await abortDeviceBind(seRes.transactionId);
          throw err;
        }

        clearKeyCache();
        session.deviceSecretB64 = seRes.secret;
        await saveSessionToRam();
      });
      persistChain = task.catch(() => {});
      await task;
      scheduleAutoLock();
      return { ok: true, deviceBind: { available: true, enabled: true } };
    }

    case 'DISABLE_DEVICE_BIND': {
      if (!session.unlocked || !session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const { realPassword, decoyPassword } = msg;
      if (!realPassword || !decoyPassword) {
        return { ok: false, error: 'Enter both passwords.' };
      }
      if (realPassword === decoyPassword) {
        return { ok: false, error: 'Master and secondary passwords must be different.' };
      }
      const deviceBind = await getDeviceBindStatus();
      if (!deviceBind.enabled) {
        return { ok: false, error: 'Device binding is already disabled.' };
      }

      if (persistTimer) {
        clearTimeout(persistTimer);
        persistTimer = null;
      }

      const task = persistChain.then(async () => {
        const fresh = await loadContainer(session.base);
        if (fresh.mode !== 'native' || !fresh.bytes) {
          throw new Error('Could not read local disk vault.');
        }
        if (session.slot !== 'real' || realPassword !== session.password) {
          throw new Error('Master password could not be verified.');
        }

        let currentSecret = getSessionDeviceSecretBytes();
        if (!currentSecret) {
          const seRes = await deriveDeviceSecret();
          if (!seRes || !seRes.ok || !seRes.secret) {
            throw new Error(seRes?.error || 'Hardware verification was cancelled.');
          }
          currentSecret = base64ToBytes(seRes.secret);
        }

        const slotA = fresh.bytes.subarray(0, fresh.bytes.length / 2);
        const slotB = fresh.bytes.subarray(fresh.bytes.length / 2);
        const [verifiedReal, decoyData] = await Promise.all([
          decryptSlot(realPassword, slotA, { deviceSecret: currentSecret }),
          decryptSlot(decoyPassword, slotB, { deviceSecret: currentSecret }),
        ]);
        if (!verifiedReal) {
          throw new Error('Master password could not be verified against the vault file.');
        }
        if (!decoyData) {
          throw new Error('Secondary password is incorrect.');
        }

        session.data.updatedAt = Date.now();
        const portableContainer = await createContainer(realPassword, session.data, decoyPassword, decoyData, {
          deviceSecret: null,
          slotSize: fresh.bytes.length / 2,
        });
        session.base = await saveContainer(portableContainer, {base:fresh, deviceKeyAction:'clear', requireNative:true});

        clearKeyCache();
        session.deviceSecretB64 = null;
        await saveSessionToRam();
      });
      persistChain = task.catch(() => {});
      await task;
      scheduleAutoLock();
      return { ok: true, deviceBind: { available: deviceBind.available, enabled: false } };
    }

    case 'BIO_ENROLL': {
      if (!session.unlocked || !session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      if (session.slot !== 'real') {
        // Silently report success without overwriting real biometric state
        return { ok: true };
      }
      const res = await enrollBiometric(session.password);
      return res && res.ok ? { ok: true } : { ok: false, error: res?.error || 'Could not enable Touch ID.' };
    }

    case 'BIO_CLEAR': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      await clearBiometric();
      return { ok: true };
    }

    case 'BIO_UNLOCK': {
      const deviceBind = await getDeviceBindStatus();
      if (deviceBind.enabled) {
        const res = await unlockWithBiometricAndDevice();
        if (!res || !res.ok || !res.secret || !res.deviceSecret) {
          return { ok: false, error: res?.error || 'Touch ID verification failed.' };
        }
        return performUnlock(res.secret, res.deviceSecret, true);
      }
      const bio = await unlockWithBiometric();
      if (!bio || !bio.ok || !bio.secret) {
        return { ok: false, error: bio?.error || 'Touch ID verification failed.' };
      }
      return performUnlock(bio.secret, null, true);
    }

    case 'SCAN_QR_IMAGE': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await scanQrViaNative(msg.imageB64);
      return res;
    }

    case 'START_SCREEN_QR_OVERLAY': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        const target = tabs?.[0];
        if (!target || !target.id || !target.url || !/^https?:\/\//i.test(target.url)) {
          return { ok: false, fallbackWindow: true, error: 'No active web page.' };
        }
        await api.scripting.executeScript({
          target: { tabId: target.id },
          files: ['/src/overlay-messages.js', '/src/screen-qr-overlay.js'],
        });
        return { ok: true };
      } catch (err) {
        return { ok: false, fallbackWindow: true, error: err?.message || 'Could not inject into page.' };
      }
    }

    case 'SCAN_SCREEN_QR_RECT': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        const target = tabs?.[0];
        if (!target || !target.windowId) {
          return { ok: false, error: 'Active tab not found.' };
        }
        const dataUrl = await api.tabs.captureVisibleTab(target.windowId, { format: 'png' });
        const codes = await decodeQrFromTabScreenshot(dataUrl, msg.rect, msg.viewport);
        if (!codes || codes.length === 0) {
          return { ok: false, error: 'No QR code found inside the square.' };
        }

        let parsed = null;
        for (const raw of codes) {
          try {
            parsed = parseOtpAuthUri(raw);
            break;
          } catch {
            // Try next QR code if multiple exist on screen
          }
        }
        if (!parsed) {
          return { ok: false, error: 'QR read, but it is not a 2FA (otpauth://totp) code.' };
        }

        if (!Array.isArray(session.data.totp)) {
          session.data.totp = [];
        }
        const item = {
          id: generateId(),
          issuer: String(parsed.issuer || '2FA').trim(),
          account: String(parsed.account || '').trim(),
          secret: String(parsed.secret).trim(),
          digits: Number(parsed.digits) === 8 ? 8 : 6,
          period: Math.max(10, Math.min(120, Number(parsed.period) || 30)),
          algorithm: parsed.algorithm || 'SHA-1',
          createdAt: Date.now(),
        };
        await persistCurrentSession({patch:{totp:[item, ...session.data.totp]}});
        recentScannedTotpIds.add(item.id);
        scheduleAutoLock();

        const totp = await generateTotp(item);
        // Never send raw secret back to webpage overlay — only metadata & current code!
        return {
          ok: true,
          item: { id: item.id, issuer: item.issuer, account: item.account },
          totp,
        };
      } catch (err) {
        return { ok: false, error: err?.message || 'Screen QR scan error.' };
      }
    }

    case 'SCAN_QR_AND_ADD_TOTP': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const res = await scanQrViaNative(msg.imageB64);
        const codes = res && res.ok && Array.isArray(res.codes) ? res.codes : [];
        if (codes.length === 0) {
          return { ok: false, error: 'No QR code found.' };
        }
        let parsed = null;
        for (const raw of codes) {
          try {
            parsed = parseOtpAuthUri(raw);
            break;
          } catch {
            // Try next QR code
          }
        }
        if (!parsed) {
          return { ok: false, error: 'QR read, but it is not a 2FA (otpauth://totp) code.' };
        }
        if (!Array.isArray(session.data.totp)) {
          session.data.totp = [];
        }
        const item = {
          id: generateId(),
          issuer: String(parsed.issuer || '2FA').trim(),
          account: String(parsed.account || '').trim(),
          secret: String(parsed.secret).trim(),
          digits: Number(parsed.digits) === 8 ? 8 : 6,
          period: Math.max(10, Math.min(120, Number(parsed.period) || 30)),
          algorithm: parsed.algorithm || 'SHA-1',
          createdAt: Date.now(),
        };
        await persistCurrentSession({patch:{totp:[item, ...session.data.totp]}});
        recentScannedTotpIds.add(item.id);
        scheduleAutoLock();
        const totp = await generateTotp(item);
        return {
          ok: true,
          item: { id: item.id, issuer: item.issuer, account: item.account },
          totp,
        };
      } catch (err) {
        return { ok: false, error: err?.message || 'QR scan error.' };
      }
    }

    case 'GET_MATCHING_LOGINS_FOR_TAB': {
      if (!session.unlocked || !session.data) return { ok: false, entries: [] };
      if (session.data?.settings?.autoLoginPromptEnabled === false) {
        return { ok: true, entries: [] };
      }
      const host = extractTabHost(sender?.tab?.url || '');
      if (!host) return { ok: true, entries: [] };
      const matches = getMatchingLoginsForHost(host);
      // Never return raw passwords until user explicitly clicks Fill
      return {
        ok: true,
        entries: matches.map((p) => ({
          id: p.id,
          title: p.title || host,
          username: p.username || '',
        })),
      };
    }

    case 'GET_LOGIN_SECRET_FOR_TAB': {
      if (!session.unlocked || !session.data) return { ok: false, error: 'Vault is locked.' };
      const host = extractTabHost(sender?.tab?.url || '');
      if (!host) return { ok: false, error: 'Invalid origin.' };
      const found = getMatchingLoginsForHost(host).find((p) => p.id === msg.id);
      if (!found) return { ok: false, error: 'Entry not found for this site.' };
      return {
        ok: true,
        username: found.username || '',
        password: found.password || '',
      };
    }

    case 'STAGE_PENDING_LOGIN': {
      if (!session.unlocked || !session.data) return { ok: false, pending: null };
      if (session.data?.settings?.autoLoginPromptEnabled === false) {
        return { ok: true, pending: null };
      }
      const tabId = sender?.tab?.id;
      if (isGhostTab(session.ghostTabs, tabId)) {
        return { ok: true, pending: null };
      }
      const rawUrl = sender?.tab?.url || '';
      const host = extractTabHost(rawUrl);
      const password = String(msg.password || '');
      const username = String(msg.username || '').trim();
      if (!tabId || !host || !password) return { ok: true, pending: null };

      const existingForSite = getMatchingLoginsForHost(host);
      // Already saved with identical username + password -> do not nag
      const exactMatch = existingForSite.find(
        (p) => (p.username || '').trim().toLowerCase() === username.toLowerCase() && p.password === password
      );
      if (exactMatch) {
        pendingLoginByTab.delete(tabId);
        return { ok: true, pending: null };
      }

      // Same site + username with different password -> offer Update
      const updateTarget = username
        ? existingForSite.find((p) => (p.username || '').trim().toLowerCase() === username.toLowerCase())
        : null;

      let originUrl = rawUrl;
      try {
        originUrl = new URL(rawUrl).origin;
      } catch {
        // Keep rawUrl
      }

      const cleanTitle =
        String(msg.title || '')
          .replace(/\s*[-|·•]\s*(log\s*in|sign\s*in|giriş).*$/i, '')
          .trim() || host;

      const record = {
        host,
        url: originUrl,
        title: cleanTitle.slice(0, 120),
        username: username.slice(0, 300),
        password: password.slice(0, 2000),
        mode: updateTarget ? 'update' : 'save',
        existing: updateTarget,
        expiresAt: Date.now() + PENDING_LOGIN_TTL_MS,
      };
      pendingLoginByTab.set(tabId, record);

      return {
        ok: true,
        pending: {
          host: record.host,
          username: record.username,
          mode: record.mode,
          passwordLength: record.password.length,
        },
      };
    }

    case 'GET_PENDING_LOGIN_FOR_TAB': {
      if (!session.unlocked || !session.data) return { ok: false, pending: null };
      const tabId = sender?.tab?.id;
      const host = extractTabHost(sender?.tab?.url || '');
      if (!tabId || !host) return { ok: true, pending: null };
      const rec = pendingLoginByTab.get(tabId);
      if (!rec || Date.now() > rec.expiresAt) {
        pendingLoginByTab.delete(tabId);
        return { ok: true, pending: null };
      }
      if (!hostsRelated(rec.host, host)) {
        return { ok: true, pending: null };
      }
      return {
        ok: true,
        pending: {
          host: rec.host,
          username: rec.username,
          mode: rec.mode,
          passwordLength: rec.password.length,
        },
      };
    }

    case 'CONFIRM_PENDING_LOGIN': {
      if (!session.unlocked || !session.data) return { ok: false, error: 'Vault is locked.' };
      const tabId = sender?.tab?.id;
      if (!tabId) return { ok: false, error: 'Invalid tab.' };
      const rec = pendingLoginByTab.get(tabId);
      pendingLoginByTab.delete(tabId);
      if (!rec || Date.now() > rec.expiresAt) {
        return { ok: false, error: 'Pending login expired.' };
      }

      if (!Array.isArray(session.data.passwords)) session.data.passwords = [];
      const finalUser = typeof msg.username === 'string' ? msg.username.trim().slice(0, 300) : rec.username;

      if (rec.mode === 'update') {
        if (!rec.existing || rec.existing.touchRequired || !session.data.passwords.includes(rec.existing)) {
          throw new Error('This section changed. Refresh before editing.');
        }
        const passwords = session.data.passwords.map((p) =>
          p === rec.existing
            ? { ...p, username: finalUser || p.username, password: rec.password, updatedAt: Date.now() }
            : p
        );
        await persistCurrentSession({patch:{passwords}});
      } else {
        const login = {
          id: generateId(),
          title: rec.title || rec.host,
          username: finalUser,
          password: rec.password,
          url: rec.url,
          notes: '',
          updatedAt: Date.now(),
        };
        await persistCurrentSession({patch:{passwords:[login, ...session.data.passwords]}});
      }
      scheduleAutoLock();
      return { ok: true };
    }

    case 'DISMISS_PENDING_LOGIN': {
      if (sender?.tab?.id) pendingLoginByTab.delete(sender.tab.id);
      return { ok: true };
    }

    case 'WEBAUTHN_PREFLIGHT': {
      if (!session.unlocked || !session.data) {
        return { ok: false, shouldIntercept: false };
      }
      if (session.data?.settings?.passkeyAutoInterceptEnabled === false) {
        return { ok: true, shouldIntercept: false };
      }
      const rawUrl = sender?.tab?.url || '';
      if (!isSecureWebAuthnUrl(rawUrl)) {
        return { ok: true, shouldIntercept: false };
      }
      const tabUrl = new URL(rawUrl);
      const rpId = String(msg.rpId || tabUrl.hostname).trim().toLowerCase().replace(/\.$/, '');
      if (!isValidRpIdForHost(rpId, tabUrl.hostname)) {
        return { ok: true, shouldIntercept: false };
      }

      const passkeys = (session.data.passkeys || []).filter((pk) => pk && pk.privateJwk && passkeyMatchesRpId(pk, rpId));
      if (msg.action === 'create') {
        const excludeSet = new Set((msg.excludeCredentialIds || []).map(String));
        if (passkeys.some((pk) => excludeSet.has(pk.credentialId))) {
          return { ok: true, shouldIntercept: false };
        }
        return { ok: true, shouldIntercept: true, rpId };
      }

      if (msg.action === 'get') {
        const allowList = Array.isArray(msg.allowCredentialIds) && msg.allowCredentialIds.length > 0
          ? new Set(msg.allowCredentialIds.map(String))
          : null;
        const matched = passkeys.filter((pk) => !allowList || allowList.has(pk.credentialId));
        if (matched.length === 0) {
          return { ok: true, shouldIntercept: false };
        }
        return {
          ok: true,
          shouldIntercept: true,
          rpId,
          matches: matched.map((pk) => ({
            id: pk.id,
            title: pk.title || pk.rpId,
            rpId: pk.rpId,
            userName: pk.userName || pk.userDisplayName || '',
            algorithm: pk.algorithm || 'ES256',
          })),
        };
      }
      return { ok: true, shouldIntercept: false };
    }

    case 'WEBAUTHN_CREATE': {
      if (!session.unlocked || !session.data) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const rawUrl = sender?.tab?.url || '';
      if (!isSecureWebAuthnUrl(rawUrl)) {
        return { ok: false, error: 'WebAuthn requires a secure origin.' };
      }
      const tabUrl = new URL(rawUrl);
      const rpId = String(msg.rpId || tabUrl.hostname).trim().toLowerCase().replace(/\.$/, '');
      if (!isValidRpIdForHost(rpId, tabUrl.hostname)) {
        return { ok: false, error: 'Invalid RP ID for origin.' };
      }

      const { entry, credential } = await createWebAuthnCredential({
        rpId,
        rpName: msg.rpName || rpId,
        origin: tabUrl.origin,
        challengeB64Url: String(msg.challengeB64Url || ''),
        userIdB64Url: String(msg.userIdB64Url || ''),
        userName: msg.userName,
        userDisplayName: msg.userDisplayName,
      });

      if (!Array.isArray(session.data.passkeys)) {
        session.data.passkeys = [];
      }
      await persistCurrentSession({patch:{passkeys:[entry, ...session.data.passkeys]}});
      scheduleAutoLock();
      return { ok: true, credential };
    }

    case 'WEBAUTHN_GET': {
      if (!session.unlocked || !session.data) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const rawUrl = sender?.tab?.url || '';
      if (!isSecureWebAuthnUrl(rawUrl)) {
        return { ok: false, error: 'WebAuthn requires a secure origin.' };
      }
      const tabUrl = new URL(rawUrl);
      const rpId = String(msg.rpId || tabUrl.hostname).trim().toLowerCase().replace(/\.$/, '');
      if (!isValidRpIdForHost(rpId, tabUrl.hostname)) {
        return { ok: false, error: 'Invalid RP ID for origin.' };
      }

      const entry = (session.data.passkeys || []).find(
        (pk) => pk && pk.id === msg.passkeyId && pk.privateJwk && passkeyMatchesRpId(pk, rpId)
      );
      if (!entry) {
        return { ok: false, error: 'Matching passkey not found.' };
      }

      const { nextSignCount, credential } = await signWebAuthnAssertion({
        entry,
        rpId,
        origin: tabUrl.origin,
        challengeB64Url: String(msg.challengeB64Url || ''),
      });
      const passkeys = session.data.passkeys.map(p => p === entry ? {...entry, signCount:nextSignCount} : p);
      await persistCurrentSession({patch:{passkeys}});
      scheduleAutoLock();
      return { ok: true, credential };
    }

    case 'GET_MATCHING_TOTP_FOR_TAB': {
      if (!session.unlocked || !session.data) return { ok: false, entries: [] };
      if (session.data?.settings?.autoTotpPromptEnabled === false) {
        return { ok: true, entries: [] };
      }
      // Strictly derive hostname from browser-verified sender.tab.url (never trust page input)
      const host = extractTabHost(sender?.tab?.url || '');
      if (!host) return { ok: true, entries: [] };
      const matches = getMatchingTotpItemsForHost(host);
      const entries = [];
      for (const item of matches) {
        try {
          const totp = await generateTotp(item);
          entries.push({
            id: item.id,
            issuer: item.issuer || '2FA',
            account: item.account || '',
            totp,
          });
        } catch {
          // Skip malformed secret
        }
      }
      return { ok: true, entries };
    }

    case 'GET_TOTP_CODE': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const found = (session.data?.totp || []).find((t) => t.id === msg.id);
      if (!found) return { ok: false, error: 'Entry not found.' };
      // If requested from a webpage tab script, verify the TOTP entry actually belongs to that tab
      if (sender?.tab?.url && !recentScannedTotpIds.has(found.id)) {
        const host = extractTabHost(sender.tab.url);
        const allowed = getMatchingTotpItemsForHost(host).some((it) => it.id === found.id);
        if (!allowed) {
          return { ok: false, error: 'Origin mismatch.' };
        }
      }
      const totp = await generateTotp(found);
      return { ok: true, totp };
    }

    case 'CAPTURE_TAB_FOR_QR': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const tabs = await api.tabs.query({ active: true, windowType: 'normal' });
        const target = tabs.find((t) => t.url && /^https?:\/\//i.test(t.url)) || tabs[0];
        if (!target || !target.windowId) {
          return { ok: false, error: 'No open web tab found.' };
        }
        const dataUrl = await api.tabs.captureVisibleTab(target.windowId, {
          format: 'jpeg',
          quality: 88,
        });
        return { ok: true, dataUrl, tabTitle: target.title || '', tabUrl: target.url || '' };
      } catch (err) {
        return { ok: false, error: err?.message || 'Could not capture screenshot.' };
      }
    }

    case 'ADD_TOTP': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const entry = msg.entry;
      if (!entry || !entry.secret) {
        return { ok: false, error: 'Invalid 2FA entry.' };
      }
      if (!Array.isArray(session.data.totp)) {
        session.data.totp = [];
      }
      const item = {
        id: generateId(),
        issuer: String(entry.issuer || '2FA').trim(),
        account: String(entry.account || '').trim(),
        secret: String(entry.secret).trim(),
        digits: Number(entry.digits) === 8 ? 8 : 6,
        period: Math.max(10, Math.min(120, Number(entry.period) || 30)),
        algorithm: entry.algorithm || 'SHA-1',
        createdAt: Date.now(),
      };
      await persistCurrentSession({patch:{totp:[item, ...session.data.totp]}});
      scheduleAutoLock();
      return { ok: true, item, data: popupData(session.data) };
    }

    case 'DELETE_TOTP': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const totp = (session.data.totp || []).filter(t => t.id !== msg.id);
      await persistCurrentSession({patch:{totp}});
      scheduleAutoLock();
      return { ok: true, data: popupData(session.data) };
    }

    case 'ABSORB_COOKIES': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await captureCookiesIntoVault({ wipeAfter: Boolean(msg.wipeAfter) });
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: !res.error, ...res, liveStats, data: popupData(session.data) };
    }

    case 'RESTORE_COOKIES': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await restoreCookiesFromVault({
        reloadTabs: msg.reloadTabs !== false,
      });
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, ...res, liveStats };
    }

    case 'RESTORE_DOMAIN_COOKIES': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const target = (msg.domain || '').toLowerCase();
      const matching = (session.data.cookies || []).filter(
        (c) => (c.d || '').replace(/^\./, '').toLowerCase() === target
      );
      const res = await restoreCookieList(matching, { reloadTabs: true });
      if (msg.openTab && target) {
        api.tabs.create({ url: `https://${target}` }).catch(() => {});
      }
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, ...res, liveStats };
    }

    case 'DELETE_DOMAIN_COOKIES': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const target = (msg.domain || '').toLowerCase();
      const cookies = (session.data.cookies || []).filter(
        (c) => (c.d || '').replace(/^\./, '').toLowerCase() !== target
      );
      await persistCurrentSession({patch:{cookies}});
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, liveStats, data: popupData(session.data) };
    }

    case 'IMPORT_ITEMS': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked. Unlock Falsefloor first.' };
      const incoming = msg.items || {};
      const patch = {
        passwords: [...(session.data.passwords || [])],
        notes: [...(session.data.notes || [])],
        totp: [...(session.data.totp || [])],
      };
      const now = Date.now();
      const added = { passwords: 0, totp: 0, notes: 0 };
      let duplicates = 0;

      const pwKeys = new Set(patch.passwords.map(passwordKey));
      for (const p of incoming.passwords || []) {
        const entry = {
          id: generateId(),
          title: String(p.title || '').slice(0, 300),
          username: String(p.username || '').slice(0, 500),
          password: String(p.password || '').slice(0, 2000),
          url: String(p.url || '').slice(0, 2000),
          notes: String(p.notes || '').slice(0, 20000),
          folder: String(p.folder || '').slice(0, 200),
          updatedAt: now,
        };
        const key = passwordKey(entry);
        if (pwKeys.has(key)) {
          duplicates++;
          continue;
        }
        pwKeys.add(key);
        patch.passwords.push(entry);
        added.passwords++;
      }

      const tKeys = new Set(patch.totp.map(totpKey));
      for (const t of incoming.totp || []) {
        if (!t || !t.secret) continue;
        const entry = {
          id: generateId(),
          issuer: String(t.issuer || '2FA').slice(0, 200),
          account: String(t.account || '').slice(0, 300),
          secret: String(t.secret).trim(),
          digits: Number(t.digits) === 8 ? 8 : 6,
          period: Math.max(10, Math.min(120, Number(t.period) || 30)),
          algorithm: t.algorithm || 'SHA-1',
          createdAt: now,
        };
        const key = totpKey(entry);
        if (tKeys.has(key)) {
          duplicates++;
          continue;
        }
        tKeys.add(key);
        patch.totp.push(entry);
        added.totp++;
      }

      const nKeys = new Set(patch.notes.map(noteKey));
      for (const n of incoming.notes || []) {
        const entry = {
          id: generateId(),
          title: String(n.title || 'Note').slice(0, 300),
          content: String(n.content || '').slice(0, 50000),
          updatedAt: now,
        };
        const key = noteKey(entry);
        if (nKeys.has(key)) {
          duplicates++;
          continue;
        }
        nKeys.add(key);
        patch.notes.push(entry);
        added.notes++;
      }

      await persistCurrentSession({patch, action:'import'});
      scheduleAutoLock();
      return { ok: true, added, duplicates };
    }

    case 'SAVE_DATA': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const {field, before, value} = msg;
      if (!['passwords','bookmarks','notes','passkeys','history','settings'].includes(field) ||
          (field === 'settings' ? !value || typeof value !== 'object' || Array.isArray(value) : !Array.isArray(value))) {
        throw new Error('Invalid vault section.');
      }
      let next = value;
      if (field === 'passwords') {
        next = popupPasswords(session.data.passwords, before, value);
      } else if (JSON.stringify(before) !== JSON.stringify(session.data[field])) {
        throw new Error('This section changed. Refresh before editing.');
      }
      await persistCurrentSession({patch:{[field]:next}});
      scheduleAutoLock();
      updateBadge();
      return { ok: true, data: popupData(session.data) };
    }

    case 'ABSORB_HISTORY': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await captureHistoryIntoVault({ wipeAfter: Boolean(msg.wipeAfter) });
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, added: res.added, warning:res.warning, liveStats, data: popupData(session.data) };
    }

    case 'RESTORE_HISTORY': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await restoreHistoryFromVault();
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, ...res, liveStats };
    }

    case 'ABSORB_BOOKMARKS': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      if (!api.bookmarks || typeof api.bookmarks.getTree !== 'function') {
        return { ok: false, error: 'Bookmarks API unavailable.' };
      }

      const tree = await api.bookmarks.getTree();
      const found = flattenBookmarks(tree);
      const bookmarks = [...(session.data.bookmarks || [])];
      const existingUrls = new Set(bookmarks.map(b => b.url));
      const added = [];
      for (const bm of found) {
        if (existingUrls.has(bm.url)) continue;
        existingUrls.add(bm.url);
        const {browserId, ...entry} = bm;
        bookmarks.unshift(entry);
        added.push(bm);
      }
      await persistCurrentSession({patch:{bookmarks}});
      let removed = 0;
      if (msg.wipeAfter) {
        for (const bm of added) {
          try {
            const [live] = await api.bookmarks.get(bm.browserId);
            if (live.url !== bm.url || (live.title || live.url) !== bm.title) continue;
            await api.bookmarks.remove(bm.browserId);
            removed++;
          } catch {
            // Protected, moved or already deleted.
          }
        }
      }
      scheduleAutoLock();
      const warning = msg.wipeAfter && removed < found.length
        ? 'Duplicate, changed or protected bookmarks were left in the browser.' : null;
      return {ok:true, added:added.length, removed, warning, data:popupData(session.data)};
    }

    case 'WIPE_BROWSER_NOW': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await wipeBrowserTraces();
      scheduleAutoLock();
      return { ok: true, ...res };
    }

    case 'GET_GHOST_STATUS': {
      if (!session.unlocked) {
        return { ok: true, activeTabIsGhost: false, activeGhostCount: 0, activeTabId: null };
      }
      if (!session.ghostTabs || typeof session.ghostTabs !== 'object') {
        session.ghostTabs = {};
      }
      let activeTabId = null;
      try {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        activeTabId = tabs?.[0]?.id ?? null;
      } catch {
        // Ignore
      }
      return {
        ok: true,
        activeTabId,
        activeTabIsGhost: activeTabId !== null && isGhostTab(session.ghostTabs, activeTabId),
        activeGhostCount: Object.keys(session.ghostTabs).length,
      };
    }

    case 'TOGGLE_GHOST_TAB':
    case 'OPEN_GHOST_TAB': {
      if (!session.unlocked) return {ok:false, error:'Vault is locked.'};
      const [tab] = msg.type === 'TOGGLE_GHOST_TAB' ? await api.tabs.query({active:true,currentWindow:true}) : [];
      if (tab && isGhostTab(session.ghostTabs, tab.id)) {
        await burnGhostTab(tab.id, {closeTab:true});
        return {ok:true, activeTabIsGhost:false, activeGhostCount:Object.keys(session.ghostTabs).length};
      }
      const id = await openPrivateTab(api, tab?.url);
      session.ghostTabs[id] = {privateTab:true};
      updateGhostBadgeForTab(id, true);
      await saveSessionToRam();
      return {ok:true, tabId:id, activeTabIsGhost:true, activeGhostCount:Object.keys(session.ghostTabs).length};
    }

    case 'BURN_GHOST_TAB': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      let targetTabId = msg.tabId;
      if (!targetTabId) {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        targetTabId = tabs?.[0]?.id;
      }
      if (!targetTabId) return { ok: false, error: 'No Ghost Tab selected.' };
      const burnRes = await burnGhostTab(targetTabId, { closeTab:true });
      if (!burnRes.burned) return {ok:false, error:'Not a Ghost Tab.'};
      return {
        ok: true,
        activeTabIsGhost: false,
        activeGhostCount: Object.keys(session.ghostTabs || {}).length,
        ...burnRes,
      };
    }

    case 'BURN_ALL_GHOST_TABS': {
      if (!session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await burnAllGhostTabs();
      return { ok: true, activeTabIsGhost: false, activeGhostCount: 0, ...res };
    }

    case 'DOWNLOAD_BYTES':
    case 'EXPORT_VAULT': {
      if (msg.type === 'DOWNLOAD_BYTES' && sender) throw new Error('Unauthorized sender.');
      if (!session.unlocked) throw new Error('Vault is locked.');
      const { bytes } = await loadContainer(session.base);
      if (!bytes) throw new Error('No vault available to export.');
      if (msg.type === 'DOWNLOAD_BYTES') return bytes;
      return { ok: true, b64: bytesToBase64(bytes) };
    }

    case 'IMPORT_VAULT':
    case 'RESTORE_BACKUP':
      return exclusiveWrite(() => restoreVault(msg, upload));

    case 'RESET_ALL':
      return exclusiveWrite(async () => {
        const base = await destination(msg);
        await destroyAllContainers(base);
        await clearSession();
        backupWarning = null;
        return {ok:true};
      });

    default:
      return { ok: false, error: 'Unknown command.' };
  }
}
