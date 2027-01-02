import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
// Same vendored UMD module as runtime.test.mjs: CommonJS export in Node.
import wasm from '../extension/src/vendor/hash-wasm-argon2.umd.min.js';
globalThis.hashwasm = wasm;

const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const memory = () => {
  const values = {};
  return {
    values,
    get: async (keys) => structuredClone(Object.fromEntries([keys].flat().map((k) => [k, values[k]]))),
    set: async (update) => Object.assign(values, structuredClone(update)),
    remove: async (keys) => [keys].flat().forEach((k) => delete values[k]),
  };
};

let activeTab = null;
let nativeHandler = null;
let nativeCalls = [];
let scriptCalls = [];
let createdTabs = [];
let popupOpened = 0;
let contextMenuCreated = [];
let contextMenuRemoveAll = 0;
let menuClick = null;
let omniboxInput = null;
let omniboxEntered = null;
let onMessage = null;
const runtimeMessageListeners = [];
let onStartup = null;
let onInstalled = null;
let cookies = [];
let history = [];

function resetMock() {
  activeTab = null;
  nativeCalls = [];
  scriptCalls = [];
  createdTabs = [];
  popupOpened = 0;
  contextMenuCreated = [];
  contextMenuRemoveAll = 0;
  cookies = [];
  history = [];
}

function resetNative() {
  nativeDisk = null;
  nativeRevision = null;
  nativeStaged.clear();
}

const browser = (globalThis.browser = {
  storage: { local: memory(), session: memory() },
  runtime: {
    id: 'test',
    lastError: undefined,
    onMessage: { addListener: (fn) => { runtimeMessageListeners.push(fn); if (!onMessage) onMessage = fn; } },
    onStartup: { addListener: (fn) => { onStartup = fn; } },
    onInstalled: { addListener: (fn) => { onInstalled = fn; } },
    getURL: (path) => 'moz-extension://test/' + path,
    sendNativeMessage: async (...args) => {
      assert.equal(args.length, 2);
      const request = args[1];
      if (request.cmd === 'read_chunk' || request.cmd === 'ping') {
        if (!nativeHandler) throw new Error('No such native application');
        return nativeHandler(request);
      }
      if (!nativeHandler) throw new Error('No such native application');
      nativeCalls.push(request);
      return nativeHandler(request);
    },
  },
  action: {
    setBadgeText() {},
    setBadgeBackgroundColor() {},
    openPopup: async () => { popupOpened += 1; },
  },
  alarms: { clear: async () => {}, create() {} },
  tabs: {
    query: async (query) => {
      if (!activeTab) return [];
      if (query?.active && (!activeTab.incognito || activeTab.includePrivate)) return [activeTab];
      return [activeTab];
    },
    create: async (opts) => {
      createdTabs.push(opts);
      return { id: 100 + createdTabs.length, ...opts };
    },
    get: async (id) => (activeTab && activeTab.id === id ? activeTab : null),
  },
  scripting: {
    executeScript: async (options) => {
      scriptCalls.push(options);
      return options.result || [{ result: false }];
    },
  },
  contextMenus: {
    removeAll: () => { contextMenuRemoveAll += 1; return Promise.resolve(); },
    create: (item, callback) => {
      contextMenuCreated.push(item);
      if (callback) callback();
      return Promise.resolve();
    },
    onClicked: { addListener: (fn) => { menuClick = fn; } },
  },
  omnibox: {
    onInputChanged: { addListener: (fn) => { omniboxInput = fn; } },
    onInputEntered: { addListener: (fn) => { omniboxEntered = fn; } },
  },
  windows: { onRemoved: { addListener() {} }, getAll: async () => [] },
  cookies: {
    getAll: async () => structuredClone(cookies),
    getAllCookieStores: async () => [],
    onChanged: { addListener() {} },
  },
  history: { search: async () => structuredClone(history), onVisited: { addListener() {} } },
  bookmarks: { getTree: async () => [] },
  browsingData: { remove: async () => {} },
});
globalThis.indexedDB = {
  deleteDatabase() {
    const request = {};
    queueMicrotask(() => request.onsuccess());
    return request;
  },
};

const storage = await import('../extension/src/storage.js');
await import('../extension/src/background.js');
const { encryptShareItem } = await import('../extension/src/share.js');
const { generatePasskey } = await import('../extension/src/crypto.js');
const { generateTotp } = await import('../extension/src/totp.js');
const computeTotp = generateTotp;

const MASTER = 'test-master';
const DECOY = 'test-secondary';
const SIDEBAR_URL = 'moz-extension://test/src/sidebar.html';
const MANAGER_URL = 'moz-extension://test/src/manager.html';
const SEND = { id: 'test' };
const sideSender = { id: 'test', url: SIDEBAR_URL };
const sideSenderHash = { id: 'test', url: `${SIDEBAR_URL}#library` };
const managerSender = { id: 'test', url: `${MANAGER_URL}#library` };

const sendFrom = (msg, sender) => new Promise((resolve) => {
  onMessage(structuredClone(msg), sender, (r) => resolve(structuredClone(r)));
});
const send = (msg) => sendFrom(msg, SEND);

function freshStorage() {
  browser.storage.local = memory();
  browser.storage.session = memory();
  cookies = [];
  history = [];
}

async function setupVault() {
  const existing = await send({ type: 'GET_STATUS' });
  if (existing.unlocked) await send({ type: 'LOCK' });
  resetMock();
  resetNative();
  freshStorage();
  nativeHandler = makeNative();
  const res = await send({
    type: 'SETUP_VAULT',
    mode: 'native',
    expectedRevision: null,
    realPassword: MASTER,
    decoyPassword: DECOY,
  });
  assert.equal(res.ok, true, res.error);
  nativeCalls = [];
}

async function removeRecord(field, id) {
  const state = await sendFrom({ type: 'MANAGER_GET' }, managerSender);
  return sendFrom({
    type: 'MANAGER_CHANGE', revision: state.revision, op: 'delete', field, id,
  }, managerSender);
}

async function saveRecord(field, items) {
  // Seed and edit through the manager flow; popup SAVE_DATA only supports
  // passwords/bookmarks/notes/passkeys/history/settings.
  let state = await sendFrom({ type: 'MANAGER_GET' }, managerSender);
  assert.equal(state.ok, true, state.error);
  for (const item of items) {
    const existing = item.id ? state.data[field].find((row) => row.id === item.id) : null;
    const { id: _id, ...rest } = item;
    state = await sendFrom({
      type: 'MANAGER_CHANGE',
      revision: state.revision,
      op: 'save',
      field,
      item: existing ? { ...rest, id: existing.id } : rest,
    }, managerSender);
    assert.equal(state.ok, true, state.error);
  }
  return state;
}

let nativeDisk = null;
let nativeRevision = null;
const nativeStaged = new Map();

function nativeCore(request) {
  const { cmd } = request;
  let disk = nativeDisk;
  let revision = nativeRevision;
  switch (cmd) {
    case 'ping':
      return { ok: true, exists: Boolean(disk), revision, storageProtocol: 2 };
    case 'read_chunk': {
      const offset = request.offset || 0;
      return {
        ok: true,
        exists: Boolean(disk),
        revision,
        offset,
        totalSize: disk ? disk.length : undefined,
        data: disk ? disk.subarray(offset, offset + request.length).toString('base64') : undefined,
      };
    }
    case 'write_chunk': {
      let buffer = nativeStaged.get(request.transactionId);
      if (!buffer) {
        buffer = Buffer.alloc(2097152);
        nativeStaged.set(request.transactionId, buffer);
      }
      Buffer.from(request.data, 'base64').copy(buffer, request.offset);
      return { ok: true };
    }
    case 'write_commit': {
      disk = nativeStaged.get(request.transactionId);
      nativeStaged.delete(request.transactionId);
      nativeDisk = disk;
      nativeRevision = createHash('sha256').update(disk).digest('hex');
      return { ok: true, revision: nativeRevision };
    }
    case 'write_abort':
      return { ok: true };
    case 'backup_create':
      return { ok: true, item: { id: 'a'.repeat(32), kind: request.kind, createdAt: Date.now(), size: 2097152, revision, valid: true } };
    case 'se_status':
      return { ok: true, enabled: false, available: true, entryVerification: true };
    case 'bio_status':
      return { ok: true, available: true, entryVerification: true, enabled: false };
    case 'bio_verify_entry':
      return { ok: true, verified: true };
    case 'browser_info':
    case 'arm_watchdog':
      return { ok: true, pid: 125 };
    default:
      return { ok: true };
  }
}

function makeNative(overrides = {}) {
  const storageCommands = new Set(['read_chunk', 'write_chunk', 'write_commit', 'write_abort', 'ping']);
  return (request) => {
    if (overrides[request.cmd] && !storageCommands.has(request.cmd)) {
      return overrides[request.cmd](request);
    }
    return nativeCore(request);
  };
}

test('quick access manifests, CSP and sidebar page satisfy the zero-network contract', () => {
  const firefox = JSON.parse(readFileSync(new URL('../extension/manifest.firefox.json', import.meta.url), 'utf8'));
  const chrome = JSON.parse(readFileSync(new URL('../extension/manifest.chrome.json', import.meta.url), 'utf8'));
  for (const manifest of [firefox, chrome]) {
    assert.equal(manifest.manifest_version, 3);
    assert.ok(manifest.permissions.includes('contextMenus'));
    assert.deepEqual(manifest.omnibox, { keyword: 'ff' });
    assert.equal(manifest.content_scripts, undefined);
    assert.match(manifest.content_security_policy.extension_pages, /connect-src 'none'/);
    assert.equal(manifest.action.default_popup, 'src/popup.html');
  }
  assert.equal(firefox.sidebar_action.default_panel, 'src/sidebar.html');
  assert.equal(firefox.sidebar_action.default_title, 'Falsefloor');
  assert.equal(chrome.side_panel.default_path, 'src/sidebar.html');
  assert.ok(chrome.permissions.includes('sidePanel'));
  const html = readFileSync(new URL('../extension/src/sidebar.html', import.meta.url), 'utf8');
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'sidebar must not use inline scripts');
  assert.ok(!/https?:\/\//i.test(html), 'sidebar must not reference network resources');
  assert.ok(html.includes('sidebar.js'));
});

test('context menus are registered once in the background with the required items', async () => {
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.ok(contextMenuCreated.length >= 3);
  const ids = contextMenuCreated.map((item) => item.id);
  assert.ok(ids.includes('ff-fill-login'));
  assert.ok(ids.includes('ff-generate-password'));
  assert.ok(ids.includes('ff-fill-totp'));
  const login = contextMenuCreated.find((item) => item.id === 'ff-fill-login');
  assert.deepEqual(login.contexts, ['page', 'frame']);
  assert.equal(login.title, 'Falsefloor: Fill saved login');
  const gen = contextMenuCreated.find((item) => item.id === 'ff-generate-password');
  assert.deepEqual(gen.contexts, ['editable']);
  assert.equal(gen.title, 'Falsefloor: Generate & fill password');
  const totp = contextMenuCreated.find((item) => item.id === 'ff-fill-totp');
  assert.deepEqual(totp.contexts, ['editable']);
  assert.equal(totp.title, 'Falsefloor: Fill & copy 2FA code');
  // Re-registers on install and startup after clearing stale items.
  const before = contextMenuCreated.length;
  assert.equal(typeof onInstalled, 'function');
  assert.equal(typeof onStartup, 'function');
  await onInstalled();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.ok(contextMenuRemoveAll >= 1);
  assert.ok(contextMenuCreated.length > before);
});

test('SEARCH_VAULT requires an unlocked vault and an allowed extension sender', async () => {
  await setupVault();
  const locked = await send({ type: 'LOCK' });
  assert.equal(locked.ok, true, locked.error);
  const lockedRes = await sendFrom({ type: 'SEARCH_VAULT', query: 'github' }, sideSender);
  assert.equal(lockedRes.ok, false);
  assert.equal(lockedRes.error, 'Vault is locked.');

  const unlocked = await send({ type: 'UNLOCK', password: MASTER });
  assert.equal(unlocked.ok, true, unlocked.error);

  const denied = [
    { id: 'other', url: SIDEBAR_URL },
    { id: 'test', url: 'https://evil.example/' },
    { id: 'test', url: SIDEBAR_URL, tab: { id: 1, url: 'https://evil.example/' } },
    { id: 'test', url: 'https://evil.example/', tab: { id: 1, url: 'https://evil.example/' } },
    { id: 'test', tab: { id: 1, url: 'https://evil.example/' } },
    { url: SIDEBAR_URL },
  ];
  for (const sender of denied) {
    const res = await sendFrom({ type: 'SEARCH_VAULT', query: 'github' }, sender);
    assert.equal(res.ok, false, `sender should be rejected: ${JSON.stringify(sender)}`);
    assert.equal(res.error, 'Unauthorized sender.');
  }
  const allowed = await sendFrom({ type: 'SEARCH_VAULT', query: 'github' }, sideSender);
  assert.equal(allowed.ok, true, allowed.error);
  assert.deepEqual(allowed.entries, []);
  assert.equal(allowed.clipboardClearSeconds, 20);
  // Background-internal messages (no URL, no tab) are allowed.
  const internal = await send({ type: 'SEARCH_VAULT', query: 'github' });
  assert.equal(internal.ok, true, internal.error);
  const manager = await sendFrom({ type: 'SEARCH_VAULT', query: 'github' }, managerSender);
  assert.equal(manager.ok, true);
  const sidebarHash = await sendFrom({ type: 'SEARCH_VAULT', query: 'github' }, sideSenderHash);
  assert.equal(sidebarHash.ok, true);
  // Extension page hosted in its own tab is allowed; overlay tab is not.
  const ownTab = await sendFrom({ type: 'SEARCH_VAULT', query: 'github' }, { id: 'test', url: MANAGER_URL, tab: { id: 3, url: MANAGER_URL } });
  assert.equal(ownTab.ok, true);
  await send({ type: 'LOCK' });
});

test('SIDEBAR_COPY_ITEM returns only safe copy values and enforces the sidebar origin', async () => {
  await setupVault();
  const passwordItem = {
    id: 'p1', title: 'GitHub', username: 'alice', password: 'password-secret', url: 'https://github.com', notes: 'note',
  };
  const totpItem = {
    id: 't1', issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1',
  };
  const identity = { id: 'i1', title: 'Home', name: 'Alice', email: 'alice@example.com', phone: '555', address: 'x', idNumber: 'ID' };
  const card = { id: 'c1', title: 'Travel', holder: 'Alice A', number: '4111111111111111', expiry: '12/30', cvv: '987' };
  const note = { id: 'n1', title: 'Recovery codes', content: 'content-secret' };
  const bookmark = { id: 'b1', title: 'Docs', url: 'https://docs.example/' };
  const passkey = {
    id: 'k1', title: 'GitHub passkey', rpId: 'github.com', userName: 'alice',
    credentialId: 'CRED-1', algorithm: 'ES256', privateJwk: { kty: 'EC' }, publicKeyPem: 'pem',
  };
  let state = await saveRecord('passwords', [passwordItem]);
  const pwId = state.data.passwords[0].id;
  const addedTotp = await send({ type: 'ADD_TOTP', entry: totpItem });
  assert.equal(addedTotp.ok, true, addedTotp.error);
  const totpId = addedTotp.item.id;
  state = await saveRecord('identities', [identity]);
  const identityId = state.data.identities[0].id;
  state = await saveRecord('cards', [card]);
  const cardId = state.data.cards[0].id;
  await send({ type: 'SAVE_DATA', field: 'notes', before: [], value: [note] });
  const noteId = (await send({ type: 'GET_STATUS' })).data.notes[0].id;
  state = await saveRecord('bookmarks', [bookmark]);
  const bookmarkId = state.data.bookmarks[0].id;
  // Manager save only accepts editable fields, so insert the passkey via SAVE_DATA.
  {
    const status = await send({ type: 'GET_STATUS' });
    const res = await send({ type: 'SAVE_DATA', field: 'passkeys', before: status.data.passkeys, value: [passkey] });
    assert.equal(res.ok, true, res.error);
  }
  const passkeyId = (await send({ type: 'GET_STATUS' })).data.passkeys[0].id;

  for (const sender of [
    { id: 'other', url: SIDEBAR_URL },
    { id: 'test', url: MANAGER_URL },
    { id: 'test', url: SIDEBAR_URL, tab: { id: 2, url: 'https://evil.example/' } },
    { id: 'test', url: `${MANAGER_URL}#library` },
    { id: 'test' },
  ]) {
    const res = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passwords', id: 'p1' }, sender);
    assert.equal(res.ok, false, `sender should be rejected: ${JSON.stringify(sender)}`);
    assert.equal(res.error, 'Unauthorized sender.');
  }
  const wrongField = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'files', id: 'p1' }, sideSender);
  assert.equal(wrongField.ok, false);
  const missing = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passwords', id: 'missing' }, sideSender);
  assert.equal(missing.ok, false);
  const badId = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passwords', id: '../p1' }, sideSender);
  assert.equal(badId.ok, false);

  const pw = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passwords', id: pwId }, sideSenderHash);
  assert.equal(pw.ok, true, pw.error);
  assert.equal(pw.value, 'alice');
  assert.equal(pw.label, 'Username');

  const totpRes = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'totp', id: totpId }, sideSender);
  assert.equal(totpRes.ok, true, totpRes.error);
  assert.equal(totpRes.label, '2FA code');
  assert.match(totpRes.value, /^\d{6}$/);
  const expectedTotp = (await computeTotp(totpItem)).code;
  assert.equal(totpRes.value, expectedTotp);

  const email = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'identities', id: identityId }, sideSender);
  assert.equal(email.value, 'alice@example.com');
  assert.equal(email.label, 'Email');
  const holder = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'cards', id: cardId }, sideSender);
  assert.equal(holder.value, 'Alice A');
  assert.equal(holder.label, 'Cardholder');
  const noteRes = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'notes', id: noteId }, sideSender);
  assert.equal(noteRes.value, 'Recovery codes');
  assert.equal(noteRes.label, 'Title');
  const bookmarkRes = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'bookmarks', id: bookmarkId }, sideSender);
  assert.equal(bookmarkRes.value, 'https://docs.example/');
  assert.equal(bookmarkRes.label, 'Website');
  const passkeyRes = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passkeys', id: passkeyId }, sideSender);
  assert.equal(passkeyRes.value, 'alice');
  assert.equal(passkeyRes.label, 'Username');
  for (const res of [pw, email, holder, noteRes, bookmarkRes, passkeyRes]) {
    assert.ok(!String(res.value).includes('password-secret'));
    assert.ok(!String(res.value).includes('4111111111111111'));
    assert.ok(!String(res.value).includes('content-secret'));
  }

  // touchRequired passwords can be listed/searched but never copied.
  const protectedItem = {
    id: 'p2', title: 'Protected', username: 'bob', password: 'secret2', url: 'https://protected.example', touchRequired: true,
  };
  const updatedState = await saveRecord('passwords', [protectedItem]);
  const protectedId = updatedState.data.passwords.find((p) => p.title === 'Protected').id;
  const protectedRes = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passwords', id: protectedId }, sideSender);
  assert.equal(protectedRes.ok, false);
  assert.equal(protectedRes.error, 'This item is protected.');

  await send({ type: 'LOCK' });
  const lockedRes = await sendFrom({ type: 'SIDEBAR_COPY_ITEM', field: 'passwords', id: pwId }, sideSender);
  assert.equal(lockedRes.ok, false);
  assert.equal(lockedRes.error, 'Vault is locked.');
});

test('SHARE_ITEM encrypts supported item types and rejects protected or unknown items', async () => {
  await setupVault();
  const totpItem = {
    id: 't1', issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1',
  };
  const passwordItem = { id: 'p1', title: 'GitHub', username: 'alice', password: 'pw', url: 'https://github.com' };
  const protectedItem = { id: 'p2', title: 'Protected', username: 'bob', password: 'pw2', url: 'https://x.example', touchRequired: true };
  const added = await send({ type: 'ADD_TOTP', entry: totpItem });
  assert.equal(added.ok, true, added.error);
  const totpId = added.item.id;
  const saved = await saveRecord('passwords', [passwordItem, protectedItem]);
  const pwId = saved.data.passwords.find((p) => p.title === 'GitHub').id;
  const protectedId = saved.data.passwords.find((p) => p.title === 'Protected').id;

  const shareTotp = await sendFrom({ type: 'SHARE_ITEM', field: 'totp', id: totpId, password: 'share-pass' }, managerSender);
  assert.equal(shareTotp.ok, true, shareTotp.error);
  assert.equal(shareTotp.envelope.format, 'falsefloor.share');
  assert.equal(shareTotp.envelope.version, 1);
  assert.ok(!JSON.stringify(shareTotp.envelope).includes('JBSWY3DPEHPK3PXP'));

  const sharePw = await sendFrom({ type: 'SHARE_ITEM', field: 'passwords', id: pwId, password: 'share-pass' }, managerSender);
  assert.equal(sharePw.ok, true, sharePw.error);

  const protectedRes = await sendFrom({ type: 'SHARE_ITEM', field: 'passwords', id: protectedId, password: 'share-pass' }, managerSender);
  assert.equal(protectedRes.ok, false);
  assert.equal(protectedRes.error, 'This item is protected.');
  const badField = await sendFrom({ type: 'SHARE_ITEM', field: 'files', id: pwId, password: 'share-pass' }, managerSender);
  assert.equal(badField.ok, false);
  const missing = await sendFrom({ type: 'SHARE_ITEM', field: 'passwords', id: 'nope', password: 'share-pass' }, managerSender);
  assert.equal(missing.ok, false);
  const weak = await sendFrom({ type: 'SHARE_ITEM', field: 'passwords', id: pwId, password: 'abc' }, managerSender);
  assert.equal(weak.ok, false);
  const unauthorized = await sendFrom({ type: 'SHARE_ITEM', field: 'passwords', id: pwId, password: 'share-pass' }, { id: 'test', url: 'https://evil.example/' });
  assert.equal(unauthorized.ok, false);
  await send({ type: 'LOCK' });
  const lockedRes = await sendFrom({ type: 'SHARE_ITEM', field: 'passwords', id: pwId, password: 'share-pass' }, managerSender);
  assert.equal(lockedRes.ok, false);
});

test('IMPORT_SHARE_ITEM round trips items, strips ids and rejects bad passkeys and duplicates', async () => {
  await setupVault();

  // Note round trip (with incoming id and an unknown field stripped/rejected).
  const note = { id: 'incoming-note-id', title: 'Shared Note', content: 'shared-content', unknownField: 'nope' };
  const badEnvelope = await encryptShareItem({ type: 'notes', item: note }, 'share-pass');
  const badImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(badEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(badImport.ok, false);

  const noteClean = { id: 'incoming-note-id', title: 'Shared Note', content: 'shared-content' };
  const noteEnvelope = await encryptShareItem({ type: 'notes', item: noteClean }, 'share-pass');
  const noteImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(noteEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(noteImport.ok, true, noteImport.error);
  assert.equal(noteImport.field, 'notes');
  assert.equal(noteImport.title, 'Shared Note');
  let status = await send({ type: 'GET_STATUS' });
  assert.equal(status.data.notes.length, 1);
  assert.notEqual(status.data.notes[0].id, 'incoming-note-id');
  assert.equal(status.data.notes[0].content, 'shared-content');

  // Importing twice creates two records with distinct ids.
  const second = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(noteEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(second.ok, true, second.error);
  status = await send({ type: 'GET_STATUS' });
  assert.equal(status.data.notes.length, 2);
  assert.notEqual(status.data.notes[0].id, status.data.notes[1].id);

  // Password round trip strips the incoming id and never copies touchRequired.
  const pwItem = { id: 'incoming-pw-id', title: 'Shared Login', username: 'alice', password: 'shared-password', url: 'https://shared.example' };
  const pwEnvelope = await encryptShareItem({ type: 'passwords', item: pwItem }, 'share-pass');
  const pwImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(pwEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(pwImport.ok, true, pwImport.error);
  assert.equal(pwImport.field, 'passwords');
  status = await send({ type: 'GET_STATUS' });
  const importedPw = status.data.passwords.find((p) => p.title === 'Shared Login');
  assert.ok(importedPw);
  assert.notEqual(importedPw.id, 'incoming-pw-id');
  assert.equal(importedPw.username, 'alice');

  // TOTP round trip is validated and generated.
  const totpItem = { issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1' };
  const totpEnvelope = await encryptShareItem({ type: 'totp', item: totpItem }, 'share-pass');
  const totpImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(totpEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(totpImport.ok, true, totpImport.error);
  assert.equal(totpImport.field, 'totp');
  status = await send({ type: 'GET_STATUS' });
  const importedTotp = status.data.totp.find((t) => t.issuer === 'GitHub');
  assert.ok(importedTotp);
  assert.equal((await generateTotp(importedTotp)).code.length, 6);

  // Bookmark URL validation.
  const badBookmark = await encryptShareItem({ type: 'bookmarks', item: { title: 'Bad', url: 'javascript:alert(1)' } }, 'share-pass');
  const badBookmarkImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(badBookmark), password: 'share-pass' }, managerSender);
  assert.equal(badBookmarkImport.ok, false);

  // Passkey round trip.
  const generated = await generatePasskey({ rpId: 'github.com', userName: 'alice', title: 'GitHub' });
  const passkeyEnvelope = await encryptShareItem({ type: 'passkeys', item: { ...generated, id: 'incoming-passkey-id' } }, 'share-pass');
  const passkeyImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(passkeyEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(passkeyImport.ok, true, passkeyImport.error);
  assert.equal(passkeyImport.field, 'passkeys');
  status = await send({ type: 'GET_STATUS' });
  assert.equal(status.data.passkeys.length, 1);
  assert.notEqual(status.data.passkeys[0].id, 'incoming-passkey-id');
  assert.equal(status.data.passkeys[0].credentialId, generated.credentialId);

  // Duplicate credentialId is rejected.
  const duplicate = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(passkeyEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(duplicate.ok, false);
  assert.equal(duplicate.error, 'Passkey already exists.');
  status = await send({ type: 'GET_STATUS' });
  assert.equal(status.data.passkeys.length, 1);

  // Invalid JWK coordinates are rejected before persisting.
  const invalidJwk = { ...generated.privateJwk, x: 'AAAA' };
  const badJwkEnvelope = await encryptShareItem({ type: 'passkeys', item: { ...generated, credentialId: 'CRED-OTHER', privateJwk: invalidJwk } }, 'share-pass');
  const badJwkImport = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(badJwkEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(badJwkImport.ok, false);
  assert.equal(badJwkImport.error, 'Invalid passkey.');

  // Wrong password and invalid text fail without changing the vault.
  const wrongPw = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(noteEnvelope), password: 'wrong-pass' }, managerSender);
  assert.equal(wrongPw.ok, false);
  assert.match(wrongPw.error, /password|corrupted/i);
  const badText = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: 'not json', password: 'share-pass' }, managerSender);
  assert.equal(badText.ok, false);
  const unauthorized = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(noteEnvelope), password: 'share-pass' }, { id: 'test', url: 'https://evil.example/' });
  assert.equal(unauthorized.ok, false);

  await send({ type: 'LOCK' });
  const lockedRes = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(noteEnvelope), password: 'share-pass' }, managerSender);
  assert.equal(lockedRes.ok, false);
});

test('touchRequired shared items are rejected by the import handler', async () => {
  await setupVault();
  // share.js refuses to encrypt protected records, so craft an authenticated
  // envelope directly to prove the import handler independently rejects them.
  const { argon2idRaw, ARGON2_PARAMS, randomBytes, bytesToBase64 } = await import('../extension/src/crypto.js');
  const encoder = new TextEncoder();
  const payload = encoder.encode(JSON.stringify({
    type: 'passwords',
    item: { title: 'Protected', password: 'secret', touchRequired: true },
  }));
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const raw = await argon2idRaw('share-pass', salt, ARGON2_PARAMS);
  const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode('falsefloor.share/v1') },
    key,
    payload,
  ));
  const envelope = {
    format: 'falsefloor.share', version: 1, kdf: 'argon2id',
    salt: bytesToBase64(salt), iv: bytesToBase64(iv), ciphertext: bytesToBase64(ciphertext),
  };
  const res = await sendFrom({ type: 'IMPORT_SHARE_ITEM', text: JSON.stringify(envelope), password: 'share-pass' }, managerSender);
  assert.equal(res.ok, false);
  assert.equal(res.error, 'This item is protected.');
  await send({ type: 'LOCK' });
});

test('EXPORT_PLAIN requires the master password and validates categories and format', async () => {
  await setupVault();
  await saveRecord('passwords', [
    { id: 'p1', title: 'GitHub', username: 'alice', password: 'pw', url: 'https://github.com' },
    { id: 'p2', title: 'Protected', username: 'bob', password: 'pw2', url: 'https://x.example', touchRequired: true },
  ]);
  await send({ type: 'SAVE_DATA', field: 'notes', before: [], value: [{ id: 'n1', title: 'Note', content: 'body' }] });

  const wrong = await sendFrom({ type: 'EXPORT_PLAIN', password: 'wrong-password', categories: ['passwords'], format: 'json' }, managerSender);
  assert.equal(wrong.ok, false);
  assert.equal(wrong.error, 'Incorrect master password.');
  const badCategory = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: ['cookies'], format: 'json' }, managerSender);
  assert.equal(badCategory.ok, false);
  assert.match(badCategory.error, /category/i);
  const empty = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: [], format: 'json' }, managerSender);
  assert.equal(empty.ok, false);
  const badFormat = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: ['passwords'], format: 'xml' }, managerSender);
  assert.equal(badFormat.ok, false);
  assert.match(badFormat.error, /format/i);

  const json = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: ['passwords', 'notes'], format: 'json' }, managerSender);
  assert.equal(json.ok, true, json.error);
  assert.equal(json.files.length, 1);
  assert.equal(json.files[0].category, 'all');
  assert.equal(json.skipped, 1);
  const parsed = JSON.parse(json.files[0].content);
  assert.equal(parsed.categories.passwords.length, 1);
  assert.equal(parsed.categories.passwords[0].title, 'GitHub');
  assert.equal(parsed.categories.notes[0].content, 'body');

  const csv = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: ['passwords', 'notes'], format: 'csv' }, managerSender);
  assert.equal(csv.ok, true, csv.error);
  assert.deepEqual(csv.files.map((f) => f.category), ['passwords', 'notes']);
  assert.equal(csv.files[0].mime, 'text/csv;charset=utf-8');
  assert.equal(csv.skipped, 1);
  assert.ok(csv.files[0].content.includes('GitHub'));
  assert.ok(!csv.files[0].content.includes('Protected'));

  const denied = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: ['passwords'], format: 'json' }, { id: 'test', url: 'https://evil.example/' });
  assert.equal(denied.ok, false);
  await send({ type: 'LOCK' });
  const lockedRes = await sendFrom({ type: 'EXPORT_PLAIN', password: MASTER, categories: ['passwords'], format: 'json' }, managerSender);
  assert.equal(lockedRes.ok, false);
});

test('CLIPBOARD_ARM validates fingerprints and arms through the native host best-effort', async () => {
  await setupVault();
  resetMock();
  nativeHandler = null;
  const fingerprint = 'a'.repeat(64);
  const badFingerprints = [undefined, '', 'A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), 123];
  for (const fp of badFingerprints) {
    const res = await sendFrom({ type: 'CLIPBOARD_ARM', fingerprint: fp }, managerSender);
    assert.equal(res.ok, false, `fingerprint should be rejected: ${String(fp)}`);
  }
  // Native host unavailable: still ok, native false, best-effort.
  const fallback = await sendFrom({ type: 'CLIPBOARD_ARM', fingerprint }, managerSender);
  assert.deepEqual(fallback, { ok: true, native: false });
  assert.equal(nativeCalls.length, 0, 'unavailable host throws before recording');

  nativeHandler = makeNative({ clipboard_arm: () => ({ ok: true }) });
  const before = Date.now();
  const armed = await sendFrom({ type: 'CLIPBOARD_ARM', fingerprint }, managerSender);
  assert.deepEqual(armed, { ok: true, native: true });
  const call = nativeCalls.find((c) => c.cmd === 'clipboard_arm');
  assert.equal(call.cmd, 'clipboard_arm');
  assert.equal(call.fingerprint, fingerprint);
  assert.ok(call.expiresAt >= before + 20000);
  assert.ok(call.expiresAt <= Date.now() + 20000);
  assert.equal(Object.hasOwn(call, 'text'), false);

  const denied = await sendFrom({ type: 'CLIPBOARD_ARM', fingerprint }, { id: 'test', url: 'https://evil.example/' });
  assert.equal(denied.ok, false);
  await send({ type: 'LOCK' });
  const lockedRes = await sendFrom({ type: 'CLIPBOARD_ARM', fingerprint }, managerSender);
  assert.equal(lockedRes.ok, false);
});

test('CLIPBOARD_WRITE validates text/fingerprint and uses the native host', async () => {
  await setupVault();
  resetMock();
  nativeHandler = null;
  const text = 'alice@example.com';
  const fingerprint = sha256(text);
  const unavailable = await sendFrom({ type: 'CLIPBOARD_WRITE', text, fingerprint }, managerSender);
  assert.equal(unavailable.ok, false);
  assert.equal(unavailable.native, false);

  nativeHandler = makeNative({ clipboard_write: () => ({ ok: true }) });
  const written = await sendFrom({ type: 'CLIPBOARD_WRITE', text, fingerprint }, managerSender);
  assert.deepEqual(written, { ok: true, native: true });
  const call = nativeCalls.find((c) => c.cmd === 'clipboard_write');
  assert.equal(call.cmd, 'clipboard_write');
  assert.equal(call.text, text);
  assert.equal(call.fingerprint, fingerprint);
  assert.ok(call.expiresAt > Date.now());

  const mismatch = await sendFrom({ type: 'CLIPBOARD_WRITE', text, fingerprint: 'b'.repeat(64) }, managerSender);
  assert.equal(mismatch.ok, false);
  const badFp = await sendFrom({ type: 'CLIPBOARD_WRITE', text, fingerprint: 'not-hex' }, managerSender);
  assert.equal(badFp.ok, false);
  const emptyText = await sendFrom({ type: 'CLIPBOARD_WRITE', text: '', fingerprint }, managerSender);
  assert.equal(emptyText.ok, false);
  const huge = await sendFrom({ type: 'CLIPBOARD_WRITE', text: 'x'.repeat(20001) }, managerSender);
  assert.equal(huge.ok, false);
  const denied = await sendFrom({ type: 'CLIPBOARD_WRITE', text }, { id: 'test', url: 'https://evil.example/' });
  assert.equal(denied.ok, false);
  await send({ type: 'LOCK' });
});

test('locking and session clear ask the host to clear the system clipboard', async () => {
  await setupVault();
  resetMock();
  nativeHandler = makeNative({
    clipboard_clear: () => ({ ok: true }),
    clipboard_arm: () => ({ ok: true }),
  });
  await sendFrom({ type: 'CLIPBOARD_ARM', fingerprint: 'c'.repeat(64) }, managerSender);
  await send({ type: 'LOCK' });
  assert.ok(nativeCalls.some((c) => c.cmd === 'clipboard_clear'), 'lock must call clipboard_clear');
  await send({ type: 'UNLOCK', password: MASTER });
  nativeCalls = [];
  await onStartup();
  assert.ok(nativeCalls.some((c) => c.cmd === 'clipboard_clear'), 'startup session clear must call clipboard_clear');
});

test('omnibox suggests only safe escaped matches and validates open/copy actions', async () => {
  await setupVault();
  resetMock();
  const seeded = await saveRecord('passwords', [
    { id: 'p1', title: 'GitHub & <Co>', username: 'a<b>@example.com', password: 'secret-password', url: 'https://github.com' },
    { id: 'p2', title: 'GitHub Protected', username: 'bob', password: 'pw2', url: 'https://protected.example', touchRequired: true },
  ]);
  const omniPw = seeded.data.passwords.find((p) => p.title === 'GitHub & <Co>').id;
  const omniProtected = seeded.data.passwords.find((p) => p.title === 'GitHub Protected').id;
  await send({ type: 'SAVE_DATA', field: 'notes', before: [], value: [{ id: 'n1', title: 'GitHub notes', content: 'private-note-content' }] });
  const omniNote = (await send({ type: 'GET_STATUS' })).data.notes[0].id;

  const suggest = (text) => new Promise((resolve) => {
    const list = [];
    omniboxInput(text, (value) => { list.push(...value); resolve(list); });
  });

  // Locked state.
  await send({ type: 'LOCK' });
  const lockedSuggestions = await suggest('github');
  assert.equal(lockedSuggestions.length, 1);
  assert.ok(lockedSuggestions[0].content.includes('github'));
  assert.match(lockedSuggestions[0].description, /locked/i);

  await send({ type: 'UNLOCK', password: MASTER });
  const suggestions = await suggest('github');
  const contents = suggestions.map((s) => s.content);
  assert.ok(contents.includes(`open:passwords:${omniPw}`));
  assert.ok(contents.includes(`open:notes:${omniNote}`));
  assert.ok(contents.includes(`copy:user:${omniPw}`));
  assert.ok(contents.includes(`open:passwords:${omniProtected}`));
  assert.ok(!contents.includes(`copy:user:${omniProtected}`), 'touchRequired password must not get a copy suggestion');
  const p1 = suggestions.find((s) => s.content === `open:passwords:${omniPw}`);
  assert.equal(p1.description, 'Open · GitHub &amp; &lt;Co&gt; · a&lt;b&gt;@example.com');
  assert.ok(!JSON.stringify(suggestions).includes('secret-password'));
  assert.ok(!JSON.stringify(suggestions).includes('private-note-content'));
  assert.deepEqual(await suggest('   '), []);
  const none = await suggest('nonexistenttoken');
  assert.deepEqual(none, []);

  // onInputEntered opens safe manager routes.
  const enter = async (text, until = () => true) => {
    omniboxEntered(text);
    const start = Date.now();
    while (!until() && Date.now() - start < 1000) await new Promise((r) => setTimeout(r, 5));
    await new Promise((r) => setTimeout(r, 0));
  };
  createdTabs = [];
  await enter(`open:passwords:${omniPw}`, () => createdTabs.length === 1);
  assert.equal(createdTabs.length, 1);
  assert.equal(createdTabs[0].url, `${MANAGER_URL}#library?field=passwords&id=${omniPw}`);

  createdTabs = [];
  await enter('open:files:f1', () => createdTabs.length === 1);
  assert.equal(createdTabs[0].url, `${MANAGER_URL}#library?q=${encodeURIComponent('open:files:f1')}`);
  createdTabs = [];
  await enter('open:passwords:bad id', () => createdTabs.length === 1);
  assert.equal(createdTabs[0].url, `${MANAGER_URL}#library?q=${encodeURIComponent('open:passwords:bad id')}`);
  createdTabs = [];
  await enter('github login', () => createdTabs.length === 1);
  assert.equal(createdTabs[0].url, `${MANAGER_URL}#library?q=${encodeURIComponent('github login')}`);

  // copy:user tries the native clipboard first.
  createdTabs = [];
  nativeCalls = [];
  nativeHandler = makeNative({ clipboard_write: () => ({ ok: true }) });
  await enter(`copy:user:${omniPw}`, () => nativeCalls.some((c) => c.cmd === 'clipboard_write'));
  assert.equal(createdTabs.length, 0);
  const writeCall = nativeCalls.find((c) => c.cmd === 'clipboard_write');
  assert.equal(writeCall.text, 'a<b>@example.com');
  assert.equal(writeCall.fingerprint, sha256('a<b>@example.com'));
  assert.ok(nativeCalls.every((c) => !JSON.stringify(c).includes('secret-password')));

  // Native unavailable: falls back to executing copy in the active tab.
  nativeHandler = null;
  nativeCalls = [];
  scriptCalls = [];
  activeTab = { id: 7, url: 'https://github.com/', incognito: false };
  browser.scripting.executeScript = async (options) => {
    scriptCalls.push(options);
    return [{ result: true }];
  };
  createdTabs = [];
  await enter(`copy:user:${omniPw}`, () => scriptCalls.length >= 1);
  assert.equal(createdTabs.length, 0);
  const inject = scriptCalls.find((c) => c.args?.[0] === 'a<b>@example.com');
  assert.ok(inject, 'expected executeScript fallback');
  assert.equal(inject.target.tabId, 7);

  // Native + injection both fail: fall back to opening the manager item.
  browser.scripting.executeScript = async (options) => {
    scriptCalls.push(options);
    return [{ result: false }];
  };
  createdTabs = [];
  await enter(`copy:user:${omniPw}`, () => createdTabs.length === 1);
  assert.equal(createdTabs.length, 1);
  assert.equal(createdTabs[0].url, `${MANAGER_URL}#library?field=passwords&id=${omniPw}`);

  // Protected items never copy, even when entered manually.
  nativeHandler = makeNative({ clipboard_write: () => ({ ok: true }) });
  createdTabs = [];
  await enter(`copy:user:${omniProtected}`, () => createdTabs.length === 1);
  assert.equal(createdTabs.length, 1);
  assert.equal(createdTabs[0].url, `${MANAGER_URL}#library?field=passwords&id=${omniProtected}`);
  nativeHandler = null;
  await send({ type: 'LOCK' });
});

test('context menu fill login respects secure origins, matching logins and incognito', async () => {
  await setupVault();
  resetMock();
  await saveRecord('passwords', [
    { id: 'p1', title: 'Example', username: 'alice', password: 'secret', url: 'https://example.org/' },
    { id: 'p2', title: 'Plain', username: 'bob', password: 'secret2', url: 'http://insecure.example/' },
  ]);
  browser.scripting.executeScript = async (options) => { scriptCalls.push(options); return []; };

  // Secure host with a matching login injects fillLoginFields.
  activeTab = { id: 11, url: 'https://example.org/login', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' });
  assert.equal(scriptCalls.length, 1);
  assert.equal(scriptCalls[0].target.tabId, 11);
  assert.equal(scriptCalls[0].func.name, 'fillLoginFields');
  assert.deepEqual(scriptCalls[0].args, ['alice', 'secret']);

  // The clicked event tab wins over the current-window active tab (right-click
  // in a background window on macOS must not inject into the focused window).
  scriptCalls = [];
  activeTab = { id: 11, url: 'https://example.org/login', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' }, { id: 77, url: 'https://example.org/other', incognito: false });
  assert.equal(scriptCalls.length, 1);
  assert.equal(scriptCalls[0].target.tabId, 77);

  // An incognito clicked tab is ignored even when the active tab is allowed.
  scriptCalls = [];
  await menuClick({ menuItemId: 'ff-fill-login' }, { id: 78, url: 'https://example.org/login', incognito: true });
  assert.equal(scriptCalls.length, 0);

  // A non-http clicked tab is ignored too.
  scriptCalls = [];
  await menuClick({ menuItemId: 'ff-fill-login' }, { id: 79, url: 'chrome://settings', incognito: false });
  assert.equal(scriptCalls.length, 0);

  // Insecure http is never filled; opens fallback instead.
  scriptCalls = [];
  createdTabs = [];
  popupOpened = 0;
  activeTab = { id: 12, url: 'http://insecure.example/login', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' });
  assert.equal(scriptCalls.length, 0);
  assert.ok(popupOpened >= 1 || createdTabs.length >= 1);

  // Incognito and non-http tabs are ignored entirely.
  scriptCalls = [];
  createdTabs = [];
  popupOpened = 0;
  activeTab = { id: 13, url: 'https://example.org/', incognito: true };
  await menuClick({ menuItemId: 'ff-fill-login' });
  activeTab = { id: 14, url: 'chrome://settings', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' });
  assert.equal(scriptCalls.length, 0);
  assert.equal(createdTabs.length, 0);
  assert.equal(popupOpened, 0);

  // No matching login opens the fallback.
  scriptCalls = [];
  createdTabs = [];
  popupOpened = 0;
  activeTab = { id: 15, url: 'https://unknown.example/', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' });
  assert.equal(scriptCalls.length, 0);
  assert.ok(popupOpened >= 1 || createdTabs.length >= 1);

  await send({ type: 'LOCK' });
});

test('context menu generate password fills a 22-character password and TOTP copies and fills', async () => {
  await setupVault();
  resetMock();
  const totpItem = {
    issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1',
  };
  const addedTotp = await send({ type: 'ADD_TOTP', entry: totpItem });
  assert.equal(addedTotp.ok, true, addedTotp.error);
  browser.scripting.executeScript = async (options) => { scriptCalls.push(options); return []; };

  activeTab = { id: 21, url: 'https://example.org/', incognito: false };
  await menuClick({ menuItemId: 'ff-generate-password' });
  assert.equal(scriptCalls.length, 1);
  assert.equal(scriptCalls[0].func.name, 'fillGeneratedPassword');
  assert.equal(scriptCalls[0].args.length, 1);
  assert.equal(scriptCalls[0].args[0].length, 22);

  // TOTP copies via host and injects fillOtpCode with the raw code.
  scriptCalls = [];
  nativeCalls = [];
  nativeHandler = makeNative({ clipboard_write: () => ({ ok: true }) });
  activeTab = { id: 22, url: 'https://github.com/login', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-totp' });
  const writeCall = nativeCalls.find((c) => c.cmd === 'clipboard_write');
  assert.ok(writeCall, 'expected TOTP copy through clipboard_write');
  assert.match(writeCall.text, /^\d{6}$/);
  assert.equal(writeCall.fingerprint, sha256(writeCall.text));
  const fill = scriptCalls.find((c) => c.func.name === 'fillOtpCode');
  assert.ok(fill, 'expected fillOtpCode injection');
  assert.equal(fill.args[0], writeCall.text);

  // No TOTP match opens the fallback without injecting.
  scriptCalls = [];
  createdTabs = [];
  popupOpened = 0;
  activeTab = { id: 23, url: 'https://unmatched.example/', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-totp' });
  assert.equal(scriptCalls.length, 0);
  assert.ok(popupOpened >= 1 || createdTabs.length >= 1);

  nativeHandler = null;
  await send({ type: 'LOCK' });
});

test('lock fallback opens the popup or manager when the vault is locked', async () => {
  await setupVault();
  await send({ type: 'LOCK' });
  resetMock();
  activeTab = { id: 31, url: 'https://example.org/', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' });
  assert.ok(popupOpened >= 1 || createdTabs.length >= 1);
});

test('sidebar unlock button opens the popup once via tabs.create with window.open fallback', async () => {
  const listeners = new Map();
  const fakeEl = (id) => ({
    id,
    value: '',
    textContent: '',
    disabled: false,
    classList: { add() {}, remove() {}, toggle() {} },
    addEventListener(type, fn) { listeners.set(`${id}:${type}`, fn); },
    focus() {},
    replaceChildren() {},
    setAttribute() {},
    getAttribute() { return ''; },
  });
  const elements = new Map();
  const ids = ['sb-search', 'sb-search-form', 'sb-clear', 'sb-lock', 'sb-unlock', 'sb-locked',
    'sb-empty', 'sb-empty-text', 'sb-list-wrap', 'sb-results', 'sb-count', 'sb-toast'];
  for (const id of ids) elements.set(id, fakeEl(id));
  const previous = {
    document: globalThis.document,
    window: globalThis.window,
    NodeFilter: globalThis.NodeFilter,
  };
  let windowOpened = 0;
  const fakeWindow = {
    open: () => { windowOpened += 1; return null; },
    addEventListener() {},
  };
  globalThis.document = {
    documentElement: { lang: 'en' },
    getElementById: (id) => elements.get(id),
    createTreeWalker: () => ({ nextNode: () => null }),
    querySelectorAll: () => [],
    createElementNS: () => ({ setAttribute() {}, append() {} }),
  };
  globalThis.NodeFilter = { SHOW_TEXT: 4 };
  globalThis.window = fakeWindow;
  const previousSendMessage = browser.runtime.sendMessage;
  browser.runtime.sendMessage = async (msg) => {
    if (msg.type === 'SEARCH_VAULT') return { ok: false, error: 'Vault is locked.' };
    if (msg.type === 'SIDEBAR_COPY_ITEM') return { ok: false, error: 'Vault is locked.' };
    return { ok: true };
  };
  const originalCreate = browser.tabs.create;
  try {
    await import('../extension/src/sidebar.js');
    assert.equal(typeof listeners.get('sb-unlock:click'), 'function');
    createdTabs = [];
    windowOpened = 0;
    await listeners.get('sb-unlock:click')();
    assert.equal(createdTabs.length, 1);
    assert.equal(createdTabs[0].url, 'moz-extension://test/src/popup.html');
    assert.equal(windowOpened, 0, 'window.open must not also run when tabs.create exists');

    // Without tabs.create, fall back to window.open exactly once.
    browser.tabs.create = undefined;
    createdTabs = [];
    windowOpened = 0;
    await listeners.get('sb-unlock:click')();
    assert.equal(windowOpened, 1);
    assert.equal(createdTabs.length, 0);
  } finally {
    browser.tabs.create = originalCreate;
    browser.runtime.sendMessage = previousSendMessage;
    globalThis.document = previous.document;
    globalThis.window = previous.window;
    globalThis.NodeFilter = previous.NodeFilter;
  }
});

function makeFakeDom(fields, activeIndex = null) {
  const events = [];
  class Event {
    constructor(type, opts = {}) {
      this.type = type;
      this.bubbles = Boolean(opts.bubbles);
    }
  }
  class FakeInput {
    constructor(spec, index) {
      this.tagName = spec.tagName || 'INPUT';
      this.type = spec.type ?? 'text';
      this.id = spec.id || '';
      this.name = spec.name || '';
      this.autocomplete = spec.autocomplete || '';
      this.placeholder = spec.placeholder || '';
      this.inputMode = spec.inputMode || '';
      this.value = spec.value ?? '';
      this.disabled = Boolean(spec.disabled);
      this.readOnly = Boolean(spec.readOnly);
      this.visible = spec.visible !== false;
      this.isContentEditable = Boolean(spec.contentEditable);
      this.attrs = { role: spec.role || '', autocomplete: this.autocomplete };
      this.index = index;
    }
    getAttribute(name) { return this.attrs[name] ?? ''; }
    getBoundingClientRect() { return this.visible ? { width: 100, height: 20 } : { width: 0, height: 0 }; }
    focus() { document.activeElement = this; }
    dispatchEvent(event) { events.push({ target: this, type: event.type }); }
  }
  class FakeTextarea extends FakeInput {
    constructor(spec, index) { super({ ...spec, tagName: 'TEXTAREA' }, index); }
  }
  const inputs = fields.map((spec, index) =>
    (spec.tagName === 'TEXTAREA' ? new FakeTextarea(spec, index) : new FakeInput(spec, index)));
  const document = {
    activeElement: activeIndex === null ? null : inputs[activeIndex],
    querySelectorAll(selector) {
      if (selector === 'input') return inputs.filter((el) => el.tagName === 'INPUT');
      return [];
    },
  };
  const windowObj = { getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }) };
  return { inputs, events, document, windowObj, Event, HTMLInputElement: FakeInput, HTMLTextAreaElement: FakeTextarea };
}

function runInjected(fn, args, dom) {
  const sandbox = {
    document: dom.document,
    window: dom.windowObj,
    Event: dom.Event,
    HTMLInputElement: dom.HTMLInputElement,
    HTMLTextAreaElement: dom.HTMLTextAreaElement,
  };
  const names = Object.keys(sandbox);
  const values = names.map((name) => sandbox[name]);
  globalThis.document = dom.document;
  globalThis.window = dom.windowObj;
  globalThis.Event = dom.Event;
  globalThis.HTMLInputElement = dom.HTMLInputElement;
  globalThis.HTMLTextAreaElement = dom.HTMLTextAreaElement;
  try {
    return fn(...args);
  } finally {
    for (const name of names) delete globalThis[name];
  }
}

test('injected fill helpers only touch the intended fields', async () => {
  await setupVault();
  resetMock();
  await saveRecord('passwords', [
    { id: 'p1', title: 'Example', username: 'alice', password: 'secret', url: 'https://example.org/' },
  ]);
  const totpItem = {
    issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1',
  };
  const addedTotp = await send({ type: 'ADD_TOTP', entry: totpItem });
  assert.equal(addedTotp.ok, true, addedTotp.error);
  browser.scripting.executeScript = async (options) => { scriptCalls.push(options); return []; };

  activeTab = { id: 41, url: 'https://example.org/login', incognito: false };
  await menuClick({ menuItemId: 'ff-fill-login' });
  const fillLogin = scriptCalls.find((c) => c.func.name === 'fillLoginFields').func;

  // Fills the visible username before the password; ignores search, hidden and readonly fields.
  let dom = makeFakeDom([
    { type: 'search', name: 'q', placeholder: 'Search', value: '' },
    { type: 'text', name: 'user', value: '', visible: false },
    { type: 'email', name: 'login', value: '' },
    { type: 'password', name: 'pw', value: '' },
    { type: 'text', name: 'confirm', value: '', readOnly: true },
  ]);
  let result = runInjected(fillLogin, ['alice', 'secret'], dom);
  assert.deepEqual(result, { filledUser: true, filledPass: true });
  assert.equal(dom.inputs[2].value, 'alice');
  assert.equal(dom.inputs[3].value, 'secret');
  assert.equal(dom.inputs[0].value, '');
  assert.equal(dom.inputs[1].value, '');
  assert.deepEqual(dom.events.filter((e) => e.target === dom.inputs[3]).map((e) => e.type), ['input', 'change', 'blur']);
  assert.deepEqual(dom.events.filter((e) => e.target === dom.inputs[2]).map((e) => e.type), ['input', 'change', 'blur']);

  // No password field: only explicit username/email hints are filled.
  dom = makeFakeDom([
    { type: 'text', name: 'q', placeholder: 'Search', value: '' },
    { type: 'email', name: 'newsletter', value: '' },
  ]);
  result = runInjected(fillLogin, ['alice', 'secret'], dom);
  assert.deepEqual(result, { filledUser: true, filledPass: false });
  assert.equal(dom.inputs[1].value, 'alice');
  assert.equal(dom.inputs[0].value, '');

  // Generated password fills the focused editable field.
  activeTab = { id: 42, url: 'https://example.org/', incognito: false };
  scriptCalls = [];
  await menuClick({ menuItemId: 'ff-generate-password' });
  const fillGenerated = scriptCalls.find((c) => c.func.name === 'fillGeneratedPassword').func;
  dom = makeFakeDom([
    { type: 'text', name: 'username', value: '' },
    { type: 'password', name: 'pw', autocomplete: 'new-password', value: '' },
  ], 0);
  result = runInjected(fillGenerated, ['GenPass123!'], dom);
  assert.deepEqual(result, { filled: true });
  assert.equal(dom.inputs[0].value, 'GenPass123!');
  assert.equal(dom.inputs[1].value, '');
  assert.deepEqual(dom.events.map((e) => e.type), ['input', 'change', 'blur']);

  // Without a focused editable, prefers a visible new-password field.
  dom = makeFakeDom([
    { type: 'password', name: 'old', value: '' },
    { type: 'password', name: 'new', autocomplete: 'new-password', value: '' },
  ]);
  result = runInjected(fillGenerated, ['GenPass123!'], dom);
  assert.deepEqual(result, { filled: true });
  assert.equal(dom.inputs[0].value, '');
  assert.equal(dom.inputs[1].value, 'GenPass123!');

  // Contenteditable active element is filled too.
  dom = makeFakeDom([{ tagName: 'TEXTAREA', contentEditable: true, value: '' }], 0);
  dom.inputs[0].tagName = 'DIV';
  dom.inputs[0].type = '';
  result = runInjected(fillGenerated, ['GenPass123!'], dom);
  assert.deepEqual(result, { filled: true });
  assert.equal(dom.inputs[0].textContent, 'GenPass123!');

  // No suitable field: reports not filled.
  dom = makeFakeDom([{ type: 'checkbox', name: 'remember', value: '' }]);
  assert.deepEqual(runInjected(fillGenerated, ['GenPass123!'], dom), { filled: false });

  // TOTP fills an OTP-hinted text field but never password fields.
  activeTab = { id: 43, url: 'https://github.com/login', incognito: false };
  scriptCalls = [];
  nativeHandler = makeNative({ clipboard_write: () => ({ ok: true }) });
  await menuClick({ menuItemId: 'ff-fill-totp' });
  const fillOtp = scriptCalls.find((c) => c.func.name === 'fillOtpCode').func;

  dom = makeFakeDom([
    { type: 'password', name: 'otp', value: '' },
    { type: 'text', name: 'otp', placeholder: '6-digit code', value: '' },
  ], 0);
  result = runInjected(fillOtp, ['123456'], dom);
  assert.deepEqual(result, { filled: true });
  assert.equal(dom.inputs[0].value, '');
  assert.equal(dom.inputs[1].value, '123456');

  dom = makeFakeDom([
    { type: 'password', name: 'password', value: '' },
    { type: 'text', name: 'username', value: '' },
  ]);
  assert.deepEqual(runInjected(fillOtp, ['123456'], dom), { filled: false });
  assert.equal(dom.inputs[0].value, '');
  assert.equal(dom.inputs[1].value, '');

  dom = makeFakeDom([
    { type: 'tel', name: 'verification', autocomplete: 'one-time-code', value: '' },
  ]);
  assert.deepEqual(runInjected(fillOtp, ['123456'], dom), { filled: true });
  assert.equal(dom.inputs[0].value, '123456');

  nativeHandler = null;
  await send({ type: 'LOCK' });
});
