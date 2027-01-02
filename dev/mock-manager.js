// Dev-only, in-memory fixture. Reloading discards every change.
import {editableFields, managerPatch, preparePatch, projectData} from '../extension/src/records.js';

const params = new URLSearchParams(location.search);

function sampleVault() {
  const now = Date.now();
  const ago = days => now - days * 86400000;
  const record = (id, title, days, fields) => ({
    id, title, createdAt: ago(days + 7), updatedAt: ago(days),
    favorite: false, folder: '', tags: [], ...fields,
  });
  const login = (id, title, host, password, days, fields) => record(id, title, days, {
    username: 'deniz@example.test', password, url: `https://${host}.example.test/login`, notes: '',
    passwordChangedAt: ago(days), passwordHistory: [], reminderDays: 0,
    recoveryCodes: [], touchRequired: false, ...fields,
  });
  const mail = login('mail', 'Poyraz Mail', 'mail', 'Salt-Glider!62.River', 410, {
    favorite: true, folder: 'Studio', tags: ['work', 'email'], reminderDays: 90,
    passwordHistory: [{password: 'Cloud.Pier!95', changedAt: ago(410)}],
    recoveryCodes: ['DEMO-4275', 'DEMO-6108'],
  });
  const itinerary = 'Train 802 - Platform 4';
  return {
    updatedAt: now,
    passwords: [
      mail,
      {...mail, id: 'mail-copy', notes: 'Studio inbox', favorite: false, reminderDays: 0, tags: ['studio']},
      login('music', 'Fjord Music', 'music', 'bluebird', 35, {tags: ['music'], reminderDays: 30}),
      login('forum', 'Harbor Forum', 'forum', 'bluebird', 12, {username: 'deniz42'}),
      login('design', 'Atlas Design', 'atlas', 'Z8+FJ@rY2g5p47!q', 1, {folder: 'Studio', favorite: true, tags: ['work']}),
    ],
    notes: [record('note', 'Bosphorus workshop', 2, {
      content: 'Bring sketches and the blue notebook.\nMeet at the main entrance at 09:30.',
      favorite: true, folder: 'Studio', tags: ['work', 'travel'],
    })],
    bookmarks: [record('bookmark', 'Studio calendar', 5, {url: 'https://calendar.example.test/'})],
    cards: [record('card', 'Travel card', 8, {
      holder: 'Deniz Ada', number: '4242424242424242', expiry: '12/35', cvv: '123', notes: 'Test card', tags: ['travel'],
    })],
    identities: [record('identity', 'Deniz Ada', 7, {
      name: 'Deniz Ada', email: 'deniz@example.test', phone: '+1 202 555 0143', address: '14 Example Lane', idNumber: 'DEMO-42', notes: '',
    })],
    files: [record('file', 'Train itinerary', 3, {
      fileName: 'trip.txt', mime: 'text/plain', size: itinerary.length, base64: btoa(itinerary), tags: ['travel'],
    })],
    trash: [{id: 'trash-1', field: 'notes', deletedAt: ago(2), item: record('draft', 'Draft schedule', 9, {content: 'Visit the gallery.'})}],
    activity: [
      {action: 'unlock', field: 'vault', at: now}, {action: 'update', field: 'passwords', at: ago(1)},
      {action: 'delete', field: 'notes', at: ago(2)}, {action: 'create', field: 'files', at: ago(3)},
    ],
    dashboard: {widgets: ['stats', 'favorites', 'recent', 'reminders']},
    totp: [{ id: 'totp1', issuer: 'GitHub', account: 'deniz@example.test', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1' }],
    passkeys: [{
      id: 'pk1', title: 'GitHub', rpId: 'github.com', userName: 'deniz@example.test',
      algorithm: 'ES256', credentialId: 'previewCredentialId0123456789abcdef',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nPREVIEW\n-----END PUBLIC KEY-----',
      createdAt: ago(5),
    }],
  };
}

function managerApi() {
  const language = params.get('lang') || 'tr';
  const listeners = new Set();
  const status = {
    mode: 'local', size: 2 * 1024 * 1024, managedBackups: false,
    touchAvailable: false, externalAvailable: false,
  };
  let revision = 1;
  let data = params.get('state') === 'lock' ? null : params.get('empty') === '1' ? {} : sampleVault();

  async function sendMessage(message) {
    const {type, field, id, op, password, text, format, categories} = message;
    if (type === 'MANAGER_STATUS') return {ok: true, unlocked: !!data, revision};
    if (type === 'LOCK') {
      data = null;
      for (const listener of listeners) listener({type: 'MANAGER_LOCKED'});
      return {ok: true};
    }
    if (!data) return {ok: false, error: 'Vault is locked.'};
    if (type === 'MANAGER_READ') {
      const item = editableFields.includes(field) && data[field]?.find(row => row.id === id);
      if (!item) return {ok: false, error: 'Item not found.'};
      if (item.touchRequired) return {ok: false, error: 'Touch ID is unavailable in preview.'};
      return {ok: true, item: structuredClone(item)};
    }
    if (type === 'SHARE_ITEM') {
      if (!field || !id || String(password || '').trim().length < 4) {
        return {ok: false, error: 'Share password must be at least 4 characters.'};
      }
      const b64 = (len, fill) => btoa(String.fromCharCode(...Array.from({length: len}, () => fill)));
      return {
        ok: true,
        envelope: {
          format: 'falsefloor.share', version: 1, kdf: 'argon2id',
          salt: b64(32, 0x11), iv: b64(12, 0x22), ciphertext: b64(48, 0x33),
        },
      };
    }
    if (type === 'IMPORT_SHARE_ITEM') {
      if (!text || String(password || '').trim().length < 4) {
        return {ok: false, error: 'Wrong password or corrupted share data.'};
      }
      return {ok: true, field: 'notes', title: 'Imported item'};
    }
    if (type === 'EXPORT_PLAIN') {
      if (!password || password === 'wrong') return {ok: false, error: 'Incorrect master password.'};
      const fmt = format === 'csv' ? 'csv' : 'json';
      const files = fmt === 'csv'
        ? (categories || []).map(category => ({category, filename: `falsefloor-${category}-preview.csv`, mime: 'text/csv;charset=utf-8', content: 'title\r\n'}))
        : [{category: 'all', filename: 'falsefloor-export-preview.json', mime: 'application/json', content: '{}\n'}];
      return {ok: true, files, skipped: 0};
    }
    if (type === 'CLIPBOARD_ARM') return {ok: true, native: false};
    if (type === 'MANAGER_CHANGE') {
      if (message.revision !== revision) return {ok: false, error: 'Vault changed in another session. Lock and reopen it before saving.'};
      if (message.item?.touchRequired) return {ok: false, error: 'Touch ID is unavailable in preview.'};
      const now = Date.now();
      try {
        const patch = managerPatch(data, message, now);
        data = {...data, ...preparePatch(data, patch, now, op), updatedAt: now};
        revision++;
      } catch (error) {
        return {ok: false, error: error.message};
      }
    } else if (type !== 'MANAGER_GET' && type !== 'MANAGER_STATUS') {
      return { ok: false, error: 'Unsupported preview operation. External storage and Touch ID are unavailable.' };
    }
    return {ok: true, data: projectData(data), revision, status};
  }

  return {
    runtime: {sendMessage, onMessage: {addListener: listener => listeners.add(listener)}},
    storage: {local: {get: async () => ({uiLanguage: language})}},
    i18n: {getUILanguage: () => language},
  };
}

if (location.pathname === '/dev/preview-manager.html') {
  window.browser = managerApi();
} else {
  // Keep the popup's other tab actions inert. Only open our local fixture.
  const create = chrome.tabs.create;
  chrome.tabs.create = async options => {
    const url = new URL(options.url, `${location.origin}/extension/`);
    if (url.origin !== location.origin || url.pathname !== '/extension/src/manager.html') return create(options);
    const preview = new URL('/dev/preview-manager.html', location.origin);
    preview.searchParams.set('lang', params.get('lang') || document.documentElement.lang || 'tr');
    preview.hash = url.hash;
    window.open(preview, '_blank', 'noopener');
  };
}
