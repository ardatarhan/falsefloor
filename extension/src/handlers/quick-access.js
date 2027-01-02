// Quick-access message handlers: vault search, sidebar copy, encrypted share,
// plain export and native clipboard arming. Every handler verifies its sender.

import { SHARE_TYPES } from '../share.js';
import { editableFields } from '../records.js';
import { SEARCH_FIELDS } from '../search.js';

const FINGERPRINT = /^[a-f0-9]{64}$/;
const VALID_ID = /^[A-Za-z0-9_-]{1,128}$/;
const CREDENTIAL_ID = /^[A-Za-z0-9_-]{1,512}$/;
const RP_ID = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const MAX_CLIPBOARD_TEXT = 20000;

function extensionBase(api) {
  try {
    return api?.runtime?.getURL ? api.runtime.getURL('') : '';
  } catch {
    return '';
  }
}

function senderAllowed(api, sender) {
  if (!sender) return true;
  if (!sender.id || sender.id !== api?.runtime?.id) return false;
  const base = extensionBase(api);
  if (!base) return false;
  // Background/internal messages may carry no URL. Any message from a tab
  // without an extension-page URL is a content script or injected script.
  if (typeof sender.url !== 'string') return !sender.tab;
  if (!sender.url.startsWith(base)) return false;
  // An extension page hosted in a tab is fine only when the tab itself shows
  // an extension page; content scripts have http(s) tab URLs.
  if (sender.tab) {
    const tabUrl = typeof sender.tab.url === 'string' ? sender.tab.url : '';
    if (tabUrl && !tabUrl.startsWith(base)) return false;
  }
  return true;
}

function sidebarSenderAllowed(api, sender) {
  if (!senderAllowed(api, sender)) return false;
  if (!sender) return false;
  const url = typeof sender.url === 'string' ? sender.url.split('#')[0] : '';
  try {
    return url === api.runtime.getURL('src/sidebar.html');
  } catch {
    return false;
  }
}

function requireUnlocked(ctx) {
  if (!ctx.session.unlocked || !ctx.session.data) return false;
  return true;
}

function locked() {
  return { ok: false, error: 'Vault is locked.' };
}

function unauthorized() {
  return { ok: false, error: 'Unauthorized sender.' };
}

function clipboardClearSeconds(ctx) {
  if (typeof ctx.clipboardClearSeconds === 'function') {
    try { return ctx.clipboardClearSeconds(); } catch { /* fall through */ }
  }
  const raw = Number(ctx.session.data?.settings?.clipboardClearSeconds);
  return Number.isFinite(raw) && raw > 0 ? Math.max(5, raw) : 20;
}

function plainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype;
}

function textField(item, key, max, label) {
  if (item[key] === undefined || item[key] === null) return '';
  if (typeof item[key] !== 'string') throw new Error(label || 'Invalid shared item.');
  return item[key].slice(0, max);
}

function sanitizeJwk(value) {
  if (!plainObject(value)) throw new Error('Invalid passkey.');
  const { kty, crv, x, y, d } = value;
  if (kty !== 'EC' || crv !== 'P-256' || typeof x !== 'string' || typeof y !== 'string' || typeof d !== 'string') {
    throw new Error('Invalid passkey.');
  }
  return { kty, crv, x, y, d };
}

async function publicKeyPemForJwk(jwk, bytesToBase64) {
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', publicKey));
  const b64 = bytesToBase64(spki);
  return `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g)?.join('\n') || b64}\n-----END PUBLIC KEY-----`;
}

function normalizeTotpAlgorithm(raw) {
  const value = String(raw ?? 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (value === 'SHA1') return 'SHA-1';
  if (value === 'SHA256') return 'SHA-256';
  if (value === 'SHA512') return 'SHA-512';
  throw new Error('Invalid 2FA secret.');
}

async function buildImportedTotp(item, generateId, generateTotp) {
  if (!plainObject(item) || typeof item.secret !== 'string' || !item.secret.trim()) {
    throw new Error('Invalid 2FA secret.');
  }
  const issuer = item.issuer === undefined || item.issuer === null ? '' : item.issuer;
  const account = item.account === undefined || item.account === null ? '' : item.account;
  if (typeof issuer !== 'string' || typeof account !== 'string') throw new Error('Invalid shared item.');
  const digits = item.digits === undefined ? 6 : Number(item.digits);
  if (digits !== 6 && digits !== 8) throw new Error('Invalid shared item.');
  const period = item.period === undefined ? 30 : Number(item.period);
  if (!Number.isInteger(period) || period < 10 || period > 120) throw new Error('Invalid shared item.');
  const algorithm = normalizeTotpAlgorithm(item.algorithm);
  const candidate = {
    id: generateId(),
    issuer: issuer.slice(0, 200) || '2FA',
    account: account.slice(0, 300),
    secret: item.secret.trim(),
    digits,
    period,
    algorithm,
    createdAt: Date.now(),
  };
  try {
    await generateTotp(candidate);
  } catch {
    throw new Error('Invalid 2FA secret.');
  }
  return candidate;
}

async function buildImportedPasskey(item, ctx) {
  if (!plainObject(item)) throw new Error('Invalid passkey.');
  if (typeof item.credentialId !== 'string' || !CREDENTIAL_ID.test(item.credentialId)) {
    throw new Error('Invalid passkey.');
  }
  if (typeof item.rpId !== 'string') throw new Error('Invalid passkey.');
  const rpId = item.rpId.trim().toLowerCase();
  if (!RP_ID.test(rpId)) throw new Error('Invalid passkey.');
  const title = textField(item, 'title', 200, 'Invalid passkey.').trim() || rpId;
  const userName = textField(item, 'userName', 300, 'Invalid passkey.');
  const userDisplayName = textField(item, 'userDisplayName', 300, 'Invalid passkey.');
  const userHandleB64Url = textField(item, 'userHandleB64Url', 1024, 'Invalid passkey.');
  const jwk = sanitizeJwk(item.privateJwk);
  try {
    await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  } catch {
    throw new Error('Invalid passkey.');
  }
  let publicKeyPem;
  try {
    publicKeyPem = await publicKeyPemForJwk(jwk, ctx.bytesToBase64);
  } catch {
    throw new Error('Invalid passkey.');
  }
  const existing = Array.isArray(ctx.session.data.passkeys) ? ctx.session.data.passkeys : [];
  if (existing.some((pk) => pk && pk.credentialId === item.credentialId)) {
    throw new Error('Passkey already exists.');
  }
  return {
    id: ctx.generateId(),
    credentialId: item.credentialId,
    rpId,
    userName,
    userDisplayName,
    userHandleB64Url,
    title,
    algorithm: 'ES256',
    signCount: 0,
    privateJwk: jwk,
    publicKeyPem,
    createdAt: Date.now(),
  };
 }

async function importEditableItem(ctx, type, item) {
  const { id: _ignored, ...rest } = item;
  let sanitized;
  try {
    // managerPatch/save validates allowed fields, required values and pruning.
    const patch = ctx.managerPatch(ctx.session.data, { op: 'save', field: type, item: rest });
    sanitized = { patch, title: patch[type][0].title };
  } catch {
    throw new Error('Invalid shared item.');
  }
  await ctx.persistCurrentSession({ patch: sanitized.patch, action: { action: 'import', field: type } });
  return sanitized.title;
}

export function createQuickAccessHandlers(ctx) {
  const { api, decryptShareItem, encryptShareItem, exportVaultFiles, generateId, generateTotp, searchVault } = ctx;
  const handlers = {};

  handlers['SEARCH_VAULT'] = async (msg, sender) => {
    if (!senderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    const entries = searchVault(ctx.session.data, msg?.query);
    return { ok: true, entries, clipboardClearSeconds: clipboardClearSeconds(ctx) };
  };

  handlers['SIDEBAR_COPY_ITEM'] = async (msg, sender) => {
    if (!sidebarSenderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    const field = msg?.field;
    const id = msg?.id;
    if (!SEARCH_FIELDS.includes(field)) return { ok: false, error: 'Invalid share type.' };
    if (typeof id !== 'string' || !VALID_ID.test(id)) return { ok: false, error: 'Record not found.' };
    const rows = Array.isArray(ctx.session.data[field]) ? ctx.session.data[field] : [];
    const item = rows.find((row) => row && row.id === id);
    if (!item) return { ok: false, error: 'Record not found.' };
    if (field === 'passwords' && item.touchRequired) {
      return { ok: false, error: 'This item is protected.' };
    }
    let value = '';
    let label = 'Copy';
    switch (field) {
      case 'passwords':
        value = typeof item.username === 'string' ? item.username : '';
        label = 'Username';
        break;
      case 'totp': {
        label = '2FA code';
        try {
          const generated = await generateTotp(item);
          value = generated.code;
        } catch {
          return { ok: false, error: 'Invalid 2FA secret.' };
        }
        break;
      }
      case 'identities':
        value = typeof item.email === 'string' ? item.email : '';
        label = 'Email';
        break;
      case 'cards':
        value = typeof item.holder === 'string' ? item.holder : '';
        label = 'Cardholder';
        break;
      case 'notes':
        value = typeof item.title === 'string' ? item.title : '';
        label = 'Title';
        break;
      case 'bookmarks':
        value = typeof item.url === 'string' ? item.url : '';
        label = 'Website';
        break;
      case 'passkeys':
        value = typeof item.userName === 'string' ? item.userName : '';
        label = 'Username';
        break;
      default:
        break;
    }
    if (!value) return { ok: false, error: 'Nothing to copy.' };
    return { ok: true, value, label };
  };

  handlers['SHARE_ITEM'] = async (msg, sender) => {
    if (!senderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    const field = msg?.field;
    if (!SHARE_TYPES.includes(field)) throw new Error('Invalid share type.');
    if (typeof msg?.id !== 'string' || !VALID_ID.test(msg.id)) throw new Error('Record not found.');
    const rows = Array.isArray(ctx.session.data[field]) ? ctx.session.data[field] : [];
    const item = rows.find((row) => row && row.id === msg.id);
    if (!item) throw new Error('Record not found.');
    if (item.touchRequired) throw new Error('This item is protected.');
    const envelope = await encryptShareItem({ type: field, item }, msg.password);
    ctx.scheduleAutoLock();
    return { ok: true, envelope };
  };

  handlers['IMPORT_SHARE_ITEM'] = async (msg, sender) => {
    if (!senderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    if (typeof msg?.text !== 'string' || !msg.text.trim()) throw new Error('Invalid share input.');
    const decrypted = await decryptShareItem(msg.text, msg.password);
    const type = decrypted?.type;
    const item = decrypted?.item;
    if (!SHARE_TYPES.includes(type) || !plainObject(item)) throw new Error('Invalid shared item.');
    if (item.touchRequired) throw new Error('This item is protected.');
    let title = '';
    if (type === 'passkeys') {
      const entry = await buildImportedPasskey(item, ctx);
      const current = Array.isArray(ctx.session.data.passkeys) ? ctx.session.data.passkeys : [];
      await ctx.persistCurrentSession({
        patch: { passkeys: [entry, ...current] },
        action: { action: 'import', field: 'passkeys' },
      });
      title = entry.title;
    } else if (type === 'totp') {
      const entry = await buildImportedTotp(item, generateId, generateTotp);
      const current = Array.isArray(ctx.session.data.totp) ? ctx.session.data.totp : [];
      await ctx.persistCurrentSession({
        patch: { totp: [entry, ...current] },
        action: { action: 'import', field: 'totp' },
      });
      title = entry.issuer || entry.account || '2FA';
    } else if (editableFields.includes(type)) {
      title = await importEditableItem(ctx, type, item);
    } else {
      throw new Error('Invalid share type.');
    }
    ctx.scheduleAutoLock();
    return { ok: true, field: type, title };
  };

  handlers['EXPORT_PLAIN'] = async (msg, sender) => {
    if (!senderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    if (typeof msg?.password !== 'string' || msg.password !== ctx.session.password) {
      throw new Error('Incorrect master password.');
    }
    const { files, skipped } = exportVaultFiles(ctx.session.data, {
      categories: msg.categories,
      format: msg.format,
    });
    ctx.scheduleAutoLock();
    return { ok: true, files, skipped };
  };

  handlers['CLIPBOARD_ARM'] = async (msg, sender) => {
    if (!senderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    if (typeof msg?.fingerprint !== 'string' || !FINGERPRINT.test(msg.fingerprint)) {
      throw new Error('Invalid clipboard fingerprint.');
    }
    const native = typeof ctx.armClipboardFingerprint === 'function'
      ? await ctx.armClipboardFingerprint(msg.fingerprint)
      : false;
    return { ok: true, native: Boolean(native) };
  };

  handlers['CLIPBOARD_WRITE'] = async (msg, sender) => {
    if (!senderAllowed(api, sender)) return unauthorized();
    if (!requireUnlocked(ctx)) return locked();
    if (typeof msg?.text !== 'string' || !msg.text || msg.text.length > MAX_CLIPBOARD_TEXT) {
      throw new Error('Invalid clipboard text.');
    }
    if (msg.fingerprint !== undefined && msg.fingerprint !== null) {
      if (typeof msg.fingerprint !== 'string' || !FINGERPRINT.test(msg.fingerprint)) {
        throw new Error('Invalid clipboard fingerprint.');
      }
      const computed = typeof ctx.sha256Hex === 'function' ? await ctx.sha256Hex(msg.text) : '';
      if (computed && computed !== msg.fingerprint) throw new Error('Invalid clipboard fingerprint.');
    }
    const native = typeof ctx.writeSystemClipboard === 'function'
      ? await ctx.writeSystemClipboard(msg.text)
      : false;
    if (!native) return { ok: false, native: false, error: 'Native clipboard unavailable.' };
    return { ok: true, native: true };
  };

  return handlers;
}
