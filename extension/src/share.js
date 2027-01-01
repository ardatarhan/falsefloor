// Encrypted single-item sharing: Argon2id + AES-256-GCM envelope, JSON file and compact FFS1 QR text.

import { argon2idRaw, ARGON2_PARAMS, randomBytes, bytesToBase64, base64ToBytes } from './crypto.js';

export const SHARE_FORMAT = 'falsefloor.share';
export const SHARE_VERSION = 1;
export const SHARE_KDF = 'argon2id';
export const SHARE_AAD = 'falsefloor.share/v1';
export const SHARE_TYPES = Object.freeze(['passwords', 'notes', 'cards', 'identities', 'bookmarks', 'totp', 'passkeys']);

const SALT_LEN = 32;
const IV_LEN = 12;
const TAG_LEN = 16;
const MAX_PAYLOAD = 32768;
const QR_PREFIX = 'FFS1:';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const AAD = encoder.encode(SHARE_AAD);
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

const isPlainObject = (value) => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

function isPlainJsonValue(value, depth = 0) {
  if (depth > 32) return false;
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) return value.every((entry) => isPlainJsonValue(entry, depth + 1));
  if (!isPlainObject(value)) return false;
  for (const key of Object.keys(value)) {
    if (!isPlainJsonValue(value[key], depth + 1)) return false;
  }
  return true;
}

function validatePassword(password) {
  if (typeof password !== 'string') {
    throw new Error('Share password must be a string.');
  }
  if (password.trim().length < 4) {
    throw new Error('Share password must be at least 4 characters.');
  }
}

function validateRecord(record) {
  if (!isPlainObject(record)) throw new Error('Invalid share record.');
  if (!SHARE_TYPES.includes(record.type)) throw new Error('Invalid share record type.');
  if (!isPlainObject(record.item)) throw new Error('Invalid share record item.');
  if (!isPlainJsonValue(record.item)) throw new Error('Share record must be plain JSON data.');
  if (record.item.touchRequired) throw new Error('Invalid share record: protected items cannot be shared.');
}

function decodeBase64Strict(text, field, minLen, maxLen) {
  if (typeof text !== 'string' || !text || !BASE64.test(text)) {
    throw new Error(`Invalid share envelope: ${field} must be base64.`);
  }
  let bytes;
  try {
    bytes = base64ToBytes(text);
  } catch {
    throw new Error(`Invalid share envelope: ${field} must be base64.`);
  }
  if (bytes.length < minLen || bytes.length > maxLen) {
    throw new Error(`Invalid share envelope: ${field} length is out of range.`);
  }
  return bytes;
}

function validateEnvelope(envelope) {
  if (!isPlainObject(envelope)) throw new Error('Invalid share envelope.');
  if (envelope.format !== SHARE_FORMAT) throw new Error('Invalid share envelope format.');
  if (envelope.version !== SHARE_VERSION) throw new Error('Unsupported share envelope version.');
  if (envelope.kdf !== SHARE_KDF) throw new Error('Unsupported share envelope KDF.');
  const salt = decodeBase64Strict(envelope.salt, 'salt', SALT_LEN, SALT_LEN);
  const iv = decodeBase64Strict(envelope.iv, 'iv', IV_LEN, IV_LEN);
  const ciphertext = decodeBase64Strict(envelope.ciphertext, 'ciphertext', TAG_LEN, MAX_PAYLOAD + TAG_LEN);
  return { salt, iv, ciphertext };
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytesStrict(text) {
  if (typeof text !== 'string' || !text || !BASE64URL.test(text) || text.length % 4 === 1) {
    throw new Error('Invalid share QR text: malformed base64url payload.');
  }
  const padding = '='.repeat((4 - (text.length % 4)) % 4);
  let bytes;
  try {
    bytes = base64ToBytes(text.replace(/-/g, '+').replace(/_/g, '/') + padding);
  } catch {
    throw new Error('Invalid share QR text: malformed base64url payload.');
  }
  // Reject non-canonical encodings (stray trailing bits) by round-tripping.
  if (bytesToBase64Url(bytes) !== text) {
    throw new Error('Invalid share QR text: malformed base64url payload.');
  }
  return bytes;
}

async function deriveShareKey(password, salt) {
  const raw = await argon2idRaw(password, salt, ARGON2_PARAMS);
  try {
    if (!(raw instanceof Uint8Array) || raw.length !== ARGON2_PARAMS.hashLength) {
      throw new Error('Argon2id returned an unexpected key length.');
    }
    return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  } finally {
    if (raw instanceof Uint8Array) raw.fill(0);
  }
}

export async function encryptShareItem(record, password) {
  validatePassword(password);
  validateRecord(record);
  const plaintext = encoder.encode(JSON.stringify({ type: record.type, item: record.item }));
  if (plaintext.length > MAX_PAYLOAD) {
    plaintext.fill(0);
    throw new Error(`Share payload is too large (max ${MAX_PAYLOAD} bytes).`);
  }
  const salt = randomBytes(SALT_LEN);
  const iv = randomBytes(IV_LEN);
  const key = await deriveShareKey(password, salt);
  try {
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: AAD },
      key,
      plaintext,
    ));
    return {
      format: SHARE_FORMAT,
      version: SHARE_VERSION,
      kdf: SHARE_KDF,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(encrypted),
    };
  } finally {
    plaintext.fill(0);
  }
}

export function serializeShareFile(envelope) {
  validateEnvelope(envelope);
  return JSON.stringify(envelope, null, 2) + '\n';
}

export async function makeShareQrText(envelope) {
  const { salt, iv, ciphertext } = validateEnvelope(envelope);
  const raw = new Uint8Array(salt.length + iv.length + ciphertext.length);
  raw.set(salt, 0);
  raw.set(iv, salt.length);
  raw.set(ciphertext, salt.length + iv.length);
  return QR_PREFIX + bytesToBase64Url(raw);
}

export function parseShareQrText(text) {
  if (typeof text !== 'string') throw new Error('Invalid share QR text.');
  const trimmed = text.trim();
  if (!trimmed.startsWith(QR_PREFIX)) {
    throw new Error('Invalid share QR text: missing FFS1 prefix.');
  }
  const raw = base64UrlToBytesStrict(trimmed.slice(QR_PREFIX.length));
  const minLen = SALT_LEN + IV_LEN + TAG_LEN;
  const maxLen = SALT_LEN + IV_LEN + MAX_PAYLOAD + TAG_LEN;
  if (raw.length < minLen || raw.length > maxLen) {
    throw new Error('Invalid share QR text: payload length is out of range.');
  }
  return {
    format: SHARE_FORMAT,
    version: SHARE_VERSION,
    kdf: SHARE_KDF,
    salt: bytesToBase64(raw.subarray(0, SALT_LEN)),
    iv: bytesToBase64(raw.subarray(SALT_LEN, SALT_LEN + IV_LEN)),
    ciphertext: bytesToBase64(raw.subarray(SALT_LEN + IV_LEN)),
  };
}

function parseShareInput(input) {
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) throw new Error('Invalid share input.');
    if (trimmed.startsWith('FFS1:')) return parseShareQrText(trimmed);
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('Invalid share JSON.');
    }
    validateEnvelope(parsed);
    return parsed;
  }
  validateEnvelope(input);
  return input;
}

export async function decryptShareItem(input, password) {
  validatePassword(password);
  const envelope = parseShareInput(input);
  const { salt, iv, ciphertext } = validateEnvelope(envelope);
  const key = await deriveShareKey(password, salt);
  let plaintext;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: AAD },
      key,
      ciphertext,
    ));
  } catch {
    throw new Error('Wrong password or corrupted share data.');
  }
  try {
    let parsed;
    try {
      parsed = JSON.parse(decoder.decode(plaintext));
    } catch {
      throw new Error('Corrupted share record.');
    }
    if (!isPlainObject(parsed) || !SHARE_TYPES.includes(parsed.type) || !isPlainObject(parsed.item) ||
        !isPlainJsonValue(parsed.item)) {
      throw new Error('Corrupted share record.');
    }
    return { type: parsed.type, item: parsed.item };
  } finally {
    plaintext.fill(0);
  }
}
