// Falsefloor encrypted container: fixed-size dual-slot (VeraCrypt-style), AES-256-GCM.
// Key derivation: Argon2id (memory-hard, GPU-resistant) with transparent fallback to legacy PBKDF2.
// Slots carry NO visible version marker, so a shredded slot stays indistinguishable from a live one.
// Supports transparent Gzip compression (NVZ1) with full backwards compatibility for NVLT.

import './vendor/hash-wasm-argon2.umd.min.js';

export const SLOT_SIZE = 1048576; // Default: 1 MiB per slot
export const CONTAINER_SIZE = SLOT_SIZE * 2;
const SALT_LEN = 32;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER_LEN = 8; // 4-byte magic ("NVZ1" or "NVLT") + 4-byte uint32 payload length
const SLOT_OVERHEAD = SALT_LEN + IV_LEN + TAG_LEN + HEADER_LEN;
const PBKDF2_ITERATIONS = 310000;
const MAGIC_RAW = new Uint8Array([0x4e, 0x56, 0x4c, 0x54]); // "NVLT" (uncompressed JSON)
const MAGIC_GZ = new Uint8Array([0x4e, 0x56, 0x5a, 0x31]); // "NVZ1" (gzip-compressed JSON)

export const KDF_ARGON2ID = 'argon2id';
export const KDF_PBKDF2 = 'pbkdf2';
// Argon2id parameters are fixed (not stored in the file). Changing them requires a new KDF id.
export const ARGON2_PARAMS = Object.freeze({ iterations: 3, memorySize: 65536, parallelism: 1, hashLength: 32 });

export class KdfUnavailableError extends Error {
  constructor(message) {
    super(message);
    this.name = 'KdfUnavailableError';
    this.code = 'KDF_UNAVAILABLE';
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const containerSizes = [2, 4, 8, 16, 32, 64].map(mib => mib * SLOT_SIZE);

export function validContainerSize(size) {
  return containerSizes.includes(size);
}

function validSlotSize(size) {
  return typeof size === 'number' && validContainerSize(size * 2);
}

function payloadLimit(slotSize) {
  if (!validSlotSize(slotSize)) throw new RangeError('Unsupported vault slot size');
  return slotSize - SLOT_OVERHEAD;
}

function fillRandom(out) {
  // Web Crypto getRandomValues caps at 65,536 bytes per call.
  const chunk = 65536;
  for (let offset = 0; offset < out.length; offset += chunk) {
    crypto.getRandomValues(out.subarray(offset, offset + chunk));
  }
  return out;
}

export function randomBytes(length) {
  return fillRandom(new Uint8Array(length));
}

// Uniform CSPRNG integer in [0, max) using rejection sampling (eliminates modulo bias)
function randomInt(max) {
  if (max <= 1) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % max;
    }
  }
}

async function gzipCompress(bytes) {
  if (typeof CompressionStream === 'undefined') return null;
  try {
    const cs = new CompressionStream('gzip');
    const writer = cs.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const out = await new Response(cs.readable).arrayBuffer();
    return new Uint8Array(out);
  } catch {
    return null;
  }
}

async function gzipDecompress(bytes) {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream unavailable');
  }
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const out = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(out);
}

function matchesMagic(buf, magic) {
  for (let i = 0; i < magic.length; i++) {
    if (buf[i] !== magic[i]) return false;
  }
  return true;
}

const DEVICE_BIND_DOMAIN = 'keystone-device-bind-v1\0';

async function combinePasswordMaterial(password, deviceSecret) {
  if (!deviceSecret) {
    return encoder.encode(password);
  }
  if (!(deviceSecret instanceof Uint8Array) || deviceSecret.length !== 32) {
    throw new Error('Invalid device secret length.');
  }
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    deviceSecret,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const msgBytes = encoder.encode(DEVICE_BIND_DOMAIN + password);
  try {
    const mac = await crypto.subtle.sign('HMAC', hmacKey, msgBytes);
    return new Uint8Array(mac);
  } finally {
    msgBytes.fill(0);
  }
}

async function computeBindTag(deviceSecret) {
  if (!deviceSecret) return '0';
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', deviceSecret));
  let hex = '';
  for (let i = 0; i < 8; i++) hex += digest[i].toString(16).padStart(2, '0');
  return hex;
}

async function derivePbkdf2Key(password, salt, deviceSecret = null) {
  const material = await combinePasswordMaterial(password, deviceSecret);
  try {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      material,
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );

    return await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-512',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    material.fill(0);
  }
}

export function isArgon2Available() {
  return typeof globalThis.hashwasm?.argon2id === 'function' && typeof WebAssembly !== 'undefined';
}

// Raw Argon2id output (exported for test vectors only)
export async function argon2idRaw(password, salt, params = ARGON2_PARAMS) {
  if (!isArgon2Available()) {
    throw new KdfUnavailableError('Argon2 module failed to load.');
  }
  try {
    return await globalThis.hashwasm.argon2id({
      password: typeof password === 'string' ? encoder.encode(password) : password,
      salt,
      iterations: params.iterations,
      memorySize: params.memorySize,
      parallelism: params.parallelism,
      hashLength: params.hashLength,
      outputType: 'binary',
    });
  } catch (err) {
    throw new KdfUnavailableError(`Argon2 failed to execute: ${err?.message || err}`);
  }
}

async function deriveArgon2Key(password, salt, deviceSecret = null) {
  const material = await combinePasswordMaterial(password, deviceSecret);
  let raw = null;
  try {
    raw = await argon2idRaw(material, salt);
    return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  } finally {
    material.fill(0);
    if (raw) raw.fill(0);
  }
}

// --- Session key cache --------------------------------------------------------------------
// Deriving a 64 MiB Argon2id key on every autosave would burn CPU/battery, so the derived
// (non-extractable) CryptoKey is cached per slot salt while the vault is unlocked.
// clearKeyCache() MUST be called on lock.
const keyCache = new Map();
const MAX_CACHED_KEYS = 6;

function cacheId(salt, kdf, bindTag) {
  let hex = '';
  for (let i = 0; i < salt.length; i++) hex += salt[i].toString(16).padStart(2, '0');
  return `${kdf}:${bindTag}:${hex}`;
}

// Cache entries keep a SHA-256 digest of the slot password instead of the plaintext
// string, so repeated autosaves stay instant without retaining extra password copies.
export async function keyPasswordDigest(password) {
  const bytes = typeof password === 'string' ? encoder.encode(password) : password;
  try {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    let hex = '';
    for (let i = 0; i < digest.length; i++) hex += digest[i].toString(16).padStart(2, '0');
    return hex;
  } finally {
    if (typeof password === 'string') bytes.fill(0);
  }
}

function cacheGet(salt, kdf, digest, bindTag) {
  const hit = keyCache.get(cacheId(salt, kdf, bindTag));
  return hit && hit.digest === digest ? hit.key : null;
}

function cachePut(salt, kdf, digest, bindTag, key) {
  if (keyCache.size >= MAX_CACHED_KEYS) {
    keyCache.delete(keyCache.keys().next().value);
  }
  keyCache.set(cacheId(salt, kdf, bindTag), { digest, key });
}

export function clearKeyCache() {
  keyCache.clear();
}

async function getKey(password, salt, kdf, deviceSecret = null, bindTag = null, digest = null) {
  const tag = bindTag ?? (await computeBindTag(deviceSecret));
  digest ??= await keyPasswordDigest(password);
  const cached = cacheGet(salt, kdf, digest, tag);
  if (cached) return cached;
  const key =
    kdf === KDF_PBKDF2
      ? await derivePbkdf2Key(password, salt, deviceSecret)
      : await deriveArgon2Key(password, salt, deviceSecret);
  cachePut(salt, kdf, digest, tag, key);
  return key;
}

async function encodePayload(data) {
  const raw = encoder.encode(JSON.stringify(data));
  const compressed = await gzipCompress(raw);
  return compressed && compressed.length < raw.length
    ? { payload: compressed, magic: MAGIC_GZ }
    : { payload: raw, magic: MAGIC_RAW };
}

async function encodedSize(data) {
  return (await encodePayload(data)).payload.length;
}

export async function measureCapacity(data, slotSize = SLOT_SIZE) {
  const limit = payloadLimit(slotSize);
  const used = await encodedSize(data);
  // Independent compression estimates don't include cross-field dictionary savings.
  const { cookies, history, passwords, ...other } = data;
  const groups = [];
  for (const [field, value] of Object.entries({ cookies, history, passwords })) {
    groups.push({ field, bytes: value?.length ? await encodedSize(value) : 0 });
  }
  const onlyOther = cookies === undefined && history === undefined && passwords === undefined;
  const otherBytes = onlyOther ? used : Object.keys(other).length ? await encodedSize(other) : 0;
  groups.push({ field: 'other', bytes: otherBytes });
  return { used, limit, groups };
}

// options.slotSize: bytes per slot; defaults to the original 1 MiB format.
// options.reuseFrom: existing slot bytes. If its salt already has a cached key for this password,
// the salt + key are reused (fresh random IV every time) so autosaves stay instant.
// options.kdf: KDF_ARGON2ID (default) or KDF_PBKDF2 (legacy, tests only).
// options.deviceSecret: optional 32-byte Uint8Array hardware secret (Secure Enclave binding).
export async function encryptSlot(password, dataObj, options = {}) {
  const { slotSize = SLOT_SIZE } = options;
  const limit = payloadLimit(slotSize);
  const { payload, magic } = await encodePayload(dataObj);
  if (payload.length > limit) {
    throw new Error(
      `Vault capacity exceeded (${payload.length} / ${limit} bytes). Remove old items to free space.`
    );
  }

  const kdf = options.kdf === KDF_PBKDF2 ? KDF_PBKDF2 : KDF_ARGON2ID;
  const deviceSecret = options.deviceSecret || null;
  const bindTag = await computeBindTag(deviceSecret);

  const digest = await keyPasswordDigest(password);
  let salt = null;
  let key = null;
  const prev = options.reuseFrom;
  if (prev && prev.length === slotSize) {
    const prevSalt = prev.slice(0, SALT_LEN);
    const hit = cacheGet(prevSalt, kdf, digest, bindTag);
    if (hit) {
      salt = prevSalt;
      key = hit;
    }
  }
  if (!key) {
    salt = randomBytes(SALT_LEN);
    key = await getKey(password, salt, kdf, deviceSecret, bindTag, digest);
  }

  const plaintext = new Uint8Array(HEADER_LEN + limit);
  fillRandom(plaintext.subarray(HEADER_LEN + payload.length));
  plaintext.set(magic, 0);
  const view = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  view.setUint32(4, payload.length, false);
  plaintext.set(payload, HEADER_LEN);

  const iv = randomBytes(IV_LEN);
  const ciphertextBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: TAG_LEN * 8 },
    key,
    plaintext
  );
  const ciphertext = new Uint8Array(ciphertextBuf);

  const slot = new Uint8Array(slotSize);
  slot.set(salt, 0);
  slot.set(iv, SALT_LEN);
  slot.set(ciphertext, SALT_LEN + IV_LEN);

  // Best-effort zeroing of plaintext buffer
  plaintext.fill(0);
  return slot;
}

async function tryDecryptWithKey(key, iv, ciphertext) {
  let plainBuf;
  try {
    plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: TAG_LEN * 8 }, key, ciphertext);
  } catch {
    return null; // authentication failed -> wrong key
  }
  const plain = new Uint8Array(plainBuf);
  try {
    const isGz = matchesMagic(plain, MAGIC_GZ);
    const isRaw = !isGz && matchesMagic(plain, MAGIC_RAW);
    if (!isGz && !isRaw) return null;

    const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
    const payloadLen = view.getUint32(4, false);
    if (payloadLen <= 0 || payloadLen > plain.length - HEADER_LEN) return null;

    const slice = plain.subarray(HEADER_LEN, HEADER_LEN + payloadLen);
    const jsonBytes = isGz ? await gzipDecompress(slice) : slice;
    return JSON.parse(decoder.decode(jsonBytes));
  } catch {
    return null;
  } finally {
    plain.fill(0);
  }
}

// Returns { data, kdf } or null for a wrong password.
// Throws KdfUnavailableError if Argon2 cannot run AND the legacy key also fails, so a broken
// KDF is never mistaken for a wrong password (which would count toward self-destruct).
export async function decryptSlotDetailed(password, slotBytes, options = {}) {
  if (!validSlotSize(slotBytes?.length)) {
    return null;
  }
  const deviceSecret = options.deviceSecret || null;
  const bindTag = await computeBindTag(deviceSecret);
  const salt = slotBytes.slice(0, SALT_LEN);
  const iv = slotBytes.subarray(SALT_LEN, SALT_LEN + IV_LEN);
  const ciphertext = slotBytes.subarray(SALT_LEN + IV_LEN);

  let argonError = null;
  try {
    const key = await getKey(password, salt, KDF_ARGON2ID, deviceSecret, bindTag);
    const data = await tryDecryptWithKey(key, iv, ciphertext);
    if (data) return { data, kdf: KDF_ARGON2ID };
  } catch (err) {
    if (err instanceof KdfUnavailableError) argonError = err;
    else throw err;
  }

  // Legacy PBKDF2 fallback only applies to pre-Argon2 unbound vaults
  if (!deviceSecret) {
    const legacyKey = await getKey(password, salt, KDF_PBKDF2, null, '0');
    const legacyData = await tryDecryptWithKey(legacyKey, iv, ciphertext);
    if (legacyData) return { data: legacyData, kdf: KDF_PBKDF2 };
  }

  if (argonError) throw argonError;
  return null;
}

export async function decryptSlot(password, slotBytes, options = {}) {
  const res = await decryptSlotDetailed(password, slotBytes, options);
  return res ? res.data : null;
}

export async function createContainer(realPassword, realData, decoyPassword, decoyData, options = {}) {
  const { slotSize = SLOT_SIZE, deviceSecret } = options;
  const slotOpts = { slotSize, deviceSecret };
  const [realSlot, decoySlot] = await Promise.all([
    encryptSlot(realPassword, realData, slotOpts),
    encryptSlot(decoyPassword, decoyData, slotOpts),
  ]);

  const container = new Uint8Array(slotSize * 2);
  container.set(realSlot, 0);
  container.set(decoySlot, slotSize);
  return container;
}

// Constant-time dual-slot unlock: always evaluates BOTH slots in parallel so unlock latency
// never leaks whether the real password, secondary password, or wrong password was entered.
// Returns { slot, data, kdf } or null. May throw KdfUnavailableError (never a "wrong password").
export async function openContainer(containerBytes, password, options = {}) {
  if (!validContainerSize(containerBytes?.length)) return null;

  const slotSize = containerBytes.length / 2;
  const realSlot = containerBytes.subarray(0, slotSize);
  const decoySlot = containerBytes.subarray(slotSize);

  const settled = await Promise.allSettled([
    decryptSlotDetailed(password, realSlot, options),
    decryptSlotDetailed(password, decoySlot, options),
  ]);
  const [realRes, decoyRes] = settled.map((s) => (s.status === 'fulfilled' ? s.value : null));

  if (realRes) {
    return { slot: 'real', data: realRes.data, kdf: realRes.kdf };
  }
  if (decoyRes) {
    return { slot: 'decoy', data: decoyRes.data, kdf: decoyRes.kdf };
  }
  const failure = settled.find((s) => s.status === 'rejected');
  if (failure) throw failure.reason;
  return null;
}

export async function updateContainerSlot(containerBytes, slotName, password, dataObj, options = {}) {
  if (!validContainerSize(containerBytes?.length)) throw new RangeError('Unsupported vault size');
  const slotSize = containerBytes.length / 2;
  const offset = slotName === 'real' ? 0 : slotSize;
  const newSlot = await encryptSlot(password, dataObj, {
    slotSize,
    reuseFrom: containerBytes.subarray(offset, offset + slotSize),
    deviceSecret: options.deviceSecret || null,
  });
  const updated = new Uint8Array(containerBytes.length);
  const other = slotSize - offset;
  updated.set(containerBytes.subarray(other, other + slotSize), other);
  updated.set(newSlot, offset);
  return updated;
}

export function shredRealSlot(containerBytes) {
  if (!validContainerSize(containerBytes?.length)) throw new RangeError('Unsupported vault size');
  const slotSize = containerBytes.length / 2;
  const shredded = new Uint8Array(containerBytes.length);
  fillRandom(shredded.subarray(0, slotSize));
  shredded.set(containerBytes.subarray(slotSize), slotSize);
  return shredded;
}

export function bytesToBase64(bytes) {
  if (typeof bytes.toBase64 === 'function') return bytes.toBase64();
  // Complete triples avoid padding between blocks and a vault-sized binary string.
  const chunk = 3 * 8192;
  const parts = [];
  for (let i = 0; i < bytes.length; i += chunk) {
    parts.push(btoa(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk))));
  }
  return parts.join('');
}

export function base64ToBytes(b64) {
  if (typeof Uint8Array.fromBase64 === 'function') return Uint8Array.fromBase64(b64);
  const chunk = 65536;
  if (b64.length > chunk) b64 = b64.replace(/[\t\n\f\r ]/g, '');
  const tail = Math.max(0, Math.ceil(b64.length / chunk) - 1) * chunk;
  const last = atob(b64.slice(tail));
  const bytes = new Uint8Array(tail / 4 * 3 + last.length);
  for (let i = 0, offset = 0; i <= tail; i += chunk) {
    const binary = i === tail ? last : atob(b64.slice(i, i + chunk));
    if (i !== tail && binary.length !== chunk / 4 * 3) throw new Error('Invalid base64 padding.');
    for (let j = 0; j < binary.length; j++) bytes[offset++] = binary.charCodeAt(j);
  }
  return bytes;
}

export function generateId() {
  const bytes = randomBytes(12);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function generatePasskey({ rpId, userName, title }) {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const [privateJwk, spkiBuf] = await Promise.all([
    crypto.subtle.exportKey('jwk', keyPair.privateKey),
    crypto.subtle.exportKey('spki', keyPair.publicKey),
  ]);

  const spkiB64 = bytesToBase64(new Uint8Array(spkiBuf));
  const pemLines = spkiB64.match(/.{1,64}/g)?.join('\n') || spkiB64;
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${pemLines}\n-----END PUBLIC KEY-----`;

  const credId = bytesToBase64Url(randomBytes(32));
  const cleanRp = (rpId || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase();

  return {
    id: generateId(),
    credentialId: credId,
    rpId: cleanRp,
    userName: (userName || '').trim(),
    title: (title || cleanRp || 'Passkey').trim(),
    algorithm: 'ES256',
    signCount: 0,
    privateJwk,
    publicKeyPem,
    createdAt: Date.now(),
  };
}

export function generatePassword({
  length = 20,
  upper = true,
  lower = true,
  digits = true,
  symbols = true,
} = {}) {
  const sets = [];
  if (upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (lower) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (digits) sets.push('23456789');
  if (symbols) sets.push('!@#$%^&*()-_=+[]{}');
  if (sets.length === 0) sets.push('abcdefghijkmnopqrstuvwxyz23456789');

  const all = sets.join('');
  const result = [];

  for (const s of sets) {
    result.push(s[randomInt(s.length)]);
  }

  while (result.length < length) {
    result.push(all[randomInt(all.length)]);
  }

  // Uniform Fisher-Yates shuffle with rejection-sampled CSPRNG
  for (let i = result.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [result[i], result[j]] = [result[j], result[i]];
  }

  return result.join('');
}
