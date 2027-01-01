// Pure Web Crypto WebAuthn Level 2/3 engine for Falsefloor (ES256 / P-256).
// Builds spec-compliant authenticatorData, CBOR COSE_Key, attestationObject (fmt: "none"),
// and ASN.1 DER ECDSA assertions with zero external dependencies.

import { base64ToBytes, bytesToBase64, generateId, randomBytes } from './crypto.js';

const encoder = new TextEncoder();

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url) {
  const clean = String(b64url || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
  return base64ToBytes(clean + pad);
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

async function sha256(bytes) {
  const buf = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(buf);
}

// --- Anti-phishing RP ID validation (WebAuthn §5.4.1) ---
export function isValidRpIdForHost(rpId, tabHost) {
  const rp = String(rpId || '').trim().toLowerCase().replace(/\.$/, '');
  const host = String(tabHost || '').trim().toLowerCase().replace(/\.$/, '');
  if (!rp || !host) return false;
  if (rp === host) return true;
  // Disallow bare single-label TLDs like "com" unless host itself is single-label (e.g. "localhost")
  if (!rp.includes('.')) return false;
  return host.endsWith(`.${rp}`);
}

export function passkeyMatchesRpId(pk, rpId) {
  const pkRp = String(pk?.rpId || '').trim().toLowerCase().replace(/\.$/, '');
  const reqRp = String(rpId || '').trim().toLowerCase().replace(/\.$/, '');
  if (!pkRp || !reqRp) return false;
  return pkRp === reqRp;
}

// --- Minimal RFC 8949 CBOR Encoder (uint, nint, bstr, tstr, map) ---
function cborHead(majorType, len) {
  const mt = majorType << 5;
  if (len < 24) return new Uint8Array([mt | len]);
  if (len < 0x100) return new Uint8Array([mt | 24, len]);
  if (len < 0x10000) return new Uint8Array([mt | 25, (len >> 8) & 0xff, len & 0xff]);
  return new Uint8Array([
    mt | 26,
    (len >>> 24) & 0xff,
    (len >>> 16) & 0xff,
    (len >>> 8) & 0xff,
    len & 0xff,
  ]);
}

export function cborEncode(val) {
  if (typeof val === 'number' && Number.isInteger(val)) {
    if (val >= 0) return cborHead(0, val);
    return cborHead(1, -1 - val);
  }
  if (val instanceof Uint8Array) {
    return concatBytes(cborHead(2, val.length), val);
  }
  if (typeof val === 'string') {
    const utf8 = encoder.encode(val);
    return concatBytes(cborHead(3, utf8.length), utf8);
  }
  if (val instanceof Map) {
    const parts = [cborHead(5, val.size)];
    for (const [k, v] of val.entries()) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return concatBytes(...parts);
  }
  if (val && typeof val === 'object' && !Array.isArray(val)) {
    const entries = Object.entries(val);
    const parts = [cborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return concatBytes(...parts);
  }
  throw new Error('Unsupported CBOR type');
}

// --- COSE_Key for EC2 / P-256 / ES256 ---
export function encodeCoseP256PublicKey(jwk) {
  const x = base64UrlToBytes(jwk.x);
  const y = base64UrlToBytes(jwk.y);
  if (x.length !== 32 || y.length !== 32) {
    throw new Error('Invalid P-256 public key coordinates');
  }
  const map = new Map([
    [1, 2], // kty: EC2
    [3, -7], // alg: ES256
    [-1, 1], // crv: P-256
    [-2, x], // x coordinate
    [-3, y], // y coordinate
  ]);
  return cborEncode(map);
}

// --- Convert Web Crypto 64-byte IEEE P1363 (r || s) ECDSA signature to ASN.1 DER ---
function derEncodeInteger(rawBytes) {
  let start = 0;
  while (start < rawBytes.length - 1 && rawBytes[start] === 0) start++;
  let slice = rawBytes.subarray(start);
  if (slice[0] & 0x80) {
    slice = concatBytes(new Uint8Array([0x00]), slice);
  }
  return concatBytes(new Uint8Array([0x02, slice.length]), slice);
}

export function p1363ToDer(sigBytes) {
  if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== 64) {
    throw new Error('Expected 64-byte P-256 signature');
  }
  const r = derEncodeInteger(sigBytes.subarray(0, 32));
  const s = derEncodeInteger(sigBytes.subarray(32, 64));
  return concatBytes(new Uint8Array([0x30, r.length + s.length]), r, s);
}

// --- WebAuthn Create (Registration) ---
export async function createWebAuthnCredential({
  rpId,
  rpName,
  origin,
  challengeB64Url,
  userIdB64Url,
  userName,
  userDisplayName,
}) {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const [privateJwk, publicJwk, spkiBuf] = await Promise.all([
    crypto.subtle.exportKey('jwk', keyPair.privateKey),
    crypto.subtle.exportKey('jwk', keyPair.publicKey),
    crypto.subtle.exportKey('spki', keyPair.publicKey),
  ]);

  const spkiBytes = new Uint8Array(spkiBuf);
  const spkiB64 = bytesToBase64(spkiBytes);
  const pemLines = spkiB64.match(/.{1,64}/g)?.join('\n') || spkiB64;
  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${pemLines}\n-----END PUBLIC KEY-----`;

  const rawId = randomBytes(32);
  const credentialId = bytesToBase64Url(rawId);

  const clientDataObj = {
    type: 'webauthn.create',
    challenge: challengeB64Url,
    origin,
    crossOrigin: false,
  };
  const clientDataJSON = encoder.encode(JSON.stringify(clientDataObj));

  const rpIdHash = await sha256(encoder.encode(rpId));
  // Flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45. Not BE/BS: the key is single-device in the vault.
  const flags = new Uint8Array([0x45]);
  const signCount = new Uint8Array([0, 0, 0, 0]);
  const aaguid = new Uint8Array(16);
  const credIdLen = new Uint8Array([(rawId.length >> 8) & 0xff, rawId.length & 0xff]);
  const cosePubKey = encodeCoseP256PublicKey(publicJwk);

  const authData = concatBytes(rpIdHash, flags, signCount, aaguid, credIdLen, rawId, cosePubKey);
  const attestationObject = cborEncode({
    fmt: 'none',
    attStmt: {},
    authData,
  });

  const entry = {
    id: generateId(),
    credentialId,
    rpId: rpId.toLowerCase(),
    userName: String(userName || userDisplayName || '').trim(),
    userDisplayName: String(userDisplayName || userName || '').trim(),
    userHandleB64Url: String(userIdB64Url || ''),
    title: String(rpName || rpId || 'Passkey').trim(),
    algorithm: 'ES256',
    signCount: 0,
    privateJwk,
    publicKeyPem,
    createdAt: Date.now(),
  };

  return {
    entry,
    credential: {
      id: credentialId,
      rawIdB64Url: credentialId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSONB64Url: bytesToBase64Url(clientDataJSON),
        attestationObjectB64Url: bytesToBase64Url(attestationObject),
        authenticatorDataB64Url: bytesToBase64Url(authData),
        publicKeyB64Url: bytesToBase64Url(spkiBytes),
        publicKeyAlgorithm: -7,
        transports: ['internal'],
      },
    },
  };
}

// --- WebAuthn Get (Assertion / Sign-in) ---
export async function signWebAuthnAssertion({ entry, rpId, origin, challengeB64Url }) {
  if (!entry?.privateJwk) {
    throw new Error('Passkey private key is missing');
  }

  const nextSignCount = (Number(entry.signCount) || 0) + 1;
  const clientDataObj = {
    type: 'webauthn.get',
    challenge: challengeB64Url,
    origin,
    crossOrigin: false,
  };
  const clientDataJSON = encoder.encode(JSON.stringify(clientDataObj));
  const clientDataHash = await sha256(clientDataJSON);

  const rpIdHash = await sha256(encoder.encode(rpId));
  // Flags: UP (0x01) | UV (0x04) = 0x05. Not BE/BS: the key is single-device in the vault.
  const flags = new Uint8Array([0x05]);
  const sc = new Uint8Array(4);
  new DataView(sc.buffer).setUint32(0, nextSignCount, false);
  const authenticatorData = concatBytes(rpIdHash, flags, sc);

  const signedPayload = concatBytes(authenticatorData, clientDataHash);
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    entry.privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const rawSigBuf = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, signedPayload);
  const derSig = p1363ToDer(new Uint8Array(rawSigBuf));

  return {
    nextSignCount,
    credential: {
      id: entry.credentialId,
      rawIdB64Url: entry.credentialId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSONB64Url: bytesToBase64Url(clientDataJSON),
        authenticatorDataB64Url: bytesToBase64Url(authenticatorData),
        signatureB64Url: bytesToBase64Url(derSig),
        userHandleB64Url: entry.userHandleB64Url || null,
      },
    },
  };
}
