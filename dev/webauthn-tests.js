// In-browser test-suite for WebAuthn Level 2/3 CBOR/COSE/DER & passkey interception (dev only).
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  createWebAuthnCredential,
  isValidRpIdForHost,
  signWebAuthnAssertion,
} from '/extension/src/webauthn.js';

const results = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });
const enc = new TextEncoder();
const dec = new TextDecoder();

function derToP1363(der) {
  if (der[0] !== 0x30) throw new Error('Expected DER SEQUENCE');
  let pos = 2;
  if (der[pos++] !== 0x02) throw new Error('Expected DER INTEGER r');
  const rLen = der[pos++];
  let r = der.subarray(pos, pos + rLen);
  pos += rLen;
  if (der[pos++] !== 0x02) throw new Error('Expected DER INTEGER s');
  const sLen = der[pos++];
  let s = der.subarray(pos, pos + sLen);

  const pad32 = (b) => {
    while (b.length > 32 && b[0] === 0) b = b.subarray(1);
    const out = new Uint8Array(32);
    out.set(b, 32 - b.length);
    return out;
  };
  return concatBytes(pad32(r), pad32(s));
}

async function step(name, fn) {
  try {
    await fn();
  } catch (e) {
    results.push({ name: `${name} (exception)`, ok: false, detail: `${e?.name}: ${e?.message}` });
  }
}

await step('RP ID anti-phishing validation', async () => {
  check('github.com valid on github.com', isValidRpIdForHost('github.com', 'github.com'));
  check('github.com valid on gist.github.com', isValidRpIdForHost('github.com', 'gist.github.com'));
  check('localhost valid on localhost', isValidRpIdForHost('localhost', 'localhost'));
  check('github.com REJECTED on evil-github.com', !isValidRpIdForHost('github.com', 'evil-github.com'));
  check('github.com REJECTED on evil.com', !isValidRpIdForHost('github.com', 'evil.com'));
  check('Bare TLD "com" REJECTED on github.com', !isValidRpIdForHost('com', 'github.com'));
});

await step('WebAuthn registration + assertion + real ECDSA DER signature verification', async () => {
  const challengeB64Url = bytesToBase64Url(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]));
  const userIdB64Url = bytesToBase64Url(enc.encode('user-42'));

  const created = await createWebAuthnCredential({
    rpId: 'github.com',
    rpName: 'GitHub',
    origin: 'https://github.com',
    challengeB64Url,
    userIdB64Url,
    userName: 'alice@example.com',
    userDisplayName: 'Alice',
  });

  check('Created entry has ES256 privateJwk', created.entry.algorithm === 'ES256' && Boolean(created.entry.privateJwk?.d));
  const cdCreate = JSON.parse(dec.decode(base64UrlToBytes(created.credential.response.clientDataJSONB64Url)));
  check('Create clientDataJSON type/origin/challenge valid', cdCreate.type === 'webauthn.create' && cdCreate.origin === 'https://github.com' && cdCreate.challenge === challengeB64Url);

  const authData = base64UrlToBytes(created.credential.response.authenticatorDataB64Url);
  const expectedRpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('github.com')));
  const rpHashMatch = expectedRpHash.every((b, i) => authData[i] === b);
  check('Registration authData rpIdHash matches SHA-256(rpId)', rpHashMatch);
  check('Registration authData flags = 0x45 (UP|UV|AT)', authData[32] === 0x45, `0x${authData[32].toString(16)}`);

  const attObj = base64UrlToBytes(created.credential.response.attestationObjectB64Url);
  const attStr = new TextDecoder('latin1').decode(attObj);
  check('CBOR attestationObject contains fmt=none and authData', attObj[0] === 0xa3 && attStr.includes('fmt') && attStr.includes('none') && attStr.includes('authData'));

  // Import SPKI public key back into Web Crypto
  const spkiBytes = base64UrlToBytes(created.credential.response.publicKeyB64Url);
  const pubKey = await crypto.subtle.importKey('spki', spkiBytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  check('SPKI public key imports cleanly into Web Crypto', Boolean(pubKey));

  // Sign assertion and verify ASN.1 DER signature cryptographically
  const assertChallenge = bytesToBase64Url(new Uint8Array([99, 98, 97, 96, 95, 94, 93, 92]));
  const asserted = await signWebAuthnAssertion({
    entry: created.entry,
    rpId: 'github.com',
    origin: 'https://github.com',
    challengeB64Url: assertChallenge,
  });

  check('Assertion increments signCount to 1', asserted.nextSignCount === 1);
  const cdGetBytes = base64UrlToBytes(asserted.credential.response.clientDataJSONB64Url);
  const cdGet = JSON.parse(dec.decode(cdGetBytes));
  check('Assertion clientDataJSON type/challenge valid', cdGet.type === 'webauthn.get' && cdGet.challenge === assertChallenge);

  const getAuthData = base64UrlToBytes(asserted.credential.response.authenticatorDataB64Url);
  check('Assertion authData length = 37 & flags = 0x05 (UP|UV)', getAuthData.length === 37 && getAuthData[32] === 0x05);

  const derSig = base64UrlToBytes(asserted.credential.response.signatureB64Url);
  check('Signature is valid ASN.1 DER SEQUENCE', derSig[0] === 0x30 && derSig[1] === derSig.length - 2);

  const p1363Sig = derToP1363(derSig);
  const cdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', cdGetBytes));
  const signedBytes = concatBytes(getAuthData, cdHash);
  const verified = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pubKey, p1363Sig, signedBytes);
  check('ECDSA P-256 ASN.1 DER signature cryptographically VERIFIED', verified);

  // Tamper check
  const tampered = new Uint8Array(signedBytes);
  tampered[0] ^= 0xff;
  const tamperedOk = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pubKey, p1363Sig, tampered);
  check('Tampered assertion payload REJECTED by public key', !tamperedOk);
});

await step('Live navigator.credentials.create hook & closed Shadow DOM approval card', async () => {
  // Mock chrome.runtime for bridge
  window.chrome = {
    runtime: {
      id: 'test-ext',
      lastError: undefined,
      sendMessage(msg, cb) {
        if (msg.type === 'WEBAUTHN_PREFLIGHT') {
          cb({ ok: true, shouldIntercept: true, rpId: '127.0.0.1' });
        } else {
          cb({ ok: false });
        }
      },
    },
  };

  for (const src of ['/extension/src/passkey-bridge.js', '/extension/src/passkey-page-hook.js']) {
    await new Promise((resolve, reject) => {
      const sc = document.createElement('script');
      sc.src = src;
      sc.onload = resolve;
      sc.onerror = reject;
      document.head.appendChild(sc);
    });
  }

  // Trigger navigator.credentials.create({ publicKey }) without awaiting yet
  const pending = navigator.credentials.create({
    publicKey: {
      rp: { name: 'Demo Site', id: '127.0.0.1' },
      user: { id: enc.encode('u1'), name: 'alice@example.com', displayName: 'Alice' },
      challenge: new Uint8Array(16),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    },
  });

  await new Promise((r) => setTimeout(r, 250));
  const promptHost = document.getElementById('falsefloor-passkey-prompt-host');
  check('navigator.credentials.create triggers top-right Falsefloor passkey card', Boolean(promptHost));
  check('Passkey card uses closed Shadow DOM', promptHost && promptHost.shadowRoot === null);

  // Press Escape to cancel cleanly -> must reject with NotAllowedError per WebAuthn spec
  window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  let errName = '';
  try {
    await pending;
  } catch (e) {
    errName = e?.name || '';
  }
  check('Cancelling passkey card rejects with NotAllowedError', errName === 'NotAllowedError', errName);
  check('Passkey card removed cleanly after cancel', !document.getElementById('falsefloor-passkey-prompt-host'));
});

const out = document.getElementById('out');
const passed = results.filter((r) => r.ok).length;
const h = document.createElement('h1');
h.id = 'summary';
h.textContent = `${passed}/${results.length} PASSED`;
out.appendChild(h);
for (const r of results) {
  const d = document.createElement('div');
  d.className = r.ok ? 'pass' : 'fail';
  d.textContent = `${r.ok ? 'PASS' : 'FAIL'}  ${r.name}${r.ok ? '' : `  ->  ${r.detail}`}`;
  out.appendChild(d);
}
fetch('/dev/results?name=webauthn', { method: 'POST', body: out.innerText }).catch(() => {});
