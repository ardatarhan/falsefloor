// Falsefloor WebAuthn page hook (runs in page MAIN world — zero access to extension APIs or secrets).
// Intercepts navigator.credentials.create/get({ publicKey }) and delegates user approval & signing
// to the isolated-world Falsefloor bridge, falling back cleanly to native WebAuthn whenever needed.

(function () {
  if (window.__ffPasskeyHooked) return;
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function') return;
  window.__ffPasskeyHooked = true;

  const origCreate = navigator.credentials.create.bind(navigator.credentials);
  const origGet = navigator.credentials.get.bind(navigator.credentials);

  function toUint8(bufSource) {
    if (!bufSource) return new Uint8Array(0);
    if (bufSource instanceof Uint8Array) return bufSource;
    if (ArrayBuffer.isView(bufSource)) {
      return new Uint8Array(bufSource.buffer, bufSource.byteOffset, bufSource.byteLength);
    }
    if (bufSource instanceof ArrayBuffer) return new Uint8Array(bufSource);
    return new Uint8Array(0);
  }

  function bytesToB64Url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64UrlToArrayBuffer(b64url) {
    if (!b64url) return null;
    const clean = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
    const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
    const bin = atob(clean + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function makeReqId() {
    const arr = new Uint8Array(12);
    crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function askBridge(action, payload) {
    return new Promise((resolve) => {
      const reqId = makeReqId();
      let acked = false;
      let done = false;

      const finish = (res) => {
        if (done) return;
        done = true;
        clearTimeout(ackTimer);
        window.removeEventListener('message', onMsg);
        resolve(res);
      };

      const onMsg = (e) => {
        if (e.source !== window || !e.data || e.data.reqId !== reqId) return;
        if (e.data.__ffPasskeyAck) {
          acked = true;
          clearTimeout(ackTimer);
          return;
        }
        if (e.data.__ffPasskeyRes) {
          finish(e.data);
        }
      };

      // If isolated bridge isn't loaded or doesn't acknowledge within 350ms, fall back instantly
      const ackTimer = setTimeout(() => {
        if (!acked) finish({ fallback: true });
      }, 350);

      window.addEventListener('message', onMsg);
      window.postMessage({ __ffPasskeyReq: true, reqId, action, payload }, window.location.origin);
    });
  }

  function buildCreateCredential(cred) {
    const rawId = b64UrlToArrayBuffer(cred.rawIdB64Url);
    const clientDataJSON = b64UrlToArrayBuffer(cred.response.clientDataJSONB64Url);
    const attestationObject = b64UrlToArrayBuffer(cred.response.attestationObjectB64Url);
    const authData = b64UrlToArrayBuffer(cred.response.authenticatorDataB64Url);
    const pubKey = b64UrlToArrayBuffer(cred.response.publicKeyB64Url);
    const transports = Array.isArray(cred.response.transports) ? [...cred.response.transports] : ['internal'];

    const response = {
      clientDataJSON,
      attestationObject,
      getTransports: () => [...transports],
      getAuthenticatorData: () => authData.slice(0),
      getPublicKey: () => pubKey.slice(0),
      getPublicKeyAlgorithm: () => cred.response.publicKeyAlgorithm ?? -7,
    };

    const obj = {
      id: cred.id,
      rawId,
      type: 'public-key',
      authenticatorAttachment: cred.authenticatorAttachment || 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: cred.id,
        rawId: cred.rawIdB64Url,
        type: 'public-key',
        authenticatorAttachment: cred.authenticatorAttachment || 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: cred.response.clientDataJSONB64Url,
          attestationObject: cred.response.attestationObjectB64Url,
          authenticatorData: cred.response.authenticatorDataB64Url,
          publicKey: cred.response.publicKeyB64Url,
          publicKeyAlgorithm: cred.response.publicKeyAlgorithm ?? -7,
          transports: [...transports],
        },
      }),
    };
    return obj;
  }

  function buildGetCredential(cred) {
    const rawId = b64UrlToArrayBuffer(cred.rawIdB64Url);
    const clientDataJSON = b64UrlToArrayBuffer(cred.response.clientDataJSONB64Url);
    const authenticatorData = b64UrlToArrayBuffer(cred.response.authenticatorDataB64Url);
    const signature = b64UrlToArrayBuffer(cred.response.signatureB64Url);
    const userHandle = cred.response.userHandleB64Url ? b64UrlToArrayBuffer(cred.response.userHandleB64Url) : null;

    const response = {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    };

    return {
      id: cred.id,
      rawId,
      type: 'public-key',
      authenticatorAttachment: cred.authenticatorAttachment || 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: cred.id,
        rawId: cred.rawIdB64Url,
        type: 'public-key',
        authenticatorAttachment: cred.authenticatorAttachment || 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: cred.response.clientDataJSONB64Url,
          authenticatorData: cred.response.authenticatorDataB64Url,
          signature: cred.response.signatureB64Url,
          userHandle: cred.response.userHandleB64Url || null,
        },
      }),
    };
  }

  navigator.credentials.create = async function (options) {
    const pk = options?.publicKey;
    if (!pk) return origCreate(options);

    // Ensure ES256 (-7) is accepted by the relying party
    const params = Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams : [];
    if (params.length > 0 && !params.some((p) => p && Number(p.alg) === -7)) {
      return origCreate(options);
    }

    const payload = {
      rpId: pk.rp?.id || window.location.hostname,
      rpName: pk.rp?.name || pk.rp?.id || window.location.hostname,
      origin: window.location.origin,
      challengeB64Url: bytesToB64Url(toUint8(pk.challenge)),
      userIdB64Url: bytesToB64Url(toUint8(pk.user?.id)),
      userName: String(pk.user?.name || ''),
      userDisplayName: String(pk.user?.displayName || pk.user?.name || ''),
      excludeCredentialIds: (pk.excludeCredentials || []).map((c) => bytesToB64Url(toUint8(c.id))),
    };

    const res = await askBridge('create', payload);
    if (!res || res.fallback) return origCreate(options);
    if (res.cancelled) {
      throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
    }
    if (res.ok && res.credential) {
      return buildCreateCredential(res.credential);
    }
    return origCreate(options);
  };

  navigator.credentials.get = async function (options) {
    const pk = options?.publicKey;
    if (!pk || options?.mediation === 'conditional') {
      return origGet(options);
    }

    const payload = {
      rpId: pk.rpId || window.location.hostname,
      origin: window.location.origin,
      challengeB64Url: bytesToB64Url(toUint8(pk.challenge)),
      allowCredentialIds: (pk.allowCredentials || []).map((c) => bytesToB64Url(toUint8(c.id))),
    };

    const res = await askBridge('get', payload);
    if (!res || res.fallback) return origGet(options);
    if (res.cancelled) {
      throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
    }
    if (res.ok && res.credential) {
      return buildGetCredential(res.credential);
    }
    return origGet(options);
  };
})();
