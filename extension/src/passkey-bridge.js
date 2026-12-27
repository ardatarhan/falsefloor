// Falsefloor WebAuthn isolated-world bridge & closed Shadow DOM approval card.
// Always requires explicit user approval before creating or signing a passkey in background.js.

(function () {
  if (window.__ffPasskeyBridgeActive) return;
  window.__ffPasskeyBridgeActive = true;

  const HOST_ID = 'falsefloor-passkey-prompt-host';
  const extApi = typeof browser !== 'undefined' ? browser : chrome;

  function sendMsg(msg) {
    if (typeof browser !== 'undefined') return browser.runtime.sendMessage(msg);
    return new Promise((resolve, reject) => {
      try {
        const p = extApi.runtime.sendMessage(msg, (res) => {
          const err = extApi.runtime.lastError;
          if (err) reject(new Error(err.message));
          else resolve(res);
        });
        if (p && typeof p.then === 'function') p.then(resolve, reject);
      } catch (e) {
        reject(e);
      }
    });
  }

  function postToPage(obj) {
    window.postMessage(obj, window.location.origin);
  }

  let activeHost = null;
  function clearPrompt() {
    if (activeHost) {
      activeHost.remove();
      activeHost = null;
    }
  }

  async function showApprovalCard({ mode, rpId, rpName, userName, matches = [] }) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    clearPrompt();
    return new Promise((resolve) => {
      let settled = false;
      const done = (choice) => {
        if (settled) return;
        settled = true;
        window.removeEventListener('keydown', onKey, true);
        clearPrompt();
        resolve(choice);
      };

      const onKey = (e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          done({ decision: 'cancel' });
        }
      };
      window.addEventListener('keydown', onKey, true);

      const existing = document.getElementById(HOST_ID);
      if (existing) existing.remove();

      const host = document.createElement('div');
      host.id = HOST_ID;
      activeHost = host;
      const shadow = host.attachShadow({ mode: 'closed' });

      const cssText = `
        :host { all: initial !important; display: block !important; position: fixed !important; top: 16px !important; right: 16px !important; z-index: 2147483647 !important; pointer-events: auto !important; opacity: 1 !important; }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif; }
        @keyframes ff-pk-in {
          from { opacity: 0.92; transform: translateY(-6px); }
          to { opacity: 1; transform: none; }
        }
        .card {
          width: 312px;
          background: #131317;
          border: 1px solid rgba(209, 176, 116, 0.36);
          border-radius: 14px;
          padding: 14px;
          color: #ececf0;
          box-shadow: 0 22px 52px rgba(0, 0, 0, 0.66), 0 0 0 1px rgba(255, 255, 255, 0.04) inset;
          display: flex;
          flex-direction: column;
          gap: 11px;
          animation: ff-pk-in 0.16s cubic-bezier(0.2, 0.8, 0.2, 1) forwards;
        }
        .head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
        .brand { display: flex; align-items: center; gap: 7px; }
        .emblem {
          width: 22px; height: 22px; border-radius: 6px;
          background: rgba(209, 176, 116, 0.14); border: 1px solid rgba(209, 176, 116, 0.34);
          color: #d1b074; display: grid; place-items: center;
        }
        .emblem svg { width: 13px; height: 13px; }
        .brand-name { font-size: 12px; font-weight: 700; color: #ececf0; }
        .badge {
          font-size: 10px; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase;
          color: #d1b074; background: rgba(209, 176, 116, 0.12);
          border: 1px solid rgba(209, 176, 116, 0.3); border-radius: 5px; padding: 2px 6px;
        }
        .close-btn {
          width: 24px; height: 24px; border: none; border-radius: 7px;
          background: transparent; color: #8c8c98; font-size: 13px; cursor: pointer;
          display: grid; place-items: center;
        }
        .close-btn:hover { background: #23232b; color: #ececf0; }
        .title { font-size: 14px; font-weight: 650; }
        .sub { font-size: 12px; color: #8c8c98; margin-top: 2px; }
        .info-box {
          background: #0c0c0f; border: 1px solid rgba(255, 255, 255, 0.08);
          border-radius: 10px; padding: 10px 12px;
          display: flex; flex-direction: column; gap: 3px;
        }
        .rp { font-size: 13px; font-weight: 650; color: #ececf0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .acct { font-size: 12px; color: #d1b074; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .alg { font-size: 10.5px; color: #8c8c98; margin-top: 2px; }
        .pk-list { display: flex; flex-direction: column; gap: 5px; max-height: 150px; overflow-y: auto; }
        .pk-opt {
          width: 100%; text-align: left; padding: 8px 10px; border-radius: 9px;
          border: 1px solid rgba(255, 255, 255, 0.09); background: #0c0c0f; color: #ececf0;
          cursor: pointer; display: flex; flex-direction: column; gap: 2px;
        }
        .pk-opt:hover { border-color: rgba(209, 176, 116, 0.4); }
        .pk-opt.selected { background: rgba(209, 176, 116, 0.12); border-color: rgba(209, 176, 116, 0.5); }
        .actions { display: grid; grid-template-columns: 1.35fr 1fr; gap: 7px; }
        .btn {
          height: 35px; border-radius: 9px; border: 1px solid transparent;
          font: inherit; font-size: 12.5px; font-weight: 650; cursor: pointer;
        }
        .btn-primary { background: #d1b074; color: #17130a; }
        .btn-primary:hover { background: #dcc08a; }
        .btn-ghost { background: #1a1a20; color: #ececf0; border-color: rgba(255, 255, 255, 0.12); }
        .btn-ghost:hover { background: #23232b; }
      `;

      let usedAdopted = false;
      if (typeof CSSStyleSheet !== 'undefined' && 'adoptedStyleSheets' in shadow) {
        try {
          const sheet = new CSSStyleSheet();
          sheet.replaceSync(cssText);
          shadow.adoptedStyleSheets = [sheet];
          usedAdopted = true;
        } catch {
          usedAdopted = false;
        }
      }
      if (!usedAdopted) {
        const st = document.createElement('style');
        st.textContent = cssText;
        shadow.appendChild(st);
      }

      const SVG_NS = 'http://www.w3.org/2000/svg';
      const card = document.createElement('div');
      card.className = 'card';

      const head = document.createElement('div');
      head.className = 'head';
      const brand = document.createElement('div');
      brand.className = 'brand';
      const emblem = document.createElement('div');
      emblem.className = 'emblem';
      const svg = document.createElementNS(SVG_NS, 'svg');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '2');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      const p1 = document.createElementNS(SVG_NS, 'path');
      p1.setAttribute('d', 'M12 3.5L20.5 8L12 12.5L3.5 8Z');
      const p2 = document.createElementNS(SVG_NS, 'path');
      p2.setAttribute('d', 'M3.5 13L12 17.5L20.5 13');
      const p3 = document.createElementNS(SVG_NS, 'path');
      p3.setAttribute('d', 'M6.5 17.8L12 20.7L17.5 17.8');
      svg.append(p1, p2, p3);
      emblem.appendChild(svg);

      const bName = document.createElement('span');
      bName.className = 'brand-name';
      bName.textContent = 'Falsefloor';
      const badge = document.createElement('span');
      badge.className = 'badge';
      badge.textContent = msg('Passkey');
      brand.append(emblem, bName, badge);

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'close-btn';
      closeBtn.textContent = '✕';
      closeBtn.title = msg('Cancel');
      closeBtn.addEventListener('click', () => done({ decision: 'cancel' }));
      head.append(brand, closeBtn);

      const titleWrap = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = mode === 'create' ? msg('Create passkey?') : msg('Sign in with passkey');
      const sub = document.createElement('div');
      sub.className = 'sub';
      sub.textContent =
        mode === 'create'
          ? msg('Generate an ES256 passkey inside your encrypted vault.')
          : msg('Choose a saved passkey for {rpId}').replace('{rpId}', () => rpId);
      titleWrap.append(title, sub);

      card.append(head, titleWrap);

      let selectedId = matches[0]?.id || null;

      if (mode === 'create') {
        const box = document.createElement('div');
        box.className = 'info-box';
        const rpEl = document.createElement('div');
        rpEl.className = 'rp';
        rpEl.textContent = rpName && rpName !== rpId ? `${rpName} (${rpId})` : rpId;
        const acctEl = document.createElement('div');
        acctEl.className = 'acct';
        acctEl.textContent = userName || msg('Account');
        const algEl = document.createElement('div');
        algEl.className = 'alg';
        algEl.textContent = msg('ES256 (P-256) · Private key stays in vault');
        box.append(rpEl, acctEl, algEl);
        card.appendChild(box);
      } else {
        const list = document.createElement('div');
        list.className = 'pk-list';
        const optBtns = [];
        for (const m of matches) {
          const opt = document.createElement('button');
          opt.type = 'button';
          opt.className = `pk-opt${m.id === selectedId ? ' selected' : ''}`;
          const tEl = document.createElement('div');
          tEl.className = 'rp';
          tEl.textContent = m.userName || m.title || rpId;
          const sEl = document.createElement('div');
          sEl.className = 'alg';
          sEl.textContent = `${m.rpId} · ${m.algorithm || 'ES256'}`;
          opt.append(tEl, sEl);
          opt.addEventListener('click', () => {
            selectedId = m.id;
            optBtns.forEach((b) => b.classList.toggle('selected', b === opt));
          });
          optBtns.push(opt);
          list.appendChild(opt);
        }
        card.appendChild(list);
      }

      const actions = document.createElement('div');
      actions.className = 'actions';
      const primary = document.createElement('button');
      primary.type = 'button';
      primary.className = 'btn btn-primary';
      primary.textContent = mode === 'create' ? msg('Save in Falsefloor') : msg('Sign in');
      primary.addEventListener('click', () => done({ decision: 'approve', selectedId }));

      const fallbackBtn = document.createElement('button');
      fallbackBtn.type = 'button';
      fallbackBtn.className = 'btn btn-ghost';
      fallbackBtn.textContent = msg('Use browser');
      fallbackBtn.addEventListener('click', () => done({ decision: 'fallback' }));

      actions.append(primary, fallbackBtn);
      card.appendChild(actions);

      shadow.appendChild(card);
      document.documentElement.appendChild(host);
    });
  }

  window.addEventListener('message', async (e) => {
    if (e.source !== window || !e.data || !e.data.__ffPasskeyReq) return;
    const { reqId, action, payload } = e.data;
    if (!reqId || !payload || (action !== 'create' && action !== 'get')) return;

    // Immediately acknowledge receipt so page hook waits for user decision
    postToPage({ __ffPasskeyAck: true, reqId });

    try {
      const pre = await sendMsg({
        type: 'WEBAUTHN_PREFLIGHT',
        action,
        rpId: payload.rpId,
        excludeCredentialIds: payload.excludeCredentialIds || [],
        allowCredentialIds: payload.allowCredentialIds || [],
      });

      if (!pre || !pre.ok || !pre.shouldIntercept) {
        postToPage({ __ffPasskeyRes: true, reqId, fallback: true });
        return;
      }

      const choice = await showApprovalCard({
        mode: action,
        rpId: pre.rpId,
        rpName: payload.rpName || pre.rpId,
        userName: payload.userName || payload.userDisplayName || '',
        matches: pre.matches || [],
      });

      if (choice.decision === 'fallback') {
        postToPage({ __ffPasskeyRes: true, reqId, fallback: true });
        return;
      }
      if (choice.decision !== 'approve') {
        postToPage({ __ffPasskeyRes: true, reqId, cancelled: true });
        return;
      }

      if (action === 'create') {
        const res = await sendMsg({
          type: 'WEBAUTHN_CREATE',
          rpId: pre.rpId,
          rpName: payload.rpName || pre.rpId,
          challengeB64Url: payload.challengeB64Url,
          userIdB64Url: payload.userIdB64Url,
          userName: payload.userName,
          userDisplayName: payload.userDisplayName,
        });
        if (res && res.ok && res.credential) {
          postToPage({ __ffPasskeyRes: true, reqId, ok: true, credential: res.credential });
        } else {
          postToPage({ __ffPasskeyRes: true, reqId, fallback: true });
        }
      } else {
        const res = await sendMsg({
          type: 'WEBAUTHN_GET',
          rpId: pre.rpId,
          passkeyId: choice.selectedId,
          challengeB64Url: payload.challengeB64Url,
        });
        if (res && res.ok && res.credential) {
          postToPage({ __ffPasskeyRes: true, reqId, ok: true, credential: res.credential });
        } else {
          postToPage({ __ffPasskeyRes: true, reqId, fallback: true });
        }
      }
    } catch {
      postToPage({ __ffPasskeyRes: true, reqId, fallback: true });
    }
  });
})();
