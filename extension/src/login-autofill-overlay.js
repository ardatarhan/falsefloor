// Falsefloor automatic login autofill & save/update prompt overlay.
// Injected by background.js ONLY when the vault is unlocked.
// Runs UI inside a closed Shadow DOM with Constructable Stylesheets (strict-CSP safe).
// Passwords are NEVER sent to the page until the user explicitly clicks "Fill".

(function () {
  if (window.__ffLoginWatcherActive) {
    if (typeof window.__ffLoginWatcherRecheck === 'function') {
      window.__ffLoginWatcherRecheck();
    }
    return;
  }
  window.__ffLoginWatcherActive = true;

  const HOST_ID = 'falsefloor-login-prompt-host';
  const extApi = typeof browser !== 'undefined' ? browser : chrome;

  const SEARCH_RE = /\b(search|query|ara|arama|filter)\b/i;
  const OTP_RE = /\b(2fa|mfa|totp|otp|one[- ]?time|verification\s*code|auth(?:entication)?\s*code|6[- ]?digit)\b/i;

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

  function isVisible(el) {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width >= 24 && r.height >= 16 && r.bottom > 0 && r.right > 0;
  }

  function inputHint(el) {
    return `${el.name || ''} ${el.id || ''} ${el.autocomplete || ''} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase();
  }

  function findLoginFields() {
    const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);
    const passInputs = inputs.filter((el) => {
      if ((el.type || '').toLowerCase() !== 'password') return false;
      const hint = inputHint(el);
      if (OTP_RE.test(hint)) return false;
      return true;
    });
    if (passInputs.length === 0) return null;

    // Prefer the first visible password input (or current-password)
    const passInput =
      passInputs.find((el) => (el.autocomplete || '').toLowerCase() === 'current-password') || passInputs[0];

    const scope = passInput.form || passInput.closest('form, [role="dialog"], main, section') || document;
    const scopedInputs = Array.from(scope.querySelectorAll('input')).filter(isVisible);
    const passIdx = scopedInputs.indexOf(passInput);

    const userCandidates = scopedInputs.filter((el) => {
      if (el === passInput) return false;
      const t = (el.type || 'text').toLowerCase();
      if (!['text', 'email', 'tel', ''].includes(t)) return false;
      const role = (el.getAttribute('role') || '').toLowerCase();
      const hint = inputHint(el);
      if (role === 'searchbox' || SEARCH_RE.test(hint) || OTP_RE.test(hint)) return false;
      return true;
    });

    const before = userCandidates.filter((el) => scopedInputs.indexOf(el) < passIdx);
    const userInput = before.length > 0 ? before[before.length - 1] : userCandidates[0] || null;
    const isSignupForm = passInputs.length >= 2 && passInputs.some((p) => p.form === passInput.form);

    return { userInput, passInput, form: passInput.form || scope, isSignupForm };
  }

  function setNativeValue(el, val) {
    const proto = Object.getPrototypeOf(el);
    const desc =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (desc && desc.set) {
      desc.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  // --- Floating UI (closed Shadow DOM + Constructable Stylesheets) ---
  let hostEl = null;
  let currentMode = null; // 'autofill' | 'save'
  let activePassInput = null;
  const dismissedAutofillInputs = new WeakSet();

  function removeCard() {
    if (hostEl) {
      hostEl.remove();
      hostEl = null;
    }
    currentMode = null;
  }

  function createCardShell(msg, badgeText, onClose) {
    removeCard();
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();

    hostEl = document.createElement('div');
    hostEl.id = HOST_ID;
    const shadow = hostEl.attachShadow({ mode: 'closed' });

    const cssText = `
      :host { all: initial !important; display: block !important; position: fixed !important; top: 16px !important; right: 16px !important; z-index: 2147483646 !important; pointer-events: auto !important; opacity: 1 !important; }
      * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif; }
      @keyframes ff-lg-in {
        from { opacity: 0.92; transform: translateY(-6px); }
        to { opacity: 1; transform: none; }
      }
      .card {
        width: 308px;
        background: #131317;
        border: 1px solid rgba(209, 176, 116, 0.36);
        border-radius: 14px;
        padding: 14px;
        color: #ececf0;
        box-shadow: 0 22px 52px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.04) inset;
        display: flex;
        flex-direction: column;
        gap: 10px;
        animation: ff-lg-in 0.16s cubic-bezier(0.2, 0.8, 0.2, 1) forwards;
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
      .sub { font-size: 11.5px; color: #8c8c98; margin-top: 1px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .box {
        background: #0c0c0f; border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 10px; padding: 10px 12px;
        display: flex; flex-direction: column; gap: 6px;
      }
      .field-lbl { font-size: 10.5px; color: #8c8c98; }
      .field-inp {
        width: 100%; background: #131317; border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 7px; color: #ececf0; padding: 6px 9px; font: inherit; font-size: 12.5px; outline: none;
      }
      .field-inp:focus { border-color: #d1b074; }
      .pw-dots {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 12.5px; color: #d1b074; letter-spacing: 0.12em;
      }
      .meta-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
      .meta { min-width: 0; flex: 1; }
      .switcher { display: flex; align-items: center; gap: 3px; flex-shrink: 0; }
      .sw-btn {
        width: 22px; height: 22px; border-radius: 6px;
        border: 1px solid rgba(255, 255, 255, 0.12); background: #1a1a20; color: #ececf0;
        font-size: 11px; cursor: pointer;
      }
      .sw-btn:hover { background: #23232b; }
      .sw-count { font-size: 10.5px; color: #8c8c98; font-variant-numeric: tabular-nums; padding: 0 2px; }
      .actions { display: grid; grid-template-columns: 1.3fr 1fr; gap: 7px; }
      .btn {
        height: 34px; border-radius: 9px; border: 1px solid transparent;
        font: inherit; font-size: 12.5px; font-weight: 650; cursor: pointer;
      }
      .btn-primary { background: #d1b074; color: #17130a; }
      .btn-primary:hover { background: #dcc08a; }
      .btn-ghost { background: #1a1a20; color: #ececf0; border-color: rgba(255, 255, 255, 0.12); }
      .btn-ghost:hover { background: #23232b; }
      .hidden { display: none !important; }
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
    badge.textContent = msg(badgeText);
    brand.append(emblem, bName, badge);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'close-btn';
    closeBtn.textContent = '✕';
    closeBtn.title = msg('Dismiss');
    closeBtn.addEventListener('click', onClose);
    head.append(brand, closeBtn);

    card.appendChild(head);
    shadow.appendChild(card);
    document.documentElement.appendChild(hostEl);
    return card;
  }

  async function showSavePrompt(pending) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'save';
    const isUpdate = pending.mode === 'update';
    const card = createCardShell(msg, isUpdate ? 'Update' : 'Save', async () => {
      await sendMsg({ type: 'DISMISS_PENDING_LOGIN' }).catch(() => {});
      removeCard();
    });

    const titleWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'title';
    title.textContent = isUpdate ? msg('Update saved password?') : msg('Save password in Falsefloor?');
    const sub = document.createElement('div');
    sub.className = 'sub';
    sub.textContent = pending.host || window.location.hostname;
    titleWrap.append(title, sub);

    const box = document.createElement('div');
    box.className = 'box';
    const uLbl = document.createElement('div');
    uLbl.className = 'field-lbl';
    uLbl.textContent = msg('Username / Email');
    const uInp = document.createElement('input');
    uInp.type = 'text';
    uInp.className = 'field-inp';
    uInp.value = pending.username || '';
    uInp.placeholder = msg('Optional username');

    const pLbl = document.createElement('div');
    pLbl.className = 'field-lbl';
    pLbl.textContent = msg('Password');
    const pDots = document.createElement('div');
    pDots.className = 'pw-dots';
    pDots.textContent = '•'.repeat(Math.max(8, Math.min(18, Number(pending.passwordLength) || 10)));
    box.append(uLbl, uInp, pLbl, pDots);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'btn btn-primary';
    saveBtn.textContent = isUpdate ? msg('Update password') : msg('Save password');
    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      saveBtn.textContent = msg('Saving...');
      try {
        const res = await sendMsg({
          type: 'CONFIRM_PENDING_LOGIN',
          username: uInp.value.trim(),
        });
        if (res && res.ok) {
          saveBtn.textContent = isUpdate ? msg('✓ Updated') : msg('✓ Saved');
          setTimeout(removeCard, 850);
          return;
        }
      } catch {
        // Ignore
      }
      saveBtn.disabled = false;
      saveBtn.textContent = isUpdate ? msg('Update password') : msg('Save password');
    });

    const skipBtn = document.createElement('button');
    skipBtn.type = 'button';
    skipBtn.className = 'btn btn-ghost';
    skipBtn.textContent = msg('Not now');
    skipBtn.addEventListener('click', async () => {
      await sendMsg({ type: 'DISMISS_PENDING_LOGIN' }).catch(() => {});
      removeCard();
    });
    actions.append(saveBtn, skipBtn);

    card.append(titleWrap, box, actions);
  }

  async function showAutofillPrompt(fields, entries) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'autofill';
    activePassInput = fields.passInput;
    let idx = 0;

    const card = createCardShell(msg, 'Login', () => {
      if (activePassInput) dismissedAutofillInputs.add(activePassInput);
      removeCard();
    });

    const metaRow = document.createElement('div');
    metaRow.className = 'meta-row';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const titleEl = document.createElement('div');
    titleEl.className = 'title';
    const userEl = document.createElement('div');
    userEl.className = 'sub';
    meta.append(titleEl, userEl);

    const switcher = document.createElement('div');
    switcher.className = 'switcher';
    const prevBtn = document.createElement('button');
    prevBtn.type = 'button';
    prevBtn.className = 'sw-btn';
    prevBtn.textContent = '‹';
    prevBtn.title = msg('Previous account');
    const swCount = document.createElement('span');
    swCount.className = 'sw-count';
    const nextBtn = document.createElement('button');
    nextBtn.type = 'button';
    nextBtn.className = 'sw-btn';
    nextBtn.textContent = '›';
    nextBtn.title = msg('Next account');
    switcher.append(prevBtn, swCount, nextBtn);
    metaRow.append(meta, switcher);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'btn btn-primary';
    fillBtn.textContent = msg('Fill login');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost';
    closeBtn.textContent = msg('Dismiss');
    closeBtn.addEventListener('click', () => {
      if (activePassInput) dismissedAutofillInputs.add(activePassInput);
      removeCard();
    });
    actions.append(fillBtn, closeBtn);

    card.append(metaRow, actions);

    const render = () => {
      const cur = entries[idx] || entries[0];
      if (!cur) return;
      titleEl.textContent = cur.title || window.location.hostname;
      userEl.textContent = cur.username || msg('Saved account');
      switcher.classList.toggle('hidden', entries.length <= 1);
      swCount.textContent = `${idx + 1}/${entries.length}`;
    };
    render();

    prevBtn.addEventListener('click', () => {
      idx = (idx - 1 + entries.length) % entries.length;
      render();
    });
    nextBtn.addEventListener('click', () => {
      idx = (idx + 1) % entries.length;
      render();
    });

    fillBtn.addEventListener('click', async () => {
      const cur = entries[idx];
      if (!cur) return;
      fillBtn.disabled = true;
      try {
        const res = await sendMsg({ type: 'GET_LOGIN_SECRET_FOR_TAB', id: cur.id });
        if (res && res.ok) {
          const latestFields = findLoginFields() || fields;
          if (latestFields.userInput && res.username) {
            latestFields.userInput.focus();
            setNativeValue(latestFields.userInput, res.username);
          }
          if (latestFields.passInput && res.password) {
            latestFields.passInput.focus();
            setNativeValue(latestFields.passInput, res.password);
          }
          // Remember we just autofilled this credential so submitting it won't re-prompt Save
          lastAutofilledSignature = `${res.username || ''}|${res.password || ''}`;
          fillBtn.textContent = msg('✓ Filled');
          setTimeout(() => {
            if (activePassInput) dismissedAutofillInputs.add(activePassInput);
            removeCard();
          }, 700);
          return;
        }
      } catch {
        // Ignore
      }
      fillBtn.disabled = false;
    });
  }

  // --- Capture credentials on submit / SPA login ---
  let lastTypedUsername = '';
  let lastTypedPassword = '';
  let lastAutofilledSignature = '';
  let lastStagedSignature = '';

  function captureCurrentFields() {
    const fields = findLoginFields();
    if (!fields) return null;
    const u = fields.userInput ? String(fields.userInput.value || '').trim() : lastTypedUsername;
    const p = String(fields.passInput.value || '');
    if (u) lastTypedUsername = u;
    if (p) lastTypedPassword = p;
    return { username: u, password: p };
  }

  async function stageCapturedLogin(username, password) {
    const u = String(username || '').trim();
    const p = String(password || '');
    if (!p || p.length < 1) return;
    const sig = `${u}|${p}`;
    if (sig === lastAutofilledSignature || sig === lastStagedSignature) return;
    lastStagedSignature = sig;

    try {
      const res = await sendMsg({
        type: 'STAGE_PENDING_LOGIN',
        username: u,
        password: p,
        title: document.title || window.location.hostname,
      });
      if (res && res.ok && res.pending) {
        await showSavePrompt(res.pending);
      }
    } catch {
      // Ignore if vault locked
    }
  }

  // Track user typing inside login inputs (critical for SPAs like Discord that unmount the form before navigation)
  document.addEventListener(
    'input',
    (e) => {
      const t = e.target;
      if (!t || t.tagName !== 'INPUT') return;
      const type = (t.type || 'text').toLowerCase();
      if (type === 'password') {
        lastTypedPassword = t.value || '';
        const fields = findLoginFields();
        if (fields?.userInput?.value) lastTypedUsername = fields.userInput.value.trim();
      } else if (['text', 'email', 'tel', ''].includes(type)) {
        const hint = inputHint(t);
        if (!SEARCH_RE.test(hint) && !OTP_RE.test(hint)) {
          const fields = findLoginFields();
          if (fields && fields.userInput === t) {
            lastTypedUsername = (t.value || '').trim();
          }
        }
      }
    },
    true
  );

  // 1. Standard form submit
  document.addEventListener(
    'submit',
    () => {
      const cap = captureCurrentFields();
      const u = cap?.username || lastTypedUsername;
      const p = cap?.password || lastTypedPassword;
      if (p) stageCapturedLogin(u, p);
    },
    true
  );

  // 2. Pressing Enter inside password field (SPA logins)
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key !== 'Enter') return;
      const t = e.target;
      if (t && t.tagName === 'INPUT' && (t.type || '').toLowerCase() === 'password') {
        const cap = captureCurrentFields();
        const u = cap?.username || lastTypedUsername;
        const p = cap?.password || lastTypedPassword;
        if (p) stageCapturedLogin(u, p);
      }
    },
    true
  );

  // 3. Clicking a login/submit button while a password was typed (React/Discord button click)
  document.addEventListener(
    'click',
    (e) => {
      const btn = e.target?.closest?.('button, input[type="submit"], [role="button"]');
      if (!btn || (hostEl && hostEl.contains(btn))) return;
      const fields = findLoginFields();
      if (!fields) return;
      const p = String(fields.passInput.value || lastTypedPassword || '');
      if (!p) return;
      const btnText = `${btn.textContent || ''} ${btn.value || ''} ${btn.getAttribute('aria-label') || ''}`.toLowerCase();
      const isSubmitBtn =
        btn.type === 'submit' ||
        /\b(log\s*in|sign\s*in|continue|next|submit|enter|giriş|devam)\b/i.test(btnText);
      if (isSubmitBtn) {
        const u = (fields.userInput?.value || lastTypedUsername || '').trim();
        stageCapturedLogin(u, p);
      }
    },
    true
  );

  let checkTimer = null;
  let checking = false;

  async function checkPageState() {
    if (checking) return;
    checking = true;
    try {
      // 1. Check if background has a pending Save/Update prompt from a just-submitted login
      if (currentMode !== 'save') {
        const pendRes = await sendMsg({ type: 'GET_PENDING_LOGIN_FOR_TAB' });
        if (pendRes && pendRes.ok && pendRes.pending) {
          await showSavePrompt(pendRes.pending);
          return;
        }
      }

      // If currently showing save prompt, keep it visible until user clicks Save/Not now
      if (currentMode === 'save') return;

      // 2. Otherwise check if a visible login form exists and we have matching saved logins
      const fields = findLoginFields();
      if (!fields) {
        if (currentMode === 'autofill') removeCard();
        return;
      }
      if (fields.isSignupForm || dismissedAutofillInputs.has(fields.passInput)) return;
      if (currentMode === 'autofill' && activePassInput === fields.passInput) return;

      const res = await sendMsg({ type: 'GET_MATCHING_LOGINS_FOR_TAB' });
      if (!res || !res.ok || !Array.isArray(res.entries) || res.entries.length === 0) {
        if (currentMode === 'autofill') removeCard();
        return;
      }
      await showAutofillPrompt(fields, res.entries);
    } catch {
      if (currentMode === 'autofill') removeCard();
    } finally {
      checking = false;
    }
  }

  function scheduleCheck(delay = 220) {
    if (checkTimer) clearTimeout(checkTimer);
    checkTimer = setTimeout(checkPageState, delay);
  }

  window.__ffLoginWatcherRecheck = () => scheduleCheck(100);

  const observer = new MutationObserver(() => scheduleCheck(260));
  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['style', 'class', 'hidden'],
    });
  }
  window.addEventListener('pagehide', () => {
    observer.disconnect();
  });

  scheduleCheck(120);
})();
