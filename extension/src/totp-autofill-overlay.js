// Falsefloor automatic 2FA prompt detector & floating top-right code card.
// Injected by background.js ONLY when the vault is unlocked AND the active tab matches
// a saved TOTP entry. Runs UI inside a closed Shadow DOM; raw 2FA secrets never enter the page.

(function () {
  if (window.__ffTotpWatcherActive) {
    if (typeof window.__ffTotpWatcherRecheck === 'function') {
      window.__ffTotpWatcherRecheck();
    }
    return;
  }
  window.__ffTotpWatcherActive = true;

  const HOST_ID = 'falsefloor-totp-prompt-host';
  const extApi = typeof browser !== 'undefined' ? browser : chrome;

  const STRONG_OTP_RE =
    /\b(2fa|mfa|totp|otp|two[- ]?factor|multi[- ]?factor|auth(?:entication|enticator)?\s*code|verification\s*code|security\s*code|passcode|6[- ]?digit|8[- ]?digit|one[- ]?time\s*(?:code|password)|doğrulama\s*kodu)\b/i;
  const EXCLUDE_OWN_RE =
    /\b(email|e-mail|username|search|query|cvc|cvv|card\s*number|zip|postal|captcha|phone\s*number|recovery|backup\s*code)\b/i;
  const EXCLUDE_CONTEXT_RE = /\b(credit\s*card|debit\s*card|billing|shipping|cvv|cvc)\b/i;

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
    return (
      r.width >= 16 &&
      r.height >= 16 &&
      r.bottom > 0 &&
      r.right > 0 &&
      r.top < window.innerHeight &&
      r.left < window.innerWidth
    );
  }

  function isCandidateInput(el) {
    if (!el || el.tagName !== 'INPUT') return false;
    const t = (el.type || 'text').toLowerCase();
    if (!['text', 'tel', 'number', 'password', ''].includes(t)) return false;
    const role = (el.getAttribute('role') || '').toLowerCase();
    if (role === 'searchbox') return false;
    return isVisible(el);
  }

  function getOwnHint(el) {
    const parts = [
      el.name || '',
      el.id || '',
      el.placeholder || '',
      el.getAttribute('aria-label') || '',
      el.autocomplete || '',
    ];
    if (el.id) {
      try {
        const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lbl?.textContent) parts.push(lbl.textContent);
      } catch {
        // Ignore invalid selector
      }
    }
    const wrapLabel = el.closest('label');
    if (wrapLabel?.textContent) parts.push(wrapLabel.textContent);

    const descId = el.getAttribute('aria-describedby');
    if (descId) {
      for (const id of descId.split(/\s+/)) {
        const node = document.getElementById(id);
        if (node?.textContent) parts.push(node.textContent);
      }
    }
    return parts.join(' ').replace(/\s+/g, ' ').trim();
  }

  function getContextText(el) {
    const scope =
      el.closest('[role="dialog"], [aria-modal="true"], dialog, form') ||
      el.parentElement?.parentElement ||
      el.parentElement;
    if (!scope) return '';
    const pieces = [];
    const heads = scope.querySelectorAll('h1, h2, h3, h4, [role="heading"], legend, label, p');
    for (const h of heads) {
      const txt = (h.textContent || '').trim();
      if (txt && txt.length <= 140) pieces.push(txt);
      if (pieces.length >= 8) break;
    }
    return pieces.join(' ').slice(0, 500);
  }

  function findSplitOtpGroup(candidates) {
    const singles = candidates.filter((el) => {
      if (el.type === 'password') return false;
      const ml = el.maxLength;
      const r = el.getBoundingClientRect();
      return ml === 1 || (r.width <= 68 && r.height <= 68 && (el.inputMode === 'numeric' || el.autocomplete === 'one-time-code'));
    });
    if (singles.length < 6) return null;

    // Group adjacent single-character boxes by shared container (up to 3 ancestor hops)
    const visited = new Set();
    for (const first of singles) {
      if (visited.has(first)) continue;
      let ancestor = first.parentElement;
      for (let depth = 0; depth < 3 && ancestor; depth++, ancestor = ancestor.parentElement) {
        const group = singles.filter((el) => ancestor.contains(el));
        if (group.length === 6 || group.length === 8) {
          group.forEach((g) => visited.add(g));
          const ctx = getContextText(group[0]);
          if (EXCLUDE_CONTEXT_RE.test(ctx)) break;
          return { kind: 'multi', inputs: group, anchor: group[0] };
        }
      }
    }
    return null;
  }

  function detectOtpTarget() {
    const candidates = Array.from(document.querySelectorAll('input')).filter(isCandidateInput);
    if (candidates.length === 0) return null;

    // 1. Multi-box (6 or 8 single-char inputs)
    const split = findSplitOtpGroup(candidates);
    if (split) return split;

    // 2. Explicit autocomplete="one-time-code"
    const acMatch = candidates.find((el) => (el.autocomplete || '').toLowerCase() === 'one-time-code');
    if (acMatch) {
      return { kind: 'single', inputs: [acMatch], anchor: acMatch };
    }

    // 3. Single input with strong 2FA/OTP hints (e.g. Discord "6-digit authentication code")
    for (const el of candidates) {
      const own = getOwnHint(el);
      if (EXCLUDE_OWN_RE.test(own)) continue;

      if (STRONG_OTP_RE.test(own)) {
        return { kind: 'single', inputs: [el], anchor: el };
      }

      if (el.type === 'password') continue;

      const ctx = getContextText(el);
      if (STRONG_OTP_RE.test(ctx) && !EXCLUDE_CONTEXT_RE.test(ctx)) {
        const numericish =
          el.maxLength === 6 ||
          el.maxLength === 8 ||
          el.inputMode === 'numeric' ||
          /\bcode\b/i.test(own) ||
          (el.pattern && /\[0-9\]|\\d/.test(el.pattern));
        const scope = el.closest('[role="dialog"], [aria-modal="true"], dialog, form');
        const hasOtherPassword = scope
          ? Array.from(scope.querySelectorAll('input[type="password"]')).some((p) => p !== el && isVisible(p))
          : false;
        if ((numericish || !hasOtherPassword) && !hasOtherPassword) {
          return { kind: 'single', inputs: [el], anchor: el };
        }
      }
    }

    return null;
  }

  function setNativeInputValue(el, value) {
    const proto = Object.getPrototypeOf(el);
    const desc =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (desc && desc.set) {
      desc.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }));
  }

  function fillOtpTarget(target, rawCode) {
    const digits = String(rawCode || '').replace(/\s+/g, '');
    if (!target || !digits) return false;

    if (target.kind === 'multi') {
      const boxes = target.inputs.filter((el) => isVisible(el));
      if (boxes.length === 0) return false;
      boxes[0].focus();
      for (let i = 0; i < boxes.length && i < digits.length; i++) {
        boxes[i].focus();
        setNativeInputValue(boxes[i], digits[i]);
      }
      boxes[Math.min(boxes.length - 1, digits.length - 1)].focus();
      return true;
    }

    const input = target.inputs[0];
    if (!isVisible(input)) return false;
    input.focus();
    setNativeInputValue(input, digits);
    return true;
  }

  // --- Floating card UI inside closed Shadow DOM ---
  let hostEl = null;
  let tickTimer = null;
  let activeTarget = null;
  let activeEntries = [];
  let selectedIdx = 0;
  let cardControls = null;
  const dismissedAnchors = new WeakSet();

  function removeCard() {
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
    if (hostEl) {
      hostEl.remove();
      hostEl = null;
    }
    cardControls = null;
    activeTarget = null;
  }

  function showCard(target, entries, msg) {
    removeCard();
    if (!entries || entries.length === 0) return;

    activeTarget = target;
    activeEntries = entries;
    selectedIdx = 0;

    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();

    hostEl = document.createElement('div');
    hostEl.id = HOST_ID;
    const shadow = hostEl.attachShadow({ mode: 'closed' });

    const cssText = `
      :host { all: initial !important; display: block !important; position: fixed !important; top: 16px !important; right: 16px !important; z-index: 2147483647 !important; pointer-events: auto !important; opacity: 1 !important; }
      * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif; }
      @keyframes ff-in {
        from { opacity: 0.92; transform: translateY(-6px); }
        to { opacity: 1; transform: none; }
      }
      .card {
        width: 296px;
        background: #131317;
        border: 1px solid rgba(209, 176, 116, 0.34);
        border-radius: 14px;
        padding: 14px;
        color: #ececf0;
        box-shadow: 0 20px 48px rgba(0, 0, 0, 0.62), 0 0 0 1px rgba(255, 255, 255, 0.04) inset;
        display: flex;
        flex-direction: column;
        gap: 11px;
        animation: ff-in 0.16s cubic-bezier(0.2, 0.8, 0.2, 1) forwards;
      }
      .head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 7px;
      }
      .emblem {
        width: 22px;
        height: 22px;
        border-radius: 6px;
        background: rgba(209, 176, 116, 0.14);
        border: 1px solid rgba(209, 176, 116, 0.34);
        color: #d1b074;
        display: grid;
        place-items: center;
      }
      .emblem svg { width: 13px; height: 13px; }
      .brand-name {
        font-size: 12px;
        font-weight: 700;
        letter-spacing: -0.01em;
        color: #ececf0;
      }
      .badge {
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        color: #d1b074;
        background: rgba(209, 176, 116, 0.12);
        border: 1px solid rgba(209, 176, 116, 0.3);
        border-radius: 5px;
        padding: 2px 6px;
      }
      .close-btn {
        width: 24px;
        height: 24px;
        border: none;
        border-radius: 7px;
        background: transparent;
        color: #8c8c98;
        font-size: 13px;
        cursor: pointer;
        display: grid;
        place-items: center;
        transition: background 0.12s, color 0.12s;
      }
      .close-btn:hover { background: #23232b; color: #ececf0; }
      .meta-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }
      .meta { min-width: 0; flex: 1; }
      .issuer {
        font-size: 14px;
        font-weight: 650;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .account {
        font-size: 11.5px;
        color: #8c8c98;
        margin-top: 1px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .switcher {
        display: flex;
        align-items: center;
        gap: 3px;
        flex-shrink: 0;
      }
      .sw-btn {
        width: 22px;
        height: 22px;
        border-radius: 6px;
        border: 1px solid rgba(255, 255, 255, 0.12);
        background: #1a1a20;
        color: #ececf0;
        font-size: 11px;
        cursor: pointer;
      }
      .sw-btn:hover { background: #23232b; }
      .sw-count { font-size: 10.5px; color: #8c8c98; font-variant-numeric: tabular-nums; padding: 0 2px; }
      .code-box {
        background: #0c0c0f;
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 10px;
        padding: 10px 12px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
      }
      .code-val {
        font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
        font-size: 25px;
        font-weight: 750;
        letter-spacing: 0.09em;
        color: #d1b074;
        font-variant-numeric: tabular-nums;
      }
      .code-val.warn { color: #e0a23a; }
      .code-val.urgent { color: #ef5350; }
      .ring-wrap {
        position: relative;
        width: 34px;
        height: 34px;
        display: grid;
        place-items: center;
        flex-shrink: 0;
      }
      .ring-wrap svg { width: 34px; height: 34px; transform: rotate(-90deg); }
      .r-bg { fill: none; stroke: #23232b; stroke-width: 3; }
      .r-fg { fill: none; stroke: #d1b074; stroke-width: 3; stroke-linecap: round; transition: stroke-dashoffset 0.35s linear, stroke 0.2s; }
      .r-fg.warn { stroke: #e0a23a; }
      .r-fg.urgent { stroke: #ef5350; }
      .r-sec { position: absolute; font-size: 10px; font-weight: 700; color: #ececf0; font-variant-numeric: tabular-nums; }
      .actions {
        display: grid;
        grid-template-columns: 1.25fr 1fr;
        gap: 7px;
      }
      .btn {
        height: 34px;
        border-radius: 9px;
        border: 1px solid transparent;
        font: inherit;
        font-size: 12.5px;
        font-weight: 650;
        cursor: pointer;
        transition: background 0.14s, transform 0.08s;
      }
      .btn:active { transform: scale(0.985); }
      .btn-primary { background: #d1b074; color: #17130a; }
      .btn-primary:hover { background: #dcc08a; }
      .btn-ghost { background: #1a1a20; color: #ececf0; border-color: rgba(255, 255, 255, 0.12); }
      .btn-ghost:hover { background: #23232b; }
      .hidden { display: none !important; }
    `;

    // Constructable Stylesheets bypass strict webpage CSP (style-src 'self') without web_accessible_resources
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
    const fallbackStyle = usedAdopted ? null : Object.assign(document.createElement('style'), { textContent: cssText });

    const card = document.createElement('div');
    card.className = 'card';

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const head = document.createElement('div');
    head.className = 'head';

    const brand = document.createElement('div');
    brand.className = 'brand';
    const emblem = document.createElement('div');
    emblem.className = 'emblem';
    const embSvg = document.createElementNS(SVG_NS, 'svg');
    embSvg.setAttribute('viewBox', '0 0 24 24');
    embSvg.setAttribute('fill', 'none');
    embSvg.setAttribute('stroke', 'currentColor');
    embSvg.setAttribute('stroke-width', '2');
    embSvg.setAttribute('stroke-linecap', 'round');
    embSvg.setAttribute('stroke-linejoin', 'round');
    const p1 = document.createElementNS(SVG_NS, 'path');
    p1.setAttribute('d', 'M12 3.5L20.5 8L12 12.5L3.5 8Z');
    const p2 = document.createElementNS(SVG_NS, 'path');
    p2.setAttribute('d', 'M3.5 13L12 17.5L20.5 13');
    const p3 = document.createElementNS(SVG_NS, 'path');
    p3.setAttribute('d', 'M6.5 17.8L12 20.7L17.5 17.8');
    embSvg.append(p1, p2, p3);
    emblem.appendChild(embSvg);

    const brandName = document.createElement('span');
    brandName.className = 'brand-name';
    brandName.textContent = 'Falsefloor';
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = '2FA';
    brand.append(emblem, brandName, badge);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'close-btn';
    closeBtn.title = msg('Dismiss');
    closeBtn.textContent = '✕';
    closeBtn.addEventListener('click', () => {
      if (activeTarget?.anchor) dismissedAnchors.add(activeTarget.anchor);
      removeCard();
    });
    head.append(brand, closeBtn);

    const metaRow = document.createElement('div');
    metaRow.className = 'meta-row';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const issuerEl = document.createElement('div');
    issuerEl.className = 'issuer';
    const accountEl = document.createElement('div');
    accountEl.className = 'account';
    meta.append(issuerEl, accountEl);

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

    const codeBox = document.createElement('div');
    codeBox.className = 'code-box';
    const codeVal = document.createElement('div');
    codeVal.className = 'code-val';

    const CIRC = 2 * Math.PI * 13;
    const ringWrap = document.createElement('div');
    ringWrap.className = 'ring-wrap';
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 34 34');
    const cBg = document.createElementNS(SVG_NS, 'circle');
    cBg.setAttribute('class', 'r-bg');
    cBg.setAttribute('cx', '17');
    cBg.setAttribute('cy', '17');
    cBg.setAttribute('r', '13');
    const cFg = document.createElementNS(SVG_NS, 'circle');
    cFg.setAttribute('class', 'r-fg');
    cFg.setAttribute('cx', '17');
    cFg.setAttribute('cy', '17');
    cFg.setAttribute('r', '13');
    cFg.style.strokeDasharray = String(CIRC);
    svg.append(cBg, cFg);
    const secEl = document.createElement('span');
    secEl.className = 'r-sec';
    ringWrap.append(svg, secEl);
    codeBox.append(codeVal, ringWrap);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'btn btn-primary';
    fillBtn.textContent = msg('Fill code');
    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-ghost';
    copyBtn.textContent = msg('Copy');
    actions.append(fillBtn, copyBtn);

    card.append(head, metaRow, codeBox, actions);
    if (fallbackStyle) shadow.appendChild(fallbackStyle);
    shadow.appendChild(card);
    document.documentElement.appendChild(hostEl);

    const renderSelected = () => {
      const cur = activeEntries[selectedIdx] || activeEntries[0];
      if (!cur) return;
      issuerEl.textContent = cur.issuer || '2FA';
      accountEl.textContent = cur.account || '';
      accountEl.classList.toggle('hidden', !cur.account);
      switcher.classList.toggle('hidden', activeEntries.length <= 1);
      swCount.textContent = `${selectedIdx + 1}/${activeEntries.length}`;
      const t = cur.totp;
      if (t) {
        codeVal.textContent = t.formatted;
        secEl.textContent = String(t.remaining);
        cFg.style.strokeDashoffset = String(CIRC * (1 - t.progress));
        const isWarn = t.remaining <= 7 && t.remaining > 4;
        const isUrgent = t.remaining <= 4;
        codeVal.classList.toggle('warn', isWarn);
        codeVal.classList.toggle('urgent', isUrgent);
        cFg.classList.toggle('warn', isWarn);
        cFg.classList.toggle('urgent', isUrgent);
      }
    };

    prevBtn.addEventListener('click', () => {
      selectedIdx = (selectedIdx - 1 + activeEntries.length) % activeEntries.length;
      renderSelected();
    });
    nextBtn.addEventListener('click', () => {
      selectedIdx = (selectedIdx + 1) % activeEntries.length;
      renderSelected();
    });

    fillBtn.addEventListener('click', () => {
      const cur = activeEntries[selectedIdx];
      if (!cur?.totp?.code) return;
      const ok = fillOtpTarget(activeTarget, cur.totp.code);
      fillBtn.textContent = ok ? msg('✓ Filled') : msg('Not found');
      setTimeout(() => {
        if (fillBtn.isConnected) fillBtn.textContent = msg('Fill code');
      }, 1400);
    });

    copyBtn.addEventListener('click', async () => {
      const cur = activeEntries[selectedIdx];
      if (!cur?.totp?.code) return;
      try {
        await navigator.clipboard.writeText(cur.totp.code);
        copyBtn.textContent = msg('✓ Copied');
      } catch {
        copyBtn.textContent = msg('Failed');
      }
      setTimeout(() => {
        if (copyBtn.isConnected) copyBtn.textContent = msg('Copy');
      }, 1400);
    });

    cardControls = { renderSelected };
    renderSelected();

    tickTimer = setInterval(async () => {
      // Auto-dismiss if the 2FA input vanished from DOM (e.g. user submitted & logged in)
      if (!activeTarget || !activeTarget.inputs.some((el) => isVisible(el))) {
        removeCard();
        return;
      }
      const cur = activeEntries[selectedIdx];
      if (!cur) return;
      try {
        const res = await sendMsg({ type: 'GET_TOTP_CODE', id: cur.id });
        if (!res || !res.ok || !res.totp) {
          // Vault locked or entry deleted -> immediately remove floating card
          removeCard();
          return;
        }
        cur.totp = res.totp;
        cardControls?.renderSelected();
      } catch {
        removeCard();
      }
    }, 500);
  }

  let checkTimer = null;
  let checking = false;

  async function scanPageForOtp() {
    if (checking) return;
    checking = true;
    try {
      const target = detectOtpTarget();
      if (!target) {
        if (hostEl) removeCard();
        return;
      }
      if (dismissedAnchors.has(target.anchor)) return;

      // Already showing card for this exact OTP prompt
      if (hostEl && activeTarget && activeTarget.anchor === target.anchor) {
        activeTarget = target;
        return;
      }

      const res = await sendMsg({ type: 'GET_MATCHING_TOTP_FOR_TAB' });
      if (!res || !res.ok || !Array.isArray(res.entries) || res.entries.length === 0) {
        if (hostEl) removeCard();
        return;
      }
      const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
      showCard(target, res.entries, msg);
    } catch {
      // Vault locked or extension reloaded
      if (hostEl) removeCard();
    } finally {
      checking = false;
    }
  }

  function scheduleCheck(delay = 180) {
    if (checkTimer) clearTimeout(checkTimer);
    checkTimer = setTimeout(scanPageForOtp, delay);
  }

  window.__ffTotpWatcherRecheck = () => scheduleCheck(80);

  const observer = new MutationObserver(() => scheduleCheck(220));
  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['style', 'class', 'hidden', 'aria-hidden'],
    });
  }
  document.addEventListener('focusin', () => scheduleCheck(100), true);
  window.addEventListener('pagehide', () => {
    observer.disconnect();
    removeCard();
  });

  // Initial scan on injection
  scheduleCheck(80);
})();
