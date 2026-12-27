// On-screen draggable & resizable square QR scanner overlay for Falsefloor 2FA.
// Injected on-demand ONLY when the user clicks "Scan QR" — runs inside a closed Shadow DOM
// so webpage CSS cannot affect it and webpage JS cannot read the generated 2FA code.

(async function () {
  const HOST_ID = 'nullvault-qr-overlay-host';
  const existing = document.getElementById(HOST_ID);
  if (existing) {
    existing.remove();
  }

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

  const host = document.createElement('div');
  host.id = HOST_ID;
  host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:auto;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const cssText = `
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif; }
    .backdrop {
      position: fixed;
      inset: 0;
      background: rgba(5, 8, 13, 0.42);
      user-select: none;
    }
    .top-pill {
      position: fixed;
      top: 18px;
      left: 50%;
      transform: translateX(-50%);
      background: rgba(16, 20, 29, 0.94);
      border: 1px solid rgba(255, 255, 255, 0.14);
      color: #f3f6fa;
      padding: 8px 14px;
      border-radius: 999px;
      font-size: 12.5px;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 10px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
      backdrop-filter: blur(8px);
      z-index: 5;
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #e4c788;
      box-shadow: 0 0 8px rgba(201, 164, 92, 0.75);
    }
    .close-x {
      border: none;
      background: rgba(255, 255, 255, 0.08);
      color: #cbd5e1;
      border-radius: 999px;
      padding: 3px 9px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
    }
    .close-x:hover { background: rgba(239, 68, 68, 0.25); color: #fca5a5; }
    .qr-box {
      position: fixed;
      width: 240px;
      height: 240px;
      border-radius: 14px;
      background: transparent;
      box-shadow: 0 0 0 9999px rgba(5, 5, 7, 0.56);
      cursor: move;
      z-index: 3;
      transition: box-shadow 0.18s;
    }
    .qr-box.scanning {
      box-shadow: 0 0 0 9999px rgba(5, 5, 7, 0.56), 0 0 26px rgba(228, 199, 136, 0.6);
    }
    .corner {
      position: absolute;
      width: 26px;
      height: 26px;
      border-color: #e4c788;
      border-style: solid;
      border-width: 0;
      pointer-events: none;
    }
    .tl { top: -2px; left: -2px; border-top-width: 3.5px; border-left-width: 3.5px; border-top-left-radius: 10px; }
    .tr { top: -2px; right: -2px; border-top-width: 3.5px; border-right-width: 3.5px; border-top-right-radius: 10px; }
    .bl { bottom: -2px; left: -2px; border-bottom-width: 3.5px; border-left-width: 3.5px; border-bottom-left-radius: 10px; }
    .br { bottom: -2px; right: -2px; border-bottom-width: 3.5px; border-right-width: 3.5px; border-bottom-right-radius: 10px; }
    .resize-handle {
      position: absolute;
      right: -7px;
      bottom: -7px;
      width: 18px;
      height: 18px;
      border-radius: 50%;
      background: #e4c788;
      border: 2px solid #141008;
      cursor: nwse-resize;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.55);
    }
    @keyframes sweep {
      0%, 100% { top: 8%; opacity: 0.45; }
      50% { top: 90%; opacity: 0.95; }
    }
    .beam {
      position: absolute;
      left: 10px;
      right: 10px;
      height: 2px;
      border-radius: 99px;
      background: linear-gradient(90deg, transparent, #e4c788, transparent);
      box-shadow: 0 0 10px rgba(228, 199, 136, 0.75);
      animation: sweep 2s ease-in-out infinite;
      pointer-events: none;
    }
    .box-bar {
      position: absolute;
      left: 50%;
      top: calc(100% + 12px);
      transform: translateX(-50%);
      display: flex;
      align-items: center;
      gap: 6px;
      white-space: nowrap;
      background: rgba(17, 17, 21, 0.96);
      border: 1px solid rgba(255, 255, 255, 0.14);
      padding: 6px 8px;
      border-radius: 10px;
      box-shadow: 0 12px 28px rgba(0, 0, 0, 0.6);
    }
    .btn {
      border: none;
      border-radius: 7px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
    }
    .btn-primary {
      background: linear-gradient(180deg, #dfc07b, #b88e42);
      color: #141008;
    }
    .btn-primary:hover { background: linear-gradient(180deg, #ebd193, #c9a054); }
    .btn-ghost {
      background: #1a1a22;
      color: #f5f3ee;
      border: 1px solid rgba(255, 255, 255, 0.1);
    }
    .btn-ghost:hover { background: #262632; }
    .err-pill {
      position: fixed;
      bottom: 22px;
      left: 50%;
      transform: translateX(-50%);
      background: rgba(239, 68, 68, 0.92);
      color: #fff;
      padding: 8px 16px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.5);
      z-index: 6;
    }
    .hidden { display: none !important; }

    /* Live floating 2FA result card */
    .result-card {
      position: fixed;
      top: 22px;
      right: 22px;
      width: 300px;
      background: linear-gradient(180deg, #16161c, #0f0f13);
      border: 1px solid rgba(201, 164, 92, 0.42);
      border-radius: 16px;
      padding: 16px;
      color: #f5f3ee;
      box-shadow: 0 22px 50px rgba(0, 0, 0, 0.72);
      z-index: 10;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .res-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .res-badge {
      font-size: 10.5px;
      font-weight: 700;
      color: #e4c788;
      background: rgba(201, 164, 92, 0.14);
      border: 1px solid rgba(201, 164, 92, 0.34);
      padding: 3px 9px;
      border-radius: 999px;
    }
    .res-issuer { font-size: 16px; font-weight: 700; }
    .res-account { font-size: 11.5px; color: #8b8994; margin-top: -6px; }
    .code-box {
      background: #09090b;
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 12px;
      padding: 12px 14px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .code-val {
      font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
      font-size: 28px;
      font-weight: 800;
      letter-spacing: 0.08em;
      color: #e4c788;
      font-variant-numeric: tabular-nums;
    }
    .ring-wrap {
      position: relative;
      width: 40px;
      height: 40px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .ring-wrap svg { width: 40px; height: 40px; transform: rotate(-90deg); }
    .r-bg { fill: none; stroke: #22222c; stroke-width: 3.5; }
    .r-fg { fill: none; stroke: #e4c788; stroke-width: 3.5; stroke-linecap: round; transition: stroke-dashoffset 0.35s linear, stroke 0.2s; }
    .r-fg.warn { stroke: #f59e0b; }
    .r-fg.urgent { stroke: #ef4444; }
    .r-sec { position: absolute; font-size: 11px; font-weight: 700; font-variant-numeric: tabular-nums; }
    .res-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  `;

  const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
  const root = document.createElement('div');
  root.className = 'backdrop';

  const topPill = document.createElement('div');
  topPill.className = 'top-pill';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const pillMsg = document.createElement('span');
  pillMsg.textContent = msg('Drag the square over the QR code on screen');
  const closeTop = document.createElement('button');
  closeTop.type = 'button';
  closeTop.className = 'close-x';
  closeTop.textContent = msg('Esc • Close');
  topPill.append(dot, pillMsg, closeTop);

  const box = document.createElement('div');
  box.className = 'qr-box';
  const initSize = Math.min(240, Math.floor(Math.min(window.innerWidth, window.innerHeight) * 0.5));
  let boxW = initSize;
  let boxH = initSize;
  let boxX = Math.round((window.innerWidth - boxW) / 2);
  let boxY = Math.round((window.innerHeight - boxH) / 2);

  function applyBox() {
    box.style.left = `${boxX}px`;
    box.style.top = `${boxY}px`;
    box.style.width = `${boxW}px`;
    box.style.height = `${boxH}px`;
  }
  applyBox();

  for (const cls of ['tl', 'tr', 'bl', 'br']) {
    const c = document.createElement('span');
    c.className = `corner ${cls}`;
    box.appendChild(c);
  }
  const beam = document.createElement('div');
  beam.className = 'beam';
  const resizeHandle = document.createElement('div');
  resizeHandle.className = 'resize-handle';
  resizeHandle.title = msg('Resize square');

  const boxBar = document.createElement('div');
  boxBar.className = 'box-bar';
  const btnScan = document.createElement('button');
  btnScan.type = 'button';
  btnScan.className = 'btn btn-primary';
  btnScan.textContent = msg('Scan QR');
  const btnCancel = document.createElement('button');
  btnCancel.type = 'button';
  btnCancel.className = 'btn btn-ghost';
  btnCancel.textContent = msg('Cancel');
  boxBar.append(btnScan, btnCancel);

  box.append(beam, resizeHandle, boxBar);

  const errPill = document.createElement('div');
  errPill.className = 'err-pill hidden';

  root.append(topPill, box, errPill);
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
    const style = document.createElement('style');
    style.textContent = cssText;
    shadow.appendChild(style);
  }
  shadow.appendChild(root);
  document.documentElement.appendChild(host);

  let tickTimer = null;
  let isScanning = false;

  function cleanup() {
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
    window.removeEventListener('keydown', onKeyDown, true);
    host.remove();
  }

  function onKeyDown(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      cleanup();
    }
  }
  window.addEventListener('keydown', onKeyDown, true);
  closeTop.addEventListener('click', cleanup);
  btnCancel.addEventListener('click', cleanup);

  function showErr(text) {
    errPill.textContent = text;
    errPill.classList.remove('hidden');
    setTimeout(() => errPill.classList.add('hidden'), 3200);
  }

  // Dragging & corner resizing (keeps square 1:1 ratio!)
  let mode = null; // 'drag' | 'resize'
  let startX = 0;
  let startY = 0;
  let origX = 0;
  let origY = 0;
  let origW = 0;
  let moved = false;

  resizeHandle.addEventListener('pointerdown', (e) => {
    e.stopPropagation();
    mode = 'resize';
    moved = false;
    resizeHandle.setPointerCapture(e.pointerId);
    startX = e.clientX;
    startY = e.clientY;
    origW = boxW;
  });

  box.addEventListener('pointerdown', (e) => {
    if (e.target === resizeHandle || boxBar.contains(e.target)) return;
    mode = 'drag';
    moved = false;
    box.setPointerCapture(e.pointerId);
    startX = e.clientX;
    startY = e.clientY;
    origX = boxX;
    origY = boxY;
  });

  const onMove = (e) => {
    if (!mode) return;
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) moved = true;
    if (mode === 'drag') {
      boxX = Math.max(0, Math.min(window.innerWidth - boxW, origX + dx));
      boxY = Math.max(0, Math.min(window.innerHeight - boxH, origY + dy));
      applyBox();
    } else if (mode === 'resize') {
      const delta = Math.max(dx, dy);
      const maxSide = Math.min(520, window.innerWidth - boxX, window.innerHeight - boxY);
      const next = Math.max(110, Math.min(maxSide, origW + delta));
      boxW = next;
      boxH = next;
      applyBox();
    }
  };

  const onUp = () => {
    if (!mode) return;
    const shouldAutoScan = moved;
    mode = null;
    if (shouldAutoScan) {
      triggerScan();
    }
  };

  box.addEventListener('pointermove', onMove);
  box.addEventListener('pointerup', onUp);
  resizeHandle.addEventListener('pointermove', onMove);
  resizeHandle.addEventListener('pointerup', onUp);

  btnScan.addEventListener('click', (e) => {
    e.stopPropagation();
    triggerScan();
  });

  // In-page DOM fallback: renders intersecting <img> / <canvas> / <svg> elements onto a crisp canvas
  async function tryScanDomElementsInBox() {
    const bx1 = boxX;
    const by1 = boxY;
    const bx2 = boxX + boxW;
    const by2 = boxY + boxH;

    const candidates = Array.from(document.querySelectorAll('canvas, img, svg')).filter((el) => {
      const r = el.getBoundingClientRect();
      if (r.width < 40 || r.height < 40) return false;
      return r.right > bx1 && r.left < bx2 && r.bottom > by1 && r.top < by2;
    });

    for (const el of candidates) {
      try {
        const c = document.createElement('canvas');
        const size = 420;
        const pad = 32;
        c.width = size + pad * 2;
        c.height = size + pad * 2;
        const ctx = c.getContext('2d');
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, c.width, c.height);

        if (el.tagName === 'CANVAS' || el.tagName === 'IMG') {
          ctx.drawImage(el, pad, pad, size, size);
        } else if (el.tagName.toLowerCase() === 'svg') {
          const xml = new XMLSerializer().serializeToString(el);
          const svgUrl = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(xml)}`;
          await new Promise((resolve, reject) => {
            const img = new Image();
            img.onload = () => {
              ctx.drawImage(img, pad, pad, size, size);
              resolve();
            };
            img.onerror = reject;
            img.src = svgUrl;
          });
        }

        const dataUrl = c.toDataURL('image/jpeg', 0.92);
        const b64 = dataUrl.split(',')[1] || '';
        if (!b64) continue;
        const res = await sendMsg({ type: 'SCAN_QR_AND_ADD_TOTP', imageB64: b64 });
        if (res && res.ok) return res;
      } catch {
        // Cross-origin tainted canvas or non-QR element; continue to next candidate
      }
    }
    return null;
  }

  async function triggerScan() {
    if (isScanning) return;
    isScanning = true;
    box.classList.add('scanning');
    btnScan.textContent = msg('Scanning...');

    // Hide overlay for 2 frames so the screenshot captures the raw unobstructed QR code
    host.style.visibility = 'hidden';
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

    let res;
    try {
      res = await sendMsg({
        type: 'SCAN_SCREEN_QR_RECT',
        rect: { x: boxX, y: boxY, width: boxW, height: boxH },
        viewport: { width: window.innerWidth, height: window.innerHeight },
      });
      if (!res || !res.ok) {
        const domRes = await tryScanDomElementsInBox();
        if (domRes && domRes.ok) res = domRes;
      }
    } catch (err) {
      const domRes = await tryScanDomElementsInBox();
      res = domRes || { ok: false, error: err?.message || 'Scan error' };
    } finally {
      host.style.visibility = 'visible';
      box.classList.remove('scanning');
      btnScan.textContent = msg('Scan QR');
      isScanning = false;
    }

    if (!res || !res.ok) {
      showErr(res?.error
        ? msg(res.error, msg('Screen QR scan error.'))
        : msg('No 2FA QR code found inside the square. Align it directly over the QR code.'));
      return;
    }

    showLiveResultCard(res.item, res.totp);
  }

  function showLiveResultCard(item, initialTotp) {
    // Allow user to interact with the underlying page (to paste the 2FA code!)
    host.style.pointerEvents = 'none';
    root.remove();

    const card = document.createElement('div');
    card.className = 'result-card';
    card.style.pointerEvents = 'auto';

    const head = document.createElement('div');
    head.className = 'res-head';
    const badge = document.createElement('span');
    badge.className = 'res-badge';
    badge.textContent = msg('✓ Falsefloor 2FA Saved');
    const xBtn = document.createElement('button');
    xBtn.type = 'button';
    xBtn.className = 'close-x';
    xBtn.textContent = '✕';
    xBtn.title = msg('Close');
    xBtn.addEventListener('click', cleanup);
    head.append(badge, xBtn);

    const issuerEl = document.createElement('div');
    issuerEl.className = 'res-issuer';
    issuerEl.textContent = item.issuer || '2FA';
    const accEl = document.createElement('div');
    accEl.className = 'res-account';
    accEl.textContent = item.account || '';

    const codeBox = document.createElement('div');
    codeBox.className = 'code-box';
    const codeVal = document.createElement('div');
    codeVal.className = 'code-val';

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const CIRC = 2 * Math.PI * 16;
    const ringWrap = document.createElement('div');
    ringWrap.className = 'ring-wrap';
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 40 40');
    const cBg = document.createElementNS(SVG_NS, 'circle');
    cBg.setAttribute('class', 'r-bg');
    cBg.setAttribute('cx', '20');
    cBg.setAttribute('cy', '20');
    cBg.setAttribute('r', '16');
    const cFg = document.createElementNS(SVG_NS, 'circle');
    cFg.setAttribute('class', 'r-fg');
    cFg.setAttribute('cx', '20');
    cFg.setAttribute('cy', '20');
    cFg.setAttribute('r', '16');
    cFg.style.strokeDasharray = String(CIRC);
    svg.append(cBg, cFg);
    const secEl = document.createElement('span');
    secEl.className = 'r-sec';
    ringWrap.append(svg, secEl);

    codeBox.append(codeVal, ringWrap);

    let latestRawCode = initialTotp?.code || '';
    const applyTotp = (t) => {
      if (!t) return;
      latestRawCode = t.code;
      codeVal.textContent = t.formatted;
      secEl.textContent = String(t.remaining);
      cFg.style.strokeDashoffset = String(CIRC * (1 - t.progress));
      cFg.classList.toggle('warn', t.remaining <= 7 && t.remaining > 4);
      cFg.classList.toggle('urgent', t.remaining <= 4);
    };
    applyTotp(initialTotp);

    const actions = document.createElement('div');
    actions.className = 'res-actions';
    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-primary';
    copyBtn.textContent = msg('Copy code');
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(latestRawCode);
        copyBtn.textContent = msg('✓ Copied');
        setTimeout(() => (copyBtn.textContent = msg('Copy code')), 1500);
      } catch {
        copyBtn.textContent = msg('Copy failed');
      }
    });
    const doneBtn = document.createElement('button');
    doneBtn.type = 'button';
    doneBtn.className = 'btn btn-ghost';
    doneBtn.textContent = msg('Close');
    doneBtn.addEventListener('click', cleanup);
    actions.append(copyBtn, doneBtn);

    card.append(head, issuerEl);
    if (item.account) card.append(accEl);
    card.append(codeBox, actions);
    shadow.appendChild(card);

    tickTimer = setInterval(async () => {
      try {
        const res = await sendMsg({ type: 'GET_TOTP_CODE', id: item.id });
        if (res && res.ok && res.totp) {
          applyTotp(res.totp);
        }
      } catch {
        // Ignore transient error
      }
    }, 500);
  }
})();
