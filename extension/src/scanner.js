import './theme-boot.js';
import { initLanguage, translatePage, translator } from './i18n.js';
import { translateError } from './errors.js';
import messages from './messages.js';
import { api } from './storage.js';
import { generateTotp, parseOtpAuthUri } from './totp.js';
import { parseShareQrText } from './share.js';

await initLanguage();
translatePage(messages);
const t = translator(messages);
const $ = (id) => document.getElementById(id);

let activeMode = 'camera';
let mediaStream = null;
let scanLoopTimer = null;
let isDecoding = false;
let barcodeDetector = null;
let activeTotpEntry = null;
let pendingShareText = null;
let resultTickTimer = null;
let toastTimer = null;
let capturedScreenImg = null;

const RING_CIRCUMFERENCE = 2 * Math.PI * 18; // ~113.097

if (typeof BarcodeDetector !== 'undefined') {
  try {
    barcodeDetector = new BarcodeDetector({ formats: ['qr_code'] });
  } catch {
    barcodeDetector = null;
  }
}

function sendMsg(msg) {
  if (typeof browser !== 'undefined') return browser.runtime.sendMessage(msg);
  return new Promise((resolve, reject) => {
    try {
      const p = api.runtime.sendMessage(msg, (res) => {
        const err = api.runtime.lastError;
        if (err) reject(new Error(err.message));
        else resolve(res);
      });
      if (p && typeof p.then === 'function') p.then(resolve, reject);
    } catch (e) {
      reject(e);
    }
  });
}

function showError(msg) {
  const el = $('sc-error');
  if (!msg) {
    el.classList.add('hidden');
    return;
  }
  el.textContent = msg;
  el.classList.remove('hidden');
}

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2400);
}

function stopCamera() {
  if (scanLoopTimer) {
    clearInterval(scanLoopTimer);
    scanLoopTimer = null;
  }
  if (mediaStream) {
    mediaStream.getTracks().forEach((t) => t.stop());
    mediaStream = null;
  }
  const vid = $('qr-video');
  if (vid) vid.srcObject = null;
}

function stopResultTicker() {
  if (resultTickTimer) {
    clearInterval(resultTickTimer);
    resultTickTimer = null;
  }
}

async function decodeCanvasForQr(canvas) {
  // 1. Try native browser BarcodeDetector first (Chrome / Edge / Brave)
  if (barcodeDetector) {
    try {
      const found = await barcodeDetector.detect(canvas);
      if (found && found.length > 0) {
        return found.map((f) => f.rawValue).filter(Boolean);
      }
    } catch {
      // Fallback to native host Vision decoder
    }
  }

  // 2. Fallback to macOS Native Host Apple Vision QR decoder (works in Firefox!)
  const dataUrl = canvas.toDataURL('image/jpeg', 0.85);
  const b64 = dataUrl.split(',')[1] || '';
  if (!b64) return [];
  const res = await sendMsg({ type: 'SCAN_QR_IMAGE', imageB64: b64 });
  if (res && res.ok && Array.isArray(res.codes)) {
    return res.codes;
  }
  if (res && res.error && !barcodeDetector) {
    throw new Error(res.error);
  }
  return [];
}

async function handleDecodedStrings(codes) {
  let sawShare = false;
  for (const raw of codes) {
    if (typeof raw === 'string' && raw.trim().startsWith('FFS1:')) {
      sawShare = true;
      try {
        parseShareQrText(raw.trim());
        showShareImport(raw.trim());
        return true;
      } catch {
        showError(t('Invalid share QR code.'));
        continue;
      }
    }
    try {
      const parsed = parseOtpAuthUri(raw);
      await saveAndShowResult(parsed);
      return true;
    } catch {
      // Not a valid TOTP QR; check next code if multiple
    }
  }
  if (codes.length > 0 && !sawShare) {
    showError(t('QR code read, but it does not contain a 2FA (otpauth://totp) secret.'));
  }
  return false;
}

function resetSharePane() {
  const form = $('form-share-import');
  const hint = form.querySelector('.sc-hint');
  hint.textContent = t('Enter the share password to import this encrypted item into your vault.');
  form.querySelector('.field').classList.remove('hidden');
  $('btn-share-import').classList.remove('hidden');
  $('btn-share-import').disabled = false;
  form.reset();
  pendingShareText = null;
}

function showShareImport(text) {
  stopCamera();
  stopResultTicker();
  showError('');
  resetSharePane();
  pendingShareText = text;
  $('pane-camera').classList.add('hidden');
  $('pane-screen').classList.add('hidden');
  $('pane-manual').classList.add('hidden');
  $('pane-result').classList.add('hidden');
  $('pane-share').classList.remove('hidden');
  $('share-password').focus();
}

async function submitShareImport() {
  if (!pendingShareText) return;
  showError('');
  const input = $('share-password');
  if (!input.value) return;
  const button = $('btn-share-import');
  button.disabled = true;
  try {
    const res = await sendMsg({ type: 'IMPORT_SHARE_ITEM', text: pendingShareText, password: input.value });
    input.value = '';
    if (!res || !res.ok) {
      showError(res?.error ? translateError(res.error) : t('Vault is locked. Unlock Falsefloor first.'));
      button.disabled = false;
      return;
    }
    pendingShareText = null;
    const form = $('form-share-import');
    form.querySelector('.sc-hint').textContent = t('{title} imported into your vault.', { title: res.title || t('(Untitled)') });
    form.querySelector('.field').classList.add('hidden');
    button.classList.add('hidden');
    showToast(t('Shared item imported'));
  } catch (err) {
    showError(err?.message ? translateError(err.message) : t('Import failed.'));
    button.disabled = false;
  }
}

async function saveAndShowResult(parsed) {
  stopCamera();
  showError('');

  const res = await sendMsg({ type: 'ADD_TOTP', entry: parsed });
  if (!res || !res.ok) {
    showError(res?.error ? translateError(res.error) : t('Vault is locked. Unlock Falsefloor first.'));
    return;
  }

  activeTotpEntry = res.item;
  $('res-issuer').textContent = activeTotpEntry.issuer || '2FA';
  $('res-account').textContent = activeTotpEntry.account || '';

  $('pane-camera').classList.add('hidden');
  $('pane-screen').classList.add('hidden');
  $('pane-manual').classList.add('hidden');
  $('pane-result').classList.remove('hidden');

  await tickResultCode();
  stopResultTicker();
  resultTickTimer = setInterval(tickResultCode, 500);
}

async function tickResultCode() {
  if (!activeTotpEntry) return;
  try {
    const t = await generateTotp(activeTotpEntry);
    $('res-code').textContent = t.formatted;
    $('res-sec').textContent = String(t.remaining);
    const ring = $('res-ring');
    const offset = RING_CIRCUMFERENCE * (1 - t.progress);
    ring.style.strokeDasharray = String(RING_CIRCUMFERENCE);
    ring.style.strokeDashoffset = String(offset);
    ring.classList.toggle('warn', t.remaining <= 7 && t.remaining > 4);
    ring.classList.toggle('urgent', t.remaining <= 4);
  } catch {
    // Ignore tick error
  }
}

// --- CAMERA MODE ---
async function startCamera() {
  stopCamera();
  showError('');
  $('camera-fallback').classList.add('hidden');
  $('camera-frame').classList.remove('detected');
  $('camera-status').textContent = t('Starting camera...');

  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    $('camera-err-text').textContent = t('Camera access is not supported in this browser.');
    $('camera-fallback').classList.remove('hidden');
    return;
  }

  try {
    mediaStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment', width: { ideal: 960 }, height: { ideal: 960 } },
      audio: false,
    });
    const video = $('qr-video');
    video.srcObject = mediaStream;
    await video.play();
    $('camera-status').textContent = t('Hold the QR code inside the square');

    scanLoopTimer = setInterval(scanCameraFrame, 350);
  } catch (err) {
    $('camera-err-text').textContent =
      err?.name === 'NotAllowedError'
        ? t('Camera permission denied. Grant access and retry, or use the "Screen" tab.')
        : t('Could not open camera: {error}', { error: err?.message || t('Unknown error') });
    $('camera-fallback').classList.remove('hidden');
    $('camera-status').textContent = t('Camera unavailable');
  }
}

async function scanCameraFrame() {
  if (isDecoding || !mediaStream) return;
  const video = $('qr-video');
  if (!video || video.readyState < 2 || !video.videoWidth) return;

  isDecoding = true;
  try {
    const vw = video.videoWidth;
    const vh = video.videoHeight;
    const side = Math.min(vw, vh);
    const sx = Math.floor((vw - side) / 2);
    const sy = Math.floor((vh - side) / 2);

    const canvas = $('work-canvas');
    const outSize = Math.min(540, side);
    canvas.width = outSize;
    canvas.height = outSize;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(video, sx, sy, side, side, 0, 0, outSize, outSize);

    const codes = await decodeCanvasForQr(canvas);
    if (codes.length > 0) {
      $('camera-frame').classList.add('detected');
      const ok = await handleDecodedStrings(codes);
      if (!ok) {
        setTimeout(() => $('camera-frame').classList.remove('detected'), 600);
      }
    }
  } catch (err) {
    $('camera-status').textContent = err?.message ? translateError(err.message) : t('Scan error');
  } finally {
    isDecoding = false;
  }
}

// --- SCREEN CAPTURE MODE ---
async function captureActiveScreen() {
  showError('');
  $('screen-status').textContent = t('Capturing active tab...');
  const res = await sendMsg({ type: 'CAPTURE_TAB_FOR_QR' });
  if (!res || !res.ok || !res.dataUrl) {
    showError(res?.error ? translateError(res.error) : t('Could not capture screenshot.'));
    $('screen-status').textContent = t('Try again');
    return;
  }

  const img = new Image();
  img.onload = async () => {
    capturedScreenImg = img;
    $('screen-preview').src = res.dataUrl;
    $('screen-preview').classList.remove('hidden');
    $('screen-crop-box').classList.remove('hidden');
    $('screen-empty').classList.add('hidden');
    $('screen-actions').classList.remove('hidden');

    // First auto-scan the entire captured tab immediately!
    $('screen-status').textContent = t('Searching for QR code...');
    const canvas = $('work-canvas');
    const scale = Math.min(1, 1280 / Math.max(img.naturalWidth, img.naturalHeight));
    canvas.width = Math.round(img.naturalWidth * scale);
    canvas.height = Math.round(img.naturalHeight * scale);
    canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);

    try {
      const codes = await decodeCanvasForQr(canvas);
      const found = await handleDecodedStrings(codes);
      if (!found) {
        $('screen-status').textContent = t('Not detected automatically — drag the square over the QR and click "Scan square"');
      }
    } catch (err) {
      showError(err?.message ? translateError(err.message) : t('Scan error'));
    }
  };
  img.src = res.dataUrl;
}

async function scanSelectedCropBox() {
  if (!capturedScreenImg) return;
  showError('');
  const preview = $('screen-preview');
  const box = $('screen-crop-box');
  const pRect = preview.getBoundingClientRect();
  const bRect = box.getBoundingClientRect();

  // Compute rendered image area inside object-fit: contain
  const imgRatio = capturedScreenImg.naturalWidth / capturedScreenImg.naturalHeight;
  const boxRatio = pRect.width / pRect.height;
  let dispW, dispH, offX, offY;
  if (imgRatio > boxRatio) {
    dispW = pRect.width;
    dispH = pRect.width / imgRatio;
    offX = pRect.left;
    offY = pRect.top + (pRect.height - dispH) / 2;
  } else {
    dispH = pRect.height;
    dispW = pRect.height * imgRatio;
    offX = pRect.left + (pRect.width - dispW) / 2;
    offY = pRect.top;
  }

  const sx = Math.max(0, Math.round(((bRect.left - offX) / dispW) * capturedScreenImg.naturalWidth));
  const sy = Math.max(0, Math.round(((bRect.top - offY) / dispH) * capturedScreenImg.naturalHeight));
  const sw = Math.min(
    capturedScreenImg.naturalWidth - sx,
    Math.round((bRect.width / dispW) * capturedScreenImg.naturalWidth)
  );
  const sh = Math.min(
    capturedScreenImg.naturalHeight - sy,
    Math.round((bRect.height / dispH) * capturedScreenImg.naturalHeight)
  );

  if (sw < 20 || sh < 20) {
    showError(t('Drag the square over the image.'));
    return;
  }

  const canvas = $('work-canvas');
  canvas.width = Math.min(600, sw);
  canvas.height = Math.min(600, sh);
  canvas.getContext('2d').drawImage(capturedScreenImg, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);

  try {
    const codes = await decodeCanvasForQr(canvas);
    const ok = await handleDecodedStrings(codes);
    if (!ok && codes.length === 0) {
      showError(t('No QR code found inside the square. Align it directly over the QR code.'));
    }
  } catch (err) {
    showError(err?.message ? translateError(err.message) : t('Scan error'));
  }
}

// Draggable square QR box in Screen mode
(function initDraggableCropBox() {
  const box = $('screen-crop-box');
  const stage = $('screen-stage');
  let dragging = false;
  let startX = 0;
  let startY = 0;
  let origLeft = 0;
  let origTop = 0;

  box.addEventListener('pointerdown', (e) => {
    dragging = true;
    box.setPointerCapture(e.pointerId);
    const sRect = stage.getBoundingClientRect();
    const bRect = box.getBoundingClientRect();
    origLeft = bRect.left - sRect.left;
    origTop = bRect.top - sRect.top;
    box.style.transform = 'none';
    box.style.left = `${origLeft}px`;
    box.style.top = `${origTop}px`;
    startX = e.clientX;
    startY = e.clientY;
  });

  box.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    const sRect = stage.getBoundingClientRect();
    const maxL = Math.max(0, sRect.width - box.offsetWidth);
    const maxT = Math.max(0, sRect.height - box.offsetHeight);
    const nextL = Math.max(0, Math.min(maxL, origLeft + (e.clientX - startX)));
    const nextT = Math.max(0, Math.min(maxT, origTop + (e.clientY - startY)));
    box.style.left = `${nextL}px`;
    box.style.top = `${nextT}px`;
  });

  box.addEventListener('pointerup', () => {
    dragging = false;
  });
})();

// --- MODE SWITCHER ---
function setMode(mode) {
  activeMode = mode;
  showError('');
  stopResultTicker();
  $('pane-result').classList.add('hidden');
  document.querySelectorAll('.mode-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === mode);
    b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
  });
  $('pane-camera').classList.toggle('hidden', mode !== 'camera');
  $('pane-screen').classList.toggle('hidden', mode !== 'screen');
  $('pane-manual').classList.toggle('hidden', mode !== 'manual');
  $('pane-share').classList.add('hidden');
  resetSharePane();

  if (mode === 'camera') {
    startCamera();
  } else {
    stopCamera();
  }
}

document.querySelectorAll('.mode-btn').forEach((b) => {
  b.addEventListener('click', () => setMode(b.dataset.mode));
});

$('btn-retry-cam').addEventListener('click', startCamera);
$('btn-capture-screen').addEventListener('click', captureActiveScreen);
$('btn-recapture-screen').addEventListener('click', captureActiveScreen);
$('btn-rescan-crop').addEventListener('click', scanSelectedCropBox);

$('form-manual-totp').addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  try {
    const parsed = parseOtpAuthUri($('m-secret').value);
    const customIssuer = $('m-issuer').value.trim();
    const customAccount = $('m-account').value.trim();
    if (customIssuer) parsed.issuer = customIssuer;
    if (customAccount) parsed.account = customAccount;
    await saveAndShowResult(parsed);
  } catch (err) {
    showError(err?.message ? translateError(err.message) : t('Invalid 2FA key'));
  }
});

$('btn-upload-qr').addEventListener('click', () => {
  $('file-qr-input').value = '';
  $('file-qr-input').click();
});

$('file-qr-input').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  showError('');
  const img = new Image();
  const url = URL.createObjectURL(file);
  img.onload = async () => {
    URL.revokeObjectURL(url);
    const canvas = $('work-canvas');
    const scale = Math.min(1, 900 / Math.max(img.naturalWidth, img.naturalHeight));
    canvas.width = Math.round(img.naturalWidth * scale);
    canvas.height = Math.round(img.naturalHeight * scale);
    canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
    try {
      const codes = await decodeCanvasForQr(canvas);
      const ok = await handleDecodedStrings(codes);
      if (!ok && codes.length === 0) {
        showError(t('No QR code found in the uploaded image.'));
      }
    } catch (err) {
      showError(err?.message ? translateError(err.message) : t('Could not scan image'));
    }
  };
  img.src = url;
});

$('btn-copy-res').addEventListener('click', async () => {
  if (!activeTotpEntry) return;
  try {
    const result = await generateTotp(activeTotpEntry);
    await navigator.clipboard.writeText(result.code);
    showToast(t('2FA code copied'));
  } catch {
    showToast(t('Copy failed'));
  }
});

$('btn-scan-another').addEventListener('click', () => {
  activeTotpEntry = null;
  setMode(activeMode);
});

$('form-share-import').addEventListener('submit', async (e) => {
  e.preventDefault();
  await submitShareImport();
});
$('btn-share-cancel').addEventListener('click', () => setMode(activeMode));

window.addEventListener('beforeunload', () => {
  stopCamera();
  stopResultTicker();
});

// Boot directly in Screen QR mode (never opens webcam unless user explicitly switches to Camera)
setMode('screen');
