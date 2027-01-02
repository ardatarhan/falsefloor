// Shared browser-side helpers for encrypted sharing, downloads and clipboard arming.

import { makeShareQrText, serializeShareFile } from './share.js';
import { renderQrSvg } from './qr.js';

export function downloadText(filename, content, mime = 'application/octet-stream') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function slug(value, fallback) {
  return String(value || '').trim().toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || fallback;
}

export function shareFileName(title = '') {
  return `${slug(title, 'shared')}.ffshare`;
}

export function totpQrFileName(entry = {}) {
  const name = entry.issuer || entry.account || '2fa';
  return `falsefloor-2fa-${slug(name, '2fa')}.svg`;
}

export function shareFileContent(envelope) {
  return serializeShareFile(envelope);
}

// Renders the encrypted envelope into a QR SVG string. Returns false when the
// payload exceeds QR capacity so callers can fall back to the .ffshare download.
export async function renderShareQr(container, envelope, title = '') {
  try {
    const text = await makeShareQrText(envelope);
    container.innerHTML = renderQrSvg(text, { ecc: 'M', margin: 4, moduleSize: 4, title });
    return true;
  } catch {
    container.replaceChildren();
    return false;
  }
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

// Best-effort native clipboard clearing arming; local timers remain the fallback.
export async function armClipboard(send, text) {
  try {
    const fingerprint = await sha256Hex(text);
    await send(fingerprint);
  } catch {
    // Native clearing is optional; never interrupt the copy flow.
  }
}
