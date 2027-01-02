import { makeSiteIcon } from './brand-icons.js';
import { initLanguage, locale, setLanguage, translatePage, translator } from './i18n.js';
import { translateError } from './errors.js';
import { createFormField } from './form-field.js';
import messages from './messages.js';
import {
  closeFloating,
  initWidgets,
  makeEmptyState,
  openRowMenu,
  setTabBadges,
  syncWidgets,
} from './widgets.js';
import { base64ToBytes, bytesToBase64, generateId, generatePasskey, generatePassword, validContainerSize } from './crypto.js';
import { api } from './storage.js';
import { downloadVault, uploadVault } from './vault-transfer.js';
import { buildOtpAuthUri, generateTotp, parseOtpAuthUri } from './totp.js';
import { renderQrSvg } from './qr.js';
import { armClipboard, downloadText, renderShareQr, shareFileContent, shareFileName, totpQrFileName } from './share-ui.js';

const t = translator(messages);
let languagePreference = await initLanguage();
const translateMarkup = translatePage(messages);

let vaultData = null;
let storageInfo = null;
let bioInfo = { available: false, enrolled: false, label: 'Touch ID' };
let deviceBindInfo = { available: false, enabled: false };
let liveStats = { browserCookies: 0, browserHistory: 0 };
let activeTab = null;
let currentTab = 'passwords';
let searchQuery = '';
let historyVisibleLimit = 100;
let clipboardTimer = null;
let toastTimer = null;
let totpTickTimer = null;
const totpDomRows = new Map();
const MINI_RING_CIRC = 2 * Math.PI * 12; // ~75.398

const $ = (id) => document.getElementById(id);

const SVG_NS = 'http://www.w3.org/2000/svg';
const ICONS = {
  user: [
    ['path', { d: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2' }],
    ['circle', { cx: '12', cy: '7', r: '4' }],
  ],
  key: [
    ['path', { d: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4' }],
  ],
  edit: [
    ['path', { d: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7' }],
    ['path', { d: 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z' }],
  ],
  trash: [
    ['polyline', { points: '3 6 5 6 21 6' }],
    ['path', { d: 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6' }],
  ],
  copy: [
    ['rect', { x: '9', y: '9', width: '13', height: '13', rx: '2', ry: '2' }],
    ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }],
  ],
  external: [
    ['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }],
    ['polyline', { points: '15 3 21 3 21 9' }],
    ['line', { x1: '10', y1: '14', x2: '21', y2: '3' }],
  ],
  bolt: [
    ['polygon', { points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' }],
  ],
  check: [
    ['polyline', { points: '20 6 9 17 4 12' }],
  ],
  more: [
    ['circle', { cx: '5', cy: '12', r: '1.7', fill: 'currentColor', stroke: 'none' }],
    ['circle', { cx: '12', cy: '12', r: '1.7', fill: 'currentColor', stroke: 'none' }],
    ['circle', { cx: '19', cy: '12', r: '1.7', fill: 'currentColor', stroke: 'none' }],
  ],
  refresh: [
    ['polyline', { points: '23 4 23 10 17 10' }],
    ['path', { d: 'M20.49 15a9 9 0 1 1-2.12-9.36L23 10' }],
  ],
  share: [
    ['circle', { cx: '18', cy: '5', r: '3' }],
    ['circle', { cx: '6', cy: '12', r: '3' }],
    ['circle', { cx: '18', cy: '19', r: '3' }],
    ['line', { x1: '8.59', y1: '13.51', x2: '15.42', y2: '17.49' }],
    ['line', { x1: '15.41', y1: '6.51', x2: '8.59', y2: '10.49' }],
  ],
  qr: [
    ['rect', { x: '3', y: '3', width: '7', height: '7', rx: '1' }],
    ['rect', { x: '14', y: '3', width: '7', height: '7', rx: '1' }],
    ['rect', { x: '3', y: '14', width: '7', height: '7', rx: '1' }],
    ['path', { d: 'M14 14h3v3h-3zM20 14v3M17 20h4M14 20h.01' }],
  ],
  rename: [
    ['path', { d: 'M12 20h9' }],
    ['path', { d: 'M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z' }],
  ],
};

function createSvg(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  for (const [tag, attrs] of ICONS[name] || []) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  }
  return svg;
}

const AVATAR_CLASSES = ['av-emerald', 'av-cyan', 'av-indigo', 'av-amber', 'av-rose', 'av-violet'];

function makeAvatar(label) {
  const clean = (label || '?').replace(/^https?:\/\/(www\.)?/i, '').trim();
  const ch = (clean[0] || '?').toUpperCase();
  let hash = 0;
  for (let i = 0; i < clean.length; i++) hash = (hash * 31 + clean.charCodeAt(i)) >>> 0;
  const cls = AVATAR_CLASSES[hash % AVATAR_CLASSES.length];
  const div = document.createElement('div');
  div.className = `item-avatar ${cls}`;
  div.textContent = ch;
  return div;
}

function makeIconBtn(iconName, title, onClick, extraClass = '') {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `icon-btn ${extraClass}`.trim();
  btn.title = title;
  btn.appendChild(createSvg(iconName));
  btn.addEventListener('click', (e) => onClick(e, btn));
  return btn;
}

function flashCopied(btn) {
  if (!btn) return;
  const prevSvg = btn.firstChild;
  btn.classList.add('copied');
  btn.textContent = '';
  btn.appendChild(createSvg('check'));
  setTimeout(() => {
    btn.classList.remove('copied');
    btn.textContent = '';
    if (prevSvg) btn.appendChild(prevSvg);
  }, 1100);
}

function evaluateStrength(pwd) {
  if (!pwd) return { score: 0, label: '' };
  let score = 0;
  if (pwd.length >= 8) score++;
  if (pwd.length >= 14) score++;
  if (/[a-z]/.test(pwd) && /[A-Z]/.test(pwd)) score++;
  if (/\d/.test(pwd) && /[^A-Za-z0-9]/.test(pwd)) score++;
  score = Math.max(1, Math.min(4, score));
  const labels = ['', 'Weak', 'Fair', 'Strong', 'Very strong'];
  return { score, label: t(labels[score]) };
}

function updateStrengthBar(barId, pwd, labelId = null) {
  const bar = $(barId);
  if (!bar) return;
  const { score, label } = evaluateStrength(pwd);
  bar.className = `strength-bar${score ? ` s${score}` : ''}`;
  if (labelId && $(labelId)) {
    const lbl = $(labelId);
    lbl.textContent = label || '—';
    lbl.className = `strength-label${score ? ` s${score}` : ''}`;
  }
}

async function sendMsg(msg) {
  try {
    const res = await requestMessage(msg);
    if (!res) return {ok:false, error:translateError('No response from the extension')};
    if (res.error) res.error = translateError(res.error);
    if (res.warning) res.warning = translateError(res.warning);
    if (res.storage?.warning) res.storage.warning = translateError(res.storage.warning);
    return res;
  } catch (error) {
    return { ok: false, error: translateError(error.message || 'Connection error') };
  }
}

function requestMessage(msg) {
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

function showToast(text, duration = 2600) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), duration);
}

async function copySecret(text, label = t('Copied')) {
  try {
    await navigator.clipboard.writeText(text);
    void armClipboard(fp => requestMessage({ type: 'CLIPBOARD_ARM', fingerprint: fp }), text);
    const secs = Number(vaultData?.settings?.clipboardClearSeconds) || 20;
    showToast(t('{label} • clipboard clears in {secs}s', { label, secs }));
    if (clipboardTimer) clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(async () => {
      try {
        await navigator.clipboard.writeText('');
      } catch {
        // Popup may have closed
      }
    }, secs * 1000);
  } catch {
    showToast(t('Clipboard access denied'));
  }
}

function showView(name) {
  $('app').dataset.view = name;
  $('view-error').classList.toggle('hidden', name !== 'error');
  $('view-restore').classList.toggle('hidden', name !== 'restore');
  if (name !== 'vault') {
    vaultData = null;
    clearStoragePanel();
    closeModal();
  }
  $('view-setup').classList.toggle('hidden', name !== 'setup');
  $('view-lock').classList.toggle('hidden', name !== 'lock');
  $('view-vault').classList.toggle('hidden', name !== 'vault');
}

function setPillText(pillId, text) {
  const el = $(pillId)?.querySelector('.pill-text');
  if (el) el.textContent = text;
}

function formatStorageLabel(st) {
  if (!st) return t('Local');
  if (st.mode === 'native') {
    return st.vaultPath;
  }
  return t('Browser Storage');
}

function updateStatsStrip() {
  if (!vaultData) return;
  refreshCapacity();
  setTabBadges({
    passwords: (vaultData.passwords || []).length,
    cookies: (vaultData.cookies || []).length,
    history: (vaultData.history || []).length,
  });
}

// Shows a contextual empty state (or a neutral "no results" card while searching)
function emptyView(opts) {
  if (searchQuery) {
    return makeEmptyState({
      icon: 'search',
      title: t('No results'),
      text: t('No entries match your search.'),
    });
  }
  return makeEmptyState(opts);
}

function extractHost(rawUrl) {
  try {
    return new URL(rawUrl).hostname.replace(/^www\./i, '').toLowerCase();
  } catch {
    return '';
  }
}

async function refreshActiveTab() {
  try {
    const tabs = await api.tabs.query({ active: true, currentWindow: true });
    const t = tabs?.[0];
    if (t && t.id && t.url && /^https?:\/\//i.test(t.url)) {
      activeTab = { id: t.id, url: t.url, host: extractHost(t.url), title: t.title || '' };
    } else {
      activeTab = null;
    }
  } catch {
    activeTab = null;
  }
}

// Executed on-demand inside the active tab ONLY when user clicks Autofill (zero persistent content scripts)
function fillCredentialsInPage(username, password) {
  const isVisible = (el) => {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const setNativeValue = (el, val) => {
    const proto = Object.getPrototypeOf(el);
    const desc =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (desc && desc.set) {
      desc.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
  };

  const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);
  const passInput = inputs.find((el) => el.type === 'password');

  let userInput = null;
  const userCandidates = inputs.filter((el) => {
    if (el === passInput) return false;
    const t = (el.type || 'text').toLowerCase();
    if (!['text', 'email', 'tel', ''].includes(t)) return false;
    const role = (el.getAttribute('role') || '').toLowerCase();
    const hint = `${el.name || ''} ${el.id || ''} ${el.autocomplete || ''} ${el.placeholder || ''}`.toLowerCase();
    // Never treat search inputs as login fields
    if (role === 'searchbox' || /\b(q|query|search|ara|arama)\b/.test(hint)) return false;
    if (passInput) {
      return true;
    }
    // Without a visible password input, require explicit login/email/username hints
    return (
      t === 'email' ||
      el.autocomplete === 'username' ||
      /user|mail|login|account|eposta|e-posta|hesap|identifier/.test(hint)
    );
  });

  if (passInput) {
    // Prefer the closest candidate before the password input
    const passIdx = inputs.indexOf(passInput);
    const before = userCandidates.filter((el) => inputs.indexOf(el) < passIdx);
    userInput = before.length > 0 ? before[before.length - 1] : userCandidates[0] || null;
  } else {
    userInput = userCandidates[0] || null;
  }

  let filledUser = false;
  let filledPass = false;
  if (userInput && username) {
    userInput.focus();
    setNativeValue(userInput, username);
    filledUser = true;
  }
  if (passInput && password) {
    passInput.focus();
    setNativeValue(passInput, password);
    filledPass = true;
  }
  return { filledUser, filledPass };
}

async function autofillPassword(item) {
  await refreshActiveTab();
  if (!activeTab) {
    showToast(t('No open web page to autofill'));
    return;
  }
  const isInsecureHttp =
    activeTab.url.startsWith('http://') &&
    !['localhost', '127.0.0.1'].includes(activeTab.host);
  if (isInsecureHttp) {
    if (!confirm(t('This page uses unencrypted HTTP ({host}). Autofill anyway?', { host: activeTab.host }))) {
      return;
    }
  }
  if (!api.scripting || typeof api.scripting.executeScript !== 'function') {
    showToast(t('Autofill is not supported in this browser'));
    return;
  }
  try {
    const results = await api.scripting.executeScript({
      target: { tabId: activeTab.id },
      func: fillCredentialsInPage,
      args: [item.username || '', item.password || ''],
    });
    const res = results?.[0]?.result;
    if (res && (res.filledUser || res.filledPass)) {
      showToast(t('Autofilled'));
    } else {
      showToast(t('No login form found on this page'));
    }
  } catch {
    showToast(t('Cannot autofill on this page'));
  }
}

function getRegistrableName(host) {
  const parts = (host || '').split('.').filter(Boolean);
  if (parts.length < 2) return parts[0] || '';
  const last2 = parts.slice(-2).join('.');
  // Handle common 2-level ccTLDs like .com.tr, .co.uk, .org.tr
  if (/^(com|net|org|gov|edu|co)\.[a-z]{2}$/.test(last2) && parts.length >= 3) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

function isMatchingActiveSite(item) {
  if (!activeTab || !activeTab.host) return false;
  const host = activeTab.host;
  const itemHost = extractHost(item.url || '');
  if (itemHost) {
    return host === itemHost || host.endsWith(`.${itemHost}`) || itemHost.endsWith(`.${host}`);
  }
  // Only fall back to title match if password has no URL saved, using strict registrable domain name
  const titleLow = (item.title || '').toLowerCase();
  const regName = getRegistrableName(host);
  return regName.length >= 4 && titleLow === regName;
}

$('btn-status-retry').addEventListener('click', () => refreshState());

async function refreshState(successMessage = '') {
  await refreshActiveTab();
  const res = await sendMsg({ type: 'GET_STATUS' });
  const warning = res.warning || res.storage?.warning;
  if (!res.ok || typeof res.initialized !== 'boolean') {
    $('status-error').textContent = [res.error || t('Could not read vault status'), warning].filter(Boolean).join(' ');
    showView('error');
    return;
  }

  storageInfo = res.storage;
  if (warning) showToast(warning, 8000);
  else if (successMessage) showToast(successMessage);
  if (location.hash === '#restore') {
    showView('restore');
    return;
  }
  bioInfo = res.biometrics || { available: false, enrolled: false, label: 'Touch ID' };
  deviceBindInfo = res.deviceBind || { available: false, enabled: false };
  liveStats = res.liveStats || { browserCookies: 0, browserHistory: 0 };
  const label = formatStorageLabel(storageInfo);
  const setupShortLabel =
    storageInfo?.mode === 'native' ? t('Local disk · encrypted') : t('Browser storage · encrypted');
  const lockShortLabel =
    storageInfo?.mode === 'native' && deviceBindInfo.enabled
      ? t('Bound to this Mac · encrypted')
      : setupShortLabel;
  setPillText('setup-storage-pill', setupShortLabel);
  setPillText('lock-storage-pill', lockShortLabel);
  $('lock-storage-pill').title = label;
  $('settings-storage-info').textContent = label;

  // Update Touch ID UI visibility
  const bioBtn = $('btn-unlock-bio');
  if (bioBtn) {
    bioBtn.classList.toggle('hidden', !(bioInfo.available && bioInfo.enrolled));
    $('btn-unlock-bio-label').textContent = t('Unlock with {method}', { method: bioInfo.label || 'Touch ID' });
  }
  const bioRow = $('settings-bio-row');
  if (bioRow) {
    bioRow.classList.toggle('hidden', !bioInfo.available);
    $('settings-bio-label').textContent = t('Unlock with {method}', { method: bioInfo.label || 'Touch ID' });
    $('toggle-bio-unlock').checked = Boolean(bioInfo.enrolled);
  }
  const bindRow = $('settings-device-bind-row');
  if (bindRow) {
    const showBind = Boolean(deviceBindInfo.enabled || (deviceBindInfo.available && storageInfo?.mode === 'native'));
    bindRow.classList.toggle('hidden', !showBind);
    $('toggle-device-bind').checked = Boolean(deviceBindInfo.enabled);
  }

  if (!res.initialized) {
    showView('setup');
    return;
  }

  if (!res.unlocked) {
    showView('lock');
    $('btn-lock-backups').classList.toggle('hidden', !storageInfo?.managedBackups);
    $('unlock-password').value = '';
    $('unlock-error').classList.add('hidden');
    setTimeout(() => $('unlock-password').focus(), 40);
    return;
  }

  vaultData = res.data;
  showView('vault');
  renderAll();
}

async function persistVault(field, value) {
  const before = vaultData[field];
  const res = await sendMsg({ type: 'SAVE_DATA', field, before, value });
  if (!res.ok || !res.data) {
    await refreshState();
    showToast(res.error || t('Save failed'), 6000);
    return false;
  }
  vaultData = res.data;
  updateStatsStrip();
  return true;
}

function saveToggle(key, checked) {
  return persistVault('settings', { ...vaultData.settings, [key]: checked });
}

function removeEntry(field, id) {
  return persistVault(field, vaultData[field].filter((entry) => entry.id !== id));
}

function saveEntry(field, existing, entry) {
  const items = vaultData[field] || [];
  if (existing && !items.some((item) => item.id === existing.id && JSON.stringify(item) === JSON.stringify(existing))) {
    showToast(t('This entry changed. Reopen it before editing.'));
    return false;
  }
  return persistVault(field, existing
    ? items.map((item) => item.id === existing.id ? entry : item)
    : [entry, ...items]);
}

function matchesSearch(...fields) {
  if (!searchQuery) return true;
  const q = searchQuery.toLowerCase();
  return fields.some((f) => String(f || '').toLowerCase().includes(q));
}

function renderPasswords() {
  const list = $('passwords-list');
  list.textContent = '';
  const items = (vaultData.passwords || [])
    .filter((p) => matchesSearch(p.title, p.username, p.url, p.notes))
    .sort((a, b) => Number(isMatchingActiveSite(b)) - Number(isMatchingActiveSite(a)) ||
      Number(!!b.favorite) - Number(!!a.favorite));

  if (items.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'vault',
        title: t('No passwords yet'),
        text: t('Your credentials are encrypted and stored strictly on this computer.'),
        cta: t('Add first password'),
        onCta: () => openPasswordModal(),
        secondary: { label: t('or import from another app'), onClick: () => openImportWindow() },
      })
    );
    return;
  }

  for (const item of items) {
    const matched = isMatchingActiveSite(item);
    const card = document.createElement('div');
    card.className = matched ? 'item-card item-card-match' : 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const titleRow = document.createElement('div');
    titleRow.className = 'item-title-row';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.title || t('(Untitled)');
    titleRow.appendChild(title);
    if (matched) {
      const badge = document.createElement('span');
      badge.className = 'match-tag';
      badge.textContent = t('Match');
      titleRow.appendChild(badge);
    }
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = item.username || item.url || t('No username');
    main.append(titleRow, sub);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    if (item.touchRequired) {
      sub.textContent = 'Touch ID';
      actions.append(makeIconBtn('key', t('Open vault manager'), () => openManager(`library?id=${encodeURIComponent(item.id)}`)));
    } else actions.append(
      makeIconBtn('bolt', t('Autofill active page'), () => autofillPassword(item), 'fill-btn'),
      makeIconBtn('key', t('Copy password'), (_e, btn) => {
        flashCopied(btn);
        copySecret(item.password || '', t('Password copied'));
      }),
      makeIconBtn('share', t('Share encrypted item'), () => openShareModal('passwords', item)),
      makeIconBtn(
        'more',
        t('More actions'),
        (e, btn) => {
          e.stopPropagation();
          openRowMenu(btn, [
            {
              label: t('Copy username'),
              icon: 'user',
              onClick: () => copySecret(item.username || '', t('Username copied')),
            },
            { label: t('Edit'), icon: 'edit', onClick: () => openPasswordModal(item) },
            '-',
            {
              label: t('Delete'),
              icon: 'trash',
              danger: true,
              onClick: async () => {
                if (!(await removeEntry('passwords', item.id))) return;
                renderPasswords();
                showToast(t('Password deleted'));
              },
            },
          ]);
        },
        'row-more'
      )
    );

    card.append(
      makeSiteIcon({ title: item.title, url: item.url, favicons: vaultData.favicons, preferGlobe: true }),
      main,
      actions
    );
    list.appendChild(card);
  }
}

function renderNotes() {
  const list = $('notes-list');
  list.textContent = '';
  const items = (vaultData.notes || []).filter((n) => matchesSearch(n.title, n.content));

  if (items.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'note',
        title: t('No secure notes'),
        text: t('Store recovery codes and sensitive text inside your encrypted vault.'),
        cta: t('Add note'),
        onCta: () => openNoteModal(),
      })
    );
    return;
  }

  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.title || t('(Note)');
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = (item.content || '').replace(/\s+/g, ' ').slice(0, 70);
    main.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    actions.append(
      makeIconBtn('copy', t('Copy note'), (_e, btn) => {
        flashCopied(btn);
        copySecret(item.content || '', t('Note copied'));
      }),
      makeIconBtn('share', t('Share encrypted item'), () => openShareModal('notes', item)),
      makeIconBtn('edit', t('Edit'), () => openNoteModal(item)),
      makeIconBtn(
        'trash',
        t('Delete'),
        async () => {
          if (!(await removeEntry('notes', item.id))) return;
          renderNotes();
          showToast(t('Note deleted'));
        },
        'danger-hover'
      )
    );

    card.append(makeSiteIcon({ title: item.title, favicons: vaultData.favicons }), main, actions);
    list.appendChild(card);
  }
}

function renderBookmarks() {
  const list = $('bookmarks-list');
  list.textContent = '';
  const items = (vaultData.bookmarks || []).filter((b) =>
    matchesSearch(b.title, b.url, b.folder)
  );

  if (items.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'bookmark',
        title: t('No bookmarks'),
        text: t('Pull browser bookmarks into your vault or add a new link.'),
        cta: t('Add bookmark'),
        onCta: () => openBookmarkModal(),
      })
    );
    return;
  }

  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.title || item.url;
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = item.url;
    main.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    actions.append(
      makeIconBtn('external', t('Open in new tab'), () => {
        if (item.url && /^https?:\/\//i.test(item.url)) {
          api.tabs.create({ url: item.url });
        }
      }),
      makeIconBtn('copy', t('Copy URL'), (_e, btn) => {
        flashCopied(btn);
        copySecret(item.url || '', t('URL copied'));
      }),
      makeIconBtn('share', t('Share encrypted item'), () => openShareModal('bookmarks', item)),
      makeIconBtn(
        'trash',
        t('Delete'),
        async () => {
          if (!(await removeEntry('bookmarks', item.id))) return;
          renderBookmarks();
          showToast(t('Bookmark deleted'));
        },
        'danger-hover'
      )
    );

    card.append(
      makeSiteIcon({ title: item.title, url: item.url, favicons: vaultData.favicons, preferGlobe: true }),
      main,
      actions
    );
    list.appendChild(card);
  }
}

function renderHistory() {
  $('toggle-history-vault').checked = vaultData.settings?.historyVaultEnabled !== false;
  $('toggle-history-shield').checked = Boolean(vaultData.settings?.historyShieldEnabled);
  $('browser-history-count').textContent = (liveStats.browserHistory || 0).toLocaleString(locale());
  $('vault-history-count').textContent = (vaultData.history || []).length.toLocaleString(locale());

  const list = $('history-list');
  list.textContent = '';
  const items = (vaultData.history || []).filter((h) => matchesSearch(h.title, h.url));

  if (items.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'clock',
        title: t('No vaulted history'),
        text: t('Visits are encrypted into your vault as you browse.'),
      })
    );
    return;
  }

  for (const item of items.slice(0, historyVisibleLimit)) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.title || item.url;
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    const dt = item.visitedAt ? new Date(item.visitedAt).toLocaleString(locale()) : '';
    sub.textContent = `${dt} • ${item.url}`;
    main.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    actions.append(
      makeIconBtn('external', t('Open'), () => {
        if (item.url && /^https?:\/\//i.test(item.url)) {
          api.tabs.create({ url: item.url });
        }
      }),
      makeIconBtn(
        'trash',
        t('Delete'),
        async () => {
          if (!(await removeEntry('history', item.id))) return;
          renderHistory();
        },
        'danger-hover'
      )
    );

    card.append(
      makeSiteIcon({ title: item.title, url: item.url, favicons: vaultData.favicons, preferGlobe: true }),
      main,
      actions
    );
    list.appendChild(card);
  }

  if (items.length > historyVisibleLimit) {
    const moreBtn = document.createElement('button');
    moreBtn.type = 'button';
    moreBtn.className = 'btn btn-ghost btn-sm';
    moreBtn.textContent = t('Show more ({shown} / {total})', {
      shown: historyVisibleLimit.toLocaleString(locale()), total: items.length.toLocaleString(locale()),
    });
    moreBtn.addEventListener('click', () => {
      historyVisibleLimit += 150;
      renderHistory();
    });
    list.appendChild(moreBtn);
  }
}

function renderCookies() {
  $('toggle-cookie-vault').checked = vaultData.settings?.cookieVaultEnabled !== false;
  $('toggle-auto-reload').checked = vaultData.settings?.autoReloadTabsOnUnlock !== false;
  const cookies = vaultData.cookies || [];
  $('cookies-count').textContent = cookies.length.toLocaleString(locale());
  $('browser-cookies-count').textContent = (liveStats.browserCookies || 0).toLocaleString(locale());

  const list = $('cookies-list');
  list.textContent = '';

  const groups = new Map();
  for (const c of cookies) {
    const dom = (c.d || '').replace(/^\./, '').toLowerCase();
    if (!dom) continue;
    groups.set(dom, (groups.get(dom) || 0) + 1);
  }

  const domains = Array.from(groups.entries())
    .filter(([dom]) => matchesSearch(dom))
    .sort((a, b) => b[1] - a[1]);

  if (domains.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'cookie',
        title: t('No saved sessions'),
        text: t('As you sign in to websites, session cookies encrypt and appear here.'),
      })
    );
    return;
  }

  for (const [dom, count] of domains) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = dom;
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = count === 1 ? t('1 cookie') : t('{count} cookies', { count: count.toLocaleString(locale()) });
    main.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    actions.append(
      makeIconBtn(
        'refresh',
        t('Restore cookies for this site'),
        async (_e, btn) => {
          const ok = await ensureCookiePermission();
          if (!ok) return;
          const res = await sendMsg({ type: 'RESTORE_DOMAIN_COOKIES', domain: dom, openTab: false });
          if (res.ok) {
            if (res.liveStats) liveStats = res.liveStats;
            renderCookies();
            flashCopied(btn);
            showToast(t('{domain}: restored {restored}/{requested} cookies', {
              domain: dom, restored: res.restored, requested: res.requested,
            }));
          }
        },
        'fill-btn'
      ),
      makeIconBtn('external', t('Restore cookies and open site'), async () => {
        const ok = await ensureCookiePermission();
        if (!ok) return;
        const res = await sendMsg({ type: 'RESTORE_DOMAIN_COOKIES', domain: dom, openTab: true });
        if (res.ok && res.liveStats) {
          liveStats = res.liveStats;
          renderCookies();
        }
      }),
      makeIconBtn(
        'trash',
        t('Delete site cookies from vault'),
        async () => {
          const res = await sendMsg({ type: 'DELETE_DOMAIN_COOKIES', domain: dom });
          if (res.ok) {
            vaultData = res.data;
            if (res.liveStats) liveStats = res.liveStats;
            updateStatsStrip();
            renderCookies();
            showToast(t('Removed cookies for {domain}', { domain: dom }));
          }
        },
        'danger-hover'
      )
    );

    card.append(
      makeSiteIcon({ domain: dom, title: dom, favicons: vaultData.favicons, preferGlobe: true }),
      main,
      actions
    );
    list.appendChild(card);
  }
}

function renderSettings() {
  const s = vaultData.settings || {};
  $('set-autolock').value = String(s.autoLockMinutes ?? 30);
  $('set-lock-on-sleep').checked = s.lockOnSleepEnabled !== false;
  $('set-clipclear').value = s.clipboardClearSeconds ?? 20;
  $('set-maxfails').value = s.maxFailedAttempts ?? 3;
  $('set-auto-totp-prompt').checked = s.autoTotpPromptEnabled !== false;
  $('set-passkey-intercept').checked = s.passkeyAutoInterceptEnabled !== false;
  $('set-auto-login-prompt').checked = s.autoLoginPromptEnabled !== false;
  $('set-panic-wipe-vault').checked = s.panicWipeRealVault !== false;
  $('set-panic-wipe-browser').checked = s.panicWipeBrowserData !== false;
  syncWidgets();
}

async function ensureCookiePermission() {
  if (!api.permissions || typeof api.permissions.request !== 'function') return true;
  try {
    const has = await api.permissions.contains({ origins: ['<all_urls>'] });
    if (has) return true;
    const granted = await api.permissions.request({ origins: ['<all_urls>'] });
    return Boolean(granted);
  } catch {
    return true;
  }
}

function renderPasskeys() {
  const list = $('passkeys-list');
  list.textContent = '';
  const items = (vaultData.passkeys || []).filter((pk) =>
    matchesSearch(pk.title, pk.rpId, pk.userName, pk.credentialId)
  );

  if (items.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'key',
        title: t('No passkeys yet'),
        text: t('Generate ES256 WebAuthn passkeys for passwordless sign-in.'),
        cta: t('Generate'),
        onCta: () => openPasskeyModal(),
      })
    );
    return;
  }

  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.title || item.rpId || t('Passkey');
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = `${item.rpId || '—'} • ${item.userName || '—'} • ${item.algorithm || 'ES256'}`;
    const details = document.createElement('div');
    details.className = 'item-sub item-meta';
    const created = Number.isFinite(item.createdAt) && item.createdAt
      ? new Date(item.createdAt).toLocaleDateString(locale())
      : '—';
    const credential = String(item.credentialId || '');
    const shortCredential = credential ? `${credential.slice(0, 10)}…` : '—';
    details.textContent = `${t('Created')} ${created} • ${t('Credential ID')} ${shortCredential}`;
    main.append(title, sub, details);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    actions.append(
      makeIconBtn('key', t('Copy Credential ID'), (_e, btn) => {
        flashCopied(btn);
        copySecret(item.credentialId || '', t('Credential ID copied'));
      }),
      makeIconBtn('copy', t('Copy Public Key (PEM)'), (_e, btn) => {
        flashCopied(btn);
        copySecret(item.publicKeyPem || '', t('Public Key copied'));
      }),
      makeIconBtn('rename', t('Rename'), () => openRenamePasskeyModal(item)),
      makeIconBtn('share', t('Share encrypted item'), () => openShareModal('passkeys', item)),
      makeIconBtn(
        'trash',
        t('Delete'),
        async () => {
          if (!(await removeEntry('passkeys', item.id))) return;
          renderPasskeys();
          showToast(t('Passkey deleted'));
        },
        'danger-hover'
      )
    );

    card.append(
      makeSiteIcon({ domain: item.rpId, title: item.title, favicons: vaultData.favicons, preferGlobe: true }),
      main,
      actions
    );
    list.appendChild(card);
  }
}

async function updateCookiePermBanner() {
  const banner = $('cookie-perm-banner');
  if (!banner || !api.permissions || typeof api.permissions.contains !== 'function') return;
  try {
    const has = await api.permissions.contains({ origins: ['<all_urls>'] });
    banner.classList.toggle('hidden', Boolean(has));
  } catch {
    banner.classList.add('hidden');
  }
}

function renderTotpList() {
  const list = $('totp-list');
  list.textContent = '';
  totpDomRows.clear();

  const items = (vaultData.totp || []).filter((t) =>
    matchesSearch(t.issuer, t.account)
  );

  if (items.length === 0) {
    list.appendChild(
      emptyView({
        icon: 'shield',
        title: t('No 2FA codes'),
        text: t('Scan a QR code directly from any webpage to add a live TOTP authenticator.'),
        cta: t('Scan QR'),
        onCta: () => $('btn-open-qr-scanner').click(),
      })
    );
    return;
  }

  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.issuer || t('2FA');
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = item.account || '';
    const codeEl = document.createElement('div');
    codeEl.className = 'totp-code-inline';
    codeEl.textContent = '••• •••';
    main.append(title);
    if (item.account) main.append(sub);
    main.append(codeEl);

    // Circular countdown SVG ring
    const ringWrap = document.createElement('div');
    ringWrap.className = 'totp-mini-ring';
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 30 30');
    const cBg = document.createElementNS(SVG_NS, 'circle');
    cBg.setAttribute('class', 'r-bg');
    cBg.setAttribute('cx', '15');
    cBg.setAttribute('cy', '15');
    cBg.setAttribute('r', '12');
    const cFg = document.createElementNS(SVG_NS, 'circle');
    cFg.setAttribute('class', 'r-fg');
    cFg.setAttribute('cx', '15');
    cFg.setAttribute('cy', '15');
    cFg.setAttribute('r', '12');
    cFg.style.strokeDasharray = String(MINI_RING_CIRC);
    svg.append(cBg, cFg);
    const secEl = document.createElement('span');
    secEl.className = 'totp-mini-sec';
    secEl.textContent = '30';
    ringWrap.append(svg, secEl);

    const actions = document.createElement('div');
    actions.className = 'item-actions';
    actions.append(
      ringWrap,
      makeIconBtn('copy', t('Copy 2FA code'), async (_e, btn) => {
        try {
          const otp = await generateTotp(item);
          flashCopied(btn);
          copySecret(otp.code, t('2FA code copied'));
        } catch {
          showToast(t('Could not generate code'));
        }
      }),
      makeIconBtn('qr', t('Show QR code'), () => openTotpQrModal(item)),
      makeIconBtn(
        'trash',
        t('Delete'),
        async () => {
          const res = await sendMsg({ type: 'DELETE_TOTP', id: item.id });
          if (res.ok) {
            vaultData = res.data;
            refreshCapacity();
            renderTotpList();
            showToast(t('2FA entry deleted'));
          }
        },
        'danger-hover'
      )
    );

    card.append(
      makeSiteIcon({ title: item.issuer || item.account, favicons: vaultData.favicons }),
      main,
      actions
    );
    list.appendChild(card);
    totpDomRows.set(item.id, { item, codeEl, cFg, secEl });
  }

  tickAllTotpRows();
  if (!totpTickTimer) {
    totpTickTimer = setInterval(tickAllTotpRows, 500);
  }
}

async function tickAllTotpRows() {
  if (!vaultData || totpDomRows.size === 0) return;
  const now = Date.now();
  for (const { item, codeEl, cFg, secEl } of totpDomRows.values()) {
    try {
      const t = await generateTotp(item, now);
      codeEl.textContent = t.formatted;
      secEl.textContent = String(t.remaining);
      const offset = MINI_RING_CIRC * (1 - t.progress);
      cFg.style.strokeDashoffset = String(offset);
      const isWarn = t.remaining <= 7 && t.remaining > 4;
      const isUrgent = t.remaining <= 4;
      codeEl.classList.toggle('warn', isWarn);
      codeEl.classList.toggle('urgent', isUrgent);
      cFg.classList.toggle('warn', isWarn);
      cFg.classList.toggle('urgent', isUrgent);
    } catch {
      codeEl.textContent = t('ERR');
    }
  }
}

function openManualTotpModal() {
  openModal(
    t('New 2FA Account'),
    (form) => {
      form.append(
        formField(t('Service / Site'), 'issuer', '', 'text', t('e.g. GitHub')),
        formField(t('Account'), 'account', '', 'text', 'user@example.com'),
        formField(t('2FA Secret Key or otpauth:// URI'), 'secret', '', 'text', 'JBSWY3DPEHPK3PXP', true)
      );
    },
    async (form) => {
      try {
        const parsed = parseOtpAuthUri(form.elements.secret.value);
        const customIssuer = form.elements.issuer.value.trim();
        const customAccount = form.elements.account.value.trim();
        if (customIssuer) parsed.issuer = customIssuer;
        if (customAccount) parsed.account = customAccount;
        const res = await sendMsg({ type: 'ADD_TOTP', entry: parsed });
        if (!res || !res.ok) {
          showToast(res?.error || t('Could not add 2FA'));
          return false;
        }
        vaultData = res.data;
        refreshCapacity();
        renderTotpList();
        showToast(t('2FA added'));
      } catch (err) {
        showToast(err?.message ? translateError(err.message) : t('Invalid 2FA key'));
        return false;
      }
    }
  );
}

function renderAll({preserveDrafts = false} = {}) {
  updateStatsStrip();
  updateCookiePermBanner();
  refreshGhostStatus();
  renderPasswords();
  renderTotpList();
  renderPasskeys();
  renderCookies();
  renderNotes();
  renderBookmarks();
  renderHistory();
  if (preserveDrafts) {
    syncWidgets();
    updateStrengthBar('gen-strength-bar', $('gen-output').textContent, 'gen-strength-label');
  } else {
    renderSettings();
    refreshGenerator();
    if (location.hash === '#settings') {
      document.body.classList.add('settings-window');
      document.querySelector('.tab[data-tab="settings"]').click();
    }
  }
}

// --- Modal helpers ---
function openModal(title, fieldsHtmlBuilder, onSubmit, submitLabel = t('Save')) {
  $('modal-title').textContent = title;
  const form = $('modal-form');
  form.textContent = '';
  fieldsHtmlBuilder(form);

  const submitBtn = document.createElement('button');
  submitBtn.type = 'submit';
  submitBtn.className = 'btn btn-primary btn-lg btn-block';
  submitBtn.textContent = submitLabel;
  form.appendChild(submitBtn);

  form.onsubmit = async (e) => {
    e.preventDefault();
    if (submitBtn.disabled) return;
    submitBtn.disabled = true;
    try {
      if ((await onSubmit(form)) !== false && form.contains(submitBtn)) closeModal();
    } catch (err) {
      showToast(err.message ? translateError(err.message) : t('Operation failed'));
    } finally {
      submitBtn.disabled = false;
    }
  };

  $('modal-overlay').classList.remove('hidden');
}

function closeModal() {
  $('modal-overlay').classList.add('hidden');
  if (storageOpener) {
    $('view-lock').inert = $('view-vault').inert = false;
    storageOpener.focus();
    storageOpener = null;
  }
  $('modal-form').onsubmit = null;
  $('modal-form').textContent = '';
}

function makeNote(text, className = 'row-desc') {
  const node = document.createElement('p');
  node.className = className;
  node.textContent = text;
  return node;
}

function openTotpQrModal(item) {
  let uri;
  try {
    uri = buildOtpAuthUri(item);
  } catch {
    showToast(t('Could not render QR code'));
    return;
  }
  const label = item.issuer || t('2FA');
  const account = item.account || '';
  openModal(t('2FA QR code'), form => {
    const info = document.createElement('div');
    info.className = 'qr-caption';
    info.append(makeNote(label, 'qr-title'), makeNote(account, 'qr-account'));
    const stage = document.createElement('div');
    stage.className = 'qr-stage';
    stage.innerHTML = renderQrSvg(uri, { ecc: 'M', margin: 4, moduleSize: 4, title: `${label}${account ? ': ' + account : ''}` });
    const note = makeNote(t('Offline QR: scan this in your authenticator app. It never leaves this device.'), 'qr-note');
    form.append(info, stage, note);
    const download = document.createElement('button');
    download.type = 'button';
    download.className = 'btn btn-ghost btn-block';
    download.textContent = t('Download SVG');
    download.addEventListener('click', () => {
      downloadText(totpQrFileName(item), stage.innerHTML, 'image/svg+xml');
    });
    form.append(download);
  }, () => true, t('Close'));
}

function openShareModal(field, item) {
  const title = item.title || item.issuer || t('(Untitled)');
  openModal(t('Encrypted share'), form => {
    form.append(
      makeNote(t('Share one item as an encrypted .ffshare file or offline QR code. The recipient needs this share password.'), 'row-desc'),
      formField(t('Share password'), 'sharePassword', '', 'password', '', true),
      formField(t('Confirm share password'), 'shareConfirm', '', 'password', '', true),
    );
  }, async form => {
    const password = form.elements.sharePassword.value;
    if (password !== form.elements.shareConfirm.value) {
      showToast(t('Share passwords do not match.'));
      return false;
    }
    if (password.trim().length < 4) {
      showToast(t('Share password must be at least 4 characters.'));
      return false;
    }
    form.elements.sharePassword.value = form.elements.shareConfirm.value = '';
    const res = await sendMsg({ type: 'SHARE_ITEM', field, id: item.id, password });
    if (!res.ok || !res.envelope) {
      showToast(res.error || t('Could not create share file'));
      return false;
    }
    showShareResult(title, res.envelope);
  }, t('Create share'));
}

function showShareResult(title, envelope) {
  const filename = shareFileName(title);
  const content = shareFileContent(envelope);
  closeModal();
  openModal(t('Encrypted share ready'), form => {
    form.append(makeNote(t('Send the .ffshare file or show the QR code. The item stays encrypted until the recipient enters the share password.'), 'row-desc'));
    const stage = document.createElement('div');
    stage.className = 'qr-stage';
    form.append(stage);
    renderShareQr(stage, envelope, title).then(rendered => {
      if (!stage.isConnected) return;
      if (!rendered) stage.replaceWith(makeNote(t('QR code unavailable for this item. Download and import the .ffshare file instead.'), 'qr-note'));
    });
    const download = document.createElement('button');
    download.type = 'button';
    download.className = 'btn btn-primary btn-block';
    download.textContent = t('Download .ffshare');
    download.addEventListener('click', () => downloadText(filename, content, 'application/json'));
    form.append(download);
  }, () => true, t('Close'));
}

function openRenamePasskeyModal(item) {
  openModal(t('Rename passkey'), form => {
    const label = document.createElement('div');
    label.className = 'field';
    const heading = document.createElement('label');
    heading.textContent = t('Label');
    heading.htmlFor = 'modal-field-passkey-title';
    const input = document.createElement('input');
    input.type = 'text';
    input.id = 'modal-field-passkey-title';
    input.name = 'title';
    input.required = true;
    input.autocomplete = 'off';
    input.value = item.title || '';
    label.append(heading, input);
    form.append(label);
  }, async form => {
    const nextTitle = form.elements.title.value.trim();
    if (!nextTitle) return false;
    const existing = structuredClone(item);
    const entry = { ...existing, title: nextTitle };
    if (!(await saveEntry('passkeys', item, entry))) return false;
    renderPasskeys();
    showToast(t('Passkey renamed'));
  }, t('Rename'));
}

const formField = (...args) => createFormField(...args, t);

function openPasswordModal(existing = null) {
  const defaultTitle = existing?.title || (activeTab?.host ? activeTab.host.split('.')[0] : '');
  const defaultUrl = existing?.url || activeTab?.url || '';
  openModal(
    existing ? t('Edit Password') : t('Add Password'),
    (form) => {
      form.append(
        formField(t('Site / Title'), 'title', defaultTitle, 'text', t('e.g. GitHub'), true),
        formField(t('Username / Email'), 'username', existing?.username, 'text', 'user@example.com'),
        formField(t('Password'), 'password', existing?.password, 'password', t('Strong password'), true),
        formField(t('URL (optional)'), 'url', defaultUrl, 'url', 'https://...'),
        formField(t('Notes'), 'notes', existing?.notes, 'textarea', t('Optional notes'))
      );
      const genBtn = document.createElement('button');
      genBtn.type = 'button';
      genBtn.className = 'btn btn-sm btn-ghost';
      genBtn.textContent = t('Generate Strong Password');
      genBtn.addEventListener('click', () => {
        form.elements.password.value = generatePassword({ length: 22 });
      });
      form.appendChild(genBtn);
    },
    async (form) => {
      const entry = {
        id: existing?.id || generateId(),
        title: form.elements.title.value.trim(),
        username: form.elements.username.value.trim(),
        password: form.elements.password.value,
        url: form.elements.url.value.trim(),
        notes: form.elements.notes.value.trim(),
        updatedAt: Date.now(),
      };
      if (!(await saveEntry('passwords', existing, entry))) return false;
      renderPasswords();
      showToast(existing ? t('Password updated') : t('Password added'));
    }
  );
}

function openNoteModal(existing = null) {
  openModal(
    existing ? t('Edit Note') : t('New Secure Note'),
    (form) => {
      form.append(
        formField(t('Title'), 'title', existing?.title, 'text', t('e.g. Recovery Codes'), true),
        formField(t('Content'), 'content', existing?.content, 'textarea', t('Secret text...'), true)
      );
    },
    async (form) => {
      const entry = {
        id: existing?.id || generateId(),
        title: form.elements.title.value.trim(),
        content: form.elements.content.value,
        updatedAt: Date.now(),
      };
      if (!(await saveEntry('notes', existing, entry))) return false;
      renderNotes();
      showToast(t('Note saved'));
    }
  );
}

function openPasskeyModal() {
  openModal(
    t('New Passkey'),
    (form) => {
      form.append(
        formField(t('Label'), 'title', '', 'text', t('e.g. GitHub'), true),
        formField(t('Domain (RP ID)'), 'rpId', '', 'text', t('e.g. github.com'), true),
        formField(t('Account / Username'), 'userName', '', 'text', 'user@example.com', true)
      );
    },
    async (form) => {
      const pk = await generatePasskey({
        title: form.elements.title.value,
        rpId: form.elements.rpId.value,
        userName: form.elements.userName.value,
      });
      if (!(await saveEntry('passkeys', null, pk))) return false;
      renderPasskeys();
      showToast(t('Passkey (ES256) generated'));
    }
  );
}

function openBookmarkModal() {
  openModal(
    t('New Encrypted Bookmark'),
    (form) => {
      form.append(
        formField(t('Title'), 'title', '', 'text', t('e.g. Private Dashboard'), true),
        formField('URL', 'url', '', 'url', 'https://...', true)
      );
    },
    async (form) => {
      const entry = {
        id: generateId(),
        title: form.elements.title.value.trim(),
        url: form.elements.url.value.trim(),
        folder: 'Private',
        createdAt: Date.now(),
      };
      if (!(await saveEntry('bookmarks', null, entry))) return false;
      renderBookmarks();
      showToast(t('Bookmark added to vault'));
    }
  );
}

// --- Password Generator ---
function refreshGenerator() {
  const len = Number($('gen-length').value) || 20;
  $('gen-len-val').textContent = String(len);
  const pwd = generatePassword({
    length: len,
    upper: $('gen-upper').checked,
    lower: $('gen-lower').checked,
    digits: $('gen-digits').checked,
    symbols: $('gen-symbols').checked,
  });
  $('gen-output').textContent = pwd;
  updateStrengthBar('gen-strength-bar', pwd, 'gen-strength-label');
}

async function triggerImportVault() {
  // A Firefox toolbar popup closes as soon as the file picker takes focus.
  if (typeof browser !== 'undefined' && location.hash !== '#restore') {
    try {
      await api.windows.create({
        url: api.runtime.getURL('src/popup.html#restore'), type: 'popup', width: 440, height: 660,
      });
      window.close();
    } catch (error) {
      showToast(error.message ? translateError(error.message) : t('Could not open restore window'));
    }
    return;
  }
  const input = $('file-import-input');
  input.value = '';
  input.click();
}

// --- Event Listeners ---
$('setup-real-pass').addEventListener('input', (e) => {
  updateStrengthBar('setup-strength-bar', e.target.value);
});

$('modal-close').addEventListener('click', closeModal);
$('modal-overlay').addEventListener('click', (e) => {
  if (e.target === $('modal-overlay')) closeModal();
});

$('form-setup').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = $('setup-error');
  errEl.classList.add('hidden');

  const r1 = $('setup-real-pass').value;
  const r2 = $('setup-real-pass2').value;
  const d1 = $('setup-decoy-pass').value;
  const d2 = $('setup-decoy-pass2').value;

  if (r1 !== r2) {
    errEl.textContent = t('Master passwords do not match.');
    errEl.classList.remove('hidden');
    return;
  }
  if (d1 !== d2) {
    errEl.textContent = t('Secondary passwords do not match.');
    errEl.classList.remove('hidden');
    return;
  }

  if (storageInfo.mode === 'local' && !confirmLocalVault()) return;
  await ensureCookiePermission();

  const res = await sendMsg({
    type: 'SETUP_VAULT',
    mode: storageInfo.mode,
    expectedRevision: storageInfo.revision,
    realPassword: r1,
    decoyPassword: d1,
    maxFailedAttempts: Number($('setup-max-fails').value) || 3,
    panicWipeBrowserData: $('setup-wipe-browser').checked,
  });

  if (!res.ok) {
    errEl.textContent = res.error;
    errEl.classList.remove('hidden');
    return;
  }

  e.target.reset();
  await refreshState(res.warning || t('Encrypted vault created'));
});

function showRestoreSummary(res) {
  if (res.warning) return showToast(res.warning, 8000);
  const parts = [];
  if (res.restoredCookies > 0) parts.push(t('Cookies: {count}', { count: res.restoredCookies }));
  if (res.restoredHistory > 0) parts.push(t('History: {count}', { count: res.restoredHistory }));
  if (res.reloadedTabs > 0) parts.push(t('Tabs reloaded: {count}', { count: res.reloadedTabs }));
  if (parts.length) showToast(t('Restored: {details}', { details: parts.join(' • ') }), 3400);
}

$('form-unlock').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = $('unlock-error');
  errEl.classList.add('hidden');

  const btn = $('btn-unlock-submit');
  btn.disabled = true;
  btn.textContent = deviceBindInfo.enabled ? t('Waiting for approval...') : t('Unlocking...');

  await ensureCookiePermission();

  try {
    const res = await sendMsg({
      type: 'UNLOCK',
      password: $('unlock-password').value,
    });

    if (!res.ok) {
      errEl.textContent = res.error || t('Incorrect password.');
      errEl.classList.remove('hidden');
      $('unlock-password').select();
      return;
    }

    vaultData = res.data;
    $('unlock-password').value = '';
    if (res.liveStats) liveStats = res.liveStats;
    showView('vault');
    renderAll();
    showRestoreSummary(res);
  } finally {
    btn.disabled = false;
    btn.textContent = t('Unlock');
  }
});

$('btn-unlock-bio').addEventListener('click', async () => {
  const errEl = $('unlock-error');
  errEl.classList.add('hidden');
  const btn = $('btn-unlock-bio');
  const lbl = $('btn-unlock-bio-label');
  const orig = lbl.textContent;
  btn.disabled = true;
  lbl.textContent = t('Waiting for Touch ID...');

  await ensureCookiePermission();

  try {
    const res = await sendMsg({ type: 'BIO_UNLOCK' });
    if (!res || !res.ok) {
      errEl.textContent = res?.error || t('Touch ID verification failed.');
      errEl.classList.remove('hidden');
      return;
    }
    vaultData = res.data;
    $('unlock-password').value = '';
    if (res.liveStats) liveStats = res.liveStats;
    showView('vault');
    renderAll();
    showRestoreSummary(res);
  } finally {
    btn.disabled = false;
    lbl.textContent = orig;
  }
});

$('toggle-bio-unlock').addEventListener('change', async (e) => {
  const enable = e.target.checked;
  if (enable) {
    const res = await sendMsg({ type: 'BIO_ENROLL' });
    if (!res || !res.ok) {
      e.target.checked = false;
      showToast(res?.error || t('Could not enable Touch ID'));
      return;
    }
    bioInfo.enrolled = true;
    showToast(t('{method} enabled', { method: bioInfo.label || 'Touch ID' }));
  } else {
    const res = await sendMsg({ type: 'BIO_CLEAR' });
    if (!res.ok) {
      e.target.checked = true;
      showToast(res.error || t('Could not disable Touch ID'));
      return;
    }
    bioInfo.enrolled = false;
    showToast(t('{method} disabled', { method: bioInfo.label || 'Touch ID' }));
  }
});

function openDeviceBindModal(enable) {
  $('modal-title').textContent = enable ? t('Bind to this Mac') : t('Disable device binding');
  const form = $('modal-form');
  form.textContent = '';

  const note = document.createElement('div');
  note.className = 'warn-box';
  note.textContent = enable
    ? t('There is no recovery key. If this Mac is wiped or lost, the vault file can never be opened. Every unlock will require Touch ID or your Mac password.')
    : t('The vault file will become portable again and can be opened with your password on other computers.');

  const fReal = formField(t('Master password'), 'realPass', '', 'password', '••••••••', true);
  const fDecoy = formField(t('Secondary password'), 'decoyPass', '', 'password', '••••••••', true);

  const errBox = document.createElement('div');
  errBox.className = 'error-box hidden';

  const submitBtn = document.createElement('button');
  submitBtn.type = 'submit';
  submitBtn.className = 'btn btn-primary btn-lg btn-block';
  submitBtn.textContent = enable ? t('Approve & bind') : t('Disable binding');

  form.append(note, fReal, fDecoy, errBox, submitBtn);

  form.onsubmit = async (e) => {
    e.preventDefault();
    errBox.classList.add('hidden');
    const realPassword = form.elements.realPass.value;
    const decoyPassword = form.elements.decoyPass.value;

    submitBtn.disabled = true;
    submitBtn.textContent = enable ? t('Verifying...') : t('Updating...');
    try {
      const res = await sendMsg({
        type: enable ? 'ENABLE_DEVICE_BIND' : 'DISABLE_DEVICE_BIND',
        realPassword,
        decoyPassword,
      });
      if (!res || !res.ok) {
        errBox.textContent = res?.error || t('Operation failed.');
        errBox.classList.remove('hidden');
        return;
      }
      deviceBindInfo = res.deviceBind || { available: deviceBindInfo.available, enabled: enable };
      $('toggle-device-bind').checked = Boolean(deviceBindInfo.enabled);
      setPillText(
        'lock-storage-pill',
        deviceBindInfo.enabled ? t('Bound to this Mac · encrypted') : t('Local disk · encrypted')
      );
      closeModal();
      showToast(enable ? t('Vault bound to this Mac') : t('Device binding disabled'), 3400);
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = enable ? t('Approve & bind') : t('Disable binding');
    }
  };

  $('modal-overlay').classList.remove('hidden');
  setTimeout(() => fReal.querySelector('input')?.focus(), 40);
}

$('toggle-device-bind').addEventListener('change', (e) => {
  const enable = e.target.checked;
  // Keep switch reflecting persisted state until modal confirms
  e.target.checked = !enable;
  openDeviceBindModal(enable);
});

$('btn-toggle-unlock-vis').addEventListener('click', () => {
  const inp = $('unlock-password');
  inp.type = inp.type === 'password' ? 'text' : 'password';
});

$('btn-lock-now').addEventListener('click', async () => {
  const res = await sendMsg({ type: 'LOCK' });
  await refreshState();
  if (!res.ok) showToast(res.error || t('Lock failed'), 8000);
  else if (res.warning) showToast(res.warning, 8000);
});

$('btn-wipe-traces').addEventListener('click', async () => {
  if (!confirm(t('Wipe browser history, cookies, cache, and downloads right now?'))) return;
  const res = await sendMsg({ type: 'WIPE_BROWSER_NOW' });
  showToast(res.wiped ? t('Browser traces wiped') : t('Wipe failed'));
});

$('search-input').addEventListener('input', (e) => {
  searchQuery = e.target.value.trim();
  $('btn-search-clear').classList.toggle('hidden', !searchQuery);
  renderPasswords();
  renderTotpList();
  renderPasskeys();
  renderCookies();
  renderNotes();
  renderBookmarks();
  renderHistory();
});

$('btn-search-clear').addEventListener('click', () => {
  $('search-input').value = '';
  searchQuery = '';
  $('btn-search-clear').classList.add('hidden');
  renderPasswords();
  renderTotpList();
  renderPasskeys();
  renderCookies();
  renderNotes();
  renderBookmarks();
  renderHistory();
  $('search-input').focus();
});

document.querySelectorAll('.sub-seg-btn').forEach((segBtn) => {
  segBtn.addEventListener('click', () => {
    const target = segBtn.dataset.sub;
    document.querySelectorAll('.sub-seg-btn').forEach((b) => b.classList.toggle('active', b === segBtn));
    $('sub-passwords').classList.toggle('hidden', target !== 'passwords');
    $('sub-totp').classList.toggle('hidden', target !== 'totp');
    $('sub-passkeys').classList.toggle('hidden', target !== 'passkeys');
  });
});

$('btn-open-qr-scanner').addEventListener('click', async () => {
  await ensureCookiePermission();
  await refreshActiveTab();

  // Inject directly from popup click handler (preserves Firefox MV3 activeTab user gesture!)
  if (activeTab && activeTab.id && api.scripting && typeof api.scripting.executeScript === 'function') {
    try {
      await api.scripting.executeScript({
        target: { tabId: activeTab.id },
        files: ['/src/overlay-messages.js', '/src/screen-qr-overlay.js'],
      });
      window.close();
      return;
    } catch (err) {
      // Fall through to standalone scanner only if this page truly blocks scripting (e.g. addons.mozilla.org)
      showToast(err?.message ? translateError(err.message) : t('Cannot access this page, opening scanner window...'));
    }
  }

  // Fallback for internal tabs (about:, chrome:, addons.mozilla.org)
  const url = api.runtime.getURL('src/scanner.html');
  try {
    await api.windows.create({
      url,
      type: 'popup',
      width: 430,
      height: 590,
    });
  } catch {
    api.tabs.create({ url });
  }
});

$('btn-add-totp-manual').addEventListener('click', () => openManualTotpModal());
$('btn-add-passkey').addEventListener('click', () => openPasskeyModal());

document.querySelectorAll('.tab').forEach((tabBtn) => {
  tabBtn.addEventListener('click', () => {
    closeFloating();
    if (currentTab !== tabBtn.dataset.tab) document.querySelector('.tab-content').scrollTop = 0;
    currentTab = tabBtn.dataset.tab;
    if (currentTab === 'settings' && vaultData) refreshCapacity(true);
    document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b === tabBtn));
    document.querySelectorAll('.pane').forEach((p) => {
      p.classList.toggle('hidden', p.id !== `tab-${currentTab}`);
    });
  });
});

$('btn-add-password').addEventListener('click', () => openPasswordModal());
$('btn-add-note').addEventListener('click', () => openNoteModal());
$('btn-add-bookmark').addEventListener('click', () => openBookmarkModal());

$('btn-grant-cookie-perm').addEventListener('click', async () => {
  const ok = await ensureCookiePermission();
  await updateCookiePermBanner();
  if (ok) {
    const res = await sendMsg({ type: 'ABSORB_COOKIES', wipeAfter: false });
    if (res.ok) {
      vaultData = res.data;
      updateStatsStrip();
      renderCookies();
      showToast(res.warning || t('Cookies synced: {count}', { count: res.captured }), 6000);
    } else showToast(res.error || t('Could not read cookies'));
  }
});

$('toggle-cookie-vault').addEventListener('change', async (e) => {
  if (e.target.checked) {
    const ok = await ensureCookiePermission();
    if (!ok) {
      e.target.checked = false;
      showToast(t('Cookie access permission not granted'));
      return;
    }
  }
  if (!(await saveToggle('cookieVaultEnabled', e.target.checked))) return;
  showToast(
    e.target.checked
      ? t('Automatic session sync enabled')
      : t('Automatic session sync disabled')
  );
});

$('toggle-auto-reload').addEventListener('change', async (e) => {
  if (!(await saveToggle('autoReloadTabsOnUnlock', e.target.checked))) return;
  showToast(e.target.checked ? t('Tabs will reload on unlock') : t('Auto tab reload disabled'));
});

$('btn-sync-cookies').addEventListener('click', async () => {
  const ok = await ensureCookiePermission();
  if (!ok) {
    showToast(t('Cookie access permission not granted'));
    return;
  }
  const res = await sendMsg({ type: 'ABSORB_COOKIES', wipeAfter: false });
  if (res.ok) {
    vaultData = res.data;
    if (res.liveStats) liveStats = res.liveStats;
    updateStatsStrip();
    renderCookies();
    showToast(res.warning || t('Cookies synced: {count} (vault total: {total})', { count: res.captured, total: res.totalInVault }), 6000);
  } else {
    showToast(res.error || t('Could not read cookies'));
  }
});

$('btn-absorb-cookies').addEventListener('click', async () => {
  const ok = await ensureCookiePermission();
  if (!ok) {
    showToast(t('Cookie access permission not granted'));
    return;
  }
  const res = await sendMsg({ type: 'ABSORB_COOKIES', wipeAfter: true });
  if (res.ok) {
    vaultData = res.data;
    if (res.liveStats) liveStats = res.liveStats;
    updateStatsStrip();
    renderCookies();
    showToast(res.warning || t('Cookies saved to vault: {count}', { count: res.captured }), 6000);
  } else {
    showToast(res.error || t('Could not read cookies'));
  }
});

$('btn-restore-cookies').addEventListener('click', async () => {
  const ok = await ensureCookiePermission();
  if (!ok) {
    showToast(t('Cookie access permission not granted'));
    return;
  }
  const res = await sendMsg({ type: 'RESTORE_COOKIES', reloadTabs: true });
  if (res.ok) {
    if (res.liveStats) liveStats = res.liveStats;
    renderCookies();
    const extra = res.reloadedTabs > 0 ? ' • ' + t('Tabs reloaded: {count}', { count: res.reloadedTabs }) : '';
    showToast(t('Cookies verified: {count}/{total}', { count: res.restored, total: res.requested }) + extra, 3200);
  } else {
    showToast(res.error || t('Restore failed'));
  }
});

$('toggle-history-vault').addEventListener('change', async (e) => {
  if (!(await saveToggle('historyVaultEnabled', e.target.checked))) return;
  showToast(
    e.target.checked
      ? t('Automatic history sync enabled')
      : t('Automatic history sync disabled')
  );
});

$('toggle-history-shield').addEventListener('change', async (e) => {
  if (!(await saveToggle('historyShieldEnabled', e.target.checked))) return;
  showToast(e.target.checked ? t('Live history shield enabled') : t('Live history shield disabled'));
});

$('btn-sync-history').addEventListener('click', async () => {
  const res = await sendMsg({ type: 'ABSORB_HISTORY', wipeAfter: false });
  if (res.ok) {
    vaultData = res.data;
    if (res.liveStats) liveStats = res.liveStats;
    updateStatsStrip();
    renderHistory();
    showToast(res.warning || t('History synced (+{count} new • vault: {total})', { count: res.added, total: vaultData.history.length }), 6000);
  } else {
    showToast(res.error || t('Sync failed'));
  }
});

$('btn-restore-history').addEventListener('click', async () => {
  const res = await sendMsg({ type: 'RESTORE_HISTORY' });
  if (res.ok) {
    if (res.liveStats) liveStats = res.liveStats;
    renderHistory();
    showToast(t('Entries restored: {count}/{total} (browser: {browser})', { count: res.restored, total: res.requested, browser: res.browserTotal }), 3200);
  } else {
    showToast(res.error || t('Restore failed'));
  }
});

$('btn-absorb-history').addEventListener('click', async () => {
  const res = await sendMsg({ type: 'ABSORB_HISTORY', wipeAfter: true });
  if (res.ok) {
    vaultData = res.data;
    if (res.liveStats) liveStats = res.liveStats;
    updateStatsStrip();
    renderHistory();
    showToast(res.warning || t('History vaulted'), 6000);
  } else {
    showToast(res.error || t('Operation failed'));
  }
});

$('btn-clear-vault-history').addEventListener('click', async () => {
  if (!confirm(t('Delete all encrypted history entries from your vault?'))) return;
  if (!(await persistVault('history', []))) return;
  renderHistory();
  showToast(t('Vaulted history cleared'));
});

$('btn-absorb-bookmarks').addEventListener('click', async () => {
  const wipe = confirm(
    t('Browser bookmarks will be copied into your encrypted vault. Remove them from the browser afterward?\n(OK = Vault & remove from browser, Cancel = Copy to vault only)')
  );
  const res = await sendMsg({ type: 'ABSORB_BOOKMARKS', wipeAfter: wipe });
  if (res.ok) {
    vaultData = res.data;
    updateStatsStrip();
    renderBookmarks();
    showToast(res.warning || t('Bookmarks added to vault: {count}', { count: res.added }), 6000);
  } else {
    showToast(res.error || t('Operation failed'));
  }
});

['gen-length', 'gen-upper', 'gen-lower', 'gen-digits', 'gen-symbols'].forEach((id) => {
  $(id).addEventListener('input', refreshGenerator);
});
$('btn-gen-refresh').addEventListener('click', refreshGenerator);
$('btn-gen-copy').addEventListener('click', () => {
  copySecret($('gen-output').textContent, t('Generated password copied'));
});

function openChangePasswordModal() {
  let target = 'primary';

  $('modal-title').textContent = t('Change Password');
  const form = $('modal-form');
  form.textContent = '';

  const seg = document.createElement('div');
  seg.className = 'seg sub-segment';
  seg.style.setProperty('--n', '2');
  const btnPrimary = document.createElement('button');
  btnPrimary.type = 'button';
  btnPrimary.className = 'sub-seg-btn active';
  btnPrimary.textContent = t('Master');
  const btnSecondary = document.createElement('button');
  btnSecondary.type = 'button';
  btnSecondary.className = 'sub-seg-btn';
  btnSecondary.textContent = t('Secondary');
  const segThumb = document.createElement('span');
  segThumb.className = 'seg-thumb';
  seg.append(btnPrimary, btnSecondary, segThumb);

  const fCur = formField(t('Current master password'), 'curPass', '', 'password', '••••••••', true);
  const fSecondary = formField(t('Secondary password'), 'secondaryPass', '', 'password', '••••••••', true);
  const secondary = fSecondary.querySelector('input');
  fSecondary.hidden = secondary.disabled = true;
  fSecondary.classList.add('hidden');
  const fNew = formField(t('New master password'), 'newPass', '', 'password', '••••••••', true);
  const sBar = document.createElement('div');
  sBar.className = 'strength-bar';
  sBar.id = 'cp-strength-bar';
  for (let i = 0; i < 4; i++) sBar.appendChild(document.createElement('span'));
  fNew.appendChild(sBar);
  const fNew2 = formField(t('Confirm new password'), 'newPass2', '', 'password', '••••••••', true);

  const errBox = document.createElement('div');
  errBox.className = 'error-box hidden';

  const submitBtn = document.createElement('button');
  submitBtn.type = 'submit';
  submitBtn.className = 'btn btn-primary btn-lg btn-block';
  submitBtn.textContent = t('Update password');

  fNew.querySelector('input').addEventListener('input', (e) => {
    updateStrengthBar('cp-strength-bar', e.target.value);
  });

  const switchTarget = (next) => {
    target = next;
    fSecondary.hidden = secondary.disabled = next !== 'secondary';
    fSecondary.classList.toggle('hidden', secondary.disabled);
    secondary.value = '';
    btnPrimary.classList.toggle('active', next === 'primary');
    btnSecondary.classList.toggle('active', next === 'secondary');
    fNew.querySelector('label').textContent =
      next === 'primary' ? t('New master password') : t('New secondary password');
    errBox.classList.add('hidden');
  };
  btnPrimary.addEventListener('click', () => switchTarget('primary'));
  btnSecondary.addEventListener('click', () => switchTarget('secondary'));

  form.append(seg, fCur, fSecondary, fNew, fNew2, errBox, submitBtn);

  form.onsubmit = async (e) => {
    e.preventDefault();
    errBox.classList.add('hidden');
    const curPass = form.elements.curPass.value;
    const newPass = form.elements.newPass.value;
    const newPass2 = form.elements.newPass2.value;

    if (newPass !== newPass2) {
      errBox.textContent = t('New passwords do not match.');
      errBox.classList.remove('hidden');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = t('Encrypting...');
    try {
      const res = await sendMsg({
        type: 'CHANGE_PASSWORD',
        target,
        currentPassword: curPass,
        secondaryPassword: secondary.value,
        newPassword: newPass,
      });
      if (!res || !res.ok) {
        errBox.textContent = res?.error || t('Could not update password.');
        errBox.classList.remove('hidden');
        return;
      }
      if (res.bioCleared) {
        bioInfo.enrolled = false;
        const bioToggle = $('toggle-bio-unlock');
        if (bioToggle) bioToggle.checked = false;
      }
      closeModal();
      showToast(
        res.bioCleared
          ? t('Password updated (Touch ID reset; re-enable in Settings)')
          : target === 'primary'
          ? t('Master password updated')
          : t('Secondary password updated'),
        3600
      );
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = t('Update password');
    }
  };

  $('modal-overlay').classList.remove('hidden');
}

$('btn-change-password').addEventListener('click', openChangePasswordModal);

$('btn-save-settings').addEventListener('click', async () => {
  const settings = {
    ...vaultData.settings,
    settingsVersion: 3,
    autoLockMinutes: Math.max(0, Number($('set-autolock').value) || 0),
    lockOnSleepEnabled: $('set-lock-on-sleep').checked,
    clipboardClearSeconds: Math.max(5, Number($('set-clipclear').value) || 20),
    maxFailedAttempts: Math.max(2, Math.min(10, Number($('set-maxfails').value) || 3)),
    autoTotpPromptEnabled: $('set-auto-totp-prompt').checked,
    passkeyAutoInterceptEnabled: $('set-passkey-intercept').checked,
    autoLoginPromptEnabled: $('set-auto-login-prompt').checked,
    panicWipeRealVault: $('set-panic-wipe-vault').checked,
    panicWipeBrowserData: $('set-panic-wipe-browser').checked,
  };
  if (!(await persistVault('settings', settings))) return;
  showToast(t('Settings saved'));
});

$('btn-export-vault').addEventListener('click', async () => {
  let bytes;
  try {
    if (storageInfo?.size > 32 * MIB) bytes = await downloadVault(api);
    else {
      const res = await sendMsg({type:'EXPORT_VAULT'});
      if (!res.ok) throw new Error(res.error);
      bytes = base64ToBytes(res.b64);
    }
  } catch (error) {
    showToast(translateError(error.message) || t('Export failed'));
    return;
  }
  const blob = new Blob([bytes], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `falsefloor-backup-${new Date().toISOString().slice(0, 10)}.vault`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(t('.vault backup downloaded'));
});

$('btn-import-vault').addEventListener('click', triggerImportVault);
$('btn-setup-import').addEventListener('click', triggerImportVault);
$('btn-lock-import').addEventListener('click', triggerImportVault);
$('btn-restore-file').addEventListener('click', triggerImportVault);

const MIB = 1024 * 1024;
let capacityRequest = 0;
let backupRequest = 0;
let storageOpener = null;

$('modal-overlay').addEventListener('keydown', event => {
  if (storageOpener && event.key === 'Escape') {
    event.preventDefault();
    closeModal();
  }
});

function backupWarning(message) {
  $('backup-warning').textContent = message || '';
  $('backup-warning').classList.toggle('hidden', !message);
}

function clearStoragePanel() {
  capacityRequest++;
  backupRequest++;
  $('capacity-summary').textContent = '';
  $('capacity-detail').textContent = '';
  $('capacity-meter').classList.add('hidden');
  $('capacity-groups').textContent = '';
  $('managed-backups').classList.add('hidden');
  $('purge-backups').checked = false;
  $('purge-backups').disabled = true;
  $('btn-grow-vault').classList.add('hidden');
  $('btn-grow-vault').onclick = null;
  backupWarning('');
}

async function refreshCapacity(refreshPolicy = false) {
  const request = ++capacityRequest;
  const res = await sendMsg({ type: 'GET_CAPACITY' });
  if (request !== capacityRequest || !vaultData) return;
  const summary = $('capacity-summary');
  if (!res.ok) {
    clearStoragePanel();
    summary.textContent = t('Usage unavailable');
    $('capacity-detail').textContent = res.error || summary.textContent;
    return;
  }

  const { used, limit, groups, size, managedBackups, canGrow } = res;
  const percent = Math.floor(100 * used / limit);
  const warning = percent >= 95 ? t('Critical') : percent >= 80 ? t('Low space') : t('Vault');
  summary.dataset.level = percent >= 95 ? 'critical' : percent >= 80 ? 'high' : 'normal';
  const formatBytes = new Intl.NumberFormat(locale());
  const usage = t('{used} / {limit} bytes', { used: formatBytes.format(used), limit: formatBytes.format(limit) });
  const utilization = t('{percent}% used', { percent });
  summary.textContent = `${warning} · ${utilization} · ${usage}`;
  const meter = $('capacity-meter');
  meter.max = limit;
  meter.value = Math.min(used, limit);
  meter.dataset.level = summary.dataset.level;
  meter.classList.remove('hidden');
  const bytesLeft = formatBytes.format(Math.abs(limit - used));
  const remaining = used > limit ? t('{count} bytes over capacity', { count: bytesLeft }) : t('{count} bytes free', { count: bytesLeft });
  $('capacity-detail').textContent = `${utilization} · ${remaining}`;
  const labels = { cookies: t('Cookies'), history: t('History'), passwords: t('Passwords'), other: t('Other') };
  const details = groups.map(({ field, bytes }) => `${labels[field]} ${formatBytes.format(bytes)}`).join(' · ');
  $('capacity-groups').textContent = t('Estimated bytes: {details}', { details });
  const grow = $('btn-grow-vault');
  grow.classList.toggle('hidden', !canGrow);
  if (storageInfo) storageInfo.size = size;
  grow.onclick = canGrow ? () => openGrowth(size, res.maxContainerSize) : null;
  $('managed-backups').classList.toggle('hidden', !managedBackups);
  if (!managedBackups) {
    backupWarning(t('Managed backups are unavailable. Use Export .vault for a personal copy.'));
  } else if (currentTab === 'settings' && (refreshPolicy || $('purge-backups').disabled)) {
    loadBackupPolicy();
  }
}

async function loadBackupPolicy() {
  const request = ++backupRequest;
  const toggle = $('purge-backups');
  toggle.disabled = true;
  const res = await sendMsg({ type: 'GET_BACKUPS' });
  if (request !== backupRequest || !vaultData) return;
  backupWarning(res.ok ? res.warning : res.error || t('Could not load backups'));
  if (res.ok) {
    toggle.checked = res.purgeOnPanic;
    toggle.disabled = false;
  }
}

$('purge-backups').addEventListener('change', ({target}) => {
  const requested = target.checked;
  target.checked = !requested;
  const option = new Option(requested ? t('Delete managed backups') : t('Keep managed backups'), String(requested));
  storageDialog(t('Change panic policy'),
    requested ? t('A panic wipe will also remove managed copies. Exported files are not affected.')
      : t('Keeping backups lets someone with an old password and any required device key recover wiped data.'),
    t('On panic'), 'policy', [option],
    { realPassword: t('Primary password'), decoyPassword: t('Secondary password') }, async form => {
      const {realPassword, decoyPassword} = form.elements;
      const pending = sendMsg({type:'SET_BACKUP_POLICY', purgeOnPanic:requested,
        realPassword:realPassword.value, decoyPassword:decoyPassword.value});
      realPassword.value = decoyPassword.value = '';
      const result = await pending;
      if (!result.ok) {
        showToast(result.error || t('Could not save backup policy'), 6000);
        return false;
      }
      target.checked = requested;
      showToast(t('Backup policy saved'));
    });
});

$('btn-create-backup').addEventListener('click', async ({ target }) => {
  target.disabled = true;
  const res = await sendMsg({ type: 'CREATE_BACKUP' });
  target.disabled = false;
  if (!vaultData) return;
  showToast(res.warning || (res.ok ? t('Encrypted backup created') : res.error || t('Backup failed')), 5000);
  loadBackupPolicy();
});

function storageDialog(title, description, label, name, choices, passwords, submit) {
  storageOpener = document.activeElement;
  $('view-lock').inert = $('view-vault').inert = true;
  openModal(title, form => {
    const note = document.createElement('p');
    note.className = 'row-desc';
    note.textContent = description;
    const select = document.createElement('select');
    select.name = name;
    select.setAttribute('aria-label', label);
    select.required = true;
    select.append(...choices);
    form.append(note, select);
    for (const [field, text] of Object.entries(passwords)) {
      form.append(formField(text, field, '', 'password', '', true));
    }
  }, submit);
  const form = $('modal-form');
  form.querySelector('button[type="submit"]').textContent = title;
  form.elements[name].focus();
}

async function openBackups({ currentTarget }) {
  const mode = storageInfo.mode;
  currentTarget.disabled = true;
  const res = await sendMsg({ type: 'GET_BACKUPS' });
  currentTarget.disabled = false;
  if (currentTarget.closest('.hidden') || !$('modal-overlay').classList.contains('hidden')) return;
  currentTarget.focus();
  if (!res.ok) return showToast(res.error || t('Could not load backups'), 6000);
  if (!res.items.length) return showToast(res.warning || t('No managed backups yet'), 6000);
  const kinds = { daily: t('daily'), manual: t('manual'), safety: t('safety') };
  const dates = new Intl.DateTimeFormat(locale(), { dateStyle: 'short', timeStyle: 'medium' });
  const choices = res.items.map(item => {
    const text = `${dates.format(item.createdAt)} · ${kinds[item.kind]} · ${item.size / MIB} MiB`;
    const option = new Option(item.valid ? text : `${t('Unavailable')} · ${text}`, item.id);
    option.disabled = !item.valid;
    return option;
  });
  const first = choices.find(option => !option.disabled);
  if (!first) return showToast(res.warning || t('No usable backups. Check file integrity and device binding.'), 6000);
  first.selected = true;
  storageDialog(t('Restore backup'),
    [res.warning, t('Use the original backup password. Device-bound copies also need the matching key on this device. A safety copy is saved before replacement.')].filter(Boolean).join(' '),
    t('Encrypted backup'), 'backup', choices, { password: t('Backup password') }, async form => {
      const { password, backup } = form.elements;
      const storage = await currentStorage();
      if (!storage || !password.isConnected) return false;
      if (storage.mode !== mode || !storage.revision || !storage.managedBackups) {
        showToast(t('Storage changed. Reopen backups.'), 6000);
        return false;
      }
      if (!confirm(t('Replace the entire vault with {backup}? This locks the vault and replaces all current data.', { backup: backup.selectedOptions[0].text }))) {
        password.value = '';
        return false;
      }
      const pending = sendMsg({
        type: 'RESTORE_BACKUP', id: backup.value, password: password.value,
        confirm: true, expectedRevision: storage.revision, mode,
      });
      password.value = '';
      const result = await pending;
      if (!result.ok) {
        showToast(result.error || t('Restore failed'), 6000);
        return false;
      }
      showView('lock');
      await refreshState(result.warning || t('Backup restored. Unlock with the backup password.'));
    });
}

$('btn-lock-backups').addEventListener('click', openBackups);
$('btn-backups').addEventListener('click', openBackups);

function openGrowth(size, maxSize) {
  const choices = [4, 8, 16, 32, 64].filter(n => n * MIB > size && n * MIB <= maxSize)
    .map(n => new Option(`${n} MiB`, String(n * MIB)));
  storageDialog(t('Expand vault'),
    t('Choose a larger encrypted file. The size is visible on disk. Older versions cannot open it. A safety copy is saved first.'),
    t('New encrypted file size'), 'newSize', choices,
    { realPassword: t('Primary password'), decoyPassword: t('Secondary password') }, async form => {
      const { newSize, realPassword, decoyPassword } = form.elements;
      if (!confirm(t('Expand the encrypted file to {size}? You cannot shrink it in place.', { size: newSize.selectedOptions[0].text }))) {
        realPassword.value = decoyPassword.value = '';
        return false;
      }
      const pending = sendMsg({
        type: 'GROW_VAULT', size: Number(newSize.value), confirm: true,
        realPassword: realPassword.value, decoyPassword: decoyPassword.value,
      });
      realPassword.value = decoyPassword.value = '';
      const result = await pending;
      if (!result.ok) {
        showToast(result.error || t('Expansion failed'), 6000);
        return false;
      }
      if (storageInfo) storageInfo.size = Number(newSize.value);
      if (vaultData) refreshCapacity(true);
      showToast(result.warning || t('Vault expanded'), 5000);
    });
}

function confirmLocalVault() {
  return confirm(t('Native storage is unavailable. Create a separate vault in this browser profile? If you already have a vault on disk, cancel and reconnect native storage first.'));
}

async function currentStorage() {
  const status = await sendMsg({ type: 'GET_STATUS' });
  if (!status.ok || !status.storage) {
    $('status-error').textContent = status.error || t('Could not read vault status');
    showView('error');
    return null;
  }
  return status.storage;
}

$('file-import-input').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  e.target.value = '';
  if (!file) return;
  if (!validContainerSize(file.size)) {
    showToast(translateError('Invalid .vault file size.'));
    return;
  }
  openModal(t('Load encrypted backup'), (form) => {
    form.append(formField(t('Backup password'), 'password', '', 'password', '', true));
  }, async (form) => {
    const input = form.elements.password;
    const storage = await currentStorage();
    if (!storage || !input.isConnected) return false;
    const password = input.value;
    const existing = storage.revision !== null;
    if (existing) {
      if (!confirm(t('Replace your current encrypted vault with this backup? This permanently overwrites the current vault.'))) return false;
    } else if (storage.mode === 'local' && !confirmLocalVault()) return false;
    input.value = '';
    const meta = {password, confirm:existing, mode:storage.mode, expectedRevision:storage.revision};
    const res = file.size > 32 * MIB ? await uploadVault(api, file, meta) :
      await sendMsg({type:'IMPORT_VAULT', ...meta, b64:bytesToBase64(new Uint8Array(await file.arrayBuffer()))});
    if (!res.ok) {
      showToast(res.error || t('Import failed'), 6000);
      return false;
    }
    await refreshState(res.warning || t('.vault loaded — unlock with your password'));
  });
  $('modal-form').querySelector('button[type="submit"]').textContent = t('Load backup');
  $('modal-form').elements.password.focus();
});

async function resetVault() {
  const storage = await currentStorage();
  if (!storage) return;
  if (storage.revision === null) {
    await refreshState();
    return;
  }
  if (!confirm(t('Permanently delete the current encrypted vault and its managed backups, then return to setup? Exported files are not deleted.'))) return;
  const res = await sendMsg({ type: 'RESET_ALL', mode: storage.mode, expectedRevision: storage.revision });
  if (!res.ok) {
    showToast(res.error || t('Reset failed'), 6000);
    return;
  }
  await refreshState(res.warning || t('Vault reset'));
}

$('btn-reset-all').addEventListener('click', resetVault);
$('btn-lock-reset').addEventListener('click', resetVault);

// Import runs in its own window: Firefox closes the toolbar popup when a file picker opens
async function openImportWindow() {
  const url = api.runtime.getURL('src/import.html');
  try {
    await api.windows.create({ url, type: 'popup', width: 460, height: 680 });
  } catch {
    await api.tabs.create({ url });
  }
  window.close();
}

async function refreshGhostStatus() {
  const btn = $('btn-ghost-toggle');
  const banner = $('ghost-banner');
  const text = $('ghost-banner-text');
  const burnBtn = $('btn-ghost-burn');
  if (!btn || !banner) return;
  try {
    const res = await sendMsg({ type: 'GET_GHOST_STATUS' });
    if (!res || !res.ok) return;
    const isGhost = Boolean(res.activeTabIsGhost);
    const count = Number(res.activeGhostCount) || 0;
    btn.classList.toggle('active', isGhost);
    btn.title = isGhost
      ? t('Close this private Ghost Tab')
      : t('Open a private copy; keep the original tab');
    banner.title = t('Private storage is shared until the last private window closes.');
    if (isGhost) {
      banner.classList.remove('hidden');
      text.textContent = t('Private Ghost Tab ({count} open)', { count });
      burnBtn.textContent = t('Close');
      burnBtn.dataset.mode = 'active';
    } else if (count > 0) {
      banner.classList.remove('hidden');
      text.textContent =
        count === 1 ? t('1 Ghost Tab open in background') : t('{count} Ghost Tabs open in background', { count });
      burnBtn.textContent = t('Close All');
      burnBtn.dataset.mode = 'all';
    } else {
      banner.classList.add('hidden');
    }
  } catch {
    banner.classList.add('hidden');
  }
}

$('btn-ghost-toggle').addEventListener('click', async () => {
  const closing = $('btn-ghost-toggle').classList.contains('active');
  const res = await sendMsg({ type: 'TOGGLE_GHOST_TAB', closeTab: true });
  if (!res || !res.ok) {
    showToast(res?.error || t('Ghost Tab error'));
    return;
  }
  await refreshGhostStatus();
  showToast(closing ? t('Private Ghost Tab closed') : t('Private copy opened; original tab unchanged'));
});

$('btn-menu-new-ghost').addEventListener('click', async () => {
  $('more-menu').classList.add('hidden');
  const res = await sendMsg({ type: 'OPEN_GHOST_TAB' });
  if (!res || !res.ok) {
    showToast(res?.error || t('Could not open Ghost Tab'));
    return;
  }
  window.close();
});

$('btn-ghost-burn').addEventListener('click', async () => {
  const mode = $('btn-ghost-burn').dataset.mode || 'active';
  const res =
    mode === 'all'
      ? await sendMsg({ type: 'BURN_ALL_GHOST_TABS', closeTabs: true })
      : await sendMsg({ type: 'BURN_GHOST_TAB', closeTab: true });
  if (!res || !res.ok) {
    showToast(res?.error || t('Could not close Ghost Tabs'));
    return;
  }
  await refreshGhostStatus();
  showToast(t('Private storage clears when the last private window closes.'), 6000);
});

$('btn-import-external').addEventListener('click', openImportWindow);
$('btn-menu-import').addEventListener('click', openImportWindow);

async function openQuickSearch() {
  $('more-menu').classList.add('hidden');
  try {
    if (api.sidePanel && typeof api.sidePanel.open === 'function') {
      const win = await api.windows.getCurrent();
      if (win?.id != null) {
        await api.sidePanel.open({ windowId: win.id });
        return;
      }
    }
    if (api.sidebarAction && typeof api.sidebarAction.toggle === 'function') {
      await api.sidebarAction.toggle();
      return;
    }
  } catch {
    // Fall back to opening the sidebar page in a new tab.
  }
  await api.tabs.create({ url: api.runtime.getURL('src/sidebar.html') });
  window.close();
}

$('btn-menu-sidebar').addEventListener('click', openQuickSearch);

async function openManager(route = 'library') {
  await api.tabs.create({url:api.runtime.getURL('src/manager.html') + '#' + route});
  window.close();
}

$('btn-manager').addEventListener('click', () => openManager());
$('btn-menu-manager').addEventListener('click', () => openManager());
$('btn-advanced-generator').addEventListener('click', () => openManager('generator'));
api.runtime.onMessage?.addListener(message => {
  if (message.type === 'MANAGER_LOCKED' && vaultData) location.reload();
});

const languageSelect = $('language-select');
languageSelect.value = languagePreference;
languageSelect.addEventListener('change', async () => {
  languageSelect.disabled = true;
  try {
    languagePreference = await setLanguage(languageSelect.value);
  } catch {
    languageSelect.value = languagePreference;
    showToast(t('Could not save language.'));
    return;
  } finally {
    languageSelect.disabled = false;
  }
  translateMarkup();
  if (vaultData) {
    $('settings-storage-info').textContent = formatStorageLabel(storageInfo);
    $('settings-bio-label').textContent = t('Unlock with {method}', {method:bioInfo.label || 'Touch ID'});
    renderAll({preserveDrafts:true});
  }
  languageSelect.focus({preventScroll:true});
});

// Boot
initWidgets();
refreshState();
