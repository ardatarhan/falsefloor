import { initLanguage, translatePage, translator } from './i18n.js';
import { translateError } from './errors.js';
import messages from './messages.js';
import { api } from './storage.js';

const t = translator(messages);

const $ = (id) => document.getElementById(id);
const searchInput = $('sb-search');
const searchForm = $('sb-search-form');
const clearBtn = $('sb-clear');
const lockBtn = $('sb-lock');
const unlockBtn = $('sb-unlock');
const lockedState = $('sb-locked');
const emptyState = $('sb-empty');
const emptyText = $('sb-empty-text');
const listWrap = $('sb-list-wrap');
const resultsEl = $('sb-results');
const countEl = $('sb-count');
const toastEl = $('sb-toast');

const FIELD_LABELS = {
  passwords: 'Passwords',
  totp: '2FA codes',
  notes: 'Notes',
  bookmarks: 'Bookmarks',
  cards: 'Cards',
  identities: 'Identities',
  passkeys: 'Passkeys',
};

const ICON_PATHS = {
  copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
  open: ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5'],
};

function makeIcon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of ICON_PATHS[name]) {
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', d);
    svg.append(path);
  }
  return svg;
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

let unlocked = false;
let clipboardClearSeconds = 20;
let query = '';
let entries = [];
let searchSeq = 0;
let debounceTimer = null;
let toastTimer = null;
let clipboardTimer = null;

function showToast(text, error = false) {
  toastEl.textContent = text;
  toastEl.classList.toggle('sb-toast-error', error);
  toastEl.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 3200);
}

function showOnly(section) {
  lockedState.classList.toggle('hidden', section !== 'locked');
  emptyState.classList.toggle('hidden', section !== 'empty');
  listWrap.classList.toggle('hidden', section !== 'list');
}

function showLocked() {
  unlocked = false;
  entries = [];
  resultsEl.replaceChildren();
  lockBtn.classList.add('hidden');
  clearBtn.classList.toggle('hidden', !query);
  showOnly('locked');
}

function showEmpty(text) {
  unlocked = true;
  lockBtn.classList.remove('hidden');
  emptyText.textContent = text;
  resultsEl.replaceChildren();
  showOnly('empty');
}

async function fingerprintHex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function openManagerEntry(entry) {
  const url = api.runtime.getURL('src/manager.html') +
    `#library?field=${encodeURIComponent(entry.field)}&id=${encodeURIComponent(entry.id)}`;
  try {
    if (api.tabs?.create) {
      api.tabs.create({ url }).catch(() => {});
      return;
    }
  } catch {
    // Fall through to window.open
  }
  window.open(url, '_blank', 'noopener');
}

function openUnlockPage() {
  const url = api.runtime.getURL('src/popup.html');
  try {
    const win = window.open(url, '_blank', 'noopener');
    if (win) return;
  } catch {
    // Fall through to tabs.create
  }
  try {
    api.tabs?.create?.({ url })?.catch?.(() => {});
  } catch {
    // Ignore
  }
}

async function copyEntry(entry) {
  let response;
  try {
    response = await sendMsg({ type: 'SIDEBAR_COPY_ITEM', field: entry.field, id: entry.id });
  } catch {
    showToast(t('Could not reach the vault.'), true);
    return;
  }
  if (!response?.ok) {
    if (response?.error === 'Vault is locked.') showLocked();
    showToast(translateError(response?.error || 'Could not copy.'), true);
    return;
  }
  const value = response.value;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    showToast(t('Could not copy.'), true);
    return;
  }
  const secs = Number(clipboardClearSeconds) || 20;
  try {
    const fingerprint = await fingerprintHex(value);
    // Native host arming is best-effort; browsers without the host still get
    // the local timer below.
    sendMsg({ type: 'CLIPBOARD_ARM', fingerprint }).catch(() => {});
    clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(async () => {
      try {
        const current = await navigator.clipboard.readText();
        if (await fingerprintHex(current) === fingerprint) await navigator.clipboard.writeText('');
      } catch {
        // Clipboard read unavailable or denied; the native host may still clear it.
      }
    }, secs * 1000);
  } catch {
    // Fingerprint/arm failure must not hide the successful copy.
  }
  const label = t(response.label || 'Copy');
  showToast(t('{label} • clipboard clears in {secs}s', { label, secs }));
}

function renderRow(entry) {
  const li = document.createElement('li');
  li.className = 'sb-row';

  const main = document.createElement('button');
  main.type = 'button';
  main.className = 'sb-row-main';
  main.title = t('Copy');
  main.addEventListener('click', () => { copyEntry(entry); });

  const title = document.createElement('span');
  title.className = 'sb-row-title';
  title.textContent = entry.title || '';
  main.append(title);

  if (entry.subtitle) {
    const subtitle = document.createElement('span');
    subtitle.className = 'sb-row-sub';
    subtitle.textContent = entry.subtitle;
    main.append(subtitle);
  }

  const meta = document.createElement('span');
  meta.className = 'sb-row-meta';
  const tag = document.createElement('span');
  tag.className = 'sb-tag';
  tag.textContent = t(FIELD_LABELS[entry.field] || 'Search');
  meta.append(tag);
  if (entry.detail && entry.detail !== entry.subtitle) {
    const detail = document.createElement('span');
    detail.textContent = entry.detail;
    meta.append(detail);
  }
  main.append(meta);

  const actions = document.createElement('span');
  actions.className = 'sb-actions';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'sb-act sb-act-copy';
  copyBtn.title = t('Copy');
  copyBtn.setAttribute('aria-label', `${t('Copy')} ${entry.title || ''}`.trim());
  copyBtn.append(makeIcon('copy'));
  copyBtn.addEventListener('click', () => { copyEntry(entry); });

  const openBtn = document.createElement('button');
  openBtn.type = 'button';
  openBtn.className = 'sb-act';
  openBtn.title = t('Open in library');
  openBtn.setAttribute('aria-label', `${t('Open in library')} ${entry.title || ''}`.trim());
  openBtn.append(makeIcon('open'));
  openBtn.addEventListener('click', () => openManagerEntry(entry));

  actions.append(copyBtn, openBtn);
  li.append(main, actions);
  return li;
}

function renderResults() {
  if (!unlocked) return;
  if (!query.trim()) {
    showEmpty(t('Type to search your vault'));
    return;
  }
  if (entries.length === 0) {
    showEmpty(t('No results'));
    return;
  }
  showOnly('list');
  lockBtn.classList.remove('hidden');
  countEl.textContent = t('{n} results', { n: entries.length });
  const frag = document.createDocumentFragment();
  for (const entry of entries) frag.append(renderRow(entry));
  resultsEl.replaceChildren(frag);
}

async function runSearch() {
  const seq = ++searchSeq;
  const q = query;
  clearBtn.classList.toggle('hidden', !q);
  let response;
  try {
    response = await sendMsg({ type: 'SEARCH_VAULT', query: q });
  } catch {
    if (seq !== searchSeq) return;
    showEmpty(t('Could not reach the vault.'));
    return;
  }
  if (seq !== searchSeq) return;
  if (!response?.ok) {
    if (response?.error === 'Vault is locked.' || !unlocked) {
      showLocked();
      return;
    }
    showEmpty(translateError(response?.error || 'Could not reach the vault.'));
    return;
  }
  unlocked = true;
  clipboardClearSeconds = Number(response.clipboardClearSeconds) || 20;
  entries = Array.isArray(response.entries) ? response.entries : [];
  lockBtn.classList.remove('hidden');
  renderResults();
}

function scheduleSearch() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => { runSearch(); }, 100);
}

searchInput.addEventListener('input', () => {
  query = searchInput.value;
  clearBtn.classList.toggle('hidden', !query);
  scheduleSearch();
});

searchForm.addEventListener('submit', (event) => {
  event.preventDefault();
  clearTimeout(debounceTimer);
  runSearch();
});

clearBtn.addEventListener('click', () => {
  query = '';
  searchInput.value = '';
  clearTimeout(debounceTimer);
  searchInput.focus();
  runSearch();
});

searchInput.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && query) {
    event.preventDefault();
    clearBtn.click();
  }
});

lockBtn.addEventListener('click', async () => {
  lockBtn.disabled = true;
  try {
    await sendMsg({ type: 'LOCK' });
  } catch {
    // Even if the background is unreachable, never keep displaying results.
  } finally {
    lockBtn.disabled = false;
  }
  showLocked();
});

unlockBtn.addEventListener('click', () => {
  openUnlockPage();
});

// Popup unlock or auto-lock changes the vault state while the sidebar stays open.
if (api.runtime?.onMessage?.addListener) {
  api.runtime.onMessage.addListener((msg) => {
    if (msg?.type === 'MANAGER_LOCKED') showLocked();
  });
}

window.addEventListener('focus', () => { runSearch(); });
window.addEventListener('hashchange', () => { runSearch(); });

await initLanguage();
translatePage(messages);
await runSearch();
