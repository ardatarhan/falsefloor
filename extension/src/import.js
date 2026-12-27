import { makeSiteIcon } from './brand-icons.js';
import { decodeImportBytes, MAX_IMPORT_BYTES, parseImportFile } from './importers.js';
import { initLanguage, translatePage, translator } from './i18n.js';
import { translateError } from './errors.js';
import messages from './tools-messages.js';

await initLanguage();
translatePage(messages);
const t = translator(messages);

const api = typeof browser !== 'undefined' ? browser : chrome;
const $ = (id) => document.getElementById(id);

const SOURCES = [
  { name: 'Bitwarden', tag: 'JSON / CSV', path: 'Tools → Export vault → .json' },
  { name: '1Password', tag: 'CSV', path: 'File → Export → CSV' },
  { name: 'Proton Pass', tag: 'CSV', path: 'Settings → Export → CSV' },
  { name: 'LastPass', tag: 'CSV', path: 'Advanced options → Export' },
  { name: 'KeePassXC', tag: 'CSV', path: 'Database → Export → CSV' },
  { name: 'Dashlane', tag: 'CSV', path: 'Settings → Export data → CSV' },
  { name: 'Chrome / Edge / Brave', tag: 'CSV', path: 'Password Manager → Settings → Export' },
  { name: 'Firefox', tag: 'CSV', path: 'about:logins → ••• → Export Logins' },
];

let parsed = null;
let toastTimer = null;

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

function showToast(text) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

function showError(text) {
  const el = $('imp-error');
  if (!text) {
    el.classList.add('hidden');
    return;
  }
  el.textContent = text;
  el.classList.remove('hidden');
}

function showStep(step) {
  for (const id of ['imp-locked', 'imp-pick', 'imp-preview', 'imp-done']) {
    $(id).classList.toggle('hidden', id !== `imp-${step}`);
  }
  $('imp-back').classList.toggle('hidden', step !== 'preview');
  $('imp-go').classList.toggle('hidden', step !== 'preview');
  $('imp-finish').classList.toggle('hidden', step !== 'done');
  document.querySelector('.imp-main')?.scrollTo(0, 0);
}

function renderSources() {
  const wrap = $('imp-sources');
  wrap.textContent = '';
  for (const src of SOURCES) {
    const row = document.createElement('div');
    row.className = 'row src-row';
    const text = document.createElement('div');
    text.className = 'row-text';
    const title = document.createElement('div');
    title.className = 'row-title';
    title.textContent = src.name;
    const path = document.createElement('div');
    path.className = 'src-path';
    path.textContent = t(src.path);
    text.append(title, path);
    const tag = document.createElement('span');
    tag.className = 'src-tag';
    tag.textContent = src.tag;
    row.append(makeSiteIcon({ title: src.name }), text, tag);
    wrap.appendChild(row);
  }
}

function renderPreview(fileName) {
  $('imp-file-name').textContent = fileName;
  $('imp-format').textContent = parsed.formatLabel;
  $('imp-c-pw').textContent = String(parsed.passwords.length);
  $('imp-c-totp').textContent = String(parsed.totp.length);
  $('imp-c-notes').textContent = String(parsed.notes.length);

  const sample = $('imp-sample');
  sample.textContent = '';
  const count = parsed.passwords.length + parsed.notes.length;
  for (let i = 0; i < Math.min(count, 5); i++) {
    const password = parsed.passwords[i];
    const r = password || parsed.notes[i - parsed.passwords.length];
    const card = document.createElement('div');
    card.className = 'item-card';
    const main = document.createElement('div');
    main.className = 'item-main';
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = r.title;
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = password ? password.username || password.url || '—' : t('Secure note');
    main.append(title, sub);
    card.append(makeSiteIcon({ title: r.title, url: password?.url || '', preferGlobe: Boolean(password?.url) }), main);
    sample.appendChild(card);
  }
  if (count > 5) {
    const more = document.createElement('div');
    more.className = 'sample-more';
    more.textContent = t('and {count} more', { count: count - 5 });
    sample.appendChild(more);
  }
  sample.classList.toggle('hidden', count === 0);

  const warn = $('imp-warnings');
  warn.textContent = '';
  for (const w of parsed.warnings) {
    const line = document.createElement('div');
    const count = w.match(/^\d+/)?.[0];
    line.textContent = count ? t(w.replace(/^\d+/, '{count}'), { count }) : t(w);
    warn.appendChild(line);
  }
  warn.classList.toggle('hidden', parsed.warnings.length === 0);

  const total = parsed.passwords.length + parsed.totp.length + parsed.notes.length;
  $('imp-go').disabled = total === 0;
  $('imp-go').textContent = total > 0 ? t('Import ({count})', { count: total }) : t('Nothing to import');
}

async function handleFile(file) {
  showError('');
  if (!file) return;
  if (file.size > MAX_IMPORT_BYTES) {
    showError(t('File is too large (max 10 MB).'));
    return;
  }
  try {
    const buf = await file.arrayBuffer();
    const text = decodeImportBytes(buf);
    parsed = parseImportFile(text, file.name);
    renderPreview(file.name);
    showStep('preview');
  } catch (err) {
    parsed = null;
    showError(t(err?.message || 'Could not read file.'));
  }
}

async function runImport() {
  if (!parsed) return;
  const btn = $('imp-go');
  btn.disabled = true;
  btn.textContent = t('Encrypting...');
  showError('');
  try {
    const res = await sendMsg({
      type: 'IMPORT_ITEMS',
      items: { passwords: parsed.passwords, totp: parsed.totp, notes: parsed.notes },
    });
    if (!res || !res.ok) {
      showError(res?.error ? translateError(res.error) : t('Import failed.'));
      btn.disabled = false;
      btn.textContent = t('Retry');
      return;
    }
    const parts = [];
    if (res.added.passwords) parts.push(`${t('Passwords')}: ${res.added.passwords}`);
    if (res.added.totp) parts.push(`${t('2FA codes')}: ${res.added.totp}`);
    if (res.added.notes) parts.push(`${t('Notes')}: ${res.added.notes}`);
    let text = parts.length ? parts.join(' · ') : t('No new items added.');
    if (res.duplicates) text += ` ${t('Duplicates skipped: {count}', { count: res.duplicates })}`;
    $('imp-done-text').textContent = text;
    parsed = null;
    showStep('done');
  } catch (err) {
    showError(err?.message ? translateError(err.message) : t('Import failed.'));
    btn.disabled = false;
    btn.textContent = t('Retry');
  }
}

function initDrop() {
  const zone = $('imp-drop');
  const prevent = (e) => {
    e.preventDefault();
    e.stopPropagation();
  };
  ['dragenter', 'dragover'].forEach((ev) =>
    window.addEventListener(ev, (e) => {
      prevent(e);
      zone.classList.add('over');
    })
  );
  ['dragleave', 'dragend'].forEach((ev) =>
    window.addEventListener(ev, (e) => {
      if (e.target === document.documentElement || e.target === zone || !e.relatedTarget) zone.classList.remove('over');
    })
  );
  window.addEventListener('drop', (e) => {
    prevent(e);
    zone.classList.remove('over');
    if ($('imp-pick').classList.contains('hidden')) return;
    const file = e.dataTransfer?.files?.[0];
    if (file) handleFile(file);
  });
}

async function boot() {
  renderSources();
  initDrop();

  $('imp-file').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    handleFile(f);
  });
  $('imp-go').addEventListener('click', runImport);
  $('imp-back').addEventListener('click', () => {
    parsed = null;
    showError('');
    showStep('pick');
  });
  $('imp-finish').addEventListener('click', () => window.close());
  $('imp-close').addEventListener('click', () => window.close());

  try {
    const st = await sendMsg({ type: 'GET_STATUS' });
    if (!st || !st.unlocked) {
      showStep('locked');
      return;
    }
  } catch {
    showStep('locked');
    return;
  }
  showStep('pick');
}

boot();
