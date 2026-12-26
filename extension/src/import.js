import { makeSiteIcon } from './brand-icons.js';
import { decodeImportBytes, MAX_IMPORT_BYTES, parseImportFile } from './importers.js';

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
    path.textContent = src.path;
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
  const rows = [
    ...parsed.passwords.map((p) => ({ title: p.title, sub: p.username || p.url, url: p.url })),
    ...parsed.notes.map((n) => ({ title: n.title, sub: 'Secure note', url: '' })),
  ];
  for (const r of rows.slice(0, 5)) {
    const card = document.createElement('div');
    card.className = 'item-card';
    const main = document.createElement('div');
    main.className = 'item-main';
    const t = document.createElement('div');
    t.className = 'item-title';
    t.textContent = r.title;
    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = r.sub || '—';
    main.append(t, sub);
    card.append(makeSiteIcon({ title: r.title, url: r.url, preferGlobe: Boolean(r.url) }), main);
    sample.appendChild(card);
  }
  if (rows.length > 5) {
    const more = document.createElement('div');
    more.className = 'sample-more';
    more.textContent = `and ${rows.length - 5} more item(s)`;
    sample.appendChild(more);
  }
  if (rows.length === 0) sample.classList.add('hidden');
  else sample.classList.remove('hidden');

  const warn = $('imp-warnings');
  warn.textContent = '';
  for (const w of parsed.warnings) {
    const line = document.createElement('div');
    line.textContent = w;
    warn.appendChild(line);
  }
  warn.classList.toggle('hidden', parsed.warnings.length === 0);

  const total = parsed.passwords.length + parsed.totp.length + parsed.notes.length;
  $('imp-go').disabled = total === 0;
  $('imp-go').textContent = total > 0 ? `Import ${total} item${total === 1 ? '' : 's'}` : 'Nothing to import';
}

async function handleFile(file) {
  showError('');
  if (!file) return;
  if (file.size > MAX_IMPORT_BYTES) {
    showError('File is too large (max 10 MB).');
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
    showError(err?.message || 'Could not read file.');
  }
}

async function runImport() {
  if (!parsed) return;
  const btn = $('imp-go');
  btn.disabled = true;
  btn.textContent = 'Encrypting...';
  showError('');
  try {
    const res = await sendMsg({
      type: 'IMPORT_ITEMS',
      items: { passwords: parsed.passwords, totp: parsed.totp, notes: parsed.notes },
    });
    if (!res || !res.ok) {
      showError(res?.error || 'Import failed.');
      btn.disabled = false;
      btn.textContent = 'Retry';
      return;
    }
    const parts = [];
    if (res.added.passwords) parts.push(`${res.added.passwords} password(s)`);
    if (res.added.totp) parts.push(`${res.added.totp} 2FA code(s)`);
    if (res.added.notes) parts.push(`${res.added.notes} note(s)`);
    let text = parts.length ? `Added ${parts.join(', ')}.` : 'No new items added.';
    if (res.duplicates) text += ` Skipped ${res.duplicates} duplicate(s).`;
    $('imp-done-text').textContent = text;
    parsed = null;
    showStep('done');
  } catch (err) {
    showError(err?.message || 'Import failed.');
    btn.disabled = false;
    btn.textContent = 'Retry';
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
