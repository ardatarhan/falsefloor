import { api } from './storage.js';
import { initLanguage, translator } from './i18n.js';
import { translateError } from './errors.js';
import staticMessages from './popup-static-messages.js';
import { render as home } from './manager-home.js';
import { render as library } from './manager-library.js';
import { render as security } from './manager-security.js';
import { render as generator } from './manager-generator.js';
import { render as backups } from './manager-backups.js';
import { renderTrash, renderActivity } from './manager-archive.js';

const t = translator({...staticMessages,
  'Vault manager': ['Kasa yöneticisi','Tresorverwaltung','Gestion du coffre','Gestor de bóveda','Управление хранилищем'],
  'Overview': ['Genel bakış','Übersicht','Vue d’ensemble','Resumen','Обзор'],
  'Library': ['Kütüphane','Bibliothek','Bibliothèque','Biblioteca','Библиотека'],
  'Generator': ['Üreteç','Generator','Générateur','Generador','Генератор'],
  'Trash': ['Çöp kutusu','Papierkorb','Corbeille','Papelera','Корзина'],
  'Activity': ['Etkinlik','Aktivität','Activité','Actividad','Действия'],
  'Search': ['Ara','Suchen','Rechercher','Buscar','Поиск'],
  'New item': ['Yeni kayıt','Neuer Eintrag','Nouvel élément','Nuevo elemento','Новая запись'],
  'Keyboard shortcuts': ['Klavye kısayolları','Tastenkürzel','Raccourcis clavier','Atajos de teclado','Сочетания клавиш'],
  'Close dialog or return to overview': ['Pencereyi kapat veya genel bakışa dön','Dialog schließen oder zur Übersicht zurückkehren','Fermer la fenêtre ou revenir à la vue d’ensemble','Cerrar el diálogo o volver al resumen','Закрыть окно или вернуться к обзору'],
  'Cancel': ['İptal','Abbrechen','Annuler','Cancelar','Отмена'],
  'Close': ['Kapat','Schließen','Fermer','Cerrar','Закрыть'],
  'Unlock vault': ['Kasa kilidini aç','Tresor entsperren','Déverrouiller le coffre','Desbloquear bóveda','Разблокировать хранилище'],
  'Try again': ['Tekrar dene','Erneut versuchen','Réessayer','Reintentar','Повторить'],
  'Could not reach the vault.': ['Kasaya erişilemedi.','Tresor nicht erreichbar.','Coffre inaccessible.','No se pudo acceder a la bóveda.','Хранилище недоступно.'],
  'Could not copy.': ['Kopyalanamadı.','Kopieren fehlgeschlagen.','Échec de la copie.','No se pudo copiar.','Не удалось скопировать.'],
  'Copied. Keep this tab open for {n}s for clipboard cleanup.': ['Kopyalandı. Panonun temizlenmesi için sekmeyi {n} sn açık tutun.','Kopiert. Tab zum Leeren der Zwischenablage {n} s geöffnet lassen.','Copié. Laissez cet onglet ouvert {n} s pour vider le presse-papiers.','Copiado. Mantén esta pestaña abierta {n} s para borrar el portapapeles.','Скопировано. Оставьте вкладку открытой на {n} с для очистки буфера обмена.'],
  'Clear your clipboard manually.': ['Panoyu elle temizleyin.','Zwischenablage manuell leeren.','Videz le presse-papiers manuellement.','Borra el portapapeles manualmente.','Очистите буфер обмена вручную.'],
  'Vault changed. Close the editor to refresh.': ['Kasa değişti. Yenilemek için düzenleyiciyi kapatın.','Tresor geändert. Zum Aktualisieren Editor schließen.','Le coffre a changé. Fermez l’éditeur pour actualiser.','La bóveda cambió. Cierra el editor para actualizar.','Хранилище изменилось. Закройте редактор для обновления.'],
});
await initLanguage();
const pages = {
  home: [t('Overview'), home, 'M3 10 12 3l9 7v11h-7v-7h-4v7H3Z'],
  library: [t('Library'), library, 'M3 4h5v16H3zM11 4v16M15 5l4-1 3 15-4 1z'],
  security: [t('Security'), security, 'M12 2 3 6v5q0 7 9 11 9-4 9-11V6Z M8 12l3 3 5-6'],
  generator: [t('Generator'), generator, 'M3 17 16 4l4 4L7 21zM12 8l4 4M5 2v6M2 5h6M18 15v6M15 18h6'],
  backups: [t('Backups'), backups, 'M3 8h18v13H3zM2 3h20v5H2zM9 13h6'],
  activity: [t('Activity'), renderActivity, 'M2 12h5l3-9 4 18 3-9h5'],
  trash: [t('Trash'), renderTrash, 'M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7M14 10v7'],
};
const shell = document.querySelector('#shell');
const gate = document.querySelector('#gate');
const root = document.querySelector('main');
const modal = document.querySelector('dialog');
const notice = document.querySelector('#notice');
const nav = document.querySelector('#pages');
const actions = document.querySelector('#actions');
const title = `${t('Vault manager')} · Falsefloor`;
document.title = title;
nav.setAttribute('aria-label', t('Vault manager'));
let snapshot, busy = false, checking = false, locking = false, stale = false;
let session = 0, view = 0, toastTimer, clipboardTimer;
let page = 'home', params = {};

function readRoute() {
  const [route, query] = location.hash.slice(1).split('?');
  if (!Object.hasOwn(pages, route)) return;
  page = route;
  const id = route === 'library' && new URLSearchParams(query).get('id');
  params = id ? {field: 'passwords', id} : {};
  history.replaceState(null, '', location.pathname);
}

function el(tag, className = '', text = '') {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== '') node.textContent = text;
  return node;
}

function toast(text, error = false) {
  clearTimeout(toastTimer);
  notice.classList.toggle('danger', error);
  notice.textContent = text;
  toastTimer = setTimeout(() => { notice.textContent = ''; }, error ? 7000 : 4000);
}

function report(error) {
  toast(error.message || t('Could not reach the vault.'), true);
}

function button(label, handler, kind = '') {
  const node = el('button', kind, label);
  node.type = 'button';
  node.addEventListener('click', async event => {
    const token = session;
    try { await handler(event); }
    catch (error) { if (token === session) report(error); }
  });
  return node;
}

function field(form, label, name, value = '', type = 'text', required = false) {
  const wrapper = el('label', 'manager-field', label);
  const input = el(type === 'textarea' ? 'textarea' : 'input');
  if (type !== 'textarea') input.type = type;
  input.name = name;
  input.required = required;
  input.autocomplete = type === 'password' ? 'new-password' : 'off';
  input.spellcheck = false;
  if (type === 'checkbox') input.checked = !!value;
  else input.value = value;
  wrapper.append(input);
  form.append(wrapper);
  return input;
}

function dismiss() {
  if (!modal.open) return;
  modal.close();
  document.body.append(notice);
  modal.replaceChildren();
  if (stale) void refresh();
}
modal.addEventListener('cancel', event => {
  event.preventDefault();
  if (!busy) dismiss();
});

function dialog(title, build, submitText, submit) {
  if (busy) return;
  dismiss();
  const form = el('form', 'stack');
  form.autocomplete = 'off';
  const heading = el('h2', '', title);
  heading.id = 'dialog-title';
  form.append(heading);
  build(form);
  const footer = el('footer', 'line');
  const cancel = button(submit ? t('Cancel') : t('Close'), dismiss);
  footer.append(cancel);
  if (submit) {
    const save = el('button', 'primary', submitText);
    save.type = 'submit';
    footer.append(save);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (save.disabled) return;
      save.disabled = cancel.disabled = true;
      try {
        if (await submit(form) && form.isConnected) dismiss();
      } catch (error) {
        if (form.isConnected) report(error);
      } finally { save.disabled = cancel.disabled = false; }
    });
  } else form.addEventListener('submit', event => event.preventDefault());
  form.append(footer);
  modal.append(form, notice);
  modal.showModal();
}

async function request(type, payload = {}) {
  const token = session;
  let response;
  try { response = await api.runtime.sendMessage({...payload, type}); }
  catch { throw new Error(t('Could not reach the vault.')); }
  if (token !== session) throw new Error(translateError('Vault is locked.'));
  if (!response?.ok) {
    if (response?.error === 'Vault is locked.') clearVault();
    throw new Error(translateError(response?.error) || t('Could not reach the vault.'));
  }
  if (response.warning) response.warning = translateError(response.warning);
  return response;
}

// Keep only a fingerprint for the timeout. Never erase a subsequent, unrelated copy.
async function fingerprint(text) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return new Uint8Array(hash).join(',');
}
async function clearClipboard(expected) {
  try {
    if (await fingerprint(await navigator.clipboard.readText()) === expected) await navigator.clipboard.writeText('');
  } catch {
    toast(t('Clear your clipboard manually.'), true);
    clearTimeout(toastTimer);
  }
}
async function copy(text) {
  const token = session;
  const seconds = snapshot.status.clipboardClearSeconds || 20;
  try {
    await navigator.clipboard.writeText(text);
    const expected = await fingerprint(text);
    clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(clearClipboard, seconds * 1000, expected);
    if (session === token) toast(t('Copied. Keep this tab open for {n}s for clipboard cleanup.', {n: seconds}));
  } catch { throw new Error(t('Could not copy.')); }
}

function render() {
  const current = ++view;
  dismiss();
  root.replaceChildren();
  gate.hidden = true;
  shell.hidden = false;
  const [label, draw] = pages[page];
  root.setAttribute('aria-label', label);
  document.title = `${label} · Falsefloor`;
  for (const item of nav.children) {
    if (item.dataset.page === page) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  }
  const active = fn => (...args) => { if (current === view) return fn(...args); };
  draw({root, data: snapshot.data, status: snapshot.status, params,
    go: active(go), toast: active(toast), dialog: active(dialog), copy: active(copy), change: active(change),
    request: async (...args) => {
      if (current !== view) throw new Error(translateError('Vault is locked.'));
      const response = await request(...args);
      if (current !== view) throw new Error(translateError('Vault is locked.'));
      return response;
    }, ui: {el, button, field},
  });
}

function go(route, options = {}) {
  if (!snapshot || busy) return;
  page = route;
  params = options;
  window.scrollTo(0, 0);
  render();
  if (!modal.open && !root.contains(document.activeElement)) root.focus({preventScroll: true});
}

async function change(op, payload = {}) {
  if (busy || !snapshot) return false;
  const token = session;
  busy = true;
  try {
    const result = await request('MANAGER_CHANGE', {...payload, op, revision: snapshot.revision});
    if (session !== token) return false;
    snapshot = result;
    stale = false;
    render();
    if (result.warning) toast(result.warning, true);
    return true;
  } catch (error) {
    if (session === token) report(error);
    return false;
  } finally { busy = false; }
}

function clearVault(error) {
  session++;
  view++;
  snapshot = undefined;
  stale = false;
  dismiss();
  notice.textContent = '';
  root.replaceChildren();
  shell.hidden = true;
  document.title = title;
  page = 'home';
  params = {};
  const link = el('a', 'primary', t('Unlock vault'));
  link.href = 'popup.html';
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  gate.replaceChildren(gate.firstElementChild, el('h1', '', error?.message || translateError('Vault is locked.')),
    error ? button(t('Try again'), refresh, 'primary') : link);
  gate.hidden = false;
}

async function lock() {
  if (locking || !snapshot) return;
  locking = true;
  clearVault();
  const token = session;
  try { await request('LOCK'); }
  catch (error) { if (token === session) clearVault(error); }
  finally { locking = false; }
}

async function refresh() {
  if (checking || locking) return;
  checking = true;
  const token = session;
  try {
    const status = await request('MANAGER_STATUS');
    if (token !== session) return;
    if (!status.unlocked) {
      if (snapshot || gate.querySelector('progress, button')) clearVault();
      return;
    }
    if (document.hidden || busy || (snapshot && snapshot.revision === status.revision)) return;
    if (modal.open) {
      if (!stale) toast(t('Vault changed. Close the editor to refresh.'));
      stale = true;
      return;
    }
    const previous = snapshot;
    const result = await request('MANAGER_GET');
    if (token !== session || busy || snapshot !== previous) return;
    if (modal.open) { stale = true; return; }
    stale = false;
    snapshot = result;
    // The generator has no vault-dependent content. Preserve its unsaved output.
    if (!previous || page !== 'generator') render();
    if (result.warning) toast(result.warning, true);
  } catch (error) {
    if (token === session) clearVault(error);
  } finally { checking = false; }
}

function search() {
  if (page !== 'library') go('library');
  const input = root.querySelector('input[type="search"], input[type="text"]');
  input?.focus();
  input?.select();
}
const shortcuts = {
  '/': [t('Search'), search],
  n: [t('New item'), () => go('library', {new: true})],
  g: [t('Generator'), () => go('generator')],
  l: [t('Lock vault'), lock],
  '?': [t('Keyboard shortcuts'), showShortcuts],
  Escape: [t('Close dialog or return to overview'), () => go('home')],
};
function showShortcuts() {
  dialog(t('Keyboard shortcuts'), form => {
    for (const [key, [label]] of Object.entries(shortcuts)) {
      const row = el('div', 'spread', label);
      row.append(el('kbd', '', key));
      form.append(row);
    }
  });
}

function navButton(label, action, path, key) {
  const item = button('', action);
  item.title = label;
  item.setAttribute('aria-label', label);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const shape = document.createElementNS(svg.namespaceURI, 'path');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  shape.setAttribute('d', path);
  shape.setAttribute('fill', 'none');
  shape.setAttribute('stroke', 'currentColor');
  shape.setAttribute('stroke-width', '1.7');
  shape.setAttribute('stroke-linejoin', 'round');
  shape.setAttribute('stroke-linecap', 'round');
  svg.append(shape);
  item.append(svg, el('span', '', label));
  if (key) item.append(el('kbd', '', key));
  return item;
}
for (const [route, [label, , path]] of Object.entries(pages)) {
  const item = navButton(label, () => go(route), path, route === 'generator' ? 'G' : '');
  item.dataset.page = route;
  nav.append(item);
}
actions.append(
  navButton(t('Search'), search, 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6', '/'),
  navButton(t('Keyboard shortcuts'), showShortcuts, 'M2 5h20v14H2zM6 9h.1M10 9h.1M14 9h.1M18 9h.1M7 14h10', '?'),
  navButton(t('Lock vault'), lock, 'M4 10h16v11H4zM7 10V7a5 5 0 0 1 10 0v3M12 14v3', 'L'),
);

document.addEventListener('keydown', event => {
  if (!snapshot || event.defaultPrevented || event.isComposing || event.repeat || event.altKey || modal.open) return;
  const key = event.key === 'Escape' ? event.key : event.key.toLowerCase();
  const command = event.metaKey || event.ctrlKey;
  if (command && key !== 'k') return;
  if (!command && (event.target.isContentEditable || event.target.matches('input, textarea, select'))) {
    if (key === 'Escape' && event.target instanceof HTMLInputElement && event.target.type === 'search') {
      event.preventDefault();
      if (event.target.value) {
        event.target.value = '';
        event.target.dispatchEvent(new Event('input', {bubbles: true}));
      } else event.target.blur();
    }
    return;
  }
  const shortcut = command ? '/' : key;
  if (!Object.hasOwn(shortcuts, shortcut)) return;
  event.preventDefault();
  shortcuts[shortcut][1]();
});
api.runtime.onMessage.addListener(message => {
  if (message.type === 'MANAGER_LOCKED') clearVault();
});
window.addEventListener('hashchange', () => {
  readRoute();
  if (snapshot) go(page, params);
});
window.addEventListener('pagehide', () => clearVault());
window.addEventListener('pageshow', refresh);
window.addEventListener('focus', refresh);
document.addEventListener('visibilitychange', refresh);
readRoute();
setInterval(refresh, 5000);
void refresh();
