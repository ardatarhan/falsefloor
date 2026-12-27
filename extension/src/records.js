import { duplicateKey } from './health.js';

const columns = {
  passwords: ['username', 'password', 'url', 'notes'],
  notes: ['content'],
  bookmarks: ['url'],
  cards: ['holder', 'number', 'expiry', 'cvv', 'notes'],
  identities: ['name', 'email', 'phone', 'address', 'idNumber', 'notes'],
  files: ['fileName', 'mime'],
};
export const editableFields = Object.freeze(Object.keys(columns));
const required = { passwords: 'password', notes: 'content', bookmarks: 'url', cards: 'number', files: 'fileName' };
const widgets = ['stats', 'favorites', 'recent', 'reminders'];
const actions = ['create', 'update', 'delete', 'restore', 'purge', 'merge', 'settings', 'import', 'unlock'];
const eventFields = [...editableFields, 'passkeys', 'totp', 'settings', 'dashboard', 'vault'];
const lifetime = 30 * 86400000;
const maxEvents = 200;
const validId = id => typeof id === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(id) && !Object.hasOwn(Object.prototype, id);
const plain = value => value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
const strings = value => Array.isArray(value) && value.every(text => typeof text === 'string');

function check(ok, error = 'Invalid vault record.') {
  if (!ok) throw new Error(error);
}

function indexRows(rows) {
  const map = new Map();
  for (const row of rows) {
    check(validId(row.id) && !map.has(row.id));
    map.set(row.id, row);
  }
  return map;
}

function lookup(map, id) {
  check(validId(id) && map.has(id), 'Record not found.');
  return map.get(id);
}

function liveTrash(rows, now) {
  return (rows || []).filter(row => editableFields.includes(row.field) && row.deletedAt > now - lifetime);
}

function history(entries, current) {
  const seen = new Set([current]);
  const result = [];
  for (const { password, changedAt } of entries) {
    if (!password || seen.has(password)) continue;
    seen.add(password);
    result.push({ password, changedAt });
    if (result.length === 5) break;
  }
  return result;
}

function record(field, item) {
  const createdAt = item.createdAt ?? item.updatedAt ?? 0;
  const row = {
    id: item.id, title: item.title ?? '', createdAt, updatedAt: item.updatedAt ?? createdAt,
    favorite: !!item.favorite, folder: item.folder ?? '', tags: item.tags ?? [],
  };
  for (const key of columns[field]) row[key] = item[key] ?? '';
  if (field === 'files') row.size = item.size;
  if (field === 'passwords') {
    row.touchRequired = !!item.touchRequired;
    row.passwordHistory = history(item.passwordHistory || [], item.password);
    row.passwordChangedAt = item.passwordChangedAt ?? item.updatedAt ?? createdAt;
    row.reminderDays = item.reminderDays ?? 0;
    row.recoveryCodes = item.recoveryCodes ?? [];
  }
  return row;
}

export function publicPassword(item) {
  if (!item.touchRequired) return record('passwords', item);
  return { id: item.id, title: item.title, touchRequired: true, updatedAt: item.updatedAt ?? item.createdAt ?? 0 };
}

function events(rows = []) {
  const result = [];
  for (const { action, field, at } of rows) {
    if (!actions.includes(action) || !eventFields.includes(field) || !Number.isFinite(at)) continue;
    result.push({ action, field, at });
    if (result.length === maxEvents) break;
  }
  return result;
}

export function projectData(data, now = Date.now()) {
  const view = { updatedAt: data.updatedAt ?? 0 };
  for (const field of editableFields) {
    view[field] = (data[field] || []).map(field === 'passwords' ? publicPassword : item => record(field, item));
  }
  view.trash = liveTrash(data.trash, now).map(({ id, field, item, deletedAt }) => ({ id, field, title: item.title, deletedAt }));
  view.activity = events(data.activity);
  view.dashboard = { widgets: (data.dashboard?.widgets ?? widgets).filter(name => widgets.includes(name)) };
  view.totp = (data.totp || []).map(({ id, issuer, account, createdAt }) => ({ id, issuer, account, createdAt }));
  view.passkeys = (data.passkeys || []).map(({ id, title, rpId, userName, createdAt }) => ({ id, title, rpId, userName, createdAt }));
  return view;
}

function validateFile(item) {
  const { base64, size, fileName, mime } = item;
  check(Number.isSafeInteger(size) && size >= 0 && size <= 16 * 1024 * 1024 &&
    typeof base64 === 'string' && base64.length === 4 * Math.ceil(size / 3) &&
    !/[^A-Za-z0-9+/=]/.test(base64) && base64.indexOf('=') === (size % 3 ? base64.length - (3 - size % 3) : -1) &&
    (size % 3 !== 1 || base64.endsWith('==')) && !/[\x00-\x1f/\\]/.test(fileName) &&
    (!mime || /^[\w.+-]+\/[\w.+-]+$/.test(mime)), 'Invalid file.');
}

function save(field, input, rows, now) {
  check(plain(input));
  const old = Object.hasOwn(input, 'id') ? lookup(rows, input.id) : null;
  // Dates and history may be round-tripped by the editor but never authored there.
  const allowed = ['id', 'createdAt', 'updatedAt', 'title', 'folder', 'tags', 'favorite', ...columns[field]];
  if (field === 'passwords') allowed.push('passwordHistory', 'passwordChangedAt', 'reminderDays', 'recoveryCodes', 'touchRequired');
  if (field === 'files') allowed.push('size', 'base64');
  check(Object.keys(input).every(key => allowed.includes(key)));
  const item = { ...old, id: old?.id ?? crypto.randomUUID(), createdAt: old?.createdAt ?? old?.updatedAt ?? now, updatedAt: now };
  for (const key of ['title', 'folder', ...columns[field]]) {
    if (Object.hasOwn(input, key)) {
      check(typeof input[key] === 'string');
      item[key] = input[key];
    }
  }
  check(item.title?.trim() && (!required[field] || item[required[field]]));
  if (field === 'bookmarks') check(/^https?:\/\//i.test(item.url) && URL.canParse(item.url));
  for (const key of ['tags', 'recoveryCodes']) {
    if (!Object.hasOwn(input, key)) continue;
    check(strings(input[key]));
    item[key] = [...new Set(input[key])];
  }
  for (const key of ['favorite', 'touchRequired']) {
    if (!Object.hasOwn(input, key)) continue;
    check(typeof input[key] === 'boolean');
    item[key] = input[key];
  }
  if (Object.hasOwn(input, 'reminderDays')) {
    check(Number.isInteger(input.reminderDays) && input.reminderDays >= 0 && input.reminderDays <= 36500);
    item.reminderDays = input.reminderDays;
  }
  if (field === 'files') {
    if (Object.hasOwn(input, 'base64')) {
      item.base64 = input.base64;
      item.size = input.size;
    } else check(old && (input.size === undefined || input.size === old.size), 'Invalid file.');
    validateFile(item);
  }
  return item;
}

function merge(rows, ids, now) {
  check(strings(ids) && ids.length > 1 && new Set(ids).size === ids.length);
  const group = ids.map(id => lookup(rows, id));
  const key = duplicateKey(group[0]);
  check(key && group.every(item => duplicateKey(item) === key), 'Passwords are not duplicates.');
  const merged = { ...group[0], updatedAt: now, favorite: group.some(item => item.favorite) };
  for (const field of ['folder', 'reminderDays']) merged[field] ||= group.find(item => item[field])?.[field] ?? (field === 'folder' ? '' : 0);
  for (const field of ['tags', 'recoveryCodes']) merged[field] = [...new Set(group.flatMap(item => item[field] || []))];
  merged.notes = [...new Set(group.map(item => item.notes).filter(Boolean))].join('\n\n');
  merged.passwordHistory = history(group.flatMap(item => item.passwordHistory || []).sort((a, b) => b.changedAt - a.changedAt), merged.password);
  rows.set(merged.id, merged);
  for (const item of group.slice(1)) rows.delete(item.id);
  return { passwords: [...rows.values()] };
}

export function managerPatch(data, msg, now = Date.now()) {
  check(plain(msg));
  const { op, field, id } = msg;
  if (op === 'dashboard') {
    check(strings(msg.widgets) && msg.widgets.every(name => widgets.includes(name)) && new Set(msg.widgets).size === msg.widgets.length);
    return { dashboard: { widgets: [...msg.widgets] } };
  }
  if (op === 'restore' || op === 'purge') {
    const trash = indexRows(liveTrash(data.trash, now));
    const entry = lookup(trash, id);
    trash.delete(id);
    const patch = { trash: [...trash.values()] };
    if (op === 'restore') {
      const current = data[entry.field] || [];
      const rows = indexRows(current);
      const item = entry.item;
      const restoredId = validId(item.id) && !rows.has(item.id) ? item.id : crypto.randomUUID();
      patch[entry.field] = [{ ...item, id: restoredId }, ...current];
    }
    return patch;
  }
  check(editableFields.includes(field));
  const current = data[field] || [];
  const rows = indexRows(current);
  if (op === 'merge' && field === 'passwords') return merge(rows, msg.ids, now);
  if (op === 'delete') {
    lookup(rows, id);
    rows.delete(id);
    return { [field]: [...rows.values()] };
  }
  check(op === 'save');
  const item = save(field, msg.item, rows, now);
  if (!rows.has(item.id)) return { [field]: [item, ...current] };
  rows.set(item.id, item);
  return { [field]: [...rows.values()] };
}

function sameValue(key, value, prior) {
  if (value === prior) return true;
  if (!Array.isArray(value) || !Array.isArray(prior) || value.length !== prior.length) return false;
  return value.every((entry, i) => entry === prior[i] || (key === 'passwordHistory' &&
    entry.password === prior[i].password && entry.changedAt === prior[i].changedAt));
}

// Common write boundary for manager operations and whole-array popup replacements.
export function preparePatch(data, patch, now = Date.now(), action) {
  const result = { ...patch };
  const kind = typeof action === 'string' ? action : action?.action;
  const explicit = actions.includes(kind);
  const additions = [];
  const changes = [];
  let target = action?.field;
  const log = (name, field) => {
    target ??= field;
    if (!explicit && changes.length < maxEvents) changes.push({ action: name, field, at: now });
  };
  for (const field of editableFields) {
    if (!Object.hasOwn(result, field)) continue;
    const old = indexRows(data[field] || []);
    const incoming = indexRows(result[field]);
    result[field] = result[field].map(item => {
      const prior = old.get(item.id);
      if (prior === item || (prior && Object.keys(item).every(key => sameValue(key, item[key], prior[key])))) return prior;
      log(prior ? 'update' : 'create', field);
      const row = { ...prior, ...item, createdAt: prior?.createdAt ?? prior?.updatedAt ?? item.createdAt ?? now,
        updatedAt: prior ? now : item.updatedAt ?? now };
      if (field === 'passwords') {
        const changed = prior && prior.password !== row.password;
        const previous = (kind === 'merge' || !prior ? item : prior).passwordHistory || [];
        row.passwordHistory = history(changed ? [{ password: prior.password, changedAt: now }, ...previous] : previous, row.password);
        row.passwordChangedAt = changed ? now : prior?.passwordChangedAt ?? prior?.updatedAt ?? item.passwordChangedAt ?? item.updatedAt ?? row.createdAt;
      }
      return row;
    });
    for (const [id, item] of old) {
      if (incoming.has(id)) continue;
      log('delete', field);
      additions.push({ id: crypto.randomUUID(), field, item, deletedAt: now });
    }
  }
  const trash = liveTrash(result.trash ?? data.trash, now);
  if (additions.length || result.trash || trash.length !== (data.trash?.length ?? 0)) result.trash = additions.concat(trash);
  if (kind === 'purge' && !target) {
    const retained = new Set(trash.map(row => row.id));
    target = data.trash?.find(row => !retained.has(row.id) && row.deletedAt > now - lifetime)?.field;
  }
  if (result.dashboard || result.settings) log('settings', result.dashboard ? 'dashboard' : 'settings');
  if (explicit) changes.push({ action: kind, field: eventFields.includes(target) ? target : 'vault', at: now });
  if (changes.length) result.activity = events(changes.concat(data.activity || []));
  return result;
}
