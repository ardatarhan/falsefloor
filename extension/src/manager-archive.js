import {locale, translator} from './i18n.js';
import messages from './messages.js';
import {icon, logo} from './manager-art.js';

const t = translator(messages);

export const categories = {
  passwords: 'Passwords', notes: 'Notes', bookmarks: 'Bookmarks', cards: 'Cards', identities: 'Identities', files: 'Files',
};
export const categoryName = field => t(categories[field]);

const actions = {
  create: ['Item created', 'plus'], update: ['Item updated', 'pencil'], delete: ['Moved to trash', 'trash-2'],
  restore: ['Item restored', 'undo-2'], purge: ['Permanently deleted', 'file-x-2'], merge: ['Duplicates merged', 'merge'],
  settings: ['Settings changed', 'settings'], import: ['Data imported', 'import'], unlock: ['Vault unlocked', 'lock-open'],
};

function heading(el, title, symbol, note) {
  const banner = el('div', 'photo archive-banner');
  const text = el('div');
  text.append(el('h1', '', title));
  if (note) text.append(el('p', '', note));
  banner.append(icon(symbol), text);
  return banner;
}

function emptyState(el, symbol, message) {
  const state = el('p', 'archive-empty');
  state.append(icon(symbol), message);
  return state;
}

export function renderActivity({root, data, ui: {el}}) {
  root.append(heading(el, t('Activity'), 'activity'));
  if (!data.activity.length) return root.append(emptyState(el, 'history', t('No activity yet.')));
  const date = new Intl.DateTimeFormat(locale(), {dateStyle: 'long'});
  const time = new Intl.DateTimeFormat(locale(), {timeStyle: 'medium'});
  let day, list;
  for (const {action, field, at} of data.activity) {
    const stamp = date.format(at);
    if (day !== stamp) {
      day = stamp;
      list = el('ol', 'archive-list');
      const heading = el('h2', 'archive-day', day);
      heading.prepend(icon('calendar-days'));
      root.append(heading, list);
    }
    const [label, symbol] = actions[action];
    const row = el('li', 'archive-event');
    const clock = el('time', 'muted', time.format(at));
    clock.dateTime = new Date(at).toISOString();
    const event = el('div', 'archive-action');
    event.append(el('strong', '', t(label)));
    if (Object.hasOwn(categories, field)) event.append(el('span', 'badge', categoryName(field)));
    row.append(icon(symbol), event, clock);
    list.append(row);
  }
}

export function renderTrash({root, data, dialog, change, ui: {el, button}}) {
  root.append(heading(el, t('Trash'), 'trash-2', t('Items are permanently deleted after 30 days.')));
  if (!data.trash.length) return root.append(emptyState(el, 'trash-2', t('Trash is empty.')));
  const date = new Intl.DateTimeFormat(locale(), {dateStyle: 'medium', timeStyle: 'short'});
  const days = new Intl.NumberFormat(locale(), {style: 'unit', unit: 'day', unitDisplay: 'long'});
  const now = Date.now();
  const list = el('ul', 'archive-list');
  for (const item of data.trash) {
    const {id, field, title, deletedAt} = item;
    const left = Math.max(0, Math.ceil(30 - (now - deletedAt) / 86400000));
    const deleted = t('Deleted {date}', {date: date.format(deletedAt)});
    const row = el('li', 'archive-entry');
    const info = el('div', 'archive-info');
    const remaining = el('small', 'archive-remaining', t('Time left: {duration}', {duration: days.format(left)}));
    remaining.prepend(icon('clock'));
    info.append(el('strong', 'archive-title', title), el('small', 'muted', `${categoryName(field)} · ${deleted}`), remaining);
    const controls = el('div', 'archive-controls');
    controls.setAttribute('role', 'group');
    controls.setAttribute('aria-label', title);
    for (const op of ['restore', 'purge']) {
      const purge = op === 'purge';
      const label = purge ? t('Delete forever') : t('Restore');
      const question = purge ? t('Delete this item forever?') : t('Restore this item?');
      const control = button(label, () => dialog(question, form => {
        form.append(el('strong', 'archive-title', title), el('small', 'muted', `${categoryName(field)} · ${deleted}`));
        if (purge) form.append(el('p', '', t('This cannot be undone.')));
      }, label, () => change(op, {id})), purge ? 'danger' : 'archive-restore');
      control.prepend(icon(purge ? 'trash-2' : 'undo-2'));
      controls.append(control);
    }
    row.append(logo(field, item), info, controls);
    list.append(row);
  }
  root.append(list);
}
