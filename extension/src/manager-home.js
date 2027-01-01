import {locale, translator} from './i18n.js';
import {assess} from './health.js';
import {categories, categoryName} from './manager-archive.js';
import {icon, logo} from './manager-art.js';
import messages from './messages.js';

const t = translator(messages);

const labels = {stats: 'Vault overview', favorites: 'Favorites', recent: 'Recently updated', reminders: 'Password reminders'};
const fields = Object.keys(categories);
const fieldIcons = {passwords: 'key-round', notes: 'sticky-note', bookmarks: 'bookmark', cards: 'credit-card', identities: 'id-card', files: 'files'};
const widgetIcons = {favorites: 'star', recent: 'history', reminders: 'bell'};
const limit = 5;

export function render({root, data, go, change, dialog, ui: {el, button}}) {
  const {widgets} = data.dashboard;
  const customize = () => dialog(t('Customize home'), form => {
    form.append(el('p', 'muted', t('Choose widgets to show on your home page.')));
    for (const [key, name] of Object.entries(labels)) {
      const row = el('label', 'home-option');
      const check = el('input');
      check.type = 'checkbox';
      check.name = 'widgets';
      check.value = key;
      check.checked = widgets.includes(key);
      row.append(check, el('span', '', t(name)));
      form.append(row);
    }
  }, t('Save'), form => change('dashboard', {widgets: new FormData(form).getAll('widgets')}));

  const bar = el('div', 'line spread home-bar');
  const shortcuts = el('div', 'line');
  const password = button(t('New password'), () => go('library', {field: 'passwords', new: true}), 'primary');
  password.prepend(icon('plus'));
  const note = button(t('New note'), () => go('library', {field: 'notes', new: true}));
  note.prepend(icon('sticky-note'));
  const settings = button(t('Customize home'), customize);
  settings.prepend(icon('sliders-horizontal'));
  shortcuts.append(password, note, settings);
  bar.append(el('h1', '', t('Overview')), shortcuts);
  root.append(bar);
  if (!widgets.length) return root.append(el('p', 'empty', t('Choose widgets to show on your home page.')));

  const health = widgets.includes('stats') || widgets.includes('reminders') ? assess(data.passwords) : null;
  const recent = [], favorites = [];
  if (widgets.includes('recent') || widgets.includes('favorites')) {
    const showRecent = widgets.includes('recent');
    for (const field of fields) {
      for (const item of data[field]) {
        if (item.favorite && favorites.length < limit) favorites.push({field, item});
        if (!showRecent || (recent.length === limit && item.updatedAt <= recent[limit - 1].item.updatedAt)) continue;
        let index = recent.length;
        while (index && recent[index - 1].item.updatedAt < item.updatedAt) index--;
        recent.splice(index, 0, {field, item});
        if (recent.length > limit) recent.pop();
      }
    }
  }
  const date = new Intl.DateTimeFormat(locale(), {dateStyle: 'medium'});
  const grid = el('div', 'home-grid');
  for (const key of widgets) {
    const card = el('section', `home-widget home-${key}`);
    grid.append(card);
    if (key === 'stats') {
      const hero = el('div', 'photo home-summary');
      const score = button('', () => go('security'), 'home-score');
      const value = el('strong', '', health.score === null ? '—' : String(health.score));
      if (health.score !== null) value.append(el('small', '', '/100'));
      score.append(icon('shield'), el('span', '', t('Security score')), value, icon('chevron-right'));
      hero.append(el('h2', '', t(labels[key])), score);
      const counts = el('div', 'home-counts');
      for (const field of fields) {
        const tile = button('', () => go('library', {field}));
        tile.classList.add('home-count');
        tile.append(icon(fieldIcons[field]), el('strong', '', data[field].length.toLocaleString(locale())), el('span', '', categoryName(field)));
        counts.append(tile);
      }
      card.append(hero, counts);
      continue;
    }
    card.classList.add('panel');
    const header = el('div', 'line spread home-heading');
    const heading = el('h2', '', t(labels[key]));
    heading.prepend(icon(widgetIcons[key]));
    header.append(heading);
    card.append(header);
    const reminders = key === 'reminders';
    let rows, empty, params;
    if (reminders) {
      rows = [];
      for (const id of health.due.slice(0, limit)) {
        rows.push({field: 'passwords', item: data.passwords.find(item => item.id === id)});
      }
      empty = t('No passwords are due for a change.');
      params = {field: 'passwords', ids: health.due};
    } else if (key === 'favorites') {
      rows = favorites;
      empty = t('Mark items as favorites in your library to see them here.');
      params = {filter: 'favorites'};
    } else {
      rows = recent;
      empty = t('New and edited items will appear here.');
    }
    if (!reminders || rows.length) {
      header.append(button(params && rows.length ? t('View all') : t('Open library'), () => go('library', rows.length ? params : {})));
    }
    if (!rows.length) card.append(el('p', 'empty', empty));
    for (const {field, item} of rows) {
      const row = button('', () => go('library', {field, id: item.id}), 'home-record');
      const detail = key === 'recent' ? `${categoryName(field)} · ${date.format(item.updatedAt)}` : categoryName(field);
      const info = el('span', 'home-info');
      info.append(el('strong', '', item.title), el('small', '', reminders ? t('Change due') : detail));
      row.append(logo(field, item), info, icon('chevron-right'));
      card.append(row);
    }
  }
  root.append(grid);
}
