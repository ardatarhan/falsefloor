import {locale, translator} from './i18n.js';
import {assess} from './health.js';
import {categories, categoryName} from './manager-archive.js';
import {icon, logo} from './manager-art.js';

const t = translator({
  'Customize home': ['Ana sayfayı özelleştir', 'Startseite anpassen', 'Personnaliser l’accueil', 'Personalizar inicio', 'Настроить главную'],
  Save: ['Kaydet', 'Speichern', 'Enregistrer', 'Guardar', 'Сохранить'],
  'Vault overview': ['Kasaya genel bakış', 'Tresorübersicht', 'Aperçu du coffre', 'Resumen de la bóveda', 'Обзор хранилища'],
  Favorites: ['Favoriler', 'Favoriten', 'Favoris', 'Favoritos', 'Избранное'],
  'Recently updated': ['Son güncellenenler', 'Zuletzt geändert', 'Modifications récentes', 'Cambios recientes', 'Недавние изменения'],
  'Password reminders': ['Parola hatırlatıcıları', 'Passworterinnerungen', 'Rappels de mot de passe', 'Recordatorios de contraseñas', 'Напоминания о паролях'],
  'New password': ['Yeni parola', 'Neues Passwort', 'Nouveau mot de passe', 'Nueva contraseña', 'Новый пароль'],
  'New note': ['Yeni not', 'Neue Notiz', 'Nouvelle note', 'Nueva nota', 'Новая заметка'],
  Overview: ['Genel bakış', 'Übersicht', 'Vue d’ensemble', 'Resumen', 'Обзор'],
  'Security score': ['Güvenlik puanı', 'Sicherheitswert', 'Score de sécurité', 'Puntuación de seguridad', 'Оценка безопасности'],
  'View all': ['Tümünü gör', 'Alle anzeigen', 'Tout voir', 'Ver todo', 'Показать все'],
  'Open library': ['Kitaplığı aç', 'Bibliothek öffnen', 'Ouvrir la bibliothèque', 'Abrir biblioteca', 'Открыть библиотеку'],
  'Mark items as favorites in your library to see them here.': ['Öğeleri burada görmek için kitaplıkta favorilere ekleyin.', 'Markiere Einträge in der Bibliothek als Favoriten, um sie hier zu sehen.', 'Ajoutez des éléments à vos favoris dans la bibliothèque pour les retrouver ici.', 'Marca elementos como favoritos en tu biblioteca para verlos aquí.', 'Добавьте записи в избранное в библиотеке, чтобы видеть их здесь.'],
  'New and edited items will appear here.': ['Yeni ve düzenlenen öğeler burada görünür.', 'Neue und bearbeitete Einträge erscheinen hier.', 'Les éléments nouveaux et modifiés apparaîtront ici.', 'Aquí aparecerán los elementos nuevos y modificados.', 'Здесь появятся новые и изменённые записи.'],
  'No passwords are due for a change.': ['Değişim zamanı gelen parola yok.', 'Kein Passwortwechsel fällig.', 'Aucun mot de passe à renouveler.', 'No hay contraseñas pendientes de cambio.', 'Сейчас нет паролей, которые пора сменить.'],
  'Change due': ['Değişim zamanı geldi', 'Wechsel fällig', 'À renouveler', 'Cambio pendiente', 'Пора сменить'],
  'Choose widgets to show on your home page.': ['Ana sayfanızda gösterilecek bileşenleri seçin.', 'Wähle die Widgets für deine Startseite aus.', 'Choisissez les widgets à afficher sur votre page d’accueil.', 'Elige los widgets que se mostrarán en el inicio.', 'Выберите виджеты для главной страницы.'],
});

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
