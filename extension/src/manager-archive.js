import {locale, translator} from './i18n.js';
import {icon, logo} from './manager-art.js';

const t = translator({
  Activity: ['Etkinlik', 'Aktivität', 'Activité', 'Actividad', 'Действия'],
  Trash: ['Çöp kutusu', 'Papierkorb', 'Corbeille', 'Papelera', 'Корзина'],
  Passwords: ['Parolalar', 'Passwörter', 'Mots de passe', 'Contraseñas', 'Пароли'],
  Notes: ['Notlar', 'Notizen', 'Notes', 'Notas', 'Заметки'],
  Bookmarks: ['Yer imleri', 'Lesezeichen', 'Marque-pages', 'Marcadores', 'Закладки'],
  Cards: ['Kartlar', 'Karten', 'Cartes', 'Tarjetas', 'Карты'],
  Identities: ['Kimlikler', 'Identitäten', 'Identités', 'Identidades', 'Удостоверения'],
  Files: ['Dosyalar', 'Dateien', 'Fichiers', 'Archivos', 'Файлы'],
  'Item created': ['Öğe oluşturuldu', 'Eintrag erstellt', 'Élément créé', 'Elemento creado', 'Запись создана'],
  'Item updated': ['Öğe güncellendi', 'Eintrag aktualisiert', 'Élément modifié', 'Elemento actualizado', 'Запись обновлена'],
  'Moved to trash': ['Çöpe taşındı', 'In den Papierkorb verschoben', 'Mis à la corbeille', 'Enviado a la papelera', 'Перемещено в корзину'],
  'Item restored': ['Öğe geri yüklendi', 'Eintrag wiederhergestellt', 'Élément restauré', 'Elemento restaurado', 'Запись восстановлена'],
  'Permanently deleted': ['Kalıcı olarak silindi', 'Endgültig gelöscht', 'Suppression définitive', 'Eliminado definitivamente', 'Удалено навсегда'],
  'Duplicates merged': ['Yinelenenler birleştirildi', 'Duplikate zusammengeführt', 'Doublons fusionnés', 'Duplicados combinados', 'Дубликаты объединены'],
  'Settings changed': ['Ayarlar değiştirildi', 'Einstellungen geändert', 'Paramètres modifiés', 'Ajustes modificados', 'Настройки изменены'],
  'Data imported': ['Veriler içe aktarıldı', 'Daten importiert', 'Données importées', 'Datos importados', 'Данные импортированы'],
  'Vault unlocked': ['Kasa kilidi açıldı', 'Tresor entsperrt', 'Coffre déverrouillé', 'Bóveda desbloqueada', 'Хранилище разблокировано'],
  'No activity yet.': ['Henüz etkinlik yok.', 'Noch keine Aktivitäten.', 'Aucune activité pour le moment.', 'Aún no hay actividad.', 'Пока нет событий.'],
  'Trash is empty.': ['Çöp kutusu boş.', 'Der Papierkorb ist leer.', 'La corbeille est vide.', 'La papelera está vacía.', 'Корзина пуста.'],
  'Items are permanently deleted after 30 days.': ['Öğeler 30 gün sonra kalıcı olarak silinir.', 'Einträge werden nach 30 Tagen endgültig gelöscht.', 'Les éléments sont définitivement supprimés après 30 jours.', 'Los elementos se eliminan definitivamente después de 30 días.', 'Через 30 дней записи удаляются навсегда.'],
  'Deleted {date}': ['Silinme: {date}', 'Gelöscht: {date}', 'Supprimé le {date}', 'Eliminado: {date}', 'Удалено: {date}'],
  'Time left: {duration}': ['Kalan süre: {duration}', 'Verbleibend: {duration}', 'Temps restant : {duration}', 'Tiempo restante: {duration}', 'Осталось: {duration}'],
  Restore: ['Geri yükle', 'Wiederherstellen', 'Restaurer', 'Restaurar', 'Восстановить'],
  'Restore this item?': ['Bu öğe geri yüklensin mi?', 'Diesen Eintrag wiederherstellen?', 'Restaurer cet élément ?', '¿Restaurar este elemento?', 'Восстановить запись?'],
  'Delete forever': ['Kalıcı olarak sil', 'Endgültig löschen', 'Supprimer définitivement', 'Eliminar definitivamente', 'Удалить навсегда'],
  'Delete this item forever?': ['Bu öğe kalıcı olarak silinsin mi?', 'Diesen Eintrag endgültig löschen?', 'Supprimer définitivement cet élément ?', '¿Eliminar este elemento definitivamente?', 'Удалить запись навсегда?'],
  'This cannot be undone.': ['Bu işlem geri alınamaz.', 'Dies kann nicht rückgängig gemacht werden.', 'Cette action est irréversible.', 'Esta acción no se puede deshacer.', 'Это действие нельзя отменить.'],
});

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
