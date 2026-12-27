import {locale, translator} from './i18n.js';

const t = translator({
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
  create: 'Item created', update: 'Item updated', delete: 'Moved to trash', restore: 'Item restored',
  purge: 'Permanently deleted', merge: 'Duplicates merged', settings: 'Settings changed', import: 'Data imported', unlock: 'Vault unlocked',
};

export function renderActivity({root, data, ui: {el}}) {
  if (!data.activity.length) return root.append(el('p', 'empty', t('No activity yet.')));
  const date = new Intl.DateTimeFormat(locale(), {dateStyle: 'long'});
  const time = new Intl.DateTimeFormat(locale(), {timeStyle: 'medium'});
  let day, list;
  for (const {action, field, at} of data.activity) {
    const stamp = date.format(at);
    if (day !== stamp) {
      day = stamp;
      list = el('ol', 'panel archive-events');
      root.append(el('h2', 'archive-day', day), list);
    }
    const row = el('li', 'line archive-event');
    const clock = el('time', 'muted', time.format(at));
    clock.dateTime = new Date(at).toISOString();
    row.append(clock, el('strong', '', t(actions[action])));
    if (Object.hasOwn(categories, field)) row.append(el('span', 'badge', categoryName(field)));
    list.append(row);
  }
}

export function renderTrash({root, data, dialog, change, ui: {el, button}}) {
  root.append(el('p', 'muted', t('Items are permanently deleted after 30 days.')));
  if (!data.trash.length) return root.append(el('p', 'empty', t('Trash is empty.')));
  const date = new Intl.DateTimeFormat(locale(), {dateStyle: 'medium', timeStyle: 'short'});
  const days = new Intl.NumberFormat(locale(), {style: 'unit', unit: 'day', unitDisplay: 'long'});
  const now = Date.now();
  const list = el('div', 'panel');
  for (const {id, field, title, deletedAt} of data.trash) {
    const left = Math.max(0, Math.ceil(30 - (now - deletedAt) / 86400000));
    const deleted = t('Deleted {date}', {date: date.format(deletedAt)});
    const row = el('div', 'line spread archive-entry');
    const info = el('div', 'archive-info');
    info.append(el('strong', '', title), el('small', 'muted', `${categoryName(field)} · ${deleted}`));
    const controls = el('div', 'line');
    controls.append(el('span', 'badge', t('Time left: {duration}', {duration: days.format(left)})));
    for (const op of ['restore', 'purge']) {
      const purge = op === 'purge';
      const label = purge ? t('Delete forever') : t('Restore');
      const question = purge ? t('Delete this item forever?') : t('Restore this item?');
      controls.append(button(label, () => dialog(question, form => {
        form.append(el('strong', 'archive-title', title), el('small', 'muted', `${categoryName(field)} · ${deleted}`));
        if (purge) form.append(el('p', '', t('This cannot be undone.')));
      }, label, () => change(op, {id})), purge ? 'danger' : ''));
    }
    row.append(info, controls);
    list.append(row);
  }
  root.append(list);
}
