import {translator, locale} from './i18n.js';
import {assess} from './health.js';
import {icon, logo} from './manager-art.js';

const t = translator({
  'Password health': ['Parola sağlığı','Passwortzustand','Santé des mots de passe','Salud de las contraseñas','Состояние паролей'],
  'No passwords to check': ['Kontrol edilecek parola yok','Keine Passwörter zu prüfen','Aucun mot de passe à vérifier','No hay contraseñas que comprobar','Нет паролей для проверки'],
  'Percentage of passwords that are neither weak nor reused.': ['Zayıf veya tekrarlanmış olmayan parolaların yüzdesi.','Anteil der Passwörter, die weder schwach noch mehrfach verwendet sind.','Pourcentage de mots de passe ni faibles ni réutilisés.','Porcentaje de contraseñas que no son débiles ni están repetidas.','Доля паролей, которые не являются слабыми и не повторяются.'],
  'Offline check · Touch ID entries excluded': ['Çevrimdışı kontrol · Touch ID kayıtları hariç','Offline-Prüfung · Ohne Touch ID-Einträge','Analyse hors ligne · Hors entrées Touch ID','Comprobación sin conexión · Se excluyen las entradas con Touch ID','Локальная проверка · Без записей с Touch ID'],
  'Weak passwords': ['Zayıf parolalar','Schwache Passwörter','Mots de passe faibles','Contraseñas débiles','Слабые пароли'],
  'Under 12 characters or a predictable pattern. Generate a longer password.': ['12 karakterden kısa veya tahmin edilebilir. Daha uzun bir parola oluşturun.','Weniger als 12 Zeichen oder vorhersehbares Muster. Generiere ein längeres Passwort.','Moins de 12 caractères ou motif prévisible. Générez un mot de passe plus long.','Menos de 12 caracteres o un patrón predecible. Genera una contraseña más larga.','Меньше 12 символов или предсказуемая комбинация. Создайте более длинный пароль.'],
  'Reused passwords': ['Tekrarlanan parolalar','Mehrfach verwendete Passwörter','Mots de passe réutilisés','Contraseñas repetidas','Повторяющиеся пароли'],
  'Multiple entries share a password. Use a unique password for each account.': ['Birden çok kayıtta aynı parola var. Her hesap için farklı bir parola kullanın.','Mehrere Einträge haben dasselbe Passwort. Nutze für jedes Konto ein eigenes Passwort.','Plusieurs entrées ont le même mot de passe. Utilisez un mot de passe distinct par compte.','Varias entradas comparten una contraseña. Usa una distinta para cada cuenta.','У нескольких записей одинаковый пароль. Задайте отдельный пароль для каждого аккаунта.'],
  'Old passwords': ['Eski parolalar','Alte Passwörter','Anciens mots de passe','Contraseñas antiguas','Старые пароли'],
  'Unchanged for at least 365 days. Review these accounts.': ['En az 365 gündür değişmedi. Bu hesapları inceleyin.','Seit mindestens 365 Tagen unverändert. Prüfe diese Konten.','Inchangés depuis au moins 365 jours. Vérifiez ces comptes.','Sin cambios desde hace al menos 365 días. Revisa estas cuentas.','Не менялись не менее 365 дней. Проверьте эти аккаунты.'],
  'Reminders due': ['Zamanı gelen hatırlatmalar','Fällige Erinnerungen','Rappels à traiter','Recordatorios pendientes','Напоминания к выполнению'],
  'Change the password on the site first, then update the saved login.': ['Parolayı önce sitede değiştirin, ardından kayıtlı girişi güncelleyin.','Ändere das Passwort zuerst auf der Website und aktualisiere dann den gespeicherten Zugang.','Modifiez le mot de passe sur le site, puis mettez à jour l’identifiant enregistré.','Cambia la contraseña en el sitio y después actualiza el acceso guardado.','Сначала смените пароль на сайте, затем обновите сохранённую запись.'],
  'Due: {date}': ['Son tarih: {date}','Fällig: {date}','Échéance : {date}','Vence: {date}','Срок: {date}'],
  'Changed: {date}': ['Değiştirildi: {date}','Geändert: {date}','Modifié le {date}','Cambio: {date}','Изменён: {date}'],
  'Open in library': ['Kitaplıkta aç','In Bibliothek öffnen','Ouvrir dans la bibliothèque','Abrir en la biblioteca','Открыть в библиотеке'],
  'Review all ({n})': ['Tümünü incele ({n})','Alle prüfen ({n})','Tout vérifier ({n})','Revisar todo ({n})','Проверить все ({n})'],
  'Exact duplicates': ['Tam kopyalar','Exakte Duplikate','Doublons exacts','Duplicados exactos','Точные дубликаты'],
  'Matching title, URL, username and password.': ['Başlık, URL, kullanıcı adı ve parola eşleşiyor.','Titel, URL, Benutzername und Passwort stimmen überein.','Titre, URL, nom d’utilisateur et mot de passe identiques.','Coinciden el título, la URL, el usuario y la contraseña.','Совпадают название, URL, имя пользователя и пароль.'],
  'Choose which entry to keep': ['Saklanacak kaydı seçin','Eintrag zum Behalten auswählen','Choisir l’entrée à conserver','Elige la entrada que quieres conservar','Выберите запись для сохранения'],
  'Merge': ['Birleştir','Zusammenführen','Fusionner','Combinar','Объединить'],
  'Tags, notes, recovery codes, favorites and password history are combined. Restore removed entries from Trash.': ['Etiketler, notlar, kurtarma kodları, favoriler ve parola geçmişi birleştirilir. Kaldırılan kayıtları çöp kutusundan geri yükleyebilirsiniz.','Tags, Notizen, Wiederherstellungscodes, Favoriten und Passwortverlauf werden zusammengeführt. Entfernte Einträge lassen sich aus dem Papierkorb wiederherstellen.','Les étiquettes, notes, codes de récupération, favoris et historiques de mots de passe sont regroupés. Les entrées supprimées sont récupérables dans la corbeille.','Se combinan etiquetas, notas, códigos de recuperación, favoritos e historial de contraseñas. Puedes restaurar las entradas eliminadas desde la papelera.','Метки, заметки, коды восстановления, избранное и история паролей объединяются. Удалённые записи можно восстановить из корзины.'],
  'Updated: {date}': ['Güncellendi: {date}','Aktualisiert: {date}','Mise à jour : {date}','Actualización: {date}','Обновлено: {date}'],
  'Untitled': ['Başlıksız','Ohne Titel','Sans titre','Sin título','Без названия'],
});

function chooseEntry(ctx, ids, records, dates) {
  const {el} = ctx.ui;
  ctx.dialog(t('Choose which entry to keep'), form => {
    form.append(el('p', 'muted', t('Tags, notes, recovery codes, favorites and password history are combined. Restore removed entries from Trash.')));
    ids.forEach((id, index) => {
      const item = records.get(id);
      const label = el('label', 'health-choice');
      const radio = el('input');
      radio.type = 'radio';
      radio.name = 'keep';
      radio.value = id;
      radio.required = true;
      const info = el('span');
      info.append(el('strong', '', `${index + 1}. ${item.title || t('Untitled')}`),
        el('small', 'muted', [item.folder, item.username, item.url].filter(Boolean).join(' · ')));
      if (item.updatedAt) info.append(el('small', 'muted', t('Updated: {date}', {date:dates.format(item.updatedAt)})));
      label.append(radio, info);
      form.append(label);
    });
  }, t('Merge'), async form => {
    const keep = new FormData(form).get('keep');
    if (!ids.includes(keep)) return false;
    return ctx.change('merge', {field:'passwords', ids:[keep, ...ids.filter(id => id !== keep)]});
  });
}

export function render(ctx) {
  const {root, data, ui:{el, button}} = ctx;
  const report = assess(data.passwords);
  const summary = el('section', 'photo health-summary');
  const intro = el('div', 'stack');
  const offline = el('p', 'health-offline', t('Offline check · Touch ID entries excluded'));
  offline.prepend(icon('shield'));
  intro.append(offline, el('h1', '', t('Password health')));
  if (report.score === null) {
    intro.append(el('p', '', t('No passwords to check')));
    summary.append(intro);
    root.append(summary);
    return;
  }
  intro.append(el('p', '', t('Percentage of passwords that are neither weak nor reused.')));
  const score = el('strong', 'health-score', `${report.score}%`);
  score.style.setProperty('--score', `${report.score}%`);
  summary.append(score, intro);
  const records = new Map();
  for (const item of data.passwords) if (!item.touchRequired) records.set(item.id, item);
  const dates = new Intl.DateTimeFormat(locale(), {dateStyle:'medium', timeStyle:'short'});
  const open = id => ctx.go('library', {field:'passwords', id});
  const review = ids => button(t('Review all ({n})', {n:ids.length}), () => ctx.go('library', {field:'passwords', ids}));
  const grid = el('div', 'health-grid');
  root.append(summary, grid);

  function panel(symbol, title, count, description) {
    const section = el('section', 'panel health-panel');
    const heading = el('div', 'health-heading');
    heading.append(icon(count ? symbol : 'circle-check'), el('h2', '', title), el('span', 'badge', count.toLocaleString(locale())));
    section.append(heading);
    if (count) section.append(el('p', 'muted', description));
    return section;
  }

  function issue(ids, symbol, title, description, dateLabel) {
    const section = panel(symbol, title, ids.length, description);
    for (const id of ids.slice(0, 3)) {
      const item = records.get(id);
      const row = button('', () => open(id), 'health-row');
      row.title = t('Open in library');
      const info = el('span', 'health-info');
      info.append(el('strong', '', item.title || t('Untitled')));
      if (item.username) info.append(el('small', 'muted', item.username));
      if (dateLabel) info.append(el('small', 'muted', dateLabel(item, item.passwordChangedAt ?? item.createdAt)));
      row.append(logo('passwords', item), info, icon('chevron-right'));
      section.append(row);
    }
    if (ids.length > 3) section.append(review(ids));
    grid.append(section);
  }
  issue(report.due, 'bell', t('Reminders due'), t('Change the password on the site first, then update the saved login.'),
    (item, changed) => t('Due: {date}', {date:dates.format(changed + item.reminderDays * 86400000)}));
  issue(report.weak, 'shield-alert', t('Weak passwords'), t('Under 12 characters or a predictable pattern. Generate a longer password.'));
  issue(report.reused, 'repeat', t('Reused passwords'), t('Multiple entries share a password. Use a unique password for each account.'));
  issue(report.old, 'history', t('Old passwords'), t('Unchanged for at least 365 days. Review these accounts.'),
    (_, changed) => t('Changed: {date}', {date:dates.format(changed)}));

  const groups = panel('copy', t('Exact duplicates'), report.duplicates.length, t('Matching title, URL, username and password.'));
  for (const ids of report.duplicates) {
    const item = records.get(ids[0]);
    const row = el('div', 'health-row');
    const info = el('div', 'health-info');
    info.append(el('strong', '', item.title || t('Untitled')), el('small', 'muted', [item.username, item.url].filter(Boolean).join(' · ')));
    const actions = el('div', 'line');
    actions.append(review(ids), button(t('Merge'), () => chooseEntry(ctx, ids, records, dates), 'primary'));
    row.append(logo('passwords', item), info, actions);
    groups.append(row);
  }
  root.append(groups);
}
