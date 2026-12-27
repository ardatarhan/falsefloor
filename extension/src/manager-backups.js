import {translator, locale} from './i18n.js';
import {icon} from './manager-art.js';
import settingsMessages from './settings-messages.js';
import labels from './popup-static-messages.js';
import {translateError} from './errors.js';

const settings = translator({...labels, ...settingsMessages});
const t = translator({
  'Open vault':['Açık kasa','Geöffneter Tresor','Coffre ouvert','Bóveda abierta','Открытое хранилище'],
  'Compare to':['Karşılaştırılacak hedef','Vergleichen mit','Comparer avec','Comparar con','Сравнить с'],
  'Second backup password':['İkinci yedeğin parolası','Passwort der zweiten Sicherung','Mot de passe de la seconde sauvegarde','Contraseña de la segunda copia','Пароль второй копии'],
  'Managed backups':['Yönetilen yedekler','Verwaltete Sicherungen','Sauvegardes gérées','Copias gestionadas','Управляемые резервные копии'],
  'Back up now':['Şimdi yedekle','Jetzt sichern','Sauvegarder maintenant','Crear copia ahora','Создать копию сейчас'],
  'Restore or export in the popup':['Açılır pencerede geri yükle veya dışa aktar','Im Popup wiederherstellen oder exportieren','Restaurer ou exporter dans la fenêtre contextuelle','Restaurar o exportar en la ventana emergente','Восстановить или экспортировать во всплывающем окне'],
  'External copies':['Harici kopyalar','Externe Kopien','Copies externes','Copias externas','Внешние копии'],
  'Reset and panic do not delete external copies. Device-bound copies still need the original device key.':[
    'Sıfırlama ve panik işlemleri harici kopyaları silmez. Cihaza bağlı kopyalar için orijinal cihaz anahtarı gerekir.',
    'Zurücksetzen und Panikmodus löschen externe Kopien nicht. Gerätegebundene Kopien benötigen weiterhin den ursprünglichen Geräteschlüssel.',
    'La réinitialisation et le mode panique ne suppriment pas les copies externes. Les copies liées à un appareil exigent toujours sa clé d’origine.',
    'El restablecimiento y el modo pánico no eliminan las copias externas. Las copias vinculadas al dispositivo siguen necesitando la clave original del dispositivo.',
    'Сброс и режим паники не удаляют внешние копии. Для копий с привязкой к устройству по-прежнему нужен исходный ключ устройства.'
  ],
  'Choose folder':['Klasör seç','Ordner wählen','Choisir un dossier','Elegir carpeta','Выбрать папку'],
  'Enabled':['Etkin','Aktiviert','Activé','Activado','Включено'],
  'Disabled':['Devre dışı','Deaktiviert','Désactivé','Desactivado','Отключено'],
  'Disable':['Devre dışı bırak','Deaktivieren','Désactiver','Desactivar','Отключить'],
  'Stop saving external copies?':['Harici kopyaların kaydı durdurulsun mu?','Keine externen Kopien mehr speichern?','Arrêter d’enregistrer des copies externes ?','¿Dejar de guardar copias externas?','Прекратить сохранение внешних копий?'],
  'Existing copies will stay in the folder.':['Mevcut kopyalar klasörde kalacak.','Vorhandene Kopien bleiben im Ordner.','Les copies existantes resteront dans le dossier.','Las copias existentes permanecerán en la carpeta.','Существующие копии останутся в папке.'],
  'Loading…':['Yükleniyor…','Wird geladen…','Chargement…','Cargando…','Загрузка…'],
  'Compare':['Karşılaştır','Vergleichen','Comparer','Comparar','Сравнить'],
  'Compare with the open vault':['Açık kasayla karşılaştır','Mit geöffnetem Tresor vergleichen','Comparer avec le coffre ouvert','Comparar con la bóveda abierta','Сравнить с открытым хранилищем'],
  'Changes since this backup':['Bu yedekten bu yana değişiklikler','Änderungen seit dieser Sicherung','Modifications depuis cette sauvegarde','Cambios desde esta copia','Изменения с момента создания копии'],
  'Added':['Eklenen','Hinzugefügt','Ajouts','Añadidos','Добавлено'],
  'Changed':['Değişen','Geändert','Modifications','Modificados','Изменено'],
  'Removed':['Kaldırılan','Entfernt','Suppressions','Eliminados','Удалено'],
  'Passwords':['Parolalar','Passwörter','Mots de passe','Contraseñas','Пароли'],
  'Notes':['Notlar','Notizen','Notes','Notas','Заметки'],
  'Bookmarks':['Yer imleri','Lesezeichen','Marque-pages','Marcadores','Закладки'],
  'Cards':['Kartlar','Karten','Cartes','Tarjetas','Карты'],
  'Identities':['Kimlikler','Identitäten','Identités','Identidades','Удостоверения'],
  'Attachments':['Ekler','Anhänge','Pièces jointes','Archivos adjuntos','Вложения'],
  'Authenticator codes':['Doğrulama kodları','Authentifizierungscodes','Codes d’authentification','Códigos de autenticación','Коды аутентификации'],
  'Passkeys':['Geçiş anahtarları','Passkeys','Clés d’accès','Claves de acceso','Ключи доступа'],
  'Protected item':['Korumalı öğe','Geschützter Eintrag','Élément protégé','Elemento protegido','Защищённая запись'],
  'Untitled':['Başlıksız','Ohne Titel','Sans titre','Sin título','Без названия'],
});

const areas = {passwords:'Passwords', notes:'Notes', bookmarks:'Bookmarks', cards:'Cards',
  identities:'Identities', files:'Attachments', totp:'Authenticator codes', passkeys:'Passkeys'};
const kinds = {added:'Added', changed:'Changed', removed:'Removed'};

function showChanges(el, result, label, {counts, groups}) {
  const summary = el('div', 'line');
  for (const [kind, name] of Object.entries(kinds)) {
    summary.append(el('span', 'badge', `${t(name)} · ${counts[kind]}`));
  }
  result.replaceChildren(el('h3', '', t('Changes since this backup')), el('p', 'muted', label), summary);
  for (const [area, group] of Object.entries(groups)) {
    for (const [kind, name] of Object.entries(kinds)) {
      const titles = group[kind];
      if (!titles.length) continue;
      const details = el('details');
      details.append(el('summary', '', `${t(areas[area])} · ${t(name)} · ${titles.length}`));
      details.addEventListener('toggle', () => {
        const list = el('ul');
        for (const title of titles) {
          list.append(el('li', '', title === null ? t('Protected item') : title || t('Untitled')));
        }
        details.append(list);
      }, {once:true});
      result.append(details);
    }
  }
}

export function render({root, status, ui:{el, button, field}, request, toast, dialog}) {
  const page = el('div', 'backups stack');
  const heading = el('div', 'photo spread backup-hero');
  heading.append(el('h1', '', settings('Backups')));
  const managed = el('section', 'panel stack');
  const title = el('h2', 'line', t('Managed backups'));
  title.prepend(icon('archive'));
  const list = el('div', 'stack backup-list');
  const result = el('div', 'stack backup-result');
  result.setAttribute('aria-live', 'polite');
  const link = el('a', '', t('Restore or export in the popup'));
  link.href = './popup.html';
  link.target = '_blank';
  link.rel = 'noopener';
  link.append(icon('external-link'));
  managed.append(title, list, result, link);
  const external = el('section', 'panel stack');
  const state = el('div', 'stack backup-state');
  const folder = el('h2', 'line', t('External copies'));
  folder.prepend(icon('folder'));
  external.append(folder, el('p', 'muted',
    t('Reset and panic do not delete external copies. Device-bound copies still need the original device key.')), state);
  const panels = el('div', 'backup-panels');
  panels.append(managed, external);
  page.append(heading, panels);
  root.append(page);

  function compare(id, label, otherId) {
    dialog(otherId ? t('Compare') : t('Compare with the open vault'), form => {
      form.append(el('p', 'muted', label));
      field(form, settings('Backup password'), 'password', '', 'password', true).autocomplete = 'off';
      if (otherId) field(form, t('Second backup password'), 'otherPassword', '', 'password', true).autocomplete = 'off';
    }, t('Compare'), async form => {
      const input = form.elements.password;
      const other = form.elements.otherPassword;
      const pending = request('COMPARE_BACKUP', {id, password:input.value, otherId, otherPassword:other?.value});
      input.value = '';
      if (other) other.value = '';
      const {changes} = await pending;
      if (form.isConnected && result.isConnected) showChanges(el, result, label, changes);
      return true;
    });
  }

  async function loadManaged() {
    list.replaceChildren(el('p', 'muted', t('Loading…')));
    result.replaceChildren();
    try {
      const {items, warning} = await request('GET_BACKUPS');
      if (!list.isConnected) return;
      list.replaceChildren();
      if (warning) list.append(el('p', 'danger', warning));
      if (!items.length) return list.append(el('p', 'empty', settings('No managed backups yet')));
      const dates = new Intl.DateTimeFormat(locale(), {dateStyle:'short', timeStyle:'medium'});
      const labels = {daily:settings('daily'), manual:settings('manual'), safety:settings('safety')};
      const select = el('select');
      select.setAttribute('aria-label', settings('Encrypted backup'));
      for (const item of items) {
        const label = `${dates.format(item.createdAt)} · ${labels[item.kind]} · ${item.size / 1048576} MiB`;
        const option = el('option', '', item.valid ? label : `${settings('Unavailable')} · ${label}`);
        option.value = item.id;
        option.disabled = !item.valid;
        select.append(option);
      }
      select.selectedIndex = items.findIndex(item => item.valid);
      const other = select.cloneNode(true);
      other.setAttribute('aria-label', t('Compare to'));
      other.prepend(new Option(t('Open vault'), '', true, true));
      const action = button(t('Compare'), () => compare(select.value,
        select.selectedOptions[0].text + ' → ' + other.selectedOptions[0].text, other.value));
      function sync() {
        result.replaceChildren();
        if (other.value === select.value) other.value = '';
        for (const [index, item] of items.entries()) other.options[index + 1].disabled = !item.valid || item.id === select.value;
        action.disabled = select.selectedIndex < 0;
      }
      select.addEventListener('change', sync);
      other.addEventListener('change', sync);
      sync();
      const source = el('label', 'manager-field', settings('Encrypted backup'));
      const target = el('label', 'manager-field', t('Compare to'));
      source.append(select);
      target.append(other);
      action.prepend(icon('arrow-right-left'));
      list.append(source, target, action);
      if (action.disabled) list.append(el('p', 'muted', settings('No usable backups. Check file integrity and device binding.')));
    } catch (error) {
      list.replaceChildren(el('p', 'danger', error.message));
    }
  }

  function showExternal({available, enabled, path, warning}) {
    const actions = el('div', 'line');
    actions.append(el('span', enabled ? 'badge enabled' : 'badge', enabled ? t('Enabled') : t('Disabled')));
    function configure(disable) {
      const label = disable ? t('Disable') : t('Choose folder');
      dialog(disable ? t('Stop saving external copies?') : label, form => {
        if (enabled) form.append(el('p', '', t('Existing copies will stay in the folder.')));
        field(form, settings('Master password'), 'realPassword', '', 'password', true);
        field(form, settings('Secondary password'), 'decoyPassword', '', 'password', true);
      }, label, async form => {
        const pending = request(disable ? 'EXTERNAL_DISABLE' : 'EXTERNAL_CHOOSE', Object.fromEntries(new FormData(form)));
        form.reset();
        showExternal(await pending);
        return true;
      });
    }
    if (available || enabled) actions.append(button(t('Choose folder'), () => configure(false)));
    if (enabled) actions.append(button(t('Disable'), () => configure(true), 'danger'));
    state.replaceChildren(actions);
    if (path) state.append(el('p', 'muted', path));
    if (!available) state.append(el('p', 'muted', settings('Unavailable')));
    if (warning) state.append(el('p', 'danger', translateError(warning)));
  }

  if (status.managedBackups) {
    const create = button(t('Back up now'), async () => {
      create.disabled = true;
      try {
        const {warning} = await request('CREATE_BACKUP');
        if (!managed.isConnected) return;
        toast(warning || settings('Encrypted backup created'));
        await loadManaged();
      } finally {
        create.disabled = false;
      }
    }, 'primary');
    create.prepend(icon('plus'));
    create.disabled = true;
    heading.append(create);
    loadManaged().finally(() => { create.disabled = false; });
  } else {
    list.append(el('p', 'empty', settings('Managed backups are unavailable. Use Export .vault for a personal copy.')));
  }
  state.append(el('p', 'muted', t('Loading…')));
  request('EXTERNAL_STATUS').then(showExternal, error => state.replaceChildren(el('p', 'danger', error.message)));
}
