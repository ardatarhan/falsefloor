import {translator, locale} from './i18n.js';
import {base64ToBytes, bytesToBase64} from './crypto.js';
import popup from './popup-static-messages.js';
import vault from './vault-messages.js';

const t = translator({
  ...popup, ...vault,
  'All types': ['Tüm türler','Alle Typen','Tous les types','Todos los tipos','Все типы'],
  'Cards': ['Kartlar','Karten','Cartes','Tarjetas','Карты'],
  'Identities': ['Kimlikler','Identitäten','Identités','Identidades','Личные данные'],
  'Files': ['Dosyalar','Dateien','Fichiers','Archivos','Файлы'],
  'Title': ['Başlık','Titel','Titre','Título','Название'],
  'Username': ['Kullanıcı adı','Benutzername','Identifiant','Usuario','Имя пользователя'],
  'Website': ['Web sitesi','Website','Site web','Sitio web','Сайт'],
  'Cardholder': ['Kart sahibi','Karteninhaber','Titulaire','Titular','Владелец карты'],
  'Card number': ['Kart numarası','Kartennummer','Numéro de carte','Número de tarjeta','Номер карты'],
  'Expiry': ['Son kullanma tarihi','Gültig bis','Expiration','Caducidad','Срок действия'],
  'Security code': ['Güvenlik kodu','Prüfnummer','Cryptogramme','Código de seguridad','Код безопасности'],
  'Name': ['Ad','Name','Nom','Nombre','Имя'],
  'Email': ['E-posta','E-Mail','E-mail','Correo electrónico','Электронная почта'],
  'Phone': ['Telefon','Telefon','Téléphone','Teléfono','Телефон'],
  'Address': ['Adres','Adresse','Adresse','Dirección','Адрес'],
  'ID number': ['Kimlik numarası','Ausweisnummer','Numéro de pièce d’identité','Número de documento','Номер документа'],
  'Attachment (16 MiB max.)': ['Ek (en fazla 16 MiB)','Anhang (max. 16 MiB)','Pièce jointe (16 Mio max.)','Adjunto (máx. 16 MiB)','Вложение (до 16 МиБ)'],
  'Cannot read this file.': ['Bu dosya okunamıyor.','Datei nicht lesbar.','Lecture du fichier impossible.','No se puede leer el archivo.','Не удалось прочитать файл.'],
  'Download': ['İndir','Herunterladen','Télécharger','Descargar','Скачать'],
  'Favorite': ['Favori','Favorit','Favori','Favorito','Избранное'],
  'Favorites': ['Favoriler','Favoriten','Favoris','Favoritos','Избранное'],
  'Folder': ['Klasör','Ordner','Dossier','Carpeta','Папка'],
  'All folders': ['Tüm klasörler','Alle Ordner','Tous les dossiers','Todas las carpetas','Все папки'],
  'Tags (comma-separated)': ['Etiketler (virgülle ayırın)','Tags (kommagetrennt)','Étiquettes (séparées par des virgules)','Etiquetas (separadas por comas)','Метки (через запятую)'],
  'All tags': ['Tüm etiketler','Alle Tags','Toutes les étiquettes','Todas las etiquetas','Все метки'],
  'Sort by': ['Sıralama','Sortieren nach','Trier par','Ordenar por','Сортировка'],
  'Recently updated': ['Son güncellenenler','Zuletzt geändert','Modifications récentes','Últimos cambios','Недавно изменённые'],
  'Newest first': ['Önce en yeniler','Neueste zuerst','Plus récents en premier','Más recientes primero','Сначала новые'],
  'Clear filters': ['Filtreleri temizle','Filter löschen','Effacer les filtres','Quitar filtros','Сбросить фильтры'],
  'Previous': ['Önceki','Zurück','Précédent','Anterior','Назад'],
  'Next': ['Sonraki','Weiter','Suivant','Siguiente','Далее'],
  'Select an entry': ['Bir kayıt seçin','Eintrag auswählen','Sélectionnez une entrée','Selecciona una entrada','Выберите запись'],
  'Show': ['Göster','Anzeigen','Afficher','Mostrar','Показать'],
  'Hide': ['Gizle','Verbergen','Masquer','Ocultar','Скрыть'],
  'Move to trash?': ['Çöpe taşınsın mı?','In den Papierkorb verschieben?','Mettre à la corbeille ?','¿Mover a la papelera?','Переместить в корзину?'],
  'Require Touch ID': ['Touch ID iste','Touch ID verlangen','Exiger Touch ID','Exigir Touch ID','Требовать Touch ID'],
  'Unlock with Touch ID': ['Touch ID ile aç','Mit Touch ID entsperren','Déverrouiller avec Touch ID','Desbloquear con Touch ID','Разблокировать с Touch ID'],
  'Password history': ['Parola geçmişi','Passwortverlauf','Historique des mots de passe','Historial de contraseñas','История паролей'],
  'Restore this password?': ['Bu parola geri yüklensin mi?','Dieses Passwort wiederherstellen?','Restaurer ce mot de passe ?','¿Restaurar esta contraseña?','Восстановить этот пароль?'],
  'Change reminder': ['Parola değiştirme hatırlatıcısı','Erinnerung an Passwortwechsel','Rappel de changement','Recordatorio de cambio','Напоминание о смене пароля'],
  'Days': ['Gün','Tage','Jours','Días','Дней'],
  'Every {n} days': ['{n} günde bir','Alle {n} Tage','Tous les {n} jours','Cada {n} días','Каждые {n} дн.'],
  'Recovery codes': ['Kurtarma kodları','Wiederherstellungscodes','Codes de récupération','Códigos de recuperación','Коды восстановления'],
  'One code per line': ['Her satıra bir kod','Ein Code pro Zeile','Un code par ligne','Un código por línea','По одному коду в строке'],
  'Mark as used': ['Kullanıldı olarak işaretle','Als verwendet markieren','Marquer comme utilisé','Marcar como usado','Отметить использованным'],
  'Remove this used code?': ['Kullanılan kod kaldırılsın mı?','Verwendeten Code entfernen?','Retirer ce code utilisé ?','¿Eliminar este código usado?','Удалить использованный код?'],
});

const types = {passwords:'Passwords', notes:'Secure notes', bookmarks:'Bookmarks', cards:'Cards', identities:'Identities', files:'Files'};
const fields = {
  passwords: [['username','Username'], ['password','Password','password',true], ['url','Website'], ['notes','Notes','textarea']],
  notes: [['content','Notes','textarea',true]],
  bookmarks: [['url','Website','text',true]],
  cards: [['holder','Cardholder'], ['number','Card number','password',true], ['expiry','Expiry'], ['cvv','Security code','password'], ['notes','Notes','textarea']],
  identities: [['name','Name'], ['email','Email'], ['phone','Phone'], ['address','Address','textarea'], ['idNumber','ID number','password'], ['notes','Notes','textarea']],
  files: [],
};

function check(ui, parent, label, name, checked) {
  const wrap = ui.el('label', 'lib-check');
  const input = ui.el('input');
  input.type = 'checkbox';
  input.name = name;
  input.checked = !!checked;
  wrap.append(input, label);
  parent.append(wrap);
  return input;
}

function editor(ctx, field, original = {}) {
  const {ui, dialog, change, status} = ctx;
  const {el, button} = ui;
  const editing = !!original.id;
  const inputs = new Map();
  let favorite, folder, tags, touch, reminder, days, codes, file;
  dialog(`${editing ? t('Edit') : t('New entry')} · ${t(types[field])}`, form => {
    form.autocomplete = 'off';
    form.spellcheck = false;
    function add(key, label, type = 'text', required = false) {
      const input = ui.field(form, t(label), key, original[key] ?? '', type, required);
      inputs.set(key, input);
      if (type === 'password') {
        input.autocomplete = 'new-password';
        const toggle = button(t('Show'), () => {
          input.type = input.type === 'password' ? 'text' : 'password';
          toggle.textContent = input.type === 'password' ? t('Show') : t('Hide');
        });
        const row = el('div', 'lib-inline');
        input.replaceWith(row);
        row.append(input, toggle);
      }
      return input;
    }
    const title = add('title', 'Title', 'text', true);
    for (const spec of fields[field]) add(...spec);
    if (field === 'files') {
      if (editing) form.append(el('span', 'muted', original.fileName));
      file = ui.field(form, t('Attachment (16 MiB max.)'), 'attachment', '', 'file', !editing);
      file.onchange = () => {
        const selected = file.files[0];
        file.setCustomValidity(selected?.size > 16 * 1024 * 1024 ? t('Attachment (16 MiB max.)') : '');
        if (selected && !title.value) title.value = selected.name;
      };
    }
    if (field === 'passwords') {
      touch = check(ui, form, t('Require Touch ID'), 'touchRequired', original.touchRequired);
      touch.disabled = !status.touchAvailable;
      reminder = check(ui, form, t('Change reminder'), 'reminder', original.reminderDays > 0);
      days = ui.field(form, t('Days'), 'reminderDays', original.reminderDays || 90, 'number', true);
      days.min = '1';
      days.max = '36500';
      reminder.onchange = () => { days.disabled = !reminder.checked; };
      reminder.onchange();
      codes = ui.field(form, t('Recovery codes'), 'recoveryCodes', (original.recoveryCodes || []).join('\n'), 'textarea');
      codes.placeholder = t('One code per line');
    }
    folder = ui.field(form, t('Folder'), 'folder', original.folder || '');
    tags = ui.field(form, t('Tags (comma-separated)'), 'tags', (original.tags || []).join(', '));
    favorite = check(ui, form, t('Favorite'), 'favorite', original.favorite);
  }, t('Save'), async form => {
    const item = {...original, favorite:favorite.checked, folder:folder.value.trim()};
    for (const [key, input] of inputs) item[key] = input.value;
    item.tags = [...new Set(tags.value.split(',').map(s => s.trim()).filter(Boolean))];
    if (touch) {
      item.touchRequired = touch.checked;
      item.reminderDays = reminder.checked ? days.valueAsNumber : 0;
      item.recoveryCodes = codes.value.split('\n').map(s => s.trim()).filter(Boolean);
    }
    const attachment = file?.files[0];
    if (attachment) {
      let buffer;
      try { buffer = await attachment.arrayBuffer(); }
      catch { ctx.toast(t('Cannot read this file.')); return false; }
      if (!form.isConnected) return false;
      item.fileName = attachment.name;
      item.mime = attachment.type || 'application/octet-stream';
      item.size = attachment.size;
      item.base64 = bytesToBase64(new Uint8Array(buffer));
    }
    return change('save', {field, item});
  });
}

async function download(ctx, id, container) {
  const {item} = await ctx.request('MANAGER_READ', {field:'files', id});
  if (!container.isConnected) return;
  const blob = new Blob([base64ToBytes(item.base64)], {type:'application/octet-stream'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = item.fileName;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function detail(ctx, field, item, unlocked = false) {
  const {ui:{el, button}, dialog, change, copy} = ctx;
  const pane = el('section', 'panel stack lib-detail');
  const head = el('div', 'line spread');
  head.append(el('span', 'badge', t(types[field])));
  pane.append(head, el('h2', '', item.title || t('(Untitled)')));
  if (item.touchRequired && !unlocked) {
    pane.append(button(t('Unlock with Touch ID'), async () => {
      const result = await ctx.request('MANAGER_READ', {field, id:item.id});
      if (pane.isConnected) pane.replaceWith(detail(ctx, field, result.item, true));
    }, 'primary'));
    return pane;
  }
  if (unlocked) head.append(button(t('Hide'), () => pane.replaceWith(detail(ctx, field, {id:item.id, title:item.title, touchRequired:true}))));
  const actions = el('div', 'line');
  const favorite = button(item.favorite ? '★' : '☆', () => change('save', {field, item:{...item, favorite:!item.favorite}}), 'lib-star');
  favorite.title = t('Favorite');
  favorite.setAttribute('aria-label', t('Favorite'));
  favorite.setAttribute('aria-pressed', String(!!item.favorite));
  actions.append(favorite, button(t('Edit'), () => editor(ctx, field, item)), button(t('Delete'), () => {
    dialog(t('Move to trash?'), form => form.append(el('strong', '', item.title)), t('Delete'), () => change('delete', {field, id:item.id}));
  }, 'danger'));
  pane.append(actions);
  if (item.folder || item.tags?.length) {
    const meta = el('div', 'line');
    if (item.folder) meta.append(el('strong', '', item.folder));
    for (const tag of item.tags || []) meta.append(el('span', 'badge', tag));
    pane.append(meta);
  }
  function valueRow(label, value, hidden, action) {
    const row = el('div', 'lib-value');
    const controls = el('div', 'line');
    const text = el('div', hidden ? 'lib-secret' : '', hidden ? '••••••••' : value);
    controls.append(el('small', 'muted', label));
    if (hidden) {
      let shown = false;
      const toggle = button(t('Show'), () => {
        shown = !shown;
        text.textContent = shown ? value : '••••••••';
        toggle.textContent = shown ? t('Hide') : t('Show');
      });
      controls.append(toggle);
    }
    controls.append(button(t('Copy'), () => copy(value)));
    if (action) controls.append(action);
    row.append(controls, text);
    pane.append(row);
  }
  for (const [key, label, type] of fields[field]) {
    if (item[key]) valueRow(t(label), item[key], type === 'password');
  }
  if (field === 'files') {
    const size = new Intl.NumberFormat(locale(), {style:'unit', unit:'byte'}).format(item.size);
    pane.append(el('strong', '', item.fileName), el('span', 'muted', size), button(t('Download'), () => download(ctx, item.id, pane), 'primary'));
  }
  if (field === 'passwords') {
    if (item.reminderDays) pane.append(el('span', 'muted', `${t('Change reminder')} · ${t('Every {n} days', {n:item.reminderDays})}`));
    if (item.recoveryCodes?.length) {
      pane.append(el('h3', '', t('Recovery codes')));
      item.recoveryCodes.forEach((code, index) => {
        valueRow(`#${index + 1}`, code, true, button(t('Mark as used'), () => {
          dialog(t('Remove this used code?'), form => form.append(el('strong', '', `${item.title} · #${index + 1}`)), t('Mark as used'), () =>
            change('save', {field, item:{...item, recoveryCodes:item.recoveryCodes.filter((_, i) => i !== index)}}));
        }));
      });
    }
    if (item.passwordHistory?.length) {
      pane.append(el('h3', '', t('Password history')));
      for (const entry of item.passwordHistory.slice(0, 5)) {
        const date = new Date(entry.changedAt).toLocaleString(locale());
        valueRow(date, entry.password, true, button(t('Restore'), () => {
          dialog(t('Restore this password?'), form => form.append(el('strong', '', `${item.title} · ${date}`)), t('Restore'), () =>
            change('save', {field, item:{...item, password:entry.password}}));
        }));
      }
    }
  }
  return pane;
}

export function render(ctx) {
  const {root, data, params, ui:{el, button}} = ctx;
  const bar = el('section', 'panel stack lib-tools');
  const top = el('div', 'line');
  const filters = el('div', 'line');
  const search = el('input');
  search.type = 'search';
  search.placeholder = t('Search vault');
  search.setAttribute('aria-label', search.placeholder);
  search.autocomplete = 'off';
  search.value = params.query || '';
  const items = [];
  const folders = new Set();
  const tags = new Set();
  for (const field of Object.keys(types)) {
    for (const item of data[field]) {
      items.push({field, item});
      if (item.folder) folders.add(item.folder);
      for (const tag of item.tags || []) tags.add(tag);
    }
  }
  const {compare} = new Intl.Collator(locale(), {numeric:true, sensitivity:'base'});
  function select(label, options, current) {
    const node = el('select');
    node.setAttribute('aria-label', t(label));
    for (const [value, text] of options) node.add(new Option(text, value));
    if (options.some(([value]) => value === current)) node.value = current;
    return node;
  }
  function facet(label, values, current) {
    return select(label, [['',t(label)], ...[...values].sort(compare).map(value => [value,value])], current);
  }
  const type = select('All types', [['',t('All types')], ...Object.entries(types).map(([field,label]) => [field,t(label)])], params.field);
  const folder = facet('All folders', folders, params.folder);
  const tag = facet('All tags', tags, params.tag);
  const sort = select('Sort by', [['updatedAt',t('Recently updated')],['createdAt',t('Newest first')],['asc',`${t('Title')} ↑`],['desc',`${t('Title')} ↓`]], params.sort);
  const favorites = button(`★ ${t('Favorites')}`, () => {
    params.filter = params.filter === 'favorites' ? '' : 'favorites';
    refresh();
  });
  const count = el('span','muted');
  count.setAttribute('role','status');
  const reset = button(t('Clear filters'), () => ctx.go('library'));
  const add = button(`+ ${t('New entry')}`, () => {
    if (type.value) return editor(ctx, type.value);
    chooser.hidden = !chooser.hidden;
    add.setAttribute('aria-expanded', String(!chooser.hidden));
  }, 'primary');
  const chooser = el('div', 'line lib-chooser');
  chooser.hidden = true;
  for (const [field,label] of Object.entries(types)) chooser.append(button(t(label), () => {
    chooser.hidden = true;
    add.setAttribute('aria-expanded', 'false');
    editor(ctx, field);
  }));
  top.append(search, type, add);
  filters.append(favorites, folder, tag, sort, reset, count);
  bar.append(top, chooser, filters);
  const body = el('div', 'lib-body');
  const list = el('section', 'panel lib-list');
  const aside = el('div', 'lib-aside');
  body.append(list, aside);
  const page = el('div', 'stack lib-page');
  page.append(bar, body);
  root.append(page);
  const ids = params.ids && new Set(params.ids);
  const size = 40;
  let matches;
  let offset = 0;
  function draw(selected) {
    list.replaceChildren();
    aside.replaceChildren(selected ? detail(ctx, selected.field, selected.item) : el('div','empty',t('Select an entry')));
    if (!matches.length) list.append(el('div', 'empty', t('No results')));
    for (const entry of matches.slice(offset, offset + size)) {
      const {item, field} = entry;
      const row = button('', () => {
        params.id = item.id;
        list.querySelector('[aria-pressed=true]')?.setAttribute('aria-pressed', 'false');
        row.setAttribute('aria-pressed', 'true');
        aside.replaceChildren(detail(ctx, field, item));
        if (body.clientWidth < 720) aside.scrollIntoView({block:'start'});
      }, 'lib-row');
      row.setAttribute('aria-pressed', String(selected === entry));
      const title = item.title || t('(Untitled)');
      const monogram = el('span', 'lib-mark', item.favorite ? '★' : String.fromCodePoint(title.codePointAt(0)).toLocaleUpperCase(locale()));
      monogram.setAttribute('aria-hidden','true');
      const summary = el('span', 'lib-summary');
      const hint = item.touchRequired ? 'Touch ID' : item.username || item.fileName || item.folder || item.email || item.url;
      summary.append(el('strong', '', title), el('small', 'muted', [t(types[field]), hint].filter(Boolean).join(' · ')));
      row.append(monogram, summary);
      list.append(row);
    }
    if (matches.length > size) {
      const nav = el('div', 'line spread');
      function step(label, delta) {
        const target = offset + delta;
        const control = button(t(label), () => {
          offset = target;
          params.id = undefined;
          draw();
          list.scrollTop = 0;
        });
        control.disabled = target < 0 || target >= matches.length;
        return control;
      }
      nav.append(step('Previous', -size), el('small', '', `${offset + 1}–${Math.min(offset + size, matches.length)}`), step('Next', size));
      list.append(nav);
    }
  }
  function refresh(initial = false) {
    if (!initial) params.id = undefined;
    Object.assign(params, {field:type.value, query:search.value, folder:folder.value, tag:tag.value, sort:sort.value});
    const onlyFavorites = params.filter === 'favorites';
    favorites.setAttribute('aria-pressed', String(onlyFavorites));
    const query = search.value.trim().toLocaleLowerCase(locale());
    reset.hidden = !(ids || onlyFavorites || query || type.value || tag.value || folder.value);
    matches = items.filter(({field, item}) => {
      if (type.value && type.value !== field || ids && !ids.has(item.id) || onlyFavorites && !item.favorite) return false;
      if (folder.value && folder.value !== item.folder || tag.value && !item.tags?.includes(tag.value)) return false;
      return !query || [item.title,item.username,item.url,item.folder,item.holder,item.name,item.email,item.phone,item.fileName,...(item.tags || [])]
        .some(value => value && value.toLocaleLowerCase(locale()).includes(query));
    });
    const key = sort.value;
    const direction = key === 'desc' ? -1 : 1;
    matches.sort(({item:a},{item:b}) => key === 'asc' || key === 'desc'
      ? direction * compare(a.title, b.title) : (b[key] || 0) - (a[key] || 0));
    count.textContent = `${matches.length} / ${items.length}`;
    const index = params.id ? matches.findIndex(({item}) => item.id === params.id) : -1;
    offset = index < 0 ? 0 : index - index % size;
    draw(matches[index]);
    list.scrollTop = 0;
    if (index >= 0) {
      list.children[index - offset].scrollIntoView({block:'nearest'});
      if (body.clientWidth < 720) aside.scrollIntoView({block:'start'});
    }
  }
  search.oninput = () => refresh();
  filters.onchange = () => refresh();
  type.onchange = () => {
    chooser.hidden = true;
    add.removeAttribute('aria-expanded');
    refresh();
  };
  refresh(true);
  if (params.new) {
    params.new = false;
    add.click();
  }
}
