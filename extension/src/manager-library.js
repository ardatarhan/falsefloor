import {translator, locale} from './i18n.js';
import {base64ToBytes, bytesToBase64} from './crypto.js';
import {icon, logo} from './manager-art.js';
import { assess } from './health.js';
import messages from './messages.js';
import { downloadText, renderShareQr, shareFileContent, shareFileName } from './share-ui.js';
import { SHARE_TYPES } from './share.js';

const t = translator(messages);

export function libraryLinks() {
  return [
    [t('Favorites'), 'star', {filter:'favorites'}],
    [t('Passwords'), 'key-round', {field:'passwords'}],
    [t('Cards'), 'credit-card', {field:'cards'}],
  ];
}

const types = {passwords:'Passwords', notes:'Secure notes', bookmarks:'Bookmarks', cards:'Cards', identities:'Identities', files:'Files', totp:'Authenticator codes', passkeys:'Passkeys'};
const fields = {
  passwords: [['username','Username'], ['password','Password','password',true], ['url','Website'], ['notes','Notes','textarea']],
  notes: [['content','Notes','textarea',true]],
  bookmarks: [['url','Website','text',true]],
  cards: [['holder','Cardholder'], ['number','Card number','password',true], ['expiry','Expiry'], ['cvv','Security code','password'], ['notes','Notes','textarea']],
  identities: [['name','Name'], ['email','Email'], ['phone','Phone'], ['address','Address','textarea'], ['idNumber','ID number','password'], ['notes','Notes','textarea']],
  files: [],
};
const readFields = {
  totp: [['issuer','Service / Site'], ['account','Account'], ['createdAt','Created']],
  passkeys: [['rpId','Domain (RP ID)'], ['userName','Username'], ['credentialId','Credential ID'], ['createdAt','Created']],
};
const editableTypes = Object.keys(fields);
const entryTitle = item => item.title || item.issuer || item.account || item.rpId || t('(Untitled)');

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

function tool(button, name, label, handler) {
  const node = button('', handler, 'lib-tool');
  node.title = label;
  node.setAttribute('aria-label', label);
  node.append(icon(name));
  return node;
}

function shareItem(ctx, field, item) {
  const {ui, dialog, request} = ctx;
  const {el} = ui;
  const title = item.title || item.issuer || t('(Untitled)');
  dialog(t('Share encrypted item'), form => {
    form.append(el('p', 'muted', t('Share one item as an encrypted .ffshare file or offline QR code. The recipient needs this share password.')));
    ui.field(form, t('Share password'), 'sharePassword', '', 'password', true);
    ui.field(form, t('Confirm share password'), 'shareConfirm', '', 'password', true);
  }, t('Create share'), async form => {
    const password = form.elements.sharePassword.value;
    if (password !== form.elements.shareConfirm.value) throw new Error(t('Share passwords do not match.'));
    if (password.trim().length < 4) throw new Error(t('Share password must be at least 4 characters.'));
    const res = await request('SHARE_ITEM', {field, id: item.id, password});
    if (!res?.ok || !res.envelope) throw new Error(t('Could not create share file'));
    form.elements.sharePassword.value = form.elements.shareConfirm.value = '';
    const envelope = res.envelope;
    const filename = shareFileName(title);
    const content = shareFileContent(envelope);
    const stage = el('div', 'lib-share-qr');
    renderShareQr(stage, envelope, title).then(rendered => {
      if (!stage.isConnected) return;
      if (!rendered) stage.replaceWith(el('p', 'muted', t('QR code unavailable for this item. Download and import the .ffshare file instead.')));
    });
    const download = ui.button(t('Download .ffshare'), () => downloadText(filename, content, 'application/json'), 'primary');
    dialog(t('Encrypted share ready'), body => {
      body.append(
        el('p', 'muted', t('Send the .ffshare file or show the QR code. The item stays encrypted until the recipient enters the share password.')),
        stage,
        download,
      );
    });
    return false;
  });
}

function importShared(ctx) {
  const {ui, dialog, request, toast} = ctx;
  const {el} = ui;
  dialog(t('Import shared item'), form => {
    const label = el('label', 'manager-field', t('Shared file or QR text'));
    const file = el('input', '', '');
    file.type = 'file';
    file.accept = '.ffshare,.txt,.json';
    file.name = 'shareFile';
    file.addEventListener('change', async () => {
      const selected = file.files?.[0];
      if (selected) {
        form.elements.shareText.value = await selected.text();
        form.elements.sharePassword.focus();
      }
    });
    label.append(file);
    form.append(label);
    const text = ui.field(form, t('Shared file or QR text'), 'shareText', '', 'textarea', true);
    text.placeholder = t('Paste the .ffshare contents or FFS1: QR text');
    ui.field(form, t('Share password'), 'sharePassword', '', 'password', true);
  }, t('Import'), async form => {
    const text = form.elements.shareText.value;
    const password = form.elements.sharePassword.value;
    const res = await request('IMPORT_SHARE_ITEM', {text, password});
    form.elements.shareText.value = '';
    form.elements.sharePassword.value = '';
    toast(t('Imported {title}', {title: res?.title || t('(Untitled)')}));
    await ctx.refresh();
    return true;
  });
}

function detail(ctx, field, item, unlocked = false) {
  const {ui:{el, button}, dialog, change, copy} = ctx;
  const pane = el('section', 'stack lib-detail');
  const locked = item.touchRequired && !unlocked;
  const card = field === 'cards' && !locked;
  const head = el('div', card ? 'lib-card' : 'photo lib-hero');
  const heading = el('div');
  heading.append(el('h2', '', entryTitle(item)));
  if (card) {
    head.append(heading, icon('credit-card'), el('span', '', '•••• •••• •••• ••••'));
  } else {
    let subtitle = locked ? 'Touch ID' : t(types[field]);
    if (!locked && item.url && URL.canParse(item.url)) subtitle = new URL(item.url).hostname || subtitle;
    heading.append(el('small', '', subtitle));
    head.append(logo(field, locked ? {} : item), heading);
  }
  pane.append(head);
  if (readFields[field]) {
    const group = el('div', 'lib-group');
    for (const [key, label] of readFields[field]) {
      const value = item[key];
      if (value === undefined || value === null || value === '') continue;
      const shown = typeof value === 'number' ? new Date(value).toLocaleString(locale()) : String(value);
      const row = el('div', 'lib-value');
      const info = el('div', 'lib-info');
      info.append(el('small', 'muted', t(label)), el('div', '', shown));
      const controls = el('div', 'line');
      controls.append(tool(button, 'copy', `${t('Copy')} · ${t(label)}`, () => copy(shown)));
      row.append(info, controls);
      group.append(row);
    }
    pane.append(group);
    return pane;
  }
  if (locked) {
    pane.append(button(t('Unlock with Touch ID'), async () => {
      const result = await ctx.request('MANAGER_READ', {field, id:item.id});
      if (pane.isConnected) pane.replaceWith(detail(ctx, field, result.item, true));
    }, 'primary'));
    return pane;
  }
  const actions = el('div', 'line lib-actions');
  if (unlocked) actions.append(button(t('Hide'), () => pane.replaceWith(detail(ctx, field, {id:item.id, title:item.title, touchRequired:true}))));
  if (SHARE_TYPES.includes(field) && !item.touchRequired) {
    actions.append(button(t('Share'), () => shareItem(ctx, field, item)));
  }
  const favorite = tool(button, 'star', t('Favorite'), () => change('save', {field, item:{...item, favorite:!item.favorite}}));
  favorite.setAttribute('aria-pressed', String(!!item.favorite));
  actions.append(favorite, button(t('Edit'), () => editor(ctx, field, item)), button(t('Delete'), () => {
    dialog(t('Move to trash?'), form => form.append(el('strong', '', item.title)), t('Delete'), () => change('delete', {field, id:item.id}));
  }, 'danger'));
  if (item.updatedAt) {
    const edited = new Date(item.updatedAt).toLocaleDateString(locale());
    actions.prepend(el('small', 'muted', `${t('Last edited')} · ${edited}`));
  }
  if (item.folder || item.tags?.length) {
    const meta = el('div', 'line');
    if (item.folder) meta.append(el('strong', '', item.folder));
    for (const tag of item.tags || []) meta.append(el('span', 'badge', tag));
    pane.append(meta);
  }
  let group;
  function valueRow(label, value, hidden, action, key) {
    if (!group) {
      group = el('div', 'lib-group');
      pane.append(group);
    }
    const row = el('div', 'lib-value');
    const info = el('div', 'lib-info');
    const mask = '••••••••••••••';
    const text = el('div', hidden ? 'lib-secret' : '', hidden ? mask : value);
    info.append(el('small', 'muted', label), text);
    if (key === 'url') row.append(icon('globe'));
    row.append(info);
    const controls = el('div', 'line');
    if (hidden) {
      let shown = false;
      const toggle = tool(button, 'eye', `${t('Show')} · ${label}`, () => {
        shown = !shown;
        text.textContent = shown ? value : mask;
        toggle.title = `${shown ? t('Hide') : t('Show')} · ${label}`;
        toggle.setAttribute('aria-label', toggle.title);
        toggle.replaceChildren(icon(shown ? 'eye-off' : 'eye'));
      });
      controls.append(toggle);
    }
    controls.append(tool(button, 'copy', `${t('Copy')} · ${label}`, () => copy(value)));
    if (action) controls.append(action);
    row.append(controls);
    group.append(row);
  }
  for (const [key, label, type] of fields[field] || []) {
    const hidden = type === 'password' || type === 'textarea' || key === 'expiry';
    if (item[key]) valueRow(t(label), item[key], hidden, null, key);
  }
  if (field === 'passwords' && item.password && !item.touchRequired) {
    const weak = assess([item]).weak.length > 0;
    const reused = !weak && ctx.data.passwords.some(other =>
      !other.touchRequired && other.id !== item.id && other.password === item.password);
    const health = el('div', 'lib-group lib-value');
    const status = el('small', weak || reused ? 'lib-warning' : 'lib-good', t(weak ? 'Weak' : reused ? 'Reused' : 'Strong'));
    if (!weak && !reused) status.prepend(icon('check'));
    health.append(icon('shield-check'), el('span', 'lib-info', t('Password health')), status);
    pane.append(health);
  }
  if (actions.childElementCount) pane.append(actions);
  if (field === 'files') {
    const size = new Intl.NumberFormat(locale(), {style:'unit', unit:'byte'}).format(item.size);
    pane.append(el('strong', '', item.fileName), el('span', 'muted', size), button(t('Download'), () => download(ctx, item.id, pane), 'primary'));
  }
  if (field === 'passwords') {
    if (item.reminderDays) pane.append(el('span', 'muted', `${t('Change reminder')} · ${t('Every {n} days', {n:item.reminderDays})}`));
    if (item.recoveryCodes?.length) {
      pane.append(el('h3', '', t('Recovery codes')));
      group = null;
      item.recoveryCodes.forEach((code, index) => {
        valueRow(`#${index + 1}`, code, true, button(t('Mark as used'), () => {
          dialog(t('Remove this used code?'), form => form.append(el('strong', '', `${item.title} · #${index + 1}`)), t('Mark as used'), () =>
            change('save', {field, item:{...item, recoveryCodes:item.recoveryCodes.filter((_, i) => i !== index)}}));
        }));
      });
    }
    if (item.passwordHistory?.length) {
      pane.append(el('h3', '', t('Password history')));
      group = null;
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
  const bar = el('div', 'lib-tools');
  const top = el('div', 'line');
  const title = el('h1');
  const filters = el('div', 'line lib-filters');
  let query = (params.q || '').trim().toLocaleLowerCase(locale());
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
  const favorites = button(t('Favorites'), () => {
    params.filter = params.filter === 'favorites' ? '' : 'favorites';
    refresh();
  });
  const count = el('span','muted');
  count.setAttribute('role','status');
  const reset = button(t('Clear filters'), () => ctx.go('library'));
  const filter = tool(button, 'sliders-horizontal', t('Filters'), () => {
    filters.hidden = !filters.hidden;
    filter.setAttribute('aria-expanded', String(!filters.hidden));
  });
  filters.hidden = true;
  filter.setAttribute('aria-expanded', 'false');
  const add = tool(button, 'plus', t('New entry'), () => {
    if (type.value && fields[type.value]) return editor(ctx, type.value);
    chooser.hidden = !chooser.hidden;
    add.setAttribute('aria-expanded', String(!chooser.hidden));
  });
  const importButton = button(t('Import shared item'), () => importShared(ctx));
  importButton.classList.add('lib-import');
  importButton.prepend(icon('import'));
  const chooser = el('div', 'line lib-chooser');
  chooser.hidden = true;
  for (const field of editableTypes) chooser.append(button(t(types[field]), () => {
    chooser.hidden = true;
    add.setAttribute('aria-expanded', 'false');
    editor(ctx, field);
  }));
  top.append(title, filter, importButton, add);
  filters.append(type, folder, tag, sort, favorites, reset, count);
  bar.append(top, chooser, filters);
  const body = el('div', 'lib-body');
  const list = el('div', 'lib-list');
  const column = el('section', 'lib-column');
  column.append(bar, list);
  const aside = el('div', 'lib-aside');
  body.append(column, aside);
  const page = el('div', 'lib-page');
  page.append(body);
  root.append(page);
  const ids = params.ids && new Set(params.ids);
  const size = 40;
  let matches;
  let offset = 0;
  function draw(selected = matches[offset]) {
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
        aside.scrollTop = 0;
        if (body.clientWidth < 720) aside.scrollIntoView({block:'start'});
      }, 'lib-row');
      row.setAttribute('aria-pressed', String(selected === entry));
      const summary = el('span', 'lib-summary');
      const hint = item.touchRequired ? 'Touch ID'
        : item.username || item.fileName || item.folder || item.email || item.url
          || item.issuer || item.account || item.rpId || item.userName;
      summary.append(el('strong', '', entryTitle(item)), el('small', 'muted', hint || t(types[field])));
      row.append(logo(field, item.touchRequired ? {} : item), summary);
      if (item.favorite) {
        const star = icon('star');
        star.removeAttribute('aria-hidden');
        star.setAttribute('role', 'img');
        star.setAttribute('aria-label', t('Favorite'));
        row.append(star);
      }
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
    Object.assign(params, {field:type.value, folder:folder.value, tag:tag.value, sort:sort.value});
    ctx.syncNav();
    const onlyFavorites = params.filter === 'favorites';
    favorites.setAttribute('aria-pressed', String(onlyFavorites));
    title.textContent = t(onlyFavorites ? 'Favorites' : types[type.value] || 'All entries');
    filter.classList.toggle('lib-active', !!(ids || tag.value || folder.value || sort.value !== 'updatedAt'));
    reset.hidden = !(ids || onlyFavorites || query || type.value || tag.value || folder.value || sort.value !== 'updatedAt');
    matches = items.filter(({field, item}) => {
      if (type.value && type.value !== field || ids && !ids.has(item.id) || onlyFavorites && !item.favorite) return false;
      if (folder.value && folder.value !== item.folder || tag.value && !item.tags?.includes(tag.value)) return false;
      return !query || [item.title,item.username,item.url,item.folder,item.holder,item.name,item.email,item.phone,item.fileName,item.issuer,item.account,item.rpId,item.userName,...(item.tags || [])]
        .some(value => value && value.toLocaleLowerCase(locale()).includes(query));
    });
    const key = sort.value;
    const direction = key === 'desc' ? -1 : 1;
    matches.sort(({item:a},{item:b}) => key === 'asc' || key === 'desc'
      ? direction * compare(entryTitle(a), entryTitle(b)) : (b[key] || 0) - (a[key] || 0));
    count.textContent = `${matches.length} / ${items.length}`;
    const index = params.id ? matches.findIndex(({item}) => item.id === params.id) : -1;
    offset = index < 0 ? 0 : index - index % size;
    draw(matches[index]);
    column.scrollTop = 0;
    aside.scrollTop = 0;
    list.scrollTop = 0;
    if (index >= 0) {
      list.children[index - offset].scrollIntoView({block:'nearest'});
      if (body.clientWidth < 720) aside.scrollIntoView({block:'start'});
    }
  }
  filters.onchange = () => {
    chooser.hidden = true;
    add.setAttribute('aria-expanded', 'false');
    refresh();
  };
  ctx.onSearch(value => {
    params.q = value;
    query = value.trim().toLocaleLowerCase(locale());
    refresh();
  });
  refresh(true);
  if (params.new) {
    params.new = false;
    add.click();
  }
}
