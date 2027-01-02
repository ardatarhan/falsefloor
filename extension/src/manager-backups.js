import {translator, locale} from './i18n.js';
import {icon} from './manager-art.js';
import messages from './messages.js';
import {translateError} from './errors.js';
import { EXPORT_CATEGORIES } from './export.js';
import { downloadText } from './share-ui.js';

const t = translator(messages);
const settings = t;

const areas = {passwords:'Passwords', notes:'Notes', bookmarks:'Bookmarks', cards:'Cards',
  identities:'Identities', files:'Attachments', totp:'Authenticator codes', passkeys:'Passkeys'};
const exportLabels = {passwords:'Passwords', notes:'Notes', bookmarks:'Bookmarks', cards:'Cards',
  identities:'Identities', totp:'Authenticator codes', passkeys:'Passkeys'};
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

export function render({root, data, status, ui:{el, button, field}, request, toast, dialog}) {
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
  const plain = el('section', 'panel stack backup-plain');
  const plainTitle = el('h2', 'line', t('Unencrypted export'));
  plainTitle.prepend(icon('shield-alert'));
  const plainButton = button(t('Export CSV/JSON'), () => openPlainExport(), 'primary');
  plainButton.prepend(icon('file'));
  plain.append(plainTitle,
    el('p', 'danger', t('Warning: unencrypted export writes secrets in plain text. Anyone who reads these files can access your accounts.')),
    el('p', 'muted', t('Choose categories and a format. Your master password is required to confirm.')),
    plainButton);
  page.append(heading, panels, plain);
  root.append(page);

  function openPlainExport() {
    const counts = Object.fromEntries(EXPORT_CATEGORIES.map(category => [category, (data?.[category] || []).length]));
    dialog(t('Unencrypted export'), form => {
      form.append(el('p', 'danger', t('Warning: unencrypted export writes secrets in plain text. Anyone who reads these files can access your accounts.')));
      const categories = el('fieldset', 'backup-categories');
      categories.append(el('legend', '', t('Categories')));
      for (const category of EXPORT_CATEGORIES) {
        const row = el('label', 'lib-check');
        const input = el('input');
        input.type = 'checkbox';
        input.name = 'categories';
        input.value = category;
        input.checked = true;
        row.append(input, el('span', '', `${t(exportLabels[category])} (${counts[category] || 0})`));
        categories.append(row);
      }
      form.append(categories);
      const format = el('label', 'manager-field', t('Format'));
      const select = el('select');
      select.name = 'format';
      select.append(new Option(t('JSON'), 'json'), new Option(t('CSV'), 'csv'));
      format.append(select);
      form.append(format);
      const password = field(form, t('Master password'), 'masterPassword', '', 'password', true);
      password.autocomplete = 'off';
    }, t('Export'), async form => {
      const categories = [...form.querySelectorAll('input[name="categories"]:checked')].map(input => input.value);
      if (!categories.length) throw new Error(t('Select at least one category.'));
      const password = form.elements.masterPassword.value;
      const format = form.elements.format.value;
      const pending = request('EXPORT_PLAIN', {password, categories, format});
      form.elements.masterPassword.value = '';
      const result = await pending;
      const files = result?.files || [];
      for (const file of files) {
        downloadText(file.filename, file.content, file.mime || 'application/octet-stream');
      }
      toast(t('Exported {files} file(s). Skipped {skipped} protected item(s).', {files: files.length, skipped: result?.skipped || 0}));
      return true;
    });
  }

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
