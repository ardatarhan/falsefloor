import {translator, locale} from './i18n.js';
import {assess} from './health.js';
import {icon, logo} from './manager-art.js';
import messages from './messages.js';

const t = translator(messages);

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
