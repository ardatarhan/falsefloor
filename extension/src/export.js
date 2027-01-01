// Plain (unencrypted) CSV/JSON export for selected vault categories.

export const EXPORT_CATEGORIES = Object.freeze([
  'passwords', 'notes', 'cards', 'identities', 'bookmarks', 'totp', 'passkeys',
]);

const COLUMNS = Object.freeze({
  passwords: ['title', 'username', 'password', 'url', 'notes'],
  notes: ['title', 'content'],
  cards: ['title', 'holder', 'number', 'expiry', 'cvv', 'notes'],
  identities: ['title', 'name', 'email', 'phone', 'address', 'idNumber', 'notes'],
  bookmarks: ['title', 'url'],
  totp: ['issuer', 'account', 'secret', 'digits', 'period', 'algorithm'],
  passkeys: ['title', 'rpId', 'userName', 'credentialId', 'publicKeyPem', 'algorithm', 'createdAt'],
});

const CSV_MIME = 'text/csv;charset=utf-8';
const JSON_MIME = 'application/json';

function validateOptions(options) {
  if (!options || typeof options !== 'object') throw new Error('Invalid export options.');
  const { categories, format, now = Date.now() } = options;
  if (format !== 'csv' && format !== 'json') {
    throw new Error('Invalid export format: expected csv or json.');
  }
  if (!Array.isArray(categories) || categories.length === 0) {
    throw new Error('Invalid export categories: select at least one category.');
  }
  const seen = new Set();
  for (const category of categories) {
    if (typeof category !== 'string' || !EXPORT_CATEGORIES.includes(category)) {
      throw new Error('Invalid export category.');
    }
    if (seen.has(category)) throw new Error('Invalid export categories: duplicates are not allowed.');
    seen.add(category);
  }
  if (typeof now !== 'number' || !Number.isFinite(now)) {
    throw new Error('Invalid export timestamp.');
  }
  const date = new Date(now);
  if (Number.isNaN(date.getTime())) throw new Error('Invalid export timestamp.');
  // Emit categories in canonical order regardless of requested order.
  return {
    categories: EXPORT_CATEGORIES.filter((category) => seen.has(category)),
    format,
    now,
    day: date.toISOString().slice(0, 10),
    exportedAt: date.toISOString(),
  };
}

function projectRow(category, row) {
  const value = row && typeof row === 'object' ? row : {};
  const out = {};
  for (const field of COLUMNS[category]) {
    const cell = value[field];
    out[field] = cell === undefined || cell === null ? '' : cell;
  }
  return out;
}

function collectRows(data, categories) {
  const rowsByCategory = {};
  let skipped = 0;
  for (const category of categories) {
    const source = Array.isArray(data[category]) ? data[category] : [];
    const rows = [];
    for (const row of source) {
      if (row && typeof row === 'object' && row.touchRequired) {
        skipped++;
        continue;
      }
      rows.push(projectRow(category, row));
    }
    rowsByCategory[category] = rows;
  }
  return { rowsByCategory, skipped };
}

function neutralizeCell(text) {
  return /^[=+\-@]/.test(text) ? `'${text}` : text;
}

function csvCell(value) {
  const text = neutralizeCell(value === undefined || value === null ? '' : String(value));
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function buildCsv(rows, columns) {
  const lines = [columns.join(',')];
  for (const row of rows) {
    lines.push(columns.map((column) => csvCell(row[column])).join(','));
  }
  return '\uFEFF' + lines.join('\r\n') + '\r\n';
}

export function exportVaultFiles(data, options) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('Invalid vault data.');
  }
  const { categories, format, now, day, exportedAt } = validateOptions(options);
  const { rowsByCategory, skipped } = collectRows(data, categories);

  if (format === 'json') {
    const payload = {
      format: 'falsefloor.plain-export',
      version: 1,
      exportedAt,
      categories: rowsByCategory,
    };
    return {
      files: [{
        category: 'all',
        filename: `falsefloor-export-${day}.json`,
        mime: JSON_MIME,
        content: JSON.stringify(payload, null, 2) + '\n',
      }],
      skipped,
    };
  }

  const files = categories.map((category) => ({
    category,
    filename: `falsefloor-${category}-${day}.csv`,
    mime: CSV_MIME,
    content: buildCsv(rowsByCategory[category], COLUMNS[category]),
  }));
  return { files, skipped };
}
