// Falsefloor importers — converts other password managers' export files into Falsefloor items.
// Pure parsing module: no DOM, no network. Everything happens locally in memory.
//
// Supported:
//   Bitwarden JSON (unencrypted), Bitwarden CSV, 1Password CSV, LastPass CSV, Proton Pass CSV,
//   KeePass / KeePassXC CSV, Dashlane CSV, NordPass CSV, Chrome / Edge / Brave CSV, Firefox CSV,
//   plus any CSV with recognisable columns (name/url/username/password).

import { parseOtpAuthUri } from './totp.js';

export const MAX_IMPORT_BYTES = 10 * 1024 * 1024;

/* ------------------------------------------------------------------ */
/* Text decoding                                                       */
/* ------------------------------------------------------------------ */
export function decodeImportBytes(buffer) {
  const bytes = new Uint8Array(buffer);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes).replace(/^\uFEFF/, '');
  } catch {
    // Excel on Turkish Windows commonly saves CSV as Windows-1254
    return new TextDecoder('windows-1254').decode(bytes).replace(/^\uFEFF/, '');
  }
}

/* ------------------------------------------------------------------ */
/* RFC 4180 CSV parser (quotes, escaped quotes, multi-line fields)     */
/* ------------------------------------------------------------------ */
function detectDelimiter(text) {
  let firstLine = '';
  let inQ = false;
  for (let i = 0; i < text.length && i < 20000; i++) {
    const ch = text[i];
    if (ch === '"') inQ = !inQ;
    if (!inQ && (ch === '\n' || ch === '\r')) break;
    firstLine += ch;
  }
  const count = (d) => {
    let n = 0;
    let q = false;
    for (const ch of firstLine) {
      if (ch === '"') q = !q;
      else if (!q && ch === d) n++;
    }
    return n;
  };
  const candidates = [',', ';', '\t'];
  let best = ',';
  let bestN = -1;
  for (const d of candidates) {
    const n = count(d);
    if (n > bestN) {
      best = d;
      bestN = n;
    }
  }
  return best;
}

export function parseCsv(text) {
  const delim = detectDelimiter(text);
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  let i = 0;
  const n = text.length;

  while (i < n) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i++;
        continue;
      }
      field += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      i++;
      continue;
    }
    if (ch === delim) {
      row.push(field);
      field = '';
      i++;
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      row.push(field);
      field = '';
      rows.push(row);
      row = [];
      if (ch === '\r' && text[i + 1] === '\n') i++;
      i++;
      continue;
    }
    field += ch;
    i++;
  }
  if (field !== '' || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  // Drop fully empty lines
  return rows.filter((r) => r.some((c) => String(c).trim() !== ''));
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */
const s = (v) => (v === null || v === undefined ? '' : String(v)).trim();

function hostFromUrl(raw) {
  const v = s(raw);
  if (!v) return '';
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https://${v}`);
    return u.hostname.replace(/^www\./i, '');
  } catch {
    return v.replace(/^https?:\/\//i, '').split('/')[0];
  }
}

function normalizeUrl(raw) {
  const v = s(raw);
  if (!v) return '';
  if (/^(androidapp|iosapp):\/\//i.test(v)) return v;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return v;
  if (/^[\w-]+(\.[\w-]+)+(:\d+)?(\/.*)?$/.test(v)) return `https://${v}`;
  return v;
}

function firstUrl(raw) {
  const v = s(raw);
  if (!v) return { url: '', extra: [] };
  const parts = v.split(/[\s,]+/).map((p) => p.trim()).filter(Boolean);
  if (parts.length <= 1) return { url: normalizeUrl(v), extra: [] };
  return { url: normalizeUrl(parts[0]), extra: parts.slice(1).map(normalizeUrl) };
}

function joinNotes(...chunks) {
  return chunks
    .map((c) => s(c))
    .filter(Boolean)
    .join('\n\n');
}

function lines(pairs) {
  return pairs
    .filter(([, v]) => s(v))
    .map(([k, v]) => `${k}: ${s(v)}`)
    .join('\n');
}

/* ------------------------------------------------------------------ */
/* Result accumulator                                                  */
/* ------------------------------------------------------------------ */
function createResult(format, formatLabel) {
  return {
    format,
    formatLabel,
    passwords: [],
    totp: [],
    notes: [],
    skipped: 0,
    warnings: [],
    _totpFailed: 0,
    _passkeysSkipped: 0,
  };
}

function addTotp(result, raw, { title, username }) {
  const v = s(raw);
  if (!v) return;
  if (/^steam:\/\//i.test(v)) {
    result._totpFailed++;
    return;
  }
  try {
    const parsed = parseOtpAuthUri(v);
    const isUri = /^otpauth:\/\//i.test(v);
    if (!isUri || !parsed.issuer || parsed.issuer === '2FA Account') {
      parsed.issuer = s(title) || hostFromUrl(title) || parsed.issuer || '2FA';
    }
    if (!parsed.account && username) parsed.account = s(username);
    result.totp.push(parsed);
  } catch {
    result._totpFailed++;
  }
}

function addLogin(result, { title, url, username, password, notes, totp, folder }) {
  const cleanTitle = s(title) || hostFromUrl(url) || s(username) || 'Untitled login';
  if (!s(password) && !s(username) && !s(notes) && !s(totp)) {
    result.skipped++;
    return;
  }
  result.passwords.push({
    title: cleanTitle,
    url: normalizeUrl(url),
    username: s(username),
    password: password === undefined || password === null ? '' : String(password),
    notes: s(notes),
    folder: s(folder),
  });
  if (s(totp)) addTotp(result, totp, { title: cleanTitle, username });
}

function addNote(result, { title, content }) {
  const t = s(title);
  const c = s(content);
  if (!t && !c) {
    result.skipped++;
    return;
  }
  result.notes.push({ title: t || 'Note', content: c });
}

function finalize(result) {
  if (result._totpFailed > 0) {
    result.warnings.push(`${result._totpFailed} 2FA secret(s) could not be parsed and were skipped.`);
  }
  if (result._passkeysSkipped > 0) {
    result.warnings.push(
      `${result._passkeysSkipped} passkey(s) cannot be migrated; create new passkeys for those accounts.`
    );
  }
  if (result.skipped > 0) {
    result.warnings.push(`${result.skipped} empty or unsupported entry(s) skipped.`);
  }
  delete result._totpFailed;
  delete result._passkeysSkipped;
  return result;
}

/* ------------------------------------------------------------------ */
/* Bitwarden JSON                                                      */
/* ------------------------------------------------------------------ */
function customFieldsText(fields) {
  if (!Array.isArray(fields) || fields.length === 0) return '';
  return fields
    .filter((f) => s(f?.name) || s(f?.value))
    .map((f) => `${s(f.name) || 'Field'}: ${f.type === 2 ? (f.value === 'true' ? 'Yes' : 'No') : s(f.value)}`)
    .join('\n');
}

function parseBitwardenJson(obj) {
  if (obj.encrypted === true) {
    throw new Error(
      'This Bitwarden export is password-protected. Export again from Bitwarden as unencrypted ".json".'
    );
  }
  const result = createResult('bitwarden-json', 'Bitwarden (JSON)');
  const folders = new Map();
  for (const f of obj.folders || []) folders.set(f.id, s(f.name));
  for (const c of obj.collections || []) folders.set(c.id, s(c.name));

  for (const it of obj.items || []) {
    const folder = folders.get(it.folderId) || (Array.isArray(it.collectionIds) ? folders.get(it.collectionIds[0]) : '') || '';
    const fieldsText = customFieldsText(it.fields);

    if (it.type === 1 && it.login) {
      const uris = (it.login.uris || []).map((u) => s(u?.uri)).filter(Boolean);
      const extraUris = uris.length > 1 ? `Other URLs:\n${uris.slice(1).join('\n')}` : '';
      if (Array.isArray(it.login.fido2Credentials) && it.login.fido2Credentials.length > 0) {
        result._passkeysSkipped += it.login.fido2Credentials.length;
      }
      addLogin(result, {
        title: it.name,
        url: uris[0] || '',
        username: it.login.username,
        password: it.login.password,
        notes: joinNotes(it.notes, fieldsText, extraUris),
        totp: it.login.totp,
        folder,
      });
    } else if (it.type === 2) {
      addNote(result, { title: it.name, content: joinNotes(it.notes, fieldsText) });
    } else if (it.type === 3 && it.card) {
      const c = it.card;
      const exp = s(c.expMonth) || s(c.expYear) ? `${s(c.expMonth).padStart(2, '0')}/${s(c.expYear)}` : '';
      addNote(result, {
        title: it.name || 'Card',
        content: joinNotes(
          lines([
            ['Cardholder', c.cardholderName],
            ['Brand', c.brand],
            ['Number', c.number],
            ['Expires', exp],
            ['Security code', c.code],
          ]),
          it.notes,
          fieldsText
        ),
      });
    } else if (it.type === 4 && it.identity) {
      const d = it.identity;
      const fullName = [d.title, d.firstName, d.middleName, d.lastName].map(s).filter(Boolean).join(' ');
      const address = [d.address1, d.address2, d.address3, d.postalCode, d.city, d.state, d.country]
        .map(s)
        .filter(Boolean)
        .join(', ');
      addNote(result, {
        title: it.name || 'Identity',
        content: joinNotes(
          lines([
            ['Full name', fullName],
            ['Username', d.username],
            ['Email', d.email],
            ['Phone', d.phone],
            ['Company', d.company],
            ['Address', address],
            ['SSN / ID', d.ssn],
            ['Passport', d.passportNumber],
            ['License', d.licenseNumber],
          ]),
          it.notes,
          fieldsText
        ),
      });
    } else if (it.type === 5 && it.sshKey) {
      addNote(result, {
        title: it.name || 'SSH Key',
        content: joinNotes(
          lines([
            ['Fingerprint', it.sshKey.keyFingerprint],
            ['Public key', it.sshKey.publicKey],
          ]),
          s(it.sshKey.privateKey),
          it.notes,
          fieldsText
        ),
      });
    } else {
      result.skipped++;
    }
  }
  return finalize(result);
}

/* ------------------------------------------------------------------ */
/* CSV (all vendors)                                                   */
/* ------------------------------------------------------------------ */
const COLUMN_SYNONYMS = {
  type: ['type', 'kind', 'item type'],
  title: ['name', 'title', 'başlık', 'ad', 'account', 'item name'],
  url: ['login_uri', 'url', 'uri', 'website', 'web site', 'login url', 'urls', 'site'],
  username: ['login_username', 'username', 'user name', 'login', 'kullanıcı adı', 'user'],
  email: ['email', 'e-mail', 'e-posta'],
  password: ['login_password', 'password', 'parola', 'şifre', 'pass'],
  totp: ['login_totp', 'totp', 'otpauth', 'otp', 'otpsecret', 'otp secret', 'one-time password', '2fa', 'mfa'],
  notes: ['notes', 'note', 'extra', 'comments', 'comment', 'notlar', 'not'],
  folder: ['folder', 'grouping', 'group', 'vault', 'category', 'collections'],
  fields: ['fields'],
};

function buildColumnMap(header) {
  const norm = header.map((h) => s(h).toLowerCase());
  const map = {};
  for (const [key, syns] of Object.entries(COLUMN_SYNONYMS)) {
    for (const syn of syns) {
      const idx = norm.indexOf(syn);
      if (idx !== -1) {
        map[key] = idx;
        break;
      }
    }
  }
  return { map, norm };
}

function detectCsvVendor(norm) {
  const has = (...cols) => cols.every((c) => norm.includes(c));
  if (has('login_uri') || has('login_username')) return ['bitwarden-csv', 'Bitwarden (CSV)'];
  if (has('grouping', 'extra')) return ['lastpass', 'LastPass'];
  if (has('httprealm') || has('formactionorigin')) return ['firefox', 'Firefox'];
  if (has('otpauth', 'title')) return ['1password', '1Password'];
  if (has('vault', 'createtime') || has('vault', 'modifytime')) return ['proton', 'Proton Pass'];
  if (has('group', 'title', 'username', 'password')) return ['keepass', 'KeePass / KeePassXC'];
  if (has('otpsecret') || has('username2')) return ['dashlane', 'Dashlane'];
  if (has('cardholdername') || has('additional_urls')) return ['nordpass', 'NordPass'];
  if (has('name', 'url', 'username', 'password')) return ['chromium', 'Chrome / Edge / Brave'];
  return ['csv', 'CSV'];
}

function parseVendorCsv(text) {
  const rows = parseCsv(text);
  if (rows.length < 1) throw new Error('File is empty.');
  const header = rows[0];
  const { map, norm } = buildColumnMap(header);
  const [format, label] = detectCsvVendor(norm);

  if (map.password === undefined && map.notes === undefined) {
    throw new Error('Unrecognized file format. Export as CSV or Bitwarden JSON from your password manager.');
  }

  const result = createResult(format, label);
  const get = (row, key) => (map[key] === undefined ? '' : row[map[key]] ?? '');

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const type = s(get(row, 'type')).toLowerCase();
    const title = get(row, 'title');
    const rawUrl = get(row, 'url');
    const notesCol = get(row, 'notes');
    const folder = get(row, 'folder');
    let username = s(get(row, 'username'));
    const email = s(get(row, 'email'));
    if (!username && email) username = email;

    // KeePass recycle bin
    if (format === 'keepass' && /recycle bin|geri dönüşüm/i.test(s(folder))) {
      result.skipped++;
      continue;
    }
    // Firefox internal entries
    if (format === 'firefox' && /^chrome:\/\//i.test(s(rawUrl))) {
      result.skipped++;
      continue;
    }

    const isNote =
      type === 'note' ||
      type === 'securenote' ||
      type === 'secure note' ||
      (format === 'lastpass' && s(rawUrl) === 'http://sn');

    let extraFields = s(get(row, 'fields'));
    if (format === 'dashlane') {
      const more = ['username2', 'username3']
        .map((c) => (norm.indexOf(c) !== -1 ? s(row[norm.indexOf(c)]) : ''))
        .filter(Boolean);
      if (more.length) extraFields = joinNotes(extraFields, `Other usernames: ${more.join(', ')}`);
    }

    if (isNote) {
      addNote(result, { title, content: joinNotes(notesCol, extraFields) });
      continue;
    }

    if (type && !['login', 'password', 'web', 'website', ''].includes(type)) {
      // Cards, identities, aliases from Proton / NordPass etc. -> keep as secure note
      const content = joinNotes(
        lines([
          ['Type', type],
          ['Username', username],
          ['Password', get(row, 'password')],
          ['URL', rawUrl],
        ]),
        notesCol,
        extraFields
      );
      addNote(result, { title: title || type, content });
      continue;
    }

    const { url, extra } = firstUrl(rawUrl);
    addLogin(result, {
      title,
      url,
      username,
      password: get(row, 'password'),
      notes: joinNotes(notesCol, extraFields, extra.length ? `Other URLs:\n${extra.join('\n')}` : ''),
      totp: get(row, 'totp'),
      folder,
    });
  }

  return finalize(result);
}

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */
export function parseImportFile(text, fileName = '') {
  const trimmed = String(text || '').replace(/^\uFEFF/, '').trim();
  if (!trimmed) throw new Error('File is empty.');

  const lower = fileName.toLowerCase();
  if (lower.endsWith('.1pux') || lower.endsWith('.zip')) {
    throw new Error('Archive files are not supported. Export as CSV from your password manager.');
  }
  if (lower.endsWith('.kdbx')) {
    throw new Error('KeePass databases cannot be read directly. Use "Export → CSV" in KeePass / KeePassXC.');
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      throw new Error('Could not parse JSON file (corrupted or incomplete).');
    }
    if (obj && !Array.isArray(obj) && (Array.isArray(obj.items) || obj.encrypted !== undefined)) {
      return parseBitwardenJson(obj);
    }
    throw new Error('Unrecognized JSON format. Only Bitwarden JSON is currently supported; use CSV for other apps.');
  }

  return parseVendorCsv(trimmed);
}

/* ------------------------------------------------------------------ */
/* Duplicate keys (shared with background merge)                       */
/* ------------------------------------------------------------------ */
export function passwordKey(p) {
  const host = hostFromUrl(p.url).toLowerCase() || s(p.title).toLowerCase();
  return `${host}|${s(p.username).toLowerCase()}|${p.password || ''}`;
}

export function totpKey(t) {
  return String(t.secret || '').toUpperCase().replace(/[\s=-]+/g, '');
}

export function noteKey(n) {
  return `${s(n.title)}|${s(n.content)}`;
}
