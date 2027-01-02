// Safe vault search for omnibox, sidebar and quick-access UI.
// Rows contain display metadata only: never passwords, 2FA secrets, card numbers,
// CVVs, note content, identity private fields or passkey key material.

export const SEARCH_FIELDS = Object.freeze([
  'passwords',
  'totp',
  'notes',
  'bookmarks',
  'cards',
  'identities',
  'passkeys',
]);

export const MAX_SEARCH_LIMIT = 50;
const DEFAULT_LIMIT = 20;
const MAX_QUERY_LENGTH = 200;

function clean(value) {
  return typeof value === 'string' ? value : '';
}

function projection(field, item) {
  switch (field) {
    case 'passwords': {
      const title = clean(item.title) || clean(item.url) || 'Password';
      const username = clean(item.username);
      const subtitle = item.touchRequired ? 'Touch ID' : username || clean(item.url);
      return {
        title,
        subtitle,
        detail: clean(item.url),
        haystack: [title, username, item.url, item.notes].map(clean),
      };
    }
    case 'totp': {
      const issuer = clean(item.issuer);
      const account = clean(item.account);
      const title = issuer || account || '2FA';
      return {
        title,
        subtitle: account,
        detail: '',
        haystack: [issuer, account].map(clean),
      };
    }
    case 'notes': {
      const title = clean(item.title) || 'Note';
      return {
        title,
        subtitle: clean(item.folder) || 'Secure note',
        detail: '',
        haystack: [title, item.folder, ...(Array.isArray(item.tags) ? item.tags : [])].map(clean),
      };
    }
    case 'bookmarks': {
      const title = clean(item.title) || clean(item.url) || 'Bookmark';
      return {
        title,
        subtitle: clean(item.url),
        detail: clean(item.url),
        haystack: [title, item.url, item.folder, ...(Array.isArray(item.tags) ? item.tags : [])].map(clean),
      };
    }
    case 'cards': {
      const title = clean(item.title) || 'Card';
      const holder = clean(item.holder);
      return {
        title,
        subtitle: holder,
        detail: clean(item.expiry),
        haystack: [title, holder, item.notes, item.expiry, ...(Array.isArray(item.tags) ? item.tags : [])].map(clean),
      };
    }
    case 'identities': {
      const title = clean(item.title) || clean(item.name) || 'Identity';
      const name = clean(item.name);
      return {
        title,
        subtitle: name && name !== title ? name : clean(item.email),
        detail: clean(item.email),
        haystack: [title, name, item.email, item.phone, item.address, item.notes, ...(Array.isArray(item.tags) ? item.tags : [])].map(clean),
      };
    }
    case 'passkeys': {
      const title = clean(item.title) || clean(item.rpId) || 'Passkey';
      const userName = clean(item.userName);
      return {
        title,
        subtitle: clean(item.rpId),
        detail: userName,
        haystack: [title, item.rpId, userName].map(clean),
      };
    }
    default:
      return null;
  }
}

function fieldRank(field) {
  return SEARCH_FIELDS.indexOf(field);
}

// Score: lower is better. Prefix > word-prefix > substring. Title/primary fields beat secondary.
function scoreRow(proj, tokens) {
  let total = 0;
  for (const token of tokens) {
    let best = Infinity;
    for (let i = 0; i < proj.haystack.length; i += 1) {
      const text = proj.haystack[i].toLocaleLowerCase();
      if (!text) continue;
      const weight = i === 0 ? 0 : i === 1 ? 2 : 4;
      const idx = text.indexOf(token);
      if (idx === -1) continue;
      const wordStart = idx === 0 || /[\s\-_./:@]/.test(text[idx - 1]);
      let score = weight + (idx === 0 ? 0 : wordStart ? 1 : 2) + Math.min(idx, 100) / 1000;
      if (text === token && weight === 0) score = 0;
      if (score < best) best = score;
    }
    if (!Number.isFinite(best)) return Infinity;
    total += best;
  }
  return total;
}

export function searchVault(data, query, limit = DEFAULT_LIMIT) {
  if (!data || typeof data !== 'object') return [];
  const raw = typeof query === 'string' ? query.trim().slice(0, MAX_QUERY_LENGTH) : '';
  if (!raw) return [];
  const tokens = raw.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return [];
  const cap = Number.isFinite(limit) ? Math.max(1, Math.min(MAX_SEARCH_LIMIT, Math.trunc(limit))) : DEFAULT_LIMIT;

  const matches = [];
  for (const field of SEARCH_FIELDS) {
    const rows = Array.isArray(data[field]) ? data[field] : [];
    for (let index = 0; index < rows.length; index += 1) {
      const item = rows[index];
      if (!item || typeof item !== 'object' || typeof item.id !== 'string' || !item.id) continue;
      const proj = projection(field, item);
      if (!proj) continue;
      const score = scoreRow(proj, tokens);
      if (!Number.isFinite(score)) continue;
      matches.push({
        field,
        id: item.id,
        title: proj.title,
        subtitle: proj.subtitle,
        detail: proj.detail,
        score,
        order: fieldRank(field) * 100000 + index,
      });
    }
  }
  matches.sort((a, b) => a.score - b.score || a.order - b.order);
  return matches.slice(0, cap).map(({ field, id, title, subtitle, detail }) => ({
    field, id, title, subtitle, detail,
  }));
}
