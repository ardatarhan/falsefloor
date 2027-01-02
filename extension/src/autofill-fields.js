// Pure checks and secret-free projections shared by the card/identity overlay
// handlers. Kept dependency-free so the rules are directly unit-testable.

function parseUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return null;
  try {
    return new URL(rawUrl);
  } catch {
    return null;
  }
}

// Payment autofill is limited to HTTPS and loopback HTTP origins.
export function isSecureCardUrl(rawUrl) {
  const url = parseUrl(rawUrl);
  if (!url) return false;
  if (url.protocol === 'https:') return true;
  return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
}

// Identity autofill is allowed on any ordinary web origin.
export function isIdentityUrl(rawUrl) {
  const url = parseUrl(rawUrl);
  return Boolean(url && (url.protocol === 'http:' || url.protocol === 'https:'));
}

const text = (value) => (typeof value === 'string' ? value : value == null ? '' : String(value));

export function cardLast4(number) {
  const digits = text(number).replace(/\D/g, '');
  return digits.slice(-4);
}

export function cardMetadata(item) {
  return {
    id: item.id,
    title: text(item.title) || 'Card',
    holder: text(item.holder),
    last4: cardLast4(item.number),
    expiry: text(item.expiry),
  };
}

export function cardSecret(item) {
  return {
    holder: text(item.holder),
    number: text(item.number),
    expiry: text(item.expiry),
    cvv: text(item.cvv),
  };
}

export function identityMetadata(item) {
  return {
    id: item.id,
    title: text(item.title) || 'Identity',
    name: text(item.name),
  };
}

export function identitySecret(item) {
  return {
    name: text(item.name),
    email: text(item.email),
    phone: text(item.phone),
    address: text(item.address),
    idNumber: text(item.idNumber),
  };
}
