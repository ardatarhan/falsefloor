// Pure Web Crypto RFC 6238 TOTP (2FA) engine — zero third-party dependencies.

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function cleanBase32(input) {
  return String(input || '')
    .toUpperCase()
    .replace(/[\s\-=]+/g, '');
}

export function base32Decode(input) {
  const clean = cleanBase32(input);
  if (!clean) throw new Error('Empty 2FA secret');

  let bits = 0;
  let value = 0;
  const out = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new Error('Invalid Base32 2FA secret');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  if (out.length < 8) {
    throw new Error('2FA secret is too short');
  }
  return new Uint8Array(out);
}

function normalizeAlgorithm(alg) {
  const up = String(alg || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (up === 'SHA256') return 'SHA-256';
  if (up === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

export function parseOtpAuthUri(rawInput) {
  const text = String(rawInput || '').trim();
  if (!text) throw new Error('QR code or secret key is empty');

  if (/^otpauth:\/\//i.test(text)) {
    let parsed;
    try {
      parsed = new URL(text);
    } catch {
      throw new Error('Invalid otpauth:// URI');
    }
    const otpType = (parsed.hostname || '').toLowerCase();
    if (otpType !== 'totp') {
      throw new Error('Only TOTP (time-based 2FA) is supported');
    }

    const secret = cleanBase32(parsed.searchParams.get('secret') || '');
    base32Decode(secret); // Validate Base32

    const rawLabel = decodeURIComponent((parsed.pathname || '').replace(/^\/+/, ''));
    let issuer = (parsed.searchParams.get('issuer') || '').trim();
    let account = rawLabel.trim();

    if (rawLabel.includes(':')) {
      const [lblIssuer, ...rest] = rawLabel.split(':');
      if (!issuer) issuer = lblIssuer.trim();
      account = rest.join(':').trim();
    }

    const digitsRaw = Number(parsed.searchParams.get('digits')) || 6;
    const digits = digitsRaw === 8 ? 8 : 6;
    const periodRaw = Number(parsed.searchParams.get('period')) || 30;
    const period = Math.max(10, Math.min(120, periodRaw));
    const algorithm = normalizeAlgorithm(parsed.searchParams.get('algorithm'));

    return {
      issuer: issuer || account || '2FA Account',
      account: account || '',
      secret,
      digits,
      period,
      algorithm,
    };
  }

  // Raw Base32 secret fallback
  const secret = cleanBase32(text);
  base32Decode(secret);
  return {
    issuer: '2FA Account',
    account: '',
    secret,
    digits: 6,
    period: 30,
    algorithm: 'SHA-1',
  };
}

export function buildOtpAuthUri(entry = {}) {
  const issuer = String(entry.issuer ?? '').trim();
  const account = String(entry.account ?? '').trim();
  const secret = cleanBase32(entry.secret);
  base32Decode(secret); // Validate Base32 and minimum secret length

  const digits = Number(entry.digits) === 8 ? 8 : 6;
  const rawPeriod = Number(entry.period);
  const period = Number.isFinite(rawPeriod) && rawPeriod > 0
    ? Math.max(10, Math.min(120, Math.round(rawPeriod)))
    : 30;
  const normalized = normalizeAlgorithm(entry.algorithm);
  const algorithm = normalized === 'SHA-256' ? 'SHA256' : normalized === 'SHA-512' ? 'SHA512' : 'SHA1';

  const label = issuer ? `${issuer}:${account}` : account;
  const encodedLabel = label
    .split(':')
    .map((part) => encodeURIComponent(part))
    .join(':');
  const params = new URLSearchParams();
  params.set('secret', secret);
  if (issuer) params.set('issuer', issuer);
  params.set('algorithm', algorithm);
  params.set('digits', String(digits));
  params.set('period', String(period));
  return `otpauth://totp/${encodedLabel}?${params.toString()}`;
}

export async function generateTotp(entry, nowMs = Date.now()) {
  const period = Math.max(10, Number(entry?.period) || 30);
  const digits = Number(entry?.digits) === 8 ? 8 : 6;
  const algorithm = normalizeAlgorithm(entry?.algorithm);
  const keyBytes = base32Decode(entry.secret);

  const epochSec = Math.floor(nowMs / 1000);
  const counter = Math.floor(epochSec / period);
  const remaining = period - (epochSec % period);
  const progress = remaining / period;

  // 8-byte big-endian counter buffer
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign']
  );

  const hmacBuf = await crypto.subtle.sign('HMAC', cryptoKey, counterBuf);
  const hmac = new Uint8Array(hmacBuf);
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = Math.pow(10, digits);
  const code = String(binary % mod).padStart(digits, '0');
  const formatted = digits === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : `${code.slice(0, 4)} ${code.slice(4)}`;

  return { code, formatted, remaining, period, progress };
}

// Known service aliases mapping normalized host registrable labels <-> common TOTP issuer tokens
const TOTP_SERVICE_ALIASES = [
  ['google', 'gmail', 'youtube', 'googlecloud'],
  ['amazon', 'aws', 'amazonwebservices'],
  ['microsoft', 'live', 'outlook', 'office', 'office365', 'azure', 'microsoftonline', 'xbox'],
  ['apple', 'icloud'],
  ['x', 'twitter'],
  ['facebook', 'meta', 'messenger'],
  ['steam', 'steampowered', 'steamcommunity'],
  ['proton', 'protonmail', 'protonpass', 'protonvpn'],
  ['openai', 'chatgpt'],
  ['anthropic', 'claude'],
  ['discord', 'discordapp'],
  ['github'],
  ['gitlab'],
  ['bitbucket', 'atlassian', 'jira'],
  ['cloudflare'],
  ['digitalocean'],
  ['hetzner'],
  ['vercel'],
  ['netlify'],
  ['supabase'],
  ['stripe'],
  ['paypal'],
  ['binance'],
  ['coinbase'],
  ['kraken'],
  ['okx'],
  ['bybit'],
  ['epicgames', 'epic'],
  ['ubisoft'],
  ['ea', 'electronicarts', 'origin'],
  ['rockstargames', 'rockstar'],
  ['reddit'],
  ['twitch'],
  ['instagram'],
  ['linkedin'],
  ['dropbox'],
  ['slack'],
  ['notion'],
  ['figma'],
  ['linear'],
  ['npm', 'npmjs'],
  ['pypi'],
  ['docker'],
  ['heroku'],
  ['ovh', 'ovhcloud'],
  ['vultr'],
  ['linode', 'akamai'],
  ['namecheap'],
  ['godaddy'],
  ['porkbun'],
  ['bitwarden'],
  ['1password'],
  ['fastmail'],
  ['tuta', 'tutanota'],
];

const ALIAS_GROUPS = new Map();
for (const group of TOTP_SERVICE_ALIASES) {
  for (const token of group) {
    ALIAS_GROUPS.set(token, group);
  }
}

function registrableLabel(host) {
  const parts = String(host || '')
    .toLowerCase()
    .replace(/^www\./, '')
    .split('.')
    .filter(Boolean);
  if (parts.length === 0) return '';
  if (parts.length === 1) return parts[0];
  const last2 = parts.slice(-2).join('.');
  if (/^(com|net|org|gov|edu|co|ac)\.[a-z]{2}$/.test(last2) && parts.length >= 3) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

function compactToken(str) {
  return String(str || '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
}

export function totpMatchesHost(entry, rawHost) {
  if (!entry || !rawHost) return false;
  const host = String(rawHost).toLowerCase().replace(/^www\./, '').trim();
  if (!host || host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const rawIssuer = String(entry.issuer || '').toLowerCase().trim();
    return Boolean(rawIssuer && (rawIssuer === host || rawIssuer.includes(host)));
  }

  const hostParts = host.split('.').filter(Boolean);
  const hostBase = registrableLabel(host);
  const hostTokens = new Set([hostBase, ...hostParts.filter((p) => p.length >= 3)]);
  const hostAliases = new Set();
  for (const tok of hostTokens) {
    const grp = ALIAS_GROUPS.get(tok);
    if (grp) grp.forEach((a) => hostAliases.add(a));
  }

  const rawIssuer = String(entry.issuer || '').trim().toLowerCase();
  if (!rawIssuer) return false;

  // 1. Issuer looks like a hostname (e.g. "account.proton.me" or "github.com")
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(rawIssuer)) {
    const cleanIss = rawIssuer.replace(/^www\./, '');
    if (host === cleanIss || host.endsWith(`.${cleanIss}`) || cleanIss.endsWith(`.${host}`)) {
      return true;
    }
    const issBase = registrableLabel(cleanIss);
    if (issBase && issBase === hostBase) return true;
  }

  // 2. Compact full issuer (e.g. "Epic Games" -> "epicgames", "Discord" -> "discord")
  const issuerCompact = compactToken(rawIssuer);
  if (issuerCompact && (issuerCompact === hostBase || hostAliases.has(issuerCompact))) {
    return true;
  }

  // 3. Individual words inside issuer (e.g. "Discord Auth", "Amazon Web Services", "X (Twitter)")
  const words = rawIssuer.split(/[^a-z0-9]+/).filter(Boolean);
  for (const w of words) {
    if (w.length >= 3 && (w === hostBase || hostAliases.has(w))) {
      return true;
    }
    // Allow 1-2 char tokens ONLY if explicitly registered in ALIAS_GROUPS (e.g. "x", "ea")
    if (w.length < 3 && ALIAS_GROUPS.has(w) && hostAliases.has(w)) {
      return true;
    }
  }

  return false;
}
