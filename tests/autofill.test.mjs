import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cardLast4,
  cardMetadata,
  cardSecret,
  identityMetadata,
  identitySecret,
  isIdentityUrl,
  isSecureCardUrl,
} from '../extension/src/autofill-fields.js';
import { createOverlaysHandlers } from '../extension/src/handlers/overlays.js';

function makeCtx(data = {}, { unlocked = true, ghostTabs = {} } = {}) {
  return {
    session: { unlocked, data, ghostTabs },
    pendingLoginByTab: new Map(),
    ghostTabs,
    isGhostTab: (entries, tabId) => entries?.[tabId]?.privateTab === true,
  };
}

const cards = [
  { id: 'c1', title: 'Visa', holder: 'Alice Example', number: '4111 1111 1111 1234', expiry: '12/30', cvv: '999' },
  { id: 'c2', title: 'Protected', holder: 'Alice Example', number: '5555555555554444', expiry: '01/29', cvv: '321', touchRequired: true },
];
const identities = [
  { id: 'i1', title: 'Home', name: 'Alice Example', email: 'alice@example.org', phone: '+15551234567', address: '1 Main St\nSpringfield, IL 62704', idNumber: 'ID-42' },
  { id: 'i2', title: 'Protected', name: 'Secret', email: 'secret@example.org', phone: '+1', address: 'hidden', idNumber: 'HIDDEN', touchRequired: true },
];

test('secure card origins require https or loopback http', () => {
  assert.equal(isSecureCardUrl('https://shop.example/checkout'), true);
  assert.equal(isSecureCardUrl('https://localhost:3000/pay'), true);
  assert.equal(isSecureCardUrl('http://localhost:8080/pay'), true);
  assert.equal(isSecureCardUrl('http://127.0.0.1:8080/pay'), true);
  assert.equal(isSecureCardUrl('http://shop.example/checkout'), false);
  assert.equal(isSecureCardUrl('http://192.168.1.10/checkout'), false);
  assert.equal(isSecureCardUrl('ftp://shop.example/checkout'), false);
  assert.equal(isSecureCardUrl('about:blank'), false);
  assert.equal(isSecureCardUrl('not a url'), false);
});

test('identity origins allow http and https only', () => {
  assert.equal(isIdentityUrl('https://forms.example/identity'), true);
  assert.equal(isIdentityUrl('http://forms.example/identity'), true);
  assert.equal(isIdentityUrl('http://localhost:3000/form'), true);
  assert.equal(isIdentityUrl('ftp://forms.example/form'), false);
  assert.equal(isIdentityUrl('chrome://settings'), false);
  assert.equal(isIdentityUrl(''), false);
});

test('card and identity metadata omit secrets and mask card numbers', () => {
  assert.equal(cardLast4('4111 1111 1111 1234'), '1234');
  const meta = cardMetadata(cards[0]);
  assert.deepEqual(meta, { id: 'c1', title: 'Visa', holder: 'Alice Example', last4: '1234', expiry: '12/30' });
  assert.equal(JSON.stringify(meta).includes('4111'), false);
  assert.equal(Object.hasOwn(meta, 'number'), false);
  assert.equal(Object.hasOwn(meta, 'cvv'), false);
  assert.deepEqual(cardSecret(cards[0]), { holder: 'Alice Example', number: '4111 1111 1111 1234', expiry: '12/30', cvv: '999' });

  const idMeta = identityMetadata(identities[0]);
  assert.deepEqual(idMeta, { id: 'i1', title: 'Home', name: 'Alice Example' });
  assert.equal(JSON.stringify(idMeta).includes('alice@example.org'), false);
  assert.equal(JSON.stringify(idMeta).includes('1 Main St'), false);
  assert.deepEqual(identitySecret(identities[0]), {
    name: 'Alice Example',
    email: 'alice@example.org',
    phone: '+15551234567',
    address: '1 Main St\nSpringfield, IL 62704',
    idNumber: 'ID-42',
  });
});

test('card handlers enforce lock, secure origin, privacy, and touchRequired', async () => {
  const locked = createOverlaysHandlers(makeCtx({ cards }, { unlocked: false }));
  const secure = { id: 'test', tab: { id: 1, url: 'https://shop.example/checkout', incognito: false } };
  assert.deepEqual(await locked['GET_MATCHING_CARDS_FOR_TAB']({}, secure), { ok: false, entries: [] });
  assert.equal((await locked['GET_CARD_SECRET_FOR_TAB']({ id: 'c1' }, secure)).ok, false);

  const handlers = createOverlaysHandlers(makeCtx({ cards }, { ghostTabs: { 7: { privateTab: true } } }));
  const matching = await handlers['GET_MATCHING_CARDS_FOR_TAB']({}, secure);
  assert.equal(matching.ok, true);
  assert.deepEqual(matching.entries, [{ id: 'c1', title: 'Visa', holder: 'Alice Example', last4: '1234', expiry: '12/30' }]);
  assert.equal(JSON.stringify(matching).includes('4111'), false);
  assert.equal(JSON.stringify(matching).includes('999'), false);
  assert.equal(matching.entries.some((entry) => entry.id === 'c2'), false);

  const insecure = await handlers['GET_MATCHING_CARDS_FOR_TAB']({}, { id: 'test', tab: { id: 1, url: 'http://shop.example/checkout' } });
  assert.equal(insecure.ok, false);
  assert.deepEqual(insecure.entries, []);
  const noTab = await handlers['GET_MATCHING_CARDS_FOR_TAB']({}, { id: 'test' });
  assert.equal(noTab.ok, false);

  const localhttp = await handlers['GET_MATCHING_CARDS_FOR_TAB']({}, { id: 'test', tab: { id: 1, url: 'http://localhost:3000/checkout' } });
  assert.equal(localhttp.ok, true);
  assert.equal(localhttp.entries.length, 1);

  const secret = await handlers['GET_CARD_SECRET_FOR_TAB']({ id: 'c1' }, secure);
  assert.deepEqual(secret, { ok: true, holder: 'Alice Example', number: '4111 1111 1111 1234', expiry: '12/30', cvv: '999' });
  assert.equal((await handlers['GET_CARD_SECRET_FOR_TAB']({ id: 'c1' }, { id: 'test', tab: { id: 1, url: 'http://shop.example' } })).ok, false);
  assert.equal((await handlers['GET_CARD_SECRET_FOR_TAB']({ id: 'c2' }, secure)).ok, false);
  assert.equal((await handlers['GET_CARD_SECRET_FOR_TAB']({ id: 'missing' }, secure)).ok, false);

  const privateTab = await handlers['GET_MATCHING_CARDS_FOR_TAB']({}, { id: 'test', tab: { id: 2, url: 'https://shop.example', incognito: true } });
  assert.equal(privateTab.ok, false);
  assert.deepEqual(privateTab.entries, []);
  const ghostTab = await handlers['GET_MATCHING_CARDS_FOR_TAB']({}, { id: 'test', tab: { id: 7, url: 'https://shop.example' } });
  assert.equal(ghostTab.ok, false);
});

test('identity handlers enforce lock, http(s) origin, privacy, and touchRequired', async () => {
  const locked = createOverlaysHandlers(makeCtx({ identities }, { unlocked: false }));
  const sender = { id: 'test', tab: { id: 1, url: 'http://forms.example/identity', incognito: false } };
  assert.deepEqual(await locked['GET_MATCHING_IDENTITIES_FOR_TAB']({}, sender), { ok: false, entries: [] });
  assert.equal((await locked['GET_IDENTITY_SECRET_FOR_TAB']({ id: 'i1' }, sender)).ok, false);

  const ghostTabs = { 9: { privateTab: true } };
  const handlers = createOverlaysHandlers(makeCtx({ identities }, { ghostTabs }));
  const matching = await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, sender);
  assert.equal(matching.ok, true);
  assert.deepEqual(matching.entries, [{ id: 'i1', title: 'Home', name: 'Alice Example' }]);
  assert.equal(JSON.stringify(matching).includes('alice@example.org'), false);
  assert.equal(matching.entries.some((entry) => entry.id === 'i2'), false);

  assert.equal((await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, { id: 'test', tab: { id: 1, url: 'ftp://forms.example' } })).ok, false);
  assert.equal((await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, { id: 'test', tab: { id: 1, url: 'chrome://settings' } })).ok, false);
  assert.equal((await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, { id: 'test' })).ok, false);
  const https = await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, { id: 'test', tab: { id: 1, url: 'https://forms.example/identity' } });
  assert.equal(https.ok, true);
  const incognito = await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, { id: 'test', tab: { id: 1, url: 'https://forms.example', incognito: true } });
  assert.equal(incognito.ok, false);
  const ghost = await handlers['GET_MATCHING_IDENTITIES_FOR_TAB']({}, { id: 'test', tab: { id: 9, url: 'https://forms.example' } });
  assert.equal(ghost.ok, false);

  const secret = await handlers['GET_IDENTITY_SECRET_FOR_TAB']({ id: 'i1' }, sender);
  assert.deepEqual(secret, {
    ok: true,
    name: 'Alice Example',
    email: 'alice@example.org',
    phone: '+15551234567',
    address: '1 Main St\nSpringfield, IL 62704',
    idNumber: 'ID-42',
  });
  assert.equal((await handlers['GET_IDENTITY_SECRET_FOR_TAB']({ id: 'i1' }, { id: 'test', tab: { id: 1, url: 'ftp://forms.example' } })).ok, false);
  assert.equal((await handlers['GET_IDENTITY_SECRET_FOR_TAB']({ id: 'i2' }, sender)).ok, false);
  assert.equal((await handlers['GET_IDENTITY_SECRET_FOR_TAB']({ id: 'missing' }, sender)).ok, false);
});

// --- Pure overlay helpers (login-autofill-overlay.js exports them when required in Node) ---
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const overlay = require('../extension/src/login-autofill-overlay.js');
const desc = (raw) => overlay.makeFieldDescriptor(raw);

test('strong password generator uses 22 local CSPRNG characters from every set', () => {
  assert.equal(overlay.STRONG_PASSWORD_LENGTH, 22);
  for (let i = 0; i < 25; i++) {
    const pw = overlay.generateStrongPassword();
    assert.equal(pw.length, 22);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[0-9]/);
    assert.match(pw, /[!@#$%^&*()\-_=+[\]{}]/);
    assert.doesNotMatch(pw, /[IO01l]/);
  }
  const first = overlay.generateStrongPassword();
  const second = overlay.generateStrongPassword();
  assert.notEqual(first, second);
  const deterministic = overlay.generateStrongPassword(22, () => 0);
  assert.equal(deterministic.length, 22);
  assert.ok(deterministic.includes('A') && deterministic.includes('a') && deterministic.includes('2') && deterministic.includes('!'));
});

test('card detection avoids login/search false positives and requires number plus another field', () => {
  const login = [
    desc({ index: 0, type: 'email', autocomplete: 'username', hint: 'Email address' }),
    desc({ index: 1, type: 'password', autocomplete: 'current-password', hint: 'Password' }),
  ];
  assert.equal(overlay.detectCardFields(login), null);
  assert.deepEqual(overlay.detectIdentityFields(login), null);

  const search = [desc({ index: 0, role: 'searchbox', hint: 'Search card number or address' })];
  assert.equal(overlay.detectCardFields(search), null);
  assert.deepEqual(overlay.detectIdentityFields(search), null);

  assert.equal(overlay.detectCardFields([desc({ index: 0, autocomplete: 'cc-number' })]), null);
  assert.equal(overlay.detectCardFields([desc({ index: 0, autocomplete: 'cc-exp' }), desc({ index: 1, autocomplete: 'cc-name' })]), null);

  const byAutocomplete = overlay.detectCardFields([
    desc({ index: 0, autocomplete: 'cc-number' }),
    desc({ index: 1, autocomplete: 'cc-exp' }),
    desc({ index: 2, autocomplete: 'cc-csc' }),
    desc({ index: 3, autocomplete: 'cc-name' }),
  ]);
  assert.deepEqual(byAutocomplete, { number: 0, expiry: 1, expiryMonth: null, expiryYear: null, csc: 2, name: 3 });

  const byHint = overlay.detectCardFields([
    desc({ index: 0, hint: 'Kart numarası' }),
    desc({ index: 1, hint: 'Son kullanma tarihi (AA/YY)' }),
    desc({ index: 2, hint: 'Güvenlik kodu' }),
    desc({ index: 3, hint: 'Kart üzerindeki isim' }),
  ]);
  assert.deepEqual(byHint, { number: 0, expiry: 1, expiryMonth: null, expiryYear: null, csc: 2, name: 3 });

  const split = overlay.detectCardFields([
    desc({ index: 0, hint: 'Card number' }),
    desc({ index: 1, hint: 'Expiry month' }),
    desc({ index: 2, hint: 'Expiry year' }),
  ]);
  assert.equal(split.expiryMonth, 1);
  assert.equal(split.expiryYear, 2);
});

test('card fill plan handles combined and split expiry without inventing values', () => {
  const secret = { holder: 'Alice Example', number: '4111 1111 1111 1234', expiry: '3/2030', cvv: '999' };
  assert.deepEqual(
    overlay.planCardFill(
      { number: 0, expiry: 1, expiryMonth: null, expiryYear: null, csc: 2, name: 3 },
      secret
    ),
    { number: '4111 1111 1111 1234', name: 'Alice Example', csc: '999', expiry: '3/2030' }
  );
  assert.deepEqual(
    overlay.planCardFill(
      { number: 0, expiry: null, expiryMonth: 1, expiryYear: 2, csc: null, name: null },
      secret
    ),
    { number: '4111 1111 1111 1234', expiryMonth: '03', expiryYear: '2030' }
  );
  assert.deepEqual(overlay.splitExpiry('12/30'), { month: '12', year: '30' });
  assert.deepEqual(overlay.splitExpiry('13/30'), { month: '', year: '' });
  assert.deepEqual(overlay.planCardFill(null, secret), {});
});

test('identity detection requires address plus contact/name and excludes search/card noise', () => {
  assert.deepEqual(overlay.detectIdentityFields([desc({ index: 0, hint: 'Street address' })]), null);
  assert.deepEqual(overlay.detectIdentityFields([desc({ index: 0, hint: 'Email address' })]), null);
  assert.deepEqual(overlay.detectIdentityFields([desc({ index: 0, hint: 'Search your address' }), desc({ index: 1, hint: 'Email' })]), null);
  assert.deepEqual(
    overlay.detectIdentityFields([
      desc({ index: 0, hint: 'Cardholder name' }),
      desc({ index: 1, hint: 'Billing address' }),
    ]),
    null
  );
  const detected = overlay.detectIdentityFields([
    desc({ index: 0, autocomplete: 'email', hint: 'Email' }),
    desc({ index: 1, autocomplete: 'street-address', hint: 'Street address' }),
    desc({ index: 2, autocomplete: 'postal-code', hint: 'Postal code' }),
  ]);
  assert.deepEqual(detected, {
    addresses: [
      { index: 1, role: 'street', tag: 'input' },
      { index: 2, role: 'postal', tag: 'input' },
    ],
    contacts: [{ index: 0, role: 'email', tag: 'input' }],
  });
  const byHint = overlay.detectIdentityFields([
    desc({ index: 0, hint: 'Ad soyad' }),
    desc({ index: 1, hint: 'Adres' }),
    desc({ index: 2, hint: 'Telefon' }),
  ]);
  assert.deepEqual(byHint.contacts.map((c) => c.role).sort(), ['name', 'phone']);
  assert.deepEqual(byHint.addresses.map((a) => a.role), ['street']);
});

test('identity fill plan covers name/email/phone/id and address heuristics', () => {
  const secret = {
    name: 'Alice Example',
    email: 'alice@example.org',
    phone: '+15551234567',
    address: '1 Main St\nSpringfield, IL 62704',
    idNumber: 'ID-42',
  };
  const full = overlay.detectIdentityFields([
    desc({ index: 0, autocomplete: 'name' }),
    desc({ index: 1, autocomplete: 'email' }),
    desc({ index: 2, autocomplete: 'tel' }),
    desc({ index: 3, hint: 'ID number' }),
    desc({ index: 4, tag: 'textarea', autocomplete: 'street-address' }),
  ]);
  assert.deepEqual(overlay.planIdentityFill(full, secret), {
    0: 'Alice Example',
    1: 'alice@example.org',
    2: '+15551234567',
    3: 'ID-42',
    4: '1 Main St\nSpringfield, IL 62704',
  });

  const splitName = overlay.detectIdentityFields([
    desc({ index: 0, autocomplete: 'given-name' }),
    desc({ index: 1, autocomplete: 'family-name' }),
    desc({ index: 2, autocomplete: 'street-address' }),
  ]);
  assert.deepEqual(overlay.planIdentityFill(splitName, secret), {
    0: 'Alice',
    1: 'Example',
    2: '1 Main St, Springfield, IL 62704',
  });

  const structured = overlay.detectIdentityFields([
    desc({ index: 0, autocomplete: 'street-address' }),
    desc({ index: 1, autocomplete: 'address-line1' }),
    desc({ index: 2, autocomplete: 'address-line2' }),
    desc({ index: 3, autocomplete: 'address-level2' }),
    desc({ index: 4, autocomplete: 'address-level1' }),
    desc({ index: 5, autocomplete: 'postal-code' }),
    desc({ index: 6, autocomplete: 'country' }),
    desc({ index: 7, autocomplete: 'email' }),
  ]);
  assert.deepEqual(overlay.planIdentityFill(structured, {
    ...secret,
    address: '1 Main St\nSpringfield, IL 62704\nUSA',
  }), {
    0: '1 Main St, Springfield, IL 62704, USA',
    1: '1 Main St',
    3: 'Springfield',
    4: 'IL',
    5: '62704',
    6: 'USA',
    7: 'alice@example.org',
  });

  const singleName = overlay.detectIdentityFields([
    desc({ index: 0, autocomplete: 'given-name' }),
    desc({ index: 1, autocomplete: 'family-name' }),
    desc({ index: 2, autocomplete: 'street-address' }),
  ]);
  assert.deepEqual(overlay.planIdentityFill(singleName, { ...secret, name: 'Alice' }), {
    0: 'Alice',
    2: '1 Main St, Springfield, IL 62704',
  });
});
