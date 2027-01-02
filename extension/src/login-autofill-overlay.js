// Falsefloor automatic login/signup autofill, card/identity fill & save/update prompt overlay.
// Injected by background.js ONLY when the vault is unlocked.
// Runs UI inside a closed Shadow DOM with Constructable Stylesheets (strict-CSP safe).
// Passwords, card numbers and identity secrets are NEVER requested until an explicit click.

(function () {
  // --- DOM-free helpers (shared by the overlay and directly unit-tested from Node) ---
  const STRONG_PASSWORD_LENGTH = 22;
  const STRONG_PASSWORD_SETS = [
    'ABCDEFGHJKLMNPQRSTUVWXYZ',
    'abcdefghijkmnopqrstuvwxyz',
    '23456789',
    '!@#$%^&*()-_=+[]{}',
  ];

  function secureRandomInt(max) {
    const cryptoObj = globalThis.crypto;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
      throw new Error('Secure random source unavailable.');
    }
    const limit = Math.floor(0x100000000 / max) * max;
    const buffer = new Uint32Array(1);
    let value;
    do {
      cryptoObj.getRandomValues(buffer);
      value = buffer[0];
    } while (value >= limit);
    return value % max;
  }

  function generateStrongPassword(length = STRONG_PASSWORD_LENGTH, randomInt = secureRandomInt) {
    const sets = STRONG_PASSWORD_SETS;
    const all = sets.join('');
    const chars = [];
    for (const set of sets) chars.push(set[randomInt(set.length)]);
    while (chars.length < length) chars.push(all[randomInt(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.slice(0, length).join('');
  }

  function normalizeText(value) {
    const folded = String(value || '')
      .replace(/ı/g, 'i')
      .replace(/İ/g, 'I')
      .replace(/ß/g, 'ss')
      .normalize('NFD')
      .replace(/\p{M}/gu, '')
      .toLowerCase()
      .replace(/[^\p{L}\p{N}]+/gu, ' ')
      .trim();
    return ` ${folded} `;
  }

  function makeFieldDescriptor(raw = {}) {
    return {
      index: Number.isFinite(raw.index) ? raw.index : 0,
      tag: String(raw.tag || 'input').toLowerCase(),
      type: String(raw.type || 'text').toLowerCase(),
      role: String(raw.role || '').toLowerCase(),
      autocomplete: String(raw.autocomplete || '').toLowerCase().split(/\s+/).filter(Boolean),
      hint: normalizeText(raw.hint || ''),
    };
  }

  const TOKEN_RE = {
    search: /(?:^| )(?:search|query|filter|ara|arama|filter by)(?: |$)/,
    cardNumber: /(?:^| )(?:card ?number|cardnumber|card num|cardnum|card no|credit card|creditcard|debit card|debitcard|cc num|cc number|ccnumber|kart numarasi|kart no|kartennummer|kartennr|numero de carte|numero carte|carte bancaire|numero de tarjeta|номер карты)(?: |$)/,
    cardExpiry: /(?:^| )(?:expiry|expiry date|expiration|expiration date|exp date|expires|valid thru|valid through|valid until|mm yy|mm yyyy|son kullanma|son kullanma tarihi|gultig bis|abgelaufen|date d expiration|fecha de caducidad|caducidad|срок действия)(?: |$)/,
    cardExpiryMonth: /(?:^| )(?:exp month|expiry month|expiration month|card month|valid thru month)(?: |$)/,
    cardExpiryYear: /(?:^| )(?:exp year|expiry year|expiration year|card year|valid thru year)(?: |$)/,
    cardCsc: /(?:^| )(?:cvv|cvv2|cvc|cvc2|csc|cid|card security code|security code|card code|cryptogramme|prufnummer|guvenlik kodu|kart guvenlik kodu|codigo de seguridad|код безопасности)(?: |$)/,
    cardName: /(?:^| )(?:name on card|cardholder|card holder|cardholder name|card holder name|cc name|kart uzerindeki isim|kart uzerindeki ad|karteninhaber|name des karteninhabers|titulaire|titulaire de la carte|titular|titular de la tarjeta|владелец карты|имя владельца)(?: |$)/,
    email: /(?:^| )(?:email|e mail|emailaddress|email address|e mail address|e posta|e posta adresi|courriel|courriel electronique|correo|correo electronico|электронная почта|электронный адрес|почта)(?: |$)/,
    phone: /(?:^| )(?:phone|telephone|tel|tel no|tel number|phone number|mobile|mobile phone|cell phone|cellphone|phone number|telefon|telefon numarasi|telefon no|telefono|numero de telefono|telefono movil|номер телефона|телефон)(?: |$)/,
    idNumber: /(?:^| )(?:id number|idnumber|id no|identity number|identity card number|national id|national id number|id card|id card number|passport number|passport no|tc kimlik|tc kimlik no|tc kimlik numarasi|kimlik numarasi|kimlik no|ausweisnummer|ausweis nummer|piece d identite|numero de piece d identite|numero de identidad|documento de identidad|dni|nie|номер документа|номер удостоверения|паспорт)(?: |$)/,
    addressExclude: /(?:^| )(?:email|e mail|emailaddress|email address|e mail address|ip|ip address|mac|mac address|web|website|url|website address|server|network|proxy|wallet|crypto wallet|contract|token)(?: |$)/,
    addressLine1: /(?:^| )(?:address line 1|address line1|address 1|address1|addr line 1|address line one|line 1|line1|adres satiri 1|adres satiri bir|adresszeile 1|adresszeile eins|ligne 1|linea 1|calle linea 1|строка 1|адресная строка 1)(?: |$)/,
    addressLine2: /(?:^| )(?:address line 2|address line2|address 2|address2|address line 3|address line3|address 3|address3|addr line 2|line 2|line2|line 3|line3|adres satiri 2|adresszeile 2|ligne 2|linea 2|calle linea 2|строка 2|строка 3|адресная строка 2)(?: |$)/,
    postal: /(?:^| )(?:postal|postal code|postalcode|postcode|post code|zip|zip code|zipcode|plz|postleitzahl|code postal|cp|posta kodu|postakodu|codigo postal|indice postal|индекс|почтовый индекс)(?: |$)/,
    city: /(?:^| )(?:city|town|sehir|stadt|ort|ville|ciudad|localidad|город|населенный пункт)(?: |$)/,
    state: /(?:^| )(?:state|province|region|county|eyalet|vilayet|bolge|bundesland|estado|provincia|область|регион)(?: |$)/,
    country: /(?:^| )(?:country|ulke|land|pays|pais|страна|государство)(?: |$)/,
    street: /(?:^| )(?:street address|street|address|adres|adresse|direccion|endereco|morada|адрес|улица|адрес улица)(?: |$)/,
    firstName: /(?:^| )(?:first name|firstname|given name|givenname|forename|vorname|prenom|ad in|adiniz|primer nombre|nombre de pila|имя)(?: |$)/,
    lastName: /(?:^| )(?:last name|lastname|family name|familyname|surname|nachname|familienname|nom de famille|soyadi|soyadiniz|soy adiniz|apellido|apellidos|фамилия)(?: |$)/,
    fullName: /(?:^| )(?:full name|fullname|your name|name|ad soyad|adsoyad|ad soyadi|isim|ad|vollstandiger name|nom complet|nom|nombre completo|nombre|имя и фамилия|фио)(?: |$)/,
    nameExclude: /(?:^| )(?:user|username|user name|account|login|display|nick|nickname|card|cardholder|card holder|name on card|company|business|organization|organisation|site|website|domain|file|folder|project|task|list|event|pet|coupon|promo|street|city|country|middle|mother|father|maiden|search|product|item|brand|model|group|server|host|network)(?: |$)/,
  };
  const ADDRESS_AUTOCOMPLETE = {
    'street-address': 'street',
    'address-line1': 'line1',
    'address-line2': 'line2',
    'address-line3': 'line2',
    'address-level1': 'state',
    'address-level2': 'city',
    'address-level3': 'city',
    'address-level4': 'city',
    'postal-code': 'postal',
    'country': 'country',
    'country-name': 'country',
  };
  const CONTACT_AUTOCOMPLETE = {
    email: 'email',
    tel: 'phone',
    'tel-national': 'phone',
    'tel-local': 'phone',
    name: 'name',
    'given-name': 'firstName',
    'family-name': 'lastName',
  };

  function classifyCardField(raw) {
    const d = makeFieldDescriptor(raw);
    if (d.type === 'password' || d.role === 'searchbox') return null;
    const ac = d.autocomplete;
    if (ac.includes('cc-number')) return 'number';
    if (ac.includes('cc-exp-month')) return 'expiryMonth';
    if (ac.includes('cc-exp-year')) return 'expiryYear';
    if (ac.includes('cc-exp')) return 'expiry';
    if (ac.includes('cc-csc')) return 'csc';
    if (ac.includes('cc-name')) return 'name';
    const h = d.hint;
    if (TOKEN_RE.search.test(h)) return null;
    if (TOKEN_RE.cardExpiryMonth.test(h)) return 'expiryMonth';
    if (TOKEN_RE.cardExpiryYear.test(h)) return 'expiryYear';
    if (TOKEN_RE.cardExpiry.test(h)) return 'expiry';
    if (TOKEN_RE.cardCsc.test(h)) return 'csc';
    if (TOKEN_RE.cardName.test(h)) return 'name';
    if (TOKEN_RE.cardNumber.test(h)) return 'number';
    return null;
  }

  function detectCardFields(rawDescriptors) {
    const found = { number: null, expiry: null, expiryMonth: null, expiryYear: null, csc: null, name: null };
    for (const raw of rawDescriptors || []) {
      const role = classifyCardField(raw);
      if (!role) continue;
      const d = makeFieldDescriptor(raw);
      if (found[role] == null) found[role] = d.index;
    }
    const hasNumber = found.number != null;
    const hasOther = ['expiry', 'expiryMonth', 'expiryYear', 'csc', 'name'].some((role) => found[role] != null);
    return hasNumber && hasOther ? found : null;
  }

  function splitExpiry(expiry) {
    const raw = String(expiry || '').trim();
    const match = raw.match(/^(\d{1,2})\s*(?:\/|-|\s)?\s*(\d{2,4})$/);
    if (!match) return { month: '', year: '' };
    const month = Number(match[1]);
    if (!Number.isInteger(month) || month < 1 || month > 12) return { month: '', year: '' };
    return { month: String(month).padStart(2, '0'), year: match[2] };
  }

  function planCardFill(fields, secret = {}) {
    const plan = {};
    if (!fields) return plan;
    const number = String(secret.number || '');
    const holder = String(secret.holder || '');
    const cvv = String(secret.cvv || '');
    const expiry = String(secret.expiry || '');
    if (fields.number != null && number) plan.number = number;
    if (fields.name != null && holder) plan.name = holder;
    if (fields.csc != null && cvv) plan.csc = cvv;
    if (fields.expiry != null) {
      if (expiry) plan.expiry = expiry;
    } else {
      const parts = splitExpiry(expiry);
      if (fields.expiryMonth != null && parts.month) plan.expiryMonth = parts.month;
      if (fields.expiryYear != null && parts.year) plan.expiryYear = parts.year;
    }
    return plan;
  }

  function classifyIdentityField(raw) {
    const d = makeFieldDescriptor(raw);
    if (d.type === 'password' || d.role === 'searchbox') return null;
    const ac = d.autocomplete;
    if (ac.some((token) => token.startsWith('cc-'))) return null;
    const h = d.hint;
    if (ac.includes('email') || d.type === 'email' || (!TOKEN_RE.search.test(h) && TOKEN_RE.email.test(h))) {
      return { kind: 'contact', role: 'email' };
    }
    if (ac.includes('tel') || ac.includes('tel-national') || ac.includes('tel-local') || d.type === 'tel' || TOKEN_RE.phone.test(h)) {
      return { kind: 'contact', role: 'phone' };
    }
    if (!TOKEN_RE.search.test(h)) {
      let addressRole = null;
      for (const token of ac) {
        if (ADDRESS_AUTOCOMPLETE[token]) {
          addressRole = ADDRESS_AUTOCOMPLETE[token];
          break;
        }
      }
      if (!addressRole && !TOKEN_RE.addressExclude.test(h)) {
        if (TOKEN_RE.addressLine1.test(h)) addressRole = 'line1';
        else if (TOKEN_RE.addressLine2.test(h)) addressRole = 'line2';
        else if (TOKEN_RE.postal.test(h)) addressRole = 'postal';
        else if (TOKEN_RE.city.test(h)) addressRole = 'city';
        else if (TOKEN_RE.state.test(h)) addressRole = 'state';
        else if (TOKEN_RE.country.test(h)) addressRole = 'country';
        else if (TOKEN_RE.street.test(h)) addressRole = 'street';
      }
      if (addressRole) return { kind: 'address', role: addressRole };
    }
    for (const token of ac) {
      if (CONTACT_AUTOCOMPLETE[token]) return { kind: 'contact', role: CONTACT_AUTOCOMPLETE[token] };
    }
    if (TOKEN_RE.idNumber.test(h)) return { kind: 'contact', role: 'idNumber' };
    if (TOKEN_RE.firstName.test(h)) return { kind: 'contact', role: 'firstName' };
    if (TOKEN_RE.lastName.test(h)) return { kind: 'contact', role: 'lastName' };
    if (TOKEN_RE.fullName.test(h) && !TOKEN_RE.nameExclude.test(h)) return { kind: 'contact', role: 'name' };
    return null;
  }

  function detectIdentityFields(rawDescriptors) {
    const addresses = [];
    const contacts = [];
    for (const raw of rawDescriptors || []) {
      const classified = classifyIdentityField(raw);
      if (!classified) continue;
      const d = makeFieldDescriptor(raw);
      const entry = { index: d.index, role: classified.role, tag: d.tag };
      if (classified.kind === 'address') addresses.push(entry);
      else contacts.push(entry);
    }
    if (addresses.length === 0 || contacts.length === 0) return null;
    return { addresses, contacts };
  }

  function parseAddress(address) {
    const raw = String(address || '').replace(/\r\n?/g, '\n').trim();
    const lines = raw.split('\n').map((line) => line.trim()).filter(Boolean);
    const flat = lines.join(', ');
    const segments = flat.split(',').map((part) => part.trim()).filter(Boolean);
    const parts = [...segments];
    let country = '';
    if (parts.length >= 3) {
      const last = parts[parts.length - 1];
      if (/^[\p{L} .'-]{2,40}$/u.test(last) && !/\d/.test(last)) {
        country = last;
        parts.pop();
      }
    }
    const postalRe = /\b(?:\d{4,6}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2})\b/i;
    let postal = '';
    let state = '';
    let city = '';
    let postalIndex = -1;
    for (let i = parts.length - 1; i >= 1; i--) {
      const match = parts[i].match(postalRe);
      if (match) {
        postal = match[0];
        postalIndex = i;
        break;
      }
    }
    if (postalIndex >= 1) {
      const segment = parts[postalIndex];
      state = segment.slice(0, segment.search(postalRe)).replace(/[,\s]+$/g, '').trim();
      if (postalIndex - 1 >= 1) city = parts[postalIndex - 1];
    } else if (parts.length >= 3) {
      city = parts[parts.length - 2];
      state = parts[parts.length - 1];
    } else if (parts.length === 2) {
      city = parts[1];
    }
    const line1 = lines.length > 1 ? lines[0] : segments[0] || '';
    return { raw, lines, flat, line1, street: line1, city, state, postal, country };
  }

  function planIdentityFill(fields, secret = {}) {
    const plan = {};
    if (!fields) return plan;
    const name = String(secret.name || '').trim();
    const nameTokens = name.split(/\s+/).filter(Boolean);
    const hasFirstName = fields.contacts.some((contact) => contact.role === 'firstName');
    const contactValues = {
      email: String(secret.email || ''),
      phone: String(secret.phone || ''),
      idNumber: String(secret.idNumber || ''),
      name,
      firstName: nameTokens[0] || '',
      lastName: nameTokens.length > 1 ? nameTokens.slice(1).join(' ') : (!hasFirstName ? name : ''),
    };
    for (const contact of fields.contacts) {
      const value = contactValues[contact.role];
      if (value) plan[contact.index] = value;
    }
    const addressRaw = String(secret.address || '').trim();
    if (!addressRaw) return plan;
    const parsed = parseAddress(addressRaw);
    const structuredPresent = fields.addresses.some((entry) => ['city', 'state', 'postal', 'country'].includes(entry.role));
    for (const entry of fields.addresses) {
      let value = '';
      if (entry.tag === 'textarea') {
        value = parsed.raw;
      } else {
        switch (entry.role) {
          case 'street':
            value = parsed.flat;
            break;
          case 'line1':
            value = parsed.line1;
            break;
          case 'line2': {
            let second = '';
            if (parsed.lines.length >= 3) second = parsed.lines[1];
            else if (parsed.lines.length === 2 && !structuredPresent) second = parsed.lines[1];
            if (second && structuredPresent && (
              second === parsed.city ||
              second === parsed.country ||
              (parsed.postal && second.includes(parsed.postal))
            )) {
              second = '';
            }
            value = second;
            break;
          }
          case 'city':
            value = parsed.city;
            break;
          case 'state':
            value = parsed.state;
            break;
          case 'postal':
            value = parsed.postal;
            break;
          case 'country':
            value = parsed.country;
            break;
          default:
            value = parsed.flat;
        }
      }
      if (value) plan[entry.index] = value;
    }
    return plan;
  }

  const pureApi = {
    STRONG_PASSWORD_LENGTH,
    classifyCardField,
    classifyIdentityField,
    detectCardFields,
    detectIdentityFields,
    generateStrongPassword,
    makeFieldDescriptor,
    normalizeText,
    parseAddress,
    planCardFill,
    planIdentityFill,
    splitExpiry,
  };
  if (typeof module === 'object' && module.exports && typeof window === 'undefined') {
    module.exports = pureApi;
    return;
  }

  if (window.__ffLoginWatcherActive) {
    if (typeof window.__ffLoginWatcherRecheck === 'function') {
      window.__ffLoginWatcherRecheck();
    }
    return;
  }
  window.__ffLoginWatcherActive = true;

  const HOST_ID = 'falsefloor-login-prompt-host';
  const extApi = typeof browser !== 'undefined' ? browser : chrome;

  const SEARCH_RE = /\b(search|query|ara|arama|filter)\b/i;
  const OTP_RE = /\b(2fa|mfa|totp|otp|one[- ]?time|verification\s*code|auth(?:entication)?\s*code|6[- ]?digit)\b/i;
  const SIGNUP_RE = /\b(sign\s*up|signup|register|create\s+(?:an?\s+)?account|join\s+(?:now|us)|kaydol|kayıt\s*ol|üye\s*ol|registrieren|konto\s+erstellen|s['’]inscrire|créer\s+un\s+compte|registrarse|crear\s+una\s+cuenta|зарегистрироваться|создать\s+аккаунт)\b/i;

  function sendMsg(msg) {
    if (typeof browser !== 'undefined') return browser.runtime.sendMessage(msg);
    return new Promise((resolve, reject) => {
      try {
        const p = extApi.runtime.sendMessage(msg, (res) => {
          const err = extApi.runtime.lastError;
          if (err) reject(new Error(err.message));
          else resolve(res);
        });
        if (p && typeof p.then === 'function') p.then(resolve, reject);
      } catch (e) {
        reject(e);
      }
    });
  }

  function isVisible(el) {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width >= 24 && r.height >= 16 && r.bottom > 0 && r.right > 0;
  }

  function inputHint(el) {
    return `${el.name || ''} ${el.id || ''} ${el.autocomplete || ''} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase();
  }

  function fieldHint(el) {
    const parts = [inputHint(el)];
    if (el.id) {
      try {
        const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lbl?.textContent) parts.push(lbl.textContent);
      } catch {
        // Ignore selectors the browser cannot escape.
      }
    }
    const wrap = el.closest('label');
    if (wrap?.textContent) parts.push(wrap.textContent);
    return parts.join(' ').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  // Accent-folded, punctuation-free hint wrapped in spaces so word tests can
  // use simple ` word ` matching across languages and scripts.
  function normalizedHint(el) {
    const folded = fieldHint(el)
      .normalize('NFD')
      .replace(/\p{M}/gu, '')
      .toLowerCase()
      .replace(/ı/g, 'i')
      .replace(/ß/g, 'ss');
    return ` ${folded.replace(/[^\p{L}\p{N}]+/gu, ' ').trim()} `;
  }

  function formIndicatesSignup(scope) {
    if (!scope || typeof scope.querySelectorAll !== 'function') return false;
    const pieces = [];
    // Headings/legends plus the actual submit controls; never secondary buttons or links.
    const selector = 'h1, h2, h3, h4, legend, button:not([type]), button[type="submit"], input[type="submit"], [role="heading"]';
    for (const el of scope.querySelectorAll(selector)) {
      const txt = el.tagName === 'INPUT' ? el.value || '' : el.textContent || '';
      if (txt.trim()) pieces.push(txt.trim());
      if (pieces.length >= 16) break;
    }
    return SIGNUP_RE.test(pieces.join(' ').slice(0, 2000));
  }

  function findLoginFields() {
    const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);
    const passInputs = inputs.filter((el) => {
      if ((el.type || '').toLowerCase() !== 'password') return false;
      const hint = inputHint(el);
      if (OTP_RE.test(hint)) return false;
      return true;
    });
    if (passInputs.length === 0) return null;

    const hasToken = (el, token) => (el.autocomplete || '').toLowerCase().split(/\s+/).includes(token);
    const groupOf = (el) => {
      if (el.form) return el.form;
      return el.closest('[role="dialog"], dialog, main, section') || document;
    };
    const currentPw = passInputs.find((el) => hasToken(el, 'current-password'));
    const newPw = passInputs.find((el) => hasToken(el, 'new-password'));
    // Keep one form per decision: a login form with current-password stays login even if
    // another signup form exists elsewhere on the page; a new-password field in the
    // chosen form makes it signup/change.
    let passInput = passInputs[0];
    if (currentPw) {
      const group = groupOf(currentPw);
      const newInGroup = passInputs.find((el) => groupOf(el) === group && hasToken(el, 'new-password'));
      passInput = newInGroup || currentPw;
    } else if (newPw) {
      passInput = newPw;
    }

    const container = passInput.form || passInput.closest('form, [role="dialog"], dialog, main, section') || null;
    const scope = passInput.form || passInput.closest('form, [role="dialog"], main, section') || document;
    const scopedInputs = Array.from(scope.querySelectorAll('input')).filter(isVisible);
    const passIdx = scopedInputs.indexOf(passInput);

    const userCandidates = scopedInputs.filter((el) => {
      if (el === passInput) return false;
      const t = (el.type || 'text').toLowerCase();
      if (!['text', 'email', 'tel', ''].includes(t)) return false;
      const role = (el.getAttribute('role') || '').toLowerCase();
      const hint = inputHint(el);
      if (role === 'searchbox' || SEARCH_RE.test(hint) || OTP_RE.test(hint)) return false;
      return true;
    });

    const before = userCandidates.filter((el) => scopedInputs.indexOf(el) < passIdx);
    const userInput = before.length > 0 ? before[before.length - 1] : userCandidates[0] || null;

    const peerPasswords = passInput.form
      ? passInputs.filter((p) => p.form === passInput.form)
      : passInputs.filter((p) => groupOf(p) === groupOf(passInput));
    const groupHasNewPassword = peerPasswords.some((p) => hasToken(p, 'new-password'));
    const groupHasCurrentPassword = peerPasswords.some((p) => hasToken(p, 'current-password'));
    const isSignupForm =
      groupHasNewPassword ||
      (peerPasswords.length >= 2 && !groupHasCurrentPassword) ||
      formIndicatesSignup(container);

    let confirmInput = null;
    if (isSignupForm) {
      // Never overwrite a change-password form's existing current-password field.
      const others = peerPasswords.filter(
        (p) => p !== passInput && !hasToken(p, 'current-password')
      );
      confirmInput = others.find((p) => hasToken(p, 'new-password')) || others[0] || null;
    }

    return { userInput, passInput, confirmInput, form: passInput.form || scope, isSignupForm };
  }

  function describeField(el, index) {
    const role = el.getAttribute('role') || '';
    return makeFieldDescriptor({
      index,
      tag: el.tagName,
      type: el.type || 'text',
      role,
      autocomplete: el.getAttribute('autocomplete') || el.autocomplete || '',
      hint: fieldHint(el),
    });
  }

  function editableFields() {
    return Array.from(document.querySelectorAll('input, textarea')).filter((el) => {
      const tag = el.tagName;
      const type = (el.type || '').toLowerCase();
      if (tag === 'INPUT' && ['hidden', 'submit', 'button', 'reset', 'checkbox', 'radio', 'file', 'image', 'range', 'color', 'search'].includes(type)) {
        return false;
      }
      return isVisible(el);
    });
  }

  function collectCardableFields() {
    // Card fields are all visible editable inputs/textareas that can carry autocomplete tokens.
    const elements = editableFields();
    const descriptors = elements.map((el, index) => describeField(el, index));
    const detected = detectCardFields(descriptors);
    if (!detected) return null;
    return { detected, elements, focus: elements[detected.number] || elements[0] };
  }

  function hasVisiblePassword() {
    return Array.from(document.querySelectorAll('input[type="password"]')).some(isVisible);
  }

  function collectIdentityFields() {
    if (hasVisiblePassword()) return null;
    const elements = editableFields();
    const descriptors = elements.map((el, index) => describeField(el, index));
    const detected = detectIdentityFields(descriptors);
    if (!detected) return null;
    return { detected, elements, focus: elements[detected.addresses[0].index] || elements[0] };
  }

  function setNativeValue(el, val) {
    const proto = Object.getPrototypeOf(el);
    const desc =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (desc && desc.set) {
      desc.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  // --- Floating UI (closed Shadow DOM + Constructable Stylesheets) ---
  let hostEl = null;
  let currentMode = null; // 'autofill' | 'signup' | 'card' | 'identity' | 'save'
  let activePassInput = null;
  let activeSignupInput = null;
  let activeCardInput = null;
  let activeIdentityInput = null;
  let activeCardElements = null;
  let activeIdentityElements = null;
  const dismissedAutofillInputs = new WeakSet();
  const dismissedSignupInputs = new WeakSet();
  const dismissedCardInputs = new WeakSet();
  const dismissedIdentityInputs = new WeakSet();

  function removeCard() {
    if (hostEl) {
      hostEl.remove();
      hostEl = null;
    }
    currentMode = null;
    activePassInput = null;
    activeSignupInput = null;
    activeCardInput = null;
    activeIdentityInput = null;
    activeCardElements = null;
    activeIdentityElements = null;
  }

  function createCardShell(msg, badgeText, onClose) {
    if (hostEl) {
      hostEl.remove();
      hostEl = null;
    }
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();

    hostEl = document.createElement('div');
    hostEl.id = HOST_ID;
    const shadow = hostEl.attachShadow({ mode: 'closed' });

    const cssText = `
      :host { all: initial !important; display: block !important; position: fixed !important; top: 16px !important; right: 16px !important; z-index: 2147483646 !important; pointer-events: auto !important; opacity: 1 !important; }
      * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif; }
      @keyframes ff-lg-in {
        from { opacity: 0.92; transform: translateY(-6px); }
        to { opacity: 1; transform: none; }
      }
      .card {
        width: 308px;
        background: #131317;
        border: 1px solid rgba(209, 176, 116, 0.36);
        border-radius: 14px;
        padding: 14px;
        color: #ececf0;
        box-shadow: 0 22px 52px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.04) inset;
        display: flex;
        flex-direction: column;
        gap: 10px;
        animation: ff-lg-in 0.16s cubic-bezier(0.2, 0.8, 0.2, 1) forwards;
      }
      .head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
      .brand { display: flex; align-items: center; gap: 7px; }
      .emblem {
        width: 22px; height: 22px; border-radius: 6px;
        background: rgba(209, 176, 116, 0.14); border: 1px solid rgba(209, 176, 116, 0.34);
        color: #d1b074; display: grid; place-items: center;
      }
      .emblem svg { width: 13px; height: 13px; }
      .brand-name { font-size: 12px; font-weight: 700; color: #ececf0; }
      .badge {
        font-size: 10px; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase;
        color: #d1b074; background: rgba(209, 176, 116, 0.12);
        border: 1px solid rgba(209, 176, 116, 0.3); border-radius: 5px; padding: 2px 6px;
      }
      .close-btn {
        width: 24px; height: 24px; border: none; border-radius: 7px;
        background: transparent; color: #8c8c98; font-size: 13px; cursor: pointer;
        display: grid; place-items: center;
      }
      .close-btn:hover { background: #23232b; color: #ececf0; }
      .title { font-size: 14px; font-weight: 650; }
      .sub { font-size: 11.5px; color: #8c8c98; margin-top: 1px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .box {
        background: #0c0c0f; border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 10px; padding: 10px 12px;
        display: flex; flex-direction: column; gap: 6px;
      }
      .field-lbl { font-size: 10.5px; color: #8c8c98; }
      .field-inp {
        width: 100%; background: #131317; border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 7px; color: #ececf0; padding: 6px 9px; font: inherit; font-size: 12.5px; outline: none;
      }
      .field-inp:focus { border-color: #d1b074; }
      .pw-dots {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 12.5px; color: #d1b074; letter-spacing: 0.12em;
      }
      .meta-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
      .meta { min-width: 0; flex: 1; }
      .switcher { display: flex; align-items: center; gap: 3px; flex-shrink: 0; }
      .sw-btn {
        width: 22px; height: 22px; border-radius: 6px;
        border: 1px solid rgba(255, 255, 255, 0.12); background: #1a1a20; color: #ececf0;
        font-size: 11px; cursor: pointer;
      }
      .sw-btn:hover { background: #23232b; }
      .sw-count { font-size: 10.5px; color: #8c8c98; font-variant-numeric: tabular-nums; padding: 0 2px; }
      .actions { display: grid; grid-template-columns: 1.3fr 1fr; gap: 7px; }
      .btn {
        height: 34px; border-radius: 9px; border: 1px solid transparent;
        font: inherit; font-size: 12.5px; font-weight: 650; cursor: pointer;
      }
      .btn-primary { background: #d1b074; color: #17130a; }
      .btn-primary:hover { background: #dcc08a; }
      .btn-ghost { background: #1a1a20; color: #ececf0; border-color: rgba(255, 255, 255, 0.12); }
      .btn-ghost:hover { background: #23232b; }
      .hidden { display: none !important; }
    `;

    let usedAdopted = false;
    if (typeof CSSStyleSheet !== 'undefined' && 'adoptedStyleSheets' in shadow) {
      try {
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(cssText);
        shadow.adoptedStyleSheets = [sheet];
        usedAdopted = true;
      } catch {
        usedAdopted = false;
      }
    }
    if (!usedAdopted) {
      const st = document.createElement('style');
      st.textContent = cssText;
      shadow.appendChild(st);
    }

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const card = document.createElement('div');
    card.className = 'card';

    const head = document.createElement('div');
    head.className = 'head';
    const brand = document.createElement('div');
    brand.className = 'brand';
    const emblem = document.createElement('div');
    emblem.className = 'emblem';
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    const p1 = document.createElementNS(SVG_NS, 'path');
    p1.setAttribute('d', 'M12 3.5L20.5 8L12 12.5L3.5 8Z');
    const p2 = document.createElementNS(SVG_NS, 'path');
    p2.setAttribute('d', 'M3.5 13L12 17.5L20.5 13');
    const p3 = document.createElementNS(SVG_NS, 'path');
    p3.setAttribute('d', 'M6.5 17.8L12 20.7L17.5 17.8');
    svg.append(p1, p2, p3);
    emblem.appendChild(svg);

    const bName = document.createElement('span');
    bName.className = 'brand-name';
    bName.textContent = 'Falsefloor';
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = msg(badgeText);
    brand.append(emblem, bName, badge);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'close-btn';
    closeBtn.textContent = '✕';
    closeBtn.title = msg('Dismiss');
    closeBtn.addEventListener('click', onClose);
    head.append(brand, closeBtn);

    card.appendChild(head);
    shadow.appendChild(card);
    document.documentElement.appendChild(hostEl);
    return card;
  }

  async function showSavePrompt(pending) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'save';
    const isUpdate = pending.mode === 'update';
    const card = createCardShell(msg, isUpdate ? 'Update' : 'Save', async () => {
      await sendMsg({ type: 'DISMISS_PENDING_LOGIN' }).catch(() => {});
      removeCard();
    });

    const titleWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'title';
    title.textContent = isUpdate ? msg('Update saved password?') : msg('Save password in Falsefloor?');
    const sub = document.createElement('div');
    sub.className = 'sub';
    sub.textContent = pending.host || window.location.hostname;
    titleWrap.append(title, sub);

    const box = document.createElement('div');
    box.className = 'box';
    const uLbl = document.createElement('div');
    uLbl.className = 'field-lbl';
    uLbl.textContent = msg('Username / Email');
    const uInp = document.createElement('input');
    uInp.type = 'text';
    uInp.className = 'field-inp';
    uInp.value = pending.username || '';
    uInp.placeholder = msg('Optional username');

    const pLbl = document.createElement('div');
    pLbl.className = 'field-lbl';
    pLbl.textContent = msg('Password');
    const pDots = document.createElement('div');
    pDots.className = 'pw-dots';
    pDots.textContent = '•'.repeat(Math.max(8, Math.min(18, Number(pending.passwordLength) || 10)));
    box.append(uLbl, uInp, pLbl, pDots);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'btn btn-primary';
    saveBtn.textContent = isUpdate ? msg('Update password') : msg('Save password');
    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      saveBtn.textContent = msg('Saving...');
      try {
        const res = await sendMsg({
          type: 'CONFIRM_PENDING_LOGIN',
          username: uInp.value.trim(),
        });
        if (res && res.ok) {
          saveBtn.textContent = isUpdate ? msg('✓ Updated') : msg('✓ Saved');
          setTimeout(removeCard, 850);
          return;
        }
      } catch {
        // Ignore
      }
      saveBtn.disabled = false;
      saveBtn.textContent = isUpdate ? msg('Update password') : msg('Save password');
    });

    const skipBtn = document.createElement('button');
    skipBtn.type = 'button';
    skipBtn.className = 'btn btn-ghost';
    skipBtn.textContent = msg('Not now');
    skipBtn.addEventListener('click', async () => {
      await sendMsg({ type: 'DISMISS_PENDING_LOGIN' }).catch(() => {});
      removeCard();
    });
    actions.append(saveBtn, skipBtn);

    card.append(titleWrap, box, actions);
  }

  async function showAutofillPrompt(fields, entries) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'autofill';
    activePassInput = fields.passInput;
    let idx = 0;

    const card = createCardShell(msg, 'Login', () => {
      if (activePassInput) dismissedAutofillInputs.add(activePassInput);
      removeCard();
    });

    const metaRow = document.createElement('div');
    metaRow.className = 'meta-row';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const titleEl = document.createElement('div');
    titleEl.className = 'title';
    const userEl = document.createElement('div');
    userEl.className = 'sub';
    meta.append(titleEl, userEl);

    const switcher = document.createElement('div');
    switcher.className = 'switcher';
    const prevBtn = document.createElement('button');
    prevBtn.type = 'button';
    prevBtn.className = 'sw-btn';
    prevBtn.textContent = '‹';
    prevBtn.title = msg('Previous account');
    const swCount = document.createElement('span');
    swCount.className = 'sw-count';
    const nextBtn = document.createElement('button');
    nextBtn.type = 'button';
    nextBtn.className = 'sw-btn';
    nextBtn.textContent = '›';
    nextBtn.title = msg('Next account');
    switcher.append(prevBtn, swCount, nextBtn);
    metaRow.append(meta, switcher);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'btn btn-primary';
    fillBtn.textContent = msg('Fill login');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost';
    closeBtn.textContent = msg('Dismiss');
    closeBtn.addEventListener('click', () => {
      if (activePassInput) dismissedAutofillInputs.add(activePassInput);
      removeCard();
    });
    actions.append(fillBtn, closeBtn);

    card.append(metaRow, actions);

    const render = () => {
      const cur = entries[idx] || entries[0];
      if (!cur) return;
      titleEl.textContent = cur.title || window.location.hostname;
      userEl.textContent = cur.username || msg('Saved account');
      switcher.classList.toggle('hidden', entries.length <= 1);
      swCount.textContent = `${idx + 1}/${entries.length}`;
    };
    render();

    prevBtn.addEventListener('click', () => {
      idx = (idx - 1 + entries.length) % entries.length;
      render();
    });
    nextBtn.addEventListener('click', () => {
      idx = (idx + 1) % entries.length;
      render();
    });

    fillBtn.addEventListener('click', async () => {
      const cur = entries[idx];
      if (!cur) return;
      fillBtn.disabled = true;
      try {
        const res = await sendMsg({ type: 'GET_LOGIN_SECRET_FOR_TAB', id: cur.id });
        if (res && res.ok) {
          const latestFields = findLoginFields() || fields;
          if (latestFields.userInput && res.username) {
            latestFields.userInput.focus();
            setNativeValue(latestFields.userInput, res.username);
          }
          if (latestFields.passInput && res.password) {
            latestFields.passInput.focus();
            setNativeValue(latestFields.passInput, res.password);
          }
          // Remember we just autofilled this credential so submitting it won't re-prompt Save
          lastAutofilledSignature = `${res.username || ''}|${res.password || ''}`;
          fillBtn.textContent = msg('✓ Filled');
          setTimeout(() => {
            if (activePassInput) dismissedAutofillInputs.add(activePassInput);
            removeCard();
          }, 700);
          return;
        }
      } catch {
        // Ignore
      }
      fillBtn.disabled = false;
    });
  }

  async function showSignupPrompt(fields) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'signup';
    activeSignupInput = fields.passInput;
    const card = createCardShell(msg, 'Sign up', () => {
      if (activeSignupInput) dismissedSignupInputs.add(activeSignupInput);
      removeCard();
    });

    const titleWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'title';
    title.textContent = msg('Create a strong password?');
    const sub = document.createElement('div');
    sub.className = 'sub';
    sub.textContent = window.location.hostname || '';
    titleWrap.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const generateBtn = document.createElement('button');
    generateBtn.type = 'button';
    generateBtn.className = 'btn btn-primary';
    generateBtn.textContent = msg('Suggest strong password');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost';
    closeBtn.textContent = msg('Dismiss');
    closeBtn.addEventListener('click', () => {
      if (activeSignupInput) dismissedSignupInputs.add(activeSignupInput);
      removeCard();
    });
    actions.append(generateBtn, closeBtn);

    generateBtn.addEventListener('click', () => {
      let password;
      try {
        password = generateStrongPassword(STRONG_PASSWORD_LENGTH);
      } catch {
        return;
      }
      const latest = findLoginFields();
      const target = latest && latest.isSignupForm ? latest : fields;
      if (target.passInput) {
        target.passInput.focus();
        setNativeValue(target.passInput, password);
      }
      if (target.confirmInput) {
        target.confirmInput.focus();
        setNativeValue(target.confirmInput, password);
      }
      lastTypedPassword = password;
      if (target.userInput?.value) lastTypedUsername = String(target.userInput.value).trim();
      generateBtn.textContent = msg('✓ Filled');
      generateBtn.disabled = true;
      if (activeSignupInput) dismissedSignupInputs.add(activeSignupInput);
      setTimeout(removeCard, 700);
    });

    card.append(titleWrap, actions);
  }

  function attachSwitcher(card, entries, labelOf, msg) {
    const metaRow = document.createElement('div');
    metaRow.className = 'meta-row';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const titleEl = document.createElement('div');
    titleEl.className = 'title';
    const subEl = document.createElement('div');
    subEl.className = 'sub';
    meta.append(titleEl, subEl);

    const switcher = document.createElement('div');
    switcher.className = 'switcher';
    const prevBtn = document.createElement('button');
    prevBtn.type = 'button';
    prevBtn.className = 'sw-btn';
    prevBtn.textContent = '‹';
    prevBtn.title = msg('Previous');
    const swCount = document.createElement('span');
    swCount.className = 'sw-count';
    const nextBtn = document.createElement('button');
    nextBtn.type = 'button';
    nextBtn.className = 'sw-btn';
    nextBtn.textContent = '›';
    nextBtn.title = msg('Next');
    switcher.append(prevBtn, swCount, nextBtn);
    metaRow.append(meta, switcher);
    card.append(metaRow);

    let idx = 0;
    const render = () => {
      const cur = entries[idx] || entries[0];
      if (!cur) return;
      const { title, subtitle } = labelOf(cur);
      titleEl.textContent = title;
      subEl.textContent = subtitle;
      switcher.classList.toggle('hidden', entries.length <= 1);
      swCount.textContent = `${idx + 1}/${entries.length}`;
    };
    prevBtn.addEventListener('click', () => {
      idx = (idx - 1 + entries.length) % entries.length;
      render();
    });
    nextBtn.addEventListener('click', () => {
      idx = (idx + 1) % entries.length;
      render();
    });
    render();
    return { current: () => entries[idx] };
  }

  async function showCardPrompt(cardFields, entries) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'card';
    activeCardInput = cardFields.focus;
    activeCardElements = cardFields;
    const dismiss = () => {
      if (activeCardInput) dismissedCardInputs.add(activeCardInput);
      removeCard();
    };
    const card = createCardShell(msg, 'Card', dismiss);
    const switcher = attachSwitcher(card, entries, (entry) => ({
      title: entry.title || 'Card',
      subtitle: [entry.holder, `•••• ${entry.last4 || '••••'}`, entry.expiry].filter(Boolean).join(' · '),
    }), msg);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'btn btn-primary';
    fillBtn.textContent = msg('Fill card');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost';
    closeBtn.textContent = msg('Dismiss');
    closeBtn.addEventListener('click', dismiss);
    actions.append(fillBtn, closeBtn);
    card.append(actions);

    fillBtn.addEventListener('click', async () => {
      const cur = switcher.current();
      if (!cur) return;
      fillBtn.disabled = true;
      try {
        const res = await sendMsg({ type: 'GET_CARD_SECRET_FOR_TAB', id: cur.id });
        if (res && res.ok) {
          const latest = collectCardableFields() || activeCardElements;
          if (latest) {
            const plan = planCardFill(latest.detected, res);
            const focusEl = latest.elements[latest.detected.number];
            if (focusEl) focusEl.focus();
            for (const [role, value] of Object.entries(plan)) {
              const el = latest.elements[latest.detected[role]];
              if (el) setNativeValue(el, value);
            }
          }
          fillBtn.textContent = msg('✓ Filled');
          if (activeCardInput) dismissedCardInputs.add(activeCardInput);
          setTimeout(removeCard, 700);
          return;
        }
      } catch {
        // Ignore and let the user retry.
      }
      fillBtn.disabled = false;
    });
  }

  async function showIdentityPrompt(identityFields, entries) {
    const msg = globalThis.__ffOverlayMessages ? await globalThis.__ffOverlayMessages(sendMsg) : (text) => text;
    currentMode = 'identity';
    activeIdentityInput = identityFields.focus;
    activeIdentityElements = identityFields;
    const dismiss = () => {
      if (activeIdentityInput) dismissedIdentityInputs.add(activeIdentityInput);
      removeCard();
    };
    const card = createCardShell(msg, 'Identity', dismiss);
    const switcher = attachSwitcher(card, entries, (entry) => ({
      title: entry.title || 'Identity',
      subtitle: entry.name || '',
    }), msg);

    const actions = document.createElement('div');
    actions.className = 'actions';
    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'btn btn-primary';
    fillBtn.textContent = msg('Fill identity');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost';
    closeBtn.textContent = msg('Dismiss');
    closeBtn.addEventListener('click', dismiss);
    actions.append(fillBtn, closeBtn);
    card.append(actions);

    fillBtn.addEventListener('click', async () => {
      const cur = switcher.current();
      if (!cur) return;
      fillBtn.disabled = true;
      try {
        const res = await sendMsg({ type: 'GET_IDENTITY_SECRET_FOR_TAB', id: cur.id });
        if (res && res.ok) {
          const latest = collectIdentityFields() || activeIdentityElements;
          if (latest) {
            const plan = planIdentityFill(latest.detected, res);
            const focusEl = latest.elements[latest.detected.addresses[0]?.index] || latest.elements[0];
            if (focusEl) focusEl.focus();
            for (const [index, value] of Object.entries(plan)) {
              const el = latest.elements[Number(index)];
              if (el) setNativeValue(el, value);
            }
          }
          fillBtn.textContent = msg('✓ Filled');
          if (activeIdentityInput) dismissedIdentityInputs.add(activeIdentityInput);
          setTimeout(removeCard, 700);
          return;
        }
      } catch {
        // Ignore and let the user retry.
      }
      fillBtn.disabled = false;
    });
  }

  // --- Capture credentials on submit / SPA login ---
  let lastTypedUsername = '';
  let lastTypedPassword = '';
  let lastAutofilledSignature = '';
  let lastStagedSignature = '';

  function captureCurrentFields() {
    const fields = findLoginFields();
    if (!fields) return null;
    const u = fields.userInput ? String(fields.userInput.value || '').trim() : lastTypedUsername;
    const p = String(fields.passInput.value || '');
    if (u) lastTypedUsername = u;
    if (p) lastTypedPassword = p;
    return { username: u, password: p };
  }

  async function stageCapturedLogin(username, password) {
    const u = String(username || '').trim();
    const p = String(password || '');
    if (!p || p.length < 1) return;
    const sig = `${u}|${p}`;
    if (sig === lastAutofilledSignature || sig === lastStagedSignature) return;
    lastStagedSignature = sig;

    try {
      const res = await sendMsg({
        type: 'STAGE_PENDING_LOGIN',
        username: u,
        password: p,
        title: document.title || window.location.hostname,
      });
      if (res && res.ok && res.pending) {
        await showSavePrompt(res.pending);
      }
    } catch {
      // Ignore if vault locked
    }
  }

  // Track user typing inside login inputs (critical for SPAs like Discord that unmount the form before navigation)
  document.addEventListener(
    'input',
    (e) => {
      const t = e.target;
      if (!t || t.tagName !== 'INPUT') return;
      const type = (t.type || 'text').toLowerCase();
      if (type === 'password') {
        lastTypedPassword = t.value || '';
        const fields = findLoginFields();
        if (fields?.userInput?.value) lastTypedUsername = fields.userInput.value.trim();
      } else if (['text', 'email', 'tel', ''].includes(type)) {
        const hint = inputHint(t);
        if (!SEARCH_RE.test(hint) && !OTP_RE.test(hint)) {
          const fields = findLoginFields();
          if (fields && fields.userInput === t) {
            lastTypedUsername = (t.value || '').trim();
          }
        }
      }
    },
    true
  );

  // 1. Standard form submit
  document.addEventListener(
    'submit',
    () => {
      const cap = captureCurrentFields();
      const u = cap?.username || lastTypedUsername;
      const p = cap?.password || lastTypedPassword;
      if (p) stageCapturedLogin(u, p);
    },
    true
  );

  // 2. Pressing Enter inside password field (SPA logins)
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key !== 'Enter') return;
      const t = e.target;
      if (t && t.tagName === 'INPUT' && (t.type || '').toLowerCase() === 'password') {
        const cap = captureCurrentFields();
        const u = cap?.username || lastTypedUsername;
        const p = cap?.password || lastTypedPassword;
        if (p) stageCapturedLogin(u, p);
      }
    },
    true
  );

  // 3. Clicking a login/submit button while a password was typed (React/Discord button click)
  document.addEventListener(
    'click',
    (e) => {
      const btn = e.target?.closest?.('button, input[type="submit"], [role="button"]');
      if (!btn || (hostEl && hostEl.contains(btn))) return;
      const fields = findLoginFields();
      if (!fields) return;
      const p = String(fields.passInput.value || lastTypedPassword || '');
      if (!p) return;
      const btnText = `${btn.textContent || ''} ${btn.value || ''} ${btn.getAttribute('aria-label') || ''}`.toLowerCase();
      const submitLike =
        btn.type === 'submit' ||
        /\b(log\s*in|sign\s*in|sign\s*up|signup|register|create\s+(?:an?\s+)?account|join|continue|next|submit|enter|giriş|devam|kaydol|kayıt\s*ol|üye\s*ol|registrieren|inscrire|registrarse|зарегистрироваться)\b/i.test(btnText);
      // On signup forms only controls belonging to the same form (or the whole
      // document when no form/container exists) may stage credentials.
      const signupScoped =
        fields.form === document || Boolean(fields.form?.contains?.(btn));
      const isSubmitBtn = fields.isSignupForm
        ? signupScoped && submitLike
        : submitLike;
      if (isSubmitBtn) {
        const u = (fields.userInput?.value || lastTypedUsername || '').trim();
        stageCapturedLogin(u, p);
      }
    },
    true
  );

  let checkTimer = null;
  let checking = false;

  async function checkPageState() {
    if (checking) return;
    checking = true;
    try {
      // 1. Check if background has a pending Save/Update prompt from a just-submitted login
      if (currentMode !== 'save') {
        const pendRes = await sendMsg({ type: 'GET_PENDING_LOGIN_FOR_TAB' });
        if (pendRes && pendRes.ok && pendRes.pending) {
          await showSavePrompt(pendRes.pending);
          return;
        }
      }

      // If currently showing save prompt, keep it visible until user clicks Save/Not now
      if (currentMode === 'save') return;

      // 2. Signup forms get a local strong-password suggestion card (no background
      // secret or metadata request at all).
      const stale = (mode) => {
        if (currentMode && currentMode !== 'save' && currentMode !== mode) removeCard();
      };
      const fields = findLoginFields();
      if (fields) {
        if (fields.isSignupForm) {
          if (dismissedSignupInputs.has(fields.passInput)) {
            if (currentMode !== 'save') removeCard();
            return;
          }
          if (currentMode === 'signup' && activeSignupInput === fields.passInput) return;
          await showSignupPrompt(fields);
          return;
        }
        if (dismissedAutofillInputs.has(fields.passInput)) {
          if (currentMode !== 'save') removeCard();
          return;
        }
        if (currentMode === 'autofill' && activePassInput === fields.passInput) return;

        // 3. Standard login form: metadata only until the user clicks Fill.
        stale('autofill');
        const res = await sendMsg({ type: 'GET_MATCHING_LOGINS_FOR_TAB' });
        if (!res || !res.ok || !Array.isArray(res.entries) || res.entries.length === 0) {
          if (currentMode === 'autofill') removeCard();
          return;
        }
        await showAutofillPrompt(fields, res.entries);
        return;
      }

      // 4. Card payment forms: metadata only until the user clicks Fill.
      const cardFields = collectCardableFields();
      const identityFields = collectIdentityFields();
      // While an identity prompt is valid and displayed, never re-probe cards or
      // tear it down: checkout pages often have card + identity fields together.
      if (
        currentMode === 'identity' &&
        activeIdentityInput &&
        identityFields &&
        activeIdentityInput === identityFields.focus &&
        !dismissedIdentityInputs.has(identityFields.focus)
      ) {
        return;
      }
      if (cardFields) {
        if (dismissedCardInputs.has(cardFields.focus)) {
          if (currentMode === 'card') removeCard();
        } else {
          if (currentMode === 'card' && activeCardInput === cardFields.focus) return;
          if (currentMode !== 'identity') stale('card');
          const cardRes = await sendMsg({ type: 'GET_MATCHING_CARDS_FOR_TAB' });
          if (cardRes && cardRes.ok && Array.isArray(cardRes.entries) && cardRes.entries.length > 0) {
            // Bail if the page changed or another overlay took over while awaiting metadata.
            if (currentMode === 'save' || currentMode === 'autofill' || currentMode === 'signup') return;
            await showCardPrompt(cardFields, cardRes.entries);
            return;
          }
          if (currentMode === 'card') removeCard();
        }
      }

      // 5. Identity forms (address + contact/name, never on password forms).
      if (identityFields) {
        if (dismissedIdentityInputs.has(identityFields.focus)) {
          if (currentMode === 'identity') removeCard();
        } else {
          if (currentMode === 'identity' && activeIdentityInput === identityFields.focus) return;
          stale('identity');
          const idRes = await sendMsg({ type: 'GET_MATCHING_IDENTITIES_FOR_TAB' });
          if (idRes && idRes.ok && Array.isArray(idRes.entries) && idRes.entries.length > 0) {
            if (currentMode === 'save' || currentMode === 'autofill' || currentMode === 'signup' || currentMode === 'card') return;
            await showIdentityPrompt(identityFields, idRes.entries);
            return;
          }
          if (currentMode === 'identity') removeCard();
        }
      }

      if (currentMode && currentMode !== 'save') removeCard();
    } catch {
      if (currentMode && currentMode !== 'save') removeCard();
    } finally {
      checking = false;
    }
  }

  function scheduleCheck(delay = 220) {
    if (checkTimer) clearTimeout(checkTimer);
    checkTimer = setTimeout(checkPageState, delay);
  }

  window.__ffLoginWatcherRecheck = () => scheduleCheck(100);

  const observer = new MutationObserver(() => scheduleCheck(260));
  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['style', 'class', 'hidden'],
    });
  }
  window.addEventListener('pagehide', () => {
    observer.disconnect();
  });

  scheduleCheck(120);
})();
