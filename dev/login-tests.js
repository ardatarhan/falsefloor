// In-browser test suite for automatic login autofill & Save/Update password prompts (dev only).

const results = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });

async function step(name, fn) {
  try {
    await fn();
  } catch (e) {
    results.push({ name: `${name} (exception)`, ok: false, detail: `${e?.name}: ${e?.message}` });
  }
}

const HOST_ID = 'falsefloor-login-prompt-host';

let matchingCalls = 0;
let secretCalls = 0;
let cardMetaCalls = 0;
let cardSecretCalls = 0;
let identityMetaCalls = 0;
let identitySecretCalls = 0;
let stagedPayload = null;
let pendingState = null;
let savedEntries = [
  { id: 'login-1', title: 'Discord', username: 'alice@example.com', url: 'https://discord.com/login' },
];

await step('Autofill detection, negative forms, SPA save prompt, and post-redirect update prompt', async () => {

  window.chrome = {
    runtime: {
      id: 'test-ext',
      lastError: undefined,
      sendMessage(msg, cb) {
        if (msg.type === 'GET_PENDING_LOGIN_FOR_TAB') {
          cb({ ok: true, pending: pendingState });
        } else if (msg.type === 'GET_MATCHING_LOGINS_FOR_TAB') {
          matchingCalls++;
          cb({ ok: true, entries: savedEntries });
        } else if (msg.type === 'GET_LOGIN_SECRET_FOR_TAB') {
          secretCalls++;
          cb({ ok: true, username: 'alice@example.com', password: 'super-secret-password' });
        } else if (msg.type === 'GET_MATCHING_CARDS_FOR_TAB') {
          cardMetaCalls++;
          cb({ ok: true, entries: [{ id: 'card-1', title: 'Visa', holder: 'Alice Example', last4: '1234', expiry: '12/30' }] });
        } else if (msg.type === 'GET_CARD_SECRET_FOR_TAB') {
          cardSecretCalls++;
          cb({ ok: false, error: 'Secret fetched too early.' });
        } else if (msg.type === 'GET_MATCHING_IDENTITIES_FOR_TAB') {
          identityMetaCalls++;
          cb({ ok: true, entries: [{ id: 'identity-1', title: 'Home', name: 'Alice Example' }] });
        } else if (msg.type === 'GET_IDENTITY_SECRET_FOR_TAB') {
          identitySecretCalls++;
          cb({ ok: false, error: 'Secret fetched too early.' });
        } else if (msg.type === 'STAGE_PENDING_LOGIN') {
          stagedPayload = { username: msg.username, password: msg.password, title: msg.title };
          pendingState = {
            mode: 'save',
            host: 'discord.com',
            url: 'https://discord.com/login',
            title: msg.title || 'Discord',
            username: msg.username,
            passwordLen: msg.password.length,
          };
          cb({ ok: true, pending: pendingState });
        } else if (msg.type === 'DISMISS_PENDING_LOGIN') {
          pendingState = null;
          cb({ ok: true });
        } else {
          cb({ ok: false });
        }
      },
    },
  };

  const stage = document.getElementById('stage');

  // 1. Negative check: search bar alone must NOT trigger overlay
  const searchForm = document.createElement('form');
  const searchInput = document.createElement('input');
  searchInput.type = 'text';
  searchInput.placeholder = 'Search docs';
  searchForm.appendChild(searchInput);
  stage.appendChild(searchForm);

  await new Promise((resolve, reject) => {
    const sc = document.createElement('script');
    sc.src = '/extension/src/login-autofill-overlay.js';
    sc.onload = resolve;
    sc.onerror = reject;
    document.head.appendChild(sc);
  });

  await new Promise((r) => setTimeout(r, 380));
  check('Search bar alone does NOT trigger login overlay', !document.getElementById(HOST_ID));

  // 2. Signup form gets a local strong-password suggestion card, never login autofill.
  stage.textContent = '';
  const matchingBeforeSignup = matchingCalls;
  const signupForm = document.createElement('form');
  const suEmail = document.createElement('input');
  suEmail.type = 'email';
  const suPw1 = document.createElement('input');
  suPw1.type = 'password';
  suPw1.autocomplete = 'new-password';
  const suPw2 = document.createElement('input');
  suPw2.type = 'password';
  suPw2.autocomplete = 'new-password';
  signupForm.append(suEmail, suPw1, suPw2);
  stage.appendChild(signupForm);

  await new Promise((r) => setTimeout(r, 420));
  const signupHost = document.getElementById(HOST_ID);
  check(
    'Signup form shows local strong-password suggestion card in closed Shadow DOM',
    Boolean(signupHost) && signupHost.shadowRoot === null,
    `host=${Boolean(signupHost)}`
  );
  check(
    'Signup suggestion does not request saved logins or password secrets',
    matchingCalls === matchingBeforeSignup && secretCalls === 0,
    `matchingCalls=${matchingCalls} (before ${matchingBeforeSignup}), secretCalls=${secretCalls}`
  );

  // 3. Positive check: standard login form triggers autofill card without fetching secret
  stage.textContent = '';
  const loginForm = document.createElement('form');
  const emailInput = document.createElement('input');
  emailInput.type = 'email';
  emailInput.name = 'email';
  emailInput.placeholder = 'Email or Phone Number';
  const passInput = document.createElement('input');
  passInput.type = 'password';
  passInput.name = 'password';
  passInput.placeholder = 'Password';
  const loginBtn = document.createElement('button');
  loginBtn.type = 'button';
  loginBtn.textContent = 'Log In';
  loginForm.append(emailInput, passInput, loginBtn);
  stage.appendChild(loginForm);

  await new Promise((r) => setTimeout(r, 450));
  const autofillHost = document.getElementById(HOST_ID);
  check('Login form triggers floating autofill card', Boolean(autofillHost), `matchingCalls=${matchingCalls}`);
  check('Autofill card uses closed Shadow DOM (shadowRoot === null)', autofillHost && autofillHost.shadowRoot === null);
  check('Password secret is NEVER fetched before explicit Fill click', secretCalls === 0, `secretCalls=${secretCalls}`);

  // 4. Typing new credentials & clicking SPA "Log In" button triggers STAGE_PENDING_LOGIN + Save card
  emailInput.value = 'newuser@example.com';
  emailInput.dispatchEvent(new Event('input', { bubbles: true }));
  passInput.value = 'NewPass!2026#Strong';
  passInput.dispatchEvent(new Event('input', { bubbles: true }));
  loginBtn.click();

  await new Promise((r) => setTimeout(r, 250));
  check(
    'SPA "Log In" button click stages credentials via STAGE_PENDING_LOGIN',
    stagedPayload && stagedPayload.username === 'newuser@example.com' && stagedPayload.password === 'NewPass!2026#Strong',
    JSON.stringify(stagedPayload)
  );
  const saveHost = document.getElementById(HOST_ID);
  check('Save password card appears in closed Shadow DOM', Boolean(saveHost) && saveHost.shadowRoot === null);

  // 5. Removing the login form does NOT dismiss an active Save prompt (survives SPA route change!)
  stage.textContent = '';
  await new Promise((r) => setTimeout(r, 420));
  check('Save password card stays visible after SPA unmounts login form', Boolean(document.getElementById(HOST_ID)));

  // 6. Simulate full-page redirect onto a dashboard (no login form) with a pending "update" login
  document.getElementById(HOST_ID)?.remove();
  window.__ffLoginWatcherActive = false;
  pendingState = {
    mode: 'update',
    host: 'discord.com',
    url: 'https://discord.com/channels/@me',
    title: 'Discord',
    username: 'alice@example.com',
    passwordLen: 18,
  };
  savedEntries = [];

  await new Promise((resolve, reject) => {
    const sc = document.createElement('script');
    sc.src = '/extension/src/login-autofill-overlay.js?recheck=1';
    sc.onload = resolve;
    sc.onerror = reject;
    document.head.appendChild(sc);
  });

  await new Promise((r) => setTimeout(r, 380));
  const updateHost = document.getElementById(HOST_ID);
  check('Post-redirect dashboard automatically shows pending Update password card', Boolean(updateHost) && updateHost.shadowRoot === null);
});

await step('Card and identity prompts request metadata only and never fetch secrets before Fill click', async () => {
  const stage = document.getElementById('stage');
  savedEntries = [];
  pendingState = null;
  document.getElementById(HOST_ID)?.remove();
  window.__ffLoginWatcherActive = false;
  stage.textContent = '';

  const cardForm = document.createElement('form');
  const cardNumber = document.createElement('input');
  cardNumber.name = 'cardnumber';
  cardNumber.placeholder = 'Card number';
  cardNumber.autocomplete = 'cc-number';
  const cardExpiry = document.createElement('input');
  cardExpiry.name = 'expiry';
  cardExpiry.placeholder = 'MM/YY';
  cardExpiry.autocomplete = 'cc-exp';
  const cardCvc = document.createElement('input');
  cardCvc.name = 'cvc';
  cardCvc.placeholder = 'CVC';
  cardCvc.autocomplete = 'cc-csc';
  cardForm.append(cardNumber, cardExpiry, cardCvc);
  stage.appendChild(cardForm);

  await new Promise((resolve, reject) => {
    const sc = document.createElement('script');
    sc.src = '/extension/src/login-autofill-overlay.js?recheck=2';
    sc.onload = resolve;
    sc.onerror = reject;
    document.head.appendChild(sc);
  });

  await new Promise((r) => setTimeout(r, 420));
  const cardHost = document.getElementById(HOST_ID);
  check(
    'Card payment form triggers card autofill card from metadata',
    Boolean(cardHost) && cardMetaCalls > 0 && cardHost.shadowRoot === null,
    `host=${Boolean(cardHost)}, cardMetaCalls=${cardMetaCalls}`
  );
  check(
    'Card secret is NEVER fetched before explicit Fill click',
    cardSecretCalls === 0,
    `cardSecretCalls=${cardSecretCalls}`
  );

  // Replace with an identity/address form: card prompt must be replaced by identity prompt.
  stage.textContent = '';
  const identityForm = document.createElement('form');
  const fullName = document.createElement('input');
  fullName.name = 'fullname';
  fullName.placeholder = 'Full name';
  fullName.autocomplete = 'name';
  const email = document.createElement('input');
  email.type = 'email';
  email.name = 'email';
  email.placeholder = 'Email';
  email.autocomplete = 'email';
  const address = document.createElement('textarea');
  address.name = 'address';
  address.placeholder = 'Street address';
  address.autocomplete = 'street-address';
  identityForm.append(fullName, email, address);
  stage.appendChild(identityForm);

  await new Promise((r) => setTimeout(r, 420));
  const identityHost = document.getElementById(HOST_ID);
  check(
    'Address + contact form triggers identity autofill card from metadata',
    Boolean(identityHost) && identityMetaCalls > 0 && identityHost.shadowRoot === null,
    `host=${Boolean(identityHost)}, identityMetaCalls=${identityMetaCalls}`
  );
  check(
    'Identity secret is NEVER fetched before explicit Fill click',
    identitySecretCalls === 0,
    `identitySecretCalls=${identitySecretCalls}`
  );

  // Negative: a login form with a password field must not trigger identity/card prompts.
  stage.textContent = '';
  const loginForm = document.createElement('form');
  const loginEmail = document.createElement('input');
  loginEmail.type = 'email';
  loginEmail.placeholder = 'Email';
  const loginPassword = document.createElement('input');
  loginPassword.type = 'password';
  loginPassword.placeholder = 'Password';
  loginForm.append(loginEmail, loginPassword);
  stage.appendChild(loginForm);

  await new Promise((r) => setTimeout(r, 420));
  check(
    'Password login form does not trigger identity prompt',
    identityMetaCalls === 1 && cardMetaCalls === 1,
    `identityMetaCalls=${identityMetaCalls}, cardMetaCalls=${cardMetaCalls}`
  );
});


const out = document.getElementById('out');
const passed = results.filter((r) => r.ok).length;
const h = document.createElement('h1');
h.id = 'summary';
h.textContent = `${passed}/${results.length} PASSED`;
out.appendChild(h);
for (const r of results) {
  const d = document.createElement('div');
  d.className = r.ok ? 'pass' : 'fail';
  d.textContent = `${r.ok ? 'PASS' : 'FAIL'}  ${r.name}${r.ok ? '' : `  ->  ${r.detail}`}`;
  out.appendChild(d);
}
fetch('/dev/results?name=login', { method: 'POST', body: out.innerText }).catch(() => {});
