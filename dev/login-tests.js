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
let cardEntries = [{ id: 'card-1', title: 'Visa', holder: 'Alice Example', last4: '1234', expiry: '12/30' }];
let identityEntries = [{ id: 'identity-1', title: 'Home', name: 'Alice Example' }];
let cardOk = true;

// Capture closed shadow roots for test interaction without weakening production behavior.
const capturedShadowRoots = new WeakMap();
const originalAttachShadow = Element.prototype.attachShadow;
Element.prototype.attachShadow = function captureAttachShadow(init) {
  const root = originalAttachShadow.call(this, init);
  capturedShadowRoots.set(this, root);
  return root;
};

function resetMockState() {
  matchingCalls = 0;
  secretCalls = 0;
  cardMetaCalls = 0;
  cardSecretCalls = 0;
  identityMetaCalls = 0;
  identitySecretCalls = 0;
  stagedPayload = null;
  pendingState = null;
  savedEntries = [];
  cardEntries = [{ id: 'card-1', title: 'Visa', holder: 'Alice Example', last4: '1234', expiry: '12/30' }];
  identityEntries = [{ id: 'identity-1', title: 'Home', name: 'Alice Example' }];
  cardOk = true;
}

function makeChromeMock() {
  return {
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
          cb(cardOk ? { ok: true, entries: cardEntries } : { ok: false, entries: [] });
        } else if (msg.type === 'GET_CARD_SECRET_FOR_TAB') {
          cardSecretCalls++;
          cb({ ok: false, error: 'Secret fetched too early.' });
        } else if (msg.type === 'GET_MATCHING_IDENTITIES_FOR_TAB') {
          identityMetaCalls++;
          cb({ ok: true, entries: identityEntries });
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
}

async function createTestFrame(id) {
  const stage = document.getElementById('stage');
  stage.textContent = '';
  document.getElementById(HOST_ID)?.remove();
  const frame = document.createElement('iframe');
  frame.id = id;
  frame.style.width = '900px';
  frame.style.height = '600px';
  frame.srcdoc = '<!doctype html><html><head></head><body></body></html>';
  stage.appendChild(frame);
  await new Promise((resolve) => frame.addEventListener('load', resolve, { once: true }));
  const win = frame.contentWindow;
  const doc = frame.contentDocument;
  win.chrome = makeChromeMock();
  const origAttach = win.Element.prototype.attachShadow;
  win.Element.prototype.attachShadow = function captureFrameShadow(init) {
    const root = origAttach.call(this, init);
    capturedShadowRoots.set(this, root);
    return root;
  };
  return { frame, win, doc };
}

async function injectOverlayIntoFrame(frame, suffix) {
  const doc = frame.contentDocument;
  await new Promise((resolve, reject) => {
    const sc = doc.createElement('script');
    sc.src = `/extension/src/login-autofill-overlay.js?frame=${suffix}`;
    sc.onload = resolve;
    sc.onerror = reject;
    doc.head.appendChild(sc);
  });
}

function buttonByText(root, text) {
  if (!root) return null;
  return Array.from(root.querySelectorAll('button')).find((b) => (b.textContent || '').includes(text)) || null;
}

await step('Autofill detection, negative forms, SPA save prompt, and post-redirect update prompt', async () => {

  window.chrome = makeChromeMock();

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

await step('Checkout with card+identity fields and empty card metadata keeps one stable identity prompt', async () => {
  resetMockState();
  cardEntries = [];
  const { frame, doc } = await createTestFrame('frame-checkout');
  const form = doc.createElement('form');
  const fields = [
    ['cardNumber', 'Card number', 'cc-number', 'input'],
    ['cardExpiry', 'MM/YY', 'cc-exp', 'input'],
    ['cardCvc', 'CVC', 'cc-csc', 'input'],
    ['email', 'Email', 'email', 'input'],
    ['fullname', 'Full name', 'name', 'input'],
    ['address', 'Street address', 'street-address', 'textarea'],
  ];
  for (const [name, placeholder, autocomplete, tag] of fields) {
    const el = doc.createElement(tag);
    el.name = name;
    el.placeholder = placeholder;
    el.autocomplete = autocomplete;
    if (name === 'email') el.type = 'email';
    form.appendChild(el);
  }
  doc.body.appendChild(form);

  await injectOverlayIntoFrame(frame, 'checkout');
  await new Promise((r) => setTimeout(r, 500));

  const host = doc.getElementById(HOST_ID);
  const root = capturedShadowRoots.get(host);
  check(
    'Checkout with no saved cards still shows identity prompt',
    Boolean(host) && Boolean(buttonByText(root, 'Fill identity')),
    `host=${Boolean(host)}, cardMeta=${cardMetaCalls}, identityMeta=${identityMetaCalls}`
  );
  const cardProbesAfterShow = cardMetaCalls;
  const identityProbesAfterShow = identityMetaCalls;

  // Trigger multiple observer/recheck cycles while the identity prompt is visible.
  for (let i = 0; i < 3; i++) {
    const marker = doc.createElement('div');
    marker.textContent = `mutation-${i}`;
    doc.body.appendChild(marker);
  }
  if (typeof frame.contentWindow.__ffLoginWatcherRecheck === 'function') {
    frame.contentWindow.__ffLoginWatcherRecheck();
  }
  await new Promise((r) => setTimeout(r, 700));

  const hostAfter = doc.getElementById(HOST_ID);
  const rootAfter = capturedShadowRoots.get(hostAfter);
  check(
    'Identity prompt node stays mounted without flicker',
    hostAfter === host && Boolean(buttonByText(rootAfter, 'Fill identity')),
    `sameHost=${hostAfter === host}`
  );
  check(
    'Identity prompt does not re-fetch card or identity metadata on mutation cycles',
    cardMetaCalls === cardProbesAfterShow &&
      identityMetaCalls === identityProbesAfterShow &&
      cardMetaCalls === 1 &&
      identityMetaCalls === 1,
    `cardMeta=${cardMetaCalls}, identityMeta=${identityMetaCalls}`
  );
  check(
    'No secrets fetched while identity prompt stays open',
    cardSecretCalls === 0 && identitySecretCalls === 0,
    `cardSecret=${cardSecretCalls}, identitySecret=${identitySecretCalls}`
  );
  frame.remove();
});

await step('Change-password suggestion skips current-password and stages generated new password', async () => {
  resetMockState();
  const { frame, doc } = await createTestFrame('frame-change-password');
  const form = doc.createElement('form');
  const currentPw = doc.createElement('input');
  currentPw.type = 'password';
  currentPw.name = 'currentPassword';
  currentPw.autocomplete = 'current-password';
  currentPw.value = 'Existing!Pass1';
  const newPw = doc.createElement('input');
  newPw.type = 'password';
  newPw.name = 'newPassword';
  newPw.autocomplete = 'new-password';
  const confirmPw = doc.createElement('input');
  confirmPw.type = 'password';
  confirmPw.name = 'confirmPassword';
  const submitBtn = doc.createElement('button');
  submitBtn.type = 'button';
  submitBtn.textContent = 'Create account';
  form.append(currentPw, newPw, confirmPw, submitBtn);
  doc.body.appendChild(form);

  const events = { currentInput: 0, newInput: 0, newChange: 0, confirmInput: 0, confirmChange: 0 };
  currentPw.addEventListener('input', () => events.currentInput++);
  newPw.addEventListener('input', () => events.newInput++);
  newPw.addEventListener('change', () => events.newChange++);
  confirmPw.addEventListener('input', () => events.confirmInput++);
  confirmPw.addEventListener('change', () => events.confirmChange++);

  await injectOverlayIntoFrame(frame, 'change-password');
  await new Promise((r) => setTimeout(r, 500));
  const host = doc.getElementById(HOST_ID);
  const root = capturedShadowRoots.get(host);
  const suggestBtn = buttonByText(root, 'Suggest strong password');
  check('Change-password form shows signup suggestion card', Boolean(suggestBtn) && root.textContent.includes('Sign up'));
  if (suggestBtn) suggestBtn.click();
  await new Promise((r) => setTimeout(r, 80));

  const generated = newPw.value;
  check(
    'Change-password suggestion does not overwrite current-password',
    currentPw.value === 'Existing!Pass1' && events.currentInput === 0,
    `current=${currentPw.value}, inputEvents=${events.currentInput}`
  );
  check(
    'Change-password suggestion fills new-password and confirm with same 22-char password',
    generated.length === 22 &&
      generated === confirmPw.value &&
      /[A-Z]/.test(generated) &&
      /[a-z]/.test(generated) &&
      /[0-9]/.test(generated) &&
      /[^A-Za-z0-9]/.test(generated),
    `newLen=${generated.length}, confirmMatch=${generated === confirmPw.value}`
  );
  check(
    'Change-password fill fires input and change events on new/confirm only',
    events.newInput > 0 &&
      events.newChange > 0 &&
      events.confirmInput > 0 &&
      events.confirmChange > 0 &&
      events.currentInput === 0,
    JSON.stringify(events)
  );

  submitBtn.click();
  await new Promise((r) => setTimeout(r, 250));
  check(
    'Submitting change/signup form stages generated password for Save prompt',
    Boolean(stagedPayload) && stagedPayload.password === generated,
    JSON.stringify(stagedPayload && { passwordLen: stagedPayload.password.length })
  );
  const saveHost = doc.getElementById(HOST_ID);
  const saveRoot = capturedShadowRoots.get(saveHost);
  check(
    'Save prompt appears after signup suggestion submit',
    Boolean(saveHost) && Boolean(buttonByText(saveRoot, 'Save password'))
  );
  check(
    'Signup suggestion flow never fetches login or identity secrets',
    secretCalls === 0 && identitySecretCalls === 0 && matchingCalls === 0
  );
  frame.remove();
});

await step('Unrelated button outside signup form does not stage or show Save prompt', async () => {
  resetMockState();
  const { frame, doc } = await createTestFrame('frame-signup-outside');
  const form = doc.createElement('form');
  const email = doc.createElement('input');
  email.type = 'email';
  email.name = 'email';
  const newPw = doc.createElement('input');
  newPw.type = 'password';
  newPw.name = 'newPassword';
  newPw.autocomplete = 'new-password';
  const confirmPw = doc.createElement('input');
  confirmPw.type = 'password';
  confirmPw.name = 'confirmPassword';
  confirmPw.autocomplete = 'new-password';
  form.append(email, newPw, confirmPw);
  doc.body.appendChild(form);

  const outsideBtn = doc.createElement('button');
  outsideBtn.type = 'button';
  outsideBtn.textContent = 'Continue';
  doc.body.appendChild(outsideBtn);

  await injectOverlayIntoFrame(frame, 'signup-outside');
  await new Promise((r) => setTimeout(r, 500));
  newPw.value = 'Typed!Pass123';
  newPw.dispatchEvent(new frame.contentWindow.Event('input', { bubbles: true }));
  outsideBtn.click();
  await new Promise((r) => setTimeout(r, 250));

  check(
    'Clicking unrelated "Continue" button outside signup form does not stage credentials',
    stagedPayload === null && pendingState === null,
    JSON.stringify(stagedPayload)
  );
  const saveRoot = capturedShadowRoots.get(doc.getElementById(HOST_ID));
  check(
    'No Save prompt appears after outside button click',
    !saveRoot || !buttonByText(saveRoot, 'Save password')
  );
  frame.remove();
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
