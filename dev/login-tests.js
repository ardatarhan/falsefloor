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

await step('Autofill detection, negative forms, SPA save prompt, and post-redirect update prompt', async () => {
  let matchingCalls = 0;
  let secretCalls = 0;
  let stagedPayload = null;
  let pendingState = null;
  let savedEntries = [
    { id: 'login-1', title: 'Discord', username: 'alice@example.com', url: 'https://discord.com/login' },
  ];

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

  // 2. Negative check: signup form (2 password fields) must NOT trigger autofill card
  stage.textContent = '';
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
  check('Signup form (2 password inputs) does NOT trigger autofill overlay', !document.getElementById(HOST_ID));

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
