// Design preview harness ONLY (never shipped in extension builds).
// Fakes the WebExtension API so popup.html can be rendered & screenshotted in a normal page.
(function () {
  const params = new URLSearchParams(location.search);
  const state = params.get('state') || 'vault';
  const empty = params.get('empty') === '1';
  const now = Date.now();
  const day = 86400000;

  const data = {
    version: 1,
    passwords: empty
      ? []
      : [
          { id: 'p1', title: 'GitHub', username: 'alice@example.com', password: 'x9!Lm2#qZp', url: 'https://github.com/login', notes: '', updatedAt: now },
          { id: 'p2', title: 'account.proton.me', username: 'alice.proton', password: 'x', url: 'https://account.proton.me', notes: '', updatedAt: now },
          { id: 'p3', title: 'accounts.spotify.com', username: 'music.demo@example.com', password: 'x', url: 'https://accounts.spotify.com', notes: '', updatedAt: now },
          { id: 'p4', title: '192.0.2.42', username: 'ops-admin', password: 'x', url: 'http://192.0.2.42', notes: '', updatedAt: now },
          { id: 'p5', title: 'Cloudflare', username: 'ops@example.com', password: 'x', url: 'https://dash.cloudflare.com', notes: '', updatedAt: now },
        ],
    totp: empty
      ? []
      : [
          { id: 't1', issuer: 'Discord', account: 'chat.demo@example.org', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30, algorithm: 'SHA-1' },
          { id: 't2', issuer: 'GitHub', account: 'alice', secret: 'GEZDGNBVGY3TQOJQ', digits: 6, period: 30, algorithm: 'SHA-1' },
        ],
    passkeys: [],
    notes: empty ? [] : [{ id: 'n1', title: 'Recovery codes', content: 'abcd-efgh-ijkl', updatedAt: now }],
    bookmarks: [],
    history: empty
      ? []
      : [
          { id: 'h1', title: 'Wikipedia', url: 'https://en.wikipedia.org', visitedAt: now - 3600000 },
          { id: 'h2', title: 'GitHub', url: 'https://github.com', visitedAt: now - 7200000 },
        ],
    cookies: empty ? [] : Array.from({ length: 41 }, (_, i) => ({ n: 'c' + i, v: 'v', d: i % 3 ? '.github.com' : '.discord.com', p: '/' })),
    favicons: {},
    settings: { settingsVersion: 3, autoLockMinutes: 30, lockOnSleepEnabled: true, clipboardClearSeconds: 20, maxFailedAttempts: 3, historyVaultEnabled: true, cookieVaultEnabled: true, panicWipeRealVault: true, panicWipeBrowserData: true },
  };

  function respond(msg) {
    switch (msg.type) {
      case 'GET_STATUS':
        return {
          ok: true,
          initialized: state !== 'setup',
          unlocked: state === 'vault',
          storage: { mode: 'native', vaultPath: '~/.nullvault/vault.bin', platform: 'Darwin', exists: state !== 'setup', revision: state === 'setup' ? null : '0'.repeat(64) },
          biometrics: { available: true, enrolled: true, label: 'Touch ID' },
          deviceBind: { available: true, enabled: params.get('bound') === '1' },
          liveStats: { browserCookies: 374, browserHistory: 274 },
          data: state === 'vault' ? data : null,
        };
      case 'UNLOCK':
        if (msg.password === 'wrong') return { ok: false, error: 'Incorrect password. Try again.' };
        return { ok: true, data, restoredCookies: 0, restoredHistory: 0 };
      case 'SAVE_DATA':
        if (JSON.stringify(data[msg.field]) !== JSON.stringify(msg.before)) {
          return { ok: false, error: 'Vault changed. Reload and try again.' };
        }
        data[msg.field] = msg.value;
        return { ok: true, data };
      case 'IMPORT_ITEMS': {
        const it = msg.items || {};
        return {
          ok: true,
          added: { passwords: (it.passwords || []).length, totp: (it.totp || []).length, notes: (it.notes || []).length },
          duplicates: 0,
        };
      }
      default:
        return { ok: true, data };
    }
  }

  window.chrome = {
    runtime: {
      id: 'preview',
      lastError: undefined,
      getURL: (p) => p,
      sendMessage(msg, cb) {
        setTimeout(() => cb && cb(respond(msg)), 0);
      },
    },
    tabs: {
      query: async () => [{ id: 1, windowId: 1, url: 'https://github.com/login', title: 'GitHub' }],
      create: async () => {},
    },
    windows: { create: async () => {} },
    scripting: { executeScript: async () => [] },
    permissions: { contains: async () => true, request: async () => true },
    storage: { local: { get: async () => ({}), set: async () => {}, remove: async () => {} } },
  };

  // Auto-navigation for screenshots: ?tab=settings&sub=totp&open=modal
  window.addEventListener('load', () => {
    if (params.get('measure') === '1') {
      setTimeout(() => {
        const out = [`viewport=${window.innerWidth}x${window.innerHeight}`, `docScrollW=${document.documentElement.scrollWidth}`];
        for (const el of document.querySelectorAll('body, #app, .imp-top, .imp-main, .imp-foot, .group, .drop-zone, .stat-grid, .row, .imp-top-text, h1')) {
          const r = el.getBoundingClientRect();
          out.push(`${el.tagName.toLowerCase()}.${(el.className || '').toString().split(' ')[0]}#${el.id} w=${Math.round(r.width)} sw=${el.scrollWidth} left=${Math.round(r.left)}`);
        }
        const pre = document.createElement('pre');
        pre.id = 'measure';
        pre.textContent = out.join('\n');
        document.documentElement.appendChild(pre);
      }, 1200);
    }
  });

  // Auto-navigation for screenshots: ?tab=settings&sub=totp&open=modal
  window.addEventListener('load', () => {
    setTimeout(() => {
      const tab = params.get('tab');
      const sub = params.get('sub');
      if (tab) document.querySelector(`[data-tab="${tab}"]`)?.click();
      if (sub) document.querySelector(`[data-sub="${sub}"]`)?.click();
      if (params.get('open') === 'password') document.getElementById('btn-add-password')?.click();
      if (params.get('open') === 'menu') document.querySelector('.row-more')?.click();
      if (params.get('open') === 'bind') document.getElementById('toggle-device-bind')?.click();

      // Import window: ?fixture=bitwarden_export.json&go=1
      const fixture = params.get('fixture');
      const input = document.getElementById('imp-file');
      if (fixture && input) {
        fetch(`/dev/fixtures/${fixture}`)
          .then((r) => r.text())
          .then((text) => {
            const dt = new DataTransfer();
            dt.items.add(new File([text], fixture, { type: 'application/json' }));
            input.files = dt.files;
            input.dispatchEvent(new Event('change', { bubbles: true }));
            if (params.get('go') === '1') {
              setTimeout(() => document.getElementById('imp-go')?.click(), 400);
            }
          });
      }
    }, 600);
  });
})();
