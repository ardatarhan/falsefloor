// Design preview harness ONLY (never shipped in extension builds).
// Fakes the WebExtension API so popup.html can be rendered & screenshotted in a normal page.
(function () {
  const params = new URLSearchParams(location.search);
  let state = params.get('state') || 'vault';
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
    passkeys: empty
      ? []
      : [{
          id: 'pk1', title: 'GitHub', rpId: 'github.com', userName: 'alice@example.com',
          algorithm: 'ES256', credentialId: 'previewCredentialId0123456789abcdef',
          publicKeyPem: '-----BEGIN PUBLIC KEY-----\nPREVIEW\n-----END PUBLIC KEY-----',
          createdAt: now - 5 * day,
        }],
    notes: empty ? [] : [{ id: 'n1', title: 'Recovery codes', content: 'abcd-efgh-ijkl', updatedAt: now }],
    bookmarks: empty
      ? []
      : [{ id: 'b1', title: 'Status', url: 'https://status.example', folder: 'Private', createdAt: now }],
    cards: [],
    identities: [],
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

  // Preview regression checks: ?check=storage&usage=95&tab=settings
  if (params.get('check') === 'storage') {
    window.addEventListener('load', () => setTimeout(() => {
      const meter = document.getElementById('capacity-summary');
      console.assert(meter?.textContent.includes('95') && meter.dataset.level === 'critical', 'Critical capacity warning missing');
      document.getElementById('btn-backups')?.click();
      setTimeout(() => {
        const form = document.getElementById('modal-form');
        console.assert(form.elements.backup?.selectedOptions[0]?.disabled === false, 'No recoverable copy selected');
        console.assert(form.elements.password?.type === 'password' && !form.checkValidity(), 'Restore must require a masked password');
      }, 100);
    }, 1000));
  }

  const mib = 1024 * 1024;
  let size = 2 * mib;
  let purgeOnPanic = true;
  const managedBackups = !params.has('legacy');
  const revision = '0'.repeat(64);
  const items = [];
  function snapshot(kind) {
    items.unshift({ id: String(items.length), kind, createdAt: Date.now(), size, valid: true, revision });
  }
  snapshot('daily');

  function respond(msg) {
    switch (msg.type) {
      case 'GET_STATUS':
        return {
          ok: true,
          initialized: state !== 'setup',
          unlocked: state === 'vault',
          storage: { mode: 'native', vaultPath: '~/.nullvault/vault.bin', platform: 'Darwin', exists: state !== 'setup', revision: state === 'setup' ? null : revision, size, managedBackups },
          biometrics: { available: true, enrolled: true, label: 'Touch ID' },
          deviceBind: { available: true, enabled: params.get('bound') === '1' },
          liveStats: { browserCookies: 374, browserHistory: 274 },
          data: state === 'vault' ? data : null,
        };
      case 'UNLOCK':
        if (msg.password !== 'wrong') state = 'vault';
        if (msg.password === 'wrong') return { ok: false, error: 'Incorrect password. Try again.' };
        return { ok: true, data, restoredCookies: 0, restoredHistory: 0 };
      case 'LOCK':
        state = 'lock';
        return { ok: true };
      case 'GET_CAPACITY': {
        const limit = size / 2 - 68;
        const bytes = value => new TextEncoder().encode(JSON.stringify(value)).length;
        const used = Math.ceil(Number(params.get('usage')) * (mib - 68) / 100) || bytes(data);
        const groups = ['cookies', 'history', 'passwords'].map(field => ({ field, bytes: bytes(data[field]) }));
        groups.push({ field: 'other', bytes: used - groups.reduce((sum, group) => sum + group.bytes, 0) });
        return { ok: true, limit, used, groups, size, managedBackups, maxContainerSize:64*mib, canGrow:managedBackups && size < 64*mib };
      }
      case 'GET_BACKUPS':
        return { ok: true, items, purgeOnPanic, warning: params.get('warning') };
      case 'SET_BACKUP_POLICY':
        purgeOnPanic = msg.purgeOnPanic;
        return { ok: true };
      case 'CREATE_BACKUP':
        snapshot('manual');
        return { ok: true };
      case 'GROW_VAULT':
        if (!msg.confirm || !msg.realPassword || !msg.decoyPassword || [msg.realPassword, msg.decoyPassword].includes('wrong')) return { ok: false, error: 'Check both passwords.' };
        snapshot('safety');
        size = msg.size;
        return { ok: true };
      case 'RESTORE_BACKUP': {
        const item = items.find(entry => entry.id === msg.id);
        if (!item || !msg.confirm || msg.mode !== 'native' || msg.expectedRevision !== revision || !msg.password || msg.password === 'wrong') return { ok: false, error: 'Could not restore backup.' };
        snapshot('safety');
        size = item.size;
        state = 'lock';
        return { ok: true };
      }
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
      case 'SHARE_ITEM': {
        if (!msg.field || !msg.id || String(msg.password || '').trim().length < 4) {
          return { ok: false, error: 'Share password must be at least 4 characters.' };
        }
        const b64 = (len, fill) => btoa(String.fromCharCode(...Array.from({ length: len }, () => fill)));
        return {
          ok: true,
          envelope: {
            format: 'falsefloor.share', version: 1, kdf: 'argon2id',
            salt: b64(32, 0x11), iv: b64(12, 0x22), ciphertext: b64(48, 0x33),
          },
        };
      }
      case 'IMPORT_SHARE_ITEM': {
        if (!msg.text || String(msg.password || '').trim().length < 4) {
          return { ok: false, error: 'Wrong password or corrupted share data.' };
        }
        return { ok: true, field: 'notes', title: 'Imported item' };
      }
      case 'EXPORT_PLAIN': {
        if (!msg.password || msg.password === 'wrong') return { ok: false, error: 'Incorrect master password.' };
        const format = msg.format === 'csv' ? 'csv' : 'json';
        const files = format === 'csv'
          ? (msg.categories || []).map(category => ({ category, filename: `falsefloor-${category}-preview.csv`, mime: 'text/csv;charset=utf-8', content: 'title\r\n' }))
          : [{ category: 'all', filename: 'falsefloor-export-preview.json', mime: 'application/json', content: '{}\n' }];
        return { ok: true, files, skipped: 0 };
      }
      case 'CLIPBOARD_ARM':
        return { ok: true, native: false };
      case 'SEARCH_VAULT': {
        const q = String(msg.query || '').toLowerCase();
        const entries = [];
        for (const password of data.passwords || []) {
          if (!q || `${password.title} ${password.username}`.toLowerCase().includes(q)) {
            entries.push({ field: 'passwords', id: password.id, title: password.title, subtitle: password.username, detail: 'Password' });
          }
        }
        return { ok: true, entries, clipboardClearSeconds: 20 };
      }
      case 'SIDEBAR_COPY_ITEM':
        return { ok: true, value: 'alice@example.com', label: 'Username' };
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
    windows: { create: async () => {}, getCurrent: async () => ({ id: 1 }) },
    scripting: { executeScript: async () => [] },
    permissions: { contains: async () => true, request: async () => true },
    storage: { local: {
      get: async () => ({uiLanguage:localStorage.getItem('previewLanguage')}),
      set: async ({uiLanguage}) => { if (uiLanguage) localStorage.setItem('previewLanguage', uiLanguage); },
      remove: async () => {},
    } },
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
