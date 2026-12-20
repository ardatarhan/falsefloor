// In-browser test-suite for TOTP host matching & automatic 2FA prompt overlay (dev only).
import { generateTotp, totpMatchesHost } from '/extension/src/totp.js';

const results = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });

async function step(name, fn) {
  try {
    await fn();
  } catch (e) {
    results.push({ name: `${name} (exception)`, ok: false, detail: `${e?.name}: ${e?.message}` });
  }
}

await step('Host matching (positive & negative)', async () => {
  check('Discord -> discord.com', totpMatchesHost({ issuer: 'Discord' }, 'discord.com'));
  check('Discord -> ptb.discord.com', totpMatchesHost({ issuer: 'Discord' }, 'ptb.discord.com'));
  check('Discord Auth -> discord.com', totpMatchesHost({ issuer: 'Discord Auth' }, 'discord.com'));
  check('GitHub -> github.com', totpMatchesHost({ issuer: 'GitHub' }, 'github.com'));
  check('Amazon Web Services -> signin.aws.amazon.com', totpMatchesHost({ issuer: 'Amazon Web Services' }, 'signin.aws.amazon.com'));
  check('Microsoft -> login.microsoftonline.com', totpMatchesHost({ issuer: 'Microsoft' }, 'login.microsoftonline.com'));
  check('Proton -> account.proton.me', totpMatchesHost({ issuer: 'Proton' }, 'account.proton.me'));
  check('Domain issuer account.proton.me -> mail.proton.me', totpMatchesHost({ issuer: 'account.proton.me' }, 'mail.proton.me'));
  check('X (Twitter) -> x.com', totpMatchesHost({ issuer: 'X (Twitter)' }, 'x.com'));
  check('X -> twitter.com', totpMatchesHost({ issuer: 'X' }, 'twitter.com'));
  check('Steam -> steamcommunity.com', totpMatchesHost({ issuer: 'Steam' }, 'steamcommunity.com'));
  check('OpenAI -> chatgpt.com', totpMatchesHost({ issuer: 'OpenAI' }, 'chatgpt.com'));
  check('Epic Games -> epicgames.com', totpMatchesHost({ issuer: 'Epic Games' }, 'epicgames.com'));
  check('Cloudflare -> dash.cloudflare.com', totpMatchesHost({ issuer: 'Cloudflare' }, 'dash.cloudflare.com'));

  // Negative checks (no spoofing or false positives)
  check('Discord does NOT match evil-discord.com', !totpMatchesHost({ issuer: 'Discord' }, 'evil-discord.com'));
  check('Discord does NOT match github.com', !totpMatchesHost({ issuer: 'Discord' }, 'github.com'));
  check('X does NOT match example.com', !totpMatchesHost({ issuer: 'X' }, 'example.com'));
  check('Short "a" does NOT match amazon.com', !totpMatchesHost({ issuer: 'a' }, 'amazon.com'));
  check('Google does NOT match evil-google.com', !totpMatchesHost({ issuer: 'Google' }, 'evil-google.com'));
});

await step('Live overlay auto-detection (Discord modal + negative inputs + 6-box OTP)', async () => {
  const sampleItem = {
    id: 'totp-discord-1',
    issuer: 'Discord',
    account: 'alice@example.com',
    secret: 'JBSWY3DPEHPK3PXP',
    digits: 6,
    period: 30,
    algorithm: 'SHA-1',
  };

  let matchingCalls = 0;
  window.chrome = {
    runtime: {
      id: 'test-ext',
      lastError: undefined,
      sendMessage(msg, cb) {
        (async () => {
          if (msg.type === 'GET_MATCHING_TOTP_FOR_TAB') {
            matchingCalls++;
            const totp = await generateTotp(sampleItem);
            cb({
              ok: true,
              entries: [{ id: sampleItem.id, issuer: sampleItem.issuer, account: sampleItem.account, totp }],
            });
          } else if (msg.type === 'GET_TOTP_CODE') {
            const totp = await generateTotp(sampleItem);
            cb({ ok: true, totp });
          } else {
            cb({ ok: false });
          }
        })();
      },
    },
  };

  const stage = document.getElementById('stage');

  // 1. Non-OTP inputs must NOT trigger overlay
  const fakeForm = document.createElement('form');
  const searchInp = document.createElement('input');
  searchInp.type = 'text';
  searchInp.placeholder = 'Search messages';
  const cvcInp = document.createElement('input');
  cvcInp.type = 'text';
  cvcInp.name = 'cvc';
  cvcInp.placeholder = 'Security CVC';
  const pwInp = document.createElement('input');
  pwInp.type = 'password';
  pwInp.placeholder = 'Password';
  fakeForm.append(searchInp, cvcInp, pwInp);
  stage.appendChild(fakeForm);

  await new Promise((resolve, reject) => {
    const sc = document.createElement('script');
    sc.src = '/extension/src/totp-autofill-overlay.js';
    sc.onload = resolve;
    sc.onerror = reject;
    document.head.appendChild(sc);
  });

  await new Promise((r) => setTimeout(r, 380));
  check('Normal search/CVC/password inputs do NOT trigger overlay', !document.getElementById('falsefloor-totp-prompt-host'));

  // 2. Dynamically open a Discord-like MFA modal (matching screenshot!)
  stage.textContent = '';
  const dialog = document.createElement('div');
  dialog.setAttribute('role', 'dialog');
  const h2 = document.createElement('h2');
  h2.textContent = 'Multi-Factor Authentication';
  const lbl = document.createElement('label');
  lbl.textContent = 'Enter Discord Auth Code';
  const otpInput = document.createElement('input');
  otpInput.type = 'text';
  otpInput.placeholder = '6-digit authentication code';
  dialog.append(h2, lbl, otpInput);
  stage.appendChild(dialog);

  await new Promise((r) => setTimeout(r, 450));
  const hostAfterDiscord = document.getElementById('falsefloor-totp-prompt-host');
  check('Discord MFA modal automatically triggers top-right Falsefloor card', Boolean(hostAfterDiscord), `calls=${matchingCalls}`);
  check('Overlay uses closed Shadow DOM (page JS cannot read shadowRoot)', hostAfterDiscord && hostAfterDiscord.shadowRoot === null);

  // 3. Removing modal automatically dismisses card
  stage.textContent = '';
  await new Promise((r) => setTimeout(r, 450));
  check('Closing MFA modal automatically dismisses card', !document.getElementById('falsefloor-totp-prompt-host'));

  // 4. Split 6-box OTP modal triggers card too
  const splitModal = document.createElement('div');
  splitModal.setAttribute('role', 'dialog');
  const sh = document.createElement('h2');
  sh.textContent = 'Enter verification code';
  const row = document.createElement('div');
  for (let i = 0; i < 6; i++) {
    const b = document.createElement('input');
    b.type = 'text';
    b.maxLength = 1;
    b.inputMode = 'numeric';
    b.style.width = '40px';
    b.style.height = '44px';
    row.appendChild(b);
  }
  splitModal.append(sh, row);
  stage.appendChild(splitModal);

  await new Promise((r) => setTimeout(r, 450));
  check('Split 6-box OTP form automatically triggers card', Boolean(document.getElementById('falsefloor-totp-prompt-host')));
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
fetch('/dev/results?name=totp', { method: 'POST', body: out.innerText }).catch(() => {});
