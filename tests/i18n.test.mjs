import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolveLanguage, initLanguage, locale, setLanguage, translator, translatorFor} from '../extension/src/i18n.js';
import {translateError} from '../extension/src/errors.js';
import messages, {overlayKeys} from '../extension/src/messages.js';

test('locale selection accepts supported browser regions and rejects invalid stored preferences', () => {
  assert.equal(resolveLanguage('auto', 'tr-TR'), 'tr');
  assert.equal(resolveLanguage('fr', 'ru-RU'), 'fr');
  assert.equal(resolveLanguage('invalid', 'DE-at'), 'de');
  assert.equal(resolveLanguage('auto', 'ja-JP'), 'en');
});

test('the preference persists before switching, and failed writes leave the UI unchanged', async () => {
  const state = {};
  const api = {i18n:{getUILanguage:()=> 'es-MX'}, storage:{local:{
    get: async () => state, set: async patch => Object.assign(state,patch),
  }}};
  await initLanguage(api);
  assert.equal(locale(),'es');
  const t = translator({'Open {item}':['Aç: {item}','{item} öffnen','Ouvrir {item}','Abrir {item}','Открыть {item}']});
  await setLanguage('tr', api);
  assert.equal(await initLanguage(api),'tr');
  assert.equal(t('Open {item}',{item:'$& {item} <img>'}),'Aç: $& {item} <img>');
  assert.equal(t('constructor'),'constructor');
  assert.notEqual(translateError('Incorrect password. Try again.'),'Incorrect password. Try again.');
  assert.equal(translateError('Daily backup failed: Vault is locked.'),'Günlük yedekleme başarısız: Kasa kilitli.');
  assert.equal(translateError('Daily backup failed: EIO 42'),'Günlük yedekleme başarısız: EIO 42');
  await setLanguage('auto',api);
  assert.equal(locale(),'es');
  api.storage.local.set = async () => { throw new Error('quota'); };
  await assert.rejects(setLanguage('de',api));
  assert.equal(locale(),'es');
});

test('injected prompts request translations on display and tolerate a disconnected extension', async () => {
  await import('../extension/src/overlay-messages.js');
  const get = globalThis.__ffOverlayMessages;
  const requests = [];
  const t = await get(async msg => {
    requests.push(msg);
    return {ok:true, messages:{Save:'Kaydet', Close:'Kapat'}};
  });
  assert.equal(requests[0].type, 'GET_OVERLAY_MESSAGES');
  assert.equal(t('Save'), 'Kaydet');
  assert.equal(t('Close'), 'Kapat');
  assert.equal(t('Unknown label'), 'Unknown label');
  assert.equal(t('Unknown label', 'fallback'), 'fallback');
  const rejected = await get(async () => ({ok:false}));
  assert.equal(rejected('Save'), 'Save');
  const offline = await get(async () => { throw new Error('disconnected'); });
  assert.equal(offline('Save'), 'Save');
});

test('the central catalog covers every overlay label and keeps placeholders in every locale', () => {
  const fields = text => [...text.matchAll(/\{(\w+)\}/g)].map(m=>m[1]).sort();
  for (const key of overlayKeys) assert.ok(Object.hasOwn(messages, key), `missing overlay message: ${key}`);
  for (const file of ['login-autofill-overlay.js','passkey-bridge.js','screen-qr-overlay.js','totp-autofill-overlay.js']) {
    const source = readFileSync(new URL(`../extension/src/${file}`, import.meta.url), 'utf8');
    for (const match of source.matchAll(/\bmsg\(\s*(['"])((?:\\.|(?!\1).)*)\1/g)) {
      assert.ok(Object.hasOwn(messages, match[2]), `${file} uses unknown translation key: ${match[2]}`);
    }
  }
  for (const [source, translations] of Object.entries(messages)) {
    assert.equal(translations.length, 5, source);
    for (const text of translations) {
      assert.ok(text.trim(), source);
      assert.deepEqual(fields(text), fields(source), `${source} → ${text}`);
    }
  }
  const t = translatorFor(messages, 'tr');
  assert.equal(t('Save'), 'Kaydet');
  const passkeyPrompt = messages['Choose a saved passkey for {rpId}'][0];
  assert.equal(t('Choose a saved passkey for {rpId}', {rpId:'github.com'}), passkeyPrompt.replace('{rpId}', 'github.com'));
});
