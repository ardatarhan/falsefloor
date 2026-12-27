import test from 'node:test';
import assert from 'node:assert/strict';
import {resolveLanguage, initLanguage, locale, setLanguage, translator} from '../extension/src/i18n.js';
import {translateError} from '../extension/src/errors.js';
import popup from '../extension/src/popup-static-messages.js';
import vault from '../extension/src/vault-messages.js';
import settings from '../extension/src/settings-messages.js';
import tools from '../extension/src/tools-messages.js';
import account from '../extension/src/errors-account.js';
import storage from '../extension/src/errors-vault.js';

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

test('injected prompts read the current preference each time and tolerate a disconnected extension', async () => {
  await import('../extension/src/overlay-messages.js');
  const get = globalThis.__ffOverlayMessages;
  for (const [language, label] of Object.entries({tr:'Kaydet',de:'Speichern',fr:'Enregistrer',es:'Guardar',ru:'Сохранить',en:'Save'})) {
    const t = await get(async () => ({ok:true, language}));
    assert.equal(t('Save'), label);
  }
  const offline = await get(async () => { throw new Error('disconnected'); });
  assert.equal(offline('Save'), 'Save');
});

test('popup labels have one translation across static markup and dialogs', () => {
  const keys = [popup,vault,settings].flatMap(Object.keys);
  assert.equal(new Set(keys).size,keys.length);
});

test('all locales keep interpolation arguments for every message', () => {
  const fields = text => [...text.matchAll(/\{(\w+)\}/g)].map(m=>m[1]).sort();
  for (const messages of [popup,vault,settings,tools,account,storage]) {
    for (const [source, translations] of Object.entries(messages)) {
      assert.equal(translations.length,5,source);
      for (const text of translations) {
        assert.ok(text.trim(),source);
        assert.deepEqual(fields(text),fields(source),`${source} → ${text}`);
      }
    }
  }
});
