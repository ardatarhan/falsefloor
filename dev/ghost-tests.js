import {openPrivateTab, closePrivateTab, isGhostTab} from '/extension/src/ghost.js';
const results = [];
async function test(name, fn) {
  try { if (!await fn()) throw Error('unexpected outcome'); results.push(`PASS ${name}`); }
  catch (e) { results.push(`FAIL ${name}: ${e.message}`); }
}
const regular = {id: 1, incognito: false, url:'https://example.org/'};
const tabs = new Map([[1, regular]]);
const api = {
  windows: {create: async ({incognito, url}) => {
    const tab = {id: tabs.size + 1, incognito, url};
    tabs.set(tab.id, tab);
    return {incognito, tabs:[tab]};
  }},
  tabs: {get: async id => tabs.get(id), remove: async id => tabs.delete(id)},
};
const entries = {};
await test('Private copy preserves normal tab', async () => {
  const id = await openPrivateTab(api, regular.url);
  entries[id] = {privateTab:true};
  return tabs.get(id).incognito && tabs.get(id).url === regular.url && tabs.get(1) === regular;
});
await test('Internal pages do not navigate in private context', async () => {
  const id = await openPrivateTab(api, 'about:config');
  return tabs.get(id).incognito && !tabs.get(id).url;
});
await test('Closing a Ghost tab spares other private and normal tabs', async () => {
  await closePrivateTab(api, entries, 2);
  return tabs.has(1) && tabs.has(3) && !tabs.has(2);
});
await test('Old registrations are not private tabs', () => !isGhostTab({1:{hosts:['example.org']}}, 1));
await test('Reused regular tab id cannot be closed', async () => {
  try { await closePrivateTab(api, {1:{privateTab:true}}, 1); } catch { return tabs.has(1); }
  return false;
});
await test('Denied permission never falls back to regular mode', async () => {
  api.extension = {isAllowedIncognitoAccess:async()=>false};
  try { await openPrivateTab(api, regular.url); } catch { return tabs.size === 2; }
  return false;
});
const passed = results.filter(r => r.startsWith('PASS')).length;
const summary = [`${passed}/${results.length} PASSED`, ...results].join('\n');
document.getElementById('out').textContent = summary;
await fetch('/dev/results?name=ghost', {method:'POST', body:summary});
