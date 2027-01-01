import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
// The same vendored UMD module exports via CommonJS in Node instead of a browser global.
import wasm from '../extension/src/vendor/hash-wasm-argon2.umd.min.js';
globalThis.hashwasm = wasm;
// Node has no browser database. This fixture represents an empty backup store on reset.
globalThis.indexedDB = {
  deleteDatabase() {
    const request = {};
    queueMicrotask(() => request.onsuccess());
    return request;
  },
};
const size = 2097152;
const hash = data => data && createHash('sha256').update(data).digest('hex');
const memory = () => {
  const values = {};
  return {
    values,
    get: async keys => structuredClone(Object.fromEntries([keys].flat().map(k => [k, values[k]]))),
    set: async update => Object.assign(values, structuredClone(update)),
    remove: async keys => [keys].flat().forEach(k => delete values[k]),
  };
};
let disk, protocol, fail, onMessage, onStartup, bookmark, staged, pendingKey;
let cookies = [], history = [], removed = [], tabs = [], scriptCalls = [], queryGate = null, onQueryGate = null;
const tabEvents = {updated:[], activated:[], removed:[]};
function native(request) {
  const {cmd, transactionId, expectedRevision, offset, length} = request;
  if (fail === 'offline') throw Error('No such native application');
  if (cmd === fail) return {ok:false, error:'I/O error'};
  const rev = protocol === 2 ? {revision: hash(disk)} : {};
  switch (cmd) {
    case 'read_chunk': return {ok:true, exists:!!disk, ...rev, offset, totalSize:size, data:disk?.subarray(offset, offset+length).toString('base64')};
    case 'ping': return {ok:true, exists:!!disk, ...rev, storageProtocol:protocol};
    case 'write_chunk': {
      if (protocol === 2) assert.match(transactionId,/^[a-f0-9]{32}$/);
      if (!offset) staged = {data:Buffer.alloc(size), transactionId};
      assert.equal(staged.transactionId, transactionId);
      Buffer.from(request.data,'base64').copy(staged.data,offset);
      return {ok:true};
    }
    case 'se_prepare': pendingKey=transactionId; return {ok:true,secret:Buffer.alloc(32,1).toString('base64')};
    case 'write_commit':
      if (protocol === 2 && expectedRevision !== hash(disk)) return {ok:false,error:'Conflict',...rev};
      if (request.deviceKeyAction==='commit' && (!pendingKey || pendingKey!==transactionId)) return {ok:false,error:'Wrong staged key'};
      assert.equal(staged.transactionId,transactionId);
      disk=staged.data; return {ok:true,revision:hash(disk)};
    case 'se_status': return {ok:true,enabled:false,available:true};
    case 'bio_status': return {ok:true,available:true,entryVerification:true};
    case 'bio_verify_entry': return {ok:true,verified:true};
    case 'browser_info': case 'arm_watchdog': return {ok:true,pid:125};
    default: return {ok:true};
  }
}
const accessLevels = [];
const sessionStorage = memory();
sessionStorage.setAccessLevel = async options => accessLevels.push(options?.accessLevel ?? options);
const browser = globalThis.browser = {
  storage:{local:memory(),session:sessionStorage},
  runtime:{id:'test', onMessage:{addListener:fn=>onMessage=fn},onStartup:{addListener:fn=>onStartup=fn},sendNativeMessage:async (...args)=>{assert.equal(args.length,2);return native(args[1]);}},
  action:{setBadgeText(){},setBadgeBackgroundColor(){}},alarms:{clear:async()=>{},create(){}},
  tabs:{
    query:async()=>{
      if(queryGate){const gate=queryGate;queryGate=null;const started=onQueryGate;onQueryGate=null;started?.();await gate;}
      return tabs;
    },
    get:async id=>tabs.find(t=>t.id===id),
    remove:async id=>{tabs=tabs.filter(t=>t.id!==id);},
    onUpdated:{addListener:fn=>tabEvents.updated.push(fn)},
    onActivated:{addListener:fn=>tabEvents.activated.push(fn)},
    onRemoved:{addListener:fn=>tabEvents.removed.push(fn)},
  },
  scripting:{executeScript:async options=>{scriptCalls.push(options);return [];}},
  windows:{create:async opts=>{const tab={incognito:opts.incognito,id:9,url:opts.url};tabs.push(tab);return {incognito:opts.incognito,tabs:[tab]};}},
  extension:{isAllowedIncognitoAccess:async()=>true},
  cookies:{getAll:async()=>structuredClone(cookies),get:async d=>cookies.find(c=>c.name===d.name),remove:async d=>{removed.push(d.name); cookies=cookies.filter(c=>c.name!==d.name);return d;},set:async d=>{cookies.push(d);return d;}},
  history:{search:async()=>structuredClone(history),deleteAll:async()=>removed.push('all'),deleteUrl:async d=>removed.push(d.url),getVisits:async()=>[]},
  browsingData:{remove:async()=>removed.push('global')},
  bookmarks:{getTree:async()=>[bookmark],get:async()=>[bookmark],remove:async id=>removed.push(id)},
};
browser.runtime.getURL = path => 'moz-extension://test/' + path;
const storage = await import('../extension/src/storage.js');
await import('../extension/src/background.js');
const send = msg => new Promise(resolve=>onMessage(structuredClone(msg),{id:'test'},r=>resolve(structuredClone(r))));
const sendFrom = (msg, sender) => new Promise(resolve=>onMessage(structuredClone(msg),sender,r=>resolve(structuredClone(r))));
function reset(v=2) {
  protocol=v; disk=null; fail=null; browser.storage.local=memory();browser.storage.session=memory(); removed=[];cookies=[];history=[];tabs=[];scriptCalls=[];queryGate=null;onQueryGate=null;
}
test('persisted session keeps only an explicit allowlist and restricts storage access', async () => {
  const {serializeSessionForRam, SESSION_RAM_FIELDS} = await import('../extension/src/session-ram.js');
  const session = {
    unlocked:true, slot:'real', password:'test-master', deviceSecretB64:null,
    base:{mode:'local',revision:'r1',size:size}, data:{passwords:[{id:'p',password:'secret'}], history:['h'], cookies:['c'],
      favicons:{}, settings:{autoLockMinutes:30}, activity:[]},
    ephemeralDecoy:false, browserPid:0, lastActivityAt:1, lastHeartbeatAt:2, ghostTabs:{},
    managerRevision:'r1', futureSecret:'do-not-persist',
  };
  const ram = serializeSessionForRam(session);
  assert.equal(ram.futureSecret, undefined);
  assert.equal(ram.data, null);
  assert.deepEqual(Object.keys(ram).sort(), [...new Set([...SESSION_RAM_FIELDS,'data','pending'])].sort());
  assert.deepEqual(Object.keys(ram.pending).sort(), ['activity','cookies','favicons','history','settings']);
  assert.equal(ram.pending.cookies[0], 'c');
  assert.ok(accessLevels.includes('TRUSTED_CONTEXTS'), 'storage.session must be restricted to trusted contexts');
});
test('language requests work while storage is offline and still enforce the extension sender', async () => {
  reset();
  fail = 'offline';
  await browser.storage.local.set({uiLanguage:'tr'});
  const request = {type:'GET_UI_LANGUAGE'};
  assert.deepEqual(await send(request), {ok:true, language:'tr'});
  const other = await new Promise(resolve => onMessage(request, {id:'other'}, resolve));
  assert.equal(other.ok, false);
  assert.equal(other.language, undefined);
  const overlay = await send({type:'GET_OVERLAY_MESSAGES'});
  assert.equal(overlay.ok, true);
  assert.equal(overlay.language, 'tr');
  assert.equal(overlay.messages.Save, 'Kaydet');
  const otherOverlay = await new Promise(resolve => onMessage({type:'GET_OVERLAY_MESSAGES'}, {id:'other'}, resolve));
  assert.equal(otherOverlay.ok, false);
  assert.equal(otherOverlay.messages, undefined);
});
test('v1 and v2 round trips; changed bytes cannot overwrite a newer session',async()=>{
  for(const v of [1,2]) {
    reset(v); disk=Buffer.alloc(size,9);
    const original=await storage.loadContainer();
    assert.equal(original.revision,hash(disk));
    const next=await storage.saveContainer(Buffer.alloc(size,3),{base:original});
    assert.equal(next.revision,hash(disk));
    disk=Buffer.alloc(size,4);
    await storage.getStorageStatus();
    await assert.rejects(storage.saveContainer(Buffer.alloc(size,5),{base:next}));
    assert.equal(disk[0],4);
    fail='offline'; await assert.rejects(storage.loadContainer());
    assert.equal(browser.storage.local.values.nv_blob,undefined);
  }
});
test('local mode remains local when a disk host appears',async()=>{
  reset();fail='offline';const base=await storage.loadContainer();
  await storage.saveContainer(Buffer.alloc(size,6),{base});fail=null;disk=Buffer.alloc(size,8);
  assert.equal((await storage.getStorageStatus()).mode,'local');
  assert.equal((await storage.loadContainer()).bytes[0],6);
  await storage.destroyAllContainers(await storage.loadContainer());assert.equal(disk[0],8);
});
test('device binding uses one transaction; device status failure is not disabled',async()=>{
  reset();disk=Buffer.alloc(size,7); const base=await storage.loadContainer();
  const key=await storage.prepareDeviceBind();
  await storage.saveContainer(Buffer.alloc(size,1),{base,transactionId:key.transactionId,deviceKeyAction:'commit'});
  assert.equal(disk[0],1);fail='se_status';await assert.rejects(storage.getDeviceBindStatus());
});
test('real message router: private tabs, failed writes, stale edits, locking and startup',async()=>{
  reset();const setup={type:'SETUP_VAULT',mode:'native',expectedRevision:null,realPassword:'test-master',decoyPassword:'test-secondary'};
  const created=await send(setup);assert.equal(created.ok,true,created.error);
  const original=hash(disk);assert.equal((await send(setup)).ok,false);assert.equal(hash(disk),original);
  tabs=[{id:1,url:'https://example.org/',incognito:false}];
  cookies=[{name:'regular',domain:'example.org',value:'session',path:'/',storeId:'firefox-default',secure:true}];
  const opened=await send({type:'TOGGLE_GHOST_TAB'});assert.equal(opened.ok,true,opened.error);assert.equal(tabs[1]?.incognito,true);
  await send({type:'BURN_ALL_GHOST_TABS'});assert.deepEqual(tabs.map(t=>t.id),[1]);assert.deepEqual(removed,[]);
  const edit={type:'SAVE_DATA',field:'notes',before:[],value:[{id:'abc',content:'first'}]};
  assert.equal((await send(edit)).ok,true);assert.equal((await send({...edit,value:[]})).ok,false);
  bookmark={id:'book',url:'https://example.org/',title:'x'};fail='write_commit';
  assert.equal((await send({type:'ABSORB_BOOKMARKS',wipeAfter:true})).ok,false);
  assert.equal((await send({type:'ABSORB_COOKIES',wipeAfter:true})).ok,false);
  assert.equal((await send({type:'LOCK'})).ok,false);
  assert.deepEqual(removed,[]);fail=null;
  await onStartup?.();assert.deepEqual(removed,[]);
  const unlocked=await send({type:'UNLOCK',password:setup.realPassword});assert.equal(unlocked.ok,true,unlocked.error);
  assert.equal(unlocked.data.notes[0].content,'first');assert.equal(unlocked.data.bookmarks.length,0);
  const before=hash(disk);
  const invalid=await send({type:'IMPORT_VAULT',mode:'native',expectedRevision:before,b64:Buffer.alloc(size).toString('base64'),password:'bad',confirm:true});
  assert.match(invalid.error,/backup|password/i);assert.equal(hash(disk),before);
  cookies.push({name:'private',domain:'private.example',value:'p',storeId:'firefox-private'});
  history=[{url:'https://example.org/',lastVisitTime:1234,visitCount:1}];
  const locked=await send({type:'LOCK'});assert.equal(locked.ok,true,locked.error);
  assert.deepEqual(removed.sort(),['https://example.org/','regular']);
  assert.equal(cookies[0].name,'private');
});
test('protected records require fresh verification; other edits preserve the secret and its history',async()=>{
  reset();
  const setup={type:'SETUP_VAULT',mode:'native',expectedRevision:null,realPassword:'test-master',decoyPassword:'test-secondary'};
  assert.equal((await send(setup)).ok,true);
  const manage = msg => new Promise(resolve=>onMessage(msg,{id:'test',url:browser.runtime.getURL('src/manager.html#library')},r=>resolve(structuredClone(r))));
  let state = await manage({type:'MANAGER_GET'});
  const change = async payload => {
    state = await manage({type:'MANAGER_CHANGE',revision:state.revision,...payload});
    assert.equal(state.ok,true,state.error);
  };
  const entry={title:'Example',username:'alice',url:'https://example.net/',password:'before',recoveryCodes:['test-code']};
  await change({op:'save',field:'passwords',item:entry});
  const id=state.data.passwords[0].id;
  await change({op:'save',field:'passwords',item:{...entry,id,password:'secret-after',touchRequired:true}});
  assert.equal(state.data.passwords[0].password,undefined);
  const read={type:'MANAGER_READ',field:'passwords',id};
  fail='bio_verify_entry';
  assert.equal((await manage(read)).ok,false);
  assert.equal((await manage({type:'MANAGER_CHANGE',op:'delete',field:'passwords',id,revision:state.revision})).ok,false);
  const before=(await send({type:'GET_STATUS'})).data.passwords;
  assert.equal(before[0].recoveryCodes,undefined);
  assert.equal(before[0].passwordHistory,undefined);
  assert.equal((await send({type:'SAVE_DATA',field:'passwords',before,value:[]})).ok,false);
  const login = await new Promise(resolve=>onMessage({type:'GET_LOGIN_SECRET_FOR_TAB',id},{id:'test',tab:{id:5,url:entry.url}},resolve));
  assert.equal(login.ok,false);
  fail=null;
  assert.equal((await send({type:'SAVE_DATA',field:'passwords',before,value:[...before,{id:'second',title:'Other',password:'other'}]})).ok,true);
  await send({type:'LOCK'});
  const reopened=await send({type:'UNLOCK',password:setup.realPassword});
  assert.equal(reopened.data.passwords[0].password,undefined);
  const full=await manage(read);
  assert.equal(full.item.password,'secret-after');
  assert.deepEqual(full.item.recoveryCodes,['test-code']);
  assert.equal(full.item.passwordHistory[0].password,'before');
  fail='bio_verify_entry';
  assert.equal((await manage(read)).ok,false);
  fail=null;
  await send({type:'LOCK'});
  assert.equal((await manage(read)).ok,false);
});
test('overlay reads answer while a vault write is queued and private tabs stay excluded', async () => {
  reset();
  const setup={type:'SETUP_VAULT',mode:'native',expectedRevision:null,realPassword:'test-master',decoyPassword:'test-secondary'};
  assert.equal((await send(setup)).ok,true);
  const entry={id:'p1',title:'Example',username:'alice',password:'secret',url:'https://example.org/'};
  assert.equal((await send({type:'SAVE_DATA',field:'passwords',before:[],value:[entry]})).ok,true);
  tabs=[{id:11,url:entry.url,incognito:false}];
  let releaseGate;
  const gate=new Promise(resolve=>{releaseGate=resolve;});
  queryGate=gate;
  const started=new Promise(resolve=>{onQueryGate=resolve;});
  const slow=send({type:'GET_STATUS'});
  await started;
  let timer;
  try {
    const tabSender={id:'test',tab:{id:11,url:entry.url,incognito:false}};
    const fast=await Promise.race([
      sendFrom({type:'GET_MATCHING_LOGINS_FOR_TAB'},tabSender),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('overlay read waited behind queued write')),1000);}),
    ]);
    clearTimeout(timer);
    assert.equal(fast.ok,true);
    assert.equal(fast.entries.length,1);
    assert.equal(fast.entries[0].title,'Example');
    const privateTab=await sendFrom({type:'GET_MATCHING_LOGINS_FOR_TAB'},{id:'test',tab:{id:11,url:entry.url,incognito:true}});
    assert.equal(privateTab.ok,false);
  } finally {
    clearTimeout(timer);
    releaseGate();
    await slow;
  }
  await send({type:'LOCK'});
});
test('overlay injection is deduplicated per tab and URL and rearmed on navigation', async () => {
  reset();
  const setup={type:'SETUP_VAULT',mode:'native',expectedRevision:null,realPassword:'test-master',decoyPassword:'test-secondary'};
  assert.equal((await send(setup)).ok,true);
  const entry={id:'p1',title:'Example',username:'alice',password:'secret',url:'https://dedupe.example/'};
  assert.equal((await send({type:'SAVE_DATA',field:'passwords',before:[],value:[entry]})).ok,true);
  tabs=[{id:21,url:entry.url,incognito:false}];
  scriptCalls=[];
  const flush=()=>new Promise(resolve=>setTimeout(resolve,0));
  const activate=()=>tabEvents.activated[0]({tabId:21});
  await activate();
  assert.equal(scriptCalls.length,3);
  await activate();
  assert.equal(scriptCalls.length,3);
  tabs[0].url='https://other.example/';
  await activate();
  assert.equal(scriptCalls.length,6);
  await tabEvents.updated[0](21,{status:'loading'},structuredClone(tabs[0]));
  await flush();
  assert.equal(scriptCalls.length,8);
  await tabEvents.updated[0](21,{status:'complete'},structuredClone(tabs[0]));
  await flush();
  assert.equal(scriptCalls.length,11);
  await tabEvents.updated[0](21,{status:'complete'},structuredClone(tabs[0]));
  await flush();
  assert.equal(scriptCalls.length,11);
  await send({type:'LOCK'});
});
