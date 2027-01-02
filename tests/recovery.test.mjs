// Exercise the real message router and native wire protocol, without any production helper.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, copyFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import wasm from '../extension/src/vendor/hash-wasm-argon2.umd.min.js';
import {decryptSlot} from '../extension/src/crypto.js';

globalThis.hashwasm = wasm;
const MiB = 1024 * 1024;
const root = mkdtempSync(join(tmpdir(), 'ff-recovery-'));
let handler, alarm, block, host;
const memory = () => {
  const map = new Map();
  return {
    get: async keys => Object.fromEntries([keys].flat().map(k => [k, structuredClone(map.get(k))])),
    set: async obj => Object.entries(obj).forEach(([k,v]) => map.set(k,structuredClone(v))),
    remove: async keys => [keys].flat().forEach(k => map.delete(k)),
  };
};
let wire = Promise.resolve();
async function request(payload) {
  if (payload.cmd === block) return {ok:false, error:'Backup disk full'};
  if (payload.cmd === 'arm_watchdog' || payload.cmd === 'browser_info') return {ok:false};
  const data = Buffer.from(JSON.stringify(payload));
  const header = Buffer.alloc(4);
  header.writeUInt32LE(data.length);
  host.stdin.write(Buffer.concat([header,data]));
  // Only one request is outstanding. Drain partial frames before waiting for
  // more data, otherwise the pipe can fill below the requested frame length.
  const chunks = [];
  let length = 0, expected;
  for await (const chunk of host.stdout.iterator({destroyOnReturn:false})) {
    chunks.push(chunk);
    length += chunk.length;
    if (!expected && length >= 4) {
      expected = 4 + Buffer.concat(chunks, 4).readUInt32LE();
    }
    if (length === expected) return JSON.parse(Buffer.concat(chunks).subarray(4));
  }
  throw Error('Host closed unexpectedly');
}
const browser = globalThis.browser = {
  runtime: {id:'test', getURL:path=>'moz-extension://test/'+path, onMessage:{addListener:fn=>handler=fn},sendNativeMessage:(_,msg)=>wire=wire.then(()=>request(msg))},
  storage:{local:memory(),session:memory()},
  alarms:{create(){},clear:async()=>{},onAlarm:{addListener:fn=>alarm=fn}},
  cookies:{getAll:async()=>[]}, history:{search:async()=>[]}, tabs:{query:async()=>[]},
};
const send = (type,args={}) => new Promise(resolve=>handler({type,...args},{id:browser.runtime.id},r=>resolve(structuredClone(r))));
async function ok(type,args) {
  const res = await send(type,args);
  assert.equal(res.ok,true,`${type}: ${res.error}`);
  return res;
}
const passwords={realPassword:'synthetic-primary',decoyPassword:'synthetic-other'};
const setup={...passwords,mode:'native',expectedRevision:null,panicWipeBrowserData:false};
const unlock=()=>ok('UNLOCK',{password:passwords.realPassword});
async function destination() {
  const {storage}=await ok('GET_STATUS');
  return {mode:storage.mode,expectedRevision:storage.revision,confirm:true};
}
const list=async()=> (await ok('GET_BACKUPS')).items;

test('native backups, slot expansion, revision checks and panic recovery',async t=>{
  t.after(async()=>{
    if (host && host.exitCode === null) {
      host.stdin.end();
      await once(host,'exit');
    }
    rmSync(root,{recursive:true,force:true});
  });
  for(const name of ['nullvault_host.py','nullvault_txn.py','nullvault_watchdog.py','nullvault_backups.py','nullvault_external.py','nullvault_clipboard.py','nullvault_platform.py']) {
    copyFileSync(new URL('../native-host/'+name,import.meta.url),join(root,name));
  }
  host=spawn('python3',['-I',join(root,'nullvault_host.py')],{env:{...process.env,HOME:root,LOCALAPPDATA:root},stdio:['pipe','pipe','inherit']});
  await import('../extension/src/background.js');
  await ok('SETUP_VAULT',setup);
  const initial=await ok('GET_CAPACITY');
  assert.equal(initial.size,2*MiB); assert.ok(initial.used>0 && initial.limit<MiB && initial.canGrow);
  assert.equal((await ok('GET_BACKUPS')).purgeOnPanic,true);
  await alarm({name:'nullvault_daily_backup'});
  const daily=(await list()).filter(i=>i.kind==='daily');
  assert.equal(daily.length,1); assert.equal(daily[0].valid,true);
  const manage = (type,args={}) => new Promise(resolve=>handler({type,...args},
    {id:'test',url:browser.runtime.getURL('src/manager.html#backups')},resolve));
  assert.equal((await send('MANAGER_GET')).ok,false);
  const state = await manage('MANAGER_GET');
  assert.equal(state.ok,true,state.error);
  assert.equal(state.status.externalAvailable,true);
  assert.equal((await manage('EXTERNAL_STATUS')).enabled,false);
  assert.equal((await manage('COMPARE_BACKUP',{id:daily[0].id,password:'bad'})).ok,false);
  const notes=[{id:'one',content:'preserved'}];
  await ok('SAVE_DATA',{field:'notes',before:[],value:notes});
  const stale = await manage('MANAGER_CHANGE',{revision:state.revision,op:'dashboard',widgets:['favorites']});
  assert.equal(stale.ok,false);
  const diff = await manage('COMPARE_BACKUP',{id:daily[0].id,password:passwords.realPassword});
  assert.equal(diff.ok,true,diff.error);
  assert.ok(diff.changes);
  assert.ok(!JSON.stringify(diff.changes).includes('preserved'));
  await ok('CREATE_BACKUP');
  const manual=(await list()).find(i=>i.kind==='manual');
  assert.equal(manual.size,2*MiB);
  for (const action of ['EXTERNAL_CHOOSE','EXTERNAL_DISABLE']) {
    assert.equal((await manage(action)).error,'Both current passwords are required.');
  }
  const pair = {id:daily[0].id, password:passwords.realPassword, otherId:manual.id};
  assert.equal((await manage('COMPARE_BACKUP',{...pair,otherPassword:'wrong'})).ok,false);
  assert.deepEqual((await manage('COMPARE_BACKUP',{...pair,otherPassword:passwords.realPassword})).changes,diff.changes);
  const grow={...passwords,size:4*MiB,confirm:true};
  const old=await destination();
  for(const bad of [{confirm:false},{size:3*MiB},{decoyPassword:'incorrect'},{realPassword:'incorrect'}]) {
    assert.equal((await send('GROW_VAULT',{...grow,...bad})).ok,false);
  }
  block='backup_create';assert.equal((await send('GROW_VAULT',grow)).ok,false);block=null;
  assert.deepEqual(await destination(),old);
  await ok('GROW_VAULT',grow);
  const expanded=await ok('GET_CAPACITY');assert.equal(expanded.size,4*MiB);assert.equal(expanded.limit-initial.limit,MiB);
  const exported=Buffer.from((await ok('EXPORT_VAULT')).b64,'base64');
  assert.equal(exported.length,4*MiB);
  assert.ok(await decryptSlot(passwords.decoyPassword,exported.subarray(2*MiB)));
  const storedNotes=(await decryptSlot(passwords.realPassword,exported.subarray(0,2*MiB))).notes;
  assert.deepEqual(storedNotes.map(({id,content})=>({id,content})),notes);
  assert.ok((await list()).some(i=>i.kind==='safety' && i.revision===old.expectedRevision));
  const restore={id:manual.id,password:passwords.realPassword};
  assert.equal((await send('RESTORE_BACKUP',{...restore,...old})).ok,false);
  const current=await destination();
  assert.equal((await send('RESTORE_BACKUP',{...restore,...current,password:'bad'})).ok,false);
  block='backup_create';assert.equal((await send('RESTORE_BACKUP',{...restore,...current})).ok,false);block=null;
  assert.deepEqual(await destination(),current);
  await ok('RESTORE_BACKUP',{...restore,...current});
  assert.equal((await ok('GET_STATUS')).unlocked,false);
  assert.deepEqual((await unlock()).data.notes,storedNotes);
  assert.equal((await ok('GET_CAPACITY')).size,2*MiB);
  assert.ok((await list()).some(i=>i.kind==='safety' && i.revision===current.expectedRevision));
  assert.equal((await send('SET_BACKUP_POLICY',{purgeOnPanic:false})).ok,false);
  await ok('SET_BACKUP_POLICY',{...passwords,purgeOnPanic:false});
  await ok('LOCK');
  assert.equal((await send('SET_BACKUP_POLICY',{purgeOnPanic:true})).ok,false);
  await ok('UNLOCK',{password:passwords.decoyPassword});
  await ok('CREATE_BACKUP');
  await ok('LOCK');
  assert.ok((await list()).some(i=>i.id===manual.id));
  await ok('RESTORE_BACKUP',{...restore,...await destination()});
  await unlock();await ok('SET_BACKUP_POLICY',{...passwords,purgeOnPanic:true});
  await ok('LOCK');await ok('UNLOCK',{password:passwords.decoyPassword});await ok('LOCK');
  assert.deepEqual(await list(),[]);
  await ok('RESET_ALL',await destination());
  await ok('IMPORT_VAULT',{mode:'native',expectedRevision:null,password:passwords.realPassword,b64:exported.toString('base64')});
  assert.deepEqual((await unlock()).data.notes,storedNotes);
  await ok('GROW_VAULT',{...grow,size:8*MiB});
  assert.equal((await ok('GET_CAPACITY')).maxContainerSize,64*MiB);
  assert.equal((await ok('GET_CAPACITY')).canGrow,true);
  const rotation={target:'secondary',currentPassword:passwords.realPassword,newPassword:'new-secondary'};
  assert.equal((await send('CHANGE_PASSWORD',rotation)).ok,false);
  await ok('CHANGE_PASSWORD',{...rotation,secondaryPassword:passwords.decoyPassword});
  const rotated=Buffer.from((await ok('EXPORT_VAULT')).b64,'base64');
  assert.deepEqual(await decryptSlot(rotation.newPassword,rotated.subarray(4*MiB)),await decryptSlot(passwords.decoyPassword,exported.subarray(2*MiB)));
  await ok('CHANGE_PASSWORD',{target:'primary',currentPassword:passwords.realPassword,newPassword:'replacement-secret'});
  await ok('LOCK');
  const reopened=await ok('UNLOCK',{password:'replacement-secret'});
  assert.deepEqual(reopened.data.notes,storedNotes);
  assert.equal((await ok('GET_CAPACITY')).size,8*MiB);
  await ok('LOCK');
});
