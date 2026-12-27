import test from 'node:test';
import assert from 'node:assert/strict';
import {assess, duplicateKey} from '../extension/src/health.js';

const day = 86400000;
const now = Date.UTC(2026, 8, 15);
const login = {id:'a', title:'Example', username:'User', url:'https://example.test', password:'H5F!9vC-89#zRma', passwordChangedAt:now};

test('protected logins never affect checks, even with full records', () => {
  const hidden = {...login, id:'b', touchRequired:true, passwordChangedAt:now-400*day, reminderDays:10};
  assert.equal(duplicateKey(hidden), null);
  assert.deepEqual(assess([hidden], now), {score:null, weak:[], reused:[], old:[], due:[], duplicates:[]});
  assert.equal(assess([login, hidden], now).score, 100);
});

test('reuse includes the first occurrence; overlapping findings count once', () => {
  const items = [login, {...login,id:'b',password:'short'}, {...login,id:'c',username:'other',password:'short'}, {...login,id:'d',password:'abcabcabcabcabc'}];
  const result = assess(items, now);
  assert.deepEqual(result.reused, ['b','c']);
  assert.deepEqual(result.weak, ['b','c','d']);
  assert.deepEqual(result.duplicates, []);
  assert.equal(result.score, 25);
});

test('age and opt-in reminders follow password changes, not unrelated edits', () => {
  const items = [
    {...login, passwordChangedAt:now-365*day, updatedAt:now, reminderDays:0},
    {...login, id:'b', passwordChangedAt:now-30*day, reminderDays:30},
    {...login, id:'c', passwordChangedAt:now-30*day+1, reminderDays:30},
    {...login, id:'d', passwordChangedAt:undefined, createdAt:now-400*day, reminderDays:180},
  ];
  const result = assess(items, now);
  assert.deepEqual(result.old, ['a','d']);
  assert.deepEqual(result.due, ['b','d']);
});

test('merge candidates normalize labels and hosts but preserve distinct credentials and URL paths', () => {
  const items = [login, {...login,id:'b',title:' EXAMPLE ',url:'https://EXAMPLE.test/',folder:'Other'},
    {...login,id:'c',url:'https://example.test/A'}, {...login,id:'d',url:'https://example.test/a'},
    {...login,id:'e',password:login.password+' '}, {...login,id:'f',username:'user'},
    {...login,id:'g',title:'New'}, {...login,id:'h',title:'New',notes:'more'}];
  assert.deepEqual(assess(items, now).duplicates, [['a','b'],['g','h']]);
  assert.notEqual(duplicateKey({...login,username:'a|b',password:'c'}), duplicateKey({...login,username:'a',password:'b|c'}));
});
