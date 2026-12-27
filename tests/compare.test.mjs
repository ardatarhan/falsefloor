import test from 'node:test';
import assert from 'node:assert/strict';
import { compareVaults } from '../extension/src/compare.js';

test('matches IDs within each area, reporting changes since a legacy snapshot', () => {
  const snapshot = {
    notes: [{id:'a', title:'Old', content:'secret'}, {id:'b', title:'Removed'}],
    passwords: [{id:'a', title:'Login', password:'secret'}],
  };
  const current = {
    notes: [{id:'c', title:'Added'}, {id:'a', title:'New', content:'secret'}],
    passwords: [{password:'secret', title:'Login', id:'a'}],
    cards: [{id:'a', title:'Bank', number:'secret'}],
    identities: [{id:'a', title:'Home', address:'secret'}],
  };
  const {counts, groups} = compareVaults(current, snapshot);
  assert.deepEqual(counts, {added:3, removed:1, changed:1});
  assert.deepEqual(groups.notes, {added:['Added'], removed:['Removed'], changed:['New']});
  assert.deepEqual(groups.cards.added, ['Bank']);
  assert.deepEqual(groups.identities.added, ['Home']);
  assert.doesNotMatch(JSON.stringify(groups), /secret/);
});

test('masks titles if either version requires touch, including deleted and new records', () => {
  const login = {id:'secret-id', title:'secret-title', password:'secret-value'};
  const locked = {...login, touchRequired:true};
  for (const [current, snapshot, kind] of [
    [[login], [locked], 'changed'], [[locked], [login], 'changed'],
    [[locked], [], 'added'], [[], [locked], 'removed'],
  ]) {
    const result = compareVaults({passwords:current}, {passwords:snapshot});
    assert.deepEqual(result.groups.passwords[kind], [null]);
    assert.doesNotMatch(JSON.stringify(result), /secret/);
  }
});

test('detects changes within content without exposing credentials, notes or attachment data', () => {
  const make = value => ({
    notes: [{id:'1', title:'Diary', content:value}],
    files: [{id:'1', title:'Receipt', base64:value}],
    totp: [{id:'1', account:'secret', secret:value}],
    passkeys: [{id:'1', privateJwk:{d:value}}],
    passwords: [{id:'1', title:'Work', passwordHistory:[{password:value}]}],
  });
  const result = compareVaults(make('secret-new'), make('secret-old'));
  assert.equal(result.counts.changed, 5);
  assert.deepEqual(result.groups.files.changed, ['Receipt']);
  assert.deepEqual(result.groups.notes.changed, ['Diary']);
  assert.doesNotMatch(JSON.stringify(result), /secret/);
});
