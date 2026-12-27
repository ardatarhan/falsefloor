import test from 'node:test';
import assert from 'node:assert/strict';
import { managerPatch, preparePatch, projectData } from '../extension/src/records.js';

const login = { id: 'a', title: 'Mail', username: 'alice', url: 'https://mail.example.org', password: 'one' };
const month = 30 * 86400000;

test('popup edits preserve advanced settings, cap distinct retired secrets and do not reset reminders on rename', () => {
  let data = { passwords: [{ ...login, tags: ['work'], recoveryCodes: ['code'] }] };
  for (const [i, password] of ['two','three','four','five','six','two','seven'].entries()) {
    data = preparePatch(data, { passwords: [{ ...login, password }] }, i + 1);
  }
  const patch = preparePatch(data, { passwords: [{ ...login, password: 'seven', title: 'Renamed' }] }, 10);
  const item = patch.passwords[0];
  assert.deepEqual(item.passwordHistory.map(entry => entry.password), ['two','six','five','four','three']);
  assert.equal(item.passwordChangedAt, 7);
  assert.deepEqual(item.recoveryCodes, ['code']);
  assert.equal(data.passwords[0].title, 'Mail');
  assert.deepEqual(patch.activity[0], { action: 'update', field: 'passwords', at: 10 });
});

test('structured-cloned popup rows do not create spurious updates on unrelated edits', () => {
  const prior = { ...login, tags: ['work'], passwordHistory: [{ password: 'old', changedAt: 4 }], updatedAt: 5 };
  const data = { passwords: [prior, { ...login, id: 'b' }] };
  const patch = preparePatch(data, { passwords: [structuredClone(prior)] }, 10);
  assert.equal(patch.passwords[0].updatedAt, 5);
  assert.deepEqual(patch.activity, [{ action: 'delete', field: 'passwords', at: 10 }]);
});

test('trash expires exactly at 30 days and restoring does not overwrite a reused id', () => {
  const deleted = preparePatch({ passwords: [login], history: [{ id: 'visit' }] }, { passwords: [], history: [] }, 10);
  const [{ id }] = deleted.trash;
  assert.equal(deleted.trash.length, 1);
  assert.deepEqual(projectData(deleted, 11).trash, [{ id, title: 'Mail', field: 'passwords', deletedAt: 10 }]);
  const restore = { op: 'restore', id };
  const data = { ...deleted, passwords: [{ ...login, password: 'replacement' }] };
  const restored = preparePatch(data, managerPatch(data, restore, month + 9), month + 9, 'restore');
  assert.deepEqual(restored.trash, []);
  assert.notEqual(restored.passwords.find(row => row.password === 'one').id, 'a');
  assert.equal(restored.passwords.find(row => row.id === 'a').password, 'replacement');
  assert.equal(restored.activity[0].action, 'restore');
  assert.throws(() => managerPatch(data, restore, month + 10));
  assert.deepEqual(preparePatch(data, {}, month + 10).trash, []);
});

test('public projection excludes hidden login fields, trash payloads, file data and key material', () => {
  const secret = 'private-material';
  const view = projectData({
    settings: { secret }, passwords: [{ ...login, touchRequired: true, updatedAt: 9, notes: secret }],
    files: [{ id: 'f', fileName: 'doc', base64: secret, other: secret }],
    totp: [{ issuer: 'Customer', secret }], passkeys: [{ rpId: 'example.org', privateKey: secret }],
    trash: [{ id: 't', field: 'notes', item: { title: 'Note', content: secret }, deletedAt: 1 }],
    activity: [{ action: 'create', field: 'notes', at: 1, title: secret }],
  }, 10);
  assert.deepEqual(view.passwords, [{ id: 'a', title: 'Mail', touchRequired: true, updatedAt: 9 }]);
  assert.equal(view.totp[0].issuer, 'Customer');
  assert.equal(view.passkeys[0].rpId, 'example.org');
  assert.ok(!JSON.stringify(view).includes(secret));
});

test('merging exact credentials preserves selected row and additional details and trashes the other', () => {
  const other = { ...login, id: 'b', notes: 'second', recoveryCodes: ['backup'], favorite: true };
  const data = { passwords: [other, { ...login, notes: 'first' }] };
  const msg = { op: 'merge', ids: ['a','b'], field: 'passwords' };
  const patch = preparePatch(data, managerPatch(data, msg, 15), 15, 'merge');
  assert.deepEqual(patch.passwords.map(row => row.id), ['a']);
  assert.deepEqual(patch.passwords[0].recoveryCodes, ['backup']);
  assert.match(patch.passwords[0].notes, /first.*second/s);
  assert.equal(patch.passwords[0].favorite, true);
  assert.deepEqual(patch.trash[0].item, other);
  assert.throws(() => managerPatch(data, { ...msg, ids: ['a','a'] }));
  assert.throws(() => managerPatch({ passwords: [login, { ...other, password: 'different' }] }, msg));
  assert.throws(() => managerPatch({ passwords: [login, other].map(row => ({ ...row, touchRequired: true })) }, msg));
});

test('rejects forged fields, ambiguous ids, stale edits and invalid attachment bytes', () => {
  const data = { passwords: [login, login] };
  for (const msg of [
    { op: 'save', field: '__proto__', item: login },
    { op: 'delete', field: 'passwords', id: 'a' },
    { op: 'save', field: 'notes', item: { id: 'gone', title: 'x', content: 'y' } },
    { op: 'save', field: 'notes', item: { title: 'x', content: 'y', ['__proto__']: {} } },
    { op: 'dashboard', widgets: ['stats', 'stats'] },
  ]) assert.throws(() => managerPatch(data, msg));
  const file = { title: 'File', fileName: 'file.txt', mime: 'text/plain', size: 1, base64: 'YQ==' };
  const save = item => managerPatch({}, { op: 'save', field: 'files', item });
  assert.throws(() => save({ ...file, size: 2 }));
  assert.throws(() => save({ ...file, base64: '??==' }));
  const stored = save(file);
  const [metadata] = projectData(stored).files;
  const edited = managerPatch(stored, { op: 'save', field: 'files', item: { ...metadata, title: 'Edited' } });
  assert.equal(edited.files[0].base64, 'YQ==');
});
