import {decryptSlot, clearKeyCache} from './crypto.js';
import {sendHostCommand, readBackup} from './storage.js';
import {editableFields, publicPassword, projectData, managerPatch} from './records.js';
import {compareVaults} from './compare.js';

const missing = 'Record not found.';
const stale = 'This section changed. Refresh before editing.';
const unavailable = 'Managed backups require a newer native host.';
const external = {EXTERNAL_CHOOSE:'external_choose', EXTERNAL_DISABLE:'external_disable', EXTERNAL_STATUS:'external_status'};

// The compact popup never receives archived secrets, file payloads, recovery
// codes or password history. Protected rows are display-only in this view.
function popupPassword(p) {
  if (p.touchRequired) return publicPassword(p);
  const {passwordHistory, recoveryCodes, ...row} = p;
  return row;
}

export function popupData(data) {
  const {files, cards, identities, activity, trash, dashboard, passwords, ...rest} = data;
  return {...rest, passwords:(passwords || []).map(popupPassword)};
}

export function popupPasswords(existing, before, value) {
  if (JSON.stringify(existing.map(popupPassword)) !== JSON.stringify(before)) throw new Error(stale);
  const protectedRows = new Map(existing.filter(p => p.touchRequired).map(p => [p.id, p]));
  const rows = value.map(item => {
    const prior = protectedRows.get(item.id);
    if (prior) {
      if (JSON.stringify(item) !== JSON.stringify(publicPassword(prior))) throw new Error(stale);
      protectedRows.delete(item.id);
      return prior;
    }
    if (item.touchRequired || 'passwordHistory' in item || 'recoveryCodes' in item) throw new Error(stale);
    return item;
  });
  if (protectedRows.size) throw new Error(stale);
  return rows;
}

async function verifyEntry(owner) {
  const result = owner.base.mode === 'native' && await sendHostCommand({cmd:'bio_verify_entry'});
  if (!result?.ok || result.verified !== true) throw new Error('Touch ID verification failed.');
}

async function snapshot(owner, id, password, deviceSecret) {
  if (!password || typeof password !== 'string') throw new Error('Enter the backup password.');
  const bytes = await readBackup(owner.base, id);
  const offset = owner.slot === 'real' ? 0 : bytes.length / 2;
  try {
    const data = await decryptSlot(password, bytes.subarray(offset, offset + bytes.length / 2), {deviceSecret});
    if (!data) throw new Error('Backup or master password invalid. Current vault preserved.');
    return data;
  } finally { clearKeyCache(); }
}

export async function managerRequest(msg, owner, {check, persist, deviceSecret}) {
  const {base, data} = owner;
  if (Object.hasOwn(external, msg.type)) {
    if (base.mode === 'native' && base.managedBackups) {
      const response = await sendHostCommand({cmd:external[msg.type]});
      check();
      if (response?.ok || msg.type !== 'EXTERNAL_STATUS') return response;
    }
    if (msg.type !== 'EXTERNAL_STATUS') throw new Error(unavailable);
    return {ok:true, available:false, enabled:false};
  }
  if (msg.type === 'COMPARE_BACKUP') {
    const before = await snapshot(owner, msg.id, msg.password, deviceSecret);
    check();
    const after = msg.otherId ? await snapshot(owner, msg.otherId, msg.otherPassword, deviceSecret) : data;
    check();
    return {ok:true, changes:compareVaults(after, before)};
  }
  if (msg.type === 'MANAGER_READ') {
    if (!editableFields.includes(msg.field)) throw new Error(missing);
    const item = data[msg.field]?.find(row => row.id === msg.id);
    if (!item) throw new Error(missing);
    if (item.touchRequired) await verifyEntry(owner);
    check();
    return {ok:true, item};
  }
  if (msg.type === 'MANAGER_CHANGE') {
    if (!msg.revision || msg.revision !== owner.managerRevision) throw new Error(stale);
    const patch = managerPatch(data, msg);
    const discarded = ['restore','purge'].includes(msg.op) ? data.trash?.find(row => row.id === msg.id) : null;
    const record = msg.field === 'passwords' && data.passwords?.find(row => row.id === (msg.op === 'save' ? msg.item.id : msg.id));
    if (record?.touchRequired || discarded?.item.touchRequired || msg.item?.touchRequired) {
      await verifyEntry(owner);
      check();
    }
    await persist({patch, action:{action:msg.op, field:discarded?.field || msg.field}, expectedRevision:msg.revision});
  }
  let touchAvailable = false;
  if (owner.base.mode === 'native') {
    const result = await sendHostCommand({cmd:'bio_status'}).catch(() => null);
    touchAvailable = Boolean(result?.ok && result.available && result.entryVerification);
  }
  check();
  const {mode, size, managedBackups, externalBackups} = owner.base;
  return {ok:true, revision:owner.managerRevision, data:projectData(data), status:{mode, size, managedBackups,
    touchAvailable, clipboardClearSeconds:data.settings?.clipboardClearSeconds, externalAvailable:!!externalBackups}};
}
