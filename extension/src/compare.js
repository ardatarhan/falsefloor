const areas = ['passwords', 'notes', 'bookmarks', 'cards', 'identities', 'files', 'totp', 'passkeys'];

// Compare JSON values without serializing attachments or relying on object key order.
function equal(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a)) {
    return Array.isArray(b) && a.length === b.length && a.every((value, i) => equal(value, b[i]));
  }
  if (Array.isArray(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && equal(a[key], b[key]));
}

// Direction is snapshot → open vault. Only titles cross the message boundary;
// null means protected, and an empty string is an untitled record.
export function compareVaults(current, snapshot) {
  const counts = {added:0, removed:0, changed:0};
  const groups = {};
  for (const area of areas) {
    const group = {added:[], removed:[], changed:[]};
    const previous = new Map();
    for (const item of snapshot[area] || []) previous.set(item.id, item);
    function record(kind, item, before) {
      counts[kind]++;
      const hidden = item.touchRequired || before?.touchRequired;
      group[kind].push(hidden ? null : typeof item.title === 'string' ? item.title : '');
    }
    for (const item of current[area] || []) {
      const before = previous.get(item.id);
      if (!before) record('added', item);
      else {
        previous.delete(item.id);
        if (!equal(item, before)) record('changed', item, before);
      }
    }
    for (const item of previous.values()) record('removed', item);
    if (group.added.length || group.removed.length || group.changed.length) groups[area] = group;
  }
  return {counts, groups};
}
