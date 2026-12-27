const DAY = 86400000;

function normalizedUrl(value) {
  const url = value.trim();
  if (!/^https?:\/\//i.test(url)) return url;
  try { return new URL(url).href; }
  catch { return url; }
}

// Internal comparison only: never return these keys to the UI or persist them.
export function duplicateKey(item) {
  if (item.touchRequired || !item.password) return null;
  return JSON.stringify([
    (item.title || '').trim().toLowerCase(), normalizedUrl(item.url || ''),
    (item.username || '').trim(), item.password,
  ]);
}

function isWeak(password) {
  const value = password.trim();
  return value.length < 12 || /^(.{1,4})\1+$/su.test(value) ||
    /^(?:password|qwerty|letmein|welcome|admin|1234567890)[\d\W]*$/i.test(value);
}

export function assess(passwords, now = Date.now()) {
  const weak = [], reused = [], old = [], due = [], duplicates = [];
  const counts = new Map(), groups = new Map();
  let checked = 0, passed = 0;
  for (const item of passwords) {
    if (item.touchRequired) continue;
    const {id, password} = item;
    checked++;
    const age = now - (item.passwordChangedAt ?? item.createdAt);
    if (age >= 365 * DAY) old.push(id);
    if (item.reminderDays > 0 && age >= item.reminderDays * DAY) due.push(id);
    if (!password) continue;
    counts.set(password, (counts.get(password) || 0) + 1);
    const key = duplicateKey(item);
    const group = groups.get(key);
    if (group) group.push(id);
    else groups.set(key, [id]);
  }
  for (const {id, password, touchRequired} of passwords) {
    if (touchRequired) continue;
    const poor = !password || isWeak(password);
    const shared = counts.get(password) > 1;
    if (poor) weak.push(id);
    if (shared) reused.push(id);
    if (!poor && !shared) passed++;
  }
  for (const ids of groups.values()) if (ids.length > 1) duplicates.push(ids);
  const score = checked ? Math.round(100 * passed / checked) : null;
  return {score, weak, reused, old, due, duplicates};
}
