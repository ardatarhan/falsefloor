// Explicit allowlist for the session checkpoint kept in storage.session while unlocked.
// storage.session survives background worker restarts (but not browser restarts); hydration
// needs the slot password/device secret to re-open the committed container from disk.
export const SESSION_RAM_FIELDS = Object.freeze([
  'unlocked',
  'slot',
  'password',
  'base',
  'deviceSecretB64',
  'ephemeralDecoy',
  'browserPid',
  'lastActivityAt',
  'lastHeartbeatAt',
  'ghostTabs',
  'managerRevision',
]);

export function serializeSessionForRam(session) {
  const out = {};
  for (const field of SESSION_RAM_FIELDS) {
    if (session[field] !== undefined) out[field] = session[field];
  }
  // storage.session is quota-limited: committed records are reloaded by exact
  // revision from the container; only unsaved browser changes travel here.
  const { history, cookies, favicons, settings, activity } = session.data || {};
  return { ...out, data: null, pending: { history, cookies, favicons, settings, activity } };
}
