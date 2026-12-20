// In-browser test-suite for sleep, screen-lock & inactivity auto-lock logic (dev only).
import {
  DEFAULT_AUTO_LOCK_MINUTES,
  SETTINGS_VERSION,
  SLEEP_GAP_MS,
  computeNextAlarmDelayMinutes,
  evaluateAutoLock,
  migrateAutoLockSettings,
} from '/extension/src/autolock.js';

const results = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });

async function step(name, fn) {
  try {
    await fn();
  } catch (e) {
    results.push({ name: `${name} (exception)`, ok: false, detail: `${e?.name}: ${e?.message}` });
  }
}

const MIN = 60000;
const NOW = 1_700_000_000_000;

await step('migrateAutoLockSettings', async () => {
  check('Constants match v3 defaults', SETTINGS_VERSION === 3 && DEFAULT_AUTO_LOCK_MINUTES === 30 && SLEEP_GAP_MS === 180000);

  const v1 = migrateAutoLockSettings({ autoLockMinutes: 0 });
  check(
    'v1 autoLockMinutes: 0 upgrades to 30 + lockOnSleepEnabled: true + settingsVersion: 3',
    v1.upgraded === true &&
      v1.settings.autoLockMinutes === 30 &&
      v1.settings.lockOnSleepEnabled === true &&
      v1.settings.settingsVersion === 3,
    JSON.stringify(v1)
  );

  const v2Zero = migrateAutoLockSettings({ settingsVersion: 2, autoLockMinutes: 0 });
  check(
    'v2 autoLockMinutes: 0 upgrades to 30 + lockOnSleepEnabled: true + settingsVersion: 3',
    v2Zero.upgraded === true &&
      v2Zero.settings.autoLockMinutes === 30 &&
      v2Zero.settings.lockOnSleepEnabled === true &&
      v2Zero.settings.settingsVersion === 3,
    JSON.stringify(v2Zero)
  );

  const v2Custom = migrateAutoLockSettings({ settingsVersion: 2, autoLockMinutes: 15 });
  check(
    'v2 custom autoLockMinutes: 15 stays 15 on upgrade to v3',
    v2Custom.upgraded === true &&
      v2Custom.settings.autoLockMinutes === 15 &&
      v2Custom.settings.lockOnSleepEnabled === true &&
      v2Custom.settings.settingsVersion === 3,
    JSON.stringify(v2Custom)
  );

  const v3Zero = migrateAutoLockSettings({ settingsVersion: 3, autoLockMinutes: 0 });
  check(
    'v3 explicit autoLockMinutes: 0 stays 0',
    v3Zero.upgraded === false &&
      v3Zero.settings.autoLockMinutes === 0 &&
      v3Zero.settings.lockOnSleepEnabled === true &&
      v3Zero.settings.settingsVersion === 3,
    JSON.stringify(v3Zero)
  );

  const v3NoSleep = migrateAutoLockSettings({
    settingsVersion: 3,
    autoLockMinutes: 30,
    lockOnSleepEnabled: false,
  });
  check(
    'v3 explicit lockOnSleepEnabled: false stays false',
    v3NoSleep.upgraded === false &&
      v3NoSleep.settings.lockOnSleepEnabled === false &&
      v3NoSleep.settings.autoLockMinutes === 30 &&
      v3NoSleep.settings.settingsVersion === 3,
    JSON.stringify(v3NoSleep)
  );
});

await step('evaluateAutoLock — active & inactivity behavior', async () => {
  const activeFocused = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 45 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'active',
    browserFocused: true,
  });
  check(
    'Active user in focused browser -> shouldLock: false, bumpActivity: true (even if > 30m since lastActivityAt)',
    activeFocused.shouldLock === false && activeFocused.bumpActivity === true && activeFocused.reason === null,
    JSON.stringify(activeFocused)
  );

  const unfocused29 = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 29 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'active',
    browserFocused: false,
  });
  check(
    'Unfocused browser at 29 min -> shouldLock: false',
    unfocused29.shouldLock === false && unfocused29.bumpActivity === false,
    JSON.stringify(unfocused29)
  );

  const unfocused30 = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 30 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'active',
    browserFocused: false,
  });
  check(
    'Unfocused browser at 30 min -> shouldLock: true, reason: inactivity',
    unfocused30.shouldLock === true && unfocused30.reason === 'inactivity' && unfocused30.bumpActivity === false,
    JSON.stringify(unfocused30)
  );

  const focusedIdle30 = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 30 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'idle',
    browserFocused: true,
  });
  check(
    'Focused browser but OS idleState === idle at 30 min -> shouldLock: true, reason: inactivity',
    focusedIdle30.shouldLock === true && focusedIdle30.reason === 'inactivity' && focusedIdle30.bumpActivity === false,
    JSON.stringify(focusedIdle30)
  );
});

await step('evaluateAutoLock — screen lock, sleep/wake & disabled timer', async () => {
  const lockedOn = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW,
    lastHeartbeatAt: NOW - 1000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'locked',
    browserFocused: true,
  });
  check(
    'OS idleState === locked with lockOnSleepEnabled: true -> instant screen_lock',
    lockedOn.shouldLock === true && lockedOn.reason === 'screen_lock' && lockedOn.bumpActivity === false,
    JSON.stringify(lockedOn)
  );

  const lockedOff = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 5 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: false,
    idleState: 'locked',
    browserFocused: false,
  });
  check(
    'OS idleState === locked with lockOnSleepEnabled: false -> shouldLock: false',
    lockedOff.shouldLock === false && lockedOff.reason === null,
    JSON.stringify(lockedOff)
  );

  const sleepWakeExact = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 3 * MIN,
    lastHeartbeatAt: NOW - 180000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'active',
    browserFocused: true,
  });
  check(
    'Wake from sleep (now - lastHeartbeatAt >= 180000) with lockOnSleepEnabled: true -> sleep_wake',
    sleepWakeExact.shouldLock === true && sleepWakeExact.reason === 'sleep_wake' && sleepWakeExact.bumpActivity === false,
    JSON.stringify(sleepWakeExact)
  );

  const jitter = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 2 * MIN,
    lastHeartbeatAt: NOW - 120000,
    autoLockMinutes: 30,
    lockOnSleepEnabled: true,
    idleState: 'active',
    browserFocused: false,
  });
  check(
    'Normal alarm jitter (now - lastHeartbeatAt === 120000) -> shouldLock: false',
    jitter.shouldLock === false && jitter.reason === null,
    JSON.stringify(jitter)
  );

  const sleepDisabled = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 10 * MIN,
    lastHeartbeatAt: NOW - 10 * MIN,
    autoLockMinutes: 30,
    lockOnSleepEnabled: false,
    idleState: 'active',
    browserFocused: false,
  });
  check(
    'Sleep gap with lockOnSleepEnabled: false (under 30m inactivity) -> shouldLock: false',
    sleepDisabled.shouldLock === false && sleepDisabled.reason === null,
    JSON.stringify(sleepDisabled)
  );

  const disabledTimerInactive = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 120 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 0,
    lockOnSleepEnabled: true,
    idleState: 'idle',
    browserFocused: false,
  });
  check(
    'autoLockMinutes: 0 -> 2 hours inactive does NOT trigger inactivity lock',
    disabledTimerInactive.shouldLock === false && disabledTimerInactive.reason === null,
    JSON.stringify(disabledTimerInactive)
  );

  const disabledTimerLocked = evaluateAutoLock({
    now: NOW,
    lastActivityAt: NOW - 120 * MIN,
    lastHeartbeatAt: NOW - 60000,
    autoLockMinutes: 0,
    lockOnSleepEnabled: true,
    idleState: 'locked',
    browserFocused: false,
  });
  check(
    'autoLockMinutes: 0 -> idleState === locked still triggers screen_lock when lockOnSleepEnabled: true',
    disabledTimerLocked.shouldLock === true && disabledTimerLocked.reason === 'screen_lock',
    JSON.stringify(disabledTimerLocked)
  );
});

await step('computeNextAlarmDelayMinutes', async () => {
  const zero = computeNextAlarmDelayMinutes(NOW, NOW, 0);
  check('autoLockMinutes: 0 returns 0', zero === 0, zero);

  const fresh = computeNextAlarmDelayMinutes(NOW, NOW, 30);
  check('Fresh activity returns 30', fresh === 30, fresh);

  const elapsed20 = computeNextAlarmDelayMinutes(NOW, NOW - 20 * MIN, 30);
  check('20m elapsed returns 10', elapsed20 === 10, elapsed20);

  const overdue = computeNextAlarmDelayMinutes(NOW, NOW - 40 * MIN, 30);
  check('Overdue returns 0.5 floor', overdue === 0.5, overdue);
});

const out = document.getElementById('out');
const passed = results.filter((r) => r.ok).length;
const h = document.createElement('h1');
h.id = 'summary';
h.textContent = `${passed}/${results.length} PASSED`;
out.appendChild(h);
for (const r of results) {
  const d = document.createElement('div');
  d.className = r.ok ? 'pass' : 'fail';
  d.textContent = `${r.ok ? 'PASS' : 'FAIL'}  ${r.name}${r.ok ? '' : `  ->  ${r.detail}`}`;
  out.appendChild(d);
}
fetch('/dev/results?name=autolock', { method: 'POST', body: out.innerText }).catch(() => {});
