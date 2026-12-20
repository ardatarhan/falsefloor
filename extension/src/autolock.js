// Pure auto-lock, screen-lock, and OS sleep/wake detection logic for Falsefloor.
// Zero browser API dependencies so every edge case is unit-testable.

export const SETTINGS_VERSION = 3;
export const DEFAULT_AUTO_LOCK_MINUTES = 30;
// 3 minutes: 3x the 1-minute alarm period so battery timer jitter never false-triggers
// while lid-close / OS sleep always triggers on wake even without a lockscreen password.
export const SLEEP_GAP_MS = 180000;

export function migrateAutoLockSettings(existingSettings = {}) {
  const src = existingSettings && typeof existingSettings === 'object' ? existingSettings : {};
  const prevVersion = Number(src.settingsVersion) || 1;
  const upgraded = prevVersion < SETTINGS_VERSION;

  const settings = {
    cookieVaultEnabled: true,
    historyVaultEnabled: true,
    lockOnSleepEnabled: true,
    ...src,
  };

  if (upgraded) {
    settings.settingsVersion = SETTINGS_VERSION;
    settings.lockOnSleepEnabled = src.lockOnSleepEnabled !== false;
    if (
      src.autoLockMinutes === undefined ||
      src.autoLockMinutes === null ||
      Number(src.autoLockMinutes) === 0
    ) {
      settings.autoLockMinutes = DEFAULT_AUTO_LOCK_MINUTES;
    } else {
      settings.autoLockMinutes = Math.max(0, Number(src.autoLockMinutes) || 0);
    }
  } else {
    settings.lockOnSleepEnabled = src.lockOnSleepEnabled !== false;
    settings.autoLockMinutes =
      src.autoLockMinutes === undefined || src.autoLockMinutes === null
        ? DEFAULT_AUTO_LOCK_MINUTES
        : Math.max(0, Number(src.autoLockMinutes) || 0);
  }

  return { settings, upgraded };
}

export function evaluateAutoLock({
  now,
  lastActivityAt = 0,
  lastHeartbeatAt = 0,
  autoLockMinutes = DEFAULT_AUTO_LOCK_MINUTES,
  lockOnSleepEnabled = true,
  idleState = 'active',
  browserFocused = false,
} = {}) {
  const sleepEnabled = lockOnSleepEnabled !== false;

  if (sleepEnabled && idleState === 'locked') {
    return { shouldLock: true, reason: 'screen_lock', bumpActivity: false };
  }

  if (sleepEnabled && lastHeartbeatAt > 0 && now - lastHeartbeatAt >= SLEEP_GAP_MS) {
    return { shouldLock: true, reason: 'sleep_wake', bumpActivity: false };
  }

  const bumpActivity = Boolean(browserFocused && idleState === 'active');
  const mins = Number(autoLockMinutes) || 0;

  if (mins > 0) {
    const effectiveActivity = bumpActivity ? now : lastActivityAt > 0 ? lastActivityAt : now;
    if (now - effectiveActivity >= mins * 60000) {
      return { shouldLock: true, reason: 'inactivity', bumpActivity: false };
    }
  }

  return { shouldLock: false, reason: null, bumpActivity };
}

export function computeNextAlarmDelayMinutes(now, lastActivityAt, autoLockMinutes) {
  const mins = Number(autoLockMinutes) || 0;
  if (mins <= 0) return 0;
  const elapsedMs = Math.max(0, now - (lastActivityAt > 0 ? lastActivityAt : now));
  return Math.max(0.5, mins - elapsedMs / 60000);
}
