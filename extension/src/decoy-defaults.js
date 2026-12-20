export function createEmptyVaultData(overrides = {}) {
  return {
    version: 1,
    createdAt: Date.now(),
    updatedAt: Date.now(),
    passwords: [],
    totp: [],
    passkeys: [],
    notes: [],
    bookmarks: [],
    history: [],
    cookies: [],
    favicons: {},
    settings: {
      settingsVersion: 3,
      autoLockMinutes: 30,
      lockOnSleepEnabled: true,
      clipboardClearSeconds: 20,
      historyShieldEnabled: false,
      historyVaultEnabled: true,
      cookieVaultEnabled: true,
      autoReloadTabsOnUnlock: true,
      autoTotpPromptEnabled: true,
      passkeyAutoInterceptEnabled: true,
      autoLoginPromptEnabled: true,
      panicWipeRealVault: true,
      panicWipeBrowserData: true,
      maxFailedAttempts: 3,
    },
    ...overrides,
  };
}

export function createDefaultDecoyVaultData() {
  const now = Date.now();
  return createEmptyVaultData({
    passwords: [
      {
        id: 'decoy-1',
        title: 'DoorDash',
        username: 'orders.home@outlook.com',
        password: 'Blue_Cat2025!',
        url: 'https://www.doordash.com',
        notes: 'Delivery account',
        updatedAt: now - 86400000 * 14,
      },
      {
        id: 'decoy-2',
        title: 'Spotify Free',
        username: 'playlist.user99@gmail.com',
        password: 'Music#2025!fm',
        url: 'https://open.spotify.com',
        notes: '',
        updatedAt: now - 86400000 * 7,
      },
      {
        id: 'decoy-3',
        title: 'Amazon Shopping',
        username: 'shop.orders@hotmail.com',
        password: 'Parcel*8421a',
        url: 'https://www.amazon.com',
        notes: 'Saved home address',
        updatedAt: now - 86400000 * 3,
      },
    ],
    notes: [
      {
        id: 'decoy-note-1',
        title: 'Grocery List',
        content: 'Milk, eggs, sourdough bread, coffee beans, olive oil',
        updatedAt: now - 86400000 * 2,
      },
    ],
    bookmarks: [
      {
        id: 'decoy-bm-1',
        title: 'Wikipedia',
        url: 'https://en.wikipedia.org',
        folder: 'General',
        createdAt: now - 86400000 * 10,
      },
      {
        id: 'decoy-bm-2',
        title: 'Weather Forecast',
        url: 'https://www.weather.gov',
        folder: 'General',
        createdAt: now - 86400000 * 5,
      },
    ],
    history: [
      {
        id: 'decoy-hist-1',
        title: 'Local Weather Forecast',
        url: 'https://www.weather.gov/',
        visitedAt: now - 3600000 * 5,
      },
    ],
  });
}
