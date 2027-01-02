import { createVaultLifecycleHandlers } from './handlers/vault-lifecycle.js';
import { createTotpQrHandlers } from './handlers/totp-qr.js';
import { createOverlaysHandlers } from './handlers/overlays.js';
import { createBrowserDataHandlers } from './handlers/browser-data.js';
import { createQuickAccessHandlers } from './handlers/quick-access.js';
export function createMessageDispatcher(ctx) {
  const handlers = {
    ...createVaultLifecycleHandlers(ctx),
    ...createTotpQrHandlers(ctx),
    ...createOverlaysHandlers(ctx),
    ...createBrowserDataHandlers(ctx),
    ...createQuickAccessHandlers(ctx),
  };
  return async function dispatch(msg, sender = null, upload) {
    const handler = handlers[msg.type];
    if (!handler) return { ok: false, error: 'Unknown command.' };
    return handler(msg, sender, upload);
  };
}
