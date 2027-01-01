// Message handlers extracted from the background switch: totp-qr.
export function createTotpQrHandlers(ctx) {
  const { api, decodeQrFromTabScreenshot, extractTabHost, generateId, generateTotp, getMatchingTotpItemsForHost, parseOtpAuthUri, persistCurrentSession, popupData, recentScannedTotpIds, scanQrViaNative, scheduleAutoLock } = ctx;
  const handlers = {};
  handlers['SCAN_QR_IMAGE'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await scanQrViaNative(msg.imageB64);
      return res;
  };

  handlers['START_SCREEN_QR_OVERLAY'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        const target = tabs?.[0];
        if (!target || !target.id || !target.url || !/^https?:\/\//i.test(target.url)) {
          return { ok: false, fallbackWindow: true, error: 'No active web page.' };
        }
        await api.scripting.executeScript({
          target: { tabId: target.id },
          files: ['/src/overlay-messages.js', '/src/screen-qr-overlay.js'],
        });
        return { ok: true };
      } catch (err) {
        return { ok: false, fallbackWindow: true, error: err?.message || 'Could not inject into page.' };
      }
  };

  handlers['SCAN_SCREEN_QR_RECT'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        const target = tabs?.[0];
        if (!target || !target.windowId) {
          return { ok: false, error: 'Active tab not found.' };
        }
        const dataUrl = await api.tabs.captureVisibleTab(target.windowId, { format: 'png' });
        const codes = await decodeQrFromTabScreenshot(dataUrl, msg.rect, msg.viewport);
        if (!codes || codes.length === 0) {
          return { ok: false, error: 'No QR code found inside the square.' };
        }

        let parsed = null;
        for (const raw of codes) {
          try {
            parsed = parseOtpAuthUri(raw);
            break;
          } catch {
            // Try next QR code if multiple exist on screen
          }
        }
        if (!parsed) {
          return { ok: false, error: 'QR read, but it is not a 2FA (otpauth://totp) code.' };
        }

        if (!Array.isArray(ctx.session.data.totp)) {
          ctx.session.data.totp = [];
        }
        const item = {
          id: generateId(),
          issuer: String(parsed.issuer || '2FA').trim(),
          account: String(parsed.account || '').trim(),
          secret: String(parsed.secret).trim(),
          digits: Number(parsed.digits) === 8 ? 8 : 6,
          period: Math.max(10, Math.min(120, Number(parsed.period) || 30)),
          algorithm: parsed.algorithm || 'SHA-1',
          createdAt: Date.now(),
        };
        await persistCurrentSession({patch:{totp:[item, ...ctx.session.data.totp]}});
        recentScannedTotpIds.add(item.id);
        scheduleAutoLock();

        const totp = await generateTotp(item);
        // Never send raw secret back to webpage overlay — only metadata & current code!
        return {
          ok: true,
          item: { id: item.id, issuer: item.issuer, account: item.account },
          totp,
        };
      } catch (err) {
        return { ok: false, error: err?.message || 'Screen QR scan error.' };
      }
  };

  handlers['SCAN_QR_AND_ADD_TOTP'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const res = await scanQrViaNative(msg.imageB64);
        const codes = res && res.ok && Array.isArray(res.codes) ? res.codes : [];
        if (codes.length === 0) {
          return { ok: false, error: 'No QR code found.' };
        }
        let parsed = null;
        for (const raw of codes) {
          try {
            parsed = parseOtpAuthUri(raw);
            break;
          } catch {
            // Try next QR code
          }
        }
        if (!parsed) {
          return { ok: false, error: 'QR read, but it is not a 2FA (otpauth://totp) code.' };
        }
        if (!Array.isArray(ctx.session.data.totp)) {
          ctx.session.data.totp = [];
        }
        const item = {
          id: generateId(),
          issuer: String(parsed.issuer || '2FA').trim(),
          account: String(parsed.account || '').trim(),
          secret: String(parsed.secret).trim(),
          digits: Number(parsed.digits) === 8 ? 8 : 6,
          period: Math.max(10, Math.min(120, Number(parsed.period) || 30)),
          algorithm: parsed.algorithm || 'SHA-1',
          createdAt: Date.now(),
        };
        await persistCurrentSession({patch:{totp:[item, ...ctx.session.data.totp]}});
        recentScannedTotpIds.add(item.id);
        scheduleAutoLock();
        const totp = await generateTotp(item);
        return {
          ok: true,
          item: { id: item.id, issuer: item.issuer, account: item.account },
          totp,
        };
      } catch (err) {
        return { ok: false, error: err?.message || 'QR scan error.' };
      }
  };

  handlers['GET_MATCHING_TOTP_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, entries: [] };
      if (ctx.session.data?.settings?.autoTotpPromptEnabled === false) {
        return { ok: true, entries: [] };
      }
      // Strictly derive hostname from browser-verified sender.tab.url (never trust page input)
      const host = extractTabHost(sender?.tab?.url || '');
      if (!host) return { ok: true, entries: [] };
      const matches = getMatchingTotpItemsForHost(host);
      const entries = [];
      for (const item of matches) {
        try {
          const totp = await generateTotp(item);
          entries.push({
            id: item.id,
            issuer: item.issuer || '2FA',
            account: item.account || '',
            totp,
          });
        } catch {
          // Skip malformed secret
        }
      }
      return { ok: true, entries };
  };

  handlers['GET_TOTP_CODE'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const found = (ctx.session.data?.totp || []).find((t) => t.id === msg.id);
      if (!found) return { ok: false, error: 'Entry not found.' };
      // If requested from a webpage tab script, verify the TOTP entry actually belongs to that tab
      if (sender?.tab?.url && !recentScannedTotpIds.has(found.id)) {
        const host = extractTabHost(sender.tab.url);
        const allowed = getMatchingTotpItemsForHost(host).some((it) => it.id === found.id);
        if (!allowed) {
          return { ok: false, error: 'Origin mismatch.' };
        }
      }
      const totp = await generateTotp(found);
      return { ok: true, totp };
  };

  handlers['CAPTURE_TAB_FOR_QR'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      try {
        const tabs = await api.tabs.query({ active: true, windowType: 'normal' });
        const target = tabs.find((t) => t.url && /^https?:\/\//i.test(t.url)) || tabs[0];
        if (!target || !target.windowId) {
          return { ok: false, error: 'No open web tab found.' };
        }
        const dataUrl = await api.tabs.captureVisibleTab(target.windowId, {
          format: 'jpeg',
          quality: 88,
        });
        return { ok: true, dataUrl, tabTitle: target.title || '', tabUrl: target.url || '' };
      } catch (err) {
        return { ok: false, error: err?.message || 'Could not capture screenshot.' };
      }
  };

  handlers['ADD_TOTP'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const entry = msg.entry;
      if (!entry || !entry.secret) {
        return { ok: false, error: 'Invalid 2FA entry.' };
      }
      if (!Array.isArray(ctx.session.data.totp)) {
        ctx.session.data.totp = [];
      }
      const item = {
        id: generateId(),
        issuer: String(entry.issuer || '2FA').trim(),
        account: String(entry.account || '').trim(),
        secret: String(entry.secret).trim(),
        digits: Number(entry.digits) === 8 ? 8 : 6,
        period: Math.max(10, Math.min(120, Number(entry.period) || 30)),
        algorithm: entry.algorithm || 'SHA-1',
        createdAt: Date.now(),
      };
      await persistCurrentSession({patch:{totp:[item, ...ctx.session.data.totp]}});
      scheduleAutoLock();
      return { ok: true, item, data: popupData(ctx.session.data) };
  };

  handlers['DELETE_TOTP'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const totp = (ctx.session.data.totp || []).filter(t => t.id !== msg.id);
      await persistCurrentSession({patch:{totp}});
      scheduleAutoLock();
      return { ok: true, data: popupData(ctx.session.data) };
  };

  return handlers;
}
