// Message handlers extracted from the background switch: overlays.
import {
  cardMetadata,
  cardSecret,
  identityMetadata,
  identitySecret,
  isIdentityUrl,
  isSecureCardUrl,
} from '../autofill-fields.js';

export function createOverlaysHandlers(ctx) {
  const { PENDING_LOGIN_TTL_MS, createWebAuthnCredential, extractTabHost, generateId, getMatchingLoginsForHost, hostsRelated, isGhostTab, isSecureWebAuthnUrl, isValidRpIdForHost, passkeyMatchesRpId, pendingLoginByTab, persistCurrentSession, scheduleAutoLock, signWebAuthnAssertion } = ctx;
  const handlers = {};
  const privateTab = (sender) =>
    Boolean(sender?.tab?.incognito) || (sender?.tab?.id != null && isGhostTab(ctx.session.ghostTabs, sender.tab.id));
  const senderUrl = (sender) => (typeof sender?.tab?.url === 'string' ? sender.tab.url : '');
  handlers['GET_MATCHING_LOGINS_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, entries: [] };
      if (ctx.session.data?.settings?.autoLoginPromptEnabled === false) {
        return { ok: true, entries: [] };
      }
      const host = extractTabHost(sender?.tab?.url || '');
      if (!host) return { ok: true, entries: [] };
      const matches = getMatchingLoginsForHost(host);
      // Never return raw passwords until user explicitly clicks Fill
      return {
        ok: true,
        entries: matches.map((p) => ({
          id: p.id,
          title: p.title || host,
          username: p.username || '',
        })),
      };
  };

  handlers['GET_LOGIN_SECRET_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, error: 'Vault is locked.' };
      const host = extractTabHost(sender?.tab?.url || '');
      if (!host) return { ok: false, error: 'Invalid origin.' };
      const found = getMatchingLoginsForHost(host).find((p) => p.id === msg.id);
      if (!found) return { ok: false, error: 'Entry not found for this site.' };
      return {
        ok: true,
        username: found.username || '',
        password: found.password || '',
      };
  };

  handlers['GET_MATCHING_CARDS_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, entries: [] };
      if (privateTab(sender) || !isSecureCardUrl(senderUrl(sender))) return { ok: false, entries: [] };
      const cards = (ctx.session.data.cards || []).filter((card) => card && !card.touchRequired);
      return { ok: true, entries: cards.map(cardMetadata) };
  };

  handlers['GET_CARD_SECRET_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, error: 'Vault is locked.' };
      if (privateTab(sender) || !isSecureCardUrl(senderUrl(sender))) {
        return { ok: false, error: 'Card autofill requires a secure origin.' };
      }
      const found = (ctx.session.data.cards || []).find(
        (card) => card && !card.touchRequired && card.id === msg.id
      );
      if (!found) return { ok: false, error: 'Card not found.' };
      return { ok: true, ...cardSecret(found) };
  };

  handlers['GET_MATCHING_IDENTITIES_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, entries: [] };
      if (privateTab(sender) || !isIdentityUrl(senderUrl(sender))) return { ok: false, entries: [] };
      const identities = (ctx.session.data.identities || []).filter((item) => item && !item.touchRequired);
      return { ok: true, entries: identities.map(identityMetadata) };
  };

  handlers['GET_IDENTITY_SECRET_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, error: 'Vault is locked.' };
      if (privateTab(sender) || !isIdentityUrl(senderUrl(sender))) {
        return { ok: false, error: 'Identity autofill requires a web origin.' };
      }
      const found = (ctx.session.data.identities || []).find(
        (item) => item && !item.touchRequired && item.id === msg.id
      );
      if (!found) return { ok: false, error: 'Identity not found.' };
      return { ok: true, ...identitySecret(found) };
  };

  handlers['STAGE_PENDING_LOGIN'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, pending: null };
      if (ctx.session.data?.settings?.autoLoginPromptEnabled === false) {
        return { ok: true, pending: null };
      }
      const tabId = sender?.tab?.id;
      if (isGhostTab(ctx.session.ghostTabs, tabId)) {
        return { ok: true, pending: null };
      }
      const rawUrl = sender?.tab?.url || '';
      const host = extractTabHost(rawUrl);
      const password = String(msg.password || '');
      const username = String(msg.username || '').trim();
      if (!tabId || !host || !password) return { ok: true, pending: null };

      const existingForSite = getMatchingLoginsForHost(host);
      // Already saved with identical username + password -> do not nag
      const exactMatch = existingForSite.find(
        (p) => (p.username || '').trim().toLowerCase() === username.toLowerCase() && p.password === password
      );
      if (exactMatch) {
        pendingLoginByTab.delete(tabId);
        return { ok: true, pending: null };
      }

      // Same site + username with different password -> offer Update
      const updateTarget = username
        ? existingForSite.find((p) => (p.username || '').trim().toLowerCase() === username.toLowerCase())
        : null;

      let originUrl = rawUrl;
      try {
        originUrl = new URL(rawUrl).origin;
      } catch {
        // Keep rawUrl
      }

      const cleanTitle =
        String(msg.title || '')
          .replace(/\s*[-|·•]\s*(log\s*in|sign\s*in|giriş).*$/i, '')
          .trim() || host;

      const record = {
        host,
        url: originUrl,
        title: cleanTitle.slice(0, 120),
        username: username.slice(0, 300),
        password: password.slice(0, 2000),
        mode: updateTarget ? 'update' : 'save',
        existing: updateTarget,
        expiresAt: Date.now() + PENDING_LOGIN_TTL_MS,
      };
      pendingLoginByTab.set(tabId, record);

      return {
        ok: true,
        pending: {
          host: record.host,
          username: record.username,
          mode: record.mode,
          passwordLength: record.password.length,
        },
      };
  };

  handlers['GET_PENDING_LOGIN_FOR_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, pending: null };
      const tabId = sender?.tab?.id;
      const host = extractTabHost(sender?.tab?.url || '');
      if (!tabId || !host) return { ok: true, pending: null };
      const rec = pendingLoginByTab.get(tabId);
      if (!rec || Date.now() > rec.expiresAt) {
        pendingLoginByTab.delete(tabId);
        return { ok: true, pending: null };
      }
      if (!hostsRelated(rec.host, host)) {
        return { ok: true, pending: null };
      }
      return {
        ok: true,
        pending: {
          host: rec.host,
          username: rec.username,
          mode: rec.mode,
          passwordLength: rec.password.length,
        },
      };
  };

  handlers['CONFIRM_PENDING_LOGIN'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) return { ok: false, error: 'Vault is locked.' };
      const tabId = sender?.tab?.id;
      if (!tabId) return { ok: false, error: 'Invalid tab.' };
      const rec = pendingLoginByTab.get(tabId);
      pendingLoginByTab.delete(tabId);
      if (!rec || Date.now() > rec.expiresAt) {
        return { ok: false, error: 'Pending login expired.' };
      }

      if (!Array.isArray(ctx.session.data.passwords)) ctx.session.data.passwords = [];
      const finalUser = typeof msg.username === 'string' ? msg.username.trim().slice(0, 300) : rec.username;

      if (rec.mode === 'update') {
        if (!rec.existing || rec.existing.touchRequired || !ctx.session.data.passwords.includes(rec.existing)) {
          throw new Error('This section changed. Refresh before editing.');
        }
        const passwords = ctx.session.data.passwords.map((p) =>
          p === rec.existing
            ? { ...p, username: finalUser || p.username, password: rec.password, updatedAt: Date.now() }
            : p
        );
        await persistCurrentSession({patch:{passwords}});
      } else {
        const login = {
          id: generateId(),
          title: rec.title || rec.host,
          username: finalUser,
          password: rec.password,
          url: rec.url,
          notes: '',
          updatedAt: Date.now(),
        };
        await persistCurrentSession({patch:{passwords:[login, ...ctx.session.data.passwords]}});
      }
      scheduleAutoLock();
      return { ok: true };
  };

  handlers['DISMISS_PENDING_LOGIN'] = async (msg, sender, upload) => {
      if (sender?.tab?.id) pendingLoginByTab.delete(sender.tab.id);
      return { ok: true };
  };

  handlers['WEBAUTHN_PREFLIGHT'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) {
        return { ok: false, shouldIntercept: false };
      }
      if (ctx.session.data?.settings?.passkeyAutoInterceptEnabled === false) {
        return { ok: true, shouldIntercept: false };
      }
      const rawUrl = sender?.tab?.url || '';
      if (!isSecureWebAuthnUrl(rawUrl)) {
        return { ok: true, shouldIntercept: false };
      }
      const tabUrl = new URL(rawUrl);
      const rpId = String(msg.rpId || tabUrl.hostname).trim().toLowerCase().replace(/\.$/, '');
      if (!isValidRpIdForHost(rpId, tabUrl.hostname)) {
        return { ok: true, shouldIntercept: false };
      }

      const passkeys = (ctx.session.data.passkeys || []).filter((pk) => pk && pk.privateJwk && passkeyMatchesRpId(pk, rpId));
      if (msg.action === 'create') {
        const excludeSet = new Set((msg.excludeCredentialIds || []).map(String));
        if (passkeys.some((pk) => excludeSet.has(pk.credentialId))) {
          return { ok: true, shouldIntercept: false };
        }
        return { ok: true, shouldIntercept: true, rpId };
      }

      if (msg.action === 'get') {
        const allowList = Array.isArray(msg.allowCredentialIds) && msg.allowCredentialIds.length > 0
          ? new Set(msg.allowCredentialIds.map(String))
          : null;
        const matched = passkeys.filter((pk) => !allowList || allowList.has(pk.credentialId));
        if (matched.length === 0) {
          return { ok: true, shouldIntercept: false };
        }
        return {
          ok: true,
          shouldIntercept: true,
          rpId,
          matches: matched.map((pk) => ({
            id: pk.id,
            title: pk.title || pk.rpId,
            rpId: pk.rpId,
            userName: pk.userName || pk.userDisplayName || '',
            algorithm: pk.algorithm || 'ES256',
          })),
        };
      }
      return { ok: true, shouldIntercept: false };
  };

  handlers['WEBAUTHN_CREATE'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const rawUrl = sender?.tab?.url || '';
      if (!isSecureWebAuthnUrl(rawUrl)) {
        return { ok: false, error: 'WebAuthn requires a secure origin.' };
      }
      const tabUrl = new URL(rawUrl);
      const rpId = String(msg.rpId || tabUrl.hostname).trim().toLowerCase().replace(/\.$/, '');
      if (!isValidRpIdForHost(rpId, tabUrl.hostname)) {
        return { ok: false, error: 'Invalid RP ID for origin.' };
      }

      const { entry, credential } = await createWebAuthnCredential({
        rpId,
        rpName: msg.rpName || rpId,
        origin: tabUrl.origin,
        challengeB64Url: String(msg.challengeB64Url || ''),
        userIdB64Url: String(msg.userIdB64Url || ''),
        userName: msg.userName,
        userDisplayName: msg.userDisplayName,
      });

      if (!Array.isArray(ctx.session.data.passkeys)) {
        ctx.session.data.passkeys = [];
      }
      await persistCurrentSession({patch:{passkeys:[entry, ...ctx.session.data.passkeys]}});
      scheduleAutoLock();
      return { ok: true, credential };
  };

  handlers['WEBAUTHN_GET'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.data) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const rawUrl = sender?.tab?.url || '';
      if (!isSecureWebAuthnUrl(rawUrl)) {
        return { ok: false, error: 'WebAuthn requires a secure origin.' };
      }
      const tabUrl = new URL(rawUrl);
      const rpId = String(msg.rpId || tabUrl.hostname).trim().toLowerCase().replace(/\.$/, '');
      if (!isValidRpIdForHost(rpId, tabUrl.hostname)) {
        return { ok: false, error: 'Invalid RP ID for origin.' };
      }

      const entry = (ctx.session.data.passkeys || []).find(
        (pk) => pk && pk.id === msg.passkeyId && pk.privateJwk && passkeyMatchesRpId(pk, rpId)
      );
      if (!entry) {
        return { ok: false, error: 'Matching passkey not found.' };
      }

      const { nextSignCount, credential } = await signWebAuthnAssertion({
        entry,
        rpId,
        origin: tabUrl.origin,
        challengeB64Url: String(msg.challengeB64Url || ''),
      });
      const passkeys = ctx.session.data.passkeys.map(p => p === entry ? {...entry, signCount:nextSignCount} : p);
      await persistCurrentSession({patch:{passkeys}});
      scheduleAutoLock();
      return { ok: true, credential };
  };

  return handlers;
}
