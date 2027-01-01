// Message handlers extracted from the background switch: browser-data.
export function createBrowserDataHandlers(ctx) {
  const { api, burnAllGhostTabs, burnGhostTab, captureCookiesIntoVault, captureHistoryIntoVault, flattenBookmarks, generateId, getLiveBrowserStats, isGhostTab, noteKey, openPrivateTab, passwordKey, persistCurrentSession, popupData, popupPasswords, restoreCookieList, restoreCookiesFromVault, restoreHistoryFromVault, saveSessionToRam, scheduleAutoLock, totpKey, updateBadge, updateGhostBadgeForTab, wipeBrowserTraces } = ctx;
  const handlers = {};
  handlers['ABSORB_COOKIES'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await captureCookiesIntoVault({ wipeAfter: Boolean(msg.wipeAfter) });
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: !res.error, ...res, liveStats, data: popupData(ctx.session.data) };
  };

  handlers['RESTORE_COOKIES'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await restoreCookiesFromVault({
        reloadTabs: msg.reloadTabs !== false,
      });
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, ...res, liveStats };
  };

  handlers['RESTORE_DOMAIN_COOKIES'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const target = (msg.domain || '').toLowerCase();
      const matching = (ctx.session.data.cookies || []).filter(
        (c) => (c.d || '').replace(/^\./, '').toLowerCase() === target
      );
      const res = await restoreCookieList(matching, { reloadTabs: true });
      if (msg.openTab && target) {
        api.tabs.create({ url: `https://${target}` }).catch(() => {});
      }
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, ...res, liveStats };
  };

  handlers['DELETE_DOMAIN_COOKIES'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const target = (msg.domain || '').toLowerCase();
      const cookies = (ctx.session.data.cookies || []).filter(
        (c) => (c.d || '').replace(/^\./, '').toLowerCase() !== target
      );
      await persistCurrentSession({patch:{cookies}});
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, liveStats, data: popupData(ctx.session.data) };
  };

  handlers['IMPORT_ITEMS'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked. Unlock Falsefloor first.' };
      const incoming = msg.items || {};
      const patch = {
        passwords: [...(ctx.session.data.passwords || [])],
        notes: [...(ctx.session.data.notes || [])],
        totp: [...(ctx.session.data.totp || [])],
      };
      const now = Date.now();
      const added = { passwords: 0, totp: 0, notes: 0 };
      let duplicates = 0;

      const pwKeys = new Set(patch.passwords.map(passwordKey));
      for (const p of incoming.passwords || []) {
        const entry = {
          id: generateId(),
          title: String(p.title || '').slice(0, 300),
          username: String(p.username || '').slice(0, 500),
          password: String(p.password || '').slice(0, 2000),
          url: String(p.url || '').slice(0, 2000),
          notes: String(p.notes || '').slice(0, 20000),
          folder: String(p.folder || '').slice(0, 200),
          updatedAt: now,
        };
        const key = passwordKey(entry);
        if (pwKeys.has(key)) {
          duplicates++;
          continue;
        }
        pwKeys.add(key);
        patch.passwords.push(entry);
        added.passwords++;
      }

      const tKeys = new Set(patch.totp.map(totpKey));
      for (const t of incoming.totp || []) {
        if (!t || !t.secret) continue;
        const entry = {
          id: generateId(),
          issuer: String(t.issuer || '2FA').slice(0, 200),
          account: String(t.account || '').slice(0, 300),
          secret: String(t.secret).trim(),
          digits: Number(t.digits) === 8 ? 8 : 6,
          period: Math.max(10, Math.min(120, Number(t.period) || 30)),
          algorithm: t.algorithm || 'SHA-1',
          createdAt: now,
        };
        const key = totpKey(entry);
        if (tKeys.has(key)) {
          duplicates++;
          continue;
        }
        tKeys.add(key);
        patch.totp.push(entry);
        added.totp++;
      }

      const nKeys = new Set(patch.notes.map(noteKey));
      for (const n of incoming.notes || []) {
        const entry = {
          id: generateId(),
          title: String(n.title || 'Note').slice(0, 300),
          content: String(n.content || '').slice(0, 50000),
          updatedAt: now,
        };
        const key = noteKey(entry);
        if (nKeys.has(key)) {
          duplicates++;
          continue;
        }
        nKeys.add(key);
        patch.notes.push(entry);
        added.notes++;
      }

      await persistCurrentSession({patch, action:'import'});
      scheduleAutoLock();
      return { ok: true, added, duplicates };
  };

  handlers['SAVE_DATA'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const {field, before, value} = msg;
      if (!['passwords','bookmarks','notes','passkeys','history','settings'].includes(field) ||
          (field === 'settings' ? !value || typeof value !== 'object' || Array.isArray(value) : !Array.isArray(value))) {
        throw new Error('Invalid vault section.');
      }
      let next = value;
      if (field === 'passwords') {
        next = popupPasswords(ctx.session.data.passwords, before, value);
      } else if (JSON.stringify(before) !== JSON.stringify(ctx.session.data[field])) {
        throw new Error('This section changed. Refresh before editing.');
      }
      await persistCurrentSession({patch:{[field]:next}});
      scheduleAutoLock();
      updateBadge();
      return { ok: true, data: popupData(ctx.session.data) };
  };

  handlers['ABSORB_HISTORY'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await captureHistoryIntoVault({ wipeAfter: Boolean(msg.wipeAfter) });
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, added: res.added, warning:res.warning, liveStats, data: popupData(ctx.session.data) };
  };

  handlers['RESTORE_HISTORY'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await restoreHistoryFromVault();
      scheduleAutoLock();
      const liveStats = await getLiveBrowserStats();
      return { ok: true, ...res, liveStats };
  };

  handlers['ABSORB_BOOKMARKS'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      if (!api.bookmarks || typeof api.bookmarks.getTree !== 'function') {
        return { ok: false, error: 'Bookmarks API unavailable.' };
      }

      const tree = await api.bookmarks.getTree();
      const found = flattenBookmarks(tree);
      const bookmarks = [...(ctx.session.data.bookmarks || [])];
      const existingUrls = new Set(bookmarks.map(b => b.url));
      const added = [];
      for (const bm of found) {
        if (existingUrls.has(bm.url)) continue;
        existingUrls.add(bm.url);
        const {browserId, ...entry} = bm;
        bookmarks.unshift(entry);
        added.push(bm);
      }
      await persistCurrentSession({patch:{bookmarks}});
      let removed = 0;
      if (msg.wipeAfter) {
        for (const bm of added) {
          try {
            const [live] = await api.bookmarks.get(bm.browserId);
            if (live.url !== bm.url || (live.title || live.url) !== bm.title) continue;
            await api.bookmarks.remove(bm.browserId);
            removed++;
          } catch {
            // Protected, moved or already deleted.
          }
        }
      }
      scheduleAutoLock();
      const warning = msg.wipeAfter && removed < found.length
        ? 'Duplicate, changed or protected bookmarks were left in the browser.' : null;
      return {ok:true, added:added.length, removed, warning, data:popupData(ctx.session.data)};
  };

  handlers['WIPE_BROWSER_NOW'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await wipeBrowserTraces();
      scheduleAutoLock();
      return { ok: true, ...res };
  };

  handlers['GET_GHOST_STATUS'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) {
        return { ok: true, activeTabIsGhost: false, activeGhostCount: 0, activeTabId: null };
      }
      if (!ctx.session.ghostTabs || typeof ctx.session.ghostTabs !== 'object') {
        ctx.session.ghostTabs = {};
      }
      let activeTabId = null;
      try {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        activeTabId = tabs?.[0]?.id ?? null;
      } catch {
        // Ignore
      }
      return {
        ok: true,
        activeTabId,
        activeTabIsGhost: activeTabId !== null && isGhostTab(ctx.session.ghostTabs, activeTabId),
        activeGhostCount: Object.keys(ctx.session.ghostTabs).length,
      };
  };

  handlers['TOGGLE_GHOST_TAB'] = handlers['OPEN_GHOST_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return {ok:false, error:'Vault is locked.'};
      const [tab] = msg.type === 'TOGGLE_GHOST_TAB' ? await api.tabs.query({active:true,currentWindow:true}) : [];
      if (tab && isGhostTab(ctx.session.ghostTabs, tab.id)) {
        await burnGhostTab(tab.id, {closeTab:true});
        return {ok:true, activeTabIsGhost:false, activeGhostCount:Object.keys(ctx.session.ghostTabs).length};
      }
      const id = await openPrivateTab(api, tab?.url);
      ctx.session.ghostTabs[id] = {privateTab:true};
      updateGhostBadgeForTab(id, true);
      await saveSessionToRam();
      return {ok:true, tabId:id, activeTabIsGhost:true, activeGhostCount:Object.keys(ctx.session.ghostTabs).length};
  };

  handlers['BURN_GHOST_TAB'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      let targetTabId = msg.tabId;
      if (!targetTabId) {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        targetTabId = tabs?.[0]?.id;
      }
      if (!targetTabId) return { ok: false, error: 'No Ghost Tab selected.' };
      const burnRes = await burnGhostTab(targetTabId, { closeTab:true });
      if (!burnRes.burned) return {ok:false, error:'Not a Ghost Tab.'};
      return {
        ok: true,
        activeTabIsGhost: false,
        activeGhostCount: Object.keys(ctx.session.ghostTabs || {}).length,
        ...burnRes,
      };
  };

  handlers['BURN_ALL_GHOST_TABS'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      const res = await burnAllGhostTabs();
      return { ok: true, activeTabIsGhost: false, activeGhostCount: 0, ...res };
  };

  return handlers;
}
