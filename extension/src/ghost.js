// Private windows, not host-name matching, separate Ghost cookies from regular ones.
export function isGhostTab(entries, tabId) {
  return entries?.[tabId]?.privateTab === true;
}

export async function openPrivateTab(api, url) {
  if (api.extension?.isAllowedIncognitoAccess && !(await api.extension.isAllowedIncognitoAccess())) {
    throw new Error('Allow Falsefloor in private windows to use Ghost Tabs.');
  }
  const options = {incognito: true};
  if (url && /^https?:\/\//i.test(url)) options.url = url;
  const win = await api.windows.create(options);
  const tab = win?.tabs?.[0];
  if (!win?.incognito || !tab?.incognito || tab.id == null) {
    throw new Error('Could not access a private tab. Check private browsing permissions.');
  }
  return tab.id;
}

export async function closePrivateTab(api, entries, id) {
  if (!isGhostTab(entries, id)) return false;
  const tab = await api.tabs.get(Number(id));
  if (!tab?.incognito) throw new Error('Refusing to close a normal tab.');
  await api.tabs.remove(tab.id);
  return true;
}
