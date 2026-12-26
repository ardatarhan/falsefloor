// Pure Ghost Tab (Zero-Trace Burner Mode) state & matching engine for Falsefloor.
// Zero browser API dependencies so every isolation & burn edge case is unit-testable.

const INTERNAL_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'moz-extension://',
  'about:',
  'edge://',
  'file://',
  'data:',
  'javascript:',
];

export function isInternalUrl(url) {
  if (!url || typeof url !== 'string') return true;
  const low = url.trim().toLowerCase();
  if (!low) return true;
  return INTERNAL_PREFIXES.some((p) => low.startsWith(p));
}

export function normalizeHost(raw) {
  if (!raw || typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase();
  if (/^https?:\/\//i.test(s)) {
    try {
      s = new URL(s).hostname.toLowerCase();
    } catch {
      return '';
    }
  }
  s = s.replace(/^\.+/, '').replace(/^www\./, '').replace(/:\d+$/, '');
  return s;
}

export function extractOrigin(url) {
  if (isInternalUrl(url)) return '';
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    return u.origin;
  } catch {
    return '';
  }
}

export function getRegistrableDomain(host) {
  const h = normalizeHost(host);
  if (!h) return '';
  if (h === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) {
    return h;
  }
  const parts = h.split('.');
  if (parts.length <= 2) return h;
  // Common 2-part public suffixes (co.uk, com.tr, com.au, org.uk, etc.)
  const last2 = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (/^(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(last2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export function hostsShareSite(hostA, hostB) {
  const a = normalizeHost(hostA);
  const b = normalizeHost(hostB);
  if (!a || !b) return false;
  if (a === b) return true;
  if (a.endsWith(`.${b}`) || b.endsWith(`.${a}`)) return true;
  const ra = getRegistrableDomain(a);
  const rb = getRegistrableDomain(b);
  return Boolean(ra && rb && ra === rb);
}

export function ensureGhostTabEntry(ghostTabs, tabId, initialUrl = '') {
  const key = String(tabId);
  if (!ghostTabs[key]) {
    ghostTabs[key] = {
      tabId: Number(tabId),
      hosts: [],
      origins: [],
      urls: [],
      createdAt: Date.now(),
    };
  }
  if (initialUrl) {
    recordGhostTabVisit(ghostTabs, tabId, initialUrl);
  }
  return ghostTabs[key];
}

export function recordGhostTabVisit(ghostTabs, tabId, url) {
  const key = String(tabId);
  const entry = ghostTabs[key];
  if (!entry || isInternalUrl(url)) return false;

  const host = normalizeHost(url);
  const origin = extractOrigin(url);
  let changed = false;

  if (host && !entry.hosts.includes(host)) {
    entry.hosts.push(host);
    changed = true;
  }
  if (origin && !entry.origins.includes(origin)) {
    entry.origins.push(origin);
    changed = true;
  }
  if (!entry.urls.includes(url)) {
    entry.urls.push(url);
    if (entry.urls.length > 500) entry.urls.shift();
    changed = true;
  }
  return changed;
}

export function isGhostTab(ghostTabs, tabId) {
  if (!ghostTabs || tabId === undefined || tabId === null) return false;
  return Boolean(ghostTabs[String(tabId)]);
}

export function isHostMatchedByGhost(rawHostOrDomain, ghostTabs) {
  if (!ghostTabs || typeof ghostTabs !== 'object') return false;
  const target = normalizeHost(rawHostOrDomain);
  if (!target) return false;
  for (const entry of Object.values(ghostTabs)) {
    if (!entry || !Array.isArray(entry.hosts)) continue;
    for (const h of entry.hosts) {
      if (hostsShareSite(target, h)) return true;
    }
  }
  return false;
}

export function isUrlMatchedByGhost(url, ghostTabs) {
  if (!ghostTabs || typeof ghostTabs !== 'object' || isInternalUrl(url)) return false;
  for (const entry of Object.values(ghostTabs)) {
    if (!entry) continue;
    if (Array.isArray(entry.urls) && entry.urls.includes(url)) return true;
  }
  return isHostMatchedByGhost(url, ghostTabs);
}

// Computes exact URLs, hosts, and origins to burn when `tabId` closes,
// while sparing hosts/origins still actively open in OTHER ghost tabs.
export function collectBurnTargetsForTab(ghostTabs, tabId) {
  const key = String(tabId);
  const entry = ghostTabs?.[key];
  if (!entry) {
    return { urls: [], hosts: [], origins: [] };
  }

  const otherEntries = Object.entries(ghostTabs)
    .filter(([k]) => k !== key)
    .map(([, v]) => v);

  const isHostStillActiveElsewhere = (h) =>
    otherEntries.some((other) => (other?.hosts || []).some((oh) => hostsShareSite(h, oh)));

  const hosts = (entry.hosts || []).filter((h) => !isHostStillActiveElsewhere(h));
  const origins = (entry.origins || []).filter((orig) => !isHostStillActiveElsewhere(orig));
  const urls = Array.from(new Set(entry.urls || []));

  return { urls, hosts, origins };
}

// Removes from burn targets any host/origin the user still has open in a REGULAR
// (non-ghost) tab, so burning a ghost tab never logs the user out of their normal
// session on the same site. URLs are kept: deleting specific ghost-visited URLs
// from history is safe either way.
export function spareActiveRegularHosts(targets, regularHosts) {
  if (!targets || !Array.isArray(regularHosts) || regularHosts.length === 0) {
    return targets;
  }
  const spared = (h) => regularHosts.some((rh) => hostsShareSite(h, rh));
  return {
    urls: targets.urls || [],
    hosts: (targets.hosts || []).filter((h) => !spared(h)),
    origins: (targets.origins || []).filter((orig) => {
      const oh = normalizeHost(orig);
      return !oh || !spared(oh);
    }),
  };
}
