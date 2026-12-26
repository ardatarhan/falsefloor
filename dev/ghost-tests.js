// In-browser unit test suite for Ghost Tab (Zero-Trace Burner Mode) engine.
import {
  collectBurnTargetsForTab,
  ensureGhostTabEntry,
  extractOrigin,
  getRegistrableDomain,
  hostsShareSite,
  isGhostTab,
  isHostMatchedByGhost,
  isInternalUrl,
  isUrlMatchedByGhost,
  normalizeHost,
  recordGhostTabVisit,
  spareActiveRegularHosts,
} from '/extension/src/ghost.js';

const results = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });

check('Internal URLs detected (about:, chrome:, moz-extension:)', isInternalUrl('about:blank') && isInternalUrl('chrome://settings') && isInternalUrl('moz-extension://abc/popup.html'));
check('HTTPS URL is not internal', !isInternalUrl('https://discord.com/channels/@me'));
check('normalizeHost strips protocol, www, dots, port', normalizeHost('https://www.Example.COM:8443/path') === 'example.com' && normalizeHost('.github.com') === 'github.com');
check('extractOrigin extracts http/https origin only', extractOrigin('https://mail.proton.me/u/0/inbox') === 'https://mail.proton.me' && extractOrigin('about:blank') === '');
check('getRegistrableDomain handles standard & co.uk TLDs', getRegistrableDomain('sub.mail.proton.me') === 'proton.me' && getRegistrableDomain('shop.bbc.co.uk') === 'bbc.co.uk');
check('hostsShareSite matches subdomains and cookie domains', hostsShareSite('.discord.com', 'ptb.discord.com') && hostsShareSite('mail.proton.me', 'account.proton.me'));
check('hostsShareSite rejects unrelated or spoofed hosts', !hostsShareSite('evil-discord.com', 'discord.com') && !hostsShareSite('github.com', 'gitlab.com'));

const ghostTabs = {};
ensureGhostTabEntry(ghostTabs, 101, 'about:blank');
check('isGhostTab returns true for registered tabId', isGhostTab(ghostTabs, 101) && !isGhostTab(ghostTabs, 999));
check('Internal initial URL is not added to ghost hosts/urls', ghostTabs['101'].hosts.length === 0 && ghostTabs['101'].urls.length === 0);

recordGhostTabVisit(ghostTabs, 101, 'https://discord.com/login');
recordGhostTabVisit(ghostTabs, 101, 'https://cdn.discord.com/app');
check('Ghost tab records visited hosts, origins, and URLs', ghostTabs['101'].hosts.length === 2 && ghostTabs['101'].urls.length === 2);
check('Cookie domain .discord.com matches active ghost tab', isHostMatchedByGhost('.discord.com', ghostTabs));
check('Unrelated cookie domain .github.com does NOT match ghost tab', !isHostMatchedByGhost('.github.com', ghostTabs));
check('Visited URL and same-site URL match ghost tab', isUrlMatchedByGhost('https://discord.com/login', ghostTabs) && isUrlMatchedByGhost('https://ptb.discord.com/app', ghostTabs));
check('Unrelated URL does NOT match ghost tab', !isUrlMatchedByGhost('https://github.com/settings', ghostTabs));

// Multi-tab overlap: open Ghost Tab 102 also on discord.com + reddit.com
ensureGhostTabEntry(ghostTabs, 102, 'https://discord.com/channels/@me');
recordGhostTabVisit(ghostTabs, 102, 'https://www.reddit.com/r/privacy');

const targets101 = collectBurnTargetsForTab(ghostTabs, 101);
check('Closing Ghost Tab 101 spares discord.com host because Ghost Tab 102 is still open on it', targets101.hosts.length === 0 && targets101.origins.length === 0, JSON.stringify(targets101));
check('Closing Ghost Tab 101 still burns its own visited URLs', targets101.urls.includes('https://discord.com/login'));

delete ghostTabs['101'];
const targets102 = collectBurnTargetsForTab(ghostTabs, 102);
check('Closing last Ghost Tab 102 burns both discord.com and reddit.com hosts & origins', targets102.hosts.includes('discord.com') && targets102.hosts.includes('reddit.com') && targets102.origins.includes('https://discord.com') && targets102.origins.includes('https://www.reddit.com'), JSON.stringify(targets102));

// Regular-tab sparing: user has a normal (non-ghost) discord.com tab open.
const sparedTargets = spareActiveRegularHosts(targets102, ['discord.com']);
check('Regular discord.com tab spares discord cookies & origin on ghost burn', !sparedTargets.hosts.includes('discord.com') && !sparedTargets.origins.includes('https://discord.com'), JSON.stringify(sparedTargets));
check('Regular discord.com tab does NOT spare unrelated reddit.com', sparedTargets.hosts.includes('reddit.com') && sparedTargets.origins.includes('https://www.reddit.com'), JSON.stringify(sparedTargets));
check('Sparing keeps ghost URLs for history deletion', sparedTargets.urls.length === targets102.urls.length, JSON.stringify(sparedTargets.urls));
check('Subdomain regular tab (ptb.discord.com) also spares discord.com', !spareActiveRegularHosts(targets102, ['ptb.discord.com']).hosts.includes('discord.com'));
check('Empty regular-host list leaves targets unchanged', spareActiveRegularHosts(targets102, []) === targets102);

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
fetch('/dev/results?name=ghost', { method: 'POST', body: out.innerText }).catch(() => {});
