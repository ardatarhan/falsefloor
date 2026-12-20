// 100% Offline Website Icon & Brand Resolver (Zero network requests).
// Priority:
//   1. Locally captured Firefox tab favicon (data:image/* stored encrypted inside vault.bin)
//   2. Built-in crisp brand mark library (Proton, Spotify, Discord, GitHub, Google, etc.)
//   3. Crisp Globe SVG for IP addresses & unknown domains (Bitwarden-style)

const SVG_NS = 'http://www.w3.org/2000/svg';

function cleanHost(input) {
  if (!input) return '';
  let s = String(input).trim().toLowerCase();
  if (/^https?:\/\//i.test(s)) {
    try {
      s = new URL(s).hostname.toLowerCase();
    } catch {
      s = s.replace(/^https?:\/\//i, '').split('/')[0];
    }
  } else if (s.includes('/')) {
    s = s.split('/')[0];
  }
  return s.replace(/^www\./, '').replace(/:\d+$/, '');
}

function isIpOrLocal(host) {
  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.local')) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(':')) return true; // IPv6
  return false;
}

function findCachedFavicon(favicons, host, title) {
  if (!favicons || typeof favicons !== 'object') return null;
  if (host) {
    if (favicons[host]) return favicons[host];
    // Try parent domain (e.g. accounts.spotify.com -> spotify.com)
    const parts = host.split('.');
    if (parts.length > 2) {
      const parent = parts.slice(-2).join('.');
      if (favicons[parent]) return favicons[parent];
    }
    // Check any cached subdomain matching registrable host
    const base = parts.length >= 2 ? parts.slice(-2).join('.') : host;
    for (const [k, v] of Object.entries(favicons)) {
      if (k === base || k.endsWith(`.${base}`)) return v;
    }
  }
  if (title) {
    const low = String(title).toLowerCase().replace(/[^a-z0-9]/g, '');
    if (low.length >= 4) {
      for (const [k, v] of Object.entries(favicons)) {
        const kBase = k.split('.')[0].replace(/[^a-z0-9]/g, '');
        if (kBase && (kBase === low || low.includes(kBase))) return v;
      }
    }
  }
  return null;
}

// Built-in crisp brand icon definitions: [matcherRegex, bg, fg, svgShapes | monogramText]
const BRANDS = [
  {
    match: /\bbitwarden\b/,
    bg: 'rgba(23, 93, 220, 0.18)',
    fg: '#6b9bff',
    paths: [
      ['path', { d: 'M5 3.5h14v8.2c0 4.3-3.2 7.3-7 8.8-3.8-1.5-7-4.5-7-8.8V3.5z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M12 5.5v13c2.8-1.3 5-3.6 5-6.8V5.5h-5z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\b1password\b|1password\.com/,
    bg: 'rgba(5, 114, 236, 0.18)',
    fg: '#5aa2ff',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '8.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['rect', { x: '10.8', y: '7', width: '2.4', height: '10', rx: '1.2', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\blastpass\b/,
    bg: 'rgba(211, 45, 39, 0.18)',
    fg: '#ff6a62',
    paths: [
      ['circle', { cx: '6.5', cy: '12', r: '2', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '11.5', cy: '12', r: '2', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '16.5', cy: '12', r: '2', fill: 'currentColor', stroke: 'none' }],
      ['line', { x1: '20.5', y1: '7.5', x2: '20.5', y2: '16.5', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bkeepass(xc)?\b/,
    bg: 'rgba(108, 192, 112, 0.16)',
    fg: '#7fd283',
    paths: [
      ['circle', { cx: '8', cy: '15', r: '4', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['path', { d: 'M10.8 12.2L20 3M17 6l3 3M14 9l2 2', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bdashlane\b/,
    bg: 'rgba(45, 212, 191, 0.15)',
    fg: '#4fd8c4',
    paths: [
      ['path', { d: 'M6 5h6.2a6.8 6.8 0 0 1 0 14H6V5z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M9.5 9.2h2.4a2.8 2.8 0 0 1 0 5.6H9.5V9.2z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bfirefox\b|about:logins/,
    bg: 'rgba(255, 113, 57, 0.16)',
    fg: '#ff8a4c',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '8.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['path', { d: 'M8 8.5c1.2-1 2.6-1.5 4-1.5a5 5 0 0 1 5 5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\b(chrome|chromium)\b/,
    bg: 'rgba(66, 133, 244, 0.15)',
    fg: '#6ea6ff',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '8.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['circle', { cx: '12', cy: '12', r: '3.2', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['path', { d: 'M12 8.8h8M9.2 13.6l-4 6.9M14.8 13.6l-4 6.9', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bproton(mail|vpn|pass|drive)?\b|proton\.me/,
    bg: 'rgba(109, 74, 255, 0.16)',
    fg: '#8b6eff',
    paths: [
      ['path', { d: 'M7 4h6.5a5 5 0 0 1 0 10H10v6H7V4zm3 3v4h3.5a2 2 0 0 0 0-4H10z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bspotify\b/,
    bg: 'rgba(29, 185, 84, 0.16)',
    fg: '#1ed760',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '9.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6' }],
      ['path', { d: 'M7.5 9.8c2.8-.8 6.4-.6 9 .8', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' }],
      ['path', { d: 'M8.4 12.7c2.2-.6 5-.4 7 .7', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6', 'stroke-linecap': 'round' }],
      ['path', { d: 'M9.3 15.4c1.6-.4 3.6-.3 5 .5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bdiscord\b/,
    bg: 'rgba(88, 101, 242, 0.18)',
    fg: '#7289ff',
    paths: [
      ['path', { d: 'M18.9 5.3A15 15 0 0 0 15.2 4l-.4.9a13 13 0 0 0-5.6 0L8.8 4A15 15 0 0 0 5.1 5.3C2.8 8.7 2.2 12 2.5 15.3A15 15 0 0 0 7 17.6l1-1.6-1.5-.7.4-.3c2.9 1.3 6.3 1.3 9.2 0l.4.3-1.5.7 1 1.6a15 15 0 0 0 4.5-2.3c.4-3.8-.6-7.1-2.6-10z', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '9.3', cy: '11.8', r: '1.3', fill: '#0d111a', stroke: 'none' }],
      ['circle', { cx: '14.7', cy: '11.8', r: '1.3', fill: '#0d111a', stroke: 'none' }],
    ],
  },
  {
    match: /\bgithub\b/,
    bg: 'rgba(240, 246, 252, 0.12)',
    fg: '#f0f6fc',
    paths: [
      ['path', { d: 'M12 2.5A9.5 9.5 0 0 0 9 21c.5.1.7-.2.7-.5v-1.8c-2.7.6-3.3-1.1-3.3-1.1-.4-1.1-1.1-1.4-1.1-1.4-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.3 1.1 2.9.8.1-.6.3-1.1.6-1.3-2.2-.2-4.5-1.1-4.5-4.9 0-1.1.4-2 1-2.7-.1-.2-.4-1.2.1-2.6 0 0 .8-.3 2.7 1a9.4 9.4 0 0 1 4.8 0c1.9-1.3 2.7-1 2.7-1 .5 1.4.2 2.4.1 2.6.6.7 1 1.6 1 2.7 0 3.8-2.3 4.7-4.5 4.9.4.3.7.9.7 1.8v2.7c0 .3.2.6.7.5A9.5 9.5 0 0 0 12 2.5z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bgoogle\b|\bgmail\b|accounts\.google/,
    bg: 'rgba(66, 133, 244, 0.16)',
    fg: '#60a5fa',
    paths: [
      ['path', { d: 'M20.2 12.2c0-.7-.1-1.3-.2-1.9H12v3.6h4.6a4 4 0 0 1-1.7 2.6v2.2h2.8c1.6-1.5 2.5-3.7 2.5-6.5z', fill: '#4285f4', stroke: 'none' }],
      ['path', { d: 'M12 20.5c2.3 0 4.2-.8 5.7-2.1l-2.8-2.2c-.8.5-1.8.8-2.9.8-2.2 0-4.1-1.5-4.8-3.6H4.3v2.3A8.5 8.5 0 0 0 12 20.5z', fill: '#34a853', stroke: 'none' }],
      ['path', { d: 'M7.2 13.4a5.1 5.1 0 0 1 0-3.2V7.9H4.3a8.5 8.5 0 0 0 0 7.7l2.9-2.2z', fill: '#fbbc05', stroke: 'none' }],
      ['path', { d: 'M12 6.8c1.3 0 2.4.4 3.3 1.3l2.4-2.4A8.2 8.2 0 0 0 12 3.5a8.5 8.5 0 0 0-7.7 4.4l2.9 2.3c.7-2.1 2.6-3.4 4.8-3.4z', fill: '#ea4335', stroke: 'none' }],
    ],
  },
  {
    match: /\byoutube\b|youtu\.be/,
    bg: 'rgba(255, 0, 0, 0.16)',
    fg: '#ff4444',
    paths: [
      ['rect', { x: '3', y: '6', width: '18', height: '12', rx: '3.5', fill: 'currentColor', stroke: 'none' }],
      ['polygon', { points: '10,9.2 15.6,12 10,14.8', fill: '#0d111a', stroke: 'none' }],
    ],
  },
  {
    match: /\b(twitter|x\.com)\b/,
    bg: 'rgba(241, 245, 249, 0.12)',
    fg: '#f1f5f9',
    paths: [
      ['path', { d: 'M4 4l6.6 8.8L4.2 20h2l5.3-5.9L16 20h4l-6.9-9.2L19 4h-2l-4.9 5.4L8 4H4z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\binstagram\b/,
    bg: 'rgba(225, 48, 108, 0.18)',
    fg: '#f472b6',
    paths: [
      ['rect', { x: '4', y: '4', width: '16', height: '16', rx: '4.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9' }],
      ['circle', { cx: '12', cy: '12', r: '3.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9' }],
      ['circle', { cx: '16.8', cy: '7.2', r: '1', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\breddit\b/,
    bg: 'rgba(255, 69, 0, 0.18)',
    fg: '#ff5722',
    paths: [
      ['circle', { cx: '12', cy: '13.5', r: '6', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '9.8', cy: '13', r: '1', fill: '#0d111a', stroke: 'none' }],
      ['circle', { cx: '14.2', cy: '13', r: '1', fill: '#0d111a', stroke: 'none' }],
      ['path', { d: 'M12 7.5l1.4-3.5 3 .8', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6', 'stroke-linecap': 'round' }],
      ['circle', { cx: '17.2', cy: '5', r: '1.2', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bnetflix\b/,
    bg: 'rgba(229, 9, 20, 0.18)',
    fg: '#ef4444',
    paths: [
      ['path', { d: 'M7.2 4h2.6l4.4 10.6V4h2.6v16h-2.6L9.8 9.4V20H7.2V4z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bsteam\b|steampowered/,
    bg: 'rgba(102, 192, 244, 0.16)',
    fg: '#66c0f4',
    paths: [
      ['circle', { cx: '14.5', cy: '9.5', r: '3.8', fill: 'none', stroke: 'currentColor', 'stroke-width': '2' }],
      ['circle', { cx: '8.5', cy: '15.5', r: '2.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '2' }],
      ['line', { x1: '10.4', y1: '13.6', x2: '12.2', y2: '11.8', stroke: 'currentColor', 'stroke-width': '2.2' }],
    ],
  },
  {
    match: /\btwitch\b/,
    bg: 'rgba(145, 70, 255, 0.18)',
    fg: '#a855f7',
    paths: [
      ['path', { d: 'M4 3h16v11l-4 4h-3l-2.5 2.5V18H7l-3-3V3z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9', 'stroke-linejoin': 'round' }],
      ['line', { x1: '10', y1: '8', x2: '10', y2: '12', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round' }],
      ['line', { x1: '15', y1: '8', x2: '15', y2: '12', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bbinance\b/,
    bg: 'rgba(243, 186, 47, 0.18)',
    fg: '#f3ba2f',
    paths: [
      ['polygon', { points: '12,4 16,8 12,12 8,8', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['polygon', { points: '12,12 16,16 12,20 8,16', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['rect', { x: '10.6', y: '10.6', width: '2.8', height: '2.8', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\b(microsoft|outlook|hotmail|live\.com|office)\b/,
    bg: 'rgba(0, 164, 239, 0.16)',
    fg: '#38bdf8',
    paths: [
      ['rect', { x: '4', y: '4', width: '7', height: '7', fill: '#f25022', stroke: 'none' }],
      ['rect', { x: '13', y: '4', width: '7', height: '7', fill: '#7fba00', stroke: 'none' }],
      ['rect', { x: '4', y: '13', width: '7', height: '7', fill: '#00a4ef', stroke: 'none' }],
      ['rect', { x: '13', y: '13', width: '7', height: '7', fill: '#ffb900', stroke: 'none' }],
    ],
  },
  {
    match: /\b(apple|icloud)\b/,
    bg: 'rgba(226, 232, 240, 0.14)',
    fg: '#e2e8f0',
    paths: [
      ['path', { d: 'M15.6 12.6c0-2 1.6-3 1.7-3.1-1-1.4-2.4-1.6-2.9-1.6-1.2-.1-2.4.7-3 .7-.6 0-1.6-.7-2.6-.7-1.4 0-2.6.8-3.3 2-1.4 2.4-.4 6 1 8 .7 1 1.5 2 2.5 2 1 0 1.4-.6 2.6-.6 1.2 0 1.5.6 2.6.6 1.1 0 1.8-1 2.4-2 .8-1.1 1.1-2.2 1.1-2.3-.1 0-2.1-.8-2.1-3z', fill: 'currentColor', stroke: 'none' }],
      ['path', { d: 'M13.6 6.4c.5-.7.9-1.6.8-2.5-.8 0-1.7.5-2.3 1.2-.5.6-.9 1.5-.8 2.4.9.1 1.8-.4 2.3-1.1z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\btelegram\b|t\.me/,
    bg: 'rgba(38, 165, 228, 0.18)',
    fg: '#38bdf8',
    paths: [
      ['path', { d: 'M20 4L3 11l5.5 2L18 7.5 10.8 14.3 11 19l3.3-3.2L18 18.5 20 4z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bwhatsapp\b/,
    bg: 'rgba(37, 211, 102, 0.16)',
    fg: '#25d366',
    paths: [
      ['path', { d: 'M12 3a9 9 0 0 0-7.8 13.5L3 21l4.7-1.2A9 9 0 1 0 12 3z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9' }],
      ['path', { d: 'M9 9.5c.3 2 2.5 4.2 4.5 4.5l1.2-1.2 1.8.8-.4 1.6c-3 .3-6.6-3.3-6.3-6.3l1.6-.4.8 1.8-1.2 1.2z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\b(openai|chatgpt)\b/,
    bg: 'rgba(16, 163, 127, 0.18)',
    fg: '#34d399',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '7.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['polygon', { points: '12,7 16.3,9.5 16.3,14.5 12,17 7.7,14.5 7.7,9.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6' }],
    ],
  },
  {
    match: /\bcloudflare\b/,
    bg: 'rgba(243, 128, 32, 0.18)',
    fg: '#fb923c',
    paths: [
      ['path', { d: 'M6.5 17h11a3.5 3.5 0 0 0 .5-7 5 5 0 0 0-9.6-1.2A3.5 3.5 0 0 0 6.5 17z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bmullvad\b/,
    bg: 'rgba(255, 205, 0, 0.16)',
    fg: '#facc15',
    paths: [
      ['path', { d: 'M4.5 19V5.5L12 13l7.5-7.5V19', fill: 'none', stroke: 'currentColor', 'stroke-width': '2.1', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
      ['circle', { cx: '12', cy: '17.5', r: '1.5', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bgitlab\b/,
    bg: 'rgba(252, 109, 38, 0.18)',
    fg: '#fb923c',
    paths: [
      ['path', { d: 'M12 20L4 12.6l2.4-7.6L9 11h6l2.6-6 2.4 7.6L12 20z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linejoin': 'round' }],
    ],
  },
  {
    match: /\b(anthropic|claude)\b/,
    bg: 'rgba(217, 119, 87, 0.18)',
    fg: '#e69573',
    paths: [
      ['path', { d: 'M12 3.5v17M3.5 12h17M6 6l12 12M18 6L6 18', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bstripe\b/,
    bg: 'rgba(99, 91, 255, 0.18)',
    fg: '#818cf8',
    paths: [
      ['path', { d: 'M15.2 8.2c0-.9-.9-1.5-2.6-1.5-1.9 0-3.4.7-3.4 2.1 0 2.7 6.3 1.9 6.3 5.7 0 2.3-1.9 3.6-4.7 3.6-1.7 0-3.3-.4-4.3-1v-2.6c1 .7 2.5 1.2 4.1 1.2 1.3 0 2.1-.5 2.1-1.4 0-2.6-6.2-1.7-6.2-5.6 0-2.4 1.8-3.9 4.5-3.9 1.6 0 3 .4 4.2 1v2.4z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bslack\b/,
    bg: 'rgba(74, 21, 75, 0.28)',
    fg: '#e879f9',
    paths: [
      ['line', { x1: '9.5', y1: '4.5', x2: '9.5', y2: '19.5', stroke: '#36c5f0', 'stroke-width': '2', 'stroke-linecap': 'round' }],
      ['line', { x1: '14.5', y1: '4.5', x2: '14.5', y2: '19.5', stroke: '#2eb67d', 'stroke-width': '2', 'stroke-linecap': 'round' }],
      ['line', { x1: '4.5', y1: '9.5', x2: '19.5', y2: '9.5', stroke: '#ecb22e', 'stroke-width': '2', 'stroke-linecap': 'round' }],
      ['line', { x1: '4.5', y1: '14.5', x2: '19.5', y2: '14.5', stroke: '#e01e5a', 'stroke-width': '2', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bvercel\b/,
    bg: 'rgba(241, 245, 249, 0.12)',
    fg: '#f8fafc',
    paths: [
      ['polygon', { points: '12,4.5 20.5,19 3.5,19', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bfigma\b/,
    bg: 'rgba(162, 89, 255, 0.16)',
    fg: '#c084fc',
    paths: [
      ['rect', { x: '7', y: '3.5', width: '5', height: '5.5', rx: '2.5', fill: '#f24e1e', stroke: 'none' }],
      ['rect', { x: '12', y: '3.5', width: '5', height: '5.5', rx: '2.5', fill: '#ff7262', stroke: 'none' }],
      ['rect', { x: '7', y: '9', width: '5', height: '5.5', rx: '2.5', fill: '#a259ff', stroke: 'none' }],
      ['circle', { cx: '14.5', cy: '11.75', r: '2.75', fill: '#1abcfe', stroke: 'none' }],
      ['rect', { x: '7', y: '14.5', width: '5', height: '5.5', rx: '2.5', fill: '#0acf83', stroke: 'none' }],
    ],
  },
  {
    match: /\bnotion\b/,
    bg: 'rgba(241, 245, 249, 0.12)',
    fg: '#f1f5f9',
    paths: [
      ['rect', { x: '4.5', y: '4.5', width: '15', height: '15', rx: '2.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['path', { d: 'M8.5 15.5v-7l7 7v-7', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  {
    match: /\blinear\b/,
    bg: 'rgba(94, 106, 210, 0.18)',
    fg: '#818cf8',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '8.2', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['path', { d: 'M6 14.5L9.5 18M7.5 11.5L12.5 16.5M9.5 8.5L15.5 14.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\btailscale\b/,
    bg: 'rgba(148, 163, 184, 0.16)',
    fg: '#e2e8f0',
    paths: [
      ['circle', { cx: '7', cy: '7', r: '1.6', fill: 'currentColor', opacity: '0.45', stroke: 'none' }],
      ['circle', { cx: '12', cy: '7', r: '1.6', fill: 'currentColor', opacity: '0.45', stroke: 'none' }],
      ['circle', { cx: '17', cy: '7', r: '1.6', fill: 'currentColor', opacity: '0.45', stroke: 'none' }],
      ['circle', { cx: '7', cy: '12', r: '1.6', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '12', cy: '12', r: '1.6', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '17', cy: '12', r: '1.6', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '7', cy: '17', r: '1.6', fill: 'currentColor', opacity: '0.45', stroke: 'none' }],
      ['circle', { cx: '12', cy: '17', r: '1.6', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '17', cy: '17', r: '1.6', fill: 'currentColor', opacity: '0.45', stroke: 'none' }],
    ],
  },
  {
    match: /\bdocker\b/,
    bg: 'rgba(13, 183, 237, 0.16)',
    fg: '#38bdf8',
    paths: [
      ['rect', { x: '6', y: '9.5', width: '2.5', height: '2.5', fill: 'currentColor', stroke: 'none' }],
      ['rect', { x: '9.5', y: '9.5', width: '2.5', height: '2.5', fill: 'currentColor', stroke: 'none' }],
      ['rect', { x: '13', y: '9.5', width: '2.5', height: '2.5', fill: 'currentColor', stroke: 'none' }],
      ['rect', { x: '9.5', y: '6.2', width: '2.5', height: '2.5', fill: 'currentColor', stroke: 'none' }],
      ['path', { d: 'M3.5 13.5h15.2c1.2 0 1.8-.8 2.1-1.5-.8-.5-1.7-.4-2.1 0 .2-1.1-.3-2-1-2.5-.5.8-.7 1.8-.3 2.5H3.5c0 4 2.8 6.8 7.5 6.8 4.4 0 7.6-2.2 8.7-5.3', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  {
    match: /\bsignal\b/,
    bg: 'rgba(58, 118, 240, 0.18)',
    fg: '#60a5fa',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '7.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-dasharray': '3.5 2.5' }],
      ['path', { d: 'M12 7a5 5 0 1 0 2.8 9.1L17 16.7l-.6-2.2A5 5 0 0 0 12 7z', fill: 'currentColor', stroke: 'none' }],
    ],
  },
  {
    match: /\bepic\s*games\b|epicgames\.com/,
    bg: 'rgba(226, 232, 240, 0.14)',
    fg: '#e2e8f0',
    paths: [
      ['path', { d: 'M5.5 3.5h13v13L12 20.5 5.5 16.5v-13z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M9.5 8h5M9.5 11.5h4M9.5 15h5M9.5 8v7', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bnextcloud\b/,
    bg: 'rgba(0, 130, 201, 0.18)',
    fg: '#38bdf8',
    paths: [
      ['circle', { cx: '6.5', cy: '12', r: '2.6', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['circle', { cx: '12', cy: '12', r: '3.6', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['circle', { cx: '17.5', cy: '12', r: '2.6', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
    ],
  },
  {
    match: /\b(tuta|tutanota)\b/,
    bg: 'rgba(132, 0, 16, 0.24)',
    fg: '#f87171',
    paths: [
      ['rect', { x: '4', y: '5.5', width: '16', height: '13', rx: '2.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['path', { d: 'M5 7l7 5.5L19 7', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  {
    match: /\bfastmail\b/,
    bg: 'rgba(59, 130, 246, 0.18)',
    fg: '#60a5fa',
    paths: [
      ['path', { d: 'M4 7.5L12 13l8-5.5V17a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 17V7.5z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M4 7.5A1.5 1.5 0 0 1 5.5 6h13A1.5 1.5 0 0 1 20 7.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
    ],
  },
  {
    match: /\bcoinbase\b/,
    bg: 'rgba(0, 82, 255, 0.2)',
    fg: '#60a5fa',
    paths: [
      ['circle', { cx: '12', cy: '12', r: '8.2', fill: 'none', stroke: 'currentColor', 'stroke-width': '2' }],
      ['path', { d: 'M14.8 9.2a4 4 0 1 0 0 5.6', fill: 'none', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round' }],
    ],
  },
  {
    match: /\bhepsiburada\b/,
    bg: 'rgba(255, 96, 0, 0.18)',
    fg: '#fb923c',
    text: 'HB',
  },
  {
    match: /\btrendyol\b/,
    bg: 'rgba(242, 122, 26, 0.18)',
    fg: '#f97316',
    text: 'TY',
  },
  {
    match: /\byemeksepeti\b/,
    bg: 'rgba(250, 0, 80, 0.18)',
    fg: '#fb7185',
    text: 'YS',
  },
  {
    match: /\bwikipedia\b/,
    bg: 'rgba(226, 232, 240, 0.12)',
    fg: '#e2e8f0',
    text: 'W',
  },
  {
    match: /\blinkedin\b/,
    bg: 'rgba(10, 102, 194, 0.2)',
    fg: '#60a5fa',
    paths: [
      ['rect', { x: '4', y: '4', width: '16', height: '16', rx: '3', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8' }],
      ['circle', { cx: '8.5', cy: '8.5', r: '1', fill: 'currentColor', stroke: 'none' }],
      ['line', { x1: '8.5', y1: '11', x2: '8.5', y2: '16', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' }],
      ['path', { d: 'M12 16v-5m0 1.8a2 2 0 0 1 3.8.7V16', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  {
    match: /\b(amazon|aws)\b/,
    bg: 'rgba(255, 153, 0, 0.18)',
    fg: '#fbbf24',
    paths: [
      ['path', { d: 'M5.5 15.2c3.8 2.4 9.2 2.4 13 0', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9', 'stroke-linecap': 'round' }],
      ['path', { d: 'M16.5 14l2.4 1-.6 2.5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M8.5 11.5l3.5-5.5 3.5 5.5M9.8 9.8h4.4', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  {
    match: /\bpaypal\b/,
    bg: 'rgba(0, 112, 186, 0.2)',
    fg: '#38bdf8',
    paths: [
      ['path', { d: 'M8 19l1.8-13h5.2a3.2 3.2 0 0 1 0 6.4H11', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M11 19l1.2-8.5h3.8a2.5 2.5 0 0 1 0 5h-3', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6', opacity: '0.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
];

function createGlobeSvg() {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.75');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  const shapes = [
    ['circle', { cx: '12', cy: '12', r: '9' }],
    ['line', { x1: '3', y1: '12', x2: '21', y2: '12' }],
    ['path', { d: 'M12 3a13 13 0 0 1 3.6 9A13 13 0 0 1 12 21a13 13 0 0 1-3.6-9A13 13 0 0 1 12 3z' }],
  ];
  for (const [tag, attrs] of shapes) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  }
  return svg;
}

function createBrandSvg(brand) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  for (const [tag, attrs] of brand.paths) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  }
  return svg;
}

const FALLBACK_COLORS = ['av-emerald', 'av-cyan', 'av-indigo', 'av-amber', 'av-rose', 'av-violet'];

export function makeSiteIcon({ title = '', url = '', domain = '', favicons = null, preferGlobe = false } = {}) {
  const host = cleanHost(domain || url || (/\./.test(title) ? title : ''));
  const wrap = document.createElement('div');
  wrap.className = 'site-icon';

  // 1. Real locally captured tab favicon (100% offline data:image/* URI from encrypted vault!)
  const cachedDataUrl = findCachedFavicon(favicons, host, title);
  if (cachedDataUrl && /^data:image\//i.test(cachedDataUrl)) {
    wrap.classList.add('site-icon-img');
    const img = document.createElement('img');
    img.src = cachedDataUrl;
    img.alt = '';
    img.addEventListener('error', () => {
      wrap.textContent = '';
      wrap.classList.remove('site-icon-img');
      wrap.classList.add('site-icon-globe');
      wrap.appendChild(createGlobeSvg());
    });
    wrap.appendChild(img);
    return wrap;
  }

  // 2. Crisp Globe SVG for IP addresses & local hosts (e.g. 192.0.2.x)
  if (isIpOrLocal(host) || isIpOrLocal(cleanHost(title))) {
    wrap.classList.add('site-icon-globe');
    wrap.appendChild(createGlobeSvg());
    return wrap;
  }

  // 3. Built-in offline vector brand icons
  const searchStr = `${host} ${title}`.toLowerCase();
  for (const brand of BRANDS) {
    if (brand.match.test(searchStr)) {
      wrap.style.background = brand.bg;
      wrap.style.color = brand.fg;
      if (brand.paths) {
        wrap.appendChild(createBrandSvg(brand));
      } else {
        wrap.classList.add('site-icon-letter');
        wrap.textContent = brand.text;
      }
      return wrap;
    }
  }

  // 4. Clean Globe icon for URLs/domains (or refined letter avatar for non-URL items like Notes)
  if (preferGlobe || host) {
    wrap.classList.add('site-icon-globe');
    wrap.appendChild(createGlobeSvg());
    return wrap;
  }

  const clean = (title || '?').trim();
  let hash = 0;
  for (let i = 0; i < clean.length; i++) hash = (hash * 31 + clean.charCodeAt(i)) >>> 0;
  wrap.classList.add('site-icon-letter', FALLBACK_COLORS[hash % FALLBACK_COLORS.length]);
  wrap.textContent = (clean[0] || '?').toUpperCase();
  return wrap;
}
