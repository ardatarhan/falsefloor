// Only bundled files; never use an entry's URL as an image source.
const svgNS = 'http://www.w3.org/2000/svg';
const sprite = new URL('./art/icons.svg', import.meta.url).href;
const domains = new Map(Object.entries({
  'google.com':'google', 'gmail.com':'google', 'github.com':'github', 'apple.com':'apple',
  'icloud.com':'apple', 'spotify.com':'spotify', 'discord.com':'discord', 'discord.gg':'discord',
  'steamcommunity.com':'steam', 'steampowered.com':'steam', 'netflix.com':'netflix',
  'nvidia.com':'nvidia', 'amazon.com':'amazon', 'amazon.com.tr':'amazon', 'amazon.de':'amazon',
  'amazon.fr':'amazon', 'amazon.es':'amazon', 'amazon.co.uk':'amazon',
}));
const types = {passwords:'key-round', bookmarks:'bookmark', notes:'notebook', cards:'credit-card',
  identities:'contact', files:'file', totp:'timer', passkeys:'fingerprint'};

export function icon(name) {
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('glyph');
  const use = document.createElementNS(svgNS, 'use');
  use.setAttribute('href', sprite + '#' + name);
  svg.append(use);
  return svg;
}

function brand(url) {
  if (!url) return;
  let host;
  try { host = new URL(/^https?:\/\//i.test(url) ? url : 'https://' + url).hostname; }
  catch { return; }
  while (host.includes('.')) {
    if (domains.has(host)) return domains.get(host);
    host = host.slice(host.indexOf('.') + 1);
  }
}

export function logo(field, item) {
  const tile = document.createElement('span');
  tile.className = 'service-logo';
  tile.setAttribute('aria-hidden', 'true');
  const name = brand(item.url);
  if (name) {
    const img = document.createElement('img');
    img.alt = '';
    img.src = new URL('./art/' + name + (name === 'google' ? '.png' : '.svg'), import.meta.url).href;
    tile.append(img);
  } else tile.append(icon(types[field] || 'globe'));
  return tile;
}
