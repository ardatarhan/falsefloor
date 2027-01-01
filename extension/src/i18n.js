// Catalog entries are indexed in this order; English is the source string.
const languages = ['tr', 'de', 'fr', 'es', 'ru'];
const preferenceKey = 'uiLanguage';
let language = 'en';
let column = -1;

export function resolveLanguage(preference, browserLanguage) {
  if (preference === 'en' || languages.includes(preference)) return preference;
  const base = browserLanguage?.split('-', 1)[0].toLowerCase();
  return languages.includes(base) ? base : 'en';
}

const extension = () => globalThis.browser ?? globalThis.chrome;
const browserLanguage = api => api.i18n?.getUILanguage() || globalThis.navigator?.language;
export const locale = () => language;

async function preference(api) {
  try {
    const value = (await api.storage.local.get(preferenceKey))[preferenceKey];
    if (value === 'en' || languages.includes(value)) return value;
  } catch {
    // A settings read failure must not block unlocking or recovery.
  }
  return 'auto';
}

export async function readLanguage(api = extension()) {
  return resolveLanguage(await preference(api), browserLanguage(api));
}

function applyLanguage(value, api) {
  language = resolveLanguage(value, browserLanguage(api));
  column = languages.indexOf(language);
  if (globalThis.document) document.documentElement.lang = language;
  return value;
}

export async function initLanguage(api = extension()) {
  return applyLanguage(await preference(api), api);
}

export async function setLanguage(value, api = extension()) {
  if (value !== 'auto' && value !== 'en' && !languages.includes(value)) throw new RangeError('Unsupported language');
  await api.storage.local.set({[preferenceKey]:value});
  return applyLanguage(value, api);
}

function translateAt(messages, index, key, values) {
  const text = index >= 0 && Object.hasOwn(messages, key) ? messages[key][index] : key;
  if (!values) return text;
  return text.replace(/\{(\w+)\}/g, (token, name) => Object.hasOwn(values, name) ? String(values[name]) : token);
}

export function translator(messages) {
  return (key, values) => translateAt(messages, column, key, values);
}

// Explicit language lookup for the background worker, which has no shared UI column.
export function translatorFor(messages, language) {
  const index = languages.indexOf(language);
  return (key, values) => translateAt(messages, index, key, values);
}

// Capture only initial markup. Never scan vault records, form values or injected DOM.
export function translatePage(messages) {
  const t = translator(messages);
  const bindings = [];
  const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const source = node.data;
    const key = source.trim();
    if (Object.hasOwn(messages, key)) {
      bindings.push(() => { node.data = source.replace(key, () => t(key)); });
    }
  }
  for (const attr of ['title','placeholder','aria-label','alt']) {
    for (const el of document.querySelectorAll(`[${attr}]`)) {
      const key = el.getAttribute(attr);
      if (Object.hasOwn(messages, key)) bindings.push(() => el.setAttribute(attr, t(key)));
    }
  }
  const refresh = () => { for (const render of bindings) render(); };
  refresh();
  return refresh;
}
