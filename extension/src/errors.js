import {translator} from './i18n.js';
import messages from './messages.js';

// Translate only known diagnostics, not user content or arbitrary OS messages.
const t = translator(messages);
const prefixes = Object.keys(messages).filter(key => key.endsWith('{error}')).map(key => key.slice(0,-7));

export function translateError(text) {
  if (typeof text !== 'string') return text;
  if (Object.hasOwn(messages, text)) return t(text);
  for (const prefix of prefixes) {
    if (text.startsWith(prefix)) return t(prefix + '{error}', {error:t(text.slice(prefix.length))});
  }
  const capacity = /^Vault capacity exceeded \((\d+) \/ (\d+) bytes\)\./.exec(text);
  if (capacity) return t('Vault capacity exceeded ({used} / {limit} bytes). Remove old items to free space.', {used:capacity[1],limit:capacity[2]});
  if (text.startsWith('Invalid container size: ')) return t('Invalid container size: {size}', {size:text.slice(24)});
  return text;
}
