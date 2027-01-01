const SVG_NS = 'http://www.w3.org/2000/svg';

function eyeIcon(hidden) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  const shape = (tag, attrs) => {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    svg.appendChild(node);
  };
  if (hidden) {
    shape('path', { d: 'M3 3l18 18' });
    shape('path', { d: 'M10.6 5.1A10.5 10.5 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6A16.7 16.7 0 0 0 2 12s3.6 7 10 7a9.8 9.8 0 0 0 4.3-1' });
    shape('path', { d: 'M9.9 9.9a3 3 0 0 0 4.2 4.2' });
  } else {
    shape('path', { d: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z' });
    shape('circle', { cx: '12', cy: '12', r: '3' });
  }
  return svg;
}

export function createFormField(labelText, name, value = '', type = 'text', placeholder = '', required = false, t = (key) => key) {
  const wrap = document.createElement('div');
  wrap.className = 'field';
  const lbl = document.createElement('label');
  lbl.textContent = labelText;
  const el = type === 'textarea' ? document.createElement('textarea') : document.createElement('input');
  lbl.htmlFor = el.id = `modal-field-${name}`;
  if (type !== 'textarea') el.type = type;
  el.name = name;
  el.value = value || '';
  el.placeholder = placeholder;
  el.required = required;
  el.autocomplete = type === 'password' ? 'new-password' : 'off';

  if (type === 'password') {
    // Reuse the lock screen's revealed masked-field treatment inside dialogs.
    wrap.classList.add('pw-wrap');
    const row = document.createElement('div');
    row.className = 'pw-field';
    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'pw-eye';
    toggle.setAttribute('aria-pressed', 'false');
    const setState = (revealed) => {
      row.classList.toggle('revealed', revealed);
      wrap.classList.toggle('revealed', revealed);
      toggle.title = t(revealed ? 'Hide' : 'Show');
      toggle.setAttribute('aria-label', toggle.title);
      toggle.setAttribute('aria-pressed', String(revealed));
      toggle.replaceChildren(eyeIcon(revealed));
    };
    setState(false);
    toggle.addEventListener('click', () => {
      const revealed = el.type !== 'text';
      el.type = revealed ? 'text' : 'password';
      setState(revealed);
      el.focus({ preventScroll: true });
    });
    row.append(el, toggle);
    wrap.append(lbl, row);
    return wrap;
  }

  wrap.append(lbl, el);
  return wrap;
}
