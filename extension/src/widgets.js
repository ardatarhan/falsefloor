import { translator } from './i18n.js';

const t = translator({
  Decrease: ['Azalt','Verringern','Diminuer','Disminuir','Уменьшить'],
  Increase: ['Artır','Erhöhen','Augmenter','Aumentar','Увеличить'],
});

// Falsefloor custom UI widgets (zero dependencies, no innerHTML).
// Replaces native-looking controls with consistent, themeable components.

const SVG_NS = 'http://www.w3.org/2000/svg';
const $ = (id) => document.getElementById(id);

function mkSvg(shapes, { stroke = 1.8, size = null } = {}) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', String(stroke));
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  if (size) {
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
  }
  for (const [tag, attrs] of shapes) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  }
  return svg;
}

const SHAPES = {
  chevron: [['polyline', { points: '6 9 12 15 18 9' }]],
  check: [['polyline', { points: '20 6 9 17 4 12' }]],
  edit: [
    ['path', { d: 'M12 20h9' }],
    ['path', { d: 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z' }],
  ],
  user: [
    ['path', { d: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2' }],
    ['circle', { cx: '12', cy: '7', r: '4' }],
  ],
  trash: [
    ['polyline', { points: '3 6 5 6 21 6' }],
    ['path', { d: 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6' }],
  ],
  link: [
    ['path', { d: 'M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7' }],
    ['path', { d: 'M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7' }],
  ],
};

export const EMPTY_ICONS = {
  vault: [
    ['rect', { x: '4', y: '10', width: '16', height: '11', rx: '2.5' }],
    ['path', { d: 'M8 10V7a4 4 0 0 1 8 0v3' }],
    ['circle', { cx: '12', cy: '15.5', r: '1.4' }],
  ],
  shield: [
    ['path', { d: 'M12 3l8 3v6c0 4.5-3.2 7.6-8 9-4.8-1.4-8-4.5-8-9V6l8-3z' }],
    ['path', { d: 'M9 12l2 2 4-4' }],
  ],
  key: [
    ['circle', { cx: '8', cy: '15', r: '4' }],
    ['path', { d: 'M10.8 12.2L20 3M17 6l3 3M14 9l2 2' }],
  ],
  cookie: [
    ['path', { d: 'M21 12.5A9 9 0 1 1 11.5 3a4.5 4.5 0 0 0 5 5 4.5 4.5 0 0 0 4.5 4.5z' }],
    ['circle', { cx: '9', cy: '11', r: '.7', fill: 'currentColor' }],
    ['circle', { cx: '14', cy: '15', r: '.7', fill: 'currentColor' }],
    ['circle', { cx: '8.5', cy: '15.5', r: '.7', fill: 'currentColor' }],
  ],
  clock: [
    ['circle', { cx: '12', cy: '12', r: '9' }],
    ['polyline', { points: '12 7 12 12 15.5 14' }],
  ],
  bookmark: [['path', { d: 'M19 21l-7-4.5L5 21V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z' }]],
  note: [
    ['path', { d: 'M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z' }],
    ['path', { d: 'M14 3v5h5M9 13h6M9 17h4' }],
  ],
  search: [
    ['circle', { cx: '11', cy: '11', r: '7' }],
    ['line', { x1: '21', y1: '21', x2: '16.65', y2: '16.65' }],
  ],
};

/* ------------------------------------------------------------------ */
/* Empty state                                                         */
/* ------------------------------------------------------------------ */
export function makeEmptyState({ icon = 'vault', title, text = '', cta = '', onCta = null, secondary = null }) {
  const wrap = document.createElement('div');
  wrap.className = 'empty-state';

  const art = document.createElement('div');
  art.className = 'empty-art';
  art.appendChild(mkSvg(EMPTY_ICONS[icon] || EMPTY_ICONS.vault, { stroke: 1.6 }));

  const t = document.createElement('div');
  t.className = 'empty-title';
  t.textContent = title;
  wrap.append(art, t);

  if (text) {
    const p = document.createElement('div');
    p.className = 'empty-text';
    p.textContent = text;
    wrap.appendChild(p);
  }
  if (cta && onCta) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-sm btn-primary empty-cta';
    b.textContent = cta;
    b.addEventListener('click', onCta);
    wrap.appendChild(b);
  }
  if (secondary && secondary.onClick) {
    const l = document.createElement('button');
    l.type = 'button';
    l.className = 'link-btn empty-secondary';
    l.textContent = secondary.label;
    l.addEventListener('click', secondary.onClick);
    wrap.appendChild(l);
  }
  return wrap;
}

/* ------------------------------------------------------------------ */
/* Floating layers (menus) — one open at a time                        */
/* ------------------------------------------------------------------ */
let openLayer = null; // { el, anchor, onClose }

export function closeFloating() {
  if (!openLayer) return;
  const { el, anchor, onClose } = openLayer;
  openLayer = null;
  if (el.dataset.transient === '1') el.remove();
  else el.classList.add('hidden');
  anchor?.parentElement?.classList.remove('open');
  if (onClose) onClose();
}

function placeFixed(el, anchor, { alignRight = true } = {}) {
  const r = anchor.getBoundingClientRect();
  el.style.position = 'fixed';
  el.style.right = 'auto';
  el.style.left = '0px';
  el.style.top = '0px';
  const w = el.offsetWidth;
  const h = el.offsetHeight;
  let left = alignRight ? r.right - w : r.left;
  left = Math.max(8, Math.min(window.innerWidth - w - 8, left));
  let top = r.bottom + 6;
  if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 6);
  el.style.left = `${left}px`;
  el.style.top = `${top}px`;
}

function registerLayer(el, anchor, onClose = null) {
  closeFloating();
  openLayer = { el, anchor, onClose };
}

document.addEventListener('mousedown', (e) => {
  if (!openLayer) return;
  const { el, anchor } = openLayer;
  if (el.contains(e.target) || anchor?.contains(e.target)) return;
  closeFloating();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && openLayer) {
    e.stopPropagation();
    closeFloating();
  }
});

/* ------------------------------------------------------------------ */
/* Row context menu                                                    */
/* ------------------------------------------------------------------ */
export function openRowMenu(anchor, items) {
  const menu = document.createElement('div');
  menu.className = 'popover';
  menu.dataset.transient = '1';
  menu.setAttribute('role', 'menu');

  for (const it of items) {
    if (it === '-') {
      const sep = document.createElement('div');
      sep.className = 'menu-sep';
      menu.appendChild(sep);
      continue;
    }
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `menu-item${it.danger ? ' danger' : ''}`;
    b.setAttribute('role', 'menuitem');
    if (it.icon && SHAPES[it.icon]) b.appendChild(mkSvg(SHAPES[it.icon]));
    b.appendChild(document.createTextNode(it.label));
    b.addEventListener('click', () => {
      closeFloating();
      it.onClick?.();
    });
    menu.appendChild(b);
  }

  document.body.appendChild(menu);
  registerLayer(menu, anchor);
  menu.style.minWidth = '188px';
  placeFixed(menu, anchor);
}

/* ------------------------------------------------------------------ */
/* Overflow menu (static markup)                                       */
/* ------------------------------------------------------------------ */
function initMoreMenu() {
  const btn = $('btn-more');
  const menu = $('more-menu');
  if (!btn || !menu) return;
  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (openLayer?.el === menu) {
      closeFloating();
      return;
    }
    menu.classList.remove('hidden');
    registerLayer(menu, btn);
  });
  menu.addEventListener('click', () => closeFloating());
  $('btn-menu-settings')?.addEventListener('click', () => {
    document.querySelector('.tab[data-tab="settings"]')?.click();
  });
}

/* ------------------------------------------------------------------ */
/* Custom select                                                       */
/* ------------------------------------------------------------------ */
function upgradeSelect(sel) {
  if (sel._cs) return;

  const wrap = document.createElement('div');
  wrap.className = 'cselect';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'cselect-btn';
  const val = document.createElement('span');
  btn.append(val, mkSvg(SHAPES.chevron, { stroke: 2 }));

  sel.parentNode.insertBefore(wrap, sel);
  wrap.append(btn, sel);
  sel.style.display = 'none';

  const refresh = () => {
    const o = sel.options[sel.selectedIndex];
    val.textContent = o ? o.textContent : '';
    const label = sel.closest('.row')?.querySelector('.row-title');
    if (label) btn.setAttribute('aria-label', `${label.textContent}: ${val.textContent}`);
  };
  refresh();
  sel._cs = { refresh };

  btn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (wrap.classList.contains('open')) {
      closeFloating();
      return;
    }
    const menu = document.createElement('div');
    menu.className = 'cselect-menu';
    menu.dataset.transient = '1';
    for (const o of sel.options) {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = `cselect-opt${o.value === sel.value ? ' selected' : ''}`;
      item.append(document.createTextNode(o.textContent), mkSvg(SHAPES.check, { stroke: 2.4 }));
      item.addEventListener('click', () => {
        sel.value = o.value;
        sel.dispatchEvent(new Event('change', { bubbles: true }));
        refresh();
        closeFloating();
      });
      menu.appendChild(item);
    }
    document.body.appendChild(menu);
    wrap.classList.add('open');
    registerLayer(menu, btn, () => wrap.classList.remove('open'));
    placeFixed(menu, btn);
  });
}

/* ------------------------------------------------------------------ */
/* Stepper (− value +)                                                 */
/* ------------------------------------------------------------------ */
function upgradeStepper(input) {
  if (input._stepper) return;
  const step = Number(input.dataset.step) || 1;
  const min = input.min !== '' ? Number(input.min) : -Infinity;
  const max = input.max !== '' ? Number(input.max) : Infinity;

  const wrap = document.createElement('div');
  wrap.className = 'stepper';
  const minus = document.createElement('button');
  minus.type = 'button';
  minus.textContent = '−';
  minus.setAttribute('aria-label', t('Decrease'));
  const plus = document.createElement('button');
  plus.type = 'button';
  plus.textContent = '+';
  plus.setAttribute('aria-label', t('Increase'));

  input.parentNode.insertBefore(wrap, input);
  wrap.append(minus, input, plus);
  input._stepper = true;

  const clamp = (n) => Math.max(min, Math.min(max, n));
  const bump = (dir) => {
    const cur = Number(input.value) || 0;
    input.value = String(clamp(cur + dir * step));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  };
  minus.addEventListener('click', () => bump(-1));
  plus.addEventListener('click', () => bump(1));
  input.addEventListener('change', () => {
    input.value = String(clamp(Number(input.value) || min || 0));
  });
}

/* ------------------------------------------------------------------ */
/* Password field helpers                                              */
/* ------------------------------------------------------------------ */
function initPasswordField() {
  const input = $('unlock-password');
  const badge = $('caps-badge');
  const eye = $('btn-toggle-unlock-vis');
  if (!input) return;

  const caps = (e) => {
    if (badge && e.getModifierState) badge.classList.toggle('hidden', !e.getModifierState('CapsLock'));
  };
  input.addEventListener('keydown', caps);
  input.addEventListener('keyup', caps);
  input.addEventListener('blur', () => badge?.classList.add('hidden'));

  eye?.addEventListener('click', () => {
    // Runs after popup.js toggled input.type
    setTimeout(() => input.closest('.pw-field')?.classList.toggle('revealed', input.type === 'text'), 0);
  });
}

/* ------------------------------------------------------------------ */
/* Theme                                                               */
/* ------------------------------------------------------------------ */
function applyTheme(name) {
  document.documentElement.setAttribute('data-theme', name);
  try {
    localStorage.setItem('ks_theme', name);
  } catch {
    // Ignore storage failures
  }
  document.querySelectorAll('.swatch').forEach((s) => {
    s.classList.toggle('active', s.dataset.themeSet === name);
    s.setAttribute('aria-pressed', String(s.dataset.themeSet === name));
  });
}

function initTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'gold';
  applyTheme(current);
  document.querySelectorAll('.swatch').forEach((s) => {
    s.addEventListener('click', () => applyTheme(s.dataset.themeSet));
  });
}

/* ------------------------------------------------------------------ */
/* Tab badges                                                          */
/* ------------------------------------------------------------------ */
export function setTabBadges({ passwords = 0, cookies = 0, history = 0 }) {
  const set = (id, n) => {
    const el = $(id);
    if (!el) return;
    el.textContent = n > 99 ? '99+' : String(n);
    el.classList.toggle('show', n > 0);
  };
  set('badge-passwords', passwords);
  set('badge-cookies', cookies);
  set('badge-history', history);
}

/* ------------------------------------------------------------------ */
export function syncWidgets() {
  for (const stepper of document.querySelectorAll('.stepper')) {
    const [minus, plus] = stepper.querySelectorAll('button');
    minus.setAttribute('aria-label', t('Decrease'));
    plus.setAttribute('aria-label', t('Increase'));
  }
  document.querySelectorAll('select[data-cselect]').forEach((s) => s._cs?.refresh());
}

export function initWidgets() {
  document.querySelectorAll('select[data-cselect]').forEach(upgradeSelect);
  document.querySelectorAll('input[data-stepper]').forEach(upgradeStepper);
  initMoreMenu();
  initPasswordField();
  initTheme();
}
