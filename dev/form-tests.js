// In-browser test-suite for shared modal form fields (dev only).
import { createFormField } from '/extension/src/form-field.js';

const results = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });

const out = document.getElementById('out');
const stage = document.createElement('div');
document.body.appendChild(stage);

try {
  const t = (key) => `[${key}]`;
  const passwordWrap = createFormField('Password', 'password', 'secret-value', 'password', 'Strong password', true, t);
  stage.appendChild(passwordWrap);
  const input = passwordWrap.querySelector('input');
  const label = passwordWrap.querySelector('label');
  const toggle = passwordWrap.querySelector('.pw-eye');

  check('Password field is masked by default', input?.type === 'password', input?.type);
  check('Label is bound to the input id', label?.htmlFor === input?.id && input?.id === 'modal-field-password');
  check('Password field keeps required/placeholder/value', input?.required && input?.placeholder === 'Strong password' && input?.value === 'secret-value');
  check('Password field suggests new-password autocomplete', input?.autocomplete === 'new-password', input?.autocomplete);
  check('Password toggle is a non-submitting button', toggle?.type === 'button');
  check('Toggle starts with Show label', toggle?.title === '[Show]' && toggle?.getAttribute('aria-pressed') === 'false', `${toggle?.title}/${toggle?.getAttribute('aria-pressed')}`);
  check('Masked toggle shows the open-eye icon', toggle?.querySelector('circle') !== null);

  toggle.click();
  check('Toggle reveals the password', input.type === 'text' && passwordWrap.classList.contains('revealed'), input.type);
  check('Toggle switches to Hide label', toggle.title === '[Hide]' && toggle.getAttribute('aria-pressed') === 'true');
  check('Revealed toggle shows the crossed-eye icon', toggle.querySelector('circle') === null && toggle.querySelectorAll('path').length === 3);
  check('Reveal preserves the value', input.value === 'secret-value');

  toggle.click();
  check('Second toggle masks again', input.type === 'password' && !passwordWrap.classList.contains('revealed'));
  check('Toggle switches back to Show label', toggle.title === '[Show]' && toggle.getAttribute('aria-pressed') === 'false');

  const textWrap = createFormField('Title', 'title', 'Example', 'text', '', false, t);
  check('Text fields render without a password toggle',
    textWrap.querySelector('input')?.type === 'text' && textWrap.querySelector('.pw-eye') === null);

  const areaWrap = createFormField('Notes', 'notes', 'line', 'textarea', '', false, t);
  check('Textarea fields still render a textarea', areaWrap.querySelector('textarea')?.value === 'line');
} catch (error) {
  results.push({ name: 'form field suite (exception)', ok: false, detail: `${error?.name}: ${error?.message}` });
}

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
fetch('/dev/results?name=form', { method: 'POST', body: out.innerText }).catch(() => {});
