// In-browser test-suite for the Argon2id key derivation & legacy migration (dev only).
import {
  argon2idRaw,
  clearKeyCache,
  CONTAINER_SIZE,
  createContainer,
  decryptSlotDetailed,
  encryptSlot,
  KDF_ARGON2ID,
  KDF_PBKDF2,
  KdfUnavailableError,
  measureCapacity,
  openContainer,
  shredRealSlot,
  SLOT_SIZE,
  updateContainerSlot,
  validContainerSize,
} from '/extension/src/crypto.js';

const results = [];
const timings = [];
const check = (name, cond, detail = '') => results.push({ name, ok: Boolean(cond), detail: String(detail) });
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const enc = new TextEncoder();
const now = () => performance.now();

async function step(name, fn) {
  try {
    await fn();
  } catch (e) {
    results.push({ name: `${name} (exception)`, ok: false, detail: `${e?.name}: ${e?.message}` });
  }
}

const sample = { passwords: [{ id: 'a', title: 'GitHub', username: 'alice', password: 'p@ss' }], notes: [], v: 'çğışöü' };

await step('Reference vectors', async () => {
  // Generated with argon2-cffi (reference C implementation of Argon2)
  const v1 = await argon2idRaw('correct horse battery staple', Uint8Array.from({ length: 32 }, (_, i) => i), {
    iterations: 3, memorySize: 65536, parallelism: 1, hashLength: 32,
  });
  check('Argon2id vector #1 (t=3, m=64MiB)', hex(v1) === '6ed12d7d594a6ae56c7ad1725982ae0d41317bd2b239dd1e0916d913d4da0757', hex(v1));
  const v2 = await argon2idRaw('Şifre-ğüış', enc.encode('keystone-salt-16'), {
    iterations: 2, memorySize: 19456, parallelism: 1, hashLength: 32,
  });
  check('Argon2id vector #2 (UTF-8 password)', hex(v2) === 'e017de4e8262c278e589715fbe55b316465bee7142eee779b319232d460c8ad4', hex(v2));
});

await step('Round-trip', async () => {
  clearKeyCache();
  let t = now();
  const slot = await encryptSlot('Strong-Pass-123', sample);
  timings.push(`encrypt (new key derivation): ${Math.round(now() - t)} ms`);
  check('Slot size constant', slot.length === SLOT_SIZE, slot.length);
  clearKeyCache();
  t = now();
  const res = await decryptSlotDetailed('Strong-Pass-123', slot);
  timings.push(`decrypt (Argon2id derivation): ${Math.round(now() - t)} ms`);
  check('Decrypts with Argon2id', res && res.kdf === KDF_ARGON2ID, res && res.kdf);
  check('Data intact', res && JSON.stringify(res.data) === JSON.stringify(sample));
  clearKeyCache();
  const wrong = await decryptSlotDetailed('wrong-password', slot);
  check('Wrong password -> null (no throw)', wrong === null);
});

await step('Capacity encoding', async () => {
  const tiny = await measureCapacity({ v: 'ç' });
  check('Counts UTF-8 bytes when raw JSON is smaller', tiny.used === 10);
  const data = { cookies: ['x'.repeat(10000)], history: ['url'], passwords: ['pw'], notes: ['note'] };
  const stream = new Blob([JSON.stringify(data)]).stream().pipeThrough(new CompressionStream('gzip'));
  const expected = (await new Response(stream).arrayBuffer()).byteLength;
  const { used, groups } = await measureCapacity(data);
  check('Measures compressed payload without padding', used === expected);
  const sizes = Object.fromEntries(groups.map(({ field, bytes }) => [field, bytes]));
  check('Reports standalone group estimates', sizes.cookies > sizes.history && sizes.cookies < 10000 &&
    sizes.history > sizes.passwords && sizes.passwords > 0 && sizes.other > 0);
  for (const size of [0, CONTAINER_SIZE - 1, 3 * CONTAINER_SIZE, 64 * CONTAINER_SIZE, String(CONTAINER_SIZE)]) {
    check(`Rejects unsupported size ${size}`, !validContainerSize(size));
  }
  const rejected = await createContainer('real', {}, 'decoy', {}, { slotSize: SLOT_SIZE * 3 })
    .then(() => false, (err) => err instanceof RangeError);
  check('Cannot generate an unsupported container', rejected);
});

for (const slotSize of [1048576, 2097152, 4194304]) {
  await step(`Slot boundaries ${slotSize}`, async () => {
    // Exercise the raw format for deterministic, byte-exact capacity boundaries.
    const original = globalThis.CompressionStream;
    try {
      globalThis.CompressionStream = undefined;
      const limit = slotSize - 68;
      const full = { v: 'a'.repeat(limit - 8) };
      const capacity = await measureCapacity(full, slotSize);
      check(`Exact capacity ${slotSize}`, capacity.used === limit && capacity.limit === limit);
      const container = await createContainer('real', full, 'decoy', sample, { slotSize });
      check(`Container length ${slotSize}`, container.length === 2 * slotSize && validContainerSize(container.length));
      const opened = await openContainer(container, 'real');
      check(`Full slot opens ${slotSize}`, opened?.slot === 'real' && opened.data.v === full.v);
      const overflow = await updateContainerSlot(container, 'real', 'real', { v: full.v + 'b' })
        .then(() => false, (err) => /capacity exceeded/i.test(err.message));
      check(`One extra byte rejected ${slotSize}`, overflow);
      const updated = await updateContainerSlot(container, 'decoy', 'decoy', full);
      check(`Decoy update preserves real ${slotSize}`, updated.subarray(0, slotSize).every((b, i) => b === container[i]));
      const shredded = shredRealSlot(updated);
      check(`Shred covers full real slot ${slotSize}`,
        shredded.subarray(slotSize - 32, slotSize).some((b, i) => b !== updated[slotSize - 32 + i]));
      const decoy = await openContainer(shredded, 'decoy');
      check(`Full decoy survives shred ${slotSize}`, decoy?.slot === 'decoy' && decoy.data.v === full.v);
    } finally {
      globalThis.CompressionStream = original;
      clearKeyCache();
    }
  });
}

await step('Legacy PBKDF2 compatibility', async () => {
  clearKeyCache();
  const legacy = await encryptSlot('eski-parola', sample, { kdf: KDF_PBKDF2 });
  clearKeyCache();
  const res = await decryptSlotDetailed('eski-parola', legacy);
  check('Legacy slot still opens', res && res.kdf === KDF_PBKDF2, res && res.kdf);
});

await step('Migration', async () => {
  clearKeyCache();
  const realL = await encryptSlot('gercek-parola', { who: 'real' }, { kdf: KDF_PBKDF2 });
  const decoyL = await encryptSlot('ikincil-parola', { who: 'decoy' }, { kdf: KDF_PBKDF2 });
  let container = new Uint8Array(CONTAINER_SIZE);
  container.set(realL, 0);
  container.set(decoyL, SLOT_SIZE);

  clearKeyCache();
  const o1 = await openContainer(container, 'gercek-parola');
  check('Legacy container opens real slot', o1 && o1.slot === 'real' && o1.kdf === KDF_PBKDF2, o1 && `${o1.slot}/${o1.kdf}`);

  container = await updateContainerSlot(container, 'real', 'gercek-parola', o1.data);
  clearKeyCache();
  const o2 = await openContainer(container, 'gercek-parola');
  check('After save real slot is Argon2id', o2 && o2.slot === 'real' && o2.kdf === KDF_ARGON2ID, o2 && `${o2.slot}/${o2.kdf}`);
  check('Real data preserved', o2 && o2.data.who === 'real');

  clearKeyCache();
  const o3 = await openContainer(container, 'ikincil-parola');
  check('Secondary (legacy) slot still opens', o3 && o3.slot === 'decoy' && o3.data.who === 'decoy', o3 && o3.slot);

  clearKeyCache();
  const o4 = await openContainer(container, 'yanlis');
  check('Wrong password on mixed container -> null', o4 === null);
});

await step('Autosave key cache', async () => {
  clearKeyCache();
  let container = await createContainer('ana-parola', { n: 0 }, 'yedek-parola', { n: -1 });
  const saltBefore = hex(container.subarray(0, 32));
  let t = now();
  for (let i = 1; i <= 5; i++) {
    container = await updateContainerSlot(container, 'real', 'ana-parola', { n: i });
  }
  const per = (now() - t) / 5;
  timings.push(`autosave (cached key): ~${Math.round(per)} ms/save`);
  check('Autosave uses cached key (< 250 ms each)', per < 250, `${Math.round(per)} ms`);
  check('Salt reused across autosaves', hex(container.subarray(0, 32)) === saltBefore);
  const ivA = hex(container.subarray(32, 44));
  container = await updateContainerSlot(container, 'real', 'ana-parola', { n: 6 });
  check('Fresh IV on every save', hex(container.subarray(32, 44)) !== ivA);

  clearKeyCache();
  t = now();
  const o = await openContainer(container, 'ana-parola');
  timings.push(`unlock (dual-slot parallel): ${Math.round(now() - t)} ms`);
  check('Opens after cache cleared', o && o.slot === 'real' && o.data.n === 6, o && JSON.stringify(o.data));

  clearKeyCache();
  t = now();
  await openContainer(container, 'wrong-password');
  timings.push(`wrong password attempt: ${Math.round(now() - t)} ms`);
});

await step('Argon2 unavailable safety', async () => {
  clearKeyCache();
  const modern = await createContainer('p1-parola', { a: 1 }, 'p2-parola', { b: 2 });
  const legacyReal = await encryptSlot('p1-parola', { a: 1 }, { kdf: KDF_PBKDF2 });
  const legacy = new Uint8Array(modern);
  legacy.set(legacyReal, 0);

  const saved = globalThis.hashwasm;
  globalThis.hashwasm = undefined;
  try {
    clearKeyCache();
    let thrown = null;
    try {
      await openContainer(modern, 'p1-parola');
    } catch (e) {
      thrown = e;
    }
    check('Broken KDF throws KdfUnavailableError (never counted as wrong password)', thrown instanceof KdfUnavailableError, thrown && thrown.name);
    clearKeyCache();
    const o = await openContainer(legacy, 'p1-parola');
    check('Legacy slot still opens without Argon2', o && o.slot === 'real' && o.kdf === KDF_PBKDF2);
  } finally {
    globalThis.hashwasm = saved;
  }
});

await step('Device binding (Secure Enclave 256-bit secret)', async () => {
  const secretA = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 13) & 0xff);
  const secretB = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 5) & 0xff);

  clearKeyCache();
  let bound = await createContainer('real-pass-99', { ok: 'real-secret' }, 'decoy-pass-99', { ok: 'decoy-secret' }, {
    deviceSecret: secretA,
  });

  clearKeyCache();
  check(
    'Bound real slot refuses to open WITHOUT device secret (other PC)',
    (await openContainer(bound, 'real-pass-99')) === null
  );
  clearKeyCache();
  check(
    'Bound decoy slot refuses to open WITHOUT device secret (no slot leak)',
    (await openContainer(bound, 'decoy-pass-99')) === null
  );
  clearKeyCache();
  check(
    'Bound vault refuses to open with DIFFERENT device secret (other Mac)',
    (await openContainer(bound, 'real-pass-99', { deviceSecret: secretB })) === null
  );

  clearKeyCache();
  const openedReal = await openContainer(bound, 'real-pass-99', { deviceSecret: secretA });
  check('Bound real slot opens with correct password + device secret', openedReal && openedReal.slot === 'real' && openedReal.data.ok === 'real-secret');

  // Autosave with cached bound key
  const t0 = now();
  bound = await updateContainerSlot(bound, 'real', 'real-pass-99', { ok: 'real-updated' }, { deviceSecret: secretA });
  check('Bound autosave reuses cached key (< 250 ms)', now() - t0 < 250, `${Math.round(now() - t0)} ms`);

  clearKeyCache();
  const reopened = await openContainer(bound, 'real-pass-99', { deviceSecret: secretA });
  check('Bound updated real slot decrypts after cache clear', reopened && reopened.data.ok === 'real-updated');

  clearKeyCache();
  const openedDecoy = await openContainer(bound, 'decoy-pass-99', { deviceSecret: secretA });
  check('Bound decoy slot opens with decoy password + device secret', openedDecoy && openedDecoy.slot === 'decoy' && openedDecoy.data.ok === 'decoy-secret');

  // Invalid deviceSecret length must reject (never silently downgrade)
  let badLenErr = null;
  try {
    await encryptSlot('real-pass-99', { a: 1 }, { deviceSecret: new Uint8Array(16) });
  } catch (e) {
    badLenErr = e;
  }
  check('Invalid deviceSecret length throws instead of downgrading', badLenErr !== null);

  // Unbinding creates portable vault
  clearKeyCache();
  const portable = await createContainer('real-pass-99', { ok: 'portable' }, 'decoy-pass-99', { ok: 'd' }, { deviceSecret: null });
  clearKeyCache();
  const openedPortable = await openContainer(portable, 'real-pass-99');
  check('Unbound vault opens without device secret', openedPortable && openedPortable.data.ok === 'portable');
  clearKeyCache();
  check('Unbound vault does NOT open with stale device secret', (await openContainer(portable, 'real-pass-99', { deviceSecret: secretA })) === null);
});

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
const th = document.createElement('h2');
th.textContent = 'Timings';
out.appendChild(th);
for (const t of timings) {
  const d = document.createElement('div');
  d.className = 'timing';
  d.textContent = `TIME  ${t}`;
  out.appendChild(d);
}
document.body.dataset.done = '1';
fetch('/dev/results?name=kdf', { method: 'POST', body: out.innerText }).catch(() => {});
