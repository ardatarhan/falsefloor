import test from 'node:test';
import assert from 'node:assert/strict';
import {password, passphrase, pin} from '../extension/src/generator.js';

// Feed big-endian ranks at the Web Crypto boundary, including rejected draws.
function ranks(t, ...values) {
  t.mock.method(globalThis.crypto, 'getRandomValues', bytes => {
    assert.ok(values.length, 'unexpected draw');
    let value = BigInt(values.shift());
    for (let i = bytes.length - 1; i >= 0; i--) {
      bytes[i] = Number(value & 255n);
      value >>= 8n;
    }
    return bytes;
  });
}

test('PIN rejects out-of-range draws instead of folding them onto small values and retains zeros', t => {
  ranks(t, 10000, 7, 9999);
  assert.deepEqual(pin(4), {value:'0007', bits:13});
  assert.equal(pin(4).value, '9999');
});

test('every valid two-character-alphabet password occurs exactly once across all ranks', t => {
  const inputs = {length:8, groups:['digits','lower'], exclude:'123456789bcdefghijklmnopqrstuvwxyz'};
  ranks(t, ...Array.from({length:254}, (_, i) => i));
  const seen = new Set();
  for (let i = 0; i < 254; i++) {
    const {value, bits} = password(inputs);
    assert.match(value, /^[a0]{8}$/);
    assert.ok(value.includes('a') && value.includes('0'));
    assert.equal(bits, 7); // Exclude the two strings missing a required group.
    seen.add(value);
  }
  assert.equal(seen.size, 254);
});

test('required character types survive long passwords with custom and ambiguous exclusions', () => {
  const {value} = password({length:128, groups:['upper','lower','digits','symbols'], ambiguous:true, exclude:'!@Ddk'});
  assert.equal(value.length, 128);
  for (const type of [/[A-Z]/, /[a-z]/, /\d/, /[^a-zA-Z0-9]/]) assert.match(value, type);
  assert.doesNotMatch(value, /[01IlO!@Ddk]/);
});

test('impossible policies and invalid sizes fail rather than silently relaxing constraints', () => {
  assert.throws(() => password({length:20, groups:[]}), RangeError);
  assert.throws(() => password({length:20, groups:['digits','lower'], exclude:'0123456789'}), RangeError);
  assert.throws(() => password({length:8.5, groups:['lower']}), RangeError);
  assert.throws(() => pin(0), RangeError);
  assert.throws(() => passphrase({length:Infinity}), RangeError);
});

test('word count, case and separator are honored without crediting deterministic formatting as entropy', t => {
  ranks(t, 0, 0);
  const plain = passphrase({length:10, separator:''});
  const styled = passphrase({length:10, separator:'-', capitalize:true});
  assert.match(styled.value, /^[A-Z][a-z]+(?:-[A-Z][a-z]+){9}$/);
  assert.equal(styled.value.toLowerCase().replaceAll('-', ''), plain.value);
  assert.ok(plain.bits >= 90);
  assert.equal(styled.bits, plain.bits);
});
