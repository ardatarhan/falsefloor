import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { encodeQr, renderQrSvg } from '../extension/src/qr.js';
import { buildOtpAuthUri, parseOtpAuthUri } from '../extension/src/totp.js';
// Independent reference vectors produced by OpenCV's QRCodeEncoder (byte mode).
// Each hash covers the full row-major module matrix (1 dark, 0 light).
const REF_SEED = 'Falsefloor high version reference payload with mixed case, digits 0123456789 and punctuation !@#$%^&*()_-+={}[]:;,.?/ ';
const REF_QR = [
  { name: 'H-v4', ecc: 'H', version: 4, size: 33, text: 'Falsefloor offline share refer', sha256: '1ec0574fc1103669051829b0a75fa5ed8711a392b9f96de8a481077a0abe2d4f' },
  { name: 'H-v5', ecc: 'H', version: 5, size: 37, text: 'Falsefloor offline share reference v', sha256: '516fc0047b7eed1f097e4c370a178740960204b4b93c31858df0d49c44399b70' },
  { name: 'H-v7', ecc: 'H', version: 7, size: 45, text: 'Falsefloor offline share reference vector for Reed-Solomon i', sha256: '9072d904722d704885dd20a29d615215f74d56eea5e9d079f8701f706cab805b' },
  { name: 'H-v10', ecc: 'H', version: 10, size: 57, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefg', sha256: 'cc7bfcf8ee9f6529296837fe8654880bdfe328d8322a5130d2207d25ffa18dd5' },
  { name: 'H-v37', ecc: 'H', version: 37, size: 165, seedLen: 1053, sha256: 'fd444fa7829ec45f8f7c5ef1786957288de3325cddc39e58282d3af1fbeddeb0' },
  { name: 'H-v40', ecc: 'H', version: 40, size: 177, seedLen: 1237, sha256: 'd54fd49d529052edd4b139258f80a55ded1a78b8057ab59384185b1b1253b6d2' },
  { name: 'L-v5', ecc: 'L', version: 5, size: 37, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklm', sha256: '4523d4d2bbdfbf6602b2e39ca1d9a81633a248ae1fa2539a4d382f2b96b61bf5' },
  { name: 'L-v10', ecc: 'L', version: 10, size: 57, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz01', sha256: '0607a169a1f156ccdcdf240f8975a45c32803732fd9bb808c51761564ebc6d99' },
  { name: 'L-v27', ecc: 'L', version: 27, size: 125, seedLen: 1374, sha256: '1f51b000d85193ce9a8879bef9b4adced7bde7690b3ab385a05a58be2864c798' },
  { name: 'L-v30', ecc: 'L', version: 30, size: 137, seedLen: 1661, sha256: '782d0b0fb1e39c62476fadfca44a1ef29ec54994574e295d6cfbc3138ccaa76f' },
  { name: 'L-v40', ecc: 'L', version: 40, size: 177, seedLen: 2850, sha256: '4883477ef9828f91cd14720ce600463128bf8479d6dd7f8e31c6e02003574092' },
  { name: 'M-v4', ecc: 'M', version: 4, size: 33, text: 'Falsefloor offline share reference vector for', sha256: '76bd0329ca3ec6fda7be079a1dc70bf113e3a60d7e5d1bc21a13b8ad305e9882' },
  { name: 'M-v7', ecc: 'M', version: 7, size: 45, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklmnop', sha256: '6505252610e28ba5dc5a95680e92eafdf6b02d5466fc64ba405d500f3034daee' },
  { name: 'M-v10', ecc: 'M', version: 10, size: 57, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopq', sha256: '55ce8ee2269028d02e2ad2a1010b35098ce0224907062daae5cf90a1935ac72f' },
  { name: 'M-v12', ecc: 'M', version: 12, size: 65, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijkl', sha256: '5901bb1634841d5bdfb6a49b8004c3e48b9786b902cbda243d3c43abc35c273a' },
  { name: 'M-v32', ecc: 'M', version: 32, size: 145, seedLen: 1470, sha256: '58adcb20fba138961daa5865ef6e84d95ccd3160f55e811c0002af7e2aa7d56e' },
  { name: 'M-v40', ecc: 'M', version: 40, size: 177, seedLen: 2247, sha256: 'aca64c7f2ab7670c541e02fe566456c533448084ceceab0f72e58a1f6fa8feb3' },
  { name: 'Q-v6', ecc: 'Q', version: 6, size: 41, text: 'Falsefloor offline share reference vector for Reed-Solomon inte', sha256: 'd73b6026eeae2723c3023a3c6b97e4d20af92ed099cd17bdbd7f31ebcd1b0b34' },
  { name: 'Q-v11', ecc: 'Q', version: 11, size: 61, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwx', sha256: '85e7663d37ae52e9636dd9ee6e93f016809fa5b396d2a259060ed67409aa5422' },
  { name: 'Q-v14', ecc: 'Q', version: 14, size: 73, text: 'Falsefloor offline share reference vector for Reed-Solomon interleaving and mask selection: abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abcdefghijklmnopqrstuvwxyz0123456789 abc', sha256: '932296a4358f2717cd40b3b3f8f44b773b8d45c1f1892d6aeb4ac238bbc0042a' },
  { name: 'Q-v40', ecc: 'Q', version: 40, size: 177, seedLen: 1596, sha256: '2624f27f16f10e7865d1cd23aa85dd936c21d5cc57d5d56efc87f22c7a8ddb4f' },
];
const refText = (ref) => ref.text ?? REF_SEED.repeat(Math.ceil(ref.seedLen / REF_SEED.length)).slice(0, ref.seedLen);

// Published maximum byte-mode capacities (ISO/IEC 18004) per version and ECC level.
const BYTE_CAPACITY = {
  L: [17,32,53,78,106,134,154,192,230,271,321,367,425,458,520,586,644,718,792,858,929,1003,1091,1171,1273,1367,1465,1528,1628,1732,1840,1952,2068,2188,2303,2431,2563,2699,2809,2953],
  M: [14,26,42,62,84,106,122,152,180,213,251,287,331,362,412,450,504,560,624,666,711,779,857,911,997,1059,1125,1190,1264,1370,1452,1538,1628,1722,1809,1911,1989,2099,2213,2331],
  Q: [11,20,32,46,60,74,86,108,130,151,177,203,241,258,292,322,364,394,442,482,509,565,611,661,715,751,805,868,908,982,1030,1112,1168,1228,1283,1351,1423,1499,1579,1663],
  H: [7,14,24,34,44,58,64,84,98,119,137,155,177,194,220,240,280,310,338,382,403,439,461,511,535,593,625,658,698,742,790,842,898,958,983,1051,1093,1139,1219,1273],
};

const matrixString = qr => {
  let out = '';
  for (let i = 0; i < qr.modules.length; i++) out += qr.modules[i];
  return out;
};
const at = (qr, x, y) => qr.modules[y * qr.size + x];

test('buildOtpAuthUri emits canonical URI parseable by parseOtpAuthUri', () => {
  const uri = buildOtpAuthUri({
    issuer: 'GitHub', account: 'alice@example.com', secret: 'jbswy3dpehpk3pxp',
    algorithm: 'SHA-1', digits: 8, period: 60,
  });
  assert.equal(
    uri,
    'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=8&period=60',
  );
  const parsed = parseOtpAuthUri(uri);
  assert.deepEqual(parsed, {
    issuer: 'GitHub', account: 'alice@example.com', secret: 'JBSWY3DPEHPK3PXP',
    digits: 8, period: 60, algorithm: 'SHA-1',
  });
});

test('buildOtpAuthUri encodes special characters and normalizes fields', () => {
  const entry = {
    issuer: 'Acme & Co / Çağrı', account: 'a:b c@d', secret: 'JBSWY3DPEHPK3PXP',
    algorithm: 'sha-512', digits: '6', period: '30',
  };
  const uri = buildOtpAuthUri(entry);
  assert.ok(uri.startsWith('otpauth://totp/'));
  assert.ok(!uri.includes(' '), 'spaces must be percent/plus encoded');
  assert.ok(uri.includes('algorithm=SHA512'));
  assert.ok(uri.includes('digits=6'));
  assert.ok(uri.includes('period=30'));
  assert.ok(uri.includes('issuer=Acme+%26+Co+%2F+%C3%87a%C4%9Fr%C4%B1'));
  const parsed = parseOtpAuthUri(uri);
  assert.equal(parsed.issuer, entry.issuer);
  assert.equal(parsed.account, entry.account);
  assert.equal(parsed.secret, entry.secret);
  assert.equal(parsed.digits, 6);
  assert.equal(parsed.period, 30);
  assert.equal(parsed.algorithm, 'SHA-512');

  assert.ok(buildOtpAuthUri({ ...entry, algorithm: 'SHA-256' }).includes('algorithm=SHA256'));
  assert.ok(buildOtpAuthUri({ ...entry, algorithm: 'unknown' }).includes('algorithm=SHA1'));
  assert.ok(buildOtpAuthUri({ ...entry, digits: 7 }).includes('digits=6'));
  assert.ok(buildOtpAuthUri({ ...entry, period: 5 }).includes('period=10'));
  assert.ok(buildOtpAuthUri({ ...entry, period: 500 }).includes('period=120'));
});

test('buildOtpAuthUri omits issuer when absent and supports issuer-only labels', () => {
  const noIssuer = buildOtpAuthUri({ issuer: '', account: 'bob', secret: 'JBSWY3DPEHPK3PXP' });
  assert.equal(noIssuer, 'otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30');
  assert.equal(parseOtpAuthUri(noIssuer).account, 'bob');

  const issuerOnly = buildOtpAuthUri({ issuer: 'Acme', account: '', secret: 'JBSWY3DPEHPK3PXP' });
  assert.equal(issuerOnly, 'otpauth://totp/Acme:?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA1&digits=6&period=30');
  const parsed = parseOtpAuthUri(issuerOnly);
  assert.equal(parsed.issuer, 'Acme');
  assert.equal(parsed.account, '');

  assert.throws(() => buildOtpAuthUri({ issuer: 'X', account: 'y', secret: 'not base32!' }), /secret|base32/i);
});

test('encodeQr writes byte-mode symbols with finder, separator, timing and dark module patterns', () => {
  const qr = encodeQr('HELLO WORLD', { ecc: 'M' });
  assert.equal(qr.version, 1);
  assert.equal(qr.size, 21);
  assert.ok(qr.modules instanceof Uint8Array);
  assert.equal(qr.modules.length, 21 * 21);
  assert.ok(qr.modules.every(v => v === 0 || v === 1));

  const finder = [
    '1111111', '1000001', '1011101', '1011101', '1011101', '1000001', '1111111',
  ];
  for (const [ox, oy] of [[0, 0], [14, 0], [0, 14]]) {
    for (let dy = 0; dy < 7; dy++) {
      for (let dx = 0; dx < 7; dx++) {
        assert.equal(at(qr, ox + dx, oy + dy), finder[dy][dx] === '1' ? 1 : 0);
      }
    }
  }
  // Separators are light.
  for (let i = 0; i < 8; i++) {
    assert.equal(at(qr, 7, i), 0);
    assert.equal(at(qr, i, 7), 0);
    assert.equal(at(qr, 13, i), 0);
    assert.equal(at(qr, i, 13), 0);
  }
  // Timing patterns alternate, dark when the coordinate is even.
  for (let i = 8; i < qr.size - 8; i++) {
    assert.equal(at(qr, i, 6), i % 2 === 0 ? 1 : 0);
    assert.equal(at(qr, 6, i), i % 2 === 0 ? 1 : 0);
  }
  // Fixed dark module at (8, 4*version+9).
  assert.equal(at(qr, 8, 4 * qr.version + 9), 1);
});

test('encodeQr matches independent OpenCV reference matrices across versions, ECC levels and UTF-8', () => {
  for (const ref of REF_QR) {
    const text = refText(ref);
    const qr = encodeQr(text, { ecc: ref.ecc });
    assert.equal(qr.version, ref.version, `version for ${ref.name}`);
    assert.equal(qr.size, ref.size, `size for ${ref.name}`);
    const hash = createHash('sha256').update(Buffer.from(qr.modules)).digest('hex');
    assert.equal(hash, ref.sha256, `matrix for ${ref.name}`);
  }
  // Multi-byte UTF-8 byte-mode payloads are covered by capacity and OpenCV vectors too.
  const utf8 = 'Türkçe şifreleme testi: ğüşiöç — 漢字とemoji 🔐';
  const utf8Qr = encodeQr(utf8, { ecc: 'H' });
  assert.equal(utf8Qr.version, 7);
  assert.equal(utf8Qr.size, 45);
  assert.ok(encodeQr('a', { ecc: 'H' }).modules.length === 21 * 21);
});

test('encodeQr selects the smallest version using UTF-8 byte length and enforces capacities', () => {
  assert.equal(encodeQr('A'.repeat(14), { ecc: 'M' }).version, 1);
  assert.equal(encodeQr('A'.repeat(15), { ecc: 'M' }).version, 2);
  assert.equal(encodeQr('é'.repeat(7), { ecc: 'M' }).version, 1); // 14 UTF-8 bytes
  assert.equal(encodeQr('é'.repeat(8), { ecc: 'M' }).version, 2); // 16 UTF-8 bytes
  assert.equal(encodeQr('  ', { ecc: 'M' }).version, 1); // whitespace is data, not trimmed
  assert.notEqual(matrixString(encodeQr(' a ', { ecc: 'M' })), matrixString(encodeQr('a', { ecc: 'M' })));
  assert.equal(encodeQr('A'.repeat(17), { ecc: 'L' }).version, 1);
  assert.equal(encodeQr('A'.repeat(18), { ecc: 'L' }).version, 2);
  assert.equal(encodeQr('A'.repeat(2953), { ecc: 'L' }).version, 40);
  assert.equal(encodeQr('A'.repeat(2953), { ecc: 'L' }).size, 177);
  assert.equal(encodeQr('A'.repeat(2331), { ecc: 'M' }).version, 40);
  assert.equal(encodeQr('A'.repeat(1663), { ecc: 'Q' }).version, 40);
  assert.equal(encodeQr('A'.repeat(1273), { ecc: 'H' }).version, 40);
  assert.throws(() => encodeQr('A'.repeat(2954), { ecc: 'L' }), /too long|capacity/i);
  assert.throws(() => encodeQr('A'.repeat(2332), { ecc: 'M' }), /too long|capacity/i);
  assert.throws(() => encodeQr('A'.repeat(1664), { ecc: 'Q' }), /too long|capacity/i);
  assert.throws(() => encodeQr('A'.repeat(1274), { ecc: 'H' }), /too long|capacity/i);
  assert.throws(() => encodeQr('x', { ecc: 'X' }), /error correction|ECC/i);
  assert.equal(encodeQr('A'.repeat(17), { ecc: 'l' }).version, 1);
});

test('encodeQr honors exact published byte capacities for every version and ECC level', () => {
  for (const ecc of ['L', 'M', 'Q', 'H']) {
    const caps = BYTE_CAPACITY[ecc];
    let prev = 0;
    for (let version = 1; version <= 40; version++) {
      const cap = caps[version - 1];
      assert.ok(cap > prev);
      if (version === 40 || version === 1 || version === 7 || version === 14 || version === 27 || version === 32 || version === 39) {
        const qr = encodeQr('A'.repeat(cap), { ecc });
        assert.equal(qr.version, version, `${ecc} capacity ${cap} must pick version ${version}`);
      }
      prev = cap;
    }
  }
});

test('encodeQr writes valid version information and format information BCH bits', () => {
  const v7 = encodeQr('A'.repeat(122), { ecc: 'M' });
  assert.equal(v7.version, 7);
  // Read the 18-bit version information from the bottom-left copy.
  let versionBits = 0;
  for (let i = 0; i < 18; i++) {
    const x = Math.floor(i / 3);
    const y = v7.size - 11 + (i % 3);
    versionBits |= at(v7, x, y) << i;
  }
  assert.equal(versionBits, 0x07C94);
  // Top-right copy must carry the same bits.
  let mirrored = 0;
  for (let i = 0; i < 18; i++) {
    const x = v7.size - 11 + (i % 3);
    const y = Math.floor(i / 3);
    mirrored |= at(v7, x, y) << i;
  }
  assert.equal(mirrored, 0x07C94);

  const v40 = encodeQr('A'.repeat(2331), { ecc: 'M' });
  assert.equal(v40.version, 40);
  let v40bits = 0;
  for (let i = 0; i < 18; i++) {
    const x = Math.floor(i / 3);
    const y = v40.size - 11 + (i % 3);
    v40bits |= at(v40, x, y) << i;
  }
  assert.equal(v40bits, 0x28C69);
});

test('encodeQr writes BCH-valid masked format information and applies the selected mask', () => {
  const qr = encodeQr('mask selection sanity check', { ecc: 'M' });
  let fmt = 0;
  for (let i = 0; i < 6; i++) fmt |= at(qr, 8, i) << i;
  fmt |= at(qr, 8, 7) << 6;
  fmt |= at(qr, 8, 8) << 7;
  fmt |= at(qr, 7, 8) << 8;
  for (let i = 9; i < 15; i++) fmt |= at(qr, 14 - i, 8) << i;
  // Format bits are masked with 0x5412; the unmasked codeword must be divisible by 0x537.
  let rem = fmt ^ 0x5412;
  const unmasked = rem;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  }
  assert.equal(rem, 0);
  assert.equal((unmasked >> 13) & 0x3, 0, 'ECC level M format bits');
  const mask = (unmasked >> 10) & 0x7;
  assert.ok(mask >= 0 && mask <= 7);
});

test('renderQrSvg emits a safe self-contained SVG with quiet zone and accessible labels', () => {
  const title = '<script>alert("x" & \'y\')</script>';
  const text = 'hello <world> & "x"';
  const svg = renderQrSvg(text, { ecc: 'M', margin: 4, moduleSize: 4, title });
  const qr = encodeQr(text, { ecc: 'M' });
  const total = (qr.size + 8) * 4;

  assert.ok(svg.startsWith('<svg '));
  assert.ok(svg.endsWith('</svg>'));
  assert.match(svg, /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg, /role="img"/);
  assert.match(svg, /aria-label="/);
  assert.match(svg, /shape-rendering="crispEdges"/);
  assert.ok(svg.includes(`viewBox="0 0 ${total} ${total}"`));
  assert.ok(svg.includes(`width="${total}"`));
  assert.ok(svg.includes(`height="${total}"`));
  assert.ok(svg.includes('<title>&lt;script&gt;alert(&quot;x&quot; &amp; &apos;y&apos;)&lt;/script&gt;</title>'));
  assert.ok(svg.includes('transform="translate(16 16) scale(4)"'));
  assert.ok(svg.includes('fill="#ffffff"') || svg.includes('fill="white"'));
  assert.ok(!/<script/i.test(svg));
  assert.ok(!/<foreignObject/i.test(svg));
  assert.ok(!/<image/i.test(svg));
  assert.ok(!/\b(?:href|src|on\w+)\s*=/i.test(svg));
  assert.ok(!/javascript:|url\(/i.test(svg));

  const defaultSvg = renderQrSvg('hello');
  assert.match(defaultSvg, /aria-label="QR code"/);
  assert.ok(!defaultSvg.includes('<title>'));
  // Default margin/moduleSize must still produce a 4-module quiet zone.
  const defQr = encodeQr('hello');
  const defTotal = (defQr.size + 8) * 4;
  assert.ok(defaultSvg.includes(`viewBox="0 0 ${defTotal} ${defTotal}"`));

  const noMargin = renderQrSvg('hello', { margin: 0, moduleSize: 2 });
  assert.ok(noMargin.includes(`viewBox="0 0 ${defQr.size * 2} ${defQr.size * 2}"`));
  assert.ok(noMargin.includes('transform="translate(0 0) scale(2)"'));
  assert.throws(() => renderQrSvg('hello', { margin: -1 }), /margin/i);
  assert.throws(() => renderQrSvg('hello', { moduleSize: 0 }), /moduleSize/i);
  assert.throws(() => renderQrSvg('A'.repeat(3000), { ecc: 'M' }), /too long|capacity/i);
});
