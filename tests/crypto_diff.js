// Differential test of the hand-written primitives: SHA-256, HMAC-SHA256,
// ChaCha20, PBKDF2 and the CRCs. Each of about 2500 deterministic pseudo-random
// inputs is computed three ways and must agree:
//   1. OpenSSL, through node:crypto (the independent reference);
//   2. the C code of transat_bbs.c, through tests/crypto_harness.c;
//   3. the JavaScript core embedded in index.html.
// Usage: node tests/crypto_diff.js index.html ./crypto_harness
const fs = require('fs'), path = require('path'), vm = require('vm'), crypto = require('crypto'),
  { spawnSync } = require('child_process');
const htmlPath = path.resolve(process.argv[2] || 'index.html'), bin = path.resolve(process.argv[3] || './crypto_harness');
const html = fs.readFileSync(htmlPath, 'utf8');
const at = html.indexOf('<script id="core">');
const ctx = { TextEncoder, TextDecoder, module: { exports: null } };
vm.runInNewContext(html.slice(at + 18, html.indexOf('</script>', at)), ctx);
const TC = ctx.module.exports;

let s = 0x9e3779b9;                                    // xorshift32: the same inputs on every run
const rnd = () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s; };
const bytes = n => Buffer.from(Array.from({ length: n }, () => rnd() & 255));
const hex = b => (b.length ? Buffer.from(b).toString('hex') : '-');

function crc32(b) {                                    // bitwise, reflected 0xEDB88320
  let c = 0xffffffff;
  for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; }
  const o = Buffer.alloc(4); o.writeUInt32BE((c ^ 0xffffffff) >>> 0); return o;
}
function crc16(b) {                                    // bitwise CRC-16/CCITT-FALSE
  let c = 0xffff;
  for (const x of b) { c ^= x << 8; for (let k = 0; k < 8; k++) c = c & 0x8000 ? ((c << 1) ^ 0x1021) & 0xffff : (c << 1) & 0xffff; }
  const o = Buffer.alloc(2); o.writeUInt16BE(c); return o;
}
function chacha(key, counter, nonce, msg) {
  const iv = Buffer.alloc(16);
  iv.writeUInt32LE(counter, 0);
  nonce.copy(iv, 4);
  return crypto.createCipheriv('chacha20', key, iv).update(msg);
}
const u8 = b => new Uint8Array(b);

const cases = [];                                      // { line, want, js() }
const edge = [0, 1, 31, 32, 33, 54, 55, 56, 57, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 191, 192, 255, 256, 257];
const lens = [...Array.from({ length: 140 }, (_, i) => i), ...edge, ...Array.from({ length: 160 }, () => rnd() % 3000)];
for (const n of lens) {
  const m = bytes(n);
  cases.push({ line: `S ${hex(m)}`, want: crypto.createHash('sha256').update(m).digest(), js: () => TC.sha256(u8(m)) });
}
for (let i = 0; i < 200; i++) {
  const m = bytes(rnd() % 1500), step = 1 + rnd() % 150;
  cases.push({ line: `U ${hex(m)} ${step}`, want: crypto.createHash('sha256').update(m).digest(), js: () => TC.sha256(u8(m)) });
}
for (const kl of [0, 1, 16, 31, 32, 33, 63, 64, 65, 66, 100, 128, 200])
  for (let i = 0; i < 30; i++) {
    const k = bytes(kl), m = bytes(i < 12 ? edge[i] : rnd() % 1200);
    cases.push({ line: `H ${hex(k)} ${hex(m)}`, want: crypto.createHmac('sha256', k).update(m).digest(), js: () => TC.hmacSha256(u8(k), u8(m)) });
  }
for (let i = 0; i < 600; i++) {
  const k = bytes(32), nonce = bytes(12), m = bytes(i < edge.length ? edge[i] : rnd() % 1800);
  const counter = i % 7 === 0 ? 0 : i % 7 === 1 ? 1 : i % 7 === 2 ? 0xffffff00 : rnd() % 0x7fffffff;
  cases.push({ line: `C ${hex(k)} ${counter} ${hex(nonce)} ${hex(m)}`, want: chacha(k, counter, nonce, m),
    js: () => TC.chacha20Xor(u8(k), counter, u8(nonce), u8(m)) });
}
for (let i = 0; i < 60; i++) {
  const p = bytes(1 + rnd() % 70), salt = bytes(rnd() % 40), iter = 1 + rnd() % 40, len = [16, 32, 33, 64, 100][i % 5];
  cases.push({ line: `P ${hex(p)} ${hex(salt)} ${iter} ${len}`, want: crypto.pbkdf2Sync(p, salt, iter, len, 'sha256'),
    js: () => TC.pbkdf2Sha256(u8(p), u8(salt), iter, len) });
}
{
  const p = Buffer.from('correct horse battery'), salt = bytes(16);
  cases.push({ line: `P ${hex(p)} ${hex(salt)} 200000 32`, want: crypto.pbkdf2Sync(p, salt, 200000, 32, 'sha256'),
    js: () => TC.pbkdf2Sha256(u8(p), u8(salt), 200000, 32) });
}
for (let i = 0; i < 300; i++) {
  const m = bytes(i < 140 ? i : rnd() % 2500);
  cases.push({ line: `R ${hex(m)}`, want: crc32(m), js: () => { const o = Buffer.alloc(4); o.writeUInt32BE(TC.crc32(u8(m)) >>> 0); return o; } });
  cases.push({ line: `K ${hex(m)}`, want: crc16(m), js: () => { const o = Buffer.alloc(2); o.writeUInt16BE(TC.crc16(u8(m))); return o; } });
}

const run = spawnSync(bin, [], { input: cases.map(c => c.line).join('\n') + '\n', encoding: 'utf8', maxBuffer: 64 << 20 });
if (run.error || run.status !== 0) {
  console.log('crypto_diff: cannot run ' + bin + ': ' + (run.error || 'exit ' + run.status + ' ' + run.stderr));
  process.exit(2);
}
const got = run.stdout.split(/\r?\n/);
const count = {}, bad = { c: 0, js: 0 };
cases.forEach((c, i) => {
  const want = hex(c.want), k = c.line[0];
  count[k] = (count[k] || 0) + 1;
  if (got[i] !== want) { if (bad.c++ < 5) console.log(`  C differs: ${c.line.slice(0, 70)}...\n    want ${want.slice(0, 64)}\n    got  ${String(got[i]).slice(0, 64)}`); }
  let j;
  try { j = hex(Buffer.from(c.js())); } catch (e) { j = 'exception: ' + e.message; }
  if (j !== want) { if (bad.js++ < 5) console.log(`  JS differs: ${c.line.slice(0, 70)}...\n    want ${want.slice(0, 64)}\n    got  ${j.slice(0, 64)}`); }
});
const names = { S: 'SHA-256', U: 'SHA-256 in pieces', H: 'HMAC-SHA256', C: 'ChaCha20', P: 'PBKDF2-HMAC-SHA256', R: 'CRC-32', K: 'CRC-16' };
for (const k of Object.keys(names)) console.log(`  ${names[k].padEnd(20)} ${String(count[k] || 0).padStart(4)} inputs`);
console.log(`crypto_diff: ${cases.length} inputs against OpenSSL ${process.versions.openssl}: C ${bad.c} difference(s), JavaScript ${bad.js} difference(s)`);
if (bad.c || bad.js) { console.log('crypto_diff: FAILED'); process.exit(1); }
console.log('crypto_diff: ALL PASSED');
