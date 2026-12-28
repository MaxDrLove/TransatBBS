// Interoperability test: peer "na" in Node.js, built on the JS protocol core
// embedded in index.html, against the C binary "eu" over TCP 127.0.0.1.
// BBS frames (mail, alert, chat, files, ACKs) and TRANSAT-VISION compact frames
// (progressive image JS -> C, motion test card C -> JS).
// Usage: node tests/interop.js index.html ./transat_bbs
const fs = require('fs'), os = require('os'), path = require('path'), net = require('net'), vm = require('vm'),
  crypto = require('crypto'), { spawn, execFileSync } = require('child_process');
const htmlPath = path.resolve(process.argv[2] || 'index.html'), bin = path.resolve(process.argv[3] || './transat_bbs');
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'transatbbs-interop-'));
const port = 20000 + (process.pid % 20000);
const html = fs.readFileSync(htmlPath, 'utf8');
const core = html.slice(html.indexOf('<script id="core">') + 18, html.indexOf('</script>', html.indexOf('<script id="core">')));
const ctx = { TextEncoder, TextDecoder, module: { exports: null } };
vm.runInNewContext(core, ctx);
const TC = ctx.module.exports;
const st = execFileSync(bin, ['--selftest'], { encoding: 'utf8' });
const ref = st.match(/\n {2}([0-9a-f]{100,})\n/)[1];
const f0 = TC.frameEncode(TC.deriveKeys(Uint8Array.from({ length: 32 }, (_, i) => i)), 1, 2, 1, 0x65000000,
  Uint8Array.from({ length: 12 }, (_, i) => i), new TextEncoder().encode('Bonjour Bonjour Bonjour TRANSAT'));
console.log('[js] reference frame identical to C :', TC.toHex(f0) === ref);

execFileSync(bin, ['--gen-key', 'secret.key'], { cwd: workDir });
fs.writeFileSync(workDir + '/guide.txt', Array.from({ length: 120 }, (_, i) => `Line ${i + 1} of the TransatBBS guide: slow link, priorities, spool.\n`).join(''));
const keys = TC.deriveKeys(new Uint8Array(fs.readFileSync(workDir + '/secret.key')));
const cOut = [];
const c = spawn(bin, ['--node', 'eu', '--server', String(port), '--baud', '115200', '--key-file', 'secret.key'], { cwd: workDir });
c.stdout.on('data', d => { const s = d.toString(); cOut.push(s); process.stdout.write(s.replace(/^/gm, '    C| ')); });
c.stderr.on('data', d => process.stdout.write('    C! ' + d));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const waitFor = async (re, ms) => { const t = Date.now(); while (Date.now() - t < ms) { if (re.test(cOut.join(''))) return true; await sleep(100); } return false; };

let seq = 0x40000000, rx = Buffer.alloc(0), sock, acked = new Set(), got = { text: [], file: null, fileOk: false, dups: 0 };
const now = () => Math.floor(Date.now() / 1000);

// TRANSAT-VISION endpoint of the JS peer: the same TC.Vision class as the web page, in real time at 115200 baud
const vst = { rxVframes: 0, rxCrc: 0, rxBytes: 0, rxMalformed: 0, rxMac: 0, rxDup: 0 }, vev = { complete: null, blocks: 0, stops: 0 };
let bbsGood = 0;
const vis = new TC.Vision({
  now: () => performance.now() / 1000, linkUp: () => true, baud: () => 115200, noise: () => 0, keys: () => keys,
  send: f => { sock.write(Buffer.from(f)); return true; }, con: m => console.log('    JS| ' + m), st: vst, dir: 'data_na',
  rxStats: () => ({ good: bbsGood + vst.rxVframes, bad: vst.rxCrc, bytes: vst.rxBytes }),
  random: k => new Uint8Array(crypto.randomBytes(k)),
  event: (k, d) => { if (k === 'tx-complete') vev.complete = d; else if (k === 'rx-blocks') vev.blocks++; else if (k === 'rx-stop') vev.stops++; }
});
let vtimer = null;
function send(type, plain) {
  const s = seq++;
  sock.write(Buffer.from(TC.frameEncode(keys, type, TC.typePrio(type), s, now(), crypto.randomBytes(12), plain)));
  return s;
}
async function sendReliable(type, plain) {
  const s = send(type, plain);
  for (let i = 0; i < 50 && !acked.has(s); i++) await sleep(100);
  if (!acked.has(s)) throw new Error('no ACK from C for seq ' + s.toString(16));
}
function onData(d) {
  rx = Buffer.concat([rx, d]);
  vst.rxBytes += d.length;
  let pos = 0;
  while (rx.length - pos >= 2) {
    if (rx[pos] === TC.VMAGIC0 && rx[pos + 1] === TC.VMAGIC1) {   /* compact TRANSAT-VISION frame: CRC-16, then the tag */
      const b = new Uint8Array(rx.buffer, rx.byteOffset, rx.length), c = TC.vframeCheck(b, pos, rx.length - pos);
      if (c.st === 'need') break;
      if (c.st !== 'ok') { vst[c.st === 'crc' ? 'rxCrc' : 'rxMalformed']++; console.log('[js] vision frame rejected:', c.st); pos++; continue; }
      vis.rxFrame(b.slice(pos, pos + c.total));
      pos += c.total;
      continue;
    }
    if (rx[pos] !== 0xAA || rx[pos + 1] !== 0x55) { pos++; continue; }
    if (rx.length - pos < TC.HDR_LEN) break;
    const b = new Uint8Array(rx.buffer, rx.byteOffset, rx.length), h = TC.headerParse(b, pos);
    if (!h) { pos++; continue; }
    const total = TC.FRAME_OVERHEAD + h.clen;
    if (rx.length - pos < total) break;
    const v = TC.frameVerify(keys, b, pos, total);
    if (v !== 'ok') { console.log('[js] frame rejected:', v); pos += v === 'crc' ? 1 : total; continue; }
    bbsGood++;
    if (h.type === TC.T.ACK) acked.add(h.seq);
    else {
      const p = TC.frameOpen(keys, b, pos, h);
      if (h.type === TC.T.FILE_META) got.file = { size: TC.be32(p, 4), nb: TC.be16(p, 8), name: Buffer.from(p.subarray(11)).toString(), buf: Buffer.alloc(TC.be32(p, 4)), n: 0 };
      else if (h.type === TC.T.FILE_BLOCK) { Buffer.from(p.subarray(6)).copy(got.file.buf, TC.be16(p, 4) * 256); got.file.n++; }
      else if (h.type === TC.T.FILE_END) got.fileOk = TC.ctEqual(TC.sha256(new Uint8Array(got.file.buf)), p.subarray(4, 36));
      else got.text.push(`${TC.typeName(h.type)}:${new TextDecoder().decode(p)}`);
      const ack = TC.frameEncode(keys, TC.T.ACK, 0, h.seq, now(), crypto.randomBytes(12), new Uint8Array(0));
      sock.write(Buffer.from(ack));
    }
    pos += total;
  }
  rx = rx.subarray(pos);
}

(async () => {
  if (!await waitFor(/listening on/, 15000)) throw new Error('the C binary does not start');
  sock = net.connect(port, '127.0.0.1');
  sock.on('data', onData);
  await new Promise(r => sock.on('connect', r));
  await waitFor(/peer connected/, 5000);
  c.stdin.write('2\nHello from the C binary\nalert Alert test from C\n7 guide.txt\n');
  await sendReliable(TC.T.CHAT, new TextEncoder().encode('Hello from the JavaScript core of the web page'));
  const data = crypto.randomBytes(600), id = 0x1234abcd, name = Buffer.from('js.bin');
  const meta = new Uint8Array(11 + name.length); TC.putBe32(meta, 0, id); TC.putBe32(meta, 4, 600); TC.putBe16(meta, 8, 3); meta[10] = name.length; meta.set(name, 11);
  await sendReliable(TC.T.FILE_META, meta);
  for (let i = 0; i < 3; i++) {
    const chunk = data.subarray(i * 256, Math.min(600, (i + 1) * 256)), pl = new Uint8Array(6 + chunk.length);
    TC.putBe32(pl, 0, id); TC.putBe16(pl, 4, i); pl.set(chunk, 6);
    await sendReliable(TC.T.FILE_BLOCK, pl);
  }
  const end = new Uint8Array(36); TC.putBe32(end, 0, id); end.set(TC.sha256(new Uint8Array(data)), 4);
  await sendReliable(TC.T.FILE_END, end);
  await waitFor(/outgoing transfer complete/, 20000);

  // TRANSAT-VISION (a): progressive image JS -> C, 176x120 source (centre crop) sent at 96x72
  vtimer = setInterval(() => { vis.tick(); for (let k = 0; k < 4 && vis.hasData(); k++) vis.sendNext(); }, 10);
  const SW = 176, SH = 120, src = new Uint8Array(SW * SH);
  let rnd = 12345;
  for (let y = 0; y < SH; y++)
    for (let x = 0; x < SW; x++) {
      rnd = (Math.imul(rnd, 1103515245) + 12345) >>> 0;
      const d = Math.hypot(x - 90, y - 55);
      src[y * SW + x] = Math.max(0, Math.min(255, (x * 255 / SW + y) / 1.5 + (d < 30 ? 90 : 0) - (((x >> 4) + (y >> 4)) & 1) * 40 + (rnd >>> 28)));
    }
  vis.setSize('96x72');
  vis.startImage('jsphoto.pgm', null, { w: SW, h: SH, g: src });
  const vsent = { pool: vis.tx.pool.slice(), chunks: vis.tx.chunks.map(c => ({ off: c.off, len: c.len })), w: vis.tx.w, h: vis.tx.h };
  const vrec = TC.visImage(vsent.w, vsent.h), vbp = new Uint8Array(TC.VIS_MAX_BLOCKS);
  let vdecOk = true;
  for (const ch of vsent.chunks) vdecOk = TC.visProgApply(vrec, vbp, TC.visBlocksOf(vsent.w, vsent.h), vsent.pool.subarray(ch.off, ch.off + ch.len)) === 2 && vdecOk;
  await waitFor(/image saved: data_eu\/vision\/jsphoto\.pgm/, 30000);
  for (let i = 0; i < 50 && !vev.complete; i++) await sleep(100);
  const pgmPath = workDir + '/data_eu/vision/jsphoto.pgm', pgmC = fs.existsSync(pgmPath) ? fs.readFileSync(pgmPath) : null;

  // TRANSAT-VISION (b): motion test card C -> JS, then stop
  c.stdin.write('vision test\n');
  for (let i = 0; i < 150 && vev.blocks < 8; i++) await sleep(100);
  c.stdin.write('vision stop\n');
  for (let i = 0; i < 50 && !vev.stops; i++) await sleep(100);
  const card = TC.visImage(vis.rx.w || 64, vis.rx.h || 48);
  TC.visTestCard(card, 0);
  let near = 0;
  for (let i = 0; i < card.w * card.h; i++) if (Math.abs(card.px[i] - vis.rx.img.px[i]) <= 12) near++;
  const nearPct = 100 * near / (card.w * card.h);
  clearInterval(vtimer);
  c.stdin.write('1\n'); await sleep(500); c.stdin.write('0\n'); await sleep(800);
  sock.destroy();
  const out = cOut.join('');
  const sha = s => crypto.createHash('sha256').update(s).digest('hex');
  const vref = st.match(/vision frame reference \(key 00\.\.1f, stream 42, seq 7, salt 01020304\):\n {2}([0-9a-f]+)\n/);
  const vdig = st.match(/vision reference \(64x48 test card, 120-B chunks\): (\d+) chunks, (\d+) B, sha256\n {2}([0-9a-f]{64})\n/);
  const tcard = TC.visImage(64, 48);
  TC.visTestCard(tcard, 0);
  const prog = TC.visProgBuild(tcard, 120), k00 = TC.deriveKeys(Uint8Array.from({ length: 32 }, (_, i) => i));
  const vf0 = TC.vframeEncode(k00, TC.VT.DATA, TC.VF_REPORT, 0x42, 7, Uint8Array.from([1, 2, 3, 4]), prog.pool.subarray(0, prog.chunks[0].len), 0);
  const results = [
    ['reference frame byte-identical to C', TC.toHex(f0) === ref],
    ['C mail and alert received by JS', got.text.includes('mail:Hello from the C binary') && got.text.includes('alert:Alert test from C')],
    ['guide.txt from C: SHA256 frame matches', got.fileOk === true],
    ['guide.txt from C identical', !!got.file && sha(got.file.buf) === sha(fs.readFileSync(workDir + '/guide.txt'))],
    ['C displayed the JS chat', /\[CHAT\] .*Hello from the JavaScript core/.test(out)],
    ['C received js.bin, SHA256 ok', /js\.bin received, SHA256 ok/.test(out)],
    ['js.bin identical on the C side', fs.existsSync(workDir + '/data_eu/files/js.bin') && sha(fs.readFileSync(workDir + '/data_eu/files/js.bin')) === sha(data)],
    ['C accepted the JS ACKs', (out.match(/\[ack\] seq=/g) || []).length >= 3],
    ['VISION reference frame byte-identical to C', !!vref && TC.toHex(vf0) === vref[1]],
    [`VISION chunking of the 64x48 test card = C digest (${prog.chunks.length} chunks, ${prog.pool.length} B, sha256)`,
      !!vdig && prog.chunks.length === +vdig[1] && prog.pool.length === +vdig[2] && sha(prog.pool) === vdig[3]],
    ['VISION mode 1: C received the 7 passes of the JS image', /\[vision\] jsphoto\.pgm received: 96x72/.test(out) && vdecOk],
    ['VISION mode 1: COMPLETE feedback from C accepted by JS', !!vev.complete],
    ['VISION mode 1: data_eu/vision/jsphoto.pgm identical to the JS reconstruction', !!pgmC && Buffer.compare(pgmC, Buffer.from(TC.pgmEncode(vrec))) === 0],
    [`VISION mode 2: C test card decoded by JS (${vis.rx.updates} updates, ${vis.rx.blocks} blocks, ${nearPct.toFixed(0)}% of pixels within 12 levels)`,
      vis.rx.mode === 2 && vis.rx.updates >= 8 && nearPct >= 85],
    [`VISION mode 2: CRC-16 and tags valid, no malformed data (${vst.rxVframes} frames)`,
      vst.rxVframes > 8 && vst.rxCrc === 0 && vst.rxMac === 0 && vst.rxMalformed === 0 && vst.rxDup === 0],
    ['VISION mode 2: V_STOP from C closes the stream', vev.stops >= 1 && !vis.rx.active]
  ];
  console.log('');
  for (const [name, ok] of results) console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}`);
  const failed = results.filter(r => !r[1]).length;
  console.log(failed ? `interop: ${failed} FAILURE(S) - files kept in ${workDir}` : 'interop: ALL PASSED');
  if (!failed) fs.rmSync(workDir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error('FAILURE', e); if (vtimer) clearInterval(vtimer); c.kill(); process.exit(1); });
