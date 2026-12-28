// Interoperability test: peer "na" in Node.js, built on the JS protocol core
// embedded in index.html, against the C binary "eu" over TCP 127.0.0.1.
// BBS frames (mail, alert, chat, files, ACKs) and TRANSAT-VISION compact frames
// (progressive image JS -> C, motion test card C -> JS), then TRANSAT-MORSE: telegrams
// (--tg-encode / --tg-decode), paper keys (--key-print / --key-import) and a live
// Morse text line (--morse) with M-frames and M-ACKs in both directions.
// TRANSAT-NET: peer-bound and routed telegrams (--node / --peer), a live peer-bound
// session with routed mail, relay hand-off entries and the replay window.
// TRANSAT-VAULT: sealed key files in both directions, when the binary has --key-seal.
// TRANSAT-WEB: web-get and web-page telegrams, a page fetched from the C station and a
// page pushed to it, when the binary has --web.
// Usage: node tests/interop.js index.html ./transat_bbs      (TRANSAT_KEEP=1 keeps the work directory)
const fs = require('fs'), os = require('os'), path = require('path'), net = require('net'), vm = require('vm'),
  crypto = require('crypto'), { spawn, spawnSync, execFileSync } = require('child_process');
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
  Uint8Array.from({ length: 12 }, (_, i) => i), new TextEncoder().encode('Hello Hello Hello TRANSAT'));
console.log('[js] reference frame identical to C :', TC.toHex(f0) === ref);

execFileSync(bin, ['--gen-key', 'secret.key'], { cwd: workDir });
fs.writeFileSync(workDir + '/guide.txt', Array.from({ length: 120 }, (_, i) => `Line ${i + 1} of the TransatBBS guide: slow link, priorities, spool.\n`).join(''));
const keys = TC.deriveKeys(new Uint8Array(fs.readFileSync(workDir + '/secret.key')));
const cOut = [], kids = [];
/* every C process is stopped and the work directory removed when the script ends, whatever the outcome */
function cleanup() {
  for (const k of kids) { try { k.kill(); } catch (e) { /* already gone */ } }
  if (process.env.TRANSAT_KEEP) return;
  try { fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { /* still in use: left to the system */ }
}
const child = (args, cwd) => { const k = spawn(bin, args, { cwd }); kids.push(k); return k; };
const c = child(['--node', 'eu', '--server', String(port), '--baud', '115200', '--key-file', 'secret.key'], workDir);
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

/* TRANSAT-MORSE: offline telegram and paper key tools, then a live Morse text line */
async function morseChecks() {
  const res = [], utf8 = s => new TextEncoder().encode(s);
  const tb = (args, input) => execFileSync(bin, args, { cwd: workDir, input: input || '', encoding: 'utf8' });
  const k0 = Uint8Array.from({ length: 32 }, (_, i) => i), mk0 = TC.deriveKeys(k0), salt = Uint8Array.from([1, 2, 3, 4]);
  fs.writeFileSync(workDir + '/k0.key', k0);
  const cases = [['mail', 0x2a, 'Hello from TRANSAT!!!'], ['alert', 7, 'ALERT ALERT ALERT gale warning gale warning gale warning'],
    ['chat', 0x1234abcd, 'CQ CQ de NA, how copy? 73'], ['bulletin', 0xfffffffe, 'Bulletin: net at 1900Z on 7.030 MHz'], ['ack', 0x2a, '']];
  const jsFrame = ([name, seq, text]) => TC.mframeEncode(mk0, TC.T[name.toUpperCase()], seq, salt, utf8(text));
  const cWire = cases.map(([name, seq, text]) => tb(['--key-file', 'k0.key', '--tg-encode', name, seq.toString(16), '01020304', text]));
  const jWire = cases.map(cs => TC.mframeWire(jsFrame(cs)));
  res.push([`MORSE --tg-encode: JS wire text identical to C (${cases.map(c => c[0]).join(', ')}; alert with Z=1)`,
    cWire.every((w, i) => w === jWire[i]) && (jsFrame(cases[1])[0] & 2) === 2]);

  /* JS telegrams with injected errors -> C --tg-decode; symbol i is at 2 + i + floor(i / 5) in the wire text */
  const pos = i => 2 + i + Math.floor(i / 5);
  const hit = (w, list) => { const a = [...w]; for (const [i, era] of list) a[pos(i)] = era ? '?' : TC.MORSE_ALPHA[(TC.MORSE_ALPHA.indexOf(a[pos(i)]) + 7) % 32]; return a.join(''); };
  const mail = jWire[0];                                       /* 79 letters: blocks of 31, 31 and 17 */
  const noisy = [
    hit(mail, [[0, 0], [12, 0], [30, 0], [31, 1], [35, 1], [40, 1], [50, 1], [55, 1], [61, 1], [62, 0], [70, 0], [65, 1], [78, 1]]),
    hit(jWire[4], [[3, 0], [9, 1], [10, 1]]),
    TC.morseTelegram(jsFrame(cases[2]), mk0.mkc).toLowerCase().replace(/ /g, '   ').replace(/\n(?=[a-z0-9])/g, '\r\n')
  ];
  const tam = jsFrame(cases[0]); tam[12] ^= 1;
  const tampered = TC.mframeWire(tam), lost = mail.replace(/ [A-Z0-9]{5} [A-Z0-9]{5} /, ' ');
  const tgIn = [...noisy, tampered, lost].join('\n'), cDec = tb(['--key-file', 'k0.key', '--tg-decode'], tgIn).trim().split('\n');
  const jDec = TC.morseDecodeText(mk0, tgIn).map(TC.morseResultLine);
  res.push([`MORSE --tg-decode: C decodes JS telegrams with errors and erasures (${cDec.slice(0, 2).map(l => l.match(/fixed=\d+ erased=\d+/)).join(', ')})`,
    cDec.length === 5 && cDec[0] === 'MSG type=mail prio=2 seq=0000002a z=0 len=21 fixed=5 erased=8 text=Hello from TRANSAT!!!' &&
    cDec[1] === 'ACK seq=0000002a fixed=1 erased=2' && cDec[2].startsWith('MSG type=chat prio=1 seq=1234abcd z=') && cDec[2].endsWith(` len=${utf8(cases[2][2]).length} fixed=0 erased=0 text=${cases[2][2]}`)]);
  res.push(['MORSE --tg-decode: tampered frame rejected (BAD reason=tag), 2 groups lost (BAD reason=length)', cDec[3] === 'BAD reason=tag' && cDec[4] === 'BAD reason=length']);
  res.push(['MORSE: JS decoder gives the same result lines as C on the same input', JSON.stringify(jDec) === JSON.stringify(cDec)]);
  const cAll = cWire.join(''), jOnC = TC.morseDecodeText(mk0, cAll).map(TC.morseResultLine), cOnC = tb(['--key-file', 'k0.key', '--tg-decode'], cAll).trim().split('\n');
  res.push(['MORSE: JS decodes the C --tg-encode telegrams', jOnC.length === cases.length && JSON.stringify(jOnC) === JSON.stringify(cOnC) &&
    jOnC.every((l, i) => cases[i][0] === 'ack' ? l === 'ACK seq=0000002a fixed=0 erased=0' : l.endsWith('text=' + cases[i][2]))]);

  /* paper key: JS sheet with 2 wrong letters -> C --key-import; C --key-print -> JS */
  const pk = new Uint8Array(crypto.randomBytes(32)), sheet = TC.paperKeyEncode(pk).text, nl = sheet.indexOf('\n');
  const sheetBad = sheet.slice(0, nl + 1) + hit(sheet.slice(nl + 1), [[4, 0], [40, 0]]);
  const imp = tb(['--key-import', 'paper.key'], sheetBad), kc = TC.deriveKeys(pk).mkc;
  res.push([`MORSE paper key: C --key-import reads the JS sheet with 2 wrong letters (key check ${kc})`,
    Buffer.compare(fs.readFileSync(workDir + '/paper.key'), Buffer.from(pk)) === 0 && imp.includes('key check ' + kc) && /FEC corrected 2 letter\(s\), 0 erasure\(s\)/.test(imp)]);
  const kp = tb(['--key-print', 'k0.key']), kd = TC.paperKeyDecode(kp);
  res.push(['MORSE paper key: C --key-print identical to the JS sheet, decoded by JS', kp.startsWith(TC.paperKeyEncode(k0).text) &&
    kd.ok && Buffer.compare(Buffer.from(kd.key), Buffer.from(k0)) === 0 && kd.kc === mk0.mkc && TC.deriveKeys(k0).mkc === 'MCXYC']);

  /* live Morse text line at 200 WPM: JS mail -> C, M-ACK back; C mail -> JS, M-ACK back */
  const mport = port + 1, out = [], keysL = TC.deriveKeys(new Uint8Array(fs.readFileSync(workDir + '/secret.key')));
  const cm = child(['--node', 'eu', '--server', String(mport), '--morse', '200', '--key-file', 'secret.key'], workDir);
  cm.stdout.on('data', d => { const s = d.toString(); out.push(s); process.stdout.write(s.replace(/^/gm, '    C| ')); });
  cm.stderr.on('data', d => process.stdout.write('    C! ' + d));
  const wait = async (re, ms) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (re.test(out.join(''))) return true; await sleep(100); } return false; };
  const parser = new TC.MorseParser(), acks = new Set(), mails = [];
  let ms = null;
  try {
    if (!await wait(/listening on/, 15000)) throw new Error('the C Morse node does not start');
    ms = net.connect(mport, '127.0.0.1');
    ms.on('data', d => {
      for (const ch of d.toString('latin1')) {
        const ev = ch === '\r' ? null : parser.push(ch);
        if (!ev || ev.dropped || ev.error) continue;
        const dd = TC.morseDecodeSymbols(ev.symbols), r = dd.ok ? TC.mframeOpen(keysL, dd.bytes) : dd;
        console.log('    JS| morse rx ' + (r.ok ? (r.ack ? 'ACK' : 'MSG') : 'BAD ' + r.reason) + (r.seq !== undefined ? ' seq=' + r.seq.toString(16) : ''));
        if (!r.ok) continue;
        if (r.ack) { acks.add(r.seq); continue; }
        mails.push({ seq: r.seq, type: r.type, text: new TextDecoder().decode(r.plain) });
        ms.write(TC.mframeWire(TC.mackEncode(keysL, r.seq)));
      }
    });
    await new Promise((ok, ko) => { ms.on('connect', ok); ms.on('error', ko); });
    const up = await wait(new RegExp('\\[morse\\] text line, 200 WPM, key check ' + keysL.mkc), 5000);
    const jseq = 0x51000001;
    ms.write(TC.mframeWire(TC.mframeEncode(keysL, TC.T.MAIL, jseq, new Uint8Array(crypto.randomBytes(4)), utf8('Morse mail from the JS peer'))));
    const shown = await wait(/\[MAIL\] seq=51000001 received [0-9-]+ [0-9:]+: Morse mail from the JS peer/, 20000);
    for (let i = 0; i < 200 && !acks.has(jseq); i++) await sleep(100);
    cm.stdin.write('mail Morse mail from the C node\n');
    for (let i = 0; i < 300 && !mails.length; i++) await sleep(100);
    const cseq = mails.length ? mails[0].seq.toString(16).padStart(8, '0') : 'none';
    const acked = await wait(new RegExp('\\[ack\\] seq=' + cseq + ' mail p2 acknowledged'), 20000);
    res.push([`MORSE live: C shows the JS M-frame mail and answers an M-ACK (key check ${keysL.mkc} on both sides)`, up && shown && acks.has(jseq)]);
    res.push(['MORSE live: JS decodes the C M-frame mail, C accepts the JS M-ACK',
      mails.length === 1 && mails[0].type === TC.T.MAIL && mails[0].text === 'Morse mail from the C node' && acked]);
    cm.stdin.write('0\n'); await sleep(800);
  } finally {
    if (ms) ms.destroy();
    cm.kill();
  }
  return res;
}
/* TRANSAT-NET: peer-bound keys, routed messages, relay hand-off entries and the replay window */
async function netChecks() {
  const res = [], utf8 = s => new TextEncoder().encode(s), text = b => new TextDecoder().decode(b), hex8 = TC.hex8, T = TC.T;
  const dir = path.join(workDir, 'net'), k0 = Uint8Array.from({ length: 32 }, (_, i) => i), salt = Uint8Array.from([1, 2, 3, 4]);
  fs.mkdirSync(dir);
  fs.copyFileSync(workDir + '/secret.key', dir + '/secret.key');
  fs.writeFileSync(dir + '/k0.key', k0);
  const tb = (args, input) => execFileSync(bin, args, { cwd: dir, input: input || '', encoding: 'utf8' });
  const lines = s => s.trim().split('\n'), cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };
  const eu = TC.keysPair(k0, 'eu', 'na'), na = TC.keysPair(k0, 'na', 'eu'), v12 = TC.deriveKeys(k0);
  const EU = ['--node', 'eu', '--peer', 'na', '--key-file', 'k0.key'], NA = ['--node', 'na', '--peer', 'eu', '--key-file', 'k0.key'];
  const line = r => TC.morseResultLine(r);

  /* telegrams sealed with the keys of one direction, C and JS */
  const cEu = tb([...EU, '--tg-encode', 'mail', '2a', '01020304', 'Hello from eu to na']);
  const jEu = TC.mframeWire(TC.mframeEncode(eu.tx, T.MAIL, 0x2a, salt, utf8('Hello from eu to na')));
  const cNa = tb([...NA, '--tg-encode', 'chat', '2b', '01020304', 'Hello from na to eu']);
  const jNa = TC.mframeWire(TC.mframeEncode(na.tx, T.CHAT, 0x2b, salt, utf8('Hello from na to eu')));
  const cAck = tb([...EU, '--tg-encode', 'ack', '2b', '01020304', '']), jAck = TC.mframeWire(TC.mackEncode(eu.tx, 0x2b));
  const cV12 = tb(['--key-file', 'k0.key', '--tg-encode', 'mail', '2a', '01020304', 'Hello from eu to na']);
  const kp = tb(['--node', 'na', '--peer', 'eu', '--key-print', 'k0.key']);        /* the sheet carries the key check of the pair */
  res.push([`NET --tg-encode with --node/--peer: JS wire text identical to C in both directions, mail and ACK; --key-print shows the pair key check ${eu.kc}`,
    cEu === jEu && cNa === jNa && cAck === jAck && cEu !== cV12 && eu.kc === na.kc && kp.startsWith(TC.paperKeyEncode(k0, 'na', 'eu').text) &&
    kp.startsWith('TRANSAT PAPER KEY KC PPX4R ')]);
  const cAsNa = lines(tb([...NA, '--tg-decode'], jEu + jAck)), jAsNa = TC.morseDecodeText(na.rx, cEu + cAck).map(line);
  const cAsEu = lines(tb([...EU, '--tg-decode'], jNa)), jAsEu = TC.morseDecodeText(eu.rx, cNa).map(line);
  res.push(['NET --tg-decode with --node/--peer: C opens the JS telegrams, JS the C telegrams, with the receiving keys',
    JSON.stringify(cAsNa) === JSON.stringify(jAsNa) && JSON.stringify(cAsEu) === JSON.stringify(jAsEu) && cAsNa.length === 2 &&
    cAsNa[0] === 'MSG type=mail prio=2 seq=0000002a z=0 len=19 fixed=0 erased=0 text=Hello from eu to na' && cAsNa[1] === 'ACK seq=0000002b fixed=0 erased=0' &&
    cAsEu[0] === 'MSG type=chat prio=1 seq=0000002b z=0 len=19 fixed=0 erased=0 text=Hello from na to eu']);
  /* a telegram never opens at its own sender, nor at a V1.2 station; a V1.2 telegram never opens at a peer-bound station */
  const refl = [...lines(tb([...EU, '--tg-decode'], jEu + jAck)), ...TC.morseDecodeText(eu.rx, cEu + cAck).map(line),
    ...lines(tb([...NA, '--tg-decode'], jNa)), ...TC.morseDecodeText(na.rx, cNa).map(line),
    ...lines(tb(['--key-file', 'k0.key', '--tg-decode'], jEu)), ...TC.morseDecodeText(v12, cEu).map(line),
    ...lines(tb([...NA, '--tg-decode'], cV12)), ...TC.morseDecodeText(na.rx, cV12).map(line)];
  res.push([`NET reflection: telegrams and ACKs rejected by their own sender and across V1.2 / peer-bound stations, in C and in JS (${refl.length} x BAD reason=tag)`,
    refl.length === 10 && refl.every(l => l === 'BAD reason=tag')]);

  /* routed telegrams */
  const routed = (keys, type, seq, ttl, from, to, body) => TC.mframeWire(TC.mframeEncode(keys, type, seq, salt, cat(TC.routePut(ttl, from, to), utf8(body)), true));
  const vec = '= ANEEE ETHEN TEMTA CJHSN 3ZXD3 N7X4W R2HUQ BAG2E WWMFD YD47W 5JGJP PI +\n';
  const cVec = tb([...EU, '--tg-encode', 'mail', '2a', '01020304', '@na HELLO']);
  const stVec = (st.match(/routed telegram reference[^\n]*:\n {2}(= [^\n]*\+)\n/) || [])[1];
  res.push(['NET routed telegram vector: C --tg-encode "@na HELLO" = C self-test reference = JS',
    cVec === vec && stVec + '\n' === vec && routed(eu.tx, T.MAIL, 0x2a, 7, 'eu', 'na', 'HELLO') === vec]);
  const badHdr = TC.mframeWire(TC.mframeEncode(eu.tx, T.MAIL, 0x103, salt, Uint8Array.from([0x71, 0x11, 0x65, 0x75, 0x6e, 0x61, 0x48]), true));
  const rAck = TC.mackEncode(eu.tx, 0x104); rAck[0] |= 1;
  const jr = [routed(eu.tx, T.MAIL, 0x100, 5, 'eu', 'na', 'Routed by the JS core'), routed(eu.tx, T.ALERT, 0x101, 15, 'eu', '*', 'GALE WARNING '.repeat(12).trim()),
    routed(eu.tx, T.BULLETIN, 0x102, 0, 'far-station_01', 'na', 'Relayed bulletin'), badHdr, TC.mframeWire(rAck)].join('');
  const cR = lines(tb([...NA, '--tg-decode'], jr)), jR = TC.morseDecodeText(na.rx, jr).map(line);
  res.push(['NET routed telegrams JS -> C: identical result lines (from= to= ttl=, LZ77, ttl 0); bad routing header: BAD reason=route; routed ACK: BAD reason=format',
    JSON.stringify(cR) === JSON.stringify(jR) && cR.length === 5 &&
    cR[0] === 'MSG type=mail prio=2 seq=00000100 z=0 len=21 fixed=0 erased=0 from=eu to=na ttl=5 text=Routed by the JS core' &&
    cR[1].startsWith('MSG type=alert prio=0 seq=00000101 z=1 len=155 fixed=0 erased=0 from=eu to=* ttl=15 text=GALE WARNING GALE') &&
    cR[2] === 'MSG type=bulletin prio=2 seq=00000102 z=0 len=16 fixed=0 erased=0 from=far-station_01 to=na ttl=0 text=Relayed bulletin' &&
    cR[3] === 'BAD reason=route' && cR[4] === 'BAD reason=format']);
  const cr = tb(['--node', 'eu', '--peer', 'na', '--ttl', '5', '--key-file', 'k0.key', '--tg-encode', 'mail', '2a', '01020304', '@na Paper routed']) +
    tb([...EU, '--tg-encode', 'alert', '7', '0a0b0c0d', '@* ' + 'Storm warning '.repeat(12).trim()]) +
    tb([...EU, '--tg-encode', 'chat', '8', '0a0b0c0d', '@- not routed']);
  const crV12 = tb(['--node', 'eu', '--key-file', 'k0.key', '--tg-encode', 'bulletin', '9', '0a0b0c0d', '@na routed with the V1.2 keys']);
  const jC = [...TC.morseDecodeText(na.rx, cr).map(line), ...TC.morseDecodeText(v12, crV12).map(line)];
  const cC = [...lines(tb([...NA, '--tg-decode'], cr)), ...lines(tb(['--key-file', 'k0.key', '--tg-decode'], crV12))];
  res.push(['NET routed telegrams C -> JS: identical result lines (--ttl 5, @* with LZ77, @- not routed, routed without --peer)',
    JSON.stringify(jC) === JSON.stringify(cC) && jC.length === 4 &&
    jC[0] === 'MSG type=mail prio=2 seq=0000002a z=0 len=12 fixed=0 erased=0 from=eu to=na ttl=5 text=Paper routed' &&
    /^MSG type=alert prio=0 seq=00000007 z=1 len=167 fixed=0 erased=0 from=eu to=\* ttl=7 text=Storm warning Storm/.test(jC[1]) &&
    jC[2] === 'MSG type=chat prio=1 seq=00000008 z=0 len=10 fixed=0 erased=0 text=not routed' &&
    jC[3] === 'MSG type=bulletin prio=2 seq=00000009 z=0 len=25 fixed=0 erased=0 from=eu to=na ttl=7 text=routed with the V1.2 keys']);

  /* live session: C station eu, peer-bound to na and relaying to data_r2; the JS peer is na */
  const nport = port + 2, out = [], psk = new Uint8Array(fs.readFileSync(dir + '/secret.key')), pair = TC.keysPair(psk, 'na', 'eu');
  const cn = child(['--node', 'eu', '--peer', 'na', '--server', String(nport), '--baud', '115200', '--key-file', 'secret.key', '--forward', 'data_r2'], dir);
  cn.stdout.on('data', d => { const s = d.toString(); out.push(s); process.stdout.write(s.replace(/^/gm, '    C| ')); });
  cn.stderr.on('data', d => process.stdout.write('    C! ' + d));
  const wait = async (re, ms) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (re.test(out.join(''))) return true; await sleep(100); } return false; };
  const count = re => (out.join('').match(re) || []).length;
  const acks = [], frames = [], rejected = [];
  const waitAcks = async (seq, n) => { for (let i = 0; i < 50 && acks.filter(a => a === seq).length < n; i++) await sleep(100); return acks.filter(a => a === seq).length; };
  const waitFrame = async f => { for (let i = 0; i < 80 && !frames.some(f); i++) await sleep(100); return frames.find(f); };
  const mk = (type, seq, plain, isRouted) => Buffer.from(TC.frameEncodeFlags(pair.tx, type, TC.typePrio(type), isRouted ? TC.FLAG_ROUTED : 0, seq, now(), crypto.randomBytes(12), plain));
  let sk = null, buf = Buffer.alloc(0);
  try {
    if (!await wait(/listening on/, 15000)) throw new Error('the C station of the TRANSAT-NET session does not start');
    sk = net.connect(nport, '127.0.0.1');
    sk.on('data', d => {
      buf = Buffer.concat([buf, d]);
      let pos = 0;
      while (buf.length - pos >= 2) {
        if (buf[pos] !== 0xAA || buf[pos + 1] !== 0x55) { pos++; continue; }
        if (buf.length - pos < TC.HDR_LEN) break;
        const b = new Uint8Array(buf.buffer, buf.byteOffset, buf.length), h = TC.headerParse(b, pos);
        if (!h) { pos++; continue; }
        const total = TC.FRAME_OVERHEAD + h.clen;
        if (buf.length - pos < total) break;
        const v = TC.frameVerify(pair.rx, b, pos, total);                /* receiving keys: eu -> na */
        if (v !== 'ok') { rejected.push(v); pos += v === 'crc' ? 1 : total; continue; }
        if (h.type === T.ACK) acks.push(h.seq);
        else {
          const p = TC.frameOpen(pair.rx, b, pos, h), isRouted = !!(h.flags & TC.FLAG_ROUTED), rt = isRouted ? TC.routeParse(p) : null;
          frames.push({ seq: h.seq, type: h.type, routed: isRouted, rt, text: text(rt ? p.subarray(rt.hlen) : p), raw: Buffer.from(b.slice(pos, pos + total)) });
          sk.write(Buffer.from(TC.frameEncode(pair.tx, T.ACK, 0, h.seq, now(), crypto.randomBytes(12), new Uint8Array(0))));   /* sending keys: na -> eu */
        }
        pos += total;
      }
      buf = buf.subarray(pos);
    });
    await new Promise((ok, ko) => { sk.on('connect', ok); sk.on('error', ko); });
    await wait(/peer connected/, 5000);
    res.push([`NET live: C --node eu --peer na and the JS station na show the same pair key check (${pair.kc})`,
      await wait(new RegExp('\\[link\\] peer na: keys bound to each direction, key check ' + pair.kc + ' '), 3000) && pair.bound]);

    /* routed mail in both directions, ACKs with the keys of each direction */
    const s1 = 0x52000000, f1 = mk(T.MAIL, s1, cat(TC.routePut(7, 'na', 'eu'), utf8('Routed mail from the JS station')), true);
    sk.write(f1);
    const shown = await wait(new RegExp('\\[MAIL\\] seq=' + hex8(s1) + ' from na sent [0-9-]+ [0-9:]+: Routed mail from the JS station'), 8000);
    res.push(['NET live: routed mail JS -> C delivered "from na", the C ACK verifies with the keys eu -> na', shown && await waitAcks(s1, 1) === 1]);
    cn.stdin.write('mail @na Routed mail from the C station\n');
    const fc = await waitFrame(f => f.text === 'Routed mail from the C station');
    const cAcked = !!fc && await wait(new RegExp('\\[ack\\] seq=' + hex8(fc.seq) + ' mail p2 acknowledged'), 8000);
    res.push(['NET live: routed mail C -> JS (flag 0x02, from eu to na, ttl 7), C accepts the JS ACK',
      !!fc && fc.type === T.MAIL && fc.routed && !!fc.rt && fc.rt.origin === 'eu' && fc.rt.dest === 'na' && fc.rt.ttl === 7 && cAcked && rejected.length === 0]);

    /* reflection: the frame of C sent back to C; the frame of JS checked with the receiving keys of JS */
    const mac0 = count(/\[rx\] HMAC invalid \(other key, or other --node\/--peer names\), frame rejected/g);
    if (fc) sk.write(fc.raw);
    const reflC = !!fc && await wait(new RegExp('(HMAC invalid \\(other key, or other --node/--peer names\\), frame rejected[^]*){' + (mac0 + 1) + '}'), 8000);
    res.push(['NET live: a frame reflected to the C station is rejected (HMAC invalid), JS rejects its own frame too',
      reflC && count(/\[MAIL\][^\n]*Routed mail from the C station/g) === 0 && TC.frameVerify(pair.rx, new Uint8Array(f1), 0, f1.length) === 'mac' &&
      TC.frameVerify(pair.tx, new Uint8Array(f1), 0, f1.length) === 'ok']);

    /* replay window of the C station */
    sk.write(f1);
    const dup = await wait(new RegExp('\\[rx\\] duplicate seq=' + hex8(s1) + ' \\(mail\\), acknowledged again'), 8000);
    res.push(['NET replay: a frame sent again after its ACK is a duplicate for C (acknowledged again, delivered once)',
      dup && await waitAcks(s1, 2) === 2 && count(/\[MAIL\][^\n]*Routed mail from the JS station/g) === 1]);
    const sOld = (s1 - 5000) >>> 0;
    sk.write(mk(T.MAIL, sOld, utf8('Old frame, 5000 below'), false));
    const rep = await wait(new RegExp('\\[rx\\] seq=' + hex8(sOld) + ' is older than the replay window \\(newest ' + hex8(s1) + '\\): rejected as a replay'), 8000);
    await sleep(1200);
    res.push(['NET replay: a frame numbered 5000 below is rejected by C as a replay: no ACK, not delivered',
      rep && !acks.includes(sOld) && count(/\[MAIL\][^\n]*Old frame, 5000 below/g) === 0]);

    /* relay: C hands a routed frame for another station to data_r2/outbox; JS reads the entry */
    const s2 = s1 + 1, pFwd = cat(TC.routePut(7, 'na', 'xx'), utf8('For a station beyond the office'));
    sk.write(mk(T.MAIL, s2, pFwd, true));
    const handed = await wait(new RegExp('\\[relay\\] seq=' + hex8(s2) + ' mail from na to xx: handed to data_r2/outbox, ttl 6'), 8000);
    await waitAcks(s2, 1);
    const obR2 = path.join(dir, 'data_r2', 'outbox'), hofs = fs.existsSync(obR2) ? fs.readdirSync(obR2).filter(n => TC.hofNameParse(n)) : [];
    const ent = hofs.length === 1 ? new Uint8Array(fs.readFileSync(path.join(obR2, hofs[0]))) : null, hr = ent ? TC.handoffRead(ent) : { st: 'none' };
    const hrt = hr.st === 'ok' ? TC.routeParse(hr.plain) : null, pTtl6 = pFwd.slice();
    pTtl6[0] = (6 << 4) | (pFwd[0] & 15);
    res.push([`NET relay: hand-off entry written by the C relay read by JS (${hofs[0] || 'no entry'}), byte-identical to the JS entry`,
      handed && acks.includes(s2) && !!hrt && TC.hofNameParse(hofs[0]).writer === 'eu' && hr.type === T.MAIL && hrt.origin === 'na' && hrt.dest === 'xx' && hrt.ttl === 6 &&
      text(hr.plain.subarray(hrt.hlen)) === 'For a station beyond the office' && Buffer.compare(Buffer.from(ent), Buffer.from(TC.handoffWrite(T.MAIL, pTtl6))) === 0]);

    /* relay: JS writes entries into data_eu/outbox, as the sibling process r9 of an office would */
    const obEu = path.join(dir, 'data_eu', 'outbox'), ns = BigInt(Date.now()) * 1000000n;
    const put = (n, type, plain) => { const name = TC.hofName(ns, 'r9', n); fs.writeFileSync(path.join(obEu, name + '.tmp'), TC.handoffWrite(type, plain)); fs.renameSync(path.join(obEu, name + '.tmp'), path.join(obEu, name + '.hof')); };
    put(0x2a, T.MAIL, cat(TC.routePut(6, 'zz', 'eu'), utf8('Handed over by the JS core')));
    put(0x2b, T.BULLETIN, cat(TC.routePut(6, 'zz', 'na'), utf8('Through the outbox of eu')));
    const local = await wait(/\[MAIL\] seq=0000002a from zz via r9 received [0-9-]+ [0-9:]+: Handed over by the JS core/, 8000);
    res.push(['NET relay: clear hand-off entry written by JS into data_eu/outbox delivered by the C station ("from zz via r9")', local]);
    const fq = await waitFrame(f => f.text === 'Through the outbox of eu');
    const queued = await wait(/\[relay\] bulletin from zz to na taken from the outbox \(written by r9\): queued seq=[0-9a-f]{8}, ttl 6/, 8000);
    const fqAck = !!fq && await wait(new RegExp('\\[ack\\] seq=' + hex8(fq.seq) + ' bulletin p2 acknowledged'), 8000);
    res.push(['NET relay: JS hand-off entry for na queued by C for its line, received by JS as a routed frame (from zz, ttl 6), entries removed',
      queued && !!fq && fq.type === T.BULLETIN && fq.routed && !!fq.rt && fq.rt.origin === 'zz' && fq.rt.dest === 'na' && fq.rt.ttl === 6 && fqAck &&
      fs.readdirSync(obEu).length === 0]);
    cn.stdin.write('1\n'); await sleep(400); cn.stdin.write('0\n'); await sleep(800);
  } finally {
    if (sk) sk.destroy();
    cn.kill();
  }
  return res;
}
/* TRANSAT-VAULT sections 1 and 2: sealed key files in both directions. A binary without --key-seal (TRANSAT-NET only)
   skips them: [name, null] is shown as SKIP. */
function vaultChecks() {
  const help = spawnSync(bin, ['--help'], { encoding: 'utf8' }), names = ['VAULT: key file sealed by JS opened by C (--key-unseal IN OUT --pass-file P)',
    'VAULT: key file sealed by C (--key-seal IN OUT --pass-file P) opened by JS; wrong passphrase refused'];
  if (!/--key-seal/.test((help.stdout || '') + (help.stderr || '')))
    return names.map(n => [n + ' - skipped: this binary has no --key-seal', null]);
  const psk = new Uint8Array(crypto.randomBytes(32)), pass = 'correct horse battery', utf8 = s => new TextEncoder().encode(s), res = [];
  const tb = args => execFileSync(bin, args, { cwd: workDir, encoding: 'utf8' });
  fs.writeFileSync(workDir + '/vault.key', psk, { mode: 0o600 });
  fs.writeFileSync(workDir + '/pass.txt', pass + '\n', { mode: 0o600 });
  try {
    const sealed = TC.sealKey(psk, utf8(pass), TC.KDF_ITER, new Uint8Array(crypto.randomBytes(16)), new Uint8Array(crypto.randomBytes(12)));
    fs.writeFileSync(workDir + '/js.sealed', Buffer.from(sealed), { mode: 0o600 });
    tb(['--key-unseal', 'js.sealed', 'c.clear', '--pass-file', 'pass.txt']);
    res.push([names[0], sealed.length === TC.SEALED_KEY_LEN && Buffer.compare(fs.readFileSync(workDir + '/c.clear'), Buffer.from(psk)) === 0]);
  } catch (e) { console.log('    ' + String(e.message).split('\n')[0]); res.push([names[0], false]); }
  try {
    tb(['--key-seal', 'vault.key', 'c.sealed', '--pass-file', 'pass.txt']);
    const file = new Uint8Array(fs.readFileSync(workDir + '/c.sealed')), r = TC.unsealKey(file, utf8(pass));
    res.push([names[1], file.length === TC.SEALED_KEY_LEN && r.ok && Buffer.compare(Buffer.from(r.key), Buffer.from(psk)) === 0 &&
      TC.unsealKey(file, utf8(pass + '!')).reason === 'tag']);
  } catch (e) { console.log('    ' + String(e.message).split('\n')[0]); res.push([names[1], false]); }
  return res;
}
/* TRANSAT-WEB sections 1 to 4: web-get (type 10) and web-page (type 11). A binary whose --help does not mention --web
   skips every check; a binary whose telegram tools do not know the two type names skips the telegram checks only. */
async function webChecks() {
  const help = spawnSync(bin, ['--help'], { encoding: 'utf8' });
  const tgNames = ['WEB --tg-encode web-get / web-page: JS wire text identical to C (plain, routed, single-part page)',
    'WEB --tg-decode: identical result lines both ways (sha256= of the body; from= to= ttl= when routed)'];
  const liveNames = ['WEB live: page published by the C station (data_eu/www/index.gmi) fetched by the JS station, byte-identical',
    'WEB live: unknown page answered with status 1; routed request answered with a routed page (from eu to na)',
    'WEB live: pages pushed by JS stored by the C station in data_eu/web/na/ and, routed from zz, in data_eu/web/zz/, byte-identical'];
  if (!/--web(?![a-z-])/.test((help.stdout || '') + (help.stderr || '')))
    return [...tgNames, ...liveNames].map(n => [n + ' - skipped: this binary has no --web', null]);
  const res = [], utf8 = s => new TextEncoder().encode(s), T = TC.T, hex = b => TC.toHex(b), sha = b => hex(TC.sha256(b));
  const dir = path.join(workDir, 'web'), k0 = Uint8Array.from({ length: 32 }, (_, i) => i), salt = Uint8Array.from([1, 2, 3, 4]);
  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };
  fs.mkdirSync(dir);
  fs.copyFileSync(workDir + '/secret.key', dir + '/secret.key');
  fs.writeFileSync(dir + '/k0.key', k0);
  const tb = (args, input) => execFileSync(bin, args, { cwd: dir, input: input || '', encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  const lines = s => s.trim().split('\n'), line = r => TC.morseResultLine(r);
  const eu = TC.keysPair(k0, 'eu', 'na'), na = TC.keysPair(k0, 'na', 'eu');
  const EU = ['--node', 'eu', '--peer', 'na', '--key-file', 'k0.key'], NA = ['--node', 'na', '--peer', 'eu', '--key-file', 'k0.key'];
  const wire = (keys, type, seq, plain, isRouted) => TC.mframeWire(TC.mframeEncode(keys, type, seq, salt, plain, isRouted));

  /* telegram tools: TYPE names web-get (text = page name) and web-page (text = "NAME TEXT...", one part, status 0) */
  const hiPart = TC.webPageEncode('index', utf8('# Hi'))[0], rGet = cat(TC.routePut(7, 'eu', 'na'), utf8('index'));
  let cGet = null, cRGet = null, cPage = null;
  try {
    cGet = tb([...EU, '--tg-encode', 'web-get', '30', '01020304', 'index']);
    cRGet = tb([...EU, '--tg-encode', 'web-get', '31', '01020304', '@na index']);
    cPage = tb([...EU, '--tg-encode', 'web-page', '32', '01020304', 'index # Hi']);
  } catch (e) { console.log('    --tg-encode web-get / web-page: ' + String(e.stderr || e.message).trim().split('\n')[0]); }
  if (cGet === null || cRGet === null || cPage === null)
    res.push(...tgNames.map(n => [n + ' - skipped: --tg-encode of this binary does not accept web-get / web-page', null]));
  else {
    const jGet = wire(eu.tx, T.WEB_GET, 0x30, utf8('index')), jRGet = wire(eu.tx, T.WEB_GET, 0x31, rGet, true), jPage = wire(eu.tx, T.WEB_PAGE, 0x32, hiPart);
    res.push([tgNames[0], cGet === jGet && cRGet === jRGet && cPage === jPage]);
    const big = utf8(Array.from({ length: 12 }, (_, i) => `* line ${i + 1} of a page that compresses well\n`).join(''));
    const jt = [jGet, jRGet, jPage, wire(eu.tx, T.WEB_PAGE, 0x33, TC.webPageEncode('notice', big)[0]), wire(eu.tx, T.WEB_PAGE, 0x34, TC.webPageStatus('nothere', 1)),
      wire(eu.tx, T.WEB_PAGE, 0x35, cat(TC.routePut(5, 'eu', '*'), hiPart), true)].join('');
    const cL = lines(tb([...NA, '--tg-decode'], jt)), jL = TC.morseDecodeText(na.rx, jt).map(line);
    const cBack = TC.morseDecodeText(na.rx, cGet + cRGet + cPage).map(line), cSelf = lines(tb([...NA, '--tg-decode'], cGet + cRGet + cPage));
    res.push([tgNames[1], JSON.stringify(cL) === JSON.stringify(jL) && cL.length === 6 && JSON.stringify(cBack) === JSON.stringify(cSelf) && cBack.length === 3 &&
      cL[0] === `MSG type=web-get prio=2 seq=00000030 z=0 len=5 fixed=0 erased=0 sha256=${sha(utf8('index'))}` &&
      cL[1] === `MSG type=web-get prio=2 seq=00000031 z=0 len=5 fixed=0 erased=0 from=eu to=na ttl=7 sha256=${sha(utf8('index'))}` &&
      cL[2] === `MSG type=web-page prio=3 seq=00000032 z=0 len=${hiPart.length} fixed=0 erased=0 sha256=${sha(hiPart)}` &&
      /^MSG type=web-page prio=3 seq=00000033 z=1 len=\d+ fixed=0 erased=0 sha256=[0-9a-f]{64}$/.test(cL[3]) &&
      cL[4] === `MSG type=web-page prio=3 seq=00000034 z=0 len=13 fixed=0 erased=0 sha256=${sha(TC.webPageStatus('nothere', 1))}` &&
      cL[5] === `MSG type=web-page prio=3 seq=00000035 z=0 len=${hiPart.length} fixed=0 erased=0 from=eu to=* ttl=5 sha256=${sha(hiPart)}` &&
      JSON.stringify(cBack) === JSON.stringify(cL.slice(0, 3))]);
  }

  /* live session: C station eu with a published page of three parts; the JS peer is na */
  const published = utf8('# Station EU\n' + Array.from({ length: 30 }, (_, i) => `* item ${i + 1}: store-and-forward over a slow line\n`).join('') + '=> news News\n=> @na/index Station NA\n');
  fs.mkdirSync(path.join(dir, 'data_eu', 'www'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'data_eu', 'www', 'index.gmi'), published);
  const wport = port + 3, out = [], psk = new Uint8Array(fs.readFileSync(dir + '/secret.key')), pair = TC.keysPair(psk, 'na', 'eu');
  const cw = child(['--node', 'eu', '--peer', 'na', '--server', String(wport), '--baud', '115200', '--key-file', 'secret.key'], dir);
  cw.stdout.on('data', d => { const s = d.toString(); out.push(s); process.stdout.write(s.replace(/^/gm, '    C| ')); });
  cw.stderr.on('data', d => process.stdout.write('    C! ' + d));
  const wait = async (re, ms) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (re.test(out.join(''))) return true; await sleep(100); } return false; };
  const until = async (f, ms) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (f()) return true; await sleep(100); } return f(); };
  const acks = [], parts = [], seen = new Map(), rejected = [], asm = new TC.WebAssembler(), pages = [];
  const mk = (type, seq, plain, isRouted) => Buffer.from(TC.frameEncodeFlags(pair.tx, type, TC.typePrio(type), isRouted ? TC.FLAG_ROUTED : 0, seq, now(), crypto.randomBytes(12), plain));
  let sk = null, buf = Buffer.alloc(0), wseq = 0x61000000;
  const sendAcked = async (type, plain, isRouted) => { const s = wseq++; sk.write(mk(type, s, plain, isRouted)); await until(() => acks.includes(s), 5000); return acks.includes(s); };
  try {
    if (!await wait(/listening on/, 15000)) throw new Error('the C station of the TRANSAT-WEB session does not start');
    sk = net.connect(wport, '127.0.0.1');
    sk.on('data', d => {
      buf = Buffer.concat([buf, d]);
      let pos = 0;
      while (buf.length - pos >= 2) {
        if (buf[pos] !== 0xAA || buf[pos + 1] !== 0x55) { pos++; continue; }
        if (buf.length - pos < TC.HDR_LEN) break;
        const b = new Uint8Array(buf.buffer, buf.byteOffset, buf.length), h = TC.headerParse(b, pos);
        if (!h) { pos++; continue; }
        const total = TC.FRAME_OVERHEAD + h.clen;
        if (buf.length - pos < total) break;
        const v = TC.frameVerify(pair.rx, b, pos, total);
        if (v !== 'ok') { rejected.push(v); pos += v === 'crc' ? 1 : total; continue; }
        if (h.type === T.ACK) acks.push(h.seq);
        else {
          const first = !seen.has(h.seq);
          seen.set(h.seq, (seen.get(h.seq) || 0) + 1);
          if (first && h.type === T.WEB_PAGE) {
            const p = TC.frameOpen(pair.rx, b, pos, h), isRouted = !!(h.flags & TC.FLAG_ROUTED), rt = isRouted ? TC.routeParse(p) : null;
            const part = isRouted && !rt ? null : TC.webPageParse(rt ? p.subarray(rt.hlen) : p);
            parts.push({ seq: h.seq, prio: h.prio, routed: isRouted, rt, part });
            if (part) { const r = asm.push(TC.webStation(rt, 'eu'), part); if (r.st !== 'more') pages.push(Object.assign(r, { rt })); }
          }
          sk.write(Buffer.from(TC.frameEncode(pair.tx, T.ACK, 0, h.seq, now(), crypto.randomBytes(12), new Uint8Array(0))));
        }
        pos += total;
      }
      buf = buf.subarray(pos);
    });
    await new Promise((ok, ko) => { sk.on('connect', ok); sk.on('error', ko); });
    await wait(/peer connected/, 5000);

    /* page get: the request is not routed, the station at the other end of the line answers */
    const asked = await sendAcked(T.WEB_GET, utf8('index'), false);
    await until(() => pages.length >= 1, 10000);
    await sleep(2500);                                   /* an ACK that C did not accept would bring a retransmission */
    const pg = pages[0], np = Math.ceil(published.length / TC.WEB_PART);
    res.push([`${liveNames[0]} (${published.length} B, ${np} parts)`, asked && !!pg && pg.st === 'page' && pg.key === 'eu/index' && pg.parts === np && np === 3 && !pg.rt &&
      Buffer.compare(Buffer.from(pg.page), Buffer.from(published)) === 0 && parts.length === np && parts.every(p => p.part && !p.routed && p.prio === 3 && p.part.parts === np) &&
      parts.map(p => p.part.part).sort().join() === '0,1,2' && [...seen.values()].every(n => n === 1) && rejected.length === 0]);

    const n0 = pages.length;
    const asked1 = await sendAcked(T.WEB_GET, utf8('nothere'), false);
    await until(() => pages.length > n0, 8000);
    const none = pages[n0];
    const asked2 = await sendAcked(T.WEB_GET, cat(TC.routePut(7, 'na', 'eu'), utf8('index')), true);
    await until(() => pages.length > n0 + 1, 10000);
    const rp = pages[n0 + 1];
    res.push([liveNames[1], asked1 && !!none && none.st === 'status' && none.status === 1 && none.key === 'eu/nothere' && asked2 && !!rp && rp.st === 'page' && !!rp.rt &&
      rp.rt.origin === 'eu' && rp.rt.dest === 'na' && rp.key === 'eu/index' && Buffer.compare(Buffer.from(rp.page), Buffer.from(published)) === 0 && rejected.length === 0]);

    /* page send: three parts not routed (filed under the --peer name), then one routed part from another station */
    const notice = utf8('# Notice from NA\n' + Array.from({ length: 28 }, (_, i) => `* ${i + 1}. water, fuel and batteries are counted every evening\n`).join(''));
    const far = utf8('# Far station\nRelayed by an office.\n=> @eu/index Station EU\n');
    let pushed = true;
    for (const p of TC.webPageEncode('notice', notice)) pushed = await sendAcked(T.WEB_PAGE, p, false) && pushed;
    pushed = await sendAcked(T.WEB_PAGE, cat(TC.routePut(6, 'zz', 'eu'), TC.webPageEncode('far-page_1', far)[0]), true) && pushed;
    const fNotice = path.join(dir, 'data_eu', 'web', 'na', 'notice.gmi'), fFar = path.join(dir, 'data_eu', 'web', 'zz', 'far-page_1.gmi');
    await until(() => fs.existsSync(fNotice) && fs.existsSync(fFar), 8000);
    res.push([`${liveNames[2]} (${notice.length} B in ${TC.webPageEncode('notice', notice).length} parts, ${far.length} B)`, pushed &&
      fs.existsSync(fNotice) && Buffer.compare(fs.readFileSync(fNotice), Buffer.from(notice)) === 0 &&
      fs.existsSync(fFar) && Buffer.compare(fs.readFileSync(fFar), Buffer.from(far)) === 0]);
    cw.stdin.write('0\n'); await sleep(800);
  } finally {
    if (sk) sk.destroy();
    cw.kill();
  }
  return res;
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
  results.push(...await morseChecks());
  results.push(...await netChecks());
  results.push(...vaultChecks());
  results.push(...await webChecks());
  console.log('');
  for (const [name, ok] of results) console.log(`  ${ok === null ? 'SKIP' : ok ? 'PASS' : 'FAIL'}  ${name}`);
  const failed = results.filter(r => r[1] === false).length, skipped = results.filter(r => r[1] === null).length;
  if (skipped) console.log(`interop: ${skipped} check(s) skipped (see SKIP above)`);
  console.log(failed ? `interop: ${failed} FAILURE(S)` + (process.env.TRANSAT_KEEP ? ` - files kept in ${workDir}` : ' (TRANSAT_KEEP=1 keeps the work directory)') : 'interop: ALL PASSED');
  cleanup();
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error('FAILURE', e); if (vtimer) clearInterval(vtimer); cleanup(); process.exit(1); });
