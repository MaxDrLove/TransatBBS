# TransatBBS audit — "no Internet, only the old military Morse lines"

**Scenario.** The Internet, the mobile networks and the public telephone are
gone. Two stations remain connected by a **legacy military telegraph
circuit**: a wire line built for a hand key and a sounder, possibly relayed by
operators along the way. Fallbacks may include CW over radio, or no circuit
at all, with messages carried as written telegrams by courier. The question:
what does TransatBBS V1.1 lack to stay useful there, and what must be fixed
before it can be trusted?

**Method.**
- Code review of `transat_bbs.c` V1.1 (4434 lines) and of the web
  demonstrator.
- Protocol analysis: frame sizes, timers, duplex assumptions, key handling,
  durability.
- Throughput computed with the PARIS timing standard.
- Each change validated with the test suites (see *Validation*).

**Result.** 26 findings, none left open.
- **V1.2** fixed 18 of them with the **TRANSAT-MORSE** line encoding
  ([specification](TRANSAT-MORSE.md)) and robustness fixes.
- **V1.3** fixed 6 more: direction-bound keys, replay protection and relay
  offices ([TRANSAT-NET](TRANSAT-NET.md)), sealed keys and encrypted storage
  ([TRANSAT-VAULT](TRANSAT-VAULT.md)), light pages
  ([TRANSAT-WEB](TRANSAT-WEB.md)) and station scripts
  ([TRANSAT-SCRIPT](TRANSAT-SCRIPT.md)).
- 2 are mitigated: images over Morse (9) and the hand-written cryptography
  (16), which is now cross-checked against OpenSSL but still has no external
  audit.

## Summary

| # | Area | Severity | Finding | Status |
| --- | --- | --- | --- | --- |
| 1 | Line | Critical | Only binary 8N1 bytes; nothing can drive a Morse circuit | Fixed |
| 2 | Protocol | Critical | 66 B of overhead per frame and per ACK: about 75 s each at 20 WPM | Fixed |
| 3 | Protocol | High | No FEC: one miscopied letter loses a frame that took minutes | Fixed |
| 4 | Encoding | High | Binary data cannot be keyed or copied by a human | Fixed |
| 5 | Operations | High | No fallback when no machine link exists at all | Fixed |
| 6 | Keys | High | Key distribution assumes a file copy (USB or network) | Fixed |
| 7 | Line | Medium | Full-duplex assumption; deterministic timers keep colliding | Fixed |
| 8 | Timers | Medium | Timeouts and resync derived from 8N1 baud, wrong for Morse | Fixed |
| 9 | Line | Medium | TRANSAT-VISION cannot work at telegraph speeds | Mitigated |
| 10 | Protocol | Low | No time synchronisation without NTP | Fixed |
| 11 | Durability | High | ACK sent before the message was durably written | Fixed |
| 12 | Security | Medium | Logs keep raw control characters (terminal injection) | Fixed |
| 13 | Storage | Medium | Unbounded spool; a full disk leaves partial file queues | Fixed |
| 14 | Security | Medium | Compact frames need shorter tags and nonces (trade-off) | Fixed (documented) |
| 15 | Security | Medium | ACKs are not bound to a direction or identity | Fixed in V1.3 |
| 16 | Security | Info | Hand-written cryptography, no external audit | Mitigated in V1.3 |
| 17 | Offline | High | The web demonstrator needs the network to load | Fixed |
| 18 | Offline | Medium | No offline kit or field procedure | Fixed |
| 19 | Operations | Medium | No precedence vocabulary operators know (FLASH, IMMEDIATE...) | Fixed |
| 20 | Hardware | Medium | No safe way to key or sense a DC telegraph loop | Fixed |
| 21 | Routing | Medium | No multi-hop relay between telegraph offices | Fixed in V1.3 |
| 22 | Privacy | Low | Data and logs stored in clear | Fixed in V1.3 |
| 23 | Timing | High | Keyed elements collapse on hosts whose sleeps overshoot | Fixed |
| 24 | Security | High | Recorded frames can be replayed after a restart or 4096 frames later | Fixed in V1.3 |
| 25 | Operations | Medium | No standing information a station can consult on demand | Fixed in V1.3 |
| 26 | Operations | Medium | An unattended station cannot answer, beacon or keep a board | Fixed in V1.3 |

## Details

### 1. No Morse line interface — Critical — fixed

- **Finding.** V1.1 only speaks binary 8N1 bytes over TCP or a serial port.
  A telegraph circuit carries on/off keying of human-readable characters.
- **Fix.** TRANSAT-MORSE adds three line types:
  - `--morse WPM` writes paced Morse text, for a serial ASCII keyer/decoder
    or for the TCP simulation;
  - `--keying rts|dtr --sense cts|dsr|dcd` keys the line directly through
    the serial port modem lines, with an adaptive timing decoder;
  - `--ook` simulates a keyed line over TCP.

### 2. Frame overhead — Critical — fixed

- **Finding.** A V1.1 frame carries 66 bytes before any text: header 30,
  HMAC 32, CRC 4. Its ACK is another 66 bytes. That is about 75 s each at
  20 WPM, and the 12-byte random nonce alone costs 14 s.
- **Fix.** M-frames carry 17 bytes of overhead for data and 9 bytes for an
  ACK.
  - The nonce is derived from a 4-byte salt and the seq.
  - Tags are truncated HMAC-SHA256: 8 bytes, or 4 for ACKs.
  - There is no length field (it comes from the letter count) and no
    timestamp.
  - A short mail and its ACK take about 82 s at 20 WPM (63 s + 19 s),
    against 244 s for the same V1.1 frames spelled in Morse.

### 3. No forward error correction — High — fixed

- **Finding.** One corrupted byte invalidates a whole frame. On a Morse line
  the usual errors are a miscopied letter, an unreadable letter, or a
  dropped or split character. The CRC32 then forces a retransmission of a
  frame that may have taken minutes.
- **Fix.**
  - Reed-Solomon RS(31,25) over GF(32), where one symbol is exactly one
    letter.
  - An unreadable letter (`?`) is an erasure, so 6 erasures or 3 wrong
    letters can be repaired per block.
  - Groups of 5 letters resynchronise the stream: a group that came out too
    short or too long becomes 5 erasures instead of shifting everything that
    follows.

### 4. Binary data on a human channel — High — fixed

- **Finding.** Arbitrary bytes have no Morse representation.
- **Fix.** MORSE-32 carries 5 bits per character, using the 32 quickest
  Morse characters: the 26 letters plus the figures 2 to 7. These are the
  same characters as RFC 4648 base32, ordered by Morse length.
  - That is 11.9 dits per 5 bits on average, letter gap included.
  - Hexadecimal would need 18.0 dits for the same 5 bits, and figures alone
    25.6.
  - Every character can be keyed by hand and copied with a pencil.

### 5. No fallback without a machine link — High — fixed

- **Finding.** With no working computer link, V1.1 can do nothing.
- **Fix.** Telegram mode (`--paper`, or any mode):
  - `telegram` prints the queued frames as radiogram-style telegrams. Each
    carries `NR`, a precedence letter, `GR` (group count) and `KC` (key
    check). They are also written to `data_ID/outbox.txt`.
  - `copy` accepts typed groups. A data telegram prints the ACK telegram to
    send back, also kept in `data_ID/telegrams.txt`. An ACK telegram clears
    the spool.
  - The groups are end-to-end encrypted and authenticated, so **any relay
    office can retransmit them verbatim without holding the key**.

### 6. Key distribution — High — fixed

- **Finding.** "Copy `secret.key` out of band" assumes USB media or a
  network.
- **Fix.**
  - `--key-print` turns the key into a paper sheet of letter groups, with
    Reed-Solomon and a CRC-16; `--key-import` reads it back.
  - A 5-letter **key check code** lets two stations confirm by Morse or
    voice that they hold the same key without revealing it. It is shown by
    `--gen-key`, the menu, the status panel and every telegram.

### 7. Half-duplex lines — Medium — fixed

- **Finding.** A simplex wire or a CW channel carries one sender at a time.
  V1.1 transmits whenever it likes. Its retransmission timers are
  deterministic, so two stations that collided once collide again.
- **Fix.**
  - Listen before talk: no frame starts while a frame is being received, or
    within 10 dits of the last activity.
  - ACKs go out immediately after the end-of-frame sign `+` (AR).
  - The RTO is derived from the real Morse airtime, with a random factor of
    1.00 to 1.25.
  - On a keyed line, transitions heard during our own transmission (echo or
    collision) are discarded.

### 8. Timers derived from 8N1 — Medium — fixed

- **Finding.** RTO, silence resync and size estimates assumed 10 bits per
  byte at `--baud`.
- **Fix.** A Morse airtime model (PARIS: dit = 1.2/WPM s, letter gap 3,
  word gap 7) drives the RTO, the airtime estimates shown when a message is
  queued, and the parser timeout. The binary resync is disabled on Morse
  lines.

### 9. Images over Morse — Medium — mitigated

- **Finding.** TRANSAT-VISION frames are binary and meant for 25 bit/s and
  more.
- **Mitigation.** The `vision` command is refused on Morse and paper lines,
  with an explanation. A 64x48 thumbnail would still need several minutes
  per pass at 20 WPM.

### 10. No time synchronisation — Low — fixed

- **Finding.** V1.1 frames carry the sender clock; without NTP, clocks
  drift.
- **Fix.** M-frames carry no clock. The receiver stamps the reception time
  and says so. If operators need a date-time group (DTG), they put it in the
  text.

### 11. ACK before durable write — High — fixed

- **Finding.** In V1.1 the message log was not fsynced, so a power cut right
  after the ACK lost a message the sender had already deleted from its
  spool.
- **Fix.**
  - Logs are `fflush` + `fsync`ed before the ACK.
  - Incoming file blocks are synced before their ACK.
  - The completed file and its directory are synced after the rename.

### 12. Control characters in logs — Medium — fixed

- **Finding.** Received text was written raw to `inbox.log` and the other
  logs. `cat inbox.log` could replay escape sequences planted by a peer.
- **Fix.** Bytes below 0x20, 0x7F and the backslash are escaped (`\xHH`,
  `\\`).

### 13. Unbounded spool — Medium — fixed

- **Finding.** Nothing limited the spool. A full disk during a `file`
  command left partial queues.
- **Fix.** A quota of 4096 frames or 4 MiB, and `file` checks that the whole
  file fits before queuing anything.

### 14. Shorter tags and nonces — Medium — fixed, documented

- **Trade-off.**
  - Data tags are 64 bits, ACK tags 32 bits.
  - Forging an ACK blindly needs about 2^31 attempts. Each one costs about
    15 s on the line, so it cannot be done online.
  - A nonce is reused only if both stations use the same seq **and** draw
    the same 32-bit salt.
  - Keys are separate from V1.1 and VISION (domain-separated derivation).

### 15. ACK direction — Medium — fixed in V1.3

- **Finding.** Both directions of a link used the same keys, and an ACK
  names only a seq.
  - A frame could be reflected to its sender, who accepted it as coming
    from the other station.
  - A reflected ACK could acknowledge a frame of ours whose seq matched one
    we had acknowledged.
- **Fix.** `--peer ID` names the station at the other end. Every key is
  then derived for one direction, from the pre-shared key and the two
  station names ([TRANSAT-NET](TRANSAT-NET.md) section 2).
  - A reflected frame or ACK fails its HMAC.
  - The 5-letter key check code covers the two names, so a mistyped name
    shows up before any traffic.
  - Without `--peer` a station stays compatible with V1.2 and says so when
    it starts.

### 16. Cryptography — Info — mitigated in V1.3

- **Finding.** ChaCha20, SHA-256 and HMAC-SHA256 are written by hand. They
  pass the RFC 8439, FIPS 180-4 and RFC 4231 vectors, but there has been no
  external audit.
- **Mitigation.**
  - **Differential test.** `tests/crypto_diff.js` feeds about 2200
    pseudo-random inputs to the C code, to the JavaScript core and to
    OpenSSL (through Node.js), and requires identical results for SHA-256,
    HMAC-SHA256, ChaCha20, PBKDF2 and both CRCs. The inputs cover every
    length around the block boundaries, keys longer than a block, and block
    counters near 2^32. CI runs it on Linux x86-64, Linux ARM64 and macOS.
  - **Review of how the primitives are used.** It confirmed
    encrypt-then-MAC, a MAC over the whole header, verification before
    decryption and decompression, constant-time tag comparison, and
    separate keys per purpose. It found the replay weakness of finding 24
    and the reflection of finding 15, both fixed.
  - **Hardening.** The SHA-256 message schedule, the ChaCha20 initial
    state and the inner HMAC digest are now wiped after use.
- **Still true.** Nobody outside the project has audited this code. It is
  suitable for a prototype, not for classified traffic.

### 17. Web page needs the network — High — fixed

- **Fix.** The page is a single self-contained file.
- It now registers a service worker and a web app manifest, so it keeps
  working offline once opened.
- The Morse tab encodes and decodes telegrams, plays them as audible Morse,
  and generates and imports paper keys, entirely in the browser.

### 18. Offline kit and field procedure — Medium — fixed

See *Field checklist* below. Before the network disappears, keep:
- the release binaries for Windows, Linux x86-64/ARM and macOS;
- the single C file, which builds with any C11 compiler;
- the saved web page;
- printed paper keys.

### 19. Precedence — Medium — fixed

The four priorities map to the usual message precedences:

| Priority | Letter | Precedence |
| --- | --- | --- |
| 0 | Z | FLASH (alerts, ACKs) |
| 1 | O | IMMEDIATE (chat) |
| 2 | P | PRIORITY (mail, bulletins, presence) |
| 3 | R | ROUTINE (files) |

Telegrams and the status panel use these letters.

### 20. Keying and sensing a telegraph loop — Medium — fixed

The serial port's RTS or DTR output keys the line, and CTS, DSR or DCD
senses it. See *Hardware* below.

V1.2 had only run this path as a simulation over TCP. V1.3 adds two things:
- **A test of the real code path.** The end-to-end suite now runs two
  stations on a pair of pseudo-terminals, as a binary 8N1 link and as a
  Morse text line. On Linux it also runs the keyed line itself, with the
  modem-line `ioctl` calls answered by a small emulation of a null-modem
  cable: RTS to CTS, DTR to DSR and DCD, and the key released at exit.
- **A field check.** `--line-test` keys a port and reads the sensed line
  back. With a loopback plug or a closed loop it tells the operator
  whether the adapter works, how late the edges are, and which speed is
  safe.

A real DC loop still has to be tried with its optocoupler: no test bench
replaces that.

### 21. Multi-hop relay — Medium — fixed in V1.3

- **Finding.** Two stations only. Beyond one line, operators had to relay
  telegrams by hand.
- **Fix.** Relay offices ([TRANSAT-NET](TRANSAT-NET.md) sections 3 and 4).
  - A message may carry its origin, its destination and a hop limit:
    `mail @na Hello`, `alert @* Storm warning`.
  - An office runs one process per line and hands messages from one to the
    other through a directory (`--forward`).
  - Each hop acknowledges only once the message is durable in the next
    spool or outbox (custody transfer), so an office can hold traffic
    while the next line is down.
- **Limits.**
  - Each line has its own key, and an office decrypts and re-encrypts: it
    sees the plaintext. Where that is not acceptable, relay the telegram
    groups verbatim by hand, which needs no key at the office.
  - Routing tables are static and the topology should be loop-free; the
    hop limit bounds a mistake.

### 22. Data at rest — Low — fixed in V1.3

- **Finding.** Logs and received files were stored in clear, next to a key
  file in clear. A seized or lost station gave away its traffic and its
  key.
- **Fix.** [TRANSAT-VAULT](TRANSAT-VAULT.md).
  - The key file is sealed by a passphrase (PBKDF2-HMAC-SHA256, 200000
    iterations). `--gen-key F --seal` never writes the key in clear.
  - A station started with a sealed key keeps its logs, received files,
    images and relay hand-offs encrypted and authenticated.
  - `read` and `export` show them to the operator.
- **Limits.** This protects a station that is switched off. A running
  station holds its keys in memory, and a weak passphrase stays weak.

### 23. Keying precision on coarse timers — High — fixed

- **Finding.** Found during V1.2 validation. The keyed line first slept
  until absolute deadlines. Some hosts oversleep by tens of milliseconds:
  virtual machines, timer coalescing, a loaded field laptop. A late edge then
  shortens the next element by the same amount. A probe on the macOS CI
  runner measured `nanosleep(48 ms)` overshooting by 40 ms on average and up
  to 85 ms, against 0.1 ms on Linux. At 25 WPM a dit lasts 48 ms, so gaps fell
  to 0 ms, transitions arrived in pairs, and no frame decoded at all.
- **Fix.**
  - Each element and gap is timed from the actual previous edge, so a late
    edge can lengthen an element but never shorten the next one.
  - The key sleeps until a learnt margin before each edge, then yields until
    the edge itself.
  - The margin is calibrated when the line comes up. It grows at once after
    a late wake-up and shrinks slowly.
- **Measured.** On the same macOS runner the timing error fell from 33 ms to
  0.4–2.5 ms on average, with no collapsed gaps. The keyed test then passed
  with no retransmission; Reed-Solomon absorbed the one stray glitch. The
  price is CPU time spent yielding during the last margin before each edge:
  about 1 ms on Linux, the whole element on hosts that oversleep badly.

### 24. Replay of recorded frames — High — fixed in V1.3

- **Finding.** Found by the review of finding 16. The receiver remembered
  the last 4096 sequence numbers in memory only. Anyone who had recorded a
  frame on the line could send it again after the receiver restarted, or
  once 4096 other frames had passed: an old alert would be shown again as
  new.
- **Fix.** A persistent replay window ([TRANSAT-NET](TRANSAT-NET.md)
  section 5).
  - The station records each accepted sequence number durably before it
    acknowledges.
  - A frame older than the window is rejected and not acknowledged.
  - The sender never numbers more than 4000 frames ahead of its oldest
    unacknowledged frame, so honest traffic cannot fall out of the window.
  - `resync` forgets the window when the other station was reinstalled.

### 25. Standing information — Medium — fixed in V1.3

- **Finding.** Everything was a message pushed at a moment in time. A
  station had no way to keep a notice, a schedule or a stock list that
  others could consult when they needed it.
- **Fix.** Light pages ([TRANSAT-WEB](TRANSAT-WEB.md)).
  - A page is at most 4096 bytes of text in a ten-line markup, sent in
    512-byte parts that are acknowledged one by one.
  - `page get @na` asks for a page, through relay offices if needed;
    `page send @* notice` pushes one to every station.
  - `--web PORT` shows messages and pages in a browser on the same
    machine, through one small HTML page without JavaScript.

### 26. Unattended stations — Medium — fixed in V1.3

- **Finding.** A station did nothing without its operator: no automatic
  answer, no beacon, no board.
- **Fix.** Station scripts in Lua ([TRANSAT-SCRIPT](TRANSAT-SCRIPT.md)).
  - The interpreter is built into the program, so nothing else has to be
    installed.
  - A script reacts to messages, files, pages and the clock, and can send
    messages and publish pages.
  - It cannot start a program or reach a file outside its own directory,
    and each call is bounded in instructions and memory.

## Field checklist (*informative*)

1. **Before.**
   - Generate one key per line with `--gen-key F --seal` and choose a
     passphrase. The station then encrypts what it stores.
   - Agree the station names: both ends of a line start with `--node` and
     `--peer` naming each other.
   - Print each key with `--key-print` and seal it in an envelope.
   - Write down its key check code (KC). It covers the key and both names.
   - Keep binaries, the C file, the Lua scripts and the saved web page on
     two media.
   - Check each serial adapter with `--line-test` and a loopback plug.
2. **On the line.**
   - Agree a speed: 12–20 WPM for hand keying, higher for machine-to-machine.
   - Compare the KC before traffic.
   - Use `telegram` to print traffic and `copy` to enter what was received.
   - Send back the ACK telegram printed by the receiver.
3. **Relay.**
   - An office with a station on each line forwards routed messages by
     itself (`--forward`). It holds them while the next line is down.
   - An office without a key copies and resends the groups as they are. A
     `?` for an unreadable letter is fine: Reed-Solomon repairs up to 6 per
     block.
4. **Precedence.** Use `alert` for FLASH traffic; it overtakes everything
   else.
5. **Standing information.** Publish what others will look for (schedule,
   stocks, frequencies) as a light page of a few hundred bytes, and let
   them fetch it when the line is quiet.
6. **Leaving the station.** Take the passphrase file with you if you use
   one. A script can answer mail and send a beacon meanwhile.
7. **After a reinstall.** If the other station lost its data directory,
   its frames are rejected as replays: type `resync`, then compare the KC
   again.

## Hardware (*informative*)

Old telegraph circuits are DC loops, often 20–120 V and 20–60 mA. **Never
connect a loop to a serial port directly.**

- **Keying.** RTS (or DTR) drives an optocoupler or a small relay through a
  resistor; its contact is wired in series with the loop, where the key
  would be.
- **Sensing.** The loop current flows through the LED of an optocoupler,
  with a series resistor and a reverse diode. The phototransistor pulls CTS
  (or DSR or DCD) to the positive level of the port. Use `--sense-invert` if
  your wiring reads inverted.
- **Closed-circuit lines.** Some circuits carry current when idle. The
  decoder treats a mark longer than 8 dits as an idle line.
- **Checking an adapter.** Join RTS to CTS (or DTR to DSR) with a loopback
  plug, or close the loop, and run:

  ```sh
  ./transat_bbs --line-test --serial /dev/ttyUSB0 --keying rts --sense cts --expect-loop
  ```

  It reports whether the modem lines work, whether the sensed line follows
  the key, how late the edges are, and the highest speed that keeps a
  fourfold margin.

## Validation

Measured on the V1.3 code. Every item passed.

- **Self-tests.** `--selftest` prints 160 lines and ends with
  `SUCCESS: 0 failure(s)`, with and without the script engine. Besides the
  RFC 8439, FIPS 180-4, RFC 4231 and RFC 7914 vectors, the blocks cover:
  - TRANSAT-MORSE: the MORSE-32 table, Reed-Solomon correction of errors
    and erasures, M-frame vectors, the parser, a noisy line, the paper key,
    the keyed-line decoder with ±20 % jitter;
  - TRANSAT-NET: direction-bound key vectors, reflection rejected for every
    frame kind, the routing header, the forwarding table, hand-off entries,
    the replay window across the 32-bit wrap and its journal;
  - TRANSAT-VAULT: PBKDF2, the sealed key file, `vault.id`, log records,
    sealed files written at any offset, sealed hand-offs, every kind of
    damage rejected;
  - TRANSAT-WEB: the part codec and each malformed case, pages of 1, 512,
    513 and 4096 bytes, the assembler, the markup, HTML escaping, HTTP
    request parsing;
  - TRANSAT-SCRIPT: every event and function, the sandbox, the instruction
    and memory limits, the seven example scripts.
- **End-to-end** (`tests/loopback.sh`, 16 sections, about 395 checks with
  the script engine):
  - sections 0–9: messages, files, noise, spool reload, garbage, VISION,
    Morse text line with noise, paper telegrams and keys, keyed line over
    TCP;
  - section 10: peer binding, a relay office of two processes with two
    keys (mail, broadcast, file, no route, hop limit, custody while a
    process is down), the replay window across a restart, `resync`, the
    sender-side limit;
  - section 11: a serial port on a pair of pseudo-terminals, as a binary
    8N1 link and as a Morse text line; on Linux also the keyed line with
    emulated modem lines (RTS/CTS, DTR/DSR, DTR/DCD, key released at exit)
    and `--line-test`;
  - section 12: sealed keys, two vault stations with nothing in clear on
    the disk, `read` and `export`, a wrong passphrase, a cut record file, a
    relay office with sealed hand-offs;
  - section 13: light pages published, fetched, shown and pushed; a
    4096-byte page in 8 parts on a noisy line, byte-identical; a routed
    request through the relay office; a Morse line; a vault station;
  - section 14: the web gateway: the station page (2336 bytes with one
    message and one page, no script element), its security headers, a
    foreign `Host` refused, the session token, a message sent from the
    form, received text HTML-escaped, a page rendered, cut and oversized
    requests;
  - section 15: the seven example scripts, including the station card,
    shift log, reminder and poll, a syntax error, an endless loop
    stopped by the instruction limit, an error with its line number,
    `script reload`, `on_command`.
- **Fuzzing.** `tests/fuzz.c` feeds valid then mutated frames of every
  type, routing headers, hand-off entries, vault files, page parts, HTTP
  requests and page markup. It ran 30,000 iterations clean under UBSan
  locally; CI runs it under ASan and UBSan.
- **Cryptography against OpenSSL.** `tests/crypto_diff.js`: 2175 inputs,
  0 differences in C and 0 in JavaScript.
- **Interoperability.** `tests/interop.js` passes all its checks with no
  skip: frames, VISION, telegrams, paper and sealed keys, peer-bound and
  routed traffic, hand-off entries, replays, and light pages exchanged
  live between the JavaScript core and the C program.
- **Web page.** 96 of 96 self-tests pass. A headless browser run plays the
  guided demo of every tab and the full tour to the end, with no console
  error and no page overflow at 700 px or 390 px.
- **Builds.** No warnings with `-Wall -Wextra -Wshadow -Wformat=2 -Werror`,
  with and without the script engine: gcc at -O0, -O2, -O3 and -Os, and
  clang for Linux (glibc and musl), Linux ARM64 and macOS.
- **CI.** Runs on Linux x86-64 and ARM64, macOS and Windows (Cygwin), plus
  the sanitizer job.
- **Not covered.** A real telegraph loop with its optocoupler, and an
  external review of the cryptography.