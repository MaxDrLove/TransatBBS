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

**Result.** 23 findings. 18 are fixed in **V1.2** by the new **TRANSAT-MORSE**
line encoding ([specification](TRANSAT-MORSE.md)) and by robustness fixes. 1
is mitigated by documentation. 4 stay open on the roadmap.

## Summary

| # | Area | Severity | Finding | V1.2 |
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
| 15 | Security | Medium | ACKs are not bound to a direction or identity | Open |
| 16 | Security | Info | Hand-written cryptography, no external audit | Open |
| 17 | Offline | High | The web demonstrator needs the network to load | Fixed |
| 18 | Offline | Medium | No offline kit or field procedure | Fixed |
| 19 | Operations | Medium | No precedence vocabulary operators know (FLASH, IMMEDIATE...) | Fixed |
| 20 | Hardware | Medium | No safe way to key or sense a DC telegraph loop | Fixed |
| 21 | Routing | Medium | No multi-hop relay between telegraph offices | Open (manual relay works) |
| 22 | Privacy | Low | Data and logs stored in clear | Open |
| 23 | Timing | High | Keyed elements collapse on hosts whose sleeps overshoot | Fixed |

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

### 15. ACK direction — Medium — open

- **Finding.** An ACK names only a seq. A reflected ACK could acknowledge a
  frame of ours whose seq matches one we acknowledged. Both stations start
  from random 30-bit seqs, so this is unlikely but not excluded.
- **Plan.** Station identities and per-direction keys in V2.

### 16. Cryptography — Info — open

ChaCha20 and HMAC-SHA256 are written by hand. They pass the RFC 8439,
FIPS 180-4 and RFC 4231 vectors, but there has been no external audit. They
are suitable for a prototype, not for classified traffic.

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

### 21. Multi-hop relay — Medium — open

- **Workaround.** Relay offices retransmit telegrams verbatim, by hand or
  with a second TransatBBS station. The groups are opaque to them.
- **Plan.** Automatic store-and-forward routing, with TTL and station
  identities, remains on the roadmap (V2).

### 22. Data at rest — Low — open

Spool, logs and received files are stored in clear on the station disk.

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

## Field checklist (*informative*)

1. **Before.**
   - Generate one key per pair of stations with `--gen-key`.
   - Print it with `--key-print` and seal it in an envelope.
   - Write down its key check code (KC).
   - Keep binaries, the C file and the saved web page on two media.
2. **On the line.**
   - Agree a speed: 12–20 WPM for hand keying, higher for machine-to-machine.
   - Compare the KC before traffic.
   - Use `telegram` to print traffic and `copy` to enter what was received.
   - Send back the ACK telegram printed by the receiver.
3. **Relay.** An intermediate office copies and resends the groups as they
   are. A `?` for an unreadable letter is fine: Reed-Solomon repairs up to 6
   per block.
4. **Precedence.** Use `alert` for FLASH traffic; it overtakes everything
   else.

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

## Validation

Measured on the V1.2 code. Every item passed.

- **Self-tests.** `--selftest` passes on every build: 22 new TRANSAT-MORSE checks. They cover:
  - the MORSE-32 table;
  - the RS generator and parity vectors;
  - correction of errors, erasures and both mixed, in full and shortened blocks, plus a failure when 7
    erasures exceed the capacity;
  - the M-frame and M-ACK vectors;
  - the key check code;
  - parser resynchronisation;
  - a noisy line at 0.5 % letter noise: 195 of 200 frames decoded, none wrong;
  - the paper key with 2 wrong letters;
  - the OOK decoder with ±20 % timing jitter.
- **End-to-end** (`tests/loopback.sh`, all sections pass):
  - section 7: a 120-WPM Morse text line with letter noise. Mails, an alert and chat go both ways, Reed-Solomon
    corrections are counted, VISION is refused, and both spools end empty;
  - section 8: two `--paper` stations. The telegrams carry 2 miscopied letters; the ACK telegrams come back
    and the spool ends empty. The section also round-trips `--tg-encode`/`--tg-decode`, rejects a wrong key,
    round-trips the paper key with a miscopied letter, and refuses to overwrite a key;
  - section 9: a keyed (OOK) line over TCP at 25 WPM, with a mail and its ACK each way. It also passes on
    the macOS runner, whose sleeps overshoot by up to 85 ms (finding 23).
- **Fuzzing.** `tests/fuzz.c` adds the Morse text path, `copy`, the OOK decoder, the RS and paper-key
  decoders and the LZ77 inflater. It ran 30,000 iterations clean under UBSan locally; CI runs it under ASan
  and UBSan.
- **Interoperability.** `tests/interop.js` passes all 25 checks, 9 of them for TRANSAT-MORSE:
  - telegrams byte-identical between the JavaScript core and C (mail, compressed alert, chat, bulletin, ACK);
  - cross-decoding with errors and erasures, plus the rejections;
  - paper keys in both directions;
  - a live Morse line with a mail and its ACK in each direction.
- **Web page.** 54 of 54 self-tests pass. A headless browser run shows no console errors and no page
  overflow at 700 px or 390 px.
- **Builds.** No warnings with `-Wall -Wextra -Wshadow -Wformat=2 -Werror`:
  - gcc at -O0, -O2, -O3 and -Os;
  - clang for Linux x86-64 (musl and glibc), Linux ARM64, Linux ARMv7, and macOS ARM64 and x86-64.
- **CI.** Runs on Linux x86-64 and ARM64, macOS and Windows (Cygwin), plus the sanitizer job.
