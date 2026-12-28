# TRANSAT-MORSE 1 — protocol specification

TRANSAT-MORSE lets TransatBBS work when the only thing left is a **Morse
telegraph circuit**: an old military wire line with key and sounder, a radio
CW link, or no link at all — a human operator with pencil, paper and hand key.

It is a **line encoding** of the existing BBS frames. The spool keeps
standard V1.1 frames. Whenever a frame leaves on a Morse line or is printed
as a telegram, it is converted into a compact **M-frame**, spelled with the
32 quickest Morse characters, protected by Reed-Solomon over GF(32) and sent
as 5-letter groups between `=` and `+`, like a radiogram.

Everything below is normative unless marked *informative*. The C program
(`transat_bbs.c`) is the reference implementation. The JavaScript core in
`index.html` must be bit-exact with it.

## 1. Keys

Derived with the same construction as V1.1 and VISION,
`derive(label) = SHA-256(label || psk)` where psk is the 32-byte pre-shared key:

| Name | Label (ASCII, no terminator) |
| --- | --- |
| `menc` | `TRANSAT-MORSE/1/encryption` |
| `mmac` | `TRANSAT-MORSE/1/authentication` |
| key check | `TRANSAT-MORSE/1/key-check` |

The **key check code** is 5 letters long. Encode the first 4 bytes of
`derive("TRANSAT-MORSE/1/key-check")` with MORSE-32 (section 3), which gives
7 letters, and keep the first 5. Two stations compare these 5 letters by voice
or Morse to confirm they hold the same key without revealing it.

With `--peer` (V1.3), each direction has its own `menc` and `mmac`, and the
key check code also covers the two station names: see
[TRANSAT-NET](TRANSAT-NET.md) section 2.

## 2. M-frame (bytes)

```text
byte 0     type << 4 | prio << 2 | Z << 1 | R
bytes 1-4  seq, big-endian (the V1.1 seq of the spooled frame)
ACK  (type 9):  + tag4                          total 9 bytes
DATA (type 1-8): + salt(4) + ciphertext(clen) + tag8   total 17 + clen bytes
```

- `type` uses the V1.1 codes: 1 mail, 2 bulletin, 3 alert, 4 alive, 5 chat,
  6 file-meta, 7 file-block, 8 file-end, 9 ack.
- `prio` must equal the V1.1 priority of the type:
  - 0 for alert and ack;
  - 1 for chat;
  - 2 for mail, bulletin and alive;
  - 3 for files.
- `Z` = 1 when the body is LZ77-compressed. The rule is exactly V1.1's:
  compression is tried when the plaintext is at least 8 bytes and kept only
  if the result is shorter. For ACKs, `prio` = 0 and `Z` = 0.
- `R` = 1 when the plaintext starts with a routing header
  ([TRANSAT-NET](TRANSAT-NET.md) section 3, V1.3). It is always 0 in an ACK.
  TRANSAT-MORSE 1 as shipped in V1.2 reserved this bit and rejects `R` = 1.
- `salt` is 4 bytes. When a spooled V1.1 frame is converted, it is the first
  4 bytes of that frame's random 12-byte nonce, so every retransmission of a
  frame is identical.
- `nonce` (12 bytes) = `salt || seq (BE32) || 4D 4F 52 53` (`"MORS"`).
- `ciphertext = ChaCha20(menc, counter = 1, nonce) XOR body`. The body is the
  LZ77 stream if `Z` = 1, otherwise the plaintext. `clen` may be 0, but must
  be at least 1 when `Z` = 1.
- DATA `tag8` = the first 8 bytes of HMAC-SHA256(`mmac`, bytes 0 .. 9+clen-1),
  i.e. header, seq, salt and ciphertext.
- ACK `tag4` = the first 4 bytes of HMAC-SHA256(`mmac`, bytes 0..4).
- There is no length field and no timestamp:
  - the length comes from the letter count (section 3);
  - the receiver stamps the reception time;
  - an LZ77 body is decompressed until its input is exhausted, at most 1100
    output bytes.

A receiver rejects a frame when any of these holds:
- the type is outside 1..9;
- prio does not match the type;
- an ACK is not 9 bytes long, or has Z or R set;
- a DATA frame is shorter than 17 bytes;
- Z is set with clen = 0;
- the tag is bad (compared in constant time);
- LZ77 decompression fails.

## 3. MORSE-32 letters

Each 5-bit value maps to one of the 32 quickest Morse letters and figures.
The duration is in dit units, with the gaps between elements included and the
letter gap excluded:

| v | ch | code | dits | v | ch | code | dits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | E | `.` | 1 | 16 | L | `.-..` | 9 |
| 1 | T | `-` | 3 | 17 | B | `-...` | 9 |
| 2 | I | `..` | 3 | 18 | 5 | `.....` | 9 |
| 3 | A | `.-` | 5 | 19 | O | `---` | 11 |
| 4 | N | `-.` | 5 | 20 | P | `.--.` | 11 |
| 5 | S | `...` | 5 | 21 | X | `-..-` | 11 |
| 6 | M | `--` | 7 | 22 | C | `-.-.` | 11 |
| 7 | U | `..-` | 7 | 23 | Z | `--..` | 11 |
| 8 | R | `.-.` | 7 | 24 | 4 | `....-` | 11 |
| 9 | D | `-..` | 7 | 25 | 6 | `-....` | 11 |
| 10 | H | `....` | 7 | 26 | J | `.---` | 13 |
| 11 | W | `.--` | 9 | 27 | Y | `-.--` | 13 |
| 12 | K | `-.-` | 9 | 28 | Q | `--.-` | 13 |
| 13 | G | `--.` | 9 | 29 | 3 | `...--` | 13 |
| 14 | V | `...-` | 9 | 30 | 7 | `--...` | 13 |
| 15 | F | `..-.` | 9 | 31 | 2 | `..---` | 15 |

The alphabet string in value order is `ETIANSMURDHWKGVFLB5OPXCZ46JYQ372`.

Bytes are converted to bits most significant first and cut into 5-bit values.
The last value is padded with zero bits, so `n` bytes give `ceil(8n/5)`
letters and `L` letters give `floor(5L/8)` bytes. A decoder rejects:
- a letter count `L` for which `ceil(8 * floor(5L/8) / 5) != L`;
- non-zero padding bits.

Other Morse characters used:

| ch | code | role |
| --- | --- | --- |
| `=` | `-...-` (BT) | start of frame |
| `+` | `.-.-.` (AR) | end of frame |
| `?` | `..--..` | unreadable letter (erasure) |
| `0 1 8 9 / . ,` | standard | never sent; read as an erasure |

Timing follows the PARIS standard:
- dit = 1.2 / WPM seconds;
- dah = 3 dits;
- gaps: 1 dit between elements, 3 between letters, 7 between words.

## 4. Reed-Solomon over GF(32)

- Field GF(2^5), primitive polynomial `x^5 + x^2 + 1` (0x25), α = 2.
- Generator `g(x) = (x + α^1)(x + α^2) ... (x + α^6)`: 6 parity letters per
  block, first consecutive root 1.
- Blocks of up to **25 data letters**, i.e. RS(31,25). The last block is
  shortened to 1..25 data letters, plus its 6 parity letters.
- Systematic encoding:
  - the data letters `m0 .. m(k-1)` are transmitted first, then the parity
    `p0 .. p5`;
  - the parity is the remainder of `m(x) * x^6 mod g(x)`, with
    `m(x) = sum m_j x^(k-1-j)`;
  - `p0` is the coefficient of `x^5` and `p5` the coefficient of `x^0`;
  - equivalently, the codeword `c(x) = sum c_j x^(n-1-j)` satisfies
    `c(α^i) = 0` for i = 1..6.
- Frame letter stream:
  - the data letters are cut into consecutive blocks of 25 (the last block is
    shorter), and each block is followed by its 6 parity letters;
  - total `T = L + 6 * ceil(L/25)`;
  - the receiver derives the layout from `T`: `floor(T/31)` full blocks, and a
    remainder `r = T mod 31` that must be 0 or at least 7 (1..6 is invalid).
- Decoding corrects `e` errors and `f` erasures per block when `2e + f <= 6`,
  with errors-and-erasures Berlekamp-Massey, a Chien search and Forney. The
  decoder reports failure when:
  - the locator degree does not match its number of roots;
  - a root falls outside the shortened block;
  - the corrected word has non-zero syndromes.

## 5. Wire text and telegrams

An M-frame is sent as text:

```text
= KTEIA NSMUR DHWKG VFLB5 OPXCZ 46JYQ 372 +
```

The text is `"= "`, then the letter stream in groups of 5 separated by one
space (the last group may be shorter), then `" +"` and a newline.

**Pacing (airtime):**
- each Morse character takes `dits(ch) + 3`;
- a space takes 4 more dits, making the 7-dit word gap;
- a newline takes 7 dits.

**Parser** (used by the link, the console, `--tg-decode` and the paper key
import). Input is upper-cased first.
- Outside a frame, everything except `=` is ignored, so headers such as
  `NR 2A Z GR 9` are harmless.
- `=` opens a frame. Inside a frame, a new `=` drops the partial frame.
- Whitespace closes the current group.
- An alphabet character adds its value to the group.
- `?` and any other printable ASCII character add an **erasure**. Other
  control bytes and bytes 0x80 and above are ignored.
- `+` closes the frame:
  - every group except the last one must have 5 symbols; a group of any other
    length is replaced by 5 erasures (resynchronisation on group spacing);
  - the last group must have 1..5 symbols;
  - more than 2400 symbols drops the frame.
- On a link, a frame left open with no input for `max(30 s, 40 dits)` is
  dropped.

**Telegram (paper) form** (*informative* layout):

```text
NR 0000002A P PRIORITY MAIL GR 9 KC ABCDE
= KTEIA NSMUR DHWKG VFLB5 OPXCZ 46JYQ
372ET IA +
```

- Precedence letters follow military usage: p0 Z FLASH, p1 O IMMEDIATE,
  p2 P PRIORITY, p3 R ROUTINE.
- `GR` is the group count and `KC` the key check code.
- An acknowledgement telegram has the header `ACK NR <SEQ> KC <kc>`.
- Any relay office can resend the groups verbatim without holding the key.

## 6. Paper key

A key can travel on paper, by courier or in a sealed envelope.
- The payload is `psk (32 bytes) || CRC-16/CCITT-FALSE(psk)` big-endian
  (poly 0x1021, init 0xFFFF): 34 bytes.
- It is encoded exactly like an M-frame byte string: MORSE-32 (55 letters),
  then RS blocks (73 letters), then the `= ... +` text.
- The import rejects anything other than 34 bytes with a valid CRC.

## 7. Line behaviour

- **Text line** (`--morse WPM`): the wire text is written one character at a
  time, paced at its Morse duration. It works over TCP (simulation) or with a
  serial ASCII keyer/decoder.
- **Keyed line** (OOK):
  - `--ook` over TCP sends one byte per transition: `0x31` = key down,
    `0x30` = key up.
  - `--keying rts|dtr` with `--sense cts|dsr|dcd` (`--sense-invert`) drives a
    serial port's modem lines through a relay or optocoupler.
  - The receiver classifies what it measures:
    - a mark under 2 dits is a dit, otherwise a dah;
    - a space under 2 dits is inside a letter, under 5 a letter end,
      otherwise a word end;
    - a mark over 8 dits means an idle or stuck line and gives `?`.
  - The dit length adapts with quarter weight, kept within 0.5x to 2x of
    nominal.
  - The sender times each element and gap from its actual previous edge, so
    a late edge never shortens the next element. It sleeps until a learnt
    margin before each edge, then yields until the edge (*informative*: this
    keeps the edges within a few milliseconds on hosts whose sleeps
    overshoot by tens of milliseconds).
  - Echo and collisions:
    - transitions received while sending are discarded;
    - the decoder is reset after each transmission.
- **Half duplex**:
  - Listen before talk: no data frame starts while the parser has an open
    frame or within 10 dits of the last received activity.
  - An ACK goes out right after the `+` of the frame it acknowledges.
- **Retransmission**:
  - `rto = 3 + 2 * airtime(ACK) + airtime(frame)`;
  - then the V1.1 backoff, x1.25 per retry and at most 2x;
  - then a random factor of 1.00 to 1.25, so the two stations never stay in
    step.
- **Simulated noise** (`--noise N`) applies to each Morse character with
  probability N per 10000. When a character is hit:
  - 60 %: one element flips between dit and dah, giving the matching character,
    or `?` if the result is not a known character;
  - 20 %: the character becomes `?`;
  - 10 %: the character is dropped;
  - 10 %: the character splits in two at a random element boundary, each part
    read as a character or `?`. A single-element character is dropped instead.
- TRANSAT-VISION needs a binary 8N1 link and is refused on Morse and paper
  lines.

## 8. Throughput (*informative*)

- A MORSE-32 letter averages 8.94 dits plus the 3-dit letter gap, and
  grouping by 5 adds 0.8 dit per letter.
- At 20 WPM (60 ms dit) that is about 0.76 s per letter, or **6.5 bit/s** of
  raw data before FEC.
- A short mail of 21 characters makes a 38-byte M-frame: 79 letters with
  parity, about 63 s on the line including the `=` and `+` signs. Its ACK is
  21 letters, about 19 s.
- The same mail as a V1.1 frame spelled in MORSE-32 would take 176 letters,
  and its ACK 136, about 244 s in total.
