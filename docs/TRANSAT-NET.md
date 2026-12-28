# TRANSAT-NET 1 — station identities, direction-bound keys and relay offices

TRANSAT-NET adds three things to TransatBBS V1.3:

1. **Peer binding.** Each direction of a link gets its own keys, derived from
   the names of the two stations. A frame or an ACK can no longer be
   reflected back to its sender or replayed in the other direction.
2. **Routed messages.** A message may carry its origin, its destination and
   a hop limit (TTL).
3. **Relay offices.** A station with several lines forwards routed messages
   from one line to another, store-and-forward, with custody transfer at
   each hop. A **hub** is an office whose processes share one station name
   (section 4.5), for example one hub per country of the G7.

Everything below is normative unless marked *informative*. The C program
(`transat_bbs.c`) is the reference implementation. The JavaScript core in
`index.html` must be bit-exact with it.

Without `--peer` and without routed messages, a V1.3 station is bit-exact
with V1.2 on the wire.

## 1. Station identity

A station is named by `--node ID`, with ID matching `[A-Za-z0-9_-]{1,16}`.
Identifiers are compared byte for byte (case-sensitive).

## 2. Peer binding (`--peer ID`)

`--peer ID` names the station at the other end of the line. `ID` follows the
same syntax as `--node` and must differ from it.

With `psk` the 32-byte pre-shared key, and `L` one of the six key labels of
V1.1, TRANSAT-VISION and TRANSAT-MORSE:

```text
key(L, from, to) = SHA-256(L || psk || from || 0x00 || to)
```

- A station **sends** with `key(L, own, peer)` and **receives** with
  `key(L, peer, own)`. This covers every frame type, ACKs included, on
  binary links, VISION streams, Morse lines and paper telegrams.
- The **key check code** becomes
  `SHA-256("TRANSAT-MORSE/1/key-check" || psk || lo || 0x00 || hi)`, encoded
  as in TRANSAT-MORSE section 1. `lo` and `hi` are the two identifiers in
  ascending byte order (`memcmp` order; when one is a prefix of the other,
  the shorter one is `lo`). Both stations therefore show the same code, and
  it changes when either name is wrong.
- Without `--peer`, the V1.2 derivation `SHA-256(L || psk)` is used in both
  directions, and the station says so when it starts.
- Frames already in the spool were sealed with the sending keys of the
  moment. When the spool is loaded, a frame whose HMAC does not verify with
  the current sending key is set aside (renamed `SEQ.frm.old`) and reported.

Test vectors, psk = `00 01 .. 1f`:

| Item | Value |
| --- | --- |
| key check, no peer | `MCXYC` |
| key check, `eu` and `na` | `PPX4R` |
| key check, `na` and `r1` | `OCGQK` |
| `TRANSAT-BBS/1.1/chiffrement`, eu → na | `4f9db4abe5f1c663a1b89e8c722ac75f92bd44d983212a1ca1cae89b8fd59728` |
| `TRANSAT-BBS/1.1/authentification`, eu → na | `299d233376a69ee6d36883ff8b308e4be64a5004b57a8b316198739831bbbd63` |
| `TRANSAT-MORSE/1/encryption`, na → eu | `968d6d98f17b79119b515fcbc0b5ce1b9e4f84d7928b2ef796ceada7f452a99d` |
| `TRANSAT-MORSE/1/authentication`, na → eu | `cbb3ae86f55e8cdf13f1e994dfcd64355c4e8ba4ceefa12201df36f32e2c1ec3` |

## 3. Routed messages

### 3.1 Flag

- V1.1 frame: bit `0x02` of the flags byte (`FLAG_ROUTED`). The valid flag
  mask becomes `0x03`.
- M-frame: bit 0 of byte 0, `R` (reserved in TRANSAT-MORSE 1).
- ACKs are never routed: an ACK carrying the flag is rejected as malformed.
  A V1.2 station rejects routed frames as malformed.
- TRANSAT-VISION streams are link-local and are never routed.

### 3.2 Routing header

When the flag is set, the plaintext starts with a routing header. The
header is part of the plaintext: it is compressed, encrypted and
authenticated with it.

```text
byte 0   ttl << 4 | (olen - 1)      ttl 0..15, olen 1..16
byte 1   0   << 4 | (dlen - 1)      upper nibble reserved, must be 0; dlen 1..16
origin   olen bytes
dest     dlen bytes
body     the message of the frame type, exactly as when not routed
```

- `origin` is a station identifier.
- `dest` is a station identifier, or the single byte `*` (0x2A) meaning
  every station.
- Example: origin `eu`, dest `na`, ttl 7, body `HELLO` gives the plaintext
  `71 01 65 75 6e 61 48 45 4c 4c 4f`. With psk = `00 01 .. 1f`, peer
  binding eu → na, a mail with seq `0000002a` and salt `01020304`, the
  telegram is
  `= ANEEE ETHEN TEMTA CJHSN 3ZXD3 N7X4W R2HUQ BAG2E WWMFD YD47W 5JGJP PI +`.
- A header is malformed when the plaintext is shorter than the header, the
  reserved nibble is not 0, or a name has a byte outside the identifier
  alphabet (`*` alone excepted for `dest`). A malformed routed frame is
  acknowledged, counted and dropped.

### 3.3 Sending

- `--ttl N` (1..15, default 7) sets the initial hop limit.
- A message command accepts a leading `@DEST` word: `mail @na Hello`,
  `alert @* Storm warning`, `file @na guide.txt`.
- `--dest ID` sets a default destination for commands without `@DEST`.
  `@-` forces a message that is not routed.
- Every frame of a routed file transfer (metadata, blocks, end) carries the
  routing header.
- The longest console text stays 1024 bytes. The header adds at most
  34 bytes, within the 1100-byte plaintext limit.

### 3.4 Receiving

After authentication and duplicate detection, a routed frame is handled in
this order:

1. `origin` equals the own identifier: the frame came back. It is dropped
   and reported (routing loop).
2. `dest` is the own identifier: local delivery, showing the origin.
3. `dest` is `*`: forwarding (rule 4, silently skipped when the station has
   no forwarding entry; a broadcast that reached its hop limit is reported
   and not forwarded), then local delivery.
4. Otherwise, forwarding:
   - no forwarding entry matches: dropped and reported (no route);
   - `ttl` is 0: dropped and reported (hop limit);
   - else one hand-off entry per selected target, with `ttl - 1`.

The frame is acknowledged once everything above is durable. If a hand-off
entry cannot be written, the frame is **not** acknowledged, not delivered
and not recorded as seen: the sender will repeat it.

A frame that is not routed is delivered locally, exactly as in V1.2. It is
never forwarded.

## 4. Relay office

A relay office runs **one process per line**, each with its own key and
data directory, and its own `--node` identifier, or the same one for all of
them in a hub (section 4.5). The processes of an office hand
messages to each other through directories.

### 4.1 Forwarding table

`--forward [ID[,ID...]=]DIR`, up to 8 times. `DIR` is the data directory of
a sibling process (for example `data_r2`).

- An entry with identifiers is selected when `dest` is one of them.
- An entry without identifiers is a default route.
- For a given `dest`: the entries listing it; if there is none, every
  default entry. For `*`: every entry.
- A directory selected by several entries receives one hand-off entry.
- The target directories and their `outbox/` are created when the process
  starts, since the processes of an office name each other.

### 4.2 Hand-off entry

A hand-off entry is a file `DIR/outbox/<name>.hof`. It is written as
`<name>.tmp`, fsynced, renamed, and the directory is fsynced.

`<name>` is `%016llx-%s-%08x`: the real-time clock in nanoseconds, the
writer's identifier, and a counter of the writer. Entries are taken in
ascending name order, which is first-in first-out.

```text
clear   "TBH1" 00 | type | plaintext | CRC-32 (BE) of all preceding bytes
sealed  "TBH1" 01 | nonce(12) | ciphertext | tag(32)
```

- `type` is the V1.1 frame type (1..8). `plaintext` is the routed plaintext
  with the decremented `ttl`.
- The sealed form is used when the writer runs with a vault
  ([TRANSAT-VAULT](TRANSAT-VAULT.md) section 4):
  `ciphertext = ChaCha20(henc, counter 1, nonce) XOR (type || plaintext)`
  and `tag = HMAC-SHA256(hmac, all preceding bytes)`, with the keys of the
  **target** directory's vault.

### 4.3 Taking entries

Each process scans its own `data_ID/outbox/` when it starts and about once
per second.

- `dest` equals the own identifier: local delivery.
- Otherwise the plaintext is queued for the line as a new routed frame of
  the same type, with a new sequence number. A broadcast (`*`) is only
  queued here: the process that received it from its line already showed
  it to the office.
- The entry is deleted once the frame is durably in the spool. If the spool
  is full, the entry stays and is retried.
- An entry that fails its CRC or its tag, or whose routing header is
  malformed, is renamed `<name>.bad` and reported. Files with other names
  are ignored.

Test vector, clear form: mail, origin `eu`, dest `na`, ttl 6, body `HELLO`:
`544248310001610165756e6148454c4c4f62bba680`.

### 4.4 Properties (*informative*)

- **Custody.** Each hop acknowledges only after the message is durable in
  the next spool or outbox. An office can hold traffic while the next line
  is down.
- **At least once.** A crash between the spool write and the deletion of
  the entry forwards the message twice.
- **Hop-by-hop security.** Each line has its own key. A relay office
  decrypts and re-encrypts, so it sees the plaintext. Where relay offices
  must not read the traffic, relay the telegram groups verbatim by hand: an
  M-frame stays valid end to end and needs no key at the relay.
- **Loops.** The topology should be loop-free. The hop limit bounds the
  damage of a misconfigured ring.
- **Files.** A station accepts one incoming file transfer at a time,
  whatever its origin.

### 4.5 Hubs

A **hub** is a relay office whose processes all carry the **same**
`--node` identifier: one station name, several lines. It lets a country,
a city or a ship be one address on the network, whatever line a message
arrives on.

- Each process of a hub names its own data directory with `--dir DIR`
  (1 to 21 characters of `[A-Za-z0-9_-]`; default `data_ID`). The
  convention is `data_HUB-PEER`, for example `data_fr-uk`.
- The siblings are joined by `--forward`, exactly as in sections 4.1 to
  4.3. Hand-off entry names carry the writer's identifier and a nanosecond
  clock, so siblings with the same identifier never collide.
- Messages that arrive from a line follow section 3.4 unchanged. A routed
  message for the hub is delivered by the process that received it; a
  broadcast is shown once, by that process, and only queued by the
  siblings (section 4.3).

**Origination.** A routed message typed at a process that has a forwarding
table (console, web gateway, script) leaves as follows:

1. not routed, `dest` equal to the `--peer` of the process, or no entry
   selected for `dest` (section 4.1): on the own line, as before;
2. `dest` is `*`: on the own line **and** in a hand-off entry for every
   entry, with the full `ttl`;
3. otherwise: only in a hand-off entry for each selected entry, with the
   full `ttl`. The sibling takes it from its outbox and queues it on its
   line (section 4.3).

Nothing is ever handed back: section 4.3 never forwards, so hand-offs
cannot loop between siblings. The same rule applies to a light page pushed
with `page send`, and to the answer of a web-get that a sibling handed over
(`via` set): it returns through the office when the table has an entry for
its destination.

*Informative.* The answer to a request goes back to the asking hub on the
line the request left on, so it arrives at the process of that line:
`page get @de` typed at `data_fr-uk` is answered in `data_fr-de/web/`.
`.trace @ID` refuses to start when the request would be handed over, and
names the process to use instead.

**The G7 network** (*informative*). Seven hubs, one per G7 country, joined
by six lines in a tree: no loop, exactly one way between two hubs, and a
broadcast reaches every hub once.

```text
   ca Ottawa ─┐                 ┌─ de Berlin
              us Washington ─── uk London ─── fr Paris
   jp Tokyo ──┘                 └─ it Rome
```

| Line  | Process      | `--dir`      | `--forward`                                   |
|-------|--------------|--------------|-----------------------------------------------|
| us–uk | us, peer uk  | `data_us-uk` | `ca=data_us-ca` `jp=data_us-jp`               |
| us–ca | us, peer ca  | `data_us-ca` | `jp=data_us-jp` `data_us-uk`                  |
| us–jp | us, peer jp  | `data_us-jp` | `ca=data_us-ca` `data_us-uk`                  |
| us–uk | uk, peer us  | `data_uk-us` | `fr,de,it=data_uk-fr`                         |
| uk–fr | uk, peer fr  | `data_uk-fr` | `data_uk-us`                                  |
| uk–fr | fr, peer uk  | `data_fr-uk` | `de=data_fr-de` `it=data_fr-it`               |
| fr–de | fr, peer de  | `data_fr-de` | `it=data_fr-it` `data_fr-uk`                  |
| fr–it | fr, peer it  | `data_fr-it` | `de=data_fr-de` `data_fr-uk`                  |
| each  | ca, jp, de, it | `data_ca-us`, … | none (one line)                          |

The default routes point toward the transatlantic line us–uk. A
destination nobody knows travels toward it and is dropped, as "no route",
at the first process without a default route. With the default `--ttl 7`
the longest path, four lines, keeps three hops in reserve. Each line has
its own key. `tests/loopback.sh` (section 16) runs this network with twelve
processes; the **G7 hubs** tab of the web demonstrator simulates it.

`.time g7` (console, *informative*) prints the local time of the seven
hubs: standard offset and daylight saving rule of the United States and
Canada (second Sunday of March to first Sunday of November, 02:00 local),
of the European Union and the United Kingdom (last Sunday of March to last
Sunday of October, 01:00 UTC), none for Japan.

## 5. Replay protection

A station remembers, across restarts, which sequence numbers it accepted
from the station at the other end of its line. V1.2 kept the last 4096 in
memory only: a recorded frame could be replayed after a restart, or once
4096 other frames had passed.

- State: `newest`, the most advanced sequence number accepted, and a window
  of 4096 bits for the sequence numbers `newest - 4095 .. newest`.
- Sequence numbers are compared with serial arithmetic:
  `a` is ahead of `b` when `(int32)(a - b) > 0`.
- An authentic data frame with sequence number `seq` is:
  - **new** when there is no state yet;
  - **new** when `seq` is ahead of `newest` (the window slides);
  - when `newest - seq < 4096`: **new** if its bit is clear, otherwise a
    **duplicate**, acknowledged again and not delivered, as before;
  - otherwise a **replay**: rejected, counted and reported. It is not
    acknowledged.
- A new frame is recorded durably in `data_ID/seen` before it is
  acknowledged. *Informative:* the file is a journal of big-endian 32-bit
  sequence numbers in acceptance order, compacted when the station starts.
- The rule applies to binary links, Morse lines and paper telegrams. ACKs
  and TRANSAT-VISION frames are not concerned.
- **Sender side.** A station never lets its numbering run more than 4000
  ahead of its oldest unacknowledged frame: while that is the case, new
  frames are refused at the console and hand-off entries wait in the
  outbox. A frame held back by higher-priority traffic can therefore never
  fall out of the receiver's window.
- Console command `resync` forgets the state. It is meant for the case
  where the other station lost its data directory and restarted its
  numbering at a random point: its frames are then rejected as replays, and
  it keeps repeating them, until the operator types `resync`.
