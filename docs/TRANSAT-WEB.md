# TRANSAT-WEB 1 — light pages over a slow link

TRANSAT-WEB gives a network without Internet a very small web:

1. **Light pages.** A station publishes a few short pages. Another station
   asks for one, or receives it unasked, and reads it. A page is a text file
   of at most 4096 bytes in a ten-line markup, so it can cross a 50-baud
   link, a Morse line or a chain of relay offices.
2. **A local web gateway.** `--web PORT` serves a single small HTML page on
   `127.0.0.1` for a browser on the same machine: status, received
   messages, a form to send, and the pages. It needs no JavaScript and no
   outside resource.

Sections 1 to 4 are normative. The C program (`transat_bbs.c`) is the
reference implementation and the JavaScript core in `index.html` must be
bit-exact with it. Section 5 (the gateway) exists only in the C program.

Both stations must run V1.3: an older station rejects the two new frame
types as malformed and never acknowledges them.

## 1. Pages

- A page name matches `[a-z0-9_-]{1,24}`. The default page is `index`.
- A page is 1 to 4096 bytes of UTF-8 text.
- Published pages live in `data_ID/www/NAME.gmi`. Received pages are kept
  in `data_ID/web/STATION/NAME.gmi` (sealed files on a vault station, see
  TRANSAT-VAULT). `STATION` is the origin of a routed page, otherwise the
  `--peer` name, or `peer` when the station has none.
- The received pages of a station are limited to 1 MiB in total. A page
  that would exceed the limit is refused and reported.

### 1.1 Markup

The markup is the line-based "gemtext" of the Gemini project. Each line is
one of:

| Line starts with | Meaning |
| --- | --- |
| `# `, `## `, `### ` | heading, level 1 to 3 |
| `* ` | list item |
| `> ` | quotation |
| `=> TARGET LABEL` | link; `LABEL` is optional |
| ```` ``` ```` | starts or ends a preformatted block |
| anything else | a paragraph; an empty line is a blank line |

A link `TARGET` is one of:
- `NAME`: a page of the same station;
- `@STATION/NAME`: a page of another station;
- anything else: shown as text. It is never fetched: there is no outside
  network.

Example (160 bytes):

````text
# Station NA
Open 06:00-22:00 UTC, 20 WPM on the west line.
* Water: 2 days
* Fuel: 40 L
=> weather Weather report
=> @eu/index Station EU
```
QRV 3550 kHz
```
````

## 2. Frames

Two frame types are added to the V1.1 table. Both are ordinary data frames:
spooled, acknowledged, and usable on binary links, Morse lines and paper
telegrams, routed or not (TRANSAT-NET section 3).

| Type | Code | Priority | Plaintext |
| --- | --- | --- | --- |
| web-get | 10 | 2 | `NAME` (1 to 24 bytes) |
| web-page | 11 | 3 | page part, below |

The valid types become 1..11 (9 is the ACK). In an M-frame, `prio` must be
2 for type 10 and 3 for type 11. Relay hand-off entries accept both types.

```text
web-page plaintext
byte 0     status   0 = page, 1 = no such page, 2 = refused
byte 1     part     0-based index of this part
byte 2     parts    number of parts, 1..8
bytes 3-4  CRC-16/CCITT-FALSE of the whole page, big-endian
byte 5     nlen     length of NAME, 1..24
NAME       nlen bytes
DATA       the bytes of this part
```

- A page is cut into parts of 512 bytes; the last part holds the rest
  (1 to 512 bytes). `parts = ceil(size / 512)`.
- With `status` 1 or 2: `part` = 0, `parts` = 1, the CRC field is 0 and
  `DATA` is empty.
- A web-page plaintext is malformed when it is shorter than 6 bytes plus
  `nlen`, when `NAME` is not a valid page name, when `parts` is outside
  1..8 or `part >= parts`, when `status` is above 2, or when `DATA` is
  empty or longer than 512 bytes for `status` 0, is not exactly 512 bytes
  for a part that is not the last, or is not empty for another status. A
  malformed frame is acknowledged, counted and dropped.
- Example: the first and only part of the page `index` holding `# Hi` +
  newline (5 bytes, CRC-16 `64d0`) is
  `00 00 01 64 d0 05 69 6e 64 65 78 23 20 48 69 0a`.

## 3. Asking, answering, pushing

- **Asking.** `page get [@STATION] [NAME]` queues a web-get. Without
  `@STATION` it is not routed and the station at the other end of the line
  answers. A web-get to `*` is refused.
- **Answering.** The station a web-get is delivered to answers with the
  page, or with status 1 (no such page) or 2 (invalid name). The answer is
  routed to the origin of a routed request, and not routed otherwise.
  - A script may supply the page text (TRANSAT-SCRIPT, `on_page_request`).
    Otherwise it is the published file.
  - A request is ignored, with a console note, while parts of an earlier
    answer for the same page and the same station are still in the spool.
  - A request that cannot be queued (spool full) is answered by nothing:
    the operator asks again.
- **Pushing.** `page send [@DEST] NAME` sends a published page without
  being asked. `@*` sends it to every station.

## 4. Receiving

A station assembles up to 4 pages at a time, each identified by the source
station and the page name.

- A part whose CRC field or `parts` differs from the assembly in progress
  for that page starts a new assembly.
- When a fifth page starts, the assembly that received a part least
  recently is dropped.
- When every part is present, the page is put together and its CRC-16 is
  checked. A page that fails is dropped and reported.
- A complete page is stored durably (replacing an older copy), logged in
  `web.log`, and announced in the console.
- A web-page with `status` 1 or 2 is reported and discards the assembly
  for that page.
- Assemblies are kept in memory only. After a restart the page is asked
  for again.

## 5. Local web gateway (`--web PORT`)

`--web PORT` starts a small HTTP/1.1 server inside the station.

- It listens on `127.0.0.1` only and serves at most 4 connections at a
  time. A request is at most 8 KiB and must arrive within 5 seconds.
- A request is refused unless its `Host` header is `127.0.0.1:PORT` or
  `localhost:PORT` (DNS rebinding).
- Every `POST` must carry the session token the station drew at start and
  placed in its forms (cross-site requests).
- Responses forbid scripts and outside resources
  (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`),
  and are not cached. Every piece of text that came from a message, a page
  or a file name is HTML-escaped.

| Request | Answer |
| --- | --- |
| `GET /` | the station page: status, party-line roster (last 16 text sources this session), last messages, send form, pages |
| `GET /page/STATION/NAME` | a received page; `GET /page/-/NAME` a published one |
| `POST /send` | fields `t` (mail, bulletin, alert, alive, chat, `.away`, `.back`, `.me`), `to` (optional destination), `m` (text, empty for `.back`, optional reason for `.away`): queues the message, then redirects to `/` |
| `POST /get` | fields `s` (optional station), `n` (page name): queues a web-get, then redirects to `/` |

The `m` field must be present even when empty. Party-line shortcuts produce
ordinary `alive` or `chat` frames. The roster shows local receipt times and
the latest `alive` report, not live connections. `?` means an unbound peer.

*Informative:* the station page starts at about 3 KiB of HTML and CSS, with no
JavaScript. A link to a page that is not there yet becomes a button that
asks for it.

## 6. Airtime (*informative*)

A page costs its size plus about 30 bytes per part (frame overhead and
part header), before LZ77 compression, which typically saves 30 to 50 % on
text.

| Line | 500-byte page | 4096-byte page |
| --- | --- | --- |
| 1200 baud | about 5 s | about 40 s |
| 300 baud | about 20 s | about 2.5 min |
| 50 baud | about 2 min | about 15 min |
| Morse, 20 WPM | about 10 min | not practical |

On a Morse line, keep pages under 200 bytes.
