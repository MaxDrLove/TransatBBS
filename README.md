<div align="center">

[![TransatBBS — peer-to-peer BBS for slow and noisy links](assets/og-image.png)](https://maxdrlove.github.io/TransatBBS/)

# TransatBBS

**A peer-to-peer bulletin board for slow or noisy links — and TRANSAT-VISION, pictures and motion video down to 25 bit/s.**
Single C11 file, POSIX only, no dependencies. Encrypted, authenticated, priority-scheduled, crash-tolerant spool.

[![CI](https://github.com/MaxDrLove/TransatBBS/actions/workflows/ci.yml/badge.svg)](https://github.com/MaxDrLove/TransatBBS/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MaxDrLove/TransatBBS?color=ffb74d)](https://github.com/MaxDrLove/TransatBBS/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-4dd0e1)](LICENSE)
[![C11 + POSIX](https://img.shields.io/badge/C11-POSIX-66bb6a)](transat_bbs.c)
[![Web demo](https://img.shields.io/badge/live-web%20demo-b39ddb)](https://maxdrlove.github.io/TransatBBS/)

[**▶ Try the web demo**](https://maxdrlove.github.io/TransatBBS/) ·
[**⬇ Download**](https://github.com/MaxDrLove/TransatBBS/releases/latest) ·
[Quick start](#quick-start) ·
[TRANSAT-VISION](#transat-vision-images-and-video-on-a-trickle) ·
[Protocol](#protocol) ·
[Limits](#known-limitations)

</div>

---

TransatBBS links **two stations** over a serial line (8N1, 50 to 115200 baud) or a local TCP test link that
simulates a slow, noisy line. Operators exchange mail, bulletins, alerts, presence notes, chat, files up to
200 KiB — and, since this release, **progressive images and 8×8 motion video**. Every frame is compressed,
encrypted, authenticated and checksummed; unacknowledged frames survive a restart; urgent traffic
overtakes bulk transfers.

The whole program is [`transat_bbs.c`](transat_bbs.c): one file, ~4,400 lines, built with the command below on
Linux, macOS, WSL, Raspberry Pi and Windows (Cygwin).

```sh
cc -std=c11 -O2 -pthread -Wall -Wextra -o transat_bbs transat_bbs.c
```

## Highlights

| | |
| --- | --- |
| 📨 **Six message kinds** | `mail`, `bulletin`, `alert` (priority 0), `alive` registry, `chat`, `file` (200 KiB, 256-byte blocks, SHA-256 check) |
| 🔐 **Protected frames** | optional LZ77 → ChaCha20 → HMAC-SHA256 (encrypt-then-MAC) → CRC-32, 32-byte pre-shared key, per-purpose keys derived by SHA-256 |
| 🚦 **Priority scheduler** | 4 levels; an unacknowledged frame blocks equal or lower priorities, a higher priority slips in between |
| 💾 **Persistent spool** | `data_ID/spool/*.frm`, reloaded at start-up, deleted on authenticated ACK |
| 📡 **Built for bad lines** | resynchronisation after garbage, retransmission with gentle backoff, measured byte-error rate, simulated noise (`--noise`) |
| 🖼️ **TRANSAT-VISION** | progressive images (thumbnail in one 29-byte chunk, then 6 refinement passes) and motion video (changed 8×8 blocks only), adaptive frame size and quality |
| 🖥️ **Console UI** | boxed colour menu, numeric shortcuts, raw-mode line editor (UTF-8, Ctrl-U/W/D), status panel, image previews in the terminal |
| 🌐 **Web demonstrator** | [index.html](https://maxdrlove.github.io/TransatBBS/): two-node simulator, frame inspector, **webcam test of TRANSAT-VISION**, annotated C source, self-tests — the JavaScript core is byte-for-byte interoperable with the C program |
| ✅ **Tested** | RFC 8439 / FIPS 180-4 / RFC 4231 vectors, end-to-end loopback, pseudo-terminal console tests, ASan+UBSan fuzzing, JS↔C interop — on Linux x86-64, Linux ARM64, macOS and Windows in CI |

## Quick start

### Windows

1. Download `transat_bbs-…-windows-x86_64.zip` from the [latest release](https://github.com/MaxDrLove/TransatBBS/releases/latest) and unzip it.
2. Double-click **`demo.cmd`**. It creates `secret.key` and opens two windows: node **eu** (server) and node **na** (client), linked at a simulated 1200 baud with noise.
3. Type `2` then a message in one window; it appears in the other one. Try `9` → `test` for the motion video, then `vision show` on the other side.

The Windows build is a Cygwin build: `transat_bbs.exe` needs only the bundled `cygwin1.dll` (LGPLv3, see `CYGWIN-LICENSE.txt`). Windows Terminal gives the best display.

### Linux, macOS, Raspberry Pi, WSL

Download a static binary from the [releases](https://github.com/MaxDrLove/TransatBBS/releases/latest)
(`linux-x86_64`, `linux-aarch64` for 64-bit Raspberry Pi OS, `linux-armv7` for 32-bit, `macos-universal`) or build it:

```sh
git clone https://github.com/MaxDrLove/TransatBBS.git && cd TransatBBS
make                 # or the cc command above
./transat_bbs --selftest
```

Create the pre-shared key **once**, on a trusted station, and copy it to the other station out of band (USB stick, never e-mail):

```sh
./transat_bbs --gen-key secret.key        # 32 random bytes, mode 0600, never overwrites
# equivalent: umask 077; head -c 32 /dev/urandom > secret.key
```

Two terminals on the same computer:

```sh
./transat_bbs --node eu --server 9000 --baud 1200 --noise 40 --key-file secret.key
./transat_bbs --node na --client 127.0.0.1:9000 --baud 1200 --noise 40 --key-file secret.key
```

Two computers over a serial cable (or two USB adapters and a null-modem cable):

```sh
./transat_bbs --node eu --serial /dev/ttyUSB0 --baud 1200 --key-file secret.key
./transat_bbs --node na --serial /dev/ttyUSB0 --baud 1200 --key-file secret.key
```

> The TCP server listens on **127.0.0.1 only**, to avoid accidental exposure. TCP mode simulates the line speed
> and the noise; it does not reproduce transatlantic propagation or HF radio behaviour.

### The console

```text
+============================================================================+
|  TransatBBS V1.1  -  peer-to-peer BBS for slow or noisy links              |
|  node na  |  client 127.0.0.1:9000  |  1200 baud  |  noise 40/10000        |
+----------------------------------------------------------------------------+
|  1  status                 link, spool and counters                        |
|  2  mail     <text>        private message (no recipient)         prio 2   |
|  3  bulletin <text>        general bulletin                       prio 2   |
|  4  alert    <text>        urgent alert, sent first               prio 0   |
|  5  alive    <name status> presence registry (free text)          prio 2   |
|  6  chat     <text>        operator chat                          prio 1   |
|  7  file     <path>        send a file, max 200 KiB               prio 3   |
|  8  help                   show this menu                                  |
|  9  vision   <image|video> progressive photo, 8x8 motion video    shared   |
|  0  quit                   stop the node (spool is kept)                   |
+----------------------------------------------------------------------------+
|  Type a number or a command name. A number alone asks for the text.        |
+============================================================================+
```

Type a number or a name: `4 Gale expected tonight`, `mail Hello`, `7 guide.txt`, `1` for the status panel.
A number alone asks for the text (Ctrl-D cancels). Received files land in `data_ID/files/`, logs in `data_ID/*.log`.

## TRANSAT-VISION: images and video on a trickle

At 50 bit/s a line carries about **6 bytes per second** after start and stop bits. TRANSAT-VISION is a dedicated
encoder for that world: 8-bit grey images up to 128×96 (default 64×48), integer-only arithmetic, and a compact
frame with **17 bytes of overhead** instead of the 66 bytes of a regular TransatBBS frame.

### Mode 1 — progressive image

1. A **thumbnail** first: the 4-bit mean of every 8×8 block (48 blocks = one 29-byte chunk at 64×48).
2. It is displayed as soon as it arrives.
3. Detail passes follow: 4×4 cells, 2×2 cells, full resolution, each predicted from the previous one.
4. Refinement passes (steps 16, 8, 4) continue until the best quality (≤ 2 grey levels of error).

Residuals are coded with zero runs and Exp-Golomb codes (run-length + entropy coding). Chunks are independent
units; at the end of each pass the receiver reports the chunks it is missing and only those are resent
(**selective retransmission**). A complete image is saved as `data_ID/vision/<name>.pgm`.

```text
$ ./transat_bbs --vision-encode photo.ppm out.pgm --baud 50
TRANSAT-VISION photo.ppm: 320x240 -> 64x48 grey (raw 3072 B), chunks <= 72 B, 50 baud
  pass  content                     chunks  bytes  total  on line*  airtime*  mean err  max err
  1/7   thumbnail, 8x8 means             1     29     29        46     9.2 s      12.2      187
  2/7   4x4 detail                       1     47     76       110    22.0 s       9.5      155
  3/7   2x2 detail                       2    114    190       258    51.6 s       7.7       71
  4/7   full resolution                  4    268    458       594   118.8 s       6.9       16
  5/7   refinement, step 16             11    671   1129      1452   290.4 s       3.9        8
  6/7   refinement, step 8              14    840   1969      2530   506.0 s       2.0        4
  7/7   refinement, step 4 (best)       17   1028   2997      3847   769.4 s       1.0        2
  * cumulative, 17-B compact frame overhead, 8N1 (10 bits per byte), no loss or feedback
```

### Mode 2 — differential motion

1. A reference image is sent (every block is "never sent").
2. The image is divided into 8×8 blocks.
3. Each block is compared with what the receiver already has (mean absolute difference ≥ 5 grey levels).
4. Unchanged blocks are skipped.
5. Changed blocks are sent **most changed first**, coded intra at a quality q0–q3 chosen from the backlog and the line speed.
6. The whole image is refreshed every 120 s; when nothing moves, blocks are upgraded to better quality.

Lost frames are reported by NACK and their blocks are re-marked — with the **current** picture, never the stale
one. If only 5 % of the picture changes, only those blocks travel: with the test card about 4–8 % of the blocks
per update.

```text
vision test                 # built-in test card: moving ball, blinking square, gradient
vision image photo.pgm      # progressive image (PGM/PPM: P2, P5, P6; 8 or 16 bits)
vision video cam.fifo       # stream of PGM/PPM frames from a FIFO, pipe or device
vision video clip.pgm       # several frames in one file, replayed in a loop
vision show                 # preview in the terminal (256-colour half blocks, ASCII without colour)
vision size 96x72           # size of the next streams (multiples of 8, max 128x96)
vision stop
```

**Webcam on Linux** (any V4L2 camera; TransatBBS crops and scales):

```sh
mkfifo cam.fifo
ffmpeg -f v4l2 -i /dev/video0 -vf fps=2,scale=-2:120,format=gray -f image2pipe -c:v pgm -y cam.fifo
# in the node console:  vision video cam.fifo
```

On macOS use `-f avfoundation -framerate 30 -i 0`. Or simply open the
[web demo](https://maxdrlove.github.io/TransatBBS/) → **Vision** tab: it runs the same protocol in JavaScript
against your webcam, with a simulated line at the speed and noise you choose.

### Throughput: the arithmetic

A 64×48 monochrome image is 64 × 48 ÷ 8 = 384 bytes raw. If compression brings it to 100 bytes:

| Useful rate | 100 bytes, payload only | 100 bytes on a real line (8N1 + 17-byte VISION frame) |
| ---: | ---: | ---: |
| 25 bit/s | 32 s | 46.8 s |
| 50 bit/s | 16 s | 23.4 s |
| 100 bit/s | 8 s | 11.7 s |
| 200 bit/s | 4 s | 5.85 s |
| 300 bit/s | 2.7 s | 3.9 s |

The right-hand column counts 10 bits per byte (start + 8 data + stop) and one 17-byte compact frame; it still
excludes feedback and retransmissions. A regular TransatBBS frame would add 66 bytes instead of 17. At 50 bit/s
motion mode really has about 6 bytes per second to spend, so updates must be tiny: q0 blocks, few at a time.

### What changed in TransatBBS for VISION

| Layer | Implemented in this release | Not in software (V2 / hardware) |
| --- | --- | --- |
| Physical | measured byte-error rate (CRC failures + losses reported by the peer); serial speeds 50–115200, simulated 25+ | automatic detection of the usable rate, two-level modulation, modem speed adaptation |
| Compression | grey 8-bit, adaptive quantisation (4 qualities), differential 8×8 blocks, run-length + Exp-Golomb coding, periodic reference refresh | colour palettes, transform coding |
| Protocol | small frames sized from the measured errors (maximises L/(L+17)·(1−p)^(L+17)), compact 7-byte header, CRC-16 + 64-bit HMAC tag, selective retransmission, stale video updates dropped | FEC, interleaving |
| Display | progressive reconstruction, last image kept (`last.pgm`), blocks shown as soon as received | — |

## Protocol

**TransatBBS frame** (multi-byte integers big-endian, 66 bytes of overhead):

| AA 55 | version | type | priority | flags | seq | timestamp | nonce | cipher len | raw len | content | MAC | CRC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 1 (0x11) | 1 | 1 | 1 | 4 | 4 | 12 | 2 | 2 | n | 32 | 4 |

content = ChaCha20(enc_key, nonce, counter 1, [LZ77](plaintext)); MAC = HMAC-SHA256(mac_key, header ‖ content);
CRC = CRC-32/IEEE(header ‖ content ‖ MAC). Reception checks the CRC, then the MAC, decrypts, decompresses,
dispatches, deduplicates recent sequence numbers, and acknowledges with an authenticated ACK frame.

**TRANSAT-VISION compact frame** (17 bytes of overhead, payload ≤ 240 bytes):

| A5 5A | type·flags | stream | seq16 | len | payload | tag | CRC-16 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 1 | 1 | 2 | 1 | ≤ 240 | 8 | 2 |

Types: start, data chunk, motion blocks, feedback, stop. The payload is encrypted with ChaCha20 under a separate
key (nonce = "TV" ‖ type ‖ stream ‖ 4-byte stream salt ‖ 32-bit sequence); the tag is a truncated HMAC-SHA256
over the header, the extended sequence number, the salt and the payload. The full design is in the
[technical plan](https://maxdrlove.github.io/TransatBBS/) and in sections 16–17 of the source.

## Web demonstrator

[`index.html`](https://maxdrlove.github.io/TransatBBS/) is a single self-contained page (no library, works offline):

- **Simulator** — two nodes with the same console, menu and scheduler as the C program, a simulated clock, line speed and noise; a guided demo.
- **Vision** — TRANSAT-VISION with your **webcam**, the test card or an image: source and receiver side by side, changed-block overlay, live bit rate, losses, quality and pass progress.
- **Frames** — every frame on the wire, decoded field by field, with CRC/HMAC verdicts.
- **C code** — the annotated source with a table of contents.
- **Technical plan** and **Self-tests** — the JavaScript core checked against the C self-test output.

## Testing

```sh
make selftest       # RFC 8439, FIPS 180-4, RFC 4231, CRC, LZ77, frame and VISION vectors
make test           # end-to-end over TCP: messages, files, noise, spool reload, garbage, VISION
make console-test   # the console in a pseudo-terminal (raw mode, UTF-8, colours)
make fuzz           # receive path under ASan + UBSan (BBS and VISION frames)
make interop        # the JavaScript implementation of index.html against the C program
make check          # all of the above
```

CI builds with `-Werror` on Linux x86-64, Linux ARM64, macOS and Windows (Cygwin) and runs the self-tests and
the end-to-end suite everywhere, the console and interop tests on Linux and macOS, and the fuzzer plus gcc/clang
at `-O0`…`-O3`/`-Os` on Linux. Releases are built by GitHub Actions: static musl binaries (x86-64, ARM64, ARMv7)
tested under QEMU, a macOS universal binary, and the Windows zip, all with `SHA256SUMS.txt`.

## Known limitations

TransatBBS is a **prototype, not certified security**. Read this before any real use.

- ChaCha20, SHA-256 and HMAC are implemented by hand; they pass the RFC/FIPS vectors but have not been audited.
- The key is a random 32-byte secret, not a passphrase; key derivation is a simple SHA-256 domain separation.
- 96-bit random nonces: collisions are very unlikely but uniqueness is not guaranteed. No key rotation.
- The ACK is sent before the message is durably written: a crash right after the ACK can lose it. Deduplication by
  sequence number over 4096 entries, without sender identity. No exactly-once guarantee.
- A crashed receiver does not restore partial incoming files; resuming a transfer is not reliable.
- Single-threaded, synchronous I/O: a slow write can delay reading; non-blocking serial writes may fail on EAGAIN.
- No multi-hop, routing, public Internet connection, accounts, identities, asymmetric signatures or real recipients.
- Personal data and files are stored in clear on disk; get consent before circulating the presence registry.
- Text logs do not escape control characters. One incoming transfer at a time; name collisions are kept as `.part`.
- TRANSAT-VISION: 64-bit truncated tags (RFC 2104 recommends at least 80 bits), feedback frames authenticated but
  not encrypted, grey images only, no inter-block motion prediction; if both copies of a NACK are lost, the
  repair waits for the next change of those blocks or the 120-s refresh.

## Roadmap

**V1.2 — robustness first:** ACK only after a durable journal; node identity and global message IDs; persistent
incoming-transfer state; spool quotas and temp-file cleanup; buffered non-blocking I/O with read timeouts; unique
file names, storage limits, path and symlink tests.

**V2 — network and radio:** selective-repeat ARQ with block acknowledgements and starvation-free priorities;
optional Reed-Solomon FEC and interleaving for noise bursts (after BER measurements); multi-node store-and-forward
routing with TTL, ACLs and accounts; authenticated identities, key management and rotation, encrypted storage;
telemetry, load tests, a radio/TNC test bench, physical-layer rate detection and an operator manual.

## Repository layout

```text
transat_bbs.c            the whole program (sections 1-17)
index.html               web demonstrator (GitHub Pages)
tests/                   loopback.sh, console.sh + pty_drive.c, fuzz.c, interop.js
tools/embed.js           embeds the C source and self-test output into index.html
packaging/windows/       demo.cmd and README.txt of the Windows zip
assets/                  social preview and icons
.github/workflows/       CI and release builds
```

## References

- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols: <https://www.rfc-editor.org/rfc/rfc8439>
- RFC 2104 — HMAC: Keyed-Hashing for Message Authentication: <https://www.rfc-editor.org/rfc/rfc2104>
- RFC 4231 — HMAC-SHA256 test vectors: <https://www.rfc-editor.org/rfc/rfc4231>
- FIPS 180-4 — Secure Hash Standard: <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
- Netpbm PGM/PPM formats: <https://netpbm.sourceforge.net/doc/pgm.html>

## License

[MIT](LICENSE) © 2026 MaxDrLove. The Windows zip bundles `cygwin1.dll` from the Cygwin project (LGPLv3).
