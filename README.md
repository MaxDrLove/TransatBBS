<div align="center">

[![TransatBBS V1.4 — Seven countries in touch without the Internet. Map of the G7 hub network (Ottawa, Washington, London, Paris, Berlin, Rome, Tokyo) and the Paris hub console showing the time in the seven capitals.](assets/og-image.png)](https://maxdrlove.github.io/TransatBBS/)

# TransatBBS

**A peer-to-peer bulletin board for slow or noisy links — down to plain Morse telegraph lines.**
Relay offices pass traffic from line to line, and **G7 hubs** make one station per country; light pages and Lua scripts make a small web without Internet.
TRANSAT-MORSE sends traffic as Morse letter groups with Reed-Solomon FEC (keyed lines, CW, or telegrams on paper).
TRANSAT-VISION sends pictures and motion video down to 25 bit/s.
One C11 file, POSIX only. Encrypted, authenticated, priority-scheduled, crash-tolerant spool.

[![CI](https://github.com/MaxDrLove/TransatBBS/actions/workflows/ci.yml/badge.svg)](https://github.com/MaxDrLove/TransatBBS/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MaxDrLove/TransatBBS?color=ffb74d)](https://github.com/MaxDrLove/TransatBBS/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-4dd0e1)](LICENSE)
[![C11 + POSIX](https://img.shields.io/badge/C11-POSIX-66bb6a)](transat_bbs.c)
[![Web demo](https://img.shields.io/badge/live-web%20demo-b39ddb)](https://maxdrlove.github.io/TransatBBS/)

[**▶ Try the web demo**](https://maxdrlove.github.io/TransatBBS/) ·
[**⬇ Download**](https://github.com/MaxDrLove/TransatBBS/releases/latest) ·
[Quick start](#quick-start) ·
[Relay offices](#relay-offices-and-routed-messages) ·
[G7 hubs](#g7-hub-network-one-station-per-country) ·
[Light pages](#light-pages-a-small-web-on-a-slow-link) ·
[Scripts](#station-scripts-in-lua) ·
[TRANSAT-MORSE](#transat-morse-when-only-telegraph-lines-are-left) ·
[TRANSAT-VISION](#transat-vision-images-and-video-on-a-trickle) ·
[Protocol](#protocol) ·
[Audit](docs/AUDIT.md) ·
[Limits](#known-limitations)

</div>

---

TransatBBS links **stations** over a serial line (8N1, 50 to 115200 baud), a local TCP test link that
simulates a slow, noisy line, or a **Morse telegraph circuit**. On a telegraph circuit it keys the line itself, or
talks to a keyer, or prints telegrams for an operator with a hand key. Operators exchange mail, bulletins, alerts,
presence notes, chat, files up to 200 KiB and **light pages**, plus **progressive images and 8×8 motion video** on
binary links. **Relay offices** forward routed messages from one line to the next. Every frame is compressed,
encrypted, authenticated and checksummed. Unacknowledged frames survive a restart, and urgent traffic overtakes
bulk transfers.

The whole program is [`transat_bbs.c`](transat_bbs.c): one file, built with the command below on
Linux, macOS, WSL, Raspberry Pi and Windows (Cygwin). `make` adds the optional
[script engine](#station-scripts-in-lua) (Lua 5.4, included in [`third_party/lua`](third_party/lua)).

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
| 🏤 **Relay offices** | routed messages (`mail @na Hello`, `alert @* …`) with origin, destination and hop limit; an office runs one process per line and takes custody of traffic hop by hop (`--forward`) |
| 🌍 **Multi-country hubs** | a hub is one station name over several lines (`--dir`): the reference **G7 network** joins Ottawa, Washington, London, Paris, Berlin, Rome and Tokyo over six lines; a message typed at a hub leaves on the line that leads there; `.time g7` gives the local time of every hub; text in any language (UTF-8) |
| 🧭 **Direction-bound keys** | `--peer ID`: each direction has its own keys, so a frame or an ACK cannot be reflected; replay window kept on disk; 5-letter key check covering both station names |
| 🗝️ **Sealed keys, encrypted storage** | `--gen-key F --seal`: key file protected by a passphrase (PBKDF2); logs, received files and hand-offs are then encrypted on disk; `read` and `export` show them |
| 📄 **Light pages** | a small web without Internet: pages of at most 4096 bytes in a ten-line markup, fetched or pushed over the slow link (`page get @na`), and a local browser view (`--web PORT`, no JavaScript) |
| 🧩 **Lua scripts** | `--script bot.lua`: auto-responders, beacons, a message board, pages generated on demand; Lua 5.4 built in, sandboxed |
| 📡 **Built for bad lines** | resynchronisation after garbage, retransmission with gentle backoff, measured byte-error rate, simulated noise (`--noise`) |
| 📻 **TRANSAT-MORSE** | Morse telegraph lines: paced Morse text (`--morse WPM`); a keyed DC loop through RTS/CTS with an adaptive decoder; telegrams on paper. 17-byte M-frames, MORSE-32 letters, Reed-Solomon over GF(32), paper keys |
| 🖼️ **TRANSAT-VISION** | progressive images (thumbnail in one 29-byte chunk, then 6 refinement passes) and motion video (changed 8×8 blocks only), adaptive frame size and quality |
| 🖥️ **Console UI** | boxed colour menu, numeric shortcuts, raw-mode line editor (UTF-8, Ctrl-U/W/D), status panel, image previews in the terminal |
| 🌐 **Web demonstrator** | [index.html](https://maxdrlove.github.io/TransatBBS/): simulator (two stations or a **relay office**, serial or Morse line), a **G7 hubs** tab with a live map of the seven-country network, frame inspector, **webcam test of TRANSAT-VISION**, **Morse tab** (sidetone, FEC on a noisy line, telegram decoder, paper and sealed keys), light-page viewer, **guided demos** for every tab, annotated C source, self-tests. Works offline; the JavaScript core is byte-for-byte interoperable with the C program |
| ✅ **Tested** | RFC 8439 / FIPS 180-4 / RFC 4231 / RFC 7914 vectors, the primitives cross-checked against OpenSSL, end-to-end suite (binary, Morse, paper, keyed line, relay office, serial pseudo-terminals, vault, pages, scripts), pseudo-terminal console tests, ASan+UBSan fuzzing, JS↔C interop — on Linux x86-64, Linux ARM64, macOS and Windows in CI |

## Quick start

### Windows

1. Download `transat_bbs-…-windows-x86_64.zip` from the [latest release](https://github.com/MaxDrLove/TransatBBS/releases/latest) and unzip it.
2. Double-click **`demo.cmd`**. It creates `secret.key` and opens two windows: node **eu** (server) and node **na** (client), linked at a simulated 1200 baud with noise.
3. Type `2` then a message in one window; it appears in the other one. Try `9` → `test` for the motion video, then `vision show` on the other side.
4. **`demo-morse.cmd`** does the same over a simulated **20-WPM Morse telegraph line** with miscopied letters: type `4 Line 7 cut` and watch the letter groups go out, Reed-Solomon repair them, and the ACK come back.
5. **`demo-relay.cmd`** opens two stations joined by a **relay office** (four windows). In the `eu` window type `mail @na Hello across the office`.
6. **`demo-g7.cmd`** opens the **G7 hub network**: seven countries, twelve windows. In the `G7 jp Tokyo` window type `mail @it Greetings from Tokyo`, or `.time g7`.

The Windows build is a Cygwin build: `transat_bbs.exe` needs only the bundled `cygwin1.dll` (LGPLv3, see `CYGWIN-LICENSE.txt`). Windows Terminal gives the best display.

### Linux, macOS, Raspberry Pi, WSL

Download a static binary from the [releases](https://github.com/MaxDrLove/TransatBBS/releases/latest)
(`linux-x86_64`, `linux-aarch64` for 64-bit Raspberry Pi OS, `linux-armv7` for 32-bit, `macos-universal`) or build it:

```sh
git clone https://github.com/MaxDrLove/TransatBBS.git && cd TransatBBS
make                 # with the script engine; or the cc command above, without it
./transat_bbs --selftest
```

Create the pre-shared key **once**, on a trusted station, and copy it to the other station out of band (USB stick or
a printed [paper key](#telegrams-and-paper-keys), never e-mail):

```sh
./transat_bbs --gen-key secret.key          # 32 random bytes, mode 0600, never overwrites
./transat_bbs --gen-key secret.key --seal   # the same, sealed by a passphrase (see "Sealed keys")
```

Two terminals on the same computer. `--peer` names the station at the other end; both must name each other:

```sh
./transat_bbs --node eu --peer na --server 9000 --baud 1200 --noise 40 --key-file secret.key
./transat_bbs --node na --peer eu --client 127.0.0.1:9000 --baud 1200 --noise 40 --key-file secret.key
```

Two computers over a serial cable (or two USB adapters and a null-modem cable):

```sh
./transat_bbs --node eu --peer na --serial /dev/ttyUSB0 --baud 1200 --key-file secret.key
./transat_bbs --node na --peer eu --serial /dev/ttyUSB0 --baud 1200 --key-file secret.key
```

> The TCP server listens on **127.0.0.1 only**, to avoid accidental exposure. TCP mode simulates the line speed
> and the noise; it does not reproduce transatlantic propagation or HF radio behaviour.

### The console

```text
+============================================================================+
|  TransatBBS V1.4  -  peer-to-peer BBS for slow or noisy links              |
|  node eu  |  server 127.0.0.1:9000  |  9600 baud  |  noise 0/10000         |
|  peer na  |  key check J4B5A  |  dest none  |  ttl 7  |  forward 0         |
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
|  t  telegram [seq]         print queued frames as Morse telegrams paper    |
|  r  copy     <= groups +>  type in a received telegram            paper    |
|  s  resync                 forget the peer's replay window                 |
|  l  read     [box] [n]     last entries of a log (inbox, sent...)          |
|  x  export   <name> <path> write a received file in clear                  |
|  p  page     [get|show..]  light pages: publish, get, send, show  prio 3   |
|  k  script   [reload]      station script (Lua): state, reload             |
|  0  quit                   stop the node (spool is kept)                   |
+----------------------------------------------------------------------------+
|  Type a number or a command name. A number alone asks for the text.        |
|  Party line: .away [reason] | .back | .me <action> | .who | .seen ID       |
|  Network: .bots | .bottree | .botinfo [@ID] | .uptime | .motd [@ID]        |
|  Messages: .note @ID <text> | .banner <text> (all stations)                |
|  More: .msg @ID <text> | .whois ID | .ignore ID | .trace [@ID] | .help     |
|  Routed: mail @na Hello | alert @* Storm | file @na F | @- = not routed    |
|  Pages: page publish index F.gmi | page get @na index | page show na/index |
|  Logs: read inbox 5 | read sent | export guide.txt copy.txt                |
+============================================================================+
```

Type a number or a name: `4 Gale expected tonight`, `mail Hello`, `7 guide.txt`, `1` for the status panel.
A number alone asks for the text (Ctrl-D cancels). Received files land in `data_ID/files/`, logs in `data_ID/*.log`
(`read inbox` shows them).

### Party line

Inspired by [Eggdrop's party line](https://docs.eggheads.org/using/partyline.html), these dot commands work
in the C console and the [offline simulator](https://maxdrlove.github.io/TransatBBS/). No IRC server or new
frame type is needed. Try this with two stations, waiting for each notice to arrive:

```text
eu> .away @na Checking the antenna
na> .who
eu> .me @na switches to the spare
na> .seen eu
eu> .back @na
```

- `.away [reason]` and `.back` queue `alive` notices (`AWAY` or `BACK`, priority 2). `.me <action>`
  queues a `chat` line such as `* eu switches to the spare` (priority 1). Normal routing applies:
  put `@ID`, `@*` or `@-` before the text, or use the station default. The formatted text must fit in 1024 bytes.
- `.who` lists the last 16 distinct sources of locally delivered text, newest first. `.seen ID` looks up one.
  Neither sends traffic. A routed message uses its reported origin; a direct line uses `--peer`, or `?`
  when unbound (`.seen ?`). The list resets on station restart; normal logs and queued frames are unchanged.
- The times are **local receipt times**, not proof of identity or a live connection. The last `alive` report
  keeps its own timestamp even after a newer chat or mail. Only the report text appears in the list.
  Notices can be delayed. There is no polling or automatic reply.
- With `--web PORT`, refresh the station page for the roster. Choose `.away`, `.back` (empty message)
  or `.me` in **Send** and put any destination in the separate **to** field.

#### More party-line commands

```text
eu> .msg @na Are you on the spare antenna?
na> .whois eu
na> .ignore eu
eu> .trace @na
[trace] na answered in 41.3 s (routed, ttl 5 left)
na> .history 5
eu> .help
```

| Command | Sends | Effect |
| --- | --- | --- |
| `.msg @ID <text>` | chat, prio 1 | A chat line for exactly one station. A missing address, `@*` and `@-` are refused. Relays can read it, like `.note`. |
| `.whoami` | nothing | Station name, peer and link state, key check, default destination and hop limit. |
| `.whois ID` | nothing | What this station knows: direct peer or not, last text and `alive` report, pages kept in `data_ID/web/ID`, ignore count. `.whois ?` for an unbound peer. |
| `.ignore ID` / `.unignore ID` | nothing | Hide `chat` and `alive` lines from up to 16 stations in this console, for this session. They are still acknowledged, logged (the `--web` page lists them), listed by `.who` and passed to scripts. Mail, bulletins, alerts and files are always shown. |
| `.ignore` / `.ignores` | nothing | List ignored stations with the number of hidden lines. |
| `.trace [@ID]` | one web-get, prio 2 | Asks for a page named `trace` and prints the round trip when any answer arrives, even "no such page". Without `@ID`, it tests the station at the other end of the line. Works with older v1.3 stations. |
| `.history [N]` | nothing | Last N received chat lines (default 10, 1 to 100), like `read chat N`. `.unignore` points here for hidden lines. |
| `.time [g7]` | nothing | Local and UTC time, to agree on schedules read over a voice line. `.time g7`: the local time of the seven G7 hubs, daylight saving included. |
| `.help` | nothing | Every dot command, and which ones use the line. |

`.ignore` is a display filter, not a block or a security control: it never refuses or deletes traffic and
resets when the station restarts. The `.trace` time includes waiting behind other queued frames, noise
retransmissions and relay hand-off delays, so it measures the service actually delivered, not the wire alone.

### Station network commands

These [Eggdrop-inspired](https://docs.eggheads.org/using/botnet.html) shortcuts work in C and in the simulator.
They use existing routing and light pages, not IRC. No station can execute a console command on another.
The dot commands need v1.3.4 or later; the live demo has them too.

| Command | Effect |
| --- | --- |
| `.bots` | Local name, direct peer and link state, then other recently heard text sources. |
| `.bottree` | Local line and configured hand-offs. Try it on `r1` in the relay demo. This is not a discovery scan or a global map. |
| `.uptime` | Time since station startup (simulated time in the browser). |
| `.botinfo` | Local version, line, link state, queued frames and forwarding rule count. |
| `.motd` | Read the locally available `motd` page, like `page show motd`. |
| `.botinfo @na` / `.motd @na` | Ask one station for its `botinfo` or `motd` page. Once received, use `page show na/botinfo` or `page show na/motd`. |
| `.note @na Watch starts at 18:00` | Routed mail to one named station. No broadcast or default address. Relays can read it. |
| `.banner Net open` | Bulletin to **all reachable stations**, even with a default destination. Do not supply an address. |

The first five commands without arguments send nothing. New simulator stations include sample pages.
In C, publish the two pages yourself or run `station.lua` and set the notice with `.setmotd Line open`.

## Relay offices and routed messages

When two stations are not on the same line, a **relay office** in between passes the traffic on. A message that
starts with `@DEST` carries its origin, its destination and a hop limit:

```text
eu> mail @na Hello across the office
eu> alert @* Storm warning            every station
eu> file @na guide.txt
```

An office runs **one process per line**. Each line has its own key, and the processes hand messages to each other
through a directory:

```sh
# station eu, east line                          # station na, west line
./transat_bbs --node eu --peer r1 --server 9000 --baud 1200 --key-file east.key
./transat_bbs --node na --peer r2 --client 127.0.0.1:9001 --baud 1200 --key-file west.key
# the relay office: r1 on the east line, r2 on the west line
./transat_bbs --node r1 --peer eu --client 127.0.0.1:9000 --baud 1200 --key-file east.key --forward data_r2
./transat_bbs --node r2 --peer na --server 9001 --baud 1200 --key-file west.key --forward data_r1
```

```text
eu: [spool] mail seq=3c7b68f3 p2 queued for na: 29 B, frame 95 B
eu: [ack] seq=3c7b68f3 mail p2 acknowledged (1 attempt(s))
r1: [relay] seq=3c7b68f3 mail from eu to na: handed to data_r2/outbox, ttl 6
r2: [relay] mail from eu to na taken from the outbox (written by r1): queued seq=12ba5c32, ttl 6
na: [MAIL] seq=12ba5c32 from eu sent 2026-12-28 02:47:55: Hello across the office
```

- **Custody.** Each hop acknowledges only once the message is durable in the next spool or outbox. If the west
  line is down, the office keeps the traffic and sends it when the line returns.
- **Routing.** `--forward DIR` is a default route; `--forward na,ca=DIR` sends only those destinations that way.
  `--ttl N` sets the hop limit (default 7) and `--dest ID` a default destination.
- **`--peer` binds the keys to a direction.** A frame or an ACK reflected to its sender fails its HMAC, and both
  stations show the same 5-letter key check, which changes if either name is wrong.
- **Replay protection.** A station records on disk which sequence numbers it accepted. A recorded frame sent again
  later is rejected, even after a restart. If the other station was reinstalled, type `resync`.
- An office decrypts and re-encrypts, so it **sees the plaintext**. Where that is not acceptable, relay the
  [telegram groups](#telegrams-and-paper-keys) verbatim by hand: that needs no key at the office.

Specification: [docs/TRANSAT-NET.md](docs/TRANSAT-NET.md).

## G7 hub network: one station per country

A **hub** is a relay office whose processes share **one station name**: one process per international line, all
started with the same `--node`, each with its own data directory (`--dir`). Whatever line a message comes in on,
the hub is a single address. The reference network joins the **G7** countries with six lines in a tree, so there
is exactly one way between two hubs and a broadcast reaches every hub once:

```text
   ca Ottawa ─┐                 ┌─ de Berlin
              us Washington ─── uk London ─── fr Paris
   jp Tokyo ──┘                 └─ it Rome
```

Paris has three lines, so three processes. Each `--forward` names the sibling that leads to a country, and the
entry without a list is the default route, toward the transatlantic line:

```sh
./transat_bbs --node fr --peer uk --dir data_fr-uk --client 127.0.0.1:9103 --key-file uk-fr.key --forward de=data_fr-de --forward it=data_fr-it
./transat_bbs --node fr --peer de --dir data_fr-de --server 9104 --key-file fr-de.key --forward it=data_fr-it --forward data_fr-uk
./transat_bbs --node fr --peer it --dir data_fr-it --server 9105 --key-file fr-it.key --forward de=data_fr-de --forward data_fr-uk
```

`tools/g7.sh` writes the twelve command lines of the whole network on one computer (TCP 127.0.0.1:9100-9105), and
starts them in tmux; on Windows, `demo-g7.cmd` opens them in twelve windows:

```sh
tools/g7.sh keys            # us-uk.key, us-ca.key, us-jp.key, uk-fr.key, fr-de.key, fr-it.key
tools/g7.sh cmd fr          # the three command lines of the Paris hub
tools/g7.sh tmux            # the whole network: one tmux window per hub, one pane per line
```

```text
jp> mail @it こんにちは、東京から Greetings from Tokyo
us: [relay] seq=6f1c0a2e mail from jp to it: handed to data_us-uk/outbox, ttl 6
uk: [relay] seq=0b8e44d1 mail from jp to it: handed to data_uk-fr/outbox, ttl 5
fr: [relay] seq=5a01c3f7 mail from jp to it: handed to data_fr-it/outbox, ttl 4
it: [MAIL] seq=2d9e7b10 from jp sent 2026-12-28 15:04:31: こんにちは、東京から Greetings from Tokyo
fr> mail @jp Sent from the Berlin line          (typed in data_fr-de)
fr: [relay] mail for jp handed to data_fr-uk/outbox (the line that leads there), ttl 7
fr> .time g7
fr: [time] G7 hubs at 2026-12-28 14:05 UTC
fr: [time] ca Ottawa     Mon 2026-12-28 09:05 EST
fr: [time] jp Tokyo      Mon 2026-12-28 23:05 JST
```

- **Type anywhere.** A routed message typed at any process of a hub leaves on the line that leads to its
  destination: the process hands it to its sibling, with the full hop limit. `@*` goes on every line of the hub.
- **Answers come back on the line the request left on.** `page get @de` typed at `data_fr-uk` is answered in
  `data_fr-de/web/`; `.trace @jp` refuses to start from a process whose line does not lead to Tokyo, and names
  the one to use.
- **Any language.** Text is UTF-8 end to end: French, German, Italian, Japanese… The console, the logs and the
  web gateway show it as sent; only control characters are escaped.
- **Real lines.** In the field each international line is a serial line, a radio modem or a Morse circuit: replace
  `--server`/`--client` with `--serial DEVICE` (and `--morse WPM` for a telegraph line) on both ends. Each line key
  goes to the two hubs of that line only.
- A hub with several lines needs v1.4.0 or later (`--dir`, hand-off of what is typed there, `.time g7`). A station
  with one line, such as Ottawa, can run any v1.3 release.

Try it in the browser: the [**G7 hubs** tab](https://maxdrlove.github.io/TransatBBS/) runs the twelve processes,
with a map, the local clocks and a guided demo. Specification: [TRANSAT-NET section 4.5](docs/TRANSAT-NET.md#45-hubs).

## Sealed keys and encrypted storage

One rule: **seal the key, and the station encrypts what it stores.**

```sh
./transat_bbs --gen-key secret.key --seal           # asks for a passphrase twice; the key never touches the disk in clear
./transat_bbs --key-seal old.key sealed.key         # or seal an existing key
./transat_bbs --node eu --peer na --serial /dev/ttyUSB0 --key-file secret.key    # asks for the passphrase
```

- The key file is protected with PBKDF2-HMAC-SHA256 (200000 iterations), ChaCha20 and HMAC-SHA256.
- A station started with a sealed key keeps its message logs, received files, images and relay hand-offs
  **encrypted and authenticated** in `data_ID/`. A station started with a clear key behaves as before.
- `read inbox` shows the last messages and `export NAME PATH` writes a received file in clear. Offline:
  `--vault-read` and `--vault-export`.
- `--pass-file FILE` reads the passphrase from a file, for an unattended station: keep that file on a removable
  medium and take it away when you leave.
- This protects a station that is **switched off** (seized, lost). A running station holds its keys in memory.

Specification: [docs/TRANSAT-VAULT.md](docs/TRANSAT-VAULT.md).

## Light pages: a small web on a slow link

A station can publish a few **light pages**: a notice, a schedule, a stock list. A page is at most 4096 bytes of
text in a ten-line markup (headings, lists, quotes, links), small enough for a 50-baud link, a Morse line or a
chain of relay offices.

```text
# Station NA
Open 06:00-22:00 UTC, 20 WPM on the west line.
* Water: 2 days
* Fuel: 40 L
=> weather Weather report
=> @eu/index Station EU
```

```text
na> page publish index station.gmi     publish a file as the page "index"
eu> page get @na                       ask station na for its index page
eu> page show na/index                 read it in the console
na> page send @* notice                push a page to every station
```

Pages travel in 512-byte parts, each acknowledged on its own, so a noisy line repeats only what was lost.

**`--web PORT`** opens the station in a browser on the same machine: `http://127.0.0.1:PORT/` shows the status,
the last messages, a form to send, and the pages. It is one small HTML page without JavaScript, served on
`127.0.0.1` only.

Specification: [docs/TRANSAT-WEB.md](docs/TRANSAT-WEB.md).

## Station scripts in Lua

A station can run one [Lua 5.4](https://www.lua.org/) script: small, fast, widely known, and **built into the
program**, so nothing else has to be installed.

```lua
-- autoreply.lua: answer every mail once per sender and per hour
local last = {}

function on_message(m)
  if m.type ~= "mail" then return end
  local who = m.from or "peer"
  if last[who] and bbs.now() - last[who] < 3600 then return end
  last[who] = bbs.now()
  bbs.send("mail", "Station unattended until 06:00 UTC. Your mail is kept.", m.from)
end
```

```sh
./transat_bbs --node na --peer eu --serial /dev/ttyUSB0 --key-file secret.key --script scripts/autoreply.lua
```

- **Events:** `on_message`, `on_file`, `on_ack`, `on_link`, `on_tick`, `on_page`, `on_page_request`, `on_command`.
- **Functions:** `bbs.send`, `bbs.page_get`, `bbs.page_publish`, `bbs.print`, `bbs.status`, `bbs.read`, `bbs.write`.
- **Sandbox:** no `io`, no `os.execute`, no `require`; files only in `data_ID/script/`; each call is limited to
  10 million instructions and the script to 16 MiB. Message text is data and is never executed.

Choose **one script per station process** with `--script scripts/NAME.lua`. The browser does not execute Lua.

| Example | Try it |
| --- | --- |
| [autoreply.lua](scripts/autoreply.lua) | Send mail to an unattended station; it replies at most once per sender per hour. |
| [beacon.lua](scripts/beacon.lua) | Periodic presence and `page get status`. |
| [board.lua](scripts/board.lua) | `chat !post New shift` and `page get board`. |
| [station.lua](scripts/station.lua) | `.setmotd West line open` locally; `.motd @na` and `.botinfo @na` from another station. |
| [handover.lua](scripts/handover.lua) | `.handover Check spare battery`, then `.handover` for the last 12 local notes, retained across restarts. |
| [remind.lua](scripts/remind.lua) | `.remind 600 Call relay` sets one local reminder; `.remind` checks it, `.remind cancel` clears it. |
| [poll.lua](scripts/poll.lua) | `.poll open Change shifts?` at `na`; `chat @na !vote yes` or `chat @na !vote no` and `page get @na poll` elsewhere. `.poll close` freezes results. |

Release binaries include the script engine, and so does `make`. The single-file `cc` command builds a station
without it. Specification: [docs/TRANSAT-SCRIPT.md](docs/TRANSAT-SCRIPT.md).

## TRANSAT-MORSE: when only telegraph lines are left

No Internet, no mobile network, no telephone — but an old **military telegraph circuit** still works, or a CW
radio, or an operator who can carry a sheet of paper. TRANSAT-MORSE turns every TransatBBS frame into
**Morse letter groups** that a machine or a human can key, copy and relay. The same encrypted, authenticated
traffic flows, the spool keeps it until an acknowledgement comes back, and Reed-Solomon repairs miscopied letters.
The [audit](docs/AUDIT.md) explains why, and the [specification](docs/TRANSAT-MORSE.md) describes every bit.

| Way onto the circuit | Command line | What happens |
| --- | --- | --- |
| **Morse text** | `--morse 20` with `--serial DEV` (ASCII keyer/decoder) or `--server`/`--client` (simulation) | frames are written as paced Morse text: `= QXRS5 EAHTM … +` |
| **Keyed loop** | `--serial DEV --morse 20 --keying rts --sense cts` | RTS keys the line through a relay or optocoupler; CTS senses it; an adaptive decoder reads the timing |
| **Keyed line (simulated)** | `--server`/`--client` with `--morse 20 --ook` | key-down/key-up transitions over TCP, decoded from their timing |
| **Paper** | `--paper` | no link at all: `telegram` prints the traffic as telegrams, `copy` reads what was received |

```sh
# one PC, simulated 20-WPM telegraph line, 1.5 % of the characters miscopied or lost
./transat_bbs --node eu --peer na --server 9001 --morse 20 --noise 150 --key-file secret.key
./transat_bbs --node na --peer eu --client 127.0.0.1:9001 --morse 20 --noise 150 --key-file secret.key
# a real DC loop on a serial port (see docs/AUDIT.md, "Hardware", for the wiring)
./transat_bbs --node eu --peer na --serial /dev/ttyUSB0 --morse 20 --keying rts --sense cts --key-file secret.key
# check the adapter first, with a loopback plug (RTS to CTS) or the loop closed
./transat_bbs --line-test --serial /dev/ttyUSB0 --keying rts --sense cts --expect-loop
# no line at all: telegrams carried by hand, by courier or relayed by other offices
./transat_bbs --node eu --peer na --paper --key-file secret.key
```

### Telegrams and paper keys

`telegram` (menu `t`) prints each queued frame like a radiogram:
- `NR` is the sequence number.
- The precedence letter follows military usage: **Z** FLASH, **O** IMMEDIATE, **P** PRIORITY, **R** ROUTINE.
- `GR` is the group count.
- `KC` is the 5-letter key check.

The same text goes to `data_ID/outbox.txt`, ready to print. The receiving operator types the groups with `copy`
(menu `r`, several lines allowed until `+`). Station B then shows the message and prints the **ACK telegram**
to send back, and `copy` of that ACK at station A clears its spool.

```text
eu> mail Gale expected tonight, keep the line open
[spool] mail seq=3baf7325 p2 queued: 41 B, frame 107 B
[morse] seq=3baf7325: 117 letters, about 89 s at 20 WPM
eu> t
NR 3BAF7325 P PRIORITY MAIL GR 24 KC MCXYC
= AE3J7 Q6SVA ZS5RF S4CWU PHM5W QDACQ
KSDDV MIFOG 6XLWU DTKTI 6O6AZ UINIP
6XRNG 3WLUL 2RTZO A53J5 SC6AG ARE55
4HVTM AGPJH JPR7H OT3YT VX7A5 VJ +
```

Any relay office can resend the groups verbatim: they are end-to-end encrypted and authenticated, so the
office never needs the key. An unreadable letter can be written `?`: it is an *erasure*, and Reed-Solomon
repairs up to 6 of them (or 3 wrong letters) in each block of 31.

Keys travel on paper too:

```sh
./transat_bbs --key-print secret.key > key-sheet.txt     # letter groups with FEC + CRC, and the key check
./transat_bbs --key-import secret.key < key-sheet.txt    # at the other station (never overwrites)
```

Both stations compare the 5-letter **key check** (shown by `--gen-key`, the menu, the status panel and every
telegram) by voice or Morse before any traffic, without revealing the key.

### What goes on the line

```text
M-frame   type·prio·Z (1) | seq (4) | salt (4) | ChaCha20 ciphertext | HMAC tag (8)     17 bytes + text
M-ACK     type (1) | seq (4) | HMAC tag (4)                                            9 bytes
MORSE-32  5 bits per character: E T I A N S M U R D H W K G V F L B 5 O P X C Z 4 6 J Y Q 3 7 2
RS        Reed-Solomon over GF(32), blocks of 25 letters + 6 parity letters
Wire      "= " + groups of 5 + " +"   (BT ... AR), PARIS timing: dit = 1.2 s / WPM
```

These are the 32 quickest Morse characters, the same set as RFC 4648 base32 but ordered by length: 11.9 dits
per 5 bits on average, against 18 for hexadecimal. On the line, listen-before-talk avoids keying over the
other station. ACKs go out right after `+`, and retransmission timers follow the real airtime with a random factor.

| Speed | dit | letters/s | raw data | 21-char mail (79 letters) | its ACK (21 letters) | same with V1.1 frames |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 WPM | 240 ms | 0.33 | 1.6 bit/s | 252 s | 75 s | 976 s |
| 12 WPM | 100 ms | 0.79 | 3.9 bit/s | 105 s | 31 s | 407 s |
| 20 WPM | 60 ms | 1.31 | 6.5 bit/s | 63 s | 19 s | 244 s |
| 25 WPM | 48 ms | 1.64 | 8.2 bit/s | 50 s | 15 s | 195 s |
| 40 WPM | 30 ms | 2.62 | 13.1 bit/s | 32 s | 9 s | 122 s |
| 60 WPM | 20 ms | 3.93 | 19.6 bit/s | 21 s | 6 s | 81 s |

Hand keying is comfortable at 12–20 WPM. A keyed wire between two machines can run much faster. TRANSAT-VISION
needs a binary link and is refused on Morse and paper lines.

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

content = ChaCha20(enc_key, nonce, counter 1, \[LZ77\](plaintext)); MAC = HMAC-SHA256(mac_key, header ‖ content);
CRC = CRC-32/IEEE(header ‖ content ‖ MAC). Reception checks the CRC, then the MAC, decrypts, decompresses,
dispatches, checks the sequence number against the replay window kept on disk, and acknowledges with an
authenticated ACK frame.

**TRANSAT-VISION compact frame** (17 bytes of overhead, payload ≤ 240 bytes):

| A5 5A | type·flags | stream | seq16 | len | payload | tag | CRC-16 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 1 | 1 | 2 | 1 | ≤ 240 | 8 | 2 |

Types: start, data chunk, motion blocks, feedback, stop. The payload is encrypted with ChaCha20 under a separate
key (nonce = "TV" ‖ type ‖ stream ‖ 4-byte stream salt ‖ 32-bit sequence); the tag is a truncated HMAC-SHA256
over the header, the extended sequence number, the salt and the payload. The full design is in the
[technical plan](https://maxdrlove.github.io/TransatBBS/) and in sections 16–17 of the source.

**TRANSAT-MORSE M-frame** (spelled in MORSE-32 letters, Reed-Solomon protected, between `=` and `+`):

| type·prio·Z | seq | salt | content | tag |
| --- | --- | --- | --- | --- |
| 1 | 4 | 4 | n | 8 |

content = ChaCha20(morse_enc_key, nonce = salt ‖ seq ‖ "MORS", counter 1, \[LZ77\](plaintext)). The tag is the
first 8 bytes of HMAC-SHA256(morse_mac_key, everything before it). An M-ACK is type·seq·tag4, 9 bytes. The spool
keeps standard frames, and a frame is converted when it leaves on a Morse line or is printed as a telegram, so
every retransmission is identical. Full specification: [docs/TRANSAT-MORSE.md](docs/TRANSAT-MORSE.md).

**Routed messages** set flag `0x02` (bit `R` of an M-frame) and start their plaintext with a routing header:

| ttl·(origin length − 1) | 0·(dest length − 1) | origin | dest | message |
| --- | --- | --- | --- | --- |
| 1 | 1 | 1–16 | 1–16, or `*` | n |

With `--peer`, every key is derived for one direction: key = SHA-256(label ‖ pre-shared key ‖ from ‖ 0x00 ‖ to).
**Light pages** use two more frame types, 10 `web-get` (a page name) and 11 `web-page`
(status · part · parts · CRC-16 · name · up to 512 bytes). Specifications: [TRANSAT-NET](docs/TRANSAT-NET.md),
[TRANSAT-WEB](docs/TRANSAT-WEB.md), [TRANSAT-VAULT](docs/TRANSAT-VAULT.md) for the files on disk.

## Web demonstrator

[`index.html`](https://maxdrlove.github.io/TransatBBS/) is a single self-contained page: no library, and once
opened it keeps working **offline** thanks to a service worker. You can also save it and open it from disk.

- **Guided demos** — every tab has a "▶ Guided demo" that runs it step by step with a caption, and a
  **full tour** chains them.
- **Simulator** — stations with the same console, menu and scheduler as the C program, on a serial-like line or a **Morse telegraph line**, with a simulated clock, line speed and noise. Two stations, or two stations joined by a **relay office**. Replay and reflection attacks to try, light pages with a viewer.
- **G7 hubs** — the seven-country network of twelve processes on a live map: watch frames cross the lines, type at any hub, read the local clocks, follow a guided demo in six languages.
- **Vision** — TRANSAT-VISION with your **webcam**, the test card or an image: source and receiver side by side, changed-block overlay, live bit rate, losses, quality and pass progress.
- **Morse** — compose a message and **hear it** as Morse, watch Reed-Solomon repair a noisy line, **decode received telegrams**, generate and import **paper keys**, seal a key with a passphrase: everything a field operator needs, in the browser.
- **Frames** — every frame on the wire, decoded field by field, with CRC/HMAC verdicts; routing headers, hand-off entries and page parts.
- **C code** — the annotated source with a table of contents.
- **Technical plan** and **Self-tests** — the JavaScript core checked against the C self-test output.

## Testing

```sh
make selftest       # RFC 8439, FIPS 180-4, RFC 4231, RFC 7914, CRC, LZ77, frame, VISION, MORSE, NET, VAULT,
                    # WEB and SCRIPT vectors
make test           # end-to-end: messages, files, noise, spool reload, garbage, VISION, Morse line with
                    # noise, paper telegrams and keys, keyed (OOK) line, peer binding, relay office, replay
                    # window, serial port on pseudo-terminals, vault, light pages, web gateway, scripts,
                    # and the G7 hub network with twelve processes
make console-test   # the console in a pseudo-terminal (raw mode, UTF-8, colours)
make fuzz           # receive path under ASan + UBSan (frames, VISION, Morse, routing, hand-offs, vault files,
                    # page parts, HTTP requests)
make interop        # the JavaScript implementation of index.html against the C program
make crypto-diff    # the hand-written primitives against OpenSSL, in C and in JavaScript
make check          # all of the above
```

CI builds with `-Werror` on Linux x86-64, Linux ARM64, macOS and Windows (Cygwin), with and without the script
engine, and runs the self-tests and the end-to-end suite everywhere, the console, interop and OpenSSL comparison
on Linux and macOS, and the fuzzer plus gcc/clang at `-O0`…`-O3`/`-Os` on Linux. Releases are built by GitHub
Actions: static musl binaries (x86-64, ARM64, ARMv7) tested under QEMU, a macOS universal binary, and the Windows
zip, all with `SHA256SUMS.txt`.

## Known limitations

TransatBBS is a **prototype, not certified security**. Read this before any real use.

- ChaCha20, SHA-256, HMAC and PBKDF2 are implemented by hand. They pass the RFC/FIPS vectors and agree with
  OpenSSL on about 2200 inputs in CI, but **nobody outside the project has audited them**.
- The key is a random 32-byte secret; key derivation is a simple SHA-256 domain separation. No key rotation.
  96-bit random nonces: collisions are very unlikely but uniqueness is not guaranteed.
- Direction binding needs `--peer` on both stations. Without it a station is compatible with V1.2: both
  directions share their keys and a frame can be reflected.
- Delivery is at least once: a crash at the wrong moment can deliver or forward a message twice.
- **Relay offices see the plaintext** (each line has its own key). Routing tables are static and the topology must
  be loop-free; the hop limit only bounds a mistake. There is no end-to-end acknowledgement across an office.
- Encrypted storage protects a station that is switched off. A running station holds its keys in memory; file
  names, sizes and write times stay visible; a weak passphrase stays weak.
- Scripts run with the station's rights inside a sandbox (no programs, no files outside `data_ID/script/`). A
  script that answers automatically can still be made to send traffic by whoever can send it mail.
- The web gateway listens on `127.0.0.1` only and trusts the local user: anyone who can use a browser on the
  machine can send messages from the station.
- A crashed receiver does not restore partial incoming files or pages; resuming a transfer is not reliable.
- Single-threaded, synchronous I/O: a slow write can delay reading; non-blocking serial writes may fail on EAGAIN.
- No public Internet connection, accounts, asymmetric signatures or per-user mailboxes: a destination is a station.
- One incoming file at a time; name collisions are kept as `.part`. The spool is capped at 4096 frames / 4 MiB.
- TRANSAT-VISION: 64-bit truncated tags (RFC 2104 recommends at least 80 bits), feedback frames authenticated but
  not encrypted, grey images only, no inter-block motion prediction; if both copies of a NACK are lost, the
  repair waits for the next change of those blocks or the 120-s refresh. VISION streams are not routed.
- TRANSAT-MORSE trades security margin for airtime. Data tags are 64 bits and ACK tags 32 bits. The nonce is a
  32-bit salt plus the sequence number. M-frames carry no sender clock. There is no interleaving: a burst longer
  than 6 letters in one block of 31 loses the frame, which is then retransmitted. The keyed-line decoder
  expects both stations at roughly the same speed (±50 %). The keyed RTS/CTS line is tested on pseudo-terminals
  with emulated modem lines, **not yet on a real telegraph loop**: check your adapter with `--line-test`.
  See [docs/AUDIT.md](docs/AUDIT.md).

## Roadmap

**Done in V1.2:** ACK after a durable write, spool quota, escaped logs, and TRANSAT-MORSE (compact frames,
Reed-Solomon FEC, keyed lines, telegrams, paper keys, half-duplex timing).

**Done in V1.3:** direction-bound keys, persistent replay protection, relay offices with routed messages, sealed
keys and encrypted storage, light pages with a local web gateway, Lua scripts, serial-line tests and `--line-test`,
the primitives cross-checked against OpenSSL. Every finding of the [audit](docs/AUDIT.md) is closed or mitigated.

**Done in V1.4:** multi-country hubs (one station name over several lines, `--dir`), messages typed at a hub
handed to the line that leads there, the reference G7 network (`tools/g7.sh`, `demo-g7.cmd`, the G7 hubs tab) and
`.time g7`.

**Next — robustness:** persistent incoming-transfer state and temp-file cleanup; buffered non-blocking I/O with
read timeouts; unique file names and storage limits; letter interleaving against long noise bursts; ITA2/Baudot
teleprinter line mode; end-to-end sealing so that relay offices cannot read routed traffic.

**Later — network and radio:** selective-repeat ARQ with block acknowledgements and starvation-free priorities;
dynamic routing, ACLs and accounts; key rotation; an audio CW modem (sound card); telemetry, load tests, a
radio/TNC test bench, physical-layer rate detection and an operator manual; an external security audit.

## Repository layout

```text
transat_bbs.c            the whole program
index.html               web demonstrator (GitHub Pages), works offline (sw.js, manifest.webmanifest)
docs/                    TRANSAT-MORSE, TRANSAT-NET, TRANSAT-VAULT, TRANSAT-WEB, TRANSAT-SCRIPT (specifications),
                         AUDIT.md (telegraph-line audit), releases/
scripts/                 ready-to-use Lua scripts: autoreply, beacon, board
third_party/lua/         Lua 5.4.9 (MIT), unmodified, for the optional script engine
tests/                   loopback.sh, console.sh + pty_drive.c, fuzz.c, interop.js, crypto_diff.js +
                         crypto_harness.c, ptypair.c and modemsim.c (serial port on pseudo-terminals)
tools/embed.js           embeds the C source and self-test output into index.html
tools/g7.sh              the G7 hub network on one computer: line keys, command lines, tmux launcher
packaging/windows/       demo.cmd, demo-morse.cmd, demo-relay.cmd, demo-g7.cmd and README.txt of the Windows zip
assets/                  social preview and icons
.github/workflows/       CI and release builds
```

## References

- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols: <https://www.rfc-editor.org/rfc/rfc8439>
- RFC 2104 — HMAC: Keyed-Hashing for Message Authentication: <https://www.rfc-editor.org/rfc/rfc2104>
- RFC 4231 — HMAC-SHA256 test vectors: <https://www.rfc-editor.org/rfc/rfc4231>
- RFC 8018 — PBKDF2, and RFC 7914 section 11 for its SHA-256 test vectors: <https://www.rfc-editor.org/rfc/rfc8018>
- FIPS 180-4 — Secure Hash Standard: <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
- Lua 5.4 reference manual: <https://www.lua.org/manual/5.4/>
- Gemini hypertext format ("gemtext"): <https://geminiprotocol.net/docs/gemtext-specification.gmi>
- Netpbm PGM/PPM formats: <https://netpbm.sourceforge.net/doc/pgm.html>

## License

[MIT](LICENSE) © 2026 MaxDrLove. Lua 5.4.9 in `third_party/lua` is © Lua.org, PUC-Rio, under the MIT licence
([LICENSE](third_party/lua/LICENSE)). The Windows zip bundles `cygwin1.dll` from the Cygwin project (LGPLv3).
