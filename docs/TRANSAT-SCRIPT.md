# TRANSAT-SCRIPT 1 — station scripts in Lua

A station can run one **Lua 5.4** script: an auto-responder, a beacon, a
small message board, a page generated on demand. Lua is small, fast and
widely known, and the interpreter is built into the program, so a script
needs nothing else on the machine.

```sh
./transat_bbs --node na --peer eu --serial /dev/ttyUSB0 --key-file secret.key --script scripts/autoreply.lua
```

The script engine is optional at build time. `make` includes it. The
single-file command `cc ... transat_bbs.c` builds the station without it,
and `--script` then stops with an explanation. Release binaries include it.

This document is normative for the C program. The web demonstrator does
not run scripts.

## 1. A first script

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

## 2. Events

The station calls these global functions when they exist. A function that
is not defined is simply not called.

| Function | Called when |
| --- | --- |
| `on_start()` | the script is loaded |
| `on_stop()` | the station stops or the script is reloaded |
| `on_tick(now)` | about once per second; `now` is the Unix time |
| `on_link(up)` | the line comes up (`true`) or goes down (`false`) |
| `on_message(m)` | a mail, bulletin, alert, alive or chat was delivered here |
| `on_file(f)` | a received file is complete and verified |
| `on_ack(seq, type)` | the other station acknowledged one of our frames |
| `on_page(station, name, text)` | a light page was received (TRANSAT-WEB) |
| `on_page_request(name, from)` | a page is asked for; return its text, or `nil` to serve the published file |
| `on_command(line)` | the operator typed a line that is not a station command; return `true` when handled |

`m` is a table: `type` (`"mail"`, `"bulletin"`, `"alert"`, `"alive"`,
`"chat"`), `text`, `seq`, `time` (Unix time shown for the message), and for
a routed message `from` (origin) and `to` (destination, or `"*"`).

`f` is a table: `name`, `size`, `sha256` (hex), and `from` for a routed
transfer.

## 3. Functions

Everything lives in the global table `bbs`.

| Function | Effect |
| --- | --- |
| `bbs.send(type, text [, dest])` | queues a message; `dest` is a station name or `"*"`. Returns the sequence number, or `nil` and a reason. On a hub (TRANSAT-NET 4.5) a message for a station behind another line is handed to that line's process: it returns 0, and `on_ack` follows in that process |
| `bbs.page_get([station,] name)` | asks for a page. Returns the sequence number (0 when handed to another line of a hub, whose process then receives the answer), or `nil` and a reason |
| `bbs.page_publish(name, text)` | publishes or replaces a page of this station. Returns `true`, or `nil` and a reason |
| `bbs.print(text)` | writes a console line, prefixed `[script]` |
| `bbs.status()` | a table: `node`, `peer`, `link` (boolean), `spool` (frames waiting), `line` (`"binary"`, `"morse"` or `"paper"`), `baud`, `wpm`, `vault` (boolean), `version` |
| `bbs.now()` | the Unix time |
| `bbs.read(name)` | the content of `data_ID/script/NAME`, or `nil` |
| `bbs.write(name, data)` | writes `data_ID/script/NAME` atomically. Returns `true`, or `nil` and a reason |

`name` in `bbs.read` and `bbs.write` matches `[A-Za-z0-9._-]{1,32}` and
does not start with a dot. A file is at most 64 KiB. On a vault station the
files are sealed.

## 4. What a script can and cannot do

- Available Lua libraries: the base library, `string`, `table`, `math`,
  `utf8`, `coroutine`, and `os.time`, `os.date`, `os.clock`, `os.difftime`.
- Not available: `io`, `package` and `require`, `debug`, `dofile`,
  `loadfile`, `os.execute`, `os.remove`, `os.rename`, `os.exit`,
  `os.getenv`. A script cannot start a program or reach a file outside
  `data_ID/script/`.
- Each call of an event function may run at most 10 million VM
  instructions. A call that goes beyond is stopped and reported; the
  script stays loaded.
- The script may use at most 16 MiB of memory.
- An error in an event function is reported in the console with its line
  number. The station keeps running.
- Message text is data. It reaches the script as a Lua string and is never
  executed.
- `bbs.send` is refused when it would exceed 30 messages per minute, so
  that two auto-responders cannot flood a slow line.

## 5. Console

- `script` shows the script file, the event functions it defines, its
  memory, and its last error.
- `script reload` loads the file again (`on_stop`, then `on_start`).
- A line that is not a station command is offered to `on_command`. The built-in
  `.who`, `.seen`, `.away`, `.back`, `.me`, `.bots`, `.bottree`, `.botinfo`,
  `.uptime`, `.motd`, `.note`, `.banner`, `.msg`, `.whoami`, `.whois`,
  `.ignore`, `.ignores`, `.unignore`, `.trace`, `.history`, `.time` and `.help`
  commands take precedence (`.help` lists them). Incoming
  party-line notices and actions reach `on_message` as ordinary `alive` and `chat` messages,
  even from a station hidden with `.ignore`.
  Notes, banners and `.msg` lines arrive as `mail`, `bulletin` and `chat`. Remote text never triggers `on_command`.

## 6. Examples

The `scripts/` directory holds ready-to-use scripts:

| Script | What it does |
| --- | --- |
| `autoreply.lua` | answers mail while the station is unattended |
| `beacon.lua` | sends an `alive` note at a fixed interval and serves a `status` page generated on demand |
| `board.lua` | a small message board driven by chat commands (`!help`, `!list`, `!read N`, `!post TEXT`), also readable as the page `board` |
| `station.lua` | `.setmotd TEXT` publishes or replaces the public `motd` page. The `botinfo` page is generated on request: station ID, version, line speed or paper mode, and UTC time. Other pages are served normally. |
| `handover.lua` | `.handover TEXT` appends a timestamped local shift note (240 bytes max); `.handover` prints the last 12. Stored in `handover.txt` via `bbs.write`, never posted to the line. |
| `remind.lua` | `.remind SECONDS TEXT` sets or replaces a local reminder (1–86400 seconds). `.remind` reports time remaining; `.remind cancel` clears it. It fires on the first tick at or after the due time. |
| `poll.lua` | `.poll open QUESTION` starts an informal yes/no poll (160 UTF-8 bytes max); `.poll` shows counts; `.poll close` freezes them. A new poll replaces a closed one. |

With `poll.lua` running at `na`, other stations send `chat @na !vote yes` or
`chat @na !vote no`. Each reported origin has one replaceable vote (up to 64
stations). Direct traffic uses the bound peer, or a shared `?` when unbound.
Broadcast votes are ignored. `page get @na poll` returns aggregate counts, not
voter names. The chat messages themselves are logged normally. Origins are
not verified individual identities; do not use this for binding decisions.

Reminders and polls reset on `script reload` or restart. Handover notes and the
published notice survive both. To try the information desk on a pair, start `na`
with `--script scripts/station.lua`, enter `.setmotd West line open` there,
then type `.motd @na` and `.botinfo @na` at `eu`. Read the downloaded pages
with `page show na/motd` and `page show na/botinfo`.
