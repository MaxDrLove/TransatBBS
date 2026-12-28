TransatBBS for Windows
======================

Peer-to-peer BBS for slow or noisy links, with TRANSAT-MORSE (Morse telegraph
lines, telegrams on paper), TRANSAT-NET (relay offices, routed messages, G7 hubs),
TRANSAT-VAULT (sealed keys, encrypted storage), TRANSAT-WEB (light pages, a
small web without Internet), Lua scripts and TRANSAT-VISION (progressive
images and 8x8 motion video). Project page and live web demo (also in this folder:
index.html, works without network):
  https://maxdrlove.github.io/TransatBBS/
Source code and documentation (also in this folder: transat_bbs.c, docs\):
  https://github.com/MaxDrLove/TransatBBS

Quick start
-----------
1. Unzip the whole folder anywhere (keep cygwin1.dll next to transat_bbs.exe).
2. Double-click demo.cmd. It creates secret.key (32 random bytes) on first
   run and opens two console windows, eu (server) and na (client).
3. Type a number from the menu: 2 = mail, 4 = alert, 6 = chat,
   7 = file, 9 = vision, 1 = status, 0 = quit.
4. Double-click demo-morse.cmd for the same over a simulated Morse telegraph
   line at 20 words per minute with miscopied letters (Reed-Solomon repairs
   them). A short mail takes about a minute on the line.
5. Double-click demo-relay.cmd for two stations joined by a relay office
   (four windows). In the eu window type: mail @na Hello across the office
6. Double-click demo-g7.cmd for the G7 hub network: seven countries (ca us uk
   fr de it jp), six lines, twelve windows, one per line of each hub. In the
   "G7 jp Tokyo" window type: mail @it Greetings from Tokyo   or   .time g7

Manual use (Command Prompt or PowerShell, in this folder):
  transat_bbs.exe --selftest
  transat_bbs.exe --gen-key secret.key
  transat_bbs.exe --node eu --peer na --server 9000 --baud 1200 --noise 40 --key-file secret.key
  transat_bbs.exe --node na --peer eu --client 127.0.0.1:9000 --baud 1200 --noise 40 --key-file secret.key
  transat_bbs.exe --vision-encode photo.ppm out.pgm --baud 50

TRANSAT-MORSE (no Internet, only a Morse line or paper):
  transat_bbs.exe --node eu --server 9001 --morse 20 --noise 150 --key-file secret.key
  transat_bbs.exe --node eu --serial /dev/ttyS0 --morse 20 --keying rts --sense cts --key-file secret.key
  transat_bbs.exe --node eu --paper --key-file secret.key
  transat_bbs.exe --key-print secret.key > key-sheet.txt
  transat_bbs.exe --key-import secret.key < key-sheet.txt
In a node window: t = print the queued traffic as telegrams (also written to
data_<node>\outbox.txt), r = copy (type in a received telegram, = ... +).
Compare the 5-letter key check (KC) with the other station before traffic.
Never wire a telegraph loop directly to a serial port: use a relay or an
optocoupler (see docs\AUDIT.md, "Hardware").

Stations, relay offices and stored data (V1.3):
  --peer ID names the station at the other end of the line: each direction
  then has its own keys. Both stations must name each other, and they show
  the same 5-letter key check.
  mail @na Hello          routed message: origin, destination, hop limit
  alert @* Storm warning  routed to every station
  transat_bbs.exe --node r1 --peer eu ... --forward data_r2    relay office:
  one process per line, messages handed over through data_r2\outbox
  transat_bbs.exe --gen-key secret.key --seal     key sealed by a passphrase;
  a station started with a sealed key encrypts its logs and received files
  read inbox              show the last messages (also: sent, alerts, chat...)
  export NAME PATH        write a received file in clear
  resync                  forget the replay window (the other station was
                          reinstalled and its frames are rejected as replays)
Hubs (V1.4): one station name over several lines, one process per line,
  each with its own data directory: --node fr --peer uk --dir data_fr-uk ...
  A message typed at any process of a hub leaves on the line that leads to
  its destination. .time g7 prints the local time of the seven G7 hubs.
See docs\TRANSAT-NET.md and docs\TRANSAT-VAULT.md.

Light pages and scripts (V1.3):
  page publish index station.gmi   publish a small text page (max 4096 bytes)
  page get @na                     ask station na for its index page
  page show na/index               read it in the console
  page send @* notice              push a page to every station
  transat_bbs.exe ... --web 8080   then open http://127.0.0.1:8080/ in a
                                   browser on this PC: status, messages, a
                                   form to send, and the pages
  transat_bbs.exe ... --script scripts\autoreply.lua
                                   run one Lua script from the scripts folder
  Network: .bots | .bottree | .botinfo [@ID] | .motd [@ID] | .uptime
  .note @na TEXT sends mail; .banner TEXT sends a bulletin to all stations.
  More: .msg @na TEXT (chat to one station) | .whois ID | .whoami | .time
  .ignore ID hides chat and presence | .trace [@ID] round trip | .history [N]
  .help lists every dot command and which ones use the line.
  Other scripts: beacon.lua, board.lua, station.lua (.setmotd), handover.lua
  (.handover), remind.lua (.remind), poll.lua (.poll).
See docs\TRANSAT-WEB.md and docs\TRANSAT-SCRIPT.md.

TRANSAT-VISION commands (in a node window):
  vision test             motion video from the built-in test card
  vision image photo.pgm  progressive image (PGM/PPM: P2, P5 or P6)
  vision show             show the received image in the console
  vision stop             stop sending
Received images: data_<node>\vision\  (last.pgm and <name>.pgm)

Notes
-----
* For a two-PC test, copy secret.key to the other PC out of band (USB key or
  a printed paper key). Never publish it. The TCP server listens on
  127.0.0.1 only; serial ports use --serial /dev/ttyS0 (COM1),
  /dev/ttyS1 (COM2), ...
* Best display: Windows Terminal. Use --no-color if colours look wrong.
* Prototype, not certified security: hand-written ChaCha20/HMAC-SHA256
  (checked against OpenSSL, not externally audited), pre-shared keys.
  See README.md and docs\AUDIT.md.

Licences
--------
TransatBBS: MIT licence, see LICENSE.
cygwin1.dll: part of Cygwin, LGPLv3 - see CYGWIN-LICENSE.txt.