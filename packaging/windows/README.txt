TransatBBS for Windows
======================

Peer-to-peer BBS for slow or noisy links, with TRANSAT-VISION (progressive
images and 8x8 motion video). Project page and live web demo:
  https://maxdrlove.github.io/TransatBBS/
Source code and documentation:
  https://github.com/MaxDrLove/TransatBBS

Quick start
-----------
1. Unzip the whole folder anywhere (keep cygwin1.dll next to transat_bbs.exe).
2. Double-click demo.cmd. It creates secret.key (32 random bytes) on first
   run and opens two console windows, eu (server) and na (client).
3. Type a number from the menu: 2 = mail, 4 = alert, 6 = chat,
   7 = file, 9 = vision, 1 = status, 0 = quit.

Manual use (Command Prompt or PowerShell, in this folder):
  transat_bbs.exe --selftest
  transat_bbs.exe --gen-key secret.key
  transat_bbs.exe --node eu --server 9000 --baud 1200 --noise 40 --key-file secret.key
  transat_bbs.exe --node na --client 127.0.0.1:9000 --baud 1200 --noise 40 --key-file secret.key
  transat_bbs.exe --vision-encode photo.ppm out.pgm --baud 50

TRANSAT-VISION commands (in a node window):
  vision test             motion video from the built-in test card
  vision image photo.pgm  progressive image (PGM/PPM: P2, P5 or P6)
  vision show             show the received image in the console
  vision stop             stop sending
Received images: data_<node>\vision\  (last.pgm and <name>.pgm)

Notes
-----
* For a two-PC test, copy secret.key to the other PC out of band (USB key).
  Never publish it. The TCP server listens on 127.0.0.1 only; serial ports
  use --serial /dev/ttyS0 (COM1), /dev/ttyS1 (COM2), ...
* Best display: Windows Terminal. Use --no-color if colours look wrong.
* Prototype, not certified security: hand-written ChaCha20/HMAC-SHA256,
  pre-shared key, no identities. See README.md on GitHub for the limits.

Licences
--------
TransatBBS: MIT licence, see LICENSE.
cygwin1.dll: part of Cygwin, LGPLv3 - see CYGWIN-LICENSE.txt.