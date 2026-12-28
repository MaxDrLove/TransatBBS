@echo off
rem TransatBBS TRANSAT-MORSE demo: two nodes on this PC linked by a simulated
rem Morse telegraph line at 20 words per minute over TCP 127.0.0.1:9001, with
rem 150 miscopied or lost Morse characters per 10000 (Reed-Solomon repairs them).
setlocal
cd /d "%~dp0"
if not exist transat_bbs.exe (
  echo transat_bbs.exe not found next to demo-morse.cmd
  pause
  exit /b 1
)
if not exist secret.key (
  transat_bbs.exe --gen-key secret.key || (pause & exit /b 1)
)
start "TransatBBS MORSE - node eu (server)" cmd /k transat_bbs.exe --node eu --peer na --server 9001 --morse 20 --noise 150 --key-file secret.key
timeout /t 1 /nobreak >nul
start "TransatBBS MORSE - node na (client)" cmd /k transat_bbs.exe --node na --peer eu --client 127.0.0.1:9001 --morse 20 --noise 150 --key-file secret.key
echo Two windows were opened: eu (server) and na (client), on a Morse line at 20 WPM.
echo Type: 4 Line 7 cut   (an alert, sent first)   or: 2 your mail text
echo A short mail takes about one minute on the line, its acknowledgement about 20 s.
echo Type t to print the queued traffic as telegrams, 1 for the status panel, 0 to quit.