@echo off
rem TransatBBS demo: two nodes on this PC, linked over TCP 127.0.0.1:9000,
rem simulated 1200-baud line with noise (40 corrupted bytes per 10000).
setlocal
cd /d "%~dp0"
if not exist transat_bbs.exe (
  echo transat_bbs.exe not found next to demo.cmd
  pause
  exit /b 1
)
if not exist secret.key (
  transat_bbs.exe --gen-key secret.key || (pause & exit /b 1)
)
start "TransatBBS - node eu (server)" cmd /k transat_bbs.exe --node eu --peer na --server 9000 --baud 1200 --noise 40 --key-file secret.key
timeout /t 1 /nobreak >nul
start "TransatBBS - node na (client)" cmd /k transat_bbs.exe --node na --peer eu --client 127.0.0.1:9000 --baud 1200 --noise 40 --key-file secret.key
echo Two windows were opened: eu (server) and na (client).
echo In either window type a number from the menu, e.g. 2 then your mail text,
echo or: vision test   (motion video test card)   then on the other side: vision show
echo Type 0 to quit a node. Received files and images are in data_eu\ and data_na\.