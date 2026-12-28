@echo off
rem TransatBBS relay demo: two end stations and a relay office on this PC.
rem   eu <== east line ==> r1 | r2 <== west line ==> na
rem The office runs one process per line (r1 and r2); each line has its own
rem key. A routed message is acknowledged hop by hop: the office takes custody
rem of it, hands it from r1 to r2 through data_r2\outbox, and r2 sends it on.
setlocal
cd /d "%~dp0"
if not exist transat_bbs.exe (
  echo transat_bbs.exe not found next to demo-relay.cmd
  pause
  exit /b 1
)
if not exist east.key (
  transat_bbs.exe --gen-key east.key || (pause & exit /b 1)
)
if not exist west.key (
  transat_bbs.exe --gen-key west.key || (pause & exit /b 1)
)
start "TransatBBS RELAY - station eu" cmd /k transat_bbs.exe --node eu --peer r1 --server 9002 --baud 1200 --key-file east.key
start "TransatBBS RELAY - office, west line (r2)" cmd /k transat_bbs.exe --node r2 --peer na --server 9003 --baud 1200 --key-file west.key --forward data_r1
timeout /t 1 /nobreak >nul
start "TransatBBS RELAY - office, east line (r1)" cmd /k transat_bbs.exe --node r1 --peer eu --client 127.0.0.1:9002 --baud 1200 --key-file east.key --forward data_r2
start "TransatBBS RELAY - station na" cmd /k transat_bbs.exe --node na --peer r2 --client 127.0.0.1:9003 --baud 1200 --key-file west.key
echo Four windows were opened: eu, the relay office (r1 and r2) and na.
echo In the eu window type:  mail @na Hello across the office
echo It is acknowledged by r1, handed to r2, sent on, and shown at na "from eu".
echo Try also:  alert @* Storm warning   (every station)   and   file @na README.txt
echo Close the na window, send two mails from eu, start na again: nothing is lost.
echo Type 1 for the status panel (peer, forwarding table, outbox), 0 to quit.