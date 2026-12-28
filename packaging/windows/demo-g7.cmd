@echo off
rem TransatBBS G7 demo: seven hubs, one per G7 country, on this PC.
rem   ca Ottawa --+                       +-- de Berlin
rem               us Washington -- uk London -- fr Paris
rem   jp Tokyo  --+                       +-- it Rome
rem Six lines (TCP 127.0.0.1:9100-9105), each with its own key. A hub runs one
rem process per line, all with the same --node and each with its own --dir;
rem --forward hands traffic between the lines of a hub. Twelve windows open.
setlocal
cd /d "%~dp0"
if not exist transat_bbs.exe (
  echo transat_bbs.exe not found next to demo-g7.cmd
  pause
  exit /b 1
)
for %%k in (us-uk us-ca us-jp uk-fr fr-de fr-it) do (
  if not exist %%k.key transat_bbs.exe --gen-key %%k.key || (pause & exit /b 1)
)
set O=--baud 1200 --noise 20
start "G7 us Washington - line to uk" cmd /k transat_bbs.exe --node us --peer uk --dir data_us-uk --server 9100 %O% --key-file us-uk.key --forward ca=data_us-ca --forward jp=data_us-jp
start "G7 us Washington - line to ca" cmd /k transat_bbs.exe --node us --peer ca --dir data_us-ca --server 9101 %O% --key-file us-ca.key --forward jp=data_us-jp --forward data_us-uk
start "G7 us Washington - line to jp" cmd /k transat_bbs.exe --node us --peer jp --dir data_us-jp --server 9102 %O% --key-file us-jp.key --forward ca=data_us-ca --forward data_us-uk
start "G7 uk London - line to fr" cmd /k transat_bbs.exe --node uk --peer fr --dir data_uk-fr --server 9103 %O% --key-file uk-fr.key --forward data_uk-us
start "G7 fr Paris - line to de" cmd /k transat_bbs.exe --node fr --peer de --dir data_fr-de --server 9104 %O% --key-file fr-de.key --forward it=data_fr-it --forward data_fr-uk
start "G7 fr Paris - line to it" cmd /k transat_bbs.exe --node fr --peer it --dir data_fr-it --server 9105 %O% --key-file fr-it.key --forward de=data_fr-de --forward data_fr-uk
timeout /t 1 /nobreak >nul
start "G7 uk London - line to us" cmd /k transat_bbs.exe --node uk --peer us --dir data_uk-us --client 127.0.0.1:9100 %O% --key-file us-uk.key --forward fr,de,it=data_uk-fr
start "G7 fr Paris - line to uk" cmd /k transat_bbs.exe --node fr --peer uk --dir data_fr-uk --client 127.0.0.1:9103 %O% --key-file uk-fr.key --forward de=data_fr-de --forward it=data_fr-it
start "G7 ca Ottawa" cmd /k transat_bbs.exe --node ca --peer us --dir data_ca-us --client 127.0.0.1:9101 %O% --key-file us-ca.key
start "G7 jp Tokyo" cmd /k transat_bbs.exe --node jp --peer us --dir data_jp-us --client 127.0.0.1:9102 %O% --key-file us-jp.key
start "G7 de Berlin" cmd /k transat_bbs.exe --node de --peer fr --dir data_de-fr --client 127.0.0.1:9104 %O% --key-file fr-de.key
start "G7 it Rome" cmd /k transat_bbs.exe --node it --peer fr --dir data_it-fr --client 127.0.0.1:9105 %O% --key-file fr-it.key
echo Twelve windows were opened: the seven G7 hubs, one window per line.
echo In the "G7 jp Tokyo" window type:  mail @it Greetings from Tokyo
echo It crosses four lines (jp-us, us-uk, uk-fr, fr-it) and shows at Rome "from jp".
echo Try also:  alert @* Ice storm   (every hub, once)   and   .time g7   (local time of the seven hubs)
echo In a Paris window, .trace @jp gives the round trip to Tokyo (use the "line to uk" window).
echo Type 1 for the status panel, 0 to quit a window.
