#!/usr/bin/env bash
# End-to-end test over TCP 127.0.0.1 with two real nodes:
# menu shortcuts, every message type, files (exact 200 KiB limit, refusal
# above it, noisy line), spool reload after a restart, garbage, wrong key,
# TRANSAT-VISION progressive image (bit-exact) and motion video,
# TRANSAT-MORSE text line with letter noise, paper telegrams and offline
# tools (tg-encode/decode, paper key), keyed (OOK) Morse line.
# Usage: tests/loopback.sh [path/to/transat_bbs]      (bash 3.2 compatible)
set -u
ARG=${1:-./transat_bbs}
BIN="$(cd "$(dirname "$ARG")" && pwd)/$(basename "$ARG")"
[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 2; }
W=$(mktemp -d "${TMPDIR:-/tmp}/transatbbs.XXXXXX") || exit 2
cd "$W" || exit 2
PORT=$((20000 + ($$ % 20000)))
FAIL=0
EU=; NA=

pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); }
cleanup() { [ -n "$EU" ] && kill "$EU" 2>/dev/null; [ -n "$NA" ] && kill "$NA" 2>/dev/null; return 0; }
trap cleanup EXIT

# Nodes read their console from a FIFO kept open on fd 3 (eu) and fd 4 (na)
start_eu() { rm -f eu.in; mkfifo eu.in; "$BIN" --node eu --server "$PORT" "$@" < eu.in >> eu.log 2>&1 & EU=$!; exec 3> eu.in; }
start_na() { rm -f na.in; mkfifo na.in; "$BIN" --node na --client "127.0.0.1:$PORT" "$@" < na.in >> na.log 2>&1 & NA=$!; exec 4> na.in; }
stop_eu() { echo 0 >&3; exec 3>&-; wait "$EU"; local rc=$?; EU=; return $rc; }
stop_na() { echo 0 >&4; exec 4>&-; wait "$NA"; local rc=$?; NA=; return $rc; }
wait_for() {   # FILE REGEX SECONDS
    local t=0
    while ! grep -Eq -- "$2" "$1" 2>/dev/null; do
        sleep 1; t=$((t + 1))
        [ "$t" -ge "$3" ] && return 1
    done
    return 0
}
check() { if wait_for "$1" "$2" "$3"; then pass "$1: $2"; else fail "$1: '$2' not seen within $3 s"; fi; }
same() { if cmp -s "$1" "$2"; then pass "$2 identical to $1"; else fail "$2 differs from $1"; fi; }

echo "== 0. key generation"
"$BIN" --gen-key secret.key > /dev/null
[ "$(wc -c < secret.key | tr -d ' ')" = 32 ] && pass "--gen-key wrote 32 bytes" || fail "--gen-key size"
if "$BIN" --gen-key secret.key > /dev/null 2>&1; then fail "--gen-key overwrote a key"; else pass "--gen-key refuses to overwrite"; fi
"$BIN" --gen-key other.key > /dev/null
i=1; while [ $i -le 120 ]; do echo "Line $i of the TransatBBS guide: slow link, priorities, spool."; i=$((i + 1)); done > guide.txt
head -c 204800 /dev/urandom > limit.bin
head -c 204801 /dev/urandom > toobig.bin
head -c 6000 /dev/urandom > noisy.bin

echo "== 1. messages and menu shortcuts (115200 baud)"
start_eu --baud 115200 --key-file secret.key
sleep 0.5
start_na --baud 115200 --key-file secret.key
check na.log "connected to" 15
echo 2 >&3; echo "Mail typed after the number" >&3
echo "bulletin General information" >&3
echo "4 Urgent alert" >&3
echo "5 eu operator - QRV" >&3
echo "4" >&3; echo "" >&3
echo "frobnicate" >&3
echo "6 Hello operator" >&4
check na.log "\[MAIL\] .*Mail typed after the number" 15
check na.log "\[BULLETIN\] .*General information" 15
check na.log "!!! ALERT !!! .*Urgent alert" 15
check na.log "\[ALIVE\] .*eu operator - QRV" 15
check eu.log "\[CHAT\] .*Hello operator" 15
check eu.log "\[console\] cancelled" 5
check eu.log "unknown command: frobnicate" 5
[ "$(grep -c 'ALERT' na.log)" = 1 ] && pass "cancelled alert was not sent" || fail "alert count"

echo "== 2. files without noise: exact 200 KiB limit, refusal above it, text"
echo "file toobig.bin" >&3
echo "7 limit.bin" >&3
echo "file guide.txt" >&4
check eu.log "toobig.bin: 204801 B, limit 200 KiB" 5
check eu.log "guide.txt received, SHA256 ok" 60
check na.log "limit.bin received, SHA256 ok" 240
same limit.bin data_na/files/limit.bin
same guide.txt data_eu/files/guide.txt
check eu.log "outgoing transfer complete" 30
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"

echo "== 3. noisy line (--noise 15): retransmissions, no final corruption"
rm -rf data_eu data_na; : > eu.log; : > na.log
start_eu --baud 115200 --noise 15 --key-file secret.key
sleep 0.5
start_na --baud 115200 --noise 15 --key-file secret.key
check na.log "connected to" 15
echo "file noisy.bin" >&3
echo "mail Through the noise" >&3
check na.log "noisy.bin received, SHA256 ok" 240
check na.log "\[MAIL\] .*Through the noise" 60
same noisy.bin data_na/files/noisy.bin
echo "     CRC rejections: $(cat eu.log na.log | grep -c 'CRC invalid')," \
     "retransmissions: $(cat eu.log na.log | grep -c '\[retrans\]')"
stop_eu; stop_na

echo "== 4. spool reload after a restart"
rm -rf data_eu data_na; : > eu.log; : > na.log
start_eu --baud 115200 --key-file secret.key
sleep 0.5
echo "mail Spooled without a peer" >&3
echo "file guide.txt" >&3
sleep 1
stop_eu
n=$(ls data_eu/spool | grep -c '\.frm$')
[ "$n" -gt 0 ] && pass "$n frame(s) kept in data_eu/spool" || fail "spool empty after stop"
start_eu --baud 115200 --key-file secret.key
check eu.log "frame\(s\) reloaded from data_eu/spool, 0 invalid" 10
sleep 0.5
start_na --baud 115200 --key-file secret.key
check na.log "\[MAIL\] .*Spooled without a peer" 30
check na.log "guide.txt received, SHA256 ok" 60
check eu.log "outgoing transfer complete" 30
stop_eu; stop_na
[ "$(ls data_eu/spool | grep -c '\.frm$')" = 0 ] && pass "spool empty once acknowledged" || fail "frames left in spool"

echo "== 5. wrong key and garbage"
rm -rf data_eu data_na; : > eu.log; : > na.log
start_eu --baud 115200 --key-file secret.key
sleep 0.5
start_na --baud 115200 --key-file other.key
check na.log "connected to" 15
echo "mail Signed with another key" >&4
check eu.log "HMAC invalid" 15
stop_na
sleep 1
if exec 5<> "/dev/tcp/127.0.0.1/$PORT"; then
    i=0; while [ $i -lt 60 ]; do printf '\252\125\021'; head -c 500 /dev/urandom; i=$((i + 1)); done >&5
    sleep 2
    exec 5>&-
fi
sleep 1
echo 1 >&3
sleep 1
kill -0 "$EU" 2>/dev/null && pass "eu still running after garbage" || fail "eu died"
grep -q "Signed with another key" eu.log && fail "forged mail was accepted" || pass "forged mail rejected"
check eu.log "received  0 valid frame\(s\) incl\. 0 ACK\(s\), [0-9]{5,} B" 5
check eu.log "rejected  CRC [0-9]+ \| HMAC [0-9]+ \| malformed [1-9]|rejected  CRC [1-9]" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"

echo "== 6. TRANSAT-VISION: progressive image on a noisy line, motion video"
rm -rf data_eu data_na; : > eu.log; : > na.log
awk 'BEGIN { print "P2"; print "# test image"; print "80 60"; print "255";
             for (y = 0; y < 60; y++) for (x = 0; x < 80; x++) {
                 v = 40 + x * 2 + y; if ((x - 50) * (x - 50) + (y - 25) * (y - 25) < 144) v = 240; print v } }' > pic.pgm
"$BIN" --vision-encode pic.pgm ref.pgm > venc.log && grep -q "7/7" venc.log && pass "--vision-encode: 7 passes" \
    || fail "--vision-encode"
start_eu --baud 9600 --noise 20 --key-file secret.key
sleep 0.5
start_na --baud 9600 --noise 20 --key-file secret.key
check na.log "connected to" 15
echo "9 image pic.pgm" >&3
check na.log "pic.pgm: pass 1/7 complete" 60
check na.log "pic.pgm received: 64x48" 180
check eu.log "pic.pgm delivered" 60
same ref.pgm data_na/vision/pic.pgm
echo "vision test" >&3
check na.log "incoming video test-card, 64x48" 30
check na.log "rx test-card: [1-9][0-9]* update" 40
echo "vision stop" >&3
check na.log "test-card: stream closed by the sender" 20
[ "$(wc -c < data_na/vision/last.pgm | tr -d ' ')" = 3085 ] && pass "data_na/vision/last.pgm 64x48" || fail "last.pgm"
echo "vision image /nonexistent.pgm" >&3
check eu.log "/nonexistent.pgm: No such file" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"


echo "== 7. TRANSAT-MORSE text line (120 WPM, letter noise 250/10000)"
rm -rf data_eu data_na; : > eu.log; : > na.log
start_eu --morse 120 --noise 250 --key-file secret.key
sleep 0.5
start_na --morse 120 --noise 250 --key-file secret.key
check na.log "connected to" 15
check na.log "key check [A-Z0-9]{5}" 5
echo "mail Morse mail from eu" >&3
echo "alert Line 7 cut" >&4
echo "vision test" >&3
check eu.log "\[vision\] refused" 60
check eu.log "\[morse\] seq=[0-9a-f]{8}: [0-9]+ letters, about" 5
check na.log "\[MAIL\] .*Morse mail from eu" 120
check eu.log "!!! ALERT !!! .*Line 7 cut" 120
check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 120
check na.log "\[ack\] seq=[0-9a-f]{8} alert p0 acknowledged" 120
check na.log "\[morse\] rx = .* \+ \(" 5
echo "mail Second mail" >&3
echo "chat Second chat" >&4
check na.log "\[MAIL\] .*Second mail" 120
check eu.log "\[CHAT\] .*Second chat" 120
i=0; while [ "$(grep -c 'mail p2 acknowledged' eu.log)" -lt 2 ] && [ $i -lt 240 ]; do sleep 0.5; i=$((i + 1)); done
[ "$(grep -c 'mail p2 acknowledged' eu.log)" -ge 2 ] && pass "eu.log: both mails acknowledged" || fail "second mail not acknowledged"
check na.log "\[ack\] seq=[0-9a-f]{8} chat p1 acknowledged" 120
grep -q "test-card" na.log && fail "vision data crossed a Morse line" || pass "no vision traffic on the Morse line"
echo 1 >&3; echo 1 >&4
check eu.log "line .*Morse 120 WPM text" 5
check eu.log "FEC: [0-9]+ letter\(s\) fixed" 5
cat eu.log na.log | grep -Eq "FEC: [1-9][0-9]* letter|FEC: [0-9]+ letter\(s\) fixed, [1-9]" \
    && pass "FEC corrections counted" || fail "no FEC correction at 2.5 % letter noise"
check eu.log "spool .*0 frame" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"
[ "$(ls data_eu/spool data_na/spool | grep -c '\.frm$')" = 0 ] && pass "spools empty" || fail "frames left in spool"

echo "== 8. TRANSAT-MORSE paper telegrams, offline tools, paper key"
rm -rf data_eu data_na; : > eu.log; : > na.log
start_peu() { rm -f eu.in; mkfifo eu.in; "$BIN" --node eu --paper "$@" < eu.in >> eu.log 2>&1 & EU=$!; exec 3> eu.in; }
start_pna() { rm -f na.in; mkfifo na.in; "$BIN" --node na --paper "$@" < na.in >> na.log 2>&1 & NA=$!; exec 4> na.in; }
start_peu --key-file secret.key
start_pna --key-file secret.key
echo "mail Paper mail one" >&3
echo "bulletin Paper bulletin two" >&3
echo "telegram" >&3
check eu.log "2 queued telegram\(s\) written to data_eu/outbox.txt" 10
[ "$(grep -c '^NR [0-9A-F]\{8\} P PRIORITY ' data_eu/outbox.txt)" = 2 ] && pass "outbox.txt: 2 telegrams" \
    || fail "outbox.txt content"
# one wrong letter in the first group line of each telegram
awk '/^= / { c = substr($0, 3, 1); $0 = substr($0, 1, 2) (c == "E" ? "T" : "E") substr($0, 4) } { print }' \
    data_eu/outbox.txt > bad.txt
[ "$(cmp -l data_eu/outbox.txt bad.txt | wc -l | tr -d ' ')" = 2 ] && pass "2 letters corrupted" || fail "sed/awk"
cat bad.txt >&4
check na.log "\[MAIL\] .*Paper mail one" 10
check na.log "\[BULLETIN\] .*Paper bulletin two" 10
check na.log "FEC corrected 1 letter" 5
check na.log "ACK telegram to send back" 5
sleep 1
[ "$(grep -c '^ACK NR ' data_na/telegrams.txt)" = 2 ] && pass "telegrams.txt: 2 ACK telegrams" \
    || fail "telegrams.txt content"
cat data_na/telegrams.txt >&3
check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 10
check eu.log "\[ack\] seq=[0-9a-f]{8} bulletin p2 acknowledged" 10
echo "copy = EEEEE TTTTT +" >&4
check na.log "telegram unreadable|telegram rejected|authentication failed" 5
echo 1 >&3
check eu.log "line .*paper telegrams" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"
[ "$(ls data_eu/spool | grep -c '\.frm$')" = 0 ] && pass "data_eu/spool empty after the paper ACKs" \
    || fail "frames left in data_eu/spool"
"$BIN" --key-file secret.key --tg-encode mail 2a 01020304 "Hello tools" > tg.txt
"$BIN" --tg-encode ack 2a - - --key-file secret.key >> tg.txt
"$BIN" --tg-decode --key-file secret.key < tg.txt > tgd.txt
grep -q "^MSG type=mail prio=2 seq=0000002a z=0 len=11 fixed=0 erased=0 text=Hello tools$" tgd.txt &&
    grep -q "^ACK seq=0000002a fixed=0 erased=0$" tgd.txt && pass "--tg-encode | --tg-decode" \
    || fail "--tg-encode | --tg-decode: $(cat tgd.txt)"
"$BIN" --key-file other.key --tg-decode < tg.txt | grep -c "^BAD reason=tag$" | grep -q 2 \
    && pass "--tg-decode with another key: BAD reason=tag" || fail "--tg-decode wrong key"
"$BIN" --key-print secret.key > key.txt
grep -q "^TRANSAT PAPER KEY KC [A-Z0-9]\{5\} GR 15$" key.txt && pass "--key-print header" || fail "--key-print"
awk '/^= / { c = substr($0, 5, 1); $0 = substr($0, 1, 4) (c == "E" ? "T" : "E") substr($0, 6) } { print }' \
    key.txt > key_bad.txt
"$BIN" --key-import imported.key < key_bad.txt > import.log 2>&1
same secret.key imported.key
grep -q "FEC corrected 1 letter" import.log && pass "--key-import corrected 1 letter" || fail "--key-import FEC"
if "$BIN" --key-import imported.key < key.txt > /dev/null 2>&1; then fail "--key-import overwrote a key"
else pass "--key-import refuses to overwrite"; fi

echo "== 9. TRANSAT-MORSE keyed line (OOK over TCP, 25 WPM)"
rm -rf data_eu data_na; : > eu.log; : > na.log
start_eu --morse 25 --ook --key-file secret.key
sleep 0.5
start_na --morse 25 --ook --key-file secret.key
check na.log "connected to" 15
echo "mail Keyed" >&3
check na.log "\[MAIL\] .*Keyed" 120
check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 120
echo "mail Reply" >&4
check eu.log "\[MAIL\] .*Reply" 120
check na.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 120
echo 1 >&3
check eu.log "line .*keyed \(OOK over TCP\)" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"

echo
if [ "$FAIL" = 0 ]; then echo "loopback: ALL PASSED"; cd /; rm -rf "$W"; exit 0; fi
echo "loopback: $FAIL FAILURE(S) - logs kept in $W"
tail -n 30 "$W/eu.log" "$W/na.log"
exit 1
