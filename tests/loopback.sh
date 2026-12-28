#!/usr/bin/env bash
# End-to-end test over TCP 127.0.0.1 with two real nodes:
# menu shortcuts, every message type, files (exact 200 KiB limit, refusal
# above it, noisy line), spool reload after a restart, garbage, wrong key,
# TRANSAT-VISION progressive image (bit-exact) and motion video,
# TRANSAT-MORSE text line with letter noise, paper telegrams and offline
# tools (tg-encode/decode, paper key), keyed (OOK) Morse line,
# TRANSAT-NET: peer binding (--peer, wrong peer name, spool set aside),
# routed messages across a relay office of two processes (four nodes, two
# keys: mail, broadcast, file, hand-off delivery, no route, hop limit,
# custody while a process is down), routed frames on a Morse line and as
# telegrams, replay window kept across a restart and resync, sender-side
# limit of 4000 sequence numbers ahead of the oldest unacknowledged frame,
# serial port on a pair of pseudo-terminals (tests/ptypair.c): binary 8N1
# link, Morse text line, keyed line with emulated modem lines (Linux only,
# tests/modemsim.c through LD_PRELOAD) and the --line-test field check,
# TRANSAT-VAULT: sealed key files (--seal, --key-seal, --key-unseal), two
# vault stations (mail, alert, file, image: nothing in clear on the disk),
# read and export in the console and offline, wrong passphrase, clear key in
# a vault, cut record file, relay office with sealed hand-off entries,
# TRANSAT-WEB: light pages (publish, list, get, show, remove, push to every
# station, not found, invalid name, a 4096-byte page in 8 parts on a noisy
# line, a routed request and answer, through the relay office, on a Morse
# line, on a vault station) and the local web gateway over bash /dev/tcp
# (station page and its security headers, Host check, session token, forms,
# received text escaped, pages as HTML, cut and oversized requests),
# TRANSAT-SCRIPT, when the binary has the script engine: all bundled example
# scripts, a syntax error, an endless loop, an
# error, script reload, on_command; else the refusal of --script.
# The G7 hub network (TRANSAT-NET 4.5): seven hubs and six lines, twelve
# processes with --dir and --forward, mail across four lines, messages typed
# at a hub handed to the line that leads there, broadcasts shown once per
# hub, UTF-8 text, routed pages, .trace and .time g7.
# The two helpers are built here with ${CC:-cc}, from the directory of this script.
# Usage: tests/loopback.sh [path/to/transat_bbs]      (bash 3.2 compatible)
set -u
ARG=${1:-./transat_bbs}
BIN="$(cd "$(dirname "$ARG")" && pwd)/$(basename "$ARG")"
[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 2; }
TESTS=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/transatbbs.XXXXXX") || exit 2
cd "$W" || exit 2
PORT=$((20000 + ($$ % 20000)))
FAIL=0
EU=; NA=; PP=

pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); }
PID_eu=; PID_na=; PID_r1=; PID_r2=; G7PIDS=
cleanup() {
    local p
    for p in $EU $NA $PID_eu $PID_na $PID_r1 $PID_r2 $PP $G7PIDS; do kill "$p" 2>/dev/null; done
    return 0
}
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
# Extra nodes (section 10): console FIFO NAME.in kept open on a fixed fd (5 to 8), log NAME.log
start_node() {   # FD NAME OPTIONS...
    local fd=$1 name=$2
    shift 2
    rm -f "$name.in"; mkfifo "$name.in"
    "$BIN" --node "$name" "$@" < "$name.in" >> "$name.log" 2>&1 &
    eval "PID_$name=$!"
    eval "exec $fd> $name.in"
}
stop_node() {    # FD NAME
    local rc
    eval "echo 0 >&$1; exec $1>&-; wait \"\$PID_$2\""; rc=$?
    eval "PID_$2="
    return $rc
}
say() { eval "echo \"\$2\" >&$1"; }                 # FD TEXT
check_n() {      # FILE REGEX COUNT SECONDS: at least COUNT matching lines
    local t=0 c
    while c=$(grep -Ec -- "$2" "$1" 2>/dev/null); [ "${c:-0}" -lt "$3" ]; do
        sleep 1; t=$((t + 1))
        if [ "$t" -ge "$4" ]; then fail "$1: '$2' seen less than $3 time(s) within $4 s"; return 1; fi
    done
    pass "$1: $2 (x$3)"
}
count() { grep -Ec -- "$2" "$1" 2>/dev/null; }      # FILE REGEX
same() { if cmp -s "$1" "$2"; then pass "$2 identical to $1"; else fail "$2 differs from $1"; fi; }
size() { wc -c < "$1" | tr -d ' '; }                # FILE
# Nodes on a serial port (section 11): console FIFO on fd 3 (eu) and fd 4 (na), no TCP option
start_seu() { rm -f eu.in; mkfifo eu.in; "$BIN" --node eu "$@" < eu.in >> eu.log 2>&1 & EU=$!; exec 3> eu.in; }
start_sna() { rm -f na.in; mkfifo na.in; "$BIN" --node na "$@" < na.in >> na.log 2>&1 & NA=$!; exec 4> na.in; }
refused() {      # LOG OPTIONS...: the program must end by itself with a non-zero status (it never waits here)
    local log=$1 p t=0 rc
    shift
    "$BIN" "$@" < /dev/null > "$log" 2>&1 &
    p=$!
    while kill -0 "$p" 2>/dev/null; do
        sleep 0.5; t=$((t + 1))
        if [ "$t" -ge 60 ]; then kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; return 1; fi
    done
    wait "$p"; rc=$?
    [ "$rc" -ne 0 ]
}
refusal() {      # WHAT REGEX LOG OPTIONS...: refused, with a message matching REGEX
    local what=$1 re=$2 log=$3
    shift 3
    if refused "$log" "$@" && grep -Eq -- "$re" "$log"; then pass "$what"; else fail "$what: $(head -n 2 "$log")"; fi
}
# HTTP over bash /dev/tcp (section 14): one request on fd 9, the whole response into FILE
http() {         # FILE PORT FORMAT [ARGUMENTS...]: the request is printf FORMAT ARGUMENTS
    local out=$1 port=$2
    shift 2
    : > "$out"
    exec 9<> "/dev/tcp/127.0.0.1/$port" || return 1
    printf "$@" >&9 2> /dev/null
    cat <&9 > "$out"
    exec 9>&-
}
http_get() { http "$1" "$2" 'GET %s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n' "$3" "$2"; }      # FILE PORT PATH
http_post() {    # FILE PORT PATH BODY
    http "$1" "$2" 'POST %s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %s\r\n\r\n%s' \
        "$3" "$2" "${#4}" "$4"
}
spools_empty() { # DIR...: waits until no frame is left (an ACK lost to line noise is repeated first)
    local t=0
    while [ "$(ls "$@" 2> /dev/null | grep -c '\.frm$')" != 0 ]; do
        sleep 1; t=$((t + 1))
        if [ "$t" -ge 40 ]; then fail "frames left in a spool: $(ls "$@" | grep '\.frm$' | tr '\n' ' ')"; return 1; fi
    done
    pass "spools empty: $*"
}
status_is() {    # FILE CODE WHAT: the status line of a response
    if head -n 1 "$1" | grep -q "^HTTP/1\.1 $2 "; then pass "$3: $2"; else fail "$3: $(head -n 1 "$1")"; fi
}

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
echo ".who" >&4
check na.log "\[who\] \? .*alive .*: eu operator - QRV" 5
echo ".away @na Checking line" >&3
check na.log "\[ALIVE\] .*from eu .*: AWAY Checking line" 10
echo ".me @na switches to backup" >&3
check na.log "\[CHAT\] .*from eu .*: \* eu switches to backup" 10
echo ".seen eu" >&4
check na.log "\[who\] eu \| last chat .*alive .*: AWAY Checking line" 5
echo ".back @na" >&3
check na.log "\[ALIVE\] .*from eu .*: BACK" 10
echo ".who" >&4
check na.log "\[who\] eu \| last alive .*: BACK" 5
echo ".me @na" >&3
echo ".back extra" >&3
echo ".seen missing" >&3
check eu.log "usage: \.me" 5
check eu.log "usage: \.back" 5
check eu.log "no text received this session from missing" 5
echo ".bots" >&4
echo ".uptime" >&4
echo ".botinfo" >&4
check na.log "\[bots\] local na \| peer \? \(up\)" 5
check na.log "\[bots\] heard eu at " 5
check na.log "\[uptime\] na \| [0-9]+h [0-9]+m [0-9]+s" 5
check na.log "\[botinfo\] na .*binary .*link up" 5
echo ".note @* Not a private note" >&3
echo ".banner @na Wrong address" >&3
echo ".botinfo @*" >&3
echo ".banner Watch change" >&3
check eu.log "usage: \.note @ID" 5
check eu.log "usage: \.banner" 5
check eu.log "usage: \.botinfo" 5
check na.log "\[BULLETIN\] .*from eu to all .*: Watch change" 10
if grep -q "Not a private note" data_eu/sent.log; then fail "note broadcast"; else pass "note rejected before queueing"; fi
echo ".msg @na Private word" >&3
echo ".msg Missing address" >&3
echo ".msg @* Everyone" >&3
check na.log "\[CHAT\] .*from eu .*: Private word" 10
check_n eu.log "usage: \.msg @ID <text>" 2 5
if grep -q "Everyone" data_eu/sent.log; then fail ".msg broadcast"; else pass ".msg broadcast rejected before queueing"; fi
echo ".ignore ?" >&4
echo ".ignore na" >&4
check na.log "\[ignore\] chat and presence from \? hidden here" 5
check na.log "\[ignore\] na is this station" 5
echo "6 Hidden chat line" >&3
echo "mail Mail while ignored" >&3
check data_na/chat.log "Hidden chat line" 15
check na.log "\[MAIL\] .*Mail while ignored" 15
if grep -q "Hidden chat line" na.log; then fail "ignored chat shown"; else pass "ignored chat logged, not shown"; fi
echo ".ignores" >&4
echo ".whois ?" >&4
check na.log "\[ignore\] \? \| 1 chat/alive line\(s\) hidden" 5
check na.log "\[whois\] \? \| direct peer, link up" 5
check na.log "\[whois\] \? \| last mail " 5
check na.log "\[whois\] \? \| pages here: none" 5
check na.log "\[whois\] \? \| ignored: 1 chat/alive line\(s\) hidden" 5
echo ".unignore ?" >&4
echo ".history 2" >&4
check na.log "\[ignore\] \? shown again: 1 line\(s\) were hidden" 5
check na.log "\[read\] chat: last 2 of 3 entries" 5
check na.log "^  .*Hidden chat line" 5
echo ".whoami" >&3
echo ".time" >&3
echo ".help" >&3
echo ".trace na" >&3
check eu.log "\[whoami\] eu \| peer none \(link up\) \| key check [^ ]+ \| dest none \| ttl 7" 5
check eu.log "\[time\] [0-9-]+ [0-9:]+ local \| [0-9-]+ [0-9:]+ UTC" 5
check eu.log "\[help\] Sent on the line: " 5
check eu.log "usage: \.trace \[@ID\]" 5
echo ".trace" >&3
check eu.log "\[trace\] waiting for peer" 5
check eu.log "\[trace\] peer answered in [0-9.]+ s \(direct line\)" 15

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

echo "== 10. TRANSAT-NET: peer binding, routed messages, relay office, replay window"
rm -rf data_eu data_na data_r1 data_r2 data_zz; : > eu.log; : > na.log; : > r1.log; : > r2.log
# (a) two stations bound to each other, then a wrong peer name
start_eu --baud 115200 --key-file secret.key --peer na
sleep 0.5
start_na --baud 115200 --key-file secret.key --peer eu
check na.log "connected to" 15
check eu.log "\[link\] peer na: keys bound to each direction, key check [A-Z0-9]{5}" 5
echo "mail Bound mail from eu" >&3
echo "mail Bound mail from na" >&4
check na.log "\[MAIL\] seq=[0-9a-f]{8} sent .*: Bound mail from eu" 15
check eu.log "\[MAIL\] seq=[0-9a-f]{8} sent .*: Bound mail from na" 15
check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 15
check na.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 15
kc1=$(grep -o 'key check [A-Z0-9]*' eu.log | head -n 1); kc2=$(grep -o 'key check [A-Z0-9]*' na.log | head -n 1)
kc0=$("$BIN" --key-print secret.key | head -n 1 | sed 's/.* KC \([A-Z0-9]*\) .*/key check \1/')
[ -n "$kc1" ] && [ "$kc1" = "$kc2" ] && [ "$kc1" != "$kc0" ] && pass "same $kc1 at both stations, not the V1.2 code" \
    || fail "key check codes: eu '$kc1', na '$kc2', V1.2 '$kc0'"
"$BIN" --node na --peer eu --key-print secret.key | head -n 1 | grep -q " KC ${kc1#key check } " \
    && pass "--node na --peer eu --key-print shows it too" || fail "--key-print with --node/--peer"
stop_na
start_na --baud 115200 --key-file secret.key --peer xx
check_n na.log "connected to" 2 15
echo "mail From a station with a wrong peer name" >&4
echo "mail To a station with a wrong peer name" >&3
check eu.log "HMAC invalid \(other key, or other --node/--peer names\)" 15
check na.log "HMAC invalid \(other key, or other --node/--peer names\)" 15
grep -q "\[MAIL\].*wrong peer name" eu.log na.log && fail "mail crossed a line with mismatched names" \
    || pass "nothing delivered with mismatched names"
stop_eu; stop_na
: > eu.log
start_eu --baud 115200 --key-file secret.key --peer zz
check eu.log "1 frame\(s\) sealed with other keys .* set aside as data_eu/spool/SEQ.frm.old" 10
stop_eu
[ "$(ls data_eu/spool | grep -c '\.frm\.old$')" = 1 ] && [ "$(ls data_eu/spool | grep -c '\.frm$')" = 0 ] \
    && pass "data_eu/spool: frame sealed for na set aside" || fail "spool after a peer change"

# (b) relay office: eu <-> r1 | r2 <-> na, one key per line
rm -rf data_eu data_na; : > eu.log; : > na.log
"$BIN" --gen-key east.key > /dev/null; "$BIN" --gen-key west.key > /dev/null
P1=$((PORT + 1)); P2=$((PORT + 2))
start_r2() { start_node 7 r2 --peer na --server "$P2" --baud 115200 --key-file west.key --forward data_r1; }
start_node 5 eu --peer r1 --server "$P1" --baud 115200 --key-file east.key
start_r2
sleep 0.5
start_node 6 r1 --peer eu --client "127.0.0.1:$P1" --baud 115200 --key-file east.key --forward data_r2
start_node 8 na --peer r2 --client "127.0.0.1:$P2" --baud 115200 --key-file west.key --forward zz=data_zz
check r1.log "connected to" 15
check na.log "connected to" 15
check r1.log "\[relay\] forward \(default route\) -> data_r2/outbox" 5
say 6 ".bottree"
check r1.log "hand-off default -> data_r2" 5
say 5 ".note @na Pass the watch log"
check na.log "\[MAIL\] .*from eu sent .*: Pass the watch log" 15
say 5 ".trace @na"
check eu.log "\[trace\] na answered in [0-9.]+ s \(routed, ttl [0-9]+ left\)" 30
say 5 "mail @na Routed mail from eu"
check r1.log "\[relay\] seq=[0-9a-f]{8} mail from eu to na: handed to data_r2/outbox, ttl 6" 15
check r2.log "\[relay\] mail from eu to na taken from the outbox \(written by r1\): queued seq=[0-9a-f]{8}, ttl 6" 15
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu sent .*: Routed mail from eu" 15
check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 15
grep -q "seq=[0-9a-f]\{8\} from=eu to=na sent=.* Routed mail from eu" data_na/inbox.log \
    && pass "data_na/inbox.log: from=eu to=na" || fail "inbox.log of na"
say 8 "chat @eu Routed chat from na"
check eu.log "\[CHAT\] seq=[0-9a-f]{8} from na sent .*: Routed chat from na" 15
say 5 "alert @* Storm warning for all"
check na.log "!!! ALERT !!! seq=[0-9a-f]{8} from eu to all sent .*: Storm warning for all" 15
check r1.log "!!! ALERT !!! seq=[0-9a-f]{8} from eu to all sent .*: Storm warning for all" 5
[ "$(cat r1.log r2.log | grep -c 'ALERT !!!')" = 1 ] && [ "$(count na.log 'ALERT !!!')" = 1 ] &&
    [ "$(count eu.log 'ALERT !!!')" = 0 ] && pass "broadcast shown once at the office and once at na" \
    || fail "broadcast count"
check na.log "\[relay\] seq=[0-9a-f]{8} alert from eu to \*: handed to data_zz/outbox, ttl 5" 5
hof=$(ls data_zz/outbox | grep '^[0-9a-f]\{16\}-na-[0-9a-f]\{8\}\.hof$')
[ "$(echo "$hof" | wc -l | tr -d ' ')" = 1 ] && [ "$(head -c 4 "data_zz/outbox/$hof")" = TBH1 ] \
    && pass "data_zz/outbox: one hand-off entry $hof" || fail "hand-off entry of na: '$hof'"
say 5 "file @na guide.txt"
check na.log "\[file\] receiving guide.txt from eu " 30
check na.log "guide.txt received, SHA256 ok" 60
same guide.txt data_na/files/guide.txt
check eu.log "outgoing transfer complete" 30
say 5 "mail @r2 For the office"
check r2.log "\[MAIL\] seq=[0-9a-f]{8} from eu via r1 received .*: For the office" 15
say 5 "mail @xx Nowhere to go"
check na.log "\[relay\] seq=[0-9a-f]{8} mail from eu to xx: no route, dropped" 15
printf 'TBH1\000\001not a valid entry' > data_r2/outbox/0000000000000001-zz-00000000.hof
check r2.log "\[relay\] entry 0000000000000001-zz-00000000.hof is invalid \(CRC\): set aside as .bad" 10
[ -f data_r2/outbox/0000000000000001-zz-00000000.bad ] && pass "corrupted entry kept as .bad" || fail ".bad entry"
# hop limit and default destination: eu restarted with --ttl 1 --dest na
stop_node 5 eu && pass "eu exit status 0" || fail "eu exit status"
start_node 5 eu --peer r1 --server "$P1" --baud 115200 --key-file east.key --ttl 1 --dest na
check_n r1.log "connected to" 2 20
say 5 "mail @zz One hop too far"
check r1.log "\[relay\] seq=[0-9a-f]{8} mail from eu to zz: handed to data_r2/outbox, ttl 0" 15
check na.log "\[relay\] seq=[0-9a-f]{8} mail from eu to zz: hop limit reached, dropped" 15
say 5 "mail Default destination"
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu sent .*: Default destination" 15
say 5 "mail @- Not routed"
check r1.log "\[MAIL\] seq=[0-9a-f]{8} sent .*: Not routed" 15
# custody: r2 is down, r1 acknowledges what it holds in data_r2/outbox, and
# does not acknowledge while it cannot write there
stop_node 7 r2 && pass "r2 exit status 0" || fail "r2 exit status"
mv data_r2/outbox data_r2/outbox.away
sleep 2                                         # the ACK of the mail above has reached eu
a0=$(count eu.log 'mail p2 acknowledged')
say 5 "mail Held one"
check r1.log "\[relay\] seq=[0-9a-f]{8} mail from eu to na: cannot write to data_r2/outbox .*: not acknowledged" 15
[ "$(count eu.log 'mail p2 acknowledged')" = "$a0" ] && pass "no ACK while the hand-off cannot be written" \
    || fail "ACK without a hand-off"
mv data_r2/outbox.away data_r2/outbox
check_n eu.log "mail p2 acknowledged" $((a0 + 1)) 20
say 5 "mail Held two"
check_n eu.log "mail p2 acknowledged" $((a0 + 2)) 20
[ "$(ls data_r2/outbox | grep -c '\.hof$')" = 2 ] && pass "2 entries wait in data_r2/outbox while r2 is down" \
    || fail "entries in data_r2/outbox: $(ls data_r2/outbox)"
grep -q "Held" na.log && fail "mail arrived while r2 was down" || pass "nothing at na while r2 is down"
start_r2
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu sent .*: Held one" 30
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu sent .*: Held two" 15
awk '/Held one/ { a = NR } /Held two/ { b = NR } END { exit !(a && b && a < b) }' na.log \
    && pass "held mails delivered in order" || fail "order of the held mails"
[ "$(count na.log '\[MAIL\] .*Held')" = 2 ] && pass "nothing lost, nothing twice" || fail "held mails count"
i=0; while [ "$(ls data_eu/spool data_r1/spool data_r2/spool data_na/spool | grep -c '\.frm$')" != 0 ] && [ $i -lt 20 ]
do sleep 1; i=$((i + 1)); done
say 5 1; say 6 1; say 7 1; say 8 1
check eu.log "peer      r1 \| direction-bound keys \| key check [A-Z0-9]{5}" 5
check eu.log "routing   default dest na \| ttl 1" 5
check r1.log "forward   default -> data_r2" 5
check r1.log "outbox    0 entries waiting in data_r1/outbox" 5
check r1.log "routed    forwarded [1-9][0-9]* \| delivered 1 \| no route 0 \| hop limit 0 \| loops 0" 5
check na.log "forward   zz -> data_zz" 5
check na.log "routed    forwarded 1 \| delivered [1-9][0-9]* \| no route 1 \| hop limit 1 \| loops 0" 5
stop_node 5 eu && pass "eu exit status 0" || fail "eu exit status"
stop_node 6 r1 && pass "r1 exit status 0" || fail "r1 exit status"
stop_node 7 r2 && pass "r2 exit status 0" || fail "r2 exit status"
stop_node 8 na && pass "na exit status 0" || fail "na exit status"
[ "$(ls data_eu/spool data_r1/spool data_r2/spool data_na/spool | grep -c '\.frm$')" = 0 ] \
    && pass "the four spools are empty" || fail "frames left in a spool"
[ "$(ls data_r1/outbox data_r2/outbox | grep -c '\.hof$')" = 0 ] && pass "both outboxes of the office are empty" \
    || fail "entries left in an outbox"

# (c) routed frames on a Morse line (bit R of the M-frame) and as telegrams
rm -rf data_eu data_na; : > eu.log; : > na.log
start_eu --morse 200 --key-file secret.key --peer na --dest na
sleep 0.5
start_na --morse 200 --key-file secret.key --peer eu
check na.log "connected to" 15
echo "mail Morse routed" >&3
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu received .*: Morse routed" 60
check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 60
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"
"$BIN" --node eu --peer na --ttl 5 --key-file secret.key --tg-encode mail 2a 01020304 "@na Paper routed" > rtg.txt
"$BIN" --node na --peer eu --key-file secret.key --tg-decode < rtg.txt > rtgd.txt
grep -q "^MSG type=mail prio=2 seq=0000002a z=0 len=12 fixed=0 erased=0 from=eu to=na ttl=5 text=Paper routed$" rtgd.txt \
    && pass "routed telegram: --tg-encode | --tg-decode" || fail "routed telegram: $(cat rtgd.txt)"
"$BIN" --node eu --peer na --key-file secret.key --tg-decode < rtg.txt | grep -q "^BAD reason=tag$" &&
    "$BIN" --key-file secret.key --tg-decode < rtg.txt | grep -q "^BAD reason=tag$" \
    && pass "routed telegram reflected to eu, or read with the V1.2 keys: BAD reason=tag" || fail "telegram reflection"
i=0; while [ $i -lt 32 ]; do printf "\\$(printf '%03o' $i)"; i=$((i + 1)); done > k0.key; chmod 600 k0.key
"$BIN" --node eu --peer na --key-file k0.key --tg-encode mail 2a 01020304 "@na HELLO" > rtg0.txt
"$BIN" --selftest | awk 'f { sub(/^  /, ""); print; exit } /routed telegram reference/ { f = 1 }' > rtg0.ref
[ -s rtg0.ref ] && same rtg0.ref rtg0.txt || fail "routed telegram reference of --selftest"

# (d) replay window with paper telegrams: duplicate, persistence, replay, resync
rm -rf data_na; : > na.log
"$BIN" --key-file secret.key --tg-encode mail 2000 01020304 "Replay window new" > tg_new.txt
"$BIN" --key-file secret.key --tg-encode mail c78 01020304 "Replay window old" > tg_old.txt     # 0x2000 - 5000
start_node 8 na --paper --key-file secret.key
cat tg_new.txt >&8
check na.log "\[MAIL\] seq=00002000 received .*: Replay window new" 10
cat tg_new.txt >&8
check na.log "\[rx\] duplicate seq=00002000 \(mail\), acknowledged again" 10
stop_node 8 na && pass "na exit status 0" || fail "na exit status"
[ "$(wc -c < data_na/seen | tr -d ' ')" = 4 ] && pass "data_na/seen: one 4-byte entry" || fail "data_na/seen size"
start_node 8 na --paper --key-file secret.key
check na.log "replay window reloaded from data_na/seen: newest seq=00002000" 10
cat tg_new.txt >&8
check_n na.log "\[rx\] duplicate seq=00002000" 2 10
[ "$(count na.log '\[MAIL\] .*Replay window new')" = 1 ] && pass "still a duplicate after a restart" \
    || fail "telegram delivered again after a restart"
cat tg_old.txt >&8
check na.log "\[rx\] seq=00000c78 is older than the replay window \(newest 00002000\): rejected as a replay.*type: resync" 10
check na.log "\[paper\] no ACK telegram for seq=00000c78" 5
[ "$(count data_na/telegrams.txt '^ACK NR 00002000 ')" = 3 ] && [ "$(count data_na/telegrams.txt '^ACK NR 00000C78 ')" = 0 ] \
    && pass "telegrams.txt: 3 ACKs for 2000, none for the replay" || fail "ACK telegrams: $(grep -c . data_na/telegrams.txt)"
grep -q "Replay window old" na.log && fail "replayed telegram was delivered" || pass "replayed telegram not delivered"
say 8 1
check na.log "replay    newest seq 00002000 \| 1 replay\(s\) rejected" 5
say 8 "resync"
check na.log "\[rx\] resync: replay window forgotten" 5
cat tg_old.txt >&8
check na.log "\[MAIL\] seq=00000c78 received .*: Replay window old" 10
check_n data_na/telegrams.txt "^ACK NR 00000C78 " 1 10      # accepted and acknowledged after resync
stop_node 8 na && pass "na exit status 0" || fail "na exit status"

# (e) sender side: the numbering never runs more than 4000 ahead of the oldest unacknowledged frame
rm -rf data_eu; : > eu.log
start_node 5 eu --paper --key-file secret.key
say 5 "mail First and never acknowledged"
check eu.log "\[spool\] mail seq=[0-9a-f]{8} p2 queued" 5
stop_node 5 eu && pass "eu exit status 0" || fail "eu exit status"
s0=$(cat data_eu/seq)
printf '%08x\n' $((0x$s0 + 3999)) > data_eu/seq
: > eu.log
start_node 5 eu --paper --key-file secret.key
say 5 "mail Exactly 4000 ahead"
say 5 "mail One too far"
check eu.log "\[spool\] mail seq=$(printf '%08x' $((0x$s0 + 3999))) p2 queued" 5
check eu.log "\[spool\] seq=$(printf '%08x' $((0x$s0 - 1))) is still not acknowledged and the numbering is 4001 ahead of it \(limit 4000" 5
stop_node 5 eu && pass "eu exit status 0" || fail "eu exit status"
[ "$(ls data_eu/spool | grep -c '\.frm$')" = 2 ] && pass "2 frames in data_eu/spool: the frame 4001 ahead was refused" \
    || fail "spool after the refusal: $(ls data_eu/spool)"
echo "== 11. serial port on a pseudo-terminal pair: binary 8N1 link, Morse text line, keyed line with emulated modem lines (Linux), --line-test"
rm -rf data_eu data_na; : > eu.log; : > na.log
SIM=
if ${CC:-cc} -std=c11 -O2 -o ptypair "$TESTS/ptypair.c" > build.log 2>&1 && [ -x ptypair ]; then
    pass "helper ptypair built"
else
    fail "helper ptypair does not build: $(head -n 3 build.log)"
fi
if [ "$(uname -s)" = Linux ]; then
    if ${CC:-cc} -shared -fPIC -o modemsim.so "$TESTS/modemsim.c" -ldl > build.log 2>&1 && [ -f modemsim.so ]; then
        pass "helper modemsim.so built"; SIM="$W/modemsim.so"
    else
        fail "helper modemsim.so does not build: $(head -n 3 build.log)"
    fi
fi
if "$BIN" --line-test --keying rts > lt0.log 2>&1; then fail "--line-test without --serial accepted"
elif grep -q "needs --serial DEVICE and --keying" lt0.log; then pass "--line-test without --serial refused"
else fail "--line-test without --serial: $(head -n 2 lt0.log)"; fi
if [ -x ptypair ]; then
    ./ptypair "$W/ttyA" "$W/ttyB" > pp.log 2>&1 & PP=$!
    check pp.log "ready" 5
    # (a) binary 8N1 serial link (9600 baud)
    start_seu --serial "$W/ttyA" --baud 9600 --key-file secret.key --peer na
    start_sna --serial "$W/ttyB" --baud 9600 --key-file secret.key --peer eu
    sleep 1
    echo "mail Serial one" >&3
    check na.log "\[MAIL\] .*Serial one" 30
    check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 30
    echo "mail Serial two" >&4
    check eu.log "\[MAIL\] .*Serial two" 30
    check na.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 30
    head -c 3000 /dev/urandom > blob.bin
    echo "file blob.bin" >&3
    check na.log "\[file\] blob.bin received, SHA256 ok" 60
    same blob.bin data_na/files/blob.bin
    echo 1 >&3
    check eu.log "link      connected  \|  serial " 5
    stop_eu && pass "eu exit status 0" || fail "eu exit status"
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (b) Morse text over the serial port (120 WPM)
    rm -rf data_eu data_na; : > eu.log; : > na.log
    start_seu --serial "$W/ttyA" --morse 120 --key-file secret.key --peer na
    start_sna --serial "$W/ttyB" --morse 120 --key-file secret.key --peer eu
    sleep 1
    echo "mail Morse serial" >&3
    check na.log "\[MAIL\] .*Morse serial" 60
    check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 60
    stop_eu && pass "eu exit status 0" || fail "eu exit status"
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (c) --line-test on a port without modem lines: it ends with a verdict, whatever the system answers
    "$BIN" --line-test --serial "$W/ttyA" --keying rts --morse 40 > lt1.log 2>&1
    grep -q "^verdict: " lt1.log && pass "--line-test on a pseudo-terminal ends with a verdict (it never waits)" \
        || fail "--line-test on a pseudo-terminal: no verdict: $(tail -n 2 lt1.log)"
    if [ -n "$SIM" ]; then
        # (d) keyed line: RTS/DTR keying sensed on CTS/DSR/DCD through the emulated null-modem cable;
        #     RTS/CTS at 25 WPM both ways, the two other pairs of lines at 60 WPM one way
        for cfg in "rts cts 25" "dtr dsr 60" "dtr dcd 60"; do
            set -- $cfg
            echo "   keyed serial line, --keying $1 --sense $2 ($3 WPM, emulated modem lines)"
            rm -rf data_eu data_na; : > eu.log; : > na.log; rm -f modem.state
            export MODEMSIM_FILE="$W/modem.state"
            MODEMSIM_SIDE=a LD_PRELOAD="$SIM" start_seu --serial "$W/ttyA" --morse "$3" --keying "$1" --sense "$2" --key-file secret.key --peer na
            MODEMSIM_SIDE=b LD_PRELOAD="$SIM" start_sna --serial "$W/ttyB" --morse "$3" --keying "$1" --sense "$2" --key-file secret.key --peer eu
            sleep 1
            echo "mail Keyed serial" >&3
            check na.log "\[MAIL\] .*Keyed serial" 120
            check eu.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 120
            if [ "$3" = 25 ]; then
                echo "mail Keyed reply" >&4
                check eu.log "\[MAIL\] .*Keyed reply" 120
                check na.log "\[ack\] seq=[0-9a-f]{8} mail p2 acknowledged" 120
            fi
            stop_eu && pass "eu exit status 0" || fail "eu exit status"
            stop_na && pass "na exit status 0" || fail "na exit status"
            od -An -tx1 modem.state | grep -q "00 00" && pass "key released on both sides at exit" \
                || fail "key left down: $(od -An -tx1 modem.state)"
        done
        # (e) --line-test: loopback plug (the port senses its own key), then a crossed cable with nobody at the other end
        rm -f modem.state
        MODEMSIM_SIDE=a MODEMSIM_LOOP=1 LD_PRELOAD="$SIM" "$BIN" --line-test --serial "$W/ttyA" --keying rts --morse 40 --expect-loop > lt2.log 2>&1
        rc=$?
        [ "$rc" = 0 ] && grep -q "^loop: CTS followed the key on every edge (40 of 40)" lt2.log &&
            grep -q "^verdict: port and modem lines work" lt2.log && grep -q "^timing: 40 edges, lateness mean" lt2.log \
            && pass "--line-test --expect-loop with a loopback plug RTS-CTS: exit 0, $(grep '^verdict: ' lt2.log | cut -c 10-76)" \
            || fail "--line-test with a loopback plug: exit $rc, $(tail -n 3 lt2.log)"
        MODEMSIM_SIDE=a MODEMSIM_LOOP=1 LD_PRELOAD="$SIM" "$BIN" --line-test --serial "$W/ttyA" --keying dtr --sense dsr --expect-loop > lt3.log 2>&1
        rc=$?
        [ "$rc" = 0 ] && grep -q "^loop: DSR followed the key on every edge (40 of 40)" lt3.log \
            && pass "--line-test --expect-loop with a loopback plug DTR-DSR (20 WPM): exit 0" \
            || fail "--line-test DTR-DSR: exit $rc, $(tail -n 3 lt3.log)"
        rm -f modem.state
        MODEMSIM_SIDE=a LD_PRELOAD="$SIM" "$BIN" --line-test --serial "$W/ttyA" --keying rts --morse 40 --expect-loop > lt4.log 2>&1
        rc=$?
        [ "$rc" != 0 ] && grep -q "^loop: CTS never followed the key" lt4.log && grep -q "^verdict: FAILED, --expect-loop" lt4.log \
            && pass "--line-test --expect-loop on a crossed cable, nobody at the other end: exit $rc" \
            || fail "--line-test --expect-loop without a loop: exit $rc, $(tail -n 3 lt4.log)"
        MODEMSIM_SIDE=a LD_PRELOAD="$SIM" "$BIN" --line-test --serial "$W/ttyA" --keying rts --morse 40 > lt5.log 2>&1
        rc=$?
        [ "$rc" = 0 ] && grep -q "^modem lines: the ioctls work" lt5.log && grep -q "^verdict: port and modem lines work" lt5.log \
            && pass "--line-test without --expect-loop: the port works, exit 0" || fail "--line-test: exit $rc, $(tail -n 3 lt5.log)"
        case "$(od -An -tx1 modem.state | tr -d ' \n')" in
            00|0000) pass "key released after --line-test" ;;
            *) fail "key left down after --line-test: $(od -An -tx1 modem.state)" ;;
        esac
    else
        echo "     keyed serial line and --line-test with modem lines: SKIPPED (the emulation needs Linux and LD_PRELOAD)"
    fi
    kill "$PP" 2>/dev/null; wait "$PP" 2>/dev/null; PP=
fi

echo "== 12. TRANSAT-VAULT: sealed keys, vault stations, read and export, relay office with sealed hand-offs"
rm -rf data_eu data_na data_r1 data_r2 data_r3 data_r4; : > eu.log; : > na.log; : > r1.log; : > r2.log
printf 'correct horse battery staple\n' > pass.txt
printf 'the passphrase of na\r\n' > pass2.txt
printf 'one passphrase for the office' > office.txt
printf 'short\n' > short.txt
chmod 600 pass.txt pass2.txt office.txt short.txt
# (a) sealed key files
"$BIN" --gen-key vault.key --seal --pass-file pass.txt > gk.log 2>&1
[ "$(size vault.key)" = 100 ] && [ "$(head -c 4 vault.key)" = TBK1 ] && grep -q "key check [A-Z0-9]\{5\}" gk.log \
    && pass "--gen-key --seal wrote a 100-byte sealed key" || fail "--gen-key --seal: $(cat gk.log)"
if "$BIN" --gen-key vault.key --seal --pass-file pass.txt > /dev/null 2>&1; then fail "--gen-key --seal overwrote a key"
else pass "--gen-key --seal refuses to overwrite"; fi
refusal "--seal with a 5-byte passphrase refused" "8 to 255 are required" gk1.log --gen-key x.key --seal --pass-file short.txt
refusal "--seal without --pass-file and without a terminal: refused, no wait" "use --pass-file" gk2.log --gen-key x.key --seal
[ ! -e x.key ] && pass "no key file left by a refused --seal" || fail "x.key exists"
"$BIN" --key-unseal vault.key clear.key --pass-file pass.txt > /dev/null 2>&1
[ "$(size clear.key)" = 32 ] && pass "--key-unseal wrote the 32-byte key" || fail "--key-unseal"
refusal "--key-unseal with a wrong passphrase refused" "wrong passphrase" ku.log --key-unseal vault.key clear2.key --pass-file pass2.txt
[ ! -e clear2.key ] && pass "nothing written with a wrong passphrase" || fail "clear2.key exists"
"$BIN" --key-seal clear.key vault2.key --pass-file pass.txt > /dev/null 2>&1
"$BIN" --key-unseal vault2.key clear3.key --pass-file pass.txt > /dev/null 2>&1
same clear.key clear3.key
cmp -s vault.key vault2.key && fail "two sealed files of one key are identical (salt, nonce)" \
    || pass "two sealed files of one key differ (random salt and nonce)"
refusal "--key-seal of a sealed key refused" "already a sealed key" ks.log --key-seal vault.key x.key --pass-file pass.txt
"$BIN" --key-print clear.key > ckey.txt
"$BIN" --key-print vault.key --pass-file pass.txt > vkey.txt
same ckey.txt vkey.txt
refusal "--key-print of a sealed key with a wrong passphrase refused" "wrong passphrase" kp.log --key-print vault.key --pass-file pass2.txt
"$BIN" --key-import vault3.key --seal --pass-file pass.txt < vkey.txt > /dev/null 2>&1
"$BIN" --key-unseal vault3.key clear4.key --pass-file pass.txt > /dev/null 2>&1
[ "$(size vault3.key)" = 100 ] && pass "--key-import --seal wrote a sealed key" || fail "--key-import --seal"
same clear.key clear4.key
"$BIN" --key-file vault.key --pass-file pass.txt --tg-encode mail 2a 01020304 "Sealed tools" > vtg.txt
"$BIN" --key-file clear.key --tg-decode < vtg.txt | grep -q "text=Sealed tools$" && pass "--tg-encode with a sealed key" \
    || fail "--tg-encode with a sealed key"

# (b) two vault stations, each with its own passphrase: mail, alert, chat, file, image
"$BIN" --key-seal clear.key na.key --pass-file pass2.txt > /dev/null 2>&1
awk 'BEGIN { print "P2"; print "48 32"; print "255";
             for (y = 0; y < 32; y++) for (x = 0; x < 48; x++) print (x * 5 + y * 3) % 256 }' > vpic.pgm
"$BIN" --vision-encode vpic.pgm vref.pgm > /dev/null 2>&1
start_eu --baud 115200 --key-file vault.key --pass-file pass.txt --peer na
sleep 0.5
start_na --baud 115200 --key-file na.key --pass-file pass2.txt --peer eu
check na.log "connected to" 20
check eu.log "\[vault\] data_eu is now a vault: logs, received files, images and relay hand-offs are encrypted" 5
[ "$(size data_eu/vault.id)" = 56 ] && [ "$(head -c 4 data_eu/vault.id)" = TBS1 ] && pass "data_eu/vault.id: 56 bytes" \
    || fail "data_eu/vault.id"
echo "mail Vault mail AlphaBravo" >&3
echo "mail Vault mail GolfHotel" >&3
echo "alert Vault alert CharlieDelta" >&3
echo "chat Vault chat EchoFoxtrot" >&4
echo "file guide.txt" >&3
check na.log "\[MAIL\] .*Vault mail AlphaBravo" 15
check na.log "\[MAIL\] .*Vault mail GolfHotel" 15
check na.log "!!! ALERT !!! .*Vault alert CharlieDelta" 15
check eu.log "\[CHAT\] .*Vault chat EchoFoxtrot" 15
check na.log "guide.txt received, SHA256 ok -> data_na/files/guide.txt.tbv" 60
check eu.log "outgoing transfer complete" 30
echo "9 image vpic.pgm" >&3
check na.log "\[vision\] image saved: data_na/vision/vpic.pgm.tbv" 120
if grep -r -q -e AlphaBravo -e GolfHotel -e CharlieDelta -e EchoFoxtrot -e "TransatBBS guide" data_eu data_na; then
    fail "clear text found under data_eu or data_na: $(grep -r -l -e AlphaBravo -e GolfHotel -e CharlieDelta -e EchoFoxtrot -e 'TransatBBS guide' data_eu data_na | head -n 3)"
else
    pass "no clear text of the mails, the alert, the chat or the file under data_eu and data_na (grep -r)"
fi
[ "$(ls data_eu data_na | grep -c '\.log$')" = 0 ] && [ "$(head -c 4 data_na/inbox.log.tbv)" = TBV1 ] &&
    [ "$(head -c 4 data_eu/sent.log.tbv)" = TBV1 ] && pass "logs are record files (NAME.log.tbv), no text log" \
    || fail "log files: $(ls data_eu data_na)"
[ ! -e data_na/files/guide.txt ] && [ "$(head -c 4 data_na/files/guide.txt.tbv)" = TBF1 ] &&
    [ "$(size data_na/files/guide.txt.tbv)" = $(($(size guide.txt) + 48)) ] && pass "received file is a sealed file: size + 48 bytes" \
    || fail "sealed file: $(ls -l data_na/files)"
echo "read" >&4
check na.log "\[read\] inbox: 2 of 2 entries \(data_na/inbox.log.tbv\)" 5
check na.log "^  [0-9-]{10} [0-9:]{8} seq=[0-9a-f]{8} sent=[0-9-]{10} [0-9:]{8} Vault mail AlphaBravo$" 5
echo "l alerts 5" >&4
check na.log "^  [0-9-]{10} [0-9:]{8} seq=[0-9a-f]{8} sent=.* Vault alert CharlieDelta$" 5
echo "read inbox 1" >&4
check na.log "\[read\] inbox: last 1 of 2 entries" 5
echo "read sent" >&3
check eu.log "^  [0-9-]{10} [0-9:]{8} mail seq=[0-9a-f]{8} Vault mail AlphaBravo$" 5
check eu.log "^  [0-9-]{10} [0-9:]{8} file guide.txt [0-9]+ B sha256=[0-9a-f]{64}$" 5
echo "read files" >&4
check na.log "^  [0-9-]{10} [0-9:]{8} data_na/files/guide.txt.tbv [0-9]+ B sha256=[0-9a-f]{64}$" 5
echo "read outbox" >&4
check na.log "\[read\] unknown log or count" 5
echo "export guide.txt out_console.txt" >&4
check na.log "\[export\] data_na/files/guide.txt.tbv: [0-9]+ B written in clear to out_console.txt" 5
same guide.txt out_console.txt
echo "x guide.txt out_console.txt" >&4
check na.log "\[export\] out_console.txt: .*never overwritten" 5
echo "export vpic.pgm out_pic.pgm" >&4
check na.log "\[export\] data_na/vision/vpic.pgm.tbv: 3085 B written in clear to out_pic.pgm" 5
same vref.pgm out_pic.pgm
echo "export nothing.txt out_none.txt" >&4
check na.log "\[export\] nothing.txt: no such received file" 5
echo 1 >&4
check na.log "vault     open: logs, files, images, hand-offs encrypted \| PBKDF2 200000" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"

# (c) offline tools, wrong passphrase, clear key in a vault, cut sealed file, cut record file
"$BIN" --node na --key-file na.key --pass-file pass2.txt --vault-read inbox > vr.txt 2> vr.err
[ "$(grep -c . vr.txt)" = 2 ] && grep -q "sent=.* Vault mail AlphaBravo$" vr.txt && grep -q "Vault mail GolfHotel$" vr.txt \
    && pass "--vault-read inbox: 2 entries" || fail "--vault-read inbox: $(cat vr.txt vr.err)"
"$BIN" --node na --key-file na.key --pass-file pass2.txt --vault-read inbox 1 > vr.txt 2> vr.err
[ "$(grep -c . vr.txt)" = 1 ] && grep -q "Vault mail GolfHotel$" vr.txt && pass "--vault-read inbox 1: the last entry" \
    || fail "--vault-read inbox 1: $(cat vr.txt vr.err)"
"$BIN" --node na --key-file na.key --pass-file pass2.txt --vault-export guide.txt out_tool.txt > /dev/null 2>&1
same guide.txt out_tool.txt
"$BIN" --node na --key-file na.key --pass-file pass2.txt --vault-export vision/vpic.pgm out_pic2.pgm > /dev/null 2>&1
same vref.pgm out_pic2.pgm
refusal "--vault-read with a wrong passphrase refused" "wrong passphrase" vr1.log \
    --node na --key-file na.key --pass-file pass.txt --vault-read inbox
refusal "restart with a wrong passphrase refused (key file)" "key na.key: wrong passphrase" vs1.log \
    --node na --paper --key-file na.key --pass-file pass.txt
"$BIN" --key-seal clear.key na_other.key --pass-file pass.txt > /dev/null 2>&1
refusal "restart with a key sealed under another passphrase refused (vault.id)" "vault data_na: wrong passphrase" vs2.log \
    --node na --paper --key-file na_other.key --pass-file pass.txt
refusal "clear key refused in a vault directory" "data_na is a vault .*key file is in clear" vs3.log \
    --node na --paper --key-file clear.key
refusal "--vault-read with a clear key refused in a vault directory" "data_na is a vault" vr2.log \
    --node na --key-file clear.key --vault-read inbox
cp data_na/files/guide.txt.tbv keep.tbv
head -c 3000 keep.tbv > data_na/files/guide.txt.tbv
refusal "--vault-export of a cut sealed file refused" "authentication failed" vx1.log \
    --node na --key-file na.key --pass-file pass2.txt --vault-export guide.txt out_cut.txt
[ ! -e out_cut.txt ] && pass "nothing exported from a cut sealed file" || fail "out_cut.txt exists"
cp keep.tbv data_na/files/guide.txt.tbv
cp data_na/inbox.log.tbv keep.tbv
head -c $(($(size keep.tbv) - 7)) keep.tbv > data_na/inbox.log.tbv
"$BIN" --node na --key-file na.key --pass-file pass2.txt --vault-read inbox > vr.txt 2> vr.err
rc=$?
[ "$rc" = 1 ] && [ "$(grep -c . vr.txt)" = 1 ] && grep -q "Vault mail AlphaBravo$" vr.txt &&
    grep -q "truncated record after entry 1" vr.err && pass "cut record file: the valid entry is shown, the cut is reported" \
    || fail "cut record file: exit $rc, $(cat vr.txt vr.err)"
: > eu.log; : > na.log
start_eu --baud 115200 --key-file vault.key --pass-file pass.txt --peer na
sleep 0.5
start_na --baud 115200 --key-file na.key --pass-file pass2.txt --peer eu
check na.log "connected to" 20
check eu.log "\[vault\] data_eu open: logs" 5
check na.log "\[vault\] data_na/inbox.log.tbv: 1 valid record\(s\), then a truncated record: .* moved to data_na/inbox.log.tbv.bad" 5
echo "mail Vault mail IndiaJuliett" >&3
check na.log "\[MAIL\] .*Vault mail IndiaJuliett" 15
echo "read inbox" >&4
check na.log "\[read\] inbox: 2 of 2 entries" 5
check na.log "^  .* Vault mail IndiaJuliett$" 5
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"

# (d) relay office eu <-> r1 | r2 <-> na: every station is a vault, r1 and r2 share the office passphrase
rm -rf data_eu data_na data_r1 data_r2; : > eu.log; : > na.log; : > r1.log; : > r2.log
"$BIN" --gen-key veast.key > /dev/null; "$BIN" --gen-key vwest.key > /dev/null
"$BIN" --key-seal veast.key east_eu.key --pass-file pass.txt > /dev/null 2>&1
"$BIN" --key-seal veast.key east_r1.key --pass-file office.txt > /dev/null 2>&1
"$BIN" --key-seal vwest.key west_r2.key --pass-file office.txt > /dev/null 2>&1
"$BIN" --key-seal vwest.key west_na.key --pass-file pass2.txt > /dev/null 2>&1
"$BIN" --key-seal veast.key east_bad.key --pass-file pass2.txt > /dev/null 2>&1
P1=$((PORT + 3)); P2=$((PORT + 4))
start_vr2() { start_node 7 r2 --peer na --server "$P2" --baud 115200 --key-file west_r2.key --pass-file office.txt --forward data_r1; }
start_node 5 eu --peer r1 --server "$P1" --baud 115200 --key-file east_eu.key --pass-file pass.txt
start_vr2
start_node 6 r1 --peer eu --client "127.0.0.1:$P1" --baud 115200 --key-file east_r1.key --pass-file office.txt --forward data_r2
start_node 8 na --peer r2 --client "127.0.0.1:$P2" --baud 115200 --key-file west_na.key --pass-file pass2.txt
check r1.log "connected to" 20
check na.log "connected to" 20
check r1.log "\[relay\] forward \(default route\) -> data_r2/outbox, sealed with the keys of its vault" 5
check r2.log "\[relay\] forward \(default route\) -> data_r1/outbox, sealed with the keys of its vault" 5
say 5 "mail @na Sealed office mail KiloLima"
check r1.log "\[relay\] seq=[0-9a-f]{8} mail from eu to na: handed to data_r2/outbox, ttl 6" 15
check r2.log "\[relay\] mail from eu to na taken from the outbox \(written by r1\): queued seq=[0-9a-f]{8}, ttl 6" 15
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu sent .*: Sealed office mail KiloLima" 15
say 8 "chat @eu Sealed office chat MikeNovember"
check eu.log "\[CHAT\] seq=[0-9a-f]{8} from na sent .*: Sealed office chat MikeNovember" 15
printf 'TBH1\000\001a clear entry' > data_r2/outbox/0000000000000001-zz-00000000.hof
check r2.log "\[relay\] entry 0000000000000001-zz-00000000.hof is invalid \(clear entry, this station is a vault\): set aside as .bad" 10
# custody: r2 is down, the sealed entry waits in its outbox
stop_node 7 r2 && pass "r2 exit status 0" || fail "r2 exit status"
a0=$(count eu.log 'mail p2 acknowledged')
say 5 "mail @na Sealed and held OscarPapa"
check_n eu.log "mail p2 acknowledged" $((a0 + 1)) 20
hof=$(ls data_r2/outbox | grep '^[0-9a-f]\{16\}-r1-[0-9a-f]\{8\}\.hof$')
[ "$(echo "$hof" | wc -l | tr -d ' ')" = 1 ] && [ "$(head -c 5 "data_r2/outbox/$hof" | od -An -tx1 | tr -d ' \n')" = 5442483101 ] \
    && pass "data_r2/outbox: one sealed hand-off entry (TBH1 01)" || fail "sealed hand-off entry: '$hof'"
if grep -r -q -e KiloLima -e MikeNovember -e OscarPapa data_eu data_r1 data_r2 data_na; then
    fail "clear text found under a data directory of the office"
else
    pass "no clear text under data_eu, data_r1, data_r2, data_na (grep -r)"
fi
refusal "office process with another passphrase refused at start (--forward)" \
    "--forward data_r2: wrong passphrase: .*one relay office share one passphrase" vo1.log \
    --node r3 --paper --key-file east_bad.key --pass-file pass2.txt --forward data_r2
refusal "clear station refuses to forward into a vault" "a clear station does not forward into a vault" vo2.log \
    --node r4 --paper --key-file veast.key --forward data_r2
start_vr2
check na.log "\[MAIL\] seq=[0-9a-f]{8} from eu sent .*: Sealed and held OscarPapa" 30
say 8 "read inbox"
check na.log "^  .* from=eu to=na sent=.* Sealed and held OscarPapa$" 5
i=0; while [ "$(ls data_eu/spool data_r1/spool data_r2/spool data_na/spool | grep -c '\.frm$')" != 0 ] && [ $i -lt 20 ]
do sleep 1; i=$((i + 1)); done
say 7 1
check r2.log "vault     open: logs, files, images, hand-offs encrypted" 5
[ -f data_r2/outbox/0000000000000001-zz-00000000.bad ] && pass "clear entry kept as .bad" || fail ".bad entry"
stop_node 5 eu && pass "eu exit status 0" || fail "eu exit status"
stop_node 6 r1 && pass "r1 exit status 0" || fail "r1 exit status"
stop_node 7 r2 && pass "r2 exit status 0" || fail "r2 exit status"
stop_node 8 na && pass "na exit status 0" || fail "na exit status"
[ "$(ls data_r1/outbox data_r2/outbox | grep -c '\.hof$')" = 0 ] && pass "both outboxes of the office are empty" \
    || fail "entries left in an outbox"

echo "== 13. TRANSAT-WEB light pages: publish, get, show, push, 8 parts on a noisy line, routed, relay office, Morse line, vault"
rm -rf data_eu data_na data_r1 data_r2; : > eu.log; : > na.log; : > r1.log; : > r2.log
printf '# Station NA\nOpen 06:00-22:00 UTC, 20 WPM on the west line.\n* Water: 2 days\n* Fuel: 40 L\n=> weather Weather report\n=> @eu/index Station EU\n```\nQRV 3550 kHz\n```\n' > home.gmi
yes 'A line of a long light page, plain text 0123456789.' | head -c 4096 > big.gmi
printf '# Notice\nLine 7 is cut. Use route B.\n' > notice.gmi
# (a) direct link with line noise
start_eu --peer na --baud 115200 --noise 15 --key-file secret.key
sleep 0.5
start_na --peer eu --baud 115200 --noise 15 --key-file secret.key
check na.log "connected to" 15
echo "page publish index home.gmi" >&4
echo "page publish big big.gmi" >&4
echo "page publish notice notice.gmi" >&4
echo "page publish Bad home.gmi" >&4
check na.log "\[page\] index published: 160 B, 1 part" 10
check na.log "\[page\] big published: 4096 B, 8 part" 10
check na.log "\[page\] invalid page name" 10
echo "page get" >&3
check eu.log "\[page\] na/index received: 160 B, 1 part\(s\), CRC ok" 30
same home.gmi data_eu/web/na/index.gmi
echo "page show na/index" >&3
check eu.log "^  Weather report -> weather" 10
echo "page get weather" >&3
check eu.log "\[page\] na/weather: no such page" 30
echo "page get big" >&3
check eu.log "\[page\] na/big received: 4096 B, 8 part\(s\), CRC ok" 120
same big.gmi data_eu/web/na/big.gmi
echo "page get @na notice" >&3
check eu.log "\[page\] na/notice received" 30
same notice.gmi data_eu/web/na/notice.gmi
echo "page get @* index" >&3
check eu.log "@\* is refused" 10
echo "page publish hello notice.gmi" >&3
echo "page send hello" >&3
check_n na.log "\[page\] eu/hello received" 1 30
echo "page send @* hello" >&3
check_n na.log "\[page\] eu/hello received" 2 30
same notice.gmi data_na/web/eu/hello.gmi
echo "page" >&3
check eu.log "received, in data_eu/web: 3 page\(s\)" 10
echo "page remove na/notice" >&3
check eu.log "\[page\] na/notice removed" 10
[ ! -e data_eu/web/na/notice.gmi ] && pass "removed page is gone" || fail "data_eu/web/na/notice.gmi still there"
spools_empty data_eu/spool data_na/spool
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"
# (b) Morse line
rm -rf data_eu/web; : > eu.log; : > na.log
start_eu --peer na --morse 200 --key-file secret.key
sleep 0.5
start_na --peer eu --morse 200 --key-file secret.key
check na.log "connected to" 15
echo "page get notice" >&3
check eu.log "\[page\] na/notice received: [0-9]+ B, 1 part" 120
same notice.gmi data_eu/web/na/notice.gmi
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"
# (c) vault station: the received page is sealed
rm -rf data_eu; : > eu.log; : > na.log
printf 'a passphrase for the pages\n' > p13.txt; chmod 600 p13.txt
rm -f sealed13.key; "$BIN" --key-seal secret.key sealed13.key --pass-file p13.txt > /dev/null 2>&1
start_eu --peer na --baud 115200 --key-file sealed13.key --pass-file p13.txt
sleep 0.5
start_na --peer eu --baud 115200 --key-file secret.key
check na.log "connected to" 15
echo "resync" >&4                       # eu starts again from an empty directory: its numbering restarts
sleep 1
echo "page get notice" >&3
check eu.log "\[page\] na/notice received" 30
if ls data_eu/web/na | grep -q '^notice\.gmi\.tbv$' && ! grep -rq "Use route B" data_eu; then pass "received page sealed, no plaintext under data_eu"
else fail "page not sealed: $(ls data_eu/web/na)"; fi
echo "page show na/notice" >&3
check eu.log "Line 7 is cut. Use route B." 10
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"
# (d) through the relay office: routed request, routed answer
rm -rf data_eu data_na data_r1 data_r2; : > eu.log; : > na.log; : > r1.log; : > r2.log
[ -f east.key ] || "$BIN" --gen-key east.key > /dev/null
[ -f west.key ] || "$BIN" --gen-key west.key > /dev/null
P1=$((PORT + 1)); P2=$((PORT + 2))
start_node 5 eu --peer r1 --server "$P1" --baud 115200 --key-file east.key
start_node 7 r2 --peer na --server "$P2" --baud 115200 --key-file west.key --forward data_r1
sleep 0.5
start_node 6 r1 --peer eu --client "127.0.0.1:$P1" --baud 115200 --key-file east.key --forward data_r2
start_node 8 na --peer r2 --client "127.0.0.1:$P2" --baud 115200 --key-file west.key
check r1.log "connected to" 15
check na.log "connected to" 15
say 8 "page publish index home.gmi"
check na.log "\[page\] index published" 10
say 5 "page get @na index"
check na.log "\[page\] index asked by eu" 30
check eu.log "\[page\] na/index received: 160 B" 30
same home.gmi data_eu/web/na/index.gmi
stop_node 5 eu && pass "eu exit status 0" || fail "eu exit status"
stop_node 6 r1 && pass "r1 exit status 0" || fail "r1 exit status"
stop_node 7 r2 && pass "r2 exit status 0" || fail "r2 exit status"
stop_node 8 na && pass "na exit status 0" || fail "na exit status"

echo "== 14. TRANSAT-WEB local gateway (--web): station page, headers, Host check, token, forms, pages as HTML"
rm -rf data_eu data_na; : > eu.log; : > na.log
WP=$((PORT + 3))
start_eu --peer na --baud 115200 --key-file secret.key --web "$WP"
sleep 0.5
start_na --peer eu --baud 115200 --key-file secret.key
check eu.log "\[web\] station page on http://127.0.0.1:$WP/" 10
check na.log "connected to" 15
echo "page publish index home.gmi" >&3
echo 'mail <b>x</b>& from na' >&4
check eu.log "\[MAIL\] .*from na" 20
http_get h1.txt "$WP" /
status_is h1.txt 200 "GET /"
if grep -qi "^Content-Security-Policy: default-src 'none'" h1.txt && grep -qi "^X-Content-Type-Options: nosniff" h1.txt &&
   grep -qi "^Cache-Control: no-store" h1.txt; then pass "security headers on the station page"
else fail "security headers: $(head -n 12 h1.txt | tr -d '\r' | tr '\n' '|')"; fi
if grep -qi "<script" h1.txt; then fail "the station page holds a script element"; else pass "no script element in the station page"; fi
if grep -q "&lt;b&gt;x&lt;/b&gt;&amp; from na" h1.txt && ! grep -q "<b>x</b>" h1.txt; then pass "received text is HTML-escaped"
else fail "received text not escaped"; fi
echo "     station page: $(size h1.txt) bytes (headers, one message, one page)"
TOKEN=$(sed -n 's/.*name=k value=\([0-9a-f]\{32\}\).*/\1/p' h1.txt | head -n 1)
[ "${#TOKEN}" = 32 ] && pass "session token in the forms" || fail "no session token in the station page"
http h2.txt "$WP" 'GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n'
status_is h2.txt 403 "foreign Host header refused"
http_post h3.txt "$WP" /send "t=mail&to=&m=no+token"
status_is h3.txt 403 "POST without the session token refused"
http_post h4.txt "$WP" /send "t=mail&to=&m=Hello+from+the+browser&k=$TOKEN"
status_is h4.txt 303 "POST /send with the token"
check na.log "\[MAIL\] .*Hello from the browser" 20
http_post away.txt "$WP" /send "t=.away&to=na&m=On+break&k=$TOKEN"
status_is away.txt 303 "gateway party-line away"
check na.log "\[ALIVE\] .*from eu .*: AWAY On break" 10
http_post back.txt "$WP" /send "t=.back&m=&k=$TOKEN"
status_is back.txt 303 "gateway party-line back without text"
check na.log "\[ALIVE\] .*: BACK" 10
http_post action.txt "$WP" /send "t=.me&m=&k=$TOKEN"
status_is action.txt 400 "gateway refuses an empty action"
echo ".away <watch>" >&4
check eu.log "\[ALIVE\] .*: AWAY <watch>" 10
http_get party.txt "$WP" /
check party.txt "na \| last alive .*: AWAY &lt;watch&gt;" 2
http_get h5.txt "$WP" /page/-/index
status_is h5.txt 200 "GET /page/-/index"
grep -q "Station NA" h5.txt && grep -q "<li>" h5.txt && pass "published page rendered as HTML" || fail "page not rendered"
http_get h6.txt "$WP" /nothing
status_is h6.txt 404 "unknown path"
http h7.txt "$WP" 'DELETE / HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n' "$WP"
status_is h7.txt 405 "other method"
http h8.txt "$WP" 'GET /%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n' "$(head -c 9000 /dev/zero | tr '\0' a)" "$WP"
if head -n 1 h8.txt | grep -Eq "^HTTP/1\.1 (413|414|431) "; then pass "oversized request refused"; else fail "oversized request: $(head -n 1 h8.txt)"; fi
(exec 9<> "/dev/tcp/127.0.0.1/$WP" && printf 'GET / HT' >&9; exec 9>&-) 2> /dev/null
http_get h9.txt "$WP" /
status_is h9.txt 200 "the gateway still answers after a cut request"
echo "mail still alive" >&4
check eu.log "\[MAIL\] .*still alive" 20
stop_eu && pass "eu exit status 0" || fail "eu exit status"
stop_na && pass "na exit status 0" || fail "na exit status"

echo "== 15. TRANSAT-SCRIPT: example scripts, syntax error, endless loop, error, reload, on_command"
if "$BIN" --help 2>&1 | grep -q "script engine: Lua"; then
    SC=$(cd "$TESTS/.." && pwd)/scripts
    rm -rf data_eu data_na; : > eu.log; : > na.log
    start_eu --peer na --baud 115200 --key-file secret.key
    sleep 0.5
    # (a) autoreply.lua
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/autoreply.lua"
    check na.log "\[script\] .*autoreply.lua loaded" 15
    echo "mail Anybody there" >&3
    check eu.log "\[MAIL\] .*Station unattended until 06:00 UTC" 20
    echo "mail Second mail" >&3
    check na.log "\[MAIL\] .*Second mail" 20
    sleep 2
    [ "$(count eu.log 'Station unattended')" = 1 ] && pass "one answer per sender and per hour" || fail "autoreply answered $(count eu.log 'Station unattended') time(s)"
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (b) beacon.lua: a note every 2 s (settings file), and the status page made on demand
    mkdir -p data_na/script; printf '2\nQRV test\n' > data_na/script/beacon.txt
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/beacon.lua"
    check_n eu.log "\[ALIVE\] .*na QRV test" 2 40
    echo "page get status" >&3
    check eu.log "\[page\] na/status received" 20
    grep -q "^# Station na" data_eu/web/na/status.gmi && grep -q "Notes sent" data_eu/web/na/status.gmi \
        && pass "status page written by the script" || fail "status page: $(head -n 3 data_eu/web/na/status.gmi)"
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (c) board.lua
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/board.lua"
    check na.log "\[script\] .*board.lua loaded" 15
    echo "chat !post First post" >&3
    check eu.log "\[CHAT\] .*board: post 1 stored" 20
    echo "chat !list" >&3
    check eu.log "\[CHAT\] .*board: 1 eu .*First post" 20
    echo "page get board" >&3
    check eu.log "\[page\] na/board received" 20
    grep -q "First post" data_eu/web/na/board.gmi && pass "the board is readable as a page" || fail "board page"
    echo "board" >&4
    check na.log "\[script\] board: .*First post" 10
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (d) station.lua: published notice and an on-demand card, both over the line
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/station.lua"
    echo ".setmotd West line open" >&4
    check na.log "\[script\] station: motd published" 10
    echo ".motd @na" >&3
    echo ".botinfo @na" >&3
    check eu.log "\[page\] na/motd received" 20
    check eu.log "\[page\] na/botinfo received" 20
    check data_eu/web/na/motd.gmi "West line open" 5
    check data_eu/web/na/botinfo.gmi "TransatBBS .*115200 baud" 5
    spools_empty data_eu/spool data_na/spool
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (e) handover.lua: local notes survive a script reload
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/handover.lua"
    echo ".handover Bring spare wire" >&4
    check na.log "\[script\] handover: note saved" 10
    echo "script reload" >&4
    echo ".handover" >&4
    check na.log "\[script\] handover: .*UTC .*Bring spare wire" 10
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (f) remind.lua: an invalid replacement leaves the pending reminder intact
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/remind.lua"
    echo ".remind 1 Check generator" >&4
    echo ".remind 0 invalid" >&4
    check na.log "usage: \.remind SECONDS" 5
    check na.log "REMINDER: Check generator" 10
    echo ".remind" >&4
    check na.log "remind: nothing scheduled" 5
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (g) poll.lua: a replacement vote, a closed poll and a results page
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script "$SC/poll.lua"
    echo ".poll open Move the meeting?" >&4
    check na.log "poll: open .*Move the meeting" 10
    echo "chat !vote yes" >&3
    check na.log "poll: open \| yes 1 \| no 0" 20
    echo "chat @na !vote no" >&3
    check na.log "poll: open \| yes 0 \| no 1" 20
    echo ".poll close" >&4
    check na.log "poll: closed" 10
    echo "chat !vote yes" >&3
    check_n na.log "\[CHAT\] .*: !vote yes" 2 15
    echo "page get poll" >&3
    check eu.log "\[page\] na/poll received" 20
    check data_eu/web/na/poll.gmi "closed \| yes 0 \| no 1" 5
    spools_empty data_eu/spool data_na/spool
    stop_na && pass "na exit status 0" || fail "na exit status"
    # (h) a script with a syntax error, corrected and reloaded; endless loop; error; the station goes on
    printf 'function on_message(m\n' > own.lua
    : > na.log
    start_na --peer eu --baud 115200 --key-file secret.key --script own.lua
    check na.log "\[script\] .*own.lua is not loaded" 15
    echo "mail still running" >&3
    check na.log "\[MAIL\] .*still running" 20
    printf 'function on_command(line)\n  if line == "ping" then bbs.print("pong") return true end\nend\nfunction on_message(m)\n  if m.text == "loop" then while true do end end\n  if m.text == "boom" then error("deliberate") end\nend\n' > own.lua
    echo "script reload" >&4
    check na.log "\[script\] .*own.lua loaded" 15
    echo "ping" >&4
    check na.log "\[script\] pong" 10
    echo "mail loop" >&3
    check na.log "\[script\] error in on_message: .*instruction limit reached" 60
    echo "mail boom" >&3
    check na.log "\[script\] error in on_message: .*own.lua:6: deliberate" 20
    echo "mail after the errors" >&3
    check na.log "\[MAIL\] .*after the errors" 20
    echo "script" >&4
    check na.log "\[script\] .*own.lua: loaded \| events: on_message, on_command|\[script\] .*own.lua: loaded \| events: .*on_command" 10
    spools_empty data_eu/spool data_na/spool
    stop_eu && pass "eu exit status 0" || fail "eu exit status"
    stop_na && pass "na exit status 0" || fail "na exit status"
else
    echo "     scripts: SKIPPED (this binary was built without the script engine)"
    refusal "--script without the engine: refused with an explanation" "built without the script engine" ns.log \
        --node eu --server "$PORT" --key-file secret.key --script x.lua
fi

echo "== 16. G7 hub network (TRANSAT-NET 4.5): 7 hubs, 6 lines, 12 processes with --dir, hand-offs, broadcasts, UTF-8, .time g7"
# The tree us-uk, us-ca, us-jp, uk-fr, fr-de, fr-it: one process per line end, named after its hub (--node),
# data directory data_HUB-PEER (--dir), the siblings of a hub joined by --forward
start_proc() {   # FD PROC HUB OPTIONS...: console FIFO PROC.in kept open on fd FD, log PROC.log
    local fd=$1 proc=$2 hub=$3
    shift 3
    rm -f "$proc.in"; mkfifo "$proc.in"
    "$BIN" --node "$hub" "$@" < "$proc.in" >> "$proc.log" 2>&1 &
    G7PIDS="$G7PIDS $!"
    eval "exec $fd> $proc.in"
}
for l in us-uk us-ca us-jp uk-fr fr-de fr-it; do "$BIN" --gen-key "$l.key" > /dev/null; done
G=$((PORT + 10)); B="--baud 115200"
start_proc 10 us_uk us --peer uk --dir data_us-uk --server "$G" $B --key-file us-uk.key --forward ca=data_us-ca --forward jp=data_us-jp
start_proc 11 us_ca us --peer ca --dir data_us-ca --server $((G + 1)) $B --key-file us-ca.key --forward jp=data_us-jp --forward data_us-uk
start_proc 12 us_jp us --peer jp --dir data_us-jp --server $((G + 2)) $B --key-file us-jp.key --forward ca=data_us-ca --forward data_us-uk
start_proc 14 uk_fr uk --peer fr --dir data_uk-fr --server $((G + 3)) $B --key-file uk-fr.key --forward data_uk-us
start_proc 16 fr_de fr --peer de --dir data_fr-de --server $((G + 4)) $B --key-file fr-de.key --forward it=data_fr-it --forward data_fr-uk
start_proc 17 fr_it fr --peer it --dir data_fr-it --server $((G + 5)) $B --key-file fr-it.key --forward de=data_fr-de --forward data_fr-uk
sleep 0.5
start_proc 13 uk_us uk --peer us --dir data_uk-us --client "127.0.0.1:$G" $B --key-file us-uk.key --forward fr,de,it=data_uk-fr
start_proc 15 fr_uk fr --peer uk --dir data_fr-uk --client "127.0.0.1:$((G + 3))" $B --key-file uk-fr.key --forward de=data_fr-de --forward it=data_fr-it
start_proc 18 ca ca --peer us --dir data_ca-us --client "127.0.0.1:$((G + 1))" $B --key-file us-ca.key
start_proc 19 jp jp --peer us --dir data_jp-us --client "127.0.0.1:$((G + 2))" $B --key-file us-jp.key
start_proc 20 de de --peer fr --dir data_de-fr --client "127.0.0.1:$((G + 4))" $B --key-file fr-de.key
start_proc 21 it it --peer fr --dir data_it-fr --client "127.0.0.1:$((G + 5))" $B --key-file fr-it.key
for p in uk_us fr_uk ca jp de it; do check $p.log "connected to" 20; done
check fr_de.log "\[relay\] forward it -> data_fr-it/outbox" 5
check fr_de.log "\[relay\] forward \(default route\) -> data_fr-uk/outbox" 5
[ -d data_fr-uk/spool ] && [ -d data_fr-de/spool ] && [ ! -e data_fr ] && pass "--dir: one data directory per line process" \
    || fail "--dir: $(ls -d data_* | tr '\n' ' ')"
# Tokyo -> Rome: four lines, hand-offs at us, uk and fr
say 19 "mail @it こんにちは、東京から Greetings from Tokyo"
check us_jp.log "\[relay\] seq=[0-9a-f]{8} mail from jp to it: handed to data_us-uk/outbox, ttl 6" 20
check uk_us.log "\[relay\] seq=[0-9a-f]{8} mail from jp to it: handed to data_uk-fr/outbox, ttl 5" 20
check fr_uk.log "\[relay\] seq=[0-9a-f]{8} mail from jp to it: handed to data_fr-it/outbox, ttl 4" 20
check it.log "\[MAIL\] seq=[0-9a-f]{8} from jp sent .*: こんにちは、東京から Greetings from Tokyo" 20
grep -q "from=jp to=it .*こんにちは" data_it-fr/inbox.log && pass "data_it-fr/inbox.log: from=jp to=it, UTF-8 kept" || fail "inbox.log of it"
# a message typed at a hub leaves through the line that leads there (route_plan)
say 16 "mail @jp Sent from the Berlin line"
check fr_de.log "\[relay\] mail for jp handed to data_fr-uk/outbox \(the line that leads there\), ttl 7" 10
check fr_uk.log "\[relay\] mail from fr to jp taken from the outbox \(written by fr\): queued seq=[0-9a-f]{8}, ttl 7" 10
check jp.log "\[MAIL\] seq=[0-9a-f]{8} from fr sent .*: Sent from the Berlin line" 30
grep -q "mail via=data_fr-uk to=jp Sent from the Berlin line" data_fr-de/sent.log && pass "data_fr-de/sent.log: mail via=data_fr-uk" \
    || fail "sent.log of fr-de"
say 20 "chat @us Grüße aus Berlin"
check us_uk.log "\[CHAT\] seq=[0-9a-f]{8} from de sent .*: Grüße aus Berlin" 30
# broadcasts: once at every other hub, never back at the origin
say 18 "alert @* Ice storm over Ottawa"
for p in us_ca jp uk_us fr_uk de it; do check $p.log "!!! ALERT !!! seq=[0-9a-f]{8} from ca to all sent .*: Ice storm over Ottawa" 30; done
say 15 "bulletin @* Bonjour de Paris"
check fr_uk.log "\[relay\] bulletin for \* handed to data_fr-de/outbox and others \(the other lines of this station\), ttl 7" 10
for p in de it uk_fr us_uk ca jp; do check $p.log "\[BULLETIN\] seq=[0-9a-f]{8} from fr to all sent .*: Bonjour de Paris" 30; done
sleep 2
ok=1
for h in us uk fr de it jp; do [ "$(cat ${h}_*.log $h.log 2> /dev/null | grep -c 'ALERT !!!.*Ice storm')" = 1 ] || ok=0; done
for h in ca us uk de it jp; do [ "$(cat ${h}_*.log $h.log 2> /dev/null | grep -c 'BULLETIN.*Bonjour de Paris')" = 1 ] || ok=0; done
[ "$(count ca.log 'ALERT !!!')" = 0 ] && [ "$(cat fr_*.log | grep -c 'BULLETIN.*Bonjour de Paris')" = 0 ] || ok=0
[ $ok = 1 ] && pass "each broadcast shown once at each of the six other hubs, never at its origin" || fail "broadcast counts per hub"
# round trip, page requests and answers, unknown destination, the G7 clocks
say 16 ".trace @jp"
check fr_de.log "\[trace\] jp is reached through data_fr-uk: type \.trace @jp in the console of that process" 5
say 15 ".trace @jp"
check fr_uk.log "\[trace\] jp answered in [0-9.]+ s \(routed, ttl [0-9]+ left\)" 30
printf '# Ottawa hub\nBonjour, hello from Canada.\n' > ca_index.gmi
say 18 "page publish index ca_index.gmi"
say 21 "page get @ca index"
check it.log "\[page\] ca/index received" 30
grep -q "Bonjour, hello from Canada" data_it-fr/web/ca/index.gmi && pass "page of ca kept in data_it-fr/web/ca" || fail "page of ca at it"
say 15 "page get @de motd"
check fr_uk.log "\[page\] de/motd asked: web-get handed to data_fr-de/outbox \(the line that leads there\), ttl 7; the answer arrives at that process" 10
check fr_de.log "\[page\] de/motd: no such page at that station \(status 1\)" 30
say 19 "mail @xx Nowhere to go"
check uk_us.log "\[relay\] seq=[0-9a-f]{8} mail from jp to xx: no route, dropped" 30
say 15 ".time g7"
check fr_uk.log "\[time\] G7 hubs at [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} UTC" 5
check fr_uk.log "\[time\] jp Tokyo      [A-Z][a-z]{2} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} JST" 5
check fr_uk.log "\[time\] ca Ottawa     [A-Z][a-z]{2} [0-9-]{10} [0-9:]{5} E[SD]T" 5
spools_empty data_*-*/spool
for fd in 10 11 12 13 14 15 16 17 18 19 20 21; do eval "echo 0 >&$fd; exec $fd>&-"; done
rc=0; for p in $G7PIDS; do wait "$p" || rc=1; done; G7PIDS=
[ $rc = 0 ] && pass "the 12 hub processes exit with status 0" || fail "exit status of a hub process"
[ "$(ls data_*-*/outbox 2> /dev/null | grep -c '\.hof$')" = 0 ] && pass "every outbox of the hubs is empty" || fail "entries left in a hub outbox"
g7l=$(sh "$TESTS/../tools/g7.sh" cmd all ./transat_bbs 2> /dev/null)
[ "$(echo "$g7l" | wc -l | tr -d ' ')" = 12 ] &&
    echo "$g7l" | grep -q -- "--node fr --peer de --dir data_fr-de --server 9104 .*--key-file fr-de.key --forward it=data_fr-it --forward data_fr-uk$" &&
    echo "$g7l" | grep -q -- "--node uk --peer us --dir data_uk-us --client 127.0.0.1:9100 .*--forward fr,de,it=data_uk-fr$" \
    && pass "tools/g7.sh: twelve command lines with the tables tested above" || fail "tools/g7.sh cmd all: $g7l"
echo
if [ "$FAIL" = 0 ]; then echo "loopback: ALL PASSED"; cd /; rm -rf "$W"; exit 0; fi
echo "loopback: $FAIL FAILURE(S) - logs kept in $W"
tail -n 30 "$W/eu.log" "$W/na.log"
exit 1
