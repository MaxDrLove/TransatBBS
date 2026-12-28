#!/usr/bin/env bash
# Interactive console test on a pseudo-terminal: raw-mode line editor
# (backspace over UTF-8, Ctrl-U, Ctrl-W, Ctrl-D), numeric shortcuts, ANSI
# colours, and echo while a slow frame is being paced out at 1200 baud;
# TRANSAT-VAULT passphrase prompt (no echo, asked twice for a new sealed key).
# Usage: tests/console.sh [path/to/transat_bbs] [path/to/pty_drive]
set -u
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
BIN=$(abs "${1:-./transat_bbs}")
DRV=$(abs "${2:-./pty_drive}")
[ -x "$BIN" ] && [ -x "$DRV" ] || { echo "missing $BIN or $DRV"; exit 2; }
W=$(mktemp -d "${TMPDIR:-/tmp}/transatbbs-pty.XXXXXX") || exit 2
cd "$W" || exit 2
PORT=$((20000 + ($$ % 20000)))
FAIL=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); }
has() { if grep -Eaq -- "$2" "$1"; then pass "$3"; else fail "$3"; fi; }

"$BIN" --gen-key secret.key > /dev/null
head -c 1000 /dev/urandom > small.bin
# "<delay ms> <keys>": \x7f backspace, \x15 Ctrl-U, \x17 Ctrl-W, \x04 Ctrl-D
cat > keys.txt <<'EOF'
1500 mail Hellx
200 \x7f
200 o\r
800 garbage\x15
200 6\r
300 chat via pty\r
800 bulletin one two\x17three\r
800 2\r
300 \x04
500 alert caf\xc3\xa9\x7fe ok\r
2500 1\r
800 7 small.bin\r
1200 chat during
1000 \r
1000 
22000 0\r
EOF

"$DRV" keys.txt cap.raw "$BIN" --node eu --server "$PORT" --baud 1200 --key-file secret.key &
D=$!
sleep 0.7
(sleep 50) | "$BIN" --node na --client "127.0.0.1:$PORT" --baud 1200 --key-file secret.key > na.log 2>&1 &
N=$!
wait "$D"
sleep 1; kill -INT "$N" 2>/dev/null; wait "$N" 2>/dev/null

has na.log '\[MAIL\] .*: Hello$'                "backspace edits the line"
has na.log '\[CHAT\] .*: chat via pty$'         "Ctrl-U clears, then 6 asks for the chat line"
has na.log '\[BULLETIN\] .*: one three$'        "Ctrl-W deletes the previous word"
has na.log 'ALERT !!! .*: cafe ok$'             "backspace removes a whole UTF-8 character"
has na.log '\[CHAT\] .*: during$'               "line typed during a transfer is executed"
has cap.raw '\[console\] cancelled'             "Ctrl-D cancels a question"
has cap.raw 'STATUS  node eu'                   "1 shows the status panel"
has cap.raw '@@EXIT=0 SIG=0@@'                  "0 quits with exit status 0"
if cmp -s small.bin data_na/files/small.bin; then pass "file received intact"; else fail "file differs"; fi
n=$(grep -ac $'\033\\[' cap.raw)
[ "$n" -gt 10 ] && pass "ANSI colours on a terminal ($n lines)" || fail "no colours ($n)"
grep -aq $'\xef\xbf\xbd' cap.raw && fail "half UTF-8 character drawn" || pass "no half UTF-8 character drawn"
if awk '/^@@T=/ { k++ } k == 13' cap.raw | grep -aq 'chat during'; then
    pass "keys echoed within 1 s while a 1200-baud frame is being written"
else
    fail "no echo during pacing"
fi

# TRANSAT-VAULT: the passphrase is typed without echo (twice for a new sealed
# key), and a station started with the sealed key keeps its logs encrypted
cat > pass1.txt <<'EOF'
2000 correct horse battery\r
1000 correct horse battery\r
EOF
"$DRV" pass1.txt capk.raw "$BIN" --gen-key sealed.key --seal
cat > pass2.txt <<'EOF'
2000 correct horse battery\r
6000 mail kept in the vault\r
1500 read sent\r
1500 0\r
EOF
"$DRV" pass2.txt capv.raw "$BIN" --node vz --paper --key-file sealed.key
has capk.raw 'New passphrase'                   "--gen-key --seal asks for a passphrase on the terminal"
has capk.raw 'Passphrase again'                 "a new passphrase is asked twice"
if grep -aq 'correct horse' capk.raw capv.raw; then fail "passphrase echoed"; else pass "the passphrase is not echoed"; fi
[ "$(wc -c < sealed.key | tr -d ' ')" = 100 ] && pass "sealed key written (100 bytes)" || fail "sealed key"
has capk.raw '@@EXIT=0 SIG=0@@'                 "--gen-key --seal exits with status 0"
has capv.raw 'Passphrase: '                     "a station with a sealed key asks for the passphrase once"
has capv.raw '\[vault\] data_vz is now a vault' "the typed passphrase opens the key: the station is a vault"
has capv.raw 'mail seq=[0-9a-f]{8} kept in the vault' "read sent decrypts the record"
if grep -raq 'kept in the vault' data_vz; then fail "clear text in data_vz"; else pass "no clear text in data_vz"; fi
has capv.raw '@@EXIT=0 SIG=0@@'                 "the vault station quits with exit status 0"

echo
if [ "$FAIL" = 0 ]; then echo "console: ALL PASSED"; cd /; rm -rf "$W"; exit 0; fi
echo "console: $FAIL FAILURE(S) - files kept in $W"
exit 1
