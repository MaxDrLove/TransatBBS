#!/bin/sh
# The G7 hub network of TRANSAT-NET 4.5 (docs/TRANSAT-NET.md) on one computer:
# seven hubs (ca us uk fr de it jp), six lines on TCP 127.0.0.1:9100-9105,
# twelve processes, each with its own data directory data_HUB-PEER.
#
#   tools/g7.sh keys                 create the six line keys (us-uk.key ...) here
#   tools/g7.sh cmd HUB|all [BIN]    print the command line of each process of a hub
#   tools/g7.sh tmux [BIN]           start the twelve processes in the tmux session
#                                    "g7": one window per hub, one pane per line
#
# BIN defaults to ./transat_bbs; G7_OPTS (default "--baud 1200 --noise 20")
# sets the line options. In the field each line is a serial line, a radio
# modem or a Morse circuit: replace --server/--client with --serial DEVICE
# (add --morse WPM for a telegraph line) on both ends of that line, and give
# each line key to the two hubs of that line only.
set -eu
OPTS=${G7_OPTS:---baud 1200 --noise 20}

# hub peer role port key forward...   (servers on the side of the transatlantic line us-uk)
table() {
    cat <<'EOF'
us uk server 9100 us-uk ca=data_us-ca jp=data_us-jp
us ca server 9101 us-ca jp=data_us-jp data_us-uk
us jp server 9102 us-jp ca=data_us-ca data_us-uk
uk us client 9100 us-uk fr,de,it=data_uk-fr
uk fr server 9103 uk-fr data_uk-us
fr uk client 9103 uk-fr de=data_fr-de it=data_fr-it
fr de server 9104 fr-de it=data_fr-it data_fr-uk
fr it server 9105 fr-it de=data_fr-de data_fr-uk
ca us client 9101 us-ca
jp us client 9102 us-jp
de fr client 9104 fr-de
it fr client 9105 fr-it
EOF
}

# one row of the table -> one command line
cmdline() {
    hub=$1 peer=$2 role=$3 port=$4 key=$5
    shift 5
    if [ "$role" = server ]; then mode="--server $port"; else mode="--client 127.0.0.1:$port"; fi
    printf '%s --node %s --peer %s --dir data_%s-%s %s %s --key-file %s.key' "$BIN" "$hub" "$peer" "$hub" "$peer" "$mode" "$OPTS" "$key"
    for f in "$@"; do printf ' --forward %s' "$f"; done
    printf '\n'
}

hubs() {   # the processes of one hub, or of all of them
    table | while read -r row; do
        set -- $row
        if [ "$1" = "$want" ] || [ "$want" = all ]; then cmdline "$@"; fi
    done
}

usage() { sed -n '6,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

case ${1:-} in
keys)
    BIN=${2:-./transat_bbs}
    for k in us-uk us-ca us-jp uk-fr fr-de fr-it; do
        if [ -e "$k.key" ]; then echo "$k.key exists, kept"; else "$BIN" --gen-key "$k.key" > /dev/null && echo "$k.key created"; fi
    done
    ;;
cmd)
    want=${2:-}
    BIN=${3:-./transat_bbs}
    case $want in ca|us|uk|fr|de|it|jp|all) hubs ;; *) usage ;; esac
    ;;
tmux)
    BIN=${2:-./transat_bbs}
    command -v tmux > /dev/null || { echo "tmux not found: run the lines of 'tools/g7.sh cmd all' in twelve terminals" >&2; exit 1; }
    for k in us-uk us-ca us-jp uk-fr fr-de fr-it; do [ -e "$k.key" ] || { echo "$k.key missing: run tools/g7.sh keys" >&2; exit 1; }; done
    tmux new-session -d -s g7 -n us
    for want in us uk fr ca jp de it; do
        [ "$want" = us ] || tmux new-window -t g7 -n "$want"
        n=0
        hubs | while read -r line; do
            [ $n = 0 ] || tmux split-window -t "g7:$want"
            tmux send-keys -t "g7:$want" "$line" C-m
            n=$((n + 1))
        done
        tmux select-layout -t "g7:$want" even-vertical > /dev/null
    done
    tmux select-window -t g7:fr
    exec tmux attach -t g7
    ;;
*) usage ;;
esac
