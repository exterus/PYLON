#!/usr/bin/env bash
set -euo pipefail

S="pylon-suricata"
BIN="/opt/pylon/bin"
E="/var/log/suricata/eve.json"

if tmux has-session -t "$S" 2>/dev/null; then
    echo "PYLON dashboard already running."
    exit 0
fi

tmux new-session -d -x 240 -y 70 -s "$S" -n IDS

tmux set-option -t "$S" mouse on
tmux set-option -t "$S" history-limit 20000
tmux set-option -t "$S" status on
tmux set-option -t "$S" status-interval 1
tmux set-option -t "$S" status-left-length 40
tmux set-option -t "$S" status-right-length 40

tmux set-option -t "$S" status-style \
    "bg=colour234,fg=colour51"

tmux set-option -t "$S" status-left \
    "#[bold,fg=colour51] [ PYLON // IDS ] "

tmux set-option -t "$S" status-right \
    "#[fg=colour245] %Y-%m-%d #[fg=colour51] %H:%M:%S "

style_window() {
    local target="$1"

    tmux set-option -w -t "$target" \
        window-style "fg=colour255,bg=colour16"

    tmux set-option -w -t "$target" \
        window-active-style "fg=colour255,bg=colour16"

    tmux set-option -w -t "$target" \
        pane-border-style "fg=colour240"

    tmux set-option -w -t "$target" \
        pane-active-border-style "fg=colour51"

    tmux set-option -w -t "$target" \
        pane-border-status top

    tmux set-option -w -t "$target" \
        pane-border-format "#[bold,fg=colour51] #{pane_title} "

    tmux set-option -w -t "$target" \
        window-status-current-style "bg=colour51,fg=black,bold"
}

pane() {
    tmux select-pane -t "$1" -T "$2"
    tmux send-keys -t "$1" "$3" C-m
}

for i in {1..5}; do
    tmux split-window -d -t "$S:IDS"
    tmux select-layout -t "$S:IDS" tiled
done

tmux select-layout -t "$S:IDS" tiled
style_window "$S:IDS"

mapfile -t P < <(
    tmux list-panes -t "$S:IDS" \
        -F '#{pane_top} #{pane_left} #{pane_id}' |
    sort -n -k1,1 -k2,2 |
    awk '{print $3}'
)

pane "${P[0]}" "01 | CAPTURE STATISTICS" \
    "$BIN/capture-stats.sh"

pane "${P[1]}" "02 | NETWORK TELEMETRY" \
    "tail -n 0 -F $E | python3 -u $BIN/network-telemetry.py"

pane "${P[2]}" "03 | DNS INTELLIGENCE" \
    "tail -n 0 -F $E | python3 -u $BIN/dns-intelligence.py"

pane "${P[3]}" "04 | TLS FINGERPRINTS" \
    "tail -n 0 -F $E | python3 -u $BIN/tls-fingerprints.py"

pane "${P[4]}" "05 | INTRUSION DETECTION" \
    "tail -n 0 -F $E | python3 -u $BIN/intrusion-detection.py"

pane "${P[5]}" "06 | ENGINE HEALTH" \
    "$BIN/engine-health.sh"

tmux new-window -d -t "$S" -n CONNECTIVITY

for i in {1..2}; do
    tmux split-window -d -t "$S:CONNECTIVITY"
    tmux select-layout -t "$S:CONNECTIVITY" tiled
done

style_window "$S:CONNECTIVITY"

mapfile -t C < <(
    tmux list-panes -t "$S:CONNECTIVITY" \
        -F '#{pane_top} #{pane_left} #{pane_id}' |
    sort -n -k1,1 -k2,2 |
    awk '{print $3}'
)

pane "${C[0]}" "01 | CLOUDFLARE LATENCY" \
    "ping -D -O -i 2 1.1.1.1"

pane "${C[1]}" "02 | GOOGLE LATENCY" \
    "ping -D -O -i 2 8.8.8.8"

pane "${C[2]}" "03 | INTERFACE TELEMETRY" \
    "watch -n 2 'ip -s link show eth0'"

tmux select-window -t "$S:IDS"
tmux select-pane -t "${P[0]}"

echo "PYLON dashboard initialized."
