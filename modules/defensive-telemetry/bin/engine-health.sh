#!/usr/bin/env bash

C=$'\033[1;36m'
G=$'\033[1;32m'
Y=$'\033[1;33m'
R=$'\033[1;31m'
W=$'\033[0;37m'
D=$'\033[90m'
N=$'\033[0m'

status() {
    local label="$1"
    local state="$2"

    if [[ "$state" == "active" ||
          "$state" == "yes" ||
          "$state" == "up" ]]; then
        printf "%-23s ${G}ONLINE${N}\n" "$label"
    else
        printf "%-23s ${R}%s${N}\n" \
            "$label" "${state^^}"
    fi
}

metric() {
    printf "%-23s ${W}%s${N}\n" "$1" "$2"
}

bar() {
    local label="$1"
    local pct="$2"
    local color="$G"
    local filled empty

    if (( pct >= 90 )); then
        color="$R"
    elif (( pct >= 75 )); then
        color="$Y"
    fi

    filled=$(( pct * 20 / 100 ))
    empty=$(( 20 - filled ))

    printf "%-23s ${color}%3d%%${N}\n" \
        "$label" "$pct"

    printf "${color}"
    for ((i=0; i<filled; i++)); do
        printf '█'
    done

    printf "${D}"
    for ((i=0; i<empty; i++)); do
        printf '░'
    done

    printf "${N}\n"
}

cpu_snapshot() {
    awk '/^cpu / {
        idle=$5+$6
        total=0
        for(i=2;i<=9;i++) total+=$i
        print total,idle
        exit
    }' /proc/stat
}

read -r prev_total prev_idle < <(cpu_snapshot)

while true; do

    sleep 3

    read -r total idle < <(cpu_snapshot)

    dt=$((total-prev_total))
    di=$((idle-prev_idle))

    CPU=0
    if (( dt > 0 )); then
        CPU=$((100*(dt-di)/dt))
    fi

    prev_total=$total
    prev_idle=$idle

    MEM=$(awk '
        /MemTotal:/ {t=$2}
        /MemAvailable:/ {a=$2}
        END {printf "%d",100*(t-a)/t}
    ' /proc/meminfo)

    SWAP=$(awk '
        /SwapTotal:/ {t=$2}
        /SwapFree:/ {f=$2}
        END {
            if(t>0) printf "%d",100*(t-f)/t
            else print 0
        }
    ' /proc/meminfo)

    DISK=$(df -P /opt/pylon |
        awk 'NR==2 {gsub(/%/,"",$5); print $5}')

    SUR=$(systemctl is-active suricata 2>/dev/null)
    SSH=$(systemctl is-active pylon-ssh 2>/dev/null)

    LINK=$(cat /sys/class/net/eth0/operstate \
        2>/dev/null || echo unavailable)

    NTP=$(timedatectl show \
        -p NTPSynchronized --value \
        2>/dev/null || echo unknown)

    PID=$(systemctl show suricata \
        -p MainPID --value)

    RAM=$(systemctl show suricata \
        -p MemoryCurrent --value)

    if [[ "$RAM" =~ ^[0-9]+$ ]] &&
       [[ "$SUR" == "active" ]]; then
        RAM="$((RAM/1024/1024)) MiB"
    else
        RAM="N/A"
    fi

    clear

    printf "${C}PYLON // ENGINE HEALTH${N}\n"
    printf "${D}%s${N}\n\n" "$(date '+%F %T')"

    printf "${C}SERVICE STATUS${N}\n"

    status "Suricata IDS" "${SUR:-unknown}"
    status "PYLON SFTP" "${SSH:-unknown}"
    status "Interface eth0" "$LINK"
    status "Time synchronized" "${NTP:-unknown}"

    printf "\n${C}RESOURCE UTILIZATION${N}\n"

    bar "System CPU" "$CPU"
    bar "System memory" "$MEM"
    bar "Disk utilization" "$DISK"
    bar "Swap utilization" "$SWAP"

    printf "\n${C}ENGINE METRICS${N}\n"

    metric "Suricata PID" "$PID"
    metric "Engine memory" "$RAM"

    metric "System load" \
        "$(cut -d' ' -f1-3 /proc/loadavg)"

    metric "System uptime" \
        "$(uptime -p | sed 's/^up //')"

    metric "Disk available" \
        "$(df -h /opt/pylon |
           awk 'NR==2 {print $4}')"

    metric "Memory available" \
        "$(free -h |
           awk '/^Mem:/ {print $7}')"

done
