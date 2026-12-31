#!/usr/bin/env bash

LOG="/var/log/suricata/stats.log"

cyan='\033[1;36m'
green='\033[1;32m'
yellow='\033[1;33m'
red='\033[1;31m'
white='\033[0;37m'
reset='\033[0m'

while true; do
    clear

    printf "${cyan}PYLON // LIVE ACQUISITION${reset}\n"
    printf "${white}%s${reset}\n\n" "$(date '+%H:%M:%S')"

    if [ ! -r "$LOG" ]; then
        printf "${red}Statistics unavailable${reset}\n"
        sleep 3
        continue
    fi

    DATA=$(tail -n 3000 "$LOG")

    counter() {
        local key="$1"
        local label="$2"
        local mode="${3:-normal}"
        local value color

        value=$(printf '%s\n' "$DATA" |
            awk -F'|' -v k="$key" '
            {
                gsub(/[[:space:]]/, "", $1)
                if ($1 == k) {
                    gsub(/[[:space:]]/, "", $3)
                    v=$3
                }
            }
            END {
                if (v != "") print v
                else print "N/A"
            }')

        color="$white"

        if [[ "$mode" == "error" ]]; then
            if [[ "$value" == "0" ]]; then
                color="$green"
            elif [[ "$value" != "N/A" ]]; then
                color="$yellow"
            fi
        fi

        printf "%-24s ${color}%s${reset}\n" \
            "$label" "$value"
    }

    printf "${cyan}PACKET ACQUISITION${reset}\n"

    counter capture.kernel_packets "Kernel packets"
    counter capture.kernel_drops "Kernel drops" error
    counter decoder.pkts "Decoder packets"
    counter decoder.invalid "Decoder invalid" error

    printf "\n${cyan}PROTOCOL DISTRIBUTION${reset}\n"

    counter decoder.ethernet "Ethernet"
    counter decoder.ipv4 "IPv4"
    counter decoder.ipv6 "IPv6"
    counter decoder.tcp "TCP"
    counter decoder.udp "UDP"
    counter decoder.arp "ARP"

    printf "\n${cyan}INTEGRITY${reset}\n"

    counter tcp.invalid_checksum "TCP checksum errors" error
    counter tcp.reassembly_gap "TCP reassembly gaps" error

    sleep 3
done
