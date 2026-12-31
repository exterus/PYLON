#!/usr/bin/env bash
# pylon.sh — One-stop Alfa (AWUS1900 / RTL8814AU) setup + mode switcher for Kali
set -euo pipefail

REQ_PKGS=(iw rfkill macchanger ethtool nftables util-linux)
UDEV_RULE="/etc/udev/rules.d/10-pylon.rules"
IFACE="PYLON"

need_root() { [[ $EUID -eq 0 ]] || { echo "Run as root (sudo $0 $*)"; exit 1; }; }
exists()    { ip link show "$1" &>/dev/null; }
curr_mode() { iw dev "$IFACE" info 2>/dev/null | awk '/type/ {print $2; exit}'; }

detect_vidpid() {
  # Prefer Realtek (0bda) devices; narrow to 8812/8813/8814 family if present
  local line
  line="$(lsusb | grep -Ei 'Realtek|0bda' || true)"
  [[ -z "$line" ]] && { echo "No Realtek USB Wi-Fi detected. Plug the Alfa, then re-run."; exit 1; }
  # Extract first VID:PID from the matched line
  local id; id="$(sed -nE 's/.*ID ([0-9a-f]{4}):([0-9a-f]{4}).*/\1:\2/p' <<<"$line" | head -n1)"
  [[ -z "$id" ]] && { echo "Could not parse VID:PID from: $line"; exit 1; }
  echo "$id"
}

write_udev_rule() {
  local vidpid="$1"
  local vid="${vidpid%:*}" ; local pid="${vidpid#*:}"
  cat > "$UDEV_RULE" <<EOF
# Persistently name the Alfa (Realtek USB $vid:$pid) as $IFACE
SUBSYSTEM=="net", ACTION=="add", ATTRS{idVendor}=="$vid", ATTRS{idProduct}=="$pid", NAME="$IFACE"
EOF
  udevadm control --reload
  udevadm trigger || true
  echo "[pylon] udev rule written: $UDEV_RULE  (VID:PID=$vid:$pid)"
  echo "[pylon] If interface name didn't change immediately, unplug/replug the Alfa."
}

ensure_packages() {
  apt update
  DEBIAN_FRONTEND=noninteractive apt install -y "${REQ_PKGS[@]}"
}

# Exclusive PYLON wireless table: never load an existing on-disk ruleset.
# The ingestion firewall and all other tables are outside this boundary.
set_wireless_egress() {
  local state="$1" tables batch
  case "$state" in
    blocked|open) ;;
    *) echo "[pylon] Invalid firewall state." >&2; return 1 ;;
  esac
  if ! tables="$(nft list tables)"; then
    echo "[pylon] Cannot inspect firewall tables." >&2
    return 1
  fi
  batch='create table inet pylon
add set inet pylon ifaces { type ifname; }
add chain inet pylon egress_pylon { type filter hook output priority 0; policy accept; }
add rule inet pylon egress_pylon oifname @ifaces counter drop'
  if [[ $'\n'"$tables"$'\n' == *$'\ntable inet pylon\n'* ]]; then
    batch='delete table inet pylon'$'\n'"$batch"
  fi
  if [[ "$state" == blocked ]]; then
    batch+=$'\n''add element inet pylon ifaces { "PYLON" }'
  fi
  if ! nft -c -f - <<< "$batch"; then
    echo "[pylon] Wireless firewall validation failed; no changes applied." >&2
    return 1
  fi
  if ! nft -f - <<< "$batch"; then
    echo "[pylon] Wireless firewall transaction failed." >&2
    return 1
  fi
}

add_iface_to_drop() { set_wireless_egress blocked; }
remove_iface_from_drop() { set_wireless_egress open; }

enter_monitor() {
  macchanger -r "$IFACE" >/dev/null || echo "[pylon] WARNING: MAC randomization failed." >&2
  iw dev "$IFACE" set type monitor || return 1
  [[ "$(curr_mode)" == monitor ]] || return 1
  ip link set "$IFACE" up
}

listen_mode() {
  exists "$IFACE" || { echo "Interface $IFACE not found." >&2; return 1; }
  # Install the local IPv4/IPv6 output block before the interface is changed.
  add_iface_to_drop || return 1
  local link="" prior="" owner=""
  link=$(ip -o link show dev "$IFACE") || link=""
  prior=$(curr_mode) || prior=""
  owner=$(LC_ALL=C nmcli -g GENERAL.NM-MANAGED device show "$IFACE" 2>/dev/null) || owner=""
  nmcli device set "$IFACE" managed no 2>/dev/null || true
  if ! ip link set "$IFACE" down ||
     ! enter_monitor; then
    echo "[pylon] LISTEN failed. Output block retained." >&2
    if [[ $link =~ (\<|,)UP(,|\>) && $prior == managed &&
          ( $owner == yes || $owner == no ) ]] &&
       [[ $(curr_mode) == managed ]] &&
       ip link set "$IFACE" up &&
       { [[ $owner == no ]] || nmcli device set "$IFACE" managed yes; }; then
      echo "[pylon] Link recovery commands succeeded." >&2
    else
      echo "[pylon] Recovery skipped or incomplete. Check adapter state." >&2
    fi
    return 1
  fi
  iwconfig "$IFACE" txpower 10 >/dev/null 2>&1 || echo "[pylon] WARNING: TX power setting failed." >&2
  echo "[pylon] $IFACE => LISTEN: monitor mode; local IP output blocked by PYLON."
}

loud_mode() {
  exists "$IFACE" || { echo "Interface $IFACE not found." >&2; return 1; }
  # Preserve the output block until the managed-mode transition succeeds.
  add_iface_to_drop || return 1
  ip link set "$IFACE" down || return 1
  macchanger -r "$IFACE" >/dev/null || echo "[pylon] WARNING: MAC randomization failed." >&2
  iw dev "$IFACE" set type managed || return 1
  [[ "$(curr_mode)" == managed ]] || { echo "[pylon] Managed mode not confirmed." >&2; return 1; }
  ip link set "$IFACE" up || return 1
  remove_iface_from_drop || return 1
  echo "[pylon] $IFACE => LOUD: managed mode; PYLON output block removed. Other firewall policies remain in force."
}

switch_mode() {
  local m; m="$(curr_mode || true)"
  if [[ "$m" == "monitor" ]]; then
    echo "[pylon] Detected LISTEN -> switching to LOUD"
    loud_mode
  else
    echo "[pylon] Detected LOUD/unknown -> switching to LISTEN"
    listen_mode
  fi
}

audit() {
  echo "==== PYLON audit ===="
  if exists "$IFACE"; then
    echo -n "Interface: "; ip link show "$IFACE" | head -n1
    echo -n "  MACs: "; macchanger -s "$IFACE" | sed 's/^/  /'
    echo "  Mode: $(curr_mode || echo unknown)"
    echo -n "  Driver: "; ethtool -i "$IFACE" | awk -F': ' '/^driver|^version/{print $1": "$2}' | sed 's/^/  /'
    echo -n "  iwconfig: "; iwconfig "$IFACE" 2>/dev/null | sed 's/^/  /' || true
  else
    echo "Interface $IFACE not present. Replug device or check udev rule."
  fi
  echo "---- nftables ----"
  nft list table inet pylon 2>/dev/null | sed 's/^/  /' || echo "  (PYLON table absent or not queryable)"
  echo "-------------------"
}

boot_listen_enable() {
  cat > /etc/systemd/system/pylon-listen.service <<EOF
[Unit]
Description=Set $IFACE to LISTEN (monitor) mode with low TX and egress block
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/pylon.sh listen

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable pylon-listen.service
  echo "[pylon] Boot service enabled: will enter LISTEN mode on startup."
}

boot_listen_disable() {
  systemctl disable pylon-listen.service 2>/dev/null || true
  rm -f /etc/systemd/system/pylon-listen.service
  systemctl daemon-reload
  echo "[pylon] Boot service disabled."
}

setup() {
  need_root
  ensure_packages
  local vidpid; vidpid="$(detect_vidpid)"
  write_udev_rule "$vidpid"
  echo "[pylon] If the interface name isn't '$IFACE' yet, unplug/replug the Alfa and re-run 'pylon.sh audit'."
}
tx_toggle() {
  IFACE="PYLON"
  LOW_MBM=1000   # 10 dBm
  HIGH_MBM=2000  # 20 dBm

  # Get current mode and current txpower (mutes errors if hidden)
  CURR_MODE="$(iw dev "$IFACE" info 2>/dev/null | awk '/type/ {print $2; exit}')"
  CURR_PWR="$(iw dev "$IFACE" info 2>/dev/null | awk '/txpower/ {printf "%.0f", $2}')"

  # Choose target power (flip)
  if [[ -n "$CURR_PWR" && "$CURR_PWR" -ge 20 ]]; then
    TARGET="$LOW_MBM"
    LABEL="10 dBm (stealth)"
  else
    TARGET="$HIGH_MBM"
    LABEL="20 dBm (full)"
  fi

  echo "[pylon] Target txpower -> $LABEL"

  # Try set directly
  if sudo iw dev "$IFACE" set txpower fixed "$TARGET" 2>/dev/null; then
    :
  else
    # Some 8814au builds require managed mode for txpower set — try that path
    echo "[pylon] Direct set failed; trying managed-mode set."
    PREV="$CURR_MODE"
    sudo ip link set "$IFACE" down
    sudo iw dev "$IFACE" set type managed
    sudo ip link set "$IFACE" up
    sudo iw dev "$IFACE" set txpower fixed "$TARGET"
    # Return to previous mode if it was monitor
    if [[ "$PREV" == "monitor" ]]; then
      sudo ip link set "$IFACE" down
      sudo iw dev "$IFACE" set type monitor
      sudo ip link set "$IFACE" up
    fi
  fi

  # Show result
  iw dev "$IFACE" info | grep -i txpower || echo "[pylon] (Driver hides txpower in this mode)"
}

usage() {
  cat <<EOF
Usage: sudo pylon.sh <command>

Commands:
  setup           Install deps, detect Alfa (VID:PID), write udev rule -> $IFACE
  listen          Monitor mode; block local IP output on PYLON
  loud            Active mode  (managed, rand MAC, outbound allowed)
  switch          Toggle between listen/loud based on current mode
  audit           Print current $IFACE mode, MACs, driver, nftables state
  boot-listen on  Start in LISTEN mode each boot
  boot-listen off Disable auto LISTEN at boot

Tips:
  - After 'setup', unplug/replug the Alfa so udev renames it to $IFACE.
  - Use 'audit' to verify before running labs.
EOF
}

main() {
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    listen|loud|switch|toggle|boot-listen)
      need_root "$cmd"
      # /run is root-managed; serialize PYLON mode and boot changes.
      exec 9>/run/pylon-wireless.lock
      flock -n 9 || { echo "[pylon] Another wireless operation is active." >&2; return 1; }
      ;;
  esac
  case "$cmd" in
    setup)           setup ;;
    listen)          listen_mode ;;
    loud)            loud_mode ;;
    switch)          switch_mode ;;
    toggle)         tx_toggle ;; 
    audit)           audit ;;
    boot-listen)
      case "${1:-}" in
        on)  boot_listen_enable ;;
        off) boot_listen_disable ;;
        *)   echo "Use: sudo pylon.sh boot-listen on|off"; exit 1 ;;
      esac
      ;;
    *) usage; exit 1 ;;
  esac
}

main "$@"
