#!/usr/bin/env bash

set -Eeuo pipefail

PYLON_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="${PYLON_ROOT}/modules"

usage() {
  cat <<'HELP'
Usage: ./pylon.sh COMMAND [arguments]

  --version, version    Print the source version
  help, --help, -h      Show this help
  doctor                Check selected local prerequisites
  status                Read local service and timer states
  wireless COMMAND      Wireless controller
  legacy COMMAND        Preserved standalone controller

Reserved module names: recon, web, report, system (not shipped here).
HELP
}

source_version() {
  local -a lines=()
  if ! mapfile -t lines < "$PYLON_ROOT/VERSION" ||
     (( ${#lines[@]} != 1 )) ||
     [[ ! ${lines[0]} =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]]; then
    echo "PYLON: missing or malformed VERSION" >&2
    return 2
  fi
  printf 'PYLON %s\n' "${lines[0]}"
}

doctor() {
  local tool result=0
  source_version || return 2
  for tool in bash python3 sha256sum flock systemctl journalctl; do
    if command -v "$tool" >/dev/null; then
      printf 'FOUND    %s\n' "$tool"
    else
      printf 'MISSING  %s\n' "$tool"
      result=1
    fi
  done
  return "$result"
}

service_status() {
  local unit state result=0
  if ! command -v systemctl >/dev/null || ! systemctl --system show --property=Version --value >/dev/null 2>&1; then
    echo "Local systemd status unavailable" >&2
    return 2
  fi
  for unit in suricata.service pylon-dashboard.service pylon-ingest.timer pylon-normalize.timer pylon-audit.timer; do
    if ! state=$(systemctl --system --no-pager show --property=ActiveState --value "$unit" 2>/dev/null); then
      state=unavailable
    fi
    printf '%-28s %s\n' "$unit" "${state:-unavailable}"
    [[ $state == active ]] || result=1
  done
  return "$result"
}

run_module() {
  local script="$1"
  shift

  if [[ ! -x "$script" ]]; then
    printf 'PYLON error: module unavailable: %s\n' "$script" >&2
    exit 1
  fi

  exec "$script" "$@"
}

main() {
  local module="${1:-help}"
  shift || true

  case "$module" in
    --version|version|doctor|status)
      if (( $# )); then
        echo "Unexpected arguments" >&2
        return 2
      fi
      case "$module" in
        --version|version) source_version ;;
        doctor) doctor ;;
        status) service_status ;;
      esac
      ;;
    wireless)
      run_module "${MODULE_DIR}/wireless/wireless.sh" "$@"
      ;;
    recon)
      run_module "${MODULE_DIR}/recon/recon.sh" "$@"
      ;;
    web)
      run_module "${MODULE_DIR}/web/web.sh" "$@"
      ;;
    report|reporting)
      run_module "${MODULE_DIR}/reporting/reporting.sh" "$@"
      ;;
    system|utilities)
      run_module "${MODULE_DIR}/utilities/utilities.sh" "$@"
      ;;
    legacy)
      run_module "${PYLON_ROOT}/scripts/pylon-legacy.sh" "$@"
      ;;
    help|-h|--help)
      usage
      ;;
    *)
      printf 'Unknown PYLON module: %s\n\n' "$module" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
