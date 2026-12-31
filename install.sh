#!/usr/bin/env bash
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -IB "$root/scripts/install_plan.py" "$@"
