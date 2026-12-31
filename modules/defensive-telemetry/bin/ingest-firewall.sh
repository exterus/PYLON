#!/usr/bin/env bash
set -euo pipefail

{
    if nft list table inet pylon_ingest >/dev/null 2>&1; then
        echo "delete table inet pylon_ingest"
    fi

    cat /etc/pylon/firewall/ingest.nft
} | nft -f -
