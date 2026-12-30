#!/usr/bin/env bash
set -Eeuo pipefail
umask 027

BASE=/opt/pylon/telemetry
ARCHIVE="$BASE/archive"
DEST="$BASE/processed"

exec 9>/var/lib/pylon-normalize/processor.lock
flock -n 9 || exit 0

shopt -s nullglob

for DIR in "$ARCHIVE"/COLLECTOR-*-full; do

    NAME=$(basename "$DIR")

    [[ "$NAME" =~ ^COLLECTOR-[0-9]{8}-[0-9]{6}Z-full$ ]] \
        || continue

    [[ -f "$DIR/INGESTION.txt" ]] || continue

    FINAL="$DEST/$NAME"

    if [[ -e "$FINAL" ]]; then
        echo "SKIPPED: Already processed $NAME"
        continue
    fi

    FREE=$(df -B1 --output=avail "$DEST" | tail -1)

    if (( FREE < 53687091200 )); then
        echo "DEFERRED: Less than 50 GiB available"
        exit 1
    fi

    echo "PROCESSING: $NAME"

    (cd "$DIR" && sha256sum -c "$NAME.sha256")

    STAGE=$(mktemp -d "$DEST/.${NAME}.XXXXXX")
    trap 'chmod u+w "$STAGE" 2>/dev/null || true; rm -rf -- "$STAGE"' EXIT

    NATIVE="$STAGE/$NAME-80211.pcapng"
    FIXED="$STAGE/$NAME-ethernet.pcap"

    editcap -T ieee-802-11 \
        "$DIR/$NAME.pcapng" "$NATIVE"

    python3 /opt/pylon/bin/normalize-worker.py \
        "$NATIVE" "$FIXED" \
        | tee "$STAGE/normalization.log"

    capinfos "$NATIVE" \
        > "$STAGE/native-capture-info.txt"

    capinfos "$FIXED" \
        > "$STAGE/ethernet-capture-info.txt"

    tshark -r "$FIXED" -q -z io,phs \
        > "$STAGE/protocol-hierarchy.txt"

    tshark -r "$NATIVE" -T fields -e frame.number \
        > "$STAGE/native-frame-index.txt"

    tshark -r "$FIXED" -T fields -e frame.number \
        > "$STAGE/ethernet-frame-index.txt"

    ORIGINAL=$(wc -l < "$STAGE/native-frame-index.txt")
    NORMALIZED=$(wc -l < "$STAGE/ethernet-frame-index.txt")

    {
        echo "Capture: $NAME"
        echo "Native frames: $ORIGINAL"
        echo "Normalized frames: $NORMALIZED"
        echo "Processed UTC: $(date -u --iso-8601=seconds)"
    } > "$STAGE/PROCESSING.txt"

    if (( NORMALIZED == 0 || ORIGINAL != NORMALIZED )); then
        echo "FAIL: Frame-count validation"
        exit 1
    fi

    (
        cd "$STAGE"
        sha256sum -- * > SHA256SUMS
        sha256sum -c SHA256SUMS
    )

    find "$STAGE" -type f -exec chmod 0440 {} +
    chmod 00550 "$STAGE"

    mv -T -- "$STAGE" "$FINAL"
    trap - EXIT

    echo "NORMALIZED: $FINAL"
    cat "$FINAL/PROCESSING.txt"

done

echo "===== NORMALIZATION SCAN COMPLETE ====="
