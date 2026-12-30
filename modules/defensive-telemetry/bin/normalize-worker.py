#!/usr/bin/env python3

import sys
from collections import Counter
from scapy.all import (
    PcapReader, PcapWriter, Dot11,
    LLC, SNAP, Ether, Raw
)

if len(sys.argv) != 3:
    sys.exit("Usage: normalize-80211.py INPUT OUTPUT")

source, destination = sys.argv[1:]
counts = Counter()

with PcapReader(source) as reader:
    with PcapWriter(destination, linktype=1,
                    sync=True) as writer:

        for packet in reader:
            counts["input"] += 1

            if not packet.haslayer(Dot11):
                counts["non_80211"] += 1
                continue

            wifi = packet[Dot11]

            if wifi.type != 2 or int(wifi.FCfield) & 0x40:
                counts["unsupported_frame"] += 1
                continue

            if not packet.haslayer(LLC) or not packet.haslayer(SNAP):
                counts["missing_llc_snap"] += 1
                continue

            snap = packet[SNAP]

            if int(snap.OUI) != 0:
                counts["unsupported_oui"] += 1
                continue

            ds = int(wifi.FCfield) & 3

            if ds == 0:
                dst, src = wifi.addr1, wifi.addr2
            elif ds == 1:
                dst, src = wifi.addr3, wifi.addr2
            elif ds == 2:
                dst, src = wifi.addr1, wifi.addr3
            else:
                dst, src = wifi.addr3, wifi.addr4

            if not src or not dst:
                counts["missing_address"] += 1
                continue

            payload = bytes(snap.payload)

            frame = Ether(
                src=src,
                dst=dst,
                type=int(snap.code)
            ) / Raw(payload)

            frame.time = packet.time

            # Preserve the original wire-length relationship
            # after removing wireless encapsulation.
            original = getattr(packet, "wirelen", None)

            if original is not None:
                frame.wirelen = max(
                    len(frame),
                    int(original) - len(packet) + len(frame)
                )

            writer.write(frame)

            counts["converted"] += 1
            counts[f"ethertype_0x{int(snap.code):04x}"] += 1

for key, value in sorted(counts.items()):
    print(f"{key}: {value}")

if not counts["converted"]:
    sys.exit("ERROR: No frames converted")
