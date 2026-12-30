#!/usr/bin/env python3

import sys
import json
import ipaddress

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
YELLOW = "\033[1;33m"
MAGENTA = "\033[1;35m"
GREY = "\033[90m"
WHITE = "\033[37m"
RESET = "\033[0m"

def endpoint(address, port):
    try:
        ip = ipaddress.ip_address(address)
        address = ip.compressed
        if ip.version == 6 and port is not None:
            address = f"[{address}]"
    except ValueError:
        pass

    return f"{address}:{port}" if port is not None else address

print(f"{CYAN}PYLON // NETWORK TELEMETRY{RESET}", flush=True)

for line in sys.stdin:
    try:
        event = json.loads(line)
    except (ValueError, TypeError):
        continue

    if not event.get("src_ip") or not event.get("dest_ip"):
        continue

    timestamp = event.get("timestamp", "")
    timestamp = timestamp[11:19] or "--:--:--"

    proto = str(event.get("proto") or "OTHER").upper()
    app = str(event.get("app_proto") or
              event.get("event_type") or "-").upper()

    color = {
        "TCP": GREEN,
        "UDP": YELLOW,
        "ICMP": MAGENTA,
        "ICMPV6": MAGENTA
    }.get(proto, WHITE)

    src = endpoint(event["src_ip"], event.get("src_port"))
    dst = endpoint(event["dest_ip"], event.get("dest_port"))

    print(
        f"{GREY}{timestamp}{RESET}  "
        f"{color}{proto:<7}{RESET} "
        f"{CYAN}{app}{RESET}\n"
        f"{WHITE}{src} ->\n  {dst}{RESET}",
        flush=True
    )
