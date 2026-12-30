#!/usr/bin/env python3

import sys
import json
import re
from collections import Counter

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
YELLOW = "\033[1;33m"
RED = "\033[1;31m"
pylon_operator = "\033[1;35m"
GREY = "\033[90m"
WHITE = "\033[37m"
RESET = "\033[0m"

counts = Counter()

def safe(value):
    if value is None:
        return ""
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f]", "", str(value)
    )

def endpoint(address, port):
    address = safe(address)
    if port is None:
        return address
    if ":" in address:
        address = f"[{address}]"
    return f"{address}:{safe(port)}"

print(f"{CYAN}PYLON // INTRUSION DETECTION{RESET}",
      flush=True)

for line in sys.stdin:
    try:
        event = json.loads(line)
    except (ValueError, TypeError):
        continue

    if event.get("event_type") != "alert":
        continue

    alert = event.get("alert") or {}

    if not isinstance(alert, dict):
        continue

    try:
        priority = int(alert.get("severity", 0))
    except (ValueError, TypeError):
        priority = 0

    counts[priority] += 1

    color, label = {
        1: (RED, "P1 | HIGH"),
        2: (YELLOW, "P2 | MEDIUM"),
        3: (CYAN, "P3 | LOW"),
        4: (GREY, "P4 | VERY LOW")
    }.get(priority, (WHITE, "UNCLASSIFIED"))

    timestamp = safe(event.get("timestamp"))[11:19]
    signature = safe(alert.get("signature"))
    category = safe(alert.get("category"))
    sid = safe(alert.get("signature_id"))
    revision = safe(alert.get("rev"))
    action = safe(alert.get("action")).upper()
    proto = safe(event.get("proto"))
    app = safe(event.get("app_proto"))

    src = endpoint(
        event.get("src_ip"),
        event.get("src_port")
    )

    dst = endpoint(
        event.get("dest_ip"),
        event.get("dest_port")
    )

    print(
        f"\n{GREY}{timestamp or '--:--:--'}{RESET} "
        f"{color}{label}{RESET}"
    )

    print(f"{color}{signature}{RESET}")

    if category:
        print(f"{GREY}CLASS: {category}{RESET}")

    print(f"{GREY}SID: {sid} REV: {revision}{RESET}")

    if proto or app:
        print(f"{CYAN}{proto} {app}{RESET}")

    if src and dst:
        print(f"{WHITE}{src} ->{RESET}")
        print(f"{WHITE}  {dst}{RESET}")

    if action:
        action_color = (
            RED if action == "BLOCKED" else WHITE
        )
        print(
            f"{GREY}ACTION:{RESET} "
            f"{action_color}{action}{RESET}"
        )

    print(
        f"{GREY}SESSION COUNTERS:{RESET} "
        f"{RED}P1:{counts[1]}{RESET} "
        f"{YELLOW}P2:{counts[2]}{RESET} "
        f"{CYAN}P3:{counts[3]}{RESET} "
        f"{GREY}P4:{counts[4]}{RESET}"
    )

    print(f"{GREY}{'-' * 30}{RESET}", flush=True)
