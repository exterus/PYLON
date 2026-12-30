#!/usr/bin/env python3

import sys
import json
import re

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
YELLOW = "\033[1;33m"
RED = "\033[1;31m"
pylon_operator = "\033[1;35m"
GREY = "\033[90m"
WHITE = "\033[37m"
RESET = "\033[0m"

def safe(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "",
                  str(value or ""))

print(f"{CYAN}PYLON // DNS INTELLIGENCE{RESET}",
      flush=True)

for line in sys.stdin:
    try:
        event = json.loads(line)
    except (ValueError, TypeError):
        continue

    kind = event.get("event_type")

    if kind not in ("dns", "mdns"):
        continue

    dns = event.get(kind) or event.get("dns") or {}

    if not isinstance(dns, dict):
        continue

    timestamp = safe(event.get("timestamp"))[11:19]
    dtype = safe(dns.get("type") or "event").upper()
    rcode = safe(dns.get("rcode")).upper()

    if kind == "mdns":
        color = pylon_operator
        label = f"MDNS {dtype}"
    elif dtype == "QUERY":
        color = CYAN
        label = "QUERY"
    else:
        label = "RESPONSE" if dtype == "ANSWER" else dtype
        color = {
            "NOERROR": GREEN,
            "NXDOMAIN": YELLOW,
            "SERVFAIL": RED,
            "REFUSED": RED,
            "FORMERR": RED
        }.get(rcode, WHITE)

    print(
        f"\n{GREY}{timestamp or '--:--:--'}{RESET} "
        f"{color}{label} {rcode}{RESET}",
        flush=True
    )

    records = []

    if dns.get("rrname"):
        records.append(dns)

    for field in ("queries", "answers"):
        entries = dns.get(field, [])
        if isinstance(entries, list):
            records.extend(
                x for x in entries if isinstance(x, dict)
            )

    seen = set()

    for record in records:
        name = safe(record.get("rrname"))
        rtype = safe(record.get("rrtype"))
        data = safe(record.get("rdata"))

        key = (name, rtype, data)

        if key in seen:
            continue

        seen.add(key)

        if name:
            print(f"{CYAN}{rtype:<6}{RESET} "
                  f"{WHITE}{name}{RESET}", flush=True)

        if data:
            print(f"  {GREEN}-> {data}{RESET}",
                  flush=True)

    src = safe(event.get("src_ip"))
    dst = safe(event.get("dest_ip"))

    if src and dst:
        print(f"{GREY}{src} -> {dst}{RESET}",
              flush=True)
