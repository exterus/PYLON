#!/usr/bin/env python3

import sys
import json
import re
from datetime import datetime, timezone

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
YELLOW = "\033[1;33m"
RED = "\033[1;31m"
pylon_operator = "\033[1;35m"
GREY = "\033[90m"
WHITE = "\033[37m"
RESET = "\033[0m"

def safe(value):
    if value is None:
        return ""
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f]", "", str(value)
    )

def fingerprint(value):
    if isinstance(value, dict):
        return safe(value.get("hash") or value.get("string"))
    return safe(value)

def field(label, value, color=CYAN):
    value = safe(value)
    if value:
        print(
            f"{color}{label:<12}{RESET} "
            f"{WHITE}{value}{RESET}",
            flush=True
        )

print(f"{CYAN}PYLON // TLS FINGERPRINTS{RESET}",
      flush=True)

for line in sys.stdin:
    try:
        event = json.loads(line)
    except (ValueError, TypeError):
        continue

    if event.get("event_type") != "tls":
        continue

    tls = event.get("tls") or {}

    if not isinstance(tls, dict):
        continue

    timestamp = safe(event.get("timestamp"))[11:19]
    version = safe(tls.get("version") or "UNKNOWN")

    color = WHITE

    if version in ("TLS 1.3", "TLS 1.2"):
        color = GREEN
    elif version in ("TLS 1.1", "TLS 1.0"):
        color = YELLOW
    elif version.startswith("SSL"):
        color = RED

    print(
        f"\n{GREY}{timestamp or '--:--:--'}{RESET} "
        f"{color}{version}{RESET}",
        flush=True
    )

    field("SNI", tls.get("sni"))

    src = safe(event.get("src_ip"))
    dst = safe(event.get("dest_ip"))

    if src and dst:
        print(
            f"{GREY}{src} -> {dst}{RESET}",
            flush=True
        )

    field("JA3", fingerprint(tls.get("ja3")), pylon_operator)
    field("JA3S", fingerprint(tls.get("ja3s")), pylon_operator)
    field("JA4", fingerprint(tls.get("ja4")), pylon_operator)

    field("SUBJECT", tls.get("subject"))
    field("ISSUER", tls.get("issuerdn"))
    field("SERIAL", tls.get("serial"))
    field("CERT HASH", tls.get("fingerprint"), pylon_operator)
    field("VALID FROM", tls.get("notbefore"))
    field("VALID UNTIL", tls.get("notafter"))

    expiry = tls.get("notafter")

    if expiry:
        try:
            expires = datetime.fromisoformat(
                str(expiry).replace("Z", "+00:00")
            )

            if expires.tzinfo is None:
                expires = expires.replace(
                    tzinfo=timezone.utc
                )

            remaining = (
                expires - datetime.now(timezone.utc)
            ).total_seconds()

            if remaining < 0:
                print(
                    f"{RED}CERTIFICATE EXPIRED{RESET}",
                    flush=True
                )
            elif remaining < 30 * 86400:
                print(
                    f"{YELLOW}CERTIFICATE EXPIRING "
                    f"WITHIN 30 DAYS{RESET}",
                    flush=True
                )

        except (ValueError, TypeError, OverflowError):
            pass

    print(f"{GREY}{'-' * 30}{RESET}", flush=True)
