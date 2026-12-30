#!/usr/bin/env python3
"""Record only structured, redacted audit failure events."""
import datetime
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import uuid
from pathlib import Path

STATE = Path("/var/lib/pylon-audit")
EVENTS = STATE / "events"
AUDIT = "pylon-audit.service"
PROBE = re.compile(r"pylon-audit-probe-[0-9]+-[0-9]+\.service\Z")
RESULTS = {"exit-code", "signal", "core-dump", "timeout", "watchdog",
           "resources", "protocol", "start-limit-hit", "oom-kill"}


def matches_manifest(name):
    try:
        r = subprocess.run(["/usr/bin/sha256sum", "--check", "--strict", "--status",
                            str(STATE / name)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=60, check=False)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def event_for(unit, env, verify):
    test = bool(PROBE.fullmatch(unit))
    if unit != AUDIT and not test:
        raise ValueError("Unexpected source unit")
    if env.get("MONITOR_UNIT") != unit:
        raise ValueError("Missing or mismatched systemd failure context")
    result = env.get("MONITOR_SERVICE_RESULT", "")
    if result == "success":
        raise ValueError("Success does not generate a failure event")
    result = result if result in RESULTS else "unknown"
    status = env.get("MONITOR_EXIT_STATUS", "")
    status = int(status) if re.fullmatch(r"[0-9]{1,3}", status) else None
    if status is not None and status > 255:
        status = None
    runtime = scheduler = None
    if test:
        action, level, severity = "alert_pipeline_test", "info", 0
    else:
        runtime = verify("baseline/runtime.sha256")
        scheduler = verify("scheduler.sha256")
        if not runtime or not scheduler:
            action, level, severity = "integrity_check_failed", "error", 8
        elif result == "exit-code" and status == 2:
            action, level, severity = "audit_check_failed", "error", 7
        else:
            action, level, severity = "audit_execution_failed", "error", 7
    invocation = env.get("MONITOR_INVOCATION_ID", "")
    invocation = invocation if re.fullmatch(r"[0-9a-f]{32}", invocation) else None
    return {
        "@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "event": {"id": str(uuid.uuid4()), "kind": "event" if test else "alert",
                  "action": action, "outcome": "failure",
                  "category": ["configuration"], "type": ["error"], "severity": severity},
        "log": {"level": level},
        "service": {"name": "pylon-audit"},
        "pylon": {"test": test, "source_unit": unit, "service_result": result,
                  "exit_status": status, "invocation_id": invocation,
                  "runtime_manifest_verified": runtime, "scheduler_manifest_verified": scheduler},
    }


def append_event(event):
    data = (json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(EVENTS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
            raise PermissionError("Event directory custody mismatch")
        out = os.open("audit-events.ndjson", os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                      os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=fd)
        try:
            st = os.fstat(out)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                    or stat.S_IMODE(st.st_mode) != 0o600):
                raise PermissionError("Event file custody mismatch")
            fcntl.flock(out, fcntl.LOCK_EX)
            view = memoryview(data)
            while view:
                n = os.write(out, view)
                if n <= 0:
                    raise OSError("Short event write")
                view = view[n:]
            os.fsync(out)
            os.fsync(fd)
        finally:
            os.close(out)
    finally:
        os.close(fd)
    print(data.decode().strip())


def self_test():
    fake = {"MONITOR_UNIT": AUDIT, "MONITOR_SERVICE_RESULT": "exit-code",
            "MONITOR_EXIT_STATUS": "2"}
    assert event_for(AUDIT, fake, lambda _: True)["event"]["action"] == "audit_check_failed"
    assert event_for(AUDIT, fake, lambda _: False)["event"]["action"] == "integrity_check_failed"
    probe = "pylon-audit-probe-123-456.service"
    test = event_for(probe, {"MONITOR_UNIT": probe, "MONITOR_SERVICE_RESULT": "exit-code"},
                     lambda _: (_ for _ in ()).throw(AssertionError("Probe called real verifier")))
    assert test["pylon"]["test"] and test["event"]["kind"] == "event"
    assert json.loads(json.dumps(test)) == test
    try:
        event_for(AUDIT, {"MONITOR_UNIT": "wrong.service"}, lambda _: True)
    except ValueError:
        pass
    else:
        raise AssertionError("Mismatched source accepted")
    try:
        event_for(AUDIT, {"MONITOR_UNIT": AUDIT, "MONITOR_SERVICE_RESULT": "success"}, lambda _: True)
    except ValueError:
        pass
    else:
        raise AssertionError("Success accepted as failure")
    print("PASS: policy, integrity, probe and context regression fixtures")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 2 and os.geteuid() == 0:
        try:
            append_event(event_for(sys.argv[1], os.environ, matches_manifest))
        except (OSError, ValueError):
            print("FAIL: Could not safely record systemd-context audit event", file=sys.stderr)
            sys.exit(2)
    else:
        sys.exit("Use the systemd handler or --self-test")
