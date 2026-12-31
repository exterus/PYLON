#!/usr/bin/env python3
"""Synthetic checks for the source-only assurance module."""
import importlib.util
import io
from contextlib import redirect_stdout
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1] / "modules" / "defensive-telemetry"
BIN = ROOT / "bin"
UNITS = ROOT / "examples" / "systemd"


def load(name):
    spec = importlib.util.spec_from_file_location("test_module", BIN / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


class AssuranceTests(unittest.TestCase):
    def test_self_tests(self):
        for name in ("pylon-audit.py", "pylon-audit-alert.py"):
            with self.subTest(script=name):
                subprocess.run([sys.executable, str(BIN / name), "--self-test"],
                               check=True, timeout=30)

    def test_audit_exit_contract(self):
        audit = load("pylon-audit.py")
        for statuses, code in [(["PASS"], 0), (["WARN"], 1), (["SKIP"], 1),
                               (["FAIL"], 2), (["WARN", "FAIL"], 2)]:
            with self.subTest(statuses=statuses):
                report = audit.Report()
                for status in statuses:
                    report.add(status, "synthetic", "test fixture")
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(report.render(as_json=True), code)

    def test_event_classification_and_redaction(self):
        alert = load("pylon-audit-alert.py")
        context = {"MONITOR_UNIT": alert.AUDIT,
                   "MONITOR_SERVICE_RESULT": "exit-code",
                   "MONITOR_EXIT_STATUS": "2",
                   "MONITOR_INVOCATION_ID": "not-a-valid-invocation-id",
                   "UNRELATED_ENV": "SYNTHETIC_NOT_FOR_OUTPUT"}
        event = alert.event_for(alert.AUDIT, context, lambda _: True)
        self.assertEqual(event["event"]["action"], "audit_check_failed")
        self.assertIsNone(event["pylon"]["invocation_id"])
        self.assertNotIn("SYNTHETIC_NOT_FOR_OUTPUT", json.dumps(event))
        self.assertEqual(alert.event_for(alert.AUDIT, context, lambda _: False)
                         ["event"]["action"], "integrity_check_failed")
        context["MONITOR_EXIT_STATUS"] = "4"
        self.assertEqual(alert.event_for(alert.AUDIT, context, lambda _: True)
                         ["event"]["action"], "audit_execution_failed")

    def test_unit_contract(self):
        audit = (UNITS / "pylon-audit.service.example").read_text()
        self.assertIn("SuccessExitStatus=1", audit)
        self.assertIn("baseline/runtime.sha256", audit)
        self.assertIn("scheduler.sha256", audit)
        self.assertIn("ProtectSystem=strict", audit)
        template = (UNITS / "pylon-audit-alert@.service.example").read_text()
        self.assertIn("PrivateNetwork=yes", template)
        self.assertIn("ReadWritePaths=/var/lib/pylon-audit/events", template)
        self.assertIn("alert.sha256", template)
        self.assertIn("OnFailure=pylon-audit-alert@%n.service",
                      (UNITS / "pylon-audit.service.d/20-alerts.conf.example").read_text())
        self.assertIn("OnCalendar=hourly",
                      (UNITS / "pylon-audit.timer.example").read_text())


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main(verbosity=2)
