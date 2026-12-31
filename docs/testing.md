# Validation record

Run applicable suites as an ordinary user from a reviewed checkout.

```sh
git diff --check
python3 tests/test_wireless_firewall.py
python3 tests/test_audit_assurance.py
gitleaks dir --redact=100 .
```

The assurance suite applies to develop. Record the SHA, uncommitted patch identifier, suite counts, scanner scope and exceptions. Scan proposed commits separately. A clean changed-file scan cannot clear historical findings.

Follow [isolated kernel testing](wireless-firewall.md) in a disposable VM. Record hardware checks separately. Kernel firewall tests cannot verify driver recovery. Preserve the result of failures as well as successes.
