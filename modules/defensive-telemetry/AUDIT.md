# PYLON | Continuous security assurance

This source-only module adds an independent read-only host and evidence auditor and a local systemd failure-event producer. The example units are inert until an administrator reviews and installs them. There is no unattended installer, authenticated remote forwarding or automated remediation.

## Components

- **bin/pylon-audit.py (0.1.1):** checks dependencies, host and file custody, effective service restrictions, timer and journal health, restricted SSH and dedicated firewall structure, archive and derivative hashes, and frame-index metadata. Optional --repo compares bytes only; it does not execute Git or repository code. Output is redacted text or JSON.
- **bin/pylon-audit-alert.py:** records local structured audit failure events from bounded systemd failure context and manifest verification. Synthetic probe events are marked separately from alerts.
- **examples/systemd:** opt-in auditor, timer, alert template and OnFailure drop-in. The ingestion and normalization timer examples use a generic two-minute schedule, not exported live configuration.

## Exit codes and event classes

| Auditor status | Exit code | Scheduled behavior |
|---|---:|---|
| PASS | 0 | Success |
| REVIEW (warnings or skipped checks) | 1 | Success; review journal |
| FAIL (failed checks) | 2 | Failure; handler records an alert |

The handler distinguishes integrity_check_failed, audit_check_failed and audit_execution_failed. A synthetic probe produces alert_pipeline_test with pylon.test=true, not a production alert. Successful audits are not alert events. Independently monitor missing executions and unavailable alert handlers.

## Unprivileged verification

From the repository root:

    python3 modules/defensive-telemetry/bin/pylon-audit.py --self-test
    python3 modules/defensive-telemetry/bin/pylon-audit-alert.py --self-test
    python3 tests/test_audit_assurance.py

These use synthetic fixtures and require no host configuration, captures, network access or root privileges. The original scripts were exercised on a Linux lab, including a synthetic systemd failure probe; these example files still require site-specific integration testing.

## Deployment contract (administrator review required)

Use a disposable systemd Linux test host first. The auditor expects the restricted ingestion/normalization architecture, including /opt/pylon, /srv/pylon-ingest/incoming, the service accounts, SFTP port 2222, the dedicated inet pylon_ingest table and the evidence publication contract. These are product defaults, not runtime endpoints. Review changes to the policy if deployment requirements differ. The alert handler requires systemd support for MONITOR_* failure context.

1. Verify host account separation, ownership and effective service settings. Install reviewed source under root-owned, non-writable ancestry. Never run a privileged auditor from an operator-writable Git checkout.
2. Run the independent auditor manually. Resolve all FAIL results and document WARN/SKIP results before establishing a baseline.
3. Create /var/lib/pylon-audit as root:root mode 0700. Record the private reviewed runtime manifest at baseline/runtime.sha256, containing absolute paths of approved executable source, security-related configs, units and drop-ins. Save the audit JSON privately. Restrict baseline files to 0400 and baseline directory to 0500. Verify checksums locally.
4. Stage reviewed audit service and timer examples as their real unit names and validate with systemd-analyze verify. Record their absolute-path SHA-256 entries in a separate private scheduler.sha256, mode 0400. Start the audit service and inspect results before enabling the timer.
5. Create events beneath audit state as root:root mode 0700. Install and validate the reviewed handler and template. Record the handler and template in a private alert.sha256 manifest, mode 0400. On an isolated test host, verify a uniquely named pylon-audit-probe-<digits>-<digits>.service synthetic failing oneshot produces only a test event.
6. Preserve the scheduler manifest and pause only the audit timer while its service is idle. Install the reviewed OnFailure drop-in. Expand the scheduler manifest to include the drop-in, handler, template and alert manifest; verify exact entries. Reload systemd, test audit and restart the timer. Restore the old configuration and timer state if validation fails. Never overwrite a pre-existing installation without reviewed change control.
7. Keep runtime references, scheduler manifests, configs, logs, evidence and events outside source control. Never silently regenerate a baseline to bless drift.

## Limitations

- SHA-256 manifests detect consistency changes for listed files, not arbitrary additions, provenance or authenticity. Root can alter the verifier and reference.
- Journal samples and total hashing budget (default 2 GiB) are bounded. Unverified bundles are reported as SKIP. Plan complete evidence verification separately; frame indexes do not independently decode packets.
- SSH verification checks base policy without real login or Match-context testing. Firewall checks are structural, not a traffic test. Wireless checks do not prove RF isolation or driver compatibility.
- Events are local, root-only (0600 file in 0700 directory), not immutable. Configure retention, rotation, independent alert-delivery monitoring and access control before SIEM integration. Failed handler integrity verification may prevent local event production.
