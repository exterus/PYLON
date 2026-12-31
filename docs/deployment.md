# Deployment record

For each installation record the approved tag, resolved commit, component versions, deployment date in UTC, operator, configuration revision and rollback reference privately.

Before deployment compare the installed files with their approved manifests. Stop on unexplained drift. Preserve a matching rollback set of files and manifests. Test the upgrade in a disposable VM.

After installation verify services, timer triggers, audit verdict, evidence checks and synthetic alert handling. Review new fingerprints against the approved change list before accepting them. If verification fails, restore the previous approved set and repeat checks. Preserve evidence and audit history across rollback.

See [release procedure](release-process.md).
