# PYLON release procedure

## Starting snapshot · 2026-12-30

| Ref | Commit |
| --- | --- |
| main | 223ff69fb4e0e3a3045e4a1108eeda4ad05cef92 |
| develop | 4f4815b52c3fef2786eda6274fe5f365083236e2 |
| v0.3 | 78b163ab34f49e24d71bdfdbb5ac6bb2b7c82ae7 |
| Merge base | 5ab69449cbd8b0bae3fbc0c7e8348fb7839c0012 |

The branches have 10 main-only and 21 develop-only commits. These counts include independent implementations of related firewall changes.

## Before assigning a platform version

1. Record remote tags and published GitHub releases separately. Inspect drafts and prereleases with maintainer access. Preserve existing tag names and targets.
2. Review the two wireless patches independently against their recorded bases. Update the changelog after merge. If both land before the first consolidated release, include recovery in that release.
3. Create an integration branch from main. Review the standalone pylon.sh against the develop launcher, wireless module and legacy script. Choose one supported entry point, document migration and retain main deployment assets intentionally. Inspect Compose backups and the file named Y before inclusion. Review the final tree for accidental omissions.
4. If the inventory confirms the number is available, propose 0.4.0-rc.1 in VERSION on the integration branch. Keep the auditor version independent. Reserve 0.4.1 for fixes shipped after 0.4.0.

## Candidate checks

- Record the exact candidate SHA, permissions, reviewed changes and test environment. Repeat wireless and assurance tests against the combined tree. Test firewall transactions in an isolated namespace and recovery on disposable hardware. Verify prior link state, NetworkManager ownership and retained block after failures.
- Run redacted secret scans for new commits and the full candidate tree. Document each existing finding privately and resolve or explicitly disposition it. Keep operational data, credentials, reports and private manifests outside Git.
- Exercise a clean installation, upgrade and rollback on a test VM. Record limitations and obtain release approval.

## Publication and deployment

Set VERSION to the approved final version, finalize CHANGELOG.md and rerun checks on the exact main commit to be tagged. Create a signed annotated tag and verify its signature and target. Record the full SHA in external release notes to avoid a self-referential commit. Publish checksums for distributed artifacts.

Deploy separately with a rollback copy of the prior runtime and its matching manifests. Verify the old baseline first. Review each changed hash, validate services, timers, evidence processing and alerts, then record deployment status privately. On failure restore the approved previous files and matching manifests together and repeat validation. Never move a published tag to repair a failed deployment.
