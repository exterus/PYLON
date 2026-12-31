# Component map

| Responsibility | Source on develop |
| --- | --- |
| Module dispatch | `pylon.sh` |
| Wireless controls | `modules/wireless/wireless.sh` |
| Legacy compatibility | `scripts/pylon-legacy.sh` |
| Evidence ingestion and normalization | `modules/defensive-telemetry/bin/` |
| Audit and local failure events | [Audit guide](../modules/defensive-telemetry/AUDIT.md) |

At the recorded main revision the root script is a standalone wireless controller. Keep that distinction visible when comparing versions.

The intake account delivers bundles. Ingestion verifies payloads and publishes archives. Normalization reads archives and writes derivatives separately. The audit reports integrity and service status. Local alerts record failure events. Checksums alone do not establish sender identity.

The installed runtime has a separate lifecycle. See [deployment](deployment.md).
