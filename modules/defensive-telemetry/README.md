# PYLON | Restricted evidence ingestion and defensive telemetry

A lab implementation for separating telemetry transport, evidence preservation,
offline normalization, and defensive network analysis. This is source and example
configuration, not a turnkey installer. Runtime dependencies and account permissions
must be reviewed on each deployment.

## Data flow

```
Windows collector (PktMon)
    |   ETL + PCAPNG + SHA-256 manifest
    v
Restricted SFTP listener (dedicated upload identity)
    |
    v
Incoming directory (untrusted)
    |
    v
Trusted ingestion processor (hash verification)
    |
    v
Root-owned evidence archive / private staging
    |
    v
Restricted normalization worker (no network; archive read-only)
    |
    v
Derived Ethernet PCAP + quality reports
    |
    v
Offline IDS analysis / telemetry dashboard
```

The separate manual SFTP identity remains independent of the automation identity.
The dedicated listener is intended only for the configured collector interface
and source; interactive shells, TTY allocation and forwarding are denied.
The upload directory is treated as untrusted until evidence is verified and
published. A manifest verifies consistency with the supplied digests; it does
not independently authenticate the collector or establish provenance.

## Configuration

All addresses are documentation placeholders, not usable deployment endpoints.
Map the collector and server addresses, interface names, operator and group,
paths, ports, and access policy to your deployment before testing. The
`.example` files are never automatically installed. The scripts are intentionally
distributed without executable bits and must not be run blindly. No host or
client keys, passwords, passphrases, authorization records, packet captures,
original manifests, or runtime logs are included.

## Validation and limitations

In a single full-packet capture, 1,638 original frames and 1,638 normalized
frames were counted; both original evidence files passed hash verification.
The offline analysis observed checksum warnings; those are not proof of
intrusion. Frame-count equality alone does not establish byte-for-byte fidelity.
The normalization worker runs separately from the production IDS. Published
derivatives are read-only by mode, not cryptographically immutable, and root
can still modify archives. Uploads may be modified before verified ingestion;
collection quotas, scheduling, retention, and adversarial-input testing
require further work. This is not a claim of production readiness, formal
security certification, or comprehensive detection.

## Dependencies and deployment review

Linux/systemd, OpenSSH SFTP, nftables, Python 3, Wireshark CLI tools,
Suricata, and the Python packet-processing dependencies required by the scripts.
Review package versions, directory ownership (including every ancestor of
privileged scripts), filesystem isolation, host-key verification, and resource
limits. Test in a disposable lab before deployment.

Keep the operational installation separate from the source repository.
Never copy an entire live installation or configuration directory into Git.

## Continuous security assurance

See [AUDIT.md](AUDIT.md) for the independent auditor, scheduled verification,
local failure event handler, synthetic tests and deployment contract. These are
reviewable examples, not an installer or a private baseline export.
