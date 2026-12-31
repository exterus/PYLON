# PYLON changelog

Inventory checked 2026-12-30. Dates for commits use UTC. GitHub Release publication is unverified.

## Unreleased

### develop

- 2026-12-30 · [e083bf1](https://github.com/exterus/PYLON/commit/e083bf1a65a7f6258e5ed3462f6102009fa00c65) introduced restricted evidence ingestion, normalization and defensive telemetry.
- 2026-12-30 · [087bdf5](https://github.com/exterus/PYLON/commit/087bdf5c2f882be13b12666e6a73f3086e4e1134) merged wireless firewall isolation (#2).
- 2026-12-30 · [4f4815b](https://github.com/exterus/PYLON/commit/4f4815b52c3fef2786eda6274fe5f365083236e2) merged scheduled integrity audits and local failure alerts (#4). Auditor version 0.1.1 is component-specific.

### main

- 2026-12-30 · [223ff69](https://github.com/exterus/PYLON/commit/223ff69fb4e0e3a3045e4a1108eeda4ad05cef92) merged wireless firewall isolation (#3). The controller scopes changes to its own table. LISTEN restricts locally generated IPv4/IPv6 output on PYLON. Raw link-layer transmission is outside that protection.

### Pending review — outside both branch tips

The LISTEN recovery patches address @cschanhniem’s review on #3. They clarify firewall scope, add successful LISTEN coverage and attempt conditional link recovery while retaining the block on failure. Recovery may cause NetworkManager to reconnect. It does not restore the prior MAC or connection.

Lab results reported for the patched worktrees on the tips above include seven regression tests per branch, three isolated kernel transaction checks and clean changed-file Gitleaks scans. Four pre-existing curl-auth-user findings remain in the full main scan. Physical AWUS1900 recovery is unverified.

## v0.3
The remote advertised one annotated tag. The local tag listing shows 2026-07-24 and the subject “PYLON baseline - hostname, prompt, Docker, Git configured”. Tag object `32dfb1ff18ede1c3feb238c71d552fe60f4030cf` points to the commit below. The tag listing date and UTC commit date describe different metadata.

[Tag target](https://github.com/exterus/PYLON/commit/78b163ab34f49e24d71bdfdbb5ac6bb2b7c82ae7) · 2026-07-25 · Configure hostname, prompt, and PYLON baseline.

This target is six commits behind the recorded main tip. It is outside develop’s ancestry. Earlier platform version numbers remain unassigned in this record.
