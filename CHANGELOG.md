# PYLON changelog

Inventory checked 2026-12-30. Dates for commits use UTC. GitHub Release publication is unverified.

## Unreleased

- Added a [read-only CLI installation preview](docs/install-plan.md).

### Development launcher

- Added a source VERSION file and read-only version, doctor and status commands.
- Corrected checkout instructions and identified reserved module names.
- The development label is independent of release tags and installed components.

### develop

- 2026-12-30 · [e083bf1](https://github.com/exterus/PYLON/commit/e083bf1a65a7f6258e5ed3462f6102009fa00c65) introduced restricted evidence ingestion, normalization and defensive telemetry.
- 2026-12-30 · [087bdf5](https://github.com/exterus/PYLON/commit/087bdf5c2f882be13b12666e6a73f3086e4e1134) merged wireless firewall isolation (#2).
- 2026-12-30 · [4f4815b](https://github.com/exterus/PYLON/commit/4f4815b52c3fef2786eda6274fe5f365083236e2) merged scheduled integrity audits and local failure alerts (#4). Auditor version 0.1.1 is component-specific.

### main

- 2026-12-30 · [223ff69](https://github.com/exterus/PYLON/commit/223ff69fb4e0e3a3045e4a1108eeda4ad05cef92) merged wireless firewall isolation (#3). The controller scopes changes to its own table. LISTEN restricts locally generated IPv4/IPv6 output on PYLON. Raw link-layer transmission is outside that protection.

### Wireless reliability and recovery

#### Fixed

- Added conditional adapter recovery following unsuccessful
  LISTEN transitions.
- Retained the PYLON firewall restriction during recovery.
- Accounted for previous administrative link state and
  NetworkManager ownership.
- Added explicit recovery outcome reporting.

#### Documentation

- Clarified the scope of locally generated IPv4 and IPv6
  output restrictions.
- Documented recovery limitations and possible reconnection.

#### Validation

- Seven wireless regression tests passed on each candidate.
- Four security assurance tests passed on develop.
- Three isolated kernel firewall transaction checks passed.
- Changed-file Gitleaks scans reported no findings.
- Four pre-existing Compose scanner findings remain on main.

#### Known limitations

- Physical AWUS1900 recovery remains unverified.
- Recovery does not restore the previous MAC address
  or network connection.

#### Acknowledgements

- Thanks to @cschanhniem for the independent review of
  PR #3 and recommendations concerning recovery,
  documentation accuracy and regression coverage.

## v0.3
The remote advertised one annotated tag. The local tag listing shows 2026-07-24 and the subject “PYLON baseline - hostname, prompt, Docker, Git configured”. Tag object `32dfb1ff18ede1c3feb238c71d552fe60f4030cf` points to the commit below. The tag listing date and UTC commit date describe different metadata.

[Tag target](https://github.com/exterus/PYLON/commit/78b163ab34f49e24d71bdfdbb5ac6bb2b7c82ae7) · 2026-07-25 · Configure hostname, prompt, and PYLON baseline.

This target is six commits behind the recorded main tip. It is outside develop’s ancestry. Earlier platform version numbers remain unassigned in this record.
