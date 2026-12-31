# Release and deployment security

- Never include live credentials, private or public key files, authorized keys,
  host fingerprints, environment files, runtime evidence, or raw logs.
- Use dedicated least-privilege identities and independently verify server host
  keys before enrolling a collector.
- Treat all uploads as hostile until validation; keep originals separate from
  derivatives and prevent the upload account from altering archived data.
- Restrict the listener to the intended interface and source, and keep the
  manual transfer identity separate.
- Keep privileged scripts, configs, and all their parent directories controlled
  by a trusted administrator. Verify this before enabling privileged units.
- Run secret scanning and inspect the staged diff locally before each commit.
  Scanners do not prove the absence of identifiers, secrets or security defects.
- Do not publish live operational screenshots or evidence digests. Checksums
  of public source releases are different from hashes of private evidence.
- This source export is not a complete security audit of the implementation.
