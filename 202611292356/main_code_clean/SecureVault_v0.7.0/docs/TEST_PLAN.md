# Final Test Plan — SecureVault v0.7.0

## Automated checks

The canonical runner is `scripts/test_all.ps1`. It records Rust formatting, workspace check/test/Clippy/release build, CLI smoke checks, GUI build/backend check, and optional dependency/Fuzz tooling in `test_validation/SecureVault_test_results.json`. Missing tools and native mounts are `BLOCKED`, never `PASS`.

## Required behavior coverage

### Crypto and format

- Format-v2 fixture compatibility and Format-v3 AES-GCM round trips.
- Key Slot bounds, add/remove/replace, wrong passwords, modified headers/records, truncation, terminal records, and trailing-data rejection.
- Cascade4 must reject encrypt/decrypt in v0.7.0 until the Serpent key-size mismatch is fixed and independently reviewed.

### Archive

- Files/folders, empty files, Unicode paths, list/verify/extract and bounded-memory visitor.
- Traversal, absolute/drive paths, special entries, duplicate/case-fold conflicts, malformed lengths and compressed-stream errors.
- Confirm no complete Archive plaintext payload is written as an intermediate temp file. Verify intended extraction outputs remain staged and are not published on authentication failure.

### Vault and migration

- Encrypted manifest/blob round trip, CRUD, capacity, range reads, lock behavior, wrong password, corruption and ID mismatch.
- Journal transaction/commit ordering, stale-checkpoint recovery, incomplete trailing transaction handling, invalid authenticated record rejection, password-change epoch rotation, and optimize/compaction.
- v0.5 snapshots: metadata modes, empty/nested/Unicode files, wrong password, malformed paths, output collision, content verification, and source retention.
- Future platform testing must inject failure around blob publication, journal transaction, commit record, checkpoint publication, compaction and cleanup.

## Platform and security verification

- Native WinFsp, FUSE3, and macFUSE mounts are not implemented in this preview; integration results remain `BLOCKED`.
- Windows-only local unit tests do not establish Linux/macOS interoperability or power-loss semantics.
- Fuzz harness scaffolding does not establish a fuzzing campaign. Independent Cascade4 review, independent security audit, SBOM/signing, and formal package verification remain release gates.

## Result semantics

Each check is recorded as `PASS`, `FAIL` or `BLOCKED` with command, exit code, duration, stdout, stderr and artifacts. Overall result is `FAIL` if any check fails, otherwise `BLOCKED` if any required check is blocked, otherwise `PASS`.
