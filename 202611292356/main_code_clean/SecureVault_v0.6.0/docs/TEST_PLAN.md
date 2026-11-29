# Final Test Plan — SecureVault v6.0.0

## Execution policy

Feature implementation is completed before running the test batch. The single canonical test runner is `scripts/test_all.ps1`. Do not execute individual test commands during feature implementation. The runner writes one JSON result file: `test_validation/SecureVault_test_results.json`.

## Automated checks in the one-shot runner

- Rust formatting check.
- Workspace `cargo check --all-targets`.
- Workspace unit, integration and documentation tests.
- Clippy with warnings denied.
- Release workspace build.
- CLI version/info/help smoke checks.
- GUI dependency install, TypeScript/Vite build and Tauri backend compile check.
- Optional cargo-audit, cargo-deny and cargo-fuzz availability/smoke checks.
- Explicit `BLOCKED` results for WinFsp, FUSE3 and macFUSE integration until those adapters exist.

## Required behavioral coverage in the Rust tests

### Crypto and format

- Format-v2 fixture compatibility.
- Format-v3 AES-GCM round trip and wrong-password rejection.
- Key Slot wrap/unwrap, duplicate IDs, max slot count, add/remove/replace.
- v2-to-v3 password migration, including v2 add-slot preserving the original password.
- Cascade4 experimental per-layer round trip and tamper rejection.
- Header/record tampering, bad lengths, truncation, terminal tag and trailing data.
- Range reads validate selected record tags, terminal record and exact framing length.

### Archive

- Multiple files/folders, nested directories, empty files and Unicode names.
- List, verify, single-file extraction and full extraction.
- Traversal, absolute/drive paths, links/special entries, duplicate names, case-fold conflicts and file/directory collisions.
- Existing destination refusal and staging cleanup on ordinary failures.

### Vault

- Encrypted manifest and object-blob round trip.
- Capacity limits, CRUD, rename/move, offset write, truncate and range read.
- Wrong password, missing object, malformed manifest, object tampering and object-ID mismatch.
- Single-writer lock behavior.
- Password change across generations.
- Optimize must sync the manifest before deleting orphan objects.
- Crash/power-loss injection at blob publication, manifest publication and cleanup boundaries.

## Platform/release verification

- WinFsp, FUSE3 and macFUSE are not implemented in this source archive and therefore cannot pass mount tests.
- Cross-platform format interoperability requires actual Windows and Ubuntu runs; macOS only if it is formally included in scope.
- Dependency/license/vulnerability review, SBOM, installer signing, fuzzing campaign and independent cryptographic review remain release gates.

## Result semantics

Each check is recorded as `PASS`, `FAIL` or `BLOCKED`, with command, exit code, elapsed time, stdout, stderr and artifact paths. Overall status is `FAIL` if any check fails, otherwise `BLOCKED` if any required check is blocked, otherwise `PASS`. The JSON file is the sole consolidated report.
