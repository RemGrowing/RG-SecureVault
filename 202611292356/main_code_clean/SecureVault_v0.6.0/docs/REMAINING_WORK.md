# SecureVault v6.0.0 — Remaining Work and Release Blockers

This register distinguishes source code currently present from functionality that is not implemented or not verified. “All source files created” is not equivalent to “feature complete”.

## P0 — Must complete before claiming the target product is complete

- [ ] Implement and integrate the Windows WinFsp filesystem adapter.
- [ ] Implement and integrate the Linux FUSE3 filesystem adapter.
- [ ] Implement and validate macOS/macFUSE support, or formally defer macOS from the supported OS matrix.
- [ ] Implement an actual mount lifecycle: mount, unmount, read-only mode, flush/fsync, safe shutdown, and busy/open-handle handling.
- [ ] Complete persistent crash-recovery design and injection tests for Vault commits. Current encrypted manifest commit-point design must be reviewed against the stated durability guarantees.
- [ ] Add explicit migration tooling for v0.5 legacy Vault snapshots, or clearly document that manual export/recreate is required.
- [ ] Complete Tauri integration for all supported Archive and Vault operations, including errors, progress, cancellation, and safe password handling.
- [ ] Verify all Rust and Tauri source by compiling and running the one-shot test suite on Windows and Linux.

## P1 — Security and reliability

- [ ] Review Format-v3 byte layout and every authenticated field independently.
- [ ] Verify key-slot rewrap, add/remove, and v2 migration against independent vectors and failure cases.
- [ ] Review nonce/counter bounds, record framing, truncation, terminal-record handling, and trailing-data handling.
- [ ] Independently review the Cascade4 design and each cipher implementation; conduct timing/side-channel assessment. Until then keep Cascade4 explicitly experimental.
- [ ] Replace plaintext temporary archive staging with a bounded streaming pipeline, or document the residual risk and offer an explicit secure-workspace policy.
- [ ] Add fuzzing for format parser, manifest parser, archive parser/path validation, and CLI argument boundaries.
- [ ] Add power-loss/forced-termination and filesystem-specific durability tests.
- [ ] Add dependency, license, vulnerability, and SBOM automation.

## P2 — Product polish and release packaging

- [ ] Complete GUI password-slot management (basic list/add/remove UI is present) and settings/security screens.
- [ ] Add robust GUI progress, cancellation, and operation-state UX.
- [ ] Add accessibility and keyboard-navigation review.
- [ ] Add signed Windows installer, Linux packages, and macOS signed/notarized distribution if supported.
- [ ] Complete user manual, recovery guide, migration guide, and release notes.
- [ ] Add versioned fixtures and bidirectional cross-platform container compatibility tests.

## Deliberately deferred / not claimed

- Native OS drive mounting is not included in this source archive.
- The current Vault is encrypted object storage, not an OS-mounted filesystem.
- The current Vault commit architecture is immutable encrypted blobs plus an encrypted-manifest commit point; it does not implement the exact append-only Journal and Commit Record record schema from the original specification.
- Independent security review cannot be replaced by automated tests.
