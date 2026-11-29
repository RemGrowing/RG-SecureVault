# Changelog

## [0.5.0] - 2026-11-29 — Development snapshot

### Added
- Encrypted archive create/list/verify/full-directory extract/single-file extract API and CLI commands.
- Zstandard-compressed ustar archive payload protected by the existing authenticated `.svlt` format-v2 stream.
- Archive path validation, duplicate detection, symlink/special-entry rejection, expansion limits, staged extraction, and no-overwrite destination policy.
- Snapshot-based Vault Core prototype with fixed/dynamic logical capacity, CRUD operations, status, sync, resize, optimize, and unmount.
- Cross-process exclusive Vault writer lock using OS file locking.
- Platform-neutral `VirtualFs` trait and `VaultFileSystem` facade over Vault Core, including range I/O and truncate.
- Vault password change by full snapshot re-encryption, dynamic maximum updates, and generic container password change into a new output file.
- Tauri 2 + React + TypeScript development UI for Archive and Vault Core operations.
- Native open/save dialogs via the Tauri dialog plugin.
- GUI Vault controls for subdirectory listing, file/directory CRUD, rename, resize, and optimize.

### Changed
- Workspace/application version advanced to 0.5.0.
- CLI now exposes `archive` and `vault` command groups.
- Container format remains v2; the existing single-file v2 encryption/decryption path is unchanged.

### Security / implementation limitations
- Archive processing uses plaintext temporary staging files; abrupt termination may leave plaintext remnants.
- Vault Core uses a plaintext temporary working tree while open and full snapshot rewrites. It is not the specified encrypted-record/Journaling virtual drive and is not suitable for sensitive production use.
- No OS-level WinFsp/FUSE mount adapter, production-complete GUI workflow, DEK/KEK key-slot hierarchy, Cascade4, or independent audit is included.
- No test suite was run in this pass. The unified final PowerShell test runner with one JSON output file is deferred until the implementation phase is complete.

## [0.4.1] - 2026-11-29

### Fixed
- Added cooperative Ctrl+C cancellation for CLI decryption using the `ctrlc` handler and an atomic cancellation flag.
- Decryption checks cancellation between authenticated records and before committing the destination.
- Handled cancellation returns through normal Rust control flow so `NamedTempFile` cleanup runs; no final plaintext destination is published.
- Decryption staging files use the recognizable `.svlt-decrypt-` prefix.
- Added crypto-level and core-level cancellation tests, including staging-file cleanup assertions.

### Security limitations
- Uncatchable termination (force kill, power loss, kernel failure, or abrupt process termination) can still leave a staging file.
- Standard filesystem deletion does not guarantee physical erasure on SSDs, snapshots, or journaled filesystems.
- No independent security audit or broad cross-platform validation is claimed.
