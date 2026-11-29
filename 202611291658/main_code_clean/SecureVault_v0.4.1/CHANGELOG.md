# Changelog

## [0.4.1] - 2026-11-29

### Fixed
- Added cooperative Ctrl+C cancellation for CLI decryption using the `ctrlc` handler and an atomic cancellation flag.
- Decryption checks cancellation between authenticated records and before committing the destination.
- A handled cancellation returns through normal Rust control flow so `NamedTempFile` cleanup runs; no final plaintext destination is published.
- Decryption staging files now use the recognizable `.svlt-decrypt-` prefix.
- Added crypto-level and core-level cancellation tests, including staging-file cleanup assertions.

### Security limitations
- Uncatchable termination (`taskkill /F`, power loss, kernel failure, or abrupt process termination) can still leave a staging file. The prefix helps identify it but does not automatically or securely erase it.
- Standard filesystem deletion does not guarantee physical erasure on SSDs, snapshots, or journaled filesystems.
- No container-format, KDF, cipher, header, or record-framing change; v0.4.1 is intended to remain format-v2 compatible with v0.4.0 and v0.2.1.
- No independent security audit or broad cross-platform validation is claimed.

## [0.4.0] - 2026-11-29

### Added
- Full-container `verify` API and CLI command. It authenticates all data records and the terminal record without creating a plaintext output file.
- Verification tests for valid containers, incorrect passwords, and modified authenticated data.
- Two-way v0.2.1 ↔ v0.4.0 compatibility test procedure.
- Updated implementation status and validation plan.

### Changed
- Updated workspace package version to 0.4.0.
- Kept container format v2, header layout, Argon2id parameters, and HKDF context string unchanged.

### Not included / not claimed
- No archive implementation, virtual drive, GUI, Serpent, Twofish, Camellia, or cipher cascade.
- No completed fuzz campaign, cross-platform test campaign, or independent security audit.
- v0.2.1 interoperability is not considered validated until the documented two-way test passes.
