# Changelog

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
