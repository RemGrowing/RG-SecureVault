# Changelog

## 0.2.1

- Fixed mutable access to temporary staging files in `svlt-core`.
- Reborrowed staging-file handles when passing them to stream encryption/decryption.
- Removed the generic `rust-toolchain.toml` pin that overrode the user's installed Windows MSVC toolchain with the GNU host toolchain. The project now uses the developer's selected stable toolchain, preserving cross-platform host selection.
- Container format remains v0.2 (format version 2); this is a source/build correction, not a format change.

## v0.2.0

- Replaced the v0.1 placeholder crypto API with AES-256-GCM authenticated streaming encryption.
- Added Argon2id v1.3 password-based key derivation and HKDF-SHA-256 key derivation.
- Introduced `.svlt` container format version 2 with a 128-byte header.
- Added authenticated chunk records and an authenticated terminal record.
- Added CLI `encrypt` and `decrypt` commands with interactive password prompts.
- Added temporary-file staging and no-overwrite output publication.
- Added tests for round trips, wrong passwords, ciphertext/header tampering, empty input, multiple chunks, and trailing data.
- Kept archive, virtual drive, GUI, and experimental cipher cascade disabled.
