# Changelog

## [0.3.0] - 2026-11-29

### Added
- Format-v2 specification and security/threat/test documentation.
- Stream tests for short reads, interrupted reads, chunk boundaries, and truncated terminal records.
- Header validation for unsupported nonzero flags.
- Additional `inspect` output for file size and explicit authentication limitations.

### Changed
- Encryption now fills each data chunk across short reads and retries `Interrupted` errors.
- Trailing-byte detection retries interrupted reads.
- Kept format version 2 and the existing KDF context string for v0.2.1 compatibility.
- Made the PowerShell test script host-neutral rather than requiring one Windows Rust target.

### Not included
- No GUI, archive, virtual drive, Serpent, Twofish, Camellia, or cipher cascade.
- No completed fuzz campaign or independent security audit.
