# SecureVault v0.3.0 — Implementation Status

**Software version:** 0.3.0  
**Container format:** v2  
**Release classification:** Development / validation

## Implemented in this source tree

- AES-256-GCM chunked authenticated encryption.
- Argon2id v1.3 and HKDF-SHA-256 key derivation.
- OS CSPRNG-generated container ID, salt, and nonce prefix.
- Fixed 128-byte format-v2 header and strict field validation.
- Short-read-safe chunk filling and retry of interrupted reads.
- Terminal authentication record and trailing-byte rejection.
- Temporary-file file API and no-overwrite publication.
- CLI: version, info, inspect, encrypt, decrypt.
- Unit tests for round trips, tampering, wrong passwords, boundary sizes, short reads, interrupted reads, and malformed terminal data.

## Known limitations

- GUI is not implemented.
- Archive and virtual-drive crates remain placeholders.
- Serpent, Twofish, Camellia, and cipher cascades are not implemented.
- No resumable encryption.
- No completed fuzzing campaign.
- No independent cryptographic audit.
- Cross-platform source compatibility is intended, but Windows/Linux/macOS must each be tested before claiming support.
- Power-loss durability and secure deletion are not guaranteed.

## Release gate

Do not call v0.3.0 validated until the complete test script, CLI round trip, compatibility fixture tests, and platform-specific checks have been run on the target environment.
