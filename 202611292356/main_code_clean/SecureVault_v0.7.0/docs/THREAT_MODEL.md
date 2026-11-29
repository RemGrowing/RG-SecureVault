# Threat Model — SecureVault v0.7.0

## Assets

- Plaintext input and exported/decrypted files.
- User passwords, KEKs, DEKs, content keys and per-layer keys.
- Format-v2/v3 headers, encrypted records, authentication tags and terminal records.
- Archive manifests, paths, file names, metadata and temporary staging files.
- Vault encrypted manifest, random blob IDs, encrypted object blobs and generation state.
- Temporary output files, output directories and the OS lock file.

## Adversaries

- A party who obtains a stored `.svlt` container or Vault object-store directory.
- A party who can modify, truncate, append to, reorder or replace container bytes.
- A party who obtains a backup or synchronized copy of encrypted data.
- A party who attempts archive path traversal or malformed record/manifest inputs.
- A local user/process attempting to open the same Vault for concurrent writes.

## Trust boundaries

- The host OS, filesystem, storage device, and RustCrypto dependencies are trusted for correct operation but may contain bugs.
- Password entry and all plaintext operations happen on the user's device.
- Format-v3 Key Slot wrapping protects the DEK at rest; unlocked keys exist in process memory while operations are active.
- The encrypted Vault manifest is authoritative for paths, file sizes and blob IDs.
- Archive extraction stages into a new destination directory or staged file and then publishes it.

## Mitigations implemented in source

- Authenticated Format-v2 legacy reader and Format-v3 AES-256-GCM content records.
- Random DEK, independently derived KEKs, AES-GCM Key Slot wrapping, bounded Argon2id profiles.
- Record AAD includes container context, counter and plaintext length; the terminal record and EOF are checked by full-stream verification.
- Key Slot additions/removals/password replacement rewrap the DEK and write a new output container.
- Archive path normalization and path registry reject traversal, unsupported entry types, duplicates and structural collisions.
- Vault encrypted manifest plus individually authenticated encrypted blobs; no plaintext working tree is extracted.
- Vault manifest size limits, path validation, per-operation range limits, exclusive writer lock, staged encrypted blobs and atomic manifest publication.
- File-level encryption/decryption uses staging and no-overwrite publication.

## Residual risks and missing mitigations

- Archive does not stage a complete plaintext archive stream. Intended extraction outputs use temporary staging and can remain after hard termination or power loss.
- Vault uses encrypted immutable blobs and encrypted append-only Journal/Commit records with a manifest checkpoint. Unit coverage exists, but crash/power-loss consistency is not certified and local rollback of all state is not prevented.
- A v0.5 snapshot migration command exists; independently generated legacy fixtures and interruption cases remain unverified.
- WinFsp, FUSE3 and macFUSE adapters are not implemented; no OS drive is mounted by this source.
- GUI progress/cancellation and complete settings/security workflows are incomplete.
- Cascade4 is disabled. The pinned Serpent API exposes a 128-bit key while the suite claims Serpent-256; enabling it before resolving this mismatch and completing independent cryptographic/side-channel review is unsafe.
- Fuzzing, OS-matrix CI, dependency/license audit, SBOM, signed packages and independent review remain pending.
- Local Windows Rust tests have run; cross-platform tests, Fuzzing campaigns, independent cryptographic review, and independent security audit remain outstanding.

## Out of scope

SecureVault does not protect a host while mounted/unlocked (native mount support is not yet present), cannot prevent a user from exporting plaintext, cannot erase all historical SSD/snapshot copies, and cannot recover forgotten passwords without a separately designed recovery secret.

## Risk disposition

Until native filesystem adapters, crash recovery validation, fuzzing and independent review are complete, SecureVault v0.7.0 must be treated as a development preview rather than a production-grade virtual-drive product.
