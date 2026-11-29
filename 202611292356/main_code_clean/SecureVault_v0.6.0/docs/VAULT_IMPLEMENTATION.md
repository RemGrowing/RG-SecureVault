# SecureVault Vault Core — v6.0.0 Encrypted Object Store

## Architecture

The v6 Vault implementation replaces the v0.5 plaintext working-tree snapshot prototype.

- The Vault manifest is stored as a Format-v3 encrypted container.
- File contents are stored as independent Format-v3 encrypted blob containers.
- The manifest stores relative paths, entry types, sizes, random blob IDs, generation, and capacity policy.
- Host-side blob names are random identifiers and do not expose the plaintext file name or directory path.
- The manifest is the commit point. New blobs are persisted before the new encrypted manifest is atomically published.
- Generation directories isolate the current manifest view from orphaned blobs. `optimize` removes unreferenced content after the current generation has been verified.
- File range reads authenticate only the required records and bind the expected blob container ID and logical file size to the authenticated manifest entry.

## Implemented API

Create/open, status, direct-child listing, create file/directory, streaming write, file read, bounded byte-range read, offset write, truncate, remove file/directory, rename/move, fixed-capacity resize, dynamic maximum update, password change, full verification, optimize, sync, and unmount.

The service uses an OS-level exclusive lock file to prevent multiple writable instances from opening the same Vault concurrently.

## Commit and recovery model

A content mutation writes a new immutable blob to the active generation. The service then serializes and encrypts the new manifest and atomically replaces the existing manifest. The manifest generation and blob IDs define which objects are live. If the process exits before manifest publication, the old manifest remains authoritative and any newly written unreferenced blobs can be removed by `optimize`.

This implementation does **not** use the explicit append-only Journal Transaction Record and Commit Record protocol originally described in Technical Specification v1.0. It uses an encrypted-manifest commit point instead. That design difference must remain visible in release notes and must undergo crash/power-loss review before production claims.

## Security properties and limits

- File contents and manifest paths are encrypted at rest in the Vault data layout.
- No plaintext directory tree is unpacked onto the host filesystem while the v6 Vault is open.
- Plaintext still exists transiently in process memory and can be exposed by a compromised host, swap, hibernation, crash dumps, or user copies.
- The manifest is size-bounded before deserialization. Path normalization rejects absolute paths, traversal, Windows drive/alternate-stream syntax, and invalid components. The manifest rejects case-folded collisions and file-as-parent conflicts for portable behavior.
- Range reads are bounded to 64 MiB per API call.
- Standard file deletion is not secure erasure; orphaned blobs are cleaned as logical storage reclamation, not a physical sanitization guarantee.

## Important missing components

- No WinFsp, Linux FUSE3, or macFUSE adapter is included. This is a Core object store, not a mounted OS drive.
- Full append-only journaling is not implemented.
- v0.5 legacy snapshot migration is not implemented. The older layout is rejected with an explicit migration-required error.
- The durability model has not yet passed a power-loss or forced-termination campaign.

Do not market this Core as a production-complete encrypted virtual drive until those items are closed and independently reviewed.
