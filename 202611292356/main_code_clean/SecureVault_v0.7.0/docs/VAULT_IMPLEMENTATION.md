# SecureVault Vault Core — v0.7.0 Encrypted Object Store

## Architecture

The v6 Vault implementation replaces the v0.5 plaintext working-tree snapshot prototype.

- The Vault manifest is stored as a Format-v3 encrypted container.
- File contents are stored as independent Format-v3 encrypted blob containers.
- The manifest stores relative paths, entry types, sizes, random blob IDs, generation, and capacity policy.
- Host-side blob names are random identifiers and do not expose the plaintext file name or directory path.
- New blobs are persisted before an encrypted Journal Transaction and matching Commit record are appended and synchronized. The encrypted manifest is a checkpoint, not the commit point.
- Generation directories isolate the current manifest view from orphaned blobs. `optimize` removes unreferenced content after the current generation has been verified.
- File range reads authenticate only the required records and bind the expected blob container ID and logical file size to the authenticated manifest entry.

## Implemented API

Create/open, status, direct-child listing, create file/directory, streaming write, file read, bounded byte-range read, offset write, truncate, remove file/directory, rename/move, fixed-capacity resize, dynamic maximum update, password change, full verification, optimize, sync, and unmount.

The service uses an OS-level exclusive lock file to prevent multiple writable instances from opening the same Vault concurrently.

## Commit and recovery model

A content mutation writes immutable encrypted blobs first. `sync` then serializes the candidate manifest, appends an encrypted Journal Transaction record, synchronizes it, appends its matching encrypted Commit record, synchronizes it, and finally publishes the encrypted manifest checkpoint. Each record binds the journal epoch, sequence, transaction ID, and manifest payload hash. The transaction payload is bounded and authenticated by the Format-v3 container; the Commit record is separately authenticated.

Open validates the checkpoint and scans the journal. A complete authenticated Commit newer than the checkpoint is replayed and checkpointed. An incomplete trailing frame or transaction without a Commit is ignored; a complete malformed/authentication-failed frame is rejected. `optimize` syncs, compacts the journal to its latest committed state, then removes unreferenced blobs. Password rotation starts a new journal epoch and sequence.

The checkpoint and journal are local files. This design does not prevent an attacker from replacing both with older valid state. Unit coverage tests stale-checkpoint replay; no power-loss, forced-termination, or cross-filesystem durability campaign has run. These behaviors are not a production durability certification.

## Security properties and limits

- File contents and manifest paths are encrypted at rest in the Vault data layout.
- No plaintext directory tree is unpacked onto the host filesystem while the v6 Vault is open.
- Plaintext still exists transiently in process memory and can be exposed by a compromised host, swap, hibernation, crash dumps, or user copies.
- The manifest is size-bounded before deserialization. Path normalization rejects absolute paths, traversal, Windows drive/alternate-stream syntax, and invalid components. The manifest rejects case-folded collisions and file-as-parent conflicts for portable behavior.
- Range reads are bounded to 64 MiB per API call.
- Standard file deletion is not secure erasure; orphaned blobs are cleaned as logical storage reclamation, not a physical sanitization guarantee.

## Important missing components

- No WinFsp, Linux FUSE3, or macFUSE adapter is included. This is a Core object store, not a mounted OS drive.
- v0.5 legacy snapshot migration is implemented through CLI but only synthetic fixture tests have run.
- The durability model has not yet passed a power-loss or forced-termination campaign.

Do not market this Core as a production-complete encrypted virtual drive until those items are closed and independently reviewed.
