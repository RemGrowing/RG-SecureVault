# SecureVault Vault Core — v0.5.0 Development Prototype

## Scope implemented

The current `svlt-vault` crate implements a single-writer snapshot Core API:

- fixed or dynamic logical capacity metadata;
- create/open;
- list, create file/directory, full-file read/write, byte-range read, offset write, truncate, delete, rename;
- usage/status reporting;
- increase fixed logical capacity and update dynamic maximum;
- password change by writing and verifying a new full encrypted snapshot (this is not DEK rewrapping);
- sync, optimize, and unmount;
- cross-process exclusive locking using OS file locks;
- a verified new encrypted snapshot before replacing the current container;
- recovery of the previous snapshot if a crash leaves the container path missing after the old snapshot was moved to its backup path.

The persisted snapshot uses `svlt-archive`; each commit writes a complete encrypted archive and verifies it before replacement.

## Critical limitations

This is not the final Vault architecture in the technical specification.

1. The service materializes a private plaintext directory tree while open. Although temporary directories use restricted permissions where supported and are removed on normal drop, plaintext may be written to the host filesystem and may remain after abrupt termination. This creates a substantially larger residual-data risk than a direct encrypted-record store.
2. Every sync rewrites the complete snapshot. There is no append-only record store, authenticated Journal record, Commit Record, per-object chunk index, or random-access read/write engine.
3. The API is single-writer. It is not designed for concurrent handles or concurrent readers.
4. The Vault Core is not mounted into Windows Explorer, Linux file managers, or macOS Finder.
5. The CLI and development GUI expose Vault CRUD and management operations, but there is no OS filesystem protocol adapter or mount operation.

This prototype must not be described as a completed or production-ready encrypted virtual drive. The next Vault phase must replace the plaintext working tree with a storage engine that authenticates and encrypts records directly and provides crash-consistent transactional commits.
