# SecureVault v0.5.0 — Development Snapshot

SecureVault is a Rust-based encrypted file-container project. This snapshot advances the v0.4.1 single-file encryption prototype with encrypted multi-file archives and an experimental snapshot-based Vault Core API.

## Implemented in this snapshot

- AES-256-GCM authenticated chunk encryption.
- Argon2id password-based key derivation and HKDF-SHA-256.
- Existing 128-byte container format v2 retained; old v2 files remain readable.
- CLI single-file encrypt/decrypt/inspect/verify/info/version.
- Encrypted archive create/list/verify/single-file extract/full-directory extract.
- Encrypted container password change by re-encrypting to a distinct output path.
- Vault password change by verified full-snapshot re-encryption (not DEK rewrapping).
- Vault byte-range read, offset write, truncate, dynamic maximum updates.
- Zstandard-compressed ustar payload stored inside the encrypted `.svlt` stream; archive paths and metadata are therefore inside encrypted content.
- Archive extraction rejects absolute paths, traversal components, Windows reserved names, symlinks, hardlinks, and unsupported entry types.
- Archive extraction is staged in a new sibling directory and refuses a destination that already exists.
- Limits for archive entry count, path length, and total uncompressed size.
- Snapshot-based Vault Core API with fixed/dynamic logical capacity, create/read/write/delete/rename/list, snapshot sync, verification, resize, and optimize.
- Cross-process Vault writer lock using OS file locking.
- Platform-neutral `VirtualFs` trait and a `VaultFileSystem` adapter over the Vault Core API.
- Tauri 2 + React + TypeScript development UI for Archive and Vault Core operations, including native file/folder dialogs and Vault CRUD controls.

## Important limitations — not a production release

- The archive implementation stages a compressed plaintext archive in a temporary file before encryption. During list/verify/extract, authenticated plaintext is also staged in a temporary file. Normal cleanup is performed, but power loss or uncatchable process termination may leave plaintext staging remnants; filesystem deletion is not secure erasure.
- The Vault implementation is a snapshot-based Core prototype, not an OS-mounted virtual drive. It materializes a private plaintext working tree while open and therefore has additional plaintext-at-rest exposure. Do not use it for sensitive or irreplaceable data until it is replaced by an authenticated encrypted-record store and independently reviewed.
- The Vault backend rewrites complete snapshots and does not yet implement the specified append-only Journal/Commit Record storage engine.
- Windows WinFsp and Linux FUSE3 mount adapters are not implemented.
- macOS support is not implemented.
- GUI is a development interface, not a production product; it still lacks robust progress/cancellation UX, full settings/security screens, a native mount manager, installer/signing, and broad UI integration validation.
- DEK/KEK separation and password-change-by-DEK-rewrap are not implemented in the current v2 container format.
- Serpent, Twofish, Camellia, and Cascade4 are not implemented.
- Independent cryptographic audit, completed fuzzing, cross-platform validation, and release packaging have not been performed.
- This source snapshot has not yet been built or tested. The unified end-of-development PowerShell test runner and one-file JSON report will be added after the implementation phase is complete, as specified in the project workflow.

## Build

Core workspace build:

```powershell
cargo check --workspace --all-targets
cargo build --workspace --release
```

GUI development build (requires Node.js, Rust 1.90 or later for the Tauri dialog plugin, and Tauri platform prerequisites):

```powershell
cd apps/gui
npm install
npm run tauri dev
```

Do not treat successful compilation as security validation. The project remains development-only.

## CLI examples

```powershell
# Single-file operations
cargo run -p svlt-cli -- encrypt .\sample.txt .\sample.svlt
cargo run -p svlt-cli -- inspect .\sample.svlt
cargo run -p svlt-cli -- verify .\sample.svlt
cargo run -p svlt-cli -- decrypt .\sample.svlt .\sample-restored.txt

# Encrypted archive
cargo run -p svlt-cli -- archive create --output .\Documents.svlt .\Documents .\notes.txt
cargo run -p svlt-cli -- archive list .\Documents.svlt
cargo run -p svlt-cli -- archive verify .\Documents.svlt
cargo run -p svlt-cli -- archive extract-file .\Documents.svlt Documents\report.txt .\report.txt
cargo run -p svlt-cli -- archive extract .\Documents.svlt .\Restored

# Snapshot-based Vault Core
cargo run -p svlt-cli -- vault create .\Private.svlt --mode fixed --capacity 10737418240
cargo run -p svlt-cli -- vault status .\Private.svlt
cargo run -p svlt-cli -- vault check .\Private.svlt
cargo run -p svlt-cli -- vault resize .\Private.svlt 21474836480
cargo run -p svlt-cli -- vault optimize .\Private.svlt
cargo run -p svlt-cli -- vault change-password .\Private.svlt
cargo run -p svlt-cli -- vault set-maximum .\Private.svlt --maximum 21474836480
cargo run -p svlt-cli -- vault list .\Private.svlt
cargo run -p svlt-cli -- vault put .\Private.svlt .\report.txt Reports\report.txt
cargo run -p svlt-cli -- vault get .\Private.svlt Reports\report.txt .\restored-report.txt

# Re-encrypt a normal .svlt container under a new password; the original is retained
cargo run -p svlt-cli -- container change-password .\source.svlt .\source-new-password.svlt
```

Passwords are entered interactively and are not accepted as command-line arguments.

## Version and file-format compatibility

Application version: `0.5.0` (development snapshot). Container format remains version `2`; the header and key-derivation context have not been changed. The archive payload is a compressed tar stream encrypted by the existing v2 stream implementation. Existing v2 single-file containers remain part of the supported read path.

## Project status

See `docs/IMPLEMENTATION_STATUS.md`, `docs/ARCHIVE_IMPLEMENTATION.md`, and `docs/VAULT_IMPLEMENTATION.md`. Do not classify this prototype as production-ready.
