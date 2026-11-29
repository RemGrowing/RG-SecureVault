# SecureVault v6.0.0 — Development Release

SecureVault is a Rust-based encrypted file-container application targeting Windows, Ubuntu Linux, and macOS. This release consolidates the single-file encryption engine, encrypted multi-file archives, Format-v3 DEK/Key Slot management, an encrypted Vault object store, CLI operations, and a Tauri development GUI.

> **Release classification: development / pre-audit.** The source has not been compiled or tested in the current build environment. Native OS drive mounting, full GUI workflows, migration tooling, fuzzing, CI, installers, signing, and independent security review remain release blockers. Do not use this source as the sole protection for irreplaceable or highly sensitive data.

## Implemented in v6.0.0 source

### Cryptography and containers

- Legacy Format v2 read path retained for existing v2 containers.
- New Format v3 containers use a random 256-bit DEK.
- Up to four independent password Key Slots, each wrapping the DEK with AES-256-GCM.
- Argon2id profiles (`standard`, `high`, `maximum`) with strict bounds, followed by HKDF-SHA-256.
- AES-256-GCM authenticated chunk records as the standard suite.
- Cascade4 experimental suite: AES-256-CTR → Serpent-256-CTR → Twofish-256-CTR → Camellia-256-CTR, with a separately derived HMAC-SHA-256 EtM authentication layer for each cipher layer.
- Key Slot replacement, addition, and removal by rewriting the header while copying v3 payload records unchanged. The output is verified before commit.
- v2-to-v3 migration path during container password change.
- Authenticated streaming reader and authenticated random-range reader for v3.
- Staged decryption output and no-overwrite publication.

### Encrypted archives

- Create one `.svlt` archive from multiple files and folders.
- Zstandard-compressed tar payload with archive paths and metadata inside the encrypted container.
- List, verify, extract one file, or extract the complete archive.
- Reject absolute paths, traversal, drive prefixes, links, device/special entries, duplicate paths, and file/directory path conflicts.
- Refuse existing extraction destinations and use staged publication.

### Vault object store

- Encrypted manifest plus separate authenticated v3 blob container per file.
- Host-side object names are random identifiers; plaintext filenames and directory structure remain in the encrypted manifest.
- Fixed and dynamic logical capacity, maximum capacity, CRUD, rename, byte-range reads, offset writes, truncate, status, sync, full verification, password change, and orphan optimization.
- Single-writer cross-process lock.
- Manifest commit-point model: write encrypted blobs durably, then atomically replace the encrypted manifest. A crash before manifest publication leaves unreferenced blobs that can be reclaimed by optimize.
- The previous v0.5 plaintext working-tree implementation is removed. Vault file contents are not materialized as a host-side plaintext directory tree by the v6 implementation.

### Interfaces

- CLI commands for single-file encrypt/decrypt/verify/inspect, Archive, Vault, and container Key Slot management.
- Tauri 2 + React + TypeScript development GUI for Archive and Vault Core operations, with native file dialogs.
- Platform-neutral `VirtualFs` interface over Vault Core.

## Known incomplete functionality and release blockers

- **No native OS mount adapter is included.** The current `svlt-vfs` crate is a platform-neutral facade; Windows WinFsp, Linux FUSE3, and macOS/macFUSE drivers are not implemented. The Vault is therefore an encrypted object-store API, not yet a drive visible in Explorer/Finder/file managers.
- No explicit append-only Journal Record / Commit Record protocol as described in the original v1.0 specification. The current Vault uses immutable generation blobs and an atomic encrypted-manifest commit point. It is a different transactional design and needs crash/power-loss validation.
- v0.5 legacy Vault snapshot migration is not implemented. Legacy snapshots are identified and rejected with an explicit migration-required error.
- Archive creation/list/verify/extract currently use temporary plaintext staging files. Ordinary cleanup is attempted; hard termination, power loss, filesystem snapshots, and SSD wear-leveling can leave residual plaintext. File deletion is not secure erasure.
- Cascade4 is experimental. The Rust block-cipher crates and the custom composition have not undergone independent implementation/cryptographic review or side-channel assessment. AES-256-GCM remains the recommended suite.
- GUI is a development interface. Basic Key Slot listing/addition/removal is present, but native mount/unmount, robust progress/cancellation, complete settings/security pages, full password/KDF policy management, OS integration, installer/signing, and broad UI validation remain incomplete.
- macOS compatibility has not been validated. No native WinFsp/FUSE/macFUSE adapter has been integrated.
- No independent security audit, completed fuzzing campaign, full cross-platform CI, power-loss test campaign, signed packages, or SBOM release process has been completed.

See `docs/IMPLEMENTATION_STATUS.md` for the exact implementation ledger and `docs/REMAINING_WORK.md` for release blockers.

## Build

Rust workspace:

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --workspace --release
```

GUI development build:

```powershell
cd apps/gui
npm install
npm run build
npm run tauri dev
```

Platform prerequisites are documented by Tauri for each target OS. The source uses Rust 1.85 as the declared workspace minimum; GUI dependency MSRV and the actual target toolchain must be verified by the final test run.

## CLI examples

```powershell
# New Format-v3 single-file container (password is prompted interactively)
cargo run -p svlt-cli -- encrypt .\sample.txt .\sample.svlt --suite aes-gcm --kdf-profile standard
cargo run -p svlt-cli -- inspect .\sample.svlt
cargo run -p svlt-cli -- verify .\sample.svlt
cargo run -p svlt-cli -- decrypt .\sample.svlt .\sample-restored.txt

# Encrypted archive
cargo run -p svlt-cli -- archive create --output .\Documents.svlt .\Documents .\notes.txt
cargo run -p svlt-cli -- archive list .\Documents.svlt
cargo run -p svlt-cli -- archive verify .\Documents.svlt
cargo run -p svlt-cli -- archive extract-file .\Documents.svlt Documents\report.txt .\report.txt
cargo run -p svlt-cli -- archive extract .\Documents.svlt .\Restored

# Encrypted Vault object store (capacities are bytes)
cargo run -p svlt-cli -- vault create .\Private.svlt --mode fixed --capacity 10737418240
cargo run -p svlt-cli -- vault status .\Private.svlt
cargo run -p svlt-cli -- vault check .\Private.svlt
cargo run -p svlt-cli -- vault mkdir .\Private.svlt Documents
cargo run -p svlt-cli -- vault put .\Private.svlt .\report.txt Documents\report.txt
cargo run -p svlt-cli -- vault get .\Private.svlt Documents\report.txt .\restored-report.txt
cargo run -p svlt-cli -- vault optimize .\Private.svlt

# Format-v3 Key Slot management writes a new output container; source is retained
cargo run -p svlt-cli -- container slots .\sample.svlt
cargo run -p svlt-cli -- container add-password .\sample.svlt .\sample-two-slots.svlt --slot-id 2
cargo run -p svlt-cli -- container remove-password .\sample-two-slots.svlt .\sample-one-slot.svlt --slot-id 2
cargo run -p svlt-cli -- container change-password .\sample.svlt .\sample-new-password.svlt
```

Passwords are prompted interactively and are not accepted as command-line arguments.

## Versioning

- Application version: `6.0.0`.
- Container format: legacy v2 reader + new v3 writer/reader.
- The application version and container-format version are independent.
- Format v2 compatibility fixtures are required in the final one-shot test run.

## One-shot final testing

The canonical entry point is `scripts/test_all.ps1`. It runs the final build/test/lint/GUI checks, records `PASS`, `FAIL`, or `BLOCKED` per check, and writes one consolidated JSON report to `test_validation/SecureVault_test_results.json`. **It is intentionally not run during this implementation pass, in accordance with the development workflow.**
