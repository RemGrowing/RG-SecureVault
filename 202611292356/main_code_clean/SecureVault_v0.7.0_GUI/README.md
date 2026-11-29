# SecureVault v0.7.0 — Development Preview

SecureVault is a Rust-based encrypted file-container application targeting Windows, Ubuntu Linux, and macOS. This release consolidates the single-file encryption engine, encrypted multi-file archives, Format-v3 DEK/Key Slot management, an encrypted Vault object store, CLI operations, and a Tauri development GUI.

> **Release classification: development preview / pre-audit.** This source has partial v0.7 implementation and automated tests, but native WinFsp/FUSE/macFUSE mounting, backend progress and cooperative cancellation, a full fuzzing campaign, Cascade4 independent review, independent security audit, and signed release packages remain incomplete. Do not use this preview as the sole protection for irreplaceable or highly sensitive data.

## Implemented in v0.7.0 preview

### Cryptography and containers

- Legacy Format v2 read path retained for existing v2 containers.
- New Format v3 containers use a random 256-bit DEK.
- Up to four independent password Key Slots, each wrapping the DEK with AES-256-GCM.
- Argon2id profiles (`standard`, `high`, `maximum`) with strict bounds, followed by HKDF-SHA-256.
- AES-256-GCM authenticated chunk records as the standard suite.
- Cascade4 is disabled in this preview. Review of the pinned Serpent crate showed that its exposed cipher accepts a 128-bit key while this format suite claims Serpent-256. The mismatch must be resolved by an approved dependency/design change and independent review before enabling new writes or reads. AES-256-GCM remains the supported suite.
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
- Stream archive payloads through bounded in-memory channels; the complete compressed/decrypted archive is not written to an intermediate plaintext file. Extracted destination files are still plaintext outputs; full-directory extraction stages the destination tree before publication.

### Vault object store

- Encrypted manifest plus separate authenticated v3 blob container per file.
- Host-side object names are random identifiers; plaintext filenames and directory structure remain in the encrypted manifest.
- Fixed and dynamic logical capacity, maximum capacity, CRUD, rename, byte-range reads, offset writes, truncate, status, sync, full verification, password change, and orphan optimization.
- Single-writer cross-process lock.
- Append-only encrypted Journal Transaction and Commit records with sequence and transaction binding. The encrypted manifest is a checkpoint; recovery replays the latest authenticated commit if the checkpoint is stale. `optimize` compacts the journal after verifying the state.
- v0.5 snapshot migration streams authenticated archive entries into a new Vault, verifies the resulting blobs, and retains the source. CLI: `svlt vault migrate-v05 <source> <destination>`.
- The previous v0.5 plaintext working-tree implementation is removed. Vault file contents are not materialized as a host-side plaintext directory tree by the v6 implementation.

### Interfaces

- CLI commands for single-file encrypt/decrypt/verify/inspect, Archive, Vault, and container Key Slot management.
- Tauri 2 + React + TypeScript development GUI with Overview, Archive, Vault Core, v0.5 migration, Security, and Settings screens; includes native file dialogs and operation lifecycle summaries.
- Platform-neutral `VirtualFs` interface over Vault Core.

## Known incomplete functionality and release blockers

- **No native OS mount adapter is included.** The current `svlt-vfs` crate is a platform-neutral facade; Windows WinFsp, Linux FUSE3, and macOS/macFUSE drivers are not implemented. The Vault is therefore an encrypted object-store API, not yet a drive visible in Explorer/Finder/file managers.
- The Journal/checkpoint design is implemented but has only local stale-checkpoint recovery coverage. It has not passed cross-filesystem power-loss/forced-termination campaigns, and rollback resistance against replacement of all local state is not provided.
- Migration has only synthetic fixture coverage so far. Independently generated v0.5 fixtures, very large snapshots, and OS-specific interruption cases remain to be verified.
- Archive no longer stages the complete plaintext archive stream. Extracted files are plaintext by design; directory extraction uses a temporary destination tree until publication. Abrupt termination can leave that tree behind. File deletion is not secure erasure.
- Cascade4 is disabled because the pinned Serpent API key size does not match the suite's Serpent-256 claim. No Cascade4 independent review has been performed. AES-256-GCM is the supported suite.
- GUI is a development interface. Overview, Archive, Vault Core, v0.5 migration, Security, Settings, Key Slot management, and operation IDs/status/timestamps are present. Measurable progress and cooperative cancellation remain unavailable because the backend API does not expose them. Native mount/unmount, full password/KDF policy management, OS integration, installer/signing, and broad UI validation remain incomplete.
- macOS compatibility has not been validated. No native WinFsp/FUSE/macFUSE adapter has been integrated.
- Fuzz target scaffolding is not evidence of a completed fuzz campaign. No independent security audit, Cascade4 independent review, full cross-platform CI, power-loss test campaign, signed packages, or SBOM release process has been completed.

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

- Application version: `0.7.0`.
- Container format: legacy v2 reader + new v3 writer/reader.
- The application version and container-format version are independent.
- Format v2 compatibility fixtures are required in the final one-shot test run.

## One-shot final testing

The canonical entry point is `scripts/test_all.ps1`. `test_validation/SecureVault_test_results.json` records the earlier Windows baseline run (11 PASS, 0 FAIL, 6 BLOCKED) before the GUI changes documented in this revision. It does not certify this updated GUI or the newly added Tauri migration command. Re-run `scripts/test_all.ps1` on a supported Windows build host before treating the updated source as validated. Dependency audit tools, `cargo-fuzz`, and native WinFsp/FUSE3/macFUSE adapters remain unavailable or incomplete; those checks remain `BLOCKED`.
