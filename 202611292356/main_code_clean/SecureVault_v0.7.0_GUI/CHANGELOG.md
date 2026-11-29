# Changelog

## [0.7.0] - 2026-11-29 — Development preview

- Stream Archive creation, listing, verification, and extraction through bounded in-memory channels instead of whole-payload plaintext temporary files.
- Add encrypted Journal Transaction and Commit records, checkpoint recovery, journal compaction, and password-change journal epoch rotation.
- Add `vault migrate-v05` to stream a v0.5 encrypted snapshot into a new Vault, verify imported blobs, and retain the source; expose this workflow through a GUI Tauri command.
- Fix workspace compile issues in header error derives, the Camellia-256 type, and missing archive dependencies.
- Add local tests for Archive streaming, legacy Vault migration, and stale-checkpoint journal recovery.
- Add a Japanese GUI workspace with Overview, Archive, Vault Core, v0.5 migration, Security, and Settings screens; show operation IDs, lifecycle state, timestamps, and honest indeterminate status when progress is unavailable.
- Native WinFsp/FUSE3/macFUSE adapters, backend progress/cancellation APIs, completed fuzzing, Cascade4 independent review, security audit, and signed distribution remain release blockers.

## [6.0.0] - 2026-11-29 — Development release

- Added Format-v3 headers with bounded Argon2id profiles and up to four password Key Slots.
- Added random DEK generation and AES-256-GCM DEK wrapping under per-slot KEKs.
- Added v3 AES-256-GCM chunked encryption and experimental Cascade4 EtM stream support.
- Added v3 Key Slot replace/add/remove and v2-to-v3 migration on password-change output.
- Retained legacy Format-v2 read/decrypt compatibility.
- Added encrypted Archive create/list/verify/extract operations and CLI command family.
- Replaced the v0.5 plaintext-working-tree Vault prototype with an encrypted manifest and independent authenticated file-blob object store.
- Added fixed/dynamic capacity, Vault CRUD, byte-range reads, offset writes, truncate, password change, optimize, verification, and exclusive process locking.
- Expanded CLI with Archive, Vault, and container Key Slot commands.
- Updated Tauri GUI with Archive/Vault Core operations and native file dialogs.
- Added v6.0.0 implementation, remaining-work, Format-v3, and Vault architecture documentation.
- Added the canonical final one-shot PowerShell test runner, designed to emit a single consolidated JSON report.

### Known omissions and validation status

- Native WinFsp/FUSE3/macFUSE mount adapters are not included.
- The Vault uses encrypted immutable blob generations and a manifest commit point, not the original append-only Journal/Commit Record protocol.
- Legacy v0.5 Vault snapshot migration is not implemented.
- GUI Key Slot workflows and full product polish are incomplete.
- Cascade4 is experimental and not independently reviewed.
- No build, test, GUI compilation, fuzzing, or independent security audit was run during this implementation pass.

## [0.5.0] - 2026-11-29 — Historical development snapshot

- Added initial encrypted archive and snapshot Vault prototypes; the plaintext working-tree Vault was subsequently replaced in v6.0.0.

## [0.4.1] - 2026-11-29

- Added cooperative Ctrl+C cancellation and cleanup improvements for staged decryption.
- Verified a 1 GiB Format-v2 round trip and cancellation behavior.
