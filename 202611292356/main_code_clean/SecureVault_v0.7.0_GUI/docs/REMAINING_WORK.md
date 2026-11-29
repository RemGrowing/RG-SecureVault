# SecureVault v0.7.0 Remaining Work and Release Blockers

This preview includes bounded-stream Archive operations, encrypted Journal/Commit records, and an explicit v0.5 Vault migration command. The items below remain required before claiming v0.7.0 complete or distributing it as a production release.

## P0 — Native mounts and data durability

- [ ] Implement Windows WinFsp adapter and actual mount/unmount lifecycle.
- [ ] Implement Linux FUSE3 adapter and actual mount/unmount lifecycle.
- [ ] Implement macOS/macFUSE adapter or formally remove macOS from the supported matrix.
- [ ] Validate read-only mode, flush/fsync, safe shutdown, open-handle behavior, concurrency, error mapping, and path semantics per OS.
- [ ] Run crash/power-loss injection at every journal/commit/checkpoint/compaction boundary on each supported filesystem.
- [ ] Validate the Journal/Commit byte-level specification against Technical Specification v1.0 and publish the agreed schema, limits, authentication scope, and recovery rules.

## P1 — Migration, Archive, UI, and security review

- [ ] Add independently generated v0.5 fixtures and verify large, empty, malformed, wrong-password, low-disk, and interrupted migration cases on supported OSes.
- [ ] Add tests proving Archive stream failures/cancellation do not publish partial output; evaluate cleanup of staged extraction trees after forced termination.
- [x] Add GUI operation IDs, lifecycle state, timestamps, target/result summaries, Settings and Security screens, and a v0.5 migration workflow.
- [ ] Add backend-supported measurable progress reporting and cooperative cancellation; the current GUI deliberately shows indeterminate activity and does not claim cancellation.
- [ ] Add native mount lifecycle management after the WinFsp/FUSE3/macFUSE adapters exist.
- [ ] Resolve the Serpent key-size mismatch in Cascade4 using an approved, independently maintained implementation or revise the suite design and format ID. Then obtain an independent review of key separation, nonce/counter limits, framing, MAC verification, dependencies, and side-channel assumptions. Keep Cascade4 disabled until complete.
- [ ] Complete Fuzzing campaigns for format, journal, manifest, archive path/parser, migration, and CLI boundaries; retain crash inputs as regression fixtures.
- [ ] Complete independent security audit; resolve critical/high findings and obtain independent re-review.
- [ ] Run dependency vulnerability, license, and SBOM checks; document unsafe-code review.

## P2 — Formal release

- [ ] Establish signed Windows installer, Linux package, and macOS signed/notarized package pipelines for supported OS versions.
- [ ] Build release artifacts from a protected, reproducible release tag; publish checksums, signature verification instructions, SBOM, licenses, and release notes.
- [ ] Complete user, recovery, migration, and mount/unmount guides.
- [ ] Run cross-platform compatibility and accessibility testing, then execute the final one-shot validation on every supported OS.

## Current claims

- The current Vault is still not an OS-mounted filesystem because native adapters are absent.
- The journal has a local stale-checkpoint recovery test, not a durability certification.
- Archive full-payload plaintext staging is removed. Extracted destination data is plaintext by design; staged output trees can remain after abrupt termination.
- The migration command has synthetic fixture coverage only.
- Automated tests cannot substitute for OS integration, Fuzzing campaigns, independent cryptographic review, or independent security audit.
