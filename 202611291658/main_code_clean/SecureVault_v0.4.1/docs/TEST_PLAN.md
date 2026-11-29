# Test Plan — SecureVault 0.4.1

## Required local checks

- `cargo check --workspace --all-targets`
- `cargo test --workspace --all-targets`
- `cargo test --workspace --doc`
- `cargo build --workspace --release`
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`

Run `scripts/test_all.ps1` on Windows PowerShell.

## Crypto and stream tests

- Empty, small, exact-chunk, partial-chunk, multi-chunk, and boundary-sized payloads.
- Short-reading readers and readers that return `Interrupted`.
- Wrong password and empty password.
- Header, ciphertext, and authentication-tag tampering.
- Truncated header, record, and terminal record.
- Missing terminal record and trailing bytes.
- Record lengths above the declared chunk size.
- Counter and nonce construction review.

## File API tests

- Successful file round trip.
- Existing destination is not overwritten.
- Failed decryption does not publish plaintext.
- Full-container verification succeeds for valid data and fails for wrong passwords or tampering.
- Verification does not create a plaintext file.
- Input and output path collision is rejected by no-overwrite behavior.
- Temporary-file cleanup on ordinary error paths.
- I/O failure and disk-full behavior should be exercised in platform integration testing.

## Format and compatibility tests

- Magic, version, header length, flags, reserved bytes, suite ID, KDF ID, KDF parameters, and chunk-size bounds.
- v0.2.1-produced format-v2 fixture decrypts and verifies under v0.4.1.
- v0.4.1-produced format-v2 fixture decrypts under v0.2.1.
- Follow `docs/COMPATIBILITY_TESTING.md`; compatibility is not validated until both directions pass.

## Additional validation

- Run `cargo audit` when installed and record the database/tool version and findings.
- Run property-based and fuzz campaigns in a dedicated environment before claiming fuzz coverage. This source release does not claim a completed fuzz campaign.
- Run Windows, Ubuntu, and macOS build/test/CLI checks separately. Do not mark an OS validated until results are recorded.


## v0.4.1 cancellation regression tests

- Unit test: crypto stream cancellation between authenticated records returns `CryptoError::Cancelled`.
- Core test: cancellation after at least one record does not publish the final output and leaves no `.svlt-decrypt-*` staging file after normal unwinding.
- Windows manual integration test: start a large-file CLI decrypt, enter the correct password, press Ctrl+C while decryption is active, confirm a cancellation error/exit code 2, confirm the final output does not exist, and confirm no new `.svlt-decrypt-*` file remains.
- Repeat the normal decrypt and verify operations to ensure successful behavior is unchanged.
- Forced termination (`taskkill /F`) is a separate limitation test; a staging remnant may remain and must be recorded, not treated as a handled Ctrl+C pass.
