# Test Plan — SecureVault 0.3.0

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
- Input and output path collision is rejected by no-overwrite behavior.
- Temporary-file cleanup on ordinary error paths.
- I/O failure and disk-full behavior should be exercised in platform integration testing.

## Format tests

- Magic, version, header length, flags, reserved bytes, suite ID, KDF ID, KDF parameters, and chunk-size bounds.
- v0.2.1-produced format-v2 fixture decrypts under v0.3.0.
- v0.3.0-produced format-v2 fixture decrypts under v0.2.1 (when the old binary is available).

## Additional validation

- Run `cargo audit` when installed and record the database/tool version and findings.
- Run property-based and fuzz campaigns in a dedicated environment before claiming fuzz coverage. The current source release includes deterministic boundary/property-style tests, not a completed fuzz campaign.
- Run Windows, Ubuntu, and macOS build/test/CLI checks separately. Do not mark an OS validated until results are recorded.
