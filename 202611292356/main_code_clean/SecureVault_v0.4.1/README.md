# SecureVault v0.4.1

SecureVault is a Rust-based encrypted file-container prototype.

## Current capabilities

- AES-256-GCM authenticated chunk encryption
- Argon2id password-based key derivation
- HKDF-SHA-256 key separation
- 128-byte format-v2 header (unchanged from v0.3.0)
- CLI encrypt/decrypt/inspect/verify/info/version
- Temporary-file output and no-overwrite publication
- Ctrl+C-aware decryption cancellation; staging files are dropped on handled cancellation
- Decryption staging files use the `.svlt-decrypt-` prefix for clear identification
- Full-container verification without creating plaintext output

## Build and test

```powershell
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo build --workspace --release
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

On Windows PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\test_all.ps1
```

## CLI examples

```powershell
Set-Content -Path .\sample.txt -Value "SecureVault v0.4.1 test" -NoNewline
cargo run -p svlt-cli -- encrypt .\sample.txt .\sample.svlt
cargo run -p svlt-cli -- inspect .\sample.svlt
cargo run -p svlt-cli -- verify .\sample.svlt
cargo run -p svlt-cli -- decrypt .\sample.svlt .\sample-restored.txt
Get-FileHash .\sample.txt -Algorithm SHA256
Get-FileHash .\sample-restored.txt -Algorithm SHA256
```

`verify` authenticates the complete container, including every data record and the terminal authentication record, but does not write plaintext to a file. `inspect` only parses the public header and does not authenticate the container.

The encrypt command asks for the password twice. Decrypt and verify ask once. Passwords are not accepted as command-line arguments. During decryption, Ctrl+C requests cooperative cancellation between authenticated records; the staging file is then discarded through normal cleanup.

## Compatibility

v0.4.1 retains container format version 2 and the existing key-derivation context string. This is intended to preserve v0.2.1 compatibility, but actual two-way interoperability must be tested using the procedure in `docs/COMPATIBILITY_TESTING.md`.

## Interruption behavior

Handled Ctrl+C during CLI decryption is converted into a cancellation flag. The decrypt loop checks the flag between records, returns a cancellation error, and lets the temporary-file guard clean up the staging file. The final destination is not published. This does not protect against uncatchable termination such as `taskkill /F`, power loss, kernel failure, or storage failure; those can leave a `.svlt-decrypt-*` staging file behind. Inspect the destination directory after such an event and remove only files positively identified as SecureVault staging remnants. File deletion is not guaranteed physical erasure on SSDs, snapshots, or journaled filesystems.

## Security status

**Development and validation only.** The code has not undergone independent cryptographic audit. Do not use as the sole protection for highly sensitive or irreplaceable data. See `docs/FORMAT_SPECIFICATION.md`, `docs/SECURITY_MODEL.md`, `docs/THREAT_MODEL.md`, `docs/TEST_PLAN.md`, `docs/COMPATIBILITY_TESTING.md`, and `docs/IMPLEMENTATION_STATUS.md`.

GUI, encrypted archives, virtual drives, Serpent, Twofish, Camellia, and cipher cascades are not implemented.
