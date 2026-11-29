# SecureVault v0.3.0

SecureVault is a Rust-based encrypted file container prototype.

## Current capabilities

- AES-256-GCM authenticated chunk encryption
- Argon2id password-based key derivation
- HKDF-SHA-256 key separation
- 128-byte format-v2 header
- CLI encrypt/decrypt/inspect/info/version
- Temporary-file output and no-overwrite publication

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
Set-Content -Path .\sample.txt -Value "SecureVault v0.3.0 test" -NoNewline
cargo run -p svlt-cli -- encrypt .\sample.txt .\sample.svlt
cargo run -p svlt-cli -- inspect .\sample.svlt
cargo run -p svlt-cli -- decrypt .\sample.svlt .\sample-restored.txt
Get-FileHash .\sample.txt -Algorithm SHA256
Get-FileHash .\sample-restored.txt -Algorithm SHA256
```

The encrypt command asks for the password twice. The decrypt command asks once. Passwords are not accepted as command-line arguments.

## Compatibility

v0.3.0 retains container format version 2 and the existing key-derivation context string to preserve compatibility with v0.2.1 containers. Verify this with fixtures on both versions before relying on interoperability.

## Security status

**Development and validation only.** The code has not undergone independent cryptographic audit. Do not use as the sole protection for highly sensitive or irreplaceable data. See:

- `docs/FORMAT_SPECIFICATION.md`
- `docs/SECURITY_MODEL.md`
- `docs/THREAT_MODEL.md`
- `docs/TEST_PLAN.md`
- `docs/IMPLEMENTATION_STATUS.md`

GUI, encrypted archives, virtual drives, Serpent, Twofish, Camellia, and cipher cascades are not implemented.
