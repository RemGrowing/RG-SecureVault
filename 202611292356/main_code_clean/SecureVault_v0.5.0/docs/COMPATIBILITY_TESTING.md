# Compatibility Testing — SecureVault 0.4.1

## Format compatibility policy

SecureVault 0.4.1 retains container format version 2, the 128-byte header layout, AES-256-GCM record framing, Argon2id parameters, and the existing HKDF context string. No on-disk format migration is intended in this release. The 0.4.1 cancellation and temporary-file changes do not alter container bytes or key derivation.

This is a source-level compatibility claim, not proof of interoperability. A successful cross-version test requires actual artifacts produced by both released binaries.

## Required v0.2.1 → v0.4.1 test

1. Use the v0.2.1 binary to encrypt a test file into `from-v021.svlt`.
2. Copy the container into the v0.4.1 test directory.
3. Run `svlt verify from-v021.svlt` and then decrypt it.
4. Compare the original and restored files using SHA-256.

## Required v0.4.1 → v0.2.1 test

1. Use v0.4.1 to encrypt a test file into `from-v041.svlt`.
2. Run the v0.2.1 binary to decrypt it.
3. Compare the original and restored files using SHA-256.

## PowerShell example

Run from the v0.4.1 project root. Replace the v0.2.1 executable path with the actual path on the test machine.

```powershell
# Produce a v0.2.1 container using the old binary.
& 'C:\path\to\v0.2.1\svlt.exe' encrypt .\compat-input.bin .\from-v021.svlt

# Verify and decrypt using v0.4.1.
cargo run -p svlt-cli -- verify .\from-v021.svlt
cargo run -p svlt-cli -- decrypt .\from-v021.svlt .\restored-v021.bin

# Produce a v0.4.1 container and decrypt it with v0.2.1.
cargo run -p svlt-cli -- encrypt .\compat-input.bin .\from-v040.svlt
& 'C:\path\to\v0.2.1\svlt.exe' decrypt .\from-v040.svlt .\restored-v040.bin

Get-FileHash .\compat-input.bin -Algorithm SHA256
Get-FileHash .\restored-v021.bin -Algorithm SHA256
Get-FileHash .\restored-v040.bin -Algorithm SHA256
```

Do not mark compatibility validated until both directions have been run and the hashes match. This source package does not include a v0.2.1 executable or a pre-generated fixture.
