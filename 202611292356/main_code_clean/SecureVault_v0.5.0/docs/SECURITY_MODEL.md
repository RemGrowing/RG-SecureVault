# Security Model — SecureVault 0.4.1

## Security goals

- Confidentiality and integrity of file contents while stored in a `.svlt` container.
- Detection of wrong passwords, modified headers, modified records, truncation, and trailing bytes.
- No publication of partially decrypted plaintext through the file API; provide full-container verification without writing plaintext.
- No accidental overwrite of an existing destination.

## Cryptographic construction

- AEAD: AES-256-GCM, through the `aes-gcm` crate.
- Password KDF: Argon2id v1.3 with fixed parameters (64 MiB, 3 iterations, 1 lane).
- Key separation: HKDF-SHA-256.
- Randomness: operating-system CSPRNG through `rand::rngs::OsRng`.
- Streaming: independently authenticated records; header, record counter, and plaintext length are AAD.

Only AES-256-GCM is enabled. Serpent, Twofish, Camellia, and a multi-cipher cascade are not implemented.

## Key and password handling

Passwords and derived key buffers use `Zeroizing` where implemented. This reduces residual-memory exposure but cannot guarantee erasure of compiler-created copies, allocator remnants, or internal cipher key schedules. Passwords must not be passed as command-line arguments or written to logs.

## File publication

File encryption and decryption use a temporary file in the destination directory and publish it with no-overwrite semantics only after stream processing and synchronization succeed. This reduces exposure to partial outputs. It is not a universal guarantee against power loss, filesystem bugs, storage-controller failures, or all platform-specific rename semantics.

## Decryption cancellation and staging files

The CLI installs a Ctrl+C handler that only sets an atomic cancellation flag. Decryption polls this flag between authenticated records and before publication. A handled cancellation returns through ordinary Rust control flow; the `NamedTempFile` guard is dropped and attempts to remove the staging file. The final destination is not published.

Decryption staging files use the `.svlt-decrypt-` prefix. This is an identification aid, not a deletion guarantee. Abrupt termination that bypasses the handler and Rust destructors (for example, forced process termination, power loss, or kernel failure) can leave plaintext staging data on disk. The application does not currently guarantee automatic recovery or cleanup after such events. Operators must inspect the exact destination directory and remove only confirmed SecureVault staging files.

Filesystem deletion is not secure erasure. SSD wear levelling, snapshots, journaling, backups, and filesystem behavior can retain previous data.

## Threats not solved

- Compromise of the host while the password or plaintext is in use.
- Keyloggers, screen capture, malicious administrators, or malware.
- Weak or reused user passwords.
- Traffic analysis and file-size/timing metadata leakage.
- Secure deletion of source files, temporary storage remnants, backups, or filesystem snapshots.
- Denial of service through large legitimate files or repeated KDF operations.
- Side-channel resistance beyond guarantees provided by dependencies and platforms.
- Cryptographic implementation defects not found by tests or independent review.

## Release status

v0.4.1 is a development and validation release. It has not undergone independent cryptographic audit or broad cross-platform validation. Do not use it as the sole protection for irreplaceable or highly sensitive data.
