# Threat Model — SecureVault 0.4.1

## Assets

- Plaintext input and decrypted output files.
- User password and derived content key.
- Container header, ciphertext records, and authentication tags.
- Destination directory and temporary output files.

## Adversaries and failure sources

1. An attacker who obtains a `.svlt` file but does not know the password.
2. An attacker who can modify, truncate, reorder, or append bytes to a container.
3. Malformed or hostile container files supplied to `inspect` or `decrypt`.
4. Accidental I/O failures, interrupted reads, full disks, process termination, and destination collisions.
5. A compromised endpoint or malicious process running with the user's privileges.

## Mitigations in scope

- Argon2id password-based key derivation.
- AES-256-GCM authenticated records.
- Header and record metadata authenticated as AAD.
- Monotonic per-container record counters and unique nonce construction.
- Strict fixed-header and record-length validation.
- Terminal authentication record and rejection of trailing bytes.
- Temporary-file staging and no-overwrite publication.
- Tests for short reads, interrupted reads, malformed input, tampering, and output collisions.

## Out of scope / residual risk

- Protection after endpoint compromise.
- Password recovery or escrow.
- Secure deletion and forensic resistance.
- Availability against resource exhaustion.
- Formal verification or independent cryptographic audit.
- Guaranteeing crash durability on every filesystem and storage device.

## Security boundary

`inspect` parses only the public fixed header. It does not authenticate the header or verify record contents. Use a complete decrypt or `verify` operation to check the container's authenticated content; even then, protect the destination and endpoint.


## Interruption and temporary plaintext

Handled CLI Ctrl+C is cooperatively processed between authenticated records; the staging-file guard is dropped and cleanup is attempted before the process exits. Forced termination, power loss, and kernel failure can bypass normal cleanup and leave `.svlt-decrypt-*` plaintext staging files. SecureVault v0.4.1 does not claim automatic cleanup or secure erasure for those cases.
