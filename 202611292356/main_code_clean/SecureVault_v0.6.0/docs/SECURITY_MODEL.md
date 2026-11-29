# Security Model — SecureVault v6.0.0

**Status:** development / pre-audit. This document describes the current source design, not an independent security certification.

## Security goals

- Confidentiality and integrity of data stored in Format-v2 and Format-v3 `.svlt` containers.
- Authenticate the password-protected header/key material, each content record, and the terminal record.
- Reject wrong passwords, tampered records, truncation, invalid lengths, and trailing data.
- Do not publish a file-decryption destination until the complete container has authenticated.
- Keep Vault filenames and directory metadata inside an encrypted manifest; keep each Vault file in its own authenticated encrypted blob.
- Refuse unintended overwrites and constrain archive extraction paths.

## Container and key hierarchy

### Legacy Format v2

Format v2 remains readable through the legacy AES-256-GCM implementation and retains its historical 128-byte header/KDF context. It does not contain DEK Key Slots. Password-changing operations migrate to a new Format-v3 output rather than mutating v2 in place.

### Format v3

- Generate a random 256-bit DEK using the operating-system CSPRNG.
- Derive a KEK independently for each password Key Slot using bounded Argon2id parameters and HKDF-SHA-256.
- Wrap the DEK with AES-256-GCM. The slot's KDF profile, salt, nonce, ID, suite/container identity and other stable context are bound as AAD.
- Up to four Key Slots can wrap the same DEK. Add/remove/change operations produce a new output file; the original remains untouched.
- Derive content keys from the DEK and container ID using HKDF-SHA-256.
- Standard content suite: AES-256-GCM with per-record authentication.
- Experimental suite: AES-256-CTR → Serpent-256-CTR → Twofish-256-CTR → Camellia-256-CTR, with separately derived per-layer HMAC-SHA-256 Encrypt-then-MAC. This is a custom construction and is not independently reviewed; AES-256-GCM remains the recommended suite.

Key material and selected intermediate buffers use `Zeroizing`. This cannot guarantee erasure of compiler copies, allocator remnants, OS caches, swap, crash dumps or hardware-level remnants.

## Archive security

Archive paths are stored inside the encrypted payload. Extraction rejects absolute paths, traversal components, drive/alternate-stream syntax, links, device/special entries, duplicate/case-folded path conflicts, and file/directory structural conflicts. Existing destinations are not intentionally overwritten.

The implementation uses temporary files containing a compressed plaintext archive stream and a decrypted archive stream. These are cleaned on ordinary success/error paths. Abrupt termination or power loss can leave them behind. Deletion is not secure erasure on SSDs, snapshots, journaling or copy-on-write filesystems.

## Vault security

- The manifest is a Format-v3 encrypted container.
- Each file is a separate Format-v3 encrypted blob. Random blob IDs are stored in the manifest and used as the blob container ID.
- The encrypted manifest is the commit point and is published only after new encrypted blobs are synchronized.
- The host filesystem does not receive a plaintext Vault directory tree.
- Range reads authenticate the requested data records and the terminal record, and enforce an upper bound on returned bytes.
- The service enforces a single writable process through an OS lock.

The implementation does not use the append-only Journal Transaction / Commit Record design originally specified. It uses an encrypted-manifest commit point and requires further power-loss/crash-injection validation. This is encrypted object storage, not yet an OS-mounted virtual drive.

Plaintext still exists in process memory during reads/writes and in any files explicitly exported by the user. A compromised host, malware, keylogger, memory dump, swap, hibernation, backups or user copies remain outside the protection boundary.

## File publication and cancellation

File encryption/decryption stages output beside the destination and refuses to overwrite an existing path. File decryption checks the complete record sequence and terminal record before publication. Cooperative CLI cancellation cleans staging files through normal Rust control flow; forced termination, power loss or kernel failure can bypass destructors and leave temporary files.

## Threats not solved

- Compromise of the host while the password or plaintext is in use.
- Keyloggers, screen capture, malicious administrators, malware, or memory scraping.
- Weak/reused passwords and user disclosure of credentials.
- Secure deletion of source files, temporary files, SSD blocks, backups or snapshots.
- Metadata leakage such as file size, container size, update time and access patterns.
- Denial of service from legitimate large inputs or repeated Argon2id operations beyond configured bounds.
- Side-channel resistance beyond the assurances provided by dependencies and OS platforms.
- Unidentified defects in cryptographic libraries, custom format code or protocol composition.

## Release status

v6.0.0 is a development source package. It has not been compiled or tested in this implementation pass, has not passed cross-platform validation, fuzzing, dependency audit or independent cryptographic review, and does not contain native WinFsp/FUSE/macFUSE mount drivers. Do not use it as the sole protection for irreplaceable or highly sensitive data.
