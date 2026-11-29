# Security Model — SecureVault v0.7.0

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
- Cascade4 is disabled. The pinned Serpent crate accepts a 128-bit key while the suite claims Serpent-256. The custom construction is not independently reviewed; AES-256-GCM is the only supported suite in this preview.

Key material and selected intermediate buffers use `Zeroizing`. This cannot guarantee erasure of compiler copies, allocator remnants, OS caches, swap, crash dumps or hardware-level remnants.

## Archive security

Archive paths are stored inside the encrypted payload. Extraction rejects absolute paths, traversal components, drive/alternate-stream syntax, links, device/special entries, duplicate/case-folded path conflicts, and file/directory structural conflicts. Existing destinations are not intentionally overwritten.

The implementation streams the complete archive payload through bounded in-memory channels and does not create compressed/decrypted full-archive plaintext temp files. Intended extraction outputs are staged: an individual plaintext output file or a temporary destination tree. Abrupt termination can leave staged outputs behind. Deletion is not secure erasure on SSDs, snapshots, journaling or copy-on-write filesystems.

## Vault security

- The manifest is a Format-v3 encrypted container.
- Each file is a separate Format-v3 encrypted blob. Random blob IDs are stored in the manifest and used as the blob container ID.
- Encrypted Journal Transaction and Commit records are appended and synchronized after new encrypted blobs. The encrypted manifest is a checkpoint; a newer authenticated committed journal state can be replayed if the checkpoint is stale.
- The host filesystem does not receive a plaintext Vault directory tree.
- Range reads authenticate the requested data records and the terminal record, and enforce an upper bound on returned bytes.
- The service enforces a single writable process through an OS lock.

The local implementation has a stale-checkpoint recovery unit test, but no power-loss/cross-filesystem fault campaign. Replacing both journal and checkpoint with older valid state is not prevented. This is encrypted object storage, not yet an OS-mounted virtual drive.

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

v0.7.0 is a development preview. Local Windows Rust tests have run, but cross-platform validation, completed fuzz campaigns, dependency audit, Cascade4 independent review, independent security audit, and native WinFsp/FUSE/macFUSE mount drivers are absent. Do not use it as the sole protection for irreplaceable or highly sensitive data.
