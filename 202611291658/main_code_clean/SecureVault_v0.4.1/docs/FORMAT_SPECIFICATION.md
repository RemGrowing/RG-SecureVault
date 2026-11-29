# SecureVault Container Format Specification

**Status:** v2 format, implementation specification for SecureVault 0.4.1  
**Compatibility:** v0.2.1, v0.4.0, and v0.4.1 use format version 2.

This document describes the byte layout implemented by `svlt-format` and `svlt-crypto`. It is not a claim of independent cryptographic review.

## 1. Integer encoding

All fixed-width integers are little-endian unless explicitly stated otherwise. Nonce counters are encoded big-endian inside the nonce and little-endian in AAD.

## 2. Header (128 bytes)

| Offset | Length | Field | Required value / meaning |
|---:|---:|---|---|
| 0 | 8 | Magic | `SVLT\\r\\n\\x1a\\n` |
| 8 | 2 | Format version | `2` |
| 10 | 2 | Header length | `128` |
| 12 | 4 | Flags | `0`; all other values rejected |
| 16 | 2 | Cipher suite | `1` = AES-256-GCM |
| 18 | 2 | KDF | `1` = Argon2id |
| 20 | 4 | Argon2 memory | `65536` KiB |
| 24 | 4 | Argon2 iterations | `3` |
| 28 | 4 | Argon2 parallelism | `1` |
| 32 | 4 | Chunk size | 4096 through 4194304 bytes |
| 36 | 4 | Reserved | All zero |
| 40 | 16 | Container ID | Random bytes |
| 56 | 16 | Salt | Random Argon2id salt |
| 72 | 8 | Nonce prefix | Random bytes |
| 80 | 48 | Reserved | All zero |

The entire 128-byte header is included in each record's AEAD associated data. Header parsing alone does not authenticate it.

## 3. Key derivation

1. Argon2id v1.3 derives a 32-byte master value from the user password and 16-byte salt, using the fixed parameters above.
2. HKDF-SHA-256 expands the master value with the implementation's existing context string: `SecureVault v0.2 AES-256-GCM file-content key`.
3. The result is the AES-256-GCM content key.

The context string is deliberately unchanged in v0.4.1 to preserve format-v2 interoperability with v0.2.1.

## 4. Nonce and record structure

The 96-bit GCM nonce is `nonce_prefix[8] || counter_be[4]`. The counter starts at zero and increments once per data record. The terminal record uses the next counter. Counter overflow is an error; encryption is not resumable.

Each record is:

- `length`: 4-byte little-endian plaintext length
- `ciphertext`: `length` bytes
- `tag`: 16-byte GCM authentication tag

For a data record, `length` must be between 1 and the header's chunk size. Associated data is `header[128] || counter_le[4] || length_le[4]`.

The terminal record has length zero and consists of the 4-byte zero length followed by a 16-byte GCM tag authenticating an empty plaintext with the same associated-data construction. It must be present exactly once, and no bytes may follow it.

## 5. Parser and compatibility rules

- Reject unsupported format versions, header lengths, flags, cipher IDs, KDF IDs, nonzero reserved bytes, invalid KDF parameters, and out-of-range chunk sizes.
- The parser must not allocate based on untrusted record lengths before validating them.
- Format version 2 is retained in v0.4.1. No v2 byte-layout change is intended.
- The implementation currently supports AES-256-GCM only. Other recognized suite identifiers are not enabled for encryption/decryption.
- Any future incompatible change requires a new format version and explicit migration/compatibility tests.
