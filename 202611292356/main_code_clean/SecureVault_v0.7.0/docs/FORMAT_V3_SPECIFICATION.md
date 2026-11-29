# SecureVault Format v3 — Implementation Specification

**Application release:** v6.0.0 development  
**Legacy compatibility:** Format v2 remains readable; v3 is the current writer format.

## 1. Fixed header

Format v3 uses a 64-byte base header followed by 1–4 fixed-size Key Slot entries (92 bytes each). The encoded HeaderLength is `64 + 92 * KeySlotCount`.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `SVLT\r\n\x1A\n` |
| 8 | 2 | Format version = 3 |
| 10 | 2 | Header length |
| 12 | 4 | Flags (must be zero in v3) |
| 16 | 2 | Cipher Suite ID |
| 18 | 2 | Key Slot count (1–4) |
| 20 | 4 | Chunk size |
| 24 | 16 | Random container ID |
| 40 | 8 | Random nonce prefix |
| 48 | 16 | Reserved, must be zero |
| 64 | 92 each | Key Slot entries |

Chunk size must be within the format's fixed bounds. Unknown suite/KDF identifiers, invalid lengths, duplicate slot IDs, nonzero reserved fields, unsupported flags, and out-of-bound KDF profiles are rejected before expensive KDF work.

## 2. Key Slot layout

| Slot offset | Size | Field |
|---:|---:|---|
| 0 | 2 | Slot ID |
| 2 | 2 | KDF ID (`Argon2id = 1`) |
| 4 | 4 | Argon2 memory KiB |
| 8 | 4 | Argon2 iterations |
| 12 | 4 | Argon2 parallelism |
| 16 | 16 | Random salt |
| 32 | 12 | Random AES-GCM wrapping nonce |
| 44 | 48 | Wrapped 32-byte DEK + 16-byte GCM tag |

Allowed profiles in the implementation are Standard (64 MiB, 3 iterations, 1 lane), High (128 MiB, 4 iterations, 2 lanes), and Maximum (256 MiB, 5 iterations, 4 lanes). Parser bounds are capped at 256 MiB, 8 iterations, and 4 lanes.

## 3. Key hierarchy

1. Generate a random 256-bit DEK from the OS CSPRNG.
2. For each password Key Slot, derive an Argon2id master secret using that slot's salt/profile.
3. Derive the 256-bit KEK using HKDF-SHA-256 with the v6 Key Encryption Key context label.
4. Wrap the DEK with AES-256-GCM. Associated data binds the content-suite identity, container identity, slot ID, KDF identifier/profile, salt, and wrapping nonce.
5. Derive the content key from the DEK using HKDF-SHA-256 with the container ID as salt and a suite-specific info label.

Key Slot fields are excluded from content-record AAD so slots can be changed without rewriting encrypted payload records. The stable content AAD binds magic, format version, flags, suite ID, chunk size, container ID, and nonce prefix.

## 4. Record framing

Each record is `plaintext_length:u32_le || encrypted_record`. For AES-256-GCM, the record contains ciphertext plus a 16-byte tag. For Cascade4 Experimental, each of the four nested EtM layers contributes a 16-byte IV and 32-byte HMAC-SHA-256 tag. A zero-length authenticated terminal record is required, and trailing bytes are rejected.

The record counter is 32-bit and monotonically increments; one key/container pair must not wrap or reuse a counter. The full authenticated record context includes stable content AAD, record counter, and plaintext length.

## 5. Cipher suites

- `0x0001`: `SVLT-AEAD-BASE-1` — AES-256-GCM; standard suite.
- `0x1001`: `SVLT-CASCADE4-EXP-1` — AES-256-CTR → Serpent-256-CTR → Twofish-256-CTR → Camellia-256-CTR, with per-layer Encrypt-then-MAC using HKDF-derived independent encryption and HMAC keys. Decryption authenticates the outer layer before decrypting it, proceeding inward.

Cascade4 (`0x1001`) is disabled in v0.7.0: the pinned Serpent crate exposes only a 128-bit key API while this suite declares Serpent-256. The suite ID and record description are retained for compatibility planning, but this application rejects Cascade4 reads and writes. Do not enable the suite until the key-size design is corrected under a reviewed format change and an independent cryptographic/side-channel review is complete. AES-256-GCM is the only supported suite in this preview.

## 6. Compatibility and migration

Format v2 files retain their legacy parser/decrypt path. New files are written as v3. A v2 password change migrates to a new v3 file using staged plaintext internally, then verifies the result before publication. Format-v2 Key Slot operations are not in-place; they require a new v3 output file. Existing source containers are retained during migration.

## 7. Release requirements

Before calling v3 production-ready, independently review the byte layout, authenticated-field coverage, KDF bounds, nonce/counter exhaustion, terminal record behavior, Key Slot lifecycle, v2 migration, and cross-platform interoperability. Automated tests alone are insufficient.
