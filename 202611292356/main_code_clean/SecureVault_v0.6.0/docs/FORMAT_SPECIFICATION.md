# SecureVault Container Format Specification — Legacy Format v2

**Status:** legacy compatibility specification. New application-created containers use Format v3.

This file documents the 128-byte Format-v2 header and legacy AES-256-GCM stream retained for reading containers created by earlier releases (v0.2.1 through v0.4.1). The implementation intentionally preserves the historical KDF context string and byte layout for compatibility.

Format v3 is documented separately in [`FORMAT_V3_SPECIFICATION.md`](FORMAT_V3_SPECIFICATION.md). The application release version and container-format version are independent.

## Compatibility policy

- v2 containers remain readable by v6.0.0 through the legacy parser/decrypt path.
- v6.0.0 writes new containers as v3.
- Password changes on v2 produce a new v3 container; the original v2 file is not modified.
- v2 does not have DEK Key Slots. Adding/removing v3 Key Slots is not an in-place v2 operation.
- v2's original 128-byte header, AES-256-GCM record format, Argon2id parameters and HKDF context are retained.

## Legacy v2 header

The fixed header length is 128 bytes. Integer fields are little-endian. Magic is `SVLT\r\n\x1A\n`. The header includes format version 2, flags, cipher-suite ID, KDF ID and Argon2id parameters, chunk size, container ID, salt and nonce prefix; reserved bytes must be zero.

See the v0.4.1 source history and tests for the exact historical field layout. Do not use this legacy header to create new containers.

## Legacy v2 record format

Each record begins with a 32-bit little-endian plaintext length followed by AES-256-GCM ciphertext and a 16-byte authentication tag. The 96-bit nonce is derived from the 8-byte header nonce prefix and the 32-bit record counter. AAD binds the complete serialized header, counter and plaintext length. A zero-length authenticated terminal record is required; truncation and trailing bytes are rejected.

The legacy password derivation uses Argon2id v1.3 with the historical fixed parameters followed by HKDF-SHA-256 and the unchanged v0.2 content-key context string.

## Migration

Migration is output-based and staged. The source container is preserved. The newly written v3 container must be fully verified before publication. A successful test must prove that the migrated container opens with the intended password(s), and that the original container remains byte-identical.
