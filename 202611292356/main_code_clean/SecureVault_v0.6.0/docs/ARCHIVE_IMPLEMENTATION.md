# SecureVault Archive Implementation — v6.0.0

## Payload layout

```text
Input files/directories
        |
        v
Validated portable archive-entry plan
        |
        v
POSIX ustar payload
        |
        v
Zstandard compression
        |
        v
Format-v3 authenticated .svlt stream
```

Archive paths, directory entries, file metadata and file bytes are inside the encrypted payload. The public container header does not reveal the internal archive path list.

## Implemented API

`svlt_archive::ArchiveService` provides:

- `create(inputs, output, password)`
- `list(archive, password)`
- `verify(archive, password)`
- `extract(archive, destination, password)`
- `extract_file(archive, entry_path, destination, password)`
- `with_compression_level(level)` and `with_options(level, suite, kdf_profile)`

The CLI exposes `svlt archive create|list|verify|extract-file|extract`.

## Input and extraction policy

- One or more input files/directories may be supplied.
- Directory traversal does not intentionally follow symlinks; symlinks and non-regular filesystem objects are rejected.
- Archive paths must be UTF-8 and portable across Windows/Linux.
- Absolute paths, traversal components, drive prefixes, backslashes, alternate-stream syntax, Windows reserved names and forbidden characters are rejected.
- Duplicate/case-folded names and file/directory ancestor collisions are rejected (lowercase comparison is not full Unicode normalization/case-folding).
- Extraction accepts only regular files and directories. Links and special tar entry types are rejected.
- Existing destinations are refused. File extraction uses a staged temporary file; full extraction uses a new staged directory before publication.
- Maximum entries: 1,000,000. Maximum total uncompressed bytes: 1 TiB. Maximum normalized path length: 4,096 bytes.
- Unix extracted files use mode 0600 and directories mode 0700.

## Plaintext staging and residual risk

The current implementation uses temporary files for the compressed tar payload and decrypted archive stream. This avoids publishing partially authenticated output, but those temporary files contain plaintext. Cleanup runs on ordinary success/error paths; it cannot guarantee cleanup after power loss, kernel failure or uncatchable process termination. Standard deletion is not secure erasure on SSDs, snapshots or copy-on-write filesystems.

A later hardening phase should replace plaintext disk staging with a bounded streaming producer/consumer pipeline and define explicit secure-workspace behavior.

## Format compatibility

New archives are written using Format v3. The archive layer uses the selected content suite and KDF profile via the v3 stream writer. Existing Format-v2 containers remain readable by the core legacy path, but v6 archive creation does not produce v2 containers.
