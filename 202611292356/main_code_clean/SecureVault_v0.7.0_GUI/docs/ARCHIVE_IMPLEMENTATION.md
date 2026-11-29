# SecureVault Archive Implementation — v0.7.0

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
- `visit_entries(archive, password, callback)` for bounded-memory consumers such as Vault migration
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

## Streaming and residual risk

Create connects tar → zstd → a bounded in-memory channel → container encryption. List/verify/extract connect container decryption → a bounded in-memory channel → zstd → tar parsing. The full compressed or decrypted archive payload is not written to an intermediate plaintext file. The channel is bounded to eight 64-KiB blocks so memory use does not scale with the full archive size.

Container creation still stages the encrypted `.svlt` output beside the destination before no-overwrite publication. Single-file extraction stages the intended plaintext output file. Full-directory extraction stages the intended output tree before publishing the directory. These staged destinations contain user plaintext and may remain after abrupt termination; standard deletion is not secure erasure on SSDs, snapshots or copy-on-write filesystems.

## Format compatibility

New archives are written using Format v3. The archive layer uses the selected content suite and KDF profile via the v3 stream writer. Existing Format-v2 containers remain readable by the core legacy path, but v6 archive creation does not produce v2 containers.
