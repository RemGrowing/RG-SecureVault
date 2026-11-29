# SecureVault Archive Implementation — v0.5.0

## Payload layout

An archive is represented as:

```text
Input files/directories
        |
        v
Validated archive entry plan
        |
        v
POSIX ustar stream
        |
        v
Zstandard compression
        |
        v
SecureVault authenticated chunk stream (.svlt, format v2)
```

The archive path names, directory entries, file metadata, and file bytes are inside the encrypted stream. The public SecureVault header does not expose the archive's internal path list.

## Implemented API

`svlt_archive::ArchiveService` provides:

- `create(inputs, output, password)`
- `list(archive, password)`
- `verify(archive, password)`
- `extract(archive, destination, password)`
- `extract_file(archive, entry_path, destination, password)`
- `with_compression_level(level)`

The CLI exposes the same functionality through `svlt archive create|list|verify|extract-file|extract`.

## Input policy

- One or more input files/directories may be supplied.
- Directory trees are traversed without following symbolic links.
- Symbolic links and non-regular filesystem objects are rejected.
- Archive paths must be UTF-8 and portable across Windows/Linux.
- Duplicate names and file/directory ancestor collisions are rejected case-insensitively (Unicode lowercase comparison; not full Unicode normalization/case-folding).
- Windows reserved device names and forbidden path characters are rejected.
- Maximum entries: 1,000,000.
- Maximum individual/aggregate uncompressed payload: bounded by a 1 TiB total ceiling.
- Maximum normalized path length: 4,096 bytes.

## Extraction policy

Only regular files and directories are accepted. `extract_file` stages a selected file and does not publish it until the entire tar/zstd payload has been consumed and validated. Absolute paths, parent traversal, drive prefixes, backslash path separators, symlinks, hardlinks, device nodes, and other special tar entry types are rejected. Files are created with create-new semantics in a private staging directory. Unix files are assigned mode 0600 and directories mode 0700. Existing extraction destinations are refused.

## Plaintext staging and residual risk

The current implementation uses temporary files for the compressed tar payload and the decrypted archive stream. This avoids publishing partially authenticated output, but the temporary files contain plaintext. Tempfile cleanup is performed on ordinary success/error paths; it cannot guarantee cleanup after power loss, kernel failure, or uncatchable termination. Standard deletion is not secure erasure on SSDs, snapshots, or copy-on-write filesystems.

This is a deliberate intermediate implementation to deliver archive functionality using the existing stream API. A later design should replace plaintext disk staging with a streaming producer/consumer pipeline and authenticated output staging with explicit lifecycle controls.

## Format compatibility

The archive does not introduce a new `.svlt` header or record format. It encrypts a compressed tar stream through the existing format-v2 `svlt_crypto::encrypt_stream` function. Existing v2 container parsing and decryption behavior are unchanged.
