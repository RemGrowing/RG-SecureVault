//! Encrypted archive operations built on the authenticated `.svlt` stream.
//!
//! The archive payload is a Zstandard-compressed POSIX ustar stream. The complete
//! tar stream is encrypted as one authenticated SecureVault container. This
//! keeps file names and directory metadata inside the encrypted payload.
//!
//! Archive payloads are streamed through bounded in-memory pipes. The complete
//! plaintext tar stream is never materialized as a host temporary file.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender},
    thread::JoinHandle,
};

use svlt_crypto::CryptoError;
use svlt_format::{Argon2Profile, CipherSuiteId};
use tar::{Archive, Builder, EntryType, Header};
use tempfile::{NamedTempFile, TempDir};
use thiserror::Error;
use walkdir::WalkDir;
use zeroize::Zeroizing;

const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_TOTAL_UNCOMPRESSED: u64 = 1_u64 << 40; // 1 TiB safety ceiling
const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("cryptographic container error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("input path does not exist: {0}")]
    InputNotFound(PathBuf),
    #[error("unsupported filesystem object: {0}")]
    UnsupportedEntry(PathBuf),
    #[error("archive contains an unsafe or invalid path")]
    UnsafePath,
    #[error("archive contains duplicate or structurally conflicting paths")]
    DuplicatePath,
    #[error("requested archive entry was not found")]
    EntryNotFound,
    #[error("requested archive entry is a directory, not a file")]
    EntryIsDirectory,
    #[error("archive contains an unsupported entry type")]
    UnsupportedArchiveEntry,
    #[error("archive exceeds configured entry or size limits")]
    LimitExceeded,
    #[error("output already exists; refusing to overwrite it")]
    OutputExists,
    #[error("destination already exists; refusing to merge or overwrite it")]
    DestinationExists,
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("invalid compression level; expected -7 through 22")]
    InvalidCompressionLevel,
    #[error("invalid Argon2id profile")]
    InvalidKdfProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub kind: ArchiveEntryKind,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchiveReport {
    pub entries: usize,
    pub uncompressed_bytes: u64,
    pub encrypted_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ArchiveService {
    compression_level: i32,
    cipher_suite: CipherSuiteId,
    kdf_profile: Argon2Profile,
}

impl Default for ArchiveService {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveService {
    /// Validate one archive-relative path using the same rules as archive I/O.
    pub fn validate_entry_path(path: &str) -> Result<(), ArchiveError> {
        normalize_archive_path(Path::new(path)).map(|_| ())
    }

    pub fn new() -> Self {
        Self {
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            cipher_suite: CipherSuiteId::Aes256Gcm,
            kdf_profile: Argon2Profile::STANDARD,
        }
    }

    pub fn with_compression_level(level: i32) -> Result<Self, ArchiveError> {
        if !(-7..=22).contains(&level) {
            return Err(ArchiveError::InvalidCompressionLevel);
        }
        Ok(Self {
            compression_level: level,
            cipher_suite: CipherSuiteId::Aes256Gcm,
            kdf_profile: Argon2Profile::STANDARD,
        })
    }

    pub fn with_options(
        compression_level: i32,
        cipher_suite: CipherSuiteId,
        kdf_profile: Argon2Profile,
    ) -> Result<Self, ArchiveError> {
        if !(-7..=22).contains(&compression_level) {
            return Err(ArchiveError::InvalidCompressionLevel);
        }
        kdf_profile
            .validate()
            .map_err(|_| ArchiveError::InvalidKdfProfile)?;
        Ok(Self {
            compression_level,
            cipher_suite,
            kdf_profile,
        })
    }

    /// Create a new encrypted archive from one or more files/directories.
    /// Existing output files are never overwritten.
    pub fn create(
        &self,
        inputs: &[PathBuf],
        output_path: &Path,
        password: &[u8],
    ) -> Result<ArchiveReport, ArchiveError> {
        if password.is_empty() {
            return Err(ArchiveError::EmptyPassword);
        }
        if inputs.is_empty() {
            return Err(ArchiveError::InputNotFound(PathBuf::from("<no inputs>")));
        }
        if output_path.exists() {
            return Err(ArchiveError::OutputExists);
        }

        let plan = build_archive_plan(inputs)?;
        if plan.is_empty() {
            return Err(ArchiveError::InputNotFound(PathBuf::from(
                "<empty input set>",
            )));
        }

        let entry_count = plan.len();
        let (sender, receiver) = mpsc::sync_channel(8);
        let compression_level = self.compression_level;
        let producer = std::thread::spawn(move || -> Result<u64, ArchiveError> {
            let pipe = ChannelWriter { sender };
            let encoder = zstd::stream::write::Encoder::new(pipe, compression_level)?;
            let mut builder = Builder::new(encoder);
            let mut total = 0u64;
            for item in &plan {
                match item.kind {
                    ArchiveEntryKind::Directory => {
                        let mut header = Header::new_gnu();
                        header.set_entry_type(EntryType::Directory);
                        header.set_mode(0o700);
                        header.set_uid(0);
                        header.set_gid(0);
                        header.set_mtime(item.mtime);
                        header.set_size(0);
                        header.set_cksum();
                        builder.append_data(&mut header, &item.archive_path, io::empty())?;
                    }
                    ArchiveEntryKind::File => {
                        let mut source_file = File::open(&item.source_path)?;
                        let source_metadata = source_file.metadata()?;
                        if !source_metadata.is_file() {
                            return Err(ArchiveError::UnsupportedEntry(item.source_path.clone()));
                        }
                        let file_size = source_metadata.len();
                        total = total
                            .checked_add(file_size)
                            .ok_or(ArchiveError::LimitExceeded)?;
                        if total > MAX_TOTAL_UNCOMPRESSED {
                            return Err(ArchiveError::LimitExceeded);
                        }
                        let mut header = Header::new_gnu();
                        header.set_entry_type(EntryType::Regular);
                        header.set_mode(0o600);
                        header.set_uid(0);
                        header.set_gid(0);
                        header.set_mtime(item.mtime);
                        header.set_size(file_size);
                        header.set_cksum();
                        builder.append_data(&mut header, &item.archive_path, &mut source_file)?;
                    }
                }
            }
            let encoder = builder.into_inner()?;
            let mut pipe = encoder.finish()?;
            pipe.flush()?;
            Ok(total)
        });
        let mut encrypted = NamedTempFile::new_in(output_parent(output_path))?;
        let encryption_result = svlt_crypto::encrypt_stream_with_options(
            ChannelReader::new(receiver),
            encrypted.as_file_mut(),
            password,
            svlt_format::DEFAULT_CHUNK_SIZE,
            self.cipher_suite,
            self.kdf_profile,
        );
        let producer_result = producer
            .join()
            .map_err(|_| io::Error::other("archive producer panicked"))?;
        encryption_result?;
        let actual_uncompressed_bytes = producer_result?;
        encrypted.as_file().sync_all()?;
        let encrypted_bytes = encrypted.as_file().metadata()?.len();
        encrypted.persist_noclobber(output_path).map_err(|e| {
            if e.error.kind() == io::ErrorKind::AlreadyExists {
                ArchiveError::OutputExists
            } else {
                ArchiveError::Io(e.error)
            }
        })?;

        Ok(ArchiveReport {
            entries: entry_count,
            uncompressed_bytes: actual_uncompressed_bytes,
            encrypted_bytes,
        })
    }

    /// Return the entry list while streaming authenticated plaintext in memory.
    pub fn list(
        &self,
        archive_path: &Path,
        password: &[u8],
    ) -> Result<Vec<ArchiveEntryInfo>, ArchiveError> {
        let (reader, worker) = decrypt_pipe(archive_path, password)?;
        let result = scan_tar(reader);
        worker
            .join()
            .map_err(|_| io::Error::other("archive decrypt worker panicked"))??;
        result
    }

    /// Visit validated archive entries as a bounded-memory stream. A file
    /// reader is limited to the length declared by its tar header; the
    /// remainder is drained and checked before the next entry is accepted.
    pub fn visit_entries<F>(
        &self,
        archive_path: &Path,
        password: &[u8],
        mut visitor: F,
    ) -> Result<ArchiveReport, ArchiveError>
    where
        F: FnMut(&str, ArchiveEntryKind, u64, &mut dyn Read) -> Result<(), ArchiveError>,
    {
        let encrypted_bytes = fs::metadata(archive_path)?.len();
        let (reader, worker) = decrypt_pipe(archive_path, password)?;
        let parsed = (|| {
            let decoder = zstd::stream::read::Decoder::new(reader)?;
            let mut archive = Archive::new(decoder);
            let mut registry = ArchivePathRegistry::default();
            let mut entries = 0usize;
            let mut total = 0u64;
            for item in archive.entries()? {
                let mut entry = item?;
                entries += 1;
                if entries > MAX_ENTRIES {
                    return Err(ArchiveError::LimitExceeded);
                }
                let raw = entry.path()?.into_owned();
                let (path, _) = validate_tar_path(&raw)?;
                let kind = if entry.header().entry_type().is_dir() {
                    ArchiveEntryKind::Directory
                } else if entry.header().entry_type().is_file() {
                    ArchiveEntryKind::File
                } else {
                    return Err(ArchiveError::UnsupportedArchiveEntry);
                };
                registry.register(&path, kind)?;
                let size = entry.size();
                if kind == ArchiveEntryKind::Directory && size != 0 {
                    return Err(ArchiveError::UnsupportedArchiveEntry);
                }
                if kind == ArchiveEntryKind::File {
                    total = total.checked_add(size).ok_or(ArchiveError::LimitExceeded)?;
                    if total > MAX_TOTAL_UNCOMPRESSED {
                        return Err(ArchiveError::LimitExceeded);
                    }
                }
                let mut bounded = (&mut entry).take(size);
                visitor(&path, kind, size, &mut bounded)?;
                let remaining = io::copy(&mut bounded, &mut io::sink())?;
                if bounded.limit() != 0 || remaining > size {
                    return Err(ArchiveError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short archive entry",
                    )));
                }
            }
            let mut decoder = archive.into_inner();
            io::copy(&mut decoder, &mut io::sink())?;
            Ok(ArchiveReport {
                entries,
                uncompressed_bytes: total,
                encrypted_bytes,
            })
        })();
        let authenticated = worker
            .join()
            .map_err(|_| io::Error::other("archive decrypt worker panicked"))?;
        authenticated?;
        parsed
    }

    /// Extract one file from an archive after validating the complete encrypted
    /// container and compressed tar stream. The output is published only after
    /// all archive records have been consumed successfully.
    pub fn extract_file(
        &self,
        archive_path: &Path,
        entry_path: &str,
        destination: &Path,
        password: &[u8],
    ) -> Result<ArchiveReport, ArchiveError> {
        if password.is_empty() {
            return Err(ArchiveError::EmptyPassword);
        }
        if destination.exists() {
            return Err(ArchiveError::OutputExists);
        }
        let requested = normalize_archive_path(Path::new(entry_path))?;
        let parent = output_parent(destination);
        if !parent.is_dir() {
            return Err(ArchiveError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "destination parent directory does not exist",
            )));
        }

        let (input, worker) = decrypt_pipe(archive_path, password)?;
        let decoder = zstd::stream::read::Decoder::new(input)?;
        let mut archive = Archive::new(decoder);
        let mut registry = ArchivePathRegistry::default();
        let mut entries = 0usize;
        let mut total = 0u64;
        let mut extracted: Option<NamedTempFile> = None;

        for item in archive.entries()? {
            let mut entry = item?;
            entries += 1;
            if entries > MAX_ENTRIES {
                return Err(ArchiveError::LimitExceeded);
            }
            let raw_path = entry.path()?.into_owned();
            let (path_text, _) = validate_tar_path(&raw_path)?;
            let kind = if entry.header().entry_type().is_dir() {
                ArchiveEntryKind::Directory
            } else if entry.header().entry_type().is_file() {
                ArchiveEntryKind::File
            } else {
                return Err(ArchiveError::UnsupportedArchiveEntry);
            };
            registry.register(&path_text, kind)?;
            let size = entry.size();
            if kind == ArchiveEntryKind::Directory && size != 0 {
                return Err(ArchiveError::UnsupportedArchiveEntry);
            }
            if kind == ArchiveEntryKind::File {
                total = total.checked_add(size).ok_or(ArchiveError::LimitExceeded)?;
                if total > MAX_TOTAL_UNCOMPRESSED {
                    return Err(ArchiveError::LimitExceeded);
                }
            }

            if path_text == requested {
                if kind == ArchiveEntryKind::Directory {
                    return Err(ArchiveError::EntryIsDirectory);
                }
                let mut staged = NamedTempFile::new_in(parent)?;
                let copied = io::copy(&mut entry, staged.as_file_mut())?;
                if copied != size {
                    return Err(ArchiveError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "archive entry length does not match header",
                    )));
                }
                staged.as_file().sync_all()?;
                extracted = Some(staged);
            } else {
                let copied = io::copy(&mut entry, &mut io::sink())?;
                if kind == ArchiveEntryKind::File && copied != size {
                    return Err(ArchiveError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "archive entry length does not match header",
                    )));
                }
            }
        }
        let mut decoder = archive.into_inner();
        io::copy(&mut decoder, &mut io::sink())?;

        let extracted = extracted.ok_or(ArchiveError::EntryNotFound)?;
        worker
            .join()
            .map_err(|_| io::Error::other("archive decrypt worker panicked"))??;
        let encrypted_bytes = fs::metadata(archive_path)?.len();
        extracted.persist_noclobber(destination).map_err(|error| {
            if error.error.kind() == io::ErrorKind::AlreadyExists {
                ArchiveError::OutputExists
            } else {
                ArchiveError::Io(error.error)
            }
        })?;

        Ok(ArchiveReport {
            entries,
            uncompressed_bytes: total,
            encrypted_bytes,
        })
    }

    /// Authenticate the SecureVault container and validate every tar entry and
    /// the complete compressed payload. No plaintext destination is published.
    pub fn verify(
        &self,
        archive_path: &Path,
        password: &[u8],
    ) -> Result<ArchiveReport, ArchiveError> {
        let (reader, worker) = decrypt_pipe(archive_path, password)?;
        let entries = scan_tar(reader)?;
        worker
            .join()
            .map_err(|_| io::Error::other("archive decrypt worker panicked"))??;
        let uncompressed_bytes = entries
            .iter()
            .filter(|entry| entry.kind == ArchiveEntryKind::File)
            .try_fold(0u64, |sum, entry| sum.checked_add(entry.size))
            .ok_or(ArchiveError::LimitExceeded)?;
        let encrypted_bytes = fs::metadata(archive_path)?.len();
        Ok(ArchiveReport {
            entries: entries.len(),
            uncompressed_bytes,
            encrypted_bytes,
        })
    }

    /// Extract to a new directory. Extraction is staged beside the destination
    /// and published with a directory rename after the entire archive is read.
    pub fn extract(
        &self,
        archive_path: &Path,
        destination: &Path,
        password: &[u8],
    ) -> Result<ArchiveReport, ArchiveError> {
        if password.is_empty() {
            return Err(ArchiveError::EmptyPassword);
        }
        if destination.exists() {
            return Err(ArchiveError::DestinationExists);
        }
        let parent = output_parent(destination);
        if !parent.is_dir() {
            return Err(ArchiveError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "destination parent directory does not exist",
            )));
        }
        let (reader, worker) = decrypt_pipe(archive_path, password)?;
        let staging = TempDir::new_in(parent)?;
        let entries = extract_tar(reader, staging.path())?;
        worker
            .join()
            .map_err(|_| io::Error::other("archive decrypt worker panicked"))??;
        let uncompressed_bytes = entries
            .iter()
            .filter(|entry| entry.kind == ArchiveEntryKind::File)
            .try_fold(0u64, |sum, entry| sum.checked_add(entry.size))
            .ok_or(ArchiveError::LimitExceeded)?;
        let encrypted_bytes = fs::metadata(archive_path)?.len();

        let staged_path = staging.keep();
        if let Err(error) = fs::rename(&staged_path, destination) {
            let _ = fs::remove_dir_all(&staged_path);
            if error.kind() == io::ErrorKind::AlreadyExists || destination.exists() {
                return Err(ArchiveError::DestinationExists);
            }
            return Err(ArchiveError::Io(error));
        }

        Ok(ArchiveReport {
            entries: entries.len(),
            uncompressed_bytes,
            encrypted_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisteredPathKind {
    ImplicitDirectory,
    Directory,
    File,
}

#[derive(Debug, Default)]
struct ArchivePathRegistry {
    paths: HashMap<String, RegisteredPathKind>,
}

impl ArchivePathRegistry {
    fn register(&mut self, path: &str, kind: ArchiveEntryKind) -> Result<(), ArchiveError> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.is_empty() {
            return Err(ArchiveError::UnsafePath);
        }
        for depth in 1..parts.len() {
            let ancestor = parts[..depth].join("/").to_lowercase();
            match self.paths.get(&ancestor) {
                Some(RegisteredPathKind::File) => return Err(ArchiveError::DuplicatePath),
                Some(_) => {}
                None => {
                    self.paths
                        .insert(ancestor, RegisteredPathKind::ImplicitDirectory);
                }
            }
        }
        let key = path.to_lowercase();
        match self.paths.get(&key).copied() {
            Some(RegisteredPathKind::ImplicitDirectory) if kind == ArchiveEntryKind::Directory => {
                self.paths.insert(key, RegisteredPathKind::Directory);
                Ok(())
            }
            Some(_) => Err(ArchiveError::DuplicatePath),
            None => {
                let value = match kind {
                    ArchiveEntryKind::Directory => RegisteredPathKind::Directory,
                    ArchiveEntryKind::File => RegisteredPathKind::File,
                };
                self.paths.insert(key, value);
                Ok(())
            }
        }
    }
}

#[derive(Debug)]
struct PlannedEntry {
    source_path: PathBuf,
    archive_path: String,
    kind: ArchiveEntryKind,
    size: u64,
    mtime: u64,
}

fn build_archive_plan(inputs: &[PathBuf]) -> Result<Vec<PlannedEntry>, ArchiveError> {
    let mut plan = Vec::new();
    let mut registry = ArchivePathRegistry::default();
    for input in inputs {
        if !input.exists() {
            return Err(ArchiveError::InputNotFound(input.clone()));
        }
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink() {
            return Err(ArchiveError::UnsupportedEntry(input.clone()));
        }
        let naming_path = if input.file_name().is_some() {
            input.clone()
        } else {
            input.canonicalize()?
        };
        let base_name = naming_path.file_name().ok_or(ArchiveError::UnsafePath)?;
        let base = PathBuf::from(base_name);
        let root_name = normalize_archive_path(&base)?;
        if metadata.is_dir() {
            add_plan_entry(
                &mut plan,
                &mut registry,
                input.clone(),
                root_name.clone(),
                ArchiveEntryKind::Directory,
                0,
                metadata,
            )?;
            let walker = WalkDir::new(input)
                .min_depth(1)
                .follow_links(false)
                .sort_by_file_name()
                .into_iter();
            for item in walker {
                let entry = item.map_err(|e| {
                    ArchiveError::Io(
                        e.into_io_error()
                            .unwrap_or_else(|| io::Error::other("directory traversal failed")),
                    )
                })?;
                let meta = fs::symlink_metadata(entry.path())?;
                if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
                    return Err(ArchiveError::UnsupportedEntry(entry.path().to_path_buf()));
                }
                let relative = entry
                    .path()
                    .strip_prefix(input)
                    .map_err(|_| ArchiveError::UnsafePath)?;
                let archive_path = normalize_archive_path(&root_name_path(&root_name, relative)?)?;
                let kind = if meta.is_dir() {
                    ArchiveEntryKind::Directory
                } else {
                    ArchiveEntryKind::File
                };
                add_plan_entry(
                    &mut plan,
                    &mut registry,
                    entry.path().to_path_buf(),
                    archive_path,
                    kind,
                    if kind == ArchiveEntryKind::File {
                        meta.len()
                    } else {
                        0
                    },
                    meta,
                )?;
            }
        } else if metadata.is_file() {
            add_plan_entry(
                &mut plan,
                &mut registry,
                input.clone(),
                root_name,
                ArchiveEntryKind::File,
                metadata.len(),
                metadata,
            )?;
        } else {
            return Err(ArchiveError::UnsupportedEntry(input.clone()));
        }
        if plan.len() > MAX_ENTRIES {
            return Err(ArchiveError::LimitExceeded);
        }
    }
    let total = plan
        .iter()
        .filter(|entry| entry.kind == ArchiveEntryKind::File)
        .try_fold(0u64, |sum, entry| sum.checked_add(entry.size))
        .ok_or(ArchiveError::LimitExceeded)?;
    if total > MAX_TOTAL_UNCOMPRESSED {
        return Err(ArchiveError::LimitExceeded);
    }
    Ok(plan)
}

fn add_plan_entry(
    plan: &mut Vec<PlannedEntry>,
    registry: &mut ArchivePathRegistry,
    source_path: PathBuf,
    archive_path: String,
    kind: ArchiveEntryKind,
    size: u64,
    metadata: fs::Metadata,
) -> Result<(), ArchiveError> {
    registry.register(&archive_path, kind)?;
    if plan.len() >= MAX_ENTRIES {
        return Err(ArchiveError::LimitExceeded);
    }
    plan.push(PlannedEntry {
        source_path,
        archive_path,
        kind,
        size,
        mtime: metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    });
    Ok(())
}

fn root_name_path(root: &str, relative: &Path) -> Result<PathBuf, ArchiveError> {
    let mut path = PathBuf::from(root);
    path.push(relative);
    Ok(path)
}

fn normalize_archive_path(path: &Path) -> Result<String, ArchiveError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str().ok_or(ArchiveError::UnsafePath)?;
                let upper = part.to_ascii_uppercase();
                let device_stem = upper.split('.').next().unwrap_or("");
                let reserved_device = matches!(device_stem, "CON" | "PRN" | "AUX" | "NUL")
                    || (device_stem.len() == 4
                        && (device_stem.starts_with("COM") || device_stem.starts_with("LPT"))
                        && device_stem.as_bytes()[3].is_ascii_digit()
                        && device_stem.as_bytes()[3] != b'0');
                if part.is_empty()
                    || part == "."
                    || part == ".."
                    || part.contains('\\')
                    || part.contains(':')
                    || part.contains('\0')
                    || part.contains('<')
                    || part.contains('>')
                    || part.contains('"')
                    || part.contains('|')
                    || part.contains('?')
                    || part.contains('*')
                    || part.ends_with(' ')
                    || part.ends_with('.')
                    || reserved_device
                {
                    return Err(ArchiveError::UnsafePath);
                }
                parts.push(part);
            }
            _ => return Err(ArchiveError::UnsafePath),
        }
    }
    let normalized = parts.join("/");
    if normalized.is_empty() || normalized.len() > MAX_PATH_BYTES {
        return Err(ArchiveError::UnsafePath);
    }
    Ok(normalized)
}

fn validate_tar_path(path: &Path) -> Result<(String, PathBuf), ArchiveError> {
    let normalized = normalize_archive_path(path)?;
    let mut relative = PathBuf::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(ArchiveError::UnsafePath);
        }
        relative.push(part);
    }
    Ok((normalized, relative))
}

struct ChannelWriter {
    sender: SyncSender<io::Result<Vec<u8>>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        for chunk in buffer.chunks(64 * 1024) {
            self.sender.send(Ok(chunk.to_vec())).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "archive stream consumer stopped")
            })?;
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChannelReader {
    receiver: Receiver<io::Result<Vec<u8>>>,
    current: Vec<u8>,
    offset: usize,
}

impl ChannelReader {
    fn new(receiver: Receiver<io::Result<Vec<u8>>>) -> Self {
        Self {
            receiver,
            current: Vec::new(),
            offset: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        while self.offset == self.current.len() {
            match self.receiver.recv() {
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.offset = 0;
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => return Ok(0),
            }
        }
        let count = output.len().min(self.current.len() - self.offset);
        output[..count].copy_from_slice(&self.current[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

fn decrypt_pipe(
    path: &Path,
    password: &[u8],
) -> Result<(ChannelReader, JoinHandle<Result<(), ArchiveError>>), ArchiveError> {
    if password.is_empty() {
        return Err(ArchiveError::EmptyPassword);
    }
    let mut encrypted = File::open(path)?;
    let password = Zeroizing::new(password.to_vec());
    let (sender, receiver) = mpsc::sync_channel(8);
    let worker = std::thread::spawn(move || -> Result<(), ArchiveError> {
        let result = svlt_crypto::decrypt_stream(
            &mut encrypted,
            ChannelWriter {
                sender: sender.clone(),
            },
            password.as_slice(),
        );
        if let Err(error) = &result {
            let _ = sender.send(Err(io::Error::other(error.to_string())));
        }
        result?;
        Ok(())
    });
    Ok((ChannelReader::new(receiver), worker))
}

fn scan_tar<R: Read>(input: R) -> Result<Vec<ArchiveEntryInfo>, ArchiveError> {
    let decoder = zstd::stream::read::Decoder::new(input)?;
    let mut archive = Archive::new(decoder);
    let mut entries = Vec::new();
    let mut registry = ArchivePathRegistry::default();
    let mut total = 0u64;
    let iterator = archive.entries()?;
    for item in iterator {
        let mut entry = item?;
        if entries.len() >= MAX_ENTRIES {
            return Err(ArchiveError::LimitExceeded);
        }
        let entry_path = entry.path()?.into_owned();
        let (path, _) = validate_tar_path(&entry_path)?;
        let entry_type = entry.header().entry_type();
        let (kind, size) = if entry_type.is_dir() {
            (ArchiveEntryKind::Directory, 0)
        } else if entry_type.is_file() {
            (ArchiveEntryKind::File, entry.size())
        } else {
            return Err(ArchiveError::UnsupportedArchiveEntry);
        };
        registry.register(&path, kind)?;
        if kind == ArchiveEntryKind::Directory && entry.size() != 0 {
            return Err(ArchiveError::UnsupportedArchiveEntry);
        }
        if kind == ArchiveEntryKind::File {
            total = total.checked_add(size).ok_or(ArchiveError::LimitExceeded)?;
            if total > MAX_TOTAL_UNCOMPRESSED {
                return Err(ArchiveError::LimitExceeded);
            }
        }
        if kind == ArchiveEntryKind::File {
            // Consume every payload byte even for `list`: this validates the
            // complete compressed stream and detects short/corrupt tar entries.
            let copied = io::copy(&mut entry, &mut io::sink())?;
            if copied != size {
                return Err(ArchiveError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "archive entry length does not match header",
                )));
            }
        }
        entries.push(ArchiveEntryInfo { path, kind, size });
    }
    let mut decoder = archive.into_inner();
    io::copy(&mut decoder, &mut io::sink())?;
    Ok(entries)
}

fn extract_tar<R: Read>(
    input: R,
    destination: &Path,
) -> Result<Vec<ArchiveEntryInfo>, ArchiveError> {
    let decoder = zstd::stream::read::Decoder::new(input)?;
    let mut archive = Archive::new(decoder);
    let mut entries = Vec::new();
    let mut registry = ArchivePathRegistry::default();
    let mut total = 0u64;
    for item in archive.entries()? {
        let mut entry = item?;
        if entries.len() >= MAX_ENTRIES {
            return Err(ArchiveError::LimitExceeded);
        }
        let entry_path = entry.path()?.into_owned();
        let (path_text, relative) = validate_tar_path(&entry_path)?;
        let target = destination.join(&relative);
        let entry_type = entry.header().entry_type();
        let entry_kind = if entry_type.is_dir() {
            ArchiveEntryKind::Directory
        } else if entry_type.is_file() {
            ArchiveEntryKind::File
        } else {
            return Err(ArchiveError::UnsupportedArchiveEntry);
        };
        registry.register(&path_text, entry_kind)?;
        if entry_type.is_dir() {
            if entry.size() != 0 {
                return Err(ArchiveError::UnsupportedArchiveEntry);
            }
            fs::create_dir_all(&target)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
            }
            entries.push(ArchiveEntryInfo {
                path: path_text,
                kind: ArchiveEntryKind::Directory,
                size: 0,
            });
            continue;
        }
        if !entry_type.is_file() {
            return Err(ArchiveError::UnsupportedArchiveEntry);
        }
        let size = entry.size();
        total = total.checked_add(size).ok_or(ArchiveError::LimitExceeded)?;
        if total > MAX_TOTAL_UNCOMPRESSED {
            return Err(ArchiveError::LimitExceeded);
        }
        let parent = target.parent().ok_or(ArchiveError::UnsafePath)?;
        fs::create_dir_all(parent)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)?;
        let copied = io::copy(&mut entry, &mut output)?;
        if copied != size {
            return Err(ArchiveError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "archive entry length does not match header",
            )));
        }
        output.flush()?;
        output.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
        }
        entries.push(ArchiveEntryInfo {
            path: path_text,
            kind: ArchiveEntryKind::File,
            size,
        });
    }
    let mut decoder = archive.into_inner();
    io::copy(&mut decoder, &mut io::sink())?;
    Ok(entries)
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn archive_stream_round_trip_without_payload_staging() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.txt");
        let archive = dir.path().join("data.svlt");
        let destination = dir.path().join("restored");
        let content = vec![0x5a; 2 * 1024 * 1024 + 17];
        fs::write(&source, &content).unwrap();
        let service = ArchiveService::new();
        service
            .create(std::slice::from_ref(&source), &archive, b"test-password")
            .unwrap();
        let report = service.verify(&archive, b"test-password").unwrap();
        assert_eq!(report.uncompressed_bytes, content.len() as u64);
        service
            .extract(&archive, &destination, b"test-password")
            .unwrap();
        assert_eq!(fs::read(destination.join("source.txt")).unwrap(), content);
        assert!(!dir.path().join(".svlt-archive-plaintext").exists());
    }

    #[test]
    fn visitor_receives_bounded_file_streams() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.txt");
        let archive = dir.path().join("data.svlt");
        fs::write(&source, b"streamed contents").unwrap();
        let service = ArchiveService::new();
        service
            .create(std::slice::from_ref(&source), &archive, b"test-password")
            .unwrap();
        let mut seen = Vec::new();
        let report = service
            .visit_entries(&archive, b"test-password", |path, kind, size, input| {
                assert_eq!(kind, ArchiveEntryKind::File);
                assert_eq!(size, 17);
                assert_eq!(path, "source.txt");
                input.read_to_end(&mut seen)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(report.entries, 1);
        assert_eq!(seen, b"streamed contents");
    }
}
