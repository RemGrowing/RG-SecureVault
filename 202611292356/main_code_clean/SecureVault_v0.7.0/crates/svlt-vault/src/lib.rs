//! Encrypted object-store Vault.
//!
//! Unlike the v0.5 snapshot prototype, this implementation does not unpack a
//! plaintext working tree to disk. The manifest and each file are independent
//! authenticated Format-v3 containers. The manifest stores random blob IDs;
//! blob filenames contain only those IDs, not user paths or filenames.
//!
//! File data is streamed into encrypted blob containers. Reads authenticate
//! individual chunks before returning them. The encrypted manifest is the
//! commit point: newly written blobs are durable before its atomic replacement.
//! Orphaned blobs after a crash are reclaimed by `optimize`.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use fs2::FileExt;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use svlt_crypto::{
    v3::{decrypt_range_v3, encrypt_stream_v3_with_options_and_id, V3DecryptReader},
    CryptoError,
};
use svlt_format::{Argon2Profile, CipherSuiteId, DEFAULT_CHUNK_SIZE};
use tempfile::{Builder, NamedTempFile};
use thiserror::Error;
use zeroize::Zeroizing;

const MANIFEST_MAGIC: &str = "SVLT_VAULT_OBJECT_STORE";
const MANIFEST_VERSION: u32 = 1;
const JOURNAL_MAGIC: &str = "SVLT_VAULT_JOURNAL_1";
const MAX_JOURNAL_RECORD_SIZE: usize = 80 * 1024 * 1024;
const MAX_LOGICAL_CAPACITY: u64 = 1_u64 << 40;
const MAX_MANIFEST_SIZE: usize = 64 * 1024 * 1024;
const MAX_BLOB_ID_LEN: usize = 32;
const MAX_RANGE_RETURN_BYTES: u64 = 64 * 1024 * 1024;
const LEGACY_META_MAGIC: &str = "SVLT_VAULT_META_1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityMode {
    Fixed(u64),
    Dynamic { maximum: Option<u64> },
}

impl CapacityMode {
    fn limit(self) -> Option<u64> {
        match self {
            Self::Fixed(value) => Some(value),
            Self::Dynamic { maximum } => maximum,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultEntry {
    /// Name relative to the directory passed to `list`.
    pub path: String,
    pub is_directory: bool,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultStatus {
    pub mode: CapacityMode,
    pub used_bytes: u64,
    pub capacity_limit: Option<u64>,
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationReport {
    pub files: usize,
    pub directories: usize,
    pub bytes: u64,
    pub verified: bool,
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("cryptographic container error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Vault manifest is malformed or unsupported")]
    InvalidManifest,
    #[error("Vault path is invalid")]
    InvalidPath,
    #[error("requested operation exceeds the Vault capacity")]
    CapacityExceeded,
    #[error("Vault container or object-store directory already exists")]
    AlreadyExists,
    #[error("Vault container or object-store directory was not found")]
    NotFound,
    #[error("Vault is already open by another process")]
    Busy,
    #[error("Vault entry already exists")]
    DestinationExists,
    #[error("source file does not exist")]
    FileNotFound,
    #[error("operation is not valid for this entry type")]
    WrongEntryType,
    #[error("fixed capacity can only be increased")]
    CapacityCanOnlyIncrease,
    #[error("new dynamic maximum is below current data usage")]
    MaximumBelowUsage,
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("requested range exceeds supported address space")]
    InvalidRange,
    #[error("Vault data is from the legacy snapshot format; explicit migration is required")]
    LegacySnapshotNeedsMigration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    magic: String,
    version: u32,
    generation: String,
    mode: CapacityMode,
    entries: BTreeMap<String, ManifestEntry>,
    #[serde(default)]
    journal_sequence: u64,
    #[serde(default)]
    journal_epoch: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum JournalKind {
    Transaction,
    Commit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalRecord {
    magic: String,
    epoch: String,
    sequence: u64,
    transaction_id: String,
    kind: JournalKind,
    payload: Option<Vec<u8>>,
    payload_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestEntry {
    kind: EntryKind,
    size: u64,
    /// Random 128-bit value, also authenticated as the blob's container ID.
    blob_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum EntryKind {
    File,
    Directory,
}

struct VaultLock {
    file: File,
}

impl VaultLock {
    fn acquire(container: &Path) -> Result<Self, VaultError> {
        let parent = output_parent(container);
        let name = container
            .file_name()
            .ok_or(VaultError::InvalidPath)?
            .to_string_lossy();
        let lock_path = parent.join(format!("{name}.lock"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        FileExt::try_lock_exclusive(&file).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                VaultError::Busy
            } else {
                VaultError::Io(error)
            }
        })?;
        Ok(Self { file })
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

pub struct VaultService {
    container_path: PathBuf,
    object_store: PathBuf,
    generation: String,
    password: Zeroizing<Vec<u8>>,
    manifest: Manifest,
    dirty: bool,
    _lock: VaultLock,
}

impl VaultService {
    /// Stream a v0.5 encrypted snapshot into a new Vault. The source is only
    /// read, the destination must not exist, and individual file contents are
    /// passed directly from the authenticated archive reader to blob encryption.
    pub fn migrate_v05_snapshot(
        source: &Path,
        destination: &Path,
        old_password: &[u8],
        new_password: &[u8],
    ) -> Result<MigrationReport, VaultError> {
        if source == destination || old_password.is_empty() || new_password.is_empty() {
            return Err(VaultError::InvalidPath);
        }
        if !source.is_file() {
            return Err(VaultError::NotFound);
        }
        if destination.exists() || object_store_path(destination)?.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let archive = svlt_archive::ArchiveService::new();
        let mut metadata = Vec::new();
        archive
            .visit_entries(source, old_password, |path, kind, size, reader| {
                if path == "vault/.svlt-vault-meta" {
                    if kind != svlt_archive::ArchiveEntryKind::File || size > 1024 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid legacy metadata entry",
                        )
                        .into());
                    }
                    reader.read_to_end(&mut metadata)?;
                }
                Ok(())
            })
            .map_err(|error| VaultError::Io(io::Error::other(error.to_string())))?;
        let mode = parse_legacy_mode(&metadata)?;

        let mut vault = VaultService::create(destination, mode, new_password)?;
        let mut files = 0usize;
        let mut directories = 0usize;
        let mut bytes = 0u64;
        let mut known_directories = std::collections::HashSet::new();
        let import = archive.visit_entries(source, old_password, |path, kind, size, reader| {
            if path == "vault" && kind == svlt_archive::ArchiveEntryKind::Directory {
                return Ok(());
            }
            let relative = path.strip_prefix("vault/").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "legacy snapshot entry is outside vault root",
                )
            })?;
            if relative.is_empty() {
                return Ok(());
            }
            if relative == ".svlt-vault-meta" {
                io::copy(reader, &mut io::sink())?;
                return Ok(());
            }
            if kind == svlt_archive::ArchiveEntryKind::Directory {
                ensure_migration_directories(&mut vault, relative, &mut known_directories, false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if known_directories.insert(relative.to_string()) {
                    vault
                        .create_dir(Path::new(relative))
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    directories += 1;
                }
            } else {
                let parent = Path::new(relative)
                    .parent()
                    .unwrap_or_else(|| Path::new(""));
                if !parent.as_os_str().is_empty() {
                    ensure_migration_directories(
                        &mut vault,
                        parent
                            .to_str()
                            .ok_or_else(|| io::Error::other("invalid legacy path"))?,
                        &mut known_directories,
                        true,
                    )
                    .map_err(|e| io::Error::other(e.to_string()))?;
                }
                let mut bounded = reader.take(size);
                vault
                    .write_file_from(Path::new(relative), &mut bounded)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                bytes = bytes
                    .checked_add(size)
                    .ok_or_else(|| io::Error::other("migration size overflow"))?;
                files += 1;
            }
            Ok(())
        });
        if let Err(error) = import {
            drop(vault);
            let _ = fs::remove_file(destination);
            let _ = fs::remove_dir_all(object_store_path(destination)?);
            return Err(VaultError::Io(io::Error::other(error.to_string())));
        }
        if let Err(error) = vault.sync().and_then(|_| vault.verify_all()) {
            drop(vault);
            let _ = fs::remove_file(destination);
            let _ = fs::remove_dir_all(object_store_path(destination)?);
            return Err(error);
        }
        vault.unmount()?;
        Ok(MigrationReport {
            files,
            directories,
            bytes,
            verified: true,
        })
    }

    pub fn create(
        container_path: &Path,
        mode: CapacityMode,
        password: &[u8],
    ) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        validate_capacity_mode(mode)?;
        let object_store = object_store_path(container_path)?;
        if container_path.exists() || object_store.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let lock = VaultLock::acquire(container_path)?;
        fs::create_dir_all(&object_store)?;
        set_private_dir_permissions(&object_store)?;
        let generation = random_id();
        let generation_dir = object_store.join(&generation);
        fs::create_dir(&generation_dir)?;
        set_private_dir_permissions(&generation_dir)?;
        let manifest = Manifest {
            magic: MANIFEST_MAGIC.to_string(),
            version: MANIFEST_VERSION,
            generation: generation.clone(),
            mode,
            entries: BTreeMap::new(),
            journal_sequence: 0,
            journal_epoch: random_id(),
        };
        let mut service = Self {
            container_path: container_path.to_path_buf(),
            object_store,
            generation,
            password: Zeroizing::new(password.to_vec()),
            manifest,
            dirty: true,
            _lock: lock,
        };
        if let Err(error) = service.sync() {
            let _ = fs::remove_dir_all(&service.object_store);
            let _ = fs::remove_file(container_path);
            return Err(error);
        }
        Ok(service)
    }

    pub fn open(container_path: &Path, password: &[u8]) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        if !container_path.is_file() {
            return Err(VaultError::NotFound);
        }
        let lock = VaultLock::acquire(container_path)?;
        let object_store = object_store_path(container_path)?;
        if !object_store.is_dir() {
            return Err(VaultError::NotFound);
        }
        let checkpoint = read_manifest(container_path, password)?;
        let journal_file = journal_path(container_path)?;
        let manifest = if checkpoint.journal_epoch.is_empty() {
            OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&journal_file)?
                .sync_all()?;
            let mut initialized = checkpoint.clone();
            initialized.journal_epoch = random_id();
            persist_manifest(container_path, password, &initialized)?;
            initialized
        } else {
            let recovered = recover_journal(&journal_file, password, &checkpoint)?;
            if serde_json::to_vec(&recovered).map_err(|_| VaultError::InvalidManifest)?
                != serde_json::to_vec(&checkpoint).map_err(|_| VaultError::InvalidManifest)?
            {
                persist_manifest(container_path, password, &recovered)?;
            }
            recovered
        };
        validate_manifest(&manifest)?;
        let generation_dir = object_store.join(&manifest.generation);
        if !generation_dir.is_dir() {
            return Err(VaultError::InvalidManifest);
        }
        for entry in manifest.entries.values() {
            if let Some(id) = &entry.blob_id {
                let path = blob_path(&generation_dir, id)?;
                if !path.is_file() {
                    return Err(VaultError::InvalidManifest);
                }
            }
        }
        Ok(Self {
            container_path: container_path.to_path_buf(),
            object_store,
            generation: manifest.generation.clone(),
            password: Zeroizing::new(password.to_vec()),
            manifest,
            dirty: false,
            _lock: lock,
        })
    }

    pub fn status(&self) -> Result<VaultStatus, VaultError> {
        Ok(VaultStatus {
            mode: self.manifest.mode,
            used_bytes: self.used_bytes(),
            capacity_limit: self.manifest.mode.limit(),
            dirty: self.dirty,
        })
    }

    /// List direct children only; full encrypted paths remain in the manifest.
    pub fn list(&self, relative: &Path) -> Result<Vec<VaultEntry>, VaultError> {
        let directory = normalize_relative(relative, true)?;
        if !directory.is_empty() {
            match self.manifest.entries.get(&directory) {
                Some(entry) if entry.kind == EntryKind::Directory => {}
                Some(_) => return Err(VaultError::WrongEntryType),
                None => return Err(VaultError::NotFound),
            }
        }
        let prefix = if directory.is_empty() {
            String::new()
        } else {
            format!("{directory}/")
        };
        let mut entries = Vec::new();
        for (path, entry) in &self.manifest.entries {
            let Some(rest) = path.strip_prefix(&prefix) else {
                continue;
            };
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            entries.push(VaultEntry {
                path: rest.to_string(),
                is_directory: entry.kind == EntryKind::Directory,
                size: entry.size,
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    pub fn create_file(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = normalize_relative(relative, false)?;
        self.ensure_parent_directory(&path)?;
        self.ensure_new_path(&path)?;
        let blob_id = random_id();
        let generation_dir = self.generation_dir();
        write_encrypted_blob(&generation_dir, &blob_id, io::empty(), 0, &self.password)?;
        self.manifest.entries.insert(
            path,
            ManifestEntry {
                kind: EntryKind::File,
                size: 0,
                blob_id: Some(blob_id),
            },
        );
        self.dirty = true;
        Ok(())
    }

    pub fn create_dir(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = normalize_relative(relative, false)?;
        self.ensure_parent_directory(&path)?;
        self.ensure_new_path(&path)?;
        self.manifest.entries.insert(
            path,
            ManifestEntry {
                kind: EntryKind::Directory,
                size: 0,
                blob_id: None,
            },
        );
        self.dirty = true;
        Ok(())
    }

    pub fn write_file(&mut self, relative: &Path, bytes: &[u8]) -> Result<(), VaultError> {
        self.write_file_from(relative, io::Cursor::new(bytes))
    }

    /// Stream a host reader directly into a new authenticated encrypted blob.
    /// No plaintext staging file is created.
    pub fn write_file_from<R: Read>(
        &mut self,
        relative: &Path,
        input: R,
    ) -> Result<(), VaultError> {
        let path = normalize_relative(relative, false)?;
        self.ensure_parent_directory(&path)?;
        let previous = self.manifest.entries.get(&path).cloned();
        if previous.is_none() {
            self.ensure_new_path(&path)?;
        }
        if previous
            .as_ref()
            .is_some_and(|entry| entry.kind != EntryKind::File)
        {
            return Err(VaultError::WrongEntryType);
        }
        let old_size = previous.as_ref().map_or(0, |entry| entry.size);
        let remaining = self.remaining_capacity(old_size)?;
        let blob_id = random_id();
        let generation_dir = self.generation_dir();
        let (written, staged) =
            stage_encrypted_blob(&generation_dir, &blob_id, input, remaining, &self.password)?;
        let final_path = blob_path(&generation_dir, &blob_id)?;
        staged
            .persist_noclobber(&final_path)
            .map_err(|error| VaultError::Io(error.error))?;
        sync_directory(&generation_dir)?;
        self.manifest.entries.insert(
            path,
            ManifestEntry {
                kind: EntryKind::File,
                size: written,
                blob_id: Some(blob_id),
            },
        );
        self.dirty = true;
        Ok(())
    }

    /// Read an authenticated byte range. Each requested record is authenticated
    /// independently, enabling large-file random access with bounded memory.
    pub fn read_file_range<W: Write>(
        &self,
        relative: &Path,
        offset: u64,
        length: u64,
        output: &mut W,
    ) -> Result<u64, VaultError> {
        let path = normalize_relative(relative, false)?;
        let entry = self
            .manifest
            .entries
            .get(&path)
            .ok_or(VaultError::FileNotFound)?;
        if entry.kind != EntryKind::File {
            return Err(VaultError::WrongEntryType);
        }
        if length > MAX_RANGE_RETURN_BYTES {
            return Err(VaultError::InvalidRange);
        }
        let id = entry
            .blob_id
            .as_deref()
            .ok_or(VaultError::InvalidManifest)?;
        let id_bytes = decode_id(id)?;
        let blob = blob_path(&self.generation_dir(), id)?;
        let range = decrypt_range_v3(
            File::open(blob)?,
            self.password.as_slice(),
            id_bytes,
            entry.size,
            offset,
            length,
        )?;
        output.write_all(&range)?;
        Ok(range.len() as u64)
    }

    /// Stream full file content. Callers that publish output should stage it
    /// and commit only after this function has authenticated the terminal record.
    pub fn read_file_to<W: Write>(
        &self,
        relative: &Path,
        output: &mut W,
    ) -> Result<u64, VaultError> {
        let path = normalize_relative(relative, false)?;
        let entry = self
            .manifest
            .entries
            .get(&path)
            .ok_or(VaultError::FileNotFound)?;
        if entry.kind != EntryKind::File {
            return Err(VaultError::WrongEntryType);
        }
        let id = entry
            .blob_id
            .as_deref()
            .ok_or(VaultError::InvalidManifest)?;
        let blob = blob_path(&self.generation_dir(), id)?;
        let reader = V3DecryptReader::new(
            File::open(blob)?,
            self.password.as_slice(),
            Some(decode_id(id)?),
        )?;
        let count = io::copy(&mut reader.take(entry.size.saturating_add(1)), output)?;
        if count != entry.size {
            return Err(VaultError::InvalidManifest);
        }
        Ok(count)
    }

    pub fn read_file(&self, relative: &Path) -> Result<Vec<u8>, VaultError> {
        let path = normalize_relative(relative, false)?;
        let entry = self
            .manifest
            .entries
            .get(&path)
            .ok_or(VaultError::FileNotFound)?;
        if entry.size > 256 * 1024 * 1024 {
            return Err(VaultError::InvalidRange);
        }
        let mut output = Vec::with_capacity(entry.size as usize);
        self.read_file_to(relative, &mut output)?;
        Ok(output)
    }

    /// Modify an existing file without ever materializing its plaintext on disk.
    /// One authenticated old chunk is streamed at a time into a new encrypted blob.
    pub fn write_file_at(
        &mut self,
        relative: &Path,
        offset: u64,
        data: &[u8],
    ) -> Result<(), VaultError> {
        if data.is_empty() {
            return Ok(());
        }
        let path = normalize_relative(relative, false)?;
        self.ensure_parent_directory(&path)?;
        let previous = self.manifest.entries.get(&path).cloned();
        if previous.is_none() {
            self.ensure_new_path(&path)?;
        }
        if previous
            .as_ref()
            .is_some_and(|entry| entry.kind != EntryKind::File)
        {
            return Err(VaultError::WrongEntryType);
        }
        if let Some(entry) = previous.as_ref() {
            self.verify_blob_entry(entry)?;
        }
        let old_size = previous.as_ref().map_or(0, |entry| entry.size);
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(VaultError::CapacityExceeded)?;
        let new_size = old_size.max(end);
        self.check_capacity_change(old_size, new_size)?;
        let blob_id = random_id();
        let generation_dir = self.generation_dir();
        let source: Box<dyn Read> = if let Some(entry) = &previous {
            let id = entry
                .blob_id
                .as_deref()
                .ok_or(VaultError::InvalidManifest)?;
            let reader = V3DecryptReader::new(
                File::open(blob_path(&generation_dir, id)?)?,
                self.password.as_slice(),
                Some(decode_id(id)?),
            )?;
            Box::new(PatchReader::new(
                reader,
                old_size,
                offset,
                data.to_vec(),
                new_size,
            ))
        } else {
            Box::new(PatchReader::new(
                io::empty(),
                0,
                offset,
                data.to_vec(),
                new_size,
            ))
        };
        let (written, staged) =
            stage_encrypted_blob(&generation_dir, &blob_id, source, new_size, &self.password)?;
        if written != new_size {
            return Err(VaultError::InvalidManifest);
        }
        staged
            .persist_noclobber(blob_path(&generation_dir, &blob_id)?)
            .map_err(|error| VaultError::Io(error.error))?;
        sync_directory(&generation_dir)?;
        self.manifest.entries.insert(
            path,
            ManifestEntry {
                kind: EntryKind::File,
                size: written,
                blob_id: Some(blob_id),
            },
        );
        self.dirty = true;
        Ok(())
    }

    pub fn truncate(&mut self, relative: &Path, new_size: u64) -> Result<(), VaultError> {
        let path = normalize_relative(relative, false)?;
        let entry = self
            .manifest
            .entries
            .get(&path)
            .cloned()
            .ok_or(VaultError::FileNotFound)?;
        if entry.kind != EntryKind::File {
            return Err(VaultError::WrongEntryType);
        }
        if entry.size == new_size {
            return Ok(());
        }
        self.verify_blob_entry(&entry)?;
        self.check_capacity_change(entry.size, new_size)?;
        let id = entry
            .blob_id
            .as_deref()
            .ok_or(VaultError::InvalidManifest)?;
        let generation_dir = self.generation_dir();
        let reader = V3DecryptReader::new(
            File::open(blob_path(&generation_dir, id)?)?,
            self.password.as_slice(),
            Some(decode_id(id)?),
        )?;
        let resized: Box<dyn Read> = if new_size <= entry.size {
            Box::new(reader.take(new_size))
        } else {
            Box::new(ExtendReader::new(reader, entry.size, new_size))
        };
        let new_blob_id = random_id();
        let (written, staged) = stage_encrypted_blob(
            &generation_dir,
            &new_blob_id,
            resized,
            new_size,
            &self.password,
        )?;
        if written != new_size {
            return Err(VaultError::InvalidManifest);
        }
        staged
            .persist_noclobber(blob_path(&generation_dir, &new_blob_id)?)
            .map_err(|error| VaultError::Io(error.error))?;
        sync_directory(&generation_dir)?;
        self.manifest.entries.insert(
            path,
            ManifestEntry {
                kind: EntryKind::File,
                size: written,
                blob_id: Some(new_blob_id),
            },
        );
        self.dirty = true;
        Ok(())
    }

    pub fn remove_file(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = normalize_relative(relative, false)?;
        let entry = self
            .manifest
            .entries
            .get(&path)
            .ok_or(VaultError::FileNotFound)?;
        if entry.kind != EntryKind::File {
            return Err(VaultError::WrongEntryType);
        }
        self.manifest.entries.remove(&path);
        self.dirty = true;
        Ok(())
    }

    pub fn remove_dir(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = normalize_relative(relative, false)?;
        let entry = self
            .manifest
            .entries
            .get(&path)
            .ok_or(VaultError::NotFound)?;
        if entry.kind != EntryKind::Directory {
            return Err(VaultError::WrongEntryType);
        }
        let prefix = format!("{path}/");
        if self
            .manifest
            .entries
            .keys()
            .any(|candidate| candidate.starts_with(&prefix))
        {
            return Err(VaultError::WrongEntryType);
        }
        self.manifest.entries.remove(&path);
        self.dirty = true;
        Ok(())
    }

    pub fn rename(&mut self, from: &Path, to: &Path) -> Result<(), VaultError> {
        let source = normalize_relative(from, false)?;
        let destination = normalize_relative(to, false)?;
        self.ensure_parent_directory(&destination)?;
        let source_entry = self
            .manifest
            .entries
            .get(&source)
            .cloned()
            .ok_or(VaultError::NotFound)?;
        if source_entry.kind == EntryKind::Directory
            && destination.starts_with(&(source.clone() + "/"))
        {
            return Err(VaultError::InvalidPath);
        }
        let mut replacements = Vec::new();
        for (path, entry) in &self.manifest.entries {
            if path == &source || path.starts_with(&(source.clone() + "/")) {
                let suffix = &path[source.len()..];
                replacements.push((
                    path.clone(),
                    format!("{destination}{suffix}"),
                    entry.clone(),
                ));
            }
        }
        let moving_old: std::collections::HashSet<String> =
            replacements.iter().map(|(old, _, _)| old.clone()).collect();
        for (_, new, _) in &replacements {
            let new_folded = new.to_lowercase();
            for (existing, existing_entry) in &self.manifest.entries {
                if moving_old.contains(existing) {
                    continue;
                }
                let existing_folded = existing.to_lowercase();
                if existing_folded == new_folded
                    || existing_folded.starts_with(&(new_folded.clone() + "/"))
                {
                    return Err(VaultError::DestinationExists);
                }
                if new_folded.starts_with(&(existing_folded + "/"))
                    && existing_entry.kind != EntryKind::Directory
                {
                    return Err(VaultError::WrongEntryType);
                }
            }
        }
        for (old, _, _) in &replacements {
            self.manifest.entries.remove(old);
        }
        for (_, new, entry) in replacements {
            self.manifest.entries.insert(new, entry);
        }
        self.dirty = true;
        Ok(())
    }

    pub fn resize(&mut self, new_capacity: u64) -> Result<(), VaultError> {
        let current = match self.manifest.mode {
            CapacityMode::Fixed(value) => value,
            CapacityMode::Dynamic { .. } => return Err(VaultError::WrongEntryType),
        };
        if new_capacity <= current {
            return Err(VaultError::CapacityCanOnlyIncrease);
        }
        if new_capacity > MAX_LOGICAL_CAPACITY || new_capacity < self.used_bytes() {
            return Err(VaultError::CapacityExceeded);
        }
        self.manifest.mode = CapacityMode::Fixed(new_capacity);
        self.dirty = true;
        Ok(())
    }

    pub fn set_dynamic_maximum(&mut self, maximum: Option<u64>) -> Result<(), VaultError> {
        if !matches!(self.manifest.mode, CapacityMode::Dynamic { .. }) {
            return Err(VaultError::WrongEntryType);
        }
        if maximum.is_some_and(|value| {
            value == 0 || value < self.used_bytes() || value > MAX_LOGICAL_CAPACITY
        }) {
            return Err(VaultError::MaximumBelowUsage);
        }
        self.manifest.mode = CapacityMode::Dynamic { maximum };
        self.dirty = true;
        Ok(())
    }

    /// Re-encrypt every blob into a new generation, then atomically replace the
    /// encrypted manifest under the new password. No plaintext file is staged.
    pub fn change_password(&mut self, new_password: &[u8]) -> Result<(), VaultError> {
        if new_password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let new_generation = random_id();
        let new_generation_dir = self.object_store.join(&new_generation);
        fs::create_dir(&new_generation_dir)?;
        set_private_dir_permissions(&new_generation_dir)?;
        let old_generation_dir = self.generation_dir();
        let mut manifest_committed = false;
        let result = (|| -> Result<(), VaultError> {
            for entry in self.manifest.entries.values() {
                if entry.kind != EntryKind::File {
                    continue;
                }
                let id = entry
                    .blob_id
                    .as_deref()
                    .ok_or(VaultError::InvalidManifest)?;
                let source = V3DecryptReader::new(
                    File::open(blob_path(&old_generation_dir, id)?)?,
                    self.password.as_slice(),
                    Some(decode_id(id)?),
                )?;
                let (written, staged) = stage_encrypted_blob(
                    &new_generation_dir,
                    id,
                    source,
                    entry.size,
                    new_password,
                )?;
                if written != entry.size {
                    return Err(VaultError::InvalidManifest);
                }
                staged
                    .persist_noclobber(blob_path(&new_generation_dir, id)?)
                    .map_err(|error| VaultError::Io(error.error))?;
            }
            sync_directory(&new_generation_dir)?;
            sync_directory(&self.object_store)?;
            let mut new_manifest = self.manifest.clone();
            new_manifest.generation = new_generation.clone();
            new_manifest.journal_sequence = 0;
            new_manifest.journal_epoch = random_id();
            let encoded =
                serde_json::to_vec(&new_manifest).map_err(|_| VaultError::InvalidManifest)?;
            if encoded.len() > MAX_MANIFEST_SIZE {
                return Err(VaultError::InvalidManifest);
            }
            let mut staged_manifest = NamedTempFile::new_in(output_parent(&self.container_path))?;
            encrypt_stream_v3_with_options_and_id(
                io::Cursor::new(&encoded),
                staged_manifest.as_file_mut(),
                new_password,
                DEFAULT_CHUNK_SIZE,
                CipherSuiteId::Aes256Gcm,
                Argon2Profile::STANDARD,
                None,
            )?;
            staged_manifest.as_file().sync_all()?;
            staged_manifest.as_file_mut().seek(SeekFrom::Start(0))?;
            let mut check = Zeroizing::new(Vec::new());
            svlt_crypto::decrypt_stream(staged_manifest.as_file_mut(), &mut *check, new_password)?;
            let decoded: Manifest =
                serde_json::from_slice(&check).map_err(|_| VaultError::InvalidManifest)?;
            validate_manifest(&decoded)?;
            // The old checkpoint contains the committed state, so replacing
            // the old-password journal before publishing the new checkpoint
            // preserves recovery if the process stops between these writes.
            reset_journal(&journal_path(&self.container_path)?)?;
            staged_manifest
                .persist(&self.container_path)
                .map_err(|error| VaultError::Io(error.error))?;
            // Atomic manifest replacement is the commit point. Once it
            // succeeds, never delete the new generation even if the following
            // directory-sync operation reports an error.
            manifest_committed = true;
            self.manifest = decoded;
            self.generation = new_generation.clone();
            self.password = Zeroizing::new(new_password.to_vec());
            self.dirty = false;
            sync_directory(output_parent(&self.container_path))?;
            Ok(())
        })();
        if result.is_err() && !manifest_committed {
            let _ = fs::remove_dir_all(&new_generation_dir);
        }
        if result.is_ok() {
            let _ = fs::remove_dir_all(old_generation_dir);
        }
        result
    }

    pub fn optimize(&mut self) -> Result<(), VaultError> {
        // Publish pending metadata changes before deleting any objects. If we
        // pruned first, the on-disk manifest could still reference a blob that
        // had just been deleted, making a crash turn a valid old commit into a
        // broken one.
        self.sync()?;
        compact_journal(
            &journal_path(&self.container_path)?,
            self.password.as_slice(),
            &self.manifest,
        )?;

        let generation_dir = self.generation_dir();
        let referenced: std::collections::HashSet<String> = self
            .manifest
            .entries
            .values()
            .filter_map(|entry| entry.blob_id.clone())
            .collect();
        for item in fs::read_dir(&generation_dir)? {
            let item = item?;
            if item.file_type()?.is_file() {
                let name = item.file_name().to_string_lossy().to_string();
                if name.ends_with(".svlt") {
                    let id = name.trim_end_matches(".svlt");
                    if !referenced.contains(id) {
                        fs::remove_file(item.path())?;
                    }
                }
            }
        }
        for item in fs::read_dir(&self.object_store)? {
            let item = item?;
            if item.file_type()?.is_dir() && item.file_name().to_string_lossy() != self.generation {
                fs::remove_dir_all(item.path())?;
            }
        }
        sync_directory(&generation_dir)?;
        sync_directory(&self.object_store)?;
        Ok(())
    }

    fn verify_blob_entry(&self, entry: &ManifestEntry) -> Result<(), VaultError> {
        if entry.kind != EntryKind::File {
            return Err(VaultError::WrongEntryType);
        }
        let id = entry
            .blob_id
            .as_deref()
            .ok_or(VaultError::InvalidManifest)?;
        let reader = V3DecryptReader::new(
            File::open(blob_path(&self.generation_dir(), id)?)?,
            self.password.as_slice(),
            Some(decode_id(id)?),
        )?;
        let mut reader = reader;
        let read = io::copy(&mut reader, &mut io::sink())?;
        if read != entry.size {
            return Err(VaultError::InvalidManifest);
        }
        Ok(())
    }

    /// Authenticates every encrypted file object. This is intentionally
    /// separate from `open`, which authenticates only the manifest.
    pub fn verify_all(&self) -> Result<(), VaultError> {
        for entry in self.manifest.entries.values() {
            if entry.kind == EntryKind::File {
                self.verify_blob_entry(entry)?;
            }
        }
        Ok(())
    }

    pub fn sync(&mut self) -> Result<(), VaultError> {
        if !self.dirty {
            return Ok(());
        }
        if self.manifest.generation != self.generation {
            return Err(VaultError::InvalidManifest);
        }
        if self.used_bytes()
            > self
                .manifest
                .mode
                .limit()
                .unwrap_or(MAX_LOGICAL_CAPACITY)
                .min(MAX_LOGICAL_CAPACITY)
        {
            return Err(VaultError::CapacityExceeded);
        }
        let mut committed = self.manifest.clone();
        committed.journal_sequence = committed
            .journal_sequence
            .checked_add(1)
            .ok_or(VaultError::InvalidManifest)?;
        let encoded = Zeroizing::new(
            serde_json::to_vec(&committed).map_err(|_| VaultError::InvalidManifest)?,
        );
        if encoded.len() > MAX_MANIFEST_SIZE {
            return Err(VaultError::InvalidManifest);
        }
        append_journal_commit(
            &journal_path(&self.container_path)?,
            self.password.as_slice(),
            &committed,
            &encoded,
        )?;
        self.manifest = committed;
        persist_manifest(
            &self.container_path,
            self.password.as_slice(),
            &self.manifest,
        )?;
        self.dirty = false;
        Ok(())
    }

    pub fn unmount(mut self) -> Result<(), VaultError> {
        self.sync()
    }

    fn generation_dir(&self) -> PathBuf {
        self.object_store.join(&self.generation)
    }

    fn used_bytes(&self) -> u64 {
        self.manifest
            .entries
            .values()
            .filter(|entry| entry.kind == EntryKind::File)
            .map(|entry| entry.size)
            .fold(0u64, u64::saturating_add)
    }

    fn ensure_parent_directory(&self, path: &str) -> Result<(), VaultError> {
        if let Some((parent, _)) = path.rsplit_once('/') {
            match self.manifest.entries.get(parent) {
                Some(entry) if entry.kind == EntryKind::Directory => Ok(()),
                Some(_) => Err(VaultError::WrongEntryType),
                None => Err(VaultError::NotFound),
            }
        } else {
            Ok(())
        }
    }

    fn ensure_new_path(&self, path: &str) -> Result<(), VaultError> {
        let folded = path.to_lowercase();
        if self
            .manifest
            .entries
            .keys()
            .any(|existing| existing.to_lowercase() == folded)
        {
            return Err(VaultError::DestinationExists);
        }
        // A file cannot also be an ancestor of another path, and a directory
        // cannot be replaced by a file through a case-only spelling change.
        for existing in self.manifest.entries.keys() {
            let existing_folded = existing.to_lowercase();
            if folded.starts_with(&(existing_folded.clone() + "/"))
                && self
                    .manifest
                    .entries
                    .get(existing)
                    .is_some_and(|entry| entry.kind != EntryKind::Directory)
            {
                return Err(VaultError::WrongEntryType);
            }
            if existing_folded.starts_with(&(folded.clone() + "/")) {
                return Err(VaultError::WrongEntryType);
            }
        }
        Ok(())
    }

    fn remaining_capacity(&self, old_size: u64) -> Result<u64, VaultError> {
        let used_without_old = self
            .used_bytes()
            .checked_sub(old_size)
            .ok_or(VaultError::CapacityExceeded)?;
        let limit = self
            .manifest
            .mode
            .limit()
            .unwrap_or(MAX_LOGICAL_CAPACITY)
            .min(MAX_LOGICAL_CAPACITY);
        limit
            .checked_sub(used_without_old)
            .ok_or(VaultError::CapacityExceeded)
    }

    fn check_capacity_change(&self, old_size: u64, new_size: u64) -> Result<(), VaultError> {
        let remaining = self.remaining_capacity(old_size)?;
        if new_size > remaining {
            return Err(VaultError::CapacityExceeded);
        }
        Ok(())
    }
}

// --------------------------- Streaming helpers ---------------------------

struct CappedReader<R> {
    inner: R,
    remaining: u64,
    exceeded: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            self.exceeded
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(io::Error::other("Vault capacity exceeded"));
        }
        let allowed = buffer
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buffer[..allowed])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

struct PatchReader<R> {
    source: R,
    old_size: u64,
    target_size: u64,
    patch_offset: u64,
    patch: Zeroizing<Vec<u8>>,
    position: u64,
    source_skip_done: bool,
}
impl<R: Read> PatchReader<R> {
    fn new(source: R, old_size: u64, patch_offset: u64, patch: Vec<u8>, target_size: u64) -> Self {
        Self {
            source,
            old_size,
            target_size,
            patch_offset,
            patch: Zeroizing::new(patch),
            position: 0,
            source_skip_done: false,
        }
    }
}
impl<R: Read> Read for PatchReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.target_size {
            return Ok(0);
        }
        let patch_end = self.patch_offset.saturating_add(self.patch.len() as u64);
        let mut written = 0usize;
        while written < output.len() && self.position < self.target_size {
            if self.position < self.patch_offset {
                if self.position < self.old_size {
                    let maximum = (self.patch_offset - self.position)
                        .min(self.old_size - self.position)
                        .min((output.len() - written) as u64)
                        as usize;
                    let n = self.source.read(&mut output[written..written + maximum])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "old Vault blob ended early",
                        ));
                    }
                    self.position += n as u64;
                    written += n;
                } else {
                    let n = (self.patch_offset - self.position).min((output.len() - written) as u64)
                        as usize;
                    output[written..written + n].fill(0);
                    self.position += n as u64;
                    written += n;
                }
                continue;
            }
            if self.position < patch_end {
                if !self.source_skip_done {
                    let skip = self
                        .patch
                        .len()
                        .min(self.old_size.saturating_sub(self.patch_offset) as usize);
                    let mut limited = (&mut self.source).take(skip as u64);
                    let skipped = io::copy(&mut limited, &mut io::sink())?;
                    if skipped != skip as u64 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "old Vault blob ended early",
                        ));
                    }
                    self.source_skip_done = true;
                }
                let patch_index = (self.position - self.patch_offset) as usize;
                let n = (self.patch.len() - patch_index).min(output.len() - written);
                output[written..written + n]
                    .copy_from_slice(&self.patch[patch_index..patch_index + n]);
                self.position += n as u64;
                written += n;
                continue;
            }
            if self.position < self.old_size {
                let n =
                    (self.old_size - self.position).min((output.len() - written) as u64) as usize;
                let read = self.source.read(&mut output[written..written + n])?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "old Vault blob ended early",
                    ));
                }
                self.position += read as u64;
                written += read;
            } else {
                break;
            }
        }
        Ok(written)
    }
}

struct ExtendReader<R> {
    source: R,
    old_size: u64,
    new_size: u64,
    position: u64,
}
impl<R> ExtendReader<R> {
    fn new(source: R, old_size: u64, new_size: u64) -> Self {
        Self {
            source,
            old_size,
            new_size,
            position: 0,
        }
    }
}
impl<R: Read> Read for ExtendReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.new_size {
            return Ok(0);
        }
        if self.position < self.old_size {
            let nmax = (self.old_size - self.position)
                .min(self.new_size - self.position)
                .min(output.len() as u64) as usize;
            let n = self.source.read(&mut output[..nmax])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "old Vault blob ended early",
                ));
            }
            self.position += n as u64;
            Ok(n)
        } else {
            let n = (self.new_size - self.position).min(output.len() as u64) as usize;
            output[..n].fill(0);
            self.position += n as u64;
            Ok(n)
        }
    }
}

fn stage_encrypted_blob<R: Read>(
    generation_dir: &Path,
    blob_id: &str,
    input: R,
    maximum: u64,
    password: &[u8],
) -> Result<(u64, NamedTempFile), VaultError> {
    let id = decode_id(blob_id)?;
    let exceeded = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let capped = CappedReader {
        inner: input,
        remaining: maximum,
        exceeded: exceeded.clone(),
    };
    let mut staged = Builder::new()
        .prefix(".svlt-blob-")
        .tempfile_in(generation_dir)?;
    let encrypt_result = encrypt_stream_v3_with_options_and_id(
        capped,
        staged.as_file_mut(),
        password,
        DEFAULT_CHUNK_SIZE,
        CipherSuiteId::Aes256Gcm,
        Argon2Profile::STANDARD,
        Some(id),
    );
    if encrypt_result.is_err() && exceeded.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(VaultError::CapacityExceeded);
    }
    encrypt_result?;
    let size = count_plaintext_size(staged.as_file_mut(), password, id)?;
    staged.as_file().sync_all()?;
    set_private_file_permissions(staged.as_file())?;
    Ok((size, staged))
}

fn write_encrypted_blob<R: Read>(
    generation_dir: &Path,
    blob_id: &str,
    input: R,
    maximum: u64,
    password: &[u8],
) -> Result<u64, VaultError> {
    let (size, staged) = stage_encrypted_blob(generation_dir, blob_id, input, maximum, password)?;
    staged
        .persist_noclobber(blob_path(generation_dir, blob_id)?)
        .map_err(|error| VaultError::Io(error.error))?;
    sync_directory(generation_dir)?;
    Ok(size)
}

fn count_plaintext_size(file: &mut File, password: &[u8], id: [u8; 16]) -> Result<u64, VaultError> {
    file.seek(SeekFrom::Start(0))?;
    let mut reader = V3DecryptReader::new(file.try_clone()?, password, Some(id))?;
    let mut count = 0u64;
    let mut buffer = Zeroizing::new([0u8; 64 * 1024]);
    loop {
        let n = reader.read(&mut buffer[..])?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .ok_or(VaultError::CapacityExceeded)?;
    }
    Ok(count)
}

fn read_manifest(path: &Path, password: &[u8]) -> Result<Manifest, VaultError> {
    let mut input = File::open(path)?;
    let mut writer = LimitedWriter::new(MAX_MANIFEST_SIZE);
    svlt_crypto::decrypt_stream(&mut input, &mut writer, password)?;
    let bytes = writer.into_inner();
    serde_json::from_slice(&bytes).map_err(|_| VaultError::LegacySnapshotNeedsMigration)
}

fn persist_manifest(path: &Path, password: &[u8], manifest: &Manifest) -> Result<(), VaultError> {
    let encoded =
        Zeroizing::new(serde_json::to_vec(manifest).map_err(|_| VaultError::InvalidManifest)?);
    if encoded.len() > MAX_MANIFEST_SIZE {
        return Err(VaultError::InvalidManifest);
    }
    let mut staged = NamedTempFile::new_in(output_parent(path))?;
    encrypt_stream_v3_with_options_and_id(
        io::Cursor::new(&encoded[..]),
        staged.as_file_mut(),
        password,
        DEFAULT_CHUNK_SIZE,
        CipherSuiteId::Aes256Gcm,
        Argon2Profile::STANDARD,
        None,
    )?;
    staged.as_file().sync_all()?;
    staged
        .persist(path)
        .map_err(|error| VaultError::Io(error.error))?;
    sync_directory(output_parent(path))
}

fn journal_path(container: &Path) -> Result<PathBuf, VaultError> {
    let name = container
        .file_name()
        .ok_or(VaultError::InvalidPath)?
        .to_string_lossy();
    Ok(output_parent(container).join(format!("{name}.journal")))
}

fn encrypt_journal_record(record: &JournalRecord, password: &[u8]) -> Result<Vec<u8>, VaultError> {
    let encoded = serde_json::to_vec(record).map_err(|_| VaultError::InvalidManifest)?;
    if encoded.len() > MAX_JOURNAL_RECORD_SIZE {
        return Err(VaultError::InvalidManifest);
    }
    let mut encrypted = Vec::new();
    encrypt_stream_v3_with_options_and_id(
        io::Cursor::new(encoded),
        &mut encrypted,
        password,
        DEFAULT_CHUNK_SIZE,
        CipherSuiteId::Aes256Gcm,
        Argon2Profile::STANDARD,
        None,
    )?;
    if encrypted.len() > MAX_JOURNAL_RECORD_SIZE {
        return Err(VaultError::InvalidManifest);
    }
    Ok(encrypted)
}

fn decrypt_journal_record(bytes: &[u8], password: &[u8]) -> Result<JournalRecord, VaultError> {
    let mut writer = LimitedWriter::new(MAX_JOURNAL_RECORD_SIZE);
    svlt_crypto::decrypt_stream(&mut io::Cursor::new(bytes), &mut writer, password)?;
    serde_json::from_slice(&writer.into_inner()).map_err(|_| VaultError::InvalidManifest)
}

fn journal_records(
    password: &[u8],
    manifest: &Manifest,
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
    let digest = Sha256::digest(payload);
    let hash = encode_hex(&digest);
    let transaction_id = random_id();
    let common = |kind, payload| JournalRecord {
        magic: JOURNAL_MAGIC.to_string(),
        epoch: manifest.journal_epoch.clone(),
        sequence: manifest.journal_sequence,
        transaction_id: transaction_id.clone(),
        kind,
        payload,
        payload_hash: Some(hash.clone()),
    };
    let transaction = encrypt_journal_record(
        &common(JournalKind::Transaction, Some(payload.to_vec())),
        password,
    )?;
    let commit = encrypt_journal_record(&common(JournalKind::Commit, None), password)?;
    Ok((transaction, commit))
}

fn write_frame(file: &mut File, encrypted: &[u8]) -> Result<(), VaultError> {
    if encrypted.len() > MAX_JOURNAL_RECORD_SIZE || encrypted.len() > u32::MAX as usize {
        return Err(VaultError::InvalidManifest);
    }
    file.write_all(&(encrypted.len() as u32).to_le_bytes())?;
    file.write_all(encrypted)?;
    file.sync_all()?;
    Ok(())
}

fn append_journal_commit(
    path: &Path,
    password: &[u8],
    manifest: &Manifest,
    payload: &[u8],
) -> Result<(), VaultError> {
    let (transaction, commit) = journal_records(password, manifest, payload)?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    set_private_file_permissions(&file)?;
    let start = file.metadata()?.len();
    if let Err(error) = write_frame(&mut file, &transaction) {
        file.set_len(start)?;
        file.sync_all()?;
        return Err(error);
    }
    let commit_start = file.metadata()?.len();
    if let Err(error) = write_frame(&mut file, &commit) {
        file.set_len(commit_start)?;
        file.sync_all()?;
        return Err(error);
    }
    sync_directory(output_parent(path))
}

fn recover_journal(
    path: &Path,
    password: &[u8],
    checkpoint: &Manifest,
) -> Result<Manifest, VaultError> {
    if !path.is_file() {
        return Ok(checkpoint.clone());
    }
    let mut file = File::open(path)?;
    let mut latest = checkpoint.clone();
    let mut last_sequence = 0u64;
    let mut pending: Option<(JournalRecord, Manifest)> = None;
    let mut first = true;
    loop {
        let mut length = [0u8; 4];
        match file.read_exact(&mut length) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        }
        let length = u32::from_le_bytes(length) as usize;
        if length == 0 || length > MAX_JOURNAL_RECORD_SIZE {
            return Err(VaultError::InvalidManifest);
        }
        let mut frame = vec![0u8; length];
        match file.read_exact(&mut frame) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        }
        let record = decrypt_journal_record(&frame, password)?;
        if record.magic != JOURNAL_MAGIC
            || record.epoch != checkpoint.journal_epoch
            || record.sequence == 0
            || !valid_id(&record.transaction_id)
        {
            return Err(VaultError::InvalidManifest);
        }
        if first {
            let valid_start = record.sequence == 1
                || (checkpoint.journal_sequence > 0
                    && record.sequence == checkpoint.journal_sequence)
                || record.sequence == checkpoint.journal_sequence.saturating_add(1);
            if !valid_start {
                return Err(VaultError::InvalidManifest);
            }
            last_sequence = record.sequence - 1;
            first = false;
        }
        match record.kind {
            JournalKind::Transaction => {
                if record.sequence != last_sequence + 1 {
                    return Err(VaultError::InvalidManifest);
                }
                let payload = record.payload.as_ref().ok_or(VaultError::InvalidManifest)?;
                let digest = encode_hex(&Sha256::digest(payload));
                if record.payload_hash.as_deref() != Some(digest.as_str()) {
                    return Err(VaultError::InvalidManifest);
                }
                let manifest: Manifest =
                    serde_json::from_slice(payload).map_err(|_| VaultError::InvalidManifest)?;
                validate_manifest(&manifest)?;
                if manifest.journal_sequence != record.sequence
                    || manifest.journal_epoch != record.epoch
                {
                    return Err(VaultError::InvalidManifest);
                }
                pending = Some((record, manifest));
            }
            JournalKind::Commit => {
                let Some((transaction, manifest)) = pending.take() else {
                    return Err(VaultError::InvalidManifest);
                };
                if transaction.sequence != record.sequence
                    || transaction.transaction_id != record.transaction_id
                    || transaction.payload_hash != record.payload_hash
                {
                    return Err(VaultError::InvalidManifest);
                }
                last_sequence = record.sequence;
                if last_sequence >= latest.journal_sequence {
                    latest = manifest;
                }
            }
        }
    }
    Ok(latest)
}

fn reset_journal(path: &Path) -> Result<(), VaultError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.sync_all()?;
    sync_directory(output_parent(path))
}

fn compact_journal(path: &Path, password: &[u8], manifest: &Manifest) -> Result<(), VaultError> {
    if manifest.journal_sequence == 0 {
        return reset_journal(path);
    }
    let payload =
        Zeroizing::new(serde_json::to_vec(manifest).map_err(|_| VaultError::InvalidManifest)?);
    let (transaction, commit) = journal_records(password, manifest, &payload)?;
    let mut staged = NamedTempFile::new_in(output_parent(path))?;
    write_frame(staged.as_file_mut(), &transaction)?;
    write_frame(staged.as_file_mut(), &commit)?;
    staged
        .persist(path)
        .map_err(|error| VaultError::Io(error.error))?;
    sync_directory(output_parent(path))
}

struct LimitedWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}
impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            limit,
        }
    }
    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}
impl Write for LimitedWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(input.len())
            .filter(|total| *total <= self.limit)
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault manifest size limit exceeded",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn validate_manifest(manifest: &Manifest) -> Result<(), VaultError> {
    if manifest.magic != MANIFEST_MAGIC
        || manifest.version != MANIFEST_VERSION
        || !valid_id(&manifest.generation)
    {
        return Err(VaultError::InvalidManifest);
    }
    validate_capacity_mode(manifest.mode)?;
    let mut casefolded = std::collections::HashSet::new();
    for (path, entry) in &manifest.entries {
        if normalize_relative(Path::new(path), false)? != *path {
            return Err(VaultError::InvalidManifest);
        }
        if !casefolded.insert(path.to_lowercase()) {
            return Err(VaultError::InvalidManifest);
        }
        match entry.kind {
            EntryKind::Directory if entry.size == 0 && entry.blob_id.is_none() => {}
            EntryKind::File if entry.blob_id.as_deref().is_some_and(valid_id) => {}
            _ => return Err(VaultError::InvalidManifest),
        }
        if let Some(parent) = path.rsplit_once('/').map(|(parent, _)| parent) {
            match manifest.entries.get(parent) {
                Some(parent_entry) if parent_entry.kind == EntryKind::Directory => {}
                _ => return Err(VaultError::InvalidManifest),
            }
        }
    }
    for path in manifest.entries.keys() {
        for ancestor in path
            .split('/')
            .scan(String::new(), |state, part| {
                if !state.is_empty() {
                    state.push('/');
                }
                state.push_str(part);
                Some(state.clone())
            })
            .take(path.split('/').count().saturating_sub(1))
        {
            if manifest
                .entries
                .get(&ancestor)
                .is_some_and(|entry| entry.kind != EntryKind::Directory)
            {
                return Err(VaultError::InvalidManifest);
            }
        }
    }
    let total = manifest
        .entries
        .values()
        .filter(|entry| entry.kind == EntryKind::File)
        .try_fold(0u64, |sum, entry| sum.checked_add(entry.size))
        .ok_or(VaultError::InvalidManifest)?;
    if manifest.mode.limit().is_some_and(|limit| total > limit) {
        return Err(VaultError::InvalidManifest);
    }
    Ok(())
}

/// Parse and validate an encoded Vault manifest. Exposed for diagnostics and
/// fuzz harnesses; callers must not treat this as password authentication.
pub fn validate_manifest_bytes(bytes: &[u8]) -> Result<(), VaultError> {
    if bytes.len() > MAX_MANIFEST_SIZE {
        return Err(VaultError::InvalidManifest);
    }
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| VaultError::InvalidManifest)?;
    validate_manifest(&manifest)
}

fn validate_capacity_mode(mode: CapacityMode) -> Result<(), VaultError> {
    match mode {
        CapacityMode::Fixed(value) if value == 0 || value > MAX_LOGICAL_CAPACITY => {
            Err(VaultError::CapacityExceeded)
        }
        CapacityMode::Dynamic {
            maximum: Some(value),
        } if value == 0 || value > MAX_LOGICAL_CAPACITY => Err(VaultError::CapacityExceeded),
        _ => Ok(()),
    }
}

fn parse_legacy_mode(bytes: &[u8]) -> Result<CapacityMode, VaultError> {
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::LegacySnapshotNeedsMigration)?;
    let mut lines = text.lines();
    if lines.next() != Some(LEGACY_META_MAGIC) {
        return Err(VaultError::LegacySnapshotNeedsMigration);
    }
    let mode = lines
        .next()
        .ok_or(VaultError::LegacySnapshotNeedsMigration)?;
    let value = lines
        .next()
        .ok_or(VaultError::LegacySnapshotNeedsMigration)?;
    if lines.next().is_some() {
        return Err(VaultError::LegacySnapshotNeedsMigration);
    }
    let parsed = match (mode, value) {
        ("fixed", value) => CapacityMode::Fixed(
            value
                .parse()
                .map_err(|_| VaultError::LegacySnapshotNeedsMigration)?,
        ),
        ("dynamic", "unlimited") => CapacityMode::Dynamic { maximum: None },
        ("dynamic", value) => CapacityMode::Dynamic {
            maximum: Some(
                value
                    .parse()
                    .map_err(|_| VaultError::LegacySnapshotNeedsMigration)?,
            ),
        },
        _ => return Err(VaultError::LegacySnapshotNeedsMigration),
    };
    validate_capacity_mode(parsed)?;
    Ok(parsed)
}

fn ensure_migration_directories(
    vault: &mut VaultService,
    path: &str,
    known: &mut std::collections::HashSet<String>,
    include_final: bool,
) -> Result<(), VaultError> {
    let components: Vec<_> = path.split('/').collect();
    let count = if include_final {
        components.len()
    } else {
        components.len().saturating_sub(1)
    };
    let mut current = String::new();
    for component in components.into_iter().take(count) {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(component);
        if known.insert(current.clone()) {
            match vault.create_dir(Path::new(&current)) {
                Ok(()) => {}
                Err(VaultError::DestinationExists) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn normalize_relative(path: &Path, allow_root: bool) -> Result<String, VaultError> {
    if path.as_os_str().is_empty() {
        return if allow_root {
            Ok(String::new())
        } else {
            Err(VaultError::InvalidPath)
        };
    }
    if path.is_absolute() {
        return Err(VaultError::InvalidPath);
    }
    let mut parts = Vec::new();
    for component in path.components() {
        let Component::Normal(part) = component else {
            return Err(VaultError::InvalidPath);
        };
        let text = part.to_str().ok_or(VaultError::InvalidPath)?;
        if text.is_empty()
            || text == "."
            || text == ".."
            || text
                .chars()
                .any(|ch| matches!(ch, '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'))
            || text.ends_with(' ')
            || text.ends_with('.')
            || text.eq_ignore_ascii_case(".svlt-vault-meta")
        {
            return Err(VaultError::InvalidPath);
        }
        let upper = text.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or("");
        let reserved = matches!(stem, "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit()
                && stem.as_bytes()[3] != b'0');
        if reserved {
            return Err(VaultError::InvalidPath);
        }
        parts.push(text.to_string());
    }
    if parts.is_empty() {
        return if allow_root {
            Ok(String::new())
        } else {
            Err(VaultError::InvalidPath)
        };
    }
    Ok(parts.join("/"))
}

fn object_store_path(container: &Path) -> Result<PathBuf, VaultError> {
    let name = container
        .file_name()
        .ok_or(VaultError::InvalidPath)?
        .to_string_lossy();
    Ok(output_parent(container).join(format!("{name}.data")))
}
fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
fn blob_path(generation_dir: &Path, id: &str) -> Result<PathBuf, VaultError> {
    if !valid_id(id) {
        return Err(VaultError::InvalidManifest);
    }
    Ok(generation_dir.join(format!("{id}.svlt")))
}
fn valid_id(id: &str) -> bool {
    id.len() == MAX_BLOB_ID_LEN && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn decode_id(id: &str) -> Result<[u8; 16], VaultError> {
    if !valid_id(id) {
        return Err(VaultError::InvalidManifest);
    }
    let mut output = [0u8; 16];
    for (index, chunk) in id.as_bytes().chunks_exact(2).enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| VaultError::InvalidManifest)?;
        output[index] = u8::from_str_radix(text, 16).map_err(|_| VaultError::InvalidManifest)?;
    }
    Ok(output)
}
fn random_id() -> String {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    encode_hex(&id)
}
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}
fn sync_directory(path: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn set_private_file_permissions(_file: &File) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        _file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
fn set_private_dir_permissions(_path: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encrypted_object_store_round_trip_and_random_access() {
        let dir = tempdir().unwrap();
        let container = dir.path().join("vault.svlt");
        let mut vault = VaultService::create(
            &container,
            CapacityMode::Dynamic { maximum: None },
            b"password",
        )
        .unwrap();
        vault.create_dir(Path::new("docs")).unwrap();
        let data = vec![0x4D; 2 * 1024 * 1024 + 17];
        vault.write_file(Path::new("docs/test.bin"), &data).unwrap();
        vault.sync().unwrap();
        let mut range = Vec::new();
        vault
            .read_file_range(Path::new("docs/test.bin"), 1024 * 1024 - 8, 64, &mut range)
            .unwrap();
        assert_eq!(range, data[1024 * 1024 - 8..1024 * 1024 - 8 + 64]);
        vault.unmount().unwrap();
        let reopened = VaultService::open(&container, b"password").unwrap();
        assert_eq!(
            reopened.read_file(Path::new("docs/test.bin")).unwrap(),
            data
        );
    }

    #[test]
    fn write_at_and_truncate_do_not_create_plaintext_files() {
        let dir = tempdir().unwrap();
        let container = dir.path().join("vault.svlt");
        let mut vault =
            VaultService::create(&container, CapacityMode::Fixed(1024 * 1024), b"password")
                .unwrap();
        vault.write_file(Path::new("data.bin"), b"abcdef").unwrap();
        vault
            .write_file_at(Path::new("data.bin"), 2, b"XYZ")
            .unwrap();
        assert_eq!(vault.read_file(Path::new("data.bin")).unwrap(), b"abXYZf");
        vault.truncate(Path::new("data.bin"), 3).unwrap();
        assert_eq!(vault.read_file(Path::new("data.bin")).unwrap(), b"abX");
        assert!(!dir
            .path()
            .join("vault.svlt.data")
            .join(&vault.generation)
            .join("data.bin")
            .exists());
    }

    #[test]
    fn migrates_v05_snapshot_streaming_and_retains_source() {
        let dir = tempdir().unwrap();
        let legacy_root = dir.path().join("vault");
        fs::create_dir(&legacy_root).unwrap();
        fs::create_dir(legacy_root.join("docs")).unwrap();
        fs::write(
            legacy_root.join(".svlt-vault-meta"),
            "SVLT_VAULT_META_1\nfixed\n1048576\n",
        )
        .unwrap();
        let payload = vec![0xA7; 256 * 1024 + 9];
        fs::write(legacy_root.join("docs\u{005c}report.bin"), &payload).unwrap();
        let legacy = dir.path().join("legacy.svlt");
        svlt_archive::ArchiveService::new()
            .create(
                std::slice::from_ref(&legacy_root),
                &legacy,
                b"legacy-password",
            )
            .unwrap();
        let original = fs::read(&legacy).unwrap();
        let migrated = dir.path().join("migrated.svlt");
        let report = VaultService::migrate_v05_snapshot(
            &legacy,
            &migrated,
            b"legacy-password",
            b"new-password",
        )
        .unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.directories, 1);
        assert_eq!(report.bytes, payload.len() as u64);
        assert!(report.verified);
        assert_eq!(fs::read(&legacy).unwrap(), original);
        let vault = VaultService::open(&migrated, b"new-password").unwrap();
        assert_eq!(
            vault.read_file(Path::new("docs/report.bin")).unwrap(),
            payload
        );
    }

    #[test]
    fn committed_journal_recovers_when_manifest_checkpoint_is_stale() {
        let dir = tempdir().unwrap();
        let container = dir.path().join("journal.svlt");
        let mut vault = VaultService::create(
            &container,
            CapacityMode::Dynamic { maximum: None },
            b"journal-password",
        )
        .unwrap();
        let stale_checkpoint = fs::read(&container).unwrap();
        vault
            .write_file(Path::new("committed.txt"), b"commit-record recovery")
            .unwrap();
        vault.sync().unwrap();
        fs::write(&container, stale_checkpoint).unwrap();
        drop(vault);

        let recovered = VaultService::open(&container, b"journal-password").unwrap();
        assert_eq!(
            recovered.read_file(Path::new("committed.txt")).unwrap(),
            b"commit-record recovery"
        );
        assert_eq!(recovered.manifest.journal_sequence, 2);
    }
}
