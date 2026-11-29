//! Snapshot-based encrypted Vault storage engine.
//!
//! The Vault keeps a private working directory while open and persists its
//! committed state as an encrypted `.svlt` archive. Each `sync` creates and
//! verifies a complete replacement snapshot before swapping it into place.
//! The design is intentionally single-process/single-writer; a create-new lock
//! file prevents a second writer from opening the same container.
//!
//! This is the storage/Core layer only. OS filesystem mounting is implemented
//! by platform adapters and is not claimed by this crate.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use fs2::FileExt;
use svlt_archive::ArchiveService;
use tempfile::{Builder, NamedTempFile, TempDir};
use thiserror::Error;
use walkdir::WalkDir;
use zeroize::Zeroizing;

const META_FILE: &str = ".svlt-vault-meta";
const META_MAGIC: &str = "SVLT_VAULT_META_1";
const MAX_LOGICAL_CAPACITY: u64 = 1_u64 << 40;
static SNAPSHOT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VaultEntry {
    pub path: String,
    pub is_directory: bool,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VaultStatus {
    pub mode: CapacityMode,
    pub used_bytes: u64,
    pub capacity_limit: Option<u64>,
    pub dirty: bool,
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("encrypted archive error: {0}")]
    Archive(#[from] svlt_archive::ArchiveError),
    #[error("vault path is invalid or escapes the vault root")]
    InvalidPath,
    #[error("requested operation exceeds the vault capacity")]
    CapacityExceeded,
    #[error("vault container already exists")]
    AlreadyExists,
    #[error("vault container was not found")]
    NotFound,
    #[error("vault is already open by another process")]
    Busy,
    #[error("vault metadata is malformed or unsupported")]
    InvalidMetadata,
    #[error("vault cannot be opened because multiple recovery backups exist")]
    RecoveryRequired,
    #[error("destination already exists")]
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
}

struct VaultLock {
    _file: File,
}

impl VaultLock {
    fn acquire(container: &Path) -> Result<Self, VaultError> {
        let parent = output_parent(container);
        let name = container
            .file_name()
            .ok_or(VaultError::InvalidPath)?
            .to_string_lossy();
        let path = parent.join(format!("{name}.lock"));
        let file = OpenOptions::new().read(true).write(true).create(true).open(&path)?;
        FileExt::try_lock_exclusive(&file).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                VaultError::Busy
            } else {
                VaultError::Io(error)
            }
        })?;
        Ok(Self { _file: file })
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self._file);
        // Keep the zero-byte lock file: unlinking a locked file can create a
        // race where another process locks a different inode on Unix.
    }
}

pub struct VaultService {
    container_path: PathBuf,
    _workspace: TempDir,
    data_root: PathBuf,
    password: Zeroizing<Vec<u8>>,
    mode: CapacityMode,
    dirty: bool,
    _lock: VaultLock,
}

impl VaultService {
    /// Create a new empty Vault and commit its initial encrypted snapshot.
    pub fn create(
        container_path: &Path,
        mode: CapacityMode,
        password: &[u8],
    ) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        if container_path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        if let Some(limit) = mode.limit() {
            if limit == 0 || limit > MAX_LOGICAL_CAPACITY {
                return Err(VaultError::CapacityExceeded);
            }
        }
        let lock = VaultLock::acquire(container_path)?;
        let workspace = TempDir::new()?;
        let data_root = workspace.path().join("vault");
        fs::create_dir(&data_root)?;
        write_metadata(&data_root.join(META_FILE), mode)?;

        let mut vault = Self {
            container_path: container_path.to_path_buf(),
            _workspace: workspace,
            data_root,
            password: Zeroizing::new(password.to_vec()),
            mode,
            dirty: true,
            _lock: lock,
        };
        vault.sync()?;
        Ok(vault)
    }

    /// Open an existing Vault, authenticate it, and materialize its encrypted
    /// archive into a private temporary workspace.
    pub fn open(container_path: &Path, password: &[u8]) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let lock = VaultLock::acquire(container_path)?;
        recover_missing_container(container_path)?;
        if !container_path.exists() {
            return Err(VaultError::NotFound);
        }
        let workspace = TempDir::new()?;
        let extracted = workspace.path().join("extracted");
        ArchiveService::new().extract(container_path, &extracted, password)?;
        let data_root = extracted.join("vault");
        if !data_root.is_dir() {
            return Err(VaultError::InvalidMetadata);
        }
        let mode = read_metadata(&data_root.join(META_FILE))?;
        Ok(Self {
            container_path: container_path.to_path_buf(),
            _workspace: workspace,
            data_root,
            password: Zeroizing::new(password.to_vec()),
            mode,
            dirty: false,
            _lock: lock,
        })
    }

    pub fn status(&self) -> Result<VaultStatus, VaultError> {
        Ok(VaultStatus {
            mode: self.mode,
            used_bytes: self.used_bytes()?,
            capacity_limit: self.mode.limit(),
            dirty: self.dirty,
        })
    }

    pub fn list(&self, relative: &Path) -> Result<Vec<VaultEntry>, VaultError> {
        let directory = if relative.as_os_str().is_empty() {
            self.data_root.clone()
        } else {
            self.resolve(relative)?
        };
        if !directory.is_dir() {
            return Err(VaultError::WrongEntryType);
        }
        let mut result = Vec::new();
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            if path.file_name().is_some_and(|name| name == META_FILE) {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file()) {
                return Err(VaultError::InvalidMetadata);
            }
            result.push(VaultEntry {
                path: entry.file_name().to_string_lossy().into_owned(),
                is_directory: metadata.is_dir(),
                size: if metadata.is_file() { metadata.len() } else { 0 },
            });
        }
        result.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(result)
    }

    pub fn create_file(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = self.resolve(relative)?;
        let parent = path.parent().ok_or(VaultError::InvalidPath)?;
        if !parent.is_dir() {
            return Err(VaultError::NotFound);
        }
        let file = OpenOptions::new().write(true).create_new(true).open(&path)?;
        set_private_file_permissions(&file)?;
        self.dirty = true;
        Ok(())
    }

    pub fn create_dir(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = self.resolve(relative)?;
        fs::create_dir(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        self.dirty = true;
        Ok(())
    }

    /// Atomically replace a file's contents inside the private working tree.
    /// The committed encrypted container is not changed until `sync` succeeds.
    pub fn write_file(&mut self, relative: &Path, bytes: &[u8]) -> Result<(), VaultError> {
        self.write_file_from(relative, io::Cursor::new(bytes))
    }

    /// Streaming variant of `write_file`; the input is staged before replacement.
    pub fn write_file_from<R: Read>(
        &mut self,
        relative: &Path,
        mut input: R,
    ) -> Result<(), VaultError> {
        let path = self.resolve(relative)?;
        let parent = path.parent().ok_or(VaultError::InvalidPath)?;
        if !parent.is_dir() {
            return Err(VaultError::NotFound);
        }
        if path.exists() && !path.is_file() {
            return Err(VaultError::WrongEntryType);
        }
        let previous_size = if path.is_file() {
            fs::metadata(&path)?.len()
        } else {
            0
        };
        let current_usage = self.used_bytes()?;
        let base_usage = current_usage
            .checked_sub(previous_size)
            .ok_or(VaultError::CapacityExceeded)?;
        let total_limit = self.mode.limit().unwrap_or(1_u64 << 40).min(1_u64 << 40);
        let remaining = total_limit
            .checked_sub(base_usage)
            .ok_or(VaultError::CapacityExceeded)?;
        let mut staged = NamedTempFile::new_in(parent)?;
        let mut limited_input = input.take(remaining.saturating_add(1));
        let written = io::copy(&mut limited_input, staged.as_file_mut())?;
        if written > remaining {
            return Err(VaultError::CapacityExceeded);
        }
        staged.as_file().sync_all()?;
        set_private_file_permissions(staged.as_file())?;
        staged.persist(&path).map_err(|error| VaultError::Io(error.error))?;
        self.dirty = true;
        Ok(())
    }

    /// Read a byte range without loading the complete file into memory.
    pub fn read_file_range<W: Write>(
        &self,
        relative: &Path,
        offset: u64,
        length: u64,
        output: &mut W,
    ) -> Result<u64, VaultError> {
        let path = self.resolve(relative)?;
        if !path.is_file() {
            return Err(VaultError::FileNotFound);
        }
        let mut input = File::open(path)?;
        input.seek(SeekFrom::Start(offset))?;
        Ok(io::copy(&mut input.take(length), output)?)
    }

    /// Atomically write at a byte offset. Gaps are zero-filled and the existing
    /// file remains intact if the replacement cannot be completed.
    pub fn write_file_at(
        &mut self,
        relative: &Path,
        offset: u64,
        data: &[u8],
    ) -> Result<(), VaultError> {
        if data.is_empty() {
            return Ok(());
        }
        let path = self.resolve(relative)?;
        let parent = path.parent().ok_or(VaultError::InvalidPath)?;
        if !parent.is_dir() {
            return Err(VaultError::NotFound);
        }
        if path.exists() && !path.is_file() {
            return Err(VaultError::WrongEntryType);
        }
        let old_size = if path.is_file() { fs::metadata(&path)?.len() } else { 0 };
        let end = offset.checked_add(data.len() as u64).ok_or(VaultError::CapacityExceeded)?;
        let new_size = old_size.max(end);
        self.check_capacity_change(old_size, new_size)?;

        let mut staged = NamedTempFile::new_in(parent)?;
        if path.is_file() {
            let mut existing = File::open(&path)?;
            io::copy(&mut existing, staged.as_file_mut())?;
        }
        if offset > old_size {
            staged.as_file_mut().set_len(offset)?;
        }
        staged.as_file_mut().seek(SeekFrom::Start(offset))?;
        staged.as_file_mut().write_all(data)?;
        staged.as_file_mut().set_len(new_size)?;
        staged.as_file().sync_all()?;
        set_private_file_permissions(staged.as_file())?;
        staged.persist(&path).map_err(|error| VaultError::Io(error.error))?;
        self.dirty = true;
        Ok(())
    }

    /// Change the logical file length. Extending a file exposes zero-filled bytes.
    pub fn truncate(&mut self, relative: &Path, new_size: u64) -> Result<(), VaultError> {
        let path = self.resolve(relative)?;
        if !path.is_file() {
            return Err(VaultError::FileNotFound);
        }
        let old_size = fs::metadata(&path)?.len();
        if old_size == new_size {
            return Ok(());
        }
        self.check_capacity_change(old_size, new_size)?;
        let parent = path.parent().ok_or(VaultError::InvalidPath)?;
        let mut staged = NamedTempFile::new_in(parent)?;
        let mut existing = File::open(&path)?;
        io::copy(&mut existing, staged.as_file_mut())?;
        staged.as_file_mut().set_len(new_size)?;
        staged.as_file().sync_all()?;
        set_private_file_permissions(staged.as_file())?;
        staged.persist(&path).map_err(|error| VaultError::Io(error.error))?;
        self.dirty = true;
        Ok(())
    }

    pub fn read_file(&self, relative: &Path) -> Result<Vec<u8>, VaultError> {
        let mut output = Vec::new();
        self.read_file_to(relative, &mut output)?;
        Ok(output)
    }

    pub fn read_file_to<W: Write>(
        &self,
        relative: &Path,
        mut output: W,
    ) -> Result<u64, VaultError> {
        let path = self.resolve(relative)?;
        if !path.is_file() {
            return Err(VaultError::FileNotFound);
        }
        let mut input = File::open(path)?;
        Ok(io::copy(&mut input, &mut output)?)
    }

    pub fn remove_file(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = self.resolve(relative)?;
        if !path.is_file() {
            return Err(VaultError::FileNotFound);
        }
        fs::remove_file(path)?;
        self.dirty = true;
        Ok(())
    }

    pub fn remove_dir(&mut self, relative: &Path) -> Result<(), VaultError> {
        let path = self.resolve(relative)?;
        if !path.is_dir() {
            return Err(VaultError::WrongEntryType);
        }
        fs::remove_dir(path)?;
        self.dirty = true;
        Ok(())
    }

    pub fn rename(&mut self, from: &Path, to: &Path) -> Result<(), VaultError> {
        let source = self.resolve(from)?;
        let destination = self.resolve(to)?;
        if !source.exists() {
            return Err(VaultError::NotFound);
        }
        if source.is_dir() && destination.starts_with(&source) {
            return Err(VaultError::InvalidPath);
        }
        if destination.exists() {
            return Err(VaultError::DestinationExists);
        }
        let parent = destination.parent().ok_or(VaultError::InvalidPath)?;
        if !parent.is_dir() {
            return Err(VaultError::NotFound);
        }
        fs::rename(source, destination)?;
        self.dirty = true;
        Ok(())
    }

    /// Increase fixed logical capacity. Dynamic vaults use their configured max.
    pub fn resize(&mut self, new_capacity: u64) -> Result<(), VaultError> {
        let current = match self.mode {
            CapacityMode::Fixed(value) => value,
            CapacityMode::Dynamic { .. } => return Err(VaultError::WrongEntryType),
        };
        if new_capacity <= current || new_capacity < self.used_bytes()? {
            return Err(VaultError::CapacityCanOnlyIncrease);
        }
        if new_capacity > MAX_LOGICAL_CAPACITY {
            return Err(VaultError::CapacityExceeded);
        }
        self.mode = CapacityMode::Fixed(new_capacity);
        write_metadata(&self.data_root.join(META_FILE), self.mode)?;
        self.dirty = true;
        Ok(())
    }

    /// Change the Vault password by building and verifying a complete new
    /// encrypted snapshot first. The current container remains intact if this
    /// operation fails. This re-encrypts the snapshot; it is not DEK rewrapping.
    pub fn change_password(&mut self, new_password: &[u8]) -> Result<(), VaultError> {
        if new_password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let replacement = Zeroizing::new(new_password.to_vec());
        commit_snapshot(&self.data_root, &self.container_path, &replacement)?;
        self.password = replacement;
        self.dirty = false;
        Ok(())
    }

    /// Update the maximum logical size of a dynamic Vault.
    pub fn set_dynamic_maximum(&mut self, maximum: Option<u64>) -> Result<(), VaultError> {
        if !matches!(self.mode, CapacityMode::Dynamic { .. }) {
            return Err(VaultError::WrongEntryType);
        }
        if let Some(limit) = maximum {
            if limit == 0 || limit < self.used_bytes()? {
                return Err(VaultError::MaximumBelowUsage);
            }
            if limit > MAX_LOGICAL_CAPACITY {
                return Err(VaultError::CapacityExceeded);
            }
        }
        self.mode = CapacityMode::Dynamic { maximum };
        write_metadata(&self.data_root.join(META_FILE), self.mode)?;
        self.dirty = true;
        Ok(())
    }

    /// Rebuild and verify the current snapshot, removing obsolete historical
    /// records because this Vault backend uses full snapshots rather than an
    /// append-only record journal.
    pub fn optimize(&mut self) -> Result<(), VaultError> {
        self.dirty = true;
        self.sync()
    }

    /// Commit changes to a fully encrypted replacement snapshot.
    pub fn sync(&mut self) -> Result<(), VaultError> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(limit) = self.mode.limit() {
            if self.used_bytes()? > limit {
                return Err(VaultError::CapacityExceeded);
            }
        }
        commit_snapshot(&self.data_root, &self.container_path, &self.password)?;
        self.dirty = false;
        Ok(())
    }

    /// Commit and close the Vault. Dropping the service without calling this
    /// method discards unsaved working-tree changes.
    pub fn unmount(mut self) -> Result<(), VaultError> {
        self.sync()
    }

    fn check_capacity_change(&self, old_size: u64, new_size: u64) -> Result<(), VaultError> {
        if new_size > (1_u64 << 40) {
            return Err(VaultError::CapacityExceeded);
        }
        let usage_without_old = self
            .used_bytes()?
            .checked_sub(old_size)
            .ok_or(VaultError::CapacityExceeded)?;
        let projected = usage_without_old
            .checked_add(new_size)
            .ok_or(VaultError::CapacityExceeded)?;
        let maximum = self.mode.limit().unwrap_or(1_u64 << 40).min(1_u64 << 40);
        if projected > maximum {
            return Err(VaultError::CapacityExceeded);
        }
        Ok(())
    }

    fn used_bytes(&self) -> Result<u64, VaultError> {
        let mut total = 0u64;
        for item in WalkDir::new(&self.data_root).follow_links(false).min_depth(1) {
            let entry = item.map_err(|error| {
                VaultError::Io(error.into_io_error().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::Other, "vault traversal failed")
                }))
            })?;
            if entry.file_name() == META_FILE {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() {
                return Err(VaultError::InvalidMetadata);
            }
            if metadata.is_file() {
                total = total
                    .checked_add(metadata.len())
                    .ok_or(VaultError::CapacityExceeded)?;
            }
        }
        Ok(total)
    }

    fn resolve(&self, relative: &Path) -> Result<PathBuf, VaultError> {
        let mut output = self.data_root.clone();
        let mut count = 0usize;
        for component in relative.components() {
            match component {
                Component::Normal(part) => {
                    let text = part.to_str().ok_or(VaultError::InvalidPath)?;
                    let upper = text.to_ascii_uppercase();
                    let device_stem = upper.split('.').next().unwrap_or("");
                    let reserved_device = matches!(device_stem, "CON" | "PRN" | "AUX" | "NUL")
                        || (device_stem.len() == 4
                            && (device_stem.starts_with("COM") || device_stem.starts_with("LPT"))
                            && device_stem.as_bytes()[3].is_ascii_digit()
                            && device_stem.as_bytes()[3] != b'0');
                    if text.is_empty()
                        || text.eq_ignore_ascii_case(META_FILE)
                        || text.contains('\\')
                        || text.contains(':')
                        || text.contains('\0')
                        || text.contains('<')
                        || text.contains('>')
                        || text.contains('"')
                        || text.contains('|')
                        || text.contains('?')
                        || text.contains('*')
                        || text.ends_with(' ')
                        || text.ends_with('.')
                        || reserved_device
                    {
                        return Err(VaultError::InvalidPath);
                    }
                    output.push(part);
                    count += 1;
                }
                _ => return Err(VaultError::InvalidPath),
            }
        }
        if count == 0 {
            return Err(VaultError::InvalidPath);
        }
        // Reject a symlink in any existing component to prevent escaping the root.
        let mut current = self.data_root.clone();
        for component in relative.components() {
            if let Component::Normal(part) = component {
                current.push(part);
                if current.exists() && fs::symlink_metadata(&current)?.file_type().is_symlink() {
                    return Err(VaultError::InvalidPath);
                }
            }
        }
        Ok(output)
    }
}

fn set_private_file_permissions(file: &File) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn write_metadata(path: &Path, mode: CapacityMode) -> Result<(), VaultError> {
    let text = match mode {
        CapacityMode::Fixed(capacity) => format!("{META_MAGIC}\nfixed\n{capacity}\n"),
        CapacityMode::Dynamic { maximum: Some(maximum) } => {
            format!("{META_MAGIC}\ndynamic\n{maximum}\n")
        }
        CapacityMode::Dynamic { maximum: None } => format!("{META_MAGIC}\ndynamic\nunlimited\n"),
    };
    fs::write(path, text)?;
    Ok(())
}

fn read_metadata(path: &Path) -> Result<CapacityMode, VaultError> {
    let text = fs::read_to_string(path).map_err(|_| VaultError::InvalidMetadata)?;
    let mut lines = text.lines();
    if lines.next() != Some(META_MAGIC) {
        return Err(VaultError::InvalidMetadata);
    }
    let mode = lines.next().ok_or(VaultError::InvalidMetadata)?;
    let value = lines.next().ok_or(VaultError::InvalidMetadata)?;
    match (mode, value) {
        ("fixed", value) => {
            let capacity = value.parse::<u64>().map_err(|_| VaultError::InvalidMetadata)?;
            if capacity == 0 || capacity > MAX_LOGICAL_CAPACITY {
                return Err(VaultError::InvalidMetadata);
            }
            Ok(CapacityMode::Fixed(capacity))
        }
        ("dynamic", "unlimited") => Ok(CapacityMode::Dynamic { maximum: None }),
        ("dynamic", value) => {
            let maximum = value.parse::<u64>().map_err(|_| VaultError::InvalidMetadata)?;
            if maximum == 0 || maximum > MAX_LOGICAL_CAPACITY {
                return Err(VaultError::InvalidMetadata);
            }
            Ok(CapacityMode::Dynamic { maximum: Some(maximum) })
        }
        _ => Err(VaultError::InvalidMetadata),
    }
}

fn commit_snapshot(
    data_root: &Path,
    container_path: &Path,
    password: &[u8],
) -> Result<(), VaultError> {
    let parent = output_parent(container_path);
    if !parent.is_dir() {
        return Err(VaultError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "container parent directory does not exist",
        )));
    }
    let sequence = SNAPSHOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let prefix = format!(".svlt-vault-pending-{}-{sequence}-", std::process::id());
    let placeholder = Builder::new().prefix(&prefix).tempfile_in(parent)?;
    let pending_path = placeholder.path().to_path_buf();
    drop(placeholder);

    let archive_service = ArchiveService::new();
    if let Err(error) = archive_service.create(&[data_root.to_path_buf()], &pending_path, password) {
        let _ = fs::remove_file(&pending_path);
        return Err(VaultError::Archive(error));
    }
    if let Err(error) = archive_service.verify(&pending_path, password) {
        let _ = fs::remove_file(&pending_path);
        return Err(VaultError::Archive(error));
    }

    if !container_path.exists() {
        fs::rename(&pending_path, container_path)?;
        return Ok(());
    }

    let filename = container_path
        .file_name()
        .ok_or(VaultError::InvalidPath)?
        .to_string_lossy();
    let backup_prefix = format!(".svlt-vault-backup-{filename}-");
    let backup_placeholder = Builder::new().prefix(&backup_prefix).tempfile_in(parent)?;
    let backup_path = backup_placeholder.path().to_path_buf();
    drop(backup_placeholder);

    fs::rename(container_path, &backup_path)?;
    if let Err(error) = fs::rename(&pending_path, container_path) {
        let restore = fs::rename(&backup_path, container_path);
        let _ = fs::remove_file(&pending_path);
        if restore.is_err() {
            return Err(VaultError::RecoveryRequired);
        }
        return Err(VaultError::Io(error));
    }
    // If deletion fails, the verified previous snapshot remains as a recovery backup.
    let _ = fs::remove_file(backup_path);
    Ok(())
}

fn recover_missing_container(container_path: &Path) -> Result<(), VaultError> {
    if container_path.exists() {
        return Ok(());
    }
    let parent = output_parent(container_path);
    let filename = container_path
        .file_name()
        .ok_or(VaultError::InvalidPath)?
        .to_string_lossy();
    let prefix = format!(".svlt-vault-backup-{filename}-");
    let mut backups = Vec::new();
    for item in fs::read_dir(parent)? {
        let entry = item?;
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            backups.push(entry.path());
        }
    }
    match backups.len() {
        0 => Err(VaultError::NotFound),
        1 => {
            fs::rename(&backups[0], container_path)?;
            Ok(())
        }
        _ => Err(VaultError::RecoveryRequired),
    }
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
