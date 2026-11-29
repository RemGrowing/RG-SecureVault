//! Platform-neutral virtual filesystem facade over the Vault Core API.
//!
//! This crate defines the operations that WinFsp/FUSE adapters must expose.
//! It does not itself mount a drive; OS-specific adapters are separate crates
//! and require their own system dependencies and integration validation.

use std::path::{Component, Path, PathBuf};
use thiserror::Error;

use svlt_vault::{VaultEntry, VaultError, VaultService, VaultStatus};

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("vault operation failed: {0}")]
    Vault(#[from] VaultError),
    #[error("virtual path must be relative and remain inside the vault")]
    InvalidPath,
    #[error("path does not exist")]
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VirtualPath(PathBuf);

impl VirtualPath {
    pub fn parse(value: &str) -> Result<Self, VfsError> {
        if value.is_empty() || value.contains('\\') || value.contains(':') || value.contains('\0') {
            return Err(VfsError::InvalidPath);
        }
        let path = Path::new(value);
        if path.is_absolute() {
            return Err(VfsError::InvalidPath);
        }
        for component in path.components() {
            match component {
                Component::Normal(_) => {}
                _ => return Err(VfsError::InvalidPath),
            }
        }
        Ok(Self(path.to_path_buf()))
    }

    pub fn root() -> Self {
        Self(PathBuf::new())
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAttr {
    pub kind: NodeKind,
    pub size: u64,
}

pub trait VirtualFs {
    fn lookup(&self, path: &VirtualPath) -> Result<NodeAttr, VfsError>;
    fn readdir(&self, path: &VirtualPath) -> Result<Vec<VaultEntry>, VfsError>;
    fn read(&self, path: &VirtualPath) -> Result<Vec<u8>, VfsError>;
    fn read_at(&self, path: &VirtualPath, offset: u64, length: u64) -> Result<Vec<u8>, VfsError>;
    fn write(&mut self, path: &VirtualPath, bytes: &[u8]) -> Result<(), VfsError>;
    fn write_at(&mut self, path: &VirtualPath, offset: u64, bytes: &[u8]) -> Result<(), VfsError>;
    fn truncate(&mut self, path: &VirtualPath, size: u64) -> Result<(), VfsError>;
    fn create(&mut self, path: &VirtualPath) -> Result<(), VfsError>;
    fn mkdir(&mut self, path: &VirtualPath) -> Result<(), VfsError>;
    fn unlink(&mut self, path: &VirtualPath) -> Result<(), VfsError>;
    fn rmdir(&mut self, path: &VirtualPath) -> Result<(), VfsError>;
    fn rename(&mut self, from: &VirtualPath, to: &VirtualPath) -> Result<(), VfsError>;
    fn statfs(&self) -> Result<VaultStatus, VfsError>;
    fn sync(&mut self) -> Result<(), VfsError>;
}

pub struct VaultFileSystem {
    vault: VaultService,
}

impl VaultFileSystem {
    pub fn new(vault: VaultService) -> Self {
        Self { vault }
    }

    pub fn into_vault(self) -> VaultService {
        self.vault
    }

    pub fn vault(&self) -> &VaultService {
        &self.vault
    }
}

impl VirtualFs for VaultFileSystem {
    fn lookup(&self, path: &VirtualPath) -> Result<NodeAttr, VfsError> {
        if path.0.as_os_str().is_empty() {
            return Ok(NodeAttr {
                kind: NodeKind::Directory,
                size: 0,
            });
        }
        let parent = path.0.parent().ok_or(VfsError::InvalidPath)?;
        let name = path.0.file_name().ok_or(VfsError::InvalidPath)?;
        let entries = self.vault.list(parent)?;
        let entry = entries
            .into_iter()
            .find(|entry| entry.path == name.to_string_lossy())
            .ok_or(VfsError::NotFound)?;
        Ok(NodeAttr {
            kind: if entry.is_directory {
                NodeKind::Directory
            } else {
                NodeKind::File
            },
            size: entry.size,
        })
    }

    fn readdir(&self, path: &VirtualPath) -> Result<Vec<VaultEntry>, VfsError> {
        Ok(self.vault.list(path.as_path())?)
    }

    fn read(&self, path: &VirtualPath) -> Result<Vec<u8>, VfsError> {
        Ok(self.vault.read_file(path.as_path())?)
    }

    fn read_at(&self, path: &VirtualPath, offset: u64, length: u64) -> Result<Vec<u8>, VfsError> {
        let mut output = Vec::new();
        self.vault
            .read_file_range(path.as_path(), offset, length, &mut output)?;
        Ok(output)
    }

    fn write(&mut self, path: &VirtualPath, bytes: &[u8]) -> Result<(), VfsError> {
        Ok(self.vault.write_file(path.as_path(), bytes)?)
    }

    fn write_at(&mut self, path: &VirtualPath, offset: u64, bytes: &[u8]) -> Result<(), VfsError> {
        Ok(self.vault.write_file_at(path.as_path(), offset, bytes)?)
    }

    fn truncate(&mut self, path: &VirtualPath, size: u64) -> Result<(), VfsError> {
        Ok(self.vault.truncate(path.as_path(), size)?)
    }

    fn create(&mut self, path: &VirtualPath) -> Result<(), VfsError> {
        Ok(self.vault.create_file(path.as_path())?)
    }

    fn mkdir(&mut self, path: &VirtualPath) -> Result<(), VfsError> {
        Ok(self.vault.create_dir(path.as_path())?)
    }

    fn unlink(&mut self, path: &VirtualPath) -> Result<(), VfsError> {
        Ok(self.vault.remove_file(path.as_path())?)
    }

    fn rmdir(&mut self, path: &VirtualPath) -> Result<(), VfsError> {
        Ok(self.vault.remove_dir(path.as_path())?)
    }

    fn rename(&mut self, from: &VirtualPath, to: &VirtualPath) -> Result<(), VfsError> {
        Ok(self.vault.rename(from.as_path(), to.as_path())?)
    }

    fn statfs(&self) -> Result<VaultStatus, VfsError> {
        Ok(self.vault.status()?)
    }

    fn sync(&mut self) -> Result<(), VfsError> {
        Ok(self.vault.sync()?)
    }
}
