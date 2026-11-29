use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityMode {
    Fixed { bytes: u64 },
    Dynamic { maximum_bytes: Option<u64> },
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault storage operations are not implemented in v0.1")]
    NotImplemented,
}

pub struct VaultService;

impl Default for VaultService {
    fn default() -> Self { Self::new() }
}

impl VaultService {
    pub fn new() -> Self { Self }
    pub fn create(&self, _mode: CapacityMode) -> Result<(), VaultError> {
        Err(VaultError::NotImplemented)
    }
}
