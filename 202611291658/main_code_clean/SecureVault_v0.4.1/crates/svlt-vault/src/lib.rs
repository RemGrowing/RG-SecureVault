use thiserror::Error;

#[derive(Debug, Clone, Copy)]
pub enum CapacityMode {
    Fixed(u64),
    Dynamic { maximum: Option<u64> },
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("virtual vault functionality is not implemented in this release")]
    NotImplemented,
}

pub struct VaultService;

impl Default for VaultService {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultService {
    pub fn new() -> Self {
        Self
    }

    pub fn create(&self, _mode: CapacityMode) -> Result<(), VaultError> {
        Err(VaultError::NotImplemented)
    }
}
