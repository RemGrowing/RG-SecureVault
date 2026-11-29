use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("archive operations are not implemented in v0.2")]
    NotImplemented,
}

pub struct ArchiveService;

impl Default for ArchiveService {
    fn default() -> Self { Self::new() }
}

impl ArchiveService {
    pub fn new() -> Self { Self }
    pub fn create(&self) -> Result<(), ArchiveError> { Err(ArchiveError::NotImplemented) }
}
