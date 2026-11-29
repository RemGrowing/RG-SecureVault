use thiserror::Error;

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("virtual filesystem mounting is not implemented in v0.2")]
    NotImplemented,
}

pub trait MountBackend {
    fn mount(&self) -> Result<(), VfsError>;
    fn unmount(&self) -> Result<(), VfsError>;
}
