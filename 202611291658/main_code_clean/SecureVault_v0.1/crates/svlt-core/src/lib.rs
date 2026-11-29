use thiserror::Error;
use svlt_format::{FormatError, Header};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Format(#[from] FormatError),
    #[error("operation is not available in this development version")]
    NotReady,
}

#[derive(Debug, Clone)]
pub struct BuildInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub format_version: u16,
}

pub fn build_info() -> BuildInfo {
    BuildInfo {
        name: "SecureVault",
        version: env!("CARGO_PKG_VERSION"),
        format_version: svlt_format::FORMAT_VERSION,
    }
}

pub fn inspect_header(bytes: &[u8]) -> Result<Header, CoreError> {
    Ok(Header::parse(bytes)?)
}
