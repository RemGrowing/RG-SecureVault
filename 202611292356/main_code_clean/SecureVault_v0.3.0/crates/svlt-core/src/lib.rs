use std::{
    fs::File,
    io::Read,
    path::Path,
};
use tempfile::NamedTempFile;
use thiserror::Error;
use svlt_format::{FormatError, Header};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Format(#[from] FormatError),
    #[error(transparent)]
    Crypto(#[from] svlt_crypto::CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("output file already exists; refusing to overwrite it")]
    OutputExists,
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

fn staging_file(output: &Path) -> Result<NamedTempFile, CoreError> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(NamedTempFile::new_in(parent)?)
}

fn commit_without_overwrite(temp: NamedTempFile, output: &Path) -> Result<(), CoreError> {
    temp.persist_noclobber(output).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            CoreError::OutputExists
        } else {
            CoreError::Io(error.error)
        }
    })?;
    Ok(())
}

/// Encrypts a file into a new .svlt file. Existing output files are never overwritten.
pub fn encrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
) -> Result<(), CoreError> {
    let mut input = File::open(input_path)?;
    let mut temp = staging_file(output_path)?;
    {
        let output = temp.as_file_mut();
        svlt_crypto::encrypt_stream(&mut input, &mut *output, password)?;
        output.sync_all()?;
    }
    commit_without_overwrite(temp, output_path)
}

/// Decrypts into a private temporary file and publishes it only after the final
/// authentication record and end-of-file check both succeed.
pub fn decrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
) -> Result<(), CoreError> {
    let mut input = File::open(input_path)?;
    let mut temp = staging_file(output_path)?;
    {
        let output = temp.as_file_mut();
        svlt_crypto::decrypt_stream(&mut input, &mut *output, password)?;
        output.sync_all()?;
    }
    commit_without_overwrite(temp, output_path)
}

pub fn read_header_from_file(path: &Path) -> Result<Header, CoreError> {
    let mut file = File::open(path)?;
    let mut bytes = [0u8; svlt_format::HEADER_LEN];
    file.read_exact(&mut bytes)?;
    Ok(Header::parse(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn file_round_trip_and_no_overwrite() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("plain.txt");
        let encrypted = dir.path().join("data.svlt");
        let decrypted = dir.path().join("restored.txt");
        fs::write(&input, b"file API integration test").unwrap();

        encrypt_file(&input, &encrypted, b"password").unwrap();
        decrypt_file(&encrypted, &decrypted, b"password").unwrap();
        assert_eq!(fs::read(&input).unwrap(), fs::read(&decrypted).unwrap());

        let result = encrypt_file(&input, &encrypted, b"password");
        assert!(matches!(result, Err(CoreError::OutputExists)));
    }

    #[test]
    fn failed_decryption_does_not_publish_output() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("plain.txt");
        let encrypted = dir.path().join("data.svlt");
        let output = dir.path().join("must-not-exist.txt");
        fs::write(&input, b"do not publish partial plaintext").unwrap();
        encrypt_file(&input, &encrypted, b"correct").unwrap();

        let result = decrypt_file(&encrypted, &output, b"incorrect");
        assert!(result.is_err());
        assert!(!output.exists());
    }
}
