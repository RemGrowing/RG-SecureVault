use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use svlt_format::{FormatError, Header};
use tempfile::{Builder, NamedTempFile};
use thiserror::Error;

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

fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn staging_file(output: &Path) -> Result<NamedTempFile, CoreError> {
    Ok(NamedTempFile::new_in(output_parent(output))?)
}

fn decryption_staging_file(output: &Path) -> Result<NamedTempFile, CoreError> {
    // A recognizable, application-specific prefix allows operators to identify
    // remnants after an uncatchable process termination without touching
    // unrelated temporary files.
    Ok(Builder::new()
        .prefix(".svlt-decrypt-")
        .tempfile_in(output_parent(output))?)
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
    decrypt_file_with_cancel(input_path, output_path, password, || false)
}

/// Decrypts into a recognizable private staging file. If `is_cancelled` becomes
/// true, processing stops between records and the staging file is dropped
/// without publishing the destination.
pub fn decrypt_file_with_cancel<F>(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    mut is_cancelled: F,
) -> Result<(), CoreError>
where
    F: FnMut() -> bool,
{
    if is_cancelled() {
        return Err(svlt_crypto::CryptoError::Cancelled.into());
    }
    let mut input = File::open(input_path)?;
    let mut temp = decryption_staging_file(output_path)?;
    {
        let output = temp.as_file_mut();
        svlt_crypto::decrypt_stream_with_cancel(
            &mut input,
            &mut *output,
            password,
            &mut is_cancelled,
        )?;
        if is_cancelled() {
            return Err(svlt_crypto::CryptoError::Cancelled.into());
        }
        output.sync_all()?;
    }
    if is_cancelled() {
        return Err(svlt_crypto::CryptoError::Cancelled.into());
    }
    commit_without_overwrite(temp, output_path)
}

/// Re-encrypts a complete container under a new password. The old container is
/// never overwritten: callers must provide a distinct, non-existing output path.
/// The plaintext staging file is private but ordinary filesystem deletion is
/// not secure erasure; abrupt termination may leave it behind.
pub fn change_password_file(
    input_path: &Path,
    output_path: &Path,
    old_password: &[u8],
    new_password: &[u8],
) -> Result<(), CoreError> {
    if old_password.is_empty() || new_password.is_empty() {
        return Err(CoreError::Crypto(svlt_crypto::CryptoError::InvalidParameters));
    }
    if output_path.exists() {
        return Err(CoreError::OutputExists);
    }
    let mut input = File::open(input_path)?;
    let mut plaintext = Builder::new()
        .prefix(".svlt-rekey-plaintext-")
        .tempfile_in(output_parent(output_path))?;
    svlt_crypto::decrypt_stream(&mut input, plaintext.as_file_mut(), old_password)?;
    plaintext.as_file().sync_all()?;
    plaintext.as_file_mut().seek(SeekFrom::Start(0))?;

    let mut encrypted = staging_file(output_path)?;
    {
        svlt_crypto::encrypt_stream(
            plaintext.as_file_mut(),
            encrypted.as_file_mut(),
            new_password,
        )?;
        encrypted.as_file().sync_all()?;
        encrypted.as_file_mut().seek(SeekFrom::Start(0))?;
        svlt_crypto::decrypt_stream(encrypted.as_file_mut(), io::sink(), new_password)?;
    }
    commit_without_overwrite(encrypted, output_path)
}

/// Verifies the complete container without creating or publishing plaintext.
/// Every record and the terminal authentication record are checked.
pub fn verify_file(input_path: &Path, password: &[u8]) -> Result<(), CoreError> {
    let mut input = File::open(input_path)?;
    svlt_crypto::decrypt_stream(&mut input, io::sink(), password)?;
    Ok(())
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
    fn multi_megabyte_file_round_trip() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("large-input.bin");
        let encrypted = dir.path().join("large-data.svlt");
        let decrypted = dir.path().join("large-restored.bin");
        let data = vec![0xA5; 5 * 1024 * 1024];
        fs::write(&input, &data).unwrap();

        encrypt_file(&input, &encrypted, b"large-file-test").unwrap();
        verify_file(&encrypted, b"large-file-test").unwrap();
        decrypt_file(&encrypted, &decrypted, b"large-file-test").unwrap();

        assert_eq!(fs::read(&input).unwrap(), fs::read(&decrypted).unwrap());
    }

    #[test]
    fn cancelled_decryption_removes_staging_file_and_does_not_publish_output() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("plain.bin");
        let encrypted = dir.path().join("data.svlt");
        let output = dir.path().join("cancelled-output.bin");
        fs::write(&input, vec![0xA5; 3 * 1024 * 1024]).unwrap();
        encrypt_file(&input, &encrypted, b"cancel-test").unwrap();

        let mut calls = 0usize;
        let result = decrypt_file_with_cancel(
            &encrypted,
            &output,
            b"cancel-test",
            || {
                calls += 1;
                calls >= 3
            },
        );

        assert!(matches!(
            result,
            Err(CoreError::Crypto(svlt_crypto::CryptoError::Cancelled))
        ));
        assert!(!output.exists());
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".svlt-decrypt-")
            })
            .collect();
        assert!(leftovers.is_empty(), "staging file was not cleaned up");
    }

    #[test]
    fn verify_checks_complete_container_without_output() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("plain.txt");
        let encrypted = dir.path().join("data.svlt");
        fs::write(&input, b"verify without publishing plaintext").unwrap();
        encrypt_file(&input, &encrypted, b"correct").unwrap();

        verify_file(&encrypted, b"correct").unwrap();
        assert!(matches!(
            verify_file(&encrypted, b"incorrect"),
            Err(CoreError::Crypto(_))
        ));

        let mut damaged = fs::read(&encrypted).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 0x01;
        let damaged_path = dir.path().join("damaged.svlt");
        fs::write(&damaged_path, damaged).unwrap();
        assert!(verify_file(&damaged_path, b"correct").is_err());
        assert!(!dir.path().join("restored.txt").exists());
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
