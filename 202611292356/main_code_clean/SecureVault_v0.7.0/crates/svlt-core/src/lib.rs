use std::{
    fs::File,
    io::{self, Seek, SeekFrom},
    path::Path,
};

use svlt_format::{Argon2Profile, CipherSuiteId, FormatError, Header, ParsedHeader};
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
        format_version: svlt_format::CURRENT_FORMAT_VERSION,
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

/// Encrypts a file using the Format v3 random-DEK / Key Slot architecture.
pub fn encrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
) -> Result<(), CoreError> {
    encrypt_file_with_options(
        input_path,
        output_path,
        password,
        svlt_format::DEFAULT_CHUNK_SIZE,
        CipherSuiteId::Aes256Gcm,
        Argon2Profile::STANDARD,
    )
}

pub fn encrypt_file_with_options(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    chunk_size: u32,
    suite: CipherSuiteId,
    profile: Argon2Profile,
) -> Result<(), CoreError> {
    if output_path.exists() {
        return Err(CoreError::OutputExists);
    }
    let mut input = File::open(input_path)?;
    let mut temp = staging_file(output_path)?;
    {
        let output = temp.as_file_mut();
        svlt_crypto::encrypt_stream_with_options(
            &mut input,
            &mut *output,
            password,
            chunk_size,
            suite,
            profile,
        )?;
        output.sync_all()?;
    }
    // Verify the complete staged container before publishing the final path.
    temp.as_file_mut().seek(SeekFrom::Start(0))?;
    svlt_crypto::decrypt_stream(temp.as_file_mut(), io::sink(), password)?;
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

/// Change the password of a Format v3 container by rewrapping the random DEK.
/// Payload records are copied unchanged. Legacy v2 containers are migrated to
/// v3 by decrypting to a private staging file and encrypting under a fresh DEK.
pub fn change_password_file(
    input_path: &Path,
    output_path: &Path,
    old_password: &[u8],
    new_password: &[u8],
) -> Result<(), CoreError> {
    rewrite_key_slots_file(
        input_path,
        output_path,
        old_password,
        svlt_crypto::KeySlotChange::ReplaceAll {
            new_password,
            profile: Argon2Profile::STANDARD,
        },
        Some(new_password),
    )
}

pub fn add_password_slot_file(
    input_path: &Path,
    output_path: &Path,
    current_password: &[u8],
    slot_id: u16,
    new_password: &[u8],
    profile: Argon2Profile,
) -> Result<(), CoreError> {
    rewrite_key_slots_file(
        input_path,
        output_path,
        current_password,
        svlt_crypto::KeySlotChange::Add {
            slot_id,
            new_password,
            profile,
        },
        Some(new_password),
    )
}

pub fn remove_password_slot_file(
    input_path: &Path,
    output_path: &Path,
    current_password: &[u8],
    slot_id: u16,
) -> Result<(), CoreError> {
    rewrite_key_slots_file(
        input_path,
        output_path,
        current_password,
        svlt_crypto::KeySlotChange::Remove { slot_id },
        Some(current_password),
    )
}

fn rewrite_key_slots_file(
    input_path: &Path,
    output_path: &Path,
    current_password: &[u8],
    change: svlt_crypto::KeySlotChange<'_>,
    verify_with_password: Option<&[u8]>,
) -> Result<(), CoreError> {
    if current_password.is_empty() {
        return Err(CoreError::Crypto(
            svlt_crypto::CryptoError::InvalidParameters,
        ));
    }
    if output_path.exists() {
        return Err(CoreError::OutputExists);
    }
    // Authenticate the source completely before modifying its header.
    verify_file(input_path, current_password)?;
    let mut input = File::open(input_path)?;
    let parsed = svlt_format::read_header(&mut input).map_err(|error| match error {
        svlt_format::HeaderReadError::Io(io) => CoreError::Io(io),
        svlt_format::HeaderReadError::Format(format) => CoreError::Format(format),
    })?;
    if let ParsedHeader::V2(legacy_header) = parsed {
        // Format v2 has no DEK Key Slots. Migrate it without changing the
        // meaning of the requested operation: Add keeps the current password
        // as slot 1 and adds the new password; ReplaceAll migrates directly to
        // the replacement password; Remove is invalid because v2 has no slots.
        let (base_password, base_profile) = match change {
            svlt_crypto::KeySlotChange::ReplaceAll {
                new_password,
                profile,
            } => (new_password, profile),
            svlt_crypto::KeySlotChange::Add { .. } => (current_password, Argon2Profile::STANDARD),
            svlt_crypto::KeySlotChange::Remove { .. } => {
                return Err(CoreError::Crypto(
                    svlt_crypto::CryptoError::UnsupportedFormatVersion,
                ));
            }
        };

        input.seek(SeekFrom::Start(0))?;
        let mut plaintext = Builder::new()
            .prefix(".svlt-v2-migrate-")
            .tempfile_in(output_parent(output_path))?;
        svlt_crypto::decrypt_stream(&mut input, plaintext.as_file_mut(), current_password)?;
        plaintext.as_file_mut().seek(SeekFrom::Start(0))?;

        let mut base = staging_file(output_path)?;
        svlt_crypto::v3::encrypt_stream_v3_with_options(
            plaintext.as_file_mut(),
            base.as_file_mut(),
            base_password,
            legacy_header.chunk_size,
            CipherSuiteId::Aes256Gcm,
            base_profile,
        )?;
        base.as_file().sync_all()?;

        if let svlt_crypto::KeySlotChange::Add { .. } = change {
            base.as_file_mut().seek(SeekFrom::Start(0))?;
            let mut with_slot = staging_file(output_path)?;
            svlt_crypto::rewrap_stream(
                base.as_file_mut(),
                with_slot.as_file_mut(),
                current_password,
                change,
            )?;
            with_slot.as_file().sync_all()?;
            with_slot.as_file_mut().seek(SeekFrom::Start(0))?;
            let verify_password = verify_with_password.unwrap_or(current_password);
            svlt_crypto::decrypt_stream(with_slot.as_file_mut(), io::sink(), verify_password)?;
            return commit_without_overwrite(with_slot, output_path);
        }

        base.as_file_mut().seek(SeekFrom::Start(0))?;
        let verify_password = verify_with_password.unwrap_or(base_password);
        svlt_crypto::decrypt_stream(base.as_file_mut(), io::sink(), verify_password)?;
        return commit_without_overwrite(base, output_path);
    }
    input.seek(SeekFrom::Start(0))?;
    let mut staged = staging_file(output_path)?;
    svlt_crypto::rewrap_stream(&mut input, staged.as_file_mut(), current_password, change)?;
    staged.as_file().sync_all()?;
    if let Some(password) = verify_with_password {
        staged.as_file_mut().seek(SeekFrom::Start(0))?;
        svlt_crypto::decrypt_stream(staged.as_file_mut(), io::sink(), password)?;
    }
    commit_without_overwrite(staged, output_path)
}

/// Verifies the complete container without creating or publishing plaintext.
/// Every record and the terminal authentication record are checked.
pub fn verify_file(input_path: &Path, password: &[u8]) -> Result<(), CoreError> {
    let mut input = File::open(input_path)?;
    svlt_crypto::decrypt_stream(&mut input, io::sink(), password)?;
    Ok(())
}

pub fn read_parsed_header_from_file(path: &Path) -> Result<ParsedHeader, CoreError> {
    let mut file = File::open(path)?;
    svlt_format::read_header(&mut file).map_err(|error| match error {
        svlt_format::HeaderReadError::Io(io) => CoreError::Io(io),
        svlt_format::HeaderReadError::Format(format) => CoreError::Format(format),
    })
}

pub fn read_header_from_file(path: &Path) -> Result<Header, CoreError> {
    match read_parsed_header_from_file(path)? {
        ParsedHeader::V2(header) => Ok(header),
        ParsedHeader::V3(_) => Err(CoreError::Crypto(
            svlt_crypto::CryptoError::UnsupportedFormatVersion,
        )),
    }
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
        let result = decrypt_file_with_cancel(&encrypted, &output, b"cancel-test", || {
            calls += 1;
            calls >= 3
        });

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
    fn add_password_slot_migrates_v2_and_preserves_the_old_password() {
        use std::io::Cursor;

        let dir = tempdir().unwrap();
        let legacy_path = dir.path().join("legacy-v2.svlt");
        let migrated_path = dir.path().join("migrated-v3.svlt");
        let mut legacy = Vec::new();
        svlt_crypto::encrypt_stream_v2(
            Cursor::new(b"legacy payload"),
            &mut legacy,
            b"old-password",
        )
        .unwrap();
        fs::write(&legacy_path, legacy).unwrap();

        add_password_slot_file(
            &legacy_path,
            &migrated_path,
            b"old-password",
            2,
            b"new-password",
            Argon2Profile::STANDARD,
        )
        .unwrap();

        verify_file(&migrated_path, b"old-password").unwrap();
        verify_file(&migrated_path, b"new-password").unwrap();
        assert!(verify_file(&migrated_path, b"incorrect-password").is_err());
        match read_parsed_header_from_file(&migrated_path).unwrap() {
            ParsedHeader::V3(header) => {
                assert_eq!(header.key_slots.len(), 2);
                assert!(header.key_slots.iter().any(|slot| slot.id == 1));
                assert!(header.key_slots.iter().any(|slot| slot.id == 2));
            }
            ParsedHeader::V2(_) => panic!("v2 migration did not produce v3"),
        }
    }

    #[test]
    fn change_password_migrates_v2_to_v3_and_rejects_old_password() {
        use std::io::Cursor;

        let dir = tempdir().unwrap();
        let legacy_path = dir.path().join("legacy-v2.svlt");
        let migrated_path = dir.path().join("changed-password-v3.svlt");
        let mut legacy = Vec::new();
        svlt_crypto::encrypt_stream_v2(
            Cursor::new(b"legacy payload"),
            &mut legacy,
            b"old-password",
        )
        .unwrap();
        fs::write(&legacy_path, legacy).unwrap();

        change_password_file(
            &legacy_path,
            &migrated_path,
            b"old-password",
            b"new-password",
        )
        .unwrap();
        verify_file(&migrated_path, b"new-password").unwrap();
        assert!(verify_file(&migrated_path, b"old-password").is_err());
        assert!(matches!(
            read_parsed_header_from_file(&migrated_path).unwrap(),
            ParsedHeader::V3(_)
        ));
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
