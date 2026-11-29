pub mod v3;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::io::{self, Read, Write};
use thiserror::Error;
pub use v3::{rewrap_stream, KeySlotChange};
use zeroize::Zeroizing;

use svlt_format::{
    CipherSuiteId, Header, KdfId, ARGON2_ITERATIONS, ARGON2_MEMORY_KIB, ARGON2_PARALLELISM,
    DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
};

const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;

fn read_exact_container<R: Read>(input: &mut R, buffer: &mut [u8]) -> Result<(), CryptoError> {
    match input.read_exact(buffer) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(CryptoError::MalformedContainer)
        }
        Err(error) => Err(CryptoError::Io(error)),
    }
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("container format error: {0}")]
    Format(#[from] svlt_format::FormatError),
    #[error("unsupported or disabled cipher suite")]
    UnsupportedCipherSuite,
    #[error("operation requires a Format v3 container with Key Slots")]
    UnsupportedFormatVersion,
    #[error("cryptographic authentication failed (wrong password or modified data)")]
    AuthenticationFailed,
    #[error("invalid cryptographic parameters")]
    InvalidParameters,
    #[error("container is truncated or malformed")]
    MalformedContainer,
    #[error("container has too many records")]
    TooManyRecords,
    #[error("operation cancelled by user")]
    Cancelled,
    #[error("cryptographic library rejected the key")]
    InvalidKey,
}

fn derive_key(password: &[u8], header: &Header) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if header.kdf != KdfId::Argon2id
        || header.argon2_memory_kib != ARGON2_MEMORY_KIB
        || header.argon2_iterations != ARGON2_ITERATIONS
        || header.argon2_parallelism != ARGON2_PARALLELISM
    {
        return Err(CryptoError::InvalidParameters);
    }
    let params = Params::new(
        header.argon2_memory_kib,
        header.argon2_iterations,
        header.argon2_parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::InvalidParameters)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, &header.salt, &mut master[..])
        .map_err(|_| CryptoError::InvalidParameters)?;

    let hk = Hkdf::<Sha256>::new(None, &master[..]);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(
        b"SecureVault v0.2 AES-256-GCM file-content key",
        &mut key[..],
    )
    .map_err(|_| CryptoError::InvalidParameters)?;
    Ok(key)
}

fn cipher_for(password: &[u8], header: &Header) -> Result<Aes256Gcm, CryptoError> {
    if header.cipher_suite != CipherSuiteId::Aes256Gcm {
        return Err(CryptoError::UnsupportedCipherSuite);
    }
    let key = derive_key(password, header)?;
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| CryptoError::InvalidKey)
}

fn make_header(chunk_size: u32) -> Result<Header, CryptoError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(CryptoError::InvalidParameters);
    }
    let mut container_id = [0u8; 16];
    let mut salt = [0u8; 16];
    let mut nonce_prefix = [0u8; 8];
    OsRng.fill_bytes(&mut container_id);
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_prefix);
    Ok(Header {
        flags: 0,
        cipher_suite: CipherSuiteId::Aes256Gcm,
        kdf: KdfId::Argon2id,
        argon2_memory_kib: ARGON2_MEMORY_KIB,
        argon2_iterations: ARGON2_ITERATIONS,
        argon2_parallelism: ARGON2_PARALLELISM,
        chunk_size,
        container_id,
        salt,
        nonce_prefix,
    })
}

fn nonce(header: &Header, counter: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&header.nonce_prefix);
    nonce[8..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn aad(header_bytes: &[u8; svlt_format::HEADER_LEN], counter: u32, len: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_bytes.len() + 8);
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out
}

/// Legacy Format v2 writer. New application-created containers use the Format v3 APIs.
pub fn encrypt_stream<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    encrypt_stream_v2(input, output, password)
}

pub fn encrypt_stream_with_chunk_size<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
    chunk_size: u32,
) -> Result<(), CryptoError> {
    encrypt_stream_v2_with_chunk_size(input, output, password, chunk_size)
}

pub fn encrypt_stream_with_options<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
    chunk_size: u32,
    suite: CipherSuiteId,
    profile: svlt_format::Argon2Profile,
) -> Result<(), CryptoError> {
    v3::encrypt_stream_v3_with_options(input, output, password, chunk_size, suite, profile)
}

pub fn encrypt_stream_v2<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    encrypt_stream_v2_with_chunk_size(input, output, password, DEFAULT_CHUNK_SIZE)
}

pub fn encrypt_stream_v2_with_chunk_size<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    password: &[u8],
    chunk_size: u32,
) -> Result<(), CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    let header = make_header(chunk_size)?;
    let header_bytes = header.encode();
    let cipher = cipher_for(password, &header)?;
    output.write_all(&header_bytes)?;

    let mut buffer = vec![0u8; chunk_size as usize];
    let mut counter = 0u32;
    loop {
        // `Read::read` may legally return fewer bytes than requested. Fill a
        // complete chunk unless EOF is reached; retry interrupted reads.
        let mut read = 0usize;
        let mut eof = false;
        while read < buffer.len() {
            match input.read(&mut buffer[read..]) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => read += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(CryptoError::Io(error)),
            }
        }

        if read == 0 && eof {
            let len = 0u32;
            let nonce_bytes = nonce(&header, counter);
            let aad = aad(&header_bytes, counter, len);
            let encrypted = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &[],
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::InvalidKey)?;
            output.write_all(&len.to_le_bytes())?;
            output.write_all(&encrypted)?;
            break;
        }

        let len = u32::try_from(read).map_err(|_| CryptoError::InvalidParameters)?;
        let nonce_bytes = nonce(&header, counter);
        let aad = aad(&header_bytes, counter, len);
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &buffer[..read],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::InvalidKey)?;
        output.write_all(&len.to_le_bytes())?;
        output.write_all(&encrypted)?;
        counter = counter.checked_add(1).ok_or(CryptoError::TooManyRecords)?;
    }
    output.flush()?;
    Ok(())
}

/// Decrypts a stream. The destination must be a private staging file because
/// earlier authenticated chunks may have been written before a later chunk fails.
/// Decrypts legacy Format v2 and current Format v3 containers.
/// The destination must be private staging storage until final authentication succeeds.
pub fn decrypt_stream<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    decrypt_stream_with_cancel(input, output, password, || false)
}

/// Dispatches by the authenticated container version. The first 12 bytes are
/// replayed to the version-specific parser so legacy v2 files remain readable.
pub fn decrypt_stream_with_cancel<R, W, F>(
    mut input: R,
    output: W,
    password: &[u8],
    is_cancelled: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut() -> bool,
{
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    let mut prefix = [0u8; 12];
    read_exact_container(&mut input, &mut prefix)?;
    if prefix[..8] != svlt_format::MAGIC {
        return Err(CryptoError::Format(svlt_format::FormatError::InvalidMagic));
    }
    let version = u16::from_le_bytes([prefix[8], prefix[9]]);
    let replay = io::Cursor::new(prefix).chain(input);
    match version {
        svlt_format::FORMAT_VERSION => {
            decrypt_stream_v2_with_cancel(replay, output, password, is_cancelled)
        }
        svlt_format::CURRENT_FORMAT_VERSION => {
            v3::decrypt_stream_v3_with_cancel(replay, output, password, is_cancelled)
        }
        other => Err(CryptoError::Format(
            svlt_format::FormatError::UnsupportedVersion(other),
        )),
    }
}

fn decrypt_stream_v2_with_cancel<R, W, F>(
    mut input: R,
    mut output: W,
    password: &[u8],
    mut is_cancelled: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut() -> bool,
{
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    let mut header_bytes = [0u8; svlt_format::HEADER_LEN];
    read_exact_container(&mut input, &mut header_bytes)?;
    let header = Header::parse(&header_bytes)?;
    if header.cipher_suite != CipherSuiteId::Aes256Gcm {
        return Err(CryptoError::UnsupportedCipherSuite);
    }
    let cipher = cipher_for(password, &header)?;
    let mut counter = 0u32;

    loop {
        if is_cancelled() {
            return Err(CryptoError::Cancelled);
        }
        let mut len_bytes = [0u8; 4];
        read_exact_container(&mut input, &mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes);
        if len > header.chunk_size {
            return Err(CryptoError::MalformedContainer);
        }
        if len == 0 {
            let mut tag = [0u8; TAG_LEN];
            read_exact_container(&mut input, &mut tag)?;
            let nonce_bytes = nonce(&header, counter);
            let aad = aad(&header_bytes, counter, 0);
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &tag,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            let mut trailing = [0u8; 1];
            loop {
                match input.read(&mut trailing) {
                    Ok(0) => break,
                    Ok(_) => return Err(CryptoError::MalformedContainer),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(CryptoError::Io(error)),
                }
            }
            if is_cancelled() {
                return Err(CryptoError::Cancelled);
            }
            output.flush()?;
            return Ok(());
        }

        let encrypted_len = (len as usize)
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::MalformedContainer)?;
        let mut encrypted = vec![0u8; encrypted_len];
        read_exact_container(&mut input, &mut encrypted)?;
        let nonce_bytes = nonce(&header, counter);
        let aad = aad(&header_bytes, counter, len);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &encrypted,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        if plaintext.len() != len as usize {
            return Err(CryptoError::MalformedContainer);
        }
        output.write_all(&plaintext)?;
        counter = counter.checked_add(1).ok_or(CryptoError::TooManyRecords)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn decrypt_stream_can_be_cancelled_between_records() {
        let plaintext = vec![0x5Au8; 3 * 1024 * 1024];
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(&plaintext), &mut encrypted, b"cancel-test").unwrap();

        let mut calls = 0usize;
        let mut output = Vec::new();
        let result =
            decrypt_stream_with_cancel(Cursor::new(encrypted), &mut output, b"cancel-test", || {
                calls += 1;
                calls >= 2
            });

        assert!(matches!(result, Err(CryptoError::Cancelled)));
        assert!(!output.is_empty());
        assert!(output.len() < plaintext.len());
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let plaintext = b"SecureVault v0.2 test payload";
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(plaintext), &mut encrypted, b"test password").unwrap();
        let mut decrypted = Vec::new();
        decrypt_stream(Cursor::new(encrypted), &mut decrypted, b"test password").unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn rejects_wrong_password() {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(b"secret"), &mut encrypted, b"correct").unwrap();
        let result = decrypt_stream(Cursor::new(encrypted), Vec::new(), b"wrong");
        assert!(matches!(result, Err(CryptoError::AuthenticationFailed)));
    }

    #[test]
    fn detects_ciphertext_tampering() {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(b"tamper test"), &mut encrypted, b"password").unwrap();
        encrypted[svlt_format::HEADER_LEN + 4] ^= 0x80;
        let result = decrypt_stream(Cursor::new(encrypted), Vec::new(), b"password");
        assert!(matches!(result, Err(CryptoError::AuthenticationFailed)));
    }

    #[test]
    fn handles_empty_input() {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(&b""[..]), &mut encrypted, b"password").unwrap();
        let mut decrypted = Vec::new();
        decrypt_stream(Cursor::new(encrypted), &mut decrypted, b"password").unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn handles_multiple_chunks() {
        let plaintext = vec![0x5au8; 10_000];
        let mut encrypted = Vec::new();
        encrypt_stream_with_chunk_size(Cursor::new(&plaintext), &mut encrypted, b"password", 4096)
            .unwrap();
        let mut decrypted = Vec::new();
        decrypt_stream(Cursor::new(encrypted), &mut decrypted, b"password").unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn detects_header_tampering() {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(b"header test"), &mut encrypted, b"password").unwrap();
        encrypted[56] ^= 0x01; // salt is authenticated as part of the header AAD
        let result = decrypt_stream(Cursor::new(encrypted), Vec::new(), b"password");
        assert!(matches!(result, Err(CryptoError::AuthenticationFailed)));
    }

    #[test]
    fn rejects_trailing_data() {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(b"trailing test"), &mut encrypted, b"password").unwrap();
        encrypted.push(0);
        let result = decrypt_stream(Cursor::new(encrypted), Vec::new(), b"password");
        assert!(matches!(result, Err(CryptoError::MalformedContainer)));
    }

    struct ShortReader {
        inner: Cursor<Vec<u8>>,
        max_read: usize,
        interrupt_once: bool,
    }

    impl Read for ShortReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupt_once {
                self.interrupt_once = false;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated interrupt",
                ));
            }
            let limit = buf.len().min(self.max_read);
            self.inner.read(&mut buf[..limit])
        }
    }

    #[test]
    fn handles_short_reads_and_interrupted_reads() {
        let data = (0..25_000).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let reader = ShortReader {
            inner: Cursor::new(data.clone()),
            max_read: 37,
            interrupt_once: true,
        };
        let mut encrypted = Vec::new();
        encrypt_stream_with_chunk_size(reader, &mut encrypted, b"password", 4096).unwrap();

        let mut decrypted = Vec::new();
        decrypt_stream(Cursor::new(encrypted), &mut decrypted, b"password").unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn round_trips_chunk_boundary_sizes() {
        for size in [0usize, 1, 4095, 4096, 4097, 8192, 8193, 20_000] {
            let data = (0..size).map(|n| (n % 239) as u8).collect::<Vec<_>>();
            let mut encrypted = Vec::new();
            encrypt_stream_with_chunk_size(Cursor::new(&data), &mut encrypted, b"password", 4096)
                .unwrap();
            let mut decrypted = Vec::new();
            decrypt_stream(Cursor::new(encrypted), &mut decrypted, b"password").unwrap();
            assert_eq!(decrypted, data, "failed at input size {size}");
        }
    }

    #[test]
    fn rejects_truncated_terminal_record() {
        let mut encrypted = Vec::new();
        encrypt_stream(Cursor::new(b"payload"), &mut encrypted, b"password").unwrap();
        encrypted.truncate(encrypted.len() - 5);
        let result = decrypt_stream(Cursor::new(encrypted), Vec::new(), b"password");
        assert!(result.is_err());
    }

    #[test]
    fn rejects_empty_password() {
        assert!(matches!(
            encrypt_stream(Cursor::new(b"x"), Vec::new(), b""),
            Err(CryptoError::InvalidParameters)
        ));
    }
}
