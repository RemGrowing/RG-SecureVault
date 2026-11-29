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
use zeroize::Zeroizing;

use svlt_format::{
    CipherSuiteId, Header, KdfId, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE, ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM,
};

const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("container format error: {0}")]
    Format(#[from] svlt_format::FormatError),
    #[error("unsupported or disabled cipher suite")]
    UnsupportedCipherSuite,
    #[error("cryptographic authentication failed (wrong password or modified data)")]
    AuthenticationFailed,
    #[error("invalid cryptographic parameters")]
    InvalidParameters,
    #[error("container is truncated or malformed")]
    MalformedContainer,
    #[error("container has too many records")]
    TooManyRecords,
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
    hk.expand(b"SecureVault v0.2 AES-256-GCM file-content key", &mut key[..])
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

/// Encrypts a stream into the v0.2 authenticated chunk container format.
/// The caller must stage output and commit it only after this function succeeds.
pub fn encrypt_stream<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    encrypt_stream_with_chunk_size(input, output, password, DEFAULT_CHUNK_SIZE)
}

pub fn encrypt_stream_with_chunk_size<R: Read, W: Write>(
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
        let read = input.read(&mut buffer)?;
        if read == 0 {
            let len = 0u32;
            let nonce_bytes = nonce(&header, counter);
            let aad = aad(&header_bytes, counter, len);
            let encrypted = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &[], aad: &aad })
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
                Payload { msg: &buffer[..read], aad: &aad },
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
pub fn decrypt_stream<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    let mut header_bytes = [0u8; svlt_format::HEADER_LEN];
    input.read_exact(&mut header_bytes).map_err(|_| CryptoError::MalformedContainer)?;
    let header = Header::parse(&header_bytes)?;
    if header.cipher_suite != CipherSuiteId::Aes256Gcm {
        return Err(CryptoError::UnsupportedCipherSuite);
    }
    let cipher = cipher_for(password, &header)?;
    let mut counter = 0u32;

    loop {
        let mut len_bytes = [0u8; 4];
        input.read_exact(&mut len_bytes).map_err(|_| CryptoError::MalformedContainer)?;
        let len = u32::from_le_bytes(len_bytes);
        if len > header.chunk_size {
            return Err(CryptoError::MalformedContainer);
        }
        if len == 0 {
            let mut tag = [0u8; TAG_LEN];
            input.read_exact(&mut tag).map_err(|_| CryptoError::MalformedContainer)?;
            let nonce_bytes = nonce(&header, counter);
            let aad = aad(&header_bytes, counter, 0);
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload { msg: &tag, aad: &aad },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            let mut trailing = [0u8; 1];
            if input.read(&mut trailing)? != 0 {
                return Err(CryptoError::MalformedContainer);
            }
            output.flush()?;
            return Ok(());
        }

        let encrypted_len = (len as usize)
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::MalformedContainer)?;
        let mut encrypted = vec![0u8; encrypted_len];
        input.read_exact(&mut encrypted).map_err(|_| CryptoError::MalformedContainer)?;
        let nonce_bytes = nonce(&header, counter);
        let aad = aad(&header_bytes, counter, len);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &encrypted, aad: &aad },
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
        encrypt_stream_with_chunk_size(
            Cursor::new(&plaintext),
            &mut encrypted,
            b"password",
            4096,
        )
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

    #[test]
    fn rejects_empty_password() {
        assert!(matches!(
            encrypt_stream(Cursor::new(b"x"), Vec::new(), b""),
            Err(CryptoError::InvalidParameters)
        ));
    }
}
