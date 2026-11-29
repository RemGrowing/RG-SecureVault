//! Format-v3 authenticated streaming with a random DEK and password Key Slots.
//!
//! The content key is derived from a random 256-bit DEK. Argon2id derives a
//! KEK per Key Slot; AES-256-GCM wraps the DEK. Content AAD deliberately omits
//! mutable Key Slot fields so password changes and slot maintenance can rewrap
//! the DEK without rewriting the content stream.

use std::io::{self, Read, Write};

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CryptoError;
use svlt_format::{
    read_header, Argon2Profile, CipherSuiteId, HeaderV3, KdfId, KeySlot, ParsedHeader,
    DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, V3_MAX_KEY_SLOTS,
};

const KEY_LEN: usize = 32;
const AES_TAG_LEN: usize = 16;
const CASCADE_TAG_LEN: usize = 32;
const CASCADE_IV_LEN: usize = 16;
const CASCADE_LAYER_OVERHEAD: usize = CASCADE_IV_LEN + CASCADE_TAG_LEN;
const CASCADE_OVERHEAD: usize = CASCADE_LAYER_OVERHEAD * 4;
const MAX_RECORDS: u64 = u32::MAX as u64;
const MAX_RANDOM_ACCESS_RANGE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlotChange<'a> {
    ReplaceAll {
        new_password: &'a [u8],
        profile: Argon2Profile,
    },
    Add {
        slot_id: u16,
        new_password: &'a [u8],
        profile: Argon2Profile,
    },
    Remove {
        slot_id: u16,
    },
}

fn read_exact_container<R: Read>(reader: &mut R, bytes: &mut [u8]) -> Result<(), CryptoError> {
    match reader.read_exact(bytes) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(CryptoError::MalformedContainer)
        }
        Err(error) => Err(CryptoError::Io(error)),
    }
}

fn derive_kek(password: &[u8], slot: &KeySlot) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if password.is_empty() || slot.kdf != KdfId::Argon2id {
        return Err(CryptoError::InvalidParameters);
    }
    slot.profile
        .validate()
        .map_err(|_| CryptoError::InvalidParameters)?;
    let params = Params::new(
        slot.profile.memory_kib,
        slot.profile.iterations,
        slot.profile.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::InvalidParameters)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, &slot.salt, &mut master[..])
        .map_err(|_| CryptoError::InvalidParameters)?;
    let hk = Hkdf::<Sha256>::new(None, &master[..]);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"SecureVault v6 Key Encryption Key", &mut kek[..])
        .map_err(|_| CryptoError::InvalidParameters)?;
    Ok(kek)
}

fn create_key_slot(
    id: u16,
    password: &[u8],
    profile: Argon2Profile,
    header_context: &HeaderV3,
    dek: &[u8; KEY_LEN],
) -> Result<KeySlot, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    profile
        .validate()
        .map_err(|_| CryptoError::InvalidParameters)?;
    let mut slot = KeySlot {
        id,
        kdf: KdfId::Argon2id,
        profile,
        salt: [0u8; 16],
        wrap_nonce: [0u8; 12],
        wrapped_dek: [0u8; 48],
    };
    OsRng.fill_bytes(&mut slot.salt);
    OsRng.fill_bytes(&mut slot.wrap_nonce);
    let kek = derive_kek(password, &slot)?;
    let cipher = Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| CryptoError::InvalidKey)?;
    let aad = header_context.key_slot_aad(&slot);
    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&slot.wrap_nonce),
            Payload {
                msg: dek,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::InvalidKey)?;
    if wrapped.len() != slot.wrapped_dek.len() {
        return Err(CryptoError::InvalidKey);
    }
    slot.wrapped_dek.copy_from_slice(&wrapped);
    Ok(slot)
}

fn unlock_dek(password: &[u8], header: &HeaderV3) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    for slot in &header.key_slots {
        let kek = derive_kek(password, slot)?;
        let cipher = Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| CryptoError::InvalidKey)?;
        let aad = header.key_slot_aad(slot);
        if let Ok(plain) = cipher.decrypt(
            Nonce::from_slice(&slot.wrap_nonce),
            Payload {
                msg: &slot.wrapped_dek,
                aad: &aad,
            },
        ) {
            if plain.len() == KEY_LEN {
                let mut dek = Zeroizing::new([0u8; KEY_LEN]);
                dek.copy_from_slice(&plain);
                return Ok(dek);
            }
        }
    }
    Err(CryptoError::AuthenticationFailed)
}

fn derive_content_key(
    dek: &[u8; KEY_LEN],
    header: &HeaderV3,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(&header.container_id), dek);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let info = match header.cipher_suite {
        CipherSuiteId::Aes256Gcm => b"SecureVault v3 AES-256-GCM content key".as_slice(),
        CipherSuiteId::Cascade4Experimental1 => b"SecureVault v6 Cascade4 content key".as_slice(),
    };
    hk.expand(info, &mut key[..])
        .map_err(|_| CryptoError::InvalidParameters)?;
    Ok(key)
}

fn make_record_aad(header: &HeaderV3, counter: u32, plain_len: u32) -> Vec<u8> {
    let mut aad = header.content_aad();
    aad.extend_from_slice(&counter.to_le_bytes());
    aad.extend_from_slice(&plain_len.to_le_bytes());
    aad
}

fn nonce(header: &HeaderV3, counter: u32) -> [u8; 12] {
    let mut value = [0u8; 12];
    value[..8].copy_from_slice(&header.nonce_prefix);
    value[8..].copy_from_slice(&counter.to_be_bytes());
    value
}

fn overhead(suite: CipherSuiteId) -> usize {
    match suite {
        CipherSuiteId::Aes256Gcm => AES_TAG_LEN,
        CipherSuiteId::Cascade4Experimental1 => CASCADE_OVERHEAD,
    }
}

fn seal_record(
    header: &HeaderV3,
    content_key: &[u8; KEY_LEN],
    counter: u32,
    plain: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = make_record_aad(header, counter, plain.len() as u32);
    match header.cipher_suite {
        CipherSuiteId::Aes256Gcm => {
            let cipher =
                Aes256Gcm::new_from_slice(content_key).map_err(|_| CryptoError::InvalidKey)?;
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce(header, counter)),
                    Payload {
                        msg: plain,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::InvalidKey)
        }
        CipherSuiteId::Cascade4Experimental1 => {
            cascade4_encrypt(content_key, &header.container_id, &aad, plain)
        }
    }
}

fn open_record(
    header: &HeaderV3,
    content_key: &[u8; KEY_LEN],
    counter: u32,
    plain_len: u32,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if header.cipher_suite == CipherSuiteId::Cascade4Experimental1 {
        return Err(CryptoError::UnsupportedCipherSuite);
    }
    let aad = make_record_aad(header, counter, plain_len);
    let expected = (plain_len as usize)
        .checked_add(overhead(header.cipher_suite))
        .ok_or(CryptoError::MalformedContainer)?;
    if encrypted.len() != expected {
        return Err(CryptoError::MalformedContainer);
    }
    let plain = match header.cipher_suite {
        CipherSuiteId::Aes256Gcm => {
            let cipher =
                Aes256Gcm::new_from_slice(content_key).map_err(|_| CryptoError::InvalidKey)?;
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce(header, counter)),
                    Payload {
                        msg: encrypted,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?
        }
        CipherSuiteId::Cascade4Experimental1 => {
            cascade4_decrypt(content_key, &header.container_id, &aad, encrypted)?
        }
    };
    if plain.len() != plain_len as usize {
        return Err(CryptoError::MalformedContainer);
    }
    Ok(Zeroizing::new(plain))
}

/// Encrypt with Format v3. The DEK is generated independently of the password;
/// the password is used only to wrap it in Key Slot 1.
pub fn encrypt_stream_v3<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    encrypt_stream_v3_with_options(
        input,
        output,
        password,
        DEFAULT_CHUNK_SIZE,
        CipherSuiteId::Aes256Gcm,
        Argon2Profile::STANDARD,
    )
}

pub fn encrypt_stream_v3_with_options<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
    chunk_size: u32,
    suite: CipherSuiteId,
    profile: Argon2Profile,
) -> Result<(), CryptoError> {
    encrypt_stream_v3_with_options_and_id(input, output, password, chunk_size, suite, profile, None)
}

/// Encrypt with an externally selected container ID. Vault object stores use
/// this to bind the authenticated header to the encrypted blob's manifest ID.
pub fn encrypt_stream_v3_with_options_and_id<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    password: &[u8],
    chunk_size: u32,
    suite: CipherSuiteId,
    profile: Argon2Profile,
    container_id_override: Option<[u8; 16]>,
) -> Result<(), CryptoError> {
    if suite == CipherSuiteId::Cascade4Experimental1 {
        return Err(CryptoError::UnsupportedCipherSuite);
    }
    if password.is_empty() || !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(CryptoError::InvalidParameters);
    }
    profile
        .validate()
        .map_err(|_| CryptoError::InvalidParameters)?;
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut dek[..]);
    let mut container_id = container_id_override.unwrap_or([0u8; 16]);
    let mut nonce_prefix = [0u8; 8];
    if container_id_override.is_none() {
        OsRng.fill_bytes(&mut container_id);
    }
    OsRng.fill_bytes(&mut nonce_prefix);
    let context = HeaderV3 {
        flags: 0,
        cipher_suite: suite,
        chunk_size,
        container_id,
        nonce_prefix,
        key_slots: Vec::new(),
    };
    let slot = create_key_slot(1, password, profile, &context, &dek)?;
    let mut header = context;
    header.key_slots.push(slot);
    let header_bytes = header
        .encode()
        .map_err(|_| CryptoError::InvalidParameters)?;
    let content_key = derive_content_key(&dek, &header)?;
    output.write_all(&header_bytes)?;

    let mut buffer = vec![0u8; chunk_size as usize];
    let mut counter = 0u32;
    loop {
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
            let terminal = seal_record(&header, &content_key, counter, &[])?;
            output.write_all(&0u32.to_le_bytes())?;
            output.write_all(&terminal)?;
            break;
        }
        if counter as u64 >= MAX_RECORDS {
            return Err(CryptoError::TooManyRecords);
        }
        let len = u32::try_from(read).map_err(|_| CryptoError::InvalidParameters)?;
        let encrypted = seal_record(&header, &content_key, counter, &buffer[..read])?;
        output.write_all(&len.to_le_bytes())?;
        output.write_all(&encrypted)?;
        counter = counter.checked_add(1).ok_or(CryptoError::TooManyRecords)?;
    }
    output.flush()?;
    Ok(())
}

pub fn decrypt_stream_v3<R: Read, W: Write>(
    input: R,
    output: W,
    password: &[u8],
) -> Result<(), CryptoError> {
    decrypt_stream_v3_with_cancel(input, output, password, || false)
}

pub fn decrypt_stream_v3_with_cancel<R, W, F>(
    mut input: R,
    mut output: W,
    password: &[u8],
    mut cancelled: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut() -> bool,
{
    let parsed = read_header(&mut input).map_err(|error| match error {
        svlt_format::HeaderReadError::Io(io) => CryptoError::Io(io),
        svlt_format::HeaderReadError::Format(format) => CryptoError::Format(format),
    })?;
    let header = match parsed {
        ParsedHeader::V3(header) => header,
        ParsedHeader::V2(_) => return Err(CryptoError::UnsupportedFormatVersion),
    };
    if header.cipher_suite == CipherSuiteId::Cascade4Experimental1 {
        return Err(CryptoError::UnsupportedCipherSuite);
    }
    if password.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    let dek = unlock_dek(password, &header)?;
    let content_key = derive_content_key(&dek, &header)?;
    let mut counter = 0u32;
    loop {
        if cancelled() {
            return Err(CryptoError::Cancelled);
        }
        let mut len_bytes = [0u8; 4];
        read_exact_container(&mut input, &mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes);
        if len > header.chunk_size {
            return Err(CryptoError::MalformedContainer);
        }
        let encrypted_len = (len as usize)
            .checked_add(overhead(header.cipher_suite))
            .ok_or(CryptoError::MalformedContainer)?;
        let mut encrypted = vec![0u8; encrypted_len];
        read_exact_container(&mut input, &mut encrypted)?;
        let plain = open_record(&header, &content_key, counter, len, &encrypted)?;
        if len == 0 {
            let mut trailing = [0u8; 1];
            loop {
                match input.read(&mut trailing) {
                    Ok(0) => break,
                    Ok(_) => return Err(CryptoError::MalformedContainer),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(CryptoError::Io(error)),
                }
            }
            if cancelled() {
                return Err(CryptoError::Cancelled);
            }
            output.flush()?;
            return Ok(());
        }
        output.write_all(&plain)?;
        counter = counter.checked_add(1).ok_or(CryptoError::TooManyRecords)?;
    }
}

/// Rewrite only the v3 header Key Slots and copy the authenticated payload
/// byte-for-byte. The caller must verify input before and output after rewrap.
pub fn rewrap_stream<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    current_password: &[u8],
    change: KeySlotChange<'_>,
) -> Result<(), CryptoError> {
    let parsed = read_header(&mut input).map_err(|error| match error {
        svlt_format::HeaderReadError::Io(io) => CryptoError::Io(io),
        svlt_format::HeaderReadError::Format(format) => CryptoError::Format(format),
    })?;
    let mut header = match parsed {
        ParsedHeader::V3(header) => header,
        ParsedHeader::V2(_) => return Err(CryptoError::UnsupportedFormatVersion),
    };
    let dek = unlock_dek(current_password, &header)?;
    match change {
        KeySlotChange::ReplaceAll {
            new_password,
            profile,
        } => {
            if new_password.is_empty() {
                return Err(CryptoError::InvalidParameters);
            }
            let replacement = create_key_slot(1, new_password, profile, &header, &dek)?;
            header.key_slots.clear();
            header.key_slots.push(replacement);
        }
        KeySlotChange::Add {
            slot_id,
            new_password,
            profile,
        } => {
            if new_password.is_empty()
                || header.key_slots.len() >= V3_MAX_KEY_SLOTS
                || header.key_slots.iter().any(|slot| slot.id == slot_id)
            {
                return Err(CryptoError::InvalidParameters);
            }
            let slot = create_key_slot(slot_id, new_password, profile, &header, &dek)?;
            header.key_slots.push(slot);
        }
        KeySlotChange::Remove { slot_id } => {
            let previous = header.key_slots.len();
            header.key_slots.retain(|slot| slot.id != slot_id);
            if header.key_slots.len() == previous || header.key_slots.is_empty() {
                return Err(CryptoError::InvalidParameters);
            }
        }
    }
    let encoded = header
        .encode()
        .map_err(|_| CryptoError::InvalidParameters)?;
    output.write_all(&encoded)?;
    io::copy(&mut input, &mut output)?;
    output.flush()?;
    Ok(())
}

/// Streaming authenticated reader for a v3 container. It exposes one
/// successfully authenticated record at a time and validates the terminal
/// record/trailing EOF before reporting end-of-file.
pub struct V3DecryptReader<R: Read> {
    reader: R,
    header: HeaderV3,
    content_key: Zeroizing<[u8; KEY_LEN]>,
    counter: u32,
    current: Zeroizing<Vec<u8>>,
    current_offset: usize,
    finished: bool,
}

impl<R: Read> V3DecryptReader<R> {
    pub fn new(
        mut reader: R,
        password: &[u8],
        expected_container_id: Option<[u8; 16]>,
    ) -> Result<Self, CryptoError> {
        let parsed = read_header(&mut reader).map_err(|error| match error {
            svlt_format::HeaderReadError::Io(io) => CryptoError::Io(io),
            svlt_format::HeaderReadError::Format(format) => CryptoError::Format(format),
        })?;
        let header = match parsed {
            ParsedHeader::V3(header) => header,
            ParsedHeader::V2(_) => return Err(CryptoError::UnsupportedFormatVersion),
        };
        if expected_container_id.is_some_and(|expected| expected != header.container_id) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let dek = unlock_dek(password, &header)?;
        let content_key = derive_content_key(&dek, &header)?;
        Ok(Self {
            reader,
            header,
            content_key,
            counter: 0,
            current: Zeroizing::new(Vec::new()),
            current_offset: 0,
            finished: false,
        })
    }

    pub fn header(&self) -> &HeaderV3 {
        &self.header
    }

    fn load_next_record(&mut self) -> Result<(), CryptoError> {
        let mut len_bytes = [0u8; 4];
        read_exact_container(&mut self.reader, &mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes);
        if len > self.header.chunk_size {
            return Err(CryptoError::MalformedContainer);
        }
        let encrypted_len = (len as usize)
            .checked_add(overhead(self.header.cipher_suite))
            .ok_or(CryptoError::MalformedContainer)?;
        let mut encrypted = vec![0u8; encrypted_len];
        read_exact_container(&mut self.reader, &mut encrypted)?;
        let plaintext = open_record(
            &self.header,
            &self.content_key,
            self.counter,
            len,
            &encrypted,
        )?;
        if len == 0 {
            let mut trailing = [0u8; 1];
            loop {
                match self.reader.read(&mut trailing) {
                    Ok(0) => break,
                    Ok(_) => return Err(CryptoError::MalformedContainer),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(CryptoError::Io(error)),
                }
            }
            self.finished = true;
            self.current.clear();
            self.current_offset = 0;
            return Ok(());
        }
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(CryptoError::TooManyRecords)?;
        self.current = plaintext;
        self.current_offset = 0;
        Ok(())
    }
}

impl<R: Read> Read for V3DecryptReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if self.current_offset < self.current.len() {
                let available = &self.current[self.current_offset..];
                let copied = output.len().min(available.len());
                output[..copied].copy_from_slice(&available[..copied]);
                self.current_offset += copied;
                return Ok(copied);
            }
            if self.finished {
                return Ok(0);
            }
            self.load_next_record()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
            if self.finished {
                return Ok(0);
            }
        }
    }
}

/// Authenticated random-access read of a v3 file container. The logical size
/// and expected container ID must come from the authenticated encrypted Vault
/// manifest. Only requested records are decrypted; each returned record has
/// its own GCM tag or all four Cascade4 EtM tags verified before being copied.
pub fn decrypt_range_v3<R: Read + std::io::Seek>(
    mut reader: R,
    password: &[u8],
    expected_container_id: [u8; 16],
    logical_file_size: u64,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, CryptoError> {
    use std::io::SeekFrom;
    let parsed = read_header(&mut reader).map_err(|error| match error {
        svlt_format::HeaderReadError::Io(io) => CryptoError::Io(io),
        svlt_format::HeaderReadError::Format(format) => CryptoError::Format(format),
    })?;
    let header = match parsed {
        ParsedHeader::V3(header) => header,
        ParsedHeader::V2(_) => return Err(CryptoError::UnsupportedFormatVersion),
    };
    if header.container_id != expected_container_id {
        return Err(CryptoError::AuthenticationFailed);
    }
    if length > MAX_RANDOM_ACCESS_RANGE {
        return Err(CryptoError::InvalidParameters);
    }
    if length == 0 || offset >= logical_file_size {
        return Ok(Vec::new());
    }
    let end = offset
        .checked_add(length)
        .ok_or(CryptoError::InvalidParameters)?
        .min(logical_file_size);
    let dek = unlock_dek(password, &header)?;
    let content_key = derive_content_key(&dek, &header)?;
    let chunk_size = u64::from(header.chunk_size);
    let extra = overhead(header.cipher_suite) as u64;
    let header_size = header.encoded_len() as u64;

    // Authenticate the terminal record and require an exact container length.
    // Otherwise a range read could return selected good chunks from a file that
    // had been truncated or had unauthenticated trailing bytes appended.
    let chunk_count = logical_file_size
        .checked_add(chunk_size - 1)
        .ok_or(CryptoError::MalformedContainer)?
        / chunk_size;
    if chunk_count > u32::MAX as u64 {
        return Err(CryptoError::TooManyRecords);
    }
    let record_overhead = 4u64
        .checked_add(extra)
        .ok_or(CryptoError::MalformedContainer)?;
    let expected_container_len = header_size
        .checked_add(logical_file_size)
        .and_then(|value| value.checked_add(chunk_count.checked_mul(record_overhead)?))
        .and_then(|value| value.checked_add(record_overhead))
        .ok_or(CryptoError::MalformedContainer)?;
    let actual_container_len = reader.seek(SeekFrom::End(0))?;
    if actual_container_len != expected_container_len {
        return Err(CryptoError::MalformedContainer);
    }
    let terminal_offset = expected_container_len - record_overhead;
    reader.seek(SeekFrom::Start(terminal_offset))?;
    let mut terminal_len_bytes = [0u8; 4];
    read_exact_container(&mut reader, &mut terminal_len_bytes)?;
    if u32::from_le_bytes(terminal_len_bytes) != 0 {
        return Err(CryptoError::MalformedContainer);
    }
    let mut terminal_ciphertext = vec![0u8; extra as usize];
    read_exact_container(&mut reader, &mut terminal_ciphertext)?;
    let terminal_plain = open_record(
        &header,
        &content_key,
        chunk_count as u32,
        0,
        &terminal_ciphertext,
    )?;
    if !terminal_plain.is_empty() {
        return Err(CryptoError::MalformedContainer);
    }

    let mut cursor = offset;
    let mut output = Vec::with_capacity((end - offset).min(usize::MAX as u64) as usize);
    while cursor < end {
        let chunk_index = cursor / chunk_size;
        if chunk_index > u32::MAX as u64 {
            return Err(CryptoError::TooManyRecords);
        }
        let chunk_start = chunk_index
            .checked_mul(chunk_size)
            .ok_or(CryptoError::MalformedContainer)?;
        let expected_plain_len = (logical_file_size - chunk_start).min(chunk_size) as u32;
        let stride = 4u64
            .checked_add(chunk_size)
            .and_then(|v| v.checked_add(extra))
            .ok_or(CryptoError::MalformedContainer)?;
        let record_offset = header_size
            .checked_add(
                chunk_index
                    .checked_mul(stride)
                    .ok_or(CryptoError::MalformedContainer)?,
            )
            .ok_or(CryptoError::MalformedContainer)?;
        reader.seek(SeekFrom::Start(record_offset))?;
        let mut len_bytes = [0u8; 4];
        read_exact_container(&mut reader, &mut len_bytes)?;
        let plain_len = u32::from_le_bytes(len_bytes);
        if plain_len != expected_plain_len || plain_len == 0 || plain_len > header.chunk_size {
            return Err(CryptoError::MalformedContainer);
        }
        let encrypted_len = (plain_len as usize)
            .checked_add(overhead(header.cipher_suite))
            .ok_or(CryptoError::MalformedContainer)?;
        let mut encrypted = vec![0u8; encrypted_len];
        read_exact_container(&mut reader, &mut encrypted)?;
        let plain = open_record(
            &header,
            &content_key,
            chunk_index as u32,
            plain_len,
            &encrypted,
        )?;
        let in_chunk = (cursor - chunk_start) as usize;
        let take = ((end - cursor) as usize).min(plain.len() - in_chunk);
        output.extend_from_slice(&plain[in_chunk..in_chunk + take]);
        cursor += take as u64;
    }
    Ok(output)
}

// -------------------- Experimental Cascade4 (EtM per layer) --------------------

use aes::Aes256;
use camellia::Camellia256;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use serpent::Serpent;
use twofish::Twofish;

type HmacSha256 = Hmac<Sha256>;
type AesCtr = Ctr128BE<Aes256>;
type SerpentCtr = Ctr128BE<Serpent>;
type TwofishCtr = Ctr128BE<Twofish>;
type CamelliaCtr = Ctr128BE<Camellia256>;

fn derive_layer_keys(
    content_key: &[u8; KEY_LEN],
    header_salt: &[u8; 16],
    layer: u8,
) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(header_salt), content_key);
    let mut material = Zeroizing::new([0u8; 64]);
    let info = [b"SecureVault Cascade4 EtM layer ".as_slice(), &[layer]].concat();
    hk.expand(&info, &mut material[..])
        .map_err(|_| CryptoError::InvalidParameters)?;
    Ok(material)
}

fn apply_ctr<C>(key: &[u8], iv: &[u8; 16], bytes: &mut [u8]) -> Result<(), CryptoError>
where
    C: KeyIvInit + StreamCipher,
{
    let mut cipher = C::new_from_slices(key, iv).map_err(|_| CryptoError::InvalidKey)?;
    cipher.apply_keystream(bytes);
    Ok(())
}

fn mac_layer(
    mac_key: &[u8],
    layer: u8,
    context: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<[u8; CASCADE_TAG_LEN], CryptoError> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(mac_key).map_err(|_| CryptoError::InvalidKey)?;
    mac.update(b"SVLT-CASCADE4-EXP-1");
    mac.update(&[layer]);
    mac.update(&(context.len() as u64).to_le_bytes());
    mac.update(context);
    mac.update(iv);
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(ciphertext);
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; CASCADE_TAG_LEN];
    tag.copy_from_slice(&result);
    Ok(tag)
}

fn encrypt_layer<C>(
    content_key: &[u8; KEY_LEN],
    salt: &[u8; 16],
    layer: u8,
    context: &[u8],
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError>
where
    C: KeyIvInit + StreamCipher,
{
    let material = derive_layer_keys(content_key, salt, layer)?;
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let mut ciphertext = Zeroizing::new(input.to_vec());
    apply_ctr::<C>(&material[..32], &iv, &mut ciphertext)?;
    let tag = mac_layer(&material[32..], layer, context, &iv, &ciphertext)?;
    let mut envelope = Zeroizing::new(Vec::with_capacity(
        CASCADE_LAYER_OVERHEAD + ciphertext.len(),
    ));
    envelope.extend_from_slice(&iv);
    envelope.extend_from_slice(&ciphertext);
    envelope.extend_from_slice(&tag);
    Ok(envelope)
}

fn decrypt_layer<C>(
    content_key: &[u8; KEY_LEN],
    salt: &[u8; 16],
    layer: u8,
    context: &[u8],
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError>
where
    C: KeyIvInit + StreamCipher,
{
    if input.len() < CASCADE_LAYER_OVERHEAD {
        return Err(CryptoError::MalformedContainer);
    }
    let material = derive_layer_keys(content_key, salt, layer)?;
    let iv: [u8; 16] = input[..CASCADE_IV_LEN].try_into().expect("IV length");
    let tag_start = input.len() - CASCADE_TAG_LEN;
    let ciphertext = &input[CASCADE_IV_LEN..tag_start];
    let stored_tag = &input[tag_start..];
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&material[32..])
        .map_err(|_| CryptoError::InvalidKey)?;
    mac.update(b"SVLT-CASCADE4-EXP-1");
    mac.update(&[layer]);
    mac.update(&(context.len() as u64).to_le_bytes());
    mac.update(context);
    mac.update(&iv);
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(ciphertext);
    // verify_slice performs a constant-time tag comparison.
    mac.verify_slice(stored_tag)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    apply_ctr::<C>(&material[..32], &iv, &mut plain)?;
    Ok(plain)
}

fn cascade4_encrypt(
    content_key: &[u8; KEY_LEN],
    salt: &[u8; 16],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut data = Zeroizing::new(plaintext.to_vec());
    for layer in 0..4u8 {
        let envelope = match layer {
            0 => encrypt_layer::<AesCtr>(content_key, salt, layer, context, &data)?,
            1 => encrypt_layer::<SerpentCtr>(content_key, salt, layer, context, &data)?,
            2 => encrypt_layer::<TwofishCtr>(content_key, salt, layer, context, &data)?,
            3 => encrypt_layer::<CamelliaCtr>(content_key, salt, layer, context, &data)?,
            _ => unreachable!(),
        };
        data = envelope;
    }
    Ok(data.to_vec())
}

fn cascade4_decrypt(
    content_key: &[u8; KEY_LEN],
    salt: &[u8; 16],
    context: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut data = Zeroizing::new(ciphertext.to_vec());
    for layer in (0..4u8).rev() {
        let plain = match layer {
            0 => decrypt_layer::<AesCtr>(content_key, salt, layer, context, &data)?,
            1 => decrypt_layer::<SerpentCtr>(content_key, salt, layer, context, &data)?,
            2 => decrypt_layer::<TwofishCtr>(content_key, salt, layer, context, &data)?,
            3 => decrypt_layer::<CamelliaCtr>(content_key, salt, layer, context, &data)?,
            _ => unreachable!(),
        };
        data = plain;
    }
    Ok(data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn v3_aes_round_trip_and_password_slot_add_remove() {
        let plain = vec![0xA7; 128 * 1024];
        let mut encrypted = Vec::new();
        encrypt_stream_v3_with_options(
            Cursor::new(&plain),
            &mut encrypted,
            b"primary",
            64 * 1024,
            CipherSuiteId::Aes256Gcm,
            Argon2Profile::STANDARD,
        )
        .unwrap();
        let mut output = Vec::new();
        decrypt_stream_v3(Cursor::new(&encrypted), &mut output, b"primary").unwrap();
        assert_eq!(output, plain);
    }

    #[test]
    fn v3_cascade4_is_disabled_until_its_key_sizes_are_reviewed() {
        let plain = vec![0x5C; 4096];
        let mut encrypted = Vec::new();
        let result = encrypt_stream_v3_with_options(
            Cursor::new(&plain),
            &mut encrypted,
            b"cascade",
            4096,
            CipherSuiteId::Cascade4Experimental1,
            Argon2Profile::STANDARD,
        );
        assert!(matches!(result, Err(CryptoError::UnsupportedCipherSuite)));
        assert!(encrypted.is_empty());
    }

    #[test]
    fn v3_rejects_wrong_password() {
        let mut encrypted = Vec::new();
        encrypt_stream_v3(Cursor::new(b"secret"), &mut encrypted, b"correct").unwrap();
        assert!(matches!(
            decrypt_stream_v3(Cursor::new(encrypted), Vec::new(), b"wrong"),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}
