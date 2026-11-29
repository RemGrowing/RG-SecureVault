use thiserror::Error;

pub const MAGIC: [u8; 8] = *b"SVLT\r\n\x1a\n";
pub const FORMAT_VERSION: u16 = 2;
pub const HEADER_LEN: usize = 128;
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
pub const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const MIN_CHUNK_SIZE: u32 = 4 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuiteId {
    Aes256Gcm = 1,
    Cascade4Experimental1 = 0x1001,
}

impl TryFrom<u16> for CipherSuiteId {
    type Error = FormatError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Aes256Gcm),
            0x1001 => Ok(Self::Cascade4Experimental1),
            _ => Err(FormatError::UnknownCipherSuite(value)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum KdfId {
    Argon2id = 1,
}

impl TryFrom<u16> for KdfId {
    type Error = FormatError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Argon2id),
            _ => Err(FormatError::UnknownKdf(value)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub flags: u32,
    pub cipher_suite: CipherSuiteId,
    pub kdf: KdfId,
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
    pub chunk_size: u32,
    pub container_id: [u8; 16],
    pub salt: [u8; 16],
    pub nonce_prefix: [u8; 8],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FormatError {
    #[error("input is shorter than the fixed header")]
    Truncated,
    #[error("invalid SecureVault magic")]
    InvalidMagic,
    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u16),
    #[error("invalid header length: {0}")]
    InvalidHeaderLength(u16),
    #[error("unknown cipher suite: {0:#06x}")]
    UnknownCipherSuite(u16),
    #[error("unknown KDF: {0}")]
    UnknownKdf(u16),
    #[error("reserved header bytes must be zero")]
    NonZeroReserved,
    #[error("unsupported header flags: {0:#010x}")]
    UnsupportedFlags(u32),
    #[error("invalid Argon2id parameters")]
    InvalidKdfParameters,
    #[error("invalid chunk size")]
    InvalidChunkSize,
    #[error("invalid number of key slots")]
    InvalidKeySlotCount,
    #[error("duplicate key slot id: {0}")]
    DuplicateKeySlotId(u16),
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..18].copy_from_slice(&(self.cipher_suite as u16).to_le_bytes());
        out[18..20].copy_from_slice(&(self.kdf as u16).to_le_bytes());
        out[20..24].copy_from_slice(&self.argon2_memory_kib.to_le_bytes());
        out[24..28].copy_from_slice(&self.argon2_iterations.to_le_bytes());
        out[28..32].copy_from_slice(&self.argon2_parallelism.to_le_bytes());
        out[32..36].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[40..56].copy_from_slice(&self.container_id);
        out[56..72].copy_from_slice(&self.salt);
        out[72..80].copy_from_slice(&self.nonce_prefix);
        out
    }

    pub fn parse(input: &[u8]) -> Result<Self, FormatError> {
        if input.len() < HEADER_LEN {
            return Err(FormatError::Truncated);
        }
        if input[0..8] != MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        let version = u16::from_le_bytes([input[8], input[9]]);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let header_len = u16::from_le_bytes([input[10], input[11]]);
        if header_len as usize != HEADER_LEN {
            return Err(FormatError::InvalidHeaderLength(header_len));
        }
        if input[36..40]
            .iter()
            .chain(input[80..128].iter())
            .any(|b| *b != 0)
        {
            return Err(FormatError::NonZeroReserved);
        }

        let read_u32 = |offset: usize| {
            u32::from_le_bytes(input[offset..offset + 4].try_into().expect("fixed slice"))
        };
        let flags = read_u32(12);
        if flags != 0 {
            return Err(FormatError::UnsupportedFlags(flags));
        }
        let header = Self {
            flags,
            cipher_suite: CipherSuiteId::try_from(u16::from_le_bytes([input[16], input[17]]))?,
            kdf: KdfId::try_from(u16::from_le_bytes([input[18], input[19]]))?,
            argon2_memory_kib: read_u32(20),
            argon2_iterations: read_u32(24),
            argon2_parallelism: read_u32(28),
            chunk_size: read_u32(32),
            container_id: input[40..56].try_into().expect("fixed slice"),
            salt: input[56..72].try_into().expect("fixed slice"),
            nonce_prefix: input[72..80].try_into().expect("fixed slice"),
        };
        // v0.2 fixes the Argon2id profile to prevent unauthenticated headers
        // from requesting excessive KDF resource consumption.
        if header.argon2_memory_kib != ARGON2_MEMORY_KIB
            || header.argon2_iterations != ARGON2_ITERATIONS
            || header.argon2_parallelism != ARGON2_PARALLELISM
        {
            return Err(FormatError::InvalidKdfParameters);
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&header.chunk_size) {
            return Err(FormatError::InvalidChunkSize);
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            flags: 0,
            cipher_suite: CipherSuiteId::Aes256Gcm,
            kdf: KdfId::Argon2id,
            argon2_memory_kib: ARGON2_MEMORY_KIB,
            argon2_iterations: ARGON2_ITERATIONS,
            argon2_parallelism: ARGON2_PARALLELISM,
            chunk_size: DEFAULT_CHUNK_SIZE,
            container_id: [0x42; 16],
            salt: [0x24; 16],
            nonce_prefix: [0x11; 8],
        }
    }

    #[test]
    fn header_round_trip() {
        let header = sample();
        assert_eq!(Header::parse(&header.encode()).unwrap(), header);
    }

    #[test]
    fn rejects_bad_magic() {
        let bytes = [0u8; HEADER_LEN];
        assert_eq!(Header::parse(&bytes), Err(FormatError::InvalidMagic));
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(Header::parse(&[0u8; 10]), Err(FormatError::Truncated));
    }

    #[test]
    fn rejects_nonzero_reserved() {
        let mut bytes = sample().encode();
        bytes[100] = 1;
        assert_eq!(Header::parse(&bytes), Err(FormatError::NonZeroReserved));
    }

    #[test]
    fn rejects_undefined_flags() {
        let mut bytes = sample().encode();
        bytes[12] = 1;
        assert_eq!(Header::parse(&bytes), Err(FormatError::UnsupportedFlags(1)));
    }

    #[test]
    fn rejects_invalid_chunk_size() {
        let mut bytes = sample().encode();
        bytes[32..36].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(Header::parse(&bytes), Err(FormatError::InvalidChunkSize));
    }
}

// ---------------------------------------------------------------------------
// Format v3: DEK wrapping and up to four independent password Key Slots.
// Format v2 remains readable for backward compatibility.
// ---------------------------------------------------------------------------

pub const CURRENT_FORMAT_VERSION: u16 = 3;
pub const V3_HEADER_BASE_LEN: usize = 64;
pub const V3_KEY_SLOT_LEN: usize = 92;
pub const V3_MAX_KEY_SLOTS: usize = 4;
pub const V3_MAX_HEADER_LEN: usize = V3_HEADER_BASE_LEN + V3_KEY_SLOT_LEN * V3_MAX_KEY_SLOTS;
pub const WRAP_ALGORITHM_AES256_GCM: u16 = 1;
pub const MIN_ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const MAX_ARGON2_MEMORY_KIB: u32 = 256 * 1024;
pub const MIN_ARGON2_ITERATIONS: u32 = 2;
pub const MAX_ARGON2_ITERATIONS: u32 = 8;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Profile {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2Profile {
    pub const STANDARD: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    pub const HIGH: Self = Self {
        memory_kib: 128 * 1024,
        iterations: 4,
        parallelism: 2,
    };
    pub const MAXIMUM: Self = Self {
        memory_kib: 256 * 1024,
        iterations: 5,
        parallelism: 4,
    };

    pub fn validate(self) -> Result<(), FormatError> {
        if !(MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&self.memory_kib)
            || !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&self.iterations)
            || !(MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&self.parallelism)
            || self.memory_kib < 8 * self.parallelism
        {
            return Err(FormatError::InvalidKdfParameters);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlot {
    pub id: u16,
    pub kdf: KdfId,
    pub profile: Argon2Profile,
    pub salt: [u8; 16],
    pub wrap_nonce: [u8; 12],
    /// AES-256-GCM output: 32-byte DEK + 16-byte authentication tag.
    pub wrapped_dek: [u8; 48],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderV3 {
    pub flags: u32,
    pub cipher_suite: CipherSuiteId,
    pub chunk_size: u32,
    pub container_id: [u8; 16],
    pub nonce_prefix: [u8; 8],
    pub key_slots: Vec<KeySlot>,
}

impl HeaderV3 {
    pub fn encoded_len(&self) -> usize {
        V3_HEADER_BASE_LEN + V3_KEY_SLOT_LEN * self.key_slots.len()
    }

    /// Stable AAD for content records. Password/KDF/Key Slot fields are
    /// intentionally excluded so Key Slots can be rewrapped without
    /// re-encrypting all content records.
    pub fn content_aad(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 2 + 4 + 2 + 4 + 16 + 8);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&CURRENT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&(self.cipher_suite as u16).to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.container_id);
        out.extend_from_slice(&self.nonce_prefix);
        out
    }

    /// AAD for wrapping one DEK. It binds suite/container identity and all
    /// security parameters of the specific slot, including its identifier.
    pub fn key_slot_aad(&self, slot: &KeySlot) -> Vec<u8> {
        let mut out = self.content_aad();
        out.extend_from_slice(&slot.id.to_le_bytes());
        out.extend_from_slice(&(slot.kdf as u16).to_le_bytes());
        out.extend_from_slice(&slot.profile.memory_kib.to_le_bytes());
        out.extend_from_slice(&slot.profile.iterations.to_le_bytes());
        out.extend_from_slice(&slot.profile.parallelism.to_le_bytes());
        out.extend_from_slice(&slot.salt);
        out.extend_from_slice(&slot.wrap_nonce);
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.validate()?;
        let header_len = self.encoded_len();
        let mut out = vec![0u8; header_len];
        out[0..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&CURRENT_FORMAT_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&(header_len as u16).to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..18].copy_from_slice(&(self.cipher_suite as u16).to_le_bytes());
        out[18..20].copy_from_slice(&(self.key_slots.len() as u16).to_le_bytes());
        out[20..24].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[24..40].copy_from_slice(&self.container_id);
        out[40..48].copy_from_slice(&self.nonce_prefix);
        // 48..64 is reserved and must remain zero.
        let mut offset = V3_HEADER_BASE_LEN;
        for slot in &self.key_slots {
            out[offset..offset + 2].copy_from_slice(&slot.id.to_le_bytes());
            out[offset + 2..offset + 4].copy_from_slice(&(slot.kdf as u16).to_le_bytes());
            out[offset + 4..offset + 8].copy_from_slice(&slot.profile.memory_kib.to_le_bytes());
            out[offset + 8..offset + 12].copy_from_slice(&slot.profile.iterations.to_le_bytes());
            out[offset + 12..offset + 16].copy_from_slice(&slot.profile.parallelism.to_le_bytes());
            out[offset + 16..offset + 32].copy_from_slice(&slot.salt);
            out[offset + 32..offset + 44].copy_from_slice(&slot.wrap_nonce);
            out[offset + 44..offset + 92].copy_from_slice(&slot.wrapped_dek);
            offset += V3_KEY_SLOT_LEN;
        }
        Ok(out)
    }

    pub fn parse(input: &[u8]) -> Result<Self, FormatError> {
        if input.len() < V3_HEADER_BASE_LEN {
            return Err(FormatError::Truncated);
        }
        if input[0..8] != MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        let version = u16::from_le_bytes([input[8], input[9]]);
        if version != CURRENT_FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let header_len = u16::from_le_bytes([input[10], input[11]]) as usize;
        let slot_count = u16::from_le_bytes([input[18], input[19]]) as usize;
        if !(1..=V3_MAX_KEY_SLOTS).contains(&slot_count)
            || header_len != V3_HEADER_BASE_LEN + V3_KEY_SLOT_LEN * slot_count
            || input.len() < header_len
        {
            return Err(FormatError::InvalidHeaderLength(header_len as u16));
        }
        if input[48..64].iter().any(|b| *b != 0) {
            return Err(FormatError::NonZeroReserved);
        }
        let flags = u32::from_le_bytes(input[12..16].try_into().expect("fixed slice"));
        if flags != 0 {
            return Err(FormatError::UnsupportedFlags(flags));
        }
        let suite = CipherSuiteId::try_from(u16::from_le_bytes([input[16], input[17]]))?;
        let chunk_size = u32::from_le_bytes(input[20..24].try_into().expect("fixed slice"));
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(FormatError::InvalidChunkSize);
        }
        let mut key_slots = Vec::with_capacity(slot_count);
        let mut seen_ids = std::collections::HashSet::new();
        let mut offset = V3_HEADER_BASE_LEN;
        for _ in 0..slot_count {
            let id = u16::from_le_bytes(input[offset..offset + 2].try_into().expect("slot id"));
            if !seen_ids.insert(id) {
                return Err(FormatError::DuplicateKeySlotId(id));
            }
            let kdf = KdfId::try_from(u16::from_le_bytes(
                input[offset + 2..offset + 4].try_into().expect("kdf id"),
            ))?;
            let profile = Argon2Profile {
                memory_kib: u32::from_le_bytes(
                    input[offset + 4..offset + 8].try_into().expect("memory"),
                ),
                iterations: u32::from_le_bytes(
                    input[offset + 8..offset + 12]
                        .try_into()
                        .expect("iterations"),
                ),
                parallelism: u32::from_le_bytes(
                    input[offset + 12..offset + 16]
                        .try_into()
                        .expect("parallelism"),
                ),
            };
            profile.validate()?;
            let slot = KeySlot {
                id,
                kdf,
                profile,
                salt: input[offset + 16..offset + 32]
                    .try_into()
                    .expect("salt length"),
                wrap_nonce: input[offset + 32..offset + 44]
                    .try_into()
                    .expect("nonce length"),
                wrapped_dek: input[offset + 44..offset + 92]
                    .try_into()
                    .expect("wrapped DEK length"),
            };
            key_slots.push(slot);
            offset += V3_KEY_SLOT_LEN;
        }
        Ok(Self {
            flags,
            cipher_suite: suite,
            chunk_size,
            container_id: input[24..40].try_into().expect("container id"),
            nonce_prefix: input[40..48].try_into().expect("nonce prefix"),
            key_slots,
        })
    }

    pub fn validate(&self) -> Result<(), FormatError> {
        if self.flags != 0 {
            return Err(FormatError::UnsupportedFlags(self.flags));
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(FormatError::InvalidChunkSize);
        }
        if !(1..=V3_MAX_KEY_SLOTS).contains(&self.key_slots.len()) {
            return Err(FormatError::InvalidKeySlotCount);
        }
        let mut seen = std::collections::HashSet::new();
        for slot in &self.key_slots {
            if !seen.insert(slot.id) {
                return Err(FormatError::DuplicateKeySlotId(slot.id));
            }
            slot.profile.validate()?;
            if slot.kdf != KdfId::Argon2id {
                return Err(FormatError::UnknownKdf(slot.kdf as u16));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedHeader {
    V2(Header),
    V3(HeaderV3),
}

impl ParsedHeader {
    pub fn version(&self) -> u16 {
        match self {
            Self::V2(_) => FORMAT_VERSION,
            Self::V3(_) => CURRENT_FORMAT_VERSION,
        }
    }
}

#[derive(Debug, Error)]
pub enum HeaderReadError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("container format error: {0}")]
    Format(#[from] FormatError),
}

/// Read and parse a complete v2 or v3 header without reading any payload bytes.
pub fn read_header<R: std::io::Read>(reader: &mut R) -> Result<ParsedHeader, HeaderReadError> {
    let mut prefix = [0u8; 12];
    reader.read_exact(&mut prefix)?;
    if prefix[0..8] != MAGIC {
        return Err(FormatError::InvalidMagic.into());
    }
    let version = u16::from_le_bytes([prefix[8], prefix[9]]);
    let header_len = u16::from_le_bytes([prefix[10], prefix[11]]) as usize;
    match version {
        FORMAT_VERSION => {
            if header_len != HEADER_LEN {
                return Err(FormatError::InvalidHeaderLength(header_len as u16).into());
            }
            let mut bytes = vec![0u8; HEADER_LEN];
            bytes[..12].copy_from_slice(&prefix);
            reader.read_exact(&mut bytes[12..])?;
            Ok(ParsedHeader::V2(Header::parse(&bytes)?))
        }
        CURRENT_FORMAT_VERSION => {
            if !(V3_HEADER_BASE_LEN + V3_KEY_SLOT_LEN..=V3_MAX_HEADER_LEN).contains(&header_len) {
                return Err(FormatError::InvalidHeaderLength(header_len as u16).into());
            }
            let mut bytes = vec![0u8; header_len];
            bytes[..12].copy_from_slice(&prefix);
            reader.read_exact(&mut bytes[12..])?;
            Ok(ParsedHeader::V3(HeaderV3::parse(&bytes)?))
        }
        other => Err(FormatError::UnsupportedVersion(other).into()),
    }
}

#[cfg(test)]
mod v3_tests {
    use super::*;

    fn slot(id: u16) -> KeySlot {
        KeySlot {
            id,
            kdf: KdfId::Argon2id,
            profile: Argon2Profile::STANDARD,
            salt: [id as u8; 16],
            wrap_nonce: [id as u8; 12],
            wrapped_dek: [0; 48],
        }
    }

    fn header() -> HeaderV3 {
        HeaderV3 {
            flags: 0,
            cipher_suite: CipherSuiteId::Aes256Gcm,
            chunk_size: DEFAULT_CHUNK_SIZE,
            container_id: [0x21; 16],
            nonce_prefix: [0x31; 8],
            key_slots: vec![slot(1)],
        }
    }

    #[test]
    fn v3_header_round_trip() {
        let h = header();
        let encoded = h.encode().unwrap();
        assert_eq!(HeaderV3::parse(&encoded).unwrap(), h);
    }

    #[test]
    fn supports_four_key_slots() {
        let mut h = header();
        h.key_slots = (1..=4).map(slot).collect();
        let bytes = h.encode().unwrap();
        assert_eq!(HeaderV3::parse(&bytes).unwrap().key_slots.len(), 4);
    }

    #[test]
    fn rejects_duplicate_key_slots() {
        let mut h = header();
        h.key_slots.push(slot(1));
        assert!(matches!(
            h.encode(),
            Err(FormatError::DuplicateKeySlotId(1))
        ));
    }

    #[test]
    fn content_aad_is_stable_when_password_slot_changes() {
        let mut h = header();
        let before = h.content_aad();
        h.key_slots[0].salt = [0x99; 16];
        h.key_slots[0].wrap_nonce = [0x88; 12];
        h.key_slots[0].wrapped_dek = [0x77; 48];
        assert_eq!(before, h.content_aad());
    }
}
