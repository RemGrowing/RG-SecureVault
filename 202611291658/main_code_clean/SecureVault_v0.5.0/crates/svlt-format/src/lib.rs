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
