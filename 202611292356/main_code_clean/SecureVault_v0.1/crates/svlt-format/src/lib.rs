use thiserror::Error;

pub const MAGIC: [u8; 8] = *b"SVLT\r\n\x1a\n";
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuiteId {
    AeadBase1 = 1,
    Cascade4Experimental1 = 0x1001,
}

impl TryFrom<u16> for CipherSuiteId {
    type Error = FormatError;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::AeadBase1),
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
    pub container_id: [u8; 16],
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
        out[24..40].copy_from_slice(&self.container_id);
        out
    }

    pub fn parse(input: &[u8]) -> Result<Self, FormatError> {
        if input.len() < HEADER_LEN { return Err(FormatError::Truncated); }
        if input[0..8] != MAGIC { return Err(FormatError::InvalidMagic); }

        let version = u16::from_le_bytes([input[8], input[9]]);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let header_len = u16::from_le_bytes([input[10], input[11]]);
        if header_len as usize != HEADER_LEN {
            return Err(FormatError::InvalidHeaderLength(header_len));
        }
        if input[20..24].iter().chain(input[40..64].iter()).any(|b| *b != 0) {
            return Err(FormatError::NonZeroReserved);
        }

        let flags = u32::from_le_bytes(input[12..16].try_into().expect("fixed slice"));
        let suite = u16::from_le_bytes([input[16], input[17]]);
        let kdf = u16::from_le_bytes([input[18], input[19]]);
        let mut container_id = [0u8; 16];
        container_id.copy_from_slice(&input[24..40]);

        Ok(Self {
            flags,
            cipher_suite: CipherSuiteId::try_from(suite)?,
            kdf: KdfId::try_from(kdf)?,
            container_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let header = Header {
            flags: 0,
            cipher_suite: CipherSuiteId::AeadBase1,
            kdf: KdfId::Argon2id,
            container_id: [0x42; 16],
        };
        let encoded = header.encode();
        assert_eq!(Header::parse(&encoded).unwrap(), header);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = [0u8; HEADER_LEN];
        assert_eq!(Header::parse(&bytes), Err(FormatError::InvalidMagic));
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(Header::parse(&[0u8; 10]), Err(FormatError::Truncated));
    }
}
