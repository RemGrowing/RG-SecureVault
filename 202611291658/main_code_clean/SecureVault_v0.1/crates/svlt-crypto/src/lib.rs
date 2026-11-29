use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    AeadBase1,
    Cascade4Experimental1,
}

impl CipherSuite {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::AeadBase1 => "SVLT-AEAD-BASE-1 (not yet implemented)",
            Self::Cascade4Experimental1 => "SVLT-CASCADE4-EXP-1 (experimental; disabled)",
        }
    }
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("cryptographic operation is not implemented in v0.1")]
    NotImplemented,
    #[error("experimental cipher cascade is disabled pending independent review")]
    ExperimentalSuiteDisabled,
}

/// Deliberately fail-closed placeholder. No encryption/decryption is performed in v0.1.
pub fn encrypt_not_ready(_suite: CipherSuite, _plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Err(match _suite {
        CipherSuite::AeadBase1 => CryptoError::NotImplemented,
        CipherSuite::Cascade4Experimental1 => CryptoError::ExperimentalSuiteDisabled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cascade_is_fail_closed() {
        assert!(matches!(
            encrypt_not_ready(CipherSuite::Cascade4Experimental1, b"test"),
            Err(CryptoError::ExperimentalSuiteDisabled)
        ));
    }
}
