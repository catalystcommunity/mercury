//! AES-256-GCM sealing of provider tokens at rest.
//!
//! Format: `version (1 byte = 1) || nonce (12 bytes) || ciphertext+tag`.
//! The key is 32 bytes, base64 in the environment
//! (`SECRET_MERCURY__TOKEN_KEY`). The deploy job makes it once per
//! instance and never rotates it in place.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;

const VERSION: u8 = 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("token key must be 32 bytes of base64")]
    BadKey,
    #[error("sealed data is malformed or the key is wrong")]
    Open,
}

pub struct Sealer {
    cipher: Aes256Gcm,
}

impl Sealer {
    pub fn from_base64(key_b64: &str) -> Result<Self, SealError> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(key_b64.trim())
            .map_err(|_| SealError::BadKey)?;
        if key.len() != 32 {
            return Err(SealError::BadKey);
        }
        Ok(Self {
            cipher: Aes256Gcm::new_from_slice(&key).map_err(|_| SealError::BadKey)?,
        })
    }

    /// Seal `plain`. `context` (for example `discord:<principal id>`) is
    /// bound as associated data, so a sealed value cannot move to another
    /// row.
    pub fn seal(&self, plain: &[u8], context: &str) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: context.as_bytes(),
                },
            )
            .expect("AES-GCM encryption does not fail for in-memory buffers");
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, sealed: &[u8], context: &str) -> Result<Vec<u8>, SealError> {
        if sealed.len() < 1 + 12 + 16 || sealed[0] != VERSION {
            return Err(SealError::Open);
        }
        self.cipher
            .decrypt(
                Nonce::from_slice(&sealed[1..13]),
                Payload {
                    msg: &sealed[13..],
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| SealError::Open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_context_binding() {
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let s = Sealer::from_base64(&key).unwrap();
        let sealed = s.seal(b"token", "discord:p1");
        assert_eq!(s.open(&sealed, "discord:p1").unwrap(), b"token");
        assert_eq!(s.open(&sealed, "discord:p2"), Err(SealError::Open));
        assert_eq!(
            Sealer::from_base64("c2hvcnQ=").err(),
            Some(SealError::BadKey)
        );
    }
}
