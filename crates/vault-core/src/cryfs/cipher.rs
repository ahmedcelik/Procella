use aes_gcm::{
    AesGcm,
    aead::{AeadInPlace, KeyInit, consts::U16},
    aes::{Aes128, Aes256},
};
use chacha20poly1305::XChaCha20Poly1305;
use rand::{RngCore, rngs::OsRng};

use crate::{SecretBytes, VaultError, VaultResult};

pub type CryFsAes256Gcm = AesGcm<Aes256, U16>;
pub type CryFsAes128Gcm = AesGcm<Aes128, U16>;

pub const MAX_KEY_SIZE: usize = 56;
pub const TAG_SIZE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryFsCipherKind {
    Aes256Gcm,
    Aes128Gcm,
    XChaCha20Poly1305,
}

impl CryFsCipherKind {
    pub fn from_name(name: &str) -> VaultResult<Self> {
        match name {
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "xchacha20-poly1305" => Ok(Self::XChaCha20Poly1305),
            other => Err(VaultError::Unsupported(format!("cipher '{other}'"))),
        }
    }

    pub const fn as_name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
        }
    }

    pub const fn key_size(self) -> usize {
        match self {
            Self::Aes256Gcm => 32,
            Self::Aes128Gcm => 16,
            Self::XChaCha20Poly1305 => 32,
        }
    }

    pub const fn nonce_size(self) -> usize {
        match self {
            Self::Aes256Gcm | Self::Aes128Gcm => 16,
            Self::XChaCha20Poly1305 => 24,
        }
    }

    pub const fn overhead(self) -> usize {
        self.nonce_size() + TAG_SIZE
    }
}

/// CryFS wire-compatible AEAD cipher (`nonce || ciphertext || tag`, empty AAD).
pub enum CryFsCipher {
    Aes256Gcm(SecretBytes<32>),
    Aes128Gcm(SecretBytes<16>),
    XChaCha20Poly1305(SecretBytes<32>),
}

impl CryFsCipher {
    pub fn new(kind: CryFsCipherKind, key: &[u8]) -> VaultResult<Self> {
        if key.len() != kind.key_size() {
            return Err(VaultError::Corrupted(format!(
                "invalid key length for {}: expected {}, got {}",
                kind.as_name(),
                kind.key_size(),
                key.len()
            )));
        }
        match kind {
            CryFsCipherKind::Aes256Gcm => {
                let mut k = [0u8; 32];
                k.copy_from_slice(key);
                Ok(Self::Aes256Gcm(SecretBytes::new(k)))
            }
            CryFsCipherKind::Aes128Gcm => {
                let mut k = [0u8; 16];
                k.copy_from_slice(key);
                Ok(Self::Aes128Gcm(SecretBytes::new(k)))
            }
            CryFsCipherKind::XChaCha20Poly1305 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(key);
                Ok(Self::XChaCha20Poly1305(SecretBytes::new(k)))
            }
        }
    }

    pub fn kind(&self) -> CryFsCipherKind {
        match self {
            Self::Aes256Gcm(_) => CryFsCipherKind::Aes256Gcm,
            Self::Aes128Gcm(_) => CryFsCipherKind::Aes128Gcm,
            Self::XChaCha20Poly1305(_) => CryFsCipherKind::XChaCha20Poly1305,
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> VaultResult<Vec<u8>> {
        match self {
            Self::Aes256Gcm(key) => {
                let cipher = CryFsAes256Gcm::new(key.as_bytes().into());
                let mut nonce = [0u8; 16];
                OsRng.fill_bytes(&mut nonce);
                let mut buf = plaintext.to_vec();
                let tag = cipher
                    .encrypt_in_place_detached((&nonce).into(), &[], &mut buf)
                    .map_err(|_| VaultError::Corrupted("AES-256-GCM encryption failed".into()))?;
                let mut out = Vec::with_capacity(16 + buf.len() + TAG_SIZE);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&buf);
                out.extend_from_slice(tag.as_slice());
                Ok(out)
            }
            Self::Aes128Gcm(key) => {
                let cipher = CryFsAes128Gcm::new(key.as_bytes().into());
                let mut nonce = [0u8; 16];
                OsRng.fill_bytes(&mut nonce);
                let mut buf = plaintext.to_vec();
                let tag = cipher
                    .encrypt_in_place_detached((&nonce).into(), &[], &mut buf)
                    .map_err(|_| VaultError::Corrupted("AES-128-GCM encryption failed".into()))?;
                let mut out = Vec::with_capacity(16 + buf.len() + TAG_SIZE);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&buf);
                out.extend_from_slice(tag.as_slice());
                Ok(out)
            }
            Self::XChaCha20Poly1305(key) => {
                let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
                let mut nonce = [0u8; 24];
                OsRng.fill_bytes(&mut nonce);
                let mut buf = plaintext.to_vec();
                let tag = cipher
                    .encrypt_in_place_detached((&nonce).into(), &[], &mut buf)
                    .map_err(|_| {
                        VaultError::Corrupted("XChaCha20-Poly1305 encryption failed".into())
                    })?;
                let mut out = Vec::with_capacity(24 + buf.len() + TAG_SIZE);
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&buf);
                out.extend_from_slice(tag.as_slice());
                Ok(out)
            }
        }
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> VaultResult<Vec<u8>> {
        let nonce_len = self.kind().nonce_size();
        if ciphertext.len() < nonce_len + TAG_SIZE {
            return Err(VaultError::Corrupted("ciphertext shorter than overhead".into()));
        }
        let nonce = &ciphertext[..nonce_len];
        let tag = &ciphertext[ciphertext.len() - TAG_SIZE..];
        let mut buf = ciphertext[nonce_len..ciphertext.len() - TAG_SIZE].to_vec();

        let res = match self {
            Self::Aes256Gcm(key) => {
                let cipher = CryFsAes256Gcm::new(key.as_bytes().into());
                cipher.decrypt_in_place_detached(nonce.into(), &[], &mut buf, tag.into())
            }
            Self::Aes128Gcm(key) => {
                let cipher = CryFsAes128Gcm::new(key.as_bytes().into());
                cipher.decrypt_in_place_detached(nonce.into(), &[], &mut buf, tag.into())
            }
            Self::XChaCha20Poly1305(key) => {
                let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
                cipher.decrypt_in_place_detached(nonce.into(), &[], &mut buf, tag.into())
            }
        };

        res.map_err(|_| VaultError::InvalidCredentials)?;
        Ok(buf)
    }
}
