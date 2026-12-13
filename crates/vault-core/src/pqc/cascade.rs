use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{AeadInPlace, KeyInit},
};
use chacha20poly1305::XChaCha20Poly1305;
use rand::{RngCore, rngs::OsRng};

use crate::{SecretBytes, VaultError, VaultResult};

const INNER_NONCE_LEN: usize = 12; // AES-256-GCM-SIV
const OUTER_NONCE_LEN: usize = 24; // XChaCha20-Poly1305
const TAG_LEN: usize = 16;

/// Total overhead: outer_nonce(24) + inner_nonce(12) + inner_tag(16) + outer_tag(16) = 68 bytes.
pub const CASCADE_OVERHEAD: usize = OUTER_NONCE_LEN + INNER_NONCE_LEN + TAG_LEN + TAG_LEN;

/// Post-Quantum Cascade AEAD:
/// Inner layer: `AES-256-GCM-SIV` (nonce-misuse resistant, hardware AES-NI)
/// Outer layer: `XChaCha20-Poly1305` (192-bit nonce, independent ARX primitive)
/// Uses two independent 256-bit keys (512-bit combined symmetric key -> 256-bit Grover PQ margin).
#[derive(Clone)]
pub struct CascadeAead {
    key_aes: SecretBytes<32>,
    key_chacha: SecretBytes<32>,
}

impl CascadeAead {
    pub fn from_key_material(key64: &[u8; 64]) -> Self {
        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1.copy_from_slice(&key64[..32]);
        k2.copy_from_slice(&key64[32..64]);
        Self {
            key_aes: SecretBytes::new(k1),
            key_chacha: SecretBytes::new(k2),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> VaultResult<Vec<u8>> {
        let mut inner_nonce = [0u8; INNER_NONCE_LEN];
        let mut outer_nonce = [0u8; OUTER_NONCE_LEN];
        OsRng.fill_bytes(&mut inner_nonce);
        OsRng.fill_bytes(&mut outer_nonce);

        // Layer 1: AES-256-GCM-SIV
        let aes = Aes256GcmSiv::new(self.key_aes.as_bytes().into());
        let mut inner_ct = plaintext.to_vec();
        let inner_tag = aes
            .encrypt_in_place_detached((&inner_nonce).into(), aad, &mut inner_ct)
            .map_err(|_| VaultError::Corrupted("AES-256-GCM-SIV encrypt failed".into()))?;

        // Pack inner: inner_nonce(12) || inner_ct || inner_tag(16)
        let mut outer_buf = Vec::with_capacity(INNER_NONCE_LEN + inner_ct.len() + TAG_LEN);
        outer_buf.extend_from_slice(&inner_nonce);
        outer_buf.extend_from_slice(&inner_ct);
        outer_buf.extend_from_slice(inner_tag.as_slice());

        // Layer 2: XChaCha20-Poly1305
        let chacha = XChaCha20Poly1305::new(self.key_chacha.as_bytes().into());
        let outer_tag = chacha
            .encrypt_in_place_detached((&outer_nonce).into(), aad, &mut outer_buf)
            .map_err(|_| VaultError::Corrupted("XChaCha20-Poly1305 encrypt failed".into()))?;

        let mut out = Vec::with_capacity(OUTER_NONCE_LEN + outer_buf.len() + TAG_LEN);
        out.extend_from_slice(&outer_nonce);
        out.extend_from_slice(&outer_buf);
        out.extend_from_slice(outer_tag.as_slice());
        Ok(out)
    }

    pub fn decrypt(&self, ciphertext: &[u8], aad: &[u8]) -> VaultResult<Vec<u8>> {
        if ciphertext.len() < CASCADE_OVERHEAD {
            return Err(VaultError::InvalidCredentials);
        }
        let outer_nonce = &ciphertext[..OUTER_NONCE_LEN];
        let outer_tag = &ciphertext[ciphertext.len() - TAG_LEN..];
        let mut outer_buf = ciphertext[OUTER_NONCE_LEN..ciphertext.len() - TAG_LEN].to_vec();

        // Layer 2: XChaCha20-Poly1305
        let chacha = XChaCha20Poly1305::new(self.key_chacha.as_bytes().into());
        chacha
            .decrypt_in_place_detached(outer_nonce.into(), aad, &mut outer_buf, outer_tag.into())
            .map_err(|_| VaultError::InvalidCredentials)?;

        if outer_buf.len() < INNER_NONCE_LEN + TAG_LEN {
            return Err(VaultError::InvalidCredentials);
        }
        let inner_nonce = &outer_buf[..INNER_NONCE_LEN];
        let inner_tag = &outer_buf[outer_buf.len() - TAG_LEN..];
        let mut plain = outer_buf[INNER_NONCE_LEN..outer_buf.len() - TAG_LEN].to_vec();

        // Layer 1: AES-256-GCM-SIV
        let aes = Aes256GcmSiv::new(self.key_aes.as_bytes().into());
        aes.decrypt_in_place_detached(inner_nonce.into(), aad, &mut plain, inner_tag.into())
            .map_err(|_| VaultError::InvalidCredentials)?;

        Ok(plain)
    }
}
