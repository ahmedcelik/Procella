use rand::{RngCore, rngs::OsRng};

use crate::{VaultError, VaultResult};

pub const BLOCK_ID_LEN: usize = 16;

/// 128-bit CryFS block/blob identifier (serialized as 32 uppercase hex chars).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BlockId([u8; BLOCK_ID_LEN]);

impl BlockId {
    pub const ZERO: Self = Self([0u8; BLOCK_ID_LEN]);

    pub fn random() -> Self {
        let mut bytes = [0u8; BLOCK_ID_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; BLOCK_ID_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> VaultResult<Self> {
        let bytes: [u8; BLOCK_ID_LEN] = slice
            .try_into()
            .map_err(|_| VaultError::Corrupted(format!("invalid block id length {}", slice.len())))?;
        Ok(Self(bytes))
    }

    pub fn from_hex(s: &str) -> VaultResult<Self> {
        let raw = hex::decode(s)
            .map_err(|e| VaultError::Corrupted(format!("invalid hex block id '{s}': {e}")))?;
        Self::from_slice(&raw)
    }

    pub fn as_bytes(&self) -> &[u8; BLOCK_ID_LEN] {
        &self.0
    }

    pub fn to_hex_upper(&self) -> String {
        hex::encode_upper(self.0)
    }
}

impl core::fmt::Debug for BlockId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BlockId({})", self.to_hex_upper())
    }
}

impl core::fmt::Display for BlockId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_hex_upper())
    }
}
