use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    VaultError, VaultResult,
    cryfs::{
        BlockId,
        cipher::{CryFsCipher, CryFsCipherKind, MAX_KEY_SIZE},
    },
};

const OUTER_HEADER: &[u8] = b"cryfs.config;1;scrypt\0";
const INNER_HEADER: &[u8] = b"cryfs.config.inner;0\0";
const OUTER_PADDED_SIZE: usize = 1024;
const INNER_PADDED_SIZE: usize = 900;
const OUTER_KEY_SIZE: usize = 32;
const COMBINED_KEY_SIZE: usize = OUTER_KEY_SIZE + MAX_KEY_SIZE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScryptParams {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt: Vec<u8>,
}

impl ScryptParams {
    pub fn default_production() -> Self {
        let mut salt = vec![0u8; 32];
        OsRng.fill_bytes(&mut salt);
        Self {
            log_n: 18, // N = 262144 (CryFS default-ish balanced)
            r: 8,
            p: 1,
            salt,
        }
    }

    pub fn fast_test() -> Self {
        let mut salt = vec![0u8; 32];
        OsRng.fill_bytes(&mut salt);
        Self {
            log_n: 10,
            r: 8,
            p: 1,
            salt,
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.salt.len());
        let n: u64 = 1u64 << self.log_n;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&self.r.to_le_bytes());
        out.extend_from_slice(&self.p.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out
    }

    pub fn deserialize(data: &[u8]) -> VaultResult<Self> {
        if data.len() < 16 {
            return Err(VaultError::Corrupted("scrypt params too short".into()));
        }
        let n = u64::from_le_bytes(data[0..8].try_into().unwrap());
        if n == 0 || !n.is_power_of_two() {
            return Err(VaultError::Corrupted(format!(
                "scrypt N={n} is not a power of 2"
            )));
        }
        let log_n = n.ilog2() as u8;
        let r = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let p = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let salt = data[16..].to_vec();
        Ok(Self { log_n, r, p, salt })
    }

    pub fn derive_combined_key(&self, password: &str) -> VaultResult<Zeroizing<Vec<u8>>> {
        let params = scrypt::Params::new(self.log_n, self.r, self.p)
            .map_err(|e| VaultError::Corrupted(format!("invalid scrypt params: {e}")))?;
        let mut out = Zeroizing::new(vec![0u8; COMBINED_KEY_SIZE]);
        scrypt::scrypt(password.as_bytes(), &self.salt, &params, &mut out)
            .map_err(|e| VaultError::Corrupted(format!("scrypt derivation failed: {e}")))?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryConfig {
    pub root_blob: BlockId,
    pub enc_key_hex: String,
    pub cipher: CryFsCipherKind,
    pub format_version: String,
    pub created_with_version: String,
    pub last_opened_with_version: String,
    pub blocksize_bytes: u64,
    pub filesystem_id: BlockId,
    pub exclusive_client_id: Option<u32>,
}

impl CryConfig {
    pub fn new(cipher: CryFsCipherKind, blocksize_bytes: u64) -> Self {
        let mut key = vec![0u8; cipher.key_size()];
        OsRng.fill_bytes(&mut key);
        Self {
            root_blob: BlockId::random(),
            enc_key_hex: hex::encode_upper(key),
            cipher,
            format_version: "0.10".to_string(),
            created_with_version: "0.11.4".to_string(),
            last_opened_with_version: "0.11.4".to_string(),
            blocksize_bytes,
            filesystem_id: BlockId::random(),
            exclusive_client_id: None,
        }
    }

    pub fn data_cipher(&self) -> VaultResult<CryFsCipher> {
        let raw_key = hex::decode(&self.enc_key_hex)
            .map_err(|e| VaultError::Corrupted(format!("invalid hex key in config: {e}")))?;
        CryFsCipher::new(self.cipher, &raw_key)
    }

    pub fn encrypt_to_bytes(&self, password: &str, kdf: &ScryptParams) -> VaultResult<Vec<u8>> {
        let combined = kdf.derive_combined_key(password)?;
        let outer_key = &combined[..OUTER_KEY_SIZE];
        let inner_key = &combined[OUTER_KEY_SIZE..OUTER_KEY_SIZE + self.cipher.key_size()];

        // 1. Serialize JSON -> pad to 900 -> encrypt with inner cipher
        let json_bytes = serde_json::to_vec(&self.to_wire())
            .map_err(|e| VaultError::Corrupted(format!("config json serialize error: {e}")))?;
        let inner_padded = add_padding(&json_bytes, INNER_PADDED_SIZE)?;
        let inner_cipher = CryFsCipher::new(self.cipher, inner_key)?;
        let inner_encrypted = inner_cipher.encrypt(&inner_padded)?;

        // 2. Pack InnerConfig -> pad to 1024 -> encrypt with AES-256-GCM outer cipher
        let mut inner_blob = Vec::with_capacity(
            INNER_HEADER.len() + self.cipher.as_name().len() + 1 + inner_encrypted.len(),
        );
        inner_blob.extend_from_slice(INNER_HEADER);
        inner_blob.extend_from_slice(self.cipher.as_name().as_bytes());
        inner_blob.push(0);
        inner_blob.extend_from_slice(&inner_encrypted);

        let outer_padded = add_padding(&inner_blob, OUTER_PADDED_SIZE)?;
        let outer_cipher = CryFsCipher::new(CryFsCipherKind::Aes256Gcm, outer_key)?;
        let outer_encrypted = outer_cipher.encrypt(&outer_padded)?;

        // 3. Pack OuterConfig
        let kdf_bytes = kdf.serialize();
        let mut out =
            Vec::with_capacity(OUTER_HEADER.len() + 8 + kdf_bytes.len() + outer_encrypted.len());
        out.extend_from_slice(OUTER_HEADER);
        out.extend_from_slice(&(kdf_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&kdf_bytes);
        out.extend_from_slice(&outer_encrypted);
        Ok(out)
    }

    pub fn decrypt_from_bytes(data: &[u8], password: &str) -> VaultResult<(Self, ScryptParams)> {
        if !data.starts_with(OUTER_HEADER) {
            return Err(VaultError::Corrupted("invalid cryfs.config outer header".into()));
        }
        let rest = &data[OUTER_HEADER.len()..];
        if rest.len() < 8 {
            return Err(VaultError::Corrupted("truncated cryfs.config kdf length".into()));
        }
        let kdf_len = u64::from_le_bytes(rest[..8].try_into().unwrap()) as usize;
        if rest.len() < 8 + kdf_len {
            return Err(VaultError::Corrupted("truncated cryfs.config kdf params".into()));
        }
        let kdf = ScryptParams::deserialize(&rest[8..8 + kdf_len])?;
        let outer_encrypted = &rest[8 + kdf_len..];

        let combined = kdf.derive_combined_key(password)?;
        let outer_key = &combined[..OUTER_KEY_SIZE];

        let outer_cipher = CryFsCipher::new(CryFsCipherKind::Aes256Gcm, outer_key)?;
        let outer_padded = outer_cipher.decrypt(outer_encrypted)?;
        let inner_blob = remove_padding(&outer_padded)?;

        if !inner_blob.starts_with(INNER_HEADER) {
            return Err(VaultError::Corrupted("invalid cryfs.config inner header".into()));
        }
        let after_header = &inner_blob[INNER_HEADER.len()..];
        let nul_pos = after_header
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| VaultError::Corrupted("missing NUL after inner cipher name".into()))?;
        let cipher_name = core::str::from_utf8(&after_header[..nul_pos])
            .map_err(|_| VaultError::Corrupted("invalid UTF-8 cipher name".into()))?;
        let cipher_kind = CryFsCipherKind::from_name(cipher_name)?;
        let inner_encrypted = &after_header[nul_pos + 1..];

        let inner_key = &combined[OUTER_KEY_SIZE..OUTER_KEY_SIZE + cipher_kind.key_size()];
        let inner_cipher = CryFsCipher::new(cipher_kind, inner_key)?;
        let inner_padded = inner_cipher.decrypt(inner_encrypted)?;
        let json_bytes = remove_padding(&inner_padded)?;

        let wire: WireCryConfig = serde_json::from_slice(json_bytes)
            .map_err(|e| VaultError::Corrupted(format!("invalid CryConfig JSON: {e}")))?;
        let cfg = Self::from_wire(wire)?;
        if cfg.cipher != cipher_kind {
            return Err(VaultError::Corrupted(
                "cipher mismatch between inner header and JSON".into(),
            ));
        }
        Ok((cfg, kdf))
    }

    fn to_wire(&self) -> WireCryConfig {
        WireCryConfig {
            cryfs: WireCryConfigInner {
                root_blob: self.root_blob.to_hex_upper(),
                enc_key: self.enc_key_hex.clone(),
                cipher: self.cipher.as_name().to_string(),
                format_version: Some(self.format_version.clone()),
                created_with_version: Some(self.created_with_version.clone()),
                last_opened_with_version: Some(self.last_opened_with_version.clone()),
                blocksize_bytes: Some(self.blocksize_bytes.to_string()),
                filesystem_id: self.filesystem_id.to_hex_upper(),
                exclusive_client_id: self.exclusive_client_id.map(|v| v.to_string()),
                migrations: Some(WireMigrations {
                    has_version_numbers: Some("true".to_string()),
                    has_parent_pointers: Some("true".to_string()),
                }),
            },
        }
    }

    fn from_wire(w: WireCryConfig) -> VaultResult<Self> {
        let c = w.cryfs;
        let blocksize_bytes = c
            .blocksize_bytes
            .ok_or_else(|| VaultError::Corrupted("missing blocksizeBytes".into()))?
            .parse::<u64>()
            .map_err(|_| VaultError::Corrupted("invalid blocksizeBytes".into()))?;
        let exclusive_client_id = match c.exclusive_client_id {
            Some(s) => Some(
                s.parse::<u32>()
                    .map_err(|_| VaultError::Corrupted("invalid exclusiveClientId".into()))?,
            ),
            None => None,
        };
        Ok(Self {
            root_blob: BlockId::from_hex(&c.root_blob)?,
            enc_key_hex: c.enc_key,
            cipher: CryFsCipherKind::from_name(&c.cipher)?,
            format_version: c.format_version.unwrap_or_else(|| "0.10".into()),
            created_with_version: c.created_with_version.unwrap_or_default(),
            last_opened_with_version: c.last_opened_with_version.unwrap_or_default(),
            blocksize_bytes,
            filesystem_id: BlockId::from_hex(&c.filesystem_id)?,
            exclusive_client_id,
        })
    }
}

fn add_padding(data: &[u8], target_size: usize) -> VaultResult<Vec<u8>> {
    let header_len = 4;
    if data.len() + header_len > target_size {
        return Err(VaultError::Corrupted(format!(
            "config data {} bytes exceeds target {}",
            data.len(),
            target_size
        )));
    }
    let mut out = vec![0u8; target_size];
    out[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    out[4..4 + data.len()].copy_from_slice(data);
    OsRng.fill_bytes(&mut out[4 + data.len()..]);
    Ok(out)
}

fn remove_padding(data: &[u8]) -> VaultResult<&[u8]> {
    if data.len() < 4 {
        return Err(VaultError::Corrupted("padded buffer too short".into()));
    }
    let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    if data.len() < 4 + len {
        return Err(VaultError::Corrupted("padded length out of bounds".into()));
    }
    Ok(&data[4..4 + len])
}

#[derive(Serialize, Deserialize)]
struct WireCryConfig {
    cryfs: WireCryConfigInner,
}

#[derive(Serialize, Deserialize)]
struct WireCryConfigInner {
    #[serde(rename = "rootblob")]
    root_blob: String,
    #[serde(rename = "key")]
    enc_key: String,
    #[serde(rename = "cipher")]
    cipher: String,
    #[serde(rename = "version")]
    format_version: Option<String>,
    #[serde(rename = "createdWithVersion")]
    created_with_version: Option<String>,
    #[serde(rename = "lastOpenedWithVersion")]
    last_opened_with_version: Option<String>,
    #[serde(rename = "blocksizeBytes")]
    blocksize_bytes: Option<String>,
    #[serde(rename = "filesystemId")]
    filesystem_id: String,
    #[serde(rename = "exclusiveClientId", skip_serializing_if = "Option::is_none")]
    exclusive_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    migrations: Option<WireMigrations>,
}

#[derive(Serialize, Deserialize)]
struct WireMigrations {
    #[serde(rename = "hasVersionNumbers")]
    has_version_numbers: Option<String>,
    #[serde(rename = "hasParentPointers")]
    has_parent_pointers: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypts_real_cpp_cryfs_0_11_config_vector() {
        // Real C++ CryFS 0.11.x config file (password = "mypassword") from upstream cryfs test suite
        const CONFIG_HEX: &str = "63727966732e636f6e6669673b313b73637279707400300000000000000000001000000000000400000008000000631df2901386bb17475b3dbc776a3646aa9cb4bbf95faa7496d53f3ca6fa1e5e20841c0c51a6c6fdc524f0fc3c405dc83b44cbad86fa8985f8de2f6e720152af8340292df37ed4a2487fa79bc8a73b923acabfa7e6dbd3809c762cd89a2341f36663c11b60615cbdb07aefb9da8b32d269f776b73f82cdec0ead40eee3bb7fd17db390b7a4e69ae0439fffd2ebc5d64fb769ae3ca9bf42c74e90066ca83c761ea6cb3726ce09a5888e22d0244f8f88db42f9f4bc34e2e825a83edb1afe307dd629d50c92fd47add93394fbed1b3547bb9b6afd7aa21c7dea45c8365015e0462174a4fb47bdcecaf49d7ea479fe433c63cb6183561833fce69faf46177c394ad5349e7f16d2ca8883d086429c9be0ad0171742a8e84b4db4ed34d630f641a44edbec67c3649d538e737eb56300608bb5ae2ba8f30cb383788fef95b7f8aed26c8e05522e4383a9e63ab1cc15ecf26e97d63370e16421077fcaa59d52a9fc694850884169ba799057dd1f1fb165f7faba52350146da4f56022fc8220bc3bcd9518f7e136f62314983817e5eea3182cf37e2d718ca79d097281cd241fe75a3e31a0580baf74500adb58ccb6e1c47f33d7597e76c3feb4a97d478f3217a76db2d25e89998031185ce94d27bc366b55279b07bf9d538fb31a4f87a0dfb22a834b686f7a2122eb6ca3f61bb5bbb53f0b8cdab7ac2adb782db32c5cd119c8025de4f9aaf02f4aa3814970c5a590abde487e37422740b76299591b09f1ec872173ac1a6f367bcbdd929b6f2557ecfc86656ba79b670c95c52c2fe52a51df342d0b20894c0bfb9e11e440aafdf9cf6a45cacf3f927cde4392a8356e27c30f14c865c6cf7d975b76645385fc6f02b81c285ffbed7a81a873dea8bb6fc84b37d1252b12a8df278f894a314b5d6d4c75c7bff860c3c087794cb782aa233ef6d1d22301de984f33bbb3c02ced1a6a38ac207b24e3a279fcfdf1bea7fab683003926e53f1efb03eb721bc26ff209607ea473a162d6cca3681e6b95f4c823d6359d778608caf117f6cd57c45a2c2c62023b231d1dd3ecde6feafa1d00c2007cadbaaef248d6d7ada2222b304cfeffbb86e7e908886a71a05c9d15bc00a6006c86d96e61ee45824350e5ffd1b15b4505eb65a76f163aed2fcca997b5d186719b860faaa8818bd0abc7a493b0953b1d222576ee3c6d9339896fc74db19e20b52deabcf1429894f9e369e51745c764cb3ef59f42f486b787926b0fce413c1dcffea4283772417b0cf3c67a1ec2252f20e9396e993256fddb6ded721399ee8d16d533ef99cc3f774f9e0583cac179e2d83d0156e65168c8667dc3b03fdc4b9e65e3af2dd522137c1af94911f9727e38760f373ea1e334184c62b6cdf1ea5e8ad16ee98b0f36c2662e0427f6ecc9995b12fef283d4b27ac85061170d2c42a9112056b8e4db4259fb26a3f872b4cf5b5add0275826c35e104c397cd7d87122b94871bcfe36b2835a219a5fbd4af4b0543f986cdd1db9d9627f8c337082d9e84ed58486f92426e8d9811bc";
        let raw = hex::decode(CONFIG_HEX).unwrap();
        let (cfg, _kdf) = CryConfig::decrypt_from_bytes(&raw, "mypassword").unwrap();

        assert_eq!(cfg.root_blob.to_hex_upper(), "B7847BAA5663DE6A3155A8017B5A8AC2");
        assert_eq!(
            cfg.enc_key_hex,
            "F8294D3955FF8CC06B787D71DE64168DFC4C994046FBABB936B2CFE1629F6772"
        );
        assert_eq!(cfg.cipher, CryFsCipherKind::XChaCha20Poly1305);
        assert_eq!(cfg.format_version, "0.10");
        assert_eq!(cfg.created_with_version, "0.11.2");
        assert_eq!(cfg.last_opened_with_version, "0.11.3");
        assert_eq!(cfg.blocksize_bytes, 16 * 1024);
        assert_eq!(
            cfg.filesystem_id.to_hex_upper(),
            "ABDCB364DB327ED401F22E99EB37E78F"
        );
    }

    #[test]
    fn roundtrip_encrypt_decrypt_aes_and_xchacha() {
        for cipher in [CryFsCipherKind::Aes256Gcm, CryFsCipherKind::XChaCha20Poly1305] {
            let cfg = CryConfig::new(cipher, 32 * 1024);
            let kdf = ScryptParams::fast_test();
            let blob = cfg.encrypt_to_bytes("s3cr3t!", &kdf).unwrap();
            let (dec, dec_kdf) = CryConfig::decrypt_from_bytes(&blob, "s3cr3t!").unwrap();
            assert_eq!(cfg, dec);
            assert_eq!(kdf, dec_kdf);
            assert!(CryConfig::decrypt_from_bytes(&blob, "wrong").is_err());
        }
    }
}
