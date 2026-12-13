use std::{
    fs,
    io::Write,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Mutex,
};

use lru::LruCache;
use rand::{RngCore, rngs::OsRng};
use vault_core::{
    VaultError, VaultResult,
    cryfs::{BLOCK_ID_LEN, BlockId, CryFsCipher},
    pqc::{CASCADE_OVERHEAD, CascadeAead},
};
use zeroize::Zeroizing;

/// Block cipher backend: standard CryFS AEAD or Post-Quantum 512-bit Cascade AEAD.
pub enum BlockCipher {
    CryFs(CryFsCipher),
    PqCascade(CascadeAead),
}

impl BlockCipher {
    fn overhead(&self) -> usize {
        match self {
            Self::CryFs(c) => c.kind().overhead(),
            Self::PqCascade(_) => CASCADE_OVERHEAD,
        }
    }

    fn encrypt(&self, plaintext: &[u8], block_id: &BlockId) -> VaultResult<Vec<u8>> {
        match self {
            Self::CryFs(c) => c.encrypt(plaintext),
            Self::PqCascade(c) => c.encrypt(plaintext, block_id.as_bytes()),
        }
    }

    fn decrypt(&self, ciphertext: &[u8], block_id: &BlockId) -> VaultResult<Vec<u8>> {
        match self {
            Self::CryFs(c) => c.decrypt(ciphertext),
            Self::PqCascade(c) => c.decrypt(ciphertext, block_id.as_bytes()),
        }
    }
}

/// CryFS on-disk block file header (`"cryfs;block;0\0"`, 14 bytes).
const ONDISK_HEADER: &[u8] = b"cryfs;block;0\0";
/// CryFS encrypted block format version (`1u16` little-endian, 2 bytes).
const ENCRYPTED_VERSION: [u8; 2] = 1u16.to_le_bytes();
/// CryFS integrity block format version (`1u16` little-endian, 2 bytes).
const INTEGRITY_VERSION: u16 = 1;
/// Integrity header layout: version(2) + block_id(16) + client_id(4) + block_version(8) = 30 bytes.
const INTEGRITY_HEADER_LEN: usize = 2 + BLOCK_ID_LEN + 4 + 8;

type BlockCacheEntry = (u64, Zeroizing<Vec<u8>>);

/// CryFS-compatible encrypted on-disk block store with atomic writes and a zeroized LRU cache.
pub struct CryFsBlockStore {
    base_dir: PathBuf,
    cipher: BlockCipher,
    physical_block_size: usize,
    client_id: u32,
    cache: Mutex<LruCache<BlockId, BlockCacheEntry>>,
}

impl CryFsBlockStore {
    pub fn new(
        base_dir: PathBuf,
        cipher: CryFsCipher,
        physical_block_size: usize,
        cache_capacity: usize,
    ) -> VaultResult<Self> {
        Self::new_with_cipher(
            base_dir,
            BlockCipher::CryFs(cipher),
            physical_block_size,
            cache_capacity,
        )
    }

    pub fn new_with_cipher(
        base_dir: PathBuf,
        cipher: BlockCipher,
        physical_block_size: usize,
        cache_capacity: usize,
    ) -> VaultResult<Self> {
        let cap = NonZeroUsize::new(cache_capacity.max(1)).unwrap();
        let overhead = Self::total_overhead(cipher.overhead());
        if physical_block_size <= overhead + 16 {
            return Err(VaultError::Corrupted(format!(
                "block size {physical_block_size} too small for block overhead {overhead}"
            )));
        }
        let mut cid = [0u8; 4];
        OsRng.fill_bytes(&mut cid);
        let client_id = u32::from_le_bytes(cid).max(1);
        Ok(Self {
            base_dir,
            cipher,
            physical_block_size,
            client_id,
            cache: Mutex::new(LruCache::new(cap)),
        })
    }

    const fn total_overhead(cipher_overhead: usize) -> usize {
        ONDISK_HEADER.len() + ENCRYPTED_VERSION.len() + cipher_overhead + INTEGRITY_HEADER_LEN
    }

    /// Usable plaintext bytes per block after on-disk, encryption, and integrity headers.
    pub fn usable_block_size(&self) -> usize {
        self.physical_block_size - Self::total_overhead(self.cipher.overhead())
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn block_path(&self, id: &BlockId) -> PathBuf {
        let hex = id.to_hex_upper();
        self.base_dir.join(&hex[..3]).join(&hex[3..])
    }

    pub fn exists(&self, id: &BlockId) -> bool {
        if self.cache.lock().unwrap().contains(id) {
            return true;
        }
        self.block_path(id).is_file()
    }

    pub fn load(&self, id: &BlockId) -> VaultResult<Option<Vec<u8>>> {
        if let Some((_, cached)) = self.cache.lock().unwrap().get(id) {
            return Ok(Some(cached.as_slice().to_vec()));
        }

        let path = self.block_path(id);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(VaultError::Io(e)),
        };

        if !raw.starts_with(ONDISK_HEADER) {
            return Err(VaultError::Corrupted(format!(
                "invalid on-disk block header at {}",
                path.display()
            )));
        }
        let after_ondisk = &raw[ONDISK_HEADER.len()..];
        if !after_ondisk.starts_with(&ENCRYPTED_VERSION) {
            return Err(VaultError::Corrupted(format!(
                "invalid encrypted block version at {}",
                path.display()
            )));
        }
        let ciphertext = &after_ondisk[ENCRYPTED_VERSION.len()..];
        let decrypted = self.cipher.decrypt(ciphertext, id)?;

        if decrypted.len() < INTEGRITY_HEADER_LEN {
            return Err(VaultError::Corrupted("decrypted block shorter than integrity header".into()));
        }
        let ver = u16::from_le_bytes(decrypted[0..2].try_into().unwrap());
        if ver != INTEGRITY_VERSION {
            return Err(VaultError::Unsupported(format!(
                "integrity block version {ver}"
            )));
        }
        let stored_id = BlockId::from_slice(&decrypted[2..18])?;
        if &stored_id != id {
            return Err(VaultError::Corrupted(format!(
                "block ID mismatch: expected {id}, header has {stored_id}"
            )));
        }
        let block_version = u64::from_le_bytes(decrypted[22..30].try_into().unwrap());
        let payload = decrypted[INTEGRITY_HEADER_LEN..].to_vec();

        self.cache
            .lock()
            .unwrap()
            .put(*id, (block_version, Zeroizing::new(payload.clone())));

        Ok(Some(payload))
    }

    pub fn store(&self, id: &BlockId, payload: &[u8]) -> VaultResult<()> {
        if payload.len() > self.usable_block_size() {
            return Err(VaultError::Corrupted(format!(
                "block payload {} exceeds usable block size {}",
                payload.len(),
                self.usable_block_size()
            )));
        }

        let next_version = {
            let mut cache = self.cache.lock().unwrap();
            cache.get(id).map(|(v, _)| v + 1).unwrap_or(1)
        };

        let mut plain = Zeroizing::new(Vec::with_capacity(INTEGRITY_HEADER_LEN + payload.len()));
        plain.extend_from_slice(&INTEGRITY_VERSION.to_le_bytes());
        plain.extend_from_slice(id.as_bytes());
        plain.extend_from_slice(&self.client_id.to_le_bytes());
        plain.extend_from_slice(&next_version.to_le_bytes());
        plain.extend_from_slice(payload);

        let ciphertext = self.cipher.encrypt(&plain, id)?;

        let mut ondisk =
            Vec::with_capacity(ONDISK_HEADER.len() + ENCRYPTED_VERSION.len() + ciphertext.len());
        ondisk.extend_from_slice(ONDISK_HEADER);
        ondisk.extend_from_slice(&ENCRYPTED_VERSION);
        ondisk.extend_from_slice(&ciphertext);

        let path = self.block_path(id);
        if let Some(parent) = path.parent() {
            // Fast path: directory usually already exists
            if let Err(e) = fs::write(&path, &ondisk) {
                if e.kind() == std::io::ErrorKind::NotFound {
                    fs::create_dir_all(parent)?;
                    fs::write(&path, &ondisk)?;
                } else {
                    return Err(VaultError::Io(e));
                }
            }
        } else {
            fs::write(&path, &ondisk)?;
        }

        self.cache
            .lock()
            .unwrap()
            .put(*id, (next_version, Zeroizing::new(payload.to_vec())));
        Ok(())
    }

    pub fn remove(&self, id: &BlockId) -> VaultResult<()> {
        self.cache.lock().unwrap().pop(id);
        let path = self.block_path(id);
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(VaultError::Io(e)),
        }
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }
}

pub fn write_atomic_fsync(path: &Path, data: &[u8]) -> VaultResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("blk"),
        u64::from_le_bytes(suffix)
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}
