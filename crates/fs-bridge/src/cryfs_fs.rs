use std::{
    fs,
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use vault_core::{
    VaultError, VaultResult,
    cryfs::{BLOCK_ID_LEN, BlockId, CryConfig, CryFsCipherKind, ScryptParams},
    pqc::{Argon2Config, CascadeAead, PqKeystoreTable, PqVaultHeader, SoftwareOnlyBinding},
};

use crate::{
    DirEntry, NodeAttr, NodeKind, VirtualFs,
    blobstore::CryFsBlobStore,
    blockstore::{BlockCipher, CryFsBlockStore, write_atomic_fsync},
};

const FSBLOB_FORMAT_VERSION: u16 = 1;
const FSBLOB_HEADER_LEN: usize = 2 + 1 + BLOCK_ID_LEN; // 19 bytes

const TYPE_DIR: u8 = 0x00;
const TYPE_FILE: u8 = 0x01;
const TYPE_SYMLINK: u8 = 0x02;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

#[derive(Debug, Clone)]
struct CryDirEntry {
    kind: NodeKind,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: SystemTime,
    mtime: SystemTime,
    ctime: SystemTime,
    name: String,
    blob_id: BlockId,
}

/// CryFS 1.0/2.0 wire-compatible virtual filesystem implementing `VirtualFs`.
pub struct CryFsVirtualFs {
    root_blob: BlockId,
    blobs: CryFsBlobStore,
    blocks: Arc<CryFsBlockStore>,
    fs_lock: RwLock<()>,
}

impl CryFsVirtualFs {
    /// Creates a brand-new CryFS vault in `base_dir` (`cryfs.config` + encrypted root dir blob).
    pub fn create(
        base_dir: &Path,
        password: &str,
        cipher: CryFsCipherKind,
        blocksize_bytes: u64,
        kdf: &ScryptParams,
    ) -> VaultResult<Self> {
        fs::create_dir_all(base_dir)?;
        let config_path = base_dir.join("cryfs.config");
        if config_path.exists() {
            return Err(VaultError::AlreadyExists(config_path.display().to_string()));
        }

        let cfg = CryConfig::new(cipher, blocksize_bytes);
        let encrypted_cfg = cfg.encrypt_to_bytes(password, kdf)?;
        write_atomic_fsync(&config_path, &encrypted_cfg)?;

        let cache_blocks = ((64 * 1024 * 1024) / cfg.blocksize_bytes.max(1)).clamp(8, 256) as usize;
        let blocks = Arc::new(CryFsBlockStore::new(
            base_dir.to_path_buf(),
            cfg.data_cipher()?,
            cfg.blocksize_bytes as usize,
            cache_blocks,
        )?);
        let blobs = CryFsBlobStore::new(Arc::clone(&blocks));

        // Create root directory blob (parent = root_blob)
        let header = encode_fsblob_header(TYPE_DIR, &cfg.root_blob);
        blobs.create_with_id(cfg.root_blob, &header)?;

        Ok(Self {
            root_blob: cfg.root_blob,
            blobs,
            blocks,
            fs_lock: RwLock::new(()),
        })
    }

    /// Re-encrypts `cryfs.config` with a new password (preserving all encrypted blocks/data).
    pub fn change_password(
        base_dir: &Path,
        old_password: &str,
        new_password: &str,
    ) -> VaultResult<()> {
        let config_path = base_dir.join("cryfs.config");
        let raw_cfg = fs::read(&config_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VaultError::NotFound(config_path.display().to_string())
            } else {
                VaultError::Io(e)
            }
        })?;
        let (cfg, kdf) = CryConfig::decrypt_from_bytes(&raw_cfg, old_password)?;
        let fresh_kdf = ScryptParams {
            log_n: kdf.log_n,
            r: kdf.r,
            p: kdf.p,
            salt: {
                let mut s = vec![0u8; kdf.salt.len().max(32)];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut s);
                s
            },
        };
        let reencrypted = cfg.encrypt_to_bytes(new_password, &fresh_kdf)?;
        write_atomic_fsync(&config_path, &reencrypted)?;
        Ok(())
    }

    /// Creates a brand-new Post-Quantum Procella vault (`ML-KEM-1024 + Classic McEliece 8192128`
    /// + `Argon2id` + 512-bit Cascade AEAD + optional constant-time Duress password).
    pub fn create_pqc(
        base_dir: &Path,
        password: &str,
        duress_password: Option<&str>,
        blocksize_bytes: u64,
        argon2: Argon2Config,
    ) -> VaultResult<Self> {
        fs::create_dir_all(base_dir)?;
        let hdr_path = base_dir.join("procella.vault");
        let ks_path = base_dir.join("procella.pqkey");
        if hdr_path.exists() || base_dir.join("cryfs.config").exists() {
            return Err(VaultError::AlreadyExists(base_dir.display().to_string()));
        }

        let hw = SoftwareOnlyBinding;
        let (header, keystore, real_mk, real_root, _decoy_root) = PqVaultHeader::create(
            password,
            duress_password,
            blocksize_bytes,
            argon2,
            &hw,
        )?;
        write_atomic_fsync(&hdr_path, &header.serialize())?;
        write_atomic_fsync(&ks_path, &keystore.serialize())?;

        let cache_blocks = ((64 * 1024 * 1024) / blocksize_bytes.max(1)).clamp(8, 256) as usize;
        let blocks = Arc::new(CryFsBlockStore::new_with_cipher(
            base_dir.to_path_buf(),
            BlockCipher::PqCascade(CascadeAead::from_key_material(real_mk.as_bytes())),
            blocksize_bytes as usize,
            cache_blocks,
        )?);
        let blobs = CryFsBlobStore::new(Arc::clone(&blocks));

        let root_hdr = encode_fsblob_header(TYPE_DIR, &real_root);
        blobs.create_with_id(real_root, &root_hdr)?;

        Ok(Self {
            root_blob: real_root,
            blobs,
            blocks,
            fs_lock: RwLock::new(()),
        })
    }

    /// Opens an existing vault in `base_dir` (auto-detects `procella.vault` PQC vs `cryfs.config`).
    pub fn open(base_dir: &Path, password: &str) -> VaultResult<Self> {
        let pqc_hdr_path = base_dir.join("procella.vault");
        if pqc_hdr_path.is_file() {
            let pqc_ks_path = base_dir.join("procella.pqkey");
            let raw_hdr = fs::read(&pqc_hdr_path)?;
            let raw_ks = fs::read(&pqc_ks_path)?;
            let header = PqVaultHeader::deserialize(&raw_hdr)?;
            let keystore = PqKeystoreTable::deserialize(&raw_ks)?;

            let hw = SoftwareOnlyBinding;
            let unlocked = header.unlock_o1(&keystore, password, &hw)?;

            // Identical atomic header + keystore rewrite on BOTH Normal (chaff refresh) & Duress (shred)
            write_atomic_fsync(&pqc_hdr_path, &unlocked.updated_header.serialize())?;
            write_atomic_fsync(&pqc_ks_path, &unlocked.updated_keystore.serialize())?;

            let cache_blocks =
                ((64 * 1024 * 1024) / header.blocksize_bytes.max(1)).clamp(8, 256) as usize;
            let blocks = Arc::new(CryFsBlockStore::new_with_cipher(
                base_dir.to_path_buf(),
                BlockCipher::PqCascade(CascadeAead::from_key_material(
                    unlocked.master_key.as_bytes(),
                )),
                header.blocksize_bytes as usize,
                cache_blocks,
            )?);
            let blobs = CryFsBlobStore::new(Arc::clone(&blocks));

            if unlocked.is_duress_triggered {
                // Format fresh empty encrypted root for duress decoy
                let decoy_hdr = encode_fsblob_header(TYPE_DIR, &unlocked.root_blob);
                blobs.create_with_id(unlocked.root_blob, &decoy_hdr)?;
            } else {
                // Verify real root + write 1 chaff block for I/O parity with duress format
                let root_raw = blobs.read_all(&unlocked.root_blob)?;
                let (btype, _) = decode_fsblob_header(&root_raw)?;
                if btype != TYPE_DIR {
                    return Err(VaultError::Corrupted("root blob is not a directory".into()));
                }
                let chaff_id = BlockId::random();
                let chaff_hdr = encode_fsblob_header(TYPE_DIR, &chaff_id);
                blobs.create_with_id(chaff_id, &chaff_hdr)?;
                let _ = blocks.remove(&chaff_id);
            }

            return Ok(Self {
                root_blob: unlocked.root_blob,
                blobs,
                blocks,
                fs_lock: RwLock::new(()),
            });
        }

        let config_path = base_dir.join("cryfs.config");
        let raw_cfg = fs::read(&config_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    VaultError::NotFound(config_path.display().to_string())
                } else {
                    VaultError::Io(e)
                }
            })?;
        let (cfg, _kdf) = CryConfig::decrypt_from_bytes(&raw_cfg, password)?;

        let cache_blocks = ((64 * 1024 * 1024) / cfg.blocksize_bytes.max(1)).clamp(8, 256) as usize;
        let blocks = Arc::new(CryFsBlockStore::new(
            base_dir.to_path_buf(),
            cfg.data_cipher()?,
            cfg.blocksize_bytes as usize,
            cache_blocks,
        )?);
        let blobs = CryFsBlobStore::new(Arc::clone(&blocks));

        // Verify root blob exists and is a directory
        let root_raw = blobs.read_all(&cfg.root_blob)?;
        let (btype, _) = decode_fsblob_header(&root_raw)?;
        if btype != TYPE_DIR {
            return Err(VaultError::Corrupted("root blob is not a directory".into()));
        }

        Ok(Self {
            root_blob: cfg.root_blob,
            blobs,
            blocks,
            fs_lock: RwLock::new(()),
        })
    }

    /// Clears decrypted block cache from RAM (called on lock).
    pub fn clear_cache(&self) {
        self.blocks.clear_cache();
    }

    pub fn base_dir(&self) -> &Path {
        self.blocks.base_dir()
    }

    fn split_path(path: &str) -> Vec<&str> {
        path.split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect()
    }

    fn resolve(&self, path: &str) -> VaultResult<(BlockId, Option<CryDirEntry>)> {
        let parts = Self::split_path(path);
        if parts.is_empty() {
            return Ok((self.root_blob, None));
        }
        let mut cur_dir = self.root_blob;
        for (idx, part) in parts.iter().enumerate() {
            let entries = self.read_dir_entries(&cur_dir)?;
            let entry = entries
                .into_iter()
                .find(|e| e.name == *part)
                .ok_or_else(|| VaultError::NotFound(path.to_string()))?;
            if idx + 1 == parts.len() {
                return Ok((entry.blob_id, Some(entry)));
            }
            if entry.kind != NodeKind::Directory {
                return Err(VaultError::NotADirectory((*part).to_string()));
            }
            cur_dir = entry.blob_id;
        }
        unreachable!()
    }

    fn resolve_parent<'a>(&self, path: &'a str) -> VaultResult<(BlockId, &'a str)> {
        let parts = Self::split_path(path);
        let name = *parts
            .last()
            .ok_or_else(|| VaultError::Corrupted("empty path".into()))?;
        let mut cur_dir = self.root_blob;
        for part in &parts[..parts.len() - 1] {
            let entries = self.read_dir_entries(&cur_dir)?;
            let entry = entries
                .into_iter()
                .find(|e| e.name == *part)
                .ok_or_else(|| VaultError::NotFound(path.to_string()))?;
            if entry.kind != NodeKind::Directory {
                return Err(VaultError::NotADirectory((*part).to_string()));
            }
            cur_dir = entry.blob_id;
        }
        Ok((cur_dir, name))
    }

    fn read_dir_entries(&self, dir_id: &BlockId) -> VaultResult<Vec<CryDirEntry>> {
        let raw = self.blobs.read_all(dir_id)?;
        let (btype, _) = decode_fsblob_header(&raw)?;
        if btype != TYPE_DIR {
            return Err(VaultError::NotADirectory(dir_id.to_hex_upper()));
        }
        let mut cursor = &raw[FSBLOB_HEADER_LEN..];
        let mut entries = Vec::new();
        while !cursor.is_empty() {
            let (entry, rest) = decode_dir_entry(cursor)?;
            entries.push(entry);
            cursor = rest;
        }
        Ok(entries)
    }

    fn write_dir_entries(
        &self,
        dir_id: &BlockId,
        parent_id: &BlockId,
        entries: &[CryDirEntry],
    ) -> VaultResult<()> {
        let mut buf = encode_fsblob_header(TYPE_DIR, parent_id);
        for e in entries {
            encode_dir_entry(e, &mut buf);
        }
        self.blobs.write_all(dir_id, &buf)
    }

    fn get_parent_id(&self, blob_id: &BlockId) -> VaultResult<BlockId> {
        let mut hdr = [0u8; FSBLOB_HEADER_LEN];
        let n = self.blobs.read_at(blob_id, 0, &mut hdr)?;
        if n < FSBLOB_HEADER_LEN {
            return Err(VaultError::Corrupted("fsblob header truncated".into()));
        }
        let (_, parent) = decode_fsblob_header(&hdr)?;
        Ok(parent)
    }
}

impl VirtualFs for CryFsVirtualFs {
    fn stat(&self, path: &str) -> VaultResult<NodeAttr> {
        let _g = self.fs_lock.read().unwrap();
        let (blob_id, entry_opt) = self.resolve(path)?;
        match entry_opt {
            None => {
                let now = SystemTime::now();
                Ok(NodeAttr {
                    kind: NodeKind::Directory,
                    size: 0,
                    mode: S_IFDIR | 0o755,
                    accessed: now,
                    modified: now,
                    changed: now,
                })
            }
            Some(entry) => {
                let size = if entry.kind == NodeKind::File {
                    self.blobs
                        .blob_size(&blob_id)?
                        .saturating_sub(FSBLOB_HEADER_LEN as u64)
                } else {
                    0
                };
                Ok(NodeAttr {
                    kind: entry.kind,
                    size,
                    mode: entry.mode,
                    accessed: entry.atime,
                    modified: entry.mtime,
                    changed: entry.ctime,
                })
            }
        }
    }

    fn readdir(&self, path: &str) -> VaultResult<Vec<DirEntry>> {
        let _g = self.fs_lock.read().unwrap();
        let (blob_id, entry_opt) = self.resolve(path)?;
        if let Some(e) = entry_opt
            && e.kind != NodeKind::Directory
        {
            return Err(VaultError::NotADirectory(path.to_string()));
        }
        let entries = self.read_dir_entries(&blob_id)?;
        Ok(entries
            .into_iter()
            .map(|e| DirEntry {
                name: e.name,
                kind: e.kind,
            })
            .collect())
    }

    fn mkdir(&self, path: &str, mode: u32) -> VaultResult<()> {
        let _g = self.fs_lock.write().unwrap();
        let (parent_id, name) = self.resolve_parent(path)?;
        let mut entries = self.read_dir_entries(&parent_id)?;
        if entries.iter().any(|e| e.name == name) {
            return Err(VaultError::AlreadyExists(path.to_string()));
        }

        let new_id = BlockId::random();
        let header = encode_fsblob_header(TYPE_DIR, &parent_id);
        self.blobs.create_with_id(new_id, &header)?;

        let now = SystemTime::now();
        entries.push(CryDirEntry {
            kind: NodeKind::Directory,
            mode: (mode & 0o7777) | S_IFDIR,
            uid: 0,
            gid: 0,
            atime: now,
            mtime: now,
            ctime: now,
            name: name.to_string(),
            blob_id: new_id,
        });
        let grandparent = self.get_parent_id(&parent_id)?;
        self.write_dir_entries(&parent_id, &grandparent, &entries)
    }

    fn create_file(&self, path: &str, mode: u32) -> VaultResult<()> {
        let _g = self.fs_lock.write().unwrap();
        let (parent_id, name) = self.resolve_parent(path)?;
        let mut entries = self.read_dir_entries(&parent_id)?;
        if entries.iter().any(|e| e.name == name) {
            return Err(VaultError::AlreadyExists(path.to_string()));
        }

        let new_id = BlockId::random();
        let header = encode_fsblob_header(TYPE_FILE, &parent_id);
        self.blobs.create_with_id(new_id, &header)?;

        let now = SystemTime::now();
        entries.push(CryDirEntry {
            kind: NodeKind::File,
            mode: (mode & 0o7777) | S_IFREG,
            uid: 0,
            gid: 0,
            atime: now,
            mtime: now,
            ctime: now,
            name: name.to_string(),
            blob_id: new_id,
        });
        let grandparent = self.get_parent_id(&parent_id)?;
        self.write_dir_entries(&parent_id, &grandparent, &entries)
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> VaultResult<usize> {
        let _g = self.fs_lock.read().unwrap();
        let (blob_id, entry_opt) = self.resolve(path)?;
        let entry = entry_opt.ok_or_else(|| VaultError::IsADirectory(path.to_string()))?;
        if entry.kind != NodeKind::File {
            return Err(VaultError::IsADirectory(path.to_string()));
        }
        self.blobs
            .read_at(&blob_id, FSBLOB_HEADER_LEN as u64 + offset, buf)
    }

    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VaultResult<usize> {
        let _g = self.fs_lock.write().unwrap();
        let (blob_id, entry_opt) = self.resolve(path)?;
        let entry = entry_opt.ok_or_else(|| VaultError::IsADirectory(path.to_string()))?;
        if entry.kind != NodeKind::File {
            return Err(VaultError::IsADirectory(path.to_string()));
        }
        self.blobs
            .write_at(&blob_id, FSBLOB_HEADER_LEN as u64 + offset, data)
    }

    fn truncate(&self, path: &str, new_size: u64) -> VaultResult<()> {
        let _g = self.fs_lock.write().unwrap();
        let (blob_id, entry_opt) = self.resolve(path)?;
        let entry = entry_opt.ok_or_else(|| VaultError::IsADirectory(path.to_string()))?;
        if entry.kind != NodeKind::File {
            return Err(VaultError::IsADirectory(path.to_string()));
        }
        self.blobs
            .resize(&blob_id, FSBLOB_HEADER_LEN as u64 + new_size)
    }

    fn rename(&self, from: &str, to: &str) -> VaultResult<()> {
        let _g = self.fs_lock.write().unwrap();
        let (from_parent, from_name) = self.resolve_parent(from)?;
        let (to_parent, to_name) = self.resolve_parent(to)?;

        let mut from_entries = self.read_dir_entries(&from_parent)?;
        let pos = from_entries
            .iter()
            .position(|e| e.name == from_name)
            .ok_or_else(|| VaultError::NotFound(from.to_string()))?;
        let mut moved = from_entries.remove(pos);
        moved.name = to_name.to_string();
        moved.ctime = SystemTime::now();

        if from_parent == to_parent {
            if let Some(existing_pos) = from_entries.iter().position(|e| e.name == to_name) {
                let replaced = from_entries.remove(existing_pos);
                self.blobs.remove_blob(&replaced.blob_id)?;
            }
            from_entries.push(moved);
            let gp = self.get_parent_id(&from_parent)?;
            self.write_dir_entries(&from_parent, &gp, &from_entries)?;
        } else {
            let mut to_entries = self.read_dir_entries(&to_parent)?;
            if let Some(existing_pos) = to_entries.iter().position(|e| e.name == to_name) {
                let replaced = to_entries.remove(existing_pos);
                self.blobs.remove_blob(&replaced.blob_id)?;
            }
            // Update moved blob's parent pointer
            let moved_id = moved.blob_id;
            self.blobs.write_at(&moved_id, 3, to_parent.as_bytes())?;
            to_entries.push(moved);

            let from_gp = self.get_parent_id(&from_parent)?;
            let to_gp = self.get_parent_id(&to_parent)?;
            self.write_dir_entries(&from_parent, &from_gp, &from_entries)?;
            self.write_dir_entries(&to_parent, &to_gp, &to_entries)?;
        }
        Ok(())
    }

    fn unlink(&self, path: &str) -> VaultResult<()> {
        let _g = self.fs_lock.write().unwrap();
        let (parent_id, name) = self.resolve_parent(path)?;
        let mut entries = self.read_dir_entries(&parent_id)?;
        let pos = entries
            .iter()
            .position(|e| e.name == name)
            .ok_or_else(|| VaultError::NotFound(path.to_string()))?;
        if entries[pos].kind == NodeKind::Directory {
            return Err(VaultError::IsADirectory(path.to_string()));
        }
        let removed = entries.remove(pos);
        let gp = self.get_parent_id(&parent_id)?;
        self.write_dir_entries(&parent_id, &gp, &entries)?;
        self.blobs.remove_blob(&removed.blob_id)
    }

    fn rmdir(&self, path: &str) -> VaultResult<()> {
        let _g = self.fs_lock.write().unwrap();
        let (parent_id, name) = self.resolve_parent(path)?;
        let mut entries = self.read_dir_entries(&parent_id)?;
        let pos = entries
            .iter()
            .position(|e| e.name == name)
            .ok_or_else(|| VaultError::NotFound(path.to_string()))?;
        if entries[pos].kind != NodeKind::Directory {
            return Err(VaultError::NotADirectory(path.to_string()));
        }
        let target_id = entries[pos].blob_id;
        if !self.read_dir_entries(&target_id)?.is_empty() {
            return Err(VaultError::DirectoryNotEmpty(path.to_string()));
        }
        entries.remove(pos);
        let gp = self.get_parent_id(&parent_id)?;
        self.write_dir_entries(&parent_id, &gp, &entries)?;
        self.blobs.remove_blob(&target_id)
    }

    fn fsync(&self, _path: &str) -> VaultResult<()> {
        // Every block write already uses write_atomic_fsync
        Ok(())
    }
}

fn encode_fsblob_header(blob_type: u8, parent: &BlockId) -> Vec<u8> {
    let mut out = Vec::with_capacity(FSBLOB_HEADER_LEN);
    out.extend_from_slice(&FSBLOB_FORMAT_VERSION.to_le_bytes());
    out.push(blob_type);
    out.extend_from_slice(parent.as_bytes());
    out
}

fn decode_fsblob_header(data: &[u8]) -> VaultResult<(u8, BlockId)> {
    if data.len() < FSBLOB_HEADER_LEN {
        return Err(VaultError::Corrupted("fsblob header too short".into()));
    }
    let ver = u16::from_le_bytes(data[0..2].try_into().unwrap());
    if ver != FSBLOB_FORMAT_VERSION {
        return Err(VaultError::Unsupported(format!("fsblob version {ver}")));
    }
    let btype = data[2];
    let parent = BlockId::from_slice(&data[3..19])?;
    Ok((btype, parent))
}

fn encode_timespec(t: SystemTime, out: &mut Vec<u8>) {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    out.extend_from_slice(&dur.as_secs().to_le_bytes());
    out.extend_from_slice(&dur.subsec_nanos().to_le_bytes());
}

fn decode_timespec(data: &[u8]) -> VaultResult<(SystemTime, &[u8])> {
    if data.len() < 12 {
        return Err(VaultError::Corrupted("truncated timespec".into()));
    }
    let secs = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let nanos = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let t = UNIX_EPOCH + Duration::new(secs, nanos);
    Ok((t, &data[12..]))
}

fn encode_dir_entry(e: &CryDirEntry, out: &mut Vec<u8>) {
    let etype = match e.kind {
        NodeKind::Directory => TYPE_DIR,
        NodeKind::File => TYPE_FILE,
        NodeKind::Symlink => TYPE_SYMLINK,
    };
    let mode = match e.kind {
        NodeKind::Directory => (e.mode & 0o7777) | S_IFDIR,
        NodeKind::File => (e.mode & 0o7777) | S_IFREG,
        NodeKind::Symlink => (e.mode & 0o7777) | S_IFLNK,
    };
    out.push(etype);
    out.extend_from_slice(&mode.to_le_bytes());
    out.extend_from_slice(&e.uid.to_le_bytes());
    out.extend_from_slice(&e.gid.to_le_bytes());
    encode_timespec(e.atime, out);
    encode_timespec(e.mtime, out);
    encode_timespec(e.ctime, out);
    out.extend_from_slice(e.name.as_bytes());
    out.push(0);
    out.extend_from_slice(e.blob_id.as_bytes());
}

fn decode_dir_entry(data: &[u8]) -> VaultResult<(CryDirEntry, &[u8])> {
    if data.len() < 1 + 4 + 4 + 4 + 36 {
        return Err(VaultError::Corrupted("truncated dir entry".into()));
    }
    let kind = match data[0] {
        TYPE_DIR => NodeKind::Directory,
        TYPE_FILE => NodeKind::File,
        TYPE_SYMLINK => NodeKind::Symlink,
        other => return Err(VaultError::Corrupted(format!("unknown entry type {other}"))),
    };
    let mode = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let uid = u32::from_le_bytes(data[5..9].try_into().unwrap());
    let gid = u32::from_le_bytes(data[9..13].try_into().unwrap());
    let (atime, rest) = decode_timespec(&data[13..])?;
    let (mtime, rest) = decode_timespec(rest)?;
    let (ctime, rest) = decode_timespec(rest)?;
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| VaultError::Corrupted("missing NUL in dir entry name".into()))?;
    let name = core::str::from_utf8(&rest[..nul])
        .map_err(|_| VaultError::Corrupted("invalid UTF-8 dir entry name".into()))?
        .to_string();
    let after_name = &rest[nul + 1..];
    if after_name.len() < BLOCK_ID_LEN {
        return Err(VaultError::Corrupted("truncated dir entry blob_id".into()));
    }
    let blob_id = BlockId::from_slice(&after_name[..BLOCK_ID_LEN])?;
    Ok((
        CryDirEntry {
            kind,
            mode,
            uid,
            gid,
            atime,
            mtime,
            ctime,
            name,
            blob_id,
        },
        &after_name[BLOCK_ID_LEN..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn cryfs_full_lifecycle_multiblock_and_reopen() {
        let dir = TempDir::new().unwrap();
        let kdf = ScryptParams::fast_test();

        // Use a small 512-byte block size to exercise multi-block / multi-level tree paths
        {
            let fs = CryFsVirtualFs::create(
                dir.path(),
                "vault-pass",
                CryFsCipherKind::XChaCha20Poly1305,
                512,
                &kdf,
            )
            .unwrap();

            fs.mkdir("/docs", 0o755).unwrap();
            fs.create_file("/docs/hello.bin", 0o644).unwrap();

            // Write 20 KB across dozens of encrypted blocks
            let payload: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
            fs.write_at("/docs/hello.bin", 0, &payload).unwrap();

            // Random-access overwrite in the middle
            fs.write_at("/docs/hello.bin", 4096, b"PROCELLA_PATCH").unwrap();

            // Rename across directories
            fs.mkdir("/archive", 0o755).unwrap();
            fs.rename("/docs/hello.bin", "/archive/moved.bin").unwrap();
            fs.rmdir("/docs").unwrap();
        }

        // Reopen from disk with wrong password -> must fail
        assert!(CryFsVirtualFs::open(dir.path(), "wrong-pass").is_err());

        // Reopen with right password and verify exact bytes + metadata
        let fs = CryFsVirtualFs::open(dir.path(), "vault-pass").unwrap();
        let root_entries = fs.readdir("/").unwrap();
        assert_eq!(root_entries.len(), 1);
        assert_eq!(root_entries[0].name, "archive");

        let attr = fs.stat("/archive/moved.bin").unwrap();
        assert_eq!(attr.kind, NodeKind::File);
        assert_eq!(attr.size, 20_000);

        let mut patch_buf = [0u8; 14];
        let n = fs.read_at("/archive/moved.bin", 4096, &mut patch_buf).unwrap();
        assert_eq!(n, 14);
        assert_eq!(&patch_buf, b"PROCELLA_PATCH");

        // Truncate and verify
        fs.truncate("/archive/moved.bin", 100).unwrap();
        assert_eq!(fs.stat("/archive/moved.bin").unwrap().size, 100);

        fs.unlink("/archive/moved.bin").unwrap();
        assert!(fs.readdir("/archive").unwrap().is_empty());
    }

    #[test]
    fn pqc_vault_full_lifecycle_and_duress_fresh_disk() {
        let dir = TempDir::new().unwrap();
        {
            let fs = CryFsVirtualFs::create_pqc(
                dir.path(),
                "real-pass",
                Some("duress-pass"),
                4096,
                Argon2Config::FAST_TEST,
            )
            .unwrap();
            fs.mkdir("/private", 0o755).unwrap();
            fs.create_file("/private/secret.txt", 0o644).unwrap();
            fs.write_at("/private/secret.txt", 0, b"post-quantum secret")
                .unwrap();
        }

        // 1. Auto-detect opens PQC vault with real password
        {
            let fs = CryFsVirtualFs::open(dir.path(), "real-pass").unwrap();
            let mut buf = [0u8; 19];
            let n = fs.read_at("/private/secret.txt", 0, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"post-quantum secret");
        }

        // 2. Typing duress password opens silently as a fresh empty disk and shreds real slot
        {
            let fs = CryFsVirtualFs::open(dir.path(), "duress-pass").unwrap();
            assert!(fs.readdir("/").unwrap().is_empty());
        }

        // 3. Real password is now permanently rejected
        assert!(CryFsVirtualFs::open(dir.path(), "real-pass").is_err());
    }
}
