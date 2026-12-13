pub mod blobstore;
pub mod blockstore;
#[cfg(feature = "cli")]
pub mod cli;
pub mod cryfs_fs;
pub mod session;

use std::time::SystemTime;
use vault_core::VaultResult;

pub use cryfs_fs::CryFsVirtualFs;
pub use session::VaultSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAttr {
    pub kind: NodeKind,
    pub size: u64,
    pub mode: u32,
    pub accessed: SystemTime,
    pub modified: SystemTime,
    pub changed: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: NodeKind,
}

/// Platform-agnostic virtual filesystem interface bridged to:
/// - Android: DocumentsProvider + StorageManager.openProxyFileDescriptor
/// - Windows: WinFsp
/// - Linux: FUSE3 (fuser)
pub trait VirtualFs: Send + Sync {
    fn stat(&self, path: &str) -> VaultResult<NodeAttr>;
    fn readdir(&self, path: &str) -> VaultResult<Vec<DirEntry>>;
    fn mkdir(&self, path: &str, mode: u32) -> VaultResult<()>;
    fn create_file(&self, path: &str, mode: u32) -> VaultResult<()>;
    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> VaultResult<usize>;
    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VaultResult<usize>;
    fn truncate(&self, path: &str, new_size: u64) -> VaultResult<()>;
    fn rename(&self, from: &str, to: &str) -> VaultResult<()>;
    fn unlink(&self, path: &str) -> VaultResult<()>;
    fn rmdir(&self, path: &str) -> VaultResult<()>;
    fn fsync(&self, path: &str) -> VaultResult<()>;
}
