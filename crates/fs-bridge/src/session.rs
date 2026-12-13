use std::{
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use vault_core::{
    VaultError, VaultResult,
    cryfs::{CryFsCipherKind, ScryptParams},
    pqc::Argon2Config,
};

use crate::{CryFsVirtualFs, DirEntry, NodeAttr, VirtualFs};

/// Shared, platform-agnostic vault session managing lock state, auto-lock idle timeout,
/// and thread-safe access to the active `VirtualFs` backend.
///
/// Used identically by Windows, Linux, Android (and future iOS) shells.
pub struct VaultSession {
    inner: RwLock<Option<Arc<CryFsVirtualFs>>>,
    auto_lock_after: RwLock<Option<Duration>>,
    last_activity: RwLock<Instant>,
}

impl VaultSession {
    pub fn new_locked(auto_lock_after: Option<Duration>) -> Self {
        Self {
            inner: RwLock::new(None),
            auto_lock_after: RwLock::new(auto_lock_after),
            last_activity: RwLock::new(Instant::now()),
        }
    }

    pub fn create_and_unlock(
        &self,
        base_dir: &Path,
        password: &str,
        cipher: CryFsCipherKind,
        blocksize_bytes: u64,
        kdf: &ScryptParams,
    ) -> VaultResult<()> {
        let fs = CryFsVirtualFs::create(base_dir, password, cipher, blocksize_bytes, kdf)?;
        *self.inner.write().unwrap() = Some(Arc::new(fs));
        *self.last_activity.write().unwrap() = Instant::now();
        Ok(())
    }

    pub fn create_pqc_and_unlock(
        &self,
        base_dir: &Path,
        password: &str,
        duress_password: Option<&str>,
        blocksize_bytes: u64,
        argon2: Argon2Config,
    ) -> VaultResult<()> {
        let fs =
            CryFsVirtualFs::create_pqc(base_dir, password, duress_password, blocksize_bytes, argon2)?;
        *self.inner.write().unwrap() = Some(Arc::new(fs));
        *self.last_activity.write().unwrap() = Instant::now();
        Ok(())
    }

    pub fn unlock(&self, base_dir: &Path, password: &str) -> VaultResult<()> {
        let fs = CryFsVirtualFs::open(base_dir, password)?;
        *self.inner.write().unwrap() = Some(Arc::new(fs));
        *self.last_activity.write().unwrap() = Instant::now();
        Ok(())
    }

    pub fn lock(&self) {
        if let Some(fs) = self.inner.write().unwrap().take() {
            fs.clear_cache();
        }
    }

    pub fn is_locked(&self) -> bool {
        self.check_auto_lock();
        self.inner.read().unwrap().is_none()
    }

    pub fn base_dir(&self) -> Option<std::path::PathBuf> {
        self.inner
            .read()
            .unwrap()
            .as_ref()
            .map(|fs| fs.base_dir().to_path_buf())
    }

    pub fn set_auto_lock_after(&self, duration: Option<Duration>) {
        *self.auto_lock_after.write().unwrap() = duration;
        *self.last_activity.write().unwrap() = Instant::now();
    }

    pub fn auto_lock_after(&self) -> Option<Duration> {
        *self.auto_lock_after.read().unwrap()
    }

    /// Checks idle time and locks automatically if the configured timeout has elapsed.
    pub fn check_auto_lock(&self) -> bool {
        let timeout = *self.auto_lock_after.read().unwrap();
        if let Some(limit) = timeout {
            let elapsed = self.last_activity.read().unwrap().elapsed();
            if elapsed >= limit && self.inner.read().unwrap().is_some() {
                self.lock();
                return true;
            }
        }
        false
    }

    fn active_fs(&self) -> VaultResult<Arc<CryFsVirtualFs>> {
        self.check_auto_lock();
        let guard = self.inner.read().unwrap();
        let fs = guard.as_ref().ok_or(VaultError::Locked)?;
        *self.last_activity.write().unwrap() = Instant::now();
        Ok(Arc::clone(fs))
    }
}

impl VirtualFs for VaultSession {
    fn stat(&self, path: &str) -> VaultResult<NodeAttr> {
        self.active_fs()?.stat(path)
    }

    fn readdir(&self, path: &str) -> VaultResult<Vec<DirEntry>> {
        self.active_fs()?.readdir(path)
    }

    fn mkdir(&self, path: &str, mode: u32) -> VaultResult<()> {
        self.active_fs()?.mkdir(path, mode)
    }

    fn create_file(&self, path: &str, mode: u32) -> VaultResult<()> {
        self.active_fs()?.create_file(path, mode)
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> VaultResult<usize> {
        self.active_fs()?.read_at(path, offset, buf)
    }

    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VaultResult<usize> {
        self.active_fs()?.write_at(path, offset, data)
    }

    fn truncate(&self, path: &str, new_size: u64) -> VaultResult<()> {
        self.active_fs()?.truncate(path, new_size)
    }

    fn rename(&self, from: &str, to: &str) -> VaultResult<()> {
        self.active_fs()?.rename(from, to)
    }

    fn unlink(&self, path: &str) -> VaultResult<()> {
        self.active_fs()?.unlink(path)
    }

    fn rmdir(&self, path: &str) -> VaultResult<()> {
        self.active_fs()?.rmdir(path)
    }

    fn fsync(&self, path: &str) -> VaultResult<()> {
        self.active_fs()?.fsync(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn session_locks_and_auto_locks_cleanly() {
        let dir = TempDir::new().unwrap();
        let session = VaultSession::new_locked(Some(Duration::from_millis(20)));
        assert!(session.is_locked());
        assert!(matches!(session.readdir("/"), Err(VaultError::Locked)));

        session
            .create_and_unlock(
                dir.path(),
                "pass123",
                CryFsCipherKind::Aes256Gcm,
                4096,
                &ScryptParams::fast_test(),
            )
            .unwrap();
        assert!(!session.is_locked());
        session.mkdir("/notes", 0o755).unwrap();

        std::thread::sleep(Duration::from_millis(30));
        assert!(session.is_locked());
        assert!(matches!(session.readdir("/"), Err(VaultError::Locked)));
    }
}
