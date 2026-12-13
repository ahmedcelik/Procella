//! Thin FUSE3 adapter mapping Linux kernel VFS operations directly to `fs_bridge::VirtualFs`.

use std::{
    collections::HashMap,
    ffi::OsStr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use fs_bridge::{NodeAttr, NodeKind, VaultSession, VirtualFs};
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyWrite, Request,
};
use vault_core::{VaultError, VaultResult};

const TTL: Duration = Duration::from_secs(1);

fn map_errno(err: VaultError) -> i32 {
    match err {
        VaultError::NotFound(_) => libc::ENOENT,
        VaultError::AlreadyExists(_) => libc::EEXIST,
        VaultError::NotADirectory(_) => libc::ENOTDIR,
        VaultError::IsADirectory(_) => libc::EISDIR,
        VaultError::DirectoryNotEmpty(_) => libc::ENOTEMPTY,
        VaultError::Locked | VaultError::InvalidCredentials => libc::EACCES,
        _ => libc::EIO,
    }
}

fn to_fuser_attr(ino: u64, attr: &NodeAttr) -> FileAttr {
    let kind = match attr.kind {
        NodeKind::Directory => FileType::Directory,
        NodeKind::File => FileType::RegularFile,
        NodeKind::Symlink => FileType::Symlink,
    };
    FileAttr {
        ino,
        size: attr.size,
        blocks: (attr.size + 511) / 512,
        atime: attr.accessed,
        mtime: attr.modified,
        ctime: attr.changed,
        crtime: attr.changed,
        kind,
        perm: (attr.mode & 0o7777) as u16,
        nlink: if attr.kind == NodeKind::Directory { 2 } else { 1 },
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

struct InodeMap {
    next_ino: u64,
    ino_to_path: HashMap<u64, String>,
    path_to_ino: HashMap<String, u64>,
}

impl InodeMap {
    fn new() -> Self {
        let mut ino_to_path = HashMap::new();
        let mut path_to_ino = HashMap::new();
        ino_to_path.insert(1, "/".to_string());
        path_to_ino.insert("/".to_string(), 1);
        Self {
            next_ino: 2,
            ino_to_path,
            path_to_ino,
        }
    }

    fn get_or_insert(&mut self, path: &str) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(path) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.ino_to_path.insert(ino, path.to_string());
        self.path_to_ino.insert(path.to_string(), ino);
        ino
    }

    fn path(&self, ino: u64) -> Option<String> {
        self.ino_to_path.get(&ino).cloned()
    }
}

struct ProcellaFuse {
    session: Arc<VaultSession>,
    inodes: RwLock<InodeMap>,
}

impl ProcellaFuse {
    fn child_path(&self, parent: u64, name: &OsStr) -> Result<String, i32> {
        let parent_path = self.inodes.read().unwrap().path(parent).ok_or(libc::ENOENT)?;
        let name_str = name.to_str().ok_or(libc::EINVAL)?;
        Ok(if parent_path == "/" {
            format!("/{name_str}")
        } else {
            format!("{parent_path}/{name_str}")
        })
    }
}

impl Filesystem for ProcellaFuse {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.session.stat(&path) {
            Ok(attr) => {
                let ino = self.inodes.write().unwrap().get_or_insert(&path);
                reply.entry(&TTL, &to_fuser_attr(ino, &attr), 0);
            }
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        let Some(path) = self.inodes.read().unwrap().path(ino) else {
            return reply.error(libc::ENOENT);
        };
        match self.session.stat(&path) {
            Ok(attr) => reply.attr(&TTL, &to_fuser_attr(ino, &attr)),
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Some(path) = self.inodes.read().unwrap().path(ino) else {
            return reply.error(libc::ENOENT);
        };
        let entries = match self.session.readdir(&path) {
            Ok(e) => e,
            Err(e) => return reply.error(map_errno(e)),
        };

        let mut list = vec![
            (ino, FileType::Directory, ".".to_string()),
            (ino, FileType::Directory, "..".to_string()),
        ];
        for e in entries {
            let child_path = if path == "/" {
                format!("/{}", e.name)
            } else {
                format!("{}/{}", path, e.name)
            };
            let child_ino = self.inodes.write().unwrap().get_or_insert(&child_path);
            let ft = match e.kind {
                NodeKind::Directory => FileType::Directory,
                NodeKind::File => FileType::RegularFile,
                NodeKind::Symlink => FileType::Symlink,
            };
            list.push((child_ino, ft, e.name));
        }

        for (idx, (c_ino, ft, name)) in list.into_iter().enumerate().skip(offset as usize) {
            if reply.add(c_ino, (idx + 1) as i64, ft, name) {
                break;
            }
        }
        reply.ok();
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        if let Err(e) = self.session.mkdir(&path, mode) {
            return reply.error(map_errno(e));
        }
        match self.session.stat(&path) {
            Ok(attr) => {
                let ino = self.inodes.write().unwrap().get_or_insert(&path);
                reply.entry(&TTL, &to_fuser_attr(ino, &attr), 0);
            }
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        if let Err(e) = self.session.create_file(&path, mode) {
            return reply.error(map_errno(e));
        }
        match self.session.stat(&path) {
            Ok(attr) => {
                let ino = self.inodes.write().unwrap().get_or_insert(&path);
                reply.created(&TTL, &to_fuser_attr(ino, &attr), 0, 0, 0);
            }
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Some(path) = self.inodes.read().unwrap().path(ino) else {
            return reply.error(libc::ENOENT);
        };
        let mut buf = vec![0u8; size as usize];
        match self.session.read_at(&path, offset as u64, &mut buf) {
            Ok(n) => reply.data(&buf[..n]),
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(path) = self.inodes.read().unwrap().path(ino) else {
            return reply.error(libc::ENOENT);
        };
        match self.session.write_at(&path, offset as u64, data) {
            Ok(n) => reply.written(n as u32),
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.session.unlink(&path) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.session.rmdir(&path) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(map_errno(e)),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        let from = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let to = match self.child_path(newparent, newname) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.session.rename(&from, &to) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(map_errno(e)),
        }
    }
}

pub fn mount_and_wait(session: Arc<VaultSession>, mountpoint: &Path) -> VaultResult<()> {
    let fs = ProcellaFuse {
        session: Arc::clone(&session),
        inodes: RwLock::new(InodeMap::new()),
    };
    let options = vec![
        MountOption::FSName("procella".to_string()),
        MountOption::AutoUnmount,
    ];
    println!(
        "Procella vault mounted at {} (press Ctrl-C or fusermount -u to lock)",
        mountpoint.display()
    );
    crate::tray::spawn_tray_and_autolock(Arc::clone(&session), mountpoint);
    fuser::mount2(fs, mountpoint, &options).map_err(VaultError::Io)?;
    session.lock();
    println!("Procella vault locked and unmounted.");
    Ok(())
}
