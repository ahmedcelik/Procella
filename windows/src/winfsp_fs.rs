//! Thin WinFsp adapter mapping Windows Explorer file operations directly to `fs_bridge::VirtualFs`.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use fs_bridge::{NodeAttr, NodeKind, VaultSession, VirtualFs};
use vault_core::{VaultError, VaultResult};
use winfsp::{
    FspError, U16CStr,
    filesystem::{
        DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext,
        ModificationDescriptor, OpenFileInfo, VolumeInfo, WideNameInfo,
    },
    host::{FileSystemHost, VolumeParams},
};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const WINDOWS_TICK: u64 = 10_000_000;
const SEC_TO_UNIX_EPOCH: u64 = 11_644_473_600;

fn to_filetime(t: SystemTime) -> u64 {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    (dur.as_secs() + SEC_TO_UNIX_EPOCH) * WINDOWS_TICK + (dur.subsec_nanos() as u64 / 100)
}

fn win_path_to_vault(name: &U16CStr) -> String {
    let s = name.to_string_lossy().replace('\\', "/");
    if s.is_empty() || s == "/" {
        "/".to_string()
    } else if s.starts_with('/') {
        s
    } else {
        format!("/{s}")
    }
}

fn map_err(err: VaultError) -> FspError {
    match err {
        VaultError::NotFound(_) => FspError::NTSTATUS(0xC0000034u32 as i32), // STATUS_OBJECT_NAME_NOT_FOUND
        VaultError::AlreadyExists(_) => FspError::NTSTATUS(0xC0000035u32 as i32), // STATUS_OBJECT_NAME_COLLISION
        VaultError::NotADirectory(_) => FspError::NTSTATUS(0xC0000103u32 as i32), // STATUS_NOT_A_DIRECTORY
        VaultError::IsADirectory(_) => FspError::NTSTATUS(0xC00000BAu32 as i32), // STATUS_FILE_IS_A_DIRECTORY
        VaultError::DirectoryNotEmpty(_) => FspError::NTSTATUS(0xC0000101u32 as i32), // STATUS_DIRECTORY_NOT_EMPTY
        VaultError::Locked | VaultError::InvalidCredentials => {
            FspError::NTSTATUS(0xC0000022u32 as i32) // STATUS_ACCESS_DENIED
        }
        _ => FspError::NTSTATUS(0xC0000001u32 as i32), // STATUS_UNSUCCESSFUL
    }
}

fn fill_file_info(attr: &NodeAttr, info: &mut FileInfo) {
    info.file_attributes = if attr.kind == NodeKind::Directory {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    info.file_size = attr.size;
    info.allocation_size = (attr.size + 4095) & !4095;
    info.creation_time = to_filetime(attr.changed);
    info.last_access_time = to_filetime(attr.accessed);
    info.last_write_time = to_filetime(attr.modified);
    info.change_time = to_filetime(attr.changed);
}

pub struct ProcellaFileContext {
    path: String,
    is_dir: bool,
    dir_buf: DirBuffer,
}

pub struct ProcellaWinFsp {
    session: Arc<VaultSession>,
}

impl FileSystemContext for ProcellaWinFsp {
    type FileContext = ProcellaFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [core::ffi::c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let path = win_path_to_vault(file_name);
        let attr = self.session.stat(&path).map_err(map_err)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: if attr.kind == NodeKind::Directory {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            },
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        let path = win_path_to_vault(file_name);
        let attr = self.session.stat(&path).map_err(map_err)?;
        fill_file_info(&attr, file_info.as_mut());
        Ok(ProcellaFileContext {
            path,
            is_dir: attr.kind == NodeKind::Directory,
            dir_buf: DirBuffer::new(),
        })
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[core::ffi::c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        let path = win_path_to_vault(file_name);
        let is_dir = (create_options & 0x00000001) != 0; // FILE_DIRECTORY_FILE
        if is_dir {
            self.session.mkdir(&path, 0o755).map_err(map_err)?;
        } else {
            self.session.create_file(&path, 0o644).map_err(map_err)?;
        }
        let attr = self.session.stat(&path).map_err(map_err)?;
        fill_file_info(&attr, file_info.as_mut());
        Ok(ProcellaFileContext {
            path,
            is_dir,
            dir_buf: DirBuffer::new(),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        if let Some(ctx) = context {
            let _ = self.session.fsync(&ctx.path);
            if let Ok(attr) = self.session.stat(&ctx.path) {
                fill_file_info(&attr, file_info);
            }
        }
        Ok(())
    }

    fn get_security(
        &self,
        _context: &Self::FileContext,
        _security_descriptor: Option<&mut [core::ffi::c_void]>,
    ) -> winfsp::Result<u64> {
        Ok(0)
    }

    fn set_security(
        &self,
        _context: &Self::FileContext,
        _security_information: u32,
        _modification_descriptor: ModificationDescriptor,
    ) -> winfsp::Result<()> {
        Ok(())
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.session.truncate(&context.path, 0).map_err(map_err)?;
        let attr = self.session.stat(&context.path).map_err(map_err)?;
        fill_file_info(&attr, file_info);
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let attr = self.session.stat(&context.path).map_err(map_err)?;
        fill_file_info(&attr, file_info);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> winfsp::Result<()> {
        if delete_file && context.is_dir {
            let entries = self.session.readdir(&context.path).map_err(map_err)?;
            if !entries.is_empty() {
                return Err(FspError::NTSTATUS(0xC0000101u32 as i32)); // STATUS_DIRECTORY_NOT_EMPTY
            }
        }
        Ok(())
    }

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let attr = self.session.stat(&context.path).map_err(map_err)?;
        fill_file_info(&attr, file_info);
        Ok(())
    }

    fn read(
        &self,
        context: &Self::FileContext,
        buffer: &mut [u8],
        offset: u64,
    ) -> winfsp::Result<u32> {
        let n = self
            .session
            .read_at(&context.path, offset, buffer)
            .map_err(map_err)?;
        Ok(n as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        _constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        let write_offset = if write_to_eof {
            self.session.stat(&context.path).map_err(map_err)?.size
        } else {
            offset
        };
        let n = self
            .session
            .write_at(&context.path, write_offset, buffer)
            .map_err(map_err)?;
        let attr = self.session.stat(&context.path).map_err(map_err)?;
        fill_file_info(&attr, file_info);
        Ok(n as u32)
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let cur = self.session.stat(&context.path).map_err(map_err)?;
        if set_allocation_size {
            // Allocation size is a pre-allocation hint; avoid zero-filling gigabytes upfront
            fill_file_info(&cur, file_info);
            return Ok(());
        }
        if new_size <= cur.size || (new_size - cur.size) <= 4 * 1024 * 1024 {
            self.session
                .truncate(&context.path, new_size)
                .map_err(map_err)?;
            let attr = self.session.stat(&context.path).map_err(map_err)?;
            fill_file_info(&attr, file_info);
        } else {
            // Large EOF pre-allocation (e.g. Explorer copying a multi-GB file):
            // accept without blocking on gigabytes of zero-block writes; actual write() streams blocks.
            fill_file_info(&cur, file_info);
            file_info.file_size = new_size;
            file_info.allocation_size = (new_size + 4095) & !4095;
        }
        Ok(())
    }

    fn rename(
        &self,
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        _replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        let from = win_path_to_vault(file_name);
        let to = win_path_to_vault(new_file_name);
        self.session.rename(&from, &to).map_err(map_err)
    }

    fn cleanup(
        &self,
        context: &Self::FileContext,
        _file_name: Option<&U16CStr>,
        flags: u32,
    ) {
        const FSP_CLEANUP_DELETE: u32 = 0x01;
        if (flags & FSP_CLEANUP_DELETE) != 0 {
            if context.is_dir {
                let _ = self.session.rmdir(&context.path);
            } else {
                let _ = self.session.unlink(&context.path);
            }
        }
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        if let Ok(lock) = context.dir_buf.acquire(marker.is_none(), None) {
            let entries = self.session.readdir(&context.path).map_err(map_err)?;
            for entry in entries {
                let child_path = if context.path == "/" {
                    format!("/{}", entry.name)
                } else {
                    format!("{}/{}", context.path, entry.name)
                };
                if let Ok(attr) = self.session.stat(&child_path) {
                    let mut dir_info: DirInfo<255> = DirInfo::new();
                    dir_info.set_name(&entry.name)?;
                    fill_file_info(&attr, dir_info.file_info_mut());
                    lock.write(&mut dir_info)?;
                }
            }
        }
        Ok(context.dir_buf.read(marker, buffer))
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        let (free_bytes, total_bytes) = self
            .session
            .base_dir()
            .and_then(|dir| query_disk_space(&dir))
            .unwrap_or((32 * 1024 * 1024 * 1024, 64 * 1024 * 1024 * 1024));
        out_volume_info.total_size = total_bytes;
        out_volume_info.free_size = free_bytes;
        out_volume_info.set_volume_label("Procella");
        Ok(())
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut core::ffi::c_void;
    fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> i32;
}

fn query_disk_space(dir: &Path) -> Option<(u64, u64)> {
    let wide: Vec<u16> = dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };
    if ok != 0 && total > 0 {
        Some((free_avail, total))
    } else {
        None
    }
}

fn preload_system_winfsp_dll() {
    let candidates = [
        r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
        r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
    ];
    for path in candidates {
        if Path::new(path).is_file() {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !handle.is_null() {
                return;
            }
        }
    }
}

pub fn mount_and_wait(session: Arc<VaultSession>, mountpoint: &Path) -> VaultResult<()> {
    preload_system_winfsp_dll();
    let _init = winfsp::winfsp_init()
        .map_err(|e| VaultError::Corrupted(format!("Failed to load WinFsp DLL: {e:?}")))?;

    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(8)
        .filesystem_name("Procella");

    let fs = ProcellaWinFsp {
        session: Arc::clone(&session),
    };
    let mut host: FileSystemHost<ProcellaWinFsp> = FileSystemHost::new(params, fs)
        .map_err(|e| VaultError::Corrupted(format!("WinFsp init failed: {e:?}")))?;
    host.mount(mountpoint)
        .map_err(|e| VaultError::Corrupted(format!("WinFsp mount failed: {e:?}")))?;
    FileSystemHost::<ProcellaWinFsp>::start(&mut host)
        .map_err(|e| VaultError::Corrupted(format!("WinFsp start failed: {e:?}")))?;

    println!(
        "Procella vault mounted at {} (press Ctrl-C to lock and unmount)",
        mountpoint.display()
    );

    crate::tray::run_tray_until_locked(Arc::clone(&session), mountpoint);

    host.stop();
    session.lock();
    println!("Procella vault locked and unmounted.");
    Ok(())
}
