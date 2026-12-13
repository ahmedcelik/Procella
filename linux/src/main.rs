#[cfg(all(target_os = "linux", feature = "fuse-mount"))]
mod fuse_fs;
#[cfg(all(target_os = "linux", feature = "fuse-mount"))]
mod tray;

use std::{path::Path, process::ExitCode, sync::Arc};

use fs_bridge::VaultSession;
use vault_core::{VaultError, VaultResult};

fn mount_linux(session: Arc<VaultSession>, mountpoint: &Path) -> VaultResult<()> {
    #[cfg(all(target_os = "linux", feature = "fuse-mount"))]
    {
        fuse_fs::mount_and_wait(session, mountpoint)
    }

    #[cfg(not(all(target_os = "linux", feature = "fuse-mount")))]
    {
        session.lock();
        Err(VaultError::Unsupported(format!(
            "FUSE3 mount support is only available on Linux builds with `--features fuse-mount` (target: {}).",
            mountpoint.display()
        )))
    }
}

fn main() -> ExitCode {
    match fs_bridge::cli::run_cli(mount_linux) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
