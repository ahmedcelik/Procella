#[cfg(feature = "winfsp-mount")]
mod tray;
#[cfg(feature = "winfsp-mount")]
mod winfsp_fs;

use std::{path::Path, process::ExitCode, sync::Arc};

use fs_bridge::VaultSession;
#[cfg(not(feature = "winfsp-mount"))]
use vault_core::VaultError;
use vault_core::VaultResult;

fn mount_windows(session: Arc<VaultSession>, mountpoint: &Path) -> VaultResult<()> {
    #[cfg(feature = "winfsp-mount")]
    {
        winfsp_fs::mount_and_wait(session, mountpoint)
    }

    #[cfg(not(feature = "winfsp-mount"))]
    {
        session.lock();
        Err(VaultError::Unsupported(format!(
            "WinFsp mount support is not enabled in this build (target: {}).\n\
             Install WinFsp (`winget install WinFsp.WinFsp`) and rebuild with:\n\
             cargo build -p procella-windows --release --features winfsp-mount",
            mountpoint.display()
        )))
    }
}

fn main() -> ExitCode {
    match fs_bridge::cli::run_cli(mount_windows) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
