use std::{
    fs,
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    sync::Arc,
    time::Duration,
};

use clap::{Parser, Subcommand};
use vault_core::{
    VaultError, VaultResult,
    cryfs::{CryFsCipherKind, ScryptParams},
    pqc::Argon2Config,
};
use zeroize::Zeroizing;

use crate::{CryFsVirtualFs, NodeKind, VaultSession, VirtualFs};

#[derive(Parser, Debug)]
#[command(name = "procella", about = "Procella CryFS-compatible encrypted virtual filesystem")]
pub struct ProcellaCli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Initialize a new vault directory (CryFS by default; pass `--pqc` for ML-KEM-1024 + Classic McEliece)
    Init {
        vault_dir: PathBuf,
        #[arg(long, default_value = "aes-256-gcm")]
        cipher: String,
        #[arg(long, default_value_t = 4 * 1024 * 1024)]
        block_size: u64,
        /// Use Post-Quantum profile (ML-KEM-1024 + Classic McEliece 8192128 + Argon2id + Cascade AEAD)
        #[arg(long, default_value_t = false)]
        pqc: bool,
        /// Optional duress password (PQC vaults only): silently shreds real slot and opens a fresh empty disk
        #[arg(long)]
        duress_password: Option<String>,
        #[arg(long)]
        password: Option<String>,
        /// Use faster KDF parameters (for quick local testing only)
        #[arg(long, default_value_t = false)]
        fast_kdf: bool,
    },
    /// Change the password of an existing CryFS vault
    Passwd {
        vault_dir: PathBuf,
        #[arg(long)]
        old_password: Option<String>,
        #[arg(long)]
        new_password: Option<String>,
    },
    /// List entries inside a vault directory
    Ls {
        vault_dir: PathBuf,
        #[arg(default_value = "/")]
        path: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Create a directory inside the vault
    Mkdir {
        vault_dir: PathBuf,
        path: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Import a local file into the vault
    Put {
        vault_dir: PathBuf,
        local_src: PathBuf,
        vault_dst: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Export a file from the vault to the local disk
    Get {
        vault_dir: PathBuf,
        vault_src: String,
        local_dst: PathBuf,
        #[arg(long)]
        password: Option<String>,
    },
    /// Rename or move a file/directory inside the vault
    Mv {
        vault_dir: PathBuf,
        from: String,
        to: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Remove a file (or empty directory with --dir) inside the vault
    Rm {
        vault_dir: PathBuf,
        path: String,
        #[arg(long, default_value_t = false)]
        dir: bool,
        #[arg(long)]
        password: Option<String>,
    },
    /// Show metadata for a vault path
    Stat {
        vault_dir: PathBuf,
        path: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Mount the vault natively into the OS file manager (detaches with tray icon by default)
    Mount {
        vault_dir: PathBuf,
        mountpoint: PathBuf,
        #[arg(long, default_value_t = 15)]
        auto_lock_mins: u64,
        /// Stay attached to the current terminal instead of detaching in the background
        #[arg(long, default_value_t = false)]
        foreground: bool,
        /// Internal flag used by the detached background process (reads password from stdin)
        #[arg(long, hide = true, default_value_t = false)]
        daemon: bool,
        #[arg(long)]
        password: Option<String>,
    },
}

fn read_password(flag: Option<String>, prompt: &str) -> VaultResult<Zeroizing<String>> {
    if let Some(p) = flag {
        return Ok(Zeroizing::new(p));
    }
    let p = rpassword::prompt_password(prompt).map_err(VaultError::Io)?;
    Ok(Zeroizing::new(p))
}

fn read_password_from_stdin() -> VaultResult<Zeroizing<String>> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(VaultError::Io)?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(Zeroizing::new(line))
}

fn spawn_detached_mount(
    vault_dir: &Path,
    mountpoint: &Path,
    auto_lock_mins: u64,
    password: &str,
) -> VaultResult<()> {
    let exe = std::env::current_exe().map_err(VaultError::Io)?;
    let mut cmd = ProcessCommand::new(exe);
    cmd.arg("mount")
        .arg(vault_dir)
        .arg(mountpoint)
        .arg("--auto-lock-mins")
        .arg(auto_lock_mins.to_string())
        .arg("--daemon")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(VaultError::Io)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(password.as_bytes()).map_err(VaultError::Io)?;
        stdin.write_all(b"\n").map_err(VaultError::Io)?;
        stdin.flush().map_err(VaultError::Io)?;
    }
    Ok(())
}

/// Executes all shared CLI commands and delegates `Mount` to the platform-specific OS mount adapter.
pub fn run_cli<F>(mount_handler: F) -> VaultResult<()>
where
    F: FnOnce(Arc<VaultSession>, &Path) -> VaultResult<()>,
{
    let cli = ProcellaCli::parse();
    match cli.command {
        Command::Init {
            vault_dir,
            cipher,
            block_size,
            pqc,
            duress_password,
            password,
            fast_kdf,
        } => {
            let pwd = read_password(password, "New vault password: ")?;
            let session = VaultSession::new_locked(None);
            if pqc {
                let argon2 = if fast_kdf {
                    Argon2Config::FAST_TEST
                } else {
                    Argon2Config::PRODUCTION
                };
                session.create_pqc_and_unlock(
                    &vault_dir,
                    &pwd,
                    duress_password.as_deref(),
                    block_size,
                    argon2,
                )?;
                session.lock();
                println!(
                    "Initialized Procella PQC vault at {} (ML-KEM-1024 + Classic McEliece 8192128 + Cascade AEAD, block_size: {} B, duress: {})",
                    vault_dir.display(),
                    block_size,
                    if duress_password.is_some() { "enabled" } else { "disabled" }
                );
            } else {
                let cipher_kind = CryFsCipherKind::from_name(&cipher)?;
                let kdf = if fast_kdf {
                    ScryptParams::fast_test()
                } else {
                    ScryptParams::default_production()
                };
                session.create_and_unlock(&vault_dir, &pwd, cipher_kind, block_size, &kdf)?;
                session.lock();
                println!(
                    "Initialized CryFS vault at {} (cipher: {}, block_size: {} B)",
                    vault_dir.display(),
                    cipher_kind.as_name(),
                    block_size
                );
            }
            Ok(())
        }
        Command::Passwd {
            vault_dir,
            old_password,
            new_password,
        } => {
            let old_pw = read_password(old_password, "Current vault password: ")?;
            let new_pw = read_password(new_password, "New vault password: ")?;
            CryFsVirtualFs::change_password(&vault_dir, &old_pw, &new_pw)?;
            println!("Password updated for {}", vault_dir.display());
            Ok(())
        }
        Command::Ls {
            vault_dir,
            path,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            let entries = session.readdir(&path)?;
            for e in entries {
                let tag = match e.kind {
                    NodeKind::Directory => "[DIR] ",
                    NodeKind::File => "[FILE]",
                    NodeKind::Symlink => "[LINK]",
                };
                println!("{tag} {}", e.name);
            }
            session.lock();
            Ok(())
        }
        Command::Mkdir {
            vault_dir,
            path,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            session.mkdir(&path, 0o755)?;
            session.lock();
            println!("Created directory {path}");
            Ok(())
        }
        Command::Put {
            vault_dir,
            local_src,
            vault_dst,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let data = fs::read(&local_src)?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            match session.create_file(&vault_dst, 0o644) {
                Ok(()) => {}
                Err(VaultError::AlreadyExists(_)) => session.truncate(&vault_dst, 0)?,
                Err(e) => return Err(e),
            }
            session.write_at(&vault_dst, 0, &data)?;
            session.lock();
            println!("Stored {} bytes -> {vault_dst}", data.len());
            Ok(())
        }
        Command::Get {
            vault_dir,
            vault_src,
            local_dst,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            let attr = session.stat(&vault_src)?;
            let mut buf = vec![0u8; attr.size as usize];
            let n = session.read_at(&vault_src, 0, &mut buf)?;
            buf.truncate(n);
            fs::write(&local_dst, &buf)?;
            session.lock();
            println!("Exported {n} bytes -> {}", local_dst.display());
            Ok(())
        }
        Command::Mv {
            vault_dir,
            from,
            to,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            session.rename(&from, &to)?;
            session.lock();
            println!("Moved {from} -> {to}");
            Ok(())
        }
        Command::Rm {
            vault_dir,
            path,
            dir,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            if dir {
                session.rmdir(&path)?;
            } else {
                session.unlink(&path)?;
            }
            session.lock();
            println!("Removed {path}");
            Ok(())
        }
        Command::Stat {
            vault_dir,
            path,
            password,
        } => {
            let pwd = read_password(password, "Vault password: ")?;
            let session = VaultSession::new_locked(None);
            session.unlock(&vault_dir, &pwd)?;
            let attr = session.stat(&path)?;
            println!("Path: {path}");
            println!("Kind: {:?}", attr.kind);
            println!("Size: {} bytes", attr.size);
            println!("Mode: {:o}", attr.mode);
            session.lock();
            Ok(())
        }
        Command::Mount {
            vault_dir,
            mountpoint,
            auto_lock_mins,
            foreground,
            daemon,
            password,
        } => {
            if !foreground && !daemon {
                // Validate credentials synchronously before releasing the shell
                let pwd = read_password(password, "Vault password: ")?;
                let check_session = VaultSession::new_locked(None);
                check_session.unlock(&vault_dir, &pwd)?;
                check_session.lock();

                spawn_detached_mount(&vault_dir, &mountpoint, auto_lock_mins, &pwd)?;
                println!(
                    "Mounted {} at {} in background (auto-lock: {} min). Use the system tray icon to manage or lock.",
                    vault_dir.display(),
                    mountpoint.display(),
                    if auto_lock_mins == 0 {
                        "disabled".to_string()
                    } else {
                        auto_lock_mins.to_string()
                    }
                );
                return Ok(());
            }

            let pwd = if daemon {
                read_password_from_stdin()?
            } else {
                read_password(password, "Vault password: ")?
            };
            let auto_lock = if auto_lock_mins == 0 {
                None
            } else {
                Some(Duration::from_secs(auto_lock_mins * 60))
            };
            let session = Arc::new(VaultSession::new_locked(auto_lock));
            session.unlock(&vault_dir, &pwd)?;
            mount_handler(session, &mountpoint)
        }
    }
}
