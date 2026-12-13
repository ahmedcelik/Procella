use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid credentials")]
    InvalidCredentials,

    #[error("vault is locked")]
    Locked,

    #[error("corrupted vault data: {0}")]
    Corrupted(String),

    #[error("unsupported format or cipher: {0}")]
    Unsupported(String),

    #[error("hardware binding error: {0}")]
    HardwareBinding(String),

    #[error("entry not found: {0}")]
    NotFound(String),

    #[error("entry already exists: {0}")]
    AlreadyExists(String),

    #[error("not a directory: {0}")]
    NotADirectory(String),

    #[error("is a directory: {0}")]
    IsADirectory(String),

    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type VaultResult<T> = Result<T, VaultError>;
