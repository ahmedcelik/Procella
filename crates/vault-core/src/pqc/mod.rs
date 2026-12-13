pub mod cascade;
pub mod kem;
pub mod vault;

pub use cascade::{CASCADE_OVERHEAD, CascadeAead};
pub use kem::{HybridPqPublicKey, HybridPqSecretKey, generate_hybrid_keypair};
pub use vault::{
    Argon2Config, PQC_VAULT_MAGIC, PlatformBinding, PqKeystoreTable, PqVaultHeader, SlotRole,
    SoftwareOnlyBinding, UnlockedPqSlot,
};
