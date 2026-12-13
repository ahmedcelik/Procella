use argon2::{Algorithm, Argon2, Params, Version};
use rand::{RngCore, rngs::OsRng};
use sha3::{Digest, Sha3_512};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

use crate::{
    SecretBytes, VaultError, VaultResult,
    cryfs::BlockId,
    pqc::{
        cascade::{CASCADE_OVERHEAD, CascadeAead},
        kem::{
            HybridPqSecretKey, MCELIECE_CT_LEN, MLKEM_CT_LEN, generate_hybrid_keypair,
            hybrid_decapsulate, hybrid_encapsulate,
        },
    },
};

pub const PQC_VAULT_MAGIC: &[u8; 8] = b"PRCLPQC1";
pub const TABLE_BUCKETS: usize = 16;
const SLOT_PAYLOAD_PLAIN_LEN: usize = 96;
const SLOT_PAYLOAD_CT_LEN: usize = SLOT_PAYLOAD_PLAIN_LEN + CASCADE_OVERHEAD; // 164 bytes
const ACTIVE_KECCAK_ROUNDS: u32 = 4096;

/// Hardware binding hook for OS-dedicated partitions (Android StrongBox+AVB, Windows DPAPI+TPM, Linux TPM).
/// Defaults to `SoftwareOnlyBinding` so vaults work portably out of the box without blocking Phase 3.
pub trait PlatformBinding: Send + Sync {
    fn derive_hw_factor(&self, pw_hash: &[u8; 32]) -> VaultResult<SecretBytes<32>>;
}

pub struct SoftwareOnlyBinding;

impl PlatformBinding for SoftwareOnlyBinding {
    fn derive_hw_factor(&self, _pw_hash: &[u8; 32]) -> VaultResult<SecretBytes<32>> {
        Ok(SecretBytes::zeroed())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Config {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Config {
    pub const PRODUCTION: Self = Self {
        m_cost_kib: 65_536, // 64 MiB
        t_cost: 3,
        p_cost: 1,
    };

    pub const FAST_TEST: Self = Self {
        m_cost_kib: 1024, // 1 MiB
        t_cost: 1,
        p_cost: 1,
    };

    pub fn derive32(&self, password: &str, salt: &[u8; 32]) -> VaultResult<SecretBytes<32>> {
        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| VaultError::Corrupted(format!("invalid argon2 params: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), salt, &mut out)
            .map_err(|e| VaultError::Corrupted(format!("argon2id failed: {e}")))?;
        Ok(SecretBytes::new(out))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotRole {
    Normal = 0,
    DuressWipeReal = 1,
}

/// Fixed-size opaque bucket inside `procella.vault`. Unused buckets contain CSPRNG noise.
#[derive(Clone)]
pub struct OpaquePqBucket {
    pub ct_mlkem: [u8; MLKEM_CT_LEN],
    pub ct_mceliece: [u8; MCELIECE_CT_LEN],
    pub wrapped_payload: [u8; SLOT_PAYLOAD_CT_LEN],
}

impl OpaquePqBucket {
    pub const SERIALIZED_LEN: usize = MLKEM_CT_LEN + MCELIECE_CT_LEN + SLOT_PAYLOAD_CT_LEN;

    pub fn random_noise() -> Self {
        let mut ct_mlkem = [0u8; MLKEM_CT_LEN];
        let mut ct_mceliece = [0u8; MCELIECE_CT_LEN];
        let mut wrapped_payload = [0u8; SLOT_PAYLOAD_CT_LEN];
        OsRng.fill_bytes(&mut ct_mlkem);
        OsRng.fill_bytes(&mut ct_mceliece);
        OsRng.fill_bytes(&mut wrapped_payload);
        Self {
            ct_mlkem,
            ct_mceliece,
            wrapped_payload,
        }
    }

    fn conditional_overwrite(&mut self, other: &Self, choice: Choice) {
        for (a, b) in self.ct_mlkem.iter_mut().zip(other.ct_mlkem.iter()) {
            a.conditional_assign(b, choice);
        }
        for (a, b) in self.ct_mceliece.iter_mut().zip(other.ct_mceliece.iter()) {
            a.conditional_assign(b, choice);
        }
        for (a, b) in self
            .wrapped_payload
            .iter_mut()
            .zip(other.wrapped_payload.iter())
        {
            a.conditional_assign(b, choice);
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ct_mlkem);
        out.extend_from_slice(&self.ct_mceliece);
        out.extend_from_slice(&self.wrapped_payload);
    }

    fn read_from(data: &[u8]) -> VaultResult<Self> {
        if data.len() < Self::SERIALIZED_LEN {
            return Err(VaultError::Corrupted("truncated PQ bucket".into()));
        }
        let mut ct_mlkem = [0u8; MLKEM_CT_LEN];
        let mut ct_mceliece = [0u8; MCELIECE_CT_LEN];
        let mut wrapped_payload = [0u8; SLOT_PAYLOAD_CT_LEN];
        ct_mlkem.copy_from_slice(&data[..MLKEM_CT_LEN]);
        ct_mceliece.copy_from_slice(&data[MLKEM_CT_LEN..MLKEM_CT_LEN + MCELIECE_CT_LEN]);
        wrapped_payload.copy_from_slice(&data[MLKEM_CT_LEN + MCELIECE_CT_LEN..Self::SERIALIZED_LEN]);
        Ok(Self {
            ct_mlkem,
            ct_mceliece,
            wrapped_payload,
        })
    }
}

/// Encrypted local PQ secret key table (16 opaque entries matching the 16 vault buckets).
/// Stored alongside `procella.vault` as `procella.pqkey` (or on device local storage).
pub struct PqKeystoreTable {
    pub entries: Vec<Vec<u8>>, // 16 fixed-length encrypted PQ secret keys (unused = CSPRNG)
}

impl PqKeystoreTable {
    const ENTRY_LEN: usize =
        crate::pqc::kem::MLKEM_SK_LEN + crate::pqc::kem::MCELIECE_SK_LEN + CASCADE_OVERHEAD;

    pub fn empty_noise() -> Self {
        let mut entries = Vec::with_capacity(TABLE_BUCKETS);
        for _ in 0..TABLE_BUCKETS {
            let mut noise = vec![0u8; Self::ENTRY_LEN];
            OsRng.fill_bytes(&mut noise);
            entries.push(noise);
        }
        Self { entries }
    }

    pub fn seal_entry(
        &mut self,
        bucket_idx: usize,
        pw_hash: &SecretBytes<32>,
        hw_factor: &SecretBytes<32>,
        sk: &HybridPqSecretKey,
    ) -> VaultResult<()> {
        let key64 = derive_64(b"procella/pqkey-wrap/v1", pw_hash.as_bytes(), hw_factor.as_bytes(), &[]);
        let aead = CascadeAead::from_key_material(key64.as_bytes());
        let plain = sk.to_bytes();
        let ct = aead.encrypt(&plain, b"procella/pqkey/v1")?;
        debug_assert_eq!(ct.len(), Self::ENTRY_LEN);
        self.entries[bucket_idx] = ct;
        Ok(())
    }

    pub fn open_entry(
        &self,
        bucket_idx: usize,
        pw_hash: &SecretBytes<32>,
        hw_factor: &SecretBytes<32>,
    ) -> HybridPqSecretKey {
        let key64 = derive_64(b"procella/pqkey-wrap/v1", pw_hash.as_bytes(), hw_factor.as_bytes(), &[]);
        let aead = CascadeAead::from_key_material(key64.as_bytes());
        aead.decrypt(&self.entries[bucket_idx], b"procella/pqkey/v1")
            .ok()
            .and_then(|raw| HybridPqSecretKey::from_bytes(&raw).ok())
            .unwrap_or_else(HybridPqSecretKey::dummy)
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + TABLE_BUCKETS * Self::ENTRY_LEN);
        out.extend_from_slice(b"PRCLKEY1");
        for e in &self.entries {
            out.extend_from_slice(e);
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> VaultResult<Self> {
        if data.len() != 8 + TABLE_BUCKETS * Self::ENTRY_LEN || &data[..8] != b"PRCLKEY1" {
            return Err(VaultError::Corrupted("invalid procella.pqkey".into()));
        }
        let mut entries = Vec::with_capacity(TABLE_BUCKETS);
        for i in 0..TABLE_BUCKETS {
            let start = 8 + i * Self::ENTRY_LEN;
            entries.push(data[start..start + Self::ENTRY_LEN].to_vec());
        }
        Ok(Self { entries })
    }
}

/// Fixed-size `procella.vault` header with 16 opaque PQ buckets and zero slot-count leakage.
#[derive(Clone)]
pub struct PqVaultHeader {
    pub blocksize_bytes: u64,
    pub argon2: Argon2Config,
    pub vault_salt: [u8; 32],
    pub chaff_nonce: [u8; 32],
    pub buckets: Vec<OpaquePqBucket>,
}

pub struct UnlockedPqSlot {
    pub master_key: SecretBytes<64>,
    pub root_blob: BlockId,
    pub role: SlotRole,
    pub updated_header: PqVaultHeader,
    pub updated_keystore: PqKeystoreTable,
    pub is_duress_triggered: bool,
}

impl PqVaultHeader {
    /// Creates a new Post-Quantum vault (`ML-KEM-1024 + Classic McEliece 8192128 + Cascade AEAD`)
    /// with an optional constant-time Duress password that crypto-shreds the real slot on unlock.
    pub fn create(
        normal_password: &str,
        duress_password: Option<&str>,
        blocksize_bytes: u64,
        argon2: Argon2Config,
        hw: &dyn PlatformBinding,
    ) -> VaultResult<(Self, PqKeystoreTable, SecretBytes<64>, BlockId, Option<BlockId>)> {
        // Choose vault_salt so normal and duress land in distinct buckets (O(1) collision-free)
        let (vault_salt, normal_idx, duress_idx) = loop {
            let mut salt = [0u8; 32];
            OsRng.fill_bytes(&mut salt);
            let n_pw = argon2.derive32(normal_password, &salt)?;
            let n_hw = hw.derive_hw_factor(n_pw.as_bytes())?;
            let n_idx = derive_bucket_idx(&n_pw, &n_hw);

            if let Some(d_pass) = duress_password {
                let d_pw = argon2.derive32(d_pass, &salt)?;
                let d_hw = hw.derive_hw_factor(d_pw.as_bytes())?;
                let d_idx = derive_bucket_idx(&d_pw, &d_hw);
                if d_idx != n_idx {
                    break (salt, n_idx, Some(d_idx));
                }
            } else {
                break (salt, n_idx, None);
            }
        };

        let mut buckets: Vec<OpaquePqBucket> =
            (0..TABLE_BUCKETS).map(|_| OpaquePqBucket::random_noise()).collect();
        let mut keystore = PqKeystoreTable::empty_noise();

        // Pick one unused chaff bucket mask for Normal unlock parity
        let chaff_idx = (0..TABLE_BUCKETS)
            .find(|&i| i != normal_idx && Some(i) != duress_idx)
            .unwrap();
        let chaff_mask: u16 = 1u16 << chaff_idx;
        let real_mask: u16 = 1u16 << normal_idx;

        // 1. Seal Normal slot with fresh ML-KEM-1024 + Classic McEliece 8192128 keypair
        let mut real_mk_bytes = [0u8; 64];
        OsRng.fill_bytes(&mut real_mk_bytes);
        let real_mk = SecretBytes::new(real_mk_bytes);
        let real_root = BlockId::random();

        let (n_pk, n_sk) = generate_hybrid_keypair();
        let n_pw = argon2.derive32(normal_password, &vault_salt)?;
        let n_hw = hw.derive_hw_factor(n_pw.as_bytes())?;
        keystore.seal_entry(normal_idx, &n_pw, &n_hw, &n_sk)?;
        buckets[normal_idx] = seal_pq_bucket(
            &n_pk,
            &n_pw,
            &n_hw,
            &real_mk,
            real_root,
            SlotRole::Normal,
            real_mask,
            chaff_mask,
        )?;

        // 2. Optionally seal Duress slot with its own real PQ keypair + fresh decoy root
        let decoy_root = if let (Some(d_pass), Some(d_idx)) = (duress_password, duress_idx) {
            let mut decoy_mk_bytes = [0u8; 64];
            OsRng.fill_bytes(&mut decoy_mk_bytes);
            let decoy_mk = SecretBytes::new(decoy_mk_bytes);
            let d_root = BlockId::random();

            let (d_pk, d_sk) = generate_hybrid_keypair();
            let d_pw = argon2.derive32(d_pass, &vault_salt)?;
            let d_hw = hw.derive_hw_factor(d_pw.as_bytes())?;
            keystore.seal_entry(d_idx, &d_pw, &d_hw, &d_sk)?;
            buckets[d_idx] = seal_pq_bucket(
                &d_pk,
                &d_pw,
                &d_hw,
                &decoy_mk,
                d_root,
                SlotRole::DuressWipeReal,
                real_mask,
                chaff_mask,
            )?;
            Some(d_root)
        } else {
            None
        };

        let mut chaff_nonce = [0u8; 32];
        OsRng.fill_bytes(&mut chaff_nonce);

        let header = Self {
            blocksize_bytes,
            argon2,
            vault_salt,
            chaff_nonce,
            buckets,
        };
        Ok((header, keystore, real_mk, real_root, decoy_root))
    }

    /// O(1) constant-profile unlock. Executes identical Argon2id + ML-KEM-1024 + Classic McEliece
    /// + Cascade AEAD + branchless header rewrite on Normal and Duress passwords.
    pub fn unlock_o1(
        &self,
        keystore: &PqKeystoreTable,
        password: &str,
        hw: &dyn PlatformBinding,
    ) -> VaultResult<UnlockedPqSlot> {
        // 1. Single O(1) Argon2id + Hardware Factor -> bucket index
        let pw_hash = self.argon2.derive32(password, &self.vault_salt)?;
        let hw_factor = hw.derive_hw_factor(pw_hash.as_bytes()).unwrap_or_else(|_| SecretBytes::zeroed());
        let bucket_idx = derive_bucket_idx(&pw_hash, &hw_factor);
        let bucket = &self.buckets[bucket_idx];

        // 2. Identical PQ decapsulation (ML-KEM-1024 + Classic McEliece 8192128)
        let sk = keystore.open_entry(bucket_idx, &pw_hash, &hw_factor);
        let kem_ss = hybrid_decapsulate(&sk, &bucket.ct_mlkem, &bucket.ct_mceliece);
        let kek = derive_64(
            b"procella/pq-slot-kek/v1",
            pw_hash.as_bytes(),
            hw_factor.as_bytes(),
            kem_ss.as_bytes(),
        );

        let aead = CascadeAead::from_key_material(kek.as_bytes());
        let plain = match aead.decrypt(&bucket.wrapped_payload, b"procella/pq-slot/v1") {
            Ok(p) if p.len() == SLOT_PAYLOAD_PLAIN_LEN => p,
            _ => {
                active_keccak_tail(ACTIVE_KECCAK_ROUNDS);
                return Err(VaultError::InvalidCredentials);
            }
        };

        // Parse fixed 96-byte payload:
        // master_key(64) || root_blob(16) || role(1) || reserved(11) || real_mask(2) || chaff_mask(2)
        let mut mk = [0u8; 64];
        mk.copy_from_slice(&plain[0..64]);
        let root_blob = BlockId::from_slice(&plain[64..80])?;
        let role_byte = plain[80];
        let real_mask = u16::from_le_bytes(plain[92..94].try_into().unwrap());
        let chaff_mask = u16::from_le_bytes(plain[94..96].try_into().unwrap());

        let is_duress = Choice::from(u8::from(role_byte == SlotRole::DuressWipeReal as u8));
        let overwrite_mask = u16::conditional_select(&chaff_mask, &real_mask, is_duress);

        // 3. Branchless header + keystore rewrite (Normal refreshes chaff; Duress shreds real slot!)
        let mut next_header = self.clone();
        let mut next_keystore = PqKeystoreTable {
            entries: keystore.entries.clone(),
        };
        for i in 0..TABLE_BUCKETS {
            let shred = Choice::from(((overwrite_mask >> i) & 1) as u8);
            let noise_bucket = OpaquePqBucket::random_noise();
            next_header.buckets[i].conditional_overwrite(&noise_bucket, shred);

            let mut noise_key = vec![0u8; PqKeystoreTable::ENTRY_LEN];
            OsRng.fill_bytes(&mut noise_key);
            for (a, b) in next_keystore.entries[i].iter_mut().zip(noise_key.iter()) {
                a.conditional_assign(b, shred);
            }
        }
        OsRng.fill_bytes(&mut next_header.chaff_nonce);

        // Active constant-power tail (prevents C-state voltage drop side-channel)
        active_keccak_tail(ACTIVE_KECCAK_ROUNDS);

        Ok(UnlockedPqSlot {
            master_key: SecretBytes::new(mk),
            root_blob,
            role: if bool::from(is_duress) {
                SlotRole::DuressWipeReal
            } else {
                SlotRole::Normal
            },
            updated_header: next_header,
            updated_keystore: next_keystore,
            is_duress_triggered: bool::from(is_duress),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(92 + TABLE_BUCKETS * OpaquePqBucket::SERIALIZED_LEN);
        out.extend_from_slice(PQC_VAULT_MAGIC);
        out.extend_from_slice(&self.blocksize_bytes.to_le_bytes());
        out.extend_from_slice(&self.argon2.m_cost_kib.to_le_bytes());
        out.extend_from_slice(&self.argon2.t_cost.to_le_bytes());
        out.extend_from_slice(&self.argon2.p_cost.to_le_bytes());
        out.extend_from_slice(&self.vault_salt);
        out.extend_from_slice(&self.chaff_nonce);
        for b in &self.buckets {
            b.write_to(&mut out);
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> VaultResult<Self> {
        let fixed_hdr = 8 + 8 + 12 + 32 + 32; // 92 bytes
        let expected = fixed_hdr + TABLE_BUCKETS * OpaquePqBucket::SERIALIZED_LEN;
        if data.len() != expected || &data[..8] != PQC_VAULT_MAGIC {
            return Err(VaultError::Corrupted("invalid procella.vault header".into()));
        }
        let blocksize_bytes = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let argon2 = Argon2Config {
            m_cost_kib: u32::from_le_bytes(data[16..20].try_into().unwrap()),
            t_cost: u32::from_le_bytes(data[20..24].try_into().unwrap()),
            p_cost: u32::from_le_bytes(data[24..28].try_into().unwrap()),
        };
        let mut vault_salt = [0u8; 32];
        let mut chaff_nonce = [0u8; 32];
        vault_salt.copy_from_slice(&data[28..60]);
        chaff_nonce.copy_from_slice(&data[60..92]);

        let mut buckets = Vec::with_capacity(TABLE_BUCKETS);
        for i in 0..TABLE_BUCKETS {
            let start = fixed_hdr + i * OpaquePqBucket::SERIALIZED_LEN;
            buckets.push(OpaquePqBucket::read_from(&data[start..])?);
        }
        Ok(Self {
            blocksize_bytes,
            argon2,
            vault_salt,
            chaff_nonce,
            buckets,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_pq_bucket(
    pk: &crate::pqc::kem::HybridPqPublicKey,
    pw_hash: &SecretBytes<32>,
    hw_factor: &SecretBytes<32>,
    master_key: &SecretBytes<64>,
    root_blob: BlockId,
    role: SlotRole,
    real_mask: u16,
    chaff_mask: u16,
) -> VaultResult<OpaquePqBucket> {
    let enc = hybrid_encapsulate(pk)?;
    let kek = derive_64(
        b"procella/pq-slot-kek/v1",
        pw_hash.as_bytes(),
        hw_factor.as_bytes(),
        enc.shared_secret.as_bytes(),
    );
    let mut plain = Zeroizing::new([0u8; SLOT_PAYLOAD_PLAIN_LEN]);
    plain[0..64].copy_from_slice(master_key.as_bytes());
    plain[64..80].copy_from_slice(root_blob.as_bytes());
    plain[80] = role as u8;
    plain[92..94].copy_from_slice(&real_mask.to_le_bytes());
    plain[94..96].copy_from_slice(&chaff_mask.to_le_bytes());

    let aead = CascadeAead::from_key_material(kek.as_bytes());
    let ct = aead.encrypt(&*plain, b"procella/pq-slot/v1")?;
    let mut wrapped_payload = [0u8; SLOT_PAYLOAD_CT_LEN];
    wrapped_payload.copy_from_slice(&ct);

    Ok(OpaquePqBucket {
        ct_mlkem: enc.ct_mlkem,
        ct_mceliece: enc.ct_mceliece,
        wrapped_payload,
    })
}

fn derive_bucket_idx(pw_hash: &SecretBytes<32>, hw_factor: &SecretBytes<32>) -> usize {
    let mut hasher = Sha3_512::new();
    hasher.update(b"procella/pq-bucket-idx/v1");
    hasher.update(pw_hash.as_bytes());
    hasher.update(hw_factor.as_bytes());
    let digest = hasher.finalize();
    (digest[0] as usize) % TABLE_BUCKETS
}

fn derive_64(domain: &[u8], a: &[u8], b: &[u8], c: &[u8]) -> SecretBytes<64> {
    let mut hasher = Sha3_512::new();
    hasher.update(domain);
    hasher.update(a);
    hasher.update(b);
    hasher.update(c);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    SecretBytes::new(out)
}

/// Active branchless Keccak-f[1600] sponge rounds to avoid idle C-state power/voltage drops.
fn active_keccak_tail(rounds: u32) {
    let mut state = [0u64; 25];
    for r in 0..rounds {
        state[0] ^= r as u64;
        keccak::f1600(&mut state);
    }
    core::hint::black_box(&state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_hybrid_normal_and_duress_shred_lifecycle() {
        let hw = SoftwareOnlyBinding;
        let (header, keystore, real_mk, real_root, decoy_root) = PqVaultHeader::create(
            "real-vault-password",
            Some("duress-panic-password"),
            4 * 1024 * 1024,
            Argon2Config::FAST_TEST,
            &hw,
        )
        .unwrap();
        let decoy_root = decoy_root.unwrap();

        // Serialize / deserialize roundtrip
        let hdr_bytes = header.serialize();
        let ks_bytes = keystore.serialize();
        let hdr2 = PqVaultHeader::deserialize(&hdr_bytes).unwrap();
        let ks2 = PqKeystoreTable::deserialize(&ks_bytes).unwrap();

        // 1. Wrong password fails
        assert!(hdr2.unlock_o1(&ks2, "wrong-password", &hw).is_err());

        // 2. Normal password unlocks real root + real master key
        let normal = hdr2.unlock_o1(&ks2, "real-vault-password", &hw).unwrap();
        assert_eq!(normal.role, SlotRole::Normal);
        assert!(!normal.is_duress_triggered);
        assert_eq!(normal.root_blob, real_root);
        assert_eq!(normal.master_key.as_bytes(), real_mk.as_bytes());

        // Normal unlock preserved real slot in updated_header
        let normal_again = normal
            .updated_header
            .unlock_o1(&normal.updated_keystore, "real-vault-password", &hw)
            .unwrap();
        assert_eq!(normal_again.root_blob, real_root);

        // 3. Duress password succeeds silently with decoy root AND shreds real slot!
        let duress = normal_again
            .updated_header
            .unlock_o1(&normal_again.updated_keystore, "duress-panic-password", &hw)
            .unwrap();
        assert_eq!(duress.role, SlotRole::DuressWipeReal);
        assert!(duress.is_duress_triggered);
        assert_eq!(duress.root_blob, decoy_root);

        // 4. After duress header is persisted, real password is PERMANENTLY dead!
        assert!(
            duress
                .updated_header
                .unlock_o1(&duress.updated_keystore, "real-vault-password", &hw)
                .is_err()
        );
    }
}
