use classic_mceliece_rust::{
    CRYPTO_CIPHERTEXTBYTES as MC_CT_LEN, CRYPTO_SECRETKEYBYTES as MC_SK_LEN,
    Ciphertext as McCiphertext, PublicKey as McPublicKey, SecretKey as McSecretKey,
    decapsulate_boxed as mc_decapsulate, encapsulate_boxed as mc_encapsulate,
    keypair_boxed as mc_keypair,
};
use ml_kem::{
    Ciphertext as MlKemCiphertext, EncodedSizeUser, KemCore, MlKem1024,
    kem::{Decapsulate, Encapsulate},
};
use rand::rngs::OsRng;
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{SecretBytes, VaultError, VaultResult};

pub const MLKEM_CT_LEN: usize = 1568;
pub const MLKEM_SK_LEN: usize = 3168;
pub const MCELIECE_CT_LEN: usize = MC_CT_LEN;
pub const MCELIECE_SK_LEN: usize = MC_SK_LEN;

/// Public keys used only at vault/slot creation time (never stored inside `procella.vault`).
pub struct HybridPqPublicKey {
    pub mlkem_ek: Vec<u8>,
    pub mceliece_pk: McPublicKey<'static>,
}

/// Secret keys kept encrypted on disk (`procella.pqkey`) and zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridPqSecretKey {
    pub mlkem_dk: Vec<u8>,
    pub mceliece_sk: Vec<u8>,
}

impl HybridPqSecretKey {
    pub fn dummy() -> Self {
        Self {
            mlkem_dk: vec![0u8; MLKEM_SK_LEN],
            mceliece_sk: vec![0u8; MCELIECE_SK_LEN],
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MLKEM_SK_LEN + MCELIECE_SK_LEN));
        out.extend_from_slice(&self.mlkem_dk);
        out.extend_from_slice(&self.mceliece_sk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> VaultResult<Self> {
        if bytes.len() != MLKEM_SK_LEN + MCELIECE_SK_LEN {
            return Err(VaultError::Corrupted(format!(
                "invalid PQ secret key length: expected {}, got {}",
                MLKEM_SK_LEN + MCELIECE_SK_LEN,
                bytes.len()
            )));
        }
        Ok(Self {
            mlkem_dk: bytes[..MLKEM_SK_LEN].to_vec(),
            mceliece_sk: bytes[MLKEM_SK_LEN..].to_vec(),
        })
    }
}

pub struct HybridEncapsulation {
    pub ct_mlkem: [u8; MLKEM_CT_LEN],
    pub ct_mceliece: [u8; MCELIECE_CT_LEN],
    pub shared_secret: SecretBytes<64>,
}

/// Generates a fresh **ML-KEM-1024 + Classic McEliece 8192128** dual-hybrid keypair.
pub fn generate_hybrid_keypair() -> (HybridPqPublicKey, HybridPqSecretKey) {
    let (dk, ek) = MlKem1024::generate(&mut OsRng);
    let mlkem_dk = dk.as_bytes().to_vec();
    let mlkem_ek = ek.as_bytes().to_vec();

    let (mc_pk, mc_sk) = mc_keypair(&mut OsRng);
    let mceliece_sk = mc_sk.as_array().to_vec();

    (
        HybridPqPublicKey {
            mlkem_ek,
            mceliece_pk: mc_pk,
        },
        HybridPqSecretKey {
            mlkem_dk,
            mceliece_sk,
        },
    )
}

/// Encapsulates a 64-byte hybrid shared secret to both ML-KEM-1024 and Classic McEliece 8192128.
pub fn hybrid_encapsulate(pk: &HybridPqPublicKey) -> VaultResult<HybridEncapsulation> {
    let ek_encoded = ml_kem::Encoded::<<MlKem1024 as KemCore>::EncapsulationKey>::try_from(
        pk.mlkem_ek.as_slice(),
    )
    .map_err(|_| VaultError::Corrupted("invalid ML-KEM-1024 encapsulation key".into()))?;
    let ek = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&ek_encoded);

    let (ml_ct, ml_ss) = ek
        .encapsulate(&mut OsRng)
        .map_err(|_| VaultError::Corrupted("ML-KEM-1024 encapsulate failed".into()))?;
    let mut ct_mlkem = [0u8; MLKEM_CT_LEN];
    ct_mlkem.copy_from_slice(ml_ct.as_slice());

    let (mc_ct, mc_ss) = mc_encapsulate(&pk.mceliece_pk, &mut OsRng);
    let mut ct_mceliece = [0u8; MCELIECE_CT_LEN];
    ct_mceliece.copy_from_slice(mc_ct.as_array());

    let shared_secret = combine_kem_secrets(ml_ss.as_slice(), mc_ss.as_array(), &ct_mlkem, &ct_mceliece);
    Ok(HybridEncapsulation {
        ct_mlkem,
        ct_mceliece,
        shared_secret,
    })
}

/// Constant-time dual-hybrid decapsulation (both ML-KEM-1024 and Classic McEliece use IND-CCA2
/// implicit rejection, so invalid ciphertexts yield pseudorandom secrets with no error oracle).
pub fn hybrid_decapsulate(
    sk: &HybridPqSecretKey,
    ct_mlkem: &[u8; MLKEM_CT_LEN],
    ct_mceliece: &[u8; MCELIECE_CT_LEN],
) -> SecretBytes<64> {
    // ML-KEM-1024 decapsulation
    let mut ml_ss_bytes = [0u8; 32];
    if let Ok(dk_encoded) =
        ml_kem::Encoded::<<MlKem1024 as KemCore>::DecapsulationKey>::try_from(sk.mlkem_dk.as_slice())
    {
        let dk = <MlKem1024 as KemCore>::DecapsulationKey::from_bytes(&dk_encoded);
        if let Ok(ct_arr) = MlKemCiphertext::<MlKem1024>::try_from(ct_mlkem.as_slice())
            && let Ok(ss) = dk.decapsulate(&ct_arr)
        {
            ml_ss_bytes.copy_from_slice(ss.as_slice());
        }
    }

    // Classic McEliece 8192128 decapsulation
    let mut mc_ss_bytes = [0u8; 32];
    if let Ok(mut sk_arr) = <[u8; MCELIECE_SK_LEN]>::try_from(sk.mceliece_sk.as_slice()) {
        let mc_sk = McSecretKey::from(&mut sk_arr);
        let mc_ct = McCiphertext::from(*ct_mceliece);
        let ss = mc_decapsulate(&mc_ct, &mc_sk);
        mc_ss_bytes.copy_from_slice(ss.as_array());
    }

    combine_kem_secrets(&ml_ss_bytes, &mc_ss_bytes, ct_mlkem, ct_mceliece)
}

/// Domain-separated SHA3-512 hybrid KEM combiner binding both shared secrets and both ciphertexts.
fn combine_kem_secrets(
    ml_ss: &[u8],
    mc_ss: &[u8],
    ct_mlkem: &[u8; MLKEM_CT_LEN],
    ct_mceliece: &[u8; MCELIECE_CT_LEN],
) -> SecretBytes<64> {
    let mut hasher = Sha3_512::new();
    hasher.update(b"procella/pqc-kem-combiner/v1");
    hasher.update(ml_ss);
    hasher.update(mc_ss);
    hasher.update(ct_mlkem);
    hasher.update(ct_mceliece);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    SecretBytes::new(out)
}
