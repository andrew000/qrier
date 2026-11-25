//! Гібридний підпис: Ed25519 + ML-DSA-65, обидва компоненти обов'язкові.
//!
//! Обидва алгоритми підписують `"qrier hybrid-sig v1" ‖ domain ‖ node_id ‖ msg`; ML-DSA
//! додатково отримує контекст FIPS 204 `"qrier-hybrid-v1"`. Прив'язка до `node_id` об'єднує
//! обидва публічні ключі, тому компонент не можна відділити чи перенести на іншу комбінацію
//! ключів (ADR-0003).
//!
//! Домен задано переліком [`SigDomain`], тому підписати цим ключем повідомлення API
//! не дозволяє на рівні типів (deniability, `AGENTS.md` §3).

use core::fmt;

use ed25519_dalek::Signer as _;
use ml_dsa::signature::Keypair as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use rand_core::CryptoRng;
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;
use crate::identity::NodeId;

const ED25519_PK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
const ML_DSA_VK_LEN: usize = 1952;
const ML_DSA_SIG_LEN: usize = 3309;
const ML_DSA_CONTEXT: &[u8] = b"qrier-hybrid-v1";
const SIGNED_PREFIX: &[u8] = b"qrier hybrid-sig v1";

/// Призначення identity-підпису. Інших застосувань identity-ключа немає.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigDomain {
    /// Pre-key bundle і контактна картка версії 1.
    PreKeyBundle,
    /// Контактна картка версії 2: з окремим ключем `route_hint` (ADR-0102). Окремий домен, щоб підпис картки
    /// однієї версії не перевірявся як підпис іншої.
    PreKeyBundleV2,
    /// Групова операція.
    GroupOp,
    /// Пост каналу.
    ChannelPost,
}

impl SigDomain {
    const fn as_byte(self) -> u8 {
        match self {
            Self::PreKeyBundle => 1,
            Self::GroupOp => 2,
            Self::ChannelPost => 3,
            Self::PreKeyBundleV2 => 4,
        }
    }
}

fn signed_message(domain: SigDomain, node_id: &NodeId, msg: &[u8]) -> Vec<u8> {
    let mut signed = Vec::with_capacity(SIGNED_PREFIX.len() + 1 + NodeId::LEN + msg.len());
    signed.extend_from_slice(SIGNED_PREFIX);
    signed.push(domain.as_byte());
    signed.extend_from_slice(node_id.as_bytes());
    signed.extend_from_slice(msg);
    signed
}

/// Гібридний підпис: Ed25519 (64 байти) ‖ ML-DSA-65 (3309 байтів).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    bytes: [u8; Self::LEN],
}

impl HybridSignature {
    /// Довжина закодованого підпису.
    pub const LEN: usize = ED25519_SIG_LEN + ML_DSA_SIG_LEN;

    /// Розбирає підпис. Правильність компонентів перевіряється лише під час перевірки підпису.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            bytes: bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?,
        })
    }

    /// Байти підпису.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        self.bytes
    }
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignature").finish_non_exhaustive()
    }
}

/// Публічний ключ гібридного підпису: Ed25519 (32 байти) ‖ ML-DSA-65 (1952 байти).
#[derive(Clone)]
pub struct HybridVerifyingKey {
    ed: ed25519_dalek::VerifyingKey,
    ml: ml_dsa::VerifyingKey<MlDsa65>,
    bytes: [u8; Self::LEN],
}

impl HybridVerifyingKey {
    /// Довжина закодованого ключа.
    pub const LEN: usize = ED25519_PK_LEN + ML_DSA_VK_LEN;

    /// Розбирає ключ.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини, [`CryptoError::InvalidKey`],
    /// якщо байти Ed25519 не є точкою кривої.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; Self::LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let (ed, ml) = bytes.split_at(ED25519_PK_LEN);
        let ed: &[u8; ED25519_PK_LEN] = ed.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let ed =
            ed25519_dalek::VerifyingKey::from_bytes(ed).map_err(|_| CryptoError::InvalidKey)?;
        let ml = EncodedVerifyingKey::<MlDsa65>::try_from(ml)
            .map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self {
            ed,
            ml: ml_dsa::VerifyingKey::decode(&ml),
            bytes,
        })
    }

    /// Байти ключа.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        self.bytes
    }

    /// Перевіряє обидва компоненти незалежно від результату першого.
    pub(crate) fn verify(
        &self,
        domain: SigDomain,
        node_id: &NodeId,
        msg: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let signed = signed_message(domain, node_id, msg);
        let (ed_sig, ml_sig) = signature.bytes.split_at(ED25519_SIG_LEN);
        let ed_sig: &[u8; ED25519_SIG_LEN] = ed_sig
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;
        let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig);
        let ed_ok = self.ed.verify_strict(&signed, &ed_sig).is_ok();

        let ml_ok = EncodedSignature::<MlDsa65>::try_from(ml_sig)
            .ok()
            .and_then(|encoded| ml_dsa::Signature::decode(&encoded))
            .is_some_and(|sig| self.ml.verify_with_context(&signed, ML_DSA_CONTEXT, &sig));

        if ed_ok & ml_ok {
            Ok(())
        } else {
            Err(CryptoError::Signature)
        }
    }
}

impl PartialEq for HybridVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for HybridVerifyingKey {}

impl fmt::Debug for HybridVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridVerifyingKey").finish_non_exhaustive()
    }
}

/// Секретний ключ гібридного підпису. Доступний лише через `IdentityKeys`.
pub(crate) struct HybridSigningKey {
    seed: Zeroizing<[u8; Self::SEED_LEN]>,
    ed: ed25519_dalek::SigningKey,
    ml: ml_dsa::SigningKey<MlDsa65>,
    verifying: HybridVerifyingKey,
}

impl HybridSigningKey {
    /// Довжина зерна: Ed25519 32 байти + ML-DSA 32 байти.
    pub(crate) const SEED_LEN: usize = 64;

    pub(crate) fn from_seed(seed: &[u8; Self::SEED_LEN]) -> Self {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(&seed[..32]);
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        ml_seed.copy_from_slice(&seed[32..]);

        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let mut ml_array = ml_dsa::Seed::from(*ml_seed);
        let ml = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_array);
        ml_array.as_mut_slice().zeroize();

        let ed_public = ed.verifying_key();
        let ml_public = ml.verifying_key();
        let mut bytes = [0u8; HybridVerifyingKey::LEN];
        bytes[..ED25519_PK_LEN].copy_from_slice(ed_public.as_bytes());
        bytes[ED25519_PK_LEN..].copy_from_slice(&ml_public.encode());

        Self {
            seed: Zeroizing::new(*seed),
            ed,
            ml,
            verifying: HybridVerifyingKey {
                ed: ed_public,
                ml: ml_public,
                bytes,
            },
        }
    }

    pub(crate) fn seed(&self) -> &[u8; Self::SEED_LEN] {
        &self.seed
    }

    pub(crate) fn verifying_key(&self) -> &HybridVerifyingKey {
        &self.verifying
    }

    /// Ed25519 детермінований за RFC 8032. ML-DSA працює в hedged-режимі FIPS 204.
    pub(crate) fn sign<R: CryptoRng + ?Sized>(
        &self,
        domain: SigDomain,
        node_id: &NodeId,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<HybridSignature, CryptoError> {
        let signed = signed_message(domain, node_id, msg);
        let ed = self.ed.sign(&signed);
        let ml = self
            .ml
            .expanded_key()
            .sign_randomized(&signed, ML_DSA_CONTEXT, rng)
            .map_err(|_| CryptoError::SigningFailed)?;

        let mut bytes = [0u8; HybridSignature::LEN];
        bytes[..ED25519_SIG_LEN].copy_from_slice(&ed.to_bytes());
        bytes[ED25519_SIG_LEN..].copy_from_slice(&ml.encode());
        Ok(HybridSignature { bytes })
    }
}
