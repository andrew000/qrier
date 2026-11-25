//! Довгострокова ідентичність вузла: ключі підпису й KEM, Node ID.

use core::fmt;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::hash::tagged;
use crate::kem::{AuthKemPublicKey, AuthKemSecretKey};
use crate::sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey, SigDomain};

/// Адреса вузла: тегований SHA-256 відкритої ідентичності (`qrier 2026-11-25 node-id v1`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; Self::LEN]);

impl NodeId {
    /// Довжина Node ID.
    pub const LEN: usize = 32;

    /// Створює Node ID із байтів. Походження значення перевіряє викликач.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Байти Node ID.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeId(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

/// Мітка тегованого хешу `node_id`.
const CONTEXT_NODE_ID: &str = "qrier 2026-11-25 node-id v1";

/// Публічна частина ідентичності: ключ підпису (1984 байти) ‖ ключ X-Wing (1216) ‖ ключ X25519
/// автентифікації (32), разом 3232 байти.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    verifying: HybridVerifyingKey,
    kem: AuthKemPublicKey,
    node_id: NodeId,
}

impl IdentityPublic {
    /// Довжина закодованої публічної ідентичності.
    pub const LEN: usize = HybridVerifyingKey::LEN + AuthKemPublicKey::LEN;

    fn new(verifying: HybridVerifyingKey, kem: AuthKemPublicKey) -> Self {
        let node_id = NodeId(tagged(
            CONTEXT_NODE_ID,
            &[&verifying.to_bytes(), &kem.to_bytes()],
        ));
        Self {
            verifying,
            kem,
            node_id,
        }
    }

    /// Розбирає публічну ідентичність і обчислює її Node ID.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини, [`CryptoError::InvalidKey`],
    /// якщо один із ключів не пройшов перевірку.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let (verifying, kem) = bytes.split_at(HybridVerifyingKey::LEN);
        Ok(Self::new(
            HybridVerifyingKey::from_bytes(verifying)?,
            AuthKemPublicKey::from_bytes(kem)?,
        ))
    }

    /// Кодує публічну ідентичність.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..HybridVerifyingKey::LEN].copy_from_slice(&self.verifying.to_bytes());
        out[HybridVerifyingKey::LEN..].copy_from_slice(&self.kem.to_bytes());
        out
    }

    /// Node ID цієї ідентичності.
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Довгостроковий відкритий ключ KEM і автентифікації.
    #[must_use]
    pub const fn kem_public(&self) -> &AuthKemPublicKey {
        &self.kem
    }

    /// Перевіряє гібридний підпис. Успіх вимагає коректності обох компонентів.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Signature`], якщо підпис недійсний.
    pub fn verify(
        &self,
        domain: SigDomain,
        msg: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        self.verifying.verify(domain, &self.node_id, msg, signature)
    }
}

impl fmt::Debug for IdentityPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityPublic")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

/// Довгострокові секретні ключі вузла. Зберігаються лише у формі зерна (128 байтів).
///
/// # Приклад
///
/// ```
/// use qrier_crypto::{IdentityKeys, IdentityPublic, SigDomain};
/// use rand_core::UnwrapErr;
///
/// let mut rng = UnwrapErr(getrandom::SysRng);
/// let keys = IdentityKeys::generate(&mut rng);
/// let signature = keys.sign(SigDomain::PreKeyBundle, b"bundle", &mut rng)?;
///
/// let public = IdentityPublic::from_bytes(&keys.public().to_bytes())?;
/// assert_eq!(public.node_id(), keys.node_id());
/// public.verify(SigDomain::PreKeyBundle, b"bundle", &signature)?;
/// assert!(public.verify(SigDomain::GroupOp, b"bundle", &signature).is_err());
/// # Ok::<(), qrier_crypto::CryptoError>(())
/// ```
///
/// Копіювання заборонено:
///
/// ```compile_fail
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<qrier_crypto::IdentityKeys>();
/// ```
pub struct IdentityKeys {
    signing: HybridSigningKey,
    kem: AuthKemSecretKey,
    public: IdentityPublic,
}

impl IdentityKeys {
    /// Довжина зерна: підпис 64 байти + X-Wing 32 + X25519 автентифікації 32.
    pub const SEED_LEN: usize = HybridSigningKey::SEED_LEN + AuthKemSecretKey::SEED_LEN;

    /// Створює нову ідентичність.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; Self::SEED_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// Відновлює ідентичність із зерна.
    #[must_use]
    pub fn from_seed(seed: &[u8; Self::SEED_LEN]) -> Self {
        let mut signing_seed = Zeroizing::new([0u8; HybridSigningKey::SEED_LEN]);
        signing_seed.copy_from_slice(&seed[..HybridSigningKey::SEED_LEN]);
        let mut kem_seed = Zeroizing::new([0u8; AuthKemSecretKey::SEED_LEN]);
        kem_seed.copy_from_slice(&seed[HybridSigningKey::SEED_LEN..]);

        let signing = HybridSigningKey::from_seed(&signing_seed);
        let kem = AuthKemSecretKey::from_seed(&kem_seed);
        let public = IdentityPublic::new(signing.verifying_key().clone(), kem.public_key().clone());
        Self {
            signing,
            kem,
            public,
        }
    }

    /// Копія зерна для збереження. Очищається при знищенні.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; Self::SEED_LEN]> {
        let mut seed = Zeroizing::new([0u8; Self::SEED_LEN]);
        seed[..HybridSigningKey::SEED_LEN].copy_from_slice(self.signing.seed());
        seed[HybridSigningKey::SEED_LEN..].copy_from_slice(&*self.kem.to_seed());
        seed
    }

    /// Публічна частина ідентичності.
    #[must_use]
    pub const fn public(&self) -> &IdentityPublic {
        &self.public
    }

    /// Node ID цієї ідентичності.
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.public.node_id
    }

    /// Довгостроковий секретний ключ KEM і автентифікації.
    #[must_use]
    pub const fn kem_secret(&self) -> &AuthKemSecretKey {
        &self.kem
    }

    /// Створює гібридний підпис для одного з дозволених доменів.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::SigningFailed`], якщо не вдалося створити компонент ML-DSA.
    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        domain: SigDomain,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<HybridSignature, CryptoError> {
        self.signing.sign(domain, &self.public.node_id, msg, rng)
    }
}

impl fmt::Debug for IdentityKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKeys([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const ED_SIG: usize = 64;

    fn identity(label: &[u8]) -> (IdentityKeys, TestRng) {
        let mut rng = TestRng::new(label);
        (IdentityKeys::generate(&mut rng), rng)
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(HybridVerifyingKey::LEN, 1984);
        assert_eq!(HybridSignature::LEN, 3373);
        assert_eq!(IdentityPublic::LEN, 3232);
        assert_eq!(IdentityKeys::SEED_LEN, 128);
    }

    #[test]
    fn signature_round_trip_in_every_domain() {
        let (keys, mut rng) = identity(b"domains");
        for domain in [
            SigDomain::PreKeyBundle,
            SigDomain::GroupOp,
            SigDomain::ChannelPost,
        ] {
            let signature = keys.sign(domain, b"message", &mut rng).unwrap();
            keys.public()
                .verify(domain, b"message", &signature)
                .unwrap();
        }
    }

    #[test]
    fn wrong_domain_or_message_is_rejected() {
        let (keys, mut rng) = identity(b"wrong");
        let signature = keys.sign(SigDomain::GroupOp, b"message", &mut rng).unwrap();
        let public = keys.public();
        assert_eq!(
            public.verify(SigDomain::ChannelPost, b"message", &signature),
            Err(CryptoError::Signature)
        );
        assert_eq!(
            public.verify(SigDomain::GroupOp, b"other", &signature),
            Err(CryptoError::Signature)
        );
    }

    /// Обидва компоненти обов'язкові: пошкодження будь-якого дає помилку.
    #[test]
    fn corrupting_either_component_is_rejected() {
        let (keys, mut rng) = identity(b"components");
        let signature = keys.sign(SigDomain::PreKeyBundle, b"m", &mut rng).unwrap();
        for position in [0, ED_SIG - 1, ED_SIG, HybridSignature::LEN - 1] {
            let mut bytes = signature.to_bytes();
            bytes[position] ^= 1;
            let bad = HybridSignature::from_bytes(&bytes).unwrap();
            assert_eq!(
                keys.public().verify(SigDomain::PreKeyBundle, b"m", &bad),
                Err(CryptoError::Signature),
                "позиція {position}"
            );
        }
    }

    /// Компонент чужого підпису не можна підставити: прив'язка до Node ID і обох ключів.
    #[test]
    fn components_cannot_be_transplanted_between_identities() {
        let (alice, mut rng) = identity(b"alice");
        let (bob, _) = identity(b"bob");
        let from_alice = alice
            .sign(SigDomain::GroupOp, b"m", &mut rng)
            .unwrap()
            .to_bytes();
        let from_bob = bob
            .sign(SigDomain::GroupOp, b"m", &mut rng)
            .unwrap()
            .to_bytes();

        let mut mixed = from_alice;
        mixed[ED_SIG..].copy_from_slice(&from_bob[ED_SIG..]);
        let mixed = HybridSignature::from_bytes(&mixed).unwrap();
        assert!(
            alice
                .public()
                .verify(SigDomain::GroupOp, b"m", &mixed)
                .is_err()
        );
        assert!(
            bob.public()
                .verify(SigDomain::GroupOp, b"m", &mixed)
                .is_err()
        );
    }

    /// Химера: ключі й підписи Ed25519 від Аліни та ML-DSA від Боба, кожен компонент дійсний
    /// сам по собі. Відхиляється лише завдяки прив'язці до Node ID (ADR-0003).
    #[test]
    fn valid_components_of_different_identities_do_not_combine() {
        let (alice, mut rng) = identity(b"chimera alice");
        let (bob, _) = identity(b"chimera bob");
        let from_alice = alice
            .sign(SigDomain::GroupOp, b"m", &mut rng)
            .unwrap()
            .to_bytes();
        let from_bob = bob
            .sign(SigDomain::GroupOp, b"m", &mut rng)
            .unwrap()
            .to_bytes();

        let mut public = alice.public().to_bytes();
        let bob_public = bob.public().to_bytes();
        public[32..HybridVerifyingKey::LEN]
            .copy_from_slice(&bob_public[32..HybridVerifyingKey::LEN]);
        let chimera = IdentityPublic::from_bytes(&public).unwrap();

        let mut signature = from_alice;
        signature[ED_SIG..].copy_from_slice(&from_bob[ED_SIG..]);
        let signature = HybridSignature::from_bytes(&signature).unwrap();

        assert_eq!(
            chimera.verify(SigDomain::GroupOp, b"m", &signature),
            Err(CryptoError::Signature)
        );
    }

    /// Ідентичність із тим самим ключем Ed25519, але іншим ML-DSA, не приймає чужий підпис.
    #[test]
    fn replacing_one_public_component_breaks_verification() {
        let (keys, mut rng) = identity(b"swap");
        let (other, _) = identity(b"swap other");
        let signature = keys.sign(SigDomain::GroupOp, b"m", &mut rng).unwrap();

        let mut bytes = keys.public().to_bytes();
        let foreign = other.public().to_bytes();
        bytes[32..HybridVerifyingKey::LEN].copy_from_slice(&foreign[32..HybridVerifyingKey::LEN]);
        let swapped = IdentityPublic::from_bytes(&bytes).unwrap();
        assert_ne!(swapped.node_id(), keys.node_id());
        assert!(
            swapped
                .verify(SigDomain::GroupOp, b"m", &signature)
                .is_err()
        );
    }

    /// Підпис ML-DSA є hedged: кожне підписання використовує нову випадковість.
    #[test]
    fn ml_dsa_component_is_randomized() {
        let (keys, mut rng) = identity(b"hedged");
        let first = keys
            .sign(SigDomain::GroupOp, b"m", &mut rng)
            .unwrap()
            .to_bytes();
        let second = keys
            .sign(SigDomain::GroupOp, b"m", &mut rng)
            .unwrap()
            .to_bytes();
        assert_eq!(first[..ED_SIG], second[..ED_SIG]);
        assert_ne!(first[ED_SIG..], second[ED_SIG..]);
    }

    #[test]
    fn node_id_is_the_hash_of_public_keys() {
        let (keys, _) = identity(b"node id");
        let expected = tagged("qrier 2026-11-25 node-id v1", &[&keys.public().to_bytes()]);
        assert_eq!(keys.node_id().as_bytes(), &expected);
    }

    #[test]
    fn seed_and_encoding_round_trip() {
        let (keys, mut rng) = identity(b"seed");
        let restored = IdentityKeys::from_seed(&keys.to_seed());
        assert_eq!(restored.node_id(), keys.node_id());
        let signature = restored.sign(SigDomain::GroupOp, b"m", &mut rng).unwrap();
        let decoded = IdentityPublic::from_bytes(&keys.public().to_bytes()).unwrap();
        decoded
            .verify(SigDomain::GroupOp, b"m", &signature)
            .unwrap();
        assert_eq!(&decoded, keys.public());
    }

    #[test]
    fn invalid_encodings_are_rejected() {
        assert_eq!(
            IdentityPublic::from_bytes(&[0u8; 3231]).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        assert_eq!(
            HybridSignature::from_bytes(&[0u8; 10]).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        // Рядок із 0xFF не є точкою кривої Ed25519.
        assert_eq!(
            IdentityPublic::from_bytes(&[0xffu8; 3232]).unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (keys, _) = identity(b"debug");
        assert_eq!(format!("{keys:?}"), "IdentityKeys([REDACTED])");
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..3500)) {
            let _ = IdentityPublic::from_bytes(&bytes);
            let _ = HybridSignature::from_bytes(&bytes);
        }

        #[test]
        fn arbitrary_signature_is_rejected_without_panic(
            bytes in proptest::collection::vec(any::<u8>(), 3373)
        ) {
            let (keys, _) = identity(b"proptest");
            let signature = HybridSignature::from_bytes(&bytes).unwrap();
            prop_assert!(keys.public().verify(SigDomain::GroupOp, b"m", &signature).is_err());
        }
    }
}
