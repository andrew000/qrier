//! Ключі ідентичності й pre-key: X-Wing для конфіденційності ([`crate::xwing`]) і окремий статичний ключ
//! X25519 для deniable-автентифікації ініціатора (рішення власника 2026-11-25, питання 1 дослідження
//! `docs/research/crypto-v2.md`). Ключі розділені: X25519 усередині X-Wing ніде поза X-Wing не
//! використовується.
//!
//! ```text
//! AuthKemPublicKey = xwing_ek (1216) ‖ auth_x25519 (32)          // 1248
//! AuthKemSecretKey = xwing_seed (32) ‖ auth_x25519_seed (32)     // 64
//! ```
//!
//! Тут же — обмін X25519 з перевіркою з обох боків і допоміжні функції PQ-кроку ratchet на X-Wing.

use core::fmt;

use rand_core::CryptoRng;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::xwing::{
    HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, SharedSecret, check_x25519_public,
};

pub use crate::xwing::X25519_LEN;

/// Довжина відкритого ключа X-Wing у заголовку ratchet.
pub(crate) const XWING_EK_LEN: usize = HybridKemPublicKey::LEN;
/// Довжина шифротексту X-Wing у заголовку ratchet.
pub(crate) const XWING_CT_LEN: usize = HybridCiphertext::LEN;
/// Довжина зерна X-Wing у стані ratchet.
pub(crate) const XWING_SEED_LEN: usize = HybridKemSecretKey::SEED_LEN;

/// Відкритий ключ X25519 для секретного.
pub(crate) fn x25519_public(secret: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    X25519Public::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Обмін X25519. Чужий ключ має бути канонічним і не малого порядку ([`check_x25519_public`]), а
/// нульовий результат — помилка (RFC 7748 §6.1): обидва боки відмовляють однаково.
///
/// # Помилки
///
/// [`CryptoError::InvalidKey`] за поганого ключа, [`CryptoError::KemFailure`] за нульового результату.
pub(crate) fn x25519_dh(
    secret: &[u8; X25519_LEN],
    public: &[u8; X25519_LEN],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    check_x25519_public(public)?;
    let shared = StaticSecret::from(*secret).diffie_hellman(&X25519Public::from(*public));
    if shared.was_contributory() {
        Ok(Zeroizing::new(*shared.as_bytes()))
    } else {
        Err(CryptoError::KemFailure)
    }
}

/// Відкритий ключ X-Wing із зерна (PQ-крок ratchet).
pub(crate) fn xwing_ek_from_seed(seed: &[u8; XWING_SEED_LEN]) -> [u8; XWING_EK_LEN] {
    HybridKemSecretKey::from_seed(seed).public_key().to_bytes()
}

/// Перевіряє відкритий ключ X-Wing від співрозмовника.
pub(crate) fn xwing_check_ek(ek: &[u8; XWING_EK_LEN]) -> Result<(), CryptoError> {
    HybridKemPublicKey::from_bytes(ek).map(|_| ())
}

/// Інкапсуляція X-Wing на байти ключа.
pub(crate) fn xwing_encapsulate<R: CryptoRng + ?Sized>(
    ek: &[u8; XWING_EK_LEN],
    rng: &mut R,
) -> Result<([u8; XWING_CT_LEN], SharedSecret), CryptoError> {
    let (ct, shared) = HybridKemPublicKey::from_bytes(ek)?.encapsulate(rng)?;
    Ok((ct.to_bytes(), shared))
}

/// Декапсуляція X-Wing за зерном.
pub(crate) fn xwing_decapsulate(
    seed: &[u8; XWING_SEED_LEN],
    ct: &[u8; XWING_CT_LEN],
) -> Result<SharedSecret, CryptoError> {
    HybridKemSecretKey::from_seed(seed).decapsulate(&HybridCiphertext::from_bytes(ct)?)
}

/// Відкритий ключ ідентичності чи pre-key: X-Wing і окремий ключ X25519 автентифікації.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthKemPublicKey {
    kem: HybridKemPublicKey,
    auth: [u8; X25519_LEN],
}

impl AuthKemPublicKey {
    /// Довжина закодованого ключа.
    pub const LEN: usize = HybridKemPublicKey::LEN + X25519_LEN;

    /// Розбирає ключ: X-Wing перевіряє [`HybridKemPublicKey::from_bytes`], ключ автентифікації —
    /// [`check_x25519_public`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини, [`CryptoError::InvalidKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let (kem, auth) = bytes.split_at(HybridKemPublicKey::LEN);
        let auth: [u8; X25519_LEN] = auth.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        check_x25519_public(&auth)?;
        Ok(Self {
            kem: HybridKemPublicKey::from_bytes(kem)?,
            auth,
        })
    }

    /// Кодує ключ: `xwing_ek ‖ auth_x25519`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..HybridKemPublicKey::LEN].copy_from_slice(&self.kem.to_bytes());
        out[HybridKemPublicKey::LEN..].copy_from_slice(&self.auth);
        out
    }

    /// Ключ X-Wing.
    #[must_use]
    pub const fn kem(&self) -> &HybridKemPublicKey {
        &self.kem
    }

    /// Відкритий ключ X25519 автентифікації.
    #[must_use]
    pub const fn auth_bytes(&self) -> &[u8; X25519_LEN] {
        &self.auth
    }

    /// Інкапсулює спільний секрет на ключ X-Wing.
    ///
    /// # Помилки
    ///
    /// Як у [`HybridKemPublicKey::encapsulate`].
    pub fn encapsulate<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(HybridCiphertext, SharedSecret), CryptoError> {
        self.kem.encapsulate(rng)
    }
}

impl fmt::Debug for AuthKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthKemPublicKey").finish_non_exhaustive()
    }
}

/// Секретний ключ ідентичності чи pre-key. Зберігається лише як зерно (64 байти). Копіювання заборонено;
/// `Debug` не показує вмісту.
///
/// ```compile_fail
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<qrier_crypto::kem::AuthKemSecretKey>();
/// ```
pub struct AuthKemSecretKey {
    kem: HybridKemSecretKey,
    auth: Zeroizing<[u8; X25519_LEN]>,
    public: AuthKemPublicKey,
}

/// Ключ X-Wing затирає себе сам ([`HybridKemSecretKey`]), ключ X25519 — `Zeroizing`.
impl zeroize::ZeroizeOnDrop for AuthKemSecretKey {}

impl AuthKemSecretKey {
    /// Довжина зерна: X-Wing 32 байти + X25519 32 байти.
    pub const SEED_LEN: usize = HybridKemSecretKey::SEED_LEN + X25519_LEN;

    /// Новий ключ.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; Self::SEED_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// Ключ із зерна.
    #[must_use]
    pub fn from_seed(seed: &[u8; Self::SEED_LEN]) -> Self {
        let mut kem_seed = Zeroizing::new([0u8; HybridKemSecretKey::SEED_LEN]);
        kem_seed.copy_from_slice(&seed[..HybridKemSecretKey::SEED_LEN]);
        let mut auth = Zeroizing::new([0u8; X25519_LEN]);
        auth.copy_from_slice(&seed[HybridKemSecretKey::SEED_LEN..]);
        let kem = HybridKemSecretKey::from_seed(&kem_seed);
        let public = AuthKemPublicKey {
            kem: kem.public_key().clone(),
            auth: x25519_public(&auth),
        };
        Self { kem, auth, public }
    }

    /// Копія зерна для збереження. Очищається при знищенні.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; Self::SEED_LEN]> {
        let mut seed = Zeroizing::new([0u8; Self::SEED_LEN]);
        seed[..HybridKemSecretKey::SEED_LEN].copy_from_slice(&*self.kem.to_seed());
        seed[HybridKemSecretKey::SEED_LEN..].copy_from_slice(&*self.auth);
        seed
    }

    /// Відповідний відкритий ключ.
    #[must_use]
    pub const fn public_key(&self) -> &AuthKemPublicKey {
        &self.public
    }

    /// Секретний ключ X25519 автентифікації.
    pub(crate) fn auth_secret(&self) -> Zeroizing<[u8; X25519_LEN]> {
        Zeroizing::new(*self.auth)
    }

    /// Декапсулює спільний секрет X-Wing.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::KemFailure`], якщо секрет X25519 у X-Wing нульовий.
    pub fn decapsulate(&self, ct: &HybridCiphertext) -> Result<SharedSecret, CryptoError> {
        self.kem.decapsulate(ct)
    }
}

impl fmt::Debug for AuthKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthKemSecretKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    fn key(label: &[u8]) -> (AuthKemSecretKey, TestRng) {
        let mut rng = TestRng::new(label);
        (AuthKemSecretKey::generate(&mut rng), rng)
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(AuthKemPublicKey::LEN, 1248);
        assert_eq!(AuthKemSecretKey::SEED_LEN, 64);
        assert_eq!(XWING_EK_LEN, 1216);
        assert_eq!(XWING_CT_LEN, 1120);
        assert_eq!(XWING_SEED_LEN, 32);
    }

    #[test]
    fn encapsulate_decapsulate_and_encodings_round_trip() {
        let (sk, mut rng) = key(b"auth kem");
        let pk = AuthKemPublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        assert_eq!(&pk, sk.public_key());
        let (ct, a) = pk.encapsulate(&mut rng).unwrap();
        assert_eq!(sk.decapsulate(&ct).unwrap().as_bytes(), a.as_bytes());
        let restored = AuthKemSecretKey::from_seed(&sk.to_seed());
        assert_eq!(restored.public_key(), sk.public_key());
    }

    /// Ключ автентифікації окремий від X25519 усередині X-Wing.
    #[test]
    fn the_authentication_key_is_separate() {
        let (sk, _) = key(b"separate");
        let pk = sk.public_key();
        let inner = &pk.kem().to_bytes()[HybridKemPublicKey::LEN - X25519_LEN..];
        assert_ne!(inner, &pk.auth_bytes()[..]);
        assert_eq!(x25519_public(&sk.auth_secret()), *pk.auth_bytes());
    }

    #[test]
    fn small_order_authentication_key_is_refused() {
        let (sk, _) = key(b"auth small order");
        let mut bytes = sk.public_key().to_bytes();
        for u in [[0u8; 32], {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        }] {
            bytes[HybridKemPublicKey::LEN..].copy_from_slice(&u);
            assert_eq!(
                AuthKemPublicKey::from_bytes(&bytes).unwrap_err(),
                CryptoError::InvalidKey
            );
        }
    }

    #[test]
    fn dh_refuses_bad_keys_and_agrees_otherwise() {
        let a = [3u8; 32];
        let b = [4u8; 32];
        assert_eq!(
            *x25519_dh(&a, &x25519_public(&b)).unwrap(),
            *x25519_dh(&b, &x25519_public(&a)).unwrap()
        );
        assert_eq!(
            x25519_dh(&a, &[0u8; 32]).unwrap_err(),
            CryptoError::InvalidKey
        );
        let mut high = x25519_public(&b);
        high[31] |= 0x80;
        assert_eq!(x25519_dh(&a, &high).unwrap_err(), CryptoError::InvalidKey);
    }

    /// Вимога «будь-який збій = помилка» для неявного відхилення ML-KEM виконується на AEAD.
    #[test]
    fn tampered_ml_kem_ciphertext_ends_as_an_aead_error() {
        let (sk, mut rng) = key(b"implicit rejection");
        let (ct, sender) = sk.public_key().encapsulate(&mut rng).unwrap();
        let wire = aead::seal(sender.as_bytes(), &[0u8; 12], b"", b"secret").unwrap();
        let mut bytes = ct.to_bytes();
        bytes[100] ^= 1;
        let tampered = HybridCiphertext::from_bytes(&bytes).unwrap();
        let receiver = sk.decapsulate(&tampered).unwrap();
        assert_eq!(
            aead::open(receiver.as_bytes(), &[0u8; 12], b"", &wire),
            Err(CryptoError::Aead)
        );
    }

    #[test]
    fn ratchet_helpers_agree() {
        let seed = [9u8; XWING_SEED_LEN];
        let ek = xwing_ek_from_seed(&seed);
        xwing_check_ek(&ek).unwrap();
        let (ct, sent) = xwing_encapsulate(&ek, &mut TestRng::new(b"ratchet")).unwrap();
        assert_eq!(
            xwing_decapsulate(&seed, &ct).unwrap().as_bytes(),
            sent.as_bytes()
        );
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (sk, _) = key(b"debug");
        assert_eq!(format!("{sk:?}"), "AuthKemSecretKey([REDACTED])");
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1300)) {
            let _ = AuthKemPublicKey::from_bytes(&bytes);
            let _ = HybridKemPublicKey::from_bytes(&bytes);
            let _ = HybridCiphertext::from_bytes(&bytes);
        }

        #[test]
        fn any_ciphertext_decapsulates_without_panic(bytes in proptest::collection::vec(any::<u8>(), 1120)) {
            let (sk, _) = key(b"proptest");
            let ct = HybridCiphertext::from_bytes(&bytes).unwrap();
            let _ = sk.decapsulate(&ct);
        }
    }
}
