//! Гібридний KEM X-Wing: ML-KEM-768 + X25519 з комбайнером SHA3-256 (draft-connolly-cfrg-xwing-kem-11
//! [Ref 127]; ADR-0002, рішення власника 2026-11-25). Реалізація — крейт `x-wing` 0.1.1 (RustCrypto).
//!
//! ```text
//! ek = pk_M (1184) ‖ pk_X (32)          ct = ct_M (1088) ‖ ct_X (32)          dk = зерно (32)
//! ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")
//! ```
//!
//! **Обидва секрети обов'язкові.** Нульовий секрет X25519 — помилка з обох боків:
//! - відправник: [`check_x25519_public`] під час розбору ключа (крейт `x-wing` `pk_X` не перевіряє);
//! - одержувач: лише `DecapsulationKeyRejectNonContrib` — нульовий `ss_X` дає [`CryptoError::KemFailure`].
//!
//! **Неявне відхилення.** ML-KEM не повертає помилки на підмінений `ct_M` (FIPS 203): декапсуляція дає
//! інший секрет, і помилку дає AEAD на виведеному ключі ([`CryptoError::Aead`]).

use core::fmt;

use rand_core::CryptoRng;
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, EncapsulationKey, KeyExport,
    TryDecapsulate, TryKeyInit,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

/// Довжина відкритого ключа X25519.
pub const X25519_LEN: usize = 32;

/// `p = 2^255 − 19`, little-endian.
const P: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Сталий затиснений скаляр для перевірки малого порядку.
const PROBE: [u8; 32] = [0x42; 32];

/// Перевіряє чужий відкритий ключ X25519: одне канонічне кодування (`u < p`, старший біт нульовий) і не
/// точка малого порядку. Друге — через обмін зі сталим скаляром: затиснений скаляр кратний 8 і менший за
/// порядки великих підгруп кривої та скруту, тож результат нульовий тоді й лише тоді, коли порядок точки
/// ділить 8 на кривій або 4 на скруті (`docs/research/crypto-v2.md`, розділ 1.3). Ключ відкритий: сталий
/// час не потрібен.
///
/// # Помилки
///
/// [`CryptoError::InvalidKey`].
pub fn check_x25519_public(u: &[u8; X25519_LEN]) -> Result<(), CryptoError> {
    let canonical = u[31] & 0x80 == 0 && {
        let mut less = false;
        for i in (0..32).rev() {
            if u[i] != P[i] {
                less = u[i] < P[i];
                break;
            }
        }
        less
    };
    if canonical
        && StaticSecret::from(PROBE)
            .diffie_hellman(&PublicKey::from(*u))
            .was_contributory()
    {
        Ok(())
    } else {
        Err(CryptoError::InvalidKey)
    }
}

/// Спільний секрет KEM. Очищається при знищенні; копіювання заборонено.
///
/// ```compile_fail
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<qrier_crypto::xwing::SharedSecret>();
/// ```
pub struct SharedSecret(Zeroizing<[u8; 32]>);

impl SharedSecret {
    /// Байти секрету.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn take(mut key: x_wing::SharedKey) -> Self {
        let out = Self(Zeroizing::new(key.into()));
        key.as_mut_slice().zeroize();
        out
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret([REDACTED])")
    }
}

/// Відкритий ключ X-Wing: `pk_M (1184) ‖ pk_X (32)`.
#[derive(Clone)]
pub struct HybridKemPublicKey {
    bytes: [u8; Self::LEN],
    key: EncapsulationKey,
}

impl HybridKemPublicKey {
    /// Довжина закодованого ключа.
    pub const LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;

    /// Розбирає ключ: перевірка модуля ML-KEM (FIPS 203 §7.2) і [`check_x25519_public`] для `pk_X`.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини, [`CryptoError::InvalidKey`], якщо ключ не
    /// пройшов перевірку.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; Self::LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let mut pk_x = [0u8; X25519_LEN];
        pk_x.copy_from_slice(&bytes[Self::LEN - X25519_LEN..]);
        check_x25519_public(&pk_x)?;
        let key = EncapsulationKey::new(&bytes.into()).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { bytes, key })
    }

    /// Кодує ключ.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.bytes
    }

    /// Інкапсулює новий спільний секрет. `pk_X` уже перевірено під час розбору.
    ///
    /// # Помилки
    ///
    /// Не буває: ключ перевірено в [`Self::from_bytes`]; `Result` — щоб виклики мали той самий вигляд, що й
    /// декапсуляція.
    pub fn encapsulate<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(HybridCiphertext, SharedSecret), CryptoError> {
        let (ct, ss) = self.key.encapsulate_with_rng(rng);
        let mut bytes = [0u8; HybridCiphertext::LEN];
        bytes.copy_from_slice(&ct);
        Ok((HybridCiphertext(bytes), SharedSecret::take(ss)))
    }
}

impl PartialEq for HybridKemPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for HybridKemPublicKey {}

impl fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemPublicKey").finish_non_exhaustive()
    }
}

/// Шифротекст X-Wing: `ct_M (1088) ‖ ct_X (32)`.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridCiphertext([u8; Self::LEN]);

impl HybridCiphertext {
    /// Довжина закодованого шифротексту.
    pub const LEN: usize = x_wing::CIPHERTEXT_SIZE;

    /// Розбирає шифротекст. `ct_X` малого порядку відкидає декапсуляція.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(
            bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?,
        ))
    }

    /// Кодує шифротекст.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0
    }
}

impl fmt::Debug for HybridCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridCiphertext").finish_non_exhaustive()
    }
}

/// Ключ розшифрування X-Wing — 32-байтове зерно. Розгортання зерна (SHAKE256, ключ ML-KEM, X25519) крейт
/// робить на кожну декапсуляцію й не тримає розгорнутих ключів між викликами.
///
/// ```compile_fail
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<qrier_crypto::xwing::HybridKemSecretKey>();
/// ```
pub struct HybridKemSecretKey {
    seed: Zeroizing<[u8; Self::SEED_LEN]>,
    key: DecapsulationKeyRejectNonContrib,
    public: HybridKemPublicKey,
}

/// Усі поля затирають себе: зерно — `Zeroizing`, ключ — `Drop` усередині `x-wing` (фіча `zeroize`), відкритий
/// ключ секретів не має (аудит `tests/zeroize_audit.rs`).
impl zeroize::ZeroizeOnDrop for HybridKemSecretKey {}

impl HybridKemSecretKey {
    /// Довжина зерна.
    pub const SEED_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;

    /// Новий ключ.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; Self::SEED_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// Ключ із зерна.
    #[must_use]
    pub fn from_seed(seed: &[u8; Self::SEED_LEN]) -> Self {
        let key = DecapsulationKeyRejectNonContrib::from(*seed);
        let encapsulation = key.encapsulation_key();
        let mut bytes = [0u8; HybridKemPublicKey::LEN];
        bytes.copy_from_slice(&encapsulation.to_bytes());
        let public = HybridKemPublicKey {
            bytes,
            key: encapsulation.clone(),
        };
        Self {
            seed: Zeroizing::new(*seed),
            key,
            public,
        }
    }

    /// Копія зерна для збереження. Очищається при знищенні.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; Self::SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }

    /// Відповідний відкритий ключ.
    #[must_use]
    pub const fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    /// Декапсулює спільний секрет. Успіх не доводить автентичності `ct` (неявне відхилення ML-KEM).
    ///
    /// # Помилки
    ///
    /// [`CryptoError::KemFailure`], якщо секрет X25519 нульовий (`ct_X` малого порядку).
    pub fn decapsulate(&self, ct: &HybridCiphertext) -> Result<SharedSecret, CryptoError> {
        let ct = x_wing::Ciphertext::from(ct.0);
        self.key
            .try_decapsulate(&ct)
            .map(SharedSecret::take)
            .map_err(|_| CryptoError::KemFailure)
    }
}

impl fmt::Debug for HybridKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridKemSecretKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(HybridKemPublicKey::LEN, 1216);
        assert_eq!(HybridCiphertext::LEN, 1120);
        assert_eq!(HybridKemSecretKey::SEED_LEN, 32);
    }

    #[test]
    fn encapsulate_and_decapsulate_agree_and_round_trip() {
        let mut rng = TestRng::new(b"xwing");
        let key = HybridKemSecretKey::generate(&mut rng);
        let public = HybridKemPublicKey::from_bytes(&key.public_key().to_bytes()).unwrap();
        let (ct, sent) = public.encapsulate(&mut rng).unwrap();
        let ct = HybridCiphertext::from_bytes(&ct.to_bytes()).unwrap();
        assert_eq!(key.decapsulate(&ct).unwrap().as_bytes(), sent.as_bytes());
        let again = HybridKemSecretKey::from_seed(&key.to_seed());
        assert_eq!(again.public_key(), key.public_key());
    }

    #[test]
    fn tampered_ml_kem_ciphertext_gives_another_secret_without_error() {
        let mut rng = TestRng::new(b"xwing tamper");
        let key = HybridKemSecretKey::generate(&mut rng);
        let (ct, sent) = key.public_key().encapsulate(&mut rng).unwrap();
        let mut bytes = ct.to_bytes();
        bytes[0] ^= 1;
        let other = key
            .decapsulate(&HybridCiphertext::from_bytes(&bytes).unwrap())
            .unwrap();
        assert_ne!(other.as_bytes(), sent.as_bytes());
    }

    #[test]
    fn wrong_lengths_are_encoding_errors() {
        assert_eq!(
            HybridKemPublicKey::from_bytes(&[0; 1215]).err(),
            Some(CryptoError::InvalidEncoding)
        );
        assert_eq!(
            HybridCiphertext::from_bytes(&[0; 1121]).err(),
            Some(CryptoError::InvalidEncoding)
        );
    }
}
