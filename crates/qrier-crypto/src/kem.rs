//! Гібридний KEM: X25519 + ML-KEM-768 з комбайнером на BLAKE3.
//!
//! Спільний секрет виводиться з обох секретів, обох ciphertext і обох публічних ключів
//! (ADR-0002, `docs/protocol/crypto.md`). Запасного шляху немає: комбайнер приймає обидва
//! секрети як обов'язкові масиви, а будь-який виявлений збій компонента є помилкою.
//!
//! **Неявне відхилення.** ML-KEM не повертає помилки на підмінений ciphertext: FIPS 203
//! виводить псевдовипадковий ключ. Тому успіх [`HybridKemSecretKey::decapsulate`] не доводить
//! автентичності ciphertext. Підміна виявляється на наступному кроці: AEAD на виведеному
//! ключі завершиться помилкою [`CryptoError::Aead`].

use core::fmt;

use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Key, KeyExport,
    MlKem768, Seed,
};
use rand_core::CryptoRng;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;
use crate::kdf::{CONTEXT_HYBRID_KEM, derive_key};

pub(crate) const X25519_LEN: usize = 32;
pub(crate) const ML_KEM_EK_LEN: usize = 1184;
pub(crate) const ML_KEM_CT_LEN: usize = 1088;
pub(crate) const ML_KEM_SEED_LEN: usize = 64;

/// Публічний ключ X25519 для секретного.
pub(crate) fn x25519_public(secret: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    X25519Public::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Обмін X25519 із перевіркою нульового результату (RFC 7748 §6.1).
pub(crate) fn x25519_dh(
    secret: &[u8; X25519_LEN],
    public: &[u8; X25519_LEN],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&X25519Public::from(*public));
    if shared.was_contributory() {
        Ok(Zeroizing::new(*shared.as_bytes()))
    } else {
        Err(CryptoError::KemFailure)
    }
}

/// Розбирає ключ інкапсуляції з перевіркою модуля FIPS 203 §7.2.
fn ml_kem_encapsulation_key(
    ek: &[u8; ML_KEM_EK_LEN],
) -> Result<EncapsulationKey<MlKem768>, CryptoError> {
    let array = Key::<EncapsulationKey<MlKem768>>::try_from(&ek[..])
        .map_err(|_| CryptoError::InvalidEncoding)?;
    EncapsulationKey::<MlKem768>::new(&array).map_err(|_| CryptoError::InvalidKey)
}

/// Перевіряє ключ інкапсуляції ML-KEM, отриманий від співрозмовника.
pub(crate) fn ml_kem_check_ek(ek: &[u8; ML_KEM_EK_LEN]) -> Result<(), CryptoError> {
    ml_kem_encapsulation_key(ek).map(|_| ())
}

/// Ключ інкапсуляції ML-KEM для зерна.
pub(crate) fn ml_kem_ek_from_seed(seed: &[u8; ML_KEM_SEED_LEN]) -> [u8; ML_KEM_EK_LEN] {
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
    dk.encapsulation_key().to_bytes().into()
}

/// Інкапсуляція ML-KEM на байти ключа.
pub(crate) fn ml_kem_encapsulate<R: CryptoRng + ?Sized>(
    ek: &[u8; ML_KEM_EK_LEN],
    rng: &mut R,
) -> Result<([u8; ML_KEM_CT_LEN], Zeroizing<[u8; 32]>), CryptoError> {
    let (ct, mut shared) = ml_kem_encapsulation_key(ek)?.encapsulate_with_rng(rng);
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&shared);
    shared.as_mut_slice().zeroize();
    Ok((ct.into(), bytes))
}

/// Декапсуляція ML-KEM за зерном. Підміна `ct` не дає помилки: див. опис модуля.
pub(crate) fn ml_kem_decapsulate(
    seed: &[u8; ML_KEM_SEED_LEN],
    ct: &[u8; ML_KEM_CT_LEN],
) -> Zeroizing<[u8; 32]> {
    let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
    let mut shared = dk.decapsulate(&Ciphertext::<MlKem768>::from(*ct));
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&shared);
    shared.as_mut_slice().zeroize();
    bytes
}

/// Спільний секрет гібридного KEM. Очищається при знищенні; копіювання заборонено.
///
/// ```compile_fail
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<qrier_crypto::kem::SharedSecret>();
/// ```
pub struct SharedSecret(Zeroizing<[u8; 32]>);

impl SharedSecret {
    /// Байти секрету.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret([REDACTED])")
    }
}

/// Комбайнер гібридного KEM.
///
/// Усі поля мають фіксовану довжину, тому їхня конкатенація ін'єктивна.
pub(crate) fn combine(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_m: &[u8; ML_KEM_CT_LEN],
    ct_x: &[u8; X25519_LEN],
    ek_m: &[u8; ML_KEM_EK_LEN],
    pk_x: &[u8; X25519_LEN],
) -> SharedSecret {
    SharedSecret(derive_key(
        CONTEXT_HYBRID_KEM,
        &[ss_m, ss_x, ct_m, ct_x, ek_m, pk_x],
    ))
}

/// Гібридний публічний ключ: X25519 (32 байти) і ключ інкапсуляції ML-KEM-768 (1184 байти).
#[derive(Clone)]
pub struct HybridKemPublicKey {
    x: [u8; X25519_LEN],
    ek_bytes: [u8; ML_KEM_EK_LEN],
    ek: EncapsulationKey<MlKem768>,
}

impl HybridKemPublicKey {
    /// Довжина закодованого ключа.
    pub const LEN: usize = X25519_LEN + ML_KEM_EK_LEN;

    /// Публічний ключ X25519.
    pub(crate) const fn x25519_bytes(&self) -> &[u8; X25519_LEN] {
        &self.x
    }

    /// Розбирає ключ. Ключ ML-KEM проходить перевірку модуля FIPS 203 §7.2.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини, [`CryptoError::InvalidKey`],
    /// якщо ключ ML-KEM не пройшов перевірку.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let (x, ek_bytes) = bytes.split_at(X25519_LEN);
        let ek_array = Key::<EncapsulationKey<MlKem768>>::try_from(ek_bytes)
            .map_err(|_| CryptoError::InvalidEncoding)?;
        let ek =
            EncapsulationKey::<MlKem768>::new(&ek_array).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self {
            x: x.try_into().map_err(|_| CryptoError::InvalidEncoding)?,
            ek_bytes: ek_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?,
            ek,
        })
    }

    /// Кодує ключ: `x25519 ‖ ek`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..X25519_LEN].copy_from_slice(&self.x);
        out[X25519_LEN..].copy_from_slice(&self.ek_bytes);
        out
    }

    /// Інкапсулює новий спільний секрет.
    ///
    /// Обидва компоненти обчислюються завжди, а результат перевірки X25519 застосовується
    /// після них.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::KemFailure`], якщо ключ X25519 є точкою малого порядку.
    pub fn encapsulate<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(HybridCiphertext, SharedSecret), CryptoError> {
        let ephemeral = EphemeralSecret::random_from_rng(rng);
        let ct_x = X25519Public::from(&ephemeral);
        let dh = ephemeral.diffie_hellman(&X25519Public::from(self.x));
        let contributory = dh.was_contributory();

        let (ct_m, ss_m) = self.ek.encapsulate_with_rng(rng);
        let mut ss_m: [u8; 32] = ss_m.into();
        let ct_m: [u8; ML_KEM_CT_LEN] = ct_m.into();
        let ct_x = ct_x.to_bytes();

        let result = if contributory {
            let shared = combine(&ss_m, dh.as_bytes(), &ct_m, &ct_x, &self.ek_bytes, &self.x);
            Ok((HybridCiphertext { x: ct_x, m: ct_m }, shared))
        } else {
            Err(CryptoError::KemFailure)
        };
        ss_m.zeroize();
        result
    }
}

impl PartialEq for HybridKemPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.ek_bytes == other.ek_bytes
    }
}

impl Eq for HybridKemPublicKey {}

impl fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemPublicKey").finish_non_exhaustive()
    }
}

/// Гібридний ciphertext: ефемерний ключ X25519 (32 байти) і ciphertext ML-KEM-768 (1088 байтів).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridCiphertext {
    x: [u8; X25519_LEN],
    m: [u8; ML_KEM_CT_LEN],
}

impl HybridCiphertext {
    /// Довжина закодованого ciphertext.
    pub const LEN: usize = X25519_LEN + ML_KEM_CT_LEN;

    /// Розбирає ciphertext.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let (x, m) = bytes.split_at(X25519_LEN);
        Ok(Self {
            x: x.try_into().map_err(|_| CryptoError::InvalidEncoding)?,
            m: m.try_into().map_err(|_| CryptoError::InvalidEncoding)?,
        })
    }

    /// Кодує ciphertext: `x25519 ‖ ml_kem`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..X25519_LEN].copy_from_slice(&self.x);
        out[X25519_LEN..].copy_from_slice(&self.m);
        out
    }
}

impl fmt::Debug for HybridCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridCiphertext").finish_non_exhaustive()
    }
}

/// Гібридний секретний ключ. Зберігається лише у формі зерна (96 байтів).
///
/// Копіювання заборонено; `Debug` не показує вмісту; при знищенні зерно й похідні ключі
/// очищаються.
///
/// ```compile_fail
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<qrier_crypto::kem::HybridKemSecretKey>();
/// ```
pub struct HybridKemSecretKey {
    seed: Zeroizing<[u8; Self::SEED_LEN]>,
    x: StaticSecret,
    dk: DecapsulationKey<MlKem768>,
    public: HybridKemPublicKey,
}

impl HybridKemSecretKey {
    /// Довжина зерна: X25519 32 байти + ML-KEM 64 байти.
    pub const SEED_LEN: usize = X25519_LEN + ML_KEM_SEED_LEN;

    /// Створює новий ключ.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; Self::SEED_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// Відновлює ключ із зерна.
    #[must_use]
    pub fn from_seed(seed: &[u8; Self::SEED_LEN]) -> Self {
        let mut x_seed = [0u8; X25519_LEN];
        x_seed.copy_from_slice(&seed[..X25519_LEN]);
        let mut m_seed = [0u8; ML_KEM_SEED_LEN];
        m_seed.copy_from_slice(&seed[X25519_LEN..]);

        let x = StaticSecret::from(x_seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(m_seed));
        x_seed.zeroize();
        m_seed.zeroize();

        let x_public = X25519Public::from(&x).to_bytes();
        let ek = dk.encapsulation_key().clone();
        let ek_bytes: [u8; ML_KEM_EK_LEN] = ek.to_bytes().into();

        Self {
            seed: Zeroizing::new(*seed),
            x,
            dk,
            public: HybridKemPublicKey {
                x: x_public,
                ek_bytes,
                ek,
            },
        }
    }

    /// Копія зерна для збереження. Очищається при знищенні.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; Self::SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }

    /// Секретний ключ X25519: частина зерна.
    pub(crate) fn x25519_secret(&self) -> Zeroizing<[u8; X25519_LEN]> {
        let mut secret = Zeroizing::new([0u8; X25519_LEN]);
        secret.copy_from_slice(&self.seed[..X25519_LEN]);
        secret
    }

    /// Відповідний публічний ключ.
    #[must_use]
    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    /// Декапсулює спільний секрет.
    ///
    /// Успіх не доводить автентичності `ct`: див. опис модуля. Обидва компоненти обчислюються
    /// завжди, а результат перевірки X25519 застосовується після них.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::KemFailure`], якщо спільний секрет X25519 нульовий.
    pub fn decapsulate(&self, ct: &HybridCiphertext) -> Result<SharedSecret, CryptoError> {
        let dh = self.x.diffie_hellman(&X25519Public::from(ct.x));
        let contributory = dh.was_contributory();

        let mut ss_m: [u8; 32] = self
            .dk
            .decapsulate(&Ciphertext::<MlKem768>::from(ct.m))
            .into();

        let result = if contributory {
            Ok(combine(
                &ss_m,
                dh.as_bytes(),
                &ct.m,
                &ct.x,
                &self.public.ek_bytes,
                &self.public.x,
            ))
        } else {
            Err(CryptoError::KemFailure)
        };
        ss_m.zeroize();
        result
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
    use crate::aead;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    fn key(label: &[u8]) -> (HybridKemSecretKey, TestRng) {
        let mut rng = TestRng::new(label);
        (HybridKemSecretKey::generate(&mut rng), rng)
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(HybridKemPublicKey::LEN, 1216);
        assert_eq!(HybridCiphertext::LEN, 1120);
        assert_eq!(HybridKemSecretKey::SEED_LEN, 96);
    }

    #[test]
    fn encapsulate_and_decapsulate_agree() {
        let (sk, mut rng) = key(b"round trip");
        let (ct, a) = sk.public_key().encapsulate(&mut rng).unwrap();
        let b = sk.decapsulate(&ct).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn encodings_round_trip() {
        let (sk, mut rng) = key(b"encoding");
        let pk = sk.public_key();
        assert_eq!(&HybridKemPublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        let (ct, _) = pk.encapsulate(&mut rng).unwrap();
        assert_eq!(HybridCiphertext::from_bytes(&ct.to_bytes()).unwrap(), ct);
    }

    #[test]
    fn seed_restores_the_same_key() {
        let (sk, mut rng) = key(b"seed");
        let restored = HybridKemSecretKey::from_seed(&sk.to_seed());
        assert_eq!(sk.public_key(), restored.public_key());
        let (ct, a) = sk.public_key().encapsulate(&mut rng).unwrap();
        assert_eq!(a.as_bytes(), restored.decapsulate(&ct).unwrap().as_bytes());
    }

    #[test]
    fn tampering_with_either_component_changes_the_secret() {
        let (sk, mut rng) = key(b"tamper");
        let (ct, original) = sk.public_key().encapsulate(&mut rng).unwrap();
        // Позиції в частині X25519 і в частині ML-KEM.
        for position in [0usize, 31, 32, 500, HybridCiphertext::LEN - 1] {
            let mut bytes = ct.to_bytes();
            bytes[position] ^= 1;
            let bad = HybridCiphertext::from_bytes(&bytes).unwrap();
            let derived = sk.decapsulate(&bad).unwrap();
            assert_ne!(
                derived.as_bytes(),
                original.as_bytes(),
                "позиція {position}"
            );
        }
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
    fn low_order_x25519_is_rejected_in_both_directions() {
        let (sk, mut rng) = key(b"low order");

        let mut ct = sk.public_key().encapsulate(&mut rng).unwrap().0.to_bytes();
        ct[..X25519_LEN].fill(0);
        let ct = HybridCiphertext::from_bytes(&ct).unwrap();
        assert!(matches!(sk.decapsulate(&ct), Err(CryptoError::KemFailure)));

        let mut pk = sk.public_key().to_bytes();
        pk[..X25519_LEN].fill(0);
        let pk = HybridKemPublicKey::from_bytes(&pk).unwrap();
        assert!(matches!(
            pk.encapsulate(&mut rng),
            Err(CryptoError::KemFailure)
        ));
    }

    #[test]
    fn ml_kem_key_outside_the_modulus_is_rejected() {
        let (sk, _) = key(b"modulus");
        let mut bytes = sk.public_key().to_bytes();
        bytes[X25519_LEN] = 0xff;
        bytes[X25519_LEN + 1] = 0xff;
        assert_eq!(
            HybridKemPublicKey::from_bytes(&bytes).unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        assert_eq!(
            HybridKemPublicKey::from_bytes(&[0u8; 1215]).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        assert_eq!(
            HybridCiphertext::from_bytes(&[0u8; 1121]).unwrap_err(),
            CryptoError::InvalidEncoding
        );
    }

    /// Кожен вхід комбайнера впливає на результат.
    #[test]
    fn every_combiner_input_affects_the_output() {
        let run = |flip: Option<usize>| {
            let mut ss_m = [1u8; 32];
            let mut ss_x = [2u8; 32];
            let mut ct_m = [3u8; ML_KEM_CT_LEN];
            let mut ct_x = [4u8; X25519_LEN];
            let mut ek_m = [5u8; ML_KEM_EK_LEN];
            let mut pk_x = [6u8; X25519_LEN];
            match flip {
                Some(0) => ss_m[0] ^= 1,
                Some(1) => ss_x[0] ^= 1,
                Some(2) => ct_m[0] ^= 1,
                Some(3) => ct_x[0] ^= 1,
                Some(4) => ek_m[0] ^= 1,
                Some(5) => pk_x[0] ^= 1,
                _ => {}
            }
            *combine(&ss_m, &ss_x, &ct_m, &ct_x, &ek_m, &pk_x).as_bytes()
        };
        let reference = run(None);
        for input in 0..6 {
            assert_ne!(run(Some(input)), reference, "вхід {input}");
        }
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (sk, mut rng) = key(b"debug");
        let (_, shared) = sk.public_key().encapsulate(&mut rng).unwrap();
        assert_eq!(format!("{sk:?}"), "HybridKemSecretKey([REDACTED])");
        assert_eq!(format!("{shared:?}"), "SharedSecret([REDACTED])");
    }

    #[test]
    fn different_randomness_gives_different_results() {
        let (sk, mut rng) = key(b"fresh");
        let (ct1, a) = sk.public_key().encapsulate(&mut rng).unwrap();
        let (ct2, b) = sk.public_key().encapsulate(&mut rng).unwrap();
        assert_ne!(ct1, ct2);
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1300)) {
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
