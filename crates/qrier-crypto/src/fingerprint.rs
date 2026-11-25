//! Біти відбитка `node_id` для звірки вголос: Argon2id від `node_id` (рішення власника 2026-11-25,
//! `docs/research/crypto-v2.md`, розділ 3; ADR-0075).
//!
//! ```text
//! fp = Argon2id(P = node_id, S = "qrier 2026-11-25 fingerprint v1", m, t, p = 1, T = 17)
//! ```
//!
//! Слова — перші [`FINGERPRINT_BITS`] бітів `fp` (дванадцять слів BIP-39 по 11 бітів); їх робить
//! `qrier-core`. Сіль стала: відбиток — функція лише `node_id`. Параметри — одна стала
//! [`FINGERPRINT_PARAMS`], остаточна за виміром власника на телефонах (`qrier-cli bench-fingerprint`,
//! «Діагностика → Виміряти відбиток»).
//!
//! Argon2id побудований на BLAKE2b (RFC 9106 [Ref 10]); власник прийняв це 2026-11-25.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroize;

use crate::{CryptoError, NodeId};

/// Сіль Argon2id відбитка: мітка контексту.
pub const FINGERPRINT_SALT: &[u8] = b"qrier 2026-11-25 fingerprint v1";

/// Скільки бітів відбитка показується людям: 12 слів по 11 бітів.
pub const FINGERPRINT_BITS: u32 = 132;

/// Довжина виходу Argon2id: найменша кількість байтів, що вміщує [`FINGERPRINT_BITS`].
pub const FINGERPRINT_LEN: usize = 17;

/// Параметри Argon2id відбитка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FingerprintParams {
    /// Пам'ять, КіБ.
    pub mem_kib: u32,
    /// Кількість проходів.
    pub iterations: u32,
}

/// Чинні параметри: 64 МіБ, t = 3, p = 1, як у PIN-слотах (ADR-0013). Остаточні за виміром власника
/// 2026-11-25: 127 мс на S21 Ultra, 110 мс на S25 Ultra (`docs/research/data/fingerprint-bench-phones-20261125.txt`).
pub const FINGERPRINT_PARAMS: FingerprintParams = FingerprintParams {
    mem_kib: 64 * 1024,
    iterations: 3,
};

/// Вихід Argon2id відбитка за чинними параметрами.
///
/// # Помилки
///
/// [`CryptoError::InvalidEncoding`], якщо Argon2id не прийняв параметрів (не буває з чинними).
pub fn fingerprint_bits(node: &NodeId) -> Result<[u8; FINGERPRINT_LEN], CryptoError> {
    fingerprint_bits_with(node, FINGERPRINT_PARAMS)
}

/// Те саме з довільними параметрами: для виміру й тестів.
///
/// # Помилки
///
/// [`CryptoError::InvalidEncoding`] за параметрів, яких не приймає Argon2id.
pub fn fingerprint_bits_with(
    node: &NodeId,
    params: FingerprintParams,
) -> Result<[u8; FINGERPRINT_LEN], CryptoError> {
    let params = Params::new(params.mem_kib, params.iterations, 1, Some(FINGERPRINT_LEN))
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let mut out = [0u8; FINGERPRINT_LEN];
    if Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(node.as_bytes(), FINGERPRINT_SALT, &mut out)
        .is_err()
    {
        out.zeroize();
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: FingerprintParams = FingerprintParams {
        mem_kib: 64,
        iterations: 1,
    };

    #[test]
    fn is_plain_argon2id_of_the_node_id_with_the_context_salt() {
        let node = NodeId::from_bytes([7; 32]);
        let mut expected = [0u8; FINGERPRINT_LEN];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(64, 1, 1, Some(FINGERPRINT_LEN)).unwrap(),
        )
        .hash_password_into(&[7; 32], b"qrier 2026-11-25 fingerprint v1", &mut expected)
        .unwrap();
        assert_eq!(fingerprint_bits_with(&node, SMALL).unwrap(), expected);
    }

    #[test]
    fn depends_on_the_node_id_and_the_parameters() {
        let a = fingerprint_bits_with(&NodeId::from_bytes([1; 32]), SMALL).unwrap();
        let b = fingerprint_bits_with(&NodeId::from_bytes([2; 32]), SMALL).unwrap();
        assert_ne!(a, b);
        let c = fingerprint_bits_with(
            &NodeId::from_bytes([1; 32]),
            FingerprintParams {
                mem_kib: 64,
                iterations: 2,
            },
        )
        .unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn parameters_argon2_refuses_are_errors() {
        let bad = FingerprintParams {
            mem_kib: 1,
            iterations: 1,
        };
        assert_eq!(
            fingerprint_bits_with(&NodeId::from_bytes([0; 32]), bad),
            Err(CryptoError::InvalidEncoding)
        );
    }

    #[test]
    fn the_constants_agree() {
        assert_eq!(FINGERPRINT_BITS, 12 * 11);
        assert_eq!(FINGERPRINT_LEN, FINGERPRINT_BITS.div_ceil(8) as usize);
        assert_eq!(FINGERPRINT_PARAMS.mem_kib, 65_536);
        assert_eq!(FINGERPRINT_PARAMS.iterations, 3);
    }
}
