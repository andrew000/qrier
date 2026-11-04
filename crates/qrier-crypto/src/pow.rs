//! Доказ роботи на Argon2id [RFC 9106].
//!
//! Розв'язком є `nonce`, для якого `leading_zero_bits(Argon2id(nonce, salt = challenge)) ≥ d`.
//! Крейт приймає лише 32-байтовий `challenge`; що саме до нього входить, визначає `qrier-bundle`.
//!
//! **Параметри тут не зафіксовано** (ADR-0011): викликач передає [`PowParams`], а значення
//! обиратимуть вимірюванням на цільовому обладнанні. Параметри мають надходити з локальних сталих,
//! а не з пакета, бо `mem_kib` визначає виділення пам'яті.
//!
//! **Перевірка коштує одне обчислення Argon2**, тому в протоколі вона йде після квот на peer.
//! Значення тут публічні, порівняння за сталий час не потрібне.
//!
//! # Приклад
//!
//! Малі параметри лише для прикладу:
//!
//! ```
//! use qrier_crypto::pow::{PowParams, pow_solve, pow_verify};
//!
//! let params = PowParams { mem_kib: 8, iterations: 1, difficulty_bits: 2 };
//! let challenge = [7u8; 32];
//! let nonce = pow_solve(&challenge, params, 0, 10_000)?;
//! pow_verify(&challenge, &nonce, params)?;
//! # Ok::<(), qrier_crypto::CryptoError>(())
//! ```

use argon2::{Algorithm, Argon2, Params, Version};

use crate::CryptoError;

const HASH_LEN: usize = 32;

/// Довжина `challenge`.
pub const CHALLENGE_LEN: usize = 32;
/// Довжина `nonce`, як у заголовку bundle.
pub const NONCE_LEN: usize = 8;

/// Параметри доказу роботи. Типових значень немає: їх обирають вимірюванням (ADR-0011).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowParams {
    /// Пам'ять Argon2id у КіБ, не менше 8.
    pub mem_kib: u32,
    /// Кількість проходів Argon2id, не менше 1.
    pub iterations: u32,
    /// Необхідна кількість нульових старших бітів результату.
    pub difficulty_bits: u8,
}

fn argon2_of(params: PowParams) -> Result<Argon2<'static>, CryptoError> {
    let params = Params::new(params.mem_kib, params.iterations, 1, Some(HASH_LEN))
        .map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn work(
    argon2: &Argon2<'_>,
    challenge: &[u8; CHALLENGE_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; HASH_LEN], CryptoError> {
    let mut hash = [0u8; HASH_LEN];
    argon2
        .hash_password_into(nonce, challenge, &mut hash)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(hash)
}

fn leading_zero_bits(hash: &[u8; HASH_LEN]) -> u32 {
    let mut bits = 0;
    for byte in hash {
        if *byte != 0 {
            return bits + byte.leading_zeros();
        }
        bits += 8;
    }
    bits
}

/// Шукає розв'язок, перебираючи `nonce` від `start`, не більше `max_attempts` спроб. Значення
/// `start` обирає викликач; кілька пристроїв не повторюватимуть роботу один одного, якщо воно
/// випадкове. Переповнення лічильника переходить через нуль.
///
/// # Помилки
///
/// [`CryptoError::InvalidEncoding`] за недопустимих параметрів Argon2id або нестачі пам'яті;
/// [`CryptoError::PowExhausted`], якщо спроби вичерпано.
pub fn pow_solve(
    challenge: &[u8; CHALLENGE_LEN],
    params: PowParams,
    start: u64,
    max_attempts: u64,
) -> Result<[u8; NONCE_LEN], CryptoError> {
    let argon2 = argon2_of(params)?;
    for attempt in 0..max_attempts {
        let nonce = start.wrapping_add(attempt).to_le_bytes();
        if leading_zero_bits(&work(&argon2, challenge, &nonce)?)
            >= u32::from(params.difficulty_bits)
        {
            return Ok(nonce);
        }
    }
    Err(CryptoError::PowExhausted)
}

/// Перевіряє розв'язок.
///
/// # Помилки
///
/// [`CryptoError::InvalidEncoding`] за недопустимих параметрів Argon2id або нестачі пам'яті;
/// [`CryptoError::Pow`], якщо складність не досягнуто.
pub fn pow_verify(
    challenge: &[u8; CHALLENGE_LEN],
    nonce: &[u8; NONCE_LEN],
    params: PowParams,
) -> Result<(), CryptoError> {
    let hash = work(&argon2_of(params)?, challenge, nonce)?;
    if leading_zero_bits(&hash) >= u32::from(params.difficulty_bits) {
        Ok(())
    } else {
        Err(CryptoError::Pow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn params(difficulty_bits: u8) -> PowParams {
        PowParams {
            mem_kib: 8,
            iterations: 1,
            difficulty_bits,
        }
    }

    fn hash_of(challenge: &[u8; 32], nonce: &[u8; 8], p: PowParams) -> [u8; 32] {
        work(&argon2_of(p).unwrap(), challenge, nonce).unwrap()
    }

    #[test]
    fn leading_zero_bits_counts_across_bytes() {
        let with = |prefix: &[u8]| {
            let mut hash = [0xffu8; 32];
            hash[..prefix.len()].copy_from_slice(prefix);
            leading_zero_bits(&hash)
        };
        assert_eq!(with(&[]), 0);
        assert_eq!(with(&[0x80]), 0);
        assert_eq!(with(&[0x7f]), 1);
        assert_eq!(with(&[0x01]), 7);
        assert_eq!(with(&[0x00]), 8);
        assert_eq!(with(&[0x00, 0x7f]), 9);
        assert_eq!(with(&[0x00, 0x00, 0x10]), 19);
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
    }

    #[test]
    fn solution_verifies_with_the_same_inputs_only() {
        let challenge = [1u8; 32];
        let p = params(6);
        let nonce = pow_solve(&challenge, p, 0, 100_000).unwrap();
        pow_verify(&challenge, &nonce, p).unwrap();

        // Точна складність цього розв'язку: межа включна, а наступний біт уже не проходить.
        let exact = leading_zero_bits(&hash_of(&challenge, &nonce, p));
        assert!(exact >= 6);
        let exact = u8::try_from(exact).unwrap();
        pow_verify(&challenge, &nonce, params(exact)).unwrap();
        assert_eq!(
            pow_verify(&challenge, &nonce, params(exact + 1)).unwrap_err(),
            CryptoError::Pow
        );

        // Інші challenge і nonce за тієї самої складності не проходять.
        let mut other_challenge = challenge;
        other_challenge[31] ^= 1;
        assert_eq!(
            pow_verify(&other_challenge, &nonce, params(exact)).unwrap_err(),
            CryptoError::Pow
        );
        let mut other_nonce = nonce;
        other_nonce[7] ^= 1;
        assert_eq!(
            pow_verify(&challenge, &other_nonce, params(exact)).unwrap_err(),
            CryptoError::Pow
        );
    }

    /// Розв'язок прив'язаний до параметрів роботи, а не лише до складності.
    #[test]
    fn cost_parameters_change_the_result() {
        let (challenge, nonce) = ([2u8; 32], [3u8; 8]);
        let base = hash_of(&challenge, &nonce, params(0));
        let memory = PowParams {
            mem_kib: 16,
            ..params(0)
        };
        let iterations = PowParams {
            iterations: 2,
            ..params(0)
        };
        assert_ne!(base, hash_of(&challenge, &nonce, memory));
        assert_ne!(base, hash_of(&challenge, &nonce, iterations));
    }

    /// Конструкція саме така, як у специфікації: nonce є паролем, challenge є сіллю.
    #[test]
    fn work_is_plain_argon2id_of_nonce_and_challenge() {
        let (challenge, nonce) = ([4u8; 32], [5u8; 8]);
        let raw = Params::new(8, 1, 1, Some(32)).unwrap();
        let mut expected = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, raw)
            .hash_password_into(&nonce, &challenge, &mut expected)
            .unwrap();
        assert_eq!(hash_of(&challenge, &nonce, params(0)), expected);
    }

    #[test]
    fn solve_returns_the_first_solution_from_start() {
        let challenge = [6u8; 32];
        let p = params(4);
        let start = 1000u64;
        let first = (start..)
            .find(|n| leading_zero_bits(&hash_of(&challenge, &n.to_le_bytes(), p)) >= 4)
            .unwrap();
        let attempts = first - start + 1;
        assert_eq!(
            pow_solve(&challenge, p, start, attempts).unwrap(),
            first.to_le_bytes()
        );
        // На одну спробу менше вже не вистачає.
        assert_eq!(
            pow_solve(&challenge, p, start, attempts - 1).unwrap_err(),
            CryptoError::PowExhausted
        );
    }

    #[test]
    fn zero_difficulty_accepts_the_first_nonce() {
        let challenge = [7u8; 32];
        assert_eq!(
            pow_solve(&challenge, params(0), 42, 1).unwrap(),
            42u64.to_le_bytes()
        );
        pow_verify(&challenge, &[0u8; 8], params(0)).unwrap();
    }

    #[test]
    fn counter_wraps_around() {
        // Перша спроба не повинна бути розв'язком: інакше лічильник не дійде до переходу.
        let challenge = (0u8..=255)
            .map(|byte| [byte; 32])
            .find(|c| leading_zero_bits(&hash_of(c, &u64::MAX.to_le_bytes(), params(3))) < 3)
            .unwrap();
        let first = (0u64..)
            .map(|offset| u64::MAX.wrapping_add(offset))
            .find(|n| leading_zero_bits(&hash_of(&challenge, &n.to_le_bytes(), params(3))) >= 3)
            .unwrap();
        assert_eq!(
            pow_solve(&challenge, params(3), u64::MAX, 10_000).unwrap(),
            first.to_le_bytes()
        );
    }

    #[test]
    fn exhausted_attempts_are_reported() {
        let challenge = [9u8; 32];
        assert_eq!(
            pow_solve(&challenge, params(0), 0, 0).unwrap_err(),
            CryptoError::PowExhausted
        );
        assert_eq!(
            pow_solve(&challenge, params(255), 0, 3).unwrap_err(),
            CryptoError::PowExhausted
        );
    }

    #[test]
    fn invalid_argon2_parameters_are_errors() {
        let challenge = [1u8; 32];
        let too_little_memory = PowParams {
            mem_kib: 7,
            ..params(0)
        };
        let no_iterations = PowParams {
            iterations: 0,
            ..params(0)
        };
        for bad in [too_little_memory, no_iterations] {
            assert_eq!(
                pow_solve(&challenge, bad, 0, 1).unwrap_err(),
                CryptoError::InvalidEncoding
            );
            assert_eq!(
                pow_verify(&challenge, &[0u8; 8], bad).unwrap_err(),
                CryptoError::InvalidEncoding
            );
        }
    }
}
