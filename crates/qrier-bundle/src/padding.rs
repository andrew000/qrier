//! Доповнення відкритого тексту до ємності класу. Лежить усередині AEAD, тому кур'єр бачить лише клас.
//!
//! ```text
//! plaintext := len (4, LE) ‖ data ‖ нулі
//! ```
//!
//! # Приклад
//!
//! ```
//! use qrier_bundle::{SizeClass, pad, unpad};
//!
//! // 99 байтів додає крок ratchet без PQ-полів (`Session::next_overhead`).
//! let capacity = SizeClass::K1.plaintext_capacity(99)?;
//! let padded = pad(b"hello", capacity)?;
//! assert_eq!(padded.len(), capacity);
//! assert_eq!(unpad(&padded)?, b"hello");
//! # Ok::<(), qrier_bundle::BundleError>(())
//! ```

use zeroize::Zeroizing;

use crate::BundleError;

/// Довжина префікса в доповненому тексті.
pub const PADDING_OVERHEAD: usize = 4;

/// Доповнює дані нулями рівно до `capacity`. Нулі лежать під AEAD, а їхня кількість прихована.
///
/// # Помилки
///
/// [`BundleError::TooLarge`], якщо дані з префіксом не вміщуються в `capacity`.
pub fn pad(data: &[u8], capacity: usize) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    if data.len() > capacity.saturating_sub(PADDING_OVERHEAD) || capacity < PADDING_OVERHEAD {
        return Err(BundleError::TooLarge);
    }
    let length = u32::try_from(data.len()).map_err(|_| BundleError::TooLarge)?;
    let mut out = Zeroizing::new(vec![0u8; capacity]);
    out[..PADDING_OVERHEAD].copy_from_slice(&length.to_le_bytes());
    out[PADDING_OVERHEAD..PADDING_OVERHEAD + data.len()].copy_from_slice(data);
    Ok(out)
}

/// Знімає доповнення. Текст автентифіковано AEAD, але формат перевіряється суворо: у доповненні
/// мають бути лише нулі.
///
/// # Помилки
///
/// [`BundleError::InvalidEncoding`], якщо довжина виходить за межі або доповнення не нульове.
pub fn unpad(plaintext: &[u8]) -> Result<&[u8], BundleError> {
    let (prefix, rest) = plaintext
        .split_first_chunk::<PADDING_OVERHEAD>()
        .ok_or(BundleError::InvalidEncoding)?;
    let length = u32::from_le_bytes(*prefix) as usize;
    if length > rest.len() {
        return Err(BundleError::InvalidEncoding);
    }
    let (data, padding) = rest.split_at(length);
    if padding.iter().any(|byte| *byte != 0) {
        return Err(BundleError::InvalidEncoding);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn length_is_always_the_capacity() {
        for data in [&b""[..], b"x", &[7u8; 100]] {
            let padded = pad(data, 104).unwrap();
            assert_eq!(padded.len(), 104);
            assert_eq!(unpad(&padded).unwrap(), data);
        }
    }

    #[test]
    fn exact_format_is_length_data_zeros() {
        let padded = pad(b"ab", 8).unwrap();
        assert_eq!(&padded[..], &[2, 0, 0, 0, b'a', b'b', 0, 0]);
    }

    #[test]
    fn capacity_limits_are_exact() {
        assert_eq!(&pad(&[1u8; 4], 8).unwrap()[..], &[4, 0, 0, 0, 1, 1, 1, 1]);
        assert_eq!(pad(&[1u8; 5], 8).unwrap_err(), BundleError::TooLarge);
        assert_eq!(&pad(b"", 4).unwrap()[..], &[0, 0, 0, 0]);
        for capacity in [0, 3] {
            assert_eq!(pad(b"", capacity).unwrap_err(), BundleError::TooLarge);
        }
    }

    #[test]
    fn malformed_plaintext_is_rejected() {
        for bad in [
            &b""[..],
            &[0, 0, 0],
            &[1, 0, 0, 0],
            &[5, 0, 0, 0, 1, 2, 3, 4],
            &[255, 255, 255, 255, 0, 0],
            &[1, 0, 0, 0, 7, 0, 1],
        ] {
            assert_eq!(
                unpad(bad).unwrap_err(),
                BundleError::InvalidEncoding,
                "{bad:?}"
            );
        }
        assert_eq!(unpad(&[0, 0, 0, 0]).unwrap(), b"");
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn round_trip_for_any_data(
            data in proptest::collection::vec(any::<u8>(), 0..512),
            extra in 0usize..512,
        ) {
            let capacity = data.len() + PADDING_OVERHEAD + extra;
            let padded = pad(&data, capacity).unwrap();
            prop_assert_eq!(padded.len(), capacity);
            prop_assert_eq!(unpad(&padded).unwrap(), &data[..]);
        }

        #[test]
        fn unpad_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = unpad(&bytes);
        }
    }
}
