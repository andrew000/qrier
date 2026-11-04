//! Автентифіковане шифрування: ChaCha20-Poly1305 і XChaCha20-Poly1305.
//!
//! ChaCha20-Poly1305 з 12-байтовим nonce призначений для ключів одноразового використання,
//! таких як ключі повідомлень ratchet. XChaCha20-Poly1305 з 24-байтовим nonce безпечний
//! для випадкових nonce на довгоживучому ключі.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Довжина тега автентифікації.
pub const TAG_LEN: usize = 16;

/// Шифрує `plaintext` за допомогою ChaCha20-Poly1305. Результат містить шифротекст і тег.
///
/// Пара (`key`, `nonce`) не має повторюватися ніколи.
///
/// # Помилки
///
/// [`CryptoError::Aead`], якщо дані перевищують ліміт алгоритму.
///
/// # Приклад
///
/// ```
/// use qrier_crypto::aead::{open, seal};
///
/// let key = [7u8; 32];
/// let wire = seal(&key, &[0u8; 12], b"aad", b"text")?;
/// assert_eq!(&open(&key, &[0u8; 12], b"aad", &wire)?[..], b"text");
/// assert!(open(&key, &[0u8; 12], b"other", &wire).is_err());
/// # Ok::<(), qrier_crypto::CryptoError>(())
/// ```
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

/// Перевіряє тег і розшифровує результат [`seal`]. Відкритий текст очищається при знищенні.
///
/// # Помилки
///
/// [`CryptoError::Aead`], якщо тег не збігся.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    wire: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(*nonce), Payload { msg: wire, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Aead)
}

/// Шифрує `plaintext` за допомогою XChaCha20-Poly1305. Результат містить шифротекст і тег.
///
/// # Помилки
///
/// [`CryptoError::Aead`], якщо дані перевищують ліміт алгоритму.
pub fn xseal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    XChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

/// Перевіряє тег і розшифровує результат [`xseal`]. Відкритий текст очищається при знищенні.
///
/// # Помилки
///
/// [`CryptoError::Aead`], якщо тег не збігся.
pub fn xopen(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    wire: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    XChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&XNonce::from(*nonce), Payload { msg: wire, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Aead)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tampering_with_any_byte_is_detected() {
        let key = [1u8; 32];
        let wire = seal(&key, &[2u8; 12], b"aad", b"payload").unwrap();
        assert_eq!(wire.len(), b"payload".len() + TAG_LEN);
        for i in 0..wire.len() {
            let mut bad = wire.clone();
            bad[i] ^= 1;
            assert_eq!(open(&key, &[2u8; 12], b"aad", &bad), Err(CryptoError::Aead));
        }
    }

    #[test]
    fn xchacha_rejects_wrong_nonce_and_key() {
        let key = [1u8; 32];
        let wire = xseal(&key, &[2u8; 24], b"", b"payload").unwrap();
        assert_eq!(
            &xopen(&key, &[2u8; 24], b"", &wire).unwrap()[..],
            b"payload"
        );
        assert!(xopen(&key, &[3u8; 24], b"", &wire).is_err());
        assert!(xopen(&[9u8; 32], &[2u8; 24], b"", &wire).is_err());
    }

    #[test]
    fn short_input_is_an_error_not_a_panic() {
        assert!(open(&[0u8; 32], &[0u8; 12], b"", &[1, 2, 3]).is_err());
        assert!(xopen(&[0u8; 32], &[0u8; 24], b"", &[]).is_err());
    }
}
