//! Помилки протоколу зустрічі.

use core::fmt;

use qrier_crypto::CryptoError;

/// Помилка крейта `qrier-sync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SyncError {
    /// Помилка криптографічної операції.
    Crypto(CryptoError),
    /// Байти не відповідають формату.
    Malformed,
    /// Викликач порушив порядок викликів або передав непридатні параметри.
    Protocol,
    /// Фільтр не збудовано: елементів забагато для цього класу.
    Filter,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(error) => write!(f, "криптографічна помилка: {error:?}"),
            Self::Malformed => f.write_str("байти не відповідають формату"),
            Self::Protocol => f.write_str("порушено порядок викликів"),
            Self::Filter => f.write_str("фільтр не збудовано"),
        }
    }
}

impl std::error::Error for SyncError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_has_its_own_text() {
        let texts = [
            SyncError::Crypto(CryptoError::Noise).to_string(),
            SyncError::Malformed.to_string(),
            SyncError::Protocol.to_string(),
            SyncError::Filter.to_string(),
        ];
        for (index, text) in texts.iter().enumerate() {
            assert!(!text.is_empty());
            assert!(!texts[index + 1..].contains(text));
        }
    }
}
