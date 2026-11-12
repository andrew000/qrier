//! Помилки сховища.

use core::fmt;

use qrier_bundle::BundleError;
use qrier_crypto::CryptoError;
use rusqlite::ErrorCode;

/// Помилка операції крейта `qrier-store`.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// Для цього ключа немає файлу профілю.
    NoProfile,
    /// Склад каталогу профілів не відповідає очікуваному.
    BadDirectory,
    /// Файл бази заповнено. Власні дані не витісняються, тому операція відмовляє.
    Full,
    /// База новіша за цей код: файл не змінено.
    SchemaTooNew {
        /// Версія в файлі.
        found: u32,
        /// Найновіша версія, яку знає код.
        known: u32,
    },
    /// `PRAGMA` не прийнято або значення не збіглося з очікуваним.
    Pragma(&'static str),
    /// Файл не є базою під цим ключем або пошкоджений.
    Corrupt,
    /// Значення аргументу поза допустимими межами.
    InvalidArgument(&'static str),
    /// Помилка SQLite.
    Sql(rusqlite::Error),
    /// Помилка файлової системи.
    Io(std::io::Error),
    /// Помилка криптографічної операції.
    Crypto(CryptoError),
    /// Помилка формату bundle.
    Bundle(BundleError),
    /// Повідомлення незнайомого не прийнято за правилами запитів (ADR-0085): нічого не змінено.
    Refused(crate::Refusal),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProfile => f.write_str("немає файлу профілю для цього ключа"),
            Self::BadDirectory => f.write_str("неправильний склад каталогу профілів"),
            Self::Full => f.write_str("файл бази заповнено"),
            Self::SchemaTooNew { found, known } => {
                write!(f, "версія бази {found} новіша за відому коду {known}")
            }
            Self::Pragma(name) => write!(f, "не вдалося встановити {name}"),
            Self::Corrupt => f.write_str("файл не є базою під цим ключем або пошкоджений"),
            Self::InvalidArgument(name) => write!(f, "значення {name} поза межами"),
            Self::Sql(error) => write!(f, "{error}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Crypto(error) => write!(f, "{error}"),
            Self::Bundle(error) => write!(f, "{error}"),
            Self::Refused(reason) => write!(f, "запит: {reason}"),
        }
    }
}

impl core::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DiskFull) => Self::Full,
            Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt) => Self::Corrupt,
            _ => Self::Sql(error),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CryptoError> for StoreError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<BundleError> for StoreError {
    fn from(error: BundleError) -> Self {
        Self::Bundle(error)
    }
}
