//! Помилки формату bundle.

use core::fmt;

use qrier_crypto::CryptoError;

/// Помилка операції крейта `qrier-bundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundleError {
    /// Довжина bundle не дорівнює жодному класу розміру.
    InvalidLength,
    /// Невідома версія формату.
    UnsupportedVersion,
    /// Невідомий вид bundle.
    UnknownKind,
    /// У `flags` встановлено невідомі біти.
    UnknownFlags,
    /// `priority` поза межами від 0 до 3.
    InvalidPriority,
    /// `ttl` поза межами від 1 секунди до 30 діб.
    InvalidTtl,
    /// `created_at` не округлено до години.
    InvalidCreatedAt,
    /// `size_class` не відповідає довжині або невідомий.
    ClassMismatch,
    /// `bundle_id` не збігається зі вмістом.
    IdMismatch,
    /// Довжина payload не дорівнює ємності класу.
    PayloadSize,
    /// Дані не вміщуються в доступний розмір.
    TooLarge,
    /// Цей вид bundle не можна створити таким способом.
    UnsupportedKind,
    /// Неправильне кодування вкладених даних.
    InvalidEncoding,
    /// Порожній файл не передається.
    EmptyFile,
    /// Фрагмент не належить заявленому файлу або має неправильну форму.
    InvalidChunk,
    /// Збирання цього файлу не почато.
    UnknownFile,
    /// Перевищено межу стану збирання файлів, яку задав викликач.
    AssemblyLimit,
    /// Кадр порушує формат або суперечить уже отриманому.
    InvalidFrame,
    /// Кадр лежить поза вікном потоку.
    FrameOutOfWindow,
    /// Перевищено межу кількості потоків, яку задав викликач.
    StreamLimit,
    /// Помилка криптографічної операції, наприклад перевірки PoW.
    Crypto(CryptoError),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("довжина bundle не дорівнює класу розміру"),
            Self::UnsupportedVersion => f.write_str("невідома версія формату"),
            Self::UnknownKind => f.write_str("невідомий вид bundle"),
            Self::UnknownFlags => f.write_str("невідомі прапорці"),
            Self::InvalidPriority => f.write_str("priority поза межами"),
            Self::InvalidTtl => f.write_str("ttl поза межами"),
            Self::InvalidCreatedAt => f.write_str("created_at не округлено до години"),
            Self::ClassMismatch => f.write_str("size_class не відповідає довжині"),
            Self::IdMismatch => f.write_str("bundle_id не збігається зі вмістом"),
            Self::PayloadSize => f.write_str("довжина payload не дорівнює ємності класу"),
            Self::TooLarge => f.write_str("дані не вміщуються в доступний розмір"),
            Self::UnsupportedKind => f.write_str("цей вид bundle не можна створити таким способом"),
            Self::InvalidEncoding => f.write_str("неправильне кодування"),
            Self::EmptyFile => f.write_str("порожній файл"),
            Self::InvalidChunk => f.write_str("фрагмент не належить файлу"),
            Self::UnknownFile => f.write_str("збирання цього файлу не почато"),
            Self::AssemblyLimit => f.write_str("перевищено межу стану збирання файлів"),
            Self::InvalidFrame => f.write_str("неправильний кадр"),
            Self::FrameOutOfWindow => f.write_str("кадр поза вікном потоку"),
            Self::StreamLimit => f.write_str("перевищено межу кількості потоків"),
            Self::Crypto(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for BundleError {}

impl From<CryptoError> for BundleError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}
