//! Помилки криптографічних операцій.

use core::fmt;

/// Помилка операції крейта `qrier-crypto`.
///
/// Варіанти свідомо не містять подробиць: причина збою не має допомагати зловмиснику.
/// Зокрема, підмінений ML-KEM ciphertext не дає окремої помилки, бо FIPS 203 передбачає
/// неявне відхилення; такий випадок виявляється як [`CryptoError::Aead`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Вхідні байти мають неправильну довжину або формат.
    InvalidEncoding,
    /// Публічний ключ не пройшов перевірку, наприклад перевірку модуля FIPS 203 §7.2.
    InvalidKey,
    /// Спільний секрет X25519 є нульовим (точка малого порядку, RFC 7748 §6.1).
    KemFailure,
    /// Хоча б один компонент гібридного підпису не пройшов перевірку.
    Signature,
    /// Не вдалося створити підпис: збій джерела випадковості або вибірки з відхиленням.
    SigningFailed,
    /// Термін дії pre-key bundle минув.
    PreKeyExpired,
    /// Pre-key із таким ідентифікатором немає: він уже спожитий або ніколи не існував.
    PreKeyUnknown,
    /// У пулі вже максимальна кількість одноразових ключів.
    PoolFull,
    /// Сесію з таким `init_id` уже створено; повідомлення слід передати до наявної сесії.
    AlreadyResponded,
    /// Ініціатор назвав себе лише Node ID, а його ключі невідомі.
    UnknownSender,
    /// Повідомлення вже було прочитане.
    Replay,
    /// Пропущено більше повідомлень, ніж дозволяє `max_skip`.
    TooManySkipped,
    /// Автентифікований шифротекст не пройшов перевірку.
    Aead,
    /// Значення, обране співрозмовником, виходить за межі локальної політики.
    Policy,
    /// PIN або pepper не підходить жодному запису файлу слотів.
    WrongPin,
    /// Цей PIN уже відкриває запис файлу слотів.
    PinInUse,
    /// Сесія не має права на цю зміну файлу слотів.
    SlotDenied,
    /// Помилка рукостискання або транспорту Noise.
    Noise,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "неправильний формат даних",
            Self::InvalidKey => "недійсний публічний ключ",
            Self::KemFailure => "збій компонента гібридного KEM",
            Self::Signature => "недійсний гібридний підпис",
            Self::SigningFailed => "не вдалося створити підпис",
            Self::PreKeyExpired => "термін дії pre-key bundle минув",
            Self::PreKeyUnknown => "невідомий pre-key",
            Self::PoolFull => "пул pre-key заповнений",
            Self::AlreadyResponded => "сесію з таким init_id уже створено",
            Self::UnknownSender => "ключі ініціатора невідомі",
            Self::Replay => "повідомлення вже прочитане",
            Self::TooManySkipped => "забагато пропущених повідомлень",
            Self::Aead => "автентифікований шифротекст не пройшов перевірку",
            Self::Policy => "значення виходить за межі локальної політики",
            Self::WrongPin => "неправильний PIN",
            Self::PinInUse => "цей PIN уже використовується",
            Self::SlotDenied => "сесія не має права на цю зміну",
            Self::Noise => "помилка Noise",
        })
    }
}

impl core::error::Error for CryptoError {}
