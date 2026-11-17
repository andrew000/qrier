//! Помилки містка. У Kotlin `QrierError` стає `QrierException` з тими самими кодами, що `Failure` десктопа;
//! тексти для людини формує Kotlin за кодом. Поле `detail` — лише діагностика: без PIN, текстів
//! повідомлень і ключів.

use core::fmt;

use qrier_core::api::ApiError;
use qrier_core::session::SessionError;

/// Помилка команди `QrierNode`.
#[derive(Debug, PartialEq, Eq, uniffi::Error)]
pub enum QrierError {
    /// PIN не підходить: однаково для будь-якої причини, зокрема «додати PIN» у decoy (ADR-0072).
    WrongPin,
    /// PIN закороткий.
    ShortPin,
    /// Команда не підходить до стану профілю.
    State,
    /// Android Keystore недоступний або ключ знищено.
    Vault {
        /// Діагностика.
        detail: String,
    },
    /// Токен картки невідомий.
    NoCard,
    /// Файл не є карткою Qrier або пошкоджений.
    BadCard {
        /// Діагностика.
        detail: String,
    },
    /// Строк дії картки поза переліком 7 / 30 / 90.
    Days,
    /// Текст порожній або довший за межу.
    TextLength,
    /// Мітка задовга або має керівні символи.
    Label,
    /// Інша помилка.
    Other {
        /// Діагностика.
        detail: String,
    },
}

impl QrierError {
    /// Код без даних: для журналу діагностики.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WrongPin => "wrongPin",
            Self::ShortPin => "shortPin",
            Self::State => "state",
            Self::Vault { .. } => "vault",
            Self::NoCard => "noCard",
            Self::BadCard { .. } => "badCard",
            Self::Days => "days",
            Self::TextLength => "textLength",
            Self::Label => "label",
            Self::Other { .. } => "other",
        }
    }

    pub(crate) fn other(error: impl fmt::Display) -> Self {
        Self::Other {
            detail: error.to_string(),
        }
    }
}

impl fmt::Display for QrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault { detail } | Self::BadCard { detail } | Self::Other { detail } => {
                write!(f, "{}: {detail}", self.code())
            }
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for QrierError {}

impl From<ApiError> for QrierError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Node(qrier_core::NodeError::Store(
                qrier_core::StoreError::InvalidArgument("label"),
            )) => Self::Label,
            ApiError::Node(qrier_core::NodeError::TooLarge) => Self::TextLength,
            other => Self::other(other),
        }
    }
}

impl From<SessionError> for QrierError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::WrongPin => Self::WrongPin,
            SessionError::ShortPin => Self::ShortPin,
            SessionError::State => Self::State,
            SessionError::Keystore(detail) => Self::Vault { detail },
            SessionError::Core(error) => error.into(),
            SessionError::Other(detail) => Self::Other { detail },
        }
    }
}

/// Помилка реалізації [`crate::SecretVault`] на боці Kotlin.
#[derive(Debug, PartialEq, Eq, uniffi::Error)]
pub enum VaultError {
    /// Ключа немає або його знищено (`KeyPermanentlyInvalidatedException` тощо).
    KeyUnavailable {
        /// Діагностика.
        detail: String,
    },
    /// Keystore тимчасово недоступний (наприклад, StrongBox зайнятий).
    Busy {
        /// Діагностика.
        detail: String,
    },
    /// Інша помилка Keystore.
    Failed {
        /// Діагностика.
        detail: String,
    },
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyUnavailable { detail } => write!(f, "ключ Keystore недоступний: {detail}"),
            Self::Busy { detail } => write!(f, "Keystore зайнятий: {detail}"),
            Self::Failed { detail } => write!(f, "помилка Keystore: {detail}"),
        }
    }
}

impl std::error::Error for VaultError {}

/// Kotlin кинув виняток, якого немає серед [`VaultError`]: для Rust це звичайна помилка Keystore.
impl From<uniffi::UnexpectedUniFFICallbackError> for VaultError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            detail: error.reason,
        }
    }
}
