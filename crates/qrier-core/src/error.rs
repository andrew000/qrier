//! Помилки вузла.

use core::fmt;

use qrier_bundle::BundleError;
use qrier_crypto::CryptoError;
use qrier_store::StoreError;
use qrier_sync::SyncError;

/// Помилка вузла.
#[derive(Debug)]
pub enum NodeError {
    /// Сховище.
    Store(StoreError),
    /// Криптографія.
    Crypto(CryptoError),
    /// Bundle.
    Bundle(BundleError),
    /// Викликач порушив порядок викликів сесії.
    Sync(SyncError),
    /// У сховищі немає ідентичності: вузол ще не створено.
    NoIdentity,
    /// Немає чинної картки цього контакта.
    NoContact,
    /// Тіло не вміщується в найбільший клас bundle.
    TooLarge,
    /// Текст повідомлення не має потрібної форми.
    Malformed,
    /// Цей співрозмовник заблокований на 15 хвилин (ADR-0044).
    Banned,
    /// Вузол уже веде зустріч: одна за раз.
    Busy,
    /// Цей вузол — лише запит від незнайомого: надіслати йому можна після прийняття (ADR-0085).
    PendingRequest,
    /// Такого відкритого запиту немає.
    NoRequest,
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "сховище: {error}"),
            Self::Crypto(error) => write!(f, "криптографія: {error}"),
            Self::Bundle(error) => write!(f, "bundle: {error}"),
            Self::Sync(error) => write!(f, "зустріч: {error}"),
            Self::NoIdentity => f.write_str("вузол ще не створено"),
            Self::NoContact => f.write_str("немає чинної картки контакта"),
            Self::TooLarge => f.write_str("тіло не вміщується в bundle"),
            Self::Malformed => f.write_str("текст повідомлення не має потрібної форми"),
            Self::Banned => f.write_str("співрозмовник заблокований"),
            Self::Busy => f.write_str("вузол уже веде зустріч"),
            Self::PendingRequest => f.write_str("це запит від незнайомого: спершу прийміть його"),
            Self::NoRequest => f.write_str("такого запиту немає"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<StoreError> for NodeError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<CryptoError> for NodeError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<BundleError> for NodeError {
    fn from(error: BundleError) -> Self {
        Self::Bundle(error)
    }
}

impl From<SyncError> for NodeError {
    fn from(error: SyncError) -> Self {
        Self::Sync(error)
    }
}
