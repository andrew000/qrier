//! Ключі тегів адресата.
//!
//! Обчислення `dest_tag` і `route_hint` буде додано разом із рештою модуля; тут поки лише сам
//! ключ, потрібний контактній картці та сесії.

use core::fmt;

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Симетричний ключ, з якого обчислюються теги. Очищається при знищенні.
pub struct TagKey(Zeroizing<[u8; Self::LEN]>);

impl TagKey {
    /// Довжина ключа.
    pub const LEN: usize = 32;

    /// Створює новий випадковий ключ.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut key = Zeroizing::new([0u8; Self::LEN]);
        rng.fill_bytes(&mut key[..]);
        Self(key)
    }

    /// Відновлює ключ із байтів.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// Байти ключа.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Порівнює ключі за сталий час.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0[..].ct_eq(&other.0[..]).into()
    }
}

impl fmt::Debug for TagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TagKey([REDACTED])")
    }
}
