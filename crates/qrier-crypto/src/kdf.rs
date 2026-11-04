//! Виведення ключів на режимі `derive_key` функції BLAKE3.
//!
//! Усі KDF крейта побудовано на BLAKE3 (ADR-0001). Контекст кожного застосування є окремою
//! глобально унікальною сталою, що дає доменне розділення.

use zeroize::{Zeroize, Zeroizing};

/// Контекст комбайнера гібридного KEM.
pub(crate) const CONTEXT_HYBRID_KEM: &str = "qrier 2026-11-04 hybrid-kem v1";

/// Виводить 32-байтовий ключ із конкатенації `parts` у заданому контексті.
///
/// Конкатенація є однозначною лише тоді, коли всі частини мають фіксовану довжину або
/// викликач сам кодує їхні довжини. Стан хешера очищається після обчислення.
///
/// # Приклад
///
/// ```
/// use qrier_crypto::kdf::derive_key;
///
/// let a = derive_key("qrier doc example one v1", &[b"secret", b"more"]);
/// let b = derive_key("qrier doc example two v1", &[b"secret", b"more"]);
/// assert_ne!(*a, *b);
/// ```
#[must_use]
pub fn derive_key(context: &str, parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        hasher.update(part);
    }
    let mut hash = hasher.finalize();
    let output = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    hasher.zeroize();
    output
}
