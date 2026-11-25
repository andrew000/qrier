//! Виведення ключів на режимі `derive_key` функції BLAKE3.
//!
//! Усі KDF крейта побудовано на BLAKE3 (ADR-0001). Контекст кожного застосування є окремою
//! глобально унікальною сталою, що дає доменне розділення.

use hkdf::HkdfExtract;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

type Key = Zeroizing<[u8; 32]>;

/// Контекст комбайнера гібридного KEM.
pub(crate) const CONTEXT_HYBRID_KEM: &str = "qrier 2026-11-04 hybrid-kem v1";
/// Контекст ключа шифрування `Initiation` (приховує його від кур'єрів без картки).
pub(crate) const CONTEXT_INIT_WRAP: &str = "qrier 2026-11-04 init-wrap v1";
/// Контекст ключа, яким зашифровано відомості про відправника в `Initiation`.
pub(crate) const CONTEXT_SENDER_BOX: &str = "qrier 2026-11-04 session-sender v1";
/// Контекст спільного секрету початку сесії.
pub(crate) const CONTEXT_SESSION_INIT: &str = "qrier 2026-11-04 session-init v1";
/// Контекст розгортання спільного секрету в ключі сесії.
pub(crate) const CONTEXT_SESSION_KEYS: &str = "qrier 2026-11-04 session-keys v1";
/// Контекст кореневого кроку ratchet.
pub(crate) const CONTEXT_RATCHET_ROOT: &str = "qrier 2026-11-04 ratchet-root v1";

/// Контекст ключа тіла повідомлення Sender Keys.
pub(crate) const CONTEXT_SENDER_KEY_BODY: &str = "qrier 2026-11-04 sender-key-body v1";

/// Контекст ключа запису у файлі PIN-слотів версії 2 (ADR-0098). Версія 1 мала
/// `"qrier 2026-11-04 pin-slot v1"`; її файли новий код не відкриває.
pub(crate) const CONTEXT_PIN_SLOT: &str = "qrier 2026-11-19 pin-slot v2";

/// Контекст маски поля довжини.
const CONTEXT_LENGTH_MASK: &str = "qrier 2026-11-04 length-mask v1";

/// Мітка кроку ланцюга ratchet.
const CHAIN_NEXT: &[u8] = &[1];
/// Мітка ключа повідомлення ratchet.
const CHAIN_MESSAGE: &[u8] = &[2];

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

/// Виводить `N` байтів у режимі XOF. Вимоги до `parts` ті самі, що в [`derive_key`].
pub(crate) fn derive_expand<const N: usize>(context: &str, parts: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    let mut output = Zeroizing::new([0u8; N]);
    reader.fill(&mut output[..]);
    reader.zeroize();
    hasher.zeroize();
    output
}

/// HKDF-SHA-256 [RFC 5869]: Extract із сіллю `salt` над конкатенацією `ikm`, потім Expand з `info`
/// (конкатенація `info`) у `out`. PRK затирається.
///
/// # Паніки
///
/// Якщо `out` довший за 255 · 32 байти (межа RFC 5869 §2.3); викликачі крейта беруть сталі довжини.
///
/// ```
/// use qrier_crypto::kdf::hkdf;
///
/// let mut a = [0u8; 40];
/// let mut b = [0u8; 40];
/// hkdf(&[0; 32], &[b"secret"], &[b"one"], &mut a);
/// hkdf(&[0; 32], &[b"secret"], &[b"two"], &mut b);
/// assert_ne!(a, b);
/// ```
pub fn hkdf(salt: &[u8], ikm: &[&[u8]], info: &[&[u8]], out: &mut [u8]) {
    let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (mut prk, expander) = extract.finalize();
    prk.as_mut_slice().zeroize();
    if expander.expand_multi_info(info, out).is_err() {
        panic!("HKDF: вихід довший за 255 · 32 байти");
    }
}

/// HMAC-SHA-256 [RFC 2104] над конкатенацією `parts`: PRF і MAC із секретним ключем. Стан затирається
/// (`hmac` з фічею `zeroize`).
///
/// ```
/// use qrier_crypto::kdf::hmac;
///
/// assert_eq!(*hmac(b"key", &[b"a", b"b"]), *hmac(b"key", &[b"ab"]));
/// assert_ne!(*hmac(b"key", &[b"a"]), *hmac(b"other", &[b"a"]));
/// ```
#[must_use]
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    // HMAC приймає ключ будь-якої довжини: довший за блок хешується (RFC 2104 §2).
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        unreachable!("HMAC приймає ключ будь-якої довжини")
    };
    for part in parts {
        mac.update(part);
    }
    let mut tag = mac.finalize().into_bytes();
    let out = Zeroizing::new(<[u8; 32]>::from(tag));
    tag.as_mut_slice().zeroize();
    out
}

/// Розбиває 32-байтовий зріз виходу KDF на окремий ключ.
pub(crate) fn key_at<const N: usize>(material: &[u8; N], index: usize) -> Key {
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&material[index * 32..(index + 1) * 32]);
    key
}

/// Маска 2-байтового поля довжини: PRF від ключа і nonce повідомлення (ADR-0016).
pub(crate) fn length_mask(key: &[u8; 32], nonce: &[u8; 24]) -> u16 {
    let output = derive_key(CONTEXT_LENGTH_MASK, &[key, nonce]);
    u16::from_le_bytes([output[0], output[1]])
}

/// Кореневий крок ratchet: `(новий корінь, ключ ланцюга, наступний ключ заголовків)`.
pub(crate) fn kdf_root(root: &[u8; 32], input: &[u8; 32]) -> (Key, Key, Key) {
    let material = derive_expand::<96>(CONTEXT_RATCHET_ROOT, &[root, input]);
    (
        key_at(&material, 0),
        key_at(&material, 1),
        key_at(&material, 2),
    )
}

/// Крок симетричного ланцюга: `(наступний ключ ланцюга, ключ повідомлення)`.
pub(crate) fn kdf_chain(chain: &[u8; 32]) -> (Key, Key) {
    let mut next = blake3::keyed_hash(chain, CHAIN_NEXT);
    let mut message = blake3::keyed_hash(chain, CHAIN_MESSAGE);
    let keys = (
        Zeroizing::new(*next.as_bytes()),
        Zeroizing::new(*message.as_bytes()),
    );
    next.zeroize();
    message.zeroize();
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_step_separates_next_and_message_keys() {
        let (next, message) = kdf_chain(&[1u8; 32]);
        assert_ne!(*next, *message);
        let (next2, _) = kdf_chain(&next);
        assert_ne!(*next2, *next);
    }

    #[test]
    fn length_mask_depends_on_the_key_and_the_nonce() {
        let values: Vec<u16> = (0u8..16)
            .map(|byte| length_mask(&[1u8; 32], &[byte; 24]))
            .collect();
        assert!(values.iter().any(|value| *value != values[0]), "nonce");
        let values: Vec<u16> = (0u8..16)
            .map(|byte| length_mask(&[byte; 32], &[1u8; 24]))
            .collect();
        assert!(values.iter().any(|value| *value != values[0]), "ключ");
        assert!((0u8..16).any(|byte| length_mask(&[byte; 32], &[byte; 24]) != 0));
    }

    #[test]
    fn root_step_depends_on_both_inputs() {
        let reference = *kdf_root(&[1u8; 32], &[2u8; 32]).0;
        assert_ne!(*kdf_root(&[3u8; 32], &[2u8; 32]).0, reference);
        assert_ne!(*kdf_root(&[1u8; 32], &[3u8; 32]).0, reference);
    }

    #[test]
    fn root_step_outputs_are_distinct() {
        let (root, chain, header) = kdf_root(&[1u8; 32], &[2u8; 32]);
        assert_ne!(*root, *chain);
        assert_ne!(*chain, *header);
        assert_ne!(*root, *header);
    }

    #[test]
    fn expand_matches_derive_key_prefix() {
        let short = derive_key("qrier test expand v1", &[b"a"]);
        let long = derive_expand::<64>("qrier test expand v1", &[b"a"]);
        assert_eq!(&long[..32], &short[..]);
    }
}
