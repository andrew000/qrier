//! Виведення ключів і PRF: HKDF-SHA-256 [Ref 129] і HMAC-SHA-256 [Ref 130] (ADR-0001, рішення власника
//! 2026-11-25; `docs/research/crypto-v2.md`, розділ 2.2).
//!
//! - **Таємні виведення** — [`hkdf()`]: Extract із сіллю (32 нулі, якщо природної немає) над секретами,
//!   Expand із міткою застосування в `info`.
//! - **PRF і MAC** — [`hmac()`].
//! - **Ratchet** — KDF_RK і KDF_CK специфікації Double Ratchet [Ref 15, §5.2].
//!
//! Мітки — глобально унікальні рядки `qrier <дата> <призначення> v<версія>`. Відкриті хеші — модуль
//! [`crate::hash`].

use hkdf::HkdfExtract;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

type Key = Zeroizing<[u8; 32]>;

/// Сіль HKDF без природної солі: 32 нулі (RFC 5869 §2.2).
const ZERO_SALT: [u8; 32] = [0; 32];

/// Ключ запису про відправника в `Initiation`.
pub(crate) const CONTEXT_SENDER_BOX: &str = "qrier 2026-11-25 session-sender v1";
/// Розгортання секрету початку сесії в ключі сесії.
pub(crate) const CONTEXT_SESSION_KEYS: &str = "qrier 2026-11-25 session-keys v1";
/// Прозапис початку сесії (тегований хеш).
pub(crate) const CONTEXT_SESSION_TRANSCRIPT: &str = "qrier 2026-11-25 session-transcript v1";
/// Ідентифікатор `Initiation` (тегований хеш).
pub(crate) const CONTEXT_INIT_ID: &str = "qrier 2026-11-25 init-id v1";
/// Ключ шифрування `Initiation` (приховує його від кур'єрів без картки).
pub(crate) const CONTEXT_INIT_WRAP: &str = "qrier 2026-11-25 init-wrap v1";
/// Кореневий крок ratchet (KDF_RK).
pub(crate) const CONTEXT_RATCHET_ROOT: &str = "qrier 2026-11-25 ratchet-root v1";
/// Ключ тіла повідомлення Sender Keys.
pub(crate) const CONTEXT_SENDER_KEY_BODY: &str = "qrier 2026-11-25 sender-key-body v1";
/// `aad` повідомлення Sender Keys (тегований хеш).
pub(crate) const CONTEXT_SENDER_KEY_AAD: &str = "qrier 2026-11-25 sender-key-aad v1";
/// Ключ запису у файлі PIN-слотів версії 3.
pub(crate) const CONTEXT_PIN_SLOT: &str = "qrier 2026-11-25 pin-slot v1";
/// Маска поля довжини.
const CONTEXT_LENGTH_MASK: &str = "qrier 2026-11-25 length-mask v1";

/// Вхід KDF_CK для ключа повідомлення [Ref 15, §5.2].
const CHAIN_MESSAGE: &[u8] = &[0x01];
/// Вхід KDF_CK для наступного ключа ланцюга.
const CHAIN_NEXT: &[u8] = &[0x02];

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

/// 32-байтовий ключ: `HKDF(0, конкатенація parts, context)`.
///
/// Конкатенація є однозначною лише тоді, коли всі частини мають фіксовану довжину або викликач сам кодує
/// їхні довжини.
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
    derive_expand::<32>(context, parts)
}

/// `N` байтів: `HKDF(0, конкатенація parts, context)`.
pub(crate) fn derive_expand<const N: usize>(context: &str, parts: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    hkdf(&ZERO_SALT, parts, &[context.as_bytes()], &mut out[..]);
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
    let output = hmac(key, &[CONTEXT_LENGTH_MASK.as_bytes(), nonce]);
    u16::from_le_bytes([output[0], output[1]])
}

/// KDF_RK [Ref 15, §5.2] з шифруванням заголовків: `HKDF(salt = root, ikm = input, «ratchet-root», 96)` =
/// `(новий корінь, ключ ланцюга, наступний ключ заголовків)`. `input` — вихід DH, а на PQ-кроці ще й секрет
/// X-Wing.
pub(crate) fn kdf_root(root: &[u8; 32], input: &[&[u8]]) -> (Key, Key, Key) {
    let mut material = Zeroizing::new([0u8; 96]);
    hkdf(
        root,
        input,
        &[CONTEXT_RATCHET_ROOT.as_bytes()],
        &mut material[..],
    );
    (
        key_at(&material, 0),
        key_at(&material, 1),
        key_at(&material, 2),
    )
}

/// KDF_CK [Ref 15, §5.2]: `(наступний ключ ланцюга, ключ повідомлення)` = `(HMAC(ck, 0x02), HMAC(ck, 0x01))`.
pub(crate) fn kdf_chain(chain: &[u8; 32]) -> (Key, Key) {
    (hmac(chain, &[CHAIN_NEXT]), hmac(chain, &[CHAIN_MESSAGE]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_step_is_the_double_ratchet_kdf_ck() {
        let (next, message) = kdf_chain(&[1u8; 32]);
        assert_eq!(*message, *hmac(&[1u8; 32], &[&[0x01]]));
        assert_eq!(*next, *hmac(&[1u8; 32], &[&[0x02]]));
        assert_ne!(*next, *message);
        let (next2, _) = kdf_chain(&next);
        assert_ne!(*next2, *next);
    }

    #[test]
    fn root_step_is_hkdf_salted_with_the_root() {
        let (root, chain, header) = kdf_root(&[1u8; 32], &[&[2u8; 32], &[3u8; 32]]);
        let mut expected = [0u8; 96];
        hkdf(
            &[1u8; 32],
            &[&[2u8; 32], &[3u8; 32]],
            &[b"qrier 2026-11-25 ratchet-root v1"],
            &mut expected,
        );
        assert_eq!(&expected[..32], &root[..]);
        assert_eq!(&expected[32..64], &chain[..]);
        assert_eq!(&expected[64..], &header[..]);
    }

    #[test]
    fn root_step_depends_on_both_inputs() {
        let reference = *kdf_root(&[1u8; 32], &[&[2u8; 32]]).0;
        assert_ne!(*kdf_root(&[3u8; 32], &[&[2u8; 32]]).0, reference);
        assert_ne!(*kdf_root(&[1u8; 32], &[&[3u8; 32]]).0, reference);
    }

    #[test]
    fn root_step_outputs_are_distinct() {
        let (root, chain, header) = kdf_root(&[1u8; 32], &[&[2u8; 32]]);
        assert_ne!(*root, *chain);
        assert_ne!(*chain, *header);
        assert_ne!(*root, *header);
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
    }

    #[test]
    fn derive_key_is_hkdf_with_a_zero_salt() {
        let mut expected = [0u8; 32];
        hkdf(&[0; 32], &[b"a", b"b"], &[b"ctx"], &mut expected);
        assert_eq!(*derive_key("ctx", &[b"a", b"b"]), expected);
        assert_eq!(*derive_key("ctx", &[b"ab"]), expected);
        assert_ne!(*derive_key("other", &[b"ab"]), expected);
    }

    #[test]
    fn expand_matches_derive_key_prefix() {
        let short = derive_key("qrier test expand v1", &[b"a"]);
        let long = derive_expand::<64>("qrier test expand v1", &[b"a"]);
        assert_eq!(&long[..32], &short[..]);
    }
}
