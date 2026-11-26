//! Відкриті хеші: SHA-256 із міткою в стилі BIP-340 [Ref 135] (рішення власника 2026-11-25, питання 8
//! дослідження `docs/research/crypto-v2.md`).
//!
//! ```text
//! tagged(tag, m) = SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ m)
//! ```
//!
//! Префікс — рівно один блок SHA-256 (64 байти), тож різні мітки дають різні перші блоки, а збіг
//! хешів із різними мітками є колізією SHA-256. Таємні входи сюди не потрапляють: для ключів є
//! HKDF і HMAC. Продовження довжини SHA-256 тут нічого не дає: хешуються відомі дані відомої довжини.
//!
//! ```
//! use qrier_crypto::hash::tagged;
//!
//! assert_ne!(tagged("qrier doc a", &[b"x"]), tagged("qrier doc b", &[b"x"]));
//! assert_eq!(tagged("qrier doc a", &[b"xy"]), tagged("qrier doc a", &[b"x", b"y"]));
//! ```

use sha2::{Digest, Sha256};

/// Довжина виходу.
pub const LEN: usize = 32;

/// Тегований SHA-256 над конкатенацією `parts`. Частини змінної довжини кодує викликач.
#[must_use]
pub fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; LEN] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_bip340_construction_by_hand() {
        let tag = Sha256::digest(b"t");
        let mut input = tag.to_vec();
        input.extend_from_slice(&tag);
        input.extend_from_slice(b"message");
        assert_eq!(
            tagged("t", &[b"message"]),
            <[u8; 32]>::from(Sha256::digest(&input))
        );
    }

    #[test]
    fn tags_and_parts_separate() {
        assert_ne!(tagged("a", &[b"m"]), tagged("b", &[b"m"]));
        assert_ne!(tagged("a", &[b"m"]), tagged("a", &[b"n"]));
        assert_eq!(tagged("a", &[b"mn"]), tagged("a", &[b"m", b"n"]));
    }
}
