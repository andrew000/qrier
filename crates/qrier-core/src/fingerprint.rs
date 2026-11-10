//! Відбиток `node_id` із шести слів для звірення контакту вголос (рішення власника 2026-11-10,
//! питання 5 плану `qrier-core`, ADR-0075).
//!
//! Слова — англійський список BIP-39 [Ref 73]: 2 048 слів, 11 бітів на слово, тож шість слів несуть
//! перші 66 бітів `node_id`, від старшого біта першого байта. Контрольної суми BIP-39 тут немає: це не
//! мнемоніка ключа, а відбиток, який люди порівнюють між собою. Перші чотири літери однозначно
//! визначають слово, тому розбір приймає й такі скорочення.
//!
//! ```
//! use qrier_core::fingerprint::Fingerprint;
//! use qrier_crypto::NodeId;
//!
//! let zero = Fingerprint::of(&NodeId::from_bytes([0; 32]));
//! assert_eq!(zero.to_string(), "abandon abandon abandon abandon abandon abandon");
//! assert_eq!(Fingerprint::parse("aban ABANDON aban aban aban aban").unwrap(), zero);
//! ```

use core::fmt;

use qrier_crypto::NodeId;

/// Слів у відбитку.
pub const WORDS: usize = 6;

/// Бітів на слово.
pub const BITS_PER_WORD: u32 = 11;

/// Список BIP-39 (`data/bip39-english.txt`, SHA-256 у `data/README.md`).
const WORDLIST: &str = include_str!("../data/bip39-english.txt");

/// Слова списку за індексом. Лінійний розбір рядка без виділення пам'яті; викликається рідко.
fn word(index: u16) -> &'static str {
    WORDLIST.lines().nth(usize::from(index)).unwrap_or_default()
}

/// Індекс слова за ним самим або його першими чотирма (чи більше) літерами.
fn index_of(text: &str) -> Option<u16> {
    let lower = text.to_ascii_lowercase();
    let mut found = None;
    for (index, word) in WORDLIST.lines().enumerate() {
        let matches = word == lower || (lower.len() >= 4 && word.starts_with(&lower));
        if matches {
            if found.is_some() {
                return None;
            }
            found = u16::try_from(index).ok();
        }
    }
    found
}

/// Відбиток: індекси шести слів.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    indices: [u16; WORDS],
}

/// Рядок не є відбитком.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintError {
    /// Слів не шість.
    Count(usize),
    /// Слова немає в списку або скорочення неоднозначне; номер слова з нуля.
    Word(usize),
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count(count) => write!(f, "у відбитку {WORDS} слів, а не {count}"),
            Self::Word(position) => write!(f, "слово {} не зі списку BIP-39", position + 1),
        }
    }
}

impl std::error::Error for FingerprintError {}

impl Fingerprint {
    /// Відбиток `node_id`: перші 66 бітів, по 11 на слово, від старшого біта.
    #[must_use]
    pub fn of(node: &NodeId) -> Self {
        let bytes = node.as_bytes();
        // Перші 9 байтів містять 72 біти, з яких беруться 66 старших.
        let mut head = [0u8; 16];
        head[..9].copy_from_slice(&bytes[..9]);
        let bits = u128::from_be_bytes(head);
        let mut indices = [0; WORDS];
        for (position, index) in indices.iter_mut().enumerate() {
            let shift = 128 - BITS_PER_WORD * (position as u32 + 1);
            // 11 бітів завжди вміщаються в u16.
            *index = ((bits >> shift) & 0x7ff) as u16;
        }
        Self { indices }
    }

    /// Розбирає відбиток, який людина прочитала або ввела: шість слів через пропуски, регістр не
    /// важить, досить перших чотирьох літер.
    ///
    /// # Помилки
    ///
    /// [`FingerprintError`].
    pub fn parse(text: &str) -> Result<Self, FingerprintError> {
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.len() != WORDS {
            return Err(FingerprintError::Count(words.len()));
        }
        let mut indices = [0; WORDS];
        for (position, (index, word)) in indices.iter_mut().zip(&words).enumerate() {
            *index = index_of(word).ok_or(FingerprintError::Word(position))?;
        }
        Ok(Self { indices })
    }

    /// Чи це відбиток `node`.
    #[must_use]
    pub fn matches(&self, node: &NodeId) -> bool {
        *self == Self::of(node)
    }

    /// Шість слів.
    #[must_use]
    pub fn words(&self) -> [&'static str; WORDS] {
        self.indices.map(word)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words().join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(bytes: [u8; 32]) -> NodeId {
        NodeId::from_bytes(bytes)
    }

    #[test]
    fn wordlist_has_the_bip39_properties() {
        let words: Vec<&str> = WORDLIST.lines().collect();
        assert_eq!(words.len(), 2048);
        assert_eq!(words[0], "abandon");
        assert_eq!(words[1], "ability");
        assert_eq!(words[2047], "zoo");
        assert!(
            words.windows(2).all(|pair| pair[0] < pair[1]),
            "упорядковані й різні"
        );
        assert!(
            words
                .iter()
                .all(|w| (3..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()))
        );
        let mut prefixes: Vec<&str> = words.iter().map(|w| &w[..w.len().min(4)]).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        assert_eq!(prefixes.len(), 2048, "перші чотири літери однозначні");
    }

    #[test]
    fn bits_are_taken_from_the_top_eleven_at_a_time() {
        assert_eq!(Fingerprint::of(&node([0; 32])).words(), ["abandon"; WORDS]);
        assert_eq!(Fingerprint::of(&node([0xff; 32])).words(), ["zoo"; WORDS]);
        // 0000_0000 001… — перше слово має індекс 1, решта 0.
        let mut bytes = [0; 32];
        bytes[1] = 0b0010_0000;
        assert_eq!(Fingerprint::of(&node(bytes)).indices, [1, 0, 0, 0, 0, 0]);
        // Шосте слово — біти 55..66: останній із них — старший біт байта 8.
        let mut bytes = [0; 32];
        bytes[8] = 0b1000_0000;
        assert_eq!(Fingerprint::of(&node(bytes)).indices, [0, 0, 0, 0, 0, 2]);
        // Біти після 66-го не впливають.
        let mut bytes = [0; 32];
        bytes[8] = 0b0011_1111;
        bytes[9..].fill(0xff);
        assert_eq!(Fingerprint::of(&node(bytes)).indices, [0; WORDS]);
    }

    #[test]
    fn parse_round_trips_and_accepts_prefixes() {
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let id = node(bytes);
        let fingerprint = Fingerprint::of(&id);
        assert_eq!(
            Fingerprint::parse(&fingerprint.to_string()).unwrap(),
            fingerprint
        );
        let short: Vec<String> = fingerprint
            .words()
            .iter()
            .map(|w| w[..w.len().min(4)].to_uppercase())
            .collect();
        assert_eq!(Fingerprint::parse(&short.join("  ")).unwrap(), fingerprint);
        assert!(fingerprint.matches(&id));
        bytes[0] ^= 0x80;
        assert!(!fingerprint.matches(&node(bytes)));
    }

    #[test]
    fn bad_text_is_refused_with_its_reason() {
        assert_eq!(
            Fingerprint::parse("abandon abandon"),
            Err(FingerprintError::Count(2))
        );
        assert_eq!(
            Fingerprint::parse("abandon abandon qrier abandon abandon abandon"),
            Err(FingerprintError::Word(2))
        );
        // Менше чотирьох літер — неоднозначно, навіть якщо одне слово починається так.
        assert_eq!(
            Fingerprint::parse("aba abandon abandon abandon abandon abandon"),
            Err(FingerprintError::Word(0))
        );
    }
}
