//! Відбиток `node_id` із дванадцяти слів для звірення контакту вголос (рішення власника 2026-11-25,
//! ADR-0075; попередня редакція 2026-11-10 — шість слів, перші 66 бітів `node_id`).
//!
//! ```text
//! fp    := Argon2id(P = node_id, S = "qrier 2026-11-25 fingerprint v1", m = 64 МіБ, t = 3, p = 1, T = 17)
//! words := BIP39_EN[fp, по 11 бітів від старшого біта першого байта], 12 слів = 132 біти
//! ```
//!
//! Argon2id рахує `qrier_crypto::fingerprint`. Слова — англійський список BIP-39 [Ref 73]: 2 048 слів, 11 бітів
//! на слово. Контрольної суми BIP-39 тут немає: це не мнемоніка ключа, а відбиток, який люди порівнюють між
//! собою. Перші чотири літери однозначно визначають слово, тому розбір приймає й такі скорочення.
//!
//! **Обчислення дороге** (64 МіБ, близько 0,1 с на ПК і телефоні), тому:
//! - [`compute`] пропускає одне обчислення за раз на процес і пам'ятає останній результат: екран звірки
//!   й додавання контакта не рахують того самого двічі;
//! - [`compute_latest`] для запитів від незнайомих: черги немає, обчислення, яке вже не потрібне, бо людина
//!   відкрила інший запит, не починається;
//! - результат лежить у сховищі (`Store::fingerprint`) і з бази повторно не перевіряється.
//!
//! ```
//! use qrier_core::fingerprint::Fingerprint;
//!
//! let zero = Fingerprint::from_bits(&[0; 17]);
//! assert_eq!(zero.to_string(), ["abandon"; 12].join(" "));
//! assert_eq!(Fingerprint::parse(&["ABAN"; 12].join(" ")).unwrap(), zero);
//! ```

use core::fmt;
use std::sync::{Mutex, PoisonError};

use qrier_crypto::fingerprint::{FINGERPRINT_LEN, fingerprint_bits};
use qrier_crypto::{CryptoError, NodeId};

/// Слів у відбитку.
pub const WORDS: usize = 12;

/// Бітів на слово.
pub const BITS_PER_WORD: u32 = 11;

/// Байтів відбитка у сховищі: 132 біти, молодші 4 біти останнього байта нульові.
pub const BITS_LEN: usize = FINGERPRINT_LEN;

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

/// Відбиток: індекси дванадцяти слів.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    indices: [u16; WORDS],
}

/// Рядок не є відбитком.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintError {
    /// Слів не дванадцять.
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
    /// Відбиток із виходу Argon2id: перші 132 біти, по 11 на слово, від старшого. Молодші 4 біти
    /// останнього байта не входять.
    #[must_use]
    pub fn from_bits(bits: &[u8; BITS_LEN]) -> Self {
        let mut indices = [0; WORDS];
        for (position, index) in indices.iter_mut().enumerate() {
            let mut value = 0u16;
            for bit in 0..BITS_PER_WORD as usize {
                let at = position * BITS_PER_WORD as usize + bit;
                let set = bits[at / 8] >> (7 - at % 8) & 1;
                value = value << 1 | u16::from(set);
            }
            *index = value;
        }
        Self { indices }
    }

    /// 132 біти відбитка для сховища; молодші 4 біти останнього байта нульові.
    #[must_use]
    pub fn to_bits(&self) -> [u8; BITS_LEN] {
        let mut bits = [0u8; BITS_LEN];
        for (position, index) in self.indices.iter().enumerate() {
            for bit in 0..BITS_PER_WORD as usize {
                if index >> (BITS_PER_WORD as usize - 1 - bit) & 1 == 1 {
                    let at = position * BITS_PER_WORD as usize + bit;
                    bits[at / 8] |= 1 << (7 - at % 8);
                }
            }
        }
        bits
    }

    /// Розбирає відбиток, який людина прочитала або ввела: дванадцять слів через пропуски, регістр не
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

    /// Дванадцять слів.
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

/// Одне обчислення за раз на процес і останній результат.
static GATE: Mutex<Option<(NodeId, Fingerprint)>> = Mutex::new(None);
/// Запит, відбиток якого потрібен зараз (лише для [`compute_latest`]).
static WANTED: Mutex<Option<NodeId>> = Mutex::new(None);

/// Рахує відбиток `node` (Argon2id, 64 МіБ, близько 0,1 с). Блокує потік: з асинхронного коду — через
/// `spawn_blocking`. Одночасно йде не більше одного обчислення на процес; той самий `node` поспіль не
/// рахується вдруге.
///
/// # Помилки
///
/// [`CryptoError`] від Argon2id (не буває з чинними параметрами).
pub fn compute(node: &NodeId) -> Result<Fingerprint, CryptoError> {
    let mut gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((last, fingerprint)) = *gate
        && last == *node
    {
        return Ok(fingerprint);
    }
    let fingerprint = Fingerprint::from_bits(&fingerprint_bits(node)?);
    *gate = Some((*node, fingerprint));
    Ok(fingerprint)
}

/// Те саме для запиту від незнайомого, який людина щойно відкрила (`research/crypto-v2.md`, 3.5): черги
/// немає. Поки рахується інший відбиток, цей чекає; якщо тим часом людина відкрила ще інший запит, повертає
/// `None` і нічого не рахує.
///
/// # Помилки
///
/// Як [`compute`].
pub fn compute_latest(node: &NodeId) -> Result<Option<Fingerprint>, CryptoError> {
    *WANTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(*node);
    let mut gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
    if *WANTED.lock().unwrap_or_else(PoisonError::into_inner) != Some(*node) {
        return Ok(None);
    }
    if let Some((last, fingerprint)) = *gate
        && last == *node
    {
        return Ok(Some(fingerprint));
    }
    let fingerprint = Fingerprint::from_bits(&fingerprint_bits(node)?);
    *gate = Some((*node, fingerprint));
    Ok(Some(fingerprint))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(Fingerprint::from_bits(&[0; 17]).words(), ["abandon"; WORDS]);
        assert_eq!(Fingerprint::from_bits(&[0xff; 17]).words(), ["zoo"; WORDS]);
        // 0000_0000 001… — перше слово має індекс 1, решта 0.
        let mut bytes = [0; 17];
        bytes[1] = 0b0010_0000;
        let mut expected = [0; WORDS];
        expected[0] = 1;
        assert_eq!(Fingerprint::from_bits(&bytes).indices, expected);
        // Дванадцяте слово — біти 121..132: останній із них — біт 4 байта 16.
        let mut bytes = [0; 17];
        bytes[16] = 0b0001_0000;
        let mut expected = [0; WORDS];
        expected[11] = 1;
        assert_eq!(Fingerprint::from_bits(&bytes).indices, expected);
        // Біти після 132-го не впливають.
        let mut bytes = [0; 17];
        bytes[16] = 0b0000_1111;
        assert_eq!(Fingerprint::from_bits(&bytes).indices, [0; WORDS]);
    }

    #[test]
    fn bits_round_trip_without_the_last_four() {
        let mut bytes = [0u8; 17];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let fingerprint = Fingerprint::from_bits(&bytes);
        let mut expected = bytes;
        expected[16] &= 0xf0;
        assert_eq!(fingerprint.to_bits(), expected);
        assert_eq!(Fingerprint::from_bits(&fingerprint.to_bits()), fingerprint);
    }

    #[test]
    fn parse_round_trips_and_accepts_prefixes() {
        let mut bytes = [0u8; 17];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(53).wrapping_add(7);
        }
        let fingerprint = Fingerprint::from_bits(&bytes);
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
    }

    #[test]
    fn bad_text_is_refused_with_its_reason() {
        assert_eq!(
            Fingerprint::parse("abandon abandon"),
            Err(FingerprintError::Count(2))
        );
        let six = ["abandon"; 6].join(" ");
        assert_eq!(Fingerprint::parse(&six), Err(FingerprintError::Count(6)));
        let mut words = ["abandon"; WORDS];
        words[2] = "qrier";
        assert_eq!(
            Fingerprint::parse(&words.join(" ")),
            Err(FingerprintError::Word(2))
        );
        // Менше чотирьох літер — неоднозначно, навіть якщо одне слово починається так.
        let mut words = ["abandon"; WORDS];
        words[0] = "aba";
        assert_eq!(
            Fingerprint::parse(&words.join(" ")),
            Err(FingerprintError::Word(0))
        );
    }

    /// Обчислення — Argon2id із чинними параметрами: збігається з `qrier_crypto::fingerprint` і з вектором
    /// у `tests/vectors/fingerprint-v1.json` (перевіряє `tests/fingerprint.rs`).
    #[test]
    fn compute_is_the_crypto_bits_and_repeats_from_memory() {
        let node = NodeId::from_bytes([3; 32]);
        let expected = Fingerprint::from_bits(&fingerprint_bits(&node).unwrap());
        assert_eq!(compute(&node).unwrap(), expected);
        assert_eq!(compute(&node).unwrap(), expected);
        assert_eq!(compute_latest(&node).unwrap(), Some(expected));
    }

    /// Черги немає: запит, що чекав на чуже обчислення, поки людина відкрила новіший, не рахується зовсім і
    /// повертає `None` (ADR-0075).
    #[test]
    fn an_older_request_waiting_for_the_gate_gives_way_to_a_newer_one() {
        let older = NodeId::from_bytes([0x51; 32]);
        let newer = NodeId::from_bytes([0x52; 32]);
        let gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
        let waiting = std::thread::spawn(move || compute_latest(&older));
        // Запит записав себе й чекає на замок. Інший тест цього процесу міг записати свій — тоді `older` так
        // само вже не останній, тож висновок той самий.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while *WANTED.lock().unwrap_or_else(PoisonError::into_inner) != Some(older)
            && std::time::Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        *WANTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(newer);
        drop(gate);
        assert_eq!(waiting.join().unwrap().unwrap(), None);
    }
}
