//! Файл картки `.qrier-card` (рішення власника 2026-11-10, ADR-0073):
//! `магія "QRCARD" (6) ‖ версія (1) ‖ довжина (4, LE) ‖ байти PreKeyBundle`. Версія файла — версія картки
//! всередині: 3 (X-Wing, SHA-256, рішення власника 2026-11-25). Файли версій 1 і 2 не читаються: «картку не
//! розпізнано».
//!
//! На етапі 1 картка передається файлом, а не QR: один QR-код вміщує щонайбільше 2 953 байти, а картка
//! займає близько 7,8 КБ (`docs/plan-core.md`, «QR — відкладено»). Файл — недовірений вхід, тому розбір
//! суворий: неправильна магія, версія чи довжина, зайві байти й картка, яку не розбирає
//! `PreKeyBundle::from_bytes`, відкидаються. Підпис і строк перевіряє сховище, як і досі.

use qrier_crypto::PreKeyBundle;

/// Розширення файла картки.
pub const EXTENSION: &str = "qrier-card";
/// Магія на початку файла.
pub const MAGIC: &[u8; 6] = b"QRCARD";
/// Версія формату файла: дорівнює [`PreKeyBundle::VERSION`]. Інші версії не читаються.
pub const VERSION: u8 = PreKeyBundle::VERSION;
/// Довжина заголовка: магія, версія, довжина.
pub const HEADER_LEN: usize = 11;
/// Найбільша довжина картки у файлі: з запасом понад нинішні 7,8 КБ, але не безмежна.
pub const MAX_CARD_LEN: usize = 64 * 1024;

/// Чому файл картки відкинуто.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardFileError {
    /// Немає магії `QRCARD`.
    NotACard,
    /// Інша версія формату.
    Version(u8),
    /// Довжина не збігається з байтами файла або понад [`MAX_CARD_LEN`].
    Length,
    /// Картку не вдалося розібрати.
    Card,
}

impl core::fmt::Display for CardFileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotACard => f.write_str("це не файл картки Qrier"),
            Self::Version(version) => write!(f, "непідтримувана версія файла картки: {version}"),
            Self::Length => f.write_str("довжина картки у файлі неправильна"),
            Self::Card => f.write_str("картку у файлі не вдалося розібрати"),
        }
    }
}

impl std::error::Error for CardFileError {}

/// Файл картки з картки.
#[must_use]
pub fn encode(card: &PreKeyBundle) -> Vec<u8> {
    let body = card.to_bytes();
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Картка з файла.
///
/// # Помилки
///
/// [`CardFileError`].
pub fn decode(bytes: &[u8]) -> Result<PreKeyBundle, CardFileError> {
    let (magic, rest) = bytes
        .split_first_chunk::<6>()
        .ok_or(CardFileError::NotACard)?;
    if magic != MAGIC {
        return Err(CardFileError::NotACard);
    }
    let (&version, rest) = rest.split_first().ok_or(CardFileError::Length)?;
    if version != VERSION {
        return Err(CardFileError::Version(version));
    }
    let (len, body) = rest.split_first_chunk::<4>().ok_or(CardFileError::Length)?;
    let len = usize::try_from(u32::from_le_bytes(*len)).map_err(|_| CardFileError::Length)?;
    if len > MAX_CARD_LEN || len != body.len() {
        return Err(CardFileError::Length);
    }
    PreKeyBundle::from_bytes(body).map_err(|_| CardFileError::Card)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_err(bytes: &[u8]) -> Option<CardFileError> {
        decode(bytes).err()
    }

    #[test]
    fn header_fields_have_their_places() {
        let mut bytes = Vec::from(&MAGIC[..]);
        bytes.push(VERSION);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(b"abc");
        assert_eq!(bytes.len(), HEADER_LEN + 3);
        assert_eq!(
            decode_err(&bytes),
            Some(CardFileError::Card),
            "заголовок прийнято, картка — ні"
        );
    }

    #[test]
    fn damaged_files_are_refused_with_their_reason() {
        let mut good = Vec::from(&MAGIC[..]);
        good.push(VERSION);
        good.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decode_err(&good), Some(CardFileError::Card));
        assert_eq!(decode_err(b""), Some(CardFileError::NotACard));
        assert_eq!(decode_err(b"QRCAR"), Some(CardFileError::NotACard));
        assert_eq!(
            decode_err(b"QRCARX\x01\0\0\0\0"),
            Some(CardFileError::NotACard)
        );
        assert_eq!(decode_err(b"QRCARD"), Some(CardFileError::Length));
        for old in [1u8, 2, 4] {
            let mut file = Vec::from(&MAGIC[..]);
            file.push(old);
            file.extend_from_slice(&0u32.to_le_bytes());
            assert_eq!(
                decode_err(&file),
                Some(CardFileError::Version(old)),
                "файли версій 1 і 2 не читаються"
            );
        }
        assert_eq!(
            decode_err(b"QRCARD\x00\0\0\0\0"),
            Some(CardFileError::Version(0))
        );
        assert_eq!(decode_err(b"QRCARD\x03\0\0"), Some(CardFileError::Length));
        assert_eq!(
            decode_err(b"QRCARD\x03\x01\0\0\0"),
            Some(CardFileError::Length),
            "коротше за довжину"
        );
        assert_eq!(
            decode_err(b"QRCARD\x03\0\0\0\0x"),
            Some(CardFileError::Length),
            "зайві байти"
        );
        let mut huge = Vec::from(&b"QRCARD\x03"[..]);
        huge.extend_from_slice(&u32::try_from(MAX_CARD_LEN + 1).unwrap().to_le_bytes());
        huge.resize(HEADER_LEN + MAX_CARD_LEN + 1, 0);
        assert_eq!(decode_err(&huge), Some(CardFileError::Length));
    }
}
