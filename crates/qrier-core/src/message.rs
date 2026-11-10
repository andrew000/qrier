//! `Message` усередині `Envelope`, версія 1:
//! `версія (1) ‖ вид (1) ‖ lamport (8, LE) ‖ sent_at (8, LE) ‖ тіло` (ADR-0070).
//!
//! Вид 0 — текст. Інші види архітектури (файл, реакція, квитанція, груповий запис) зарезервовано:
//! розбір відхиляє невідомі версію й вид, тож нова версія не прочитається як стара. `thread/group_id`
//! і `attachments` з'являться разом із групами й файлами.

use zeroize::Zeroizing;

/// Версія формату.
pub const VERSION: u8 = 1;
/// Вид «текст».
pub const KIND_TEXT: u8 = 0;
/// Довжина полів перед тілом.
pub const HEADER_LEN: usize = 18;

/// Кодує текстове повідомлення.
#[must_use]
pub fn encode(lamport: u64, sent_at: u64, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + body.len()));
    out.push(VERSION);
    out.push(KIND_TEXT);
    out.extend_from_slice(&lamport.to_le_bytes());
    out.extend_from_slice(&sent_at.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Розбирає текстове повідомлення: `(lamport, sent_at, тіло)`. `None`, якщо байтів менше за заголовок,
/// версія не 1 або вид не текст.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<(u64, u64, &[u8])> {
    let ([version, kind], rest) = bytes.split_first_chunk::<2>()?;
    if *version != VERSION || *kind != KIND_TEXT {
        return None;
    }
    let (lamport, rest) = rest.split_first_chunk::<8>()?;
    let (sent_at, body) = rest.split_first_chunk::<8>()?;
    Some((
        u64::from_le_bytes(*lamport),
        u64::from_le_bytes(*sent_at),
        body,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_have_their_places() {
        let bytes = encode(0x0102_0304_0506_0708, 0x1112_1314_1516_1718, b"xy");
        assert_eq!(
            &bytes[..],
            [
                1, 0, 8, 7, 6, 5, 4, 3, 2, 1, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, b'x',
                b'y'
            ]
        );
    }

    #[test]
    fn header_alone_is_an_empty_body() {
        let bytes = encode(1, 2, b"");
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(decode(&bytes), Some((1, 2, &b""[..])));
    }

    #[test]
    fn short_input_is_refused() {
        for len in 0..HEADER_LEN {
            assert_eq!(decode(&encode(1, 2, b"")[..len]), None);
        }
    }

    #[test]
    fn other_versions_and_kinds_are_refused() {
        let good = encode(1, 2, b"x");
        for (index, value) in [(0, 0), (0, 2), (0, 0xff), (1, 1), (1, 0xff)] {
            let mut bad = good.clone();
            bad[index] = value;
            assert_eq!(decode(&bad), None, "байт {index} = {value}");
        }
    }
}
