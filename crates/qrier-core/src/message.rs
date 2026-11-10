//! Текст повідомлення всередині `Envelope`: `lamport (8, LE) ‖ sent_at (8, LE) ‖ тіло`.
//!
//! Це найменша форма для етапу 0: лише текст. Повний `Message` архітектури (`msg_id`, тред, вкладення,
//! реакції) належить `qrier-core`, тому формат тут не є сталим і версії не має (ADR-0054).

use zeroize::Zeroizing;

/// Довжина полів перед тілом.
pub const HEADER_LEN: usize = 16;

/// Кодує текст повідомлення.
#[must_use]
pub fn encode(lamport: u64, sent_at: u64, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + body.len()));
    out.extend_from_slice(&lamport.to_le_bytes());
    out.extend_from_slice(&sent_at.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Розбирає текст повідомлення: `(lamport, sent_at, тіло)`. `None`, якщо байтів менше за заголовок.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<(u64, u64, &[u8])> {
    let (lamport, rest) = bytes.split_first_chunk::<8>()?;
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
                8, 7, 6, 5, 4, 3, 2, 1, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, b'x', b'y'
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
            assert_eq!(decode(&vec![0; len]), None);
        }
    }
}
