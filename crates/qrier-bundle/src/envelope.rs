//! Вміст bundle після розшифрування.
//!
//! `Envelope` несе секрет ACK і тіло. Структура повідомлення належить вищому рівню: для цього крейта
//! тіло є непрозорими байтами. Кодування `postcard` лежить під AEAD, тому неканонічні varint тут
//! не дають кур'єру нічого: змінити ці байти без ключа неможливо.
//!
//! ```text
//! Envelope := ack_secret (32) ‖ тег варіанта тіла (1) ‖ довжина (varint) ‖ тіло
//! ```

use qrier_crypto::AckSecret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::BundleError;
use crate::bundle::Bundle;

/// Тіло повідомлення.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Непрозорі байти, які розбирає вищий рівень.
    Opaque(Zeroizing<Vec<u8>>),
}

/// Вміст bundle після розшифрування.
pub struct Envelope {
    /// Секрет, зобов'язання на який лежить у `ack_commit` заголовка.
    pub ack_secret: AckSecret,
    /// Тіло.
    pub body: Body,
}

impl core::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Envelope").finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
enum WireBody<'a> {
    Opaque(&'a [u8]),
}

#[derive(Serialize, Deserialize)]
struct WireEnvelope<'a> {
    ack_secret: [u8; AckSecret::LEN],
    #[serde(borrow)]
    body: WireBody<'a>,
}

/// Найбільша довжина varint для довжин тут: тіло менше за 64 KiB.
const VARINT_MAX: usize = 3;
const TAG_LEN: usize = 1;

impl Envelope {
    /// Накладні витрати кодування понад довжину тіла, не більше цього значення.
    pub const MAX_OVERHEAD: usize = AckSecret::LEN + TAG_LEN + VARINT_MAX;

    /// Створює конверт із непрозорим тілом.
    #[must_use]
    pub fn opaque(ack_secret: AckSecret, body: &[u8]) -> Self {
        Self {
            ack_secret,
            body: Body::Opaque(Zeroizing::new(body.to_vec())),
        }
    }

    /// Кодує конверт. Результат містить секрети і очищається при знищенні.
    ///
    /// # Помилки
    ///
    /// [`BundleError::TooLarge`], якщо конверт не вміщується в найбільший bundle.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, BundleError> {
        let Body::Opaque(data) = &self.body;
        if data.len() + Self::MAX_OVERHEAD > Bundle::MAX_LEN {
            return Err(BundleError::TooLarge);
        }
        let wire = WireEnvelope {
            ack_secret: *self.ack_secret.as_bytes(),
            body: WireBody::Opaque(data),
        };
        // Місце виділено заздалегідь, тому копій секрету в перевиділеній пам'яті не лишається.
        let buffer = Vec::with_capacity(data.len() + Self::MAX_OVERHEAD);
        postcard::to_extend(&wire, buffer)
            .map(Zeroizing::new)
            .map_err(|_| BundleError::InvalidEncoding)
    }

    /// Розбирає конверт. Зайві байти після кінця є помилкою.
    ///
    /// # Помилки
    ///
    /// [`BundleError::TooLarge`] для входу, більшого за bundle, а
    /// [`BundleError::InvalidEncoding`] за неправильного кодування.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        if bytes.len() > Bundle::MAX_LEN {
            return Err(BundleError::TooLarge);
        }
        let (wire, rest): (WireEnvelope<'_>, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| BundleError::InvalidEncoding)?;
        if !rest.is_empty() {
            return Err(BundleError::InvalidEncoding);
        }
        let WireBody::Opaque(data) = wire.body;
        Ok(Self::opaque(AckSecret::from_bytes(&wire.ack_secret), data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn secret() -> AckSecret {
        AckSecret::from_bytes(&[0x42; AckSecret::LEN])
    }

    #[test]
    fn round_trip() {
        for body in [&b""[..], b"hello", &vec![7u8; 60_000]] {
            let bytes = Envelope::opaque(secret(), body).to_bytes().unwrap();
            assert!(bytes.len() <= body.len() + Envelope::MAX_OVERHEAD);
            let parsed = Envelope::from_bytes(&bytes).unwrap();
            assert_eq!(parsed.ack_secret.as_bytes(), secret().as_bytes());
            let Body::Opaque(data) = &parsed.body;
            assert_eq!(&data[..], body);
        }
    }

    #[test]
    fn exact_encoding() {
        let bytes = Envelope::opaque(secret(), b"ab").to_bytes().unwrap();
        let mut expected = vec![0x42u8; 32];
        expected.extend_from_slice(&[0, 2, b'a', b'b']);
        assert_eq!(&bytes[..], &expected[..]);
    }

    #[test]
    fn malformed_input_is_rejected() {
        let good = Envelope::opaque(secret(), b"ab").to_bytes().unwrap();
        let mut trailing = good.to_vec();
        trailing.push(0);
        let mut unknown_variant = good.to_vec();
        unknown_variant[32] = 1;
        let mut too_long = good.to_vec();
        too_long[33] = 3;
        for bad in [
            &trailing[..],
            &unknown_variant,
            &too_long,
            &good[..good.len() - 1],
            &good[..31],
            &[],
        ] {
            assert_eq!(
                Envelope::from_bytes(bad).unwrap_err(),
                BundleError::InvalidEncoding
            );
        }
    }

    #[test]
    fn size_limits_are_enforced() {
        assert_eq!(
            Envelope::from_bytes(&vec![0u8; Bundle::MAX_LEN + 1]).unwrap_err(),
            BundleError::TooLarge
        );
        let largest = Bundle::MAX_LEN - Envelope::MAX_OVERHEAD;
        assert!(
            Envelope::opaque(secret(), &vec![0u8; largest])
                .to_bytes()
                .is_ok()
        );
        assert_eq!(
            Envelope::opaque(secret(), &vec![0u8; largest + 1])
                .to_bytes()
                .unwrap_err(),
            BundleError::TooLarge
        );
    }

    /// Довжина тіла, більша за вхід, не призводить до виділення пам'яті.
    #[test]
    fn huge_declared_length_is_rejected_without_allocation() {
        let mut bytes = vec![0x42u8; 32];
        bytes.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(
            Envelope::from_bytes(&bytes).unwrap_err(),
            BundleError::InvalidEncoding
        );
    }

    #[test]
    fn debug_does_not_reveal_the_secret_or_the_body() {
        let text = format!("{:?}", Envelope::opaque(secret(), b"secret text"));
        assert!(!text.contains("66"));
        assert!(!text.contains("secret text"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = Envelope::from_bytes(&bytes);
        }

        #[test]
        fn any_body_round_trips(body in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let bytes = Envelope::opaque(secret(), &body).to_bytes().unwrap();
            let parsed = Envelope::from_bytes(&bytes).unwrap();
            let Body::Opaque(data) = &parsed.body;
            prop_assert_eq!(&data[..], &body[..]);
        }
    }
}
