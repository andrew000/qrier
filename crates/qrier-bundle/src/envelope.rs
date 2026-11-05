//! Вміст bundle після розшифрування.
//!
//! `Envelope` несе секрет ACK і тіло. Структура повідомлення належить вищому рівню: для цього крейта
//! тіло є непрозорими байтами або фрагментом файлу. Кодування `postcard` лежить під AEAD, тому
//! неканонічні varint тут не дають кур'єру нічого: змінити ці байти без ключа неможливо.
//!
//! ```text
//! Envelope := ack_secret (32) ‖ тег варіанта тіла (1) ‖ тіло
//! тіло 0   := довжина (varint) ‖ байти
//! тіло 1   := cid (32) ‖ index (varint) ‖ file_len (varint) ‖ довжина доказу (varint) ‖ доказ
//!             ‖ довжина даних (varint) ‖ дані
//! ```
//!
//! Доказ на дроті є плоским масивом байтів, запозиченим із вхідних даних. Його довжина
//! звіряється з очікуваною для цього індексу й файлу до виділення пам'яті.

use qrier_crypto::AckSecret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::BundleError;
use crate::bundle::Bundle;
use crate::chunk::{ChunkInfo, Cid};
use crate::merkle::Hash;

const HASH_LEN: usize = core::mem::size_of::<Hash>();

/// Тіло повідомлення.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Непрозорі байти, які розбирає вищий рівень.
    Opaque(Zeroizing<Vec<u8>>),
    /// Фрагмент файлу. Форму перевірено під час розбору, а належність файлу перевіряє
    /// [`ChunkInfo::verify`].
    Chunk(ChunkInfo, Zeroizing<Vec<u8>>),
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
    Chunk {
        cid: [u8; 32],
        index: u32,
        file_len: u64,
        proof: &'a [u8],
        data: &'a [u8],
    },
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
    /// Накладні витрати кодування понад довжину непрозорого тіла, не більше цього значення.
    pub const MAX_OVERHEAD: usize = AckSecret::LEN + TAG_LEN + VARINT_MAX;
    /// Накладні витрати кодування понад довжину даних фрагмента дозволеного файлу, не більше цього
    /// значення.
    pub const MAX_CHUNK_OVERHEAD: usize = Self::MAX_OVERHEAD + ChunkInfo::MAX_ENCODED_LEN;

    /// Створює конверт із непрозорим тілом.
    #[must_use]
    pub fn opaque(ack_secret: AckSecret, body: &[u8]) -> Self {
        Self {
            ack_secret,
            body: Body::Opaque(Zeroizing::new(body.to_vec())),
        }
    }

    /// Створює конверт із фрагментом файлу.
    #[must_use]
    pub fn chunk(ack_secret: AckSecret, info: ChunkInfo, data: &[u8]) -> Self {
        Self {
            ack_secret,
            body: Body::Chunk(info, Zeroizing::new(data.to_vec())),
        }
    }

    /// Кодує конверт. Результат містить секрети і очищається при знищенні.
    ///
    /// # Помилки
    ///
    /// [`BundleError::TooLarge`], якщо конверт не вміщується в найбільший bundle.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, BundleError> {
        let ack_secret = *self.ack_secret.as_bytes();
        match &self.body {
            Body::Opaque(data) => encode(
                &WireEnvelope {
                    ack_secret,
                    body: WireBody::Opaque(data),
                },
                data.len() + Self::MAX_OVERHEAD,
            ),
            Body::Chunk(info, data) => {
                let proof = info.proof.as_flattened();
                encode(
                    &WireEnvelope {
                        ack_secret,
                        body: WireBody::Chunk {
                            cid: info.cid.0,
                            index: info.index,
                            file_len: info.file_len,
                            proof,
                            data,
                        },
                    },
                    data.len() + Self::MAX_CHUNK_OVERHEAD,
                )
            }
        }
    }

    /// Розбирає конверт. Зайві байти після кінця є помилкою.
    ///
    /// # Помилки
    ///
    /// [`BundleError::TooLarge`] для входу, більшого за bundle, або файлу понад межу;
    /// [`BundleError::InvalidEncoding`] за неправильного кодування;
    /// [`BundleError::EmptyFile`] чи [`BundleError::InvalidChunk`] за неправильної форми фрагмента.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        if bytes.len() > Bundle::MAX_LEN {
            return Err(BundleError::TooLarge);
        }
        let (wire, rest): (WireEnvelope<'_>, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|_| BundleError::InvalidEncoding)?;
        if !rest.is_empty() {
            return Err(BundleError::InvalidEncoding);
        }
        let ack_secret = AckSecret::from_bytes(&wire.ack_secret);
        match wire.body {
            WireBody::Opaque(data) => Ok(Self::opaque(ack_secret, data)),
            WireBody::Chunk {
                cid,
                index,
                file_len,
                proof,
                data,
            } => {
                let (hashes, remainder) = proof.as_chunks::<HASH_LEN>();
                if !remainder.is_empty() {
                    return Err(BundleError::InvalidChunk);
                }
                // Форма перевіряється до виділення пам'яті на доказ і дані.
                ChunkInfo::check_shape(index, file_len, hashes.len(), data.len())?;
                let info = ChunkInfo {
                    cid: Cid(cid),
                    index,
                    file_len,
                    proof: hashes.to_vec(),
                };
                Ok(Self::chunk(ack_secret, info, data))
            }
        }
    }
}

/// Кодує в буфер відомого розміру, тому копій секрету в перевиділеній пам'яті не лишається.
fn encode(wire: &WireEnvelope<'_>, capacity: usize) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    if capacity > Bundle::MAX_LEN {
        return Err(BundleError::TooLarge);
    }
    postcard::to_extend(wire, Vec::with_capacity(capacity))
        .map(Zeroizing::new)
        .map_err(|_| BundleError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::{CHUNK_LEN, FileTree, MAX_DIRECT_FILE};
    use proptest::prelude::*;

    fn secret() -> AckSecret {
        AckSecret::from_bytes(&[0x42; AckSecret::LEN])
    }

    fn opaque_data(envelope: &Envelope) -> &[u8] {
        let Body::Opaque(data) = &envelope.body else {
            panic!("очікувалося непрозоре тіло");
        };
        data
    }

    #[test]
    fn round_trip() {
        for body in [&b""[..], b"hello", &vec![7u8; 60_000]] {
            let bytes = Envelope::opaque(secret(), body).to_bytes().unwrap();
            assert!(bytes.len() <= body.len() + Envelope::MAX_OVERHEAD);
            let parsed = Envelope::from_bytes(&bytes).unwrap();
            assert_eq!(parsed.ack_secret.as_bytes(), secret().as_bytes());
            assert_eq!(opaque_data(&parsed), body);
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
        unknown_variant[32] = 2;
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

    fn chunk_of(file: &[u8], index: u32) -> (ChunkInfo, Vec<u8>) {
        let tree = FileTree::new(file).unwrap();
        let (info, data) = tree.chunk(index).unwrap();
        (info, data.to_vec())
    }

    #[test]
    fn chunk_round_trips_and_still_verifies() {
        let file = vec![5u8; 3 * CHUNK_LEN + 11];
        for index in 0..4 {
            let (info, data) = chunk_of(&file, index);
            let bytes = Envelope::chunk(secret(), info.clone(), &data)
                .to_bytes()
                .unwrap();
            assert!(bytes.len() <= data.len() + Envelope::MAX_CHUNK_OVERHEAD);
            let parsed = Envelope::from_bytes(&bytes).unwrap();
            let Body::Chunk(read_info, read_data) = &parsed.body else {
                panic!("очікувався фрагмент");
            };
            assert_eq!(read_info, &info);
            assert_eq!(&read_data[..], &data[..]);
            read_info.verify(read_data).unwrap();
        }
    }

    /// Запис байт-у-байт за форматом: кодувальник тут не використовується.
    fn chunk_wire(index: &[u8], file_len: &[u8], proof: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x42u8; 32];
        out.push(1);
        out.extend_from_slice(&[0x11; 32]);
        out.extend_from_slice(index);
        out.extend_from_slice(file_len);
        postcard_bytes(&mut out, proof);
        postcard_bytes(&mut out, data);
        out
    }

    fn postcard_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        let mut len = bytes.len();
        while len >= 0x80 {
            out.push(u8::try_from(len & 0x7f).unwrap() | 0x80);
            len >>= 7;
        }
        out.push(u8::try_from(len).unwrap());
        out.extend_from_slice(bytes);
    }

    #[test]
    fn chunk_encoding_matches_the_format() {
        // Файл із 3 байтів: один фрагмент, доказ порожній.
        let wire = chunk_wire(&[0], &[3], &[], b"abc");
        let parsed = Envelope::from_bytes(&wire).unwrap();
        let Body::Chunk(info, data) = &parsed.body else {
            panic!("очікувався фрагмент");
        };
        assert_eq!(info.cid, Cid([0x11; 32]));
        assert_eq!((info.index, info.file_len), (0, 3));
        assert!(info.proof.is_empty());
        assert_eq!(&data[..], b"abc");
        assert_eq!(&parsed.to_bytes().unwrap()[..], &wire[..]);
    }

    #[test]
    fn chunk_of_wrong_shape_is_rejected() {
        // Два фрагменти: 61 440 + 1 байт, тобто file_len = 61 441 = 0x81 0xe0 0x03.
        let file_len = [0x81, 0xe0, 0x03];
        let hash = [0x22; 32];
        let last = [7u8; 1];
        assert!(Envelope::from_bytes(&chunk_wire(&[1], &file_len, &hash, &last)).is_ok());
        for (name, wire) in [
            ("немає доказу", chunk_wire(&[1], &file_len, &[], &last)),
            (
                "зайвий хеш",
                chunk_wire(&[1], &file_len, &[0x22; 64], &last),
            ),
            (
                "неціла кількість хешів",
                chunk_wire(&[1], &file_len, &[0x22; 33], &last),
            ),
            (
                "індекс поза файлом",
                chunk_wire(&[2], &file_len, &hash, &last),
            ),
            ("довгі дані", chunk_wire(&[1], &file_len, &hash, &[7; 2])),
        ] {
            assert_eq!(
                Envelope::from_bytes(&wire).unwrap_err(),
                BundleError::InvalidChunk,
                "{name}"
            );
        }
        assert_eq!(
            Envelope::from_bytes(&chunk_wire(&[0], &[0], &[], &[])).unwrap_err(),
            BundleError::EmptyFile
        );
    }

    #[test]
    fn chunk_of_a_file_over_the_limit_is_rejected() {
        let mut file_len = Vec::new();
        let mut value = MAX_DIRECT_FILE + 1;
        while value >= 0x80 {
            file_len.push(u8::try_from(value & 0x7f).unwrap() | 0x80);
            value >>= 7;
        }
        file_len.push(u8::try_from(value).unwrap());
        assert_eq!(
            Envelope::from_bytes(&chunk_wire(&[0], &file_len, &[0x22; 320], &[7; 16])).unwrap_err(),
            BundleError::TooLarge
        );
    }

    #[test]
    fn largest_chunk_stays_within_the_declared_overhead() {
        let info = ChunkInfo {
            cid: Cid([1; 32]),
            index: 853,
            file_len: MAX_DIRECT_FILE,
            proof: vec![[2; 32]; 10],
        };
        let data = vec![3u8; CHUNK_LEN];
        let bytes = Envelope::chunk(secret(), info, &data).to_bytes().unwrap();
        assert_eq!(bytes.len(), data.len() + Envelope::MAX_CHUNK_OVERHEAD);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = Envelope::from_bytes(&bytes);
        }

        #[test]
        fn chunk_parser_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut bytes = vec![0x42u8; 32];
            bytes.push(1);
            bytes.extend_from_slice(&tail);
            let _ = Envelope::from_bytes(&bytes);
        }

        #[test]
        fn any_body_round_trips(body in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let bytes = Envelope::opaque(secret(), &body).to_bytes().unwrap();
            let parsed = Envelope::from_bytes(&bytes).unwrap();
            prop_assert_eq!(opaque_data(&parsed), &body[..]);
        }
    }
}
