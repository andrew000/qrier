//! Noise-повідомлення на лінку: довжина перед повідомленням на потоці, кадри `Frame` без потоку.
//!
//! Кадри лежать нижче Noise, тому їхня помилка не має ламати лінк: вона лічиться порушенням, а
//! справжні повідомлення лишаються придатними (ADR-0023).

use std::collections::BTreeMap;

use qrier_bundle::{Frame, FrameAssembler, FrameLimits, MAX_STREAM_LEN, split_frames};

use crate::SyncError;

/// Найбільше Noise-повідомлення (Noise §3).
pub(crate) const MAX_NOISE_MESSAGE: usize = 65_535;
const LEN_PREFIX: usize = 2;
const MAX_STREAMS: usize = 2;
const FRAME_HEADER: usize = Frame::HEADER_LEN;
/// Менше місце не вмістило б навіть перше Noise-повідомлення з заголовком за розумну кількість кадрів.
const MIN_MTU: usize = 64;

/// Як лінк передає Noise-повідомлення.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// Надійний упорядкований потік байтів: `len (2, BE) ‖ noise_message`.
    Stream,
    /// Лінк із обмеженим повідомленням: кадри `Frame`.
    Frames {
        /// Найбільша довжина кадру разом із заголовком.
        mtu: u16,
    },
}

/// Ціле Noise-повідомлення.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Inbound {
    /// Байти.
    pub(crate) bytes: Vec<u8>,
    /// Номер потоку, якщо лінк кадровий.
    pub(crate) stream: Option<u16>,
}

/// Що дав вхід лінка.
#[derive(Debug, Default)]
pub(crate) struct Read {
    /// Цілі Noise-повідомлення за порядком.
    pub(crate) messages: Vec<Inbound>,
    /// Кількість порушень рівня кадрів.
    pub(crate) violations: u32,
}

/// Вхідний розбір лінка.
pub(crate) enum Deframer {
    Stream {
        buffer: Vec<u8>,
    },
    Frames {
        assembler: FrameAssembler,
        /// Коли почато незавершений потік, мс.
        started: BTreeMap<u16, u64>,
    },
}

impl Deframer {
    pub(crate) fn new(framing: Framing) -> Result<Self, SyncError> {
        Ok(match framing {
            Framing::Stream => Self::Stream { buffer: Vec::new() },
            Framing::Frames { mtu } => {
                let payload = usize::from(mtu)
                    .checked_sub(FRAME_HEADER)
                    .filter(|_| usize::from(mtu) >= MIN_MTU)
                    .ok_or(SyncError::Protocol)?;
                let window = MAX_STREAM_LEN.div_ceil(payload);
                let window = u32::try_from(window).map_err(|_| SyncError::Protocol)?;
                Self::Frames {
                    assembler: FrameAssembler::new(FrameLimits::new(MAX_STREAMS, window)),
                    started: BTreeMap::new(),
                }
            }
        })
    }

    /// Подає байти з лінка.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Malformed`] на потоці за нульової довжини: розбір далі неможливий.
    pub(crate) fn push(&mut self, bytes: &[u8], now_ms: u64) -> Result<Read, SyncError> {
        let mut read = Read::default();
        match self {
            Self::Stream { buffer } => {
                buffer.extend_from_slice(bytes);
                let mut offset = 0;
                while buffer.len() - offset >= LEN_PREFIX {
                    let len = usize::from(u16::from_be_bytes([buffer[offset], buffer[offset + 1]]));
                    if len == 0 {
                        return Err(SyncError::Malformed);
                    }
                    if buffer.len() - offset - LEN_PREFIX < len {
                        break;
                    }
                    read.messages.push(Inbound {
                        bytes: buffer[offset + LEN_PREFIX..offset + LEN_PREFIX + len].to_vec(),
                        stream: None,
                    });
                    offset += LEN_PREFIX + len;
                }
                buffer.drain(..offset);
            }
            Self::Frames { assembler, started } => {
                let mut rest = bytes;
                while !rest.is_empty() {
                    let Ok((frame, tail)) = Frame::decode(rest) else {
                        // Решта датаграми вже не має меж кадрів.
                        read.violations += 1;
                        break;
                    };
                    rest = tail;
                    let stream_id = frame.stream_id;
                    let before = assembler.stream_count();
                    match assembler.push(&frame) {
                        Ok(Some(bytes)) => {
                            started.remove(&stream_id);
                            read.messages.push(Inbound {
                                bytes,
                                stream: Some(stream_id),
                            });
                        }
                        Ok(None) => {
                            if assembler.stream_count() > before {
                                started.insert(stream_id, now_ms);
                            }
                        }
                        Err(_) => read.violations += 1,
                    }
                }
            }
        }
        Ok(read)
    }

    /// Прибирає потоки, що не завершилися за `limit_ms`. Повертає кількість прибраних.
    pub(crate) fn expire(&mut self, now_ms: u64, limit_ms: u64) -> u32 {
        let Self::Frames { assembler, started } = self else {
            return 0;
        };
        let expired: Vec<u16> = started
            .iter()
            .filter(|(_, since)| now_ms.saturating_sub(**since) >= limit_ms)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            assembler.reset(*id);
            started.remove(id);
        }
        expired.len() as u32
    }

    /// Звільняє номер потоку після помилки автентифікації Noise: підробка не має забрати його в
    /// чесного відправника (ADR-0023).
    pub(crate) fn forget(&mut self, stream_id: u16) {
        if let Self::Frames { assembler, started } = self {
            assembler.reset(stream_id);
            started.remove(&stream_id);
        }
    }

    /// Скільки байтів чекає на цілий кадр або повідомлення.
    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        match self {
            Self::Stream { buffer } => buffer.len(),
            Self::Frames { assembler, .. } => assembler.buffered_bytes(),
        }
    }
}

/// Вихідне оформлення лінка.
pub(crate) struct Encoder {
    framing: Framing,
    next_stream: u16,
}

impl Encoder {
    pub(crate) const fn new(framing: Framing) -> Self {
        Self {
            framing,
            next_stream: 0,
        }
    }

    /// Частини для лінка: одна на потоці, по кадру без потоку.
    pub(crate) fn encode(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, SyncError> {
        match self.framing {
            Framing::Stream => {
                let len = u16::try_from(message.len()).map_err(|_| SyncError::Protocol)?;
                let mut out = Vec::with_capacity(LEN_PREFIX + message.len());
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(message);
                Ok(vec![out])
            }
            Framing::Frames { mtu } => {
                let frames = split_frames(message, self.next_stream, usize::from(mtu))
                    .map_err(|_| SyncError::Protocol)?;
                self.next_stream = self.next_stream.wrapping_add(1);
                Ok(frames)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes_of(read: &Read) -> Vec<Vec<u8>> {
        read.messages.iter().map(|one| one.bytes.clone()).collect()
    }

    fn frames(mtu: u16) -> (Encoder, Deframer) {
        let framing = Framing::Frames { mtu };
        (Encoder::new(framing), Deframer::new(framing).unwrap())
    }

    #[test]
    fn stream_prefix_is_big_endian_and_survives_any_split() {
        let mut encoder = Encoder::new(Framing::Stream);
        let wire = encoder.encode(&[7u8; 300]).unwrap().concat();
        assert_eq!(&wire[..2], &[1, 44]);
        assert_eq!(wire.len(), 302);
        for cut in 0..wire.len() {
            let mut deframer = Deframer::new(Framing::Stream).unwrap();
            let first = deframer.push(&wire[..cut], 0).unwrap();
            assert!(first.messages.is_empty());
            let second = deframer.push(&wire[cut..], 0).unwrap();
            assert_eq!(bytes_of(&second), vec![vec![7u8; 300]]);
            assert_eq!(deframer.buffered_bytes(), 0);
        }
    }

    #[test]
    fn stream_returns_every_message_of_one_read() {
        let mut encoder = Encoder::new(Framing::Stream);
        let mut wire = encoder.encode(b"a").unwrap().concat();
        wire.extend(encoder.encode(b"bc").unwrap().concat());
        wire.extend_from_slice(&[0, 9]);
        let mut deframer = Deframer::new(Framing::Stream).unwrap();
        let read = deframer.push(&wire, 0).unwrap();
        assert_eq!(bytes_of(&read), vec![b"a".to_vec(), b"bc".to_vec()]);
        assert_eq!(deframer.buffered_bytes(), 2);
    }

    #[test]
    fn stream_rejects_a_zero_length() {
        let mut deframer = Deframer::new(Framing::Stream).unwrap();
        assert!(matches!(
            deframer.push(&[0, 0], 0),
            Err(SyncError::Malformed)
        ));
    }

    #[test]
    fn stream_longest_message_fits_exactly() {
        let mut encoder = Encoder::new(Framing::Stream);
        let wire = encoder
            .encode(&vec![1u8; MAX_NOISE_MESSAGE])
            .unwrap()
            .concat();
        assert_eq!(&wire[..2], &[0xff, 0xff]);
        let mut deframer = Deframer::new(Framing::Stream).unwrap();
        assert_eq!(
            deframer.push(&wire, 0).unwrap().messages[0].bytes.len(),
            MAX_NOISE_MESSAGE
        );
        assert!(encoder.encode(&vec![1u8; MAX_NOISE_MESSAGE + 1]).is_err());
    }

    #[test]
    fn frames_rebuild_a_message_and_stream_numbers_grow() {
        let (mut encoder, mut deframer) = frames(509);
        for (index, len) in [1usize, 502, 503, 5_000, MAX_NOISE_MESSAGE]
            .into_iter()
            .enumerate()
        {
            let message: Vec<u8> = (0..len).map(|byte| byte as u8).collect();
            let units = encoder.encode(&message).unwrap();
            assert!(units.iter().all(|unit| unit.len() <= 509));
            assert_eq!(units.len(), len.div_ceil(502), "{len}");
            let (frame, _) = Frame::decode(&units[0]).unwrap();
            assert_eq!(usize::from(frame.stream_id), index);
            let mut got = Vec::new();
            for unit in units {
                got.extend(bytes_of(&deframer.push(&unit, 0).unwrap()));
            }
            assert_eq!(got, vec![message]);
        }
    }

    #[test]
    fn several_frames_of_one_datagram_are_read() {
        let (mut encoder, mut deframer) = frames(100);
        let units = encoder.encode(&[3u8; 150]).unwrap();
        let read = deframer.push(&units.concat(), 0).unwrap();
        assert_eq!(bytes_of(&read), vec![vec![3u8; 150]]);
    }

    #[test]
    fn stream_numbers_wrap_around_zero() {
        let (mut encoder, _) = frames(100);
        encoder.next_stream = u16::MAX;
        let wrapped = encoder.encode(b"a").unwrap();
        assert_eq!(Frame::decode(&wrapped[0]).unwrap().0.stream_id, u16::MAX);
        let next = encoder.encode(b"b").unwrap();
        assert_eq!(Frame::decode(&next[0]).unwrap().0.stream_id, 0);
    }

    #[test]
    fn garbage_frame_counts_and_leaves_the_link_usable() {
        let (mut encoder, mut deframer) = frames(100);
        let read = deframer.push(&[1, 2, 3], 0).unwrap();
        assert_eq!(read.violations, 1);
        assert!(read.messages.is_empty());
        let units = encoder.encode(b"after").unwrap();
        let read = deframer.push(&units[0], 0).unwrap();
        assert_eq!(bytes_of(&read), vec![b"after".to_vec()]);
        assert_eq!(read.violations, 0);
    }

    #[test]
    fn third_unfinished_stream_counts_as_a_violation() {
        let (mut encoder, mut deframer) = frames(100);
        for _ in 0..2 {
            let units = encoder.encode(&[1u8; 150]).unwrap();
            assert_eq!(deframer.push(&units[0], 0).unwrap().violations, 0);
        }
        let units = encoder.encode(&[1u8; 150]).unwrap();
        assert_eq!(deframer.push(&units[0], 0).unwrap().violations, 1);
    }

    #[test]
    fn unfinished_stream_expires_exactly_on_time_and_frees_its_slot() {
        let (mut encoder, mut deframer) = frames(100);
        let units = encoder.encode(&[1u8; 150]).unwrap();
        deframer.push(&units[0], 1_000).unwrap();
        assert!(deframer.buffered_bytes() > 0);
        assert_eq!(deframer.expire(2_999, 2_000), 0);
        assert_eq!(deframer.expire(3_000, 2_000), 1);
        assert_eq!(deframer.expire(9_000, 2_000), 0);
        assert_eq!(deframer.buffered_bytes(), 0);
    }

    #[test]
    fn finished_and_repeated_streams_do_not_expire() {
        let (mut encoder, mut deframer) = frames(100);
        let units = encoder.encode(&[1u8; 150]).unwrap();
        for unit in &units {
            deframer.push(unit, 0).unwrap();
        }
        // Пізній дублікат завершеного потоку ігнорується і таймера не заводить.
        deframer.push(&units[0], 0).unwrap();
        assert_eq!(deframer.expire(100_000, 1), 0);
    }

    #[test]
    fn expire_does_nothing_on_a_stream_link() {
        let mut deframer = Deframer::new(Framing::Stream).unwrap();
        assert_eq!(deframer.expire(u64::MAX, 0), 0);
    }

    #[test]
    fn too_small_mtu_is_refused() {
        assert!(Deframer::new(Framing::Frames { mtu: 63 }).is_err());
        assert!(Deframer::new(Framing::Frames { mtu: 64 }).is_ok());
        assert!(Deframer::new(Framing::Frames { mtu: 0 }).is_err());
    }
}
