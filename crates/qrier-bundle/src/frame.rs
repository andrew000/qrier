//! Транспортний кадр для лінків без потоків: BLE, LoRa, серійний порт (ADR-0023).
//!
//! ```text
//! Frame := stream_id (2, LE) ‖ seq (2, LE) ‖ flags (1) ‖ len (2, LE) ‖ data        // 7 байтів + data
//! flags: біт 0 — перший кадр потоку, біт 1 — останній; решта нулі
//! ```
//!
//! Кадр лежить нижче Noise, тому не автентифікований: перевірки формату виявляють лише порушення
//! правил кадру і суперечності, а не зловмисника. Контрольної суми немає: пошкоджені дані виявляє
//! автентифікація вищого рівня. Повторна передача теж належить йому: незавершений потік викликач
//! скидає через [`FrameAssembler::reset`].
//!
//! # Приклад
//!
//! ```
//! use qrier_bundle::{Frame, FrameAssembler, FrameLimits, split_frames};
//!
//! let frames = split_frames(b"hello frames", 7, 10)?;
//! let mut assembler = FrameAssembler::new(FrameLimits::new(1, 16));
//! let mut done = None;
//! for bytes in frames.iter().rev() {
//!     let (frame, rest) = Frame::decode(bytes)?;
//!     assert!(rest.is_empty());
//!     done = assembler.push(&frame)?;
//! }
//! assert_eq!(done.as_deref(), Some(&b"hello frames"[..]));
//! # Ok::<(), qrier_bundle::BundleError>(())
//! ```

use std::collections::{BTreeMap, VecDeque};

use crate::BundleError;

/// Найбільша довжина потоку: вміщує bundle 64 KiB.
pub const MAX_STREAM_LEN: usize = 65_536;

/// Транспортний кадр.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Потік.
    pub stream_id: u16,
    /// Номер кадру в потоці від нуля.
    pub seq: u16,
    /// Прапорці: [`Frame::FIRST`], [`Frame::LAST`].
    pub flags: u8,
    /// Дані.
    pub data: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Довжина заголовка кадру.
    pub const HEADER_LEN: usize = 7;
    /// Прапорець першого кадру потоку.
    pub const FIRST: u8 = 0b01;
    /// Прапорець останнього кадру потоку.
    pub const LAST: u8 = 0b10;

    const fn is_last(&self) -> bool {
        self.flags & Self::LAST != 0
    }

    /// Правила однакові для розбору й збирання: дані непорожні, невідомих бітів немає, а
    /// прапорець першого кадру стоїть рівно на нульовому номері.
    fn validate(&self) -> Result<(), BundleError> {
        if self.flags & !(Self::FIRST | Self::LAST) != 0
            || self.data.is_empty()
            || u16::try_from(self.data.len()).is_err()
            || (self.flags & Self::FIRST != 0) != (self.seq == 0)
        {
            return Err(BundleError::InvalidFrame);
        }
        Ok(())
    }

    /// Розбирає кадр на початку `bytes` і повертає його разом із рештою байтів. Дані не копіюються.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidFrame`], якщо байтів замало або кадр порушує правила формату.
    pub fn decode(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), BundleError> {
        let &[s0, s1, q0, q1, flags, l0, l1, ref body @ ..] = bytes else {
            return Err(BundleError::InvalidFrame);
        };
        let len = usize::from(u16::from_le_bytes([l0, l1]));
        if body.len() < len {
            return Err(BundleError::InvalidFrame);
        }
        let (data, rest) = body.split_at(len);
        let frame = Self {
            stream_id: u16::from_le_bytes([s0, s1]),
            seq: u16::from_le_bytes([q0, q1]),
            flags,
            data,
        };
        frame.validate()?;
        Ok((frame, rest))
    }

    /// Дописує кадр до `out`.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidFrame`], якщо кадр порушує правила формату.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), BundleError> {
        self.validate()?;
        let len = u16::try_from(self.data.len()).map_err(|_| BundleError::InvalidFrame)?;
        out.reserve(Self::HEADER_LEN + self.data.len());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.push(self.flags);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(self.data);
        Ok(())
    }
}

/// Ділить дані на закодовані кадри, кожен не довший за `mtu`.
///
/// # Помилки
///
/// [`BundleError::InvalidFrame`] для порожніх даних або `mtu`, у який не вміщується жоден байт
/// даних; [`BundleError::TooLarge`] понад [`MAX_STREAM_LEN`].
pub fn split_frames(bytes: &[u8], stream_id: u16, mtu: usize) -> Result<Vec<Vec<u8>>, BundleError> {
    if bytes.len() > MAX_STREAM_LEN {
        return Err(BundleError::TooLarge);
    }
    if bytes.is_empty() || mtu <= Frame::HEADER_LEN {
        return Err(BundleError::InvalidFrame);
    }
    let room = (mtu - Frame::HEADER_LEN).min(usize::from(u16::MAX));
    let count = bytes.len().div_ceil(room);
    let mut frames = Vec::with_capacity(count);
    for (position, data) in bytes.chunks(room).enumerate() {
        let mut flags = 0;
        if position == 0 {
            flags |= Frame::FIRST;
        }
        if position + 1 == count {
            flags |= Frame::LAST;
        }
        let frame = Frame {
            stream_id,
            seq: u16::try_from(position).map_err(|_| BundleError::TooLarge)?,
            flags,
            data,
        };
        let mut encoded = Vec::new();
        frame.encode(&mut encoded)?;
        frames.push(encoded);
    }
    Ok(frames)
}

/// Межі стану збирання потоків. Їх задає викликач, бо вони залежать від лінку.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameLimits {
    /// Скільки потоків можна збирати одночасно.
    pub max_streams: usize,
    /// Вікно потоку: кадр із `seq`, не меншим за це значення, відхиляється. Обмежує кількість
    /// кадрів у пам'яті; для лінку з MTU `m` достатньо `65 536 / (m − 7)` з округленням угору.
    pub window: u32,
    /// Скільки номерів нещодавно завершених потоків пам'ятати, щоб ігнорувати їхні пізні дублікати.
    /// Нуль вимикає цю пам'ять. Зайнято до 2 байтів на номер, пошук лінійний.
    pub recent_streams: usize,
}

impl FrameLimits {
    /// Типова довжина списку нещодавно завершених потоків.
    pub const DEFAULT_RECENT_STREAMS: usize = 16;

    /// Межі з типовою довжиною списку нещодавно завершених потоків.
    #[must_use]
    pub const fn new(max_streams: usize, window: u32) -> Self {
        Self {
            max_streams,
            window,
            recent_streams: Self::DEFAULT_RECENT_STREAMS,
        }
    }
}

#[derive(Default)]
struct PartialStream {
    frames: BTreeMap<u16, Vec<u8>>,
    bytes: usize,
    last: Option<u16>,
}

/// Збирає потоки з кадрів будь-якого порядку. Найбільша пам'ять: `max_streams` × 65 536 байтів
/// даних, `window` записів на потік і `recent_streams` номерів завершених потоків.
pub struct FrameAssembler {
    limits: FrameLimits,
    streams: BTreeMap<u16, PartialStream>,
    /// Кільцевий буфер: номер не лежить тут і в `streams` одночасно й не повторюється.
    recent: VecDeque<u16>,
}

impl FrameAssembler {
    /// Створює порожній стан.
    #[must_use]
    pub const fn new(limits: FrameLimits) -> Self {
        Self {
            limits,
            streams: BTreeMap::new(),
            recent: VecDeque::new(),
        }
    }

    /// Додає кадр. Повертає зібрані байти, коли надійшов увесь потік; ідентичний дублікат нічого
    /// не змінює. Помилка не змінює стану.
    ///
    /// Номер завершеного потоку лишається в кільцевому буфері на
    /// [`FrameLimits::recent_streams`] завершень, і будь-який чинний кадр із цим номером ігнорується.
    /// Даних завершеного потоку немає, тому дублікат не відрізнити від нового потоку з тим самим
    /// номером: відправник не використовує номер повторно, доки той лишається в буфері, а щоб
    /// прийняти потік із цим номером знову, викликач спершу викликає [`reset`](Self::reset). Після
    /// витіснення номера з буфера пізній дублікат почне новий потік.
    ///
    /// # Помилки
    ///
    /// [`BundleError::FrameOutOfWindow`] для `seq` поза вікном або за останнім кадром;
    /// [`BundleError::InvalidFrame`], якщо кадр порушує формат або суперечить уже отриманому;
    /// [`BundleError::TooLarge`] понад [`MAX_STREAM_LEN`]; [`BundleError::StreamLimit`], якщо новий
    /// потік перевищує межу викликача.
    pub fn push(&mut self, frame: &Frame<'_>) -> Result<Option<Vec<u8>>, BundleError> {
        frame.validate()?;
        if u32::from(frame.seq) >= self.limits.window {
            return Err(BundleError::FrameOutOfWindow);
        }
        if self.recent.contains(&frame.stream_id) {
            return Ok(None);
        }
        if !self.streams.contains_key(&frame.stream_id)
            && self.streams.len() >= self.limits.max_streams
        {
            return Err(BundleError::StreamLimit);
        }
        // Кадр із `seq` у вікні новий потік завжди приймає, тому порожніх записів не лишається.
        let stream = self.streams.entry(frame.stream_id).or_default();
        if !stream.accept(frame)? {
            return Ok(None);
        }
        self.remember(frame.stream_id);
        Ok(self
            .streams
            .remove(&frame.stream_id)
            .map(PartialStream::assemble))
    }

    /// Запам'ятовує завершений потік, витісняючи найстаріший номер.
    fn remember(&mut self, stream_id: u16) {
        if self.limits.recent_streams == 0 {
            return;
        }
        if self.recent.len() >= self.limits.recent_streams {
            self.recent.pop_front();
        }
        self.recent.push_back(stream_id);
    }

    /// Забуває потік: звільняє його пам'ять і прибирає номер зі списку нещодавно завершених, тому
    /// наступний кадр із цим номером почне новий потік.
    pub fn reset(&mut self, stream_id: u16) {
        self.streams.remove(&stream_id);
        self.recent.retain(|recent| *recent != stream_id);
    }

    /// Кількість незавершених потоків.
    #[must_use]
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Скільки байтів даних зараз у пам'яті.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.streams.values().map(|stream| stream.bytes).sum()
    }
}

impl core::fmt::Debug for FrameAssembler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameAssembler")
            .field("limits", &self.limits)
            .field("streams", &self.streams.len())
            .finish_non_exhaustive()
    }
}

impl PartialStream {
    /// Приймає кадр; повертає `true`, якщо потік завершено.
    fn accept(&mut self, frame: &Frame<'_>) -> Result<bool, BundleError> {
        if self.last.is_some_and(|last| frame.seq > last) {
            return Err(BundleError::FrameOutOfWindow);
        }
        if let Some(existing) = self.frames.get(&frame.seq) {
            let same_end = frame.is_last() == (self.last == Some(frame.seq));
            return if existing == frame.data && same_end {
                Ok(false)
            } else {
                Err(BundleError::InvalidFrame)
            };
        }
        if frame.is_last() {
            if self.last.is_some() {
                return Err(BundleError::InvalidFrame);
            }
            if self
                .frames
                .last_key_value()
                .is_some_and(|(highest, _)| *highest > frame.seq)
            {
                return Err(BundleError::FrameOutOfWindow);
            }
        }
        let bytes = self.bytes + frame.data.len();
        if bytes > MAX_STREAM_LEN {
            return Err(BundleError::TooLarge);
        }
        self.frames.insert(frame.seq, frame.data.to_vec());
        self.bytes = bytes;
        if frame.is_last() {
            self.last = Some(frame.seq);
        }
        Ok(self
            .last
            .is_some_and(|last| self.frames.len() == usize::from(last) + 1))
    }

    fn assemble(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes);
        for data in self.frames.into_values() {
            out.extend_from_slice(&data);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const LIMITS: FrameLimits = FrameLimits::new(4, 65_536);

    fn frame(stream_id: u16, seq: u16, flags: u8, data: &[u8]) -> Frame<'_> {
        Frame {
            stream_id,
            seq,
            flags,
            data,
        }
    }

    #[test]
    fn exact_encoding() {
        let mut bytes = Vec::new();
        frame(0x0201, 0x0403, Frame::LAST, b"abc")
            .encode(&mut bytes)
            .unwrap();
        assert_eq!(
            bytes,
            [0x01, 0x02, 0x03, 0x04, 0x02, 0x03, 0x00, b'a', b'b', b'c']
        );
        let (decoded, rest) = Frame::decode(&bytes).unwrap();
        assert_eq!(decoded, frame(0x0201, 0x0403, Frame::LAST, b"abc"));
        assert!(rest.is_empty());
    }

    #[test]
    fn decode_returns_the_rest() {
        let mut bytes = Vec::new();
        frame(1, 0, Frame::FIRST, b"one")
            .encode(&mut bytes)
            .unwrap();
        frame(1, 1, Frame::LAST, b"two").encode(&mut bytes).unwrap();
        let (first, rest) = Frame::decode(&bytes).unwrap();
        assert_eq!(first.data, b"one");
        let (second, rest) = Frame::decode(rest).unwrap();
        assert_eq!(second.data, b"two");
        assert!(rest.is_empty());
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let mut good = Vec::new();
        frame(1, 1, 0, b"abc").encode(&mut good).unwrap();
        assert!(Frame::decode(&good).is_ok());

        let mut unknown_flag = good.clone();
        unknown_flag[4] = 0b100;
        let mut first_not_zero = good.clone();
        first_not_zero[4] = Frame::FIRST;
        let mut zero_without_first = good.clone();
        zero_without_first[2] = 0;
        let mut long = good.clone();
        long[5] = 4;
        let empty = [1, 0, 1, 0, 0, 0, 0];
        for bad in [
            &unknown_flag[..],
            &first_not_zero,
            &zero_without_first,
            &long,
            &empty,
            &good[..6],
            &good[..9],
            &[],
        ] {
            assert_eq!(Frame::decode(bad).unwrap_err(), BundleError::InvalidFrame);
        }

        let mut out = Vec::new();
        assert_eq!(
            frame(1, 1, 0, &[]).encode(&mut out),
            Err(BundleError::InvalidFrame)
        );
        let huge = vec![0u8; 65_536];
        assert_eq!(
            frame(1, 1, 0, &huge).encode(&mut out),
            Err(BundleError::InvalidFrame)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn split_respects_the_mtu_and_the_flags() {
        let data = [7u8; 25];
        let frames = split_frames(&data, 3, 17).unwrap();
        assert_eq!(frames.len(), 3);
        for (position, bytes) in frames.iter().enumerate() {
            assert!(bytes.len() <= 17);
            let (decoded, _) = Frame::decode(bytes).unwrap();
            assert_eq!(decoded.stream_id, 3);
            assert_eq!(usize::from(decoded.seq), position);
            assert_eq!(decoded.flags & Frame::FIRST != 0, position == 0);
            assert_eq!(decoded.flags & Frame::LAST != 0, position == 2);
        }

        // Один кадр є і першим, і останнім.
        let single = split_frames(&[1], 1, 8).unwrap();
        let (decoded, _) = Frame::decode(&single[0]).unwrap();
        assert_eq!(decoded.flags, Frame::FIRST | Frame::LAST);
    }

    #[test]
    fn split_limits() {
        assert_eq!(split_frames(&[], 1, 100), Err(BundleError::InvalidFrame));
        assert_eq!(split_frames(&[1], 1, 7), Err(BundleError::InvalidFrame));
        assert_eq!(split_frames(&[1], 1, 0), Err(BundleError::InvalidFrame));
        assert!(split_frames(&[1], 1, 8).is_ok());
        assert_eq!(
            split_frames(&vec![0; MAX_STREAM_LEN + 1], 1, 100),
            Err(BundleError::TooLarge)
        );

        // Найбільший потік і найменший MTU: номери кадрів якраз вміщуються в u16.
        let largest = vec![5u8; MAX_STREAM_LEN];
        let frames = split_frames(&largest, 1, 8).unwrap();
        assert_eq!(frames.len(), MAX_STREAM_LEN);
        let (last, _) = Frame::decode(&frames[MAX_STREAM_LEN - 1]).unwrap();
        assert_eq!(last.seq, u16::MAX);

        // Великий MTU не перевищує поля len.
        let frames = split_frames(&largest, 1, 1 << 20).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].len(), Frame::HEADER_LEN + 65_535);
    }

    #[test]
    fn stream_assembles_in_any_order_with_duplicates() {
        let data: Vec<u8> = (0..=255).collect();
        let frames = split_frames(&data, 9, 30).unwrap();
        let count = frames.len();
        let mut assembler = FrameAssembler::new(LIMITS);
        let mut done = None;
        // Спершу непарні, потім парні у зворотному порядку; кожен кадр надходить двічі.
        let order: Vec<usize> = (0..count)
            .filter(|i| i % 2 == 1)
            .chain((0..count).filter(|i| i % 2 == 0).rev())
            .collect();
        for position in order {
            assert!(done.is_none());
            let (decoded, _) = Frame::decode(&frames[position]).unwrap();
            done = assembler.push(&decoded).unwrap();
            if done.is_none() {
                assert_eq!(assembler.push(&decoded).unwrap(), None, "дублікат");
            }
        }
        assert_eq!(done.unwrap(), data);
        assert_eq!(assembler.stream_count(), 0);
        assert_eq!(assembler.buffered_bytes(), 0);
    }

    /// Обов'язковий тест власника: без середнього кадру потік не завершується, а коли кадр
    /// приходить, завершується.
    #[test]
    fn lost_middle_frame_keeps_the_stream_open() {
        let data = [3u8; 100];
        let frames = split_frames(&data, 1, 17).unwrap();
        assert_eq!(frames.len(), 10);
        let mut assembler = FrameAssembler::new(LIMITS);
        for (position, bytes) in frames.iter().enumerate() {
            if position != 5 {
                let (decoded, _) = Frame::decode(bytes).unwrap();
                assert_eq!(assembler.push(&decoded).unwrap(), None);
            }
        }
        assert_eq!(assembler.stream_count(), 1);
        assert_eq!(assembler.buffered_bytes(), 90);

        let (middle, _) = Frame::decode(&frames[5]).unwrap();
        assert_eq!(assembler.push(&middle).unwrap().unwrap(), data);
    }

    /// Обов'язковий тест власника; вимір виділеної пам'яті є в `tests/alloc.rs`.
    #[test]
    fn reset_frees_the_stream() {
        let mut assembler = FrameAssembler::new(FrameLimits::new(1, 16));
        assembler.push(&frame(1, 0, Frame::FIRST, b"abc")).unwrap();
        assert_eq!(assembler.buffered_bytes(), 3);
        assert_eq!(
            assembler.push(&frame(2, 0, Frame::FIRST, b"x")),
            Err(BundleError::StreamLimit)
        );

        assembler.reset(1);
        assert_eq!(assembler.buffered_bytes(), 0);
        assert_eq!(assembler.stream_count(), 0);
        assembler.push(&frame(2, 0, Frame::FIRST, b"x")).unwrap();

        // Скинутий потік починається заново, старих кадрів у ньому немає.
        assembler.reset(2);
        assert_eq!(
            assembler.push(&frame(1, 1, Frame::LAST, b"z")).unwrap(),
            None
        );
        assert_eq!(
            assembler.push(&frame(1, 0, Frame::FIRST, b"y")).unwrap(),
            Some(b"yz".to_vec())
        );
    }

    /// Обов'язковий тест власника: кадр поза вікном відхиляється і стану не змінює.
    #[test]
    fn frame_outside_the_window_is_rejected() {
        let mut assembler = FrameAssembler::new(FrameLimits::new(2, 4));
        // Поза вікном за номером: місце для нового потоку не зайнято.
        assert_eq!(
            assembler.push(&frame(1, 4, 0, b"x")),
            Err(BundleError::FrameOutOfWindow)
        );
        assert_eq!(assembler.stream_count(), 0);
        assert_eq!(assembler.push(&frame(1, 3, 0, b"x")).unwrap(), None);

        // Поза вікном, бо вже відомий останній кадр.
        let mut assembler = FrameAssembler::new(LIMITS);
        assert_eq!(
            assembler.push(&frame(1, 2, Frame::LAST, b"c")).unwrap(),
            None
        );
        assert_eq!(
            assembler.push(&frame(1, 3, 0, b"d")),
            Err(BundleError::FrameOutOfWindow)
        );
        assert_eq!(assembler.buffered_bytes(), 1);

        // Останній кадр раніше за вже отриманий.
        let mut assembler = FrameAssembler::new(LIMITS);
        assert_eq!(assembler.push(&frame(1, 5, 0, b"f")).unwrap(), None);
        assert_eq!(
            assembler.push(&frame(1, 3, Frame::LAST, b"d")),
            Err(BundleError::FrameOutOfWindow)
        );
        assert_eq!(assembler.buffered_bytes(), 1);
    }

    #[test]
    fn contradicting_frames_are_rejected() {
        let mut assembler = FrameAssembler::new(LIMITS);
        assert_eq!(assembler.push(&frame(1, 1, 0, b"b")).unwrap(), None);
        // Той самий номер, інші дані або інша роль кадру.
        assert_eq!(
            assembler.push(&frame(1, 1, 0, b"x")),
            Err(BundleError::InvalidFrame)
        );
        assert_eq!(
            assembler.push(&frame(1, 1, Frame::LAST, b"b")),
            Err(BundleError::InvalidFrame)
        );
        assert_eq!(
            assembler.push(&frame(1, 2, Frame::LAST, b"c")).unwrap(),
            None
        );
        assert_eq!(
            assembler.push(&frame(1, 2, 0, b"c")),
            Err(BundleError::InvalidFrame)
        );
        // Другий останній кадр.
        let mut assembler = FrameAssembler::new(LIMITS);
        assert_eq!(
            assembler.push(&frame(1, 3, Frame::LAST, b"d")).unwrap(),
            None
        );
        assert_eq!(
            assembler.push(&frame(1, 2, Frame::LAST, b"c")),
            Err(BundleError::InvalidFrame)
        );
        assert_eq!(assembler.buffered_bytes(), 1);
    }

    /// Завершує потік із одного кадру.
    fn finish(assembler: &mut FrameAssembler, stream_id: u16) {
        let done = assembler
            .push(&frame(stream_id, 0, Frame::FIRST | Frame::LAST, b"x"))
            .unwrap();
        assert_eq!(done.as_deref(), Some(&b"x"[..]));
    }

    /// Рішення власника: пізній дублікат не відкриває потоку і не займає слота.
    #[test]
    fn late_duplicate_of_a_finished_stream_is_ignored() {
        let data = [9u8; 25];
        let frames = split_frames(&data, 7, 17).unwrap();
        assert_eq!(frames.len(), 3);
        let mut assembler = FrameAssembler::new(FrameLimits::new(1, 16));
        let mut done = None;
        for bytes in &frames {
            let (decoded, _) = Frame::decode(bytes).unwrap();
            done = assembler.push(&decoded).unwrap();
        }
        assert_eq!(done.unwrap(), data);

        for bytes in &frames {
            let (decoded, _) = Frame::decode(bytes).unwrap();
            assert_eq!(assembler.push(&decoded).unwrap(), None);
            assert_eq!(assembler.stream_count(), 0);
            assert_eq!(assembler.buffered_bytes(), 0);
        }

        // Слот лишився вільним навіть за межі в один потік.
        assembler.push(&frame(8, 1, 0, b"y")).unwrap();
        assert_eq!(assembler.stream_count(), 1);
        // І далі дублікат не дає `StreamLimit`, бо не потребує слота.
        let (decoded, _) = Frame::decode(&frames[1]).unwrap();
        assert_eq!(assembler.push(&decoded).unwrap(), None);
    }

    #[test]
    fn list_of_finished_streams_forgets_the_oldest() {
        let mut limits = FrameLimits::new(2, 16);
        limits.recent_streams = 2;
        let mut assembler = FrameAssembler::new(limits);
        for stream_id in 1..=3 {
            finish(&mut assembler, stream_id);
        }
        // Номери 2 і 3 ще в буфері.
        for stream_id in [2, 3] {
            assert_eq!(assembler.push(&frame(stream_id, 1, 0, b"y")).unwrap(), None);
            assert_eq!(assembler.stream_count(), 0);
        }
        // Номер 1 витіснено, тому кадр знову відкриває потік.
        assert_eq!(assembler.push(&frame(1, 1, 0, b"y")).unwrap(), None);
        assert_eq!(assembler.stream_count(), 1);
    }

    #[test]
    fn default_list_remembers_16_finished_streams() {
        assert_eq!(FrameLimits::new(1, 1).recent_streams, 16);
        let mut assembler = FrameAssembler::new(FrameLimits::new(1, 16));
        for stream_id in 0..17 {
            finish(&mut assembler, stream_id);
        }
        assert_eq!(assembler.push(&frame(1, 1, 0, b"y")).unwrap(), None);
        assert_eq!(assembler.stream_count(), 0);
        assert_eq!(assembler.push(&frame(0, 1, 0, b"y")).unwrap(), None);
        assert_eq!(assembler.stream_count(), 1);
    }

    #[test]
    fn empty_list_keeps_no_finished_streams() {
        let mut limits = FrameLimits::new(1, 16);
        limits.recent_streams = 0;
        let mut assembler = FrameAssembler::new(limits);
        finish(&mut assembler, 1);
        assert_eq!(assembler.push(&frame(1, 1, 0, b"y")).unwrap(), None);
        assert_eq!(assembler.stream_count(), 1);
    }

    /// Потік, який підробив сторонній передавач, можна прийняти заново лише після `reset`.
    #[test]
    fn reset_forgets_a_finished_stream() {
        let real = frame(1, 0, Frame::FIRST | Frame::LAST, b"real");
        let mut assembler = FrameAssembler::new(LIMITS);
        finish(&mut assembler, 1);
        finish(&mut assembler, 2);
        assert_eq!(assembler.push(&real).unwrap(), None);

        assembler.reset(1);
        assert_eq!(assembler.push(&real).unwrap(), Some(b"real".to_vec()));
        // Інший номер скидання не зачепило.
        assert_eq!(assembler.push(&frame(2, 1, 0, b"y")).unwrap(), None);
        assert_eq!(assembler.stream_count(), 0);
    }

    #[test]
    fn frame_of_a_finished_stream_is_still_checked() {
        let mut assembler = FrameAssembler::new(FrameLimits::new(1, 4));
        finish(&mut assembler, 1);
        assert_eq!(
            assembler.push(&frame(1, 1, 0b100, b"y")),
            Err(BundleError::InvalidFrame)
        );
        assert_eq!(
            assembler.push(&frame(1, 4, 0, b"y")),
            Err(BundleError::FrameOutOfWindow)
        );
    }

    #[test]
    fn stream_longer_than_the_limit_is_rejected() {
        let mut assembler = FrameAssembler::new(LIMITS);
        let block = vec![0u8; 40_000];
        assert_eq!(assembler.push(&frame(1, 1, 0, &block)).unwrap(), None);
        assert_eq!(
            assembler.push(&frame(1, 2, 0, &block)),
            Err(BundleError::TooLarge)
        );
        assert_eq!(assembler.buffered_bytes(), 40_000);
        // Рівно межа приймається.
        let rest = vec![0u8; MAX_STREAM_LEN - 40_000];
        assert_eq!(assembler.push(&frame(1, 2, 0, &rest)).unwrap(), None);
        assert_eq!(assembler.buffered_bytes(), MAX_STREAM_LEN);
    }

    #[test]
    fn stream_limit_applies_to_new_streams_only() {
        let mut assembler = FrameAssembler::new(FrameLimits::new(2, 16));
        assembler.push(&frame(1, 1, 0, b"a")).unwrap();
        assembler.push(&frame(2, 1, 0, b"a")).unwrap();
        assert_eq!(
            assembler.push(&frame(3, 1, 0, b"a")),
            Err(BundleError::StreamLimit)
        );
        assert_eq!(assembler.push(&frame(2, 2, 0, b"a")).unwrap(), None);
        assert_eq!(assembler.stream_count(), 2);
    }

    #[test]
    fn malformed_frame_leaves_no_stream() {
        let mut assembler = FrameAssembler::new(LIMITS);
        assert_eq!(
            assembler.push(&frame(1, 1, 0b100, b"a")),
            Err(BundleError::InvalidFrame)
        );
        let block = vec![0u8; MAX_STREAM_LEN];
        assert_eq!(
            assembler.push(&frame(1, 1, 0, &block)),
            Err(BundleError::InvalidFrame)
        );
        assert_eq!(assembler.stream_count(), 0);
    }

    #[test]
    fn streams_do_not_mix() {
        let mut assembler = FrameAssembler::new(LIMITS);
        assembler.push(&frame(1, 0, Frame::FIRST, b"a")).unwrap();
        assembler.push(&frame(2, 0, Frame::FIRST, b"x")).unwrap();
        assert_eq!(
            assembler.push(&frame(2, 1, Frame::LAST, b"y")).unwrap(),
            Some(b"xy".to_vec())
        );
        assert_eq!(
            assembler.push(&frame(1, 1, Frame::LAST, b"b")).unwrap(),
            Some(b"ab".to_vec())
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = Frame::decode(&bytes);
        }

        #[test]
        fn any_split_and_order_round_trips(
            data in proptest::collection::vec(any::<u8>(), 1..2048),
            mtu in 8usize..128,
            seed in any::<u64>(),
        ) {
            let frames = split_frames(&data, 1, mtu).unwrap();
            let mut order: Vec<usize> = (0..frames.len()).collect();
            let mut rng = TestRng::new(&seed.to_le_bytes());
            for position in (1..order.len()).rev() {
                let other = usize::try_from(rng.next_u64()).unwrap() % (position + 1);
                order.swap(position, other);
            }
            let mut assembler = FrameAssembler::new(LIMITS);
            let mut done = None;
            for position in order {
                let (decoded, _) = Frame::decode(&frames[position]).unwrap();
                done = assembler.push(&decoded).unwrap();
            }
            prop_assert_eq!(done.unwrap(), data);
        }
    }
}
