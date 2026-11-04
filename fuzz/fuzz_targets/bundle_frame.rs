//! Збирання потоків: послідовність кадрів у довільному порядку з дублікатами проти `FrameLimits`.
//!
//! Без паніки; лічильники й зібране збігаються з простою моделлю в цій цілі, яка пам'ятає лише
//! прийняті кадри й завершені номери; помилка не змінює стану; межі викликача тримаються.

#![no_main]

mod common;

use std::collections::{BTreeMap, VecDeque};

use common::Input;
use libfuzzer_sys::fuzz_target;
use qrier_bundle::{BundleError, Frame, FrameAssembler, FrameLimits, MAX_STREAM_LEN, split_frames};

/// Модель одного потоку: прийняті дані за номером кадру та номер останнього кадру.
#[derive(Default)]
struct Stream {
    frames: BTreeMap<u16, Vec<u8>>,
    last: Option<u16>,
}

impl Stream {
    fn is_complete(&self) -> bool {
        self.last
            .is_some_and(|last| self.frames.len() == usize::from(last) + 1)
    }

    fn bytes(&self) -> usize {
        self.frames.values().map(Vec::len).sum()
    }
}

#[derive(Default)]
struct Model {
    streams: BTreeMap<u16, Stream>,
    recent: VecDeque<u16>,
}

fn check(
    assembler: &mut FrameAssembler,
    model: &mut Model,
    limits: FrameLimits,
    frame: &Frame<'_>,
) {
    let before = (assembler.stream_count(), assembler.buffered_bytes());
    let finished = model.recent.contains(&frame.stream_id);
    match assembler.push(frame) {
        Err(error) => {
            assert_eq!(
                (assembler.stream_count(), assembler.buffered_bytes()),
                before
            );
            match error {
                BundleError::FrameOutOfWindow
                | BundleError::InvalidFrame
                | BundleError::TooLarge => {
                    if u32::from(frame.seq) >= limits.window {
                        assert_eq!(error, BundleError::FrameOutOfWindow);
                    }
                    if error == BundleError::TooLarge {
                        let held = model.streams.get(&frame.stream_id).map_or(0, Stream::bytes);
                        assert!(held + frame.data.len() > MAX_STREAM_LEN);
                    }
                }
                BundleError::StreamLimit => {
                    assert!(!model.streams.contains_key(&frame.stream_id));
                    assert!(!finished);
                    assert!(model.streams.len() >= limits.max_streams);
                }
                other => panic!("неочікувана помилка {other:?}"),
            }
        }
        Ok(done) => {
            assert!(u32::from(frame.seq) < limits.window);
            if finished {
                // Завершений номер: кадр не змінює нічого, навіть якщо потік із цим номером новий.
                assert_eq!(done, None);
                assert_eq!(
                    (assembler.stream_count(), assembler.buffered_bytes()),
                    before
                );
            } else {
                let stream = model.streams.entry(frame.stream_id).or_default();
                stream.frames.insert(frame.seq, frame.data.to_vec());
                if frame.flags & Frame::LAST != 0 {
                    stream.last = Some(frame.seq);
                }
                assert_eq!(done.is_some(), stream.is_complete());
                if let Some(bytes) = done {
                    assert_eq!(
                        bytes,
                        stream
                            .frames
                            .values()
                            .flatten()
                            .copied()
                            .collect::<Vec<u8>>()
                    );
                    assert!(!bytes.is_empty() && bytes.len() <= MAX_STREAM_LEN);
                    model.streams.remove(&frame.stream_id);
                    if limits.recent_streams > 0 {
                        if model.recent.len() >= limits.recent_streams {
                            model.recent.pop_front();
                        }
                        model.recent.push_back(frame.stream_id);
                    }
                }
            }
        }
    }

    assert_eq!(assembler.stream_count(), model.streams.len());
    assert_eq!(
        assembler.buffered_bytes(),
        model.streams.values().map(Stream::bytes).sum::<usize>()
    );
    assert!(assembler.stream_count() <= limits.max_streams);
    assert!(assembler.buffered_bytes() <= limits.max_streams * MAX_STREAM_LEN);
}

/// Кілька чинних потоків: фаззер обирає порядок і дублікати їхніх кадрів.
const STREAMS: u16 = 4;
const MAX_STREAM_BYTES: usize = 512;
const MAX_STEPS: usize = 2048;
/// Кілька таких кадрів перевищують межу потоку, недосяжну типовою межею входу libFuzzer.
static LARGE: [u8; 40_000] = [0x5a; 40_000];

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let limits = FrameLimits {
        max_streams: usize::from(input.byte() % 6),
        window: match input.byte() % 3 {
            0 => 65_536,
            1 => u32::from(input.byte()),
            _ => input.u32(),
        },
        recent_streams: match input.byte() % 4 {
            0 => FrameLimits::DEFAULT_RECENT_STREAMS,
            value => usize::from(value - 1),
        },
    };
    let mtu = usize::from(Frame::HEADER_LEN as u8 + 1 + input.byte() % 64);

    let mut streams = Vec::new();
    for stream_id in 0..STREAMS {
        let len = 1 + usize::from(input.byte()) * MAX_STREAM_BYTES / 256;
        let mut bytes = vec![0u8; len];
        input.fill(&mut bytes[..len.min(4)]);
        bytes
            .iter_mut()
            .enumerate()
            .for_each(|(i, byte)| *byte ^= i as u8);
        streams.push(split_frames(&bytes, stream_id, mtu).unwrap());
    }

    let mut assembler = FrameAssembler::new(limits);
    let mut model = Model::default();
    for _ in 0..MAX_STEPS {
        if input.rest().is_empty() {
            break;
        }
        match input.byte() % 9 {
            // Чинний кадр: порядок і повтори задає вхід.
            0..=4 => {
                let frames = &streams[usize::from(input.byte()) % streams.len()];
                let bytes = &frames[usize::from(input.byte()) % frames.len()];
                let (frame, rest) = Frame::decode(bytes).unwrap();
                assert!(rest.is_empty());
                check(&mut assembler, &mut model, limits, &frame);
            }
            // Довільні байти з входу: кадр розбирається так само, як із лінку.
            5 | 6 => {
                let bytes = input.0;
                let Ok((frame, rest)) = Frame::decode(bytes) else {
                    continue;
                };
                let mut encoded = Vec::new();
                frame.encode(&mut encoded).unwrap();
                assert_eq!(&encoded[..], &bytes[..bytes.len() - rest.len()]);
                check(&mut assembler, &mut model, limits, &frame);
                input.0 = rest;
            }
            // Великий кадр: потік наближається до межі довжини.
            7 => {
                let frame = Frame {
                    stream_id: STREAMS + u16::from(input.byte() & 1),
                    seq: 1 + u16::from(input.byte() & 3),
                    flags: 0,
                    data: &LARGE,
                };
                check(&mut assembler, &mut model, limits, &frame);
            }
            // Скидання забуває потік і номер завершеного потоку.
            _ => {
                let stream_id = u16::from(input.byte()) % (STREAMS + 2);
                assembler.reset(stream_id);
                model.streams.remove(&stream_id);
                model.recent.retain(|recent| *recent != stream_id);
            }
        }
    }
});
