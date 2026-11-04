//! Стан збирання файлу: `push` із довільними `ChunkInfo` проти заданого `begin`, зокрема з
//! неправильним `file_len`.
//!
//! Без паніки; прийнято лише байти справжнього фрагмента; зібраний файл дорівнює початковому і не
//! з'являється, якщо `begin` заявив не ту довжину; помилка не змінює стану; межі викликача тримаються.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{Input, TestRng};
use libfuzzer_sys::fuzz_target;
use qrier_bundle::{
    AssemblyLimits, BundleError, CHUNK_LEN, ChunkInfo, Cid, FileAssembler, FileTree,
};
use rand_core::Rng;

struct File {
    bytes: Vec<u8>,
    cid: Cid,
    chunks: Vec<(ChunkInfo, Vec<u8>)>,
}

fn files() -> &'static [File] {
    static FILES: OnceLock<Vec<File>> = OnceLock::new();
    FILES.get_or_init(|| {
        [100, CHUNK_LEN, 2 * CHUNK_LEN + 1, 4 * CHUNK_LEN + 16]
            .into_iter()
            .map(|len| {
                let mut bytes = vec![0u8; len];
                TestRng::new(&len.to_le_bytes()).fill_bytes(&mut bytes);
                let tree = FileTree::new(&bytes).unwrap();
                let chunks = (0..tree.chunk_count())
                    .map(|index| {
                        let (info, data) = tree.chunk(index).unwrap();
                        (info, data.to_vec())
                    })
                    .collect();
                assert_eq!(
                    tree.chunk(tree.chunk_count()).unwrap_err(),
                    BundleError::InvalidChunk
                );
                let cid = *tree.cid();
                File { bytes, cid, chunks }
            })
            .collect()
    })
}

/// Довільна або змінена довжина файлу: поруч із межами політики та справжньою довжиною.
fn file_len(input: &mut Input<'_>, real: u64) -> u64 {
    match input.byte() % 6 {
        0 => real,
        1 => real.wrapping_add(1),
        2 => real.wrapping_sub(1),
        3 => real.wrapping_add(CHUNK_LEN as u64),
        4 => u64::from(input.u32()),
        _ => (u64::from(input.u32()) << 32) | u64::from(input.u32()),
    }
}

/// Знімок усього спостережуваного стану.
fn snapshot(assembler: &FileAssembler, cid: &Cid) -> (usize, u64, u64, Option<Vec<u32>>) {
    (
        assembler.file_count(),
        assembler.buffered_bytes(),
        assembler.reserved_bytes(),
        assembler.missing(cid),
    )
}

/// Найбільше фрагментів на вхід: кожен фрагмент хешує до 60 KiB.
const MAX_PUSHES: usize = 24;

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let files = files();
    let file = &files[usize::from(input.byte()) % files.len()];
    let real_len = file.bytes.len() as u64;
    let limits = AssemblyLimits {
        max_files: usize::from(input.byte() % 4),
        max_buffered_bytes: match input.byte() % 3 {
            0 => u64::MAX,
            1 => real_len,
            _ => u64::from(input.u32()),
        },
    };
    let mut assembler = FileAssembler::new(limits);

    // Заданий `begin`: справжній `cid`, але довжина може бути неправильною.
    let mut begun_len = file_len(&mut input, real_len);
    let _ = assembler.begin(file.cid, begun_len);

    for _ in 0..MAX_PUSHES {
        if input.rest().is_empty() {
            break;
        }
        let selector = input.byte();
        let (mut info, mut chunk) =
            file.chunks[usize::from(input.byte()) % file.chunks.len()].clone();
        match selector % 13 {
            // Справжній фрагмент у довільному порядку, зокрема дублікат.
            0..=3 => {}
            4 => info.file_len = file_len(&mut input, real_len),
            5 => info.index = input.u32(),
            6 => {
                if let Some(hash) = info.proof.first_mut() {
                    hash[usize::from(input.byte()) % 32] ^= input.byte() | 1;
                }
            }
            7 => match input.byte() % 3 {
                0 => {
                    info.proof.pop();
                }
                1 => info.proof.push([input.byte(); 32]),
                _ => info.proof.clear(),
            },
            8 => {
                let position = usize::from(input.byte()) % chunk.len();
                chunk[position] ^= input.byte() | 1;
            }
            // Фрагмент іншого файлу під справжнім `cid` і навпаки.
            9 => {
                let other = &files[usize::from(input.byte()) % files.len()];
                let (other_info, other_chunk) = &other.chunks[0];
                if input.byte() & 1 == 0 {
                    chunk.clone_from(other_chunk);
                } else {
                    info = other_info.clone();
                    chunk.clone_from(other_chunk);
                }
            }
            // Повністю довільний `ChunkInfo` проти того самого `begin`.
            10 => {
                input.fill(&mut info.cid.0[..1]);
                info.index = input.u32();
                info.file_len = file_len(&mut input, real_len);
                let hashes = usize::from(input.byte() % 12);
                info.proof = vec![[input.byte(); 32]; hashes];
                chunk = input.rest().to_vec();
            }
            // Скидання і новий `begin` із довільною довжиною.
            11 => {
                assembler.reset(&file.cid);
                assert_eq!(assembler.missing(&file.cid), None);
                begun_len = file_len(&mut input, real_len);
                let _ = assembler.begin(file.cid, begun_len);
                continue;
            }
            // Повторний `begin`: збирання, що вже йде, він не змінює.
            _ => {
                let len = file_len(&mut input, real_len);
                let before = snapshot(&assembler, &file.cid);
                let in_progress = before.3.is_some();
                let result = assembler.begin(file.cid, len);
                if in_progress {
                    assert_eq!(snapshot(&assembler, &file.cid), before);
                    assert_eq!(result.is_ok(), len == begun_len);
                } else if result.is_ok() {
                    begun_len = len;
                }
                continue;
            }
        }

        let before = snapshot(&assembler, &file.cid);
        let known = before.3.is_some();
        match assembler.push(&info, &chunk) {
            Err(_) => assert_eq!(snapshot(&assembler, &file.cid), before),
            Ok(done) => {
                // Прийняти можна лише справжній фрагмент файлу, для якого почато збирання.
                assert!(known && info.cid == file.cid);
                assert_eq!(
                    begun_len, real_len,
                    "прийнято фрагмент за неправильного begin"
                );
                assert_eq!(info.file_len, real_len);
                let (real_info, real_chunk) = &file.chunks[info.index as usize];
                assert_eq!(&info, real_info);
                assert_eq!(&chunk, real_chunk);
                if let Some(assembled) = done {
                    assert_eq!(assembled.cid(), &file.cid);
                    assert_eq!(assembled.file_len(), real_len);
                    assert_eq!(&assembled.to_bytes()[..], &file.bytes[..]);
                    assert_eq!(assembler.missing(&file.cid), None);
                } else {
                    let missing = assembler.missing(&file.cid).unwrap();
                    assert!(!missing.contains(&info.index));
                    assert!(!missing.is_empty());
                    // Дублікат місця не займає.
                    if before.3.is_some_and(|was| !was.contains(&info.index)) {
                        assert_eq!(assembler.buffered_bytes(), before.1);
                    }
                }
            }
        }

        assert!(assembler.file_count() <= limits.max_files);
        assert!(assembler.reserved_bytes() <= limits.max_buffered_bytes);
        assert!(assembler.buffered_bytes() <= assembler.reserved_bytes());
    }
});
