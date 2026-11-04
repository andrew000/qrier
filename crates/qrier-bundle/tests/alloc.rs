//! Межі пам'яті, які не видно зі значень: скільки разів і скільки байтів реально виділено.
//!
//! Лічильники ведуться окремо для кожного потоку, бо тести виконуються паралельно. Крейт забороняє
//! `unsafe`, а цей файл є окремим тестовим крейтом: `GlobalAlloc` без `unsafe` не реалізувати.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use qrier_bundle::{
    AssemblyLimits, BundleError, CHUNK_LEN, Cid, Envelope, FileAssembler, FileTree, Frame,
    FrameAssembler, FrameLimits, MAX_DIRECT_FILE,
};

thread_local! {
    static CALLS: Cell<usize> = const { Cell::new(0) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

struct Counting;

fn grew(bytes: usize) {
    CALLS.with(|calls| calls.set(calls.get() + 1));
    LIVE.with(|live| live.set(live.get().wrapping_add_unsigned(bytes)));
}

fn shrank(bytes: usize) {
    LIVE.with(|live| live.set(live.get().wrapping_sub_unsigned(bytes)));
}

// SAFETY: кожен виклик передається системному алокатору без змін, а лічильники є `Cell` зі сталою
// ініціалізацією в потоковій пам'яті, яка сама нічого не виділяє.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        // SAFETY: контракт передано від викликача.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        // SAFETY: контракт передано від викликача.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        shrank(layout.size());
        // SAFETY: контракт передано від викликача.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        shrank(layout.size());
        grew(new_size);
        // SAFETY: контракт передано від викликача.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Скільки разів виділялася пам'ять за час виконання `work` у цьому потоці.
fn calls_during<T>(work: impl FnOnce() -> T) -> (usize, T) {
    let before = CALLS.with(Cell::get);
    let result = work();
    (CALLS.with(Cell::get) - before, result)
}

/// Скільки байтів виділено в цьому потоці й не звільнено. Може бути від'ємним: потік звільняє і те,
/// що виділив інший.
fn live() -> isize {
    LIVE.with(Cell::get)
}

/// Найбільший приріст, який вважається сталим службовим обсягом, а не пам'яттю файлу чи потоку.
const SMALL: isize = 4096;

fn varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).unwrap() | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap());
}

/// Конверт із фрагментом байт-у-байт за форматом, без кодувальника крейта.
fn chunk_wire(index: u64, file_len: u64, proof: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x42u8; 32];
    out.push(1);
    out.extend_from_slice(&[0x11; 32]);
    varint(index, &mut out);
    varint(file_len, &mut out);
    varint(proof.len() as u64, &mut out);
    out.extend_from_slice(proof);
    varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

/// Контроль: лічильник справді бачить виділення на чинному конверті, тому нулі нижче щось значать.
#[test]
fn valid_chunk_allocates_so_the_counter_works() {
    let wire = chunk_wire(1, CHUNK_LEN as u64 + 1, &[0x22; 32], &[7]);
    let (calls, parsed) = calls_during(|| Envelope::from_bytes(&wire));
    parsed.unwrap();
    assert!(calls >= 2, "доказ і дані: {calls}");
}

/// Обов'язковий тест власника: доказ неправильної глибини відхиляється до виділення пам'яті, навіть
/// якщо заявлено великий доказ.
#[test]
fn proof_of_wrong_depth_is_rejected_before_any_allocation() {
    let file_len = CHUNK_LEN as u64 + 1;
    for (name, proof) in [
        ("порожній", vec![]),
        ("на один хеш довший", vec![0x22; 64]),
        ("неціла кількість хешів", vec![0x22; 33]),
        ("майже весь bundle", vec![0x22; 60_000]),
    ] {
        let wire = chunk_wire(1, file_len, &proof, &[7]);
        let (calls, parsed) = calls_during(|| Envelope::from_bytes(&wire));
        assert_eq!(parsed.unwrap_err(), BundleError::InvalidChunk, "{name}");
        assert_eq!(calls, 0, "{name}");
    }
}

/// Обов'язковий тест власника: 50 МіБ + 1 байт дає відмову без виділення пам'яті на файл, на всіх
/// трьох шляхах, якими довжина потрапляє до крейта.
#[test]
fn file_one_byte_over_the_limit_is_refused_without_allocation() {
    let over = MAX_DIRECT_FILE + 1;

    let wire = chunk_wire(0, over, &[0x22; 320], &[7; 16]);
    let (calls, parsed) = calls_during(|| Envelope::from_bytes(&wire));
    assert_eq!(parsed.unwrap_err(), BundleError::TooLarge);
    assert_eq!(calls, 0);

    let mut assembler = FileAssembler::new(AssemblyLimits {
        max_files: 4,
        max_buffered_bytes: u64::MAX,
    });
    let (calls, begun) = calls_during(|| assembler.begin(Cid([1; 32]), over));
    assert_eq!(begun, Err(BundleError::TooLarge));
    assert_eq!(calls, 0);
    assert_eq!(assembler.file_count(), 0);

    let file = vec![0u8; usize::try_from(over).unwrap()];
    let (calls, tree) = calls_during(|| FileTree::new(&file).map(|_| ()));
    assert_eq!(tree, Err(BundleError::TooLarge));
    assert_eq!(calls, 0);
}

/// `begin` для найбільшого дозволеного файлу резервує місце в межі викликача, але не пам'ять.
#[test]
fn begin_does_not_allocate_for_the_file() {
    let mut assembler = FileAssembler::new(AssemblyLimits {
        max_files: 4,
        max_buffered_bytes: u64::MAX,
    });
    let before = live();
    assembler.begin(Cid([1; 32]), MAX_DIRECT_FILE).unwrap();
    assert_eq!(assembler.reserved_bytes(), MAX_DIRECT_FILE);
    assert!(live() - before < SMALL, "{} байтів", live() - before);
}

#[test]
fn assembler_reset_returns_the_memory_of_the_chunks() {
    let file = vec![9u8; 4 * CHUNK_LEN];
    let tree = FileTree::new(&file).unwrap();
    let mut assembler = FileAssembler::new(AssemblyLimits {
        max_files: 1,
        max_buffered_bytes: u64::MAX,
    });
    let chunks: Vec<_> = (0..3).map(|index| tree.chunk(index).unwrap()).collect();

    let before = live();
    assembler.begin(*tree.cid(), tree.file_len()).unwrap();
    for (info, data) in &chunks {
        assembler.push(info, data).unwrap();
    }
    assert!(live() - before >= isize::try_from(3 * CHUNK_LEN).unwrap());
    assembler.reset(tree.cid());
    assert!(live() - before < SMALL, "{} байтів", live() - before);
}

/// Обов'язковий тест власника: `reset` звільняє пам'ять, а не лише обнуляє лічильник.
#[test]
fn frame_reset_returns_the_memory_of_the_stream() {
    let mut assembler = FrameAssembler::new(FrameLimits {
        max_streams: 1,
        window: 65_536,
    });
    let data = vec![1u8; 1024];
    let before = live();
    for seq in 1..=60u16 {
        let frame = Frame {
            stream_id: 1,
            seq,
            flags: 0,
            data: &data,
        };
        assert_eq!(assembler.push(&frame).unwrap(), None);
    }
    assert_eq!(assembler.buffered_bytes(), 60 * 1024);
    assert!(live() - before >= 60 * 1024);

    assembler.reset(1);
    assert_eq!(assembler.buffered_bytes(), 0);
    assert!(live() - before < SMALL, "{} байтів", live() - before);
}
