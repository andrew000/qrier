//! Вміст bundle: `Envelope::from_bytes`, `unpad`, `AckProof`.
//!
//! Без паніки й без виділення пам'яті за довжиною з даних. Кодування `postcard` лежить під AEAD і
//! допускає неканонічні varint, тому порівнюється повторний розбір, а не байти.

#![no_main]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_bundle::{AckProof, Body, CHUNK_LEN, Envelope, FileTree, MAX_DIRECT_FILE, pad, unpad};
use qrier_crypto::AckSecret;
use rand_core::Rng;

/// Лічить усі виділені байти: межа на вхід не може спиратися на довжину, заявлену в даних.
struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: кожен метод лише передає виклик `System` із тими самими аргументами.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Запас на дрібні виділення кожного розбору.
const SMALL: usize = 256;

fn fixtures() -> &'static [Vec<u8>] {
    static FIXTURES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let secret = AckSecret::from_bytes(&[0x42; AckSecret::LEN]);
        let opaque = Envelope::opaque(secret, b"opaque body").to_bytes().unwrap();

        // Останній фрагмент файлу короткий, тому конверт вміщується в типову межу libFuzzer.
        let mut file = vec![0u8; 2 * CHUNK_LEN + 16];
        TestRng::new(b"bundle envelope fixture").fill_bytes(&mut file);
        let tree = FileTree::new(&file).unwrap();
        let (info, data) = tree.chunk(2).unwrap();
        let secret = AckSecret::from_bytes(&[0x42; AckSecret::LEN]);
        let chunk = Envelope::chunk(secret, info, data).to_bytes().unwrap();

        vec![opaque.to_vec(), chunk.to_vec()]
    })
}

fn check_envelope(bytes: &[u8]) {
    let before = ALLOCATED.load(Ordering::Relaxed);
    let parsed = Envelope::from_bytes(bytes);
    let allocated = ALLOCATED.load(Ordering::Relaxed) - before;
    assert!(
        allocated <= bytes.len() + SMALL,
        "виділено {allocated} байтів на вхід {}",
        bytes.len()
    );
    let Ok(envelope) = parsed else {
        return;
    };

    if let Body::Chunk(info, data) = &envelope.body {
        assert!(info.file_len >= 1 && info.file_len <= MAX_DIRECT_FILE);
        assert!(u64::from(info.index) < info.file_len.div_ceil(CHUNK_LEN as u64));
        assert!(!data.is_empty() && data.len() <= CHUNK_LEN);
        // Належність дереву перевіряє лише `verify`: випадковий доказ не проходить, але й не панікує.
        let _ = info.verify(data);
    }

    // Конверт, більший за межу кодування, чинний лише для розбору.
    let Ok(encoded) = envelope.to_bytes() else {
        return;
    };
    let again = Envelope::from_bytes(&encoded).unwrap();
    assert_eq!(again.ack_secret.as_bytes(), envelope.ack_secret.as_bytes());
    assert_eq!(again.body, envelope.body);
    assert!(encoded.len() <= bytes.len());
}

fuzz_target!(|data: &[u8]| {
    check_envelope(data);
    if let [selector, patch @ ..] = data {
        let fixtures = fixtures();
        check_envelope(&patched(&fixtures[usize::from(*selector & 1)], patch));
    }

    if let Ok(body) = unpad(data) {
        assert!(body.len() + 4 <= data.len());
        assert_eq!(&pad(body, data.len()).unwrap()[..], data);
    }

    match AckProof::from_bytes(data) {
        Ok(proof) => {
            assert_eq!(data.len(), AckProof::LEN);
            assert_eq!(&proof.to_bytes()[..], data);
            // Зобов'язання за описом формату: так його обчислює релей, не знаючи коду крейта.
            assert_eq!(
                &proof.commit().as_bytes()[..],
                &qrier_crypto::hash::tagged("qrier 2026-11-25 ack-commit v1", &[data])[..16]
            );
        }
        Err(_) => assert_ne!(data.len(), AckProof::LEN),
    }
});
