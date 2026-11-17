//! Аллокатор, що затирає кожен звільнений блок купи Rust (ADR-0090).
//!
//! UniFFI передає байти між Rust і Kotlin через `RustBuffer` — блоки купи Rust. Перетворення `Vec<u8>` копіює
//! байти поелементно, а вихідний буфер звільняє без затирання; буфер, який Kotlin отримав від Rust,
//! звільняє Kotlin через `uniffi_rustbuffer_free` — теж без затирання. Тож PIN і розгорнуті секрети лишалися б
//! у звільненій пам'яті, хоч код містка й тримає їх у `Zeroizing`. Глобальний аллокатор закриває це для
//! всієї купи Rust одразу: копії UniFFI, проміжні буфери Argon2 і ядра.
//!
//! Чого він не покриває: стек, регістри, пам'ять C (SQLCipher виділяє `malloc`), купу JVM.

use core::alloc::{GlobalAlloc, Layout};
use std::alloc::System;

use zeroize::Zeroize;

/// Системний аллокатор, що затирає блок перед звільненням. `realloc` — типовий для [`GlobalAlloc`]: новий
/// блок, копія, звільнення старого через [`GlobalAlloc::dealloc`], тож і старий блок затирається.
#[derive(Clone, Copy, Debug, Default)]
pub struct ZeroizingAlloc;

/// Затирає `len` байтів від `ptr` записами, які компілятор не прибере як мертві перед звільненням
/// (`zeroize`: volatile-записи й бар'єр компілятора).
///
/// # Safety
///
/// `ptr` вказує на `len` байтів, доступних для запису.
pub unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: за умовою функції.
    unsafe { core::slice::from_raw_parts_mut(ptr, len) }.zeroize();
}

// SAFETY: блоки виділяє й звільняє `System`; перед звільненням блок лише затирається в його межах.
unsafe impl GlobalAlloc for ZeroizingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: умови `GlobalAlloc::alloc` передаються як є.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: те саме.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        #[cfg(feature = "test-support")]
        WIPED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        // SAFETY: `ptr` виділено цим аллокатором із `layout`, тож `layout.size()` байтів доступні.
        unsafe { release(ptr, layout.size(), || System.dealloc(ptr, layout)) }
    }
}

/// Скільки блоків затер [`ZeroizingAlloc`] (лише `test-support`). JVM-тест прив'язок перевіряє ним, що
/// бібліотека справді ставить цей аллокатор глобальним: лічильник росте лише тоді, коли блоки звільняє він.
#[cfg(feature = "test-support")]
static WIPED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Кількість блоків, затертих [`ZeroizingAlloc`] від запуску процесу. Лише `test-support`: у release-бібліотеці
/// цієї функції немає (`tools/android-check-elf.sh`).
#[cfg(feature = "test-support")]
#[uniffi::export]
#[must_use]
pub fn zeroized_blocks() -> u64 {
    WIPED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Затирає блок і лише тоді звільняє його через `free`.
///
/// # Safety
///
/// `ptr` вказує на `len` байтів, доступних для запису, а `free` звільняє саме цей блок.
unsafe fn release(ptr: *mut u8, len: usize, free: impl FnOnce()) {
    // SAFETY: за умовою функції.
    unsafe { wipe(ptr, len) };
    free();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_wiped_before_it_is_freed() {
        let layout = Layout::from_size_align(256, 8).unwrap();
        // SAFETY: `layout` ненульового розміру.
        let ptr = unsafe { System.alloc(layout) };
        assert!(!ptr.is_null());
        // SAFETY: блок наш, 256 байтів.
        unsafe { core::ptr::write_bytes(ptr, 0xa5, layout.size()) };
        let mut seen = Vec::new();
        // SAFETY: блок наш; `free` звільняє саме його.
        unsafe {
            release(ptr, layout.size(), || {
                seen.extend((0..layout.size()).map(|i| core::ptr::read_volatile(ptr.add(i))));
                System.dealloc(ptr, layout);
            });
        }
        assert_eq!(seen.len(), 256);
        assert!(seen.iter().all(|byte| *byte == 0), "звільнено незатертим");
    }
}
