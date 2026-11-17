//! Аллокатор-перемикач для виміру ціни [`qrier_ffi::ZeroizingAlloc`] (ADR-0090, «Ціна аллокатора»).
//!
//! Один бінарник, два режими: змінна `QRIER_ALLOC=zeroizing` — кожен звільнений блок затирається тією
//! самою функцією, що в аллокаторі містка ([`qrier_ffi::wipe`]); `QRIER_ALLOC=system` — блок звільняється
//! одразу. Решта коду однакова, тож різниця часу — ціна затирання. Режим читається один раз, під час
//! першого звільнення, функцією `getenv` бібліотеки C: вона нічого не виділяє, тож аллокатор не викликає
//! сам себе. Без змінної або з іншим значенням процес зупиняється: вимір без явного режиму нічого не означає.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{CStr, c_char};
use core::sync::atomic::{AtomicU8, Ordering};
use std::alloc::System;

const UNKNOWN: u8 = 0;
const WIPE: u8 = 1;
const PLAIN: u8 = 2;

static MODE: AtomicU8 = AtomicU8::new(UNKNOWN);

unsafe extern "C" {
    fn getenv(name: *const c_char) -> *const c_char;
}

fn mode() -> u8 {
    let mode = MODE.load(Ordering::Relaxed);
    if mode != UNKNOWN {
        return mode;
    }
    // SAFETY: аргумент — рядок C із нулем у кінці; результат або нуль, або вказівник на рядок C середовища.
    let value = unsafe { getenv(c"QRIER_ALLOC".as_ptr()) };
    let mode = if value.is_null() {
        std::process::abort()
    } else {
        // SAFETY: `getenv` повернув рядок C, який живе, доки середовище не змінюють (прикладу це не робить).
        match unsafe { CStr::from_ptr(value) }.to_bytes() {
            b"zeroizing" => WIPE,
            b"system" => PLAIN,
            _ => std::process::abort(),
        }
    };
    MODE.store(mode, Ordering::Relaxed);
    mode
}

/// Аллокатор-перемикач.
pub struct Switch;

// SAFETY: блоки виділяє й звільняє `System`; у режимі `zeroizing` блок перед звільненням лише затирається
// в його межах.
unsafe impl GlobalAlloc for Switch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: умови `GlobalAlloc::alloc` передаються як є.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: те саме.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if mode() == WIPE {
            // SAFETY: блок виділено з `layout`, `layout.size()` байтів доступні для запису.
            unsafe { qrier_ffi::wipe(ptr, layout.size()) };
        }
        // SAFETY: блок виділено `System` з тим самим `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

/// Назва режиму для звіту.
#[must_use]
pub fn name() -> &'static str {
    if mode() == WIPE {
        "zeroizing"
    } else {
        "system"
    }
}
