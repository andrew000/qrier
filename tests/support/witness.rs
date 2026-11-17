//! Аллокатор-свідок для тестів затирання секретів (рішення власника 2026-11-17, частина В).
//!
//! Спільний для тестів `qrier-core` і `qrier-ffi`: файл підключається в тест через `#[path]` і в робочий
//! код жодного крейта не входить. Тест ставить [`Witness`] глобальним аллокатором свого бінарника.
//!
//! Що робить свідок:
//! - веде реєстр живих блоків купи Rust (відкрита адресація без купи), щоб шукати зразки в живій купі
//!   ([`live`]);
//! - тримає таблицю «відбитків» секретів: кожне 16-байтове вікно кожного зразка ([`watch`]). Коли зразки
//!   «озброєно» ([`arm`]), кожен звільнений блок перед звільненням перевіряється на будь-яке вікно таблиці:
//!   збіг означає, що секрет пішов в аллокатор незатертим. Такий блок записується як знахідка з міткою
//!   зразка, номером кроку ([`step`]) і стеком виклику, що його звільнив;
//! - за `wipe` (аллокатор містка `qrier-ffi`) затирає блок тією самою функцією й перевіряє, що він
//!   нульовий.
//!
//! Чого свідок не бачить: стек, регістри, пам'ять C (SQLCipher, OpenSSL), купу JVM; секрети коротші за
//! 16 байт і вікна з малою кількістю різних байтів (див. [`DISTINCT_MIN`]).

#![allow(dead_code)]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::Cell;
use std::alloc::System;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};

/// Довжина вікна відбитка.
pub const WINDOW: usize = 16;
/// Вікно з меншою кількістю різних байтів не записується: це не випадкові байти ключа, а заповнення,
/// нулі чи частина структури, і збіг з ним нічого не означав би.
pub const DISTINCT_MIN: usize = 8;

// --- Реєстр живих блоків --------------------------------------------------------------------------------

const SLOTS: usize = 1 << 21;
static ADDR: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
static SIZE: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
static LOCK: AtomicBool = AtomicBool::new(false);
static OVERFLOW: AtomicBool = AtomicBool::new(false);

fn lock() {
    while LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn unlock() {
    LOCK.store(false, Ordering::Release);
}

fn slot_of(addr: usize) -> usize {
    (addr >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15) % SLOTS
}

/// Додає блок; під замком.
fn insert(addr: usize, size: usize) {
    let mut slot = slot_of(addr);
    for _ in 0..SLOTS {
        if ADDR[slot].load(Ordering::Relaxed) == 0 {
            ADDR[slot].store(addr, Ordering::Relaxed);
            SIZE[slot].store(size, Ordering::Relaxed);
            return;
        }
        slot = (slot + 1) % SLOTS;
    }
    OVERFLOW.store(true, Ordering::Relaxed);
}

/// Прибирає блок зі зсувом назад (без надгробків); під замком.
fn remove(addr: usize) {
    let mut slot = slot_of(addr);
    loop {
        let here = ADDR[slot].load(Ordering::Relaxed);
        if here == 0 {
            return; // блок виділено поза реєстром (під `quiet`) або реєстр переповнено
        }
        if here == addr {
            break;
        }
        slot = (slot + 1) % SLOTS;
    }
    let mut hole = slot;
    let mut next = (hole + 1) % SLOTS;
    loop {
        let addr_next = ADDR[next].load(Ordering::Relaxed);
        if addr_next == 0 {
            break;
        }
        let home = slot_of(addr_next);
        // Чи може елемент `next` переїхати в `hole`: його дім не між `hole` і `next` циклічно.
        let between = if hole <= next {
            hole < home && home <= next
        } else {
            hole < home || home <= next
        };
        if !between {
            ADDR[hole].store(addr_next, Ordering::Relaxed);
            SIZE[hole].store(SIZE[next].load(Ordering::Relaxed), Ordering::Relaxed);
            hole = next;
        }
        next = (next + 1) % SLOTS;
    }
    ADDR[hole].store(0, Ordering::Relaxed);
    SIZE[hole].store(0, Ordering::Relaxed);
}

// --- Таблиця відбитків ----------------------------------------------------------------------------------

const PRINTS: usize = 1 << 20;
/// Вікно як два `u64`; `0, 0` — порожня клітинка (нульове вікно й так відкидає `DISTINCT_MIN`).
static PRINT_LO: [AtomicU64; PRINTS] = [const { AtomicU64::new(0) }; PRINTS];
static PRINT_HI: [AtomicU64; PRINTS] = [const { AtomicU64::new(0) }; PRINTS];
/// Мітка зразка + 1; 0 — порожньо.
static PRINT_LABEL: [AtomicU16; PRINTS] = [const { AtomicU16::new(0) }; PRINTS];
static PRINTS_FULL: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicBool = AtomicBool::new(false);
static STEP: AtomicUsize = AtomicUsize::new(0);
/// Звільнених блоків, що лишилися ненульовими після затирання (лише за `wipe`).
static NOT_WIPED: AtomicUsize = AtomicUsize::new(0);

fn print_slot(lo: u64, hi: u64) -> usize {
    let mixed = lo.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ hi.rotate_left(29);
    (mixed.wrapping_mul(0xBF58_476D_1CE4_E5B9) >> 40) as usize % PRINTS
}

fn distinct(window: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut count = 0;
    for &byte in window {
        if !seen[usize::from(byte)] {
            seen[usize::from(byte)] = true;
            count += 1;
        }
    }
    count
}

/// Мітка зразка, якому належить вікно, або `None`.
fn label_of(lo: u64, hi: u64) -> Option<u16> {
    let mut slot = print_slot(lo, hi);
    loop {
        let label = PRINT_LABEL[slot].load(Ordering::Relaxed);
        if label == 0 {
            return None;
        }
        if PRINT_LO[slot].load(Ordering::Relaxed) == lo
            && PRINT_HI[slot].load(Ordering::Relaxed) == hi
        {
            return Some(label - 1);
        }
        slot = (slot + 1) % PRINTS;
    }
}

fn read_window(ptr: *const u8, at: usize) -> (u64, u64) {
    let mut bytes = [0u8; WINDOW];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: виклик лише в межах блоку, `at + WINDOW <= len`.
        *byte = unsafe { core::ptr::read_volatile(ptr.add(at + offset)) };
    }
    let (lo, hi) = bytes.split_at(8);
    (
        u64::from_le_bytes(lo.try_into().unwrap_or_default()),
        u64::from_le_bytes(hi.try_into().unwrap_or_default()),
    )
}

/// Мітки всіх зразків, вікна яких є в `len` байтах від `ptr`: біт `1 << мітка` (мітки до 63).
///
/// # Safety
///
/// `ptr` вказує на `len` байтів для читання.
unsafe fn find(ptr: *const u8, len: usize) -> u64 {
    if len < WINDOW {
        return 0;
    }
    (0..=len - WINDOW).fold(0, |mask, at| {
        let (lo, hi) = read_window(ptr, at);
        label_of(lo, hi).map_or(mask, |label| mask | (1u64 << (label & 63)))
    })
}

/// Записує всі вікна `bytes` з міткою `label` (до 63). Повертає, скільки вікон записано (без повторів і
/// вікон з малою кількістю різних байтів). Вікно, яке вже записано з іншою міткою, лишається з першою:
/// так публічні дані, записані раніше за секрети, не дають знахідок там, де секрет збігається з ними.
pub fn watch(label: u16, bytes: &[u8]) -> usize {
    let mut added = 0;
    quiet(|| {
        for window in bytes.windows(WINDOW) {
            if distinct(window) < DISTINCT_MIN {
                continue;
            }
            let (lo, hi) = read_window(window.as_ptr(), 0);
            let mut slot = print_slot(lo, hi);
            let mut probes = 0;
            loop {
                let here = PRINT_LABEL[slot].load(Ordering::Relaxed);
                if here == 0 {
                    PRINT_LO[slot].store(lo, Ordering::Relaxed);
                    PRINT_HI[slot].store(hi, Ordering::Relaxed);
                    PRINT_LABEL[slot].store(label + 1, Ordering::Relaxed);
                    added += 1;
                    break;
                }
                if PRINT_LO[slot].load(Ordering::Relaxed) == lo
                    && PRINT_HI[slot].load(Ordering::Relaxed) == hi
                {
                    break; // уже є (перша мітка лишається)
                }
                slot = (slot + 1) % PRINTS;
                probes += 1;
                if probes == PRINTS {
                    PRINTS_FULL.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }
    });
    added
}

/// Які мітки — секрети: блок без жодної з них знахідкою не є (публічні дані, записані окремою міткою).
static SECRET_MASK: AtomicU64 = AtomicU64::new(u64::MAX);

/// Задає мітки секретів (біт `1 << мітка`); решта міток — публічні дані.
pub fn secrets(mask: u64) {
    SECRET_MASK.store(mask, Ordering::SeqCst);
}

/// Вмикає перевірку звільнених блоків.
pub fn arm() {
    ARMED.store(true, Ordering::SeqCst);
}

/// Вимикає перевірку звільнених блоків.
pub fn disarm() {
    ARMED.store(false, Ordering::SeqCst);
}

/// Номер поточного кроку для знахідок.
pub fn step(number: usize) {
    STEP.store(number, Ordering::SeqCst);
}

// --- Знахідки ---------------------------------------------------------------------------------------------

/// Звільнений незатертим блок із секретом.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Мітки зразків у блоці: біт `1 << мітка`.
    pub mask: u64,
    /// Крок тесту.
    pub step: usize,
    /// Розмір блоку.
    pub size: usize,
    /// Стек виклику, що звільнив блок.
    pub trace: String,
    /// Перші збіги з секретами: зміщення в блоці й мітка — щоб знайти поле, яке не затерто.
    pub hits: Vec<(usize, u16)>,
}

/// Зміщення й мітки перших `limit` збігів у блоці.
///
/// # Safety
///
/// `ptr` вказує на `len` байтів для читання.
unsafe fn hits(ptr: *const u8, len: usize, limit: usize) -> Vec<(usize, u16)> {
    let mut out = Vec::new();
    if len < WINDOW {
        return out;
    }
    let mut at = 0;
    while at + WINDOW <= len && out.len() < limit {
        let (lo, hi) = read_window(ptr, at);
        match label_of(lo, hi) {
            Some(label) if SECRET_MASK.load(Ordering::Relaxed) & (1u64 << (label & 63)) != 0 => {
                out.push((at, label));
                at += WINDOW;
            }
            _ => at += 1,
        }
    }
    out
}

static FINDINGS: Mutex<Vec<Finding>> = Mutex::new(Vec::new());

thread_local! {
    /// Потік зараз усередині свідка: його власні виділення не реєструються й не перевіряються.
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

/// Виконує `f` так, що виділення цього потоку свідок не реєструє й не перевіряє.
pub fn quiet<T>(f: impl FnOnce() -> T) -> T {
    let before = INSIDE.with(|inside| inside.replace(true));
    let result = f();
    INSIDE.with(|inside| inside.set(before));
    result
}

fn inside() -> bool {
    INSIDE.try_with(Cell::get).unwrap_or(true)
}

/// Скільки знахідок містять мітку `label` (знахідки лишаються).
pub fn count(label: u16) -> usize {
    quiet(|| {
        FINDINGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|finding| finding.mask & (1u64 << (label & 63)) != 0)
            .count()
    })
}

/// Забирає знахідки.
pub fn take_findings() -> Vec<Finding> {
    quiet(|| {
        core::mem::take(
            &mut *FINDINGS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    })
}

/// Скільки живих блоків купи Rust містять вікно зразка `label`. Під замком: поки шукаємо, жоден блок не
/// звільняється.
pub fn live(label: u16) -> usize {
    live_labels()
        .iter()
        .find(|(found, _)| *found == label)
        .map_or(0, |(_, count)| *count)
}

/// Мітки зразків, знайдених у живій купі, з кількістю блоків.
pub fn live_labels() -> Vec<(u16, usize)> {
    let mut hits = [0usize; 64];
    lock();
    for slot in 0..SLOTS {
        let addr = ADDR[slot].load(Ordering::Relaxed);
        if addr != 0 {
            let size = SIZE[slot].load(Ordering::Relaxed);
            // SAFETY: блок живий (у реєстрі) і не звільниться, поки замок наш.
            let mask = unsafe { find(addr as *const u8, size) };
            for (label, count) in hits.iter_mut().enumerate() {
                if mask & (1u64 << label) != 0 {
                    *count += 1;
                }
            }
        }
    }
    unlock();
    hits.iter()
        .enumerate()
        .filter(|(_, count)| **count > 0)
        .map(|(label, count)| (u16::try_from(label).unwrap_or(u16::MAX), *count))
        .collect()
}

/// Чи все гаразд із самим свідком: реєстр і таблиця не переповнені, затирання (за `wipe`) справне.
pub fn sound() -> Result<(), &'static str> {
    if OVERFLOW.load(Ordering::Relaxed) {
        return Err("реєстр живих блоків переповнено");
    }
    if PRINTS_FULL.load(Ordering::Relaxed) {
        return Err("таблицю відбитків переповнено");
    }
    if NOT_WIPED.load(Ordering::Relaxed) > 0 {
        return Err("звільнений блок не затерто");
    }
    Ok(())
}

// --- Аллокатор --------------------------------------------------------------------------------------------

/// Аллокатор-свідок над `System`. `wipe` — функція затирання аллокатора, який свідок заміщає (містка
/// `qrier-ffi`), або `None`, якщо такого немає (ядро).
pub struct Witness {
    wipe: Option<unsafe fn(*mut u8, usize)>,
}

impl Witness {
    /// Новий свідок.
    pub const fn new(wipe: Option<unsafe fn(*mut u8, usize)>) -> Self {
        Self { wipe }
    }
}

// SAFETY: блоки виділяє й звільняє `System`; свідок лише читає й (за `wipe`) затирає блок у його межах.
unsafe impl GlobalAlloc for Witness {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: умови `GlobalAlloc::alloc`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && !inside() {
            lock();
            insert(ptr as usize, layout.size());
            unlock();
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        lock();
        remove(ptr as usize);
        unlock();
        if ARMED.load(Ordering::Relaxed) && !inside() {
            // SAFETY: блок ще наш, `layout.size()` байтів.
            let mask = unsafe { find(ptr, layout.size()) };
            if mask & SECRET_MASK.load(Ordering::Relaxed) != 0 {
                let size = layout.size();
                quiet(|| {
                    let trace = std::backtrace::Backtrace::force_capture().to_string();
                    // SAFETY: блок ще наш, `size` байтів.
                    let hits = unsafe { hits(ptr, size, 16) };
                    let finding = Finding {
                        mask,
                        step: STEP.load(Ordering::Relaxed),
                        size,
                        trace,
                        hits,
                    };
                    FINDINGS
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(finding);
                });
            }
        }
        if let Some(wipe) = self.wipe {
            // SAFETY: та сама функція, що в аллокаторі, який свідок заміщає; блок ще наш.
            unsafe { wipe(ptr, layout.size()) };
            // SAFETY: блок ще наш.
            let wiped =
                (0..layout.size()).all(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) } == 0);
            if !wiped {
                NOT_WIPED.fetch_add(1, Ordering::Relaxed);
            }
        }
        // SAFETY: виділено `System` з тим самим `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}
