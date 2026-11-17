//! PIN і розгорнуті секрети затираються на боці Rust після виклику (вказівка власника до гілки `ffi`).
//!
//! Тест ставить аллокатор-свідок замість аллокатора містка (фіча `witness`). Свідок:
//! - звільняє блоки тією самою функцією затирання, що й [`qrier_ffi::ZeroizingAlloc`] ([`qrier_ffi::wipe`]), і
//!   після неї перевіряє, що блок справді нульовий;
//! - рахує звільнені блоки, у яких до затирання був PIN чи секрет: так видно, що перевірка не порожня;
//! - веде реєстр живих блоків і після кожного кроку шукає PIN і секрети в усій живій купі Rust.
//!
//! Шлях байтів той самий, що з Kotlin: PIN — `Vec<u8>` (так UniFFI піднімає `ByteArray`), секрети — через
//! `SecretVault`. Окремо перевірено перетворення UniFFI `Vec<u8>` ↔ `RustBuffer`: копії, які UniFFI робить
//! між Rust і Kotlin, теж затираються.
//!
//! Чого тест не бачить: стек, регістри, пам'ять C (SQLCipher), купу JVM.

mod common;

use core::alloc::{GlobalAlloc, Layout};
use std::alloc::System;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use common::{FakeVault, Progress, TempDir, node};
use qrier_ffi::{PinKind, ProfileSizeChoice, VaultLevel};

// --- Аллокатор-свідок -----------------------------------------------------------------------------------

/// Скільки живих блоків уміщає реєстр (відкрита адресація).
const SLOTS: usize = 1 << 21;
static ADDR: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
static SIZE: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
static LOCK: AtomicBool = AtomicBool::new(false);
static OVERFLOW: AtomicBool = AtomicBool::new(false);

/// Що шукати: до чотирьох зразків по 32 байти, без купи.
const PATTERNS: usize = 4;
const PATTERN_LEN: usize = 32;
static PATTERN: [[AtomicU8; PATTERN_LEN]; PATTERNS] =
    [const { [const { AtomicU8::new(0) }; PATTERN_LEN] }; PATTERNS];
static PATTERN_SIZE: [AtomicUsize; PATTERNS] = [const { AtomicUsize::new(0) }; PATTERNS];
/// Звільнених блоків зі зразком до затирання.
static RESCUED: [AtomicUsize; PATTERNS] = [const { AtomicUsize::new(0) }; PATTERNS];
/// Звільнених блоків, що лишилися ненульовими після затирання.
static NOT_WIPED: AtomicUsize = AtomicUsize::new(0);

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
            return; // блок виділено до реєстру або реєстр переповнено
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

/// Чи є зразок `index` у `len` байтах від `ptr`.
///
/// # Safety
///
/// `ptr` вказує на `len` байтів для читання.
unsafe fn contains(ptr: *const u8, len: usize, index: usize) -> bool {
    let size = PATTERN_SIZE[index].load(Ordering::Relaxed);
    if size == 0 || len < size {
        return false;
    }
    let first = PATTERN[index][0].load(Ordering::Relaxed);
    'outer: for start in 0..=len - size {
        // SAFETY: `start + size <= len`.
        if unsafe { core::ptr::read_volatile(ptr.add(start)) } != first {
            continue;
        }
        for (offset, expected) in PATTERN[index].iter().enumerate().take(size).skip(1) {
            // SAFETY: те саме.
            let byte = unsafe { core::ptr::read_volatile(ptr.add(start + offset)) };
            if byte != expected.load(Ordering::Relaxed) {
                continue 'outer;
            }
        }
        return true;
    }
    false
}

struct Witness;

// SAFETY: блоки виділяє й звільняє `System`; свідок лише читає й затирає блок у його межах.
unsafe impl GlobalAlloc for Witness {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: умови `GlobalAlloc::alloc`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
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
        for (index, rescued) in RESCUED.iter().enumerate() {
            // SAFETY: блок ще наш, `layout.size()` байтів.
            if unsafe { contains(ptr, layout.size(), index) } {
                rescued.fetch_add(1, Ordering::Relaxed);
            }
        }
        // SAFETY: та сама функція, що в `ZeroizingAlloc::dealloc`.
        unsafe { qrier_ffi::wipe(ptr, layout.size()) };
        // SAFETY: блок ще наш.
        let wiped =
            (0..layout.size()).all(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) } == 0);
        if !wiped {
            NOT_WIPED.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: виділено `System` з тим самим `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: Witness = Witness;

/// Ставить зразок `index` (без купи).
fn watch(index: usize, bytes: &[u8]) {
    let size = bytes.len().min(PATTERN_LEN);
    for (slot, byte) in PATTERN[index].iter().zip(bytes) {
        slot.store(*byte, Ordering::Relaxed);
    }
    PATTERN_SIZE[index].store(size, Ordering::Relaxed);
}

/// Скільки живих блоків купи Rust містять зразок `index`. Під замком: поки шукаємо, жоден блок не
/// звільняється.
fn live(index: usize) -> usize {
    lock();
    let mut found = 0;
    for slot in 0..SLOTS {
        let addr = ADDR[slot].load(Ordering::Relaxed);
        if addr != 0 {
            let size = SIZE[slot].load(Ordering::Relaxed);
            // SAFETY: блок живий (у реєстрі) і не звільниться, поки замок наш.
            if unsafe { contains(addr as *const u8, size, index) } {
                found += 1;
            }
        }
    }
    unlock();
    found
}

// --- Зразки ---------------------------------------------------------------------------------------------

const PIN_INDEX: usize = 0;
const PEPPER_INDEX: usize = 1;
const FIRST_CONTACT_INDEX: usize = 2;
const SECOND_PIN_INDEX: usize = 3;

/// PIN довгий і незвичний: випадково в купі він не трапиться.
const PIN: &[u8] = b"58392017461583920174";
const SECOND_PIN: &[u8] = b"90817263544536271809";

/// Kotlin бачить розгорнуті секрети у `wrapSecrets`; тест бере їх звідти як зразки.
fn remember_secrets(plain: &[u8]) {
    watch(PEPPER_INDEX, &plain[..32]);
    watch(FIRST_CONTACT_INDEX, &plain[32..]);
}

fn assert_nothing_live(step: &str, secrets_too: bool) {
    assert_eq!(live(PIN_INDEX), 0, "{step}: PIN у живій купі");
    assert_eq!(live(SECOND_PIN_INDEX), 0, "{step}: другий PIN у живій купі");
    if secrets_too {
        assert_eq!(live(PEPPER_INDEX), 0, "{step}: pepper у живій купі");
        assert_eq!(
            live(FIRST_CONTACT_INDEX),
            0,
            "{step}: ключ першого контакту в живій купі"
        );
    }
    assert_eq!(
        NOT_WIPED.load(Ordering::Relaxed),
        0,
        "{step}: звільнений блок не затерто"
    );
    assert!(
        !OVERFLOW.load(Ordering::Relaxed),
        "{step}: реєстр переповнено"
    );
}

#[test]
fn pins_and_unwrapped_secrets_are_wiped_on_the_rust_side() {
    watch(PIN_INDEX, PIN);
    watch(SECOND_PIN_INDEX, SECOND_PIN);

    // Свідок бачить живий блок зі зразком і бачить, що звільнений затерто.
    let control = PIN.to_vec();
    assert_eq!(live(PIN_INDEX), 1, "свідок знаходить живий PIN");
    drop(control);
    assert_eq!(live(PIN_INDEX), 0);
    assert_eq!(RESCUED[PIN_INDEX].load(Ordering::Relaxed), 1);

    // Перетворення UniFFI: `ByteArray` Kotlin приходить `RustBuffer` і піднімається у `Vec<u8>`; назад —
    // опускається в новий `RustBuffer`, який звільняє Kotlin через `uniffi_rustbuffer_free`.
    let buffer = <Vec<u8> as uniffi::Lower<qrier_ffi::UniFfiTag>>::lower(PIN.to_vec());
    let lifted = <Vec<u8> as uniffi::Lift<qrier_ffi::UniFfiTag>>::try_lift(buffer).unwrap();
    assert_eq!(lifted, PIN);
    let back = <Vec<u8> as uniffi::Lower<qrier_ffi::UniFfiTag>>::lower(lifted);
    back.destroy();
    assert_nothing_live("перетворення UniFFI", false);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let temp = TempDir::new("zeroize");
        let vault = FakeVault::watching(VaultLevel::StrongBox, remember_secrets);
        let (node, _events) = node(&temp, vault);

        node.create(
            PIN.to_vec(),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        assert!(
            PATTERN_SIZE[PEPPER_INDEX].load(Ordering::Relaxed) == 32,
            "секрети пройшли через SecretVault"
        );
        assert_nothing_live("після create", false);

        node.lock().await.unwrap();
        assert_nothing_live("після lock", true);

        node.unlock(PIN.to_vec()).await.unwrap();
        assert_nothing_live("після unlock", false);
        // Контроль: поки профіль відкрито, ключ першого контакту живе у вузлі, і свідок його бачить. Після
        // блокування його вже немає.
        assert!(
            live(FIRST_CONTACT_INDEX) > 0,
            "свідок бачить ключ першого контакту у відкритому вузлі"
        );

        node.add_pin(PinKind::Duress, PIN.to_vec(), SECOND_PIN.to_vec())
            .await
            .unwrap();
        assert_nothing_live("після addPin", false);

        node.lock().await.unwrap();
        assert_nothing_live("після другого lock", true);

        // Неправильний PIN і PIN не UTF-8 теж не лишаються.
        let mut wrong = PIN.to_vec();
        wrong[0] = b'0';
        assert!(node.unlock(wrong).await.is_err());
        let mut not_utf8 = SECOND_PIN.to_vec();
        not_utf8.push(0xff);
        assert!(node.unlock(not_utf8).await.is_err());
        assert_nothing_live("після відмов", true);

        drop(node);
    });
    drop(runtime);
    assert_nothing_live("після звільнення вузла", true);

    // Перевірка не порожня: PIN проходив через купу, і незатерті копії (зокрема буфери UniFFI) затер
    // аллокатор. Розгорнуті секрети код містка затирає сам (`Zeroizing`) ще до звільнення, тож аллокатору
    // для них зазвичай нічого лишається; їх видно в живій купі, поки профіль відкрито (контроль вище).
    for (index, what) in [(PIN_INDEX, "PIN"), (SECOND_PIN_INDEX, "другий PIN")] {
        let rescued = RESCUED[index].load(Ordering::Relaxed);
        assert!(
            rescued > 0,
            "{what}: свідок не бачив жодного звільненого блоку"
        );
        eprintln!("{what}: звільнених блоків, затертих аллокатором, — {rescued}");
    }
    for (index, what) in [
        (PEPPER_INDEX, "pepper"),
        (FIRST_CONTACT_INDEX, "ключ першого контакту"),
    ] {
        eprintln!(
            "{what}: звільнених блоків, затертих аллокатором, — {}",
            RESCUED[index].load(Ordering::Relaxed)
        );
    }
}
