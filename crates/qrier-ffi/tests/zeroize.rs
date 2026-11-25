//! PIN і розгорнуті секрети затираються на боці Rust після виклику (вказівка власника до гілки `ffi`).
//!
//! Тест ставить спільний аллокатор-свідок (`tests/support/witness.rs`, ADR-0093) замість аллокатора містка
//! (фіча `witness`). Свідок:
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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::{FakeVault, Progress, TempDir, node};
use qrier_ffi::{PinKind, ProfileSizeChoice, VaultLevel};

// --- Аллокатор-свідок -----------------------------------------------------------------------------------

/// Спільний для тестів свідок (`tests/support/witness.rs`, ADR-0093) у режимі містка: звільнені блоки
/// затирає тією самою функцією, що й [`qrier_ffi::ZeroizingAlloc`], і перевіряє, що вони нульові.
#[path = "../../../tests/support/witness.rs"]
mod witness;

#[global_allocator]
static ALLOC: witness::Witness = witness::Witness::new(Some(qrier_ffi::wipe));

/// Ставить зразок `index` (секрет, який шукає свідок).
fn watch(index: u16, bytes: &[u8]) {
    witness::watch(index, bytes);
}

/// Скільки живих блоків купи Rust містять зразок `index`.
fn live(index: u16) -> usize {
    witness::live(index)
}

/// Скільки звільнених блоків зі зразком `index` затер аллокатор (знахідки свідка в режимі містка).
fn rescued(index: u16) -> usize {
    witness::count(index)
}

// --- Зразки ---------------------------------------------------------------------------------------------

const PIN_INDEX: u16 = 0;
const PEPPER_INDEX: u16 = 1;
/// Ключ тегів першого контакту відкритого профілю: виводиться з pepper і ключа бази (ADR-0098).
const FIRST_CONTACT_INDEX: u16 = 2;
const SECOND_PIN_INDEX: u16 = 3;
/// Друга половина секретів keystore: випадкові байти без значення (ADR-0098).
const UNUSED_INDEX: u16 = 4;
/// Контекст KDF ключа першого контакту (`qrier-core`, `profile.rs`).
/// Секрет карток профілю (ADR-0102): з нього вузол виводить ключі карток і `route_hint`.
const CONTEXT_FIRST_CONTACT: &str = "qrier 2026-11-25 card secret v3";
/// Копія pepper поза купою: з нею тест виводить ключ першого контакту, щоб поставити його зразком.
static PEPPER_COPY: Mutex<[u8; 32]> = Mutex::new([0u8; 32]);

/// PIN довгий і незвичний: випадково в купі він не трапиться.
const PIN: &[u8] = b"58392017461583920174";
const SECOND_PIN: &[u8] = b"90817263544536271809";

/// Kotlin бачить розгорнуті секрети у `wrapSecrets`; тест бере їх звідти як зразки.
fn remember_secrets(plain: &[u8]) {
    watch(PEPPER_INDEX, &plain[..32]);
    watch(UNUSED_INDEX, &plain[32..]);
    PEPPER_COPY.lock().unwrap().copy_from_slice(&plain[..32]);
    SEEN_SECRETS.store(true, Ordering::Relaxed);
}

/// Ключ першого контакту профілю, який відкриває `pin`: з файлу слотів і pepper, без купи (масиви на стеку).
fn watch_first_contact(data: &std::path::Path, pin: &[u8]) {
    let pepper = *PEPPER_COPY.lock().unwrap();
    let bytes = std::fs::read(data.join("profile").join("slots.bin")).unwrap();
    let slots = qrier_crypto::SlotFile::from_bytes(&bytes).unwrap();
    let unlocked = slots.unlock(pin, &pepper).unwrap();
    let derived = qrier_crypto::kdf::derive_key(
        CONTEXT_FIRST_CONTACT,
        &[&pepper, unlocked.profile_key().as_bytes()],
    );
    watch(FIRST_CONTACT_INDEX, &derived[..]);
}

/// Секрети пройшли через `SecretVault` і стали зразками.
static SEEN_SECRETS: AtomicBool = AtomicBool::new(false);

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
        assert_eq!(
            live(UNUSED_INDEX),
            0,
            "{step}: друга половина секретів у живій купі"
        );
    }
    if let Err(problem) = witness::sound() {
        panic!("{step}: {problem}");
    }
}

#[test]
fn pins_and_unwrapped_secrets_are_wiped_on_the_rust_side() {
    witness::arm();
    watch(PIN_INDEX, PIN);
    watch(SECOND_PIN_INDEX, SECOND_PIN);

    // Свідок бачить живий блок зі зразком і бачить, що звільнений затерто.
    let control = PIN.to_vec();
    assert_eq!(live(PIN_INDEX), 1, "свідок знаходить живий PIN");
    drop(control);
    assert_eq!(live(PIN_INDEX), 0);
    assert_eq!(rescued(PIN_INDEX), 1);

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
            SEEN_SECRETS.load(Ordering::Relaxed),
            "секрети пройшли через SecretVault"
        );
        assert_nothing_live("після create", false);
        watch_first_contact(&temp.0, PIN);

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

        node.set_pin(PinKind::SecondProfile, PIN.to_vec(), SECOND_PIN.to_vec())
            .await
            .unwrap();
        assert_nothing_live("після setPin", false);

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
        let rescued = rescued(index);
        assert!(
            rescued > 0,
            "{what}: свідок не бачив жодного звільненого блоку"
        );
        eprintln!("{what}: звільнених блоків, затертих аллокатором, — {rescued}");
    }
    // Pepper і ключ першого контакту ядро й місток затирають самі (`Zeroizing`, `Box` у `Node`; ADR-0093):
    // аллокатору не лишається жодного блоку з ними. До гілки core-zeroize ключ першого контакту лишався
    // незатертим у двох блоках — копіях `Node` після переміщення.
    for (index, what) in [
        (PEPPER_INDEX, "pepper"),
        (FIRST_CONTACT_INDEX, "ключ першого контакту"),
        (UNUSED_INDEX, "друга половина секретів"),
    ] {
        let rescued = rescued(index);
        eprintln!("{what}: звільнених блоків, затертих аллокатором, — {rescued}");
        assert_eq!(rescued, 0, "{what}: ядро звільнило блок із ним незатертим");
    }
}
