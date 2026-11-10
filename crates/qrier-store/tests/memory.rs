//! Вимкнення захисту пам'яті SQLCipher для симулятора (`set_memory_security`, фіча `test-support`).
//!
//! Перемикач діє на весь процес, тому тест лежить в окремому файлі, і кроки йдуть по черзі в одному тесті:
//! інші файли `tests/` — окремі процеси, і `every_setting_of_the_file_is_in_force` у `deniable.rs`
//! далі бачить `cipher_memory_security = 1`.

mod common;

use common::{KEY_A, NOW, TempDir, TestRng};
use qrier_store::{Limits, ProfileDir, StoreError, set_memory_security};

const FILE_LEN: u64 = 2 * 1024 * 1024;

fn memory_security_of_a_fresh_store(label: &str) -> Result<String, StoreError> {
    let temp = TempDir::new(label);
    let path = temp.path().join("profile");
    let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut TestRng::new(label.as_bytes()))?;
    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW)?;
    store.pragma_text("cipher_memory_security")
}

#[test]
fn switch_turns_memory_security_off_and_back_on_but_not_off_again() {
    set_memory_security(false);
    assert_eq!(memory_security_of_a_fresh_store("memory-off").unwrap(), "0");
    set_memory_security(true);
    assert_eq!(memory_security_of_a_fresh_store("memory-on").unwrap(), "1");
    // Після ввімкнення SQLCipher не вимикає захист у цьому процесі: перевірка значення відмовляє,
    // і сховище не відкривається без захисту мовчки.
    set_memory_security(false);
    assert!(matches!(
        memory_security_of_a_fresh_store("memory-off-again"),
        Err(StoreError::Pragma("PRAGMA cipher_memory_security"))
    ));
}
