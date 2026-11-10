//! Відкриття з'єднання: порядок `PRAGMA` і перевірка встановлених значень.
//!
//! Типове значення `cipher_log_level` змушує SQLCipher повідомляти про невдалу перевірку ключа в
//! лог, а на Android у `logcat` [Ref 51]. Це сторонній слід [Ref 35], тому рівень вимикається до
//! першого ключа.

use std::path::Path;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use zeroize::Zeroizing;

use crate::StoreError;

/// Довжина сторінки бази.
pub const PAGE_LEN: u64 = 4096;

const KEY_LEN: usize = 32;

/// Шістнадцятковий запис байтів до буфера, який очищається при знищенні.
pub(crate) fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
}

fn key_statement(key: &[u8; KEY_LEN]) -> Zeroizing<String> {
    let mut statement = Zeroizing::new(String::with_capacity(16 + 2 * KEY_LEN + 4));
    statement.push_str("PRAGMA key = \"x'");
    push_hex(&mut statement, key);
    statement.push_str("'\";");
    statement
}

fn set(conn: &Connection, statement: &'static str) -> Result<(), StoreError> {
    conn.execute_batch(statement)
        .map_err(|_| StoreError::Pragma(statement))
}

fn expect_int(conn: &Connection, query: &'static str, expected: i64) -> Result<(), StoreError> {
    // SQLCipher повертає свої значення текстом, а SQLite числом.
    let value = conn
        .query_row(query, [], |row| match row.get_ref(0)? {
            ValueRef::Integer(number) => Ok(Some(number)),
            ValueRef::Text(text) => Ok(core::str::from_utf8(text)
                .ok()
                .and_then(|text| text.parse().ok())),
            _ => Ok(None),
        })
        .map_err(|_| StoreError::Pragma(query))?;
    if value == Some(expected) {
        Ok(())
    } else {
        Err(StoreError::Pragma(query))
    }
}

/// Вимкнений захист пам'яті SQLCipher для всього процесу. Лише симулятор: `mlock` і `munlock` на
/// кожне виділення займають більшу частину часу зустрічі й не дають сховищам одного процесу працювати
/// паралельно (знахідка №5). Продукт фічі `test-support` не має, і для нього захист завжди ввімкнено.
#[cfg(feature = "test-support")]
static MEMORY_SECURITY_OFF: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Лише для симулятора: вимикає (`false`) або повертає (`true`) `cipher_memory_security` для всіх
/// сховищ, що відкриватимуться далі в цьому процесі. Уже відкриті з'єднання не змінюються; значення
/// діє на процес, тож тест, що його вимикає, має йти в окремому процесі (окремий файл `tests/`).
/// Вимкнути можна лише до першого відкриття із захистом: після нього SQLCipher тримає захист для
/// процесу, перевірка значення відмовляє, і відкриття повертає [`StoreError::Pragma`] (тест
/// `tests/memory.rs`). Тому симулятор вимикає його на початку `main`.
#[cfg(feature = "test-support")]
pub fn set_memory_security(on: bool) {
    MEMORY_SECURITY_OFF.store(!on, core::sync::atomic::Ordering::SeqCst);
}

/// Оператор і очікуване значення `cipher_memory_security`.
fn memory_security() -> (&'static str, i64) {
    #[cfg(feature = "test-support")]
    if MEMORY_SECURITY_OFF.load(core::sync::atomic::Ordering::SeqCst) {
        return ("PRAGMA cipher_memory_security = OFF;", 0);
    }
    ("PRAGMA cipher_memory_security = ON;", 1)
}

/// Відкриває файл, застосовує ключ і всі налаштування. Без `create` відсутній файл є помилкою.
pub(crate) fn open_keyed(
    path: &Path,
    key: &[u8; KEY_LEN],
    create: bool,
) -> Result<Connection, StoreError> {
    let mut flags = OpenFlags::default();
    if !create {
        flags.remove(OpenFlags::SQLITE_OPEN_CREATE);
    }
    let conn = Connection::open_with_flags(path, flags)?;

    set(&conn, "PRAGMA cipher_log_level = NONE;")?;
    let (memory, memory_expected) = memory_security();
    set(&conn, memory)?;
    // Текст помилки SQLite міг би містити оператор із ключем, тому причину не зберігаємо.
    conn.execute_batch(&key_statement(key))
        .map_err(|_| StoreError::Pragma("PRAGMA key"))?;
    set(&conn, "PRAGMA cipher_compatibility = 4;")?;
    // До першого читання: спільна пам'ять WAL не потрібна лише за EXCLUSIVE [Ref 50].
    set(&conn, "PRAGMA locking_mode = EXCLUSIVE;")?;

    // Перша перевірка ключа. HMAC сторінки не збігся: файл не наш або пошкоджений.
    let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;

    expect_int(&conn, "PRAGMA cipher_memory_security", memory_expected)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|_| StoreError::Pragma("PRAGMA journal_mode"))?;
    if mode != "wal" {
        return Err(StoreError::Pragma("PRAGMA journal_mode"));
    }
    set(&conn, "PRAGMA synchronous = FULL;")?;
    expect_int(&conn, "PRAGMA synchronous", 2)?;
    set(&conn, "PRAGMA secure_delete = ON;")?;
    expect_int(&conn, "PRAGMA secure_delete", 1)?;
    set(&conn, "PRAGMA temp_store = MEMORY;")?;
    expect_int(&conn, "PRAGMA temp_store", 2)?;
    set(&conn, "PRAGMA foreign_keys = ON;")?;
    expect_int(&conn, "PRAGMA foreign_keys", 1)?;
    set(&conn, "PRAGMA trusted_schema = OFF;")?;
    set(&conn, "PRAGMA cell_size_check = ON;")?;
    set(&conn, "PRAGMA journal_size_limit = 8388608;")?;
    expect_int(&conn, "PRAGMA auto_vacuum", 0)?;
    Ok(conn)
}

/// Забороняє базі вийти за довжину файлу.
pub(crate) fn set_max_pages(conn: &Connection, file_len: u64) -> Result<(), StoreError> {
    let pages = i64::try_from(file_len / PAGE_LEN).map_err(|_| StoreError::Corrupt)?;
    let value: i64 = conn
        .query_row(&format!("PRAGMA max_page_count = {pages}"), [], |row| {
            row.get(0)
        })
        .map_err(|_| StoreError::Pragma("PRAGMA max_page_count"))?;
    // База не може бути більшою за файл: значення не менше за поточний розмір бази [Ref 50].
    if value == pages {
        Ok(())
    } else {
        Err(StoreError::Pragma("PRAGMA max_page_count"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_matches_known_value() {
        let mut out = String::new();
        push_hex(&mut out, &[0x00, 0x0f, 0xa5, 0xff]);
        assert_eq!(out, "000fa5ff");
    }

    #[test]
    fn key_statement_is_a_raw_key() {
        let statement = key_statement(&[0xab; KEY_LEN]);
        assert_eq!(statement.len(), 16 + 64 + 3);
        assert!(statement.starts_with("PRAGMA key = \"x'abab"));
        assert!(statement.ends_with("ab'\";"));
    }
}
