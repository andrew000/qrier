//! Схема і міграції.

mod common;

use std::process::Command;

use common::{KEY_A, NOW, Spec, TempDir, TestRng, bundle, label};
use qrier_store::{
    Accepted, Incoming, Limits, MIGRATIONS, Migration, ProfileDir, Store, StoreError,
};

const FILE_LEN: u64 = 1024 * 1024;
const SCHEMA_V8: &str = include_str!("fixtures/schema-v8.sql");
const SCHEMA_V9: &str = include_str!("fixtures/schema-v9.sql");
const SCHEMA_V10: &str = include_str!("fixtures/schema-v10.sql");
/// Лише для тестів: ключ відомий кожному.
const FIXTURE_KEY: [u8; 32] = [0x5a; 32];

/// Оператори `CREATE` зафіксованого тексту в тому вигляді, в якому їх зберігає SQLite.
fn create_statements(text: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if current.is_empty() && !line.starts_with("CREATE ") {
            continue;
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(line);
        let trigger = current.starts_with("CREATE TRIGGER");
        let finished = if trigger {
            line == "END;"
        } else {
            line.ends_with(';')
        };
        if finished {
            statements.push(current.trim_end_matches(';').to_string());
            current.clear();
        }
    }
    assert!(current.is_empty(), "незавершений оператор: {current}");
    statements
}

/// `ALTER TABLE <таблиця> ADD COLUMN <стовпець>;` тексту: SQLite дописує стовпець у збережений `CREATE TABLE`
/// перед дужкою, що закриває стовпці, як `, <стовпець>)`.
fn apply_alters(text: &str, statements: &mut [String]) {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("ALTER TABLE ") else {
            continue;
        };
        let (table, column) = rest
            .trim_end_matches(';')
            .split_once(" ADD COLUMN ")
            .expect("ALTER TABLE … ADD COLUMN …");
        let create = statements
            .iter_mut()
            .find(|statement| statement.starts_with(&format!("CREATE TABLE {table} (")))
            .expect("таблиця для ALTER");
        let close = create.rfind(')').expect("дужка стовпців");
        create.insert_str(close, &format!(", {column}"));
    }
}

fn all_statements() -> Vec<String> {
    let mut statements = create_statements(SCHEMA_V8);
    apply_alters(SCHEMA_V8, &mut statements);
    statements.extend(create_statements(SCHEMA_V9));
    apply_alters(SCHEMA_V9, &mut statements);
    statements.extend(create_statements(SCHEMA_V10));
    apply_alters(SCHEMA_V10, &mut statements);
    statements
}

fn fresh(label: &str) -> (TempDir, ProfileDir) {
    let temp = TempDir::new(label);
    let dir = ProfileDir::create_raw(
        temp.path(),
        &KEY_A,
        FILE_LEN,
        &mut TestRng::new(label.as_bytes()),
    )
    .unwrap();
    (temp, dir)
}

#[test]
fn schema_matches_the_frozen_text_byte_for_byte() {
    let (_temp, dir) = fresh("schema");
    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    assert_eq!(store.schema_text().unwrap(), all_statements());
    assert_eq!(MIGRATIONS.len(), 3, "базова схема, кроки 9 і 10");
    assert_eq!(MIGRATIONS[0].to, 8);
    assert_eq!(MIGRATIONS[0].sql, SCHEMA_V8);
    assert_eq!(MIGRATIONS[1].to, 9);
    assert_eq!(MIGRATIONS[1].sql, SCHEMA_V9);
    assert_eq!(MIGRATIONS[2].to, 10);
    assert_eq!(MIGRATIONS[2].sql, SCHEMA_V10);
    assert_eq!(store.query_text("SELECT cast(1 AS TEXT)").unwrap(), "1");
    assert_eq!(
        store.query_text("PRAGMA cipher_provider").unwrap(),
        "openssl"
    );
}

/// База з одним bundle за списком кроків `steps`.
fn database(temp: &TempDir, steps: &[Migration]) -> std::path::PathBuf {
    let dir = ProfileDir::create_raw(
        temp.path(),
        &FIXTURE_KEY,
        512 * 1024,
        &mut TestRng::new(b"migrate"),
    )
    .unwrap();
    let path = dir.path_of(&FIXTURE_KEY);
    let mut store =
        Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), steps, NOW).unwrap();
    let item = bundle(Spec::new(1, 1));
    let outcome = store
        .accept(
            &Incoming {
                bundle: &item,
                priority: 1,
                copies: 4,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(outcome, Accepted::Stored { evicted: 0 });
    store.close(NOW).unwrap();
    path
}

fn version(store: &Store) -> String {
    store
        .query_text("SELECT cast(user_version AS TEXT) FROM pragma_user_version")
        .unwrap()
}

/// База до заміни криптографії (версія 1–7) не відкривається: її кроків більше немає (рішення власника
/// 2026-11-25). Файл не змінюється.
#[test]
fn database_of_an_older_version_is_refused_and_not_changed() {
    let temp = TempDir::new("older");
    let path = database(&temp, MIGRATIONS);
    // Та сама база з номером версії до заміни криптографії.
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    let _ = store.query_text("PRAGMA user_version = 7");
    assert_eq!(version(&store), "7");
    store.close(NOW).unwrap();
    let before = std::fs::read(&path).unwrap();
    let error = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap_err();
    assert!(matches!(error, StoreError::Corrupt), "{error:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// Профіль, створений збіркою `a67b356` (схема 8), відкривається новою: крок 9 лише додає таблицю й стовпець
/// (знахідка №25), дані лишаються. Базу схеми 8 дає відкат кроку 9 у свіжій базі: створення профілю завжди
/// доводить її до останньої версії.
#[test]
fn a_version_8_database_opens_with_step_9() {
    let temp = TempDir::new("v8");
    let path = database(&temp, MIGRATIONS);
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    for undo in [
        "ALTER TABLE outbox DROP COLUMN sid",
        "DROP TABLE outbox_resent",
        "ALTER TABLE own_cards DROP COLUMN reuse_noticed",
        "PRAGMA user_version = 8",
    ] {
        let _ = store.query_text(undo);
    }
    assert_eq!(version(&store), "8");
    store.close(NOW).unwrap();
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    assert_eq!(version(&store), "10");
    assert!(
        store
            .bundle(bundle(Spec::new(1, 1)).id())
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .query_text("SELECT cast(count(*) AS TEXT) FROM outbox_resent")
            .unwrap(),
        "0"
    );
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// База схеми 9 (збірка гілки `fix-card-reuse` до 2026-11-27) відкривається кроком 10: записи історії лишаються,
/// їхня сесія — `NULL` (ADR-0104, ревізія 1).
#[test]
fn a_version_9_database_opens_with_step_10() {
    let temp = TempDir::new("v9");
    let path = database(&temp, MIGRATIONS);
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    for undo in [
        "ALTER TABLE outbox DROP COLUMN sid",
        "PRAGMA user_version = 9",
    ] {
        let _ = store.query_text(undo);
    }
    assert_eq!(version(&store), "9");
    store.close(NOW).unwrap();
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    assert_eq!(version(&store), "10");
    assert!(
        store
            .bundle(bundle(Spec::new(1, 1)).id())
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .query_text(
                "SELECT cast(count(*) AS TEXT) FROM pragma_table_info('outbox') WHERE name = 'sid'"
            )
            .unwrap(),
        "1"
    );
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn next_step_keeps_the_data() {
    const NEXT: &str = "ALTER TABLE bundles ADD COLUMN extra INTEGER NOT NULL DEFAULT 7;";
    let steps = [
        MIGRATIONS[0],
        MIGRATIONS[1],
        MIGRATIONS[2],
        Migration { to: 11, sql: NEXT },
    ];
    let temp = TempDir::new("step");
    let path = database(&temp, MIGRATIONS);

    let store = Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), &steps, NOW).unwrap();
    assert_eq!(
        store
            .query_text("SELECT cast(sum(extra) AS TEXT) FROM bundles")
            .unwrap(),
        "7"
    );
    assert_eq!(version(&store), "11");
    let expected = bundle(Spec::new(1, 1));
    assert!(store.bundle(expected.id()).unwrap().is_some());
    store.close(NOW).unwrap();

    // Повторне відкриття того самого кроку не виконує.
    let store = Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), &steps, NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn newer_database_is_refused_and_not_changed() {
    const NEXT: &str = "CREATE TABLE future (x INTEGER) STRICT;";
    let steps = [
        MIGRATIONS[0],
        MIGRATIONS[1],
        MIGRATIONS[2],
        Migration { to: 11, sql: NEXT },
    ];
    let temp = TempDir::new("newer");
    let path = database(&temp, &steps);

    let before = std::fs::read(&path).unwrap();
    let error = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap_err();
    assert!(matches!(
        error,
        StoreError::SchemaTooNew {
            found: 11,
            known: 10
        }
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn file_of_another_application_is_refused() {
    let temp = TempDir::new("foreign");
    const CHANGE: &str = "PRAGMA application_id = 7;";
    let path = database(
        &temp,
        &[
            MIGRATIONS[0],
            MIGRATIONS[1],
            MIGRATIONS[2],
            Migration {
                to: 11,
                sql: CHANGE,
            },
        ],
    );
    let steps = [
        MIGRATIONS[0],
        MIGRATIONS[1],
        MIGRATIONS[2],
        Migration { to: 12, sql: "" },
    ];
    let error =
        Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), &steps, NOW).unwrap_err();
    assert!(matches!(error, StoreError::Corrupt));
}

/// Дочірній процес: виконує крок міграції й падає перед комітом.
#[test]
fn migration_crash_child() {
    let Ok(path) = std::env::var("QRIER_TEST_MIGRATE_PATH") else {
        return;
    };
    let steps = [
        MIGRATIONS[0],
        MIGRATIONS[1],
        MIGRATIONS[2],
        Migration {
            to: 11,
            sql: "CREATE TABLE half_done (x INTEGER) STRICT;",
        },
    ];
    let _ = Store::open_file_with(
        std::path::Path::new(&path),
        &FIXTURE_KEY,
        Limits::default(),
        &steps,
        NOW,
    );
    panic!("точка падіння не спрацювала");
}

#[test]
fn crash_during_migration_leaves_the_old_version() {
    let temp = TempDir::new("crash");
    let path = database(&temp, MIGRATIONS);

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "migration_crash_child", "--nocapture"])
        .env("QRIER_TEST_MIGRATE_PATH", &path)
        .env("QRIER_STORE_FAILPOINT", "migrate:before_commit")
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(
        common::aborted(&status),
        "процес мав упасти через abort, а не {status:?}"
    );

    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    assert_eq!(version(&store), "10");
    assert_eq!(
        store
            .query_text("SELECT cast(count(*) AS TEXT) FROM sqlite_schema WHERE name = 'half_done'")
            .unwrap(),
        "0"
    );
    let expected = bundle(Spec::new(1, 1));
    assert!(store.bundle(expected.id()).unwrap().is_some());
    assert_eq!(store.check_invariants().unwrap(), None);
    assert_eq!(store.schema_text().unwrap(), all_statements());
}
