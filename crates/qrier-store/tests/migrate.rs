//! Схема і міграції.

mod common;

use std::process::Command;

use common::{KEY_A, NOW, Spec, TempDir, TestRng, bundle, label};
use qrier_store::{
    Accepted, Incoming, Limits, MIGRATIONS, Migration, ProfileDir, Store, StoreError,
};

const FILE_LEN: u64 = 1024 * 1024;
const FIXTURE_V1: &[u8] = include_bytes!("fixtures/profile-v1.qdb");
const SCHEMA_V1: &str = include_str!("fixtures/schema-v1.sql");
const SCHEMA_V2: &str = include_str!("fixtures/schema-v2.sql");
const SCHEMA_V3: &str = include_str!("fixtures/schema-v3.sql");
const SCHEMA_V4: &str = include_str!("fixtures/schema-v4.sql");
const SCHEMA_V5: &str = include_str!("fixtures/schema-v5.sql");
const SCHEMA_V6: &str = include_str!("fixtures/schema-v6.sql");
const SCHEMA_V7: &str = include_str!("fixtures/schema-v7.sql");
/// Лише для фікстури: ключ відомий кожному.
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
    let mut statements = create_statements(SCHEMA_V1);
    statements.extend(create_statements(SCHEMA_V2));
    statements.extend(create_statements(SCHEMA_V3));
    statements.extend(create_statements(SCHEMA_V4));
    statements.extend(create_statements(SCHEMA_V5));
    statements.extend(create_statements(SCHEMA_V6));
    statements.extend(create_statements(SCHEMA_V7));
    apply_alters(SCHEMA_V7, &mut statements);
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
    assert_eq!(MIGRATIONS[0].sql, SCHEMA_V1);
    assert_eq!(MIGRATIONS[1].sql, SCHEMA_V2);
    assert_eq!(MIGRATIONS[2].sql, SCHEMA_V3);
    assert_eq!(MIGRATIONS[3].sql, SCHEMA_V4);
    assert_eq!(MIGRATIONS[4].sql, SCHEMA_V5);
    assert_eq!(MIGRATIONS[5].sql, SCHEMA_V6);
    assert_eq!(MIGRATIONS[6].sql, SCHEMA_V7);
    assert_eq!(store.query_text("SELECT cast(1 AS TEXT)").unwrap(), "1");
    assert_eq!(
        store.query_text("PRAGMA cipher_provider").unwrap(),
        "openssl"
    );
}

#[test]
fn fixture_of_version_one_opens_and_reads() {
    let temp = TempDir::new("fixture");
    let path = temp.path().join("v1.qdb");
    std::fs::write(&path, FIXTURE_V1).unwrap();
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
    assert_eq!(store.schema_text().unwrap(), all_statements());
    let expected = bundle(Spec::new(1, 1));
    let read = store.bundle(expected.id()).unwrap().unwrap();
    assert_eq!(read.to_bytes(), expected.to_bytes());
    assert_eq!(store.summary().unwrap().count, 1);
}

/// Породжує фікстуру: `cargo test -p qrier-store --test migrate -- --ignored generate_fixture`.
/// Файл не змінюється ніколи, а тест вище звіряє, що код його відкриває.
#[test]
#[ignore = "породжує файл фікстури; виконувався один раз"]
fn generate_fixture() {
    let temp = TempDir::new("gen");
    let dir = ProfileDir::create_raw(
        temp.path(),
        &FIXTURE_KEY,
        512 * 1024,
        &mut TestRng::new(b"fixture"),
    )
    .unwrap();
    let mut store = dir
        .open_store_raw(&FIXTURE_KEY, Limits::default(), NOW)
        .unwrap();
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
    let pages = store.page_count().unwrap();
    store.close(NOW).unwrap();
    let out =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/profile-v1.qdb");
    let bytes = std::fs::read(dir.path_of(&FIXTURE_KEY)).unwrap();
    // Лишає невеликий хвіст для кроків міграції: повний лише збільшив би репозиторій.
    let len = usize::try_from((pages + 16) * qrier_store::PAGE_LEN).unwrap();
    std::fs::write(out, &bytes[..len]).unwrap();
}

#[test]
fn step_from_version_one_keeps_the_data() {
    const NEXT: &str = "ALTER TABLE bundles ADD COLUMN extra INTEGER NOT NULL DEFAULT 7;";
    let steps = [
        MIGRATIONS[0],
        MIGRATIONS[1],
        MIGRATIONS[2],
        MIGRATIONS[3],
        MIGRATIONS[4],
        MIGRATIONS[5],
        Migration { to: 7, sql: NEXT },
    ];
    let temp = TempDir::new("step");
    let path = temp.path().join("v1.qdb");
    std::fs::write(&path, FIXTURE_V1).unwrap();

    let store = Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), &steps, NOW).unwrap();
    assert_eq!(
        store
            .query_text("SELECT cast(sum(extra) AS TEXT) FROM bundles")
            .unwrap(),
        "7"
    );
    assert_eq!(
        store
            .query_text("SELECT cast(user_version AS TEXT) FROM pragma_user_version")
            .unwrap(),
        "7"
    );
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
        MIGRATIONS[3],
        MIGRATIONS[4],
        MIGRATIONS[5],
        MIGRATIONS[6],
        Migration { to: 8, sql: NEXT },
    ];
    let temp = TempDir::new("newer");
    let path = temp.path().join("v2.qdb");
    std::fs::write(&path, FIXTURE_V1).unwrap();
    let store = Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), &steps, NOW).unwrap();
    store.close(NOW).unwrap();

    let before = std::fs::read(&path).unwrap();
    let error = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap_err();
    assert!(matches!(
        error,
        StoreError::SchemaTooNew { found: 8, known: 7 }
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn file_of_another_application_is_refused() {
    let temp = TempDir::new("foreign");
    let path = temp.path().join("v1.qdb");
    std::fs::write(&path, FIXTURE_V1).unwrap();
    const CHANGE: &str = "PRAGMA application_id = 7;";
    let steps = [MIGRATIONS[0], Migration { to: 2, sql: CHANGE }];
    Store::open_file_with(&path, &FIXTURE_KEY, Limits::default(), &steps, NOW)
        .unwrap()
        .close(NOW)
        .unwrap();
    let steps = [MIGRATIONS[0], Migration { to: 3, sql: "" }];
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
        Migration {
            to: 2,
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
    let path = temp.path().join("v1.qdb");
    std::fs::write(&path, FIXTURE_V1).unwrap();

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

    let store = Store::open_file_with(
        &path,
        &FIXTURE_KEY,
        Limits::default(),
        &MIGRATIONS[..1],
        NOW,
    )
    .unwrap();
    assert_eq!(
        store
            .query_text("SELECT cast(user_version AS TEXT) FROM pragma_user_version")
            .unwrap(),
        "1"
    );
    assert_eq!(
        store
            .query_text("SELECT cast(count(*) AS TEXT) FROM sqlite_schema WHERE name = 'half_done'")
            .unwrap(),
        "0"
    );
    let expected = bundle(Spec::new(1, 1));
    assert!(store.bundle(expected.id()).unwrap().is_some());
    store.close(NOW).unwrap();

    // Справжні кроки після падіння доводять базу до останньої версії.
    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
    assert_eq!(store.schema_text().unwrap(), all_statements());
}

/// Профіль до схеми v6 уже міг мати повідомлення незнайомого: після міграції воно видно як запит, бо
/// запити виводяться з `inbox`, а не з окремої таблиці (ADR-0085).
#[test]
fn a_stranger_in_a_version_five_profile_becomes_a_request() {
    let temp = TempDir::new("v5request");
    let path = temp.path().join("v1.qdb");
    std::fs::write(&path, FIXTURE_V1).unwrap();
    let store = Store::open_file_with(
        &path,
        &FIXTURE_KEY,
        Limits::default(),
        &MIGRATIONS[..5],
        NOW,
    )
    .unwrap();
    let stranger = "x'".to_string() + &"5a".repeat(32) + "'";
    let mid = store
        .query_text(&format!(
            "INSERT INTO inbox (peer, lamport, sent_at, received_at, body) \
             VALUES ({stranger}, 1, {NOW}, {NOW}, x'6869') RETURNING cast(mid AS TEXT)"
        ))
        .unwrap();
    assert_eq!(mid, "1");
    store.close(NOW).unwrap();

    let store = Store::open_file(&path, None, &FIXTURE_KEY, Limits::default(), NOW).unwrap();
    let node = qrier_crypto::NodeId::from_bytes([0x5a; 32]);
    assert_eq!(
        store.requests().unwrap(),
        [qrier_store::Request {
            node_id: node,
            messages: 1,
            bytes: 2,
            first_at: NOW,
            last_at: NOW,
        }]
    );
    assert!(store.is_request(&node).unwrap());
}
