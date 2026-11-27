//! Заперечуваність файлів: сталий розмір, вигляд файлів, мовчання в лог, недоторканність іншого файлу.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{KEY_A, KEY_B, NOW, Spec, TempDir, TestRng, bundle, label, proof};
use qrier_bundle::SizeClass;
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{SlotFile, SlotKind, SlotParams};
use qrier_store::{Accepted, Incoming, Limits, ProfileDir, ProfileSize, Store, StoreError};
use rand_core::{Infallible, TryCryptoRng, TryRng};

const FILE_LEN: u64 = 2 * 1024 * 1024;

fn create(label_text: &str) -> (TempDir, PathBuf, ProfileDir) {
    let temp = TempDir::new(label_text);
    let path = temp.path().join("profile");
    let dir = ProfileDir::create_raw(
        &path,
        &KEY_A,
        FILE_LEN,
        &mut TestRng::new(label_text.as_bytes()),
    )
    .unwrap();
    (temp, path, dir)
}

fn other_of(dir: &ProfileDir, key: &[u8; 32]) -> PathBuf {
    let active = dir.path_of(key);
    dir.files()
        .iter()
        .find(|file| **file != active)
        .unwrap()
        .clone()
}

/// Забирає інший файл під ключ `KEY_B`, як після заміни другого профілю (ADR-0096, ADR-0098).
fn take_other(dir: &mut ProfileDir, rng: &mut TestRng) -> Result<(), StoreError> {
    let spare = dir.spare_name_raw(&KEY_A)?;
    dir.take_spare_raw(&spare, &KEY_B, rng)
}

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn exercise(store: &mut Store, base: u64) {
    for seed in base..base + 30 {
        let item = bundle(Spec {
            class: if seed % 3 == 0 {
                SizeClass::K4
            } else {
                SizeClass::K1
            },
            ..Spec::new(seed, seed)
        });
        store
            .accept(
                &Incoming {
                    bundle: &item,
                    priority: 3,
                    copies: 2,
                    source: label(u8::try_from(seed % 5).unwrap()),
                },
                NOW,
            )
            .unwrap();
    }
    store.apply_ack(&proof(base), NOW).unwrap();
    store.sweep(NOW + 40 * 86_400, 10).unwrap();
}

#[test]
fn both_files_exist_with_the_same_length_from_the_start() {
    let (_temp, _path, dir) = create("start");
    let [first, second] = dir.files();
    assert_eq!(std::fs::metadata(first).unwrap().len(), FILE_LEN);
    assert_eq!(std::fs::metadata(second).unwrap().len(), FILE_LEN);
    assert_eq!(dir.file_len().unwrap(), FILE_LEN);
}

#[test]
fn length_never_changes_and_the_other_file_is_not_touched() {
    let (_temp, _path, dir) = create("length");
    let other = other_of(&dir, &KEY_A);
    let other_before = std::fs::read(&other).unwrap();
    let active = dir.path_of(&KEY_A);

    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    for round in 0..3 {
        exercise(&mut store, 1_000 * (round + 1));
        assert_eq!(std::fs::metadata(&active).unwrap().len(), FILE_LEN);
    }
    store.close(NOW + 5).unwrap();

    assert_eq!(std::fs::metadata(&active).unwrap().len(), FILE_LEN);
    assert_eq!(std::fs::read(&other).unwrap(), other_before);
    assert!(
        !side(&active, "-wal").exists(),
        "після закриття журнал лишився"
    );
    assert!(!side(&active, "-shm").exists());
    assert!(!side(&active, "-journal").exists());
}

#[test]
fn files_keep_the_frozen_creation_time() {
    // Рішення власника 2026-11-10 (ADR-0077): поточний час видавав би момент останнього
    // використання, тож обидва файли й файл слотів назавжди мають момент створення профілю.
    let (_temp, path, mut dir) = create("times");
    let seconds = |file: &Path| {
        let metadata = std::fs::metadata(file).unwrap();
        let at = |time: std::time::SystemTime| {
            time.duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        (
            at(metadata.modified().unwrap()),
            at(metadata.accessed().unwrap()),
        )
    };
    let created = seconds(&dir.files()[0]).0;
    let all_frozen = |dir: &ProfileDir, frozen: u64| {
        for file in dir.files().iter().chain([&path.join("slots.bin")]) {
            assert_eq!(seconds(file), (frozen, frozen), "{}", file.display());
        }
    };

    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    assert_eq!(
        store.created_at(),
        created,
        "момент створення — час файлу до відкриття"
    );
    // Уже відкриття ставить файлам момент створення, а не `now`.
    all_frozen(&dir, created);
    store.close(NOW + 7).unwrap();
    all_frozen(&dir, created);

    // Файл слотів, чий час змінили ззовні (чи профіль зі старішої версії), вирівнюється наступним
    // відкриттям.
    let other_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(created + 999);
    std::fs::File::options()
        .write(true)
        .open(path.join("slots.bin"))
        .unwrap()
        .set_times(
            std::fs::FileTimes::new()
                .set_modified(other_time)
                .set_accessed(other_time),
        )
        .unwrap();

    // Пізніше відкриття й закриття іншим часом нічого не змінюють.
    let mut store = dir
        .open_store_raw(&KEY_A, Limits::default(), NOW + 1_000)
        .unwrap();
    let item = bundle(Spec::new(1, 1));
    store
        .accept(
            &Incoming {
                bundle: &item,
                priority: 3,
                copies: 1,
                source: label(1),
            },
            NOW + 1_000,
        )
        .unwrap();
    assert_eq!(store.created_at(), created);
    store.close(NOW + 2_000).unwrap();
    all_frozen(&dir, created);

    // Другий профіль: заголовок у другому файлі й нова база не змінюють часу.
    take_other(&mut dir, &mut TestRng::new(b"times duress")).unwrap();
    all_frozen(&dir, created);
    let store = dir
        .open_store_raw(&KEY_B, Limits::default(), NOW + 3_000)
        .unwrap();
    assert_eq!(store.created_at(), created);
    store.close(NOW + 4_000).unwrap();
    all_frozen(&dir, created);
}

/// `refreeze_dir` ставить момент файлу слотів кожному файлу каталогу, а не лише самому каталогу: після запису
/// файлу слотів чи заміни другого профілю мітки файлів `.qdb` інакше видавали б час операції (ADR-0077).
#[test]
fn refreezing_gives_every_file_the_moment_of_the_slots_file() {
    let (_temp, path, dir) = create("refreeze");
    let frozen = qrier_store::frozen_time(&path).unwrap();
    let later = frozen + std::time::Duration::from_secs(4_321);
    for file in dir.files() {
        std::fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(later)
                    .set_accessed(later),
            )
            .unwrap();
    }
    qrier_store::refreeze_dir(&path).unwrap();
    for file in dir.files().iter().chain([&path.join("slots.bin")]) {
        let metadata = std::fs::metadata(file).unwrap();
        assert_eq!(
            metadata.modified().unwrap(),
            frozen,
            "зміна {}",
            file.display()
        );
        assert_eq!(
            metadata.accessed().unwrap(),
            frozen,
            "доступ {}",
            file.display()
        );
    }
}

#[test]
fn no_shared_memory_file_also_after_reopening() {
    let (_temp, _path, dir) = create("shm");
    let active = dir.path_of(&KEY_A);
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    exercise(&mut store, 1_000);
    assert!(side(&active, "-wal").exists());
    assert!(!side(&active, "-shm").exists());
    store.close(NOW).unwrap();

    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    exercise(&mut store, 2_000);
    assert!(side(&active, "-wal").exists());
    assert!(
        !side(&active, "-shm").exists(),
        "повторне відкриття створило спільну пам'ять"
    );
}

#[test]
fn every_setting_of_the_file_is_in_force() {
    let (_temp, _path, dir) = create("pragmas");
    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    for (name, expected) in [
        ("cipher_log_level", "NONE"),
        ("cipher_memory_security", "1"),
        ("cipher_provider", "openssl"),
        ("cipher_page_size", "4096"),
        ("cipher_hmac_algorithm", "HMAC_SHA512"),
        ("cipher_plaintext_header_size", "0"),
        ("locking_mode", "exclusive"),
        ("journal_mode", "wal"),
        ("synchronous", "2"),
        ("secure_delete", "1"),
        ("temp_store", "2"),
        ("foreign_keys", "1"),
        ("trusted_schema", "0"),
        ("cell_size_check", "1"),
        ("journal_size_limit", "8388608"),
        ("auto_vacuum", "0"),
        ("page_size", "4096"),
        ("max_page_count", "512"),
        ("application_id", "1364347218"),
        ("user_version", "10"),
    ] {
        assert_eq!(store.pragma_text(name).unwrap(), expected, "{name}");
    }
    // Версії закріплено в ADR-0024: зміна має бути свідомою.
    assert!(
        store
            .pragma_text("cipher_version")
            .unwrap()
            .starts_with("4.14.0")
    );
    assert!(
        store
            .pragma_text("cipher_provider_version")
            .unwrap()
            .starts_with("OpenSSL 3.6.3")
    );
}

#[test]
fn opening_needs_exactly_the_key_of_the_file() {
    let (_temp, _path, dir) = create("names");
    assert!(matches!(
        dir.open_store_raw(&KEY_B, Limits::default(), NOW),
        Err(StoreError::NoProfile)
    ));
    assert!(dir.open_store_raw(&KEY_A, Limits::default(), NOW).is_ok());
}

/// Дочірній процес: падає одразу після коміту, лишаючи непорожній `-wal`.
#[test]
fn crash_in_profile_child() {
    let Ok(path) = std::env::var("QRIER_TEST_CRASH_PROFILE") else {
        return;
    };
    let dir = ProfileDir::open(Path::new(&path), &mut TestRng::new(b"child")).unwrap();
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    let item = bundle(Spec::new(5, 5));
    store
        .accept(
            &Incoming {
                bundle: &item,
                priority: 3,
                copies: 2,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
    panic!("точка падіння не спрацювала");
}

#[test]
fn opening_one_profile_does_not_touch_the_crashed_file_of_the_other() {
    let (_temp, path, mut dir) = create("crashOther");
    let mut rng = TestRng::new(b"duress");
    take_other(&mut dir, &mut rng).unwrap();
    {
        let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
        exercise(&mut store, 1_000);
        store.close(NOW).unwrap();
    }

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_in_profile_child", "--nocapture"])
        .env("QRIER_TEST_CRASH_PROFILE", &path)
        .env("QRIER_STORE_FAILPOINT", "accept:after_commit")
        .output()
        .unwrap()
        .status;
    assert!(
        common::aborted(&status),
        "мав упасти через abort, а не {status:?}"
    );

    let active = dir.path_of(&KEY_A);
    let main_before = std::fs::read(&active).unwrap();
    let wal_before = std::fs::read(side(&active, "-wal")).unwrap();
    assert!(!wal_before.is_empty(), "падіння мало лишити журнал");

    // Сценарій примусу: відкривається інший профіль.
    let dir = ProfileDir::open(&path, &mut TestRng::new(b"after")).unwrap();
    let mut second = dir.open_store_raw(&KEY_B, Limits::default(), NOW).unwrap();
    exercise(&mut second, 2_000);
    second.close(NOW).unwrap();

    assert_eq!(std::fs::read(&active).unwrap(), main_before, "файл змінено");
    assert_eq!(
        std::fs::read(side(&active, "-wal")).unwrap(),
        wal_before,
        "журнал іншого профілю змінено"
    );

    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// Дочірній процес: відкриває файл чужим ключем.
#[test]
fn wrong_key_child() {
    let Ok(path) = std::env::var("QRIER_TEST_WRONG_KEY") else {
        return;
    };
    let result = Store::open_file(Path::new(&path), None, &KEY_B, Limits::default(), NOW);
    assert!(matches!(result, Err(StoreError::Corrupt)));
    println!("wrong-key-result-ok");
}

#[test]
fn a_failed_key_check_writes_nothing_to_the_log() {
    let (_temp, _path, dir) = create("silent");
    let active = dir.path_of(&KEY_A);
    let before = std::fs::read(&active).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "wrong_key_child", "--nocapture"])
        .env("QRIER_TEST_WRONG_KEY", &active)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("wrong-key-result-ok"), "{stdout}");
    for text in [&stdout, &stderr] {
        assert!(!text.contains("hmac"), "вивід: {text}");
        assert!(!text.contains("ERROR CORE"), "вивід: {text}");
        assert!(!text.contains("sqlcipher"), "вивід: {text}");
    }
    assert_eq!(std::fs::read(&active).unwrap(), before);
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn stored_values_do_not_appear_in_the_file_or_the_journal() {
    let (_temp, _path, dir) = create("plain");
    let active = dir.path_of(&KEY_A);
    let marker = b"PLAINTEXT-MARKER-0123456789";
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    store.touch_peer(&label(1), NOW).unwrap();
    store.set_peer_cursor(&label(1), marker).unwrap();
    let item = bundle(Spec::new(1, 1));
    store
        .accept(
            &Incoming {
                bundle: &item,
                priority: 3,
                copies: 1,
                source: label(1),
            },
            NOW,
        )
        .unwrap();

    let main = std::fs::read(&active).unwrap();
    let wal = std::fs::read(side(&active, "-wal")).unwrap();
    for bytes in [&main, &wal] {
        assert!(!contains(bytes, marker), "значення у відкритому вигляді");
        assert!(!contains(bytes, b"SQLite format 3"));
        assert!(!contains(bytes, b"CREATE TABLE"));
        assert!(
            !contains(bytes, &item.id()[..]),
            "bundle_id у відкритому вигляді"
        );
    }
    store.close(NOW).unwrap();
    let main = std::fs::read(&active).unwrap();
    assert!(!contains(&main, marker));
    assert!(!contains(&main, b"SQLite format 3"));
}

/// χ² для рівномірних байтів: 255 степенів вільності.
fn chi2(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let expected = bytes.len() as f64 / 256.0;
    counts
        .iter()
        .map(|count| {
            let difference = *count as f64 - expected;
            difference * difference / expected
        })
        .sum()
}

#[test]
fn file_bytes_look_uniform_as_a_whole_and_by_page_position() {
    let temp = TempDir::new("uniform");
    let path = temp.path().join("profile");
    let dir = ProfileDir::create_raw(
        &path,
        &KEY_A,
        16 * 1024 * 1024,
        &mut TestRng::new(b"uniform"),
    )
    .unwrap();
    let active = dir.path_of(&KEY_A);
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    // Заповнює близько 8 МіБ, з них частина звільняється і йде у вільний список.
    for seed in 0..600 {
        let item = bundle(Spec {
            class: SizeClass::K16,
            ..Spec::new(seed, seed)
        });
        store.queue_own(&item, 1, NOW).unwrap();
    }
    for seed in (0..600).step_by(3) {
        store.apply_ack(&proof(seed), NOW).unwrap();
    }
    let pages = usize::try_from(store.page_count().unwrap()).unwrap();
    store.close(NOW).unwrap();
    let bytes = std::fs::read(&active).unwrap();
    let database = &bytes[..pages * 4096];
    let tail = &bytes[pages * 4096..];

    // Межі для ймовірності хибної тривоги близько 10⁻⁹ (наближення Вільсона–Гілферті):
    // z = 6: (1 − 2/(9k) ± z·√(2/(9k)))³·k за k = 255.
    for (name, part) in [("база", database), ("хвіст", tail), ("файл", &bytes[..])] {
        let value = chi2(part);
        assert!((141.0..=416.0).contains(&value), "{name}: χ² = {value}");
    }

    // За позиціями в сторінці: поправка Бонферроні на 4096 перевірок, z = 7,2.
    assert!(pages >= 1024, "сторінок {pages}: замало для перевірки");
    let mut column = vec![0u8; pages];
    for offset in 0..4096 {
        for (page, value) in column.iter_mut().enumerate() {
            *value = database[page * 4096 + offset];
        }
        let value = chi2(&column);
        assert!(value <= 460.0, "позиція {offset}: χ² = {value}");
    }
}

#[test]
fn tail_survives_growth_rollback_and_a_full_file() {
    let (_temp, _path, dir) = create("tail");
    let active = dir.path_of(&KEY_A);
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    let mut queued = Vec::new();
    let mut full = false;
    for seed in 0..1_000 {
        let item = bundle(Spec {
            class: SizeClass::K16,
            ..Spec::new(seed, seed)
        });
        match store.queue_own(&item, 1, NOW) {
            Ok(_) => queued.push(seed),
            Err(StoreError::Full) => {
                full = true;
                break;
            }
            Err(error) => panic!("{error}"),
        }
        assert_eq!(std::fs::metadata(&active).unwrap().len(), FILE_LEN);
    }
    assert!(full, "файл на 2 МіБ мав заповнитися");
    assert_eq!(store.check_invariants().unwrap(), None);

    // Чужому bundle за повного файлу просто немає місця, і власні від цього не страждають.
    let foreign = bundle(Spec {
        class: SizeClass::K16,
        ..Spec::new(6_000, 6_000)
    });
    let outcome = store
        .accept(
            &Incoming {
                bundle: &foreign,
                priority: 3,
                copies: 1,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(outcome, Accepted::NoRoom);
    assert_eq!(store.check_invariants().unwrap(), None);
    assert!(store.bundle(foreign.id()).unwrap().is_none());

    // Видалення за повного файлу працює, а звільнене місце використовується знову.
    let removed = queued.pop().unwrap();
    store.apply_ack(&proof(removed), NOW).unwrap();
    let again = bundle(Spec {
        class: SizeClass::K16,
        ..Spec::new(5_000, 5_000)
    });
    assert!(store.queue_own(&again, 1, NOW).unwrap());
    store.close(NOW).unwrap();
    assert_eq!(std::fs::metadata(&active).unwrap().len(), FILE_LEN);

    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
    assert!(store.bundle(again.id()).unwrap().is_some());
}

#[test]
fn opening_the_directory_repairs_a_short_file() {
    let (_temp, path, dir) = create("repair");
    let other = other_of(&dir, &KEY_A);
    let file = std::fs::File::options().write(true).open(&other).unwrap();
    file.set_len(FILE_LEN / 2).unwrap();
    drop(file);
    let dir = ProfileDir::open(&path, &mut TestRng::new(b"repair")).unwrap();
    assert_eq!(std::fs::metadata(&other).unwrap().len(), FILE_LEN);
    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn directory_contents_are_checked() {
    // Немає каталогу, немає файлу слотів, зайвий файл.
    let temp = TempDir::new("contents");
    let missing = temp.path().join("missing");
    assert!(ProfileDir::open(&missing, &mut TestRng::new(b"x")).is_err());

    let (_temp, path, dir) = create("contentsSlots");
    drop(dir);
    assert!(ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut TestRng::new(b"again")).is_err());

    let extra = path.join("00000000000000000000000000000000.qdb");
    std::fs::write(&extra, vec![0u8; usize::try_from(FILE_LEN).unwrap()]).unwrap();
    assert!(matches!(
        ProfileDir::open(&path, &mut TestRng::new(b"x")),
        Err(StoreError::BadDirectory)
    ));
    std::fs::remove_file(&extra).unwrap();
    ProfileDir::open(&path, &mut TestRng::new(b"x")).unwrap();

    std::fs::remove_file(path.join("slots.bin")).unwrap();
    assert!(matches!(
        ProfileDir::open(&path, &mut TestRng::new(b"x")),
        Err(StoreError::BadDirectory)
    ));
    // Без файлу слотів створення не завершилося: повторне прибирає залишки.
    ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut TestRng::new(b"redo")).unwrap();
    assert_eq!(
        ProfileDir::open(&path, &mut TestRng::new(b"x"))
            .unwrap()
            .files()
            .len(),
        2
    );
}

/// Дочірній процес: падає під час заміни іншого файлу на новий профіль.
#[test]
fn take_spare_child() {
    let Ok(path) = std::env::var("QRIER_TEST_DURESS") else {
        return;
    };
    let mut dir = ProfileDir::open(Path::new(&path), &mut TestRng::new(b"child")).unwrap();
    take_other(&mut dir, &mut TestRng::new(b"format")).unwrap();
    panic!("точка падіння не спрацювала");
}

/// Збій на будь-якому кроці заміни безпечний і повторюваний: справжній файл не змінено, а повторний
/// виклик із тією самою підказкою доводить новий профіль до ладу (так робить його перше відкриття, ADR-0098).
#[test]
fn crash_while_taking_the_spare_file_is_safe_and_repeatable() {
    for point in [
        "takeover:mid_scrub",
        "takeover:after_scrub",
        "takeover:after_head",
        "takeover:after_rename",
    ] {
        let (_temp, path, dir) = create(point);
        {
            let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
            exercise(&mut store, 1_000);
            store.close(NOW).unwrap();
        }
        let spare = dir.spare_name_raw(&KEY_A).unwrap();
        let active = dir.path_of(&KEY_A);
        let main_before = std::fs::read(&active).unwrap();

        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "take_spare_child", "--nocapture"])
            .env("QRIER_TEST_DURESS", &path)
            .env("QRIER_STORE_FAILPOINT", point)
            .output()
            .unwrap()
            .status;
        assert!(
            common::aborted(&status),
            "{point}: мав упасти, а не {status:?}"
        );

        assert_eq!(std::fs::read(&active).unwrap(), main_before, "{point}");
        let mut dir = ProfileDir::open(&path, &mut TestRng::new(b"after")).unwrap();
        assert_eq!(dir.file_len().unwrap(), FILE_LEN);

        dir.take_spare_raw(&spare, &KEY_B, &mut TestRng::new(b"redo"))
            .unwrap();
        let store = dir.open_store_raw(&KEY_B, Limits::default(), NOW).unwrap();
        assert_eq!(store.check_invariants().unwrap(), None);
        store.close(NOW).unwrap();
        let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
        assert_eq!(store.check_invariants().unwrap(), None);
        assert_eq!(
            std::fs::metadata(dir.path_of(&KEY_B)).unwrap().len(),
            FILE_LEN
        );
    }
}

#[test]
fn taking_the_spare_needs_a_real_profile_and_a_real_spare() {
    let (_temp, _path, mut dir) = create("activeKey");
    assert!(matches!(
        dir.spare_name_raw(&[9u8; 32]),
        Err(StoreError::NoProfile)
    ));
    let result = dir.take_spare_raw(&[7u8; 16], &KEY_B, &mut TestRng::new(b"x"));
    assert!(matches!(result, Err(StoreError::NoProfile)));
    // Справжній файл — не запасний: його ім'я підказкою не прийнято б, але й сам виклик не відкриє його.
    let spare = dir.spare_name_raw(&KEY_A).unwrap();
    assert_ne!(dir.path_of(&KEY_A), dir.files()[0].with_file_name("x"));
    dir.take_spare_raw(&spare, &KEY_B, &mut TestRng::new(b"y"))
        .unwrap();
    // Повторний виклик — нічого: файл ключа `KEY_B` уже є.
    dir.take_spare_raw(&spare, &KEY_B, &mut TestRng::new(b"z"))
        .unwrap();
}

/// Запасний файл, яким позначено «старий decoy»: перший МіБ — повторюваний маркер.
fn mark_spare(dir: &ProfileDir) -> PathBuf {
    let spare = dir
        .files()
        .iter()
        .find(|file| **file != dir.path_of(&KEY_A))
        .unwrap()
        .clone();
    let mut bytes = std::fs::read(&spare).unwrap();
    for (index, byte) in bytes.iter_mut().take(1024 * 1024).enumerate() {
        *byte = b"OLD-DECOY-"[index % 10];
    }
    std::fs::write(&spare, &bytes).unwrap();
    spare
}

/// Перший МіБ без маркера старого decoy і без нульових сторінок; байти за базою виглядають випадковими.
fn assert_scrubbed(file: &Path, label: &str) {
    let bytes = std::fs::read(file).unwrap();
    let head = &bytes[..1024 * 1024];
    assert!(
        !contains(head, b"OLD-DECOY-"),
        "{label}: маркер старого decoy лишився"
    );
    for (page, chunk) in head.chunks(4096).enumerate() {
        assert!(
            chunk.iter().any(|byte| *byte != 0),
            "{label}: нульова сторінка {page}"
        );
    }
    // Друга половина МіБ лежить за порожньою базою: це затерті байти, вони мають бути рівномірними.
    let tail = &head[512 * 1024..];
    assert!(chi2(tail) < 400.0, "{label}: χ² {}", chi2(tail));
}

/// `take_spare` затирає весь перший МіБ старого профілю випадковими байтами. Розмір той самий, час зміни —
/// заморожений момент профілю (ADR-0096, ADR-0077, ревізія 2026-11-19).
///
/// Маркер тест пише сам, і це змінює час зміни запасного файлу на «зараз». Заміна ставить файлу заморожений
/// момент (час файлу слотів), тож звіряти треба з ним, а не з часом після маркера: інакше тест падає, коли
/// створення й запис маркера потрапляють у різні секунди.
#[test]
fn taking_the_other_file_leaves_nothing_of_the_old_head() {
    let (_temp, path, mut dir) = create("scrub take");
    let frozen = qrier_store::frozen_time(&path)
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let spare = mark_spare(&dir);
    take_other(&mut dir, &mut TestRng::new(b"take")).unwrap();
    let decoy = dir.path_of(&KEY_B);
    assert_scrubbed(&decoy, "take_spare");
    assert_eq!(modified_accessed(&decoy).0, frozen, "час зміни");
    assert_eq!(std::fs::metadata(&decoy).unwrap().len(), FILE_LEN);
    assert!(!spare.exists(), "старе ім'я лишилося");
}

#[test]
fn wipe_removes_everything() {
    let (_temp, path, dir) = create("wipe");
    {
        let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
        exercise(&mut store, 1_000);
        store.close(NOW).unwrap();
    }
    dir.wipe().unwrap();
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
}

/// Швидкий детермінований потік: перевіряється розмір файлу, а не його вигляд.
struct FastRng(u64);

impl TryRng for FastRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.0 = self.0.wrapping_add(1);
        Ok(u32::try_from(self.0 & 0xffff_ffff).unwrap())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self.0.wrapping_add(1);
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0 = self.0.wrapping_add(1);
        dst.fill(u8::try_from(self.0 & 0xff).unwrap());
        Ok(())
    }
}

impl TryCryptoRng for FastRng {}

#[test]
fn full_path_with_pin_slots_and_a_real_size() {
    let params = SlotParams {
        mem_kib: MIN_MEM_KIB,
        iterations: 1,
        parallelism: 1,
    };
    let pepper = [7u8; 32];
    let mut rng = TestRng::new(b"slots");
    let (mut slots, session) = SlotFile::create(b"123456", &pepper, params, &mut rng).unwrap();

    let temp = TempDir::new("fullPath");
    let path = temp.path().join("profile");
    let mut fast = FastRng(0);
    let mut dir = ProfileDir::create(
        &path,
        session.profile_key(),
        ProfileSize::PHONE,
        &slots,
        &mut fast,
    )
    .unwrap();
    assert_eq!(dir.file_len().unwrap(), 256 * 1024 * 1024);

    let store = dir
        .open_store(session.profile_key(), Limits::default(), NOW)
        .unwrap();
    assert_eq!(store.foreign_quota(), 256 * 1024 * 1024 / 100 * 50);
    let frozen = std::time::UNIX_EPOCH + std::time::Duration::from_secs(store.created_at());
    store.close(NOW).unwrap();
    let modified = |file: &Path| std::fs::metadata(file).unwrap().modified().unwrap();

    // Порядок із документації (ADR-0096, ADR-0098): спершу файл слотів, потім інший файл.
    let claim = dir.spare_name(session.profile_key()).unwrap();
    let second = slots
        .replace_peer(&session, b"654321", &pepper, &claim, &mut rng)
        .unwrap();
    dir.write_slots(&slots, &mut rng).unwrap();
    dir.take_spare(&claim, &second, &mut fast).unwrap();
    slots
        .set_nuke(&session, b"000000", &pepper, &mut rng)
        .unwrap();
    dir.write_slots(&slots, &mut rng).unwrap();
    // Додавання PIN не видає себе часом файлів навіть до наступного відкриття (ADR-0077).
    for file in dir.files().iter().chain([&path.join("slots.bin")]) {
        assert_eq!(modified(file), frozen, "{}", file.display());
    }

    let dir = ProfileDir::open(&path, &mut fast).unwrap();
    let slots = dir.read_slots().unwrap();
    let opened = slots.unlock(b"654321", &pepper).unwrap();
    assert_eq!(opened.kind(), SlotKind::Profile);
    assert_eq!(opened.claim(), &claim);
    let store = dir
        .open_store(opened.profile_key(), Limits::default(), NOW)
        .unwrap();
    store.close(NOW).unwrap();

    let opened = slots.unlock(b"123456", &pepper).unwrap();
    assert_eq!(opened.kind(), SlotKind::Profile);
    dir.open_store(opened.profile_key(), Limits::default(), NOW)
        .unwrap()
        .close(NOW)
        .unwrap();

    // Ключ `Nuke` не відкриває жодного файлу, а виконання дії належить викликачу.
    let nuke = slots.unlock(b"000000", &pepper).unwrap();
    assert_eq!(nuke.kind(), SlotKind::Nuke);
    assert!(matches!(
        dir.open_store(nuke.profile_key(), Limits::default(), NOW),
        Err(StoreError::NoProfile)
    ));
    let [first, second] = dir.files();
    assert_eq!(std::fs::metadata(first).unwrap().len(), 256 * 1024 * 1024);
    assert_eq!(std::fs::metadata(second).unwrap().len(), 256 * 1024 * 1024);
    dir.wipe().unwrap();
}

/// Поступ створення росте до 2·`S` без пропусків: інтерфейс показує його під час запису (Я2).
#[test]
fn creation_progress_counts_both_files_to_the_end() {
    let temp = TempDir::new("progress");
    let file_len = 3 * 1024 * 1024;
    let mut seen: Vec<(u64, u64)> = Vec::new();
    ProfileDir::create_raw_with_progress(
        &temp.path().join("p"),
        &KEY_A,
        file_len,
        &mut TestRng::new(b"progress"),
        &mut |done, total| seen.push((done, total)),
    )
    .unwrap();
    assert!(seen.len() > 2, "кілька порцій, а не лише кінець");
    assert!(seen.iter().all(|(_, total)| *total == 2 * file_len));
    assert!(
        seen.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "лише росте"
    );
    assert_eq!(seen.last().unwrap().0, 2 * file_len, "доходить до кінця");
}

fn modified_accessed(file: &Path) -> (u64, u64) {
    let metadata = std::fs::metadata(file).unwrap();
    let at = |time: std::time::SystemTime| {
        time.duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    (
        at(metadata.modified().unwrap()),
        at(metadata.accessed().unwrap()),
    )
}

/// PIN примусу, доданий поки сховище відкрите, перейменовує другий файл (ADR-0025); закриття однаково
/// заморожує час обох файлів, а не падає на старому імені (вимога Я5 `docs/plan-ui.md`).
#[test]
fn closing_after_a_second_profile_replaced_meanwhile_freezes_the_renamed_file() {
    let (_temp, path, dir) = create("duress meanwhile");
    let store = dir
        .open_store_raw(&KEY_A, Limits::default(), NOW + 10)
        .unwrap();
    let created = store.created_at();
    let mut again = ProfileDir::open(&path, &mut TestRng::new(b"meanwhile open")).unwrap();
    take_other(&mut again, &mut TestRng::new(b"meanwhile")).unwrap();
    assert_ne!(again.files(), dir.files(), "другий файл перейменовано");
    store.close(NOW + 20).unwrap();
    for file in again.files().iter().chain([&path.join("slots.bin")]) {
        assert_eq!(
            modified_accessed(file),
            (created, created),
            "{}",
            file.display()
        );
    }
}

/// Завершений профіль видно за файлом слотів, який пишеться останнім.
#[test]
fn a_profile_is_created_only_once_the_slot_file_exists() {
    let temp = TempDir::new("is created");
    let path = temp.path().join("profile");
    assert!(!ProfileDir::is_created(&path));
    std::fs::create_dir_all(&path).unwrap();
    assert!(
        !ProfileDir::is_created(&path),
        "порожній каталог — не профіль"
    );
    ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut TestRng::new(b"is created")).unwrap();
    assert!(ProfileDir::is_created(&path));
    std::fs::remove_file(path.join("slots.bin")).unwrap();
    assert!(
        !ProfileDir::is_created(&path),
        "без слотів створення не завершене"
    );
}

/// Час народження файлу (`btime`): на Linux — `statx`, на Windows — час створення (його заморожує ADR-0077).
fn born(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path).unwrap().created().unwrap()
}

/// Порядок створення двох файлів профілю випадковий (ADR-0077, ревізія 2026-11-24): час народження файлу на
/// Linux і Android змінити не можна, тож за багато прогонів раніше народжений файл має бути файлом першого
/// профілю приблизно в половині випадків, а не завжди.
///
/// Час народження береться з годинника файлової системи, грубішого за наносекунди: два файли, створені в
/// одну його мить, мають однаковий час — такі прогони не рахуються. На Windows усі мітки заморожено (ADR-0077),
/// тож там час народження однаковий завжди.
#[test]
fn the_earlier_born_file_is_the_first_profile_only_about_half_the_time() {
    const RUNS: u32 = 64;
    let mut first_earlier = 0u32;
    let mut decided = 0u32;
    // Каталог — на диску (`CARGO_TARGET_TMPDIR`, тека target), а не в тимчасовому каталозі ОС: мутаційний прогін
    // ставить його в tmpfs (`/dev/shm`), де годинник народження надто грубий, щоб розрізнити два файли.
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("profile-order");
    for run in 0..RUNS {
        let path = base.join(format!("order-{run}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let dir = ProfileDir::create_raw(
            &path,
            &KEY_A,
            FILE_LEN,
            &mut TestRng::new(format!("order-{run}").as_bytes()),
        )
        .unwrap();
        let first = dir.path_of(&KEY_A);
        let other = other_of(&dir, &KEY_A);
        let (first_born, other_born) = (born(&first), born(&other));
        drop(dir);
        let _ = std::fs::remove_dir_all(&path);
        if cfg!(windows) {
            assert_eq!(
                first_born, other_born,
                "на Windows час створення заморожено"
            );
            continue;
        }
        if first_born == other_born {
            continue;
        }
        decided += 1;
        if first_born < other_born {
            first_earlier += 1;
        }
    }
    if cfg!(windows) {
        return;
    }
    assert!(
        decided >= RUNS / 2,
        "лише {decided} з {RUNS} прогонів мають різний час народження: годинник файлової системи надто грубий"
    );
    let share = f64::from(first_earlier) / f64::from(decided);
    assert!(
        (0.25..=0.75).contains(&share),
        "раніше народжений файл — файл першого профілю в {first_earlier} з {decided} прогонів"
    );
}

/// Заміна другого профілю нових файлів не створює: час народження обох файлів той самий, що до заміни. Видно
/// лише, у котрий файл писали (активність), а не котрий створено раніше.
#[test]
fn replacing_the_second_profile_keeps_both_birth_times() {
    let (_temp, _path, mut dir) = create("order-replace");
    let files: Vec<PathBuf> = dir.files().to_vec();
    let before: Vec<_> = files.iter().map(|file| born(file)).collect();
    take_other(&mut dir, &mut TestRng::new(b"order-replace-take")).unwrap();
    let after: Vec<_> = dir.files().iter().map(|file| born(file)).collect();
    let mut before_sorted = before.clone();
    before_sorted.sort();
    let mut after_sorted = after;
    after_sorted.sort();
    assert_eq!(before_sorted, after_sorted, "заміна створила новий файл");
}
