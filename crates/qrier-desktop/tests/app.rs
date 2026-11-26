//! Логіка команд десктопа без вікна: стани, PIN, картки, мітки, статуси, режим присутності
//! (`docs/plan-ui.md`, «Тести»). Профілі малі (`Size::Test`), Argon2 — найменший дозволений, транспортів
//! немає: доставку через кур'єра перевіряють тести `qrier-core`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qrier_core::profile::Size;
use qrier_core::run::MAX_TEXT_BYTES;
use qrier_core::{ProfileSize, SlotKind, SlotParams, Zeroizing};
use qrier_desktop::app::{App, Config, Failure};
use qrier_desktop::dto;

const FILE_LEN: u64 = 4 * 1024 * 1024;

/// Тимчасовий каталог, що видаляється разом зі значенням.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qrier-desktop-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Harness {
    app: App,
    events: Arc<Mutex<Vec<dto::Event>>>,
    temp: TempDir,
}

fn config(dir: &Path) -> Config {
    Config {
        dir: dir.to_path_buf(),
        size_override: Some(Size::Test(FILE_LEN)),
        // Найменша пам'ять Argon2id, яку приймає qrier-crypto поза тестами (16 МіБ), одна ітерація.
        slot_params: SlotParams {
            mem_kib: 16 * 1024,
            iterations: 1,
            parallelism: 1,
        },
        transports: Arc::new(|_| Ok((Vec::new(), None))),
    }
}

fn harness(label: &str) -> Harness {
    let temp = TempDir::new(label);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let app = App::new(
        config(temp.path()),
        Arc::new(move |event| sink.lock().unwrap().push(event)),
    );
    Harness { app, events, temp }
}

fn pin(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Один рантайм на весь тестовий процес, як у застосунку: задачі вузла живуть між викликами.
fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME
        .get_or_init(|| tokio::runtime::Runtime::new().unwrap())
        .block_on(future)
}

/// Профіль із запасним файлом секретів: у контейнері немає ні DPAPI, ні служби Secret Service.
fn created(label: &str) -> Harness {
    let h = harness(label);
    run(h
        .app
        .create(pin("111111"), ProfileSize::M256, true, |_, _| {}))
    .unwrap();
    h
}

#[test]
fn lifecycle_goes_from_creation_to_lock_unlock_and_wipe() {
    let h = harness("lifecycle");
    let state = run(h.app.state());
    assert_eq!(state.phase, dto::Phase::NoProfile);
    assert_eq!(state.min_pin_len, 6);
    assert_eq!(state.max_text_bytes, MAX_TEXT_BYTES);
    // Без keystore ОС і без згоди на файл створення відмовляє, а не переходить на файл мовчки.
    if state.keystore == dto::Keystore::Unavailable {
        assert!(matches!(
            run(h
                .app
                .create(pin("111111"), ProfileSize::M256, false, |_, _| {})),
            Err(Failure::Keystore(_))
        ));
        assert!(state.keystore_note.is_some());
    }
    assert_eq!(
        run(h.app.create(pin("123"), ProfileSize::M256, true, |_, _| {})),
        Err(Failure::ShortPin)
    );

    let progress = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&progress);
    run(h.app.create(
        pin("111111"),
        ProfileSize::M256,
        true,
        move |done, total| {
            seen.lock().unwrap().push((done, total));
        },
    ))
    .unwrap();
    assert_eq!(
        progress.lock().unwrap().last(),
        Some(&(2 * FILE_LEN, 2 * FILE_LEN)),
        "поступ доходить до 2·S"
    );
    let state = run(h.app.state());
    assert_eq!(state.phase, dto::Phase::Unlocked);
    assert_eq!(state.keystore, dto::Keystore::InsecureFile);
    assert_eq!(
        run(h
            .app
            .create(pin("222222"), ProfileSize::M256, true, |_, _| {})),
        Err(Failure::State),
        "другого профілю немає"
    );

    run(h.app.lock()).unwrap();
    assert_eq!(run(h.app.state()).phase, dto::Phase::Locked);
    assert_eq!(run(h.app.contacts()), Err(Failure::State), "заблоковано");
    assert_eq!(run(h.app.unlock(pin("222222"))), Err(Failure::WrongPin));
    assert_eq!(run(h.app.unlock(pin("12"))), Err(Failure::ShortPin));
    run(h.app.unlock(pin("111111"))).unwrap();

    // Новий екземпляр (перезапуск) бачить профіль і починає з розблокування.
    run(h.app.lock()).unwrap();
    let again = App::new(config(h.temp.path()), Arc::new(|_| {}));
    assert_eq!(run(again.state()).phase, dto::Phase::Locked);
    run(again.unlock(pin("111111"))).unwrap();
    run(again.nuke()).unwrap();
    assert_eq!(run(again.state()).phase, dto::Phase::NoProfile);
    assert!(!h.temp.path().join("secrets.insecure").exists());
    // Після знищення — екран створення (відповідь власника 5): каталог знову придатний.
    run(again.create(pin("333333"), ProfileSize::M256, true, |_, _| {})).unwrap();
    run(again.lock()).unwrap();
    assert_eq!(run(again.unlock(pin("111111"))), Err(Failure::WrongPin));
    run(again.unlock(pin("333333"))).unwrap();
    run(again.lock()).unwrap();
}

/// Відповіді одного сценарію дій із PIN з відкритого профілю: тексти й коди фронтенду, тривалість відмов.
fn pin_scenario(app: &App, own: &str, other: &str) -> (Vec<Option<dto::Failure>>, Vec<Duration>) {
    let mut answers = Vec::new();
    let mut refusals = Vec::new();
    let steps: [(SlotKind, &str, &str); 9] = [
        (SlotKind::Profile, own, "12"),
        // PIN другого профілю, введений у цьому, — як неправильний: інакше заміна знищила б відкритий.
        (SlotKind::Profile, other, "555555"),
        (SlotKind::Profile, "424242", "555555"),
        (SlotKind::Profile, own, own),
        (SlotKind::Nuke, own, own),
        (SlotKind::Nuke, own, other),
        (SlotKind::Nuke, own, "000000"),
        (SlotKind::Profile, own, "000000"),
        // Чинний PIN другого профілю — дозволено (рішення власника 2026-11-19, питання 3).
        (SlotKind::Profile, own, other),
    ];
    for (kind, current, new) in steps {
        let started = Instant::now();
        let result = run(app.set_pin(kind, pin(current), pin(new)));
        let elapsed = started.elapsed();
        if matches!(result, Err(Failure::WrongPin)) {
            refusals.push(elapsed);
        }
        answers.push(result.err().map(|failure| failure.to_dto()));
    }
    (answers, refusals)
}

/// ADR-0098: профілі рівноправні. Той самий сценарій із профілю X і з профілю Y дає ті самі відповіді:
/// коди й тексти, фазу, а час відмов — того самого порядку. Після сценарію обидва PIN відкривають свої
/// профілі, а замінений профіль — новий.
#[test]
fn both_profiles_answer_every_pin_action_the_same() {
    let h = created("twins");
    run(h
        .app
        .set_pin(SlotKind::Profile, pin("111111"), pin("999999")))
    .unwrap();
    let mut sides = Vec::new();
    for (own, other) in [("111111", "999999"), ("999999", "111111")] {
        run(h.app.lock()).unwrap();
        run(h.app.unlock(pin(other))).unwrap();
        let before = run(h.app.my_fingerprint()).unwrap();
        run(h.app.lock()).unwrap();
        run(h.app.unlock(pin(own))).unwrap();
        let mine = run(h.app.my_fingerprint()).unwrap();
        let (answers, refusals) = pin_scenario(&h.app, own, other);
        assert_eq!(run(h.app.state()).phase, dto::Phase::Unlocked, "{own}");
        assert_eq!(
            run(h.app.my_fingerprint()).unwrap(),
            mine,
            "{own}: свій профіль той самий"
        );
        run(h.app.lock()).unwrap();
        run(h.app.unlock(pin(other))).unwrap();
        assert_ne!(
            run(h.app.my_fingerprint()).unwrap(),
            before,
            "{own}: другий профіль замінено новим"
        );
        sides.push((answers, refusals));
    }
    let [(x, x_time), (y, y_time)] = <[_; 2]>::try_from(sides).unwrap();
    assert_eq!(x, y, "відповіді з X і з Y");
    let wrong = dto::Failure {
        code: "wrongPin",
        message: "PIN не підходить".into(),
    };
    assert_eq!(x[0].as_ref().unwrap().code, "shortPin");
    for (index, answer) in x.iter().enumerate().take(6).skip(1) {
        assert_eq!(answer.as_ref(), Some(&wrong), "крок {index}");
    }
    assert_eq!(x[6], None, "PIN стирання");
    assert_eq!(x[7].as_ref(), Some(&wrong), "новий PIN = PIN стирання");
    assert_eq!(x[8], None, "чинний PIN другого профілю");
    // Час відмов: менший із замірів кожного боку — того самого порядку (налагоджувальна збірка, шум
    // великий; точні заміри — release, розділ 11 плану).
    let min = |samples: &[Duration]| samples.iter().min().copied().unwrap();
    let ratio = min(&y_time).as_secs_f64() / min(&x_time).as_secs_f64();
    assert!(
        (1.0 / 3.0..=3.0).contains(&ratio),
        "X {x_time:?}, Y {y_time:?}"
    );
    // Відмова розблокування — той самий текст.
    run(h.app.lock()).unwrap();
    assert_eq!(
        run(h.app.unlock(pin("777777"))).unwrap_err().to_dto(),
        wrong
    );
}

/// Профіль версії 1 (фікстура `qrier-core/tests/fixtures/legacy-slots`: основний PIN, PIN примусу, PIN
/// стирання): жоден PIN його не відкриває, відповідь — як на неправильний, старий PIN стирання не стирає.
/// Кроки з `docs/upgrade-notes.md` (видалити каталог даних) повертають екран створення, і новий профіль
/// створюється. Тест виконується й на Windows (`just test-windows`).
#[test]
fn a_version_1_data_dir_is_removed_by_hand_and_created_anew() {
    let temp = TempDir::new("version 1");
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../qrier-core/tests/fixtures/legacy-slots");
    let profile = temp.path().join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    for entry in std::fs::read_dir(fixture.join("profile")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), profile.join(entry.file_name())).unwrap();
    }
    std::fs::copy(
        fixture.join("secrets"),
        temp.path().join("secrets.insecure"),
    )
    .unwrap();
    let app = App::new(config(temp.path()), Arc::new(|_| {}));
    assert_eq!(run(app.state()).phase, dto::Phase::Locked);
    for old in ["111111", "999999", "888888", "000000", "123456"] {
        assert_eq!(run(app.unlock(pin(old))), Err(Failure::WrongPin), "{old}");
    }
    assert!(
        temp.path().join("secrets.insecure").exists(),
        "старий PIN стирання нічого не стер"
    );
    drop(app);

    // upgrade-notes.md: застосунок закрито, каталог даних видалено цілком.
    std::fs::remove_dir_all(temp.path()).unwrap();
    let app = App::new(config(temp.path()), Arc::new(|_| {}));
    assert_eq!(run(app.state()).phase, dto::Phase::NoProfile);
    run(app.create(pin("222222"), ProfileSize::M256, true, |_, _| {})).unwrap();
    run(app.lock()).unwrap();
    run(app.unlock(pin("222222"))).unwrap();
    run(app.lock()).unwrap();
}

#[test]
fn cards_are_exported_previewed_and_added_by_token() {
    let (alice, bob) = (created("card alice"), created("card bob"));
    assert_eq!(run(bob.app.export_card(10)), Err(Failure::Days));
    let bytes = run(bob.app.export_card(30)).unwrap();
    let preview = run(alice.app.inspect_card(&bytes)).unwrap();
    assert_eq!(preview.fingerprint, run(bob.app.my_fingerprint()).unwrap());
    assert_eq!(preview.fingerprint.len(), 12);
    assert!(!preview.expired && !preview.known);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(preview.expires_at > now + 29 * 86_400 && preview.expires_at <= now + 30 * 86_400 + 60);
    assert!(matches!(
        run(alice.app.inspect_card(&bytes[..bytes.len() - 1])),
        Err(Failure::BadCard(_))
    ));
    assert_eq!(
        run(alice
            .app
            .add_contact(preview.token, true, "a\nb".to_owned())),
        Err(Failure::Label),
        "мітка перевіряється до додавання"
    );

    let id = run(alice
        .app
        .add_contact(preview.token, true, " Боб ".to_owned()))
    .unwrap();
    assert_eq!(id, preview.node_id);
    assert_eq!(
        run(alice.app.add_contact(preview.token, true, String::new())),
        Err(Failure::NoCard),
        "токен одноразовий"
    );
    let contacts = run(alice.app.contacts()).unwrap();
    assert_eq!(contacts.len(), 1);
    let bob_contact = &contacts[0];
    assert_eq!(bob_contact.label.as_deref(), Some("Боб"));
    assert!(bob_contact.verified && bob_contact.mutual && !bob_contact.heard);
    assert_eq!(bob_contact.fingerprint, preview.fingerprint);
    assert!(run(alice.app.inspect_card(&bytes)).unwrap().known);

    // Мітку можна змінити й зняти.
    run(alice.app.set_label(&id, "Боб з роботи".to_owned())).unwrap();
    assert_eq!(
        run(alice.app.contacts()).unwrap()[0].label.as_deref(),
        Some("Боб з роботи")
    );
    run(alice.app.set_label(&id, String::new())).unwrap();
    assert_eq!(run(alice.app.contacts()).unwrap()[0].label, None);
    assert!(run(alice.app.set_label("00", String::new())).is_err());

    // Додавання з картки — лише звіреним (ADR-0102); повторна позначка нічого не ламає.
    let preview = run(bob
        .app
        .inspect_card(&run(alice.app.export_card(7)).unwrap()))
    .unwrap();
    run(bob.app.add_contact(preview.token, false, String::new())).unwrap();
    assert!(run(bob.app.contacts()).unwrap()[0].verified);
    run(bob.app.verify(&preview.node_id)).unwrap();
    assert!(run(bob.app.contacts()).unwrap()[0].verified);
    for h in [alice, bob] {
        run(h.app.lock()).unwrap();
    }
}

#[test]
fn sending_checks_the_length_and_shows_the_message_queued() {
    let (alice, bob) = (created("send alice"), created("send bob"));
    let preview = run(alice
        .app
        .inspect_card(&run(bob.app.export_card(30)).unwrap()))
    .unwrap();
    let to = run(alice.app.add_contact(preview.token, false, String::new())).unwrap();
    assert_eq!(
        run(alice.app.send(&to, "   ".to_owned())),
        Err(Failure::TextLength)
    );
    assert_eq!(
        run(alice.app.send(&to, "x".repeat(MAX_TEXT_BYTES + 1))),
        Err(Failure::TextLength)
    );
    let longest = run(alice.app.send(&to, "ї".repeat(MAX_TEXT_BYTES / 2))).unwrap();
    let sent = run(alice.app.send(&to, "привіт \u{202e}".to_owned())).unwrap();
    assert!(sent.lamport > longest.lamport);
    let history = run(alice.app.conversation(&to)).unwrap();
    assert_eq!(history.len(), 2);
    assert!(matches!(
        &history[1],
        dto::HistoryEntry::Sent { text, status: dto::SentStatus::Queued, bundle_id, .. }
            if text == "привіт \u{202e}" && *bundle_id == sent.bundle_id
    ));
    for h in [alice, bob] {
        run(h.app.lock()).unwrap();
    }
}

#[test]
fn passive_mode_and_labels_survive_locking() {
    let (alice, bob) = (created("keep alice"), created("keep bob"));
    let status = run(alice.app.status()).unwrap();
    assert!(!status.passive);
    assert_eq!(status.profile_bytes, FILE_LEN);
    assert_eq!(status.keystore, dto::Keystore::InsecureFile);
    assert!(status.used_bytes > 0 && status.percent < 100);
    let preview = run(alice
        .app
        .inspect_card(&run(bob.app.export_card(30)).unwrap()))
    .unwrap();
    let bob_id = run(alice
        .app
        .add_contact(preview.token, false, "Боб".to_owned()))
    .unwrap();
    // Крок 7 протоколу приймання: мітку змінено, а не лише задано під час додавання.
    run(alice.app.set_label(&bob_id, "Боб з роботи".to_owned())).unwrap();
    run(alice.app.set_presence(true)).unwrap();
    assert!(run(alice.app.status()).unwrap().passive);
    run(alice.app.lock()).unwrap();
    assert_eq!(run(alice.app.status()), Err(Failure::State));
    run(alice.app.unlock(pin("111111"))).unwrap();
    assert!(run(alice.app.status()).unwrap().passive, "режим у профілі");
    assert_eq!(
        run(alice.app.contacts()).unwrap()[0].label.as_deref(),
        Some("Боб з роботи"),
        "нова мітка в профілі"
    );
    assert_eq!(alice.app.nearby(), dto::Nearby::default());
    assert!(
        alice.events.lock().unwrap().is_empty(),
        "без транспортів подій немає"
    );
    for h in [alice, bob] {
        run(h.app.lock()).unwrap();
    }
}

/// Секрети, що лишилися від невдалого створення, не блокують нового профілю, а знищення без профілю
/// лишає екран створення.
#[test]
fn leftover_secrets_do_not_block_creation() {
    let h = harness("leftover");
    std::fs::write(h.temp.path().join("secrets.insecure"), [7u8; 64]).unwrap();
    assert_eq!(run(h.app.nuke()), Err(Failure::State));
    assert_eq!(run(h.app.state()).phase, dto::Phase::NoProfile);
    run(h
        .app
        .create(pin("111111"), ProfileSize::M256, true, |_, _| {}))
    .unwrap();
    run(h.app.lock()).unwrap();
    run(h.app.unlock(pin("111111"))).unwrap();
    run(h.app.lock()).unwrap();
}

/// Ознака транспорту «чули mDNS» доходить до інтерфейсу лише для відкритого профілю (ADR-0084).
#[test]
fn discovery_reports_the_transport_flag() {
    use std::sync::atomic::AtomicBool;
    let temp = TempDir::new("discovery");
    let heard = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&heard);
    let mut config = config(temp.path());
    config.transports = Arc::new(move |_| Ok((Vec::new(), Some(Arc::clone(&flag)))));
    let app = App::new(config, Arc::new(|_| {}));
    assert_eq!(app.discovery(), None, "профілю ще немає");
    run(app.create(pin("111111"), ProfileSize::M256, true, |_, _| {})).unwrap();
    assert_eq!(app.discovery(), Some(false));
    heard.store(true, Ordering::Relaxed);
    assert_eq!(app.discovery(), Some(true));
    run(app.lock()).unwrap();
}

/// Секунди Unix часу зміни й доступу файлу.
fn file_times(path: &Path) -> (u64, u64) {
    let metadata = std::fs::metadata(path).unwrap();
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

/// Імена в каталозі за абеткою.
fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

/// Що лишається в каталозі даних після блокування (крок 7 протоколу приймання, п. 3–4). Закриття вікна
/// спершу блокує профіль (`Effect::Exit` у `ui/run.rs`), тож стан файлів після [`App::lock`] — той самий,
/// що після закриття:
/// - у каталозі даних лише `profile` і файл секретів: `secrets.insecure` для запасного файла, `secrets` для
///   DPAPI, нічого для Secret Service;
/// - у `profile` два файли бази й `slots.bin`, журналу `-wal` немає;
/// - час зміни й доступу всіх трьох однаковий і дорівнює моменту створення профілю (ADR-0077).
///
/// Далі час файлів зсувається на місяць уперед, ніби профілем користувалися пізніше й час змінила ОС.
/// Розблокування із записом і повторне блокування повертають усім трьом момент створення: він записаний у
/// профілі, а не береться з поточного часу. Запасний файл перевіряється всюди; keystore ОС — лише DPAPI
/// на Windows-хості в `just test-windows`.
#[test]
fn after_locking_only_the_profile_and_secrets_stay_with_the_creation_time() {
    for insecure in [true, false] {
        let h = harness(if insecure { "frozen file" } else { "frozen os" });
        let available = run(h.app.state()).keystore;
        // Keystore ОС — лише DPAPI на Windows-хості: тест не чіпає служби Secret Service сеансу розробника.
        if !insecure && (!cfg!(windows) || available == dto::Keystore::Unavailable) {
            continue;
        }
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let before = now();
        run(h
            .app
            .create(pin("111111"), ProfileSize::M256, insecure, |_, _| {}))
        .unwrap();
        let after = now();
        let keystore = run(h.app.status()).unwrap().keystore;
        if insecure {
            assert_eq!(keystore, dto::Keystore::InsecureFile);
        } else {
            assert_eq!(keystore, available, "механізм секретів ОС");
        }
        run(h.app.lock()).unwrap();

        let mut expected = vec!["profile".to_owned()];
        match keystore {
            dto::Keystore::InsecureFile => expected.push("secrets.insecure".to_owned()),
            dto::Keystore::Dpapi => expected.push("secrets".to_owned()),
            dto::Keystore::SecretService => {}
            dto::Keystore::Unavailable => unreachable!("профіль створено"),
        }
        assert_eq!(names(h.temp.path()), expected, "{keystore:?}");
        let profile = h.temp.path().join("profile");
        let files = names(&profile);
        assert_eq!(files.len(), 3, "{files:?}");
        assert_eq!(
            files.iter().filter(|name| name.ends_with(".qdb")).count(),
            2,
            "{files:?}"
        );
        assert!(files.contains(&"slots.bin".to_owned()), "{files:?}");
        assert!(!files.iter().any(|name| name.contains("-wal")), "{files:?}");
        let created = file_times(&profile.join("slots.bin")).0;
        assert!(
            (before..=after).contains(&created),
            "момент створення {created} поза [{before}, {after}]"
        );
        for name in &files {
            assert_eq!(
                file_times(&profile.join(name)),
                (created, created),
                "{name}"
            );
        }

        // Час, змінений ззовні: розблокування, запис і блокування не видають моменту використання.
        let later = std::time::UNIX_EPOCH + Duration::from_secs(created + 30 * 86_400);
        for name in &files {
            std::fs::File::options()
                .write(true)
                .open(profile.join(name))
                .unwrap()
                .set_times(
                    std::fs::FileTimes::new()
                        .set_modified(later)
                        .set_accessed(later),
                )
                .unwrap();
        }
        run(h.app.unlock(pin("111111"))).unwrap();
        run(h.app.set_presence(true)).unwrap();
        run(h.app.lock()).unwrap();
        assert_eq!(names(h.temp.path()), expected);
        assert_eq!(names(&profile), files, "журналу немає й після запису");
        for name in &files {
            assert_eq!(
                file_times(&profile.join(name)),
                (created, created),
                "{name}"
            );
        }
        run(h.app.unlock(pin("111111"))).unwrap();
        run(h.app.nuke()).unwrap();
    }
}

/// Відбиток незнайомого вузла — помилка ядра, а не порожній список: порожній список вікно читає як
/// «людина тим часом відкрила інший запит» (`App::request_fingerprint`). Справжній запит через міст
/// перевіряють `qrier-core` (`requests.rs`) і `qrier-ffi` (`node.rs`): тут транспортів немає.
#[test]
fn a_stranger_has_no_request_fingerprint() {
    let h = created("stranger fingerprint");
    let stranger = "5a".repeat(32);
    assert!(
        run(h.app.request_fingerprint(&stranger)).is_err(),
        "відбиток для вузла, що не надсилав запиту"
    );
    assert!(run(h.app.request_fingerprint("5a")).is_err());
}
