//! Профіль через ядро: створення, відкриття за PIN, другий профіль і PIN стирання (ADR-0098), стирання;
//! файл картки.

mod common;

use common::{NOW, TempDir, TestRng};
use qrier_core::NodeParams;
use qrier_core::card;
use qrier_core::fingerprint;
use qrier_core::profile::{self, CoreError, Opened, Size};
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{NodeId, SlotKind, SlotParams};
use qrier_keystore::{FileStore, SecretStore, insecure_file};

const FILE_LEN: u64 = 4 * 1024 * 1024;
const FAST: SlotParams = SlotParams {
    mem_kib: MIN_MEM_KIB,
    iterations: 1,
    parallelism: 1,
};

struct Setup {
    temp: TempDir,
    rng: TestRng,
}

impl Setup {
    fn new(name: &str) -> Self {
        Self {
            temp: TempDir::new(name),
            rng: TestRng::new(name.as_bytes()),
        }
    }

    fn profile(&self) -> std::path::PathBuf {
        self.temp.path().join("profile")
    }

    fn secrets(&self) -> FileStore {
        insecure_file(&self.temp.path().join("secrets"))
    }

    fn create(&mut self, pin: &str) -> NodeId {
        let (path, secrets) = (self.profile(), self.secrets());
        profile::create(
            &path,
            &secrets,
            Size::Test(FILE_LEN),
            FAST,
            pin.as_bytes(),
            NOW,
            &mut self.rng,
        )
        .unwrap()
    }

    fn open(&mut self, pin: &str) -> Result<Opened, CoreError> {
        let (path, secrets) = (self.profile(), self.secrets());
        profile::open(
            &path,
            &secrets,
            pin.as_bytes(),
            FAST,
            NodeParams::new(),
            NOW,
            &mut self.rng,
        )
    }

    fn node_id(&mut self, pin: &str) -> NodeId {
        let opened = self.open(pin).unwrap();
        let id = opened.node.node_id();
        opened.node.into_store().close(NOW).unwrap();
        id
    }

    /// Дія з PIN без відкритого профілю (як `qrier-cli`): з профілю, який відкриває `current`.
    fn set_pin(&mut self, current: &str, kind: SlotKind, pin: &str) -> Result<(), CoreError> {
        let (path, secrets) = (self.profile(), self.secrets());
        let action = match kind {
            SlotKind::Profile => profile::replace_other,
            SlotKind::Nuke => profile::set_nuke,
        };
        action(
            &path,
            &secrets,
            None,
            current.as_bytes(),
            pin.as_bytes(),
            &mut self.rng,
        )
    }

    /// Позиція запису профілю, який відкриває `pin`.
    fn slot(&mut self, pin: &str) -> u8 {
        let opened = self.open(pin).unwrap();
        let slot = opened.slot;
        opened.node.into_store().close(NOW).unwrap();
        slot
    }
}

#[test]
fn created_profile_opens_with_its_pin_only() {
    let mut s = Setup::new("core profile");
    let id = s.create("111111");
    assert_eq!(s.node_id("111111"), id);
    assert!(matches!(s.open("222222"), Err(CoreError::WrongPin)));
    assert!(matches!(s.open("123"), Err(CoreError::ShortPin)));
    assert!(s.secrets().kind().is_insecure());
}

#[test]
fn a_second_profile_has_its_own_identity_and_the_same_rights() {
    let mut s = Setup::new("core second profile");
    let first = s.create("111111");
    s.set_pin("111111", SlotKind::Profile, "999999").unwrap();
    let second = s.node_id("999999");
    assert_ne!(second, first, "другий профіль має власну ідентичність");
    assert_eq!(s.node_id("999999"), second, "і зберігає її між відкриттями");
    assert_eq!(s.node_id("111111"), first, "перший профіль недоторканий");
    // Рівноправність (ADR-0098): PIN стирання й заміна — і з другого профілю.
    s.set_pin("999999", SlotKind::Nuke, "555555").unwrap();
    s.set_pin("999999", SlotKind::Profile, "222222").unwrap();
    let replaced = s.node_id("222222");
    assert_ne!(replaced, first, "перший профіль замінено новим");
    assert!(matches!(s.open("111111"), Err(CoreError::WrongPin)));
    assert_eq!(s.node_id("999999"), second);
}

/// Свій відбиток рахується разом з ідентичністю й лежить у сховищі з першого відкриття — і в першого
/// профілю, і в другого після заміни: екран «Мій відбиток» не чекає Argon2id (ADR-0075).
#[test]
fn own_fingerprint_is_stored_with_the_identity() {
    let mut s = Setup::new("core own fingerprint");
    s.create("111111");
    s.set_pin("111111", SlotKind::Profile, "999999").unwrap();
    for pin in ["111111", "999999"] {
        let opened = s.open(pin).unwrap();
        let id = opened.node.node_id();
        assert_eq!(
            opened.node.store().fingerprint(&id).unwrap(),
            Some(fingerprint::compute(&id).unwrap().to_bits()),
            "{pin}"
        );
        opened.node.into_store().close(NOW).unwrap();
    }
}

#[test]
fn nuke_pin_wipes_and_opens_a_fresh_profile_that_looks_normal() {
    let mut s = Setup::new("core nuke");
    let real = s.create("111111");
    s.set_pin("111111", SlotKind::Nuke, "000000").unwrap();
    let fresh = s.node_id("000000");
    assert_ne!(fresh, real);
    assert!(
        matches!(s.open("111111"), Err(CoreError::WrongPin)),
        "старий PIN більше нічого не відкриває"
    );
    assert_eq!(
        s.node_id("000000"),
        fresh,
        "новий профіль відкривається тим самим PIN як звичайний"
    );
}

#[test]
fn wipe_destroys_the_secrets_first_and_nothing_opens_after() {
    let mut s = Setup::new("core wipe");
    s.create("111111");
    let (path, secrets) = (s.profile(), s.secrets());
    profile::wipe(&path, &secrets, &mut s.rng).unwrap();
    assert!(!s.temp.path().join("secrets").exists());
    assert!(matches!(s.open("111111"), Err(CoreError::WrongPin)));
}

#[test]
fn card_file_round_trips_a_real_card() {
    let mut s = Setup::new("core card");
    s.create("111111");
    let mut opened = s.open("111111").unwrap();
    let card = opened.node.card(NOW, NOW + 86_400, &mut s.rng).unwrap();
    let file = card::encode(&card);
    assert_eq!(&file[..6], card::MAGIC);
    let back = card::decode(&file).unwrap();
    assert_eq!(back.to_bytes(), card.to_bytes());
    let mut damaged = file.clone();
    damaged.truncate(file.len() - 1);
    assert!(card::decode(&damaged).is_err());
    opened.node.into_store().close(NOW).unwrap();
}

fn running(opened: Opened, rng: TestRng) -> qrier_core::api::Core {
    let config = qrier_core::run::RunConfig {
        presence: qrier_core::Presence::Passive,
        remeet: std::time::Duration::from_secs(900),
        min_remeet_high: std::time::Duration::from_secs(30),
        min_remeet_low: std::time::Duration::from_secs(30),
        run_for: None,
        started_unix: NOW,
    };
    qrier_core::api::Core::spawn(opened.node, Vec::new(), config, rng).0
}

/// Поступ створення доходить до 2·`S` (вимога Я2).
#[test]
fn creation_reports_progress_up_to_both_files() {
    let mut s = Setup::new("core progress");
    let (path, secrets) = (s.profile(), s.secrets());
    let mut last = (0, 0);
    let mut calls = 0;
    profile::create_with_progress(
        &path,
        &secrets,
        Size::Test(FILE_LEN),
        FAST,
        b"111111",
        NOW,
        &mut s.rng,
        &mut |done, total| {
            assert!(done > last.0, "лише росте");
            last = (done, total);
            calls += 1;
        },
    )
    .unwrap();
    assert!(calls > 2);
    assert_eq!(last, (2 * FILE_LEN, 2 * FILE_LEN));
    assert!(s.open("111111").is_ok());
}

/// Блокування закриває сховище: профіль знову відкривається лише за PIN, і з тим самим вузлом (Я3).
#[tokio::test(flavor = "current_thread")]
async fn closing_the_core_locks_the_profile_and_it_reopens_by_pin() {
    let mut s = Setup::new("core lock");
    assert!(!profile::exists(&s.profile()));
    let id = s.create("111111");
    assert!(profile::exists(&s.profile()));
    let opened = s.open("111111").unwrap();
    let core = running(opened, TestRng::new(b"lock run"));
    // Запис під час роботи: без штатного закриття файл бази дістав би поточний час.
    core.set_presence(qrier_core::Presence::Announce)
        .await
        .unwrap();
    core.close(NOW + 5).await.unwrap();
    // Закрите сховище: журналу немає, а всі файли мають той самий заморожений час (ADR-0077).
    let mut times = Vec::new();
    for entry in std::fs::read_dir(s.profile()).unwrap() {
        let path = entry.unwrap().path();
        assert!(!path.to_string_lossy().ends_with("-wal"), "журнал лишився");
        times.push(std::fs::metadata(&path).unwrap().modified().unwrap());
    }
    assert_eq!(times.len(), 3);
    assert!(times.windows(2).all(|pair| pair[0] == pair[1]), "{times:?}");
    assert!(matches!(s.open("222222"), Err(CoreError::WrongPin)));
    assert_eq!(s.node_id("111111"), id);
}

/// Другий профіль замінюється, поки вузол працює над першим (Я5): сховище тримає лише свій файл, а
/// `replace_other` пише файл слотів і другий файл.
#[tokio::test(flavor = "current_thread")]
async fn a_pin_is_added_while_the_node_runs() {
    let mut s = Setup::new("core add while running");
    let real = s.create("111111");
    let opened = s.open("111111").unwrap();
    let core = running(opened, TestRng::new(b"add run"));
    s.set_pin("111111", SlotKind::Profile, "999999").unwrap();
    core.close(NOW + 5).await.unwrap();
    assert_ne!(s.node_id("999999"), real, "другий профіль відкривається");
    assert_eq!(s.node_id("111111"), real);
}

/// Знищення з налаштувань (Я4): після нього немає ні секретів, ні профілю; будь-який PIN — `WrongPin`.
#[tokio::test(flavor = "current_thread")]
async fn wiping_through_the_core_leaves_nothing_to_open() {
    let mut s = Setup::new("core wipe running");
    s.create("111111");
    let opened = s.open("111111").unwrap();
    let core = running(opened, TestRng::new(b"wipe run"));
    let (path, secrets) = (s.profile(), s.secrets());
    core.wipe(&path, &secrets, NOW + 5, &mut s.rng)
        .await
        .unwrap();
    assert!(matches!(
        secrets.load(),
        Err(qrier_keystore::KeystoreError::Missing)
    ));
    assert!(matches!(s.open("111111"), Err(CoreError::WrongPin)));
    // Каталог знову придатний для нового профілю: екран створення (відповідь власника 5).
    s.create("222222");
    assert!(s.open("222222").is_ok());
}

/// ADR-0098: PIN другого профілю як «поточний» у відкритому профілі відповідає так само, як неправильний
/// PIN, — та сама помилка, затримка одного порядку (обидва шляхи — одне Argon2id над слотами), і нічого не
/// змінюється. Інакше заміна з X знищила б сам X. Однаково з X і з Y.
#[test]
fn the_other_profiles_pin_in_an_open_profile_looks_like_a_wrong_pin() {
    let mut s = Setup::new("core other pin");
    s.create("111111");
    s.set_pin("111111", SlotKind::Profile, "999999").unwrap();
    let before = snapshot(&s);
    for (own, other) in [("111111", "999999"), ("999999", "111111")] {
        let open_slot = Some(s.slot(own));
        let mut from_other = Vec::new();
        let mut wrong = Vec::new();
        for kind in [SlotKind::Profile, SlotKind::Nuke, SlotKind::Profile] {
            let action = match kind {
                SlotKind::Profile => profile::replace_other,
                SlotKind::Nuke => profile::set_nuke,
            };
            let (path, secrets) = (s.profile(), s.secrets());
            let started = std::time::Instant::now();
            let by_other = action(
                &path,
                &secrets,
                open_slot,
                other.as_bytes(),
                b"555555",
                &mut s.rng,
            );
            from_other.push(started.elapsed());
            let started = std::time::Instant::now();
            let by_wrong = action(&path, &secrets, open_slot, b"888888", b"555555", &mut s.rng);
            wrong.push(started.elapsed());
            assert!(matches!(by_other, Err(CoreError::WrongPin)), "{own}");
            assert!(matches!(by_wrong, Err(CoreError::WrongPin)), "{own}");
            assert_eq!(
                by_other.unwrap_err().to_string(),
                by_wrong.unwrap_err().to_string()
            );
        }
        let (other, wrong) = (
            from_other.iter().min().unwrap(),
            wrong.iter().min().unwrap(),
        );
        let ratio = other.as_secs_f64() / wrong.as_secs_f64();
        assert!(
            (1.0 / 3.0..=3.0).contains(&ratio),
            "{own}: PIN іншого профілю {other:?}, неправильний PIN {wrong:?}"
        );
        assert_eq!(snapshot(&s), before, "{own}: профіль змінено");
    }
}

/// Байти файлу слотів і перелік файлів профілю: що дія з PIN нічого не змінила.
fn snapshot(s: &Setup) -> (Vec<u8>, Vec<String>) {
    let slots = std::fs::read(s.profile().join("slots.bin")).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(s.profile())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    (slots, names)
}

/// Знахідка №12 (2026-11-18), ADR-0098: новий PIN, що вже відкриває цей профіль чи запис іншого виду,
/// відмовляється, і профіль не змінюється ні на байт; однаково з X і з Y. PIN відкритого профілю дії не
/// змінюють: функції зміни PIN ядро не має.
#[test]
fn a_new_pin_that_already_opens_a_slot_is_refused_and_changes_nothing() {
    let mut s = Setup::new("core pin in use");
    let x = s.create("111111");
    s.set_pin("111111", SlotKind::Profile, "999999").unwrap();
    s.set_pin("111111", SlotKind::Nuke, "000000").unwrap();
    let y = s.node_id("999999");
    let before = snapshot(&s);
    // PIN того самого виду — це заміна (ADR-0096), тож тут лише свій PIN і PIN іншого виду.
    for (own, other) in [("111111", "999999"), ("999999", "111111")] {
        for (kind, taken) in [
            (SlotKind::Profile, own),
            (SlotKind::Nuke, own),
            (SlotKind::Profile, "000000"),
            (SlotKind::Nuke, other),
        ] {
            let result = s.set_pin(own, kind, taken);
            assert!(result.is_err(), "{own}: {kind:?} з {taken}: {result:?}");
            assert_eq!(
                snapshot(&s),
                before,
                "{own}: {kind:?} з {taken}: профіль змінено"
            );
        }
    }
    assert_eq!(s.node_id("111111"), x, "PIN X відкриває той самий профіль");
    assert_eq!(s.node_id("999999"), y, "PIN Y відкриває той самий профіль");
}

/// Знахідка №12, побічна (2026-11-18): заміна другого профілю робить його старий PIN таким самим, як
/// неправильний (ADR-0072; рішення власника 2026-11-18, п. 2), а не помилкою сховища.
#[test]
fn a_replaced_second_profile_pin_answers_like_a_wrong_pin() {
    let mut s = Setup::new("core second replaced");
    let real = s.create("111111");
    s.set_pin("111111", SlotKind::Profile, "999999").unwrap();
    let first = s.node_id("999999");
    s.set_pin("111111", SlotKind::Profile, "888888").unwrap();
    assert_ne!(
        s.node_id("888888"),
        first,
        "новий PIN другого профілю відкриває новий профіль"
    );
    assert_eq!(s.node_id("111111"), real);
    let old = s.open("999999");
    assert!(
        matches!(old, Err(CoreError::WrongPin)),
        "старий PIN другого профілю: {:?}",
        old.map(|opened| opened.node.node_id())
    );
}

/// Вимір для п. 2 (рішення власника 2026-11-18): час відповіді на неправильний PIN і на PIN мертвого
/// слоту за типових параметрів Argon2id. Запуск: `cargo test -p qrier-core --test profile -- --ignored
/// --nocapture dead_slot_timing`.
#[test]
#[ignore = "вимір часу, не перевірка"]
fn dead_slot_timing() {
    let mut s = Setup::new("core dead slot timing");
    let (path, secrets) = (s.profile(), s.secrets());
    profile::create(
        &path,
        &secrets,
        Size::Test(FILE_LEN),
        SlotParams::default(),
        b"111111",
        NOW,
        &mut s.rng,
    )
    .unwrap();
    let add = |s: &mut Setup, pin: &str| {
        let (path, secrets) = (s.profile(), s.secrets());
        profile::replace_other(&path, &secrets, None, b"111111", pin.as_bytes(), &mut s.rng)
            .unwrap();
    };
    add(&mut s, "999999");
    add(&mut s, "888888");
    let mut measure = |pin: &str| {
        let mut times = Vec::new();
        for _ in 0..15 {
            let (path, secrets) = (s.profile(), s.secrets());
            let start = std::time::Instant::now();
            let result = profile::open(
                &path,
                &secrets,
                pin.as_bytes(),
                SlotParams::default(),
                NodeParams::new(),
                NOW,
                &mut s.rng,
            );
            times.push(start.elapsed().as_secs_f64() * 1000.0);
            assert!(matches!(result, Err(CoreError::WrongPin)));
        }
        times.sort_by(f64::total_cmp);
        times
    };
    for _ in 0..2 {
        let wrong = measure("123456");
        let dead = measure("999999");
        eprintln!(
            "TIMING wrong  ms: min {:.1} median {:.1} max {:.1}",
            wrong[0], wrong[7], wrong[14]
        );
        eprintln!(
            "TIMING dead   ms: min {:.1} median {:.1} max {:.1}",
            dead[0], dead[7], dead[14]
        );
    }
}
