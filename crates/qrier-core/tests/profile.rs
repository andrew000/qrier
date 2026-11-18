//! Профіль через ядро: створення, відкриття за PIN, слоти duress і nuke, стирання; файл картки.

mod common;

use common::{NOW, POW, TempDir, TestRng};
use qrier_core::NodeParams;
use qrier_core::card;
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
            NodeParams::new(POW),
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

    fn add_pin(&mut self, normal: &str, kind: SlotKind, pin: &str) -> Result<(), CoreError> {
        let (path, secrets) = (self.profile(), self.secrets());
        profile::add_pin(
            &path,
            &secrets,
            normal.as_bytes(),
            kind,
            pin.as_bytes(),
            &mut self.rng,
        )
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
fn duress_pin_opens_an_empty_decoy_and_leaves_the_real_profile() {
    let mut s = Setup::new("core duress");
    let real = s.create("111111");
    s.add_pin("111111", SlotKind::Duress, "999999").unwrap();
    let decoy = s.node_id("999999");
    assert_ne!(decoy, real, "decoy має власну ідентичність");
    assert_eq!(s.node_id("999999"), decoy, "і зберігає її між відкриттями");
    assert_eq!(s.node_id("111111"), real, "справжній профіль недоторканий");
    assert!(
        matches!(
            s.add_pin("999999", SlotKind::Nuke, "555555"),
            Err(CoreError::WrongPin)
        ),
        "PIN додає лише Normal"
    );
}

#[test]
fn nuke_pin_wipes_and_opens_a_fresh_profile_that_looks_normal() {
    let mut s = Setup::new("core nuke");
    let real = s.create("111111");
    s.add_pin("111111", SlotKind::Nuke, "000000").unwrap();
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
    let opened = s.open("111111").unwrap();
    let card = opened.node.card(NOW + 86_400, &mut s.rng).unwrap();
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

/// PIN примусу додається, поки вузол працює над тим самим профілем (Я5): сховище тримає лише свій файл,
/// а `add_pin` пише файл слотів і другий файл.
#[tokio::test(flavor = "current_thread")]
async fn a_pin_is_added_while_the_node_runs() {
    let mut s = Setup::new("core add while running");
    let real = s.create("111111");
    let opened = s.open("111111").unwrap();
    let core = running(opened, TestRng::new(b"add run"));
    s.add_pin("111111", SlotKind::Duress, "999999").unwrap();
    core.close(NOW + 5).await.unwrap();
    assert_ne!(s.node_id("999999"), real, "decoy відкривається");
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

/// Відповідь власника 6: у decoy «додати PIN» відповідає так само, як неправильний PIN справжнього
/// профілю, — та сама помилка й затримка одного порядку (обидва шляхи проходять Argon2 над слотами).
#[test]
fn adding_a_pin_from_the_decoy_looks_like_a_wrong_pin() {
    let mut s = Setup::new("core decoy add");
    s.create("111111");
    s.add_pin("111111", SlotKind::Duress, "999999").unwrap();
    let mut decoy = Vec::new();
    let mut wrong = Vec::new();
    for _ in 0..3 {
        let started = std::time::Instant::now();
        let from_decoy = s.add_pin("999999", SlotKind::Duress, "555555");
        decoy.push(started.elapsed());
        let started = std::time::Instant::now();
        let from_wrong = s.add_pin("888888", SlotKind::Duress, "555555");
        wrong.push(started.elapsed());
        assert!(matches!(from_decoy, Err(CoreError::WrongPin)));
        assert!(matches!(from_wrong, Err(CoreError::WrongPin)));
        assert_eq!(
            from_decoy.unwrap_err().to_string(),
            from_wrong.unwrap_err().to_string()
        );
    }
    let (decoy, wrong) = (decoy.iter().min().unwrap(), wrong.iter().min().unwrap());
    let ratio = decoy.as_secs_f64() / wrong.as_secs_f64();
    assert!(
        (1.0 / 3.0..=3.0).contains(&ratio),
        "decoy {decoy:?}, неправильний PIN {wrong:?}"
    );
}

/// Байти файлу слотів і перелік файлів профілю: що `add_pin` нічого не змінив.
fn snapshot(s: &Setup) -> (Vec<u8>, Vec<String>) {
    let slots = std::fs::read(s.profile().join("slots.bin")).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(s.profile())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    (slots, names)
}

/// Знахідка №12 (2026-11-18): новий PIN, що вже відкриває будь-який слот — основний, примусу чи
/// стирання, — відмовляється, і профіль не змінюється ні на байт. Основний PIN `add_pin` змінити не
/// може: другий запис `Normal` створити не можна, а функції зміни PIN ядро не має.
#[test]
fn a_new_pin_that_already_opens_a_slot_is_refused_and_changes_nothing() {
    let mut s = Setup::new("core pin in use");
    let real = s.create("111111");
    s.add_pin("111111", SlotKind::Duress, "999999").unwrap();
    s.add_pin("111111", SlotKind::Nuke, "000000").unwrap();
    let decoy = s.node_id("999999");
    let before = snapshot(&s);
    for (kind, taken) in [
        (SlotKind::Duress, "111111"),
        (SlotKind::Nuke, "111111"),
        (SlotKind::Duress, "000000"),
        (SlotKind::Nuke, "999999"),
        (SlotKind::Duress, "999999"),
        (SlotKind::Nuke, "000000"),
    ] {
        let result = s.add_pin("111111", kind, taken);
        assert!(result.is_err(), "{kind:?} з {taken}: {result:?}");
        assert_eq!(snapshot(&s), before, "{kind:?} з {taken}: профіль змінено");
    }
    assert!(
        matches!(
            s.add_pin("111111", SlotKind::Normal, "222222"),
            Err(CoreError::Crypto(_))
        ),
        "другого основного PIN немає"
    );
    assert_eq!(snapshot(&s), before);
    assert_eq!(
        s.node_id("111111"),
        real,
        "основний PIN відкриває той самий профіль"
    );
    assert_eq!(s.node_id("999999"), decoy, "PIN примусу — той самий decoy");
}

/// Знахідка №12, побічна (2026-11-18): другий PIN примусу замінює decoy, а запис першого лишається в
/// файлі слотів. Перший PIN примусу відповідає так само, як неправильний PIN (ADR-0072; рішення власника
/// 2026-11-18, п. 2), а не помилкою сховища.
#[test]
fn a_replaced_duress_pin_answers_like_a_wrong_pin() {
    let mut s = Setup::new("core second duress");
    let real = s.create("111111");
    s.add_pin("111111", SlotKind::Duress, "999999").unwrap();
    let first = s.node_id("999999");
    s.add_pin("111111", SlotKind::Duress, "888888").unwrap();
    assert_ne!(
        s.node_id("888888"),
        first,
        "другий PIN примусу відкриває новий decoy"
    );
    assert_eq!(s.node_id("111111"), real);
    let old = s.open("999999");
    assert!(
        matches!(old, Err(CoreError::WrongPin)),
        "старий PIN примусу: {:?}",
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
        profile::add_pin(
            &path,
            &secrets,
            b"111111",
            SlotKind::Duress,
            pin.as_bytes(),
            &mut s.rng,
        )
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
                NodeParams::new(POW),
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
