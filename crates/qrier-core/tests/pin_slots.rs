//! Два рівноправні профілі (рішення власника 2026-11-19, гілка `twin-profiles`, ADR-0098): заміна другого
//! профілю й PIN стирання з будь-якого боку, збій посеред заміни, вигляд файлів зовні, перше відкриття,
//! файл слотів версії 1. Кожен сценарій — з профілю X і з профілю Y.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use common::{NOW, POW, TempDir, TestRng};
use qrier_core::NodeParams;
use qrier_core::profile::{self, CoreError, Size};
use qrier_crypto::kdf::derive_key;
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{NodeId, SlotKind, SlotParams};
use qrier_keystore::{FileStore, SecretStore, insecure_file};
use qrier_store::ProfileDir;

const FAST: SlotParams = SlotParams {
    mem_kib: MIN_MEM_KIB,
    iterations: 1,
    parallelism: 1,
};
const LEN: u64 = 1024 * 1024;
/// PIN профілю, створеного разом із каталогом (X), і першого другого профілю (Y).
const X: &str = "111111";
const Y: &str = "999999";

/// Профіль у тимчасовому каталозі.
struct Profile {
    _temp: TempDir,
    root: PathBuf,
    rng: TestRng,
}

impl Profile {
    fn new(label: &str) -> Self {
        let temp = TempDir::new(label);
        let root = temp.path().to_path_buf();
        Self {
            _temp: temp,
            root,
            rng: TestRng::new(label.as_bytes()),
        }
    }

    fn create(label: &str) -> Self {
        Self::create_with(label, FAST)
    }

    fn create_with(label: &str, params: SlotParams) -> Self {
        let mut p = Self::new(label);
        let (path, secrets) = (p.path(), p.secrets());
        profile::create(
            &path,
            &secrets,
            Size::Test(LEN),
            params,
            X.as_bytes(),
            NOW,
            &mut p.rng,
        )
        .unwrap();
        p
    }

    /// X і Y: Y — заміною з X.
    fn twins(label: &str) -> Self {
        let mut p = Self::create(label);
        p.set(X, SlotKind::Profile, Y).unwrap();
        p
    }

    /// Копія фікстури версії 1 (`tests/fixtures/legacy-slots`).
    fn legacy(label: &str) -> Self {
        let p = Self::new(label);
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-slots");
        std::fs::create_dir_all(p.path()).unwrap();
        for entry in std::fs::read_dir(fixture.join("profile")).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), p.path().join(entry.file_name())).unwrap();
        }
        std::fs::copy(fixture.join("secrets"), p.root.join("secrets")).unwrap();
        p
    }

    fn path(&self) -> PathBuf {
        self.root.join("profile")
    }

    fn secrets(&self) -> FileStore {
        insecure_file(&self.root.join("secrets"))
    }

    /// Дія з PIN без відкритого профілю: з того профілю, який відкриває `current`.
    fn set(&mut self, current: &str, kind: SlotKind, pin: &str) -> Result<(), CoreError> {
        self.set_from(None, current, kind, pin)
    }

    fn set_from(
        &mut self,
        open_slot: Option<u8>,
        current: &str,
        kind: SlotKind,
        pin: &str,
    ) -> Result<(), CoreError> {
        let (path, secrets) = (self.path(), self.secrets());
        let action = match kind {
            SlotKind::Profile => profile::replace_other,
            SlotKind::Nuke => profile::set_nuke,
        };
        action(
            &path,
            &secrets,
            open_slot,
            current.as_bytes(),
            pin.as_bytes(),
            &mut self.rng,
        )
    }

    /// Змінює PIN профілю, який відкриває `current` (ADR-0101).
    fn change(&mut self, current: &str, pin: &str) -> Result<(), CoreError> {
        let (path, secrets) = (self.path(), self.secrets());
        profile::change_pin(
            &path,
            &secrets,
            None,
            current.as_bytes(),
            pin.as_bytes(),
            &mut self.rng,
        )
    }

    fn open_with(&mut self, pin: &str, params: SlotParams) -> Result<profile::Opened, CoreError> {
        let (path, secrets) = (self.path(), self.secrets());
        profile::open(
            &path,
            &secrets,
            pin.as_bytes(),
            params,
            NodeParams::new(POW),
            NOW,
            &mut self.rng,
        )
    }

    fn open(&mut self, pin: &str) -> Result<NodeId, CoreError> {
        let opened = self.open_with(pin, FAST)?;
        let id = opened.node.node_id();
        opened.node.into_store().close(NOW).unwrap();
        Ok(id)
    }

    fn slot(&mut self, pin: &str) -> u8 {
        let opened = self.open_with(pin, FAST).unwrap();
        let slot = opened.slot;
        opened.node.into_store().close(NOW).unwrap();
        slot
    }

    fn pepper(&self) -> [u8; 32] {
        *self.secrets().load().unwrap().pepper()
    }

    /// Вид запису, який відкриває PIN, — без дії (стирання не запускається).
    fn kind_of(&self, pin: &str) -> Option<SlotKind> {
        let dir = ProfileDir::open(&self.path(), &mut TestRng::new(b"kind")).unwrap();
        dir.read_slots()
            .unwrap()
            .unlock(pin.as_bytes(), &self.pepper())
            .ok()
            .map(|opened| opened.kind())
    }

    /// Чи PIN стирання справді стирає: на копії каталогу. `alive` — PIN профілю, що до того відкривався.
    fn nukes(&self, pin: &str, alive: &str) -> bool {
        let mut copy = Profile::new("nuke copy");
        copy_dir(&self.path(), &copy.path());
        std::fs::copy(self.root.join("secrets"), copy.root.join("secrets")).unwrap();
        let before = copy.open(alive);
        let fresh = copy.open(pin);
        fresh.is_ok() && copy.open(alive).is_err() && before.is_ok()
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

fn wrong(result: Result<NodeId, CoreError>) -> bool {
    matches!(result, Err(CoreError::WrongPin))
}

/// Обидва порядки: з X (Y — інший) і з Y (X — інший).
const SIDES: [(&str, &str); 2] = [(X, Y), (Y, X)];

// --- Файл слотів версії 1 (рішення власника 2026-11-19) ----------------------------------------------

/// Профіль версії 1 (фікстура: основний, мертвий PIN примусу, живий PIN примусу, PIN стирання): жоден PIN
/// нічого не відкриває, відповідь — як на неправильний PIN, і нічого не пишеться; старий PIN стирання
/// більше не стирає.
#[test]
fn a_version_1_profile_opens_with_no_pin_and_writes_nothing() {
    let mut p = Profile::legacy("version 1");
    let before = raw(&p.path());
    for pin in ["111111", "999999", "888888", "000000", "123456"] {
        assert!(wrong(p.open(pin)), "{pin}");
        for kind in [SlotKind::Profile, SlotKind::Nuke] {
            assert!(
                matches!(p.set(pin, kind, "777777"), Err(CoreError::WrongPin)),
                "{pin} {kind:?}"
            );
        }
    }
    assert_eq!(raw(&p.path()), before, "версія 1 не змінилась");
    assert!(p.secrets().load().is_ok(), "секрети не знищено");
}

// --- Заміна й PIN стирання з обох боків ----------------------------------------------------------------

/// Заміна другого профілю з X і з Y: інший профіль — новий, свій — той самий, старий PIN іншого — як
/// неправильний; повторна заміна — так само.
#[test]
fn the_other_profile_is_replaced_the_same_way_from_either_side() {
    let mut p = Profile::create("replace");
    let x = p.open(X).unwrap();
    assert!(wrong(p.open(Y)), "Y ще немає");
    p.set(X, SlotKind::Profile, Y).unwrap();
    let mut ids = [x, p.open(Y).unwrap()];
    assert_ne!(ids[0], ids[1]);
    let mut pins = [X.to_owned(), Y.to_owned()];
    for round in 0..4 {
        let (me, other) = (round % 2, 1 - round % 2);
        let new = format!("{round}33333");
        p.set(&pins[me].clone(), SlotKind::Profile, &new).unwrap();
        assert!(
            wrong(p.open(&pins[other])),
            "раунд {round}: старий PIN іншого"
        );
        let fresh = p.open(&new).unwrap();
        assert_ne!(fresh, ids[other], "раунд {round}: інший профіль новий");
        assert_eq!(
            p.open(&pins[me]).unwrap(),
            ids[me],
            "раунд {round}: свій той самий"
        );
        pins[other] = new;
        ids[other] = fresh;
    }
}

/// PIN стирання з X і з Y: стирає обидва профілі; новий PIN стирання займає місце старого.
#[test]
fn the_nuke_pin_is_set_the_same_way_from_either_side() {
    for (own, other) in SIDES {
        let mut p = Profile::twins(&format!("nuke {own}"));
        p.set(own, SlotKind::Nuke, "000000").unwrap();
        assert_eq!(p.kind_of("000000"), Some(SlotKind::Nuke));
        assert!(p.nukes("000000", own), "{own}");
        assert!(p.nukes("000000", other), "{own}: стирає й інший");
        p.set(other, SlotKind::Nuke, "555555").unwrap();
        assert_eq!(p.kind_of("000000"), None, "{own}: старий PIN стирання");
        assert_eq!(p.kind_of("555555"), Some(SlotKind::Nuke));
    }
}

// --- Зміна власного PIN (ADR-0101) -----------------------------------------------------------------------

/// Зміна власного PIN з X і з Y: новий PIN відкриває той самий профіль, старий — нічого; інший профіль і PIN
/// стирання не змінюються. Розмір файлу слотів і його заголовок ті самі.
#[test]
fn the_own_pin_is_changed_the_same_way_from_either_side() {
    for (own, other) in SIDES {
        let mut p = Profile::twins(&format!("change {own}"));
        p.set(X, SlotKind::Nuke, "000000").unwrap();
        let (mine, theirs) = (p.open(own).unwrap(), p.open(other).unwrap());
        let before = std::fs::read(p.path().join("slots.bin")).unwrap();
        p.change(own, "444444").unwrap();
        let after = std::fs::read(p.path().join("slots.bin")).unwrap();
        assert_eq!(before.len(), after.len(), "{own}: розмір файлу слотів");
        assert_eq!(
            before[..32],
            after[..32],
            "{own}: заголовок (версія, параметри, сіль)"
        );
        assert!(wrong(p.open(own)), "{own}: старий PIN");
        assert_eq!(p.open("444444").unwrap(), mine, "{own}: той самий профіль");
        assert_eq!(p.open(other).unwrap(), theirs, "{own}: інший профіль");
        assert_eq!(
            p.kind_of("000000"),
            Some(SlotKind::Nuke),
            "{own}: PIN стирання"
        );
        assert!(p.nukes("000000", other), "{own}: PIN стирання стирає");
    }
}

/// Зміна PIN переписує лише власний запис: з X і з Y змінюється однакова кількість байтів файлу слотів, а
/// зміна з іншого боку зачіпає інші байти (кожен запис — на своїй позиції).
#[test]
fn changing_the_pin_rewrites_the_same_amount_from_either_side() {
    let mut p = Profile::twins("change bytes");
    let read = |p: &Profile| std::fs::read(p.path().join("slots.bin")).unwrap();
    let diff = |a: &[u8], b: &[u8]| -> Vec<usize> {
        a.iter()
            .zip(b)
            .enumerate()
            .filter(|(_, (x, y))| x != y)
            .map(|(at, _)| at)
            .collect()
    };
    let start = read(&p);
    p.change(X, "444444").unwrap();
    let after_x = read(&p);
    p.change(Y, "555555").unwrap();
    let after_y = read(&p);
    let (from_x, from_y) = (diff(&start, &after_x), diff(&after_x, &after_y));
    let span = |d: &[usize]| d.last().unwrap() - d.first().unwrap() + 1;
    assert!(!from_x.is_empty() && !from_y.is_empty());
    assert_eq!(
        span(&from_x),
        span(&from_y),
        "з X і з Y — запис однакової довжини"
    );
    assert!(
        from_x.last() < from_y.first() || from_y.last() < from_x.first(),
        "записи X і Y не перетинаються"
    );
}

/// Новий PIN, що вже відкриває якийсь запис (свій поточний, інший профіль, PIN стирання), відхиляється однаково
/// з X і з Y, і файл слотів не змінюється. Короткий новий PIN — `ShortPin`.
#[test]
fn a_new_pin_already_in_use_is_refused_the_same_way_from_either_side() {
    for (own, other) in SIDES {
        let mut p = Profile::twins(&format!("change refused {own}"));
        p.set(X, SlotKind::Nuke, "000000").unwrap();
        let before = std::fs::read(p.path().join("slots.bin")).unwrap();
        let mut refusals = Vec::new();
        for taken in [own, other, "000000"] {
            let refused = p.change(own, taken).unwrap_err();
            refusals.push(format!("{refused:?}"));
        }
        assert!(
            refusals.iter().all(|r| *r == refusals[0]),
            "{own}: відмови різні: {refusals:?}"
        );
        assert!(
            matches!(p.change(own, "12"), Err(CoreError::ShortPin)),
            "{own}"
        );
        assert_eq!(
            std::fs::read(p.path().join("slots.bin")).unwrap(),
            before,
            "{own}: файл слотів змінено"
        );
    }
}

/// Позиція відкритого профілю: дія з PIN іншого профілю відповідає як неправильний PIN і нічого не
/// змінює (інакше заміна з X знищила б сам X).
#[test]
fn an_action_is_bound_to_the_open_profile() {
    let mut p = Profile::twins("bound");
    let before = raw(&p.path());
    for (own, other) in SIDES {
        let open_slot = Some(p.slot(own));
        for kind in [SlotKind::Profile, SlotKind::Nuke] {
            assert!(
                matches!(
                    p.set_from(open_slot, other, kind, "777777"),
                    Err(CoreError::WrongPin)
                ),
                "{own} {kind:?}"
            );
        }
    }
    assert_eq!(raw(&p.path()), before);
}

/// Запис кожного профілю після завершеної заміни не вказує на жоден файл каталогу: його `claim` — ім'я
/// файлу, який він забрав, а того імені вже немає. Профіль, створений разом із каталогом, має випадковий
/// `claim`. Зовні два варіанти не розрізнити.
#[test]
fn no_claim_points_at_an_existing_file() {
    let mut p = Profile::twins("claim");
    p.set(Y, SlotKind::Profile, "222222").unwrap();
    let names = file_names(&p.path());
    let dir = ProfileDir::open(&p.path(), &mut TestRng::new(b"claim")).unwrap();
    let slots = dir.read_slots().unwrap();
    for pin in [Y, "222222"] {
        let opened = slots.unlock(pin.as_bytes(), &p.pepper()).unwrap();
        let hex: String = opened.claim().iter().map(|b| format!("{b:02x}")).collect();
        for name in &names {
            assert!(!name.starts_with(&hex), "{pin}: claim збігається з {name}");
        }
    }
}

/// PIN стирання, введений як поточний у дії з PIN, — та сама відповідь, що й неправильний PIN; нічого не
/// стирається й не змінюється, з X і з Y.
#[test]
fn the_nuke_pin_as_the_current_one_answers_like_a_wrong_pin() {
    let mut p = Profile::twins("nuke as current");
    p.set(X, SlotKind::Nuke, "000000").unwrap();
    let before = raw(&p.path());
    for (own, _) in SIDES {
        let open_slot = Some(p.slot(own));
        for slot in [open_slot, None] {
            for kind in [SlotKind::Profile, SlotKind::Nuke] {
                assert!(
                    matches!(
                        p.set_from(slot, "000000", kind, "777777"),
                        Err(CoreError::WrongPin)
                    ),
                    "{own} {slot:?} {kind:?}"
                );
            }
        }
    }
    assert_eq!(raw(&p.path()), before);
    assert!(p.secrets().load().is_ok(), "нічого не стерто");
}

/// Файлу профілю немає (перейменовано, неповна копія): його PIN відповідає так само, як неправильний, а не помилкою
/// сховища, — і з X, і з Y (ADR-0096, п. 5).
#[test]
fn a_profile_whose_file_is_gone_answers_like_a_wrong_pin() {
    for (own, other) in SIDES {
        let mut p = Profile::twins(&format!("gone {own}"));
        let key = {
            let dir = ProfileDir::open(&p.path(), &mut TestRng::new(b"gone")).unwrap();
            let slots = dir.read_slots().unwrap();
            *slots
                .unlock(own.as_bytes(), &p.pepper())
                .unwrap()
                .profile_key()
                .as_bytes()
        };
        let file = ProfileDir::open(&p.path(), &mut TestRng::new(b"gone"))
            .unwrap()
            .path_of(&key);
        // Файлів лишається два (інакше каталог не відкривається взагалі), але файлу за ключем цього профілю немає.
        std::fs::rename(
            &file,
            file.with_file_name(format!("{}.qdb", "ab".repeat(16))),
        )
        .unwrap();
        assert!(wrong(p.open(own)), "{own}");
        assert!(p.open(other).is_ok(), "{own}: інший профіль відкривається");
    }
}

/// Ключі карток обох профілів виводяться однаково: секрет карток — з pepper і ключа бази (ADR-0098), з нього
/// ключ `route_hint` і ключ першого контакту картки за її номером (ADR-0102). Секрет карток не дорівнює
/// другій половині секретів keystore і в картку не потрапляє.
#[test]
fn both_first_contact_keys_are_derived_the_same_way() {
    let mut p = Profile::twins("first contact");
    let secrets = p.secrets().load().unwrap();
    let dir = ProfileDir::open(&p.path(), &mut TestRng::new(b"fc")).unwrap();
    let slots = dir.read_slots().unwrap();
    let mut keys = Vec::new();
    for pin in [X, Y] {
        let unlocked = slots.unlock(pin.as_bytes(), secrets.pepper()).unwrap();
        let secret = derive_key(
            "qrier 2026-11-25 card secret v3",
            &[secrets.pepper(), unlocked.profile_key().as_bytes()],
        );
        let route = derive_key("qrier 2026-11-25 route-hint key v1", &[&secret[..]]);
        let first = derive_key(
            "qrier 2026-11-25 one-time card first-contact key v1",
            &[&secret[..], &0u64.to_le_bytes()],
        );
        let mut opened = p.open_with(pin, FAST).unwrap();
        let card = opened
            .node
            .card(NOW, NOW + 86_400, &mut TestRng::new(b"card"))
            .unwrap();
        let bytes = card.to_bytes();
        let card = card.verify(NOW).unwrap();
        let key = *card.first_contact_tag_key().as_bytes();
        opened.node.into_store().close(NOW).unwrap();
        assert_eq!(key, *first, "{pin}: перша картка — номер 0");
        assert_eq!(card.route_hint_key().as_bytes(), &*route, "{pin}");
        assert_ne!(&secret[..], &secrets.first_contact()[..], "{pin}");
        assert!(
            !bytes.windows(32).any(|window| window == &secret[..]),
            "{pin}: секрету карток у картці немає"
        );
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1]);
}

/// Мережа (план, розділ 7): X і Y — різні особи, а мітка анонсу кожного відкриття нова й не пов'язана з
/// особою. Порт LAN-транспорт обирає заново на кожен запуск (`bind_listeners`, порт 0) — це перевіряють тести
/// `qrier-transport-lan`.
#[test]
fn x_and_y_announce_different_labels_and_identities() {
    let mut p = Profile::twins("labels");
    let mut seen = Vec::new();
    for pin in [X, Y, X, Y] {
        let mut opened = p.open_with(pin, FAST).unwrap();
        let label = opened
            .node
            .ephemeral_id(NOW, &mut TestRng::new(pin.as_bytes()));
        seen.push((opened.node.node_id(), label));
        opened.node.into_store().close(NOW).unwrap();
    }
    assert_ne!(seen[0].0, seen[1].0, "різні особи");
    assert_eq!(seen[0].0, seen[2].0);
    let labels: std::collections::HashSet<_> = seen.iter().map(|(_, label)| label.0).collect();
    assert_eq!(labels.len(), 4, "мітка нова на кожне відкриття, і X, і Y");
}

/// Час створення в базі (`profile_meta.created_at`) у X і в Y однаковий: обидва беруть час файлу.
#[test]
fn both_profiles_have_the_same_creation_time() {
    let mut p = Profile::twins("created at");
    let times: Vec<u64> = [X, Y]
        .iter()
        .map(|pin| {
            let opened = p.open_with(pin, FAST).unwrap();
            let store = opened.node.into_store();
            let at = store.created_at();
            store.close(NOW).unwrap();
            at
        })
        .collect();
    assert_eq!(times[0], times[1]);
}

// --- Вигляд файлів зовні -------------------------------------------------------------------------------

fn file_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Розмір, час зміни й доступу кожного файлу; імена — лише за розширенням (самі імена — випадкові
/// 16 байтів у шістнадцятковому записі).
fn appearance(path: &Path) -> Vec<(String, u64, SystemTime, SystemTime)> {
    let mut out: Vec<_> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let shape = match name.split_once('.') {
                Some((stem, extension))
                    if stem.len() == 32 && stem.chars().all(|c| c.is_ascii_hexdigit()) =>
                {
                    format!("<32 hex>.{extension}")
                }
                _ => name,
            };
            (
                shape,
                metadata.len(),
                metadata.modified().unwrap(),
                metadata.accessed().unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

/// Стани — один профіль, два, після заміни з X, після заміни з Y, із PIN стирання — зовні однакові: той
/// самий склад файлів, ті самі розміри й мітки часу. Відрізняється лише вміст.
#[test]
fn files_look_the_same_in_every_state() {
    let mut p = Profile::create("appearance");
    let one = appearance(&p.path());
    p.set(X, SlotKind::Profile, Y).unwrap();
    let two = appearance(&p.path());
    p.set(X, SlotKind::Profile, "888888").unwrap();
    let from_x = appearance(&p.path());
    p.set("888888", SlotKind::Profile, "222222").unwrap();
    let from_y = appearance(&p.path());
    p.set("888888", SlotKind::Nuke, "000000").unwrap();
    let nuke = appearance(&p.path());
    // Тут профілі — 888888 і 222222 (X уже замінено з другого профілю).
    p.change("888888", "333333").unwrap();
    let changed_x = appearance(&p.path());
    p.change("222222", "666666").unwrap();
    let changed_y = appearance(&p.path());
    assert_eq!(nuke, changed_x, "після зміни PIN одного профілю");
    assert_eq!(changed_x, changed_y, "після зміни PIN іншого");
    assert_eq!(one, two, "один — два");
    assert_eq!(two, from_x, "два — після заміни з X");
    assert_eq!(from_x, from_y, "після заміни з X — з Y");
    assert_eq!(from_y, nuke, "із PIN стирання");
    assert_eq!(one.len(), 3, "два файли профілю й файл слотів: {one:?}");
}

// --- Збій посеред заміни -------------------------------------------------------------------------------

/// Дочірній процес: з профілю, який відкриває `QRIER_TEST_PIN_CURRENT`, замінює інший профіль новим PIN і
/// падає в заданій точці.
#[test]
fn replace_child() {
    let Ok(root) = std::env::var("QRIER_TEST_PIN_ROOT") else {
        return;
    };
    let mut p = Profile {
        _temp: TempDir::new("child unused"),
        root: PathBuf::from(root),
        rng: TestRng::new(b"child"),
    };
    let current = std::env::var("QRIER_TEST_PIN_CURRENT").unwrap();
    let pin = std::env::var("QRIER_TEST_PIN_NEW").unwrap();
    if std::env::var("QRIER_TEST_PIN_OWN").is_ok() {
        p.change(&current, &pin).unwrap();
    } else {
        p.set(&current, SlotKind::Profile, &pin).unwrap();
    }
    panic!("точка падіння не спрацювала");
}

fn crash_at(p: &Profile, current: &str, pin: &str, point: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "replace_child", "--nocapture"])
        .env("QRIER_TEST_PIN_ROOT", &p.root)
        .env("QRIER_TEST_PIN_CURRENT", current)
        .env("QRIER_TEST_PIN_NEW", pin)
        .env("QRIER_STORE_FAILPOINT", point)
        .output()
        .unwrap()
        .status;
    assert!(aborted(&status), "{point}: мав упасти, а не {status:?}");
}

/// Процес упав на точці падіння (`abort`), а не завершився чи панікував.
fn aborted(status: &std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(6)
    }
    #[cfg(windows)]
    {
        // Порівняння бітів коду NTSTATUS: `0xC0000409` як `i32`.
        status.code() == Some(i32::from_ne_bytes(0xC000_0409_u32.to_ne_bytes()))
    }
}

/// Точки падіння й чи пройдено точку фіксації (запис файлу слотів).
const POINTS: [(&str, bool); 7] = [
    ("slots:before_rename", false),
    ("slots:after_rename", true),
    ("takeover:mid_scrub", true),
    ("takeover:after_scrub", true),
    ("takeover:after_head", true),
    ("takeover:after_rename", true),
    ("provision:before_close", true),
];

/// Заміна, перервана в кожній точці, з X і з Y: PIN профілю, з якого замінювали, відкриває той самий
/// профіль; з іншого рівно один PIN робочий — старий до точки фіксації, новий після; PIN стирання
/// неушкоджений. Після доробки ще одна заміна проходить.
#[test]
fn a_crash_while_replacing_leaves_exactly_one_pin_of_the_other_profile() {
    for (point, committed) in POINTS {
        for (own, other) in SIDES {
            let label = format!("{point} {own}");
            let mut p = Profile::twins(&label);
            p.set(X, SlotKind::Nuke, "000000").unwrap();
            let mine = p.open(own).unwrap();
            let old = p.open(other).unwrap();

            crash_at(&p, own, "888888", point);

            let (old_works, new_works) = (p.open(other), p.open("888888"));
            if committed {
                assert!(wrong(old_works), "{label}: старий PIN іншого");
                let new = new_works.unwrap_or_else(|error| panic!("{label}: новий PIN: {error:?}"));
                assert_ne!(new, old, "{label}: новий профіль");
                assert_ne!(new, mine);
            } else {
                assert_eq!(
                    old_works.unwrap(),
                    old,
                    "{label}: старий PIN, той самий профіль"
                );
                assert!(wrong(new_works), "{label}: новий PIN");
            }
            assert_eq!(p.open(own).unwrap(), mine, "{label}: свій PIN");
            assert_eq!(p.kind_of("000000"), Some(SlotKind::Nuke), "{label}");
            assert!(p.nukes("000000", own), "{label}: PIN стирання стирає");
            p.set(own, SlotKind::Profile, "777777").unwrap();
            assert!(p.open("777777").is_ok(), "{label}");
        }
    }
}

/// Зміна власного PIN, перервана до й після точки фіксації (заміна файлу слотів), з X і з Y: робочий рівно
/// один PIN цього профілю — старий до фіксації, новий після; профіль той самий; інший профіль і PIN стирання
/// неушкоджені.
#[test]
fn a_crash_while_changing_the_pin_leaves_exactly_one_of_the_two() {
    for (point, committed) in [("slots:before_rename", false), ("slots:after_rename", true)] {
        for (own, other) in SIDES {
            let label = format!("change {point} {own}");
            let mut p = Profile::twins(&label);
            p.set(X, SlotKind::Nuke, "000000").unwrap();
            let (mine, theirs) = (p.open(own).unwrap(), p.open(other).unwrap());
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "replace_child", "--nocapture"])
                .env("QRIER_TEST_PIN_ROOT", &p.root)
                .env("QRIER_TEST_PIN_CURRENT", own)
                .env("QRIER_TEST_PIN_NEW", "444444")
                .env("QRIER_TEST_PIN_OWN", "1")
                .env("QRIER_STORE_FAILPOINT", point)
                .output()
                .unwrap()
                .status;
            assert!(aborted(&status), "{label}: мав упасти, а не {status:?}");
            let (old, new) = (p.open(own), p.open("444444"));
            if committed {
                assert!(wrong(old), "{label}: старий PIN");
                assert_eq!(new.unwrap(), mine, "{label}: новий PIN, той самий профіль");
            } else {
                assert_eq!(old.unwrap(), mine, "{label}: старий PIN, той самий профіль");
                assert!(wrong(new), "{label}: новий PIN");
            }
            assert_eq!(p.open(other).unwrap(), theirs, "{label}: інший профіль");
            assert_eq!(p.kind_of("000000"), Some(SlotKind::Nuke), "{label}");
        }
    }
}

/// Перше створення другого профілю, перерване в кожній точці: до фіксації — другого профілю ще немає,
/// після — він працює.
#[test]
fn a_crash_while_creating_the_second_profile_leaves_none_or_the_new_one() {
    for (point, committed) in POINTS {
        let mut p = Profile::create(&format!("first {point}"));
        let x = p.open(X).unwrap();
        crash_at(&p, X, "888888", point);
        let new = p.open("888888");
        if committed {
            assert_ne!(new.unwrap(), x, "{point}");
        } else {
            assert!(wrong(new), "{point}");
        }
        assert_eq!(p.open(X).unwrap(), x, "{point}");
    }
}

// --- Перше відкриття нічого не пише понад повторне ------------------------------------------------------

/// Сторінки (4 КіБ) кожного файлу каталогу, що змінилися між двома знімками.
fn changed_pages(
    before: &[(String, Vec<u8>)],
    after: &[(String, Vec<u8>)],
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for ((name, old), (name_after, new)) in before.iter().zip(after) {
        assert_eq!(name, name_after, "склад каталогу змінився");
        for (page, (a, b)) in old.chunks(4096).zip(new.chunks(4096)).enumerate() {
            if a != b {
                out.push((name.clone(), page));
            }
        }
    }
    out
}

fn raw(path: &Path) -> Vec<(String, Vec<u8>)> {
    file_names(path)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(path.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

/// Після заміни з X і з Y перше відкриття нового профілю пише в файли рівно те саме, що й повторне: особа
/// й час створення вже записані під час заміни.
#[test]
fn the_first_unlock_of_a_new_profile_writes_what_a_repeat_unlock_does() {
    for (own, _) in SIDES {
        let mut p = Profile::twins(&format!("first write {own}"));
        p.set(own, SlotKind::Profile, "888888").unwrap();
        let shape = |path: &Path| -> Vec<(String, u64, SystemTime)> {
            appearance(path)
                .into_iter()
                .map(|(name, len, modified, _)| (name, len, modified))
                .collect()
        };
        let times_before = shape(&p.path());
        let before = raw(&p.path());
        p.open("888888").unwrap();
        let after_first = raw(&p.path());
        p.open("888888").unwrap();
        let after_second = raw(&p.path());
        let first = changed_pages(&before, &after_first);
        let second = changed_pages(&after_first, &after_second);
        assert_eq!(
            first, second,
            "{own}: перше відкриття пише інакше, ніж повторне"
        );
        assert_eq!(shape(&p.path()), times_before, "{own}: розміри й час зміни");
    }
}

/// Те саме для профілю, що доробив перервану заміну: після доробки повторні відкриття однакові.
#[test]
fn after_finishing_an_interrupted_takeover_unlocks_write_the_same() {
    for (own, _) in SIDES {
        let mut p = Profile::twins(&format!("finished write {own}"));
        crash_at(&p, own, "888888", "slots:after_rename");
        p.open("888888").unwrap();
        let before = raw(&p.path());
        p.open("888888").unwrap();
        let after_second = raw(&p.path());
        p.open("888888").unwrap();
        let after_third = raw(&p.path());
        assert_eq!(
            changed_pages(&before, &after_second),
            changed_pages(&after_second, &after_third),
            "{own}"
        );
    }
}

/// Заміна з X і з Y змінює ті самі файли тим самим обсягом: файл слотів (один запис) і інший файл
/// профілю; свій файл не змінюється.
#[test]
fn replacing_from_either_side_writes_the_same_amount() {
    let mut writes = Vec::new();
    for (own, _) in SIDES {
        let mut p = Profile::twins(&format!("amount {own}"));
        let own_file = ProfileDir::open(&p.path(), &mut TestRng::new(b"own"))
            .unwrap()
            .path_of(&{
                let dir = ProfileDir::open(&p.path(), &mut TestRng::new(b"key")).unwrap();
                let slots = dir.read_slots().unwrap();
                *slots
                    .unlock(own.as_bytes(), &p.pepper())
                    .unwrap()
                    .profile_key()
                    .as_bytes()
            });
        let own_name = own_file.file_name().unwrap().to_string_lossy().into_owned();
        let before = raw(&p.path());
        p.set(own, SlotKind::Profile, "888888").unwrap();
        let after = raw(&p.path());
        let own_before = before.iter().find(|(name, _)| *name == own_name).unwrap();
        let own_after = after.iter().find(|(name, _)| *name == own_name).unwrap();
        assert_eq!(own_before.1, own_after.1, "{own}: свій файл змінено");
        let slots_pages =
            changed_pages(&before[before.len() - 1..], &after[after.len() - 1..]).len();
        writes.push((before.len(), after.len(), slots_pages));
    }
    assert_eq!(writes[0], writes[1], "обсяг записів з X і з Y");
}

// --- Час (план, розділ 11) -----------------------------------------------------------------------------

/// Дія рядка виміру.
type Action<'a> = Box<dyn FnMut() + 'a>;

/// Медіана й міжквартильний розмах.
fn stats(times: &mut [f64]) -> (f64, f64, f64) {
    times.sort_by(f64::total_cmp);
    let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
    (at(0.5), at(0.25), at(0.75))
}

/// Вимір (рішення власника 2026-11-19, план `twin-profiles`, розділ 11): release, типові параметри
/// Argon2id, не менше 30 раундів на рядок. Кожен рядок раунду — над своїм профілем, підготовленим поза
/// виміром, тож рядки незалежні, а їхній порядок чергується (прямий і зворотний). Групи: розблокування;
/// заміна; PIN стирання; відмова. Правило зупинки: різниця медіан рядків однієї групи більша за
/// найбільший IQR групи. Запуск:
/// `cargo test --release -p qrier-core --features test-support --test pin_slots -- --ignored --nocapture twin_timing`.
#[test]
#[ignore = "вимір часу, не перевірка"]
fn twin_timing() {
    let rounds = 32;
    let params = SlotParams::default();
    let groups: [&[&str]; 4] = [
        &[
            "розблокування X",
            "розблокування Y, повторне",
            "розблокування Y, перше після заміни",
            "розблокування Y, перше з доробкою",
        ],
        &[
            "заміна з X, перше створення Y",
            "заміна з X, повторна",
            "заміна з Y, повторна",
        ],
        &[
            "PIN стирання з X, перший",
            "PIN стирання з Y, перший",
            "PIN стирання з X, заміна",
            "PIN стирання з Y, заміна",
        ],
        &[
            "відмова заміни з X",
            "відмова заміни з Y",
            "відмова PIN стирання з X",
            "відмова PIN стирання з Y",
        ],
    ];
    let mut rows: Vec<(&str, Vec<f64>)> = groups
        .iter()
        .flat_map(|group| group.iter().map(|name| (*name, Vec::new())))
        .collect();
    for round in 0..rounds {
        let twins = |label: &str| {
            let mut p = Profile::create_with(&format!("timing {label} {round}"), params);
            p.set(X, SlotKind::Profile, Y).unwrap();
            p
        };
        let with_nuke = |label: &str| {
            let mut p = twins(label);
            p.set(X, SlotKind::Nuke, "000000").unwrap();
            p
        };
        // Профілі рядків; усе, крім самої дії, — поза виміром.
        let mut repeat = twins("repeat");
        repeat
            .open_with(Y, params)
            .unwrap()
            .node
            .into_store()
            .close(NOW)
            .unwrap();
        let mut plain = twins("plain");
        let mut replaced = twins("replaced");
        let mut interrupted = Profile::create_with(&format!("timing crash {round}"), params);
        crash_at(&interrupted, X, Y, "slots:after_rename");
        let mut fresh = Profile::create_with(&format!("timing fresh {round}"), params);
        let (mut from_x, mut from_y) = (twins("from x"), twins("from y"));
        let (mut nuke_x, mut nuke_y) = (twins("nuke x"), twins("nuke y"));
        let (mut again_x, mut again_y) = (with_nuke("again x"), with_nuke("again y"));
        let mut refusal = twins("refusal");
        let (slot_x, slot_y) = (refusal.slot(X), refusal.slot(Y));

        let unlock = |p: &mut Profile, pin: &str| {
            let opened = p.open_with(pin, params).unwrap();
            opened.node.into_store().close(NOW).unwrap();
        };
        let mut actions: Vec<(&str, Action<'_>)> = vec![
            ("розблокування X", Box::new(|| unlock(&mut plain, X))),
            (
                "розблокування Y, повторне",
                Box::new(|| unlock(&mut repeat, Y)),
            ),
            (
                "розблокування Y, перше після заміни",
                Box::new(|| unlock(&mut replaced, Y)),
            ),
            (
                "розблокування Y, перше з доробкою",
                Box::new(|| unlock(&mut interrupted, Y)),
            ),
            (
                "заміна з X, перше створення Y",
                Box::new(|| fresh.set(X, SlotKind::Profile, Y).unwrap()),
            ),
            (
                "заміна з X, повторна",
                Box::new(|| from_x.set(X, SlotKind::Profile, "888888").unwrap()),
            ),
            (
                "заміна з Y, повторна",
                Box::new(|| from_y.set(Y, SlotKind::Profile, "888888").unwrap()),
            ),
            (
                "PIN стирання з X, перший",
                Box::new(|| nuke_x.set(X, SlotKind::Nuke, "000001").unwrap()),
            ),
            (
                "PIN стирання з Y, перший",
                Box::new(|| nuke_y.set(Y, SlotKind::Nuke, "000001").unwrap()),
            ),
            (
                "PIN стирання з X, заміна",
                Box::new(|| again_x.set(X, SlotKind::Nuke, "000001").unwrap()),
            ),
            (
                "PIN стирання з Y, заміна",
                Box::new(|| again_y.set(Y, SlotKind::Nuke, "000001").unwrap()),
            ),
        ];
        if round % 2 == 1 {
            actions.reverse();
        }
        let mut measured: Vec<(&str, f64)> = Vec::new();
        for (name, mut action) in actions {
            let start = std::time::Instant::now();
            action();
            measured.push((name, start.elapsed().as_secs_f64() * 1000.0));
        }
        let mut refusals = [
            ("відмова заміни з X", slot_x, SlotKind::Profile),
            ("відмова заміни з Y", slot_y, SlotKind::Profile),
            ("відмова PIN стирання з X", slot_x, SlotKind::Nuke),
            ("відмова PIN стирання з Y", slot_y, SlotKind::Nuke),
        ];
        if round % 2 == 1 {
            refusals.reverse();
        }
        for (name, slot, kind) in refusals {
            let start = std::time::Instant::now();
            let result = refusal.set_from(Some(slot), "424242", kind, "555555");
            measured.push((name, start.elapsed().as_secs_f64() * 1000.0));
            assert!(matches!(result, Err(CoreError::WrongPin)));
        }
        for (name, ms) in measured {
            let at = rows.iter().position(|(row, _)| *row == name).unwrap();
            rows[at].1.push(ms);
        }
    }
    let mut stop = false;
    for group in groups {
        let mut medians = Vec::new();
        for name in group {
            let at = rows.iter().position(|(row, _)| row == name).unwrap();
            let times = &mut rows[at].1;
            let (median, q1, q3) = stats(times);
            eprintln!(
                "TIMING {name}: n {} median {median:.1} IQR {q1:.1}–{q3:.1} min {:.1} max {:.1}",
                times.len(),
                times[0],
                times[times.len() - 1]
            );
            medians.push((median, q3 - q1));
        }
        let high = medians.iter().map(|m| m.0).fold(f64::MIN, f64::max);
        let low = medians.iter().map(|m| m.0).fold(f64::MAX, f64::min);
        let iqr = medians.iter().map(|m| m.1).fold(f64::MIN, f64::max);
        let verdict = if high - low > iqr {
            "ЗУПИНКА"
        } else {
            "в межах"
        };
        stop |= high - low > iqr;
        eprintln!(
            "TIMING група: різниця медіан {:.1} мс, найбільший IQR {iqr:.1} мс — {verdict}",
            high - low
        );
    }
    eprintln!(
        "TIMING підсумок: {}",
        if stop {
            "ЗУПИНКА"
        } else {
            "усі групи в межах"
        }
    );
}

#[test]
fn opened_profile_reports_its_slot() {
    let mut p = Profile::twins("slot");
    let (x, y) = (p.slot(X), p.slot(Y));
    assert_ne!(x, y);
    let dir = ProfileDir::open(&p.path(), &mut TestRng::new(b"slot")).unwrap();
    let slots = dir.read_slots().unwrap();
    assert_eq!(slots.unlock(X.as_bytes(), &p.pepper()).unwrap().slot(), x);
    assert_eq!(slots.unlock(Y.as_bytes(), &p.pepper()).unwrap().slot(), y);
}
