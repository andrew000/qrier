//! Один запис кожного виду, заміна PIN примусу й стирання (рішення власника 2026-11-18, гілка
//! `core-pin-slots`, ADR-0096): профілі старого формату, збій посеред заміни, вигляд файлів зовні.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use common::{NOW, POW, TempDir, TestRng};
use qrier_core::NodeParams;
use qrier_core::profile::{self, CoreError, Size};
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
        let mut p = Self::new(label);
        let (path, secrets) = (p.path(), p.secrets());
        profile::create(
            &path,
            &secrets,
            Size::Test(LEN),
            FAST,
            b"111111",
            NOW,
            &mut p.rng,
        )
        .unwrap();
        p
    }

    /// Копія фікстури старого формату (`tests/fixtures/legacy-slots`).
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

    fn add(&mut self, kind: SlotKind, pin: &str) -> Result<(), CoreError> {
        let (path, secrets) = (self.path(), self.secrets());
        profile::add_pin(
            &path,
            &secrets,
            b"111111",
            kind,
            pin.as_bytes(),
            &mut self.rng,
        )
    }

    fn open(&mut self, pin: &str) -> Result<NodeId, CoreError> {
        let (path, secrets) = (self.path(), self.secrets());
        let opened = profile::open(
            &path,
            &secrets,
            pin.as_bytes(),
            FAST,
            NodeParams::new(POW),
            NOW,
            &mut self.rng,
        )?;
        let id = opened.node.node_id();
        opened.node.into_store().close(NOW).unwrap();
        Ok(id)
    }

    /// Вид запису, який відкриває PIN, — без дії (стирання не запускається).
    fn kind_of(&self, pin: &str) -> Option<SlotKind> {
        let pepper = *self.secrets().load().unwrap().pepper();
        let dir = ProfileDir::open(&self.path(), &mut TestRng::new(b"kind")).unwrap();
        dir.read_slots()
            .unwrap()
            .unlock(pin.as_bytes(), &pepper)
            .ok()
            .map(|opened| opened.kind())
    }

    /// Чи PIN стирання справді стирає: на копії каталогу.
    fn nukes(&self, pin: &str) -> bool {
        let mut copy = Profile::new("nuke copy");
        copy_dir(&self.path(), &copy.path());
        std::fs::copy(self.root.join("secrets"), copy.root.join("secrets")).unwrap();
        let before = copy.open("111111");
        let fresh = copy.open(pin);
        fresh.is_ok() && copy.open("111111").is_err() && before.is_ok()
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

// --- Профіль старого формату (п. 3, Л1) ---------------------------------------------------------------

/// Профіль, створений до ADR-0096 (два PIN примусу, перший мертвий, і PIN стирання): новий код
/// відкриває його як раніше; перший новий додатковий PIN скасовує **всі** старі, зокрема PIN стирання.
#[test]
fn a_legacy_profile_keeps_working_until_the_first_new_extra_pin_cancels_all_old_ones() {
    let mut p = Profile::legacy("legacy duress");
    let real = p.open("111111").unwrap();
    let decoy = p.open("888888").unwrap();
    assert_ne!(decoy, real);
    assert!(
        wrong(p.open("999999")),
        "мертвий старий PIN примусу — як неправильний"
    );
    assert!(wrong(p.open("123456")));
    assert_eq!(p.kind_of("000000"), Some(SlotKind::Nuke));
    assert!(p.nukes("000000"), "старий PIN стирання до оновлення стирає");

    p.add(SlotKind::Duress, "777777").unwrap();

    for old in ["999999", "888888", "000000"] {
        assert!(
            wrong(p.open(old)),
            "{old} після першого нового PIN — як неправильний"
        );
    }
    assert_eq!(
        p.open("111111").unwrap(),
        real,
        "основний PIN — той самий профіль"
    );
    let fresh = p.open("777777").unwrap();
    assert_ne!(fresh, decoy, "новий decoy, а не старий");
    assert_ne!(fresh, real);
}

/// Те саме, коли перший новий PIN — PIN стирання: старий decoy знищується разом із записом.
#[test]
fn a_legacy_profile_first_new_nuke_pin_cancels_the_old_duress_too() {
    let mut p = Profile::legacy("legacy nuke");
    let real = p.open("111111").unwrap();
    let names_before = file_names(&p.path());
    p.add(SlotKind::Nuke, "555555").unwrap();
    for old in ["999999", "888888", "000000"] {
        assert!(wrong(p.open(old)), "{old}");
    }
    assert_eq!(p.open("111111").unwrap(), real);
    assert_eq!(p.kind_of("555555"), Some(SlotKind::Nuke));
    let names_after = file_names(&p.path());
    assert_eq!(names_before.len(), names_after.len());
    assert_ne!(
        names_before, names_after,
        "старий decoy перейменовано на випадкове ім'я"
    );
}

// --- Заміна ------------------------------------------------------------------------------------------

#[test]
fn a_second_pin_of_a_kind_replaces_the_first() {
    let mut p = Profile::create("replace");
    let real = p.open("111111").unwrap();
    p.add(SlotKind::Duress, "999999").unwrap();
    p.add(SlotKind::Nuke, "000000").unwrap();
    let first = p.open("999999").unwrap();
    p.add(SlotKind::Duress, "888888").unwrap();
    p.add(SlotKind::Nuke, "555555").unwrap();
    assert!(wrong(p.open("999999")));
    assert_eq!(
        p.kind_of("000000"),
        None,
        "старий PIN стирання нічого не відкриває"
    );
    let second = p.open("888888").unwrap();
    assert_ne!(second, first, "замінений decoy знищено, новий — інший");
    assert_eq!(p.open("111111").unwrap(), real);
    assert!(p.nukes("555555"));
    // Слотів не бракує ніколи.
    for round in 0..10 {
        p.add(SlotKind::Duress, &format!("{round}00000")).unwrap();
        p.add(SlotKind::Nuke, &format!("{round}22222")).unwrap();
    }
    assert_eq!(p.open("111111").unwrap(), real);
    assert!(p.open("900000").is_ok());
}

/// П. 4: запис decoy не вказує ні на справжній профіль, ні на PIN стирання. Його підказка — ім'я
/// запасного файлу до заміни — після заміни не збігається з жодним файлом каталогу.
#[test]
fn the_decoy_record_points_at_nothing_that_exists() {
    let mut p = Profile::create("hint");
    p.add(SlotKind::Nuke, "000000").unwrap();
    p.add(SlotKind::Duress, "999999").unwrap();
    p.add(SlotKind::Duress, "888888").unwrap();
    let pepper = *p.secrets().load().unwrap().pepper();
    let dir = ProfileDir::open(&p.path(), &mut TestRng::new(b"hint")).unwrap();
    let opened = dir
        .read_slots()
        .unwrap()
        .unlock(b"888888", &pepper)
        .unwrap();
    let spare = opened.spare().copied().unwrap();
    let hex: String = spare.iter().map(|byte| format!("{byte:02x}")).collect();
    for name in file_names(&p.path()) {
        assert!(
            !name.starts_with(&hex),
            "підказка decoy збігається з файлом {name}"
        );
    }
}

/// П. 6: з decoy `add_pin` відповідає як неправильний PIN — і нічого не змінює.
#[test]
fn adding_a_pin_from_the_decoy_answers_like_a_wrong_pin_and_changes_nothing() {
    let mut p = Profile::create("from decoy");
    p.add(SlotKind::Duress, "999999").unwrap();
    p.add(SlotKind::Nuke, "000000").unwrap();
    let before = snapshot(&p.path());
    for kind in [SlotKind::Duress, SlotKind::Nuke] {
        for new in ["777777", "111111", "000000", "999999"] {
            let (path, secrets) = (p.path(), p.secrets());
            let result =
                profile::add_pin(&path, &secrets, b"999999", kind, new.as_bytes(), &mut p.rng);
            assert!(
                matches!(result, Err(CoreError::WrongPin)),
                "{kind:?} {new}: {result:?}"
            );
            let wrong =
                profile::add_pin(&path, &secrets, b"424242", kind, new.as_bytes(), &mut p.rng);
            assert!(matches!(wrong, Err(CoreError::WrongPin)));
        }
    }
    assert_eq!(snapshot(&p.path()), before);
}

// --- Вигляд файлів зовні (п. 6 уточнень) -------------------------------------------------------------

fn file_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Імена, вміст файлу слотів.
fn snapshot(path: &Path) -> (Vec<String>, Vec<u8>) {
    (
        file_names(path),
        std::fs::read(path.join("slots.bin")).unwrap(),
    )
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

/// Чотири стани — без додаткових PIN, з duress, після заміни duress, з duress і nuke — зовні однакові:
/// той самий склад файлів, ті самі розміри й мітки часу. Відрізняється лише вміст.
#[test]
fn files_look_the_same_with_and_without_extra_pins() {
    let mut p = Profile::create("appearance");
    let none = appearance(&p.path());
    p.add(SlotKind::Duress, "999999").unwrap();
    let duress = appearance(&p.path());
    p.add(SlotKind::Duress, "888888").unwrap();
    let replaced = appearance(&p.path());
    p.add(SlotKind::Nuke, "000000").unwrap();
    let both = appearance(&p.path());
    assert_eq!(none, duress, "без додаткових PIN — з duress");
    assert_eq!(duress, replaced, "з duress — після заміни");
    assert_eq!(replaced, both, "після заміни — з duress і nuke");
    assert_eq!(none.len(), 3, "два файли профілю й файл слотів: {none:?}");
}

// --- Збій посеред заміни (п. 5 уточнень) -------------------------------------------------------------

/// Дочірній процес: записує новий PIN примусу й падає в заданій точці.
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
    let pin = std::env::var("QRIER_TEST_PIN_NEW").unwrap();
    p.add(SlotKind::Duress, &pin).unwrap();
    panic!("точка падіння не спрацювала");
}

fn crash_at(p: &Profile, pin: &str, point: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "replace_child", "--nocapture"])
        .env("QRIER_TEST_PIN_ROOT", &p.root)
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

const POINTS: [(&str, bool); 6] = [
    ("slots:before_rename", false),
    ("slots:after_rename", true),
    ("takeover:mid_scrub", true),
    ("takeover:after_scrub", true),
    ("takeover:after_head", true),
    ("takeover:after_rename", true),
];

/// Заміна PIN примусу, перервана в кожній точці: рівно один робочий PIN примусу — старий до точки
/// фіксації (запис файлу слотів), новий після; основний PIN і PIN стирання неушкоджені.
#[test]
fn a_crash_while_replacing_the_duress_pin_leaves_exactly_one() {
    for (point, committed) in POINTS {
        let mut p = Profile::create(point);
        let real = p.open("111111").unwrap();
        p.add(SlotKind::Duress, "999999").unwrap();
        p.add(SlotKind::Nuke, "000000").unwrap();
        let old = p.open("999999").unwrap();

        crash_at(&p, "888888", point);

        let (old_works, new_works) = (p.open("999999"), p.open("888888"));
        if committed {
            assert!(wrong(old_works), "{point}: старий PIN примусу");
            let new =
                new_works.unwrap_or_else(|error| panic!("{point}: новий PIN примусу: {error:?}"));
            assert_ne!(new, old, "{point}: новий decoy");
            assert_ne!(new, real);
        } else {
            assert_eq!(
                old_works.unwrap(),
                old,
                "{point}: старий PIN примусу, той самий decoy"
            );
            assert!(wrong(new_works), "{point}: новий PIN примусу");
        }
        assert_eq!(p.open("111111").unwrap(), real, "{point}: основний PIN");
        assert_eq!(
            p.kind_of("000000"),
            Some(SlotKind::Nuke),
            "{point}: PIN стирання"
        );
        assert!(p.nukes("000000"), "{point}: PIN стирання стирає");
        // Після доробки все звичайно: ще одна заміна проходить.
        p.add(SlotKind::Duress, "777777").unwrap();
        assert!(p.open("777777").is_ok(), "{point}");
    }
}

/// Перше додавання PIN примусу, перерване в кожній точці: до фіксації — PIN примусу ще немає, після —
/// він працює.
#[test]
fn a_crash_while_adding_the_first_duress_pin_leaves_none_or_the_new_one() {
    for (point, committed) in POINTS {
        let mut p = Profile::create(&format!("first {point}"));
        let real = p.open("111111").unwrap();
        crash_at(&p, "888888", point);
        let new = p.open("888888");
        if committed {
            assert_ne!(new.unwrap(), real, "{point}");
        } else {
            assert!(wrong(new), "{point}");
        }
        assert_eq!(p.open("111111").unwrap(), real, "{point}");
    }
}

// --- Перше відкриття decoy нічого не пише (рішення власника 2026-11-18, третє, п. 4) -----------------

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

/// Після `add_pin(Duress)` перше відкриття decoy пише в файли рівно те саме, що й повторне: особа й
/// час створення вже записані під час додавання.
#[test]
fn the_first_decoy_unlock_writes_nothing_a_repeat_unlock_does_not() {
    let mut p = Profile::create("first write");
    p.add(SlotKind::Duress, "999999").unwrap();
    // Час доступу тут змінюють самі знімки (читання файлів), тож порівнюються розмір і час зміни;
    // час доступу без читання перевіряє `files_look_the_same_with_and_without_extra_pins`.
    let shape = |path: &Path| -> Vec<(String, u64, SystemTime)> {
        appearance(path)
            .into_iter()
            .map(|(name, len, modified, _)| (name, len, modified))
            .collect()
    };
    let times_before = shape(&p.path());
    let before = raw(&p.path());
    p.open("999999").unwrap();
    let after_first = raw(&p.path());
    p.open("999999").unwrap();
    let after_second = raw(&p.path());
    let first = changed_pages(&before, &after_first);
    let second = changed_pages(&after_first, &after_second);
    assert_eq!(first, second, "перше відкриття пише інакше, ніж повторне");
    assert_eq!(shape(&p.path()), times_before, "розміри й час зміни");
}

/// Те саме для decoy, що доробив перервану заміну: після доробки повторні відкриття однакові.
#[test]
fn after_finishing_an_interrupted_takeover_unlocks_write_the_same() {
    let mut p = Profile::create("finished write");
    crash_at(&p, "888888", "slots:after_rename");
    p.open("888888").unwrap();
    let before = raw(&p.path());
    p.open("888888").unwrap();
    let after_second = raw(&p.path());
    p.open("888888").unwrap();
    let after_third = raw(&p.path());
    assert_eq!(
        changed_pages(&before, &after_second),
        changed_pages(&after_second, &after_third)
    );
}

// --- Час доробки (п. 5 уточнень) ---------------------------------------------------------------------

/// Вимір (рішення власника 2026-11-18, третє, п. 1–2): чотири види відкриття, не менше 30 спроб
/// кожного, порядок чергується. Запуск:
/// `cargo test --release -p qrier-core --test pin_slots -- --ignored --nocapture takeover_timing`.
#[test]
#[ignore = "вимір часу, не перевірка"]
fn takeover_timing() {
    let rounds = 32;
    let mut rows: [(&str, Vec<f64>); 4] = [
        ("основним PIN", Vec::new()),
        ("PIN примусу, повторне", Vec::new()),
        ("PIN примусу, перше після додавання", Vec::new()),
        ("PIN примусу, перше з доробкою", Vec::new()),
    ];
    let time = |p: &mut Profile, pin: &[u8]| {
        let (path, secrets) = (p.path(), p.secrets());
        let start = std::time::Instant::now();
        let opened = profile::open(
            &path,
            &secrets,
            pin,
            SlotParams::default(),
            NodeParams::new(POW),
            NOW,
            &mut p.rng,
        )
        .unwrap();
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        opened.node.into_store().close(NOW).unwrap();
        ms
    };
    let fresh = |label: String| {
        let mut p = Profile::new(&label);
        let (path, secrets) = (p.path(), p.secrets());
        profile::create(
            &path,
            &secrets,
            Size::Test(LEN),
            SlotParams::default(),
            b"111111",
            NOW,
            &mut p.rng,
        )
        .unwrap();
        p
    };
    for round in 0..rounds {
        let mut plain = fresh(format!("plain {round}"));
        plain.add(SlotKind::Duress, "888888").unwrap();
        let mut interrupted = fresh(format!("interrupted {round}"));
        crash_at(&interrupted, "888888", "slots:after_rename");
        // Порядок чергується: у парних раундах спершу перервана, у непарних — звичайна.
        if round % 2 == 0 {
            rows[3].1.push(time(&mut interrupted, b"888888"));
            rows[2].1.push(time(&mut plain, b"888888"));
            rows[1].1.push(time(&mut plain, b"888888"));
            rows[0].1.push(time(&mut plain, b"111111"));
        } else {
            rows[2].1.push(time(&mut plain, b"888888"));
            rows[3].1.push(time(&mut interrupted, b"888888"));
            rows[0].1.push(time(&mut plain, b"111111"));
            rows[1].1.push(time(&mut plain, b"888888"));
        }
    }
    for (name, mut times) in rows {
        times.sort_by(f64::total_cmp);
        let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
        eprintln!(
            "TIMING {name}: n {} median {:.1} IQR {:.1}–{:.1} min {:.1} max {:.1}",
            times.len(),
            at(0.5),
            at(0.25),
            at(0.75),
            times[0],
            times[times.len() - 1]
        );
    }
}
