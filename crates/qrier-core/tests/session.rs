//! Життєвий цикл профілю в `qrier_core::session` (гілка `core-session`): те, що спершу перевіряли тести
//! `qrier-desktop`, тепер — на рівні ядра, бо цим самим кодом користуватиметься й Android-застосунок. Keystore
//! ОС підставлено (`SessionConfig::system_secrets`), тож тести однакові в контейнері й на Windows-хості.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::TempDir;
use qrier_core::keystore::{KeystoreError, Kind, SecretStore, insecure_file};
use qrier_core::profile::Size;
use qrier_core::session::{
    KeystoreState, Phase, Session, SessionConfig, SessionError, SessionHooks, Transports,
};
use qrier_core::{ProfileSize, SlotKind, Zeroizing};
use qrier_crypto::SlotParams;
use qrier_crypto::pin_slots::MIN_MEM_KIB;

const FILE_LEN: u64 = 4 * 1024 * 1024;
const FAST: SlotParams = SlotParams {
    mem_kib: MIN_MEM_KIB,
    iterations: 1,
    parallelism: 1,
};

fn pin(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn no_transports() -> Transports {
    Arc::new(|_| Ok((Vec::new(), None)))
}

/// Keystore ОС недоступний, як у контейнері без DPAPI і Secret Service.
fn unavailable(_: &Path) -> Result<Box<dyn SecretStore>, KeystoreError> {
    Err(KeystoreError::Unavailable(
        "keystore ОС недоступний у тесті",
    ))
}

/// «Keystore ОС», що зберігає секрети у файлі за шляхом системних секретів: так тест перевіряє шлях без
/// згоди на запасний файл, а Android підставлятиме тут свій адаптер.
fn file_backed(path: &Path) -> Result<Box<dyn SecretStore>, KeystoreError> {
    Ok(Box::new(insecure_file(path)))
}

struct World {
    temp: TempDir,
    session: Session,
    opened: Arc<AtomicUsize>,
}

fn config(dir: &Path, system: bool) -> SessionConfig {
    let mut config = SessionConfig::new(
        dir.to_path_buf(),
        Some(Size::Test(FILE_LEN)),
        FAST,
        no_transports(),
    );
    if system {
        config.system_secrets = Arc::new(file_backed);
    } else {
        config.system_secrets = Arc::new(unavailable);
    }
    config
}

fn world(label: &str, system: bool) -> World {
    let temp = TempDir::new(label);
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    let mut hooks = SessionHooks::none();
    hooks.on_open = Arc::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    let session = Session::new(config(temp.path(), system), hooks);
    World {
        temp,
        session,
        opened,
    }
}

async fn create(w: &World, insecure: bool) -> Result<(), SessionError> {
    w.session
        .create(pin("111111"), ProfileSize::M256, insecure, |_, _| {})
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn lifecycle_goes_from_creation_to_lock_unlock_and_wipe() {
    let w = world("session lifecycle", false);
    let state = w.session.state().await;
    assert_eq!(state.phase, Phase::NoProfile);
    assert!(matches!(
        state.keystore,
        KeystoreState::Unavailable(Some(_))
    ));
    // Без keystore ОС і без згоди на файл створення відмовляє, а не переходить на файл мовчки.
    assert!(matches!(
        create(&w, false).await,
        Err(SessionError::Keystore(_))
    ));
    assert!(matches!(
        w.session
            .create(pin("123"), ProfileSize::M256, true, |_, _| {})
            .await,
        Err(SessionError::ShortPin)
    ));

    let progress = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&progress);
    w.session
        .create(
            pin("111111"),
            ProfileSize::M256,
            true,
            move |done, total| {
                seen.lock().unwrap().push((done, total));
            },
        )
        .await
        .unwrap();
    assert_eq!(
        progress.lock().unwrap().last(),
        Some(&(2 * FILE_LEN, 2 * FILE_LEN)),
        "поступ доходить до 2·S"
    );
    assert_eq!(w.opened.load(Ordering::Relaxed), 1, "відкрито одразу");
    let state = w.session.state().await;
    assert_eq!(state.phase, Phase::Unlocked);
    assert_eq!(state.keystore, KeystoreState::Ready(Kind::InsecureFile));
    assert_eq!(
        w.session.unlocked().await.unwrap().keystore,
        Kind::InsecureFile
    );
    assert!(
        matches!(create(&w, true).await, Err(SessionError::State)),
        "другого профілю немає"
    );

    w.session.lock().await.unwrap();
    assert_eq!(w.session.state().await.phase, Phase::Locked);
    assert!(matches!(
        w.session.unlocked().await,
        Err(SessionError::State)
    ));
    assert!(matches!(w.session.lock().await, Err(SessionError::State)));
    assert!(matches!(
        w.session.unlock(pin("222222")).await,
        Err(SessionError::WrongPin)
    ));
    assert!(matches!(
        w.session.unlock(pin("12")).await,
        Err(SessionError::ShortPin)
    ));
    w.session.unlock(pin("111111")).await.unwrap();
    assert!(matches!(
        w.session.unlock(pin("111111")).await,
        Err(SessionError::State)
    ));
    assert_eq!(w.opened.load(Ordering::Relaxed), 2);
    w.session.lock().await.unwrap();

    // Нова сесія (перезапуск) бачить профіль і починає з розблокування; запасний файл розпізнано.
    let again = Session::new(config(w.temp.path(), false), SessionHooks::none());
    assert_eq!(again.state().await.phase, Phase::Locked);
    assert_eq!(
        again.state().await.keystore,
        KeystoreState::Ready(Kind::InsecureFile)
    );
    again.unlock(pin("111111")).await.unwrap();
    again.nuke().await.unwrap();
    assert_eq!(again.state().await.phase, Phase::NoProfile);
    assert!(!w.temp.path().join("secrets.insecure").exists());
    assert!(!w.temp.path().join("profile").join("slots.bin").exists());
    // Після знищення каталог знову придатний для створення.
    again
        .create(pin("333333"), ProfileSize::M256, true, |_, _| {})
        .await
        .unwrap();
    again.lock().await.unwrap();
    assert!(matches!(
        again.unlock(pin("111111")).await,
        Err(SessionError::WrongPin)
    ));
    again.unlock(pin("333333")).await.unwrap();
    again.lock().await.unwrap();
}

/// Знищення без відкритого профілю нічого не змінює: фаза лишається тією, що була (і без профілю — не
/// «заблоковано»).
#[tokio::test(flavor = "current_thread")]
async fn nuke_and_lock_without_an_open_profile_keep_the_phase() {
    let w = world("session idle", false);
    assert!(matches!(w.session.nuke().await, Err(SessionError::State)));
    assert_eq!(w.session.state().await.phase, Phase::NoProfile);
    assert!(matches!(w.session.lock().await, Err(SessionError::State)));
    assert_eq!(w.session.state().await.phase, Phase::NoProfile);
    create(&w, true).await.unwrap();
    w.session.lock().await.unwrap();
    assert!(matches!(w.session.nuke().await, Err(SessionError::State)));
    assert_eq!(w.session.state().await.phase, Phase::Locked);
}

/// ADR-0098: дії з PIN однакові з обох профілів, лише з відкритого профілю і лише з PIN саме відкритого
/// профілю: PIN іншого профілю — та сама відповідь, що й неправильний PIN.
#[tokio::test(flavor = "current_thread")]
async fn pin_actions_are_the_same_from_both_profiles_and_bound_to_the_open_one() {
    let w = world("session twins", false);
    create(&w, true).await.unwrap();
    assert!(matches!(
        w.session
            .set_pin(SlotKind::Profile, pin("111111"), pin("99"))
            .await,
        Err(SessionError::ShortPin)
    ));
    assert!(matches!(
        w.session
            .set_pin(SlotKind::Profile, pin("000000"), pin("999999"))
            .await,
        Err(SessionError::WrongPin)
    ));
    w.session
        .set_pin(SlotKind::Profile, pin("111111"), pin("999999"))
        .await
        .unwrap();
    w.session.lock().await.unwrap();
    assert!(
        matches!(
            w.session
                .set_pin(SlotKind::Profile, pin("111111"), pin("888888"))
                .await,
            Err(SessionError::State)
        ),
        "лише з відкритого профілю"
    );
    for (own, other) in [("111111", "999999"), ("999999", "111111")] {
        w.session.unlock(pin(own)).await.unwrap();
        for kind in [SlotKind::Profile, SlotKind::Nuke] {
            let by_other = w.session.set_pin(kind, pin(other), pin("777777")).await;
            assert!(
                matches!(by_other, Err(SessionError::WrongPin)),
                "{own}: {by_other:?}"
            );
        }
        w.session
            .set_pin(SlotKind::Nuke, pin(own), pin("777777"))
            .await
            .unwrap();
        w.session.lock().await.unwrap();
    }
    // Обидва профілі лишилися й відкриваються своїми PIN.
    for own in ["111111", "999999"] {
        w.session.unlock(pin(own)).await.unwrap();
        w.session.lock().await.unwrap();
    }
}

/// Зміна власного PIN через сесію (ADR-0101): лише з відкритого профілю; будь-яка відмова — та сама
/// `WrongPin`, зокрема зайнятий новий PIN; короткий — `ShortPin`; з X і з Y однаково.
#[tokio::test(flavor = "current_thread")]
async fn changing_the_own_pin_answers_the_same_from_both_profiles() {
    let w = world("session change pin", false);
    create(&w, true).await.unwrap();
    w.session
        .set_pin(SlotKind::Profile, pin("111111"), pin("999999"))
        .await
        .unwrap();
    w.session
        .set_pin(SlotKind::Nuke, pin("111111"), pin("000000"))
        .await
        .unwrap();
    w.session.lock().await.unwrap();
    assert!(matches!(
        w.session.change_pin(pin("111111"), pin("444444")).await,
        Err(SessionError::State)
    ));
    for (own, other) in [("111111", "999999"), ("999999", "111111")] {
        w.session.unlock(pin(own)).await.unwrap();
        for taken in [own, other, "000000"] {
            let refused = w.session.change_pin(pin(own), pin(taken)).await;
            assert!(
                matches!(refused, Err(SessionError::WrongPin)),
                "{own} → {taken}: {refused:?}"
            );
        }
        let by_other = w.session.change_pin(pin(other), pin("444444")).await;
        assert!(
            matches!(by_other, Err(SessionError::WrongPin)),
            "{own}: {by_other:?}"
        );
        assert!(matches!(
            w.session.change_pin(pin(own), pin("12")).await,
            Err(SessionError::ShortPin)
        ));
        w.session.lock().await.unwrap();
    }
    // Зміна з X: X відкривається новим PIN, Y і PIN стирання — як були.
    w.session.unlock(pin("111111")).await.unwrap();
    w.session
        .change_pin(pin("111111"), pin("444444"))
        .await
        .unwrap();
    w.session.lock().await.unwrap();
    assert!(w.session.unlock(pin("111111")).await.is_err());
    for open in ["444444", "999999"] {
        w.session.unlock(pin(open)).await.unwrap();
        w.session.lock().await.unwrap();
    }
}

/// Секрети, що лишилися від невдалого створення, не блокують нового профілю.
#[tokio::test(flavor = "current_thread")]
async fn leftover_secrets_do_not_block_creation() {
    for system in [false, true] {
        let w = world("session leftover", system);
        let leftover = if system {
            "secrets"
        } else {
            "secrets.insecure"
        };
        std::fs::write(w.temp.path().join(leftover), [7u8; 64]).unwrap();
        create(&w, !system).await.unwrap();
        w.session.lock().await.unwrap();
        w.session.unlock(pin("111111")).await.unwrap();
        w.session.lock().await.unwrap();
    }
}

/// Keystore ОС, підставлений у `SessionConfig::system_secrets`, — шлях без згоди на файл: секрети лежать
/// за шляхом системних секретів, запасного файла немає, а механізм — той, що повертає keystore.
#[tokio::test(flavor = "current_thread")]
async fn the_os_keystore_is_injected_through_the_config() {
    let w = world("session system", true);
    assert_eq!(
        w.session.state().await.keystore,
        KeystoreState::Ready(Kind::InsecureFile),
        "підставлений keystore тут — файловий"
    );
    create(&w, false).await.unwrap();
    assert!(w.temp.path().join("secrets").exists());
    assert!(!w.temp.path().join("secrets.insecure").exists());
    w.session.lock().await.unwrap();
    w.session.unlock(pin("111111")).await.unwrap();
    w.session.nuke().await.unwrap();
    assert!(!w.temp.path().join("secrets").exists());
}

/// Профіль, створений із keystore ОС, без нього не відкривається — і відповідь та сама, що на
/// неправильний PIN.
#[tokio::test(flavor = "current_thread")]
async fn without_the_os_keystore_the_profile_answers_like_a_wrong_pin() {
    let temp = TempDir::new("session lost keystore");
    let with = Session::new(config(temp.path(), true), SessionHooks::none());
    with.create(pin("111111"), ProfileSize::M256, false, |_, _| {})
        .await
        .unwrap();
    with.lock().await.unwrap();
    let without = Session::new(config(temp.path(), false), SessionHooks::none());
    assert!(matches!(
        without.unlock(pin("111111")).await,
        Err(SessionError::WrongPin)
    ));
}

/// Транспорт, що не відкрився, не лишає профіль напіввідкритим: сховище закрито, наступне розблокування
/// вдається. Ознака «чули mDNS» приходить від транспорту.
#[tokio::test(flavor = "current_thread")]
async fn transports_errors_close_the_store_and_the_heard_flag_comes_from_them() {
    let temp = TempDir::new("session transports");
    let fail = Arc::new(AtomicBool::new(false));
    let heard = Arc::new(AtomicBool::new(false));
    let (failing, flag) = (Arc::clone(&fail), Arc::clone(&heard));
    let mut config = config(temp.path(), false);
    config.transports = Arc::new(move |_| {
        if failing.load(Ordering::Relaxed) {
            Err("транспорт не відкрився".to_owned())
        } else {
            Ok((Vec::new(), Some(Arc::clone(&flag))))
        }
    });
    let session = Session::new(config, SessionHooks::none());
    assert_eq!(session.discovery(), None, "профіль ще не відкривали");
    session
        .create(pin("111111"), ProfileSize::M256, true, |_, _| {})
        .await
        .unwrap();
    assert_eq!(session.discovery(), Some(false));
    heard.store(true, Ordering::Relaxed);
    assert_eq!(session.discovery(), Some(true));
    session.lock().await.unwrap();

    fail.store(true, Ordering::Relaxed);
    let refused = session.unlock(pin("111111")).await;
    assert!(
        matches!(&refused, Err(SessionError::Other(text)) if text == "транспорт не відкрився"),
        "{refused:?}"
    );
    assert_eq!(session.state().await.phase, Phase::Locked);
    fail.store(false, Ordering::Relaxed);
    session.unlock(pin("111111")).await.unwrap();
    session.lock().await.unwrap();
}

#[test]
fn errors_have_texts() {
    for (error, text) in [
        (SessionError::WrongPin, "PIN не підходить"),
        (SessionError::ShortPin, "PIN закороткий"),
        (SessionError::State, "команда не підходить до стану профілю"),
        (SessionError::Keystore("немає".to_owned()), "немає"),
        (SessionError::Other("інше".to_owned()), "інше"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

/// Фальшивий транспорт: бачить одного співрозмовника, з'єднатися не вміє; або падає вже на старті.
struct Fake {
    seen: bool,
    fail_on_start: bool,
}

impl qrier_transport::Transport for Fake {
    fn transport_id(&self) -> u16 {
        9
    }

    fn set_identity(
        &mut self,
        _ephemeral: qrier_transport::Ephemeral,
    ) -> Result<(), qrier_transport::TransportError> {
        if self.fail_on_start {
            return Err(qrier_transport::TransportError::Closed);
        }
        Ok(())
    }

    fn set_presence(
        &mut self,
        _presence: qrier_transport::Presence,
    ) -> Result<(), qrier_transport::TransportError> {
        Ok(())
    }

    async fn next_event(
        &mut self,
    ) -> Result<qrier_transport::TransportEvent, qrier_transport::TransportError> {
        if !self.seen {
            self.seen = true;
            return Ok(qrier_transport::TransportEvent::PeerSeen {
                addr: qrier_transport::PeerAddr::new(9, vec![1]),
                ephemeral: [0xcc; 16],
            });
        }
        core::future::pending().await
    }

    async fn connect(
        &self,
        _addr: &qrier_transport::PeerAddr,
    ) -> Result<Box<dyn qrier_transport::LinkIo>, qrier_transport::TransportError> {
        Err(qrier_transport::TransportError::Unreachable)
    }
}

/// Події ядра доходять до `on_event`, а кінець циклу вузла без блокування — до `on_stopped`.
#[tokio::test(flavor = "current_thread")]
async fn core_events_and_the_end_of_the_node_reach_the_hooks() {
    let temp = TempDir::new("session hooks");
    let fail = Arc::new(AtomicBool::new(false));
    let failing = Arc::clone(&fail);
    let mut config = config(temp.path(), false);
    config.transports = Arc::new(move |_| {
        let fake = Fake {
            seen: false,
            fail_on_start: failing.load(Ordering::Relaxed),
        };
        Ok((vec![Box::new(fake)], None))
    });
    let (events, stopped) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (on_event, on_stopped) = (Arc::clone(&events), Arc::clone(&stopped));
    let hooks = SessionHooks {
        on_open: Arc::new(|| {}),
        on_event: Arc::new(move |event| {
            if matches!(event, qrier_core::run::CoreEvent::PeerSeen { .. }) {
                on_event.fetch_add(1, Ordering::SeqCst);
            }
        }),
        on_stopped: Arc::new(move || {
            on_stopped.fetch_add(1, Ordering::SeqCst);
        }),
    };
    let session = Session::new(config, hooks);
    session
        .create(pin("111111"), ProfileSize::M256, true, |_, _| {})
        .await
        .unwrap();
    for _ in 0..200 {
        if events.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(events.load(Ordering::SeqCst), 1, "PeerSeen дійшла");
    session.lock().await.unwrap();
    assert_eq!(
        stopped.load(Ordering::SeqCst),
        0,
        "блокування — не кінець циклу"
    );

    fail.store(true, Ordering::Relaxed);
    session.unlock(pin("111111")).await.unwrap();
    for _ in 0..200 {
        if stopped.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(stopped.load(Ordering::SeqCst), 1, "цикл закінчився сам");
    session.lock().await.unwrap();
}

/// Знахідка №12 (2026-11-18): два `set_pin` поспіль без очікування першого серіалізуються замком сесії
/// — обидва записи є, жоден не затер іншого; PIN відкритого профілю відкриває той самий профіль. Новий PIN,
/// що вже відкриває запис (зокрема цей профіль), — та сама відповідь, що й неправильний PIN.
#[tokio::test(flavor = "current_thread")]
async fn concurrent_set_pin_calls_are_serialized_and_never_touch_the_open_profile() {
    let w = world("session concurrent add pin", false);
    create(&w, true).await.unwrap();
    let real = w.session.unlocked().await.unwrap().core.node_id();
    let (second, nuke) = tokio::join!(
        w.session
            .set_pin(SlotKind::Profile, pin("111111"), pin("999999")),
        w.session
            .set_pin(SlotKind::Nuke, pin("111111"), pin("000000")),
    );
    second.unwrap();
    nuke.unwrap();
    // Той самий вид — заміна (ADR-0096), тож тут — PIN цього профілю й PIN іншого виду.
    for (kind, taken) in [
        (SlotKind::Profile, "111111"),
        (SlotKind::Nuke, "999999"),
        (SlotKind::Profile, "000000"),
    ] {
        let result = w.session.set_pin(kind, pin("111111"), pin(taken)).await;
        assert!(
            matches!(result, Err(SessionError::WrongPin)),
            "{taken}: {result:?}"
        );
    }
    w.session.lock().await.unwrap();
    w.session.unlock(pin("999999")).await.unwrap();
    let second = w.session.unlocked().await.unwrap().core.node_id();
    assert_ne!(second, real, "PIN другого профілю відкриває інший профіль");
    w.session.lock().await.unwrap();
    w.session.unlock(pin("111111")).await.unwrap();
    assert_eq!(
        w.session.unlocked().await.unwrap().core.node_id(),
        real,
        "PIN першого профілю — той самий профіль"
    );
    w.session.lock().await.unwrap();
    // PIN стирання записано: він знищує профіль і відкриває новий.
    w.session.unlock(pin("000000")).await.unwrap();
    let fresh = w.session.unlocked().await.unwrap().core.node_id();
    assert_ne!(fresh, real);
    w.session.lock().await.unwrap();
    assert!(matches!(
        w.session.unlock(pin("111111")).await,
        Err(SessionError::WrongPin)
    ));
}

/// Мітки часу всього в каталозі даних, разом із самими каталогами: (шлях, створення, зміна, доступ). Створення
/// — лише на Windows: на Linux і Android час народження (`btime`) змінити не можна (ADR-0077). Журнали SQLite
/// (`-wal`, `-shm`) живуть лише поки профіль відкрито й змінюються з кожним записом — їх пропущено.
fn stamps(
    dir: &Path,
) -> Vec<(
    String,
    Option<std::time::SystemTime>,
    std::time::SystemTime,
    std::time::SystemTime,
)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let name = path.to_string_lossy().into_owned();
        if name.ends_with("-wal") || name.ends_with("-shm") {
            continue;
        }
        let metadata = std::fs::metadata(&path).unwrap();
        if metadata.is_dir() {
            stack.extend(
                std::fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        }
        let created = if cfg!(windows) {
            Some(metadata.created().unwrap())
        } else {
            None
        };
        out.push((
            name,
            created,
            metadata.modified().unwrap(),
            metadata.accessed().unwrap(),
        ));
    }
    out
}

/// Усі мітки однакові в усіх файлах і каталогах: ні порядок створення, ні час операцій не видно. Поки профіль
/// відкрито, час доступу відкритої бази веде ОС (Linux `relatime` оновлює його на першому читанні), тож він
/// перевіряється лише після блокування (`open = false`).
/// Решта файлів (слоти, секрети) і поки профіль відкрито мають той самий момент доступу: операція з PIN читає
/// їх, а потім заморожує знову; на каталоги й відкриті бази це не поширюється.
fn assert_one_moment(dir: &Path, state: &str, open: bool) {
    let all = stamps(dir);
    let (_, created, modified, _) = all[0].clone();
    for (path, c, m, a) in &all {
        assert_eq!(*m, modified, "{state}: час зміни {path}");
        if !open {
            assert_eq!(*a, modified, "{state}: час доступу {path}");
        }
        if open && !Path::new(path).is_dir() && !path.ends_with(".qdb") {
            assert_eq!(
                *a, modified,
                "{state}: час доступу {path}, профіль відкрито"
            );
        }
        if let (Some(c), Some(created)) = (c, created) {
            assert_eq!(*c, created, "{state}: час створення {path}");
            assert_eq!(*c, modified, "{state}: створення = зміна, {path}");
        }
    }
    assert!(
        all.len() >= 6,
        "{state}: каталог даних, профіль, два .qdb, слоти, секрети: {all:?}"
    );
}

/// Знахідка №16 (власник, Windows 11): «Створено» двох файлів профілю різнилося на секунду й видавало, котрий
/// створено другим. Тепер усі три мітки (на Windows — і час створення) однакові в усіх файлах і каталогах даних
/// у чотирьох станах — без другого профілю, з ним, після заміни з першого й після заміни з другого — і
/// лишаються такими після розблокування й PIN стирання (ADR-0077, ревізія 2026-11-19).
#[tokio::test(flavor = "current_thread")]
async fn every_file_and_directory_keeps_one_frozen_moment() {
    let w = world("session frozen times", true);
    create(&w, false).await.unwrap();
    w.session.lock().await.unwrap();
    let data = w.temp.path();
    assert_one_moment(data, "без другого профілю", false);

    w.session.unlock(pin("111111")).await.unwrap();
    assert_one_moment(data, "розблоковано", true);
    w.session
        .set_pin(SlotKind::Profile, pin("111111"), pin("999999"))
        .await
        .unwrap();
    assert_one_moment(data, "другий профіль, ще відкрито", true);
    w.session.lock().await.unwrap();
    assert_one_moment(data, "з другим профілем", false);

    w.session.unlock(pin("111111")).await.unwrap();
    w.session
        .set_pin(SlotKind::Profile, pin("111111"), pin("888888"))
        .await
        .unwrap();
    w.session
        .set_pin(SlotKind::Nuke, pin("111111"), pin("777777"))
        .await
        .unwrap();
    assert_one_moment(data, "PIN стирання, ще відкрито", true);
    w.session.lock().await.unwrap();
    assert_one_moment(data, "після заміни з X", false);

    w.session.unlock(pin("888888")).await.unwrap();
    w.session
        .set_pin(SlotKind::Profile, pin("888888"), pin("555555"))
        .await
        .unwrap();
    w.session.lock().await.unwrap();
    assert_one_moment(data, "після заміни з Y", false);

    // Зміна власного PIN (ADR-0101) — з X і з Y; мітки ті самі.
    for (old, new) in [("888888", "121212"), ("555555", "343434")] {
        w.session.unlock(pin(old)).await.unwrap();
        w.session.change_pin(pin(old), pin(new)).await.unwrap();
        assert_one_moment(data, &format!("зміна PIN {old}, ще відкрито"), true);
        w.session.lock().await.unwrap();
        assert_one_moment(data, &format!("після зміни PIN {old}"), false);
        assert!(
            w.session.unlock(pin(old)).await.is_err(),
            "{old}: старий PIN"
        );
        w.session.unlock(pin(new)).await.unwrap();
        w.session.lock().await.unwrap();
    }
    assert!(
        w.session.unlock(pin("000000")).await.is_err(),
        "неправильний PIN"
    );
    assert_one_moment(data, "після невдалої спроби", false);
}
