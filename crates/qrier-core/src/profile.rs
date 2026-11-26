//! Профіль: створення, відкриття за PIN, два рівноправні профілі й PIN стирання, стирання (ADR-0072,
//! ADR-0025, ADR-0098).
//!
//! Pepper лежить у [`SecretStore`], а не поруч із профілем. Відкриття однакове для всіх записів:
//! - **Profile** — профіль. Їх буває два, вони рівноправні: кожен відкривається своїм PIN, кожен може
//!   замінити інший ([`replace_other`]) і записати PIN стирання ([`set_nuke`]). Котрий справжній, знає
//!   лише людина. Ключ тегів першого контакту обох виводиться однаково з pepper і ключа бази;
//! - **Nuke** — спершу знищуються секрети в keystore, потім файли профілю (вимоги 4 і 11
//!   `docs/plan-core.md`), і створюється новий порожній профіль того самого розміру з цим PIN. Зовні це
//!   звичайне відкриття.
//!
//! Будь-яка відмова відкриття — однакова [`CoreError::WrongPin`], зокрема для файлу слотів версії 1.

use std::path::{Path, PathBuf};

use qrier_crypto::kdf::derive_key;
use qrier_crypto::{NodeId, ProfileKey, SlotFile, SlotKind, SlotParams, TagKey, Unlocked};
use qrier_keystore::{KeystoreError, SecretStore, Secrets};
use qrier_store::failpoint;
use qrier_store::{Limits, ProfileDir, ProfileSize, Store, StoreError};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::NodeError;
use crate::fingerprint;
use crate::node::{Node, NodeParams, provision};

/// Найменша довжина PIN (вимога 3 `docs/plan-core.md`, ADR-0013).
pub const MIN_PIN_LEN: usize = 6;

/// Контекст KDF секрету карток профілю — однаковий для обох профілів (ADR-0098). З нього вузол виводить ключ
/// `route_hint` і ключ першого контакту кожної одноразової картки (ADR-0102). Сам секрет у картках не
/// з'являється. Попередні контексти давали ключ першого контакту, що лежав у кожній картці версії 1:
/// `"qrier 2026-11-19 first-contact tag key v2"` (обидва профілі) і ще раніше
/// `"qrier 2026-11-10 duress first-contact tag key v1"` (лише decoy). Новий контекст — щоб із ключа, який
/// роздано в старих картках, не виводився жоден нинішній.
const CONTEXT_CARD_SECRET: &str = "qrier 2026-11-25 card secret v3";

/// Секрет карток профілю: з pepper і ключа його бази, ніде не зберігається.
fn first_contact_key(pepper: &[u8; 32], profile_key: &ProfileKey) -> TagKey {
    TagKey::from_bytes(&derive_key(
        CONTEXT_CARD_SECRET,
        &[pepper, profile_key.as_bytes()],
    ))
}

/// Розмір профілю.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    /// Справжній розмір (ADR-0025).
    Standard(ProfileSize),
    /// Малий файл заданої довжини: лише тести й симулятор.
    #[cfg(feature = "test-support")]
    Test(u64),
}

/// Помилка ядра.
#[derive(Debug)]
#[non_exhaustive]
pub enum CoreError {
    /// PIN не відкриває профіль, або профілю чи секретів немає: зовні причини не розрізняються.
    WrongPin,
    /// PIN коротший за [`MIN_PIN_LEN`].
    ShortPin,
    /// Вузол.
    Node(NodeError),
    /// Сховище секретів.
    Keystore(KeystoreError),
    /// Сховище.
    Store(StoreError),
    /// Криптографія.
    Crypto(qrier_crypto::CryptoError),
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongPin => f.write_str("PIN не відкриває профіль"),
            Self::ShortPin => write!(f, "PIN має містити щонайменше {MIN_PIN_LEN} символів"),
            Self::Node(error) => write!(f, "{error}"),
            Self::Keystore(error) => write!(f, "секрети: {error}"),
            Self::Store(error) => write!(f, "сховище: {error}"),
            Self::Crypto(error) => write!(f, "криптографія: {error}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<NodeError> for CoreError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<KeystoreError> for CoreError {
    fn from(error: KeystoreError) -> Self {
        Self::Keystore(error)
    }
}

impl From<StoreError> for CoreError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<qrier_crypto::CryptoError> for CoreError {
    fn from(error: qrier_crypto::CryptoError) -> Self {
        Self::Crypto(error)
    }
}

fn check_pin(pin: &[u8]) -> Result<(), CoreError> {
    if pin.len() < MIN_PIN_LEN {
        return Err(CoreError::ShortPin);
    }
    Ok(())
}

fn create_dir<R: CryptoRng + ?Sized>(
    path: &Path,
    size: Size,
    slots: &SlotFile,
    key: &ProfileKey,
    rng: &mut R,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<ProfileDir, CoreError> {
    match size {
        Size::Standard(size) => Ok(ProfileDir::create_with_progress(
            path, key, size, slots, rng, progress,
        )?),
        #[cfg(feature = "test-support")]
        Size::Test(file_len) => {
            let dir = ProfileDir::create_raw_with_progress(
                path,
                key.as_bytes(),
                file_len,
                rng,
                progress,
            )?;
            dir.write_slots(slots, rng)?;
            Ok(dir)
        }
    }
}

/// Створює профіль: профільний запис із цим PIN, ідентичність, пул pre-key. Секрети записуються
/// останніми: без них профіль не відкривається, тож невдале створення видно одразу. Повертає `node_id`.
///
/// # Помилки
///
/// [`CoreError::ShortPin`]; помилки сховища, криптографії, keystore (зокрема
/// [`KeystoreError::Exists`], якщо секрети цього профілю вже записано).
pub fn create<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    size: Size,
    params: SlotParams,
    pin: &[u8],
    now: u64,
    rng: &mut R,
) -> Result<NodeId, CoreError> {
    create_with_progress(path, secrets, size, params, pin, now, rng, &mut |_, _| {})
}

/// Те саме, що [`create`], із поступом запису файлів: `progress(записано, усього)` після кожної порції
/// (вимога Я2 `docs/plan-ui.md`: на десктопі 2·`S` = 4 ГіБ пишуться хвилини). Argon2 іде раніше за запис
/// і поступу не має.
///
/// # Помилки
///
/// Як [`create`].
#[allow(clippy::too_many_arguments)] // Ті самі аргументи, що в `create`, і поступ.
pub fn create_with_progress<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    size: Size,
    params: SlotParams,
    pin: &[u8],
    now: u64,
    rng: &mut R,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<NodeId, CoreError> {
    check_pin(pin)?;
    let mut pepper = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *pepper);
    let (slots, session) = SlotFile::create(pin, &pepper, params, rng)?;
    let dir = create_dir(path, size, &slots, session.profile_key(), rng, progress)?;
    let mut store = dir.open_store(session.profile_key(), Limits::default(), now)?;
    // Ключ першого контакту виводиться (ADR-0098); випадковий ключ `provision` лягає в другу половину
    // секретів keystore лише заради незмінного формату (64 байти) і ніде не використовується.
    let unused = provision_with_fingerprint(&mut store, rng)?;
    let node_id = store.identity()?.ok_or(NodeError::NoIdentity)?.node_id();
    store.close(now)?;
    secrets.save(&Secrets::new(&pepper, unused.as_bytes()))?;
    Ok(node_id)
}

/// Ідентичність, пул pre-key і свій відбиток (ADR-0075): відбиток рахується тут раз (Argon2id, 64 МіБ,
/// близько 0,1 с; створення й так чекає Argon2id PIN) і далі береться зі сховища.
fn provision_with_fingerprint<R: CryptoRng + ?Sized>(
    store: &mut Store,
    rng: &mut R,
) -> Result<TagKey, CoreError> {
    let unused = provision(store, rng)?;
    let node_id = store.identity()?.ok_or(NodeError::NoIdentity)?.node_id();
    let own = fingerprint::compute(&node_id).map_err(NodeError::Crypto)?;
    store.set_fingerprint(&node_id, &own.to_bits())?;
    Ok(unused)
}

/// Чи є за шляхом завершений профіль (без PIN і без читання вмісту): інтерфейс обирає між екранами
/// створення й розблокування.
#[must_use]
pub fn exists(path: &Path) -> bool {
    ProfileDir::is_created(path)
}

/// Відкритий профіль.
pub struct Opened {
    /// Вузол над сховищем профілю.
    pub node: Node,
    /// Каталог профілю: для заміни другого профілю, PIN стирання і стирання.
    pub path: PathBuf,
    /// Позиція запису відкритого профілю у файлі слотів: дії з поточним PIN мають відкривати саме його.
    pub slot: u8,
}

/// Відкриває профіль за PIN. Обидва профілі відкриваються однаково; `Nuke` стирає профіль і відкриває
/// новий порожній (див. модуль) із параметрами Argon2 `slot_params`.
///
/// # Помилки
///
/// [`CoreError::WrongPin`] для будь-якої відмови розблокування; помилки сховища й вузла.
pub fn open<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    pin: &[u8],
    slot_params: SlotParams,
    params: NodeParams,
    now: u64,
    rng: &mut R,
) -> Result<Opened, CoreError> {
    check_pin(pin)?;
    let keys = secrets.load().map_err(|_| CoreError::WrongPin)?;
    let mut dir = ProfileDir::open(path, rng).map_err(|_| CoreError::WrongPin)?;
    let slots = dir.read_slots().map_err(|_| CoreError::WrongPin)?;
    let session = slots
        .unlock(pin, keys.pepper())
        .map_err(|_| CoreError::WrongPin)?;
    let node = match session.kind() {
        SlotKind::Profile => {
            // Заміну перервав збій після точки фіксації: файлу за ключем ще немає, а `claim` указує на
            // інший файл — доробити. Якщо файл за ключем є, `take_spare` нічого не робить; якщо немає ні
            // його, ні файлу `claim` — далі та сама відповідь, що на неправильний PIN.
            match dir.take_spare(session.claim(), session.profile_key(), rng) {
                Ok(()) | Err(StoreError::NoProfile) => {}
                Err(error) => return Err(error.into()),
            }
            let mut store = open_own(&dir, &session, now)?;
            if store.identity()?.is_none() {
                // Збій між `take_spare` і особою під час заміни: перше відкриття її доробляє.
                provision_with_fingerprint(&mut store, rng)?;
            }
            Node::new(
                store,
                first_contact_key(keys.pepper(), session.profile_key()),
                params,
                now,
                rng,
            )?
        }
        SlotKind::Nuke => {
            let file_len = dir.file_len()?;
            secrets.destroy()?;
            dir.wipe()?;
            let size = ProfileSize::from_file_len(file_len)
                .map(Size::Standard)
                .unwrap_or_else(|| test_size(file_len));
            create(path, secrets, size, slot_params, pin, now, rng)?;
            return open(path, secrets, pin, slot_params, params, now, rng);
        }
    };
    Ok(Opened {
        node,
        path: path.to_path_buf(),
        slot: session.slot(),
    })
}

/// Сховище слоту. Запис, для якого немає файлу профілю (втрачений файл, запис без доробленої заміни й без
/// файлу `claim`), відповідає так само, як неправильний PIN: той самий код помилки, а час — та сама
/// одна Argon2id і вісім спроб AEAD плюс одна перевірка імені файлу (ADR-0072, знахідка №12).
fn open_own(dir: &ProfileDir, session: &Unlocked, now: u64) -> Result<Store, CoreError> {
    match dir.open_store(session.profile_key(), Limits::default(), now) {
        Err(StoreError::NoProfile) => Err(CoreError::WrongPin),
        other => Ok(other?),
    }
}

#[cfg(feature = "test-support")]
fn test_size(file_len: u64) -> Size {
    Size::Test(file_len)
}

#[cfg(not(feature = "test-support"))]
fn test_size(_file_len: u64) -> Size {
    Size::Standard(ProfileSize::PHONE)
}

/// Сесія запису, з якого діє людина: PIN має відкривати профіль, і саме той, що відкрито зараз
/// (`open_slot`; `None` — без відкритого профілю, як у `qrier-cli`). PIN другого профілю, введений у
/// першому, відповідає як неправильний: інакше заміна знищила б відкритий профіль.
fn acting(
    dir: &ProfileDir,
    secrets: &dyn SecretStore,
    open_slot: Option<u8>,
    current_pin: &[u8],
) -> Result<(SlotFile, Unlocked, Zeroizing<[u8; 32]>), CoreError> {
    let keys = secrets.load().map_err(|_| CoreError::WrongPin)?;
    let slots = dir.read_slots().map_err(|_| CoreError::WrongPin)?;
    let session = slots
        .unlock(current_pin, keys.pepper())
        .map_err(|_| CoreError::WrongPin)?;
    if session.kind() != SlotKind::Profile || open_slot.is_some_and(|slot| slot != session.slot()) {
        return Err(CoreError::WrongPin);
    }
    Ok((slots, session, Zeroizing::new(*keys.pepper())))
}

/// Замінює другий профіль (ADR-0098): однаково з будь-якого профілю. Другий профіль знищується
/// безповоротно, на його місці — новий порожній профіль із новим PIN; цей профіль і його PIN не
/// змінюються. Порядок:
/// 1. новий запис на позиції другого профілю у файлі слотів — **точка фіксації**: до неї діє старий PIN
///    другого профілю, після неї — лише новий;
/// 2. інший файл забирається під новий профіль (`take_spare`: початок затирається, нова порожня база,
///    нове ім'я);
/// 3. у новому профілі одразу створюється особа, тож його перше відкриття нічого не пише понад повторне.
///
/// Якщо збій перервав кроки 2–3, їх доробляє перше відкриття нового PIN (`claim`).
///
/// # Помилки
///
/// [`CoreError::ShortPin`] для нового PIN; [`CoreError::WrongPin`], якщо `current_pin` не відкриває
/// профіль `open_slot`; помилки криптографії (зокрема новий PIN уже відкриває цей профіль чи запис
/// стирання) і сховища.
pub fn replace_other<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    open_slot: Option<u8>,
    current_pin: &[u8],
    new_pin: &[u8],
    rng: &mut R,
) -> Result<(), CoreError> {
    check_pin(new_pin)?;
    let mut dir = ProfileDir::open(path, rng).map_err(|_| CoreError::WrongPin)?;
    let (mut slots, session, pepper) = acting(&dir, secrets, open_slot, current_pin)?;
    let claim = dir.spare_name(session.profile_key())?;
    let key = slots.replace_peer(&session, new_pin, &pepper, &claim, rng)?;
    dir.write_slots(&slots, rng)?;
    dir.take_spare(&claim, &key, rng)?;
    // Час файлів не змінюється: момент створення нового профілю — час файлу, той самий, що в іншого
    // (ADR-0077). `now` на сховище не впливає.
    let mut store = dir.open_store(&key, Limits::default(), 0)?;
    if store.identity()?.is_none() {
        provision_with_fingerprint(&mut store, rng)?;
    }
    failpoint("provision:before_close");
    store.close(0)?;
    Ok(())
}

/// Записує PIN стирання (ADR-0098): однаково з будь-якого профілю. Якщо PIN стирання вже є, новий займає
/// його місце, а старий більше нічого не відкриває. Файлів профілів не чіпає; точка фіксації — запис
/// файлу слотів.
///
/// # Помилки
///
/// Як [`replace_other`]; новий PIN не може відкривати жоден профіль.
pub fn set_nuke<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    open_slot: Option<u8>,
    current_pin: &[u8],
    new_pin: &[u8],
    rng: &mut R,
) -> Result<(), CoreError> {
    check_pin(new_pin)?;
    let dir = ProfileDir::open(path, rng).map_err(|_| CoreError::WrongPin)?;
    let (mut slots, session, pepper) = acting(&dir, secrets, open_slot, current_pin)?;
    slots.set_nuke(&session, new_pin, &pepper, rng)?;
    dir.write_slots(&slots, rng)?;
    Ok(())
}

/// Змінює PIN профілю, який відкриває `current_pin` (ADR-0101): однаково з будь-якого профілю. Переписує лише
/// власний запис у файлі слотів, зберігаючи його вміст (ключ профілю, позиції); файли профілів, інший профіль
/// і PIN стирання не змінюються. Точка фіксації — заміна файлу слотів (атомарне перейменування): збій до неї
/// лишає старий PIN, після неї — новий.
///
/// # Помилки
///
/// [`CoreError::ShortPin`] для нового PIN; [`CoreError::WrongPin`], якщо `current_pin` не відкриває профіль
/// `open_slot`; помилки криптографії (зокрема новий PIN уже відкриває якийсь запис — `PinInUse`) і сховища.
pub fn change_pin<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    open_slot: Option<u8>,
    current_pin: &[u8],
    new_pin: &[u8],
    rng: &mut R,
) -> Result<(), CoreError> {
    check_pin(new_pin)?;
    let dir = ProfileDir::open(path, rng).map_err(|_| CoreError::WrongPin)?;
    let (mut slots, mut session, pepper) = acting(&dir, secrets, open_slot, current_pin)?;
    slots.change_pin(&mut session, new_pin, &pepper, rng)?;
    dir.write_slots(&slots, rng)?;
    Ok(())
}

/// Стирає профіль: спершу секрети в keystore, потім файли (вимоги 4 і 11).
///
/// # Помилки
///
/// Помилки keystore і сховища.
pub fn wipe<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    rng: &mut R,
) -> Result<(), CoreError> {
    secrets.destroy()?;
    let dir = ProfileDir::open(path, rng)?;
    dir.wipe()?;
    Ok(())
}
