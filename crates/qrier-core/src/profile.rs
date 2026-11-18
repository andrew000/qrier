//! Профіль: створення, відкриття за PIN, слоти normal/duress/nuke, стирання (ADR-0072, ADR-0025).
//!
//! Секрети профілю — pepper і ключ тегів першого контакту — лежать у [`SecretStore`], а не поруч із
//! профілем. Відкриття однаково для всіх слотів:
//! - **Normal** — справжній профіль;
//! - **Duress** — окрема база в другому файлі; при першому відкритті вона дістає нову ідентичність і
//!   виглядає як свіжа установка (порожній decoy, рішення власника 2026-11-10). Ключ тегів першого
//!   контакту decoy виводиться з pepper і ключа його бази, тож ніде не зберігається й не пов'язаний зі
//!   справжнім;
//! - **Nuke** — спершу знищуються секрети в keystore, потім файли профілю (вимоги 4 і 11
//!   `docs/plan-core.md`), і створюється новий порожній профіль того самого розміру з цим PIN як
//!   `Normal`. Зовні це звичайне відкриття.
//!
//! Будь-яка відмова відкриття — однакова [`CoreError::WrongPin`].

use std::path::{Path, PathBuf};

use qrier_crypto::kdf::derive_key;
use qrier_crypto::{NodeId, ProfileKey, SlotFile, SlotKind, SlotParams, TagKey, Unlocked};
use qrier_keystore::{KeystoreError, SecretStore, Secrets};
use qrier_store::{Limits, ProfileDir, ProfileSize, Store, StoreError};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::NodeError;
use crate::node::{Node, NodeParams, provision};

/// Найменша довжина PIN (вимога 3 `docs/plan-core.md`, ADR-0013).
pub const MIN_PIN_LEN: usize = 6;

/// Контекст KDF для ключа тегів першого контакту decoy-профілю.
const CONTEXT_DURESS_FIRST_CONTACT: &str = "qrier 2026-11-10 duress first-contact tag key v1";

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

/// Створює профіль: слот `Normal` із цим PIN, ідентичність, пул pre-key. Секрети записуються останніми:
/// без них профіль не відкривається, тож невдале створення видно одразу. Повертає `node_id`.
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
    let first_contact = provision(&mut store, rng)?;
    let node_id = store.identity()?.ok_or(NodeError::NoIdentity)?.node_id();
    store.close(now)?;
    secrets.save(&Secrets::new(&pepper, first_contact.as_bytes()))?;
    Ok(node_id)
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
    /// Каталог профілю: для додавання PIN і стирання.
    pub path: PathBuf,
}

/// Відкриває профіль за PIN. `Normal` і `Duress` відкриваються однаково; `Nuke` стирає профіль і
/// відкриває новий порожній (див. модуль) із параметрами Argon2 `slot_params`.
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
        SlotKind::Normal => {
            let store = open_own(&dir, &session, now)?;
            Node::new(
                store,
                TagKey::from_bytes(keys.first_contact()),
                params,
                now,
                rng,
            )?
        }
        SlotKind::Duress => {
            // Заміну PIN примусу перервав збій після точки фіксації: decoy ще на запасному файлі.
            if let Some(spare) = session.spare() {
                match dir.take_spare(spare, session.profile_key(), rng) {
                    Ok(()) | Err(StoreError::NoProfile) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let mut store = open_own(&dir, &session, now)?;
            if store.identity()?.is_none() {
                // Порожній decoy: перше відкриття робить його свіжою установкою.
                provision(&mut store, rng)?;
            }
            let first_contact = derive_key(
                CONTEXT_DURESS_FIRST_CONTACT,
                &[keys.pepper(), session.profile_key().as_bytes()],
            );
            Node::new(store, TagKey::from_bytes(&first_contact), params, now, rng)?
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
    })
}

/// Сховище слоту. Запис, для якого немає файлу профілю (старий PIN примусу після заміни decoy,
/// втрачений файл), відповідає так само, як неправильний PIN: той самий код помилки, а час — та сама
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

/// Записує PIN `Duress` або `Nuke` профілю, відкритого PIN `Normal` (ADR-0096). Кожного виду — один:
/// новий займає місце старого, а старий PIN більше нічого не відкриває.
///
/// Порядок:
/// 1. новий запис у файлі слотів — **точка фіксації**: до неї діє старий PIN, після неї — лише новий;
/// 2. для `Duress` — запасний файл забирається під новий decoy (початок затирається, нова порожня
///    база, нове ім'я), і в decoy одразу створюється особа. Якщо збій перервав цей крок, його доробить
///    перше відкриття PIN примусу;
/// 3. якщо файл слотів створено до ADR-0096, перший новий PIN звільняє **всі** старі додаткові PIN
///    (рішення власника, Л1), а для `Nuke` — ще й затирає запасний файл.
///
/// # Помилки
///
/// [`CoreError::WrongPin`], якщо `normal_pin` не відкриває слот `Normal`; помилки криптографії
/// (зокрема новий PIN уже відкриває інший запис) і сховища.
pub fn add_pin<R: CryptoRng + ?Sized>(
    path: &Path,
    secrets: &dyn SecretStore,
    normal_pin: &[u8],
    kind: SlotKind,
    new_pin: &[u8],
    rng: &mut R,
) -> Result<(), CoreError> {
    check_pin(new_pin)?;
    let keys = secrets.load().map_err(|_| CoreError::WrongPin)?;
    let mut dir = ProfileDir::open(path, rng).map_err(|_| CoreError::WrongPin)?;
    let mut slots = dir.read_slots().map_err(|_| CoreError::WrongPin)?;
    let session = slots
        .unlock(normal_pin, keys.pepper())
        .map_err(|_| CoreError::WrongPin)?;
    if session.kind() != SlotKind::Normal {
        return Err(CoreError::WrongPin);
    }
    let spare = dir.spare_name(session.profile_key())?;
    let added = slots.set_slot(&session, new_pin, keys.pepper(), kind, &spare, rng)?;
    dir.write_slots(&slots, rng)?;
    if kind == SlotKind::Duress {
        dir.take_spare(&spare, added.key(), rng)?;
        // Особа decoy і рядок часу створення — зараз, а не при першому відкритті PIN примусу: перше
        // відкриття тоді нічого не пише й за часом таке саме, як повторне (рішення власника 2026-11-18).
        // Час файлів не змінюється: момент створення decoy — час запасного файлу, а він той самий, що в
        // справжнього (ADR-0077). `now` на сховище не впливає.
        let mut store = dir.open_store(added.key(), Limits::default(), 0)?;
        if store.identity()?.is_none() {
            provision(&mut store, rng)?;
        }
        store.close(0)?;
    } else if added.cleared() {
        dir.scrub_spare(session.profile_key(), rng)?;
    }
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
