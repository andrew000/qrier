//! Життєвий цикл профілю для інтерфейсів (гілка `core-session`, план етапу 2): `NoProfile` → `Locked` →
//! `Unlocked`, один профіль на об'єкт. Сюди переїхало те, що спершу жило у `qrier-desktop` (`app.rs`), щоб
//! десктоп і Android-застосунок мали той самий код створення, розблокування, блокування, знищення й
//! додавання PIN, а не дві копії з окремими тестами.
//!
//! Команди життєвого циклу — вільні функції [`crate::profile`] у блокувальному потоці tokio (Argon2, запис
//! 2·`S`), тож потік інтерфейсу не блокується. PIN приходить у [`Zeroizing`] і назад не повертається
//! ніколи. Будь-яка відмова PIN — однакова [`SessionError::WrongPin`] (ADR-0072); дії обох профілів однакові
//! (ADR-0098).
//!
//! Подій інтерфейсу модуль не знає: події ядра йдуть у [`SessionHooks::on_event`], а перетворення в події
//! вікна лишається інтерфейсу.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use qrier_crypto::SlotKind;
use qrier_keystore::{KeystoreError, Kind, SecretStore};
use qrier_store::ProfileSize;
use qrier_transport::{DynTransport, Presence};
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::api::{ApiError, Core};
use crate::node::{APP_POW, NodeParams};
use crate::profile::{self, CoreError, MIN_PIN_LEN, Size};
use crate::run::{CoreEvent, MIN_REMEET_HIGH, MIN_REMEET_LOW, REMEET, RunConfig};
use qrier_crypto::SlotParams;

/// Ознака транспорту «чув хоч один анонс mDNS, включно з власним» (ADR-0084): ставить транспорт, читає
/// інтерфейс для підказки про брандмауер.
pub type Heard = Arc<AtomicBool>;

/// Транспорти вузла й ознака [`Heard`], якщо транспорт її дає.
pub type TransportSet = (Vec<Box<dyn DynTransport>>, Option<Heard>);

/// Звідки беруться транспорти: у застосунку — LAN, у тестах — порожньо. Текст помилки — для людини.
pub type Transports = Arc<dyn Fn(Presence) -> Result<TransportSet, String> + Send + Sync>;

/// Keystore ОС за шляхом секретів: на десктопі — [`qrier_keystore::system`] (DPAPI, Secret Service); на
/// Android — адаптер над Android Keystore (план етапу 2).
pub type SystemSecrets =
    Arc<dyn Fn(&Path) -> Result<Box<dyn SecretStore>, KeystoreError> + Send + Sync>;

/// Умови сесії.
#[derive(Clone)]
pub struct SessionConfig {
    /// Каталог даних застосунку: профіль, файл секретів або ключ keystore ОС.
    pub dir: PathBuf,
    /// Розмір нового профілю замість вибраного користувачем: лише тести.
    pub size_override: Option<Size>,
    /// Параметри Argon2id (ADR-0013); у тестах — найменші.
    pub slot_params: SlotParams,
    /// Транспорти.
    pub transports: Transports,
    /// Keystore ОС.
    pub system_secrets: SystemSecrets,
}

impl SessionConfig {
    /// Умови з keystore ОС [`qrier_keystore::system`].
    #[must_use]
    pub fn new(
        dir: PathBuf,
        size_override: Option<Size>,
        slot_params: SlotParams,
        transports: Transports,
    ) -> Self {
        Self {
            dir,
            size_override,
            slot_params,
            transports,
            system_secrets: Arc::new(qrier_keystore::system),
        }
    }

    /// Каталог профілю.
    #[must_use]
    pub fn profile(&self) -> PathBuf {
        self.dir.join("profile")
    }

    /// Шлях секретів keystore ОС: файл DPAPI під Windows, ключ елемента Secret Service під Linux.
    #[must_use]
    pub fn system_secrets_path(&self) -> PathBuf {
        self.dir.join("secrets")
    }

    /// Запасний файл секретів; його наявність означає, що профіль створено з ним.
    #[must_use]
    pub fn insecure_secrets_path(&self) -> PathBuf {
        self.dir.join("secrets.insecure")
    }

    fn system(&self) -> Result<Box<dyn SecretStore>, KeystoreError> {
        (self.system_secrets)(&self.system_secrets_path())
    }

    /// Каталог даних і файли секретів поруч із профілем дістають той самий заморожений момент, що й файли
    /// профілю (ADR-0077, знахідка №16): інакше їхні мітки (на Windows — і час створення) видавали б час
    /// створення й останніх операцій. Помилка тут операції не зриває: профіль уже записано.
    fn freeze_data_dir(&self) {
        let Ok(time) = qrier_store::frozen_time(&self.profile()) else {
            return;
        };
        // Каталог профілю й файли в ньому: відкриття, навіть невдале, читає каталог і файл слотів.
        let _ = qrier_store::refreeze_dir(&self.profile());
        for path in [self.system_secrets_path(), self.insecure_secrets_path()] {
            if path.is_file() {
                let _ = qrier_store::freeze(&path, time);
            }
        }
        let _ = qrier_store::freeze(&self.dir, time);
    }
}

/// Що інтерфейс дізнається про відкритий вузол.
#[derive(Clone)]
pub struct SessionHooks {
    /// Профіль відкрито, вузол ще не почав подій: інтерфейс скидає те, що знав про попередній вузол.
    pub on_open: Arc<dyn Fn() + Send + Sync>,
    /// Подія ядра.
    pub on_event: Arc<dyn Fn(&CoreEvent) + Send + Sync>,
    /// Канал подій закрився без блокування: цикл вузла закінчився сам.
    pub on_stopped: Arc<dyn Fn() + Send + Sync>,
}

impl SessionHooks {
    /// Без жодної реакції: тести й консоль.
    #[must_use]
    pub fn none() -> Self {
        Self {
            on_open: Arc::new(|| {}),
            on_event: Arc::new(|_| {}),
            on_stopped: Arc::new(|| {}),
        }
    }
}

/// Помилка команди життєвого циклу.
#[derive(Debug)]
pub enum SessionError {
    /// PIN не підходить: однаково для будь-якої причини (ADR-0072).
    WrongPin,
    /// PIN закороткий.
    ShortPin,
    /// Команда не підходить до стану сесії.
    State,
    /// Keystore ОС недоступний; текст — для людини.
    Keystore(String),
    /// Помилка ядра відкритого вузла.
    Core(ApiError),
    /// Інша помилка; текст для людини.
    Other(String),
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongPin => f.write_str("PIN не підходить"),
            Self::ShortPin => f.write_str("PIN закороткий"),
            Self::State => f.write_str("команда не підходить до стану профілю"),
            Self::Keystore(text) | Self::Other(text) => f.write_str(text),
            Self::Core(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<ApiError> for SessionError {
    fn from(error: ApiError) -> Self {
        Self::Core(error)
    }
}

impl From<CoreError> for SessionError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::WrongPin => Self::WrongPin,
            CoreError::ShortPin => Self::ShortPin,
            CoreError::Keystore(KeystoreError::Unavailable(text)) => {
                Self::Keystore(text.to_owned())
            }
            other => Self::Other(other.to_string()),
        }
    }
}

fn keystore_error(error: KeystoreError) -> SessionError {
    match error {
        KeystoreError::Unavailable(text) => SessionError::Keystore(text.to_owned()),
        other => SessionError::Other(other.to_string()),
    }
}

/// Фаза сесії.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Профілю немає: екран створення.
    NoProfile,
    /// Профіль є, вузол не відкрито: екран розблокування.
    Locked,
    /// Вузол працює.
    Unlocked,
}

/// Сховище секретів, яке бачить інтерфейс.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreState {
    /// Механізм: для відкритого профілю — той, яким його відкрито; інакше — той, що обрано б зараз.
    Ready(Kind),
    /// Keystore ОС недоступний; текст причини, якщо він є.
    Unavailable(Option<String>),
}

/// Стан для вибору екрана.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    /// Фаза.
    pub phase: Phase,
    /// Сховище секретів.
    pub keystore: KeystoreState,
}

/// Відкритий вузол.
pub struct Unlocked {
    /// Вузол.
    pub core: Core,
    /// Механізм секретів, яким відкрито профіль.
    pub keystore: Kind,
    forward: JoinHandle<()>,
    /// Позиція запису відкритого профілю: [`Session::set_pin`] діє лише з нього.
    slot: u8,
}

enum Inner {
    NoProfile,
    Locked,
    Unlocked(Unlocked),
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Сховище секретів наявного профілю: запасний файл, якщо профіль створено з ним, інакше keystore ОС.
fn existing_secrets(config: &SessionConfig) -> Result<Box<dyn SecretStore>, SessionError> {
    if config.insecure_secrets_path().exists() {
        return Ok(Box::new(qrier_keystore::insecure_file(
            &config.insecure_secrets_path(),
        )));
    }
    config.system().map_err(keystore_error)
}

/// Життєвий цикл одного профілю.
pub struct Session {
    config: SessionConfig,
    inner: Mutex<Inner>,
    heard: SyncMutex<Option<Heard>>,
    hooks: SessionHooks,
}

impl Session {
    /// Нова сесія; фаза — за тим, чи є в каталозі профіль.
    #[must_use]
    pub fn new(config: SessionConfig, hooks: SessionHooks) -> Self {
        let inner = if profile::exists(&config.profile()) {
            Inner::Locked
        } else {
            Inner::NoProfile
        };
        Self {
            config,
            inner: Mutex::new(inner),
            heard: SyncMutex::new(None),
            hooks,
        }
    }

    /// Умови сесії.
    #[must_use]
    pub const fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Фаза без відкритого вузла: за тим, чи є профіль.
    fn idle(&self) -> Inner {
        if profile::exists(&self.config.profile()) {
            Inner::Locked
        } else {
            Inner::NoProfile
        }
    }

    /// Стан для вибору екрана і механізм keystore.
    pub async fn state(&self) -> SessionState {
        let inner = self.inner.lock().await;
        match &*inner {
            Inner::Unlocked(open) => SessionState {
                phase: Phase::Unlocked,
                keystore: KeystoreState::Ready(open.keystore),
            },
            other => {
                let phase = if matches!(other, Inner::Locked) {
                    Phase::Locked
                } else {
                    Phase::NoProfile
                };
                let config = self.config.clone();
                let keystore = tokio::task::spawn_blocking(move || {
                    if config.insecure_secrets_path().exists() {
                        return KeystoreState::Ready(Kind::InsecureFile);
                    }
                    match config.system() {
                        Ok(store) => KeystoreState::Ready(store.kind()),
                        Err(error) => KeystoreState::Unavailable(Some(error.to_string())),
                    }
                })
                .await
                .unwrap_or(KeystoreState::Unavailable(None));
                SessionState { phase, keystore }
            }
        }
    }

    /// Створює профіль і одразу відкриває його. `insecure_file` — явна згода на запасний файл секретів
    /// (ADR-0072): без неї й без keystore ОС створення відмовляє.
    ///
    /// # Помилки
    ///
    /// [`SessionError::State`], якщо профіль уже є; [`SessionError::ShortPin`];
    /// [`SessionError::Keystore`]; інші.
    pub async fn create(
        &self,
        pin: Zeroizing<String>,
        size: ProfileSize,
        insecure_file: bool,
        progress: impl FnMut(u64, u64) + Send + 'static,
    ) -> Result<(), SessionError> {
        let mut inner = self.inner.lock().await;
        if !matches!(*inner, Inner::NoProfile) {
            return Err(SessionError::State);
        }
        if pin.len() < MIN_PIN_LEN {
            return Err(SessionError::ShortPin);
        }
        let config = self.config.clone();
        let size = config.size_override.unwrap_or(Size::Standard(size));
        let creating = Zeroizing::new(pin.as_bytes().to_vec());
        tokio::task::spawn_blocking(move || -> Result<(), SessionError> {
            let mut progress = progress;
            // Профілю немає, тож секрети в каталозі — залишок невдалого створення; з ними новий профіль не
            // записав би своїх (`KeystoreError::Exists`).
            let _ = qrier_keystore::insecure_file(&config.insecure_secrets_path()).destroy();
            if let Ok(orphan) = config.system() {
                let _ = orphan.destroy();
            }
            let secrets: Box<dyn SecretStore> = if insecure_file {
                std::fs::create_dir_all(&config.dir)
                    .map_err(|e| SessionError::Other(e.to_string()))?;
                Box::new(qrier_keystore::insecure_file(
                    &config.insecure_secrets_path(),
                ))
            } else {
                config.system().map_err(keystore_error)?
            };
            let created = profile::create_with_progress(
                &config.profile(),
                secrets.as_ref(),
                size,
                config.slot_params,
                &creating,
                now(),
                &mut crate::rng::system_rng(),
                &mut progress,
            );
            // Секрети пишуться останніми: якщо не записалися вони, профіль уже є, але не відкриється ніколи.
            // Він новий і порожній, тож прибирається, і екран створення лишається.
            if created.is_err() && profile::exists(&config.profile()) {
                let _ = std::fs::remove_dir_all(config.profile());
            }
            created?;
            Ok(())
        })
        .await
        .map_err(|error| SessionError::Other(error.to_string()))??;
        *inner = Inner::Locked;
        self.open(&mut inner, pin).await
    }

    /// Розблоковує профіль. Обидва профілі відкриваються однаково, `Nuke` — стирає й відкриває новий;
    /// зовні все однаково (ADR-0072, ADR-0098).
    ///
    /// # Помилки
    ///
    /// [`SessionError::WrongPin`] за будь-якої відмови PIN; [`SessionError::State`].
    pub async fn unlock(&self, pin: Zeroizing<String>) -> Result<(), SessionError> {
        let mut inner = self.inner.lock().await;
        if !matches!(*inner, Inner::Locked) {
            return Err(SessionError::State);
        }
        self.open(&mut inner, pin).await
    }

    async fn open(&self, inner: &mut Inner, pin: Zeroizing<String>) -> Result<(), SessionError> {
        let config = self.config.clone();
        let (opened, kind) = tokio::task::spawn_blocking(move || {
            let secrets = existing_secrets(&config).map_err(|error| match error {
                // Без keystore профіль однаково не відкривається: це не відрізняється від PIN.
                SessionError::Keystore(_) | SessionError::Other(_) => SessionError::WrongPin,
                other => other,
            })?;
            let opened = profile::open(
                &config.profile(),
                secrets.as_ref(),
                pin.as_bytes(),
                config.slot_params,
                NodeParams::new(APP_POW),
                now(),
                &mut crate::rng::system_rng(),
            );
            // І після відмови: невдала спроба теж не має лишати слідів у мітках каталогу.
            config.freeze_data_dir();
            let opened = opened?;
            Ok::<_, SessionError>((opened, secrets.kind()))
        })
        .await
        .map_err(|error| SessionError::Other(error.to_string()))??;
        let presence = opened
            .node
            .stored_presence()
            .map_err(|error| SessionError::Other(error.to_string()))?;
        let (transports, heard) = match (self.config.transports)(presence) {
            Ok(transports) => transports,
            Err(text) => {
                let _ = opened.node.into_store().close(now());
                return Err(SessionError::Other(text));
            }
        };
        let run = RunConfig {
            presence,
            remeet: REMEET,
            min_remeet_high: MIN_REMEET_HIGH,
            min_remeet_low: MIN_REMEET_LOW,
            run_for: None,
            started_unix: now(),
        };
        let slot = opened.slot;
        let (core, mut events) =
            Core::spawn(opened.node, transports, run, crate::rng::system_rng());
        (self.hooks.on_open)();
        let (on_event, on_stopped) = (
            Arc::clone(&self.hooks.on_event),
            Arc::clone(&self.hooks.on_stopped),
        );
        let forward = tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                on_event(&event);
            }
            on_stopped();
        });
        *self.heard.lock().unwrap_or_else(PoisonError::into_inner) = heard;
        *inner = Inner::Unlocked(Unlocked {
            core,
            keystore: kind,
            forward,
            slot,
        });
        Ok(())
    }

    /// Справжнє блокування: вузол зупиняється, сховище закривається, ключі звільняються; заблокований вузол
    /// не переносить повідомлень.
    ///
    /// # Помилки
    ///
    /// [`SessionError::State`], якщо профіль не відкрито; помилка закриття сховища.
    pub async fn lock(&self) -> Result<(), SessionError> {
        let mut inner = self.inner.lock().await;
        let Inner::Unlocked(open) = core::mem::replace(&mut *inner, Inner::Locked) else {
            *inner = self.idle();
            return Err(SessionError::State);
        };
        open.forward.abort();
        let closed = open.core.close(now()).await;
        self.config.freeze_data_dir();
        match closed {
            // Цикл закінчився помилкою раніше, але сховище закрито: профіль заблоковано.
            Ok(()) | Err(ApiError::Run(_)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Знищення: зупинка, закриття, секрети, файли; далі — екран створення.
    ///
    /// # Помилки
    ///
    /// [`SessionError::State`]; помилки стирання.
    pub async fn nuke(&self) -> Result<(), SessionError> {
        let mut inner = self.inner.lock().await;
        let Inner::Unlocked(open) = core::mem::replace(&mut *inner, Inner::Locked) else {
            *inner = self.idle();
            return Err(SessionError::State);
        };
        open.forward.abort();
        match open.core.close(now()).await {
            Ok(()) | Err(ApiError::Run(_)) => {}
            Err(error) => return Err(error.into()),
        }
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            let secrets = existing_secrets(&config)?;
            profile::wipe(
                &config.profile(),
                secrets.as_ref(),
                &mut crate::rng::system_rng(),
            )?;
            // `destroy` запасного файлу видаляє й сам файл, тож новий профіль обирає механізм наново.
            Ok::<_, SessionError>(())
        })
        .await
        .map_err(|error| SessionError::Other(error.to_string()))??;
        *inner = Inner::NoProfile;
        Ok(())
    }

    /// Додатковий PIN із відкритого профілю (ADR-0098): замінити другий профіль (`SlotKind::Profile`) або
    /// записати PIN стирання (`SlotKind::Nuke`). Однаково з будь-якого профілю. `current_pin` має
    /// відкривати саме відкритий профіль; будь-яка інша відмова — та сама [`SessionError::WrongPin`].
    ///
    /// # Помилки
    ///
    /// [`SessionError::WrongPin`]; [`SessionError::ShortPin`] для нового PIN; [`SessionError::State`].
    pub async fn set_pin(
        &self,
        kind: SlotKind,
        current_pin: Zeroizing<String>,
        new_pin: Zeroizing<String>,
    ) -> Result<(), SessionError> {
        let inner = self.inner.lock().await;
        let Inner::Unlocked(open) = &*inner else {
            return Err(SessionError::State);
        };
        let open_slot = open.slot;
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            let secrets = existing_secrets(&config).map_err(|_| SessionError::WrongPin)?;
            let action = match kind {
                SlotKind::Profile => profile::replace_other,
                SlotKind::Nuke => profile::set_nuke,
            };
            let done = action(
                &config.profile(),
                secrets.as_ref(),
                Some(open_slot),
                current_pin.as_bytes(),
                new_pin.as_bytes(),
                &mut crate::rng::system_rng(),
            );
            config.freeze_data_dir();
            done.map_err(|error| match error {
                CoreError::ShortPin => SessionError::ShortPin,
                // Зайнятий PIN, PIN іншого профілю тощо — не мають відрізнятися від неправильного.
                _ => SessionError::WrongPin,
            })
        })
        .await
        .map_err(|error| SessionError::Other(error.to_string()))?
    }

    /// Змінює PIN відкритого профілю (ADR-0101): поточний PIN має відкривати саме відкритий профіль. Однаково з
    /// будь-якого профілю; інший профіль і PIN стирання не змінюються. Будь-яка відмова поточного PIN, зокрема
    /// новий PIN, що вже відкриває якийсь запис, — та сама [`SessionError::WrongPin`], як у [`Self::set_pin`].
    ///
    /// # Помилки
    ///
    /// [`SessionError::WrongPin`]; [`SessionError::ShortPin`] для нового PIN; [`SessionError::State`].
    pub async fn change_pin(
        &self,
        current_pin: Zeroizing<String>,
        new_pin: Zeroizing<String>,
    ) -> Result<(), SessionError> {
        let inner = self.inner.lock().await;
        let Inner::Unlocked(open) = &*inner else {
            return Err(SessionError::State);
        };
        let open_slot = open.slot;
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            let secrets = existing_secrets(&config).map_err(|_| SessionError::WrongPin)?;
            let done = profile::change_pin(
                &config.profile(),
                secrets.as_ref(),
                Some(open_slot),
                current_pin.as_bytes(),
                new_pin.as_bytes(),
                &mut crate::rng::system_rng(),
            );
            config.freeze_data_dir();
            done.map_err(|error| match error {
                CoreError::ShortPin => SessionError::ShortPin,
                // Зайнятий PIN тощо — не має відрізнятися від неправильного (питання власнику, ADR-0101).
                _ => SessionError::WrongPin,
            })
        })
        .await
        .map_err(|error| SessionError::Other(error.to_string()))?
    }

    /// Відкритий вузол; поки гвард живий, інші команди сесії чекають.
    ///
    /// # Помилки
    ///
    /// [`SessionError::State`], якщо профіль не відкрито.
    pub async fn unlocked(&self) -> Result<MappedMutexGuard<'_, Unlocked>, SessionError> {
        MutexGuard::try_map(self.inner.lock().await, |inner| match inner {
            Inner::Unlocked(open) => Some(open),
            Inner::NoProfile | Inner::Locked => None,
        })
        .map_err(|_| SessionError::State)
    }

    /// Чи чув транспорт хоч один анонс mDNS, включно з власним (ADR-0084): `None` — профіль не відкривали
    /// або транспорт ознаки не дає. Ознака лишається від останнього відкриття.
    #[must_use]
    pub fn discovery(&self) -> Option<bool> {
        self.heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|heard| heard.load(Ordering::Relaxed))
    }
}
