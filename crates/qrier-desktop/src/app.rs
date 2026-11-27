//! Стан застосунку й логіка команд без вікна (`docs/plan-ui.md`, «Структура»; ADR-0084). Життєвий цикл профілю
//! (`NoProfile` → `Locked` → `Unlocked`, створення, розблокування, блокування, знищення, додатковий PIN) живе
//! в [`qrier_core::session`] (гілка `core-session`): той самий код візьме й Android-застосунок. Тут — лише те,
//! що потрібне вікну: перетворення в DTO, тексти помилок, картки під токеном, «вузли поруч». Кожна команда над
//! відкритим вузлом викликає рівно одну команду [`qrier_core::api::Core`].
//!
//! PIN приходить у [`Zeroizing`] і назад не повертається ніколи. Будь-яка відмова PIN — однаковий
//! [`Failure::WrongPin`], і для неправильного PIN, і для «додати PIN» у decoy (відповідь власника 6).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as SyncMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use qrier_core::api::{ApiError, Core};
use qrier_core::fingerprint::Fingerprint;
use qrier_core::keystore::Kind;
use qrier_core::profile::{MIN_PIN_LEN, Size};
use qrier_core::run::{CoreEvent, HistoryItem, MAX_TEXT_BYTES, SentState};
use qrier_core::session::{
    KeystoreState, Phase, Session, SessionConfig, SessionError, SessionHooks,
};
use qrier_core::{
    LABEL_MAX_CHARS, NodeId, PreKeyBundle, Presence, ProfileSize, SlotKind, SlotParams, Zeroizing,
    card,
};

use crate::nearby::Nearby;
use crate::{dto, strings};

pub use qrier_core::session::{Heard, TransportSet, Transports};

/// Строки дії власної картки на вибір, діб (відповідь власника 14).
pub const CARD_DAYS: [u64; 3] = [7, 30, 90];

/// Куди йдуть події для інтерфейсу.
pub type Sink = Arc<dyn Fn(dto::Event) + Send + Sync>;

/// Умови застосунку.
#[derive(Clone)]
pub struct Config {
    /// Каталог даних застосунку: профіль, файл секретів або ключ Secret Service.
    pub dir: PathBuf,
    /// Розмір нового профілю замість вибраного користувачем: лише тести.
    pub size_override: Option<Size>,
    /// Параметри Argon2id (ADR-0013); у тестах — найменші.
    pub slot_params: SlotParams,
    /// Транспорти.
    pub transports: Transports,
}

/// Помилка команди.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// PIN не підходить: однаково для будь-якої причини (ADR-0072).
    WrongPin,
    /// PIN закороткий.
    ShortPin,
    /// Команда не підходить до стану застосунку.
    State,
    /// Keystore ОС недоступний.
    Keystore(String),
    /// Токен картки невідомий.
    NoCard,
    /// Файл не є карткою Qrier або пошкоджений.
    BadCard(String),
    /// Строк дії поза переліком 7 / 30 / 90.
    Days,
    /// Текст порожній або довший за межу.
    TextLength,
    /// Мітка задовга або має керівні символи.
    Label,
    /// Інша помилка; текст для людини.
    Other(String),
}

impl Failure {
    /// Для інтерфейсу: код для логіки й текст для людини.
    #[must_use]
    pub fn to_dto(&self) -> dto::Failure {
        let (code, message) = match self {
            Self::WrongPin => ("wrongPin", strings::WRONG_PIN.to_owned()),
            Self::ShortPin => ("shortPin", strings::short_pin(MIN_PIN_LEN)),
            Self::State => ("state", strings::STATE.to_owned()),
            Self::Keystore(text) => ("keystore", text.clone()),
            Self::NoCard => ("noCard", strings::NO_CARD.to_owned()),
            Self::BadCard(text) => ("badCard", strings::bad_card(text)),
            Self::Days => ("days", strings::DAYS.to_owned()),
            Self::TextLength => ("textLength", strings::text_length(MAX_TEXT_BYTES)),
            Self::Label => ("label", strings::label(LABEL_MAX_CHARS)),
            Self::Other(text) => ("other", text.clone()),
        };
        dto::Failure { code, message }
    }
}

impl From<ApiError> for Failure {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Node(qrier_core::NodeError::Store(
                qrier_core::StoreError::InvalidArgument("label"),
            )) => Self::Label,
            ApiError::Node(qrier_core::NodeError::TooLarge) => Self::TextLength,
            other => Self::Other(other.to_string()),
        }
    }
}

impl From<SessionError> for Failure {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::WrongPin => Self::WrongPin,
            SessionError::ShortPin => Self::ShortPin,
            SessionError::State => Self::State,
            SessionError::Keystore(text) => Self::Keystore(text),
            SessionError::Core(error) => error.into(),
            SessionError::Other(text) => Self::Other(text),
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `node_id` із hex.
///
/// # Помилки
///
/// [`Failure::Other`], якщо це не 64 шістнадцяткові цифри.
pub fn node_of(text: &str) -> Result<NodeId, Failure> {
    let bad = || Failure::Other(strings::BAD_NODE.to_owned());
    if text.len() != 64 || !text.is_ascii() {
        return Err(bad());
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(NodeId::from_bytes(bytes))
}

fn words(fingerprint: &Fingerprint) -> Vec<String> {
    fingerprint
        .words()
        .iter()
        .map(|w| (*w).to_owned())
        .collect()
}

/// Збережений відбиток словами; порожній — ще не порахований (ADR-0075).
fn words_of(fingerprint: Option<Fingerprint>) -> Vec<String> {
    fingerprint.as_ref().map(words).unwrap_or_default()
}

/// Записи розмови для інтерфейсу; недопустимі послідовності UTF-8 замінюються.
fn history_of(items: Vec<HistoryItem>) -> Vec<dto::HistoryEntry> {
    items
        .into_iter()
        .map(|item| match item {
            HistoryItem::Received {
                lamport,
                sent_at,
                text,
            } => dto::HistoryEntry::Received {
                lamport,
                sent_at,
                text: String::from_utf8_lossy(&text).into_owned(),
            },
            HistoryItem::Sent {
                lamport,
                sent_at,
                text,
                bundle_id,
                delivered_at,
                state,
            } => dto::HistoryEntry::Sent {
                lamport,
                sent_at,
                text: String::from_utf8_lossy(&text).into_owned(),
                bundle_id: hex(&bundle_id),
                status: status_of(state),
                delivered_at,
            },
            HistoryItem::Waiting { first, last } => dto::HistoryEntry::Waiting { first, last },
            HistoryItem::NoReply { since } => dto::HistoryEntry::NoReply { since },
        })
        .collect()
}

fn status_of(state: SentState) -> dto::SentStatus {
    match state {
        SentState::Queued => dto::SentStatus::Queued,
        SentState::WithCouriers => dto::SentStatus::WithCouriers,
        SentState::Delivered => dto::SentStatus::Delivered,
        SentState::Expired => dto::SentStatus::Expired,
    }
}

fn keystore_dto(kind: Kind) -> dto::Keystore {
    match kind {
        Kind::Dpapi => dto::Keystore::Dpapi,
        Kind::SecretService => dto::Keystore::SecretService,
        Kind::InsecureFile => dto::Keystore::InsecureFile,
        // На десктопі не буває: цей механізм дає лише Android-місток.
        Kind::AndroidKeystore => dto::Keystore::Unavailable,
    }
}

/// Застосунок: один профіль на процес.
pub struct App {
    session: Session,
    nearby: Arc<SyncMutex<Nearby>>,
    cards: SyncMutex<(u64, BTreeMap<u64, PreKeyBundle>)>,
}

impl App {
    /// Новий застосунок; стан — за тим, чи є в каталозі профіль.
    #[must_use]
    pub fn new(config: Config, sink: Sink) -> Self {
        let nearby: Arc<SyncMutex<Nearby>> = Arc::default();
        let (reset, events, stopped) =
            (Arc::clone(&nearby), Arc::clone(&nearby), Arc::clone(&sink));
        let hooks = SessionHooks {
            on_open: Arc::new(move || {
                *reset
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Nearby::default();
            }),
            on_event: Arc::new(move |event| forward(event, &events, &sink)),
            on_stopped: Arc::new(move || {
                stopped(dto::Event::Stopped {
                    message: strings::STOPPED.to_owned(),
                });
            }),
        };
        let session = Session::new(
            SessionConfig::new(
                config.dir,
                config.size_override,
                config.slot_params,
                config.transports,
            ),
            hooks,
        );
        Self {
            session,
            nearby,
            cards: SyncMutex::new((0, BTreeMap::new())),
        }
    }

    /// Стан для вибору екрана і механізм keystore.
    pub async fn state(&self) -> dto::State {
        let state = self.session.state().await;
        let (keystore, note) = match state.keystore {
            KeystoreState::Ready(kind) => (keystore_dto(kind), None),
            KeystoreState::Unavailable(note) => (dto::Keystore::Unavailable, note),
        };
        dto::State {
            phase: match state.phase {
                Phase::NoProfile => dto::Phase::NoProfile,
                Phase::Locked => dto::Phase::Locked,
                Phase::Unlocked => dto::Phase::Unlocked,
            },
            keystore,
            keystore_note: note,
            min_pin_len: MIN_PIN_LEN,
            max_text_bytes: MAX_TEXT_BYTES,
            max_label_chars: LABEL_MAX_CHARS,
        }
    }

    /// Створює профіль і одразу відкриває його. `insecure_file` — явна згода на запасний файл секретів
    /// (ADR-0072): без неї й без keystore ОС створення відмовляє.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], якщо профіль уже є; [`Failure::ShortPin`]; [`Failure::Keystore`]; інші.
    pub async fn create(
        &self,
        pin: Zeroizing<String>,
        size: ProfileSize,
        insecure_file: bool,
        progress: impl FnMut(u64, u64) + Send + 'static,
    ) -> Result<(), Failure> {
        Ok(self
            .session
            .create(pin, size, insecure_file, progress)
            .await?)
    }

    /// Розблоковує профіль. Обидва профілі відкриваються однаково, `Nuke` — стирає й відкриває новий; зовні
    /// все однаково (ADR-0072, ADR-0098).
    ///
    /// # Помилки
    ///
    /// [`Failure::WrongPin`] за будь-якої відмови PIN; [`Failure::State`].
    pub async fn unlock(&self, pin: Zeroizing<String>) -> Result<(), Failure> {
        Ok(self.session.unlock(pin).await?)
    }

    /// Справжнє блокування (відповідь власника 8): вузол зупиняється, сховище закривається, ключі
    /// звільняються; заблокований вузол не переносить повідомлень.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], якщо профіль не відкрито; помилка закриття сховища.
    pub async fn lock(&self) -> Result<(), Failure> {
        Ok(self.session.lock().await?)
    }

    /// Знищення з налаштувань (вимога Я4): зупинка, закриття, секрети, файли; далі — екран створення
    /// (відповідь власника 5).
    ///
    /// # Помилки
    ///
    /// [`Failure::State`]; помилки стирання.
    pub async fn nuke(&self) -> Result<(), Failure> {
        Ok(self.session.nuke().await?)
    }

    /// Замінює другий профіль (`SlotKind::Profile`) або записує PIN стирання (`SlotKind::Nuke`) з
    /// відкритого профілю (ADR-0098). Однаково з будь-якого профілю; `current_pin` має відкривати саме
    /// відкритий профіль.
    ///
    /// # Помилки
    ///
    /// [`Failure::WrongPin`]; [`Failure::ShortPin`] для нового PIN; [`Failure::State`].
    pub async fn set_pin(
        &self,
        kind: SlotKind,
        current_pin: Zeroizing<String>,
        new_pin: Zeroizing<String>,
    ) -> Result<(), Failure> {
        Ok(self.session.set_pin(kind, current_pin, new_pin).await?)
    }

    /// Змінює PIN відкритого профілю (ADR-0101): однаково з будь-якого профілю; `current_pin` має відкривати
    /// саме відкритий профіль.
    ///
    /// # Помилки
    ///
    /// [`Failure::WrongPin`] (зокрема новий PIN уже зайнятий); [`Failure::ShortPin`]; [`Failure::State`].
    pub async fn change_pin(
        &self,
        current_pin: Zeroizing<String>,
        new_pin: Zeroizing<String>,
    ) -> Result<(), Failure> {
        Ok(self.session.change_pin(current_pin, new_pin).await?)
    }

    /// Відкритий вузол; інакше [`Failure::State`].
    async fn core(
        &self,
    ) -> Result<tokio::sync::MappedMutexGuard<'_, qrier_core::session::Unlocked>, Failure> {
        Ok(self.session.unlocked().await?)
    }

    /// Власна картка файлом `.qrier-card` зі строком 7, 30 або 90 діб.
    ///
    /// # Помилки
    ///
    /// [`Failure::Days`], [`Failure::State`].
    pub async fn export_card(&self, days: u64) -> Result<Vec<u8>, Failure> {
        if !CARD_DAYS.contains(&days) {
            return Err(Failure::Days);
        }
        let open = self.core().await?;
        let core = &open.core;
        Ok(card::encode(&core.my_card(days).await?))
    }

    /// Розбирає файл картки й тримає картку під токеном до [`Self::add_contact`].
    ///
    /// # Помилки
    ///
    /// [`Failure::BadCard`], [`Failure::State`].
    pub async fn inspect_card(&self, bytes: &[u8]) -> Result<dto::CardPreview, Failure> {
        let card = card::decode(bytes).map_err(|error| Failure::BadCard(error.to_string()))?;
        let node = card.node_id();
        let known = {
            let open = self.core().await?;
            let core = &open.core;
            core.contacts().await?.iter().any(|c| c.node_id == node)
        };
        let expires_at = card.expires_at();
        // Відбиток рахується до показу (Argon2id, частка секунди): екран звірки з'являється вже зі словами.
        let fingerprint = words(&Core::fingerprint(node).await?);
        let token = {
            let mut cards = self
                .cards
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cards.0 += 1;
            let token = cards.0;
            cards.1.insert(token, card);
            token
        };
        Ok(dto::CardPreview {
            token,
            node_id: hex(node.as_bytes()),
            fingerprint,
            expires_at,
            expired: now() >= expires_at,
            known,
        })
    }

    /// Додає контакт із картки під токеном одразу звіреним (рішення власника 2026-11-25, ADR-0102): інтерфейс
    /// кличе це лише після того, як людина підтвердила, що слова збігаються. `label` — мітка (порожня — без
    /// мітки).
    ///
    /// # Помилки
    ///
    /// [`Failure::NoCard`], [`Failure::Label`], помилки ядра (зокрема прострочена картка).
    pub async fn add_contact(
        &self,
        token: u64,
        mutual: bool,
        label: String,
    ) -> Result<String, Failure> {
        qrier_core::normalize_label(&label).map_err(|_| Failure::Label)?;
        let card = self
            .cards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .remove(&token)
            .ok_or(Failure::NoCard)?;
        let open = self.core().await?;
        let core = &open.core;
        let node = core.add_verified_contact(card, mutual).await?;
        core.set_label(node, label).await?;
        Ok(hex(node.as_bytes()))
    }

    /// Контакти з мітками, відбитками й позначками.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`].
    pub async fn contacts(&self) -> Result<Vec<dto::Contact>, Failure> {
        let open = self.core().await?;
        let core = &open.core;
        Ok(core
            .contacts()
            .await?
            .into_iter()
            .map(|contact| dto::Contact {
                node_id: hex(contact.node_id.as_bytes()),
                label: contact.label,
                fingerprint: words_of(contact.fingerprint),
                verified: contact.marks.verified,
                mutual: contact.marks.mutual,
                heard: contact.marks.heard,
            })
            .collect())
    }

    /// Мітка контакта; порожня знімає.
    ///
    /// # Помилки
    ///
    /// [`Failure::Label`], [`Failure::State`].
    pub async fn set_label(&self, node: &str, label: String) -> Result<(), Failure> {
        let node = node_of(node)?;
        let open = self.core().await?;
        let core = &open.core;
        Ok(core.set_label(node, label).await?)
    }

    /// Позначка «відбиток звірено».
    ///
    /// # Помилки
    ///
    /// [`Failure::State`].
    pub async fn verify(&self, node: &str) -> Result<(), Failure> {
        let node = node_of(node)?;
        let open = self.core().await?;
        let core = &open.core;
        Ok(core.verify(node).await?)
    }

    /// Власний відбиток: дванадцять слів зі сховища (ADR-0075).
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], помилки ядра.
    pub async fn my_fingerprint(&self) -> Result<Vec<String>, Failure> {
        Ok(words(&self.core().await?.core.my_fingerprint().await?))
    }

    /// Відбиток запиту, який людина відкрила (ADR-0075): зі сховища або порахований зараз і записаний.
    /// Порожній список — людина тим часом відкрила інший запит.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], помилки ядра.
    pub async fn request_fingerprint(&self, node: &str) -> Result<Vec<String>, Failure> {
        let node = node_of(node)?;
        let open = self.core().await?;
        Ok(words_of(open.core.request_fingerprint(node).await?))
    }

    /// Розмова з контактом.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`].
    pub async fn conversation(&self, node: &str) -> Result<Vec<dto::HistoryEntry>, Failure> {
        let node = node_of(node)?;
        let open = self.core().await?;
        let core = &open.core;
        Ok(history_of(core.conversation(node).await?))
    }

    /// Запити від незнайомих, спершу новіші (ADR-0085).
    ///
    /// # Помилки
    ///
    /// [`Failure::State`].
    pub async fn requests(&self) -> Result<Vec<dto::Request>, Failure> {
        let open = self.core().await?;
        let core = &open.core;
        Ok(core
            .requests()
            .await?
            .into_iter()
            .map(|request| dto::Request {
                node_id: hex(request.node_id.as_bytes()),
                fingerprint: words_of(request.fingerprint),
                messages: request.messages,
                first_at: request.first_at,
                last_at: request.last_at,
            })
            .collect())
    }

    /// Повідомлення запиту.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], помилки ядра (зокрема «такого запиту немає»).
    pub async fn request_conversation(
        &self,
        node: &str,
    ) -> Result<Vec<dto::HistoryEntry>, Failure> {
        let node = node_of(node)?;
        let open = self.core().await?;
        let core = &open.core;
        Ok(history_of(core.request_conversation(node).await?))
    }

    /// Приймає запит: відправник стає контактом без картки.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], помилки ядра.
    pub async fn accept_request(&self, node: &str) -> Result<(), Failure> {
        let node = node_of(node)?;
        Ok(self.core().await?.core.accept_request(node).await?)
    }

    /// Відхиляє запит: повідомлення й сесія видаляються, наступні від цього вузла не приймаються.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], помилки ядра.
    pub async fn decline_request(&self, node: &str) -> Result<(), Failure> {
        let node = node_of(node)?;
        Ok(self.core().await?.core.decline_request(node).await?)
    }

    /// Видаляє контакт (ADR-0105): картку, сесії, історію, позначки, мітку й відбиток.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`], помилки ядра.
    pub async fn delete_contact(&self, node: &str) -> Result<(), Failure> {
        let node = node_of(node)?;
        Ok(self.core().await?.core.delete_contact(node).await?)
    }

    /// Надсилає текст.
    ///
    /// # Помилки
    ///
    /// [`Failure::TextLength`], [`Failure::State`], помилки ядра.
    pub async fn send(&self, node: &str, text: String) -> Result<dto::Sent, Failure> {
        let node = node_of(node)?;
        if text.trim().is_empty() || text.len() > MAX_TEXT_BYTES {
            return Err(Failure::TextLength);
        }
        let open = self.core().await?;
        let core = &open.core;
        let sent = core.send(node, text.into_bytes()).await?;
        Ok(dto::Sent {
            lamport: sent.lamport,
            bundle_id: hex(&sent.bundle_id),
        })
    }

    /// Пасивний режим; зберігається в профілі (відповідь власника 7).
    ///
    /// # Помилки
    ///
    /// [`Failure::State`].
    pub async fn set_presence(&self, passive: bool) -> Result<(), Failure> {
        let presence = if passive {
            Presence::Passive
        } else {
            Presence::Announce
        };
        let open = self.core().await?;
        let core = &open.core;
        Ok(core.set_presence(presence).await?)
    }

    /// Заповнення, розмір профілю, режим і механізм keystore.
    ///
    /// # Помилки
    ///
    /// [`Failure::State`].
    pub async fn status(&self) -> Result<dto::Status, Failure> {
        let open = self.core().await?;
        let status = open.core.status().await?;
        Ok(dto::Status {
            used_bytes: status.usage.used_bytes,
            capacity_bytes: status.usage.capacity_bytes,
            percent: status.usage.percent(),
            profile_bytes: status.profile_bytes,
            passive: status.presence == Presence::Passive,
            keystore: keystore_dto(open.keystore),
        })
    }

    /// Чи чув транспорт хоч один анонс mDNS, включно з власним (ADR-0084): `None` — профіль не відкрито або
    /// транспорт ознаки не дає. Ознака лишається від останнього відкриття; інтерфейс питає її лише для
    /// відкритого профілю.
    #[must_use]
    pub fn discovery(&self) -> Option<bool> {
        self.session.discovery()
    }

    /// Знімок «вузлів поруч».
    #[must_use]
    pub fn nearby(&self) -> dto::Nearby {
        self.nearby
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot()
    }

    /// Шлях каталогу профілю: для повідомлень про помилки й тестів.
    #[must_use]
    pub fn profile_dir(&self) -> PathBuf {
        self.session.config().profile()
    }

    /// Каталог даних застосунку.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.session.config().dir
    }
}

/// Читає файл картки, не більший за межу формату: недовірений файл не читається в пам'ять цілком.
///
/// # Помилки
///
/// [`Failure::BadCard`] для завеликого файлу, [`Failure::Other`], якщо файл не прочитано.
pub fn read_card_file(path: &Path) -> Result<Vec<u8>, Failure> {
    use std::io::Read;
    let limit = u64::try_from(card::MAX_CARD_LEN).unwrap_or(u64::MAX) + 1;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map_err(|error| Failure::Other(error.to_string()))?;
    if bytes.len() > card::MAX_CARD_LEN {
        return Err(Failure::BadCard(strings::CARD_TOO_LARGE.to_owned()));
    }
    Ok(bytes)
}

/// Подія ядра → проєкція «вузлів поруч» і подія інтерфейсу.
fn forward(event: &CoreEvent, nearby: &SyncMutex<Nearby>, sink: &Sink) {
    let changed = nearby
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .apply(event, now());
    if changed {
        sink(dto::Event::NearbyChanged);
    }
    let ids = |ids: &[[u8; 32]]| ids.iter().map(|id| hex(id)).collect::<Vec<_>>();
    match event {
        CoreEvent::MessageReceived { from, lamport, .. } => sink(dto::Event::MessageReceived {
            from: hex(from.as_bytes()),
            lamport: *lamport,
        }),
        CoreEvent::Delivered { bundle_id } => sink(dto::Event::StatusChanged {
            bundle_ids: vec![hex(bundle_id)],
            status: dto::SentStatus::Delivered,
        }),
        CoreEvent::HandedOver { bundle_ids } => sink(dto::Event::StatusChanged {
            bundle_ids: ids(bundle_ids),
            status: dto::SentStatus::WithCouriers,
        }),
        CoreEvent::Expired { bundle_ids } => sink(dto::Event::StatusChanged {
            bundle_ids: ids(bundle_ids),
            status: dto::SentStatus::Expired,
        }),
        CoreEvent::StorageWarning { percent } => {
            sink(dto::Event::StorageWarning { percent: *percent });
        }
        CoreEvent::SpentCardTried { .. } => sink(dto::Event::SpentCardTried),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarded(events: &[CoreEvent]) -> (Vec<dto::Event>, dto::Nearby) {
        let seen = Arc::new(SyncMutex::new(Vec::new()));
        let sink_seen = Arc::clone(&seen);
        let sink: Sink = Arc::new(move |event| sink_seen.lock().unwrap().push(event));
        let nearby = SyncMutex::new(Nearby::default());
        for event in events {
            forward(event, &nearby, &sink);
        }
        let out = seen.lock().unwrap().clone();
        (out, nearby.lock().unwrap().snapshot())
    }

    /// Події ядра стають подіями інтерфейсу: статуси за `bundle_id`, нове повідомлення, заповнення, зміна
    /// «вузлів поруч».
    #[test]
    fn core_events_become_frontend_events() {
        let from = NodeId::from_bytes([0xab; 32]);
        let (events, nearby) = forwarded(&[
            CoreEvent::PeerSeen {
                transport_id: 1,
                ephemeral: [1; 16],
            },
            CoreEvent::HandedOver {
                bundle_ids: vec![[1; 32], [2; 32]],
            },
            CoreEvent::Delivered { bundle_id: [1; 32] },
            CoreEvent::Expired {
                bundle_ids: vec![[3; 32]],
            },
            CoreEvent::MessageReceived {
                from,
                lamport: 4,
                sent_at: 9,
            },
            CoreEvent::StorageWarning { percent: 93 },
        ]);
        let ids = |bytes: &[u8]| bytes.iter().map(|b| hex(&[*b; 32])).collect::<Vec<_>>();
        assert_eq!(
            events,
            vec![
                dto::Event::NearbyChanged,
                dto::Event::StatusChanged {
                    bundle_ids: ids(&[1, 2]),
                    status: dto::SentStatus::WithCouriers,
                },
                dto::Event::StatusChanged {
                    bundle_ids: ids(&[1]),
                    status: dto::SentStatus::Delivered,
                },
                dto::Event::StatusChanged {
                    bundle_ids: ids(&[3]),
                    status: dto::SentStatus::Expired,
                },
                dto::Event::MessageReceived {
                    from: hex(from.as_bytes()),
                    lamport: 4,
                },
                dto::Event::StorageWarning { percent: 93 },
            ]
        );
        assert_eq!(nearby.peers.len(), 1);
    }

    /// Чужий лист за погашеною карткою (ADR-0102, ревізія 2) стає подією інтерфейсу без числа й відправника.
    #[test]
    fn a_spent_card_try_reaches_the_frontend() {
        let (events, _) = forwarded(&[CoreEvent::SpentCardTried { cards: 2 }]);
        assert_eq!(events, vec![dto::Event::SpentCardTried]);
    }

    #[test]
    fn a_card_file_larger_than_the_format_is_refused_unread() {
        let path = std::env::temp_dir().join(format!("qrier-card-limit-{}", std::process::id()));
        std::fs::write(&path, vec![0u8; card::MAX_CARD_LEN]).unwrap();
        assert_eq!(read_card_file(&path).unwrap().len(), card::MAX_CARD_LEN);
        std::fs::write(&path, vec![0u8; card::MAX_CARD_LEN + 1]).unwrap();
        assert!(matches!(read_card_file(&path), Err(Failure::BadCard(_))));
        std::fs::remove_file(&path).unwrap();
        assert!(read_card_file(&path).is_err(), "немає файла");
    }

    #[test]
    fn node_ids_round_trip_through_hex() {
        let node = NodeId::from_bytes([0x5a; 32]);
        assert_eq!(node_of(&hex(node.as_bytes())), Ok(node));
        assert!(node_of(&"g".repeat(64)).is_err());
        assert!(node_of(&"0".repeat(63)).is_err());
        assert!(node_of(&"ї".repeat(32)).is_err());
    }
}
