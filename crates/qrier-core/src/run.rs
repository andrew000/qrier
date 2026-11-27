//! Цикл вузла над кількома транспортами й командами API (`docs/plan-core.md`, вимоги 16, 26, 30).
//!
//! Одне завдання володіє вузлом і сховищем: команди приходять каналом, події йдуть каналом, тож виклики
//! сховища послідовні, а `sweep` іде між зустрічами. Правила (рішення власника 2026-11-10):
//! - події всіх транспортів зливаються; співрозмовник — пара (транспорт, `ephemeral_id`);
//! - знайденого вузол кличе сам, якщо [`dials_first`]; одна зустріч за раз;
//! - повторна зустріч з тим самим співрозмовником — не частіше ніж раз на `remeet` (900 с);
//! - **нове власне вихідне кличе саме** (рішення власника 2026-11-11, ADR-0083): після `send` і після
//!   зустрічі, що принесла повідомлення (тобто створила ACK), вузол кличе всіх знайдених сам, незалежно
//!   від [`dials_first`], але не частіше ніж раз на `min_remeet` з кожним (10 с для `High`, 30 с для
//!   `Low`) — будь-хто може бути кур'єром;
//! - **одночасний виклик:** лишається лінк від меншого `ephemeral_id`. Вузол, що кличе всупереч
//!   [`dials_first`], до кінця рукостискання стежить за вхідними; вхідний лінк від того самого
//!   співрозмовника обриває власний (без порушення) і зустріч іде на вхідному. Якщо такий виклик не
//!   завершився зустріччю, вузол більше не кличе цього співрозмовника всупереч правилу, доки не відбудеться
//!   зустріч: так обидва не зіткнуться знову;
//! - ротація ключа лінка (15 хв) дає новий `ephemeral_id` на всіх транспортах.
//!
//! ```
//! use qrier_core::run::{MIN_REMEET_HIGH, MIN_REMEET_LOW, REMEET, link_caps};
//! use qrier_transport::{Framing, LinkClass, LinkInfo, Role};
//!
//! assert_eq!((REMEET.as_secs(), MIN_REMEET_HIGH.as_secs(), MIN_REMEET_LOW.as_secs()), (900, 10, 30));
//! let info = LinkInfo { framing: Framing::Stream, class: LinkClass::High, transport_id: 1, role: Role::Dialer };
//! let (class, role) = link_caps(&info).unwrap();
//! assert_eq!(class, qrier_sync::LinkClass::High);
//! assert_eq!(role, qrier_sync::Role::Initiator);
//! ```

use core::future::poll_fn;
use core::task::Poll;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use qrier_crypto::{NodeId, PreKeyBundle, SenderForm};
use qrier_store::{ContactMarks, InboxItem, OutboxEntry, PeerLabel, Sent, Usage};
use qrier_sync::Outcome;
use qrier_transport::{
    DynTransport, Ephemeral, Framing, LinkInfo, LinkIo, PeerAddr, Presence, TransportError,
    TransportEvent, dials_first,
};
use rand_core::CryptoRng;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep};

use crate::error::NodeError;
use crate::fingerprint::Fingerprint;
use crate::node::{MeetingReport, Node};
use crate::pipe::{PipeConfig, run_meeting_abortable};

/// Роль у зустрічі з [`CoreEvent::MeetingFinished`]: інтерфейс бачить її без залежності від `qrier-sync`.
pub use qrier_sync::Role as SyncRole;

/// Типовий проміжок між зустрічами з тим самим співрозмовником.
pub const REMEET: Duration = Duration::from_secs(900);
/// Найменший проміжок, коли зустріч прискорює нове власне вихідне, на лінку класу `High` (ADR-0083).
pub const MIN_REMEET_HIGH: Duration = Duration::from_secs(10);
/// Те саме для лінка класу `Low`.
pub const MIN_REMEET_LOW: Duration = Duration::from_secs(30);
/// Скільки чекати на подію, перш ніж перевірити ротацію й черговість.
const IDLE_WAIT: Duration = Duration::from_secs(1);
/// Як часто цикл перевіряє кінець рукостискання, стежачи за одночасним викликом.
const WATCH_TICK: Duration = Duration::from_millis(100);
/// Скільки останніх записів розмови віддає [`Command::Conversation`] за замовчуванням.
pub const CONVERSATION_LIMIT: u32 = 1_000;
/// Найбільший текст повідомлення, байтів UTF-8, який приймає інтерфейс. Перше повідомлення з повною
/// ідентичністю такої довжини вміщується в клас 16 KiB (перевіряє тест; межа на 2026-11-10 — 10 611 байтів);
/// 64 KiB чекали б кращого лінка (вимоги 17, 22 `docs/plan-core.md`).
pub const MAX_TEXT_BYTES: usize = 10 * 1024;
/// З якого заповнення файлу бази цикл надсилає [`CoreEvent::StorageWarning`] (вимога Я9 `docs/plan-ui.md`).
pub const STORAGE_WARNING_PERCENT: u8 = 90;

/// Помилка циклу.
#[derive(Debug)]
pub enum RunError {
    /// Вузол.
    Node(NodeError),
    /// Транспорт закрився або не прийняв нову ідентичність.
    Transport(TransportError),
}

impl core::fmt::Display for RunError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Node(error) => write!(f, "{error}"),
            Self::Transport(error) => write!(f, "транспорт: {error}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<NodeError> for RunError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<TransportError> for RunError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

/// Умови циклу.
#[derive(Clone, Copy, Debug)]
pub struct RunConfig {
    /// Анонс чи пасивний режим.
    pub presence: Presence,
    /// Проміжок між зустрічами з тим самим співрозмовником.
    pub remeet: Duration,
    /// Найменший проміжок після нового власного вихідного на лінку `High` ([`MIN_REMEET_HIGH`]).
    pub min_remeet_high: Duration,
    /// Те саме на лінку `Low` ([`MIN_REMEET_LOW`]).
    pub min_remeet_low: Duration,
    /// Скільки працювати; `None` — без кінця.
    pub run_for: Option<Duration>,
    /// Час Unix на початку, секунди.
    pub started_unix: u64,
}

/// Запис розмови для інтерфейсу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryItem {
    /// Отримане.
    Received {
        /// Значення лічильника розмови.
        lamport: u64,
        /// Час надсилання з тексту.
        sent_at: u64,
        /// Текст.
        text: Vec<u8>,
    },
    /// Надіслане цим вузлом.
    Sent {
        /// Значення лічильника розмови.
        lamport: u64,
        /// Час надсилання.
        sent_at: u64,
        /// Текст.
        text: Vec<u8>,
        /// `bundle_id`.
        bundle_id: [u8; 32],
        /// Коли прийшов ACK; `None` — ще в дорозі.
        delivered_at: Option<u64>,
        /// Статус для інтерфейсу.
        state: SentState,
    },
    /// Значення від `first` до `last` ще не отримано: «очікуємо» (вимога 13).
    Waiting {
        /// Перше значення.
        first: u64,
        /// Останнє значення.
        last: u64,
    },
    /// Відповіді на перші повідомлення немає вже [`crate::NO_REPLY_HINT_SECONDS`]: підказка попросити нову
    /// картку (знахідка №25, ADR-0104). Завжди остання.
    NoReply {
        /// Коли надіслано найдавніший лист без ACK.
        since: u64,
    },
}

impl HistoryItem {
    fn lamport(&self) -> u64 {
        match self {
            Self::Received { lamport, .. } | Self::Sent { lamport, .. } => *lamport,
            Self::Waiting { first, .. } => *first,
            Self::NoReply { .. } => u64::MAX,
        }
    }
}

/// Статус власного повідомлення (ADR-0079).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentState {
    /// Жодної копії ще не передано: усі L копій у цього вузла.
    Queued,
    /// Щонайменше одну копію прийняв інший вузол (кур'єр чи адресат), ACK ще немає.
    WithCouriers,
    /// Прийшов ACK.
    Delivered,
    /// TTL минув без ACK: bundle видалено.
    Expired,
}

/// Контакт для інтерфейсу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactInfo {
    /// `node_id`.
    pub node_id: NodeId,
    /// Позначки.
    pub marks: ContactMarks,
    /// Локальна мітка, яку дав користувач.
    pub label: Option<String>,
    /// Збережений відбиток (ADR-0075); `None` для прийнятого запиту, якого так і не відкрили.
    pub fingerprint: Option<Fingerprint>,
}

/// Запит від незнайомого для інтерфейсу (ADR-0085): відправник, від якого прийнято перше повідомлення з
/// повною ідентичністю, але якого немає в контактах.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestInfo {
    /// `node_id` відправника.
    pub node_id: NodeId,
    /// Збережений відбиток; `None`, доки людина не відкрила запит ([`crate::api::Core::request_fingerprint`]).
    pub fingerprint: Option<Fingerprint>,
    /// Скільки повідомлень.
    pub messages: u64,
    /// Коли отримано перше, секунди Unix за годинником цього вузла.
    pub first_at: u64,
    /// Коли отримано останнє.
    pub last_at: u64,
}

/// Команда від інтерфейсу завданню вузла. Відповідь іде каналом `reply`.
#[derive(Debug)]
pub enum Command {
    /// Надіслати текст контакту; форму першого повідомлення обирає ядро (вимога 24).
    Send {
        /// Кому.
        to: NodeId,
        /// Текст.
        text: Vec<u8>,
        /// Відповідь.
        reply: oneshot::Sender<Result<Sent, NodeError>>,
    },
    /// Додати контакт із картки звіреним (ADR-0102).
    AddContact {
        /// Картка.
        card: Box<PreKeyBundle>,
        /// Картками обмінялися взаємно.
        mutual: bool,
        /// Відбиток, який людина звірила.
        fingerprint: Fingerprint,
        /// Відповідь.
        reply: oneshot::Sender<Result<NodeId, NodeError>>,
    },
    /// Збережений відбиток.
    Fingerprint {
        /// Чий.
        node: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<Option<Fingerprint>, NodeError>>,
    },
    /// Записати відбиток: свій, контакта або відкритого запиту.
    SaveFingerprint {
        /// Чий.
        node: NodeId,
        /// Відбиток.
        fingerprint: Fingerprint,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Власна картка зі строком у добах.
    MyCard {
        /// Строк дії, діб.
        days: u64,
        /// Відповідь.
        reply: oneshot::Sender<Result<PreKeyBundle, NodeError>>,
    },
    /// Позначити відбиток контакта звіреним.
    Verify {
        /// Контакт.
        node: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Контакти з позначками.
    Contacts {
        /// Відповідь.
        reply: oneshot::Sender<Result<Vec<ContactInfo>, NodeError>>,
    },
    /// Розмова з контактом.
    Conversation {
        /// Контакт.
        with: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<Vec<HistoryItem>, NodeError>>,
    },
    /// Анонс або пасивний режим на всіх транспортах; режим зберігається в профілі (відповідь власника 7).
    SetPresence {
        /// Режим.
        presence: Presence,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Поставити або зняти (порожній рядок) локальну мітку контакта.
    SetLabel {
        /// Контакт.
        node: NodeId,
        /// Мітка.
        label: String,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Відкриті запити від незнайомих, спершу новіші.
    Requests {
        /// Відповідь.
        reply: oneshot::Sender<Result<Vec<RequestInfo>, NodeError>>,
    },
    /// Повідомлення запиту.
    RequestConversation {
        /// Відправник.
        with: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<Vec<HistoryItem>, NodeError>>,
    },
    /// Прийняти запит: відправник стає контактом без картки.
    AcceptRequest {
        /// Відправник.
        node: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Видалити контакт (ADR-0105).
    DeleteContact {
        /// Контакт.
        node: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Відхилити запит: повідомлення й сесія видаляються, відправник — у списку відхилених.
    DeclineRequest {
        /// Відправник.
        node: NodeId,
        /// Відповідь.
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    /// Стан вузла для налаштувань.
    Status {
        /// Відповідь.
        reply: oneshot::Sender<Result<Status, NodeError>>,
    },
    /// Зупинити цикл.
    Stop,
}

/// Чому зустріч із видимим співрозмовником не починається одразу (знахідка №26, ADR-0106): для діагностики.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerWait {
    /// За правилом [`dials_first`] кличе співрозмовник, а цьому вузлу кликати всупереч правилу нема чого.
    ByRule,
    /// Цей вузол поступився після зустрічних викликів: кличе співрозмовник.
    Yielded,
    /// Кличе цей вузол, але проміжок після попередньої зустрічі ще не минув.
    Remeet {
        /// Скільки секунд лишилось.
        seconds: u32,
    },
}

/// Чому не вдалося з'єднатися: для діагностики, без адрес.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConnectFailure {
    /// Жодна адреса не відповіла вчасно.
    TimedOut,
    /// Співрозмовник чи мережа відмовили (скидання з'єднання, «немає маршруту»).
    Refused,
    /// Адреси є, але правило транспорту не дозволяє жодної (LAN: «лише своя підмережа», ADR-0088).
    OutsideSubnet,
    /// Немає жодної придатної адреси.
    NoAddress,
    /// Інша причина: транспорт закрито, пошкоджена адреса тощо.
    Other,
}

impl ConnectFailure {
    /// Причина з помилки транспорту.
    #[must_use]
    pub fn of(error: &TransportError) -> Self {
        match error {
            TransportError::TimedOut => Self::TimedOut,
            TransportError::Refused => Self::Refused,
            TransportError::OutsideSubnet => Self::OutsideSubnet,
            TransportError::NoAddress => Self::NoAddress,
            _ => Self::Other,
        }
    }
}

/// Подія для інтерфейсу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreEvent {
    /// Знайдено співрозмовника.
    PeerSeen {
        /// Транспорт.
        transport_id: u16,
        /// `ephemeral_id`.
        ephemeral: Ephemeral,
    },
    /// Співрозмовник зник.
    PeerGone {
        /// Транспорт.
        transport_id: u16,
        /// `ephemeral_id`.
        ephemeral: Ephemeral,
    },
    /// Співрозмовника знайдено (знову), але зустріч із ним не починається одразу, і чому (знахідка №26,
    /// ADR-0106). Подія — одна на появу співрозмовника.
    PeerWaiting {
        /// Транспорт.
        transport_id: u16,
        /// `ephemeral_id`.
        ephemeral: Ephemeral,
        /// Причина.
        reason: PeerWait,
    },
    /// Співрозмовника видно, але правило транспорту не дозволяє з'єднання з жодною його адресою (LAN: «лише
    /// своя підмережа», ADR-0088). Кликати його нема куди; [`CoreEvent::PeerSeen`] пізніше знову робить його
    /// досяжним, [`CoreEvent::PeerGone`] прибирає.
    PeerOutside {
        /// Транспорт.
        transport_id: u16,
        /// `ephemeral_id`.
        ephemeral: Ephemeral,
    },
    /// Зустріч закінчилася.
    MeetingFinished {
        /// Транспорт.
        transport_id: u16,
        /// Мітка співрозмовника.
        peer: [u8; 16],
        /// Роль цього вузла.
        role: qrier_sync::Role,
        /// Чим закінчилася.
        outcome: Option<Outcome>,
        /// Скільки повідомлень отримано.
        received: usize,
        /// Скільки власних підтверджено ACK.
        acked: usize,
    },
    /// Отримано повідомлення від контакта.
    MessageReceived {
        /// Від кого.
        from: NodeId,
        /// Значення лічильника розмови; 0, якщо запис уже забрано.
        lamport: u64,
        /// Час надсилання з тексту (за годинником відправника); 0, якщо запис уже забрано.
        sent_at: u64,
    },
    /// Копії власних повідомлень прийняли інші вузли: статус «у кур'єрів» (ADR-0079).
    HandedOver {
        /// `bundle_id`.
        bundle_ids: Vec<[u8; 32]>,
    },
    /// TTL власних повідомлень минув без ACK: статус «строк минув».
    Expired {
        /// `bundle_id`.
        bundle_ids: Vec<[u8; 32]>,
    },
    /// Файл бази заповнено щонайменше на [`STORAGE_WARNING_PERCENT`]: надсилання скоро зупиниться.
    StorageWarning {
        /// Заповнення, відсотки.
        percent: u8,
    },
    /// Власне повідомлення доставлено (вимога 20).
    Delivered {
        /// `bundle_id`.
        bundle_id: [u8; 32],
    },
    /// З'єднання з одним співрозмовником не вдалося; цикл триває.
    ConnectFailed {
        /// Транспорт.
        transport_id: u16,
        /// `ephemeral_id`.
        ephemeral: Ephemeral,
        /// Причина, без адрес: для діагностики.
        reason: ConnectFailure,
    },
    /// Великий bundle чекає кращого лінка (вимоги 17, 22).
    LargeDeferred {
        /// Скільки.
        count: u32,
    },
    /// Хтось написав за власною карткою, яку вже погасив інший відправник, і розшифрувати лист нічим
    /// (знахідка №25, ADR-0102 ревізія 2). Один раз на картку; хто і що — невідомо.
    SpentCardTried {
        /// Скільки карток уперше отримали такий лист за цю зустріч.
        cards: u32,
    },
}

/// Стан вузла для налаштувань (вимога Я9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// Заповнення файлу бази.
    pub usage: Usage,
    /// Довжина файлу профілю `S`, байтів.
    pub profile_bytes: u64,
    /// Поточний режим присутності.
    pub presence: Presence,
}

/// Клас лінка й роль `qrier-sync` для лінка транспорту. Лінк без потоку цикл `pipe` не веде: `None`.
#[must_use]
pub fn link_caps(info: &LinkInfo) -> Option<(qrier_sync::LinkClass, qrier_sync::Role)> {
    if info.framing != Framing::Stream {
        return None;
    }
    let class = match info.class {
        qrier_transport::LinkClass::High => qrier_sync::LinkClass::High,
        qrier_transport::LinkClass::Low { contact_bytes } => {
            qrier_sync::LinkClass::Low { contact_bytes }
        }
    };
    let role = match info.role {
        qrier_transport::Role::Dialer => qrier_sync::Role::Initiator,
        qrier_transport::Role::Listener => qrier_sync::Role::Responder,
    };
    Some((class, role))
}

/// Співрозмовник: транспорт і `ephemeral_id`.
type Key = (usize, Ephemeral);

/// Знайдені співрозмовники (транспорт, `ephemeral_id`), коли з кожним востаннє почато зустріч і кого
/// кликати всупереч [`dials_first`] через нове власне вихідне (ADR-0083).
#[derive(Debug, Default)]
struct Peers {
    seen: BTreeMap<Key, PeerAddr>,
    met: BTreeMap<Key, Instant>,
    /// Співрозмовники, яким є що нести: кличемо самі, доки з ними не відбудеться зустріч.
    urgent: BTreeSet<Key>,
    /// Виклик усупереч правилу не дав зустрічі: такого співрозмовника кличе лише той, кому належить за
    /// правилом, доки не відбудеться зустріч. Так одночасні виклики не повторюються по колу.
    yielded: BTreeSet<Key>,
    /// Транспорти з лінками класу `Low`.
    low: BTreeSet<usize>,
    /// Видимі, але поза правилом транспорту ([`TransportEvent::PeerOutside`]): кликати нікуди.
    outside: BTreeSet<Key>,
    /// Повернулись після [`TransportEvent::PeerGone`] з тим самим `ephemeral_id` (знахідка №26): зустріч із ними
    /// вже була, але після неї співрозмовник зникав, і за цей час у будь-кого з двох могло з'явитися, що
    /// передати. Їх кличуть через `min_remeet`, а не через `remeet`, доки зустріч не завершиться.
    returned: BTreeSet<Key>,
    /// Щойно знайдені: цикл один раз пояснює, чому зустріч із ними не почалась одразу ([`CoreEvent::PeerWaiting`]).
    fresh: BTreeSet<Key>,
}

impl Peers {
    /// Чи кличе цей вузол співрозмовника за правилом [`dials_first`].
    fn by_rule(own: &Ephemeral, key: &Key, presence: Presence) -> bool {
        dials_first(own, &key.1, presence)
    }

    /// Кого кликати зараз.
    /// Поспішного кличемо через `min_remeet` його класу після попередньої спроби — і повторюємо, доки зустріч
    /// не завершиться; інших — через `remeet`.
    fn due(&self, own: &Ephemeral, presence: Presence, wait: Intervals) -> Vec<(Key, PeerAddr)> {
        self.seen
            .iter()
            .filter(|(key, _)| {
                Self::by_rule(own, key, presence)
                    || (self.urgent.contains(*key) && !self.yielded.contains(*key))
            })
            .filter(|(key, _)| {
                let wait = if self.urgent.contains(*key) || self.returned.contains(*key) {
                    self.min_for(key.0, wait)
                } else {
                    wait.remeet
                };
                self.met.get(*key).is_none_or(|at| at.elapsed() >= wait)
            })
            .map(|(key, addr)| (*key, addr.clone()))
            .collect()
    }

    /// Чому співрозмовника `key` зараз не кличуть; `None` — кличуть.
    fn wait_of(
        &self,
        own: &Ephemeral,
        key: &Key,
        presence: Presence,
        wait: Intervals,
    ) -> Option<PeerWait> {
        let urgent = self.urgent.contains(key) && !self.yielded.contains(key);
        if !Self::by_rule(own, key, presence) && !urgent {
            return Some(if self.yielded.contains(key) {
                PeerWait::Yielded
            } else {
                PeerWait::ByRule
            });
        }
        let interval = if self.urgent.contains(key) || self.returned.contains(key) {
            self.min_for(key.0, wait)
        } else {
            wait.remeet
        };
        let left = interval.saturating_sub(self.met.get(key)?.elapsed());
        (!left.is_zero()).then(|| PeerWait::Remeet {
            seconds: u32::try_from(left.as_secs().max(1)).unwrap_or(u32::MAX),
        })
    }

    /// Найменший проміжок для транспорту: `Low` чи `High`.
    fn min_for(&self, index: usize, wait: Intervals) -> Duration {
        if self.low.contains(&index) {
            wait.min_low
        } else {
            wait.min_high
        }
    }

    /// Нове власне вихідне (повідомлення або ACK): кожного знайденого вузол кличе сам ([`Self::due`]).
    fn hurry(&mut self) {
        self.urgent.extend(self.seen.keys().copied());
    }

    /// Підсумок зустрічі з `key`: завершена знімає поспіх, поступку й позначку повернення.
    fn finished(&mut self, key: Key, completed: bool) {
        if completed {
            self.urgent.remove(&key);
            self.yielded.remove(&key);
            self.returned.remove(&key);
        }
    }

    /// Співрозмовника знайдено (знову). `true`, якщо це нова звістка для інтерфейсу. Той, з ким уже була
    /// зустріч, — повернувся (знахідка №26): його кличуть через `min_remeet`. Якщо цьому вузлу є що передати
    /// (`holds`), він кличе й усупереч правилу, як із новим власним вихідним (ADR-0083): інакше співрозмовник, що
    /// не бачить повернення, чекав би `remeet` або не кликав зовсім.
    fn seen(&mut self, key: Key, addr: PeerAddr, holds: bool) -> bool {
        let was_outside = self.outside.remove(&key);
        let fresh = self.seen.insert(key, addr).is_none();
        if fresh {
            self.fresh.insert(key);
        }
        if fresh && self.met.contains_key(&key) {
            self.returned.insert(key);
            if holds {
                self.urgent.insert(key);
            }
        }
        fresh || was_outside
    }

    /// Співрозмовник зник.
    fn gone(&mut self, key: &Key) -> bool {
        self.urgent.remove(key);
        self.yielded.remove(key);
        self.returned.remove(key);
        self.fresh.remove(key);
        let was_outside = self.outside.remove(key);
        self.seen.remove(key).is_some() || was_outside
    }

    /// Співрозмовника видно, але кликати нікуди. `true`, якщо це нова звістка для інтерфейсу.
    fn outside(&mut self, key: Key) -> bool {
        self.urgent.remove(&key);
        self.yielded.remove(&key);
        self.returned.remove(&key);
        self.seen.remove(&key);
        self.outside.insert(key)
    }
}

/// Проміжки між зустрічами з одним співрозмовником.
#[derive(Clone, Copy, Debug)]
struct Intervals {
    remeet: Duration,
    min_high: Duration,
    min_low: Duration,
}

impl Intervals {
    const fn of(config: &RunConfig) -> Self {
        Self {
            remeet: config.remeet,
            min_high: config.min_remeet_high,
            min_low: config.min_remeet_low,
        }
    }
}

/// Підсумок однієї зустрічі для циклу.
#[derive(Clone, Copy, Debug, Default)]
struct Met {
    /// Сесія закрилася штатно.
    completed: bool,
    /// Отримано повідомлення: створено ACK, тобто нове власне вихідне.
    received: bool,
    /// Лінк класу `Low`.
    low: bool,
}

/// Перша подія будь-якого транспорту. Майбутні `next_event` створюються наново на кожному виклику й
/// знищуються незавершеними: транспорти мають бути до цього готові (LAN-транспорт готовий: `accept` і
/// канал mDNS не гублять подій при скасуванні).
async fn next_event_any(
    transports: &mut [Box<dyn DynTransport>],
) -> (usize, Result<TransportEvent, TransportError>) {
    if transports.is_empty() {
        return core::future::pending().await;
    }
    let mut futures: Vec<_> = transports.iter_mut().map(|t| t.next_event()).collect();
    poll_fn(|cx| {
        for (index, future) in futures.iter_mut().enumerate() {
            if let Poll::Ready(result) = future.as_mut().poll(cx) {
                return Poll::Ready((index, result));
            }
        }
        Poll::Pending
    })
    .await
}

/// Веде вузол на транспортах, доки не мине `run_for`, не прийде [`Command::Stop`] або не закриється
/// канал команд.
///
/// # Помилки
///
/// [`RunError::Transport`], якщо транспорт закрився або не прийняв нову ідентичність; помилки вузла,
/// що зупиняють зустрічі. Невдале з'єднання з одним співрозмовником — лише подія.
pub async fn serve<R>(
    node: &mut Node,
    transports: &mut [Box<dyn DynTransport>],
    config: RunConfig,
    commands: &mut mpsc::Receiver<Command>,
    events: &mpsc::UnboundedSender<CoreEvent>,
    rng: &mut R,
) -> Result<(), RunError>
where
    R: CryptoRng + ?Sized,
{
    let started = Instant::now();
    let now = |at: Instant| config.started_unix + at.duration_since(started).as_secs();
    let mut own = node.ephemeral_id(now(started), rng).0;
    for transport in transports.iter_mut() {
        transport.set_presence(config.presence)?;
        transport.set_identity(own)?;
    }
    let mut presence = config.presence;
    let mut peers = Peers::default();
    // Події, які цикл прийняв, поки стежив за одночасним викликом: обробляються першими.
    let mut backlog: VecDeque<(usize, Result<TransportEvent, TransportError>)> = VecDeque::new();
    // Закритий канал команд зупиняє цикл лише без `run_for`: з ним вузол працює до кінця строку.
    let mut commands_open = true;
    loop {
        if config
            .run_for
            .is_some_and(|limit| started.elapsed() >= limit)
        {
            return Ok(());
        }
        let current = node.ephemeral_id(now(Instant::now()), rng).0;
        if current != own {
            own = current;
            for transport in transports.iter_mut() {
                transport.set_identity(own)?;
            }
        }
        // Співрозмовник, якого щойно знайдено й не кличуть: один раз — чому (знахідка №26, ADR-0106).
        for key in core::mem::take(&mut peers.fresh) {
            if let Some(reason) = peers.wait_of(&own, &key, presence, Intervals::of(&config)) {
                let _ = events.send(CoreEvent::PeerWaiting {
                    transport_id: transports[key.0].transport_id(),
                    ephemeral: key.1,
                    reason,
                });
            }
        }
        for (key, addr) in peers.due(&own, presence, Intervals::of(&config)) {
            let (index, peer) = key;
            peers.met.insert(key, Instant::now());
            let transport_id = transports[index].transport_id();
            let link = match transports[index].connect(&addr).await {
                Ok(link) => link,
                Err(error) => {
                    let _ = events.send(CoreEvent::ConnectFailed {
                        transport_id,
                        ephemeral: peer,
                        reason: ConnectFailure::of(&error),
                    });
                    continue;
                }
            };
            let against_rule = !Peers::by_rule(&own, &key, presence);
            let met = if against_rule {
                // Кличемо всупереч правилу: співрозмовник міг подзвонити й сам. Лишається його лінк.
                let (met, swapped) = meet_yielding(
                    node,
                    transports,
                    &mut backlog,
                    link,
                    key,
                    now(Instant::now()),
                    events,
                    rng,
                )
                .await?;
                match swapped {
                    Some(incoming) => {
                        meet(node, incoming, Some(peer), now(Instant::now()), events, rng).await?
                    }
                    None => {
                        if !met.completed {
                            peers.yielded.insert(key);
                        }
                        met
                    }
                }
            } else {
                meet(node, link, Some(peer), now(Instant::now()), events, rng).await?
            };
            after(&mut peers, Some(key), met);
        }
        let ready = backlog.pop_front();
        tokio::select! {
            (index, event) = async { ready.expect("перевірено умовою") }, if ready.is_some() => {
                on_event(node, transports, &mut peers, index, event?, events, now(Instant::now()), rng).await?;
            }
            (index, event) = next_event_any(transports), if ready.is_none() => {
                on_event(node, transports, &mut peers, index, event?, events, now(Instant::now()), rng).await?;
            }
            command = commands.recv(), if commands_open => {
                let Some(command) = command else {
                    if config.run_for.is_none() {
                        return Ok(());
                    }
                    commands_open = false;
                    continue;
                };
                match command {
                    Command::Stop => return Ok(()),
                    Command::SetPresence { presence: next, reply } => {
                        presence = next;
                        for transport in transports.iter_mut() {
                            transport.set_presence(next)?;
                        }
                        let saved = node
                            .store_mut()
                            .set_passive(next == Presence::Passive)
                            .map_err(NodeError::from);
                        let _ = reply.send(saved);
                    }
                    Command::Status { reply } => {
                        let _ = reply.send(status(node, presence));
                    }
                    Command::Send { .. } => {
                        if handle(node, command, now(Instant::now()), rng) {
                            peers.hurry();
                            warn_if_full(node, events);
                        }
                    }
                    other => {
                        handle(node, other, now(Instant::now()), rng);
                    }
                }
            }
            () = sleep(IDLE_WAIT) => {}
        }
    }
}

/// Виконує команду над вузлом. `true`, якщо з'явилося нове власне повідомлення.
fn handle<R: CryptoRng + ?Sized>(node: &mut Node, command: Command, now: u64, rng: &mut R) -> bool {
    match command {
        Command::Send { to, text, reply } => {
            // Запиту надіслати не можна: це перевіряє `Node::send_recorded` (ADR-0085).
            let result = choose_form(node, &to)
                .and_then(|form| node.send_recorded(&to, &text, form, now, rng));
            let sent = result.is_ok();
            let _ = reply.send(result);
            sent
        }
        Command::AddContact {
            card,
            mutual,
            fingerprint,
            reply,
        } => {
            // Звірений одразу: інакшого додавання з картки немає (ADR-0102).
            let result = node.add_contact(&card, now).and_then(|()| {
                let id = card.node_id();
                let mut marks = node.store().contact_marks(&id)?;
                marks.verified = true;
                marks.mutual |= mutual;
                node.store_mut().set_contact_marks(&id, marks)?;
                node.store_mut()
                    .set_fingerprint(&id, &fingerprint.to_bits())?;
                Ok(id)
            });
            let _ = reply.send(result);
            false
        }
        Command::Fingerprint { node: id, reply } => {
            let _ = reply.send(stored_fingerprint(node, &id));
            false
        }
        Command::SaveFingerprint {
            node: id,
            fingerprint,
            reply,
        } => {
            let _ = reply.send(save_fingerprint(node, &id, &fingerprint));
            false
        }
        Command::MyCard { days, reply } => {
            let _ = reply.send(node.card(now, now + days * 86_400, rng));
            false
        }
        Command::Verify { node: id, reply } => {
            let result = node.store().contact_marks(&id).and_then(|mut marks| {
                marks.verified = true;
                node.store_mut().set_contact_marks(&id, marks)
            });
            let _ = reply.send(result.map_err(NodeError::from));
            false
        }
        Command::Contacts { reply } => {
            let _ = reply.send(contacts(node));
            false
        }
        Command::SetLabel {
            node: id,
            label,
            reply,
        } => {
            let result = node
                .store_mut()
                .set_contact_label(&id, &label)
                .map_err(NodeError::from);
            let _ = reply.send(result);
            false
        }
        Command::Conversation { with, reply } => {
            let _ = reply.send(conversation(node, &with, now));
            false
        }
        Command::Requests { reply } => {
            let _ = reply.send(requests(node));
            false
        }
        Command::RequestConversation { with, reply } => {
            let result = open_request(node, &with).and_then(|()| conversation(node, &with, now));
            let _ = reply.send(result);
            false
        }
        Command::AcceptRequest { node: id, reply } => {
            let _ = reply.send(node.accept_request(&id, now));
            false
        }
        Command::DeclineRequest { node: id, reply } => {
            let _ = reply.send(node.decline_request(&id, now));
            false
        }
        Command::DeleteContact { node: id, reply } => {
            let _ = reply.send(node.delete_contact(&id));
            false
        }
        Command::SetPresence { .. } | Command::Status { .. } | Command::Stop => false,
    }
}

fn stored_fingerprint(node: &Node, id: &NodeId) -> Result<Option<Fingerprint>, NodeError> {
    Ok(node
        .store()
        .fingerprint(id)?
        .map(|bits| Fingerprint::from_bits(&bits)))
}

/// Відбиток записується лише для себе, контакта або відкритого запиту: чужий `node_id` у базі розкривав би,
/// чий відбиток рахували.
fn save_fingerprint(
    node: &mut Node,
    id: &NodeId,
    fingerprint: &Fingerprint,
) -> Result<(), NodeError> {
    let store = node.store();
    if *id != node.node_id() && !store.is_contact(id)? && !store.is_request(id)? {
        return Err(NodeError::NoRequest);
    }
    node.store_mut()
        .set_fingerprint(id, &fingerprint.to_bits())?;
    Ok(())
}

/// `with` має бути відкритим запитом.
fn open_request(node: &Node, with: &NodeId) -> Result<(), NodeError> {
    if node.store().is_request(with)? {
        Ok(())
    } else {
        Err(NodeError::NoRequest)
    }
}

fn requests(node: &Node) -> Result<Vec<RequestInfo>, NodeError> {
    let mut out = Vec::new();
    for request in node.store().requests()? {
        out.push(RequestInfo {
            node_id: request.node_id,
            fingerprint: stored_fingerprint(node, &request.node_id)?,
            messages: request.messages,
            first_at: request.first_at,
            last_at: request.last_at,
        });
    }
    Ok(out)
}

/// Форма першого повідомлення (вимога 24, ревізія ADR-0071 від 2026-11-13): `NodeIdOnly` лише тоді, коли від
/// контакта вже прийшло повідомлення (`heard`), тобто він точно має нашу картку; інакше `FullIdentity`.
/// Позначка «взаємно» форми не змінює: її ставить людина, і коротка форма до того, хто картки не додав,
/// губилася б мовчки (ADR-0085, п. 7).
fn choose_form(node: &Node, to: &NodeId) -> Result<SenderForm, NodeError> {
    let marks = node.store().contact_marks(to)?;
    Ok(if marks.heard {
        SenderForm::NodeIdOnly
    } else {
        SenderForm::FullIdentity
    })
}

/// Контакти з карткою і прийняті запити (контакти без картки), за `node_id`.
fn contacts(node: &Node) -> Result<Vec<ContactInfo>, NodeError> {
    let mut ids: Vec<NodeId> = node
        .store()
        .contacts()?
        .iter()
        .map(PreKeyBundle::node_id)
        .collect();
    ids.extend(node.store().accepted()?);
    ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut out = Vec::new();
    for node_id in ids {
        out.push(ContactInfo {
            node_id,
            marks: node.store().contact_marks(&node_id)?,
            label: node.store().contact_label(&node_id)?,
            fingerprint: stored_fingerprint(node, &node_id)?,
        });
    }
    Ok(out)
}

fn conversation(node: &Node, with: &NodeId, now: u64) -> Result<Vec<HistoryItem>, NodeError> {
    let mut items = Vec::new();
    for item in node.store().conversation(with, CONVERSATION_LIMIT)? {
        items.push(match item {
            InboxItem::Message(entry) => HistoryItem::Received {
                lamport: entry.lamport,
                sent_at: entry.sent_at,
                text: entry.body.to_vec(),
            },
            InboxItem::Waiting { first, last } => HistoryItem::Waiting { first, last },
        });
    }
    for entry in node.store().outbox(with, CONVERSATION_LIMIT)? {
        let state = sent_state(node, &entry, now)?;
        items.push(HistoryItem::Sent {
            lamport: entry.lamport,
            sent_at: entry.sent_at,
            text: entry.body.to_vec(),
            bundle_id: entry.bundle_id,
            delivered_at: entry.delivered_at,
            state,
        });
    }
    items.sort_by_key(HistoryItem::lamport);
    if let Some(since) = node.silent_since(with, now)? {
        items.push(HistoryItem::NoReply { since });
    }
    Ok(items)
}

/// Статус власного повідомлення за ACK і числом копій у сховищі (ADR-0079): власний bundle стартує з L
/// копіями й лишається з однією до ACK або кінця TTL, тож менше за L — копію вже прийняв інший вузол, а
/// відсутній рядок без ACK — TTL минув. TTL перевіряється й за строком bundle: очищення йде лише після
/// зустрічей, а вузол без зустрічей інакше показував би прострочене як «у черзі». Строк — самого bundle, а не
/// часу запису: повідомлення, надіслане заново після оновлення картки (ADR-0104), має новий bundle зі своїм TTL.
fn sent_state(node: &Node, entry: &OutboxEntry, now: u64) -> Result<SentState, NodeError> {
    if entry.delivered_at.is_some() {
        return Ok(SentState::Delivered);
    }
    if node
        .store()
        .expires_at(&entry.bundle_id)?
        .is_none_or(|expires_at| now >= expires_at)
    {
        return Ok(SentState::Expired);
    }
    Ok(match node.store().copies_left(&entry.bundle_id)? {
        None => SentState::Expired,
        Some(copies) if copies < node.params().direct_copies => SentState::WithCouriers,
        Some(_) => SentState::Queued,
    })
}

fn status(node: &Node, presence: Presence) -> Result<Status, NodeError> {
    Ok(Status {
        usage: node.store().usage()?,
        profile_bytes: node.store().file_len(),
        presence,
    })
}

/// Попередження про заповнення: після зустрічі й після власного надсилання.
fn warn_if_full(node: &Node, events: &mpsc::UnboundedSender<CoreEvent>) {
    if let Ok(usage) = node.store().usage() {
        let percent = usage.percent();
        if percent >= STORAGE_WARNING_PERCENT {
            let _ = events.send(CoreEvent::StorageWarning { percent });
        }
    }
}

/// Після зустрічі з `key` (якщо співрозмовник відомий): завершена знімає поспіх і поступку; зустріч, що
/// принесла повідомлення, створила ACK — нове власне вихідне, тож поспіх до всіх знайдених.
fn after(peers: &mut Peers, key: Option<Key>, met: Met) {
    if let Some(key) = key {
        if met.low {
            peers.low.insert(key.0);
        }
        peers.finished(key, met.completed);
    }
    if met.received {
        peers.hurry();
    }
}

/// Подія транспорту: знайдено, зникло, вхідний лінк.
#[allow(clippy::too_many_arguments)] // Стан циклу, подія і її контекст.
async fn on_event<R: CryptoRng + ?Sized>(
    node: &mut Node,
    transports: &[Box<dyn DynTransport>],
    peers: &mut Peers,
    index: usize,
    event: TransportEvent,
    events: &mpsc::UnboundedSender<CoreEvent>,
    now: u64,
    rng: &mut R,
) -> Result<(), RunError> {
    let transport_id = transports[index].transport_id();
    match event {
        TransportEvent::PeerSeen { addr, ephemeral } => {
            let holds = node
                .store()
                .holds_bundles()
                .map_err(|error| RunError::Node(NodeError::Store(error)))?;
            if peers.seen((index, ephemeral), addr, holds) {
                let _ = events.send(CoreEvent::PeerSeen {
                    transport_id,
                    ephemeral,
                });
            }
        }
        TransportEvent::PeerGone { ephemeral } => {
            if peers.gone(&(index, ephemeral)) {
                let _ = events.send(CoreEvent::PeerGone {
                    transport_id,
                    ephemeral,
                });
            }
        }
        TransportEvent::PeerOutside { ephemeral } => {
            if peers.outside((index, ephemeral)) {
                let _ = events.send(CoreEvent::PeerOutside {
                    transport_id,
                    ephemeral,
                });
            }
        }
        TransportEvent::Incoming(link) => {
            let peer = link.peer();
            let key = peer.map(|peer| (index, peer));
            if let Some(key) = key {
                peers.met.insert(key, Instant::now());
            }
            let met = meet(node, link, peer, now, events, rng).await?;
            after(peers, key, met);
        }
    }
    Ok(())
}

/// Зустріч на власному лінку, викликаному всупереч [`dials_first`]. Поки рукостискання не завершилося,
/// цикл приймає події транспортів: вхідний лінк від того самого співрозмовника на тому самому транспорті
/// означає одночасний виклик, і лишається лінк від меншого `ephemeral_id`, тобто його. Власний лінк
/// обривається шляхом втраченого лінка — до кінця рукостискання це не порушення ні тут, ні в
/// співрозмовника, — а вхідний повертається викликачу. Інші події йдуть у `backlog`. Після рукостискання
/// одночасного виклику вже не буває: співрозмовник обслуговує наш лінк, отже, сам не кличе.
#[allow(clippy::too_many_arguments)] // Стан циклу, лінк і контекст зустрічі.
async fn meet_yielding<R: CryptoRng + ?Sized>(
    node: &mut Node,
    transports: &mut [Box<dyn DynTransport>],
    backlog: &mut VecDeque<(usize, Result<TransportEvent, TransportError>)>,
    link: Box<dyn LinkIo>,
    key: Key,
    now: u64,
    events: &mpsc::UnboundedSender<CoreEvent>,
    rng: &mut R,
) -> Result<(Met, Option<Box<dyn LinkIo>>), RunError> {
    let abort = AtomicBool::new(false);
    let shaken = AtomicBool::new(false);
    let mut swapped: Option<Box<dyn LinkIo>> = None;
    let met = {
        let meeting = meet_watched(node, link, Some(key.1), now, events, rng, &abort, &shaken);
        tokio::pin!(meeting);
        loop {
            let watching = swapped.is_none() && !shaken.load(Ordering::Relaxed);
            tokio::select! {
                met = &mut meeting => break met?,
                (index, event) = next_event_any(transports), if watching => match event {
                    Ok(TransportEvent::Incoming(incoming))
                        if index == key.0 && incoming.peer() == Some(key.1) =>
                    {
                        swapped = Some(incoming);
                        abort.store(true, Ordering::Relaxed);
                    }
                    other => backlog.push_back((index, other)),
                },
                // Без подій прапорець рукостискання перевіряється знову.
                () = sleep(WATCH_TICK), if watching => {}
            }
        }
    };
    Ok((met, swapped))
}

/// Одна зустріч на лінку. Співрозмовник без відомого `ephemeral_id` (вхідний від пасивного вузла)
/// дістає випадкову мітку: сховище лічить квоти чужого за міткою, а зв'язувати його нема з чим.
/// Після зустрічі: позначки «від контакта прийшло повідомлення», статус «доставлено», події.
async fn meet<R: CryptoRng + ?Sized>(
    node: &mut Node,
    link: Box<dyn LinkIo>,
    peer: Option<Ephemeral>,
    now: u64,
    events: &mpsc::UnboundedSender<CoreEvent>,
    rng: &mut R,
) -> Result<Met, RunError> {
    let never = AtomicBool::new(false);
    let shaken = AtomicBool::new(false);
    meet_watched(node, link, peer, now, events, rng, &never, &shaken).await
}

/// [`meet`] з обриванням лінка ззовні (`abort`) і позначкою кінця рукостискання (`shaken`).
#[allow(clippy::too_many_arguments)] // Ті самі аргументи, що в `meet`, і два прапорці.
async fn meet_watched<R: CryptoRng + ?Sized>(
    node: &mut Node,
    link: Box<dyn LinkIo>,
    peer: Option<Ephemeral>,
    now: u64,
    events: &mpsc::UnboundedSender<CoreEvent>,
    rng: &mut R,
    abort: &AtomicBool,
    shaken: &AtomicBool,
) -> Result<Met, RunError> {
    let info = link.info();
    let Some((class, role)) = link_caps(&info) else {
        return Ok(Met::default());
    };
    let label = PeerLabel(peer.unwrap_or_else(|| {
        let mut label = [0; 16];
        rng.fill_bytes(&mut label);
        label
    }));
    let signal = link.handshake_signal();
    let config = PipeConfig {
        role,
        class,
        peer: label,
        now,
        transport_id: info.transport_id,
    };
    let on_handshake = || {
        shaken.store(true, Ordering::Relaxed);
        signal.done();
    };
    let report = run_meeting_abortable(node, link, config, rng, on_handshake, abort).await?;
    after_meeting(node, &report, now, events)?;
    let met = Met {
        completed: report.outcome == Some(Outcome::Completed),
        received: !report.received.is_empty(),
        low: matches!(class, qrier_sync::LinkClass::Low { .. }),
    };
    let _ = events.send(CoreEvent::MeetingFinished {
        transport_id: info.transport_id,
        peer: label.0,
        role,
        outcome: report.outcome,
        received: report.received.len(),
        acked: report.own_acked.len(),
    });
    Ok(met)
}

fn after_meeting(
    node: &mut Node,
    report: &MeetingReport,
    now: u64,
    events: &mpsc::UnboundedSender<CoreEvent>,
) -> Result<(), NodeError> {
    for received in &report.received {
        // Той самий лист, що вже дійшов іншою сесією (ADR-0104): ACK відправлено, а для інтерфейсу нового немає.
        if received.delivery.duplicate {
            continue;
        }
        let from = received.delivery.peer;
        let mut marks = node.store().contact_marks(&from)?;
        if !marks.heard {
            marks.heard = true;
            node.store_mut().set_contact_marks(&from, marks)?;
        }
        let (lamport, sent_at) = node
            .store()
            .inbox_entry(received.delivery.mid)?
            .map_or((0, 0), |entry| (entry.lamport, entry.sent_at));
        let _ = events.send(CoreEvent::MessageReceived {
            from,
            lamport,
            sent_at,
        });
    }
    node.store_mut().mark_delivered(&report.own_acked, now)?;
    for bundle_id in &report.own_acked {
        let _ = events.send(CoreEvent::Delivered {
            bundle_id: *bundle_id,
        });
    }
    // Доставлене за цю зустріч «у кур'єрів» уже не показується.
    let handed: Vec<[u8; 32]> = report
        .own_handed
        .iter()
        .filter(|id| !report.own_acked.contains(id))
        .copied()
        .collect();
    if !handed.is_empty() {
        let _ = events.send(CoreEvent::HandedOver { bundle_ids: handed });
    }
    if !report.own_expired.is_empty() {
        let _ = events.send(CoreEvent::Expired {
            bundle_ids: report.own_expired.clone(),
        });
    }
    if report.spent_cards_tried > 0 {
        let _ = events.send(CoreEvent::SpentCardTried {
            cards: report.spent_cards_tried,
        });
    }
    if report.large_deferred > 0 {
        let _ = events.send(CoreEvent::LargeDeferred {
            count: report.large_deferred,
        });
    }
    warn_if_full(node, events);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(byte: u8) -> PeerAddr {
        PeerAddr::new(1, vec![byte])
    }

    const WAIT: Intervals = Intervals {
        remeet: REMEET,
        min_high: MIN_REMEET_HIGH,
        min_low: MIN_REMEET_LOW,
    };

    /// Час «колись раніше» для `met`: стільки тому почато попередню зустріч.
    fn ago(seconds: u64) -> Instant {
        Instant::now()
            .checked_sub(Duration::from_secs(seconds))
            .unwrap()
    }

    /// Співрозмовник поза підмережею (ADR-0088, ревізія 2): не кличеться, звістка для інтерфейсу — один раз;
    /// `PeerGone` прибирає й таких; `PeerSeen` знову робить досяжним.
    #[test]
    fn a_peer_outside_the_subnet_is_not_dialed_and_reported_once() {
        let own = [0x50; 16];
        let key = (0, [0x60; 16]);
        let mut peers = Peers::default();
        peers.seen.insert(key, addr(1));
        peers.hurry();
        assert!(peers.outside(key), "перша звістка");
        assert!(!peers.outside(key), "повтор — без звістки");
        assert!(
            peers.due(&own, Presence::Passive, WAIT).is_empty(),
            "кликати нікуди"
        );
        assert!(peers.urgent.is_empty(), "поспіх знято");
        assert!(peers.gone(&key), "зник і той, кого бачили поза підмережею");
        assert!(!peers.gone(&key));
    }

    #[test]
    fn connect_failures_keep_the_reason_and_drop_the_rest() {
        for (error, reason) in [
            (TransportError::TimedOut, ConnectFailure::TimedOut),
            (TransportError::Refused, ConnectFailure::Refused),
            (TransportError::OutsideSubnet, ConnectFailure::OutsideSubnet),
            (TransportError::NoAddress, ConnectFailure::NoAddress),
            (TransportError::Unreachable, ConnectFailure::Other),
            (TransportError::Closed, ConnectFailure::Other),
            (TransportError::BadAddr, ConnectFailure::Other),
        ] {
            assert_eq!(ConnectFailure::of(&error), reason, "{error}");
        }
    }

    #[test]
    fn due_peers_follow_the_dial_rule_and_the_remeet_interval() {
        let own = [0x50; 16];
        let mut peers = Peers::default();
        peers.seen.insert((0, [0x60; 16]), addr(1));
        peers.seen.insert((0, [0x40; 16]), addr(2));
        let due = peers.due(&own, Presence::Announce, WAIT);
        assert_eq!(
            due,
            vec![((0, [0x60; 16]), addr(1))],
            "кличе лише більший `ephemeral_id`"
        );
        assert_eq!(
            peers.due(&own, Presence::Passive, WAIT).len(),
            2,
            "пасивний кличе всіх"
        );
        peers.met.insert((0, [0x60; 16]), Instant::now());
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "щойно зустрілися"
        );
        peers.met.insert((0, [0x60; 16]), ago(REMEET.as_secs()));
        assert_eq!(
            peers.due(&own, Presence::Announce, WAIT).len(),
            1,
            "минув проміжок"
        );
    }

    /// Нове власне вихідне: наступна зустріч — через `min_remeet` після попередньої, а не через `remeet`; і
    /// повторюється так само, доки зустріч не завершиться обміном (ADR-0083).
    #[test]
    fn an_urgent_peer_is_due_after_the_short_interval_until_a_meeting_completes() {
        let own = [0x50; 16];
        let above = (0, [0x60; 16]);
        let mut peers = Peers::default();
        peers.seen.insert(above, addr(1));
        peers.met.insert(above, ago(MIN_REMEET_HIGH.as_secs() - 2));
        assert!(peers.due(&own, Presence::Announce, WAIT).is_empty());
        peers.hurry();
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "ще не минув короткий проміжок"
        );
        peers.met.insert(above, ago(MIN_REMEET_HIGH.as_secs()));
        assert_eq!(peers.due(&own, Presence::Announce, WAIT).len(), 1);
        // Невдала спроба: відлік наново, але знову короткий, а не `remeet`.
        peers.met.insert(above, ago(MIN_REMEET_HIGH.as_secs()));
        peers.finished(above, false);
        assert_eq!(peers.due(&own, Presence::Announce, WAIT).len(), 1);
        peers.finished(above, true);
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "після обміну — знову `remeet`"
        );
    }

    /// Поспішного вузол кличе й усупереч правилу; поступка й завершена зустріч це знімають (ADR-0083).
    #[test]
    fn an_urgent_peer_is_called_against_the_rule_until_a_meeting_completes() {
        let own = [0x50; 16];
        let below = (0, [0x40; 16]);
        let mut peers = Peers::default();
        peers.seen.insert(below, addr(1));
        assert!(!Peers::by_rule(&own, &below, Presence::Announce));
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "за правилом кличе він"
        );
        peers.hurry();
        assert_eq!(
            peers.due(&own, Presence::Announce, WAIT).len(),
            1,
            "поспіх кличе сам"
        );
        peers.finished(below, false);
        assert_eq!(
            peers.due(&own, Presence::Announce, WAIT).len(),
            1,
            "незавершена не знімає"
        );
        peers.yielded.insert(below);
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "поступка"
        );
        peers.finished(below, true);
        assert!(peers.urgent.is_empty() && peers.yielded.is_empty());
        assert!(peers.due(&own, Presence::Announce, WAIT).is_empty());
        peers.hurry();
        assert!(peers.gone(&below));
        assert!(peers.urgent.is_empty(), "зниклий не лишається в поспіху");
    }

    /// Знахідка №26 (ADR-0106): сусід, що повернувся з тим самим `ephemeral_id`, — через `min_remeet`, а не через
    /// `remeet`, доки зустріч не завершиться; той, кому є що передати, кличе й усупереч правилу. Новий сусід, з яким
    /// зустрічі ще не було, поверненням не є.
    #[test]
    fn a_returned_peer_is_due_after_the_short_interval_and_the_holder_calls_it_itself() {
        let own = [0x50; 16];
        let (above, below) = ((0, [0x60; 16]), (0, [0x40; 16]));
        let mut peers = Peers::default();
        assert!(peers.seen(above, addr(1), true));
        assert!(
            peers.returned.is_empty() && peers.urgent.is_empty(),
            "зустрічі ще не було"
        );
        peers.met.insert(above, ago(MIN_REMEET_HIGH.as_secs()));
        peers.finished(above, true);
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "звичайний `remeet`"
        );
        assert!(peers.gone(&above));
        assert!(peers.seen(above, addr(1), false));
        assert!(peers.returned.contains(&above));
        assert!(
            !peers.urgent.contains(&above),
            "нічого не тримає — не поспішає"
        );
        assert_eq!(
            peers.due(&own, Presence::Announce, WAIT).len(),
            1,
            "повернувся — короткий проміжок"
        );
        peers.finished(above, false);
        assert!(peers.returned.contains(&above), "незавершена не знімає");
        peers.finished(above, true);
        assert!(peers.returned.is_empty());
        // Повернення того, хто за правилом кличе сам: цей вузол кличе, лише коли йому є що передати.
        peers.seen(below, addr(2), false);
        peers.met.insert(below, ago(MIN_REMEET_HIGH.as_secs()));
        peers.gone(&below);
        peers.seen(below, addr(2), false);
        assert!(
            peers.due(&own, Presence::Announce, WAIT).is_empty(),
            "за правилом кличе він"
        );
        peers.gone(&below);
        peers.seen(below, addr(2), true);
        assert_eq!(
            peers.due(&own, Presence::Announce, WAIT),
            vec![(below, addr(2))],
            "тримає bundle — кличе сам"
        );
        assert!(peers.gone(&below));
        assert!(
            peers.returned.is_empty() && peers.urgent.is_empty() && !peers.fresh.contains(&below),
            "зниклий нічого не лишає, крім часу зустрічі"
        );
    }

    /// Чому зустріч із видимим співрозмовником не починається (знахідка №26): правило, поступка або проміжок.
    #[test]
    fn the_wait_of_a_visible_peer_names_its_reason() {
        let own = [0x50; 16];
        let (above, below) = ((0, [0x60; 16]), (0, [0x40; 16]));
        let mut peers = Peers::default();
        peers.seen(above, addr(1), false);
        peers.seen(below, addr(2), false);
        assert_eq!(peers.fresh.len(), 2);
        assert_eq!(
            peers.wait_of(&own, &above, Presence::Announce, WAIT),
            None,
            "кличемо одразу"
        );
        assert_eq!(
            peers.wait_of(&own, &below, Presence::Announce, WAIT),
            Some(PeerWait::ByRule)
        );
        peers.urgent.insert(below);
        peers.yielded.insert(below);
        assert_eq!(
            peers.wait_of(&own, &below, Presence::Announce, WAIT),
            Some(PeerWait::Yielded)
        );
        peers.met.insert(above, Instant::now());
        let Some(PeerWait::Remeet { seconds }) =
            peers.wait_of(&own, &above, Presence::Announce, WAIT)
        else {
            panic!("щойно зустрілися — чекаємо проміжку");
        };
        assert!(
            seconds > 0 && u64::from(seconds) <= REMEET.as_secs(),
            "{seconds}"
        );
        // Той, що повернувся, чекає лише короткого проміжку, а не `remeet`.
        peers.returned.insert(above);
        let Some(PeerWait::Remeet { seconds }) =
            peers.wait_of(&own, &above, Presence::Announce, WAIT)
        else {
            panic!("щойно зустрілися — чекаємо короткого проміжку");
        };
        assert!(u64::from(seconds) <= MIN_REMEET_HIGH.as_secs(), "{seconds}");
    }

    #[test]
    fn the_short_interval_follows_the_link_class() {
        let own = [0x50; 16];
        let (high, low) = ((0, [0x60; 16]), (1, [0x61; 16]));
        let mut peers = Peers::default();
        for key in [high, low] {
            peers.seen.insert(key, addr(1));
            peers.met.insert(key, ago(MIN_REMEET_HIGH.as_secs()));
        }
        peers.low.insert(1);
        peers.hurry();
        assert_eq!(
            peers.due(&own, Presence::Announce, WAIT),
            vec![(high, addr(1))],
            "`Low` чекає 30 с, а не 10"
        );
        assert_eq!(peers.min_for(0, WAIT), MIN_REMEET_HIGH);
        assert_eq!(peers.min_for(1, WAIT), MIN_REMEET_LOW);
    }

    #[test]
    fn frames_links_are_not_driven_by_the_stream_loop() {
        let info = LinkInfo {
            framing: Framing::Frames { mtu: 244 },
            class: qrier_transport::LinkClass::Low { contact_bytes: 100 },
            transport_id: 9,
            role: qrier_transport::Role::Listener,
        };
        assert_eq!(link_caps(&info), None);
        let stream = LinkInfo {
            framing: Framing::Stream,
            ..info
        };
        assert_eq!(
            link_caps(&stream),
            Some((
                qrier_sync::LinkClass::Low { contact_bytes: 100 },
                qrier_sync::Role::Responder
            ))
        );
        let dialed = LinkInfo {
            role: qrier_transport::Role::Dialer,
            ..stream
        };
        assert_eq!(
            link_caps(&dialed).map(|caps| caps.1),
            Some(qrier_sync::Role::Initiator)
        );
    }
}
