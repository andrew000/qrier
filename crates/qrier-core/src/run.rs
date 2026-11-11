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
}

impl HistoryItem {
    fn lamport(&self) -> u64 {
        match self {
            Self::Received { lamport, .. } | Self::Sent { lamport, .. } => *lamport,
            Self::Waiting { first, .. } => *first,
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
    /// Додати контакт із картки.
    AddContact {
        /// Картка.
        card: Box<PreKeyBundle>,
        /// Картками обмінялися взаємно.
        mutual: bool,
        /// Відповідь.
        reply: oneshot::Sender<Result<NodeId, NodeError>>,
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
    /// Стан вузла для налаштувань.
    Status {
        /// Відповідь.
        reply: oneshot::Sender<Result<Status, NodeError>>,
    },
    /// Зупинити цикл.
    Stop,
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
    },
    /// Великий bundle чекає кращого лінка (вимоги 17, 22).
    LargeDeferred {
        /// Скільки.
        count: u32,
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
}

impl Peers {
    /// Чи кличе цей вузол співрозмовника за правилом [`dials_first`].
    fn by_rule(own: &Ephemeral, key: &Key, presence: Presence) -> bool {
        dials_first(own, &key.1, presence)
    }

    /// Кого кликати зараз.
    fn due(&self, own: &Ephemeral, presence: Presence, remeet: Duration) -> Vec<(Key, PeerAddr)> {
        self.seen
            .iter()
            .filter(|(key, _)| {
                Self::by_rule(own, key, presence)
                    || (self.urgent.contains(*key) && !self.yielded.contains(*key))
            })
            .filter(|(key, _)| self.met.get(*key).is_none_or(|at| at.elapsed() >= remeet))
            .map(|(key, addr)| (*key, addr.clone()))
            .collect()
    }

    /// Нове власне вихідне (повідомлення або ACK): кожного знайденого вузол кличе сам, і наступна зустріч
    /// з ним — не пізніше ніж через `min_remeet` його класу після попередньої, а не через `remeet`.
    fn hurry(&mut self, remeet: Duration, min_high: Duration, min_low: Duration) {
        self.urgent.extend(self.seen.keys().copied());
        for (key, at) in &mut self.met {
            let min = if self.low.contains(&key.0) {
                min_low
            } else {
                min_high
            };
            let Some(shift) = remeet.checked_sub(min) else {
                continue;
            };
            if at.elapsed() < remeet
                && let Some(earlier) = at.checked_sub(shift)
            {
                *at = earlier;
            }
        }
    }

    /// Підсумок зустрічі з `key`: завершена знімає й поспіх, і поступку.
    fn finished(&mut self, key: Key, completed: bool) {
        if completed {
            self.urgent.remove(&key);
            self.yielded.remove(&key);
        }
    }

    /// Співрозмовник зник.
    fn gone(&mut self, key: &Key) -> bool {
        self.urgent.remove(key);
        self.yielded.remove(key);
        self.seen.remove(key).is_some()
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
        for (key, addr) in peers.due(&own, presence, config.remeet) {
            let (index, peer) = key;
            peers.met.insert(key, Instant::now());
            let transport_id = transports[index].transport_id();
            let link = match transports[index].connect(&addr).await {
                Ok(link) => link,
                Err(_) => {
                    let _ = events.send(CoreEvent::ConnectFailed {
                        transport_id,
                        ephemeral: peer,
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
            after(&mut peers, Some(key), met, &config);
        }
        let ready = backlog.pop_front();
        tokio::select! {
            (index, event) = async { ready.expect("перевірено умовою") }, if ready.is_some() => {
                on_event(node, transports, &mut peers, index, event?, events, &config, now(Instant::now()), rng).await?;
            }
            (index, event) = next_event_any(transports), if ready.is_none() => {
                on_event(node, transports, &mut peers, index, event?, events, &config, now(Instant::now()), rng).await?;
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
                            peers.hurry(config.remeet, config.min_remeet_high, config.min_remeet_low);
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
            let result = choose_form(node, &to)
                .and_then(|form| node.send_recorded(&to, &text, form, now, rng));
            let sent = result.is_ok();
            let _ = reply.send(result);
            sent
        }
        Command::AddContact {
            card,
            mutual,
            reply,
        } => {
            let result = node.add_contact(&card, now).and_then(|()| {
                let id = card.node_id();
                if mutual {
                    let mut marks = node.store().contact_marks(&id)?;
                    marks.mutual = true;
                    node.store_mut().set_contact_marks(&id, marks)?;
                }
                Ok(id)
            });
            let _ = reply.send(result);
            false
        }
        Command::MyCard { days, reply } => {
            let _ = reply.send(node.card(now + days * 86_400, rng));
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
        Command::SetPresence { .. } | Command::Status { .. } | Command::Stop => false,
    }
}

/// Форма першого повідомлення (вимога 24): `NodeIdOnly`, якщо контакт має нашу картку — картками
/// обмінялися взаємно або від нього вже прийшло повідомлення; інакше `FullIdentity`.
fn choose_form(node: &Node, to: &NodeId) -> Result<SenderForm, NodeError> {
    let marks = node.store().contact_marks(to)?;
    Ok(if marks.mutual || marks.heard {
        SenderForm::NodeIdOnly
    } else {
        SenderForm::FullIdentity
    })
}

fn contacts(node: &Node) -> Result<Vec<ContactInfo>, NodeError> {
    let mut out = Vec::new();
    for card in node.store().contacts()? {
        let node_id = card.node_id();
        out.push(ContactInfo {
            node_id,
            marks: node.store().contact_marks(&node_id)?,
            label: node.store().contact_label(&node_id)?,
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
    Ok(items)
}

/// Статус власного повідомлення за ACK і числом копій у сховищі (ADR-0079): власний bundle стартує з L
/// копіями й лишається з однією до ACK або кінця TTL, тож менше за L — копію вже прийняв інший вузол, а
/// відсутній рядок без ACK — TTL минув. TTL рахується й від часу надсилання: очищення йде лише після
/// зустрічей, а вузол без зустрічей інакше показував би прострочене як «у черзі».
fn sent_state(node: &Node, entry: &OutboxEntry, now: u64) -> Result<SentState, NodeError> {
    if entry.delivered_at.is_some() {
        return Ok(SentState::Delivered);
    }
    let ttl = u64::from(node.params().direct_ttl);
    if now >= entry.sent_at.saturating_add(ttl) {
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
fn after(peers: &mut Peers, key: Option<Key>, met: Met, config: &RunConfig) {
    if let Some(key) = key {
        if met.low {
            peers.low.insert(key.0);
        }
        peers.finished(key, met.completed);
    }
    if met.received {
        peers.hurry(config.remeet, config.min_remeet_high, config.min_remeet_low);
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
    config: &RunConfig,
    now: u64,
    rng: &mut R,
) -> Result<(), RunError> {
    let transport_id = transports[index].transport_id();
    match event {
        TransportEvent::PeerSeen { addr, ephemeral } => {
            if peers.seen.insert((index, ephemeral), addr).is_none() {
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
        TransportEvent::Incoming(link) => {
            let peer = link.peer();
            let key = peer.map(|peer| (index, peer));
            if let Some(key) = key {
                peers.met.insert(key, Instant::now());
            }
            let met = meet(node, link, peer, now, events, rng).await?;
            after(peers, key, met, config);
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

    #[test]
    fn due_peers_follow_the_dial_rule_and_the_remeet_interval() {
        let own = [0x50; 16];
        let mut peers = Peers::default();
        peers.seen.insert((0, [0x60; 16]), addr(1));
        peers.seen.insert((0, [0x40; 16]), addr(2));
        let due = peers.due(&own, Presence::Announce, REMEET);
        assert_eq!(
            due,
            vec![((0, [0x60; 16]), addr(1))],
            "кличе лише більший `ephemeral_id`"
        );
        assert_eq!(
            peers.due(&own, Presence::Passive, REMEET).len(),
            2,
            "пасивний кличе всіх"
        );
        peers.met.insert((0, [0x60; 16]), Instant::now());
        assert!(
            peers.due(&own, Presence::Announce, REMEET).is_empty(),
            "щойно зустрілися"
        );
        assert_eq!(
            peers.due(&own, Presence::Announce, Duration::ZERO).len(),
            1,
            "минув проміжок"
        );
    }

    #[test]
    fn a_new_message_brings_the_next_meeting_to_the_short_interval() {
        let mut peers = Peers::default();
        let key = (0, [0x60; 16]);
        peers.seen.insert(key, addr(1));
        let met = Instant::now();
        peers.met.insert(key, met);
        peers.hurry(REMEET, MIN_REMEET_HIGH, MIN_REMEET_LOW);
        let shifted = peers.met[&key];
        assert_eq!(met.duration_since(shifted), REMEET - MIN_REMEET_HIGH);
        // Наступна зустріч — через `min_remeet` після попередньої, а не одразу.
        assert!(
            peers
                .due(&[0x50; 16], Presence::Announce, REMEET)
                .is_empty()
        );
        let mut long_ago = Peers::default();
        long_ago.met.insert(key, met);
        long_ago.hurry(REMEET, REMEET, REMEET);
        assert_eq!(
            long_ago.met[&key], met,
            "без різниці проміжків нічого не змінюється"
        );
    }

    /// Нове власне вихідне: вузол кличе й того, кого за правилом кликати не мав; поступка й завершена
    /// зустріч це знімають (ADR-0083).
    #[test]
    fn an_urgent_peer_is_called_against_the_rule_until_a_meeting_completes() {
        let own = [0x50; 16];
        let below = (0, [0x40; 16]);
        let mut peers = Peers::default();
        peers.seen.insert(below, addr(1));
        assert!(!Peers::by_rule(&own, &below, Presence::Announce));
        assert!(
            peers.due(&own, Presence::Announce, REMEET).is_empty(),
            "за правилом кличе він"
        );
        peers.hurry(REMEET, MIN_REMEET_HIGH, MIN_REMEET_LOW);
        assert_eq!(
            peers.due(&own, Presence::Announce, REMEET).len(),
            1,
            "поспіх кличе сам"
        );
        peers.finished(below, false);
        assert_eq!(
            peers.due(&own, Presence::Announce, REMEET).len(),
            1,
            "незавершена не знімає"
        );
        peers.yielded.insert(below);
        assert!(
            peers.due(&own, Presence::Announce, REMEET).is_empty(),
            "поступка"
        );
        peers.finished(below, true);
        assert!(peers.urgent.is_empty() && peers.yielded.is_empty());
        assert!(peers.due(&own, Presence::Announce, REMEET).is_empty());
        peers.hurry(REMEET, MIN_REMEET_HIGH, MIN_REMEET_LOW);
        assert!(peers.gone(&below));
        assert!(peers.urgent.is_empty(), "зниклий не лишається в поспіху");
    }

    #[test]
    fn the_short_interval_follows_the_link_class() {
        let (high, low) = ((0, [0x60; 16]), (1, [0x61; 16]));
        let mut peers = Peers::default();
        let met = Instant::now();
        for key in [high, low] {
            peers.seen.insert(key, addr(1));
            peers.met.insert(key, met);
        }
        peers.low.insert(1);
        peers.hurry(REMEET, MIN_REMEET_HIGH, MIN_REMEET_LOW);
        assert_eq!(
            met.duration_since(peers.met[&high]),
            REMEET - MIN_REMEET_HIGH
        );
        assert_eq!(met.duration_since(peers.met[&low]), REMEET - MIN_REMEET_LOW);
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
