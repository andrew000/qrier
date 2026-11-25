//! API для інтерфейсу: [`Core`] запускає завдання вузла над транспортами й дає команди як `async fn`;
//! події йдуть каналом. Кожна команда — одна дія інтерфейсу (`qrier-desktop`, ADR-0078, ADR-0084); UI не бачить ні вузла, ні
//! сховища (`AGENTS.md` §2, `docs/plan-core.md`, «API для UI»).

use qrier_crypto::{NodeId, PreKeyBundle};
use qrier_store::Sent;
use qrier_transport::{DynTransport, Presence};
use rand_core::CryptoRng;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use std::path::Path;

use qrier_keystore::SecretStore;
use qrier_store::StoreError;

use crate::NodeError;
use crate::fingerprint::Fingerprint;
use crate::node::Node;
use crate::profile::{CoreError, wipe};
use crate::run::{
    Command, ContactInfo, CoreEvent, HistoryItem, RequestInfo, RunConfig, RunError, Status, serve,
};

/// Скільки команд чекає в черзі завдання вузла.
const COMMAND_QUEUE: usize = 64;

/// Помилка API.
#[derive(Debug)]
pub enum ApiError {
    /// Вузол відмовив.
    Node(NodeError),
    /// Завдання вузла вже зупинено.
    Stopped,
    /// Цикл закінчився помилкою (під час [`Core::close`]).
    Run(RunError),
    /// Сховище не закрилося.
    Store(StoreError),
    /// Профіль не стерто.
    Profile(CoreError),
}

impl core::fmt::Display for ApiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Node(error) => write!(f, "{error}"),
            Self::Stopped => f.write_str("вузол зупинено"),
            Self::Run(error) => write!(f, "{error}"),
            Self::Store(error) => write!(f, "сховище: {error}"),
            Self::Profile(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<NodeError> for ApiError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

/// Канал команд: його можна клонувати в інший потік (наприклад, читання стандартного вводу в CLI) і
/// надсилати звідти з `blocking_send`.
pub type CommandSender = mpsc::Sender<Command>;

/// Запущений вузол.
pub struct Core {
    commands: CommandSender,
    task: JoinHandle<(Node, Result<(), RunError>)>,
    node_id: NodeId,
}

impl Core {
    /// Запускає завдання вузла на поточному рантаймі `tokio`. Повертає дескриптор і канал подій.
    pub fn spawn<R>(
        node: Node,
        transports: Vec<Box<dyn DynTransport>>,
        config: RunConfig,
        mut rng: R,
    ) -> (Self, mpsc::UnboundedReceiver<CoreEvent>)
    where
        R: CryptoRng + Send + 'static,
    {
        let node_id = node.node_id();
        let (commands, mut receiver) = mpsc::channel(COMMAND_QUEUE);
        let (events, listener) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut node = node;
            let mut transports = transports;
            let result = serve(
                &mut node,
                &mut transports,
                config,
                &mut receiver,
                &events,
                &mut rng,
            )
            .await;
            (node, result)
        });
        (
            Self {
                commands,
                task,
                node_id,
            },
            listener,
        )
    }

    /// Канал команд для іншого потоку.
    #[must_use]
    pub fn commands(&self) -> CommandSender {
        self.commands.clone()
    }

    async fn ask<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<Result<T, NodeError>>) -> Command,
    ) -> Result<T, ApiError> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(command(reply))
            .await
            .map_err(|_| ApiError::Stopped)?;
        Ok(answer.await.map_err(|_| ApiError::Stopped)??)
    }

    /// Надсилає текст контакту (форму першого повідомлення обирає ядро) і прискорює зустрічі.
    ///
    /// # Помилки
    ///
    /// [`ApiError`]; [`NodeError::PendingRequest`], якщо `to` — неприйнятий запит.
    pub async fn send(&self, to: NodeId, text: Vec<u8>) -> Result<Sent, ApiError> {
        self.ask(|reply| Command::Send { to, text, reply }).await
    }

    /// Додає контакт із картки одразу звіреним — єдина дія додавання з картки (рішення власника 2026-11-25,
    /// ADR-0102): картку з QR чи файлу додають лише після звірки шести слів, тож інтерфейс кличе це, коли
    /// людина підтвердила, що слова збігаються. `mutual` — картками обмінялися взаємно.
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn add_verified_contact(
        &self,
        card: PreKeyBundle,
        mutual: bool,
    ) -> Result<NodeId, ApiError> {
        self.ask(|reply| Command::AddContact {
            card: Box::new(card),
            mutual,
            reply,
        })
        .await
    }

    /// Власна картка зі строком у добах.
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn my_card(&self, days: u64) -> Result<PreKeyBundle, ApiError> {
        self.ask(|reply| Command::MyCard { days, reply }).await
    }

    /// Позначає відбиток контакта звіреним.
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn verify(&self, node: NodeId) -> Result<(), ApiError> {
        self.ask(|reply| Command::Verify { node, reply }).await
    }

    /// Власний `node_id`.
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Власний відбиток із шести слів: його показують контакту для звірення.
    #[must_use]
    pub fn my_fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.node_id)
    }

    /// Відбиток контакта: його звіряють із тим, що показує контакт, і лише тоді кличуть
    /// [`Self::verify`].
    #[must_use]
    pub fn fingerprint(node: &NodeId) -> Fingerprint {
        Fingerprint::of(node)
    }

    /// Контакти з позначками.
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn contacts(&self) -> Result<Vec<ContactInfo>, ApiError> {
        self.ask(|reply| Command::Contacts { reply }).await
    }

    /// Розмова з контактом: отримане, надіслане, дірки.
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn conversation(&self, with: NodeId) -> Result<Vec<HistoryItem>, ApiError> {
        self.ask(|reply| Command::Conversation { with, reply })
            .await
    }

    /// Відкриті запити від незнайомих, спершу новіші (ADR-0085).
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn requests(&self) -> Result<Vec<RequestInfo>, ApiError> {
        self.ask(|reply| Command::Requests { reply }).await
    }

    /// Повідомлення запиту: отримане й дірки. Надісланого в запиті не буває.
    ///
    /// # Помилки
    ///
    /// [`ApiError`]; [`NodeError::NoRequest`], якщо `with` не відкритий запит.
    pub async fn request_conversation(&self, with: NodeId) -> Result<Vec<HistoryItem>, ApiError> {
        self.ask(|reply| Command::RequestConversation { with, reply })
            .await
    }

    /// Приймає запит: відправник стає контактом без картки з позначкою «від контакта прийшло
    /// повідомлення», без «звірено» і без «взаємно»; сесія й історія лишаються. Звірити відбиток і поставити
    /// «взаємно» можна потім звичним способом.
    ///
    /// # Помилки
    ///
    /// [`ApiError`]; [`NodeError::NoRequest`].
    pub async fn accept_request(&self, node: NodeId) -> Result<(), ApiError> {
        self.ask(|reply| Command::AcceptRequest { node, reply })
            .await
    }

    /// Відхиляє запит: повідомлення й сесія видаляються, відправник потрапляє до списку відхилених, і його
    /// наступні перші повідомлення не зберігаються й не підтверджуються ACK. Картка цього вузла, додана
    /// вручну, знімає відхилення.
    ///
    /// # Помилки
    ///
    /// [`ApiError`]; [`NodeError::NoRequest`].
    pub async fn decline_request(&self, node: NodeId) -> Result<(), ApiError> {
        self.ask(|reply| Command::DeclineRequest { node, reply })
            .await
    }

    /// Анонс або пасивний режим; режим зберігається в профілі й діє після наступного розблокування
    /// ([`Node::stored_presence`]).
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn set_presence(&self, presence: Presence) -> Result<(), ApiError> {
        self.ask(|reply| Command::SetPresence { presence, reply })
            .await
    }

    /// Ставить локальну мітку контакта; порожній рядок знімає її. Довжина — до
    /// [`crate::LABEL_MAX_CHARS`] символів, без керівних символів.
    ///
    /// # Помилки
    ///
    /// [`ApiError`]; недопустима мітка — [`NodeError::Store`].
    pub async fn set_label(&self, node: NodeId, label: String) -> Result<(), ApiError> {
        self.ask(|reply| Command::SetLabel { node, label, reply })
            .await
    }

    /// Заповнення файлу, розмір профілю й режим присутності (вимога Я9).
    ///
    /// # Помилки
    ///
    /// [`ApiError`].
    pub async fn status(&self) -> Result<Status, ApiError> {
        self.ask(|reply| Command::Status { reply }).await
    }

    /// Чекає кінця завдання (минув `run_for` або [`Self::stop`]) і віддає вузол, щоб закрити сховище.
    ///
    /// # Помилки
    ///
    /// [`RunError`] циклу; вузол повертається і тоді.
    pub async fn join(self) -> (Option<Node>, Result<(), RunError>) {
        drop(self.commands);
        match self.task.await {
            Ok((node, result)) => (Some(node), result),
            Err(_) => (None, Ok(())),
        }
    }

    /// Зупиняє завдання й віддає вузол.
    pub async fn stop(self) -> (Option<Node>, Result<(), RunError>) {
        let _ = self.commands.send(Command::Stop).await;
        self.join().await
    }

    /// Блокування (вимога Я3): зупиняє цикл, закриває сховище з замороженим часом файлів (ADR-0077) і
    /// звільняє ключі сховища з пам'яті разом із вузлом. Після нього вузол знову відкривається лише за PIN.
    ///
    /// # Помилки
    ///
    /// [`ApiError::Store`], якщо сховище не закрилося; [`ApiError::Run`], якщо цикл закінчився помилкою
    /// (сховище тоді все одно закрите); [`ApiError::Stopped`], якщо завдання вузла впало.
    pub async fn close(self, now: u64) -> Result<(), ApiError> {
        let (node, result) = self.stop().await;
        let node = node.ok_or(ApiError::Stopped)?;
        node.into_store().close(now).map_err(ApiError::Store)?;
        result.map_err(ApiError::Run)
    }

    /// Знищення з налаштувань (вимога Я4): [`Self::close`], далі [`crate::profile::wipe`] — спершу
    /// секрети в keystore, потім файли. Помилка циклу стиранню не заважає: профіль знищується однаково.
    ///
    /// # Помилки
    ///
    /// [`ApiError::Profile`], якщо секрети чи файли не стерто; [`ApiError::Store`].
    pub async fn wipe<R: CryptoRng + ?Sized>(
        self,
        path: &Path,
        secrets: &dyn SecretStore,
        now: u64,
        rng: &mut R,
    ) -> Result<(), ApiError> {
        match self.close(now).await {
            Ok(()) | Err(ApiError::Run(_)) => {}
            Err(error) => return Err(error),
        }
        wipe(path, secrets, rng).map_err(ApiError::Profile)
    }
}
