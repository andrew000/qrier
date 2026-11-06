//! Стан-машина зустрічі без вводу-виводу: вхід є байтами і подіями, вихід є байтами, командами до
//! сховища й подіями. Часу, потоків і таймерів тут немає: час приходить через [`Input::Tick`],
//! випадковість через параметр `rng`, кожен виклик завершується негайно (ADR-0036).

use std::collections::VecDeque;

use qrier_bundle::AckProof;
use qrier_crypto::{Epoch, LinkKey, NodeId, TagKey};
use qrier_store::PeerLabel;
use rand_core::CryptoRng;

use crate::SyncError;
use crate::command::{Command, Local, Reply, Summary};
use crate::filter::{
    Filter, FilterClass, RECIPIENT_HASHES, RECONCILE_HASHES, recipient_filter, reconcile_capacity,
    reconcile_log2,
};
use crate::framing::{Deframer, Encoder, Framing};
use crate::link::{Link, Role};
use crate::quota::ProofQuota;
use crate::reveal::{build_slots, candidates, contact_prefix, find_match};
use crate::wire::{AbortReason, Hello, Message, PREFIX_LEN, PROOF_LEN, PROPHET_ENTRY_LEN};

/// Скільки порушень за сесію дають [`AbortReason::Violations`] і [`Event::PeerBanned`].
pub const MAX_VIOLATIONS: u32 = 8;
/// Скільки сесій просить [`Command::LoadLocal`]: межа класу 4 KiB і ще одна, щоб помітити решту.
pub const LOCAL_LIMIT: u32 = FilterClass::K4.capacity() as u32 + 1;

/// Найбільше доказів в одному повідомленні.
const PROOFS_PER_MESSAGE: usize = 255;

/// Клас лінка: визначає межі й правила передачі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkClass {
    /// Вузький лінк: BLE.
    Low,
    /// Широкий лінк: LAN.
    High,
}

impl LinkClass {
    const fn handshake_timeout_ms(self) -> u64 {
        match self {
            Self::Low => 5_000,
            Self::High => 10_000,
        }
    }

    const fn idle_timeout_ms(self) -> u64 {
        match self {
            Self::Low => 3_000,
            Self::High => 10_000,
        }
    }

    const fn stream_timeout_ms(self) -> u64 {
        match self {
            Self::Low => 2_000,
            Self::High => 5_000,
        }
    }

    /// Найбільша довжина фільтра звіряння: `log2` байтів.
    #[must_use]
    pub const fn max_reconcile_log2(self) -> u8 {
        match self {
            Self::Low => 12,
            Self::High => 15,
        }
    }

    /// Найбільша кількість записів у `Contacts`.
    #[must_use]
    pub const fn max_contacts(self) -> usize {
        match self {
            Self::Low => 64,
            Self::High => 512,
        }
    }

    /// Скільки bundle для ретрансляції відбирає сканування.
    #[must_use]
    pub const fn relay_offer_limit(self) -> u32 {
        match self {
            Self::Low => 512,
            Self::High => 16_384,
        }
    }

    /// Скільки доказів надсилається контакту: на `Low` одне повідомлення, на `High` 16. Частку
    /// байтів контакту обмежить розклад передачі.
    const fn contact_proofs_to_send(self) -> u32 {
        match self {
            Self::Low => 255,
            Self::High => 4_080,
        }
    }
}

/// Скільки доказів надсилається чужому: не більше за його межу приймання.
const STRANGER_PROOFS_TO_SEND: u32 = 255;

/// Властивості лінка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkCaps {
    /// Як лінк передає Noise-повідомлення.
    pub framing: Framing,
    /// Клас.
    pub class: LinkClass,
    /// Ідентифікатор транспорту, входить до `prologue`; 0 для симулятора.
    pub transport_id: u16,
}

/// Подія, яку подає викликач.
#[derive(Debug)]
pub enum Input<'a> {
    /// Байти з лінка.
    Link(&'a [u8]),
    /// Лінк зник.
    LinkLost,
    /// Хід часу.
    Tick {
        /// Монотонний час, мс.
        now_ms: u64,
    },
    /// Відповідь на команду.
    Reply(Reply),
}

/// Чому закрилася сесія.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Лінк зник.
    LinkLost,
    /// Сторона надіслала `Abort`.
    PeerAborted(AbortReason),
    /// Порушення формату або порядку, зокрема збій Noise.
    Malformed,
    /// Забагато порушень.
    Violations,
    /// Час вичерпано до кінця `Reveal`.
    TimedOut,
    /// Простій під час обміну; записане лишається чинним.
    Idle,
    /// Внутрішня помилка цього вузла.
    Internal,
}

/// Зведення співрозмовника з `Hello`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSummary {
    /// `⌊log2(кількість + 1)⌋`.
    pub count_log2: u8,
    /// Найновіша година.
    pub newest_hour: u32,
    /// Найстаріша година.
    pub oldest_hour: u32,
}

/// Подія для викликача.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// Обидві сторони обмінялися `Hello`.
    HelloDone(PeerSummary),
    /// Не всі сесії вмістилися до фільтра цієї зустрічі: решта не отримає своїх bundle.
    FilterTruncated,
    /// Співрозмовник довів парний ключ цієї сесії, а цей вузол довів йому свій.
    PeerRevealed {
        /// Хто це.
        node: NodeId,
    },
    /// Оцінки співрозмовника для спільних контактів: транзитивне оновлення рахує `qrier-router`.
    ProphetReceived(Vec<(NodeId, f32)>),
    /// Докази застосовано.
    AcksApplied {
        /// Скільки bundle видалено.
        removed: u32,
        /// Власні bundle, про доставку яких дізнався цей вузол.
        own_acked: Vec<[u8; 32]>,
    },
    /// Відібрано bundle, яких немає у фільтрі співрозмовника.
    RelayOffer {
        /// Скільки.
        count: usize,
    },
    /// Цього співрозмовника варто не приймати 15 хвилин, поки його ID не зміниться.
    PeerBanned,
    /// Сесію закрито; більше нічого не буде.
    Closed(Outcome),
}

/// Байти, надіслані на лінк, за фазами.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseStats {
    /// Рукостискання Noise.
    pub handshake: u64,
    /// `PqInit` або `PqResp`.
    pub rekey: u64,
    /// `Hello`.
    pub hello: u64,
    /// `Reveal`.
    pub reveal: u64,
    /// `Contacts` і `Prophet`.
    pub contacts: u64,
    /// `Acks`.
    pub acks: u64,
    /// `Reconcile`.
    pub reconcile: u64,
    /// Решта.
    pub other: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Handshake,
    Rekey,
    Hello,
    Reveal,
    Exchange,
    Closed,
}

#[derive(Clone, Copy)]
enum Phase {
    Handshake,
    Rekey,
    Hello,
    Reveal,
    Contacts,
    Acks,
    Reconcile,
    Other,
}

/// Хто такий співрозмовник після взаємного розкриття.
struct Revealed {
    node: NodeId,
    /// Надіслані префікси, щоб зіставити отримані оцінки.
    sent: Vec<([u8; PREFIX_LEN], NodeId)>,
    contacts_received: bool,
    prophet_received: bool,
}

/// Одна зустріч. `handle` і `poll_*` не панікують на жодному вході.
pub struct Session {
    role: Role,
    class: LinkClass,
    framing: Framing,
    peer: PeerLabel,
    first_contact: TagKey,
    link: Link,
    encoder: Encoder,
    deframer: Deframer,
    stage: Stage,
    out: VecDeque<Vec<u8>>,
    /// Скільки байтів першого елемента `out` уже віддано; лише на потоці.
    out_offset: usize,
    commands: VecDeque<Command>,
    events: VecDeque<Event>,
    local: Option<Local>,
    hello_sent: bool,
    peer_filter: Option<Filter>,
    peer_summary: Option<PeerSummary>,
    /// Сесії, для яких надіслано слот.
    reveal_sent: Vec<usize>,
    revealed: Option<Revealed>,
    proofs: Option<ProofQuota>,
    reconcile_received: bool,
    relay_offer: Vec<[u8; 32]>,
    violations: u32,
    clock_ms: u64,
    started_ms: u64,
    last_activity_ms: u64,
    stats: PhaseStats,
}

impl Session {
    /// Починає зустріч. Ініціатор одразу має перше повідомлення для [`Self::poll_transmit`].
    /// `peer` є міткою лінка для квот, `first_contact` власним ключем тегів першого контакту.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Protocol`] за непридатного `mtu`, [`SyncError::Crypto`], якщо не вдалося
    /// створити стан Noise.
    pub fn new(
        role: Role,
        caps: LinkCaps,
        link_key: &LinkKey,
        peer: PeerLabel,
        first_contact: TagKey,
        now_ms: u64,
    ) -> Result<Self, SyncError> {
        let mut session = Self {
            role,
            class: caps.class,
            framing: caps.framing,
            peer,
            first_contact,
            link: Link::new(role, link_key, caps.transport_id)?,
            encoder: Encoder::new(caps.framing),
            deframer: Deframer::new(caps.framing)?,
            stage: Stage::Handshake,
            out: VecDeque::new(),
            out_offset: 0,
            commands: VecDeque::from([Command::LoadLocal { limit: LOCAL_LIMIT }]),
            events: VecDeque::new(),
            local: None,
            hello_sent: false,
            peer_filter: None,
            peer_summary: None,
            reveal_sent: Vec::new(),
            revealed: None,
            proofs: None,
            reconcile_received: false,
            relay_offer: Vec::new(),
            violations: 0,
            clock_ms: now_ms,
            started_ms: now_ms,
            last_activity_ms: now_ms,
            stats: PhaseStats::default(),
        };
        if let Some(first) = session.link.write_handshake()? {
            session.enqueue(&first, Phase::Handshake)?;
        }
        Ok(session)
    }

    /// Подає подію. Порушення з боку співрозмовника змінюють стан і не є помилкою виклику.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Protocol`], лише якщо викликач помилився: другий [`Reply::Local`].
    pub fn handle<R: CryptoRng + ?Sized>(
        &mut self,
        input: Input<'_>,
        rng: &mut R,
    ) -> Result<(), SyncError> {
        match input {
            Input::Reply(reply) => self.on_reply(reply, rng)?,
            Input::LinkLost => {
                self.out.clear();
                self.out_offset = 0;
                self.close(Outcome::LinkLost);
            }
            Input::Tick { now_ms } => self.tick(now_ms),
            Input::Link(bytes) => self.on_link(bytes, rng),
        }
        Ok(())
    }

    fn on_reply<R: CryptoRng + ?Sized>(
        &mut self,
        reply: Reply,
        rng: &mut R,
    ) -> Result<(), SyncError> {
        if self.stage == Stage::Closed {
            return Ok(());
        }
        // Відповідь сховища не є мовчанням співрозмовника, але час простою рахується окремо:
        // сховище мусить вкластися в нього (`docs/plan-core.md`).
        match reply {
            Reply::Local(local) => {
                if self.local.is_some() || self.hello_sent {
                    return Err(SyncError::Protocol);
                }
                self.local = Some(local);
                self.try_send_hello(rng);
            }
            Reply::Touched => {}
            Reply::Proofs(proofs) => self.send_acks(&proofs),
            Reply::AcksApplied { applied, result } => {
                if let Some(quota) = &mut self.proofs
                    && quota.record(applied, result.removed)
                {
                    self.add_violations(1);
                }
                self.events.push_back(Event::AcksApplied {
                    removed: result.removed,
                    own_acked: result.own_acked,
                });
            }
            Reply::SeenIds(ids) => self.send_reconcile(&ids, rng),
            Reply::RelayOffer(ids) => {
                self.events
                    .push_back(Event::RelayOffer { count: ids.len() });
                self.relay_offer = ids;
            }
            Reply::Prophet(entries) => self.send_prophet(&entries),
            Reply::Failed => self.fail(AbortReason::Internal, Outcome::Internal),
        }
        Ok(())
    }

    fn on_link<R: CryptoRng + ?Sized>(&mut self, bytes: &[u8], rng: &mut R) {
        if self.stage == Stage::Closed {
            return;
        }
        let read = match self.deframer.push(bytes, self.clock_ms) {
            Ok(read) => read,
            Err(_) => {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            }
        };
        self.add_violations(read.violations);
        for inbound in read.messages {
            if self.stage == Stage::Closed {
                return;
            }
            self.on_message(&inbound.bytes, inbound.stream, rng);
        }
    }

    fn on_message<R: CryptoRng + ?Sized>(
        &mut self,
        message: &[u8],
        stream: Option<u16>,
        rng: &mut R,
    ) {
        if self.stage == Stage::Handshake {
            self.on_handshake(message, rng);
            return;
        }
        let Ok(plain) = self.link.open(message) else {
            // Noise §5.1: `n` не зріс, тож наступне справжнє повідомлення читається. Номер потоку
            // звільняється, щоб підробка не забрала його в чесного відправника (ADR-0023).
            if let Some(stream) = stream {
                self.deframer.forget(stream);
            }
            self.add_violations(1);
            return;
        };
        self.last_activity_ms = self.clock_ms;
        let Ok(decoded) = Message::decode(&plain) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        self.on_decoded(decoded, rng);
    }

    fn on_decoded<R: CryptoRng + ?Sized>(&mut self, message: Message<'_>, rng: &mut R) {
        match (self.stage, message) {
            (_, Message::Abort { reason }) => self.close(Outcome::PeerAborted(reason)),
            (Stage::Rekey, Message::PqInit { ek }) if self.role == Role::Responder => {
                match self.link.answer_rekey(ek, rng) {
                    Ok(sealed) => {
                        self.push_sealed(&sealed, Phase::Rekey);
                        self.stage = Stage::Hello;
                        self.try_send_hello(rng);
                    }
                    Err(_) => self.fail(AbortReason::Malformed, Outcome::Malformed),
                }
            }
            (Stage::Rekey, Message::PqResp { ct }) if self.role == Role::Initiator => {
                if self.link.finish_rekey(ct).is_ok() {
                    self.stage = Stage::Hello;
                    self.try_send_hello(rng);
                } else {
                    self.fail(AbortReason::Malformed, Outcome::Malformed);
                }
            }
            (Stage::Hello, Message::Hello(hello)) if self.peer_filter.is_none() => {
                self.on_peer_hello(&hello, rng);
            }
            (Stage::Reveal, Message::Reveal { slots }) => self.on_peer_reveal(slots),
            (Stage::Exchange, Message::Contacts { prefixes }) => self.on_contacts(prefixes),
            (Stage::Exchange, Message::Prophet { entries }) => self.on_prophet(entries),
            (Stage::Exchange, Message::Acks { proofs }) => self.on_acks(proofs),
            (Stage::Exchange, Message::Reconcile { salt, filter }) => {
                self.on_reconcile(salt, filter);
            }
            _ => self.fail(AbortReason::Malformed, Outcome::Malformed),
        }
    }

    fn on_handshake<R: CryptoRng + ?Sized>(&mut self, message: &[u8], rng: &mut R) {
        if self.link.read_handshake(message).is_err() {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        self.last_activity_ms = self.clock_ms;
        if self.advance_handshake(rng).is_err() {
            self.fail(AbortReason::Internal, Outcome::Internal);
        }
    }

    /// Пише наступне повідомлення рукостискання, а після останнього переходить до rekey.
    fn advance_handshake<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), SyncError> {
        if let Some(message) = self.link.write_handshake()? {
            self.enqueue(&message, Phase::Handshake)?;
        }
        if self.link.finish_handshake()? {
            self.stage = Stage::Rekey;
            if self.role == Role::Initiator {
                let plain = self.link.start_rekey(rng)?;
                let sealed = self.link.seal(&plain)?;
                self.push_sealed(&sealed, Phase::Rekey);
            }
        }
        Ok(())
    }

    fn on_peer_hello<R: CryptoRng + ?Sized>(&mut self, hello: &Hello<'_>, rng: &mut R) {
        let Ok(filter) = Filter::parse(hello.filter_salt, hello.filter, RECIPIENT_HASHES) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        self.peer_filter = Some(filter);
        self.peer_summary = Some(PeerSummary {
            count_log2: hello.count_log2,
            newest_hour: hello.newest_hour,
            oldest_hour: hello.oldest_hour,
        });
        self.commands
            .push_back(Command::TouchPeer { peer: self.peer });
        self.maybe_hello_done(rng);
    }

    /// Обидва `Hello` є: надсилає `Reveal`.
    fn maybe_hello_done<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        let (true, Some(summary)) = (self.hello_sent, self.peer_summary) else {
            return;
        };
        self.stage = Stage::Reveal;
        self.events.push_back(Event::HelloDone(summary));
        self.send_reveal(rng);
    }

    /// `Hello` іде одразу після rekey, не чекаючи на співрозмовника, якщо локальні дані вже є.
    fn try_send_hello<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        if self.stage != Stage::Hello || self.hello_sent {
            return;
        }
        let Some(local) = self.local.as_mut() else {
            return;
        };
        let capacity = FilterClass::K4.capacity();
        if local.sessions.len() > capacity {
            local.sessions.truncate(capacity);
            self.events.push_back(Event::FilterTruncated);
        }
        let class = FilterClass::for_contacts(local.sessions.len());
        let built = recipient_filter(
            class,
            &local.sessions,
            &self.first_contact,
            Epoch::from_unix(local.now),
            rng,
        );
        let summary = local.summary;
        let encoded = built.and_then(|(filter, _)| {
            let (count_log2, newest_hour, oldest_hour) = summary_fields(&summary);
            let plain = Message::Hello(Hello {
                count_log2,
                newest_hour,
                oldest_hour,
                filter_salt: filter.salt(),
                filter: filter.bits(),
            })
            .encode()?;
            self.link.seal(&plain)
        });
        match encoded {
            Ok(sealed) => {
                self.push_sealed(&sealed, Phase::Hello);
                self.hello_sent = true;
                self.maybe_hello_done(rng);
            }
            Err(_) => self.fail(AbortReason::Internal, Outcome::Internal),
        }
    }

    fn send_reveal<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        let (Some(local), Some(filter), Some(binding)) =
            (&self.local, &self.peer_filter, self.link.binding().copied())
        else {
            self.fail(AbortReason::Internal, Outcome::Internal);
            return;
        };
        let chosen = candidates(&local.sessions, filter, Epoch::from_unix(local.now));
        let slots = build_slots(&local.sessions, &chosen, &binding, self.role, rng);
        self.reveal_sent = chosen;
        self.seal_message(&Message::Reveal { slots: &slots }, Phase::Reveal);
    }

    fn on_peer_reveal(&mut self, slots: &[u8]) {
        let (Some(local), Some(binding)) = (&self.local, self.link.binding().copied()) else {
            self.fail(AbortReason::Internal, Outcome::Internal);
            return;
        };
        let sender = match self.role {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        };
        let matched = find_match(&local.sessions, slots, &binding, sender)
            // Взаємне: цей вузол теж надіслав слот цієї сесії, тому обидві сторони бачать те саме.
            .filter(|index| self.reveal_sent.contains(index));
        let node = matched.map(|index| local.sessions[index].peer);
        self.stage = Stage::Exchange;
        self.proofs = Some(ProofQuota::new(node.is_some()));
        let send_limit = if node.is_some() {
            self.class.contact_proofs_to_send()
        } else {
            STRANGER_PROOFS_TO_SEND
        };
        if let Some(node) = node {
            self.events.push_back(Event::PeerRevealed { node });
            self.send_contacts(node, &binding);
        }
        self.commands
            .push_back(Command::AckedProofs { limit: send_limit });
    }

    fn send_contacts(&mut self, node: NodeId, binding: &[u8; 32]) {
        let Some(local) = &self.local else {
            return;
        };
        let sent: Vec<([u8; PREFIX_LEN], NodeId)> = local
            .contacts
            .iter()
            .filter(|contact| **contact != node)
            .take(self.class.max_contacts())
            .map(|contact| (contact_prefix(binding, contact), *contact))
            .collect();
        let prefixes = sent
            .iter()
            .flat_map(|(prefix, _)| *prefix)
            .collect::<Vec<u8>>();
        self.revealed = Some(Revealed {
            node,
            sent,
            contacts_received: false,
            prophet_received: false,
        });
        self.seal_message(
            &Message::Contacts {
                prefixes: &prefixes,
            },
            Phase::Contacts,
        );
    }

    /// Лише взаємно розкритий контакт, лише раз: спільні контакти визначає те, що знає цей вузол.
    fn on_contacts(&mut self, prefixes: &[u8]) {
        let (Some(revealed), Some(local), Some(binding)) = (
            self.revealed.as_mut(),
            self.local.as_ref(),
            self.link.binding().copied(),
        ) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        let count = prefixes.len() / PREFIX_LEN;
        if revealed.contacts_received || count > self.class.max_contacts() {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        revealed.contacts_received = true;
        let node = revealed.node;
        let common: Vec<NodeId> = local
            .contacts
            .iter()
            .filter(|contact| **contact != node)
            .filter(|contact| {
                let prefix = contact_prefix(&binding, contact);
                prefixes.as_chunks::<PREFIX_LEN>().0.contains(&prefix)
            })
            .copied()
            .collect();
        self.commands.push_back(Command::ProphetShared { common });
    }

    fn send_prophet(&mut self, entries: &[(NodeId, f64)]) {
        let Some(binding) = self.link.binding().copied() else {
            self.fail(AbortReason::Internal, Outcome::Internal);
            return;
        };
        let mut bytes = Vec::with_capacity(entries.len() * PROPHET_ENTRY_LEN);
        for (node, p) in entries {
            bytes.extend_from_slice(&contact_prefix(&binding, node));
            #[allow(clippy::cast_possible_truncation)]
            // Формат має `f32`, а значення лежить у [0, 1].
            bytes.extend_from_slice(&(*p as f32).to_le_bytes());
        }
        self.seal_message(&Message::Prophet { entries: &bytes }, Phase::Contacts);
    }

    /// Лише на надіслані префікси, лише раз: чужий префікс означав би оцінку невідомого контакту.
    fn on_prophet(&mut self, entries: &[u8]) {
        let Some(revealed) = self.revealed.as_mut() else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        if revealed.prophet_received {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        revealed.prophet_received = true;
        let mut estimates = Vec::with_capacity(entries.len() / PROPHET_ENTRY_LEN);
        for entry in entries.as_chunks::<PROPHET_ENTRY_LEN>().0 {
            let known = revealed
                .sent
                .iter()
                .find(|(prefix, _)| prefix[..] == entry[..PREFIX_LEN]);
            let Some((_, node)) = known else {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            };
            let p = f32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
            estimates.push((*node, p));
        }
        self.events.push_back(Event::ProphetReceived(estimates));
    }

    fn send_acks(&mut self, proofs: &[AckProof]) {
        for batch in proofs.chunks(PROOFS_PER_MESSAGE) {
            let bytes: Vec<u8> = batch.iter().flat_map(AckProof::to_bytes).collect();
            self.seal_message(&Message::Acks { proofs: &bytes }, Phase::Acks);
        }
        // Порожнє сховище співрозмовника нічого не надішле: фільтр лише забрав би контакт.
        if self
            .peer_summary
            .is_some_and(|summary| summary.count_log2 > 0)
        {
            self.commands.push_back(Command::SeenIds {
                limit: reconcile_capacity(self.class.max_reconcile_log2()) as u32,
            });
        }
    }

    fn on_acks(&mut self, proofs: &[u8]) {
        let Some(quota) = self.proofs.as_mut() else {
            self.fail(AbortReason::Internal, Outcome::Internal);
            return;
        };
        let admitted = quota.admit(proofs.len() / PROOF_LEN);
        let parsed: Result<Vec<AckProof>, _> = proofs
            .as_chunks::<PROOF_LEN>()
            .0
            .iter()
            .take(admitted.count)
            .map(|proof| AckProof::from_bytes(proof))
            .collect();
        match parsed {
            Ok(parsed) if parsed.is_empty() => {}
            Ok(parsed) => self
                .commands
                .push_back(Command::ApplyAcks { proofs: parsed }),
            Err(_) => {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            }
        }
        if admitted.violation {
            self.add_violations(1);
        }
    }

    fn send_reconcile<R: CryptoRng + ?Sized>(&mut self, ids: &[[u8; 32]], rng: &mut R) {
        let log2_bytes = reconcile_log2(ids.len(), self.class.max_reconcile_log2());
        let built = Filter::build(
            1 << log2_bytes,
            RECONCILE_HASHES,
            ids.iter().map(<[u8; 32]>::as_slice),
            rng,
        );
        let Ok((filter, _)) = built else {
            self.fail(AbortReason::Internal, Outcome::Internal);
            return;
        };
        self.seal_message(
            &Message::Reconcile {
                salt: filter.salt(),
                filter: filter.bits(),
            },
            Phase::Reconcile,
        );
    }

    fn on_reconcile(&mut self, salt: &[u8; 32], bits: &[u8]) {
        if self.reconcile_received || bits.len() > 1 << self.class.max_reconcile_log2() {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        let Ok(filter) = Filter::parse(salt, bits, RECONCILE_HASHES) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        self.reconcile_received = true;
        self.commands.push_back(Command::ScanRelay {
            filter,
            limit: self.class.relay_offer_limit(),
        });
    }

    fn seal_message(&mut self, message: &Message<'_>, phase: Phase) {
        let sealed = message.encode().and_then(|plain| self.link.seal(&plain));
        match sealed {
            Ok(sealed) => self.push_sealed(&sealed, phase),
            Err(_) => self.fail(AbortReason::Internal, Outcome::Internal),
        }
    }

    fn tick(&mut self, now_ms: u64) {
        if self.stage == Stage::Closed {
            return;
        }
        self.clock_ms = now_ms;
        let expired = self.deframer.expire(now_ms, self.class.stream_timeout_ms());
        self.add_violations(expired);
        let idle = now_ms.saturating_sub(self.last_activity_ms) >= self.class.idle_timeout_ms();
        match self.stage {
            Stage::Handshake | Stage::Rekey => {
                if now_ms.saturating_sub(self.started_ms) >= self.class.handshake_timeout_ms() {
                    self.fail(AbortReason::Internal, Outcome::TimedOut);
                }
            }
            Stage::Hello | Stage::Reveal => {
                if idle {
                    self.fail(AbortReason::Internal, Outcome::TimedOut);
                }
            }
            // Простій обміну не є збоєм: усе записане лишається чинним (`docs/plan-sync.md` §14).
            Stage::Exchange => {
                if idle {
                    self.close(Outcome::Idle);
                }
            }
            Stage::Closed => {}
        }
    }

    fn add_violations(&mut self, count: u32) {
        if count == 0 || self.stage == Stage::Closed {
            return;
        }
        self.violations = self.violations.saturating_add(count);
        if self.violations >= MAX_VIOLATIONS {
            self.events.push_back(Event::PeerBanned);
            self.fail(AbortReason::Violations, Outcome::Violations);
        }
    }

    /// Закриває сесію зі збоєм: `Abort`, якщо є чим шифрувати, і подія.
    fn fail(&mut self, reason: AbortReason, outcome: Outcome) {
        if self.stage == Stage::Closed {
            return;
        }
        if self.link.has_transport() {
            let sealed = Message::Abort { reason }
                .encode()
                .and_then(|plain| self.link.seal(&plain));
            if let Ok(sealed) = sealed {
                self.push_sealed(&sealed, Phase::Other);
            }
        }
        self.close(outcome);
    }

    fn close(&mut self, outcome: Outcome) {
        if self.stage != Stage::Closed {
            self.stage = Stage::Closed;
            self.local = None;
            self.commands.clear();
            self.events.push_back(Event::Closed(outcome));
        }
    }

    fn push_sealed(&mut self, sealed: &[u8], phase: Phase) {
        if self.enqueue(sealed, phase).is_err() {
            // Шифротекст, який не вміщується в кадри, можливий лише через помилку цього коду.
            self.out.clear();
            self.close(Outcome::Internal);
        }
    }

    fn enqueue(&mut self, message: &[u8], phase: Phase) -> Result<(), SyncError> {
        let units = self.encoder.encode(message)?;
        let bytes: u64 = units.iter().map(|unit| unit.len() as u64).sum();
        let counter = match phase {
            Phase::Handshake => &mut self.stats.handshake,
            Phase::Rekey => &mut self.stats.rekey,
            Phase::Hello => &mut self.stats.hello,
            Phase::Reveal => &mut self.stats.reveal,
            Phase::Contacts => &mut self.stats.contacts,
            Phase::Acks => &mut self.stats.acks,
            Phase::Reconcile => &mut self.stats.reconcile,
            Phase::Other => &mut self.stats.other,
        };
        *counter += bytes;
        self.out.extend(units);
        Ok(())
    }

    /// Наступні байти на лінк, якщо вміщується `room`. На потоці може віддати частину; кадр
    /// віддається лише цілком.
    pub fn poll_transmit(&mut self, room: usize) -> Option<Vec<u8>> {
        let head = self.out.front()?;
        let rest = head.len() - self.out_offset;
        match self.framing {
            Framing::Frames { .. } => {
                if head.len() <= room {
                    self.out.pop_front()
                } else {
                    None
                }
            }
            Framing::Stream => {
                if room == 0 {
                    return None;
                }
                let take = rest.min(room);
                let part = head[self.out_offset..self.out_offset + take].to_vec();
                self.out_offset += take;
                if take == rest {
                    self.out.pop_front();
                    self.out_offset = 0;
                }
                Some(part)
            }
        }
    }

    /// Наступна команда до сховища.
    pub fn poll_command(&mut self) -> Option<Command> {
        self.commands.pop_front()
    }

    /// Наступна подія.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Чи сесія закрита і все надіслане вже віддано.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.stage == Stage::Closed && self.out.is_empty()
    }

    /// Фільтр адресата співрозмовника, щойно отримано його `Hello`.
    #[must_use]
    pub const fn peer_filter(&self) -> Option<&Filter> {
        self.peer_filter.as_ref()
    }

    /// Bundle для ретрансляції, яких немає у фільтрі співрозмовника, найновіші першими.
    #[must_use]
    pub fn relay_offer(&self) -> &[[u8; 32]] {
        &self.relay_offer
    }

    /// Надіслані байти за фазами: для бюджету контакту і симулятора.
    #[must_use]
    pub const fn stats(&self) -> &PhaseStats {
        &self.stats
    }

    /// Кількість порушень цієї сесії.
    #[must_use]
    pub const fn violations(&self) -> u32 {
        self.violations
    }
}

/// `count_log2`, найновіша та найстаріша години. Час поза `u32` годин обмежено: на `count` це не впливає.
fn summary_fields(summary: &Summary) -> (u8, u32, u32) {
    let count_log2 = u8::try_from(summary.count.saturating_add(1).ilog2()).unwrap_or(63);
    if summary.count == 0 {
        return (0, 0, 0);
    }
    let hour = |time: Option<u64>| u32::try_from(time.unwrap_or(0) / 3_600).unwrap_or(u32::MAX);
    let newest = hour(summary.newest_created_at);
    (
        count_log2,
        newest,
        hour(summary.oldest_created_at).min(newest),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(count: u64, oldest: Option<u64>, newest: Option<u64>) -> Summary {
        Summary {
            count,
            oldest_created_at: oldest,
            newest_created_at: newest,
        }
    }

    #[test]
    fn count_is_rounded_down_to_a_power_of_two() {
        for (count, log2) in [(0, 0), (1, 1), (2, 1), (3, 2), (6, 2), (7, 3), (1023, 10)] {
            let fields = summary_fields(&summary(count, Some(7_200), Some(7_200)));
            assert_eq!(fields.0, log2, "{count}");
        }
        assert_eq!(summary_fields(&summary(u64::MAX, Some(0), Some(0))).0, 63);
    }

    #[test]
    fn empty_store_has_a_single_encoding() {
        assert_eq!(
            summary_fields(&summary(0, Some(7_200), Some(10_800))),
            (0, 0, 0)
        );
    }

    #[test]
    fn hours_round_down_and_stay_ordered() {
        assert_eq!(
            summary_fields(&summary(5, Some(7_199), Some(10_800))),
            (2, 3, 1)
        );
        // Лише файли `no_relay`: кількість є, часу звіряння немає.
        assert_eq!(summary_fields(&summary(1, None, None)), (1, 0, 0));
        assert_eq!(
            summary_fields(&summary(1, Some(u64::MAX), Some(u64::MAX))),
            (1, u32::MAX, u32::MAX)
        );
        assert_eq!(
            summary_fields(&summary(1, Some(36_000), Some(3_600))),
            (1, 1, 1)
        );
    }

    #[test]
    fn class_limits_are_as_published() {
        assert_eq!(LinkClass::Low.max_reconcile_log2(), 12);
        assert_eq!(LinkClass::High.max_reconcile_log2(), 15);
        assert_eq!(LinkClass::Low.max_contacts(), 64);
        assert_eq!(LinkClass::High.max_contacts(), 512);
        assert_eq!(LOCAL_LIMIT, 454);
    }
}
