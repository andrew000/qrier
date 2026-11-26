//! Стан-машина зустрічі без вводу-виводу: вхід є байтами і подіями, вихід є байтами, командами до
//! сховища й подіями. Часу, потоків і таймерів тут немає: час приходить через [`Input::Tick`],
//! випадковість через параметр `rng`, кожен виклик завершується негайно (ADR-0036).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use qrier_bundle::{AckProof, Bundle, Kind, SizeClass};
use qrier_crypto::{Epoch, LinkKey, NodeId, TagKey};
use qrier_store::{Accepted, PeerLabel};
use rand_core::CryptoRng;

use crate::SyncError;
use crate::command::{Command, IncomingBundle, Local, Reply, Summary};
use crate::filter::{
    Filter, FilterClass, RECIPIENT_HASHES, RECONCILE_HASHES, recipient_filter, reconcile_capacity,
    reconcile_log2,
};
use crate::framing::{Deframer, Encoder, Framing};
use crate::link::{Link, Role};
use crate::quota::{BundleQuota, POW_CHECKS_HIGH, POW_CHECKS_LOW, ProofQuota};
use crate::reveal::{build_slots, candidates, contact_prefix, find_match};
use crate::schedule::{Offer, Queue, message_cost, proofs_fitting, transfer_cost};
use crate::transfer::{Assembly, Completed, HeaderView, Step};
use crate::wire::{
    AbortReason, CHUNK_HEADER_LEN, Chunk, DeclineReason, Hello, MAX_PLAINTEXT, Message, PREFIX_LEN,
    PROOF_LEN, PROPHET_ENTRY_LEN,
};

/// Скільки порушень за сесію дають [`AbortReason::Violations`] і [`Event::PeerBanned`].
pub const MAX_VIOLATIONS: u32 = 8;
/// Скільки сесій просить [`Command::LoadLocal`]: межа класу 4 KiB і ще одна, щоб помітити решту.
pub const LOCAL_LIMIT: u32 = FilterClass::K4.capacity() as u32 + 1;
/// Оцінка контакту, якщо транспорт нічого кращого не знає: 12,5 КБ/с упродовж 5 с.
pub const LOW_CONTACT_BYTES: u32 = 62_500;
/// Скільки завершених bundle накопичується до однієї транзакції сховища: щонайбільше 1 МіБ.
pub const BATCH_BUNDLES: usize = 16;
/// Скільки часу завершений bundle чекає на запис, мс.
pub const BATCH_MS: u64 = 250;
/// Скільки байтів завершених bundle може чекати на сховище: понад це нова передача дістає відмову.
pub const MAX_UNWRITTEN: usize = 4 * 1024 * 1024;

/// Найбільше доказів в одному повідомленні.
const PROOFS_PER_MESSAGE: usize = 255;
/// Частка `Low`-контакту для доказів одного напрямку: 1/20, тобто разом 10 % (ADR-0043).
const ACK_SHARE_DIVISOR: u64 = 20;
/// На `High` докази посеред передачі не перевищують 1/10 надісланого.
const ACK_RATIO: u64 = 10;
const RECEIVED_PER_MESSAGE: usize = 255;
/// Після скількох відмов через ліміт частоти кур'єр зупиняє ретрансляцію: половина межі бану.
const RATE_REFUSALS_TO_STOP: u32 = MAX_VIOLATIONS / 2;
/// Частина на `Low`: між частинами можна вставити квитанцію чи докази.
const LOW_CHUNK_LEN: usize = 4_088;

/// Клас лінка: визначає межі й правила передачі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkClass {
    /// Вузький лінк: BLE.
    Low {
        /// Скільки байтів обома напрямками транспорт очікує за контакт. Без кращої оцінки
        /// використовується [`LOW_CONTACT_BYTES`].
        contact_bytes: u32,
    },
    /// Широкий лінк: LAN.
    High,
}

impl LinkClass {
    const fn handshake_timeout_ms(self) -> u64 {
        match self {
            Self::Low { .. } => 5_000,
            Self::High => 10_000,
        }
    }

    const fn idle_timeout_ms(self) -> u64 {
        match self {
            Self::Low { .. } => 3_000,
            Self::High => 10_000,
        }
    }

    const fn stream_timeout_ms(self) -> u64 {
        match self {
            Self::Low { .. } => 2_000,
            Self::High => 5_000,
        }
    }

    /// Найбільша довжина фільтра звіряння: `log2` байтів.
    #[must_use]
    pub const fn max_reconcile_log2(self) -> u8 {
        match self {
            Self::Low { .. } => 12,
            Self::High => 15,
        }
    }

    /// Найбільша кількість записів у `Contacts`.
    #[must_use]
    pub const fn max_contacts(self) -> usize {
        match self {
            Self::Low { .. } => 64,
            Self::High => 512,
        }
    }

    /// Скільки bundle для ретрансляції відбирає сканування.
    #[must_use]
    pub const fn relay_offer_limit(self) -> u32 {
        match self {
            Self::Low { .. } => 512,
            Self::High => 16_384,
        }
    }

    /// Найбільша довжина даних однієї частини bundle. На `High` це все, що вміщує повідомлення
    /// Noise, тому bundle 64 KiB займає 2 повідомлення.
    #[must_use]
    pub const fn chunk_len(self) -> usize {
        match self {
            Self::Low { .. } => LOW_CHUNK_LEN,
            Self::High => MAX_PLAINTEXT - CHUNK_HEADER_LEN,
        }
    }

    /// Скільки перевірок доказу роботи виконується за сесію.
    const fn pow_checks(self) -> u32 {
        match self {
            Self::Low { .. } => POW_CHECKS_LOW,
            Self::High => POW_CHECKS_HIGH,
        }
    }

    /// Скільки доказів надсилається контакту: на `Low` одне повідомлення, на `High` 16.
    const fn contact_proofs_to_send(self) -> u32 {
        match self {
            Self::Low { .. } => 255,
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
    /// Обидва напрямки завершили обмін, усе записано.
    Completed,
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
    ///
    /// Виконавець забирає події раніше за команди: [`Command::ScanRelay`] іде вже після цієї події, і
    /// політика має бачити ці оцінки (ADR-0051).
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
    /// Співрозмовник переслав bundle із моїм тегом. Викликач доставляє його власною транзакцією й
    /// відповідає [`Reply::Delivered`] або [`Reply::NotMine`]; квитанція йде лише після цього.
    Mine {
        /// Номер передачі.
        transfer_id: u16,
        /// Bundle.
        bundle: Box<Bundle>,
    },
    /// Великі bundle не почалися на цьому контакті й чекають кращого лінка.
    LargeDeferred {
        /// Скільки.
        count: u32,
    },
    /// Цього співрозмовника варто не приймати 15 хвилин, поки його ID не зміниться.
    PeerBanned,
    /// Сесію закрито; більше нічого не буде.
    Closed(Outcome),
}

/// Байти, надіслані на лінк, за фазами, і отримані разом.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseStats {
    /// Частини bundle.
    pub transfer: u64,
    /// Усі отримані байти лінка.
    pub received: u64,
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
    /// Квитанції, відмови, `Done`, `Abort`.
    pub other: u64,
    /// Розпочаті передачі bundle 16 KiB. Різниця з наступними двома є обривами: передача почалася, а
    /// ні квитанції, ні відмови до кінця зустрічі не прийшло (`docs/plan-router-sim.md` §7.6).
    pub k16_started: u32,
    /// Передачі 16 KiB, на які прийшла квитанція.
    pub k16_received: u32,
    /// Передачі 16 KiB, на які прийшла відмова.
    pub k16_declined: u32,
    /// Bundle, які не почато, бо співрозмовник відмовив за лімітом перших повідомлень на їхній
    /// `dest_tag` у цій сесії (знахідка №9, ADR-0076).
    pub tag_cut: u32,
}

impl PhaseStats {
    /// Усі надіслані байти лінка.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.handshake
            + self.rekey
            + self.hello
            + self.reveal
            + self.contacts
            + self.acks
            + self.reconcile
            + self.transfer
            + self.other
    }
}

/// Стан сесії: дозволені команди й повідомлення залежать від нього.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Рукостискання Noise.
    Handshake,
    /// Постквантове оновлення ключів.
    Rekey,
    /// Обмін `Hello`.
    Hello,
    /// Обмін `Reveal`.
    Reveal,
    /// Докази, звіряння, передача.
    Exchange,
    /// Обмін закінчено, чекає лише запис уже завершеного.
    Flush,
    /// Сесію завершено.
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
    Transfer,
    Other,
}

/// Хто такий співрозмовник після взаємного розкриття.
struct Revealed {
    node: NodeId,
    /// Надіслані префікси, щоб зіставити отримані оцінки.
    sent: Vec<([u8; PREFIX_LEN], NodeId)>,
    contacts_received: bool,
    prophet_received: bool,
    prophet_sent: bool,
}

/// Bundle, що зараз передається.
struct Sending {
    transfer_id: u16,
    bytes: Vec<u8>,
    offset: usize,
    seq: u16,
    copies: u8,
}

/// Завершений чужий bundle, що чекає транзакції.
struct Unwritten {
    transfer_id: u16,
    bundle: Bundle,
    copies: u8,
    len: usize,
}

/// Відправлене: що лишиться після квитанції.
type InFlight = Option<([u8; 32], u8)>;

/// Вихідний бік обміну.
#[derive(Default)]
struct Outbound {
    proofs: VecDeque<AckProof>,
    proofs_loaded: bool,
    acks_started: bool,
    reconcile: Option<Vec<u8>>,
    /// Чи вже відомо, яким буде власний `Reconcile`.
    reconcile_settled: bool,
    queue: Queue,
    tags_scanned: bool,
    relay_scanned: bool,
    reading: Option<Offer>,
    sending: Option<Sending>,
    next_transfer: u32,
    rate_refusals: u32,
    /// Передачі без відповіді.
    in_flight: BTreeMap<u16, InFlight>,
    /// Ті з них, що несуть bundle 16 KiB: для лічильників обривів.
    k16_in_flight: BTreeSet<u16>,
    /// `dest_tag` кожної передачі без відповіді: за ним відсікається тег після відмови.
    tags_in_flight: BTreeMap<u16, [u8; 16]>,
    /// Теги, на які співрозмовник відмовив за лімітом перших повідомлень: до кінця сесії bundle з
    /// ними не починаються (знахідка №9, ADR-0076).
    cut_tags: BTreeSet<[u8; 16]>,
    /// Фільтр співрозмовника чекає його оцінок.
    relay_waiting: Option<Filter>,
    done: bool,
}

/// Вхідний бік обміну.
#[derive(Default)]
struct Inbound {
    assembly: Assembly,
    peer_done: bool,
    /// Чекають відповіді на `Admit`; значення є, якщо bundle уже завершився.
    admitting: BTreeMap<u16, Option<Completed>>,
    /// Чекають перевірки доказу роботи.
    pow: BTreeMap<u16, Unwritten>,
    /// Віддані викликачу через [`Event::Mine`]: кількість копій і довжина.
    mine: BTreeMap<u16, (u8, usize)>,
    batch: Vec<Unwritten>,
    batch_since_ms: u64,
    /// Номери й довжини пакетів, що виконуються, за порядком команд.
    batches: VecDeque<Vec<(u16, usize)>>,
    /// Завершені байти, ще не записані.
    unwritten: usize,
}

/// Чий тег у bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagOwner {
    Session,
    FirstContact,
}

/// Одна зустріч. `handle` і `poll_*` не панікують на жодному вході.
pub struct Session {
    role: Role,
    class: LinkClass,
    framing: Framing,
    peer: PeerLabel,
    /// Власні ключі тегів першого контакту: по одному на кожну непогашену картку (ADR-0102).
    first_contact: Vec<TagKey>,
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
    bundles: BundleQuota,
    reconcile_received: bool,
    /// `count_log2` власного `Hello`: непорожнє сховище отримає `Reconcile`.
    own_count_log2: u8,
    outbound: Outbound,
    inbound: Inbound,
    /// Записи, на які ще немає відповіді. Лише вони тримають сесію після кінця обміну.
    writes_pending: u32,
    /// Байти лінка обома напрямками на початку обміну.
    exchange_base: u64,
    link_alive: bool,
    abort_sent: bool,
    flush_outcome: Outcome,
    flush_started_ms: u64,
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
        Self::with_first_contacts(role, caps, link_key, peer, vec![first_contact], now_ms)
    }

    /// Як [`Self::new`], але з кількома власними ключами тегів першого контакту — по одному на непогашену
    /// одноразову картку (ADR-0102). Кожен ключ займає у фільтрі адресата стільки ж, скільки одна сесія;
    /// понад місткість найбільшого класу ключі відкидаються з кінця.
    ///
    /// # Помилки
    ///
    /// Як [`Self::new`].
    pub fn with_first_contacts(
        role: Role,
        caps: LinkCaps,
        link_key: &LinkKey,
        peer: PeerLabel,
        mut first_contact: Vec<TagKey>,
        now_ms: u64,
    ) -> Result<Self, SyncError> {
        first_contact.truncate(FilterClass::K4.capacity());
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
            bundles: BundleQuota::new(false, caps.class.pow_checks()),
            reconcile_received: false,
            own_count_log2: 0,
            outbound: Outbound::default(),
            inbound: Inbound::default(),
            writes_pending: 0,
            exchange_base: 0,
            link_alive: true,
            abort_sent: false,
            flush_outcome: Outcome::Internal,
            flush_started_ms: now_ms,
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
                self.link_alive = false;
                self.out.clear();
                self.out_offset = 0;
                self.begin_flush(Outcome::LinkLost);
            }
            Input::Tick { now_ms } => self.tick(now_ms),
            Input::Link(bytes) => self.on_link(bytes, rng),
        }
        self.maybe_finish();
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
        // Після кінця обміну читання вже нікому не потрібне.
        if self.stage == Stage::Flush
            && matches!(
                reply,
                Reply::Local(_)
                    | Reply::Proofs(_)
                    | Reply::SeenIds(_)
                    | Reply::RelayOffer(_)
                    | Reply::Tags(_)
                    | Reply::Bundle(_)
                    | Reply::Prophet(_)
            )
        {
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
            Reply::Proofs(proofs) => self.on_proofs(proofs),
            Reply::AcksApplied { applied, result } => {
                self.writes_pending = self.writes_pending.saturating_sub(1);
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
            Reply::SeenIds(ids) => self.prepare_reconcile(&ids, rng),
            Reply::RelayOffer(offers) => {
                self.events.push_back(Event::RelayOffer {
                    count: offers.len(),
                });
                self.outbound.relay_scanned = true;
                self.outbound.queue.extend(offers);
            }
            Reply::Tags(offers) => {
                self.outbound.tags_scanned = true;
                self.outbound.queue.extend(offers);
            }
            Reply::Bundle(bundle) => self.on_bundle_read(bundle),
            Reply::Admit {
                transfer_id,
                refusal,
            } => self.on_admit(transfer_id, refusal),
            Reply::Pow { transfer_id, valid } => self.on_pow(transfer_id, valid),
            Reply::Accepted(results) => self.on_accepted(&results),
            Reply::CopiesSet => self.writes_pending = self.writes_pending.saturating_sub(1),
            Reply::Delivered { transfer_id } => {
                self.writes_pending = self.writes_pending.saturating_sub(1);
                if let Some((_, len)) = self.inbound.mine.remove(&transfer_id) {
                    self.inbound.unwritten = self.inbound.unwritten.saturating_sub(len);
                    self.send_received(&[transfer_id]);
                }
            }
            Reply::NotMine { transfer_id } => {
                // Не розшифрувався жодною сесією: не зберігається взагалі, а квитанція звільняє
                // співрозмовника (ADR-0063).
                self.writes_pending = self.writes_pending.saturating_sub(1);
                if let Some((_, len)) = self.inbound.mine.remove(&transfer_id) {
                    self.inbound.unwritten = self.inbound.unwritten.saturating_sub(len);
                    self.send_received(&[transfer_id]);
                }
            }
            Reply::Prophet(entries) => self.send_prophet(&entries),
            Reply::Failed => {
                if self.stage == Stage::Flush {
                    self.close(Outcome::Internal);
                } else {
                    self.fail(AbortReason::Internal, Outcome::Internal);
                }
            }
        }
        Ok(())
    }

    fn on_link<R: CryptoRng + ?Sized>(&mut self, bytes: &[u8], rng: &mut R) {
        if matches!(self.stage, Stage::Closed | Stage::Flush) {
            return;
        }
        self.stats.received += bytes.len() as u64;
        let read = match self.deframer.push(bytes, self.clock_ms) {
            Ok(read) => read,
            Err(_) => {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            }
        };
        self.add_violations(read.violations);
        for inbound in read.messages {
            if matches!(self.stage, Stage::Closed | Stage::Flush) {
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
            (_, Message::Abort { reason }) => self.begin_flush(Outcome::PeerAborted(reason)),
            // Після `Done` співрозмовник надсилає лише квитанції.
            (
                Stage::Exchange,
                Message::Contacts { .. }
                | Message::Prophet { .. }
                | Message::Acks { .. }
                | Message::Reconcile { .. }
                | Message::Chunk(_)
                | Message::Done,
            ) if self.inbound.peer_done => self.fail(AbortReason::Malformed, Outcome::Malformed),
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
            (Stage::Exchange, Message::Chunk(chunk)) => self.on_chunk(&chunk),
            (Stage::Exchange, Message::Received { transfers }) => self.on_received(transfers),
            (
                Stage::Exchange,
                Message::Decline {
                    transfer_id,
                    reason,
                },
            ) => self.on_decline(transfer_id, reason),
            (Stage::Exchange, Message::Done) => self.on_done(),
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
        // Місткість класу вже враховує один власний ключ першого контакту; кожна наступна непогашена картка
        // займає місце однієї сесії (ADR-0102).
        let extra = self.first_contact.len().saturating_sub(1);
        let capacity = FilterClass::K4.capacity().saturating_sub(extra);
        if local.sessions.len() > capacity {
            local.sessions.truncate(capacity);
            self.events.push_back(Event::FilterTruncated);
        }
        let class = FilterClass::for_contacts(local.sessions.len() + extra);
        let built = recipient_filter(
            class,
            &local.sessions,
            &self.first_contact,
            Epoch::from_unix(local.now),
            rng,
        );
        let (count_log2, newest_hour, oldest_hour) = summary_fields(&local.summary);
        self.own_count_log2 = count_log2;
        let encoded = built.and_then(|(filter, _)| {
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
        self.exchange_base = self.link_bytes();
        self.proofs = Some(ProofQuota::new(node.is_some()));
        self.bundles = BundleQuota::new(node.is_some(), self.class.pow_checks());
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
        if let Some(filter) = self.peer_filter.clone() {
            let byte_budget = match self.class {
                LinkClass::Low { contact_bytes } => u64::from(contact_bytes),
                LinkClass::High => u64::MAX,
            };
            self.commands.push_back(Command::ScanTags {
                filter,
                byte_budget,
                limit: self.class.relay_offer_limit(),
            });
        }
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
            prophet_sent: false,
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
        if let Some(revealed) = &mut self.revealed {
            revealed.prophet_sent = true;
        }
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
        if let Some(filter) = self.outbound.relay_waiting.take() {
            self.push_relay_scan(filter);
        }
    }

    /// Докази надсилає розклад: [`Self::pump`]. Тут лише наступні команди.
    fn on_proofs(&mut self, proofs: Vec<AckProof>) {
        self.outbound.proofs = proofs.into();
        self.outbound.proofs_loaded = true;
        // Порожнє сховище співрозмовника нічого не надішле: фільтр лише забрав би контакт.
        if self
            .peer_summary
            .is_some_and(|summary| summary.count_log2 > 0)
        {
            self.commands.push_back(Command::SeenIds {
                limit: reconcile_capacity(self.class.max_reconcile_log2()) as u32,
            });
        } else {
            self.outbound.reconcile_settled = true;
        }
    }

    /// Скільки доказів можна надіслати зараз, поки є що передавати. На `Low` частку задає контакт,
    /// на `High` усе, що вже надіслано.
    fn paced_proofs(&self) -> usize {
        let limit = self.outbound.proofs.len().min(PROOFS_PER_MESSAGE);
        match self.class {
            LinkClass::Low { contact_bytes } => {
                let share =
                    u64::from(contact_bytes).saturating_sub(self.exchange_base) / ACK_SHARE_DIVISOR;
                proofs_fitting(share.saturating_sub(self.stats.acks), limit, self.framing)
            }
            LinkClass::High => {
                if !self.outbound.acks_started {
                    return limit;
                }
                let cost = message_cost(2 + limit * PROOF_LEN, self.framing);
                let acks = self.stats.acks + cost;
                if acks * ACK_RATIO <= self.stats.transfer + acks {
                    limit
                } else {
                    0
                }
            }
        }
    }

    fn send_proofs(&mut self, count: usize) {
        let bytes: Vec<u8> = self
            .outbound
            .proofs
            .drain(..count)
            .flat_map(|proof| proof.to_bytes())
            .collect();
        self.outbound.acks_started = true;
        self.seal_message(&Message::Acks { proofs: &bytes }, Phase::Acks);
    }

    /// Розклад: наступне повідомлення, коли попереднє вже віддано лінку. Шифрування відбувається
    /// тут, а не раніше, тому квитанції випереджають bundle, що ще не почалися.
    fn pump(&mut self) {
        if self.stage != Stage::Exchange || self.abort_sent {
            return;
        }
        let paced = self.paced_proofs();
        if paced > 0 {
            self.send_proofs(paced);
            return;
        }
        if let Some(plain) = self.outbound.reconcile.take() {
            match self.link.seal(&plain) {
                Ok(sealed) => self.push_sealed(&sealed, Phase::Reconcile),
                Err(_) => self.fail(AbortReason::Internal, Outcome::Internal),
            }
            return;
        }
        if self.outbound.sending.is_some() {
            self.send_next_chunk();
            return;
        }
        if self.outbound.reading.is_some() || !self.outbound.proofs_loaded {
            return;
        }
        if self.outbound.next_transfer > u32::from(u16::MAX) {
            self.outbound.queue.clear();
        }
        let remaining = match self.class {
            LinkClass::Low { contact_bytes } => {
                Some(u64::from(contact_bytes).saturating_sub(self.link_bytes()))
            }
            LinkClass::High => None,
        };
        let (framing, chunk_len) = (self.framing, self.class.chunk_len());
        let next = self
            .outbound
            .queue
            .next(remaining, |size| transfer_cost(size, framing, chunk_len));
        if let Some(offer) = next {
            self.outbound.reading = Some(offer);
            self.commands
                .push_back(Command::ReadBundle { rid: offer.rid });
            return;
        }
        let rest = self.outbound.proofs.len().min(PROOFS_PER_MESSAGE);
        if rest > 0 {
            self.send_proofs(rest);
            return;
        }
        if self.send_finished() {
            let deferred = self.outbound.queue.deferred();
            if deferred > 0 {
                self.events
                    .push_back(Event::LargeDeferred { count: deferred });
            }
            self.outbound.done = true;
            self.seal_message(&Message::Done, Phase::Other);
            self.maybe_finish();
        }
    }

    /// Чи цей напрямок уже нічого більше не надішле, окрім квитанцій.
    fn send_finished(&self) -> bool {
        let out = &self.outbound;
        !out.done
            && out.proofs_loaded
            && out.proofs.is_empty()
            && out.reconcile_settled
            && out.reconcile.is_none()
            && out.tags_scanned
            // Непорожнє сховище ще отримає фільтр співрозмовника, і ретрансляція почнеться після нього.
            && (self.own_count_log2 == 0 || out.relay_scanned)
            && out.queue.is_empty()
            && out.reading.is_none()
            && out.sending.is_none()
            // Оцінки мають іти раніше за `Done`: той означає кінець усього, крім квитанцій.
            && self.revealed.as_ref().is_none_or(|revealed| revealed.prophet_sent)
    }

    fn on_bundle_read(&mut self, bundle: Option<Box<Bundle>>) {
        let offer = self.outbound.reading.take();
        // Bundle могли витіснити між вибором і читанням: тоді передавати нічого.
        let (Some(offer), Some(mut bundle)) = (offer, bundle) else {
            return;
        };
        let tag = *bundle.dest_tag().as_bytes();
        // Адресат уже відмовив за лімітом перших повідомлень на цей тег: решта таких bundle прийшла б
        // повністю й отримала б ту саму відмову. Bundle лишається в сховищі з копіями до наступної
        // зустрічі.
        if self.outbound.cut_tags.contains(&tag) {
            self.stats.tag_cut += 1;
            return;
        }
        bundle.increment_hops();
        let id = *bundle.id();
        let Ok(transfer_id) = u16::try_from(self.outbound.next_transfer) else {
            return;
        };
        self.outbound.next_transfer += 1;
        self.outbound
            .in_flight
            .insert(transfer_id, offer.keep.map(|keep| (id, keep)));
        self.outbound.tags_in_flight.insert(transfer_id, tag);
        if bundle.size_class() == SizeClass::K16 {
            self.stats.k16_started += 1;
            self.outbound.k16_in_flight.insert(transfer_id);
        }
        self.outbound.sending = Some(Sending {
            transfer_id,
            bytes: bundle.to_bytes(),
            offset: 0,
            seq: 0,
            copies: offer.give,
        });
    }

    fn send_next_chunk(&mut self) {
        let chunk_len = self.class.chunk_len();
        let Some(sending) = self.outbound.sending.as_mut() else {
            return;
        };
        let end = (sending.offset + chunk_len).min(sending.bytes.len());
        let last = end == sending.bytes.len();
        let encoded = Message::Chunk(Chunk {
            transfer_id: sending.transfer_id,
            seq: sending.seq,
            last,
            copies: if sending.seq == 0 { sending.copies } else { 0 },
            data: &sending.bytes[sending.offset..end],
        })
        .encode();
        sending.offset = end;
        sending.seq = sending.seq.wrapping_add(1);
        if last {
            self.outbound.sending = None;
        }
        match encoded.and_then(|plain| self.link.seal(&plain)) {
            Ok(sealed) => self.push_sealed(&sealed, Phase::Transfer),
            Err(_) => self.fail(AbortReason::Internal, Outcome::Internal),
        }
    }

    fn on_chunk(&mut self, chunk: &Chunk<'_>) {
        let Ok((step, completed)) = self.inbound.assembly.push(chunk) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        if let Step::Started(header) = step
            && !self.on_started(chunk.transfer_id, &header)
        {
            return;
        }
        let Some(completed) = completed else {
            return;
        };
        self.inbound.unwritten += completed.bytes.len();
        match self.inbound.admitting.get_mut(&completed.transfer_id) {
            Some(slot) => *slot = Some(completed),
            None => self.on_completed(completed),
        }
    }

    /// Перші перевірки за заголовком, до накопичення. `false` означає відмову.
    fn on_started(&mut self, transfer_id: u16, header: &HeaderView) -> bool {
        if self.inbound.unwritten >= MAX_UNWRITTEN {
            self.refuse(transfer_id, DeclineReason::NoRoom);
            return false;
        }
        let commit = (!header.is_ack).then_some(&header.ack_commit);
        // Адресат хоче все своє: ліміт тега не діє лише на теги сесій. Тег першого контакту видно з
        // публічної картки, тому на нього ліміт діє, як на чужий.
        let tag = (self.tag_owner(&header.dest_tag, header.created_at) != Some(TagOwner::Session))
            .then_some(&header.dest_tag);
        if !self.bundles.admit_header(commit, tag) {
            self.refuse(transfer_id, DeclineReason::RateLimit);
            self.add_violations(1);
            return false;
        }
        // Bundle підтвердження несе `AckProof`, тому його кількість теж обмежено (ADR-0033). Чесний
        // кур'єр їх просто ретранслює і не знає чужих доказів, тому межа не є порушенням.
        if header.is_ack && !self.bundles.admit_ack_bundle() {
            self.refuse(transfer_id, DeclineReason::RateLimit);
            return false;
        }
        self.inbound.admitting.insert(transfer_id, None);
        self.push_write(Command::Admit {
            transfer_id,
            id: header.id,
            size: header
                .size
                .saturating_add(u32::try_from(self.inbound.unwritten).unwrap_or(u32::MAX)),
            peer: self.peer,
        });
        true
    }

    fn refuse(&mut self, transfer_id: u16, reason: DeclineReason) {
        self.inbound.assembly.decline(transfer_id);
        self.seal_message(
            &Message::Decline {
                transfer_id,
                reason,
            },
            Phase::Other,
        );
    }

    fn on_admit(&mut self, transfer_id: u16, refusal: Option<DeclineReason>) {
        self.writes_pending = self.writes_pending.saturating_sub(1);
        let held = self.inbound.admitting.remove(&transfer_id).flatten();
        match refusal {
            None => {
                if let Some(completed) = held {
                    self.on_completed(completed);
                }
            }
            Some(reason) => {
                if let Some(completed) = held {
                    self.inbound.unwritten =
                        self.inbound.unwritten.saturating_sub(completed.bytes.len());
                }
                self.refuse(transfer_id, reason);
                if reason == DeclineReason::PeerQuota {
                    self.add_violations(1);
                }
            }
        }
    }

    /// Чий це тег. Тег рахується від епохи `created_at` із заголовка для кожної сесії й першого контакту:
    /// це стільки обчислень, скільки сесій, і вікно тут не перебирається (ADR-0059). До розкриття
    /// локальних даних немає, тож і своїх тегів немає.
    fn tag_owner(&self, tag: &[u8; 16], created_at: u64) -> Option<TagOwner> {
        let local = self.local.as_ref()?;
        let epoch = Epoch::from_unix(created_at);
        if self
            .first_contact
            .iter()
            .any(|key| key.dest_tag(epoch).as_bytes() == tag)
        {
            return Some(TagOwner::FirstContact);
        }
        local
            .sessions
            .iter()
            .any(|session| session.recv_tag_key.dest_tag(epoch).as_bytes() == tag)
            .then_some(TagOwner::Session)
    }

    /// Цілий bundle: перевірка, далі свій чи чужий.
    fn on_completed(&mut self, completed: Completed) {
        let Completed {
            transfer_id,
            copies,
            bytes,
        } = completed;
        let len = bytes.len();
        let Ok(bundle) = Bundle::from_bytes(&bytes) else {
            self.inbound.unwritten = self.inbound.unwritten.saturating_sub(len);
            self.refuse(transfer_id, DeclineReason::Invalid);
            self.add_violations(1);
            return;
        };
        let tag = *bundle.dest_tag().as_bytes();
        let owner = self.tag_owner(&tag, bundle.created_at());
        let first = owner == Some(TagOwner::FirstContact);
        let mine = owner.is_some();
        // `copies = 0` кур'єр ставить лише за збігом фільтра адресата. Тег не наш, отже збіг хибний:
        // bundle не зберігається взагалі, навіть у `seen`, а копій кур'єр не витрачав (ADR-0063).
        if !mine && copies == 0 {
            self.inbound.unwritten = self.inbound.unwritten.saturating_sub(len);
            self.send_received(&[transfer_id]);
            return;
        }
        // Перше повідомлення змушує рахувати гібридний KEM, тому їх обмежено (ADR-0007).
        if mine && (!first || self.bundles.admit_initiation()) {
            self.inbound.mine.insert(transfer_id, (copies, len));
            self.writes_pending += 1;
            self.events.push_back(Event::Mine {
                transfer_id,
                bundle: Box::new(bundle),
            });
            return;
        }
        if mine {
            // Наш тег, але понад ліміт перших повідомлень. Як чужий він не зберігається ні за збігом
            // фільтра (`copies = 0`, ADR-0063), ні як копія: інакше лишився б у нас нерозшифрованим, і
            // звіряння більше ніколи його не запропонувало б. Кур'єр лишає копії собі й запропонує
            // знову (ADR-0064). Окрема причина каже кур'єру не пропонувати решти bundle з цим тегом
            // до кінця сесії (знахідка №9, ADR-0076).
            self.inbound.unwritten = self.inbound.unwritten.saturating_sub(len);
            self.refuse(transfer_id, DeclineReason::InitiationLimit);
            return;
        }
        self.route_foreign(Unwritten {
            transfer_id,
            bundle,
            copies,
            len,
        });
    }

    /// Чужий bundle: доказ роботи, де він є, далі пакет сховища.
    fn route_foreign(&mut self, item: Unwritten) {
        if item.bundle.kind() != Kind::Channel {
            self.push_batch(item);
            return;
        }
        if !self.bundles.admit_pow() {
            self.inbound.unwritten = self.inbound.unwritten.saturating_sub(item.len);
            self.refuse(item.transfer_id, DeclineReason::RateLimit);
            return;
        }
        let transfer_id = item.transfer_id;
        self.push_write(Command::VerifyPow {
            transfer_id,
            bundle: Box::new(item.bundle.clone()),
        });
        self.inbound.pow.insert(transfer_id, item);
    }

    fn on_pow(&mut self, transfer_id: u16, valid: bool) {
        self.writes_pending = self.writes_pending.saturating_sub(1);
        let Some(item) = self.inbound.pow.remove(&transfer_id) else {
            return;
        };
        if valid {
            self.push_batch(item);
        } else {
            self.inbound.unwritten = self.inbound.unwritten.saturating_sub(item.len);
            self.refuse(transfer_id, DeclineReason::Invalid);
            self.add_violations(1);
        }
    }

    fn push_batch(&mut self, item: Unwritten) {
        if self.inbound.batch.is_empty() {
            self.inbound.batch_since_ms = self.clock_ms;
        }
        self.inbound.batch.push(item);
        if self.inbound.batch.len() >= BATCH_BUNDLES
            || self.inbound.peer_done
            || self.stage == Stage::Flush
        {
            self.emit_batch();
        }
    }

    /// Одна транзакція на пакет: цілком або нічого (ADR-0029).
    fn emit_batch(&mut self) {
        if self.inbound.batch.is_empty() {
            return;
        }
        let from_contact = self.revealed.is_some();
        let batch = core::mem::take(&mut self.inbound.batch);
        self.inbound.batches.push_back(
            batch
                .iter()
                .map(|item| (item.transfer_id, item.len))
                .collect(),
        );
        self.push_write(Command::AcceptBatch {
            items: batch
                .into_iter()
                .map(|item| IncomingBundle {
                    bundle: item.bundle,
                    copies: item.copies,
                    from_contact,
                })
                .collect(),
            source: self.peer,
        });
    }

    /// Квитанція лише зараз: транзакцію вже зафіксовано.
    fn on_accepted(&mut self, results: &[Accepted]) {
        self.writes_pending = self.writes_pending.saturating_sub(1);
        let batch = self.inbound.batches.pop_front().unwrap_or_default();
        let mut stored = Vec::with_capacity(batch.len());
        for ((transfer_id, len), result) in batch.into_iter().zip(results) {
            self.inbound.unwritten = self.inbound.unwritten.saturating_sub(len);
            match result {
                Accepted::Stored { .. } => stored.push(transfer_id),
                Accepted::Ack { result, .. } => {
                    stored.push(transfer_id);
                    self.events.push_back(Event::AcksApplied {
                        removed: result.removed,
                        own_acked: result.own_acked.clone(),
                    });
                }
                Accepted::Duplicate | Accepted::AlreadyAcked => {
                    self.refuse(transfer_id, DeclineReason::Known);
                }
                Accepted::PeerQuota => {
                    self.refuse(transfer_id, DeclineReason::PeerQuota);
                    self.add_violations(1);
                }
                Accepted::NoRoom => self.refuse(transfer_id, DeclineReason::NoRoom),
                _ => self.refuse(transfer_id, DeclineReason::Invalid),
            }
        }
        self.send_received(&stored);
    }

    fn send_received(&mut self, transfers: &[u16]) {
        for part in transfers.chunks(RECEIVED_PER_MESSAGE) {
            let bytes: Vec<u8> = part.iter().flat_map(|id| id.to_le_bytes()).collect();
            self.seal_message(&Message::Received { transfers: &bytes }, Phase::Other);
        }
    }

    /// Квитанція відправнику. Копії зменшуються лише зараз: обрив до цього лишає їх більше, а не менше.
    fn on_received(&mut self, transfers: &[u8]) {
        let mut copies = Vec::new();
        for raw in transfers.as_chunks::<2>().0 {
            let transfer_id = u16::from_le_bytes(*raw);
            let unfinished = self
                .outbound
                .sending
                .as_ref()
                .is_some_and(|sending| sending.transfer_id == transfer_id);
            if unfinished || u32::from(transfer_id) >= self.outbound.next_transfer {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            }
            self.outbound.tags_in_flight.remove(&transfer_id);
            match self.outbound.in_flight.remove(&transfer_id) {
                Some(keep) => {
                    if self.outbound.k16_in_flight.remove(&transfer_id) {
                        self.stats.k16_received += 1;
                    }
                    copies.extend(keep);
                }
                None => {
                    self.add_violations(1);
                    if self.stage != Stage::Exchange {
                        return;
                    }
                }
            }
        }
        if !copies.is_empty() {
            self.push_write(Command::SetCopiesBatch {
                items: copies,
                to: self.revealed.as_ref().map(|revealed| revealed.node),
            });
        }
    }

    fn on_decline(&mut self, transfer_id: u16, reason: DeclineReason) {
        if u32::from(transfer_id) >= self.outbound.next_transfer {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        if self.outbound.in_flight.remove(&transfer_id).is_none() {
            self.add_violations(1);
            return;
        }
        if self.outbound.k16_in_flight.remove(&transfer_id) {
            self.stats.k16_declined += 1;
        }
        let tag = self.outbound.tags_in_flight.remove(&transfer_id);
        if reason == DeclineReason::InitiationLimit
            && let Some(tag) = tag
        {
            self.outbound.cut_tags.insert(tag);
        }
        if self
            .outbound
            .sending
            .as_ref()
            .is_some_and(|sending| sending.transfer_id == transfer_id)
        {
            self.outbound.sending = None;
        }
        if reason == DeclineReason::RateLimit {
            self.outbound.rate_refusals += 1;
        }
        // Чесний кур'єр не знає лімітів отримувача наперед і зупиняє ретрансляцію раніше за бан.
        if matches!(reason, DeclineReason::PeerQuota | DeclineReason::NoRoom)
            || self.outbound.rate_refusals >= RATE_REFUSALS_TO_STOP
        {
            self.outbound.queue.refuse_foreign();
        }
    }

    fn on_done(&mut self) {
        if self.inbound.assembly.has_unfinished() {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        self.inbound.peer_done = true;
        // `Done` без оцінок: їх уже не буде, тому сканування не чекає (ADR-0051).
        if let Some(filter) = self.outbound.relay_waiting.take() {
            self.push_relay_scan(filter);
        }
        self.emit_batch();
    }

    /// Обидва `Done` є, усе записано, на все надіслане є відповідь.
    fn maybe_finish(&mut self) {
        if self.stage == Stage::Exchange
            && self.outbound.done
            && self.inbound.peer_done
            && self.writes_pending == 0
            && self.inbound.batch.is_empty()
            && self.outbound.in_flight.is_empty()
        {
            self.begin_flush(Outcome::Completed);
        }
        if self.stage == Stage::Flush && self.writes_pending == 0 {
            self.close(self.flush_outcome);
        }
    }

    /// Команда, на відповідь якої чекає кінець сесії.
    fn push_write(&mut self, command: Command) {
        self.writes_pending += 1;
        self.commands.push_back(command);
    }

    const fn link_bytes(&self) -> u64 {
        self.stats.sent() + self.stats.received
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
            Ok(parsed) => self.push_write(Command::ApplyAcks { proofs: parsed }),
            Err(_) => {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            }
        }
        if admitted.violation {
            self.add_violations(1);
        }
    }

    /// Фільтр будується зараз, бо тут є випадковість, а шифрує його розклад.
    fn prepare_reconcile<R: CryptoRng + ?Sized>(&mut self, ids: &[[u8; 32]], rng: &mut R) {
        self.outbound.reconcile_settled = true;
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
        let encoded = Message::Reconcile {
            salt: filter.salt(),
            filter: filter.bits(),
        }
        .encode();
        match encoded {
            Ok(plain) => self.outbound.reconcile = Some(plain),
            Err(_) => self.fail(AbortReason::Internal, Outcome::Internal),
        }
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
        // Оцінки цієї зустрічі мають бути в політики раніше за сканування (ADR-0051).
        if self
            .revealed
            .as_ref()
            .is_some_and(|revealed| !revealed.prophet_received)
        {
            self.outbound.relay_waiting = Some(filter);
            return;
        }
        self.push_relay_scan(filter);
    }

    fn push_relay_scan(&mut self, filter: Filter) {
        self.commands.push_back(Command::ScanRelay {
            filter,
            limit: self.class.relay_offer_limit(),
            peer_is_contact: self.revealed.is_some(),
            link: self.class,
        });
    }

    fn seal_message(&mut self, message: &Message<'_>, phase: Phase) {
        // Лінка вже немає або `Abort` останній: надсилати нічого.
        if !self.link_alive || self.abort_sent {
            return;
        }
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
                if !self.inbound.batch.is_empty()
                    && now_ms.saturating_sub(self.inbound.batch_since_ms) >= BATCH_MS
                {
                    self.emit_batch();
                }
                if idle {
                    self.begin_flush(Outcome::Idle);
                }
            }
            // Сховище не встигло: чекати довше нема на що (`docs/plan-core.md`).
            Stage::Flush => {
                if now_ms.saturating_sub(self.flush_started_ms) >= self.class.idle_timeout_ms() {
                    self.close(Outcome::Internal);
                }
            }
            Stage::Closed => {}
        }
    }

    fn add_violations(&mut self, count: u32) {
        if count == 0 || matches!(self.stage, Stage::Closed | Stage::Flush) {
            return;
        }
        self.violations = self.violations.saturating_add(count);
        if self.violations >= MAX_VIOLATIONS {
            self.events.push_back(Event::PeerBanned);
            self.fail(AbortReason::Violations, Outcome::Violations);
        }
    }

    /// Завершує сесію зі збоєм: `Abort`, якщо є чим шифрувати, і подія. Уже завершені bundle
    /// записуються: збій цього співрозмовника не робить їх гіршими.
    fn fail(&mut self, reason: AbortReason, outcome: Outcome) {
        if matches!(self.stage, Stage::Closed | Stage::Flush) {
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
        self.abort_sent = true;
        self.begin_flush(outcome);
    }

    /// Кінець обміну: читання скасовуються, завершене йде в останню транзакцію.
    fn begin_flush(&mut self, outcome: Outcome) {
        if matches!(self.stage, Stage::Closed | Stage::Flush) {
            return;
        }
        // До обміну нічого не накопичено: `TouchPeer` уже окрема транзакція (`docs/plan-sync.md` §5).
        if self.stage != Stage::Exchange {
            self.close(outcome);
            return;
        }
        self.commands.retain(|command| {
            !matches!(
                command,
                Command::LoadLocal { .. }
                    | Command::AckedProofs { .. }
                    | Command::SeenIds { .. }
                    | Command::ScanRelay { .. }
                    | Command::ScanTags { .. }
                    | Command::ReadBundle { .. }
                    | Command::ProphetShared { .. }
            )
        });
        self.outbound.sending = None;
        self.emit_batch();
        self.stage = Stage::Flush;
        self.flush_outcome = outcome;
        self.flush_started_ms = self.clock_ms;
        if self.writes_pending == 0 {
            self.close(outcome);
        }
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
            Phase::Transfer => &mut self.stats.transfer,
            Phase::Other => &mut self.stats.other,
        };
        *counter += bytes;
        self.out.extend(units);
        Ok(())
    }

    /// Наступні байти на лінк, якщо вміщується `room`. На потоці може віддати частину; кадр
    /// віддається лише цілком.
    pub fn poll_transmit(&mut self, room: usize) -> Option<Vec<u8>> {
        if self.out.is_empty() {
            self.pump();
        }
        let head = self.out.front()?;
        let rest = head.len() - self.out_offset;
        let part = match self.framing {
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
        };
        // Рух на лінку не є простоєм: bundle 64 KiB займає на BLE більше часу, ніж простій.
        if part.is_some() {
            self.last_activity_ms = self.clock_ms;
        }
        part
    }

    /// Наступна команда до сховища.
    pub fn poll_command(&mut self) -> Option<Command> {
        self.commands.pop_front()
    }

    /// Наступна подія.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Поточний стан.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        self.stage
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

    /// Надіслані байти за фазами: для бюджету контакту і симулятора.
    #[must_use]
    pub const fn stats(&self) -> &PhaseStats {
        &self.stats
    }

    /// Лише для фаззингу: подає відкритий текст так, ніби його вже розшифрував Noise. Перевірок
    /// не вимикає, а без цього ціль не дійшла б до передачі.
    #[cfg(fuzzing)]
    pub fn fuzz_feed_plain<R: CryptoRng + ?Sized>(&mut self, plain: &[u8], rng: &mut R) {
        if matches!(self.stage, Stage::Handshake | Stage::Closed | Stage::Flush) {
            return;
        }
        match Message::decode(plain) {
            Ok(decoded) => self.on_decoded(decoded, rng),
            Err(_) => self.fail(AbortReason::Malformed, Outcome::Malformed),
        }
        self.maybe_finish();
    }

    /// Лише для фаззингу: скільки байтів завершених bundle чекає на сховище.
    #[cfg(fuzzing)]
    #[must_use]
    pub const fn fuzz_unwritten(&self) -> usize {
        self.inbound.unwritten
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
        let low = LinkClass::Low {
            contact_bytes: LOW_CONTACT_BYTES,
        };
        assert_eq!(low.max_reconcile_log2(), 12);
        assert_eq!(LinkClass::High.max_reconcile_log2(), 15);
        assert_eq!(low.max_contacts(), 64);
        assert_eq!(LinkClass::High.max_contacts(), 512);
        assert_eq!(low.chunk_len(), 4_088);
        assert_eq!(LinkClass::High.chunk_len(), 65_511);
        assert_eq!(LOCAL_LIMIT, 189);
        assert_eq!(LOW_CONTACT_BYTES, 62_500);
    }
}
