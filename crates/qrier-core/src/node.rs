//! Логіка вузла без `tokio` і без лінка: те, що на етапі 1 переїде в `qrier-core` (`docs/plan-core.md`,
//! вимога 25). Викликач переносить байти між [`Meeting`] і лінком, а [`Node::pump`] виконує команди й
//! події сесії. Рішення записано в ADR-0054.

use std::collections::BTreeMap;

use qrier_bundle::{
    AckProof, Body, Bundle, BundleParams, Envelope, Flags, Kind, SizeClass, pad, unpad,
};
use qrier_crypto::kdf::derive_key;
use qrier_crypto::{
    AckSecret, CryptoError, Epoch, FirstMessage, IdentityKeys, LinkKey, NodeId, PreKeyBundle,
    PreKeyPool, SenderForm, Session, SessionConfig, TagKey, VerifiedPreKeyBundle,
};
use qrier_router::{
    Estimates, Gc, Hints, MeetingPolicy, Prophet, Strategy, Suspicion, gc_due, initial_copies,
    on_encounter, on_transitive, peer_estimate, ttl_of,
};
use qrier_store::{
    Delivered, Delivery, Outgoing, OwnAck, PROPHET_GAMMA_PER_HOUR, PeerLabel, Sent, Store,
    StoreError,
};
use qrier_sync::{
    CLOCK_SKEW_DAYS, Command, Event, Input, LOCAL_LIMIT, LinkCaps, Outcome, PhaseStats,
    RECOGNITION_TTL_DAYS, Reply, Role, Session as Meet, Stage, execute,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::NodeError;
use crate::message;

/// Скільки непогашених власних карток вузол тримає одночасно (ADR-0102): понад це найдавніша витісняється
/// разом зі своїм одноразовим pre-key. Кожна займає у фільтрі адресата місце однієї сесії.
pub const MAX_OPEN_CARDS: usize = 32;

/// Скільки погашена картка ще діє після першого повідомлення за тегами її сесії (ADR-0102): листи за ключем
/// першого контакту, написані до відповіді, живуть щонайбільше TTL від створення, плюс збитий годинник.
pub const CARD_GRACE_SECONDS: u64 = (RECOGNITION_TTL_DAYS + CLOCK_SKEW_DAYS) * 86_400;

/// Контекст KDF ключа `route_hint` вузла: сталий, однаковий у всіх його картках (ADR-0102).
const CONTEXT_ROUTE: &str = "qrier 2026-11-25 route-hint key v1";
/// Контекст KDF ключа першого контакту одноразової картки: із секрету карток і номера картки (ADR-0102).
const CONTEXT_CARD: &str = "qrier 2026-11-25 one-time card first-contact key v1";

/// Скільки чекати першої відповіді, перш ніж підказати попросити в людини нову картку (знахідка №25, ADR-0104):
/// 4 доби. У S1 (`run-557497f`) через 96 год без доставки лишається 1,1 % доставлених листів, а без ACK за
/// наближенням незалежних плечей — 3,0 %; до кінця TTL (7 діб) лишається ще 3 доби, щоб отримати нову картку.
pub const NO_REPLY_HINT_SECONDS: u64 = 4 * 86_400;

/// Скільки тримати сесію, що лишилась без відповіді на вже заміненій картці, після останнього запису в ній
/// (ADR-0104): 16 діб. Її останній лист живе щонайбільше TTL (7 діб), відповідь на нього — ще TTL у дорозі, плюс
/// збитий годинник (2 доби). Відповідь у ній можлива, якщо перший лист просто запізнився.
pub const STALE_SESSION_SECONDS: u64 = (2 * RECOGNITION_TTL_DAYS + CLOCK_SKEW_DAYS) * 86_400;

/// Яку сесію брати для надсилання.
enum Choice {
    /// Наявну.
    Session(i64),
    /// Нову за збереженою карткою; `resend` — надіслати в ній заново ще не доставлене з попередніх сесій.
    New { resend: bool },
}

/// Ключі контакта з його картки: перший контакт (до першої відповіді) і `route_hint`.
struct ContactKeys {
    first_contact: TagKey,
    route: TagKey,
}

/// Ротація `ephemeral_id` і статичного ключа лінка за архітектурою, секунди.
pub const LINK_ROTATION_SECONDS: u64 = 900;
/// Скільки не приймати співрозмовника після бану (ADR-0044), секунди.
pub const BAN_SECONDS: u64 = 900;

/// Параметри вузла. Значення, які є припущеннями автора, симулятор задає на прогін.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NodeParams {
    /// L для власних повідомлень.
    pub direct_copies: u8,
    /// L для власних ACK: припущення автора (ADR-0052).
    pub ack_copies: u8,
    /// TTL власних повідомлень, секунди.
    pub direct_ttl: u32,
    /// TTL власних ACK, секунди.
    pub ack_ttl: u32,
    /// Оновлення оцінок PRoPHET.
    pub prophet: Prophet,
    /// Згасання оцінок за годину. Діє і на оцінки, які вузол передає співрозмовнику.
    pub gamma: f64,
    /// Правило підозри; `None` вимикає ACK-статистику для рішень (ADR-0058).
    pub suspicion: Option<Suspicion>,
    /// Планування очищення.
    pub gc: Gc,
    /// Параметри сесій ratchet.
    pub session: SessionConfig,
    /// Стратегія ретрансляції: обрана, а інші лише для порівняння в симуляторі.
    pub strategy: Strategy,
}

impl NodeParams {
    /// Значення з архітектури й ADR-0052, ADR-0058. Значення для видів `Direct` і `Ack` задано завжди,
    /// тому запасні значення тут не діють, а тест звіряє їх із `qrier-router`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            direct_copies: initial_copies(Kind::Direct).unwrap_or(1),
            ack_copies: initial_copies(Kind::Ack).unwrap_or(1),
            direct_ttl: ttl_of(Kind::Direct).unwrap_or(0),
            ack_ttl: ttl_of(Kind::Ack).unwrap_or(0),
            prophet: Prophet::default(),
            gamma: PROPHET_GAMMA_PER_HOUR,
            suspicion: Some(Suspicion::default()),
            gc: Gc::default(),
            session: SessionConfig::default(),
            strategy: Strategy::SprayProphet,
        }
    }
}

impl Default for NodeParams {
    fn default() -> Self {
        Self::new()
    }
}

/// Умови однієї зустрічі.
#[derive(Clone, Copy, Debug)]
pub struct MeetingConfig {
    /// Роль на лінку.
    pub role: Role,
    /// Можливості лінка.
    pub caps: LinkCaps,
    /// Мітка співрозмовника: його `ephemeral_id`.
    pub peer: PeerLabel,
    /// Час Unix, секунди. Лишається сталим на всю зустріч.
    pub now: u64,
    /// Монотонний час лінка, мс.
    pub now_ms: u64,
}

/// Повідомлення, доставлене цьому вузлу під час зустрічі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// `bundle_id`.
    pub bundle_id: [u8; 32],
    /// Що записало сховище.
    pub delivery: Delivery,
}

/// Що сталося за зустріч.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeetingReport {
    /// Взаємно розкритий контакт.
    pub peer: Option<NodeId>,
    /// Як закрилася сесія; `None`, якщо викликач не довів її до кінця.
    pub outcome: Option<Outcome>,
    /// Доставлені цьому вузлу повідомлення.
    pub received: Vec<Received>,
    /// Власні bundle, про доставку яких дізнався вузол: статус «доставлено».
    pub own_acked: Vec<[u8; 32]>,
    /// Власні повідомлення з історії без ACK, копію яких за цю зустріч прийняв інший вузол: статус «у
    /// кур'єрів» (ADR-0079). Повідомлення поза історією (`send` без запису) сюди не потрапляють.
    pub own_handed: Vec<[u8; 32]>,
    /// Власні bundle, що закінчили TTL без ACK: очищення наприкінці зустрічі.
    pub own_expired: Vec<[u8; 32]>,
    /// Скільки bundle видалено за доказами.
    pub removed_by_acks: u32,
    /// Скільки великих bundle чекають кращого лінка.
    pub large_deferred: u32,
    /// Не всі сесії вмістилися до фільтра цієї зустрічі.
    pub filter_truncated: bool,
    /// Співрозмовника заблоковано.
    pub banned: bool,
    /// Скільки власних погашених карток уперше отримали лист від когось іншого (знахідка №25): інтерфейс
    /// сповіщає один раз на картку.
    pub spent_cards_tried: u32,
    /// Скільки разів сховище не виконало дію під час зустрічі.
    pub store_failures: u32,
    /// Байти лінка за фазами.
    pub stats: PhaseStats,
}

/// Одна зустріч. Створює [`Node::begin_meeting`], завершує [`Node::finish_meeting`].
pub struct Meeting {
    session: Meet,
    policy: MeetingPolicy,
    label: PeerLabel,
    now: u64,
    report: MeetingReport,
}

impl Meeting {
    /// Наступні байти для лінка, не більше за `room`.
    pub fn poll_transmit(&mut self, room: usize) -> Option<Vec<u8>> {
        self.session.poll_transmit(room)
    }

    /// Байти з лінка.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Sync`], лише якщо викликач порушив порядок викликів.
    pub fn on_link<R: CryptoRng + ?Sized>(
        &mut self,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<(), NodeError> {
        Ok(self.session.handle(Input::Link(bytes), rng)?)
    }

    /// Лінк зник.
    ///
    /// # Помилки
    ///
    /// Як [`Self::on_link`].
    pub fn on_link_lost<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), NodeError> {
        Ok(self.session.handle(Input::LinkLost, rng)?)
    }

    /// Хід часу лінка, мс.
    ///
    /// # Помилки
    ///
    /// Як [`Self::on_link`].
    pub fn on_tick<R: CryptoRng + ?Sized>(
        &mut self,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), NodeError> {
        Ok(self.session.handle(Input::Tick { now_ms }, rng)?)
    }

    /// Чи сесію закрито.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.session.is_closed()
    }

    /// Фаза сесії.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        self.session.stage()
    }
}

/// Вузол.
///
/// Секретні ключі вузла лежать у `Box`, а не прямо в структурі: `Node` переміщується (у задачу рантайму
/// й назад, у `Opened`, у виклики), а кожне переміщення копіює байти структури й лишає стару копію там,
/// звідки її перемістили. `Zeroizing` затирає лише останнє місце. З `Box` переміщується вказівник, а
/// ключ живе в одному блоці купи й затирається там (аллокатор-свідок, `tests/zeroize.rs`).
pub struct Node {
    store: Store,
    me: Box<IdentityKeys>,
    /// Секрет карток: з нього виводяться ключ `route_hint` і ключ першого контакту кожної картки. У картках
    /// його немає (ADR-0102).
    card_secret: Box<TagKey>,
    /// Ключ `route_hint` вузла, виведений із секрету карток.
    route_key: Box<TagKey>,
    link_key: Box<LinkKey>,
    /// Окремі випадкові байти, а не частина ключа лінка: статичний ключ Noise розкривається лише в
    /// рукостисканні (ADR-0060).
    ephemeral: [u8; 16],
    link_rotated_at: u64,
    params: NodeParams,
    contact_keys: BTreeMap<[u8; 32], ContactKeys>,
    hints: Hints,
    hints_epoch: Option<u64>,
    /// Час останнього оновлення оцінки за зустріччю. Лише в пам'яті: база не зберігає часу зустрічей, а
    /// перезапуск коштує щонайбільше одне зайве оновлення за годину.
    encounters: BTreeMap<[u8; 32], u64>,
    banned_until: BTreeMap<[u8; 16], u64>,
    last_sweep: u64,
    in_meeting: bool,
}

/// Записує нову ідентичність і пул pre-key у порожнє сховище й повертає власний ключ тегів першого
/// контакту. Він живе поза сховищем (`docs/plan-core.md`, вимога 18), тому його зберігає викликач.
///
/// # Помилки
///
/// [`NodeError::Store`], зокрема якщо ідентичність уже є.
pub fn provision<R: CryptoRng + ?Sized>(
    store: &mut Store,
    rng: &mut R,
) -> Result<TagKey, NodeError> {
    store.set_identity(&IdentityKeys::generate(rng))?;
    store.set_prekey_pool(&PreKeyPool::new(rng))?;
    Ok(TagKey::generate(rng))
}

impl Node {
    /// Відкриває вузол над сховищем із готовою ідентичністю.
    ///
    /// # Помилки
    ///
    /// [`NodeError::NoIdentity`], [`NodeError::Store`].
    pub fn new<R: CryptoRng + ?Sized>(
        store: Store,
        card_secret: TagKey,
        params: NodeParams,
        now: u64,
        rng: &mut R,
    ) -> Result<Self, NodeError> {
        let me = Box::new(store.identity()?.ok_or(NodeError::NoIdentity)?);
        let route_key = Box::new(TagKey::from_bytes(&derive_key(
            CONTEXT_ROUTE,
            &[card_secret.as_bytes()],
        )));
        Ok(Self {
            store,
            me,
            card_secret: Box::new(card_secret),
            route_key,
            link_key: Box::new(LinkKey::generate(rng)),
            ephemeral: random_label(rng),
            link_rotated_at: now,
            params,
            contact_keys: BTreeMap::new(),
            hints: Hints::default(),
            hints_epoch: None,
            encounters: BTreeMap::new(),
            banned_until: BTreeMap::new(),
            last_sweep: now,
            in_meeting: false,
        })
    }

    /// Node ID цього вузла.
    #[must_use]
    pub fn node_id(&self) -> NodeId {
        self.me.node_id()
    }

    /// Сховище: читання для викликача.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// Сховище для запису: симулятор і тести готують стан повз протокол.
    pub const fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    /// Параметри вузла.
    #[must_use]
    pub const fn params(&self) -> &NodeParams {
        &self.params
    }

    /// Збережений режим присутності: пасивний, якщо його ввімкнено в цьому профілі (відповідь власника 7
    /// до `docs/plan-ui.md`); інакше анонс.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Store`].
    pub fn stored_presence(&self) -> Result<qrier_transport::Presence, NodeError> {
        Ok(if self.store.passive()? {
            qrier_transport::Presence::Passive
        } else {
            qrier_transport::Presence::Announce
        })
    }

    /// Закриває вузол і повертає сховище.
    #[must_use]
    pub fn into_store(self) -> Store {
        self.store
    }

    /// Ключ першого контакту картки з номером `index` (ADR-0102).
    fn card_key(&self, index: u64) -> TagKey {
        TagKey::from_bytes(&derive_key(
            CONTEXT_CARD,
            &[self.card_secret.as_bytes(), &index.to_le_bytes()],
        ))
    }

    /// Нова одноразова картка версії 2 (ADR-0102): свій номер, свій ключ першого контакту, свій одноразовий
    /// pre-key (запасний — лише коли одноразових у пулі вже межа) і сталий ключ `route_hint` вузла. Понад
    /// [`MAX_OPEN_CARDS`] непогашених найдавніша витісняється.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Store`], [`NodeError::Crypto`].
    pub fn card<R: CryptoRng + ?Sized>(
        &mut self,
        now: u64,
        expires_at: u64,
        rng: &mut R,
    ) -> Result<PreKeyBundle, NodeError> {
        let (index, prekey) = self
            .store
            .issue_card(now, expires_at, MAX_OPEN_CARDS, |pool| {
                match pool.generate_one_time(&mut *rng) {
                    Ok(public) => Ok(public),
                    Err(CryptoError::PoolFull) => Ok(pool.last_resort_public()),
                    Err(error) => Err(StoreError::Crypto(error)),
                }
            })?;
        Ok(PreKeyBundle::create(
            &self.me,
            &prekey,
            &self.card_key(index),
            &self.route_key,
            expires_at,
            rng,
        )?)
    }

    /// Ключі першого контакту карток, що ще діють: за ними сесія зустрічі будує фільтр адресата.
    fn open_card_keys(&self, now: u64) -> Result<Vec<TagKey>, NodeError> {
        Ok(self
            .store
            .open_cards(now)?
            .iter()
            .map(|card| self.card_key(card.index))
            .collect())
    }

    /// Додає контакт.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Store`] за недійсної картки.
    pub fn add_contact(&mut self, card: &PreKeyBundle, now: u64) -> Result<(), NodeError> {
        self.store.add_contact(card, now)?;
        self.hints_epoch = None;
        Ok(())
    }

    /// Поточний `ephemeral_id`: співрозмовник використовує його як мітку. Значення випадкове й не
    /// пов'язане з ключем лінка, а ротація змінює обидва разом (ADR-0015, ADR-0060).
    pub fn ephemeral_id<R: CryptoRng + ?Sized>(&mut self, now: u64, rng: &mut R) -> PeerLabel {
        if now.saturating_sub(self.link_rotated_at) >= LINK_ROTATION_SECONDS {
            *self.link_key = LinkKey::generate(rng);
            self.ephemeral = random_label(rng);
            self.link_rotated_at = now;
        }
        PeerLabel(self.ephemeral)
    }

    /// Шифрує повідомлення контакту й кладе його у сховище для передачі. Без наявної сесії починає нову
    /// за карткою: `form` задає форму першого повідомлення (`docs/plan-core.md`, вимога 24).
    ///
    /// # Помилки
    ///
    /// [`NodeError::NoContact`] без чинної картки для нової сесії чи для тегу першого контакту,
    /// [`NodeError::TooLarge`], [`NodeError::Store`], [`NodeError::Crypto`], [`NodeError::Bundle`].
    pub fn send<R: CryptoRng + ?Sized>(
        &mut self,
        peer: &NodeId,
        body: &[u8],
        form: SenderForm,
        now: u64,
        rng: &mut R,
    ) -> Result<Sent, NodeError> {
        self.send_in(peer, body, form, false, now, rng)
    }

    /// Те саме, що [`Self::send`], і в тій самій транзакції записує текст в історію власних повідомлень
    /// (ADR-0071): так її показує інтерфейс. Симулятор історії не пише. Неприйнятому запиту від незнайомого
    /// надіслати не можна (ADR-0085): цим шляхом надсилають і вікно, і `qrier-cli`.
    ///
    /// # Помилки
    ///
    /// Як [`Self::send`]; [`NodeError::PendingRequest`], якщо `peer` — неприйнятий запит.
    pub fn send_recorded<R: CryptoRng + ?Sized>(
        &mut self,
        peer: &NodeId,
        body: &[u8],
        form: SenderForm,
        now: u64,
        rng: &mut R,
    ) -> Result<Sent, NodeError> {
        if self.store.is_request(peer)? {
            return Err(NodeError::PendingRequest);
        }
        self.send_in(peer, body, form, true, now, rng)
    }

    fn send_in<R: CryptoRng + ?Sized>(
        &mut self,
        peer: &NodeId,
        body: &[u8],
        form: SenderForm,
        record: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<Sent, NodeError> {
        // Сесія відхиленого спить (ADR-0085, ревізія 2026-11-15): нею не надсилають, як і до ревізії, коли
        // сесії не було й картки теж. Картка знімає відхилення.
        if self.store.is_declined(peer)? {
            return Err(NodeError::NoContact);
        }
        self.refresh_contacts(now)?;
        let (sid, all) = match self.chosen_session(peer)? {
            Choice::Session(sid) => (sid, false),
            Choice::New { resend } => {
                let card = self.verified_card(peer, now)?;
                let session = Session::initiate(&self.me, &card, self.params.session, form, rng)?;
                (self.store.create_session(&session, now)?, resend)
            }
        };
        self.resend_undelivered(peer, sid, all, now, rng)?;
        let spec = SealSpec {
            contact_key: self.contact_keys.get(peer.as_bytes()),
            copies: self.params.direct_copies,
            ttl: self.params.direct_ttl,
            now,
        };
        let sealed = |session: &mut Session, lamport| {
            seal(session, &message::encode(lamport, now, body), &spec, rng)
        };
        if record {
            self.store.send_recorded(sid, now, body, sealed)
        } else {
            self.store.send(sid, now, sealed)
        }
    }

    /// Приймає запит від незнайомого: відправник стає контактом без картки (ADR-0085). Цю саму логіку
    /// кличуть і `Core::accept_request`, і `qrier-cli accept`.
    ///
    /// # Помилки
    ///
    /// [`NodeError::NoRequest`], якщо `peer` не відкритий запит; [`NodeError::Store`].
    pub fn accept_request(&mut self, peer: &NodeId, now: u64) -> Result<(), NodeError> {
        if !self.store.is_request(peer)? {
            return Err(NodeError::NoRequest);
        }
        Ok(self.store.accept_request(peer, now)?)
    }

    /// Відхиляє запит від незнайомого: повідомлення й сесії видаляються, відправник — у списку відхилених
    /// (ADR-0085).
    ///
    /// # Помилки
    ///
    /// [`NodeError::NoRequest`], якщо `peer` не відкритий запит; [`NodeError::Store`].
    pub fn decline_request(&mut self, peer: &NodeId, now: u64) -> Result<(), NodeError> {
        if !self.store.is_request(peer)? {
            return Err(NodeError::NoRequest);
        }
        Ok(self.store.decline_request(peer, now)?)
    }

    /// Починає зустріч.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Busy`], [`NodeError::Banned`], [`NodeError::Sync`], [`NodeError::Store`].
    pub fn begin_meeting(&mut self, config: MeetingConfig) -> Result<Meeting, NodeError> {
        if self.in_meeting {
            return Err(NodeError::Busy);
        }
        if self
            .banned_until
            .get(&config.peer.0)
            .is_some_and(|until| config.now < *until)
        {
            return Err(NodeError::Banned);
        }
        self.refresh_contacts(config.now)?;
        let session = Meet::with_first_contacts(
            config.role,
            config.caps,
            &self.link_key,
            config.peer,
            self.open_card_keys(config.now)?,
            config.now_ms,
        )?;
        self.in_meeting = true;
        Ok(Meeting {
            session,
            // Власні оцінки потрібні лише разом з оцінками співрозмовника, тому приходять разом із ними.
            policy: MeetingPolicy::new(self.hints.clone(), Estimates::default(), config.now)
                .with_strategy(self.params.strategy),
            label: config.peer,
            now: config.now,
            report: MeetingReport::default(),
        })
    }

    /// Виконує події й команди сесії, доки вони є. Події йдуть раніше за команди: `Command::ScanRelay`
    /// має бачити оцінки цієї зустрічі (ADR-0051). `true`, якщо щось виконано.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Sync`], лише якщо порушено порядок викликів. Збій сховища під час зустрічі сесія
    /// отримує як `Reply::Failed`, а звіт лічить його.
    pub fn pump<R: CryptoRng + ?Sized>(
        &mut self,
        meeting: &mut Meeting,
        rng: &mut R,
    ) -> Result<bool, NodeError> {
        let mut moved = false;
        loop {
            while let Some(event) = meeting.session.poll_event() {
                moved = true;
                self.on_event(event, meeting, rng)?;
            }
            let Some(command) = meeting.session.poll_command() else {
                return Ok(moved);
            };
            moved = true;
            let reply = self.run_command(command, meeting);
            meeting.session.handle(Input::Reply(reply), rng)?;
        }
    }

    /// Завершує зустріч: підсумки сесії й очищення, якщо воно вже потрібне.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Store`].
    pub fn finish_meeting(
        &mut self,
        meeting: Meeting,
        now: u64,
    ) -> Result<MeetingReport, NodeError> {
        let Meeting {
            session,
            mut report,
            ..
        } = meeting;
        report.stats = *session.stats();
        self.in_meeting = false;
        report.own_expired = self.maintain(now)?;
        Ok(report)
    }

    /// Очищення за планом. Під час зустрічі нічого не робить. Повертає власні bundle, що закінчили TTL
    /// без ACK.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Store`].
    pub fn maintain(&mut self, now: u64) -> Result<Vec<[u8; 32]>, NodeError> {
        let Some(budget) = gc_due(self.last_sweep, now, self.in_meeting, &self.params.gc) else {
            return Ok(Vec::new());
        };
        let result = self.store.sweep(now, budget)?;
        // Картки зі строком, що минув, ідуть разом зі своїми невитраченими pre-key (ADR-0102).
        self.store.sweep_cards(now)?;
        self.sweep_stale_sessions(now)?;
        // Порцію обмежив бюджет: решта піде наступним викликом, а не через годину.
        if !result.more {
            self.last_sweep = now;
        }
        Ok(result.own_expired)
    }

    /// Обирає сесію для надсилання: за одночасного початку їх дві, і перевага в тієї, на яку вже
    /// відповіли; серед рівних новіша (`docs/plan-core.md`, вимога 5). Якщо відповіді немає в жодній, годиться
    /// лише сесія, почата за карткою, збереженою зараз: картку оновили, бо попередню витратив хтось інший, і
    /// листи за нею не розшифрувати (знахідка №25, ADR-0104). Тоді — нова сесія за новою карткою з повторним
    /// надсиланням ще не доставленого. Та сама картка, додана вдруге, нічого не змінює: сесію почато за нею.
    fn chosen_session(&self, peer: &NodeId) -> Result<Choice, NodeError> {
        let sessions = self.store.sessions_with(peer)?;
        if let Some((sid, _)) = sessions
            .iter()
            .rev()
            .find(|(_, session)| !session.awaiting_reply())
        {
            return Ok(Choice::Session(*sid));
        }
        let Some((newest, _)) = sessions.last() else {
            return Ok(Choice::New { resend: false });
        };
        // Контакт без картки (прийнятий запит) почати нову сесію не може: лишається найновіша.
        let Some(card) = self
            .store
            .contacts()?
            .into_iter()
            .find(|card| card.node_id() == *peer)
        else {
            return Ok(Choice::Session(*newest));
        };
        let current = card.prekey_id();
        Ok(sessions
            .iter()
            .rev()
            .find(|(_, session)| session.pending_prekey_id() == Some(current))
            .map_or(Choice::New { resend: true }, |(sid, _)| {
                Choice::Session(*sid)
            }))
    }

    /// Знімає сесії, що лишились без відповіді на картці, яку вже замінено новою (ADR-0104), якщо від останнього
    /// запису в них минуло [`STALE_SESSION_SECONDS`]: тоді жодна відповідь у ній прийти вже не може. Повертає,
    /// скільки знято.
    fn sweep_stale_sessions(&mut self, now: u64) -> Result<usize, NodeError> {
        let cutoff = now.saturating_sub(STALE_SESSION_SECONDS);
        let mut removed = 0;
        for card in self.store.contacts()? {
            let current = card.prekey_id();
            for (sid, session) in &self.store.sessions_with(&card.node_id())? {
                let stale = session
                    .pending_prekey_id()
                    .is_some_and(|prekey| prekey != current);
                if stale
                    && self
                        .store
                        .session_updated_at(*sid)?
                        .is_some_and(|at| at <= cutoff)
                    && self.store.delete_session(*sid)?
                {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Сесії з контактом, що лишились без відповіді на картці, яку вже замінено новою (ADR-0104): листів у них
    /// адресат не відкриє, якщо попередню картку витратив хтось інший.
    fn stale_sessions(&self, peer: &NodeId) -> Result<Vec<i64>, NodeError> {
        let sessions = self.store.sessions_with(peer)?;
        // Одна сесія — та, якою й надсилають: повторювати нікуди. Так звичайне надсилання не розбирає карток.
        if sessions.len() < 2 {
            return Ok(Vec::new());
        }
        let Some(card) = self
            .store
            .contacts()?
            .into_iter()
            .find(|card| card.node_id() == *peer)
        else {
            return Ok(Vec::new());
        };
        let current = card.prekey_id();
        Ok(sessions
            .into_iter()
            .filter(|(_, session)| {
                session
                    .pending_prekey_id()
                    .is_some_and(|prekey| prekey != current)
            })
            .map(|(sid, _)| sid)
            .collect())
    }

    /// Надсилає заново в сесії `sid`, обраній для надсилання, ще не доставлені записи історії контакту, з тими
    /// самими лічильником, часом і текстом (ADR-0104). Заново йдуть записи, чия остання копія лишилась у сесії без
    /// відповіді на заміненій картці; з `all` — усі недоставлені (нова сесія, коли інших, придатних, немає). Сесію
    /// для надсилання могла почати й інша сторона (ревізія 1): тоді повтор іде в її сесії. Запис, уже повторений у
    /// `sid`, вдруге не йде: його сесія — вже `sid`, а обрана сесія застарілою не буває (нова — ще без записів).
    fn resend_undelivered<R: CryptoRng + ?Sized>(
        &mut self,
        peer: &NodeId,
        sid: i64,
        all: bool,
        now: u64,
        rng: &mut R,
    ) -> Result<(), NodeError> {
        let stale = if all {
            Vec::new()
        } else {
            self.stale_sessions(peer)?
        };
        if !all && stale.is_empty() {
            return Ok(());
        }
        let spec = SealSpec {
            contact_key: self.contact_keys.get(peer.as_bytes()),
            copies: self.params.direct_copies,
            ttl: self.params.direct_ttl,
            now,
        };
        for entry in self.store.undelivered_outbox(peer)? {
            let waiting = all || entry.sid.is_some_and(|from| stale.contains(&from));
            if !waiting {
                continue;
            }
            self.store.resend_recorded(
                sid,
                &entry.bundle_id,
                now,
                |session, lamport, sent_at, body| {
                    seal(
                        session,
                        &message::encode(lamport, sent_at, body),
                        &spec,
                        rng,
                    )
                },
            )?;
        }
        Ok(())
    }

    /// Видаляє контакт (рішення власника 2026-11-26, ADR-0105): картку, сесії, історію, позначки, мітку й
    /// відбиток; `seen` лишається. Цим шляхом видаляють і вікно, і `qrier-cli`.
    ///
    /// # Помилки
    ///
    /// [`NodeError::NoContact`], якщо такого контакта немає (ні з карткою, ні прийнятого); [`NodeError::Store`].
    pub fn delete_contact(&mut self, peer: &NodeId) -> Result<(), NodeError> {
        if !self.store.delete_contact(peer)? {
            return Err(NodeError::NoContact);
        }
        self.contact_keys.remove(peer.as_bytes());
        self.hints_epoch = None;
        Ok(())
    }

    /// Від коли контакт мовчить: з усіма сесіями з ним вузол ще чекає першої відповіді, жоден власний лист не
    /// підтверджено ACK, а найдавніший непідтверджений надіслано щонайменше [`NO_REPLY_HINT_SECONDS`] тому
    /// (знахідка №25, ADR-0104). Тоді інтерфейс підказує попросити нову картку. Час надсилання того листа або
    /// `None`.
    ///
    /// # Помилки
    ///
    /// [`NodeError::Store`].
    pub fn silent_since(&self, peer: &NodeId, now: u64) -> Result<Option<u64>, NodeError> {
        // Без сесій немає й листів до контакта: тоді нижче `min` порожній.
        if self
            .store
            .sessions_with(peer)?
            .iter()
            .any(|(_, session)| !session.awaiting_reply())
        {
            return Ok(None);
        }
        let outbox = self.store.outbox(peer, u32::MAX)?;
        if outbox.iter().any(|entry| entry.delivered_at.is_some()) {
            return Ok(None);
        }
        Ok(outbox
            .iter()
            .map(|entry| entry.sent_at)
            .min()
            .filter(|sent_at| now.saturating_sub(*sent_at) >= NO_REPLY_HINT_SECONDS))
    }

    fn verified_card(&self, peer: &NodeId, now: u64) -> Result<VerifiedPreKeyBundle, NodeError> {
        let card = self
            .store
            .contacts()?
            .into_iter()
            .find(|card| card.node_id() == *peer)
            .ok_or(NodeError::NoContact)?;
        card.verify(now).map_err(|_| NodeError::NoContact)
    }

    /// Ключі контактів і `Hints`: перевірка картки дорога, тому раз на добу і після зміни контактів.
    fn refresh_contacts(&mut self, now: u64) -> Result<(), NodeError> {
        let epoch = Epoch::from_unix(now).index();
        if self.hints_epoch == Some(epoch) {
            return Ok(());
        }
        self.contact_keys.clear();
        for card in self.store.contacts()? {
            let node = card.node_id();
            // Прострочена картка не дає ні підказок, ні нової сесії.
            if let Ok(verified) = card.verify(now) {
                self.contact_keys.insert(
                    *node.as_bytes(),
                    ContactKeys {
                        first_contact: verified.first_contact_tag_key(),
                        route: verified.route_hint_key(),
                    },
                );
            }
        }
        self.hints = Hints::new(
            self.contact_keys
                .iter()
                .map(|(node, keys)| (NodeId::from_bytes(*node), &keys.route)),
        );
        self.hints_epoch = Some(epoch);
        Ok(())
    }

    fn own_estimates(&self, now: u64) -> Result<Estimates, NodeError> {
        let mut own = Vec::with_capacity(self.contact_keys.len());
        for node in self.contact_keys.keys() {
            let node = NodeId::from_bytes(*node);
            if let Some(p) = self.store.prophet(&node, self.params.gamma, now)? {
                own.push((node, p));
            }
        }
        Ok(own.into_iter().collect())
    }

    fn run_command(&mut self, command: Command, meeting: &mut Meeting) -> Reply {
        // Які bundle віддають копію: після виконання серед них шукаються власні недоставлені.
        let handed: Vec<[u8; 32]> = match &command {
            Command::SetCopiesBatch { items, .. } => items.iter().map(|(id, _)| *id).collect(),
            _ => Vec::new(),
        };
        // `execute` бере типове γ, а вузол має передавати оцінки зі своїм значенням (сценарій S7).
        let result = if let Command::ProphetShared { common } = &command {
            self.store
                .prophet_shared(common, self.params.gamma, meeting.now)
                .map(Reply::Prophet)
        } else {
            execute(&mut self.store, command, &meeting.policy, meeting.now)
        };
        if result.is_ok() && !handed.is_empty() {
            match self.store.undelivered_own(&handed) {
                Ok(own) => {
                    for id in own {
                        if !meeting.report.own_handed.contains(&id) {
                            meeting.report.own_handed.push(id);
                        }
                    }
                }
                Err(_) => meeting.report.store_failures += 1,
            }
        }
        result.unwrap_or_else(|_| {
            meeting.report.store_failures += 1;
            Reply::Failed
        })
    }

    fn on_event<R: CryptoRng + ?Sized>(
        &mut self,
        event: Event,
        meeting: &mut Meeting,
        rng: &mut R,
    ) -> Result<(), NodeError> {
        match event {
            Event::PeerRevealed { node } => {
                meeting.report.peer = Some(node);
                if self.on_revealed(&node, meeting).is_err() {
                    meeting.report.store_failures += 1;
                }
            }
            Event::ProphetReceived(estimates) => {
                if self.on_estimates(&estimates, meeting).is_err() {
                    meeting.report.store_failures += 1;
                }
            }
            Event::AcksApplied { removed, own_acked } => {
                meeting.report.removed_by_acks += removed;
                meeting.report.own_acked.extend(own_acked);
            }
            Event::Mine {
                transfer_id,
                bundle,
            } => {
                let reply = self.on_mine(transfer_id, bundle, meeting, rng);
                meeting.session.handle(Input::Reply(reply), rng)?;
            }
            Event::LargeDeferred { count } => meeting.report.large_deferred += count,
            Event::FilterTruncated => meeting.report.filter_truncated = true,
            Event::PeerBanned => {
                meeting.report.banned = true;
                self.banned_until
                    .insert(meeting.label.0, meeting.now.saturating_add(BAN_SECONDS));
            }
            Event::Closed(outcome) => meeting.report.outcome = Some(outcome),
            Event::HelloDone(_) | Event::RelayOffer { .. } => {}
        }
        Ok(())
    }

    /// Рівняння 1 RFC 6693 і статистика контакта. Оцінка оновлюється тут, а не наприкінці зустрічі:
    /// транзитивне оновлення за RFC бере вже нове значення `P(я, співрозмовник)` (ADR-0054).
    fn on_revealed(&mut self, node: &NodeId, meeting: &mut Meeting) -> Result<(), StoreError> {
        let now = meeting.now;
        let last = self.encounters.get(node.as_bytes());
        let since_last = last.map(|at| now.saturating_sub(*at));
        if since_last.is_none_or(|seconds| seconds >= self.params.prophet.min_interval) {
            let old = self.store.prophet(node, self.params.gamma, now)?;
            let p = on_encounter(old, since_last, &self.params.prophet);
            self.store.set_prophet(node, p, now)?;
            self.encounters.insert(*node.as_bytes(), now);
        }
        let stats = self.store.contact_stats(node)?;
        meeting
            .policy
            .set_peer_stats(&stats, self.params.suspicion.as_ref());
        Ok(())
    }

    /// Рівняння 3 RFC 6693. Порядок важливий: `Command::ScanRelay` прийде вже після цього (ADR-0051).
    fn on_estimates(
        &mut self,
        estimates: &[(NodeId, f32)],
        meeting: &mut Meeting,
    ) -> Result<(), StoreError> {
        let now = meeting.now;
        let gamma = self.params.gamma;
        let p_peer = meeting
            .report
            .peer
            .map(|peer| self.store.prophet(&peer, gamma, now))
            .transpose()?
            .flatten()
            .unwrap_or(0.0);
        for (node, estimate) in estimates {
            let Some(p_peer_dest) = peer_estimate(*estimate) else {
                continue;
            };
            let old = self.store.prophet(node, gamma, now)?;
            let p = on_transitive(old, p_peer, p_peer_dest, &self.params.prophet);
            if p > old.unwrap_or(0.0) {
                self.store.set_prophet(node, p, now)?;
            }
        }
        meeting.policy.set_peer_estimates(estimates);
        meeting
            .policy
            .set_own_estimates(self.own_estimates(now).map_err(|error| match error {
                NodeError::Store(error) => error,
                _ => StoreError::Corrupt,
            })?);
        Ok(())
    }

    fn on_mine<R: CryptoRng + ?Sized>(
        &mut self,
        transfer_id: u16,
        bundle: Box<Bundle>,
        meeting: &mut Meeting,
        rng: &mut R,
    ) -> Reply {
        // ACK-bundle з нашим тегом підтверджує власне повідомлення: доказ застосовується, а тіло не
        // зберігається, лише `seen`, як для доставленого direct (ADR-0063).
        if bundle.kind() == Kind::Ack {
            return match self.store.accept_own_ack(&bundle, meeting.now) {
                Ok(result) => {
                    meeting.report.removed_by_acks += result.removed;
                    meeting.report.own_acked.extend(result.own_acked);
                    Reply::Delivered { transfer_id }
                }
                Err(_) => {
                    meeting.report.store_failures += 1;
                    Reply::Failed
                }
            };
        }
        match self.deliver(&bundle, meeting.now, &mut meeting.report, rng) {
            Ok(Some(delivery)) => {
                meeting.report.received.push(Received {
                    bundle_id: *bundle.id(),
                    delivery,
                });
                Reply::Delivered { transfer_id }
            }
            // Тег збігся, а розшифрувати не вдалося: сесія не зберігає такий bundle (ADR-0063).
            Ok(None) => Reply::NotMine { transfer_id },
            Err(_) => {
                meeting.report.store_failures += 1;
                Reply::Failed
            }
        }
    }

    /// Доставляє bundle: спершу сесії, чий тег збігся, далі перше повідомлення. `None`, якщо
    /// розшифрувати не вдалося: тег міг збігтися випадково, і такий bundle не зберігається (ADR-0063).
    fn deliver<R: CryptoRng + ?Sized>(
        &mut self,
        bundle: &Bundle,
        now: u64,
        report: &mut MeetingReport,
        rng: &mut R,
    ) -> Result<Option<Delivery>, NodeError> {
        // Тег рахується від епохи створення з заголовка, без перебору вікна (ADR-0059).
        let epoch = Epoch::from_unix(bundle.created_at());
        let tag = bundle.dest_tag();
        let spec = OpenSpec {
            ack_copies: self.params.ack_copies,
            ack_ttl: self.params.ack_ttl,
            now,
        };
        let mut tried = Vec::new();
        // Обхід за посиланням, а не за значенням: виймання елемента з `Vec` копіює його байти, а буфер
        // вектора звільняється з цими копіями незатертими. За посиланням ключі тегів і стан сесій
        // затираються на місці, коли вектор знищується (аллокатор-свідок, `tests/zeroize.rs`).
        let recv_tags = self.store.recv_tag_keys(LOCAL_LIMIT)?;
        for tags in &recv_tags {
            if tried.contains(tags.peer.as_bytes()) {
                continue;
            }
            tried.push(*tags.peer.as_bytes());
            let sessions = self.store.sessions_with(&tags.peer)?;
            for (sid, session) in &sessions {
                if session.recv_tag_key().dest_tag(epoch) != tag {
                    continue;
                }
                let result = self.store.deliver(bundle, *sid, now, |session, plain| {
                    open_message(session, plain, &spec, rng)
                });
                if let Some(delivery) = keep_foreign(result)? {
                    // Відправник уже пише за тегами цієї сесії: нових листів за ключем першого контакту картки,
                    // що її створила, не буде (ADR-0102). Але давніші ще можуть бути в дорозі, тож картка діє
                    // ще `CARD_GRACE_SECONDS`. Лише ця: за одночасного початку в другій сесії він може ще
                    // чекати відповіді (ADR-0007).
                    self.store.retire_card_of_session(
                        delivery.sid,
                        now.saturating_add(CARD_GRACE_SECONDS),
                    )?;
                    return Ok(Some(delivery));
                }
            }
        }
        // Перше повідомлення — за ключем однієї з власних карток, що ще діють (ADR-0102).
        let cards = self.store.open_cards(now)?;
        let Some((index, key)) = cards
            .iter()
            .map(|card| (card.index, self.card_key(card.index)))
            .find(|(_, key)| key.dest_tag(epoch) == tag)
        else {
            return Ok(None);
        };
        // Відкинуте перше повідомлення з нашим тегом пам'ятається в `seen` (рішення власника 2026-11-13,
        // ADR-0085): наступна пропозиція того самого bundle відхиляється за заголовком і не забирає бюджету
        // перших повідомлень. ACK немає.
        let Ok(first) = FirstMessage::open(bundle.payload(), &key) else {
            self.store.remember_refused(bundle, now)?;
            return Ok(None);
        };
        let result = self.store.deliver_first(
            bundle,
            &first,
            self.params.session,
            now,
            |session, plain| open_message(session, plain, &spec, rng),
        );
        let delivery = keep_foreign(result)?;
        match &delivery {
            // Картку погашено: її одноразовий pre-key витратила нова сесія, інший відправник за нею вже не
            // напише (ADR-0102).
            Some(delivery) => self.store.bind_card(index, &delivery.peer, delivery.sid)?,
            None => {
                self.store.remember_refused(bundle, now)?;
                // Лист за погашеною карткою, який не розшифровано: лист того, хто написав першим, знайшовся б за
                // `init_id`, а тут pre-key уже витрачено. Хтось інший має ту саму картку (знахідка №25, ADR-0102,
                // ревізія 2). Непогашену картку `note_card_reuse` не чіпає (відмова за межами запитів тощо). Одне
                // сповіщення на картку, скільки б таких листів не прийшло.
                if self.store.note_card_reuse(index)? {
                    report.spent_cards_tried += 1;
                }
            }
        }
        Ok(delivery)
    }
}

fn random_label<R: CryptoRng + ?Sized>(rng: &mut R) -> [u8; 16] {
    let mut label = [0; 16];
    rng.fill_bytes(&mut label);
    label
}

/// Помилка, після якої bundle лишається чужим: це не збій цього вузла. Сховище нічого не змінило.
/// Повідомлення незнайомого понад межі запитів чи від відхиленого відправника теж іде сюди: не
/// зберігається, не потрапляє в `seen` і не дає ACK, а зустріч триває (ADR-0085).
fn keep_foreign(result: Result<Delivery, NodeError>) -> Result<Option<Delivery>, NodeError> {
    match result {
        Ok(delivery) => Ok(Some(delivery)),
        Err(
            NodeError::Bundle(_)
            | NodeError::Malformed
            | NodeError::Store(
                StoreError::Crypto(_)
                | StoreError::Bundle(_)
                | StoreError::InvalidArgument(_)
                | StoreError::Refused(_),
            ),
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

struct SealSpec<'a> {
    contact_key: Option<&'a ContactKeys>,
    copies: u8,
    ttl: u32,
    now: u64,
}

/// Шифрує текст у bundle найменшого класу, куди він уміщується.
fn seal<R: CryptoRng + ?Sized>(
    session: &mut Session,
    text: &[u8],
    spec: &SealSpec<'_>,
    rng: &mut R,
) -> Result<Outgoing, NodeError> {
    let epoch = Epoch::from_unix(spec.now);
    let secret = AckSecret::generate(rng);
    let commit = secret.commit();
    // Кодування відмовляє лише за довжини понад найбільший bundle.
    let envelope = Envelope::opaque(secret, text)
        .to_bytes()
        .map_err(|_| NodeError::TooLarge)?;
    let dest_tag = if session.awaiting_reply() {
        spec.contact_key
            .ok_or(NodeError::NoContact)?
            .first_contact
            .first_contact_tag(epoch)
    } else {
        session.send_tag_key().dest_tag(epoch)
    };
    let overhead = session.next_overhead();
    for class in [SizeClass::K1, SizeClass::K4, SizeClass::K16, SizeClass::K64] {
        let prepared = BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag,
            route_hint: spec.contact_key.map(|keys| keys.route.route_hint(epoch)),
            ack_commit: Some(commit),
            // `prepare` сам округлює вниз до години, як вимагає формат.
            created_at: spec.now,
            ttl: spec.ttl,
            // Заголовок лише може знизити пріоритет, а локальний задає кожен вузол сам.
            priority: 0,
            size_class: class,
        }
        .prepare(rng)?;
        let Some(room) = prepared.payload_capacity().checked_sub(overhead) else {
            continue;
        };
        let Ok(padded) = pad(&envelope, room) else {
            continue;
        };
        let wire = session.encrypt(&padded, &prepared.aad(), rng)?;
        return Ok(Outgoing {
            bundle: prepared.seal(wire)?,
            copies: spec.copies,
        });
    }
    Err(NodeError::TooLarge)
}

struct OpenSpec {
    ack_copies: u8,
    ack_ttl: u32,
    now: u64,
}

/// Розбирає розшифрований текст і будує ACK у напрямку відправника.
fn open_message<R: CryptoRng + ?Sized>(
    session: &Session,
    plaintext: &[u8],
    spec: &OpenSpec,
    rng: &mut R,
) -> Result<Delivered, NodeError> {
    let envelope = Envelope::from_bytes(unpad(plaintext)?)?;
    let Body::Opaque(inner) = &envelope.body else {
        return Err(NodeError::Malformed);
    };
    let (lamport, sent_at, body) = message::decode(inner).ok_or(NodeError::Malformed)?;
    let proof = AckProof::from_secret(&envelope.ack_secret);
    let bundle = proof.to_bundle(
        session.send_tag_key().dest_tag(Epoch::from_unix(spec.now)),
        spec.now,
        spec.ack_ttl,
        rng,
    )?;
    Ok(Delivered {
        lamport,
        sent_at,
        body: Zeroizing::new(body.to_vec()),
        ack: Some(OwnAck {
            proof,
            bundle,
            copies: spec.ack_copies,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng;
    use qrier_store::{Limits, ProfileDir};

    /// `ephemeral_id` не містить жодних 16 байтів поспіль із публічного ключа лінка, у будь-якому зсуві й
    /// на кожній ротації, а змінюється разом із ключем (ADR-0060).
    #[test]
    fn ephemeral_id_does_not_come_from_the_link_key() {
        let temp = std::env::temp_dir().join(format!("qrier-eph-{}", std::process::id()));
        let mut rng = test_rng::TestRng::new(b"ephemeral");
        let dir = ProfileDir::create_raw(&temp, &[7; 32], 4 * 1024 * 1024, &mut rng).unwrap();
        let mut store = dir.open_store_raw(&[7; 32], Limits::default(), 0).unwrap();
        let first_contact = provision(&mut store, &mut rng).unwrap();
        let params = NodeParams::new();
        let mut node = Node::new(store, first_contact, params, 0, &mut rng).unwrap();
        let mut seen = Vec::new();
        for rotation in 0..50 {
            let now = rotation * LINK_ROTATION_SECONDS;
            let label = node.ephemeral_id(now, &mut rng).0;
            let public = *node.link_key.public();
            assert!(
                public.windows(16).all(|part| part != label),
                "мітка повторює ключ, ротація {rotation}"
            );
            assert!(!seen.contains(&(label, public)));
            assert!(
                seen.iter()
                    .all(|(old, key)| *old != label && *key != public)
            );
            seen.push((label, public));
            // Між ротаціями мітка стала.
            assert_eq!(node.ephemeral_id(now + 1, &mut rng).0, label);
        }
        drop(node);
        let _ = std::fs::remove_dir_all(&temp);
    }
}
