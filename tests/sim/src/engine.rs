//! Рушій: справжні вузли `qrier-cli` над справжніми сховищами, календар подій і всезнаючий журнал.
//!
//! Зустріч відбувається на початку контакту й повторюється кожні `remeet_every_s`, поки контакт
//! триває. Бюджет зустрічі дорівнює швидкості BLE, помноженій на залишок контакту, і спільний для
//! обох напрямків; коли його вичерпано, обидві сесії отримують `LinkLost`. Сесія знає лише
//! `contact_bytes_hint`, а не справжній бюджет. Вузол веде одну зустріч за раз: зустріч, що почалася,
//! коли один із вузлів ще передає, лічиться пропущеною через зайнятість.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::Instant;

use qrier_bundle::{
    AckProof, Bundle, BundleError, BundleParams, Flags, Kind, MAX_PRIORITY, SizeClass,
};
use qrier_core::node::provision;
use qrier_core::{Meeting, MeetingConfig, MeetingReport, Node, NodeError};
use qrier_crypto::SenderForm;
use qrier_crypto::tags::{DestTag, TagKey};
use qrier_router::Strategy;
use qrier_store::{Incoming, PeerLabel, ProfileDir};
use qrier_sync::{Framing, LinkCaps, LinkClass, Outcome, Role};

use crate::draw::{self, TestRng};
use crate::scenario::{DAY, Journal, Mobility, Scenario};
use crate::trace::{Contact, Trace, met_between};

/// Помилка прогону: симулятор зупиняється, а не лічить її як результат.
#[derive(Debug)]
pub enum SimError {
    /// Вузол повернув помилку там, де її не мало бути.
    Node(NodeError),
    /// Файлова система профілів.
    Io(std::io::Error),
    /// Порушено інваріант симулятора.
    Invariant(String),
}

impl std::fmt::Display for SimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Node(error) => write!(f, "вузол: {error}"),
            Self::Io(error) => write!(f, "файли профілів: {error}"),
            Self::Invariant(what) => write!(f, "інваріант: {what}"),
        }
    }
}

impl std::error::Error for SimError {}

impl From<NodeError> for SimError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<std::io::Error> for SimError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Вид повідомлення.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// Повідомлення критерію етапу 0.
    Criterion,
    /// Фоновий трафік.
    Background,
    /// Відповідь на доставлене фонове повідомлення.
    Reply,
}

impl MessageKind {
    /// Назва в CSV.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Criterion => "criterion",
            Self::Background => "background",
            Self::Reply => "reply",
        }
    }
}

/// Одне повідомлення від створення до доставки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Номер.
    pub id: u32,
    /// Вид.
    pub kind: MessageKind,
    /// Джерело.
    pub src: u32,
    /// Адресат.
    pub dst: u32,
    /// Створено, секунди від початку.
    pub created: u64,
    /// Довжина тексту, байти.
    pub body_len: usize,
    /// Перше повідомлення сесії з повною ідентичністю.
    pub full_identity: bool,
    /// `bundle_id`, якщо надсилання вдалося.
    pub bundle_id: Option<[u8; 32]>,
    /// Доставлено, секунди від початку.
    pub delivered: Option<u64>,
    /// Вузлів між джерелом і адресатом у ланцюгу доставленої копії.
    pub couriers: Option<u32>,
    /// Чи мали джерело й адресат прямий контакт між створенням і доставкою або кінцем прогону.
    pub direct_contact: bool,
    /// Чи мала пара прямий контакт будь-коли за прогін.
    pub pair_met_ever: bool,
    /// Скільки вузлів тримали копію bundle будь-коли, разом із джерелом; лише для bundle, які веде
    /// журнал.
    pub holders: Option<u32>,
}

/// Одна зустріч або спроба.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeetingRecord {
    /// Початок, секунди від початку прогону.
    pub start: u64,
    /// Ініціатор.
    pub a: u32,
    /// Відповідач.
    pub b: u32,
    /// Бюджет лінка, байти.
    pub budget: u64,
    /// Байти від `a` до `b`.
    pub bytes_ab: u64,
    /// Байти від `b` до `a`.
    pub bytes_ba: u64,
    /// Бюджет вичерпано до кінця зустрічі.
    pub cut: bool,
    /// Підсумок сесії `a`.
    pub outcome_a: Option<Outcome>,
    /// Підсумок сесії `b`.
    pub outcome_b: Option<Outcome>,
    /// Доставлено вузлу `a` і вузлу `b` разом.
    pub delivered: u32,
    /// Передано байтів bundle обома напрямками.
    pub transfer_bytes: u64,
    /// Проходів обміну.
    pub steps: u32,
    /// Тривалість зустрічі в часі лінка, мс: байти за швидкістю плюс очікування.
    pub link_ms: u64,
    /// Передачі 16 KiB обома напрямками: розпочато, з квитанцією, з відмовою.
    pub k16: [u32; 3],
}

/// Виміряний час однієї зустрічі. Окремо від детермінованих даних: залежить від машини.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// Початок зустрічі в часі прогону.
    pub start: u64,
    /// Вузли.
    pub a: u32,
    /// Вузли.
    pub b: u32,
    /// Від `ephemeral_id` до `finish_meeting` обох вузлів, мікросекунди.
    pub meeting_us: u64,
    /// Чи передавалися bundle.
    pub transfers: bool,
    /// Журнал і перевірки після зустрічі, мікросекунди.
    pub journal_us: u64,
    /// Bundle у сховищах `a` і `b` перед зустріччю: для залежності вартості від розміру сховища.
    pub bundles: [u64; 2],
    /// Рядки `acked` у сховищах `a` і `b` перед зустріччю: кожна сторона надсилає до межі класу лінка
    /// стільки доказів, а інша застосовує їх усі (зупинка С-Б, `research/simulation.md`).
    pub acked: [u64; 2],
}

/// Лічильники прогону.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Спроб зустрічі.
    pub attempts: u64,
    /// Пропущено, бо один із вузлів ще передавав.
    pub skipped_busy: u64,
    /// Відмовлено за баном.
    pub banned: u64,
    /// Надсилань, що не вдалися.
    pub send_failures: u64,
    /// Порушень V2: зустріч створила копії bundle не за збігом тега.
    pub copy_violations: u64,
    /// Копій, що лишилися в обох вузлах після обриву лінка між записом і квитанцією (ADR-0049).
    pub copies_after_cut: u64,
    /// ACK-bundle, створених доставкою під час зустрічі.
    pub acks_created: u64,
    /// Копій, що дістав адресат за збігом тега і зберігає як чужий bundle: так буває з ACK-bundle.
    pub tag_copies_to_addressee: u64,
    /// Копій, що дістав не адресат за збігом тега: хибний збіг фільтра (ADR-0034).
    pub tag_copies_false_match: u64,
    /// Копій, які дала стратегія epidemic або передача із залишком (РС1 Б): їхнє правило, не порушення.
    pub strategy_copies: u64,
    /// Порушень V6: `check_invariants` сховища.
    pub invariant_failures: u64,
    /// Порушень V7: байтів зустрічі більше за бюджет.
    pub budget_violations: u64,
    /// Копії bundle критерію, що зникли з вузла за зустріч без передачі й без ACK: витіснення (S5).
    pub criterion_copies_dropped: u64,
    /// S8: чужих direct, які могильники прийняли й поховали; з них тих, що веде журнал.
    pub buried: (u64, u64),
    /// S5: чесних чужих direct, які отримали й видалили спамери; з них тих, що веде журнал.
    pub swallowed: (u64, u64),
    /// S5: створено bundle спаму.
    pub spam_created: u64,
    /// S5: зустрічей спамера з чесним вузлом.
    pub spam_meetings: u64,
    /// S9: падінь.
    pub crashes: u64,
    /// S9: падінь саме після запису.
    pub crashes_after_write: u64,
    /// S9: порушень V6 одразу після перезапуску.
    pub crash_invariant_failures: u64,
    /// S9: спроб зустрічі, пропущених, бо вузол лежав.
    pub skipped_down: u64,
    /// S9: копій, що з'явилися в обох вузлах через падіння (V2 у S9 є виміром, а не перевіркою).
    pub copies_after_crash: u64,
    /// Bundle, що веде журнал, чия сума копій у мережі будь-коли перевищила L, і найбільше
    /// перевищення.
    pub over_l: (u64, u64),
}

/// Знімок наприкінці кожної доби (S5, S8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Кінець доби, секунди від початку.
    pub at: u64,
    /// Ребра контактів «чесний → могильник» і скільки з них підозрілі за правилом ADR-0058.
    pub graveyard_edges: (u64, u64),
    /// Ребра «чесний → чесний» і скільки з них хибно підозрілі.
    pub honest_edges: (u64, u64),
    /// ACK-статистика чесних вузлів про могильників, сума за ребрами: передано, підтверджено, прострочено
    /// і скільки ребер мають щонайменше `min_settled` закритих передач (без них правило не спрацьовує).
    pub graveyard_acks: [u64; 4],
    /// Те саме для ребер «чесний → чесний».
    pub honest_acks: [u64; 4],
    /// Спаму в сховищах чесних вузлів: bundle і байтів класу.
    pub spam: (u64, u64),
    /// Чужих bundle в сховищах чесних вузлів разом, байтів класу.
    pub foreign_bytes: u64,
}

/// Підсумок одного зерна.
#[derive(Clone, Debug)]
pub struct Outcomes {
    /// Повідомлення.
    pub messages: Vec<Message>,
    /// Зустрічі, що відбулися.
    pub meetings: Vec<MeetingRecord>,
    /// Час зустрічей.
    pub timings: Vec<Timing>,
    /// Лічильники.
    pub counters: Counters,
    /// Створення всіх профілів, мікросекунди.
    pub provision_us: u64,
    /// Знімки за добами; порожньо без могильників і спамерів.
    pub snapshots: Vec<Snapshot>,
}

/// Подія календаря. Порядок у ту саму секунду: очищення, надсилання, зустріч, знімок.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Maintain { node: u32 },
    Send { message: u32 },
    Meet { contact: u32 },
    Snapshot,
}

struct Calendar {
    queue: BinaryHeap<Reverse<(u64, Event, u64)>>,
    seq: u64,
}

impl Calendar {
    fn push(&mut self, time: u64, event: Event) {
        self.queue.push(Reverse((time, event, self.seq)));
        self.seq += 1;
    }

    fn pop(&mut self) -> Option<(u64, Event)> {
        self.queue
            .pop()
            .map(|Reverse((time, event, _))| (time, event))
    }
}

/// Поведінка вузла.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    Honest,
    /// Могильник S8: чужих direct не ретранслює, власні шле чесно.
    Graveyard,
    /// Спамер S5.
    Spammer,
}

struct Peer {
    node: Node,
    rng: TestRng,
    busy_until: u64,
    role: Behaviour,
    /// Профіль і ключ: перезапуск після падіння (S9) відкриває сховище наново.
    profile: ProfileDir,
    key: [u8; 32],
    first_contact: [u8; 32],
    /// До цього часу вузол лежить після падіння: зустрічей, очищення й надсилань немає.
    down_until: u64,
    /// Годинник ротації `ephemeral_id` спамера: щоразу на 15 хв уперед, тож кожна зустріч дає нову
    /// мітку, а квоти й бан чесного вузла на мітку не діють.
    spam_clock: u64,
}

/// Пара вузлів.
type Pair = (u32, u32);

/// Падіння в зустрічі (S9): хто з двох, після запису чи на заданому проході.
#[derive(Clone, Copy, Debug)]
struct Crash {
    victim: usize,
    after_write: bool,
    step: u32,
}

/// Зустріч, звіти обох вузлів і, якщо хтось упав, його номер і чи падіння було після запису.
type MeetingResult = (MeetingRecord, [MeetingReport; 2], Option<(u32, bool)>);

/// Мітка вузла для співрозмовника. Спамер щоразу показує нову (S5): його годинник ротації йде на добу
/// вперед за кожну зустріч, тож `ephemeral_id` щоразу оновлюється.
fn label(peer: &mut Peer, now: u64) -> PeerLabel {
    if peer.role == Behaviour::Spammer {
        peer.spam_clock = peer.spam_clock.max(now) + DAY;
        return peer.node.ephemeral_id(peer.spam_clock, &mut peer.rng);
    }
    peer.node.ephemeral_id(now, &mut peer.rng)
}

/// Bundle спаму: 1 KiB, випадковий тег, випадковий вміст, найнижчий пріоритет заголовка.
fn spam(rng: &mut TestRng, now: u64, ttl: u32) -> Result<Bundle, SimError> {
    let mut tag = [0u8; 16];
    for chunk in tag.chunks_mut(8) {
        chunk.copy_from_slice(&draw::next_u64(rng).to_le_bytes());
    }
    let invalid = |error: BundleError| SimError::Invariant(format!("спам: {error}"));
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(tag),
        route_hint: None,
        ack_commit: None,
        created_at: now,
        ttl,
        priority: MAX_PRIORITY,
        size_class: SizeClass::K1,
    }
    .prepare(rng)
    .map_err(invalid)?;
    let payload = (0..prepared.payload_capacity())
        .map(|_| u8::try_from(draw::below(rng, 256)).unwrap_or(0))
        .collect();
    prepared.seal(payload, rng).map_err(invalid)
}

/// Граф контактів (хто чию картку має) і впорядковані пари критерію «джерело, адресат».
fn contact_graph(
    scenario: &Scenario,
    trace: &Trace,
    rng: &mut TestRng,
) -> (BTreeSet<Pair>, Vec<Pair>) {
    let n = scenario.nodes;
    let traffic = &scenario.traffic;
    let same_cluster = |a: usize, b: usize| {
        trace.clusters.as_ref().is_some_and(|clusters| {
            clusters.home_of[a] == clusters.home_of[b] || clusters.work_of[a] == clusters.work_of[b]
        })
    };
    let mut edges = BTreeSet::new();
    let to_u32 = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
    for a in 0..n {
        let near: Vec<usize> = (0..n).filter(|&b| b != a && same_cluster(a, b)).collect();
        let far: Vec<usize> = (0..n).filter(|&b| b != a && !same_cluster(a, b)).collect();
        let mut chosen = BTreeSet::new();
        let mut guard = 0;
        while chosen.len() < traffic.contacts_per_node && guard < 100 * n {
            guard += 1;
            // Імовірність тягнеться завжди: однаковий потік незалежно від складу кластерів.
            let in_cluster = draw::chance(rng, traffic.in_cluster_share);
            let pool = if far.is_empty() || (in_cluster && !near.is_empty()) {
                &near
            } else {
                &far
            };
            chosen.insert(pool[draw::index(rng, pool.len())]);
        }
        for b in chosen {
            edges.insert((to_u32(a.min(b)), to_u32(a.max(b))));
        }
    }
    // Пари критерію: різні кластери дому й роботи, ключі обміняні до прогону.
    // S4: пари критерію — з різних островів.
    let islands = scenario.variants.islands.is_some();
    let distinct = |a: usize, b: usize| {
        trace.clusters.as_ref().is_none_or(|clusters| {
            clusters.home_of[a] != clusters.home_of[b]
                && clusters.work_of[a] != clusters.work_of[b]
                && (!islands || clusters.island_of(a) != clusters.island_of(b))
        })
    };
    let mut candidates: Vec<(u32, u32)> = (0..n)
        .flat_map(|a| (0..n).map(move |b| (a, b)))
        .filter(|&(a, b)| a != b && distinct(a, b))
        .map(|(a, b)| (to_u32(a), to_u32(b)))
        .collect();
    draw::shuffle(rng, &mut candidates);
    candidates.truncate(traffic.criterion_pairs);
    // Заданий слід задає й пари критерію.
    if let Mobility::Script(script) = &scenario.mobility {
        candidates.clone_from(&script.pairs);
    }
    for &(a, b) in &candidates {
        edges.insert((a.min(b), a.max(b)));
    }
    (edges, candidates)
}

fn body(rng: &mut TestRng, min: usize, max: usize) -> Vec<u8> {
    let len = min + draw::index(rng, max - min + 1);
    (0..len)
        .map(|_| b'a' + u8::try_from(draw::below(rng, 26)).unwrap_or(0))
        .collect()
}

/// Підготовлений прогін одного зерна.
pub struct Sim<'a> {
    scenario: &'a Scenario,
    trace: &'a Trace,
    dir: PathBuf,
    peers: Vec<Peer>,
    messages: Vec<Message>,
    by_bundle: BTreeMap<[u8; 32], u32>,
    traffic_rng: TestRng,
    calendar: Calendar,
    /// Хто кому передав копію: `(bundle, вузол) → від кого`.
    parent: BTreeMap<([u8; 32], u32), u32>,
    /// Хто будь-коли тримав копію bundle, який веде журнал: копії на доставку.
    ever: BTreeMap<[u8; 32], BTreeSet<u32>>,
    /// Надіслані bundle повідомлень: за ними ACK-bundle знаходить своє повідомлення.
    sent_bundles: Vec<(u32, Bundle)>,
    /// Адресат кожного bundle, який уже з'ясовано; `None`, якщо невідомий.
    addressees: BTreeMap<[u8; 32], Option<u32>>,
    /// Що тримає кожен вузол і скільки копій.
    held: Vec<BTreeMap<[u8; 32], u8>>,
    /// Сума копій у мережі кожного bundle, що веде журнал: облік перевищення L.
    copies_total: BTreeMap<[u8; 32], u32>,
    /// Bundle, що вже перевищували L.
    over_l_seen: BTreeSet<[u8; 32]>,
    /// Граф контактів: хто чию картку має.
    edges: BTreeSet<Pair>,
    /// Усі bundle спаму (S5).
    spam_ids: BTreeSet<[u8; 32]>,
    /// Падіння (S9): окремий потік, тож без падінь решта прогону не змінюється.
    crash_rng: TestRng,
    snapshots: Vec<Snapshot>,
    meetings: Vec<MeetingRecord>,
    timings: Vec<Timing>,
    counters: Counters,
    provision_us: u64,
    check_invariants: bool,
}

fn unix(scenario: &Scenario, t: u64) -> u64 {
    scenario.run.start_unix + t
}

impl<'a> Sim<'a> {
    /// Створює профілі, обмінює картки й розкладає трафік.
    ///
    /// # Помилки
    ///
    /// [`SimError`] за збою файлової системи чи вузла.
    pub fn new(scenario: &'a Scenario, trace: &'a Trace, seed: u64) -> Result<Self, SimError> {
        let dir = scenario
            .run
            .profiles_dir
            .join(&scenario.run.name)
            .join(format!("seed-{seed}"));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        let start = unix(scenario, 0);
        let clock = Instant::now();
        let mut peers = Vec::with_capacity(scenario.all_nodes());
        for i in 0..scenario.all_nodes() {
            let mut rng = draw::stream(seed, "node", i as u64);
            let mut key = [0u8; 32];
            for chunk in key.chunks_mut(8) {
                chunk.copy_from_slice(&draw::next_u64(&mut rng).to_le_bytes());
            }
            // Файл профілю — з окремого потоку: випадковий хвіст має довжину `S − довжина бази`, і зі
            // спільним потоком кожна зміна схеми зсувала б ключі вузлів, а з ними й увесь S1 (рішення
            // власника 2026-11-10, `docs/pr-core.md`, «S1 після схеми v3»).
            let mut profile_rng = draw::stream(seed, "profile", i as u64);
            let profile = ProfileDir::create_raw(
                &dir.join(format!("node-{i}")),
                &key,
                scenario.run.profile_file_bytes,
                &mut profile_rng,
            )
            .map_err(NodeError::Store)?;
            let mut store = profile
                .open_store_raw(&key, scenario.limits, start)
                .map_err(NodeError::Store)?;
            let first_contact = provision(&mut store, &mut rng)?;
            let fc_bytes = *first_contact.as_bytes();
            let role = if i < scenario.nodes {
                Behaviour::Honest
            } else {
                Behaviour::Spammer
            };
            // Спамер віддає кожному все, що має, і лишає собі (S5).
            let mut params = scenario.node;
            if role == Behaviour::Spammer {
                params.strategy = Strategy::Epidemic;
            }
            let node = Node::new(store, first_contact, params, start, &mut rng)?;
            peers.push(Peer {
                node,
                rng,
                busy_until: 0,
                role,
                profile,
                key,
                first_contact: fc_bytes,
                down_until: 0,
                spam_clock: start,
            });
        }
        let provision_us = micros(clock);
        if let Some(graveyards) = scenario.variants.graveyards {
            // Окремий потік: без могильників решта прогону не змінюється.
            let mut pick: Vec<usize> = (0..scenario.nodes).collect();
            draw::shuffle(&mut draw::stream(seed, "graveyards", 0), &mut pick);
            // Частка від 0 до 1 вузлів: добуток у межах usize.
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss
            )]
            let count = (graveyards.share * scenario.nodes as f64).round() as usize;
            for &node in &pick[..count.min(pick.len())] {
                peers[node].role = Behaviour::Graveyard;
            }
        }

        let mut graph_rng = draw::stream(seed, "graph", 0);
        let (edges, pairs) = contact_graph(scenario, trace, &mut graph_rng);
        let expires = start + scenario.run.card_valid_s;
        // Картки одноразові (ADR-0102): на кожне ребро кожна сторона видає свою.
        let mut neighbours = vec![Vec::new(); scenario.nodes];
        for &(a, b) in &edges {
            let card_b = {
                let peer = &mut peers[b as usize];
                peer.node.card(start, expires, &mut peer.rng)?
            };
            let card_a = {
                let peer = &mut peers[a as usize];
                peer.node.card(start, expires, &mut peer.rng)?
            };
            peers[a as usize].node.add_contact(&card_b, start)?;
            peers[b as usize].node.add_contact(&card_a, start)?;
            neighbours[a as usize].push(b);
            neighbours[b as usize].push(a);
        }
        let max_degree = neighbours.iter().map(Vec::len).max().unwrap_or(0);
        if max_degree > qrier_core::MAX_OPEN_CARDS {
            eprintln!(
                "УВАГА: найбільший ступінь вузла {max_degree} > MAX_OPEN_CARDS {}: найдавніші картки витіснено",
                qrier_core::MAX_OPEN_CARDS
            );
        }

        let mut traffic_rng = draw::stream(seed, "traffic", 0);
        let traffic = &scenario.traffic;
        let mut messages = Vec::new();
        let mut calendar = Calendar {
            queue: BinaryHeap::new(),
            seq: 0,
        };
        let add = |messages: &mut Vec<Message>,
                   calendar: &mut Calendar,
                   rng: &mut TestRng,
                   kind,
                   src: u32,
                   dst: u32,
                   created: u64| {
            let id = u32::try_from(messages.len()).unwrap_or(u32::MAX);
            messages.push(Message {
                id,
                kind,
                src,
                dst,
                created,
                body_len: 0,
                full_identity: draw::chance(rng, traffic.full_identity_share),
                bundle_id: None,
                delivered: None,
                couriers: None,
                direct_contact: false,
                pair_met_ever: false,
                holders: None,
            });
            calendar.push(created, Event::Send { message: id });
        };
        if traffic.criterion_messages > 0 && pairs.is_empty() {
            return Err(SimError::Invariant(
                "немає пар з різними кластерами дому й роботи для повідомлень критерію".to_owned(),
            ));
        }
        for _ in 0..traffic.criterion_messages {
            let (src, dst) = pairs[draw::index(&mut traffic_rng, pairs.len())];
            let created = draw::below(&mut traffic_rng, traffic.criterion_window_s.max(1));
            add(
                &mut messages,
                &mut calendar,
                &mut traffic_rng,
                MessageKind::Criterion,
                src,
                dst,
                created,
            );
        }
        // Секунди доби точно подаються в f64.
        #[allow(clippy::cast_precision_loss)]
        let mean_gap = DAY as f64 / traffic.messages_per_node_per_day.max(f64::MIN_POSITIVE);
        for src in 0..scenario.nodes {
            if neighbours[src].is_empty() || traffic.messages_per_node_per_day <= 0.0 {
                continue;
            }
            let mut t = draw::exponential(&mut traffic_rng, mean_gap);
            #[allow(clippy::cast_precision_loss)]
            let duration = scenario.run.duration_s as f64;
            while t < duration {
                let dst = neighbours[src][draw::index(&mut traffic_rng, neighbours[src].len())];
                // t невід'ємний і менший за тривалість.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let created = t as u64;
                add(
                    &mut messages,
                    &mut calendar,
                    &mut traffic_rng,
                    MessageKind::Background,
                    u32::try_from(src).unwrap_or(u32::MAX),
                    dst,
                    created,
                );
                t += draw::exponential(&mut traffic_rng, mean_gap);
            }
        }
        for (index, contact) in (0u32..).zip(&trace.contacts) {
            calendar.push(contact.start, Event::Meet { contact: index });
        }
        if scenario.variants.graveyards.is_some() || scenario.variants.spammers.is_some() {
            let mut t = DAY;
            while t < scenario.run.duration_s {
                calendar.push(t, Event::Snapshot);
                t += DAY;
            }
        }
        let every = scenario.run.maintain_every_s;
        let mut t = every;
        while t < scenario.run.duration_s {
            // Спамери не чистять: свій запас вони видаляють самі після кожної зустрічі.
            for node in 0..scenario.nodes {
                calendar.push(
                    t,
                    Event::Maintain {
                        node: u32::try_from(node).unwrap_or(u32::MAX),
                    },
                );
            }
            t += every;
        }

        Ok(Self {
            scenario,
            trace,
            dir,
            held: vec![BTreeMap::new(); peers.len()],
            peers,
            copies_total: BTreeMap::new(),
            over_l_seen: BTreeSet::new(),
            edges,
            spam_ids: BTreeSet::new(),
            crash_rng: draw::stream(seed, "crashes", 0),
            snapshots: Vec::new(),
            messages,
            by_bundle: BTreeMap::new(),
            traffic_rng,
            calendar,
            parent: BTreeMap::new(),
            ever: BTreeMap::new(),
            sent_bundles: Vec::new(),
            addressees: BTreeMap::new(),
            meetings: Vec::new(),
            timings: Vec::new(),
            counters: Counters::default(),
            provision_us,
            check_invariants: scenario.run.check_invariants,
        })
    }

    /// Виконує календар до кінця прогону й прибирає профілі.
    ///
    /// # Помилки
    ///
    /// [`SimError`].
    pub fn run(mut self) -> Result<Outcomes, SimError> {
        while let Some((t, event)) = self.calendar.pop() {
            if t >= self.scenario.run.duration_s {
                break;
            }
            match event {
                Event::Maintain { node } => {
                    if self.peers[node as usize].down_until <= t {
                        let now = unix(self.scenario, t);
                        self.peers[node as usize].node.maintain(now)?;
                    }
                }
                Event::Send { message } => {
                    // Застосунок лежить після падіння: людина надішле, коли він знову працює.
                    let down = self.peers[self.messages[message as usize].src as usize].down_until;
                    if down > t {
                        self.calendar.push(down, Event::Send { message });
                    } else {
                        self.send(message, t)?;
                    }
                }
                Event::Meet { contact } => self.meet(contact, t)?,
                Event::Snapshot => self.snapshot(t)?,
            }
        }
        self.snapshot(self.scenario.run.duration_s)?;
        let end = self.scenario.run.duration_s;
        for message in &mut self.messages {
            message.direct_contact = met_between(
                &self.trace.contacts,
                message.src,
                message.dst,
                message.created,
                message.delivered.unwrap_or(end),
            );
            message.pair_met_ever =
                met_between(&self.trace.contacts, message.src, message.dst, 0, end);
            message.holders = message
                .bundle_id
                .and_then(|id| self.ever.get(&id))
                .and_then(|nodes| u32::try_from(nodes.len()).ok());
        }
        let Self {
            peers,
            dir,
            messages,
            meetings,
            timings,
            counters,
            provision_us,
            snapshots,
            ..
        } = self;
        drop(peers);
        fs::remove_dir_all(&dir)?;
        Ok(Outcomes {
            messages,
            meetings,
            timings,
            counters,
            provision_us,
            snapshots,
        })
    }

    /// Знімок S5 і S8: виявлення могильників ACK-статистикою і спам у сховищах чесних вузлів.
    fn snapshot(&mut self, t: u64) -> Result<(), SimError> {
        let scenario = self.scenario;
        if scenario.variants.graveyards.is_none() && scenario.variants.spammers.is_none() {
            return Ok(());
        }
        let mut snap = Snapshot {
            at: t,
            ..Snapshot::default()
        };
        let rule = scenario.suspicion_rule;
        for &(a, b) in &self.edges {
            for (from, to) in [(a, b), (b, a)] {
                if self.peers[from as usize].role != Behaviour::Honest {
                    continue;
                }
                let id = self.peers[to as usize].node.node_id();
                let stats = self.peers[from as usize]
                    .node
                    .store()
                    .contact_stats(&id)
                    .map_err(NodeError::Store)?;
                let suspect = u64::from(qrier_router::is_suspect(&stats, &rule));
                let (slot, acks) = if self.peers[to as usize].role == Behaviour::Graveyard {
                    (&mut snap.graveyard_edges, &mut snap.graveyard_acks)
                } else {
                    (&mut snap.honest_edges, &mut snap.honest_acks)
                };
                slot.0 += 1;
                slot.1 += suspect;
                acks[0] += stats.handed;
                acks[1] += stats.confirmed;
                acks[2] += stats.expired;
                acks[3] +=
                    u64::from(stats.confirmed.saturating_add(stats.expired) >= rule.min_settled);
            }
        }
        if scenario.variants.spammers.is_some() {
            for peer in &self.peers[..scenario.nodes] {
                let store = peer.node.store();
                let mut ids = Vec::new();
                store
                    .for_each_relay(|entry| {
                        ids.push(entry.id);
                        ControlFlow::Continue(())
                    })
                    .map_err(NodeError::Store)?;
                for id in ids {
                    let Some(meta) = store.relay_meta(&id).map_err(NodeError::Store)? else {
                        continue;
                    };
                    if meta.own {
                        continue;
                    }
                    snap.foreign_bytes += u64::from(meta.size);
                    if self.spam_ids.contains(&id) {
                        snap.spam.0 += 1;
                        snap.spam.1 += u64::from(meta.size);
                    }
                }
            }
        }
        self.snapshots.push(snap);
        Ok(())
    }

    fn send(&mut self, message: u32, t: u64) -> Result<(), SimError> {
        let traffic = &self.scenario.traffic;
        let text = body(
            &mut self.traffic_rng,
            traffic.body_min_bytes,
            traffic.body_max_bytes,
        );
        let record = &mut self.messages[message as usize];
        record.body_len = text.len();
        let to = self.peers[record.dst as usize].node.node_id();
        let form = if record.full_identity {
            SenderForm::FullIdentity
        } else {
            SenderForm::NodeIdOnly
        };
        let peer = &mut self.peers[record.src as usize];
        match peer
            .node
            .send(&to, &text, form, unix(self.scenario, t), &mut peer.rng)
        {
            Ok(sent) => {
                record.bundle_id = Some(sent.bundle_id);
                self.by_bundle.insert(sent.bundle_id, message);
                let src = record.src;
                if let Some(bundle) = self.peers[src as usize]
                    .node
                    .store()
                    .bundle(&sent.bundle_id)
                    .map_err(NodeError::Store)?
                {
                    self.sent_bundles.push((message, bundle));
                }
                self.refresh_held(src)?;
            }
            Err(_) => self.counters.send_failures += 1,
        }
        Ok(())
    }

    fn meet(&mut self, index: u32, t: u64) -> Result<(), SimError> {
        let contact: Contact = self.trace.contacts[index as usize];
        let next = t + self.scenario.radio.remeet_every_s;
        if next < contact.end {
            self.calendar.push(next, Event::Meet { contact: index });
        }
        self.counters.attempts += 1;
        let (a, b) = (contact.a as usize, contact.b as usize);
        let (role_a, role_b) = (self.peers[a].role, self.peers[b].role);
        if role_a == Behaviour::Spammer && role_b == Behaviour::Spammer {
            // Спамерам нема чого казати один одному.
            return Ok(());
        }
        if self.peers[a].down_until > t || self.peers[b].down_until > t {
            self.counters.skipped_down += 1;
            return Ok(());
        }
        if self.peers[a].busy_until > t || self.peers[b].busy_until > t {
            self.counters.skipped_busy += 1;
            return Ok(());
        }
        let budget = self.scenario.radio.low_bytes_per_s * (contact.end - t);
        for node in [a, b] {
            self.before_meeting(node, t, budget)?;
        }
        let crash = self.scenario.variants.crashes.and_then(|crashes| {
            draw::chance(&mut self.crash_rng, crashes.meeting_share).then(|| Crash {
                victim: draw::index(&mut self.crash_rng, 2),
                after_write: draw::chance(&mut self.crash_rng, crashes.after_write_share),
                // Випадковий прохід серед перших: більшість зустрічей закінчується за кілька десятків.
                step: 1 + u32::try_from(draw::below(&mut self.crash_rng, 40)).unwrap_or(0),
            })
        });
        let mut bundles = [0; 2];
        let mut acked = [0; 2];
        for ((slot, rows), node) in bundles.iter_mut().zip(acked.iter_mut()).zip([a, b]) {
            let store = self.peers[node].node.store();
            *slot = store.summary().map_err(NodeError::Store)?.count;
            // Рядки `acked`: стільки доказів вузол може надіслати, до межі класу лінка (вимір С-Б).
            *rows = store
                .acked_proofs(u32::MAX)
                .map_err(NodeError::Store)?
                .len() as u64;
        }
        let clock = Instant::now();
        let Some((record, reports, crashed)) = self.run_meeting(contact, t, budget, crash)? else {
            self.counters.banned += 1;
            for node in [a, b] {
                self.after_meeting(node)?;
            }
            return Ok(());
        };
        let meeting_us = micros(clock);
        if let Some((victim, after_write)) = crashed {
            self.counters.crashes += 1;
            self.counters.crashes_after_write += u64::from(after_write);
            self.restart(victim, t)?;
        }
        let bytes = record.bytes_ab + record.bytes_ba;
        if bytes > budget {
            self.counters.budget_violations += 1;
        }
        let busy = t + record.link_ms.div_ceil(1_000).max(1);
        self.peers[a].busy_until = busy;
        self.peers[b].busy_until = busy;

        let clock = Instant::now();
        self.journal(
            contact.a,
            contact.b,
            t,
            &reports,
            record.cut,
            crashed.is_some(),
        )?;
        let journal_us = micros(clock);
        // Після журналу: він бачить, що могильник отримав копію, а поховання лічиться окремо.
        for node in [a, b] {
            self.after_meeting(node)?;
        }
        self.timings.push(Timing {
            start: t,
            a: contact.a,
            b: contact.b,
            meeting_us,
            transfers: record.transfer_bytes > 0,
            journal_us,
            bundles,
            acked,
        });
        self.meetings.push(record);
        Ok(())
    }

    /// Одна зустріч. `None`, якщо один із вузлів відмовив за баном. Третій елемент — хто впав (S9):
    /// індекс вузла і чи це падіння після запису отримувача до квитанції.
    fn run_meeting(
        &mut self,
        contact: Contact,
        t: u64,
        budget: u64,
        crash: Option<Crash>,
    ) -> Result<Option<MeetingResult>, SimError> {
        let now = unix(self.scenario, t);
        let radio = self.scenario.radio;
        // S7: сесія знає справжній залишок контакту (слід відомий наперед) замість сталої підказки.
        let contact_bytes = if self.scenario.variants.exact_contact_bytes {
            u32::try_from(budget).unwrap_or(u32::MAX)
        } else {
            radio.contact_bytes_hint
        };
        let caps = LinkCaps {
            framing: Framing::Frames { mtu: radio.mtu },
            class: LinkClass::Low { contact_bytes },
            transport_id: 0,
        };
        let (a, b) = (contact.a as usize, contact.b as usize);
        let (left, right) = self.peers.split_at_mut(b);
        let (pa, pb) = (&mut left[a], &mut right[0]);
        let label_a = label(pa, now);
        let label_b = label(pb, now);
        // Для падіння після запису: скільки bundle мала жертва на початку.
        let victim_count = match crash {
            Some(plan) if plan.after_write => {
                let victim = if plan.victim == 0 { &*pa } else { &*pb };
                Some(
                    victim
                        .node
                        .store()
                        .summary()
                        .map_err(NodeError::Store)?
                        .count,
                )
            }
            _ => None,
        };
        let mut crashed = None;
        let start_ms = t * 1_000;
        let config = |role, peer| MeetingConfig {
            role,
            caps,
            peer,
            now,
            now_ms: start_ms,
        };
        let mut meeting_a = match pa.node.begin_meeting(config(Role::Initiator, label_b)) {
            Ok(meeting) => meeting,
            Err(NodeError::Banned) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut meeting_b = match pb.node.begin_meeting(config(Role::Responder, label_a)) {
            Ok(meeting) => meeting,
            Err(NodeError::Banned) => {
                meeting_a.on_link_lost(&mut pa.rng)?;
                pa.node.pump(&mut meeting_a, &mut pa.rng)?;
                pa.node.finish_meeting(meeting_a, now)?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };

        let mut record = MeetingRecord {
            start: t,
            a: contact.a,
            b: contact.b,
            budget,
            bytes_ab: 0,
            bytes_ba: 0,
            cut: false,
            outcome_a: None,
            outcome_b: None,
            delivered: 0,
            transfer_bytes: 0,
            steps: 0,
            link_ms: 0,
            k16: [0; 3],
        };
        let contact_ms = (contact.end - t) * 1_000;
        let speed = radio.low_bytes_per_s;
        let limit = self.scenario.run.max_meeting_steps;
        let mut quiet = 0;
        let mut ticks = 0u64;
        loop {
            record.steps += 1;
            if record.steps > limit {
                return Err(SimError::Invariant(format!(
                    "зустріч {}–{} о {t} с не зупинилася за {limit} проходів: фази {:?} і {:?}, закрито {} і {}, байти {} і {}, бюджет {budget}, тиків {ticks}",
                    contact.a,
                    contact.b,
                    meeting_a.stage(),
                    meeting_b.stage(),
                    meeting_a.is_closed(),
                    meeting_b.is_closed(),
                    record.bytes_ab,
                    record.bytes_ba
                )));
            }
            let mut moved = pa.node.pump(&mut meeting_a, &mut pa.rng)?;
            moved |= pb.node.pump(&mut meeting_b, &mut pb.rng)?;
            if let Some(plan) = crash {
                // Падіння до наступної передачі: квитанція на щойно записане не піде.
                let fall = match victim_count {
                    Some(count) => {
                        let victim = if plan.victim == 0 { &*pa } else { &*pb };
                        victim
                            .node
                            .store()
                            .summary()
                            .map_err(NodeError::Store)?
                            .count
                            > count
                    }
                    None => record.steps >= plan.step,
                };
                let closing = meeting_a.is_closed() && meeting_b.is_closed() && !moved;
                if fall || (closing && victim_count.is_none()) {
                    crashed = Some((
                        if plan.victim == 0 {
                            contact.a
                        } else {
                            contact.b
                        },
                        victim_count.is_some(),
                    ));
                    record.cut = true;
                    // Жертва нічого більше не надсилає й не отримує; живий бік бачить зникнення лінка.
                    if plan.victim == 0 {
                        meeting_b.on_link_lost(&mut pb.rng)?;
                        pb.node.pump(&mut meeting_b, &mut pb.rng)?;
                    } else {
                        meeting_a.on_link_lost(&mut pa.rng)?;
                        pa.node.pump(&mut meeting_a, &mut pa.rng)?;
                    }
                    break;
                }
            }
            let used = record.bytes_ab + record.bytes_ba;
            moved |= carry(
                &mut meeting_a,
                &mut meeting_b,
                &mut pb.rng,
                budget - used,
                &mut record.bytes_ab,
            )?;
            let used = record.bytes_ab + record.bytes_ba;
            moved |= carry(
                &mut meeting_b,
                &mut meeting_a,
                &mut pa.rng,
                budget - used,
                &mut record.bytes_ba,
            )?;
            // Закрита сесія ще може мати події й команди: квитанція, за якою видаляється віддана
            // остання копія (ADR-0049), і сама подія закриття. Вихід лише тоді, коли прохід нічого не
            // зрушив.
            if meeting_a.is_closed() && meeting_b.is_closed() && !moved {
                break;
            }
            let used = record.bytes_ab + record.bytes_ba;
            // Час лінка: передані байти за швидкістю плюс очікування. Кадр, що не вміщається в залишок
            // бюджету, не передається, тому кінець контакту визначає й час, а не лише байти.
            record.link_ms = used * 1_000 / speed + ticks * 1_000;
            if used >= budget || record.link_ms >= contact_ms {
                // Контакт скінчився: обидва боки втрачають лінк.
                record.cut = true;
                meeting_a.on_link_lost(&mut pa.rng)?;
                meeting_b.on_link_lost(&mut pb.rng)?;
                pa.node.pump(&mut meeting_a, &mut pa.rng)?;
                pb.node.pump(&mut meeting_b, &mut pb.rng)?;
                break;
            }
            quiet = if moved { 0 } else { quiet + 1 };
            if quiet >= 2 {
                // Обидва чекають часу: розклад записів і межі простою живуть у мілісекундах лінка.
                // Час лінка йде з байтами: скільки передано за швидкістю, плюс по секунді на очікування.
                ticks += 1;
                let now_ms = start_ms + used * 1_000 / speed + ticks * 1_000;
                record.link_ms = now_ms - start_ms;
                meeting_a.on_tick(now_ms, &mut pa.rng)?;
                meeting_b.on_tick(now_ms, &mut pb.rng)?;
                quiet = 0;
            }
        }
        // Звіт жертви падіння теж знімається: доставки вже записано в її сховище, і людина побачить їх
        // після перезапуску. `finish_meeting` лише забирає лічильники й запускає очищення за планом;
        // очищення — єдине, чого справжнє падіння не зробило б, і воно не зачіпає чинних bundle.
        let report_a = pa.node.finish_meeting(meeting_a, now)?;
        let report_b = pb.node.finish_meeting(meeting_b, now)?;
        record.outcome_a = report_a.outcome;
        record.outcome_b = report_b.outcome;
        record.delivered =
            u32::try_from(report_a.received.len() + report_b.received.len()).unwrap_or(u32::MAX);
        record.transfer_bytes = report_a.stats.transfer + report_b.stats.transfer;
        let (sa, sb) = (&report_a.stats, &report_b.stats);
        record.k16 = [
            sa.k16_started + sb.k16_started,
            sa.k16_received + sb.k16_received,
            sa.k16_declined + sb.k16_declined,
        ];
        Ok(Some((record, [report_a, report_b], crashed)))
    }

    /// Підготовка вузла до зустрічі: спамер поповнює запас, активний могильник завищує оцінки.
    fn before_meeting(&mut self, node: usize, t: u64, budget: u64) -> Result<(), SimError> {
        let now = unix(self.scenario, t);
        match self.peers[node].role {
            Behaviour::Spammer => {
                let Some(spammers) = self.scenario.variants.spammers else {
                    return Ok(());
                };
                self.counters.spam_meetings += 1;
                // Не більше, ніж уміщує бюджет контакту: решта однаково не пішла б.
                let fits = usize::try_from(budget / 1_024 + 1).unwrap_or(usize::MAX);
                let peer = &mut self.peers[node];
                let mut bundles = Vec::new();
                for _ in 0..spammers.batch.min(fits) {
                    bundles.push(spam(&mut peer.rng, now, spammers.ttl_s)?);
                }
                let items: Vec<Incoming<'_>> = bundles
                    .iter()
                    .map(|bundle| {
                        let mut source = [0u8; 16];
                        for chunk in source.chunks_mut(8) {
                            chunk.copy_from_slice(&draw::next_u64(&mut peer.rng).to_le_bytes());
                        }
                        Incoming {
                            bundle,
                            priority: MAX_PRIORITY,
                            copies: 1,
                            source: PeerLabel(source),
                        }
                    })
                    .collect();
                peer.node
                    .store_mut()
                    .accept_batch(&items, now)
                    .map_err(NodeError::Store)?;
                for bundle in &bundles {
                    self.spam_ids.insert(*bundle.id());
                }
                self.counters.spam_created += bundles.len() as u64;
            }
            Behaviour::Graveyard
                if self
                    .scenario
                    .variants
                    .graveyards
                    .is_some_and(|graveyards| graveyards.inflate_prophet) =>
            {
                let store = self.peers[node].node.store_mut();
                for card in store.contacts().map_err(NodeError::Store)? {
                    store
                        .set_prophet(&card.node_id(), 1.0, now)
                        .map_err(NodeError::Store)?;
                }
            }
            Behaviour::Honest | Behaviour::Graveyard => {}
        }
        Ok(())
    }

    /// Після зустрічі: могильник ховає чужі direct (тіло видаляється, `seen` лишається, тож їх не
    /// запропонують знову), спамер видаляє свій запас, щоб сховище не переповнилось.
    fn after_meeting(&mut self, node: usize) -> Result<(), SimError> {
        let role = self.peers[node].role;
        if role == Behaviour::Honest {
            return Ok(());
        }
        let store = self.peers[node].node.store();
        let mut ids = Vec::new();
        store
            .for_each_relay(|entry| {
                ids.push(entry.id);
                ControlFlow::Continue(())
            })
            .map_err(NodeError::Store)?;
        let mut drop = Vec::new();
        for id in ids {
            let Some(meta) = store.relay_meta(&id).map_err(NodeError::Store)? else {
                continue;
            };
            if meta.own {
                continue;
            }
            // Докази доставки могильник пересилає: ACK-bundle лишаються.
            let direct = store
                .bundle(&id)
                .map_err(NodeError::Store)?
                .is_some_and(|bundle| bundle.kind() == Kind::Direct);
            if direct {
                drop.push((id, 0));
            }
        }
        if drop.is_empty() {
            return Ok(());
        }
        for (id, _) in &drop {
            let tracked = u64::from(self.tracked(id));
            if role == Behaviour::Graveyard {
                self.counters.buried.0 += 1;
                self.counters.buried.1 += tracked;
            } else if !self.spam_ids.contains(id) {
                // Спамер нікому нічого не ретранслює: копії spray, які дали йому чесні, зникають.
                self.counters.swallowed.0 += 1;
                self.counters.swallowed.1 += tracked;
            }
        }
        self.peers[node]
            .node
            .store_mut()
            .set_copies_batch(&drop)
            .map_err(NodeError::Store)?;
        self.refresh_held(u32::try_from(node).unwrap_or(u32::MAX))
    }

    /// Перезапуск після падіння (S9): сховище відкривається наново з того самого профілю, пам'ять
    /// вузла (кеш контактів, зустрічі PRoPHET, бани) втрачено. Вузол лежить `restart_s`, після чого
    /// одразу перевіряються інваріанти сховища (V6).
    fn restart(&mut self, victim: u32, t: u64) -> Result<(), SimError> {
        let Some(crashes) = self.scenario.variants.crashes else {
            return Ok(());
        };
        let up = t + crashes.restart_s;
        let at = unix(self.scenario, up);
        // Вузол виймається з вектора, щоб закрити сховище до повторного відкриття: двох з'єднань
        // сховище не допускає.
        let index = victim as usize;
        let Peer {
            node,
            mut rng,
            busy_until,
            role,
            profile,
            key,
            first_contact,
            spam_clock,
            ..
        } = self.peers.remove(index);
        drop(node.into_store());
        let store = profile
            .open_store_raw(&key, self.scenario.limits, at)
            .map_err(NodeError::Store)?;
        let mut params = self.scenario.node;
        if role == Behaviour::Spammer {
            params.strategy = Strategy::Epidemic;
        }
        let node = Node::new(
            store,
            TagKey::from_bytes(&first_contact),
            params,
            at,
            &mut rng,
        )?;
        self.peers.insert(
            index,
            Peer {
                node,
                rng,
                busy_until,
                role,
                profile,
                key,
                first_contact,
                down_until: up,
                spam_clock,
            },
        );
        if self.peers[index]
            .node
            .store()
            .check_invariants()
            .map_err(NodeError::Store)?
            .is_some()
        {
            self.counters.crash_invariant_failures += 1;
        }
        Ok(())
    }

    /// Хто що тримає після зустрічі, ланцюги копій, доставки й перевірки V2 і V6.
    fn journal(
        &mut self,
        a: u32,
        b: u32,
        t: u64,
        reports: &[MeetingReport; 2],
        cut: bool,
        crashed: bool,
    ) -> Result<(), SimError> {
        let before = [self.held[a as usize].clone(), self.held[b as usize].clone()];
        self.refresh_held(a)?;
        self.refresh_held(b)?;
        for (node, other, old) in [(a, b, &before[0]), (b, a, &before[1])] {
            for id in self.held[node as usize].keys() {
                // Нова копія за зустріч могла прийти лише від співрозмовника.
                if !old.contains_key(id) {
                    self.parent.insert((*id, node), other);
                }
            }
        }
        for (node, other, report) in [(a, b, &reports[0]), (b, a, &reports[1])] {
            for received in &report.received {
                let Some(&message) = self.by_bundle.get(&received.bundle_id) else {
                    continue;
                };
                let tracked = self.tracked(&received.bundle_id);
                let record = &mut self.messages[message as usize];
                if record.dst != node || record.delivered.is_some() {
                    continue;
                }
                record.delivered = Some(t);
                // Ланцюг відомий лише для bundle, які веде журнал.
                if tracked {
                    record.couriers =
                        Some(chain(&self.parent, received.bundle_id, other, record.src));
                }
                let (kind, src, dst) = (record.kind, record.dst, record.src);
                if kind == MessageKind::Background
                    && draw::chance(
                        &mut self.traffic_rng,
                        self.scenario.traffic.reply_probability,
                    )
                {
                    let id = u32::try_from(self.messages.len()).unwrap_or(u32::MAX);
                    let full_identity = draw::chance(
                        &mut self.traffic_rng,
                        self.scenario.traffic.full_identity_share,
                    );
                    self.messages.push(Message {
                        id,
                        kind: MessageKind::Reply,
                        src,
                        dst,
                        created: t,
                        body_len: 0,
                        full_identity,
                        bundle_id: None,
                        delivered: None,
                        couriers: None,
                        direct_contact: false,
                        pair_met_ever: false,
                        holders: None,
                    });
                    self.calendar.push(t, Event::Send { message: id });
                }
            }
        }
        // V2: зустріч не створює копій. Spray і передача останньої копії лише переносять їх від одного
        // вузла до іншого. Збіг фільтра адресата копій не витрачає (ADR-0034): тоді копію дістає
        // адресат або, за хибного збігу, вузол, що не може bundle розшифрувати, і ці передачі
        // лічаться окремо.
        let touched: BTreeSet<[u8; 32]> = [&before[0], &before[1]]
            .into_iter()
            .chain([&self.held[a as usize], &self.held[b as usize]])
            .flat_map(BTreeMap::keys)
            .copied()
            .collect();
        self.check_over_l(&touched);
        for id in touched {
            let old =
                [before[0].get(&id), before[1].get(&id)].map(|c| c.map_or(0, |&c| u32::from(c)));
            let new = [a, b].map(|node| {
                self.held[node as usize]
                    .get(&id)
                    .map_or(0, |&c| u32::from(c))
            });
            if new[0] + new[1] < old[0] + old[1] {
                // Копій поменшало, а bundle ще не доставлено: передачі не було, отже витіснення
                // (квоти сховища, S5). Доставка й ACK прибирають копії законно.
                let undelivered = self
                    .by_bundle
                    .get(&id)
                    .is_some_and(|&message| self.messages[message as usize].delivered.is_none());
                if undelivered && new[0] <= old[0] && new[1] <= old[1] {
                    self.counters.criterion_copies_dropped += 1;
                }
                continue;
            }
            if new[0] + new[1] == old[0] + old[1] {
                continue;
            }
            if old == [0, 0] {
                // Bundle, якого до зустрічі не мав жоден, зустріч створила: ACK доставки.
                self.counters.acks_created += 1;
                continue;
            }
            // Копій побільшало. Дозволено лише одне: дарувальник не змінився, отримувач дістав одну
            // копію за збігом тега.
            let received = (0..2).find(|&i| old[i] == 0 && new[i] > 0);
            let tag_match = received.is_some_and(|i| new[i] == 1 && new[1 - i] == old[1 - i]);
            if !tag_match {
                // Обрив між записом отримувача і квитанцією лишає копії в обох (ADR-0049): це відоме
                // й прийняте, вимірюється окремо, а не як порушення. Падіння S9 — окремий вимір.
                if crashed {
                    self.counters.copies_after_crash += 1;
                    continue;
                }
                if cut {
                    self.counters.copies_after_cut += 1;
                    continue;
                }
                self.counters.copy_violations += 1;
                continue;
            }
            let receiver = if received == Some(0) { a } else { b };
            let giver = if receiver == a { b } else { a };
            if self.addressee_of(id, giver)? == Some(receiver) {
                self.counters.tag_copies_to_addressee += 1;
            } else if matches!(
                self.scenario.node.strategy,
                Strategy::Epidemic | Strategy::SprayProphetKeep
            ) {
                // Ці стратегії дають копію, лишаючи дарувальнику свої: так виглядає їхнє правило.
                self.counters.strategy_copies += 1;
            } else if crashed {
                self.counters.copies_after_crash += 1;
            } else if cut {
                // Розсів із двох копій або передача останньої, обірвані до квитанції: дарувальник ще не
                // зменшив копій, отримувач уже записав одну (ADR-0049). Від збігу тега не відрізнити
                // за самими числами, тому за обриву це копії після обриву, а не хибний збіг.
                self.counters.copies_after_cut += 1;
            } else {
                self.counters.tag_copies_false_match += 1;
            }
        }
        if self.check_invariants {
            for node in [a, b] {
                let store = self.peers[node as usize].node.store();
                if store
                    .check_invariants()
                    .map_err(NodeError::Store)?
                    .is_some()
                {
                    self.counters.invariant_failures += 1;
                }
            }
        }
        Ok(())
    }

    /// Адресат bundle: для повідомлення його адресат, для ACK-bundle джерело підтвердженого
    /// повідомлення.
    fn addressee_of(&mut self, id: [u8; 32], holder: u32) -> Result<Option<u32>, SimError> {
        if let Some(known) = self.addressees.get(&id) {
            return Ok(*known);
        }
        let found = if let Some(&message) = self.by_bundle.get(&id) {
            Some(self.messages[message as usize].dst)
        } else {
            let bundle = self.peers[holder as usize]
                .node
                .store()
                .bundle(&id)
                .map_err(NodeError::Store)?;
            bundle
                .filter(|bundle| bundle.kind() == Kind::Ack)
                .and_then(|bundle| AckProof::from_bundle(&bundle).ok())
                .and_then(|proof| {
                    self.sent_bundles
                        .iter()
                        .find(|(_, sent)| proof.matches(sent))
                        .map(|(message, _)| self.messages[*message as usize].src)
                })
        };
        self.addressees.insert(id, found);
        Ok(found)
    }

    /// Чи веде журнал цей bundle: за `journal = "criterion"` лише bundle повідомлень критерію.
    fn tracked(&self, id: &[u8; 32]) -> bool {
        match self.scenario.run.journal {
            Journal::All => true,
            Journal::Criterion => self.by_bundle.get(id).is_some_and(|&message| {
                self.messages[message as usize].kind == MessageKind::Criterion
            }),
        }
    }

    fn refresh_held(&mut self, node: u32) -> Result<(), SimError> {
        let store = self.peers[node as usize].node.store();
        let mut ids = Vec::new();
        store
            .for_each_relay(|entry| {
                ids.push(entry.id);
                ControlFlow::Continue(())
            })
            .map_err(NodeError::Store)?;
        let mut held = BTreeMap::new();
        for id in ids {
            if !self.tracked(&id) {
                continue;
            }
            if let Some(meta) = store.relay_meta(&id).map_err(NodeError::Store)? {
                held.insert(id, meta.copies_left);
                self.ever.entry(id).or_default().insert(node);
            }
        }
        // Сума копій у мережі: різниця старого й нового запису вузла. Найбільше перевищення L
        // записується (у S9 це вимір, а не порушення).
        let old = std::mem::replace(&mut self.held[node as usize], held);
        let new = &self.held[node as usize];
        let keys: BTreeSet<[u8; 32]> = old.keys().chain(new.keys()).copied().collect();
        for id in keys {
            let (was, is) = (
                old.get(&id).map_or(0, |&c| u32::from(c)),
                new.get(&id).map_or(0, |&c| u32::from(c)),
            );
            if was == is {
                continue;
            }
            let total = self.copies_total.entry(id).or_insert(0);
            *total = (*total + is).saturating_sub(was);
        }
        Ok(())
    }

    /// Перевищення L після того, як журнал оновив обох учасників зустрічі: між двома оновленнями сума
    /// проміжна (отримувач уже має копії, дарувальник ще ні).
    fn check_over_l(&mut self, ids: &BTreeSet<[u8; 32]>) {
        for id in ids {
            let total = self.copies_total.get(id).copied().unwrap_or(0);
            let limit = u32::from(if self.by_bundle.contains_key(id) {
                self.scenario.node.direct_copies
            } else {
                self.scenario.node.ack_copies
            });
            if total > limit {
                if self.over_l_seen.insert(*id) {
                    self.counters.over_l.0 += 1;
                }
                self.counters.over_l.1 = self.counters.over_l.1.max(u64::from(total - limit));
            }
        }
    }
}

/// Переносить байти від `from` до `to`, не більше за `room`. `true`, якщо щось передано.
fn carry(
    from: &mut Meeting,
    to: &mut Meeting,
    rng: &mut TestRng,
    mut room: u64,
    counted: &mut u64,
) -> Result<bool, SimError> {
    let mut moved = false;
    while room > 0 {
        let chunk = usize::try_from(room).unwrap_or(usize::MAX);
        let Some(bytes) = from.poll_transmit(chunk) else {
            break;
        };
        let len = bytes.len() as u64;
        to.on_link(&bytes, rng)?;
        *counted += len;
        room = room.saturating_sub(len);
        moved = true;
    }
    Ok(moved)
}

/// Кількість вузлів між джерелом і адресатом: від того, хто віддав копію адресату, назад до джерела.
fn chain(parent: &BTreeMap<([u8; 32], u32), u32>, id: [u8; 32], giver: u32, src: u32) -> u32 {
    let mut couriers = 0;
    let mut at = giver;
    let mut seen = BTreeSet::new();
    while at != src {
        if !seen.insert(at) {
            break;
        }
        couriers += 1;
        match parent.get(&(id, at)) {
            Some(&from) => at = from,
            None => break,
        }
    }
    couriers
}

fn micros(clock: Instant) -> u64 {
    u64::try_from(clock.elapsed().as_micros()).unwrap_or(u64::MAX)
}
