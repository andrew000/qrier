//! Бюджет контакту: побайтовий вимір кожної фази і правило великих bundle. Таблицю для
//! `docs/research/sync-budget.md` дає тест `budget_table`, а її збіг із закоміченими даними
//! перевіряє `published_table_is_current`.

mod common;

use common::{
    KEY_A, Meeting, NOW, Node, Prepared, ROOM, Spec, TestRng, assert_consistent, ble, bundle, hold,
    holds, link_nodes, node, node_keys, prepared, proof,
};
use qrier_bundle::{Bundle, Envelope, PADDING_OVERHEAD, SizeClass};
use qrier_store::{Incoming, Limits};
use qrier_sync::{Event, Framing, Input, LinkCaps, LinkClass, Outcome, PhaseStats};

/// Сховища бюджету мають більше за межу фільтра 2 KiB, тому фільтр звіряння займає 4 KiB.
const FULL_STORE: u64 = 1_100;
const PROOFS: u64 = 400;
const CONTACTS: u64 = 40;

const LIMITS: Limits = Limits {
    foreign_percent: 75,
    peer_divisor: 1,
    tombstone_rows: None,
};

fn caps(mtu: u16, contact_bytes: u32) -> LinkCaps {
    LinkCaps {
        framing: Framing::Frames { mtu },
        class: LinkClass::Low { contact_bytes },
        transport_id: 0,
    }
}

fn k(seed: u64, class: SizeClass) -> Bundle {
    let mut spec = Spec::new(seed, seed);
    spec.class = class;
    bundle(spec)
}

/// Швидко наповнює сховище: один `fsync` на пакет.
fn fill(node: &mut Node, seeds: core::ops::Range<u64>) {
    let items: Vec<Bundle> = seeds.map(|seed| k(seed, SizeClass::K1)).collect();
    for part in items.chunks(64) {
        let incoming: Vec<Incoming<'_>> = part
            .iter()
            .map(|bundle| Incoming {
                bundle,
                priority: 3,
                copies: 8,
                source: common::label(77),
            })
            .collect();
        node.store.accept_batch(&incoming, NOW).unwrap();
    }
}

fn add_proofs(node: &mut Node, seeds: core::ops::Range<u64>) {
    let proofs: Vec<_> = seeds.map(proof).collect();
    node.store.apply_acks(&proofs, NOW).unwrap();
}

/// Сценарії контакту.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    /// Кур'єр із повним сховищем зустрічає порожній вузол.
    Courier,
    /// Два незнайомі повні вузли: звіряння, докази й передача в обидва боки.
    Strangers,
    /// Два контакти: те саме й обмін контактами та оцінками.
    Contacts,
}

impl Scenario {
    const ALL: [Self; 3] = [Self::Courier, Self::Strangers, Self::Contacts];

    const fn name(self) -> &'static str {
        match self {
            Self::Courier => "кур'єр",
            Self::Strangers => "чужі",
            Self::Contacts => "контакти",
        }
    }
}

fn prepare(scenario: Scenario) -> (Prepared, Prepared) {
    let setup_a = move |node: &mut Node| {
        fill(node, 1_000..1_000 + FULL_STORE);
        if scenario != Scenario::Courier {
            add_proofs(node, 100_000..100_000 + PROOFS);
        }
    };
    let setup_b = move |node: &mut Node| {
        if scenario != Scenario::Courier {
            fill(node, 10_000..10_000 + FULL_STORE);
            add_proofs(node, 200_000..200_000 + PROOFS);
        }
    };
    // Обидва вузли знають одне одного лише в останньому сценарії: ключі сталі за назвою.
    if scenario == Scenario::Contacts {
        let (mut a, mut b) = (
            common::node_with("budget a", LIMITS),
            common::node_with("budget b", LIMITS),
        );
        link_nodes(&mut a, &mut b);
        setup_a(&mut a);
        setup_b(&mut b);
        for index in 0..CONTACTS {
            let keys = node_keys(&index.to_le_bytes());
            a.store.add_contact(&keys.last_resort_card, NOW).unwrap();
            b.store.add_contact(&keys.last_resort_card, NOW).unwrap();
            let node_id = keys.me.node_id();
            a.store.set_prophet(&node_id, 0.5, NOW).unwrap();
            b.store.set_prophet(&node_id, 0.25, NOW).unwrap();
        }
        return (close_prepared(a, "budget a"), close_prepared(b, "budget b"));
    }
    (
        prepared("budget a", LIMITS, setup_a),
        prepared("budget b", LIMITS, setup_b),
    )
}

fn close_prepared(node: Node, name: &'static str) -> Prepared {
    let Node { _temp, store, .. } = node;
    store.close(NOW).unwrap();
    Prepared {
        temp: _temp,
        name,
        limits: LIMITS,
    }
}

/// Результат одного контакту.
#[derive(Clone, Copy, Debug)]
struct Measured {
    a: PhaseStats,
    b: PhaseStats,
    /// Bundle, записані в кожному напрямку.
    a_to_b: u64,
    b_to_a: u64,
    /// Скільки байтів лінка реально використано.
    used: u64,
}

/// Лінк спільний для обох напрямків: кадри йдуть по черзі, поки вистачає байтів контакту.
fn run_contact(a: &mut Node, b: &mut Node, link: LinkCaps, budget: u64) -> Measured {
    let before_a = a.store.summary().unwrap().count;
    let before_b = b.store.summary().unwrap().count;
    let mut meeting = Meeting::with_labels(a, b, link, 1, 2, b"budget");
    let mut used = 0u64;
    let mut quiet = 0;
    let mut out_of_contact = false;
    while quiet < 2 && !out_of_contact {
        meeting.steps.step();
        let mut moved = meeting.serve(a, b);
        for from_a in [true, false] {
            let (from, to) = if from_a {
                (&mut meeting.a, &mut meeting.b)
            } else {
                (&mut meeting.b, &mut meeting.a)
            };
            if let Some(bytes) = from.poll_transmit(ROOM) {
                if used + bytes.len() as u64 > budget {
                    out_of_contact = true;
                    break;
                }
                used += bytes.len() as u64;
                to.handle(Input::Link(&bytes), &mut meeting.rng).unwrap();
                moved = true;
            }
        }
        quiet = if moved { 0 } else { quiet + 1 };
    }
    meeting.lose_link(a, b);
    assert!(meeting.closed());
    Measured {
        a: *meeting.a.stats(),
        b: *meeting.b.stats(),
        a_to_b: b.store.summary().unwrap().count.saturating_sub(before_b),
        b_to_a: a.store.summary().unwrap().count.saturating_sub(before_a),
        used,
    }
}

/// Швидкість і тривалість контакту. Назву 12,5 КБ/с не можна записати цілим числом кілобайтів.
const SPEEDS: [(&str, u32, u32); 6] = [
    ("12,5", 12_500, 5),
    ("12,5", 12_500, 10),
    ("20", 20_000, 5),
    ("20", 20_000, 10),
    ("50", 50_000, 5),
    ("50", 50_000, 10),
];

fn table() -> Vec<String> {
    let mut rows = vec![
        "сценарій|КБ/с|с|байтів контакту|рукостискання|rekey|hello|reveal|контакти|докази|звіряння|частини|квитанції|використано|A→B|B→A"
            .to_string(),
    ];
    for scenario in Scenario::ALL {
        let sources = prepare(scenario);
        for (name, rate, seconds) in SPEEDS {
            let contact_bytes = rate * seconds;
            let (mut a, mut b) = (sources.0.copy(), sources.1.copy());
            let budget = u64::from(contact_bytes);
            let measured = run_contact(&mut a, &mut b, caps(509, contact_bytes), budget);
            assert!(measured.used <= budget);
            assert_consistent(&a);
            assert_consistent(&b);
            let phase = |select: fn(&PhaseStats) -> u64| select(&measured.a) + select(&measured.b);
            rows.push(format!(
                "{}|{name}|{seconds}|{contact_bytes}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                scenario.name(),
                phase(|s| s.handshake),
                phase(|s| s.rekey),
                phase(|s| s.hello),
                phase(|s| s.reveal),
                phase(|s| s.contacts),
                phase(|s| s.acks),
                phase(|s| s.reconcile),
                phase(|s| s.transfer),
                phase(|s| s.other),
                measured.used,
                measured.a_to_b,
                measured.b_to_a,
            ));
        }
    }
    rows
}

/// Породжує дані: `cargo test --test budget -- --ignored --nocapture budget_table`.
#[test]
#[ignore = "породжувач docs/research/data/sync-budget.txt"]
fn budget_table() {
    for row in table() {
        println!("{row}");
    }
}

/// Таблиця в `research/` є виміром цього коду: будь-яка зміна байтів мусить її оновити.
#[test]
fn published_table_is_current() {
    let published: Vec<&str> = include_str!("../../../docs/research/data/sync-budget.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(table(), published);
}

/// Постійна частина за таблицею плану: обидва напрямки, клас 2 KiB, обидва `mtu`.
#[test]
fn fixed_phases_cost_exactly_the_published_bytes() {
    for (mtu, rekey, hello, reveal) in [(509, 2_412, 4_284, 304), (244, 2_447, 4_340, 304)] {
        let (mut a, mut b) = (node("fixed a"), node("fixed b"));
        let mut meeting = Meeting::new(&a, &b, caps(mtu, u32::MAX));
        meeting.run(&mut a, &mut b);
        let (one, other) = (meeting.a.stats(), meeting.b.stats());
        assert_eq!(one.handshake + other.handshake, 213, "{mtu}");
        assert_eq!(one.rekey + other.rekey, rekey, "{mtu}");
        assert_eq!(one.hello + other.hello, hello, "{mtu}");
        assert_eq!(one.reveal + other.reveal, reveal, "{mtu}");
        assert_eq!(
            one.handshake
                + other.handshake
                + one.rekey
                + other.rekey
                + one.hello
                + other.hello
                + one.reveal
                + other.reveal,
            if mtu == 509 { 7_213 } else { 7_304 }
        );
        assert_eq!(one.reconcile + other.reconcile, 0);
        assert_eq!(one.acks + other.acks, 0);
        assert_eq!(one.transfer + other.transfer, 0);
        // Кожен напрямок надсилає лише `Done`.
        let done = 1 + 16 + 7;
        assert_eq!(one.other, done);
        assert_eq!(other.other, done);
    }
}

/// Звіряння: фільтри 4 KiB обома напрямками на `Low`.
#[test]
fn reconcile_costs_exactly_the_published_bytes() {
    for (mtu, expected) in [(509, 8_418), (244, 8_544)] {
        let (a, b) = {
            let a = prepared("rec a", LIMITS, |node| {
                fill(node, 1_000..1_000 + FULL_STORE)
            });
            let b = prepared("rec b", LIMITS, |node| {
                fill(node, 10_000..10_000 + FULL_STORE);
            });
            (a, b)
        };
        let (mut a, mut b) = (a.copy(), b.copy());
        let measured = run_contact(&mut a, &mut b, caps(mtu, 40_000), 40_000);
        assert_eq!(
            measured.a.reconcile + measured.b.reconcile,
            expected,
            "{mtu}"
        );
        assert_eq!(measured.a.reconcile, expected / 2);
    }
}

/// Докази не перевищують частку контакту, поки є що передавати.
#[test]
fn proofs_do_not_exceed_their_share_of_a_contact() {
    let sources = prepare(Scenario::Strangers);
    for (contact_bytes, _) in [(62_500u32, 0), (100_000, 0), (200_000, 0)] {
        let (mut a, mut b) = (sources.0.copy(), sources.1.copy());
        let measured = run_contact(
            &mut a,
            &mut b,
            caps(509, contact_bytes),
            u64::from(contact_bytes),
        );
        let total = measured.a.acks + measured.b.acks;
        assert!(total > 0, "докази мали йти");
        assert!(
            total * 10 <= u64::from(contact_bytes),
            "{total} із {contact_bytes}"
        );
        assert!(measured.a.acks <= u64::from(contact_bytes) / 20);
        assert!(measured.b.acks <= u64::from(contact_bytes) / 20);
    }
}

/// Коли передавати нічого, докази йдуть цілком: частка обмежує лише витіснення передачі.
#[test]
fn proofs_beyond_the_share_go_when_nothing_else_is_left() {
    let (mut a, mut b) = (node("rest a"), node("rest b"));
    add_proofs(&mut a, 1..31);
    let mut meeting = Meeting::new(&a, &b, ble(10_000));
    meeting.run(&mut a, &mut b);
    assert_eq!(b.store.snapshot().unwrap().acked.len(), 30);
    assert!(meeting.closed());
}

/// Скільки тексту вміщує bundle: без цього таблиця лишається лише в bundle. Вимірюється на справжніх
/// сесіях: `A` ще несе `Initiation`, бо не бачив відповіді, а `B` уже робить звичайні кроки.
#[test]
fn text_room_of_a_bundle_is_measured() {
    let (mut a, mut b) = (node("room a"), node("room b"));
    link_nodes(&mut a, &mut b);
    let of = |node: &Node, peer: &qrier_crypto::NodeId| {
        node.store.sessions_with(peer).unwrap()[0].1.next_overhead()
    };
    let room = |overhead: usize, class: SizeClass| {
        // Конверт із секретом ACK і довжиною, доповнення, 24 байти службових полів тексту.
        class
            .payload_capacity()
            .checked_sub(overhead + Envelope::MAX_OVERHEAD + PADDING_OVERHEAD + 24)
    };
    let initiating = of(&a, &b.keys.me.node_id());
    let ordinary = of(&b, &a.keys.me.node_id());
    assert_eq!(ordinary, 99);
    assert_eq!(room(ordinary, SizeClass::K1), Some(763));
    assert_eq!(room(ordinary, SizeClass::K4), Some(3_835));
    // Перше повідомлення не вміщується у 4 KiB: воно найменше, що займає 16 KiB.
    assert_eq!(initiating, 5_642);
    assert_eq!(room(initiating, SizeClass::K4), None);
    assert_eq!(room(initiating, SizeClass::K16), Some(10_580));
    // Форма `NodeIdOnly` без `IdentityPublic` уміщується у 4 KiB.
    assert_eq!(room(2_442, SizeClass::K1), None);
    assert_eq!(room(2_442, SizeClass::K4), Some(1_492));
    // PQ-крок додає ключ X-Wing (1216), шифротекст (1120) або обидва: такий текст іде у 4 KiB.
    assert_eq!(room(ordinary + 1_216, SizeClass::K1), None);
    assert_eq!(room(ordinary + 1_120, SizeClass::K1), None);
    assert_eq!(room(ordinary + 1_216, SizeClass::K4), Some(2_619));
    assert_eq!(room(ordinary + 1_216 + 1_120, SizeClass::K4), Some(1_499));
}

// Правило великих bundle.

/// 64 KiB пріоритету 0 не блокує дрібних: вони йдуть раніше, а він лише якщо вистачає контакту.
#[test]
fn large_bundle_of_priority_zero_does_not_block_small_ones() {
    let (mut a, mut b) = (node("block a"), node("block b"));
    let large = k(1, SizeClass::K64);
    hold(&mut a, &large, 0, 8);
    let small: Vec<Bundle> = (2..=11).map(|seed| k(seed, SizeClass::K1)).collect();
    for item in &small {
        hold(&mut a, item, 2, 8);
    }
    let measured = run_contact(&mut a, &mut b, caps(509, 40_000), 40_000);
    for item in &small {
        assert!(holds(&b, item));
    }
    assert!(!holds(&b, &large));
    assert_eq!(measured.a_to_b, 10);
    // Великий нікуди не зник.
    assert!(holds(&a, &large));
    assert_eq!(a.store.copies_left(large.id()).unwrap(), Some(8));
}

/// На 5-секундному BLE 64 KiB не починається: за обох швидкостей, менших за поріг.
#[test]
fn largest_bundle_does_not_start_on_a_five_second_ble_contact() {
    for contact_bytes in [62_500u32, 100_000] {
        let (mut a, mut b) = (node("five a"), node("five b"));
        let large = k(1, SizeClass::K64);
        hold(&mut a, &large, 0, 8);
        let mut meeting = Meeting::new(&a, &b, caps(509, contact_bytes));
        meeting.run(&mut a, &mut b);
        // Не почався взагалі: жодного байта частин.
        assert_eq!(meeting.a.stats().transfer, 0, "{contact_bytes}");
        assert!(!holds(&b, &large));
        assert!(
            meeting
                .events_a
                .contains(&Event::LargeDeferred { count: 1 })
        );
        assert!(meeting.closed());
    }
}

/// Той самий bundle починається на контакті від порога й доходить на наступній зустрічі.
#[test]
fn skipped_large_bundle_goes_on_a_better_link() {
    let (mut a, mut b) = (node("later a"), node("later b"));
    let large = k(1, SizeClass::K64);
    hold(&mut a, &large, 0, 8);
    let mut short = Meeting::new(&a, &b, caps(509, 100_000));
    short.run(&mut a, &mut b);
    assert!(!holds(&b, &large));
    let mut wide = Meeting::with_labels(&a, &b, common::STREAM, 3, 4, b"wide");
    wide.run(&mut a, &mut b);
    assert!(holds(&b, &large));
    assert!(wide.closed());
    assert_eq!(a.store.copies_left(large.id()).unwrap(), Some(4));
}

/// Залишок рахується від надісланого й отриманого: той, хто чує співрозмовника, теж це бачить.
#[test]
fn threshold_is_exact_on_the_remaining_contact() {
    // Витрати до першого вибору: 7 213 байтів постійної частини за порожнього сховища.
    let spent = spent_before_choice(SizeClass::K64);
    for (contact, starts) in [(100_439 + spent, true), (100_438 + spent, false)] {
        let (mut a, mut b) = (node("exact a"), node("exact b"));
        let large = k(1, SizeClass::K64);
        hold(&mut a, &large, 0, 8);
        let mut meeting = Meeting::new(&a, &b, caps(509, contact));
        meeting.run(&mut a, &mut b);
        assert_eq!(holds(&b, &large), starts, "{contact}");
    }
}

/// Перше повідомлення `FullIdentity` пріоритету 1 стартує й доходить на найгіршому контакті:
/// 12,5 КБ/с × 5 с, разом із кінцем контакту на лінку.
#[test]
fn sixteen_kib_of_priority_one_starts_on_the_shortest_ble_contact() {
    let (mut a, mut b) = (node("first a"), node("first b"));
    let first = k(1, SizeClass::K16);
    hold(&mut a, &first, 1, 8);
    let measured = run_contact(&mut a, &mut b, caps(509, 62_500), 62_500);
    assert!(holds(&b, &first));
    assert_eq!(measured.a_to_b, 1);
    assert!(measured.a.transfer >= 16_763, "{}", measured.a.transfer);
    assert!(measured.used <= 62_500, "{}", measured.used);
}

/// Попереднє правило вимагало б 25 145 байтів залишку, а цього вистачає й на вартість із запасом.
#[test]
fn sixteen_kib_has_no_threshold_of_remaining_contact() {
    let spent = spent_before_choice(SizeClass::K16);
    let contact = spent + 20_000;
    let (mut a, mut b) = (node("no limit a"), node("no limit b"));
    let first = k(1, SizeClass::K16);
    hold(&mut a, &first, 3, 8);
    let mut meeting = Meeting::new(&a, &b, caps(509, contact));
    meeting.run(&mut a, &mut b);
    assert!(holds(&b, &first));
    assert!(
        !meeting
            .events_a
            .iter()
            .any(|event| matches!(event, Event::LargeDeferred { .. }))
    );
}

/// Скільки байтів лінка бачить A на момент вибору першого bundle.
fn spent_before_choice(class: SizeClass) -> u32 {
    let (mut a, mut b) = (node("spent a"), node("spent b"));
    hold(&mut a, &k(1, class), 0, 8);
    let mut meeting = Meeting::new(&a, &b, caps(509, u32::MAX));
    let mut quiet = 0;
    while quiet < 2 {
        meeting.steps.step();
        let mut moved = meeting.serve(&mut a, &mut b);
        while meeting.a.stats().transfer == 0
            && let Some(bytes) = meeting.a.poll_transmit(ROOM)
        {
            meeting.steps.step();
            meeting
                .b
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
            moved = true;
        }
        if meeting.a.stats().transfer > 0 {
            let stats = meeting.a.stats();
            let chunk = stats.transfer;
            return u32::try_from(stats.sent() + stats.received - chunk).unwrap();
        }
        while let Some(bytes) = meeting.b.poll_transmit(ROOM) {
            meeting.steps.step();
            meeting
                .a
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
            moved = true;
        }
        quiet = if moved { 0 } else { quiet + 1 };
    }
    panic!("передача не почалась");
}

#[test]
fn high_link_has_no_large_bundle_rule() {
    let (mut a, mut b) = (node("high a"), node("high b"));
    let large = k(1, SizeClass::K64);
    hold(&mut a, &large, 3, 8);
    let mut meeting = Meeting::new(&a, &b, common::STREAM);
    meeting.run(&mut a, &mut b);
    assert!(holds(&b, &large));
    assert!(
        !meeting
            .events_a
            .iter()
            .any(|event| matches!(event, Event::LargeDeferred { .. }))
    );
    assert_eq!(common::outcome(&meeting.events_a), Some(Outcome::Completed));
    let _ = (KEY_A, TestRng::new(b"unused"));
}

/// Великий збіг фільтра відкладається, а дрібні доходять. Яким шляхом вони прийшли, тест не
/// розрізняє: дрібні йдуть і через ретрансляцію. Бюджет сканування перевіряє
/// `largest_matches_do_not_spend_the_tag_scan_budget`.
#[test]
fn large_match_is_deferred_while_small_bundles_arrive() {
    let (mut a, mut b) = (node("hide a"), node("hide b"));
    let epoch = qrier_crypto::Epoch::from_unix(NOW);
    let tag = *b.keys.tag_key.first_contact_tag(epoch).as_bytes();
    let large = common::tagged_bundle(1, 1, tag, SizeClass::K64);
    hold(&mut a, &large, 0, 8);
    let small: Vec<Bundle> = (2..=4)
        .map(|seed| common::tagged_bundle(seed, seed, tag, SizeClass::K1))
        .collect();
    for item in &small {
        hold(&mut a, item, 1, 8);
    }
    let mut meeting = Meeting::new(&a, &b, caps(509, 62_500));
    meeting.run(&mut a, &mut b);
    // Тег збігся, а розшифрувати ці bundle B не може, тому не зберігає їх (ADR-0063): прихід видно
    // з подій.
    let arrived: Vec<[u8; 32]> = meeting
        .events_b
        .iter()
        .filter_map(|event| match event {
            Event::Mine { bundle, .. } => Some(*bundle.id()),
            _ => None,
        })
        .collect();
    for item in &small {
        assert!(arrived.contains(item.id()));
        assert!(!holds(&b, item));
        // Збіг копій не витрачає: кур'єр лишається з усіма.
        assert_eq!(a.store.copies_left(item.id()).unwrap(), Some(8));
    }
    assert!(!arrived.contains(large.id()));
    assert!(!holds(&b, &large));
    assert!(
        meeting
            .events_a
            .contains(&Event::LargeDeferred { count: 1 })
    );
}
