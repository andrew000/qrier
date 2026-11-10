//! Розрив і падіння: прийом bundle є однією транзакцією сховища, а копії не зменшуються без
//! підтвердженого запису в отримувача.

mod common;

use std::path::Path;
use std::process::Command as Process;

use common::{
    BLE, FakeStore, Meeting, NOW, Node, ROOM, STREAM, Spec, TempDir, TestRng, assert_consistent,
    bundle, chunk_of, copy_profile, drain_plain, events, hold, holds, link_nodes, node, node_keys,
    open_at, outcome, prepared, proof, send_text, stranger, whole,
};
use qrier_bundle::{Bundle, SizeClass};
use qrier_store::{Limits, Snapshot};
use qrier_sync::{Command, Event, Input, Outcome, Reply};

const LIMITS: Limits = Limits {
    foreign_percent: 50,
    peer_divisor: 8,
    tombstone_rows: None,
};

fn k1(seed: u64) -> Bundle {
    bundle(Spec::new(seed, seed))
}

fn k4(seed: u64) -> Bundle {
    let mut spec = Spec::new(seed, seed);
    spec.class = SizeClass::K4;
    bundle(spec)
}

/// `(id, origin, copies_left)` рядків `bundles` і рядки `seen`.
type Durable = (Vec<(Vec<u8>, i64, i64)>, Vec<(Vec<u8>, i64)>);

/// Стан сховища, який має лишатись незмінним: без часу останньої зустрічі, його пише `TouchPeer`.
fn durable(snapshot: &Snapshot) -> Durable {
    (
        snapshot
            .bundles
            .iter()
            .map(|row| (row.id.clone(), row.origin, row.copies_left))
            .collect(),
        snapshot.seen.clone(),
    )
}

/// Bundle, що лежить в A до зустрічі.
struct Items {
    /// Ретрансляція з копіями.
    held_a: Vec<Bundle>,
    held_b: Vec<Bundle>,
}

fn items() -> Items {
    Items {
        held_a: vec![k1(1), k4(2), k1(3)],
        held_b: vec![k1(4), k1(5)],
    }
}

fn prepare_pair() -> (common::Prepared, common::Prepared) {
    let list = items();
    let a = prepared("drop a", LIMITS, |node| {
        for item in &list.held_a {
            hold(node, item, 3, 8);
        }
        // Доказ для bundle, якого немає в A, щоб обмін доказами теж потрапив під розрив.
        node.store.apply_acks(&[proof(9)], NOW).unwrap();
    });
    let b = prepared("drop b", LIMITS, |node| {
        for item in &list.held_b {
            hold(node, item, 3, 8);
        }
        hold(node, &k1(9), 3, 8);
    });
    (a, b)
}

/// Передає щонайбільше `limit` кадрів обома напрямками разом. Повертає, скільки справді передано.
fn run_until(meeting: &mut Meeting, a: &mut Node, b: &mut Node, limit: usize) -> usize {
    let mut sent = 0;
    let mut quiet = 0;
    while quiet < 2 {
        meeting.steps.step();
        let mut moved = meeting.serve(a, b);
        if sent < limit
            && let Some(bytes) = meeting.a.poll_transmit(ROOM)
        {
            meeting
                .b
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
            sent += 1;
            moved = true;
        }
        if sent < limit
            && let Some(bytes) = meeting.b.poll_transmit(ROOM)
        {
            meeting
                .a
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
            sent += 1;
            moved = true;
        }
        quiet = if moved && sent < limit { 0 } else { quiet + 1 };
    }
    sent
}

/// Сесія, що не зупиняється, валить тест на межі кроків, а не висить до таймауту.
#[test]
#[should_panic(expected = "межу кроків")]
fn a_loop_that_never_ends_fails_at_the_step_limit() {
    let mut steps = common::Steps::default();
    loop {
        steps.step();
    }
}

/// Те, чого вимагає розрив у будь-який момент.
fn assert_safe_after_loss(a: &Node, b: &Node, list: &Items) {
    assert_consistent(a);
    assert_consistent(b);
    for (from, to, held) in [(a, b, &list.held_a), (b, a, &list.held_b)] {
        for item in held {
            // Власник нічого не втрачає.
            assert!(holds(from, item), "bundle зник у {}", from.name);
            // Копій менше лише якщо запис в отримувача вже зафіксовано.
            let left = from.store.copies_left(item.id()).unwrap().unwrap();
            assert!(left == 8 || left == 4, "{left}");
            if left == 4 {
                assert!(holds(to, item), "копії зменшено без запису в {}", to.name);
            }
        }
    }
}

/// Кадр атомарний на лінку без потоків, тому розрив «усередині кадру» не відрізняється від розриву
/// до нього: станом сесії керують цілі кадри. Довільні розриви на потоці перевіряє `model.rs`.
#[test]
fn link_lost_after_every_frame_leaves_both_stores_correct_and_the_next_meeting_finishes() {
    let (prepared_a, prepared_b) = prepare_pair();
    let list = items();

    // Без розриву: скільки всього кадрів і який кінцевий стан.
    let (mut a, mut b) = (prepared_a.copy(), prepared_b.copy());
    let mut whole_meeting = Meeting::new(&a, &b, BLE);
    let total = run_until(&mut whole_meeting, &mut a, &mut b, usize::MAX);
    assert!(whole_meeting.closed());
    assert!(total > 30, "{total}");

    for cut in 0..total {
        let (mut a, mut b) = (prepared_a.copy(), prepared_b.copy());
        let mut meeting = Meeting::with_labels(&a, &b, BLE, 1, 2, &(cut as u64).to_le_bytes());
        run_until(&mut meeting, &mut a, &mut b, cut);
        meeting.lose_link(&mut a, &mut b);
        assert!(meeting.closed(), "розрив на кадрі {cut}");
        assert_safe_after_loss(&a, &b, &list);

        // Повторна зустріч завершує передачу.
        let mut second = Meeting::with_labels(&a, &b, BLE, 3, 4, b"second");
        second.run(&mut a, &mut b);
        assert!(second.closed(), "повторна зустріч після кадру {cut}");
        assert_eq!(outcome(&second.events_a), Some(Outcome::Completed), "{cut}");
        assert_eq!(second.a.violations() + second.b.violations(), 0, "{cut}");
        assert_consistent(&a);
        assert_consistent(&b);
        for item in list.held_a.iter().chain(&list.held_b) {
            assert!(holds(&a, item) && holds(&b, item), "кадр {cut}");
        }
        assert!(!holds(&b, &k1(9)), "доказ мав дійти, кадр {cut}");
    }
}

/// Текст адресату теж не губиться: розрив до доставки лише відкладає її.
#[test]
fn link_lost_never_loses_or_doubles_my_own_message() {
    let (mut a, mut b) = (node("own a"), node("own b"));
    link_nodes(&mut a, &mut b);
    let mut rng = TestRng::new(b"own");
    let text = send_text(&mut a, &b.keys.me.node_id(), 801, &mut rng);
    let before = b.store.inbox(10).unwrap().len();

    let mut meeting = Meeting::new(&a, &b, BLE);
    run_until(&mut meeting, &mut a, &mut b, 25);
    meeting.lose_link(&mut a, &mut b);
    assert!(holds(&a, &text));

    let mut second = Meeting::with_labels(&a, &b, BLE, 3, 4, b"second");
    second.run(&mut a, &mut b);
    assert_eq!(b.store.inbox(10).unwrap().len(), before + 1);
    let mut third = Meeting::with_labels(&a, &b, BLE, 5, 6, b"third");
    third.run(&mut a, &mut b);
    assert_eq!(b.store.inbox(10).unwrap().len(), before + 1);
}

/// `Abort` співрозмовника посеред частин: незібране зникає, стан такий самий, як до передачі.
#[test]
fn abort_in_the_middle_of_a_bundle_leaves_the_store_as_it_was() {
    let mut b = node("mid abort");
    let before = durable(&b.store.snapshot().unwrap());
    let (mut session, mut peer) = stranger(STREAM, b"mid abort", 0);
    let item = k4(1).to_bytes();
    peer.send(&mut session, &chunk_of(0, 0, false, &item[..1_000]));
    peer.send(&mut session, &chunk_of(0, 1, false, &item[1_000..2_000]));
    peer.send(&mut session, &[0x51, 0]);
    let policy = qrier_sync::EvenSpray::default();
    let mut rng = TestRng::new(b"serve");
    while let Some(command) = session.poll_command() {
        let reply = qrier_sync::execute(&mut b.store, command, &policy, NOW).unwrap();
        session.handle(Input::Reply(reply), &mut rng).unwrap();
    }
    assert!(session.is_closed());
    assert_eq!(durable(&b.store.snapshot().unwrap()), before);
    assert_consistent(&b);
}

/// Завершений, але ще не записаний bundle переживає розрив: лінк зник, а сховище працює.
#[test]
fn link_lost_writes_what_is_already_complete() {
    let (mut session, mut peer) = stranger(STREAM, b"flush", 0);
    let finished = k1(1);
    peer.send(&mut session, &whole(0, &finished));
    let unfinished = k4(2).to_bytes();
    peer.send(&mut session, &chunk_of(1, 0, false, &unfinished[..1_000]));
    let mut store = FakeStore::default();
    let mut rng = TestRng::new(b"serve");
    store.serve(&mut session, &mut rng);
    session.handle(Input::LinkLost, &mut rng).unwrap();
    assert!(!session.is_closed(), "пакет ще не записано");
    assert!(
        !events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Closed(_)))
    );
    let batch = core::iter::from_fn(|| session.poll_command()).collect::<Vec<_>>();
    let [Command::AcceptBatch { items, .. }] = &batch[..] else {
        panic!("очікувано лише пакет, а отримано {batch:?}");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].bundle.id(), finished.id());
    peer.reply(
        &mut session,
        Reply::Accepted(vec![qrier_store::Accepted::Stored { evicted: 0 }]),
    );
    assert!(session.is_closed());
    assert_eq!(
        events(&mut session),
        [Event::Closed(Outcome::LinkLost)],
        "квитанції вже нікуди надсилати"
    );
}

/// Те саме для порушення: збій співрозмовника не скасовує завершеного.
#[test]
fn abort_writes_what_is_already_complete_and_then_closes() {
    let (mut session, mut peer) = stranger(STREAM, b"abort flush", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    let mut store = FakeStore::default();
    let mut rng = TestRng::new(b"serve");
    store.serve(&mut session, &mut rng);
    peer.send(&mut session, &[0xee]);
    let list = core::iter::from_fn(|| session.poll_command()).collect::<Vec<_>>();
    assert!(matches!(&list[..], [Command::AcceptBatch { .. }]));
    assert!(!session.is_closed());
    peer.reply(
        &mut session,
        Reply::Accepted(vec![qrier_store::Accepted::Stored { evicted: 0 }]),
    );
    assert!(events(&mut session).contains(&Event::Closed(Outcome::Malformed)));
}

/// `Abort` співрозмовника теж не скасовує завершеного, і закриття показує його причину.
#[test]
fn peer_abort_writes_what_is_already_complete() {
    let (mut session, mut peer) = stranger(STREAM, b"peer abort flush", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    let mut rng = TestRng::new(b"serve");
    FakeStore::default().serve(&mut session, &mut rng);
    peer.send(&mut session, &[0x51, 0]);
    let list = core::iter::from_fn(|| session.poll_command()).collect::<Vec<_>>();
    assert!(matches!(&list[..], [Command::AcceptBatch { .. }]));
    assert!(!session.is_closed());
    peer.reply(
        &mut session,
        Reply::Accepted(vec![qrier_store::Accepted::Stored { evicted: 0 }]),
    );
    assert!(
        events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Closed(Outcome::PeerAborted(_))))
    );
}

/// Кінець обміну прибирає читання, що ще не виконані, а запис лишає.
#[test]
fn end_of_exchange_cancels_reads_and_keeps_writes() {
    let (mut session, mut peer) = stranger(STREAM, b"cancel writes", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    session
        .handle(Input::LinkLost, &mut TestRng::new(b"serve"))
        .unwrap();
    let list = core::iter::from_fn(|| session.poll_command()).collect::<Vec<_>>();
    assert!(
        list.iter()
            .any(|command| matches!(command, Command::Admit { .. }))
    );
    assert!(!list.iter().any(|command| matches!(
        command,
        Command::AckedProofs { .. } | Command::ScanTags { .. }
    )));
}

fn late_offer() -> qrier_sync::Offer {
    qrier_sync::Offer {
        rid: 1,
        class: qrier_sync::OfferClass::Match,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: None,
        order: 0,
    }
}

/// Відповідь на читання, що прийшла вже під час запису завершеного, нічого не запускає. Лінк ще
/// живий, тому оцінки пішли б співрозмовнику, який уже закінчив.
#[test]
fn read_answered_while_flushing_is_ignored() {
    let (mut session, mut peer) = stranger(STREAM, b"late read", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    peer.send(&mut session, &[0x51, 0]);
    assert!(!session.is_closed());
    drain_plain(&mut session, &mut peer);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    peer.reply(&mut session, Reply::Tags(vec![late_offer()]));
    peer.reply(&mut session, Reply::Prophet(Vec::new()));
    let list = core::iter::from_fn(|| session.poll_command()).collect::<Vec<_>>();
    assert!(
        !list
            .iter()
            .any(|command| matches!(command, Command::ReadBundle { .. }))
    );
    assert!(drain_plain(&mut session, &mut peer).is_empty());
    assert!(!session.is_closed());
}

/// Закрита сесія мовчить, що б їй не прийшло.
#[test]
fn answers_and_time_after_the_close_change_nothing() {
    let (mut session, mut peer) = stranger(STREAM, b"after close", 0);
    peer.send(&mut session, &[0x51, 0]);
    assert!(session.is_closed());
    assert!(
        events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Closed(Outcome::PeerAborted(_))))
    );
    peer.reply(&mut session, Reply::Tags(vec![late_offer()]));
    peer.reply(&mut session, Reply::Prophet(Vec::new()));
    session
        .handle(Input::Tick { now_ms: 60_000 }, &mut peer.rng)
        .unwrap();
    assert!(session.poll_command().is_none());
    assert!(session.poll_transmit(ROOM).is_none());
    assert!(events(&mut session).is_empty());
}

/// Сховище не відповідає на останній запис: сесія закривається збоєм, а не висить.
#[test]
fn store_that_never_answers_the_last_write_closes_the_session() {
    let (mut session, mut peer) = stranger(STREAM, b"stuck", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    let mut rng = TestRng::new(b"serve");
    FakeStore::default().serve(&mut session, &mut rng);
    session.handle(Input::LinkLost, &mut rng).unwrap();
    assert!(session.poll_command().is_some());
    session
        .handle(Input::Tick { now_ms: 9_999 }, &mut rng)
        .unwrap();
    assert!(!session.is_closed());
    session
        .handle(Input::Tick { now_ms: 10_000 }, &mut rng)
        .unwrap();
    assert!(session.is_closed());
    assert!(events(&mut session).contains(&Event::Closed(Outcome::Internal)));
}

/// Збій запису під час закриття теж закриває.
#[test]
fn failed_write_while_flushing_closes_the_session() {
    let (mut session, mut peer) = stranger(STREAM, b"failed flush", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    let mut rng = TestRng::new(b"serve");
    FakeStore::default().serve(&mut session, &mut rng);
    session.handle(Input::LinkLost, &mut rng).unwrap();
    session.poll_command();
    peer.reply(&mut session, Reply::Failed);
    assert!(session.is_closed());
    assert!(events(&mut session).contains(&Event::Closed(Outcome::Internal)));
}

// Падіння процесу: тест запускає себе дочірнім процесом, той падає в заданій точці сховища.

fn child_items() -> Vec<Bundle> {
    vec![k1(1), k1(2), k1(3)]
}

/// Дочірній процес: зустріч над файлами, поки не впаде.
#[test]
fn child_meeting() {
    let Ok(root) = std::env::var("QRIER_TEST_PATH") else {
        return;
    };
    let root = Path::new(&root);
    let mut a = reopen(&root.join("a"), "crash a");
    let mut b = reopen(&root.join("b"), "crash b");
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(meeting.closed());
}

fn reopen(path: &Path, name: &'static str) -> Node {
    Node {
        _temp: TempDir::new(name),
        store: open_at(path, name, LIMITS),
        keys: node_keys(name.as_bytes()),
        name,
    }
}

fn prepare_crash(root: &Path, source_a: &common::Prepared, source_b: &common::Prepared) {
    copy_profile(&source_a.temp.path().join("profile"), &root.join("a"));
    copy_profile(&source_b.temp.path().join("profile"), &root.join("b"));
}

/// Точка, де падає процес, чи запис у B уже зафіксовано, чи копії в A вже зменшено.
const CRASHES: &[(&str, bool, bool)] = &[
    ("batch:between_items", false, false),
    ("accept:before_commit", false, false),
    // Запис зафіксовано, а квитанція не пішла: bundle у B, копій в A більше, ніж треба, а не менше.
    ("accept:after_commit", true, false),
    ("copies:between_items", true, false),
    ("copies:before_commit", true, false),
    ("copies:after_commit", true, true),
];

#[test]
fn process_abort_in_the_middle_of_receiving_keeps_the_transaction_whole() {
    let list = child_items();
    let source_a = prepared("crash a", LIMITS, |node| {
        for item in &list {
            hold(node, item, 3, 8);
        }
    });
    let source_b = prepared("crash b", LIMITS, |_| {});
    for (point, stored, reduced) in CRASHES.iter().copied() {
        let temp = TempDir::new("crash");
        let root = temp.path();
        prepare_crash(root, &source_a, &source_b);
        let before = {
            let b = reopen(&root.join("b"), "crash b");
            let snapshot = b.store.snapshot().unwrap();
            b.store.close(NOW).unwrap();
            durable(&snapshot)
        };

        let status = Process::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_meeting", "--nocapture"])
            .env("QRIER_TEST_PATH", root)
            .env("QRIER_STORE_FAILPOINT", point)
            .output()
            .unwrap()
            .status;
        assert!(!status.success(), "процес мав упасти в {point}");

        let mut a = reopen(&root.join("a"), "crash a");
        let mut b = reopen(&root.join("b"), "crash b");
        assert_consistent(&a);
        assert_consistent(&b);
        let after = durable(&b.store.snapshot().unwrap());
        // Зустріч може дати кілька пакетів: `Done` записує завершене, а bundle, що ще чекав на
        // відповідь сховища, іде наступним пакетом. Падіння зупиняє на межі пакета.
        if stored {
            assert!(list.iter().any(|item| holds(&b, item)), "{point}");
        } else {
            // Жодної частини пакета: ні bundle, ні `seen`, ні обсягу peer.
            assert_eq!(after, before, "{point}");
            assert!(
                b.store
                    .snapshot()
                    .unwrap()
                    .peers
                    .iter()
                    .all(|peer| peer.held_bytes == 0),
                "{point}"
            );
        }
        let mut lowered = 0;
        for item in &list {
            let left = a.store.copies_left(item.id()).unwrap().unwrap();
            if left == 4 {
                lowered += 1;
                assert!(holds(&b, item), "копії зменшено без запису, {point}");
            } else {
                assert_eq!(left, 8, "{point}");
            }
        }
        assert_eq!(lowered > 0, reduced, "{point}");

        // Наступна зустріч завершує передачу.
        let mut second = Meeting::with_labels(&a, &b, BLE, 3, 4, b"after crash");
        second.run(&mut a, &mut b);
        assert!(second.closed(), "{point}");
        assert!(list.iter().all(|item| holds(&b, item)), "{point}");
        assert_consistent(&a);
        assert_consistent(&b);
    }
}

#[test]
fn every_crash_point_is_a_known_failpoint() {
    for (point, _, _) in CRASHES {
        assert!(qrier_store::FAILPOINTS.contains(point), "{point}");
    }
}

/// Лічильники передач 16 KiB: ціла зустріч дає квитанцію на кожну розпочату, а розрив посеред
/// передачі лишає розпочату без квитанції й відмови. Різниця і є обривом (`plan-router-sim.md` §7.6).
#[test]
fn large_transfers_are_counted_as_started_and_received_or_broken() {
    let k16 = || {
        let mut spec = Spec::new(16, 16);
        spec.class = SizeClass::K16;
        bundle(spec)
    };
    let (mut a, mut b) = (node("k16 a"), node("k16 b"));
    // Передачі інших класів у тій самій зустрічі лічильників 16 KiB не змінюють.
    let others = [k1(17), k4(18)];
    hold(&mut a, &k16(), 3, 8);
    for item in &others {
        hold(&mut a, item, 3, 8);
    }
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(others.iter().all(|item| holds(&b, item)));
    let stats = *meeting.a.stats();
    assert_eq!(
        (stats.k16_started, stats.k16_received, stats.k16_declined),
        (1, 1, 0)
    );
    let total = {
        let (mut a, mut b) = (node("k16 count a"), node("k16 count b"));
        hold(&mut a, &k16(), 3, 8);
        let mut meeting = Meeting::new(&a, &b, BLE);
        run_until(&mut meeting, &mut a, &mut b, usize::MAX)
    };
    let mut broken = 0;
    // Передача 16 KiB на BLE займає десятки кадрів, тому кожного третього розриву досить.
    for cut in (0..total).step_by(3) {
        let (mut a, mut b) = (node("k16 cut a"), node("k16 cut b"));
        hold(&mut a, &k16(), 3, 8);
        let mut meeting = Meeting::with_labels(&a, &b, BLE, 1, 2, &(cut as u64).to_le_bytes());
        run_until(&mut meeting, &mut a, &mut b, cut);
        meeting.lose_link(&mut a, &mut b);
        let stats = *meeting.a.stats();
        assert!(
            stats.k16_received + stats.k16_declined <= stats.k16_started,
            "кадр {cut}"
        );
        if stats.k16_started == 1 && stats.k16_received == 0 {
            broken += 1;
        }
    }
    assert!(broken > 0, "жоден розрив не припав на передачу");
}
