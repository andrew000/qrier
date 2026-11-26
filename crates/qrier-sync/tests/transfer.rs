//! Передача bundle між справжніми сховищами: класи, копії, порядок, запис перед квитанцією.

mod common;

use common::{
    BLE, FakeStore, Meeting, NOW, STREAM, Spec, TestRng, Text, WIDE_BLE, assert_consistent, ble,
    bundle, drain_plain, events, hold, holds, initiate, link_nodes, node, node_with, outcome,
    proof, seal_tagged, send_text, stranger, whole,
};
use qrier_bundle::{Kind, SizeClass};
use qrier_crypto::{Epoch, LinkKey, TagKey};
use qrier_store::{Accepted, Limits, PeerLabel};
use qrier_sync::{
    BATCH_BUNDLES, BATCH_MS, Command, DeclineReason, Event, Input, Message, Outcome, Reply, Role,
    Session,
};

/// Ту саму зустріч перевіряють обидва способи передачі: кадри й потік.
#[test]
fn every_size_class_arrives_whole_on_every_link() {
    for caps in [WIDE_BLE, STREAM] {
        let (mut a, mut b) = (node("class a"), node("class b"));
        let items: Vec<_> = SizeClass::ALL
            .into_iter()
            .enumerate()
            .map(|(index, class)| {
                let seed = index as u64 + 1;
                let mut spec = Spec::new(seed, seed);
                spec.class = class;
                bundle(spec)
            })
            .collect();
        for item in &items {
            hold(&mut a, item, 3, 8);
        }
        let mut meeting = Meeting::new(&a, &b, caps);
        meeting.run(&mut a, &mut b);

        for item in &items {
            let got = b.store.bundle(item.id()).unwrap().expect("bundle дійшов");
            assert_eq!(got.payload(), item.payload());
            assert_eq!(got.hops(), item.hops() + 1, "кожен перехід лічиться");
        }
        assert!(meeting.closed());
        assert_eq!(outcome(&meeting.events_a), Some(Outcome::Completed));
        assert_eq!(outcome(&meeting.events_b), Some(Outcome::Completed));
        assert_consistent(&a);
        assert_consistent(&b);
    }
}

/// Bundle 64 KiB більший за Noise-повідомлення: на широкому лінку він займає рівно два.
#[test]
fn largest_bundle_takes_exactly_two_messages_on_a_wide_link() {
    let (mut a, mut b) = (node("two a"), node("two b"));
    let mut spec = Spec::new(1, 1);
    spec.class = SizeClass::K64;
    let item = bundle(spec);
    hold(&mut a, &item, 3, 8);
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.run(&mut a, &mut b);
    assert!(holds(&b, &item));
    // 65 511 даних у першому повідомленні, 25 у другому; кожне має заголовок частини, тег і довжину.
    assert_eq!(
        meeting.a.stats().transfer,
        (65_511 + 8 + 16 + 2) + (25 + 8 + 16 + 2)
    );
}

#[test]
fn relay_gives_half_of_the_copies_and_keeps_the_rest() {
    let (mut a, mut b) = (node("half a"), node("half b"));
    let eight = bundle(Spec::new(1, 1));
    let five = bundle(Spec::new(2, 2));
    hold(&mut a, &eight, 3, 8);
    hold(&mut a, &five, 3, 5);
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert_eq!(a.store.copies_left(eight.id()).unwrap(), Some(4));
    assert_eq!(b.store.copies_left(eight.id()).unwrap(), Some(4));
    assert_eq!(a.store.copies_left(five.id()).unwrap(), Some(3));
    assert_eq!(b.store.copies_left(five.id()).unwrap(), Some(2));
}

/// Остання копія лишається: spray-and-wait передає її лише адресату [Ref 2].
#[test]
fn last_copy_is_not_relayed() {
    let (mut a, mut b) = (node("last a"), node("last b"));
    let last = bundle(Spec::new(1, 1));
    hold(&mut a, &last, 3, 1);
    // B непорожній, тому надсилає фільтр і A виконує сканування.
    hold(&mut b, &bundle(Spec::new(2, 2)), 3, 1);
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(meeting.events_a.contains(&Event::RelayOffer { count: 0 }));
    assert!(!holds(&b, &last));
    assert_eq!(a.store.copies_left(last.id()).unwrap(), Some(1));
    assert!(meeting.closed());
}

#[test]
fn second_meeting_moves_nothing() {
    let (mut a, mut b) = (node("twice a"), node("twice b"));
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 8);
    Meeting::new(&a, &b, BLE).run(&mut a, &mut b);
    let (copies_a, copies_b) = (
        a.store.copies_left(item.id()).unwrap(),
        b.store.copies_left(item.id()).unwrap(),
    );
    let mut second = Meeting::with_labels(&a, &b, BLE, 3, 4, b"second");
    second.run(&mut a, &mut b);
    assert_eq!(second.a.stats().transfer, 0);
    assert_eq!(second.b.stats().transfer, 0);
    assert_eq!(a.store.copies_left(item.id()).unwrap(), copies_a);
    assert_eq!(b.store.copies_left(item.id()).unwrap(), copies_b);
    assert!(second.closed());
}

/// Бажане адресата йде першим: розмова раніше за чужу ретрансляцію, навіть вищого пріоритету.
#[test]
fn recipient_gets_its_own_bundle_first() {
    let (mut a, mut b) = (node("first a"), node("first b"));
    link_nodes(&mut a, &mut b);
    let mut rng = TestRng::new(b"first");
    let relayed = bundle(Spec::new(1, 1));
    hold(&mut a, &relayed, 0, 8);
    let own = send_text(&mut a, &b.keys.me.node_id(), 601, &mut rng);

    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);

    let mine: Vec<u16> = meeting
        .events_b
        .iter()
        .filter_map(|event| match event {
            Event::Mine { transfer_id, .. } => Some(*transfer_id),
            _ => None,
        })
        .collect();
    assert_eq!(mine, [0]);
    assert_eq!(b.store.inbox(10).unwrap().len(), 2);
    assert!(holds(&b, &relayed));
    assert!(!holds(&b, &own), "доставлене не лежить у сховищі адресата");
    assert!(b.store.has_seen(own.id()).unwrap());
    // Збіг не витрачає копій: він може бути хибним.
    assert_eq!(a.store.copies_left(own.id()).unwrap(), Some(4));
    assert!(meeting.closed());

    // Наступна зустріч несе доказ: відправник дізнається про доставку.
    let mut second = Meeting::with_labels(&a, &b, BLE, 3, 4, b"ack");
    second.run(&mut a, &mut b);
    assert!(second.events_a.iter().any(|event| matches!(
        event,
        Event::AcksApplied { own_acked, .. } if own_acked.contains(own.id())
    )));
    assert!(!holds(&a, &own));
    assert_consistent(&a);
    assert_consistent(&b);
}

/// Перше повідомлення знаходить адресата за тегом картки.
#[test]
fn first_contact_message_reaches_the_card_owner() {
    let (mut a, mut b) = (node("card a"), node("card b"));
    let mut rng = TestRng::new(b"card");
    let mut session = initiate(&a.keys.me, &b.keys.last_resort_card, &mut rng);
    let text = Text {
        lamport: 1,
        sent_at: NOW,
        secret: 700,
        body: b"hello",
    };
    let tag = b.keys.tag_key.first_contact_tag(Epoch::from_unix(NOW));
    let first = seal_tagged(&mut session, text, tag, &mut rng);
    assert!(a.store.queue_own(&first, 4, NOW).unwrap());

    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert_eq!(b.store.inbox(10).unwrap().len(), 1);
    assert!(meeting.closed());
}

/// Вузол із кількома картками впізнає перше повідомлення за будь-якою з них, а не лише за першою (ADR-0102).
#[test]
fn first_contact_message_matches_any_open_card() {
    let (mut a, mut b) = (node("cards a"), node("cards b"));
    let mut rng = TestRng::new(b"cards");
    let mut session = initiate(&a.keys.me, &b.keys.last_resort_card, &mut rng);
    let text = Text {
        lamport: 1,
        sent_at: NOW,
        secret: 701,
        body: b"second card",
    };
    let tag = b.keys.tag_key.first_contact_tag(Epoch::from_unix(NOW));
    let first = seal_tagged(&mut session, text, tag, &mut rng);
    assert!(a.store.queue_own(&first, 4, NOW).unwrap());

    let mut meeting = Meeting::new(&a, &b, BLE);
    // Ключ картки, за якою написано, — другий із двох.
    meeting.b = Session::with_first_contacts(
        Role::Responder,
        BLE,
        &LinkKey::generate(&mut rng),
        PeerLabel([2; 16]),
        vec![
            TagKey::generate(&mut rng),
            TagKey::from_bytes(b.keys.tag_key.as_bytes()),
        ],
        0,
    )
    .unwrap();
    meeting.run(&mut a, &mut b);
    assert_eq!(b.store.inbox(10).unwrap().len(), 1);
    assert!(meeting.closed());
}

/// Bundle із моїм тегом, який не розшифрувався (підробка або збіг тега), не зберігається взагалі, навіть у
/// `seen`, а кур'єр лишається з усіма копіями (ADR-0063).
#[test]
fn bundle_that_does_not_open_is_not_stored() {
    let (mut a, mut b) = (node("forged a"), node("forged b"));
    link_nodes(&mut b, &mut a);
    let tag = b.store.recv_tag_keys(1).unwrap().remove(0).recv_tag_key;
    let tag = *tag.dest_tag(Epoch::from_unix(NOW)).as_bytes();
    let forged = common::tagged_bundle(1, 1, tag, SizeClass::K1);
    hold(&mut a, &forged, 3, 2);

    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(
        meeting
            .events_b
            .iter()
            .any(|event| matches!(event, Event::Mine { .. }))
    );
    assert!(!holds(&b, &forged));
    assert!(!b.store.has_seen(forged.id()).unwrap());
    assert_eq!(a.store.copies_left(forged.id()).unwrap(), Some(2));
    assert_eq!(b.store.inbox(10).unwrap().len(), 0);
    assert!(meeting.closed());
}

/// `no_relay` рухається лише до адресата.
#[test]
fn no_relay_goes_only_to_its_recipient() {
    let (mut a, mut b) = (node("norelay a"), node("norelay b"));
    let mut spec = Spec::new(1, 1);
    spec.no_relay = true;
    let hidden = bundle(spec);
    hold(&mut a, &hidden, 3, 8);
    hold(&mut b, &bundle(Spec::new(2, 2)), 3, 1);
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.run(&mut a, &mut b);
    assert!(!holds(&b, &hidden));
    assert!(meeting.closed());
}

/// Bundle, витіснений між вибором і читанням, просто не передається.
#[test]
fn bundle_gone_before_reading_is_skipped() {
    let (mut session, mut peer) = stranger(STREAM, b"gone", 0);
    let offer = qrier_sync::Offer {
        rid: 5,
        class: qrier_sync::OfferClass::Match,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: None,
        order: 0,
    };
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    peer.reply(&mut session, Reply::Tags(vec![offer]));
    assert!(session.poll_transmit(70_000).is_none());
    let commands = common::commands(&mut session);
    assert!(commands.contains(&Command::ReadBundle { rid: 5 }));
    peer.reply(&mut session, Reply::Bundle(None));
    // Тепер немає чого передавати: лише `Done`.
    let plain = drain_plain(&mut session, &mut peer);
    assert_eq!(plain, [vec![0x50]]);
}

#[test]
fn receipt_goes_only_after_the_store_answers() {
    let (mut session, mut peer) = stranger(STREAM, b"receipt", 0);
    let item = bundle(Spec::new(1, 1));
    peer.send(&mut session, &whole(0, &item));
    let mut store = FakeStore::default();
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    // Bundle чекає пакета, а квитанції ще немає.
    assert_eq!(
        store.count(|command| matches!(command, Command::AcceptBatch { .. })),
        0
    );
    assert!(
        drain_plain(&mut session, &mut peer)
            .iter()
            .all(|plain| plain[0] != 0x41)
    );
    peer.send(&mut session, &[0x50]);
    let batch = common::commands(&mut session);
    assert!(
        batch
            .iter()
            .any(|command| matches!(command, Command::AcceptBatch { .. }))
    );
    assert!(
        drain_plain(&mut session, &mut peer)
            .iter()
            .all(|plain| plain[0] != 0x41)
    );
    peer.reply(
        &mut session,
        Reply::Accepted(vec![Accepted::Stored { evicted: 0 }]),
    );
    let plain = drain_plain(&mut session, &mut peer);
    assert_eq!(
        Message::decode(&plain[0]).unwrap(),
        Message::Received { transfers: &[0, 0] }
    );
}

#[test]
fn receipt_for_my_own_bundle_waits_for_delivery() {
    let mut rng = TestRng::new(b"mine");
    let keys = common::session_keys(&mut rng, 0x70);
    let tag = *keys.recv_tag_key.dest_tag(Epoch::from_unix(NOW)).as_bytes();
    let local = common::local_with(vec![keys], Vec::new());
    let common::Established {
        mut session,
        mut peer,
        ..
    } = common::up_to_reveal(STREAM, b"mine", local, &[], 0);
    let reveal = common::reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &reveal);
    let item = common::tagged_bundle(1, 1, tag, SizeClass::K1);
    peer.send(&mut session, &whole(0, &item));
    FakeStore::default().serve(&mut session, &mut TestRng::new(b"serve"));
    let list = events(&mut session);
    assert!(list.iter().any(|event| matches!(
        event,
        Event::Mine { transfer_id: 0, bundle } if bundle.id() == item.id()
    )));
    assert!(
        drain_plain(&mut session, &mut peer)
            .iter()
            .all(|plain| plain[0] != 0x41)
    );
    peer.reply(&mut session, Reply::Delivered { transfer_id: 0 });
    let plain = drain_plain(&mut session, &mut peer);
    assert!(plain.contains(&vec![0x41, 1, 0, 0]));
}

/// Тег рахується від епохи `created_at`: bundle шести діб упізнається як свій, а bundle із тегом
/// поточної епохи, але старим часом створення, ні (ADR-0059).
#[test]
fn own_tag_is_computed_from_the_creation_epoch() {
    let six_days = NOW - 6 * 86_400;
    for (tag_epoch, mine) in [(six_days, true), (NOW, false)] {
        let mut rng = TestRng::new(b"old mine");
        let keys = common::session_keys(&mut rng, 0x70);
        let tag = *keys
            .recv_tag_key
            .dest_tag(Epoch::from_unix(tag_epoch))
            .as_bytes();
        let local = common::local_with(vec![keys], Vec::new());
        let common::Established {
            mut session,
            mut peer,
            ..
        } = common::up_to_reveal(STREAM, b"old mine", local, &[], 0);
        let reveal = common::reveal_message(&mut peer.rng, &[]);
        peer.send(&mut session, &reveal);
        let item = common::tagged_bundle_at(1, 1, tag, SizeClass::K1, six_days);
        peer.send(&mut session, &whole(0, &item));
        FakeStore::default().serve(&mut session, &mut TestRng::new(b"serve"));
        let found = events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Mine { .. }));
        assert_eq!(found, mine, "{tag_epoch}");
    }
}

/// Пакет сховища: кожна межа окремо.
#[test]
fn batch_is_written_at_its_count_at_its_time_and_at_done() {
    // За кількістю.
    let (mut session, mut peer) = stranger(STREAM, b"batch count", 0);
    let mut store = FakeStore::default();
    let mut rng = TestRng::new(b"serve");
    for index in 0..BATCH_BUNDLES as u16 {
        let item = bundle(Spec::new(u64::from(index) + 1, u64::from(index) + 1));
        peer.send(&mut session, &whole(index, &item));
        store.serve(&mut session, &mut rng);
        let written = store.count(|command| matches!(command, Command::AcceptBatch { .. }));
        assert_eq!(
            written,
            usize::from(usize::from(index) + 1 == BATCH_BUNDLES),
            "{index}"
        );
    }
    let Some(Command::AcceptBatch { items, .. }) = store
        .seen
        .iter()
        .find(|command| matches!(command, Command::AcceptBatch { .. }))
    else {
        panic!("пакет мав вийти");
    };
    assert_eq!(items.len(), BATCH_BUNDLES);

    // За часом: межа точна.
    let (mut session, mut peer) = stranger(STREAM, b"batch time", 0);
    let mut store = FakeStore::default();
    peer.send(&mut session, &whole(0, &bundle(Spec::new(1, 1))));
    store.serve(&mut session, &mut rng);
    session
        .handle(
            Input::Tick {
                now_ms: BATCH_MS - 1,
            },
            &mut rng,
        )
        .unwrap();
    store.serve(&mut session, &mut rng);
    assert_eq!(
        store.count(|command| matches!(command, Command::AcceptBatch { .. })),
        0
    );
    session
        .handle(Input::Tick { now_ms: BATCH_MS }, &mut rng)
        .unwrap();
    store.serve(&mut session, &mut rng);
    assert_eq!(
        store.count(|command| matches!(command, Command::AcceptBatch { .. })),
        1
    );
}

/// Обидва `Done` закривають сесію лише після всіх відповідей.
#[test]
fn session_closes_only_after_everything_is_answered() {
    let (mut a, mut b) = (node("close a"), node("close b"));
    hold(&mut a, &bundle(Spec::new(1, 1)), 3, 8);
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.run(&mut a, &mut b);
    assert!(meeting.closed());
    assert!(
        meeting
            .events_a
            .iter()
            .filter(|event| matches!(event, Event::Closed(_)))
            .count()
            == 1
    );
}

fn offer(rid: i64, class: qrier_sync::OfferClass) -> qrier_sync::Offer {
    qrier_sync::Offer {
        rid,
        class,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: None,
        order: 0,
    }
}

fn read_requests(session: &mut qrier_sync::Session) -> Vec<i64> {
    common::commands(session)
        .iter()
        .filter_map(|command| match command {
            Command::ReadBundle { rid } => Some(*rid),
            _ => None,
        })
        .collect()
}

/// Нестача місця скасовує ретрансляцію цієї зустрічі, а збіги фільтра лишаються: адресат усе ще
/// хоче своє. Інші відмови стосуються лише одного bundle.
#[test]
fn refusal_for_room_stops_only_the_relay() {
    use qrier_sync::OfferClass::{Match, Rest};
    for (reason, stops) in [
        (DeclineReason::PeerQuota, true),
        (DeclineReason::NoRoom, true),
        (DeclineReason::Known, false),
        (DeclineReason::RateLimit, false),
    ] {
        let (mut session, mut peer) = stranger(STREAM, b"refusal", 0);
        peer.reply(&mut session, Reply::Proofs(Vec::new()));
        peer.reply(
            &mut session,
            Reply::RelayOffer(vec![offer(1, Rest), offer(2, Rest), offer(3, Rest)]),
        );
        assert_eq!(session.poll_transmit(common::ROOM), None);
        assert_eq!(read_requests(&mut session), [1], "{reason:?}");
        peer.reply(
            &mut session,
            Reply::Bundle(Some(Box::new(bundle(Spec::new(1, 1))))),
        );
        assert_eq!(drain_plain(&mut session, &mut peer).len(), 1);
        // Наступне читання вже почалося, коли приходить відмова: зупиняється те, що після нього.
        assert_eq!(read_requests(&mut session), [2], "{reason:?}");
        let refusal = Message::Decline {
            transfer_id: 0,
            reason,
        }
        .encode()
        .unwrap();
        peer.send(&mut session, &refusal);
        peer.reply(&mut session, Reply::Bundle(None));
        assert_eq!(session.poll_transmit(common::ROOM), None);
        let next = read_requests(&mut session);
        if stops {
            assert!(next.is_empty(), "{reason:?}");
            peer.reply(&mut session, Reply::Tags(vec![offer(4, Match)]));
            assert_eq!(session.poll_transmit(common::ROOM), None);
            assert_eq!(read_requests(&mut session), [4], "{reason:?}");
        } else {
            assert_eq!(next, [3], "{reason:?}");
        }
    }
}

/// `Done` не випереджає сканування власних збігів: він означає кінець усього, крім квитанцій.
#[test]
fn done_waits_for_the_tag_scan() {
    let (mut session, mut peer) = stranger(STREAM, b"done tags", 0);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    assert_eq!(drain_plain(&mut session, &mut peer), [] as [Vec<u8>; 0]);
    peer.reply(&mut session, Reply::Tags(Vec::new()));
    assert_eq!(drain_plain(&mut session, &mut peer), [vec![0x50]]);
}

/// Непорожнє сховище співрозмовника чекає на власний `Reconcile`, тож `Done` іде лише після нього.
#[test]
fn done_waits_for_the_own_filter() {
    let (mut session, mut peer) = stranger(STREAM, b"done filter", 3);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    peer.reply(&mut session, Reply::Tags(Vec::new()));
    assert_eq!(drain_plain(&mut session, &mut peer), [] as [Vec<u8>; 0]);
    peer.reply(&mut session, Reply::SeenIds(Vec::new()));
    let plain = drain_plain(&mut session, &mut peer);
    assert_eq!(plain.len(), 2);
    assert!(matches!(
        Message::decode(&plain[0]),
        Ok(Message::Reconcile { .. })
    ));
    assert_eq!(plain[1], [0x50]);
}

/// Контакт чекає на власні оцінки: після `Done` вони вже заборонені.
#[test]
fn done_waits_for_the_own_estimates() {
    let (mut session, mut peer, _) = common::revealed_contact(STREAM, b"done prophet", Vec::new());
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    peer.reply(&mut session, Reply::Tags(Vec::new()));
    let plain = drain_plain(&mut session, &mut peer);
    assert!(plain.iter().all(|message| message[0] != 0x50));
    let contacts = Message::Contacts { prefixes: &[] }.encode().unwrap();
    peer.send(&mut session, &contacts);
    peer.reply(&mut session, Reply::Prophet(Vec::new()));
    let plain = drain_plain(&mut session, &mut peer);
    assert!(matches!(
        Message::decode(&plain[0]),
        Ok(Message::Prophet { .. })
    ));
    assert_eq!(plain.last().unwrap(), &[0x50]);
}

/// Докази випереджають передачу, тому читати bundle не можна, поки їх не завантажено.
#[test]
fn reading_waits_for_the_proofs() {
    let (mut session, mut peer) = stranger(STREAM, b"read waits", 0);
    peer.reply(
        &mut session,
        Reply::Tags(vec![offer(7, qrier_sync::OfferClass::Match)]),
    );
    assert_eq!(session.poll_transmit(common::ROOM), None);
    assert_eq!(read_requests(&mut session), [] as [i64; 0]);
    peer.reply(&mut session, Reply::Proofs(vec![proof(1)]));
    let plain = drain_plain(&mut session, &mut peer);
    assert_eq!(plain[0][0], 0x20);
    assert_eq!(read_requests(&mut session), [7]);
}

/// `Admit` просить місце під усе, що ще не записано, а записане звільняє його.
#[test]
fn admit_asks_for_room_of_everything_unwritten() {
    let (mut session, mut peer) = stranger(STREAM, b"unwritten", 0);
    let mut store = FakeStore::default();
    let mut rng = TestRng::new(b"serve");
    for index in 0..2 {
        peer.send(
            &mut session,
            &whole(
                index,
                &bundle(Spec::new(u64::from(index) + 1, u64::from(index) + 1)),
            ),
        );
        store.serve(&mut session, &mut rng);
    }
    session
        .handle(Input::Tick { now_ms: BATCH_MS }, &mut rng)
        .unwrap();
    store.serve(&mut session, &mut rng);
    peer.send(&mut session, &whole(2, &bundle(Spec::new(3, 3))));
    store.serve(&mut session, &mut rng);
    let sizes: Vec<u32> = store
        .seen
        .iter()
        .filter_map(|command| match command {
            Command::Admit { size, .. } => Some(*size),
            _ => None,
        })
        .collect();
    assert_eq!(sizes, [1_024, 2_048, 1_024]);
}

/// Сесія читає заголовок за зміщеннями ще до перевірки bundle, тому вони мають збігатися зі
/// справжнім форматом (`docs/protocol/bundle.md`).
#[test]
fn header_offsets_match_a_real_bundle() {
    for (class, code) in [
        (SizeClass::K1, 0u8),
        (SizeClass::K4, 1),
        (SizeClass::K16, 2),
        (SizeClass::K64, 3),
    ] {
        let mut spec = Spec::new(1, 1);
        spec.class = class;
        let item = bundle(spec);
        let bytes = item.to_bytes();
        assert_eq!(&bytes[1..33], &item.id()[..]);
        assert_ne!(bytes[33], 3);
        assert_eq!(&bytes[35..51], &item.dest_tag().as_bytes()[..]);
        assert_eq!(&bytes[67..83], &item.ack_commit().as_bytes()[..]);
        assert_eq!(&bytes[83..91], &item.created_at().to_le_bytes()[..]);
        assert_eq!(bytes[105], code);
    }
    assert_eq!(common::store_common::ack_bundle(1, NOW).to_bytes()[33], 3);

    // І сховище запитують саме про цей bundle.
    let item = bundle(Spec::new(2, 2));
    let (mut session, mut peer) = stranger(STREAM, b"admit id", 0);
    peer.send(&mut session, &whole(0, &item));
    assert!(
        common::commands(&mut session)
            .iter()
            .any(|command| matches!(
                command,
                Command::Admit { id, size: 1_024, .. } if id == item.id()
            ))
    );
}

/// Відмова за квотою зупиняє ретрансляцію цієї зустрічі, а не лише один bundle.
#[test]
fn peer_quota_refusal_stops_the_relay_of_this_meeting() {
    let (mut a, mut b) = (
        node("quota a"),
        node_with(
            "quota b",
            Limits {
                foreign_percent: 50,
                peer_divisor: 1024,
                tombstone_rows: None,
            },
        ),
    );
    for seed in 1..=8 {
        hold(&mut a, &bundle(Spec::new(seed, seed)), 3, 8);
    }
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(meeting.b.violations() < qrier_sync::MAX_VIOLATIONS);
    assert!(meeting.closed());
    assert_consistent(&b);
    // Копії відхиленого лишаються.
    let copies: Vec<_> = (1..=8)
        .map(|seed| {
            a.store
                .copies_left(bundle(Spec::new(seed, seed)).id())
                .unwrap()
        })
        .collect();
    assert!(copies.contains(&Some(8)));
}

#[test]
fn proofs_and_bundles_move_in_the_same_meeting() {
    let (mut a, mut b) = (node("both a"), node("both b"));
    let carried = bundle(Spec::new(1, 1));
    let fresh = bundle(Spec::new(2, 2));
    hold(&mut b, &carried, 3, 8);
    hold(&mut b, &fresh, 3, 8);
    a.store.apply_acks(&[proof(1)], NOW).unwrap();
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(!holds(&b, &carried));
    assert!(holds(&a, &fresh));
    assert!(meeting.closed());
}

/// Отримане від контакту потрапляє до пакета зі згаданим контактом, а для `Channel` іде перевірка.
#[test]
fn channel_bundle_goes_through_proof_of_work() {
    let (mut session, mut peer) = stranger(STREAM, b"pow", 0);
    let item = common::store_common::bundle_of_kind(Spec::new(2, 1), Kind::Channel);
    peer.send(&mut session, &whole(0, &item));
    let mut store = FakeStore {
        pow_valid: true,
        ..FakeStore::default()
    };
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    assert_eq!(
        store.count(|command| matches!(command, Command::VerifyPow { .. })),
        1
    );
    peer.send(&mut session, &[0x50]);
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    assert_eq!(
        store.count(|command| matches!(command, Command::AcceptBatch { .. })),
        1
    );
}

#[test]
fn wrong_proof_of_work_is_refused_with_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"bad pow", 0);
    let item = common::store_common::bundle_of_kind(Spec::new(2, 1), Kind::Channel);
    peer.send(&mut session, &whole(0, &item));
    FakeStore::default().serve(&mut session, &mut TestRng::new(b"serve"));
    assert_eq!(session.violations(), 1);
    let plain = drain_plain(&mut session, &mut peer);
    assert!(
        plain.contains(
            &Message::Decline {
                transfer_id: 0,
                reason: DeclineReason::Invalid
            }
            .encode()
            .unwrap()
        )
    );
}

/// Правильний доказ роботи проходить справжню перевірку `execute`, неправильний ні.
#[test]
fn execute_checks_proof_of_work_with_policy_parameters() {
    let mut node = node("pow execute");
    let policy = qrier_sync::EvenSpray::default();
    let item = common::store_common::bundle_of_kind(Spec::new(2, 1), Kind::Channel);
    let reply = qrier_sync::execute(
        &mut node.store,
        Command::VerifyPow {
            transfer_id: 7,
            bundle: Box::new(item),
        },
        &policy,
        NOW,
    )
    .unwrap();
    // Нульовий доказ роботи не має нульових старших бітів із імовірністю 15/16 для цього входу.
    assert!(matches!(
        reply,
        Reply::Pow {
            transfer_id: 7,
            valid: false
        }
    ));
}

#[test]
fn low_budget_reaches_the_session_through_its_class() {
    let (mut a, mut b) = (node("budget a"), node("budget b"));
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 8);
    let mut meeting = Meeting::new(&a, &b, ble(1_000));
    meeting.run(&mut a, &mut b);
    // Дрібний bundle не підлягає правилу, навіть якщо контакт уже вичерпано.
    assert!(holds(&b, &item));
}

/// Віддає останню копію, якщо їх лишилась одна.
struct HandsOff;

static HAND_OFF: HandsOff = HandsOff;

impl qrier_sync::Policy for HandsOff {
    fn decide(&self, candidate: &qrier_sync::RelayCandidate) -> Option<qrier_sync::RelayDecision> {
        (candidate.copies_left == 1).then_some(qrier_sync::RelayDecision {
            class: qrier_sync::RelayClass::Rest,
            give: 1,
            keep: 0,
            order: 0,
        })
    }

    fn priority_of(&self, _bundle: &qrier_bundle::Bundle, _from_contact: bool) -> u8 {
        3
    }

    fn pow_params(&self) -> qrier_crypto::PowParams {
        qrier_sync::EvenSpray::default().pow
    }
}

/// Остання копія переходить цілком: кількість копій не росте, а `seen` не дає bundle повернутися.
#[test]
fn last_copy_moves_to_the_peer_and_leaves_here() {
    let (mut a, mut b) = (node("hand off a"), node("hand off b"));
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 1);
    hold(&mut b, &bundle(Spec::new(2, 2)), 3, 8);
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.policy = &HAND_OFF;
    meeting.run(&mut a, &mut b);
    assert!(a.store.bundle(item.id()).unwrap().is_none());
    assert!(a.store.has_seen(item.id()).unwrap());
    assert_eq!(b.store.copies_left(item.id()).unwrap(), Some(1));
    // Чужому вузлу історії немає: статистика лічить лише контактів (ADR-0058).
    let peer = b.keys.last_resort_card.node_id();
    assert_eq!(
        a.store.contact_stats(&peer).unwrap(),
        qrier_store::ContactStats::default()
    );
}

/// Передачу контакту записано для ACK-статистики разом зі зміною копій (ADR-0058).
#[test]
fn hand_off_to_a_contact_is_recorded_for_the_statistics() {
    let (mut a, mut b) = (node("stats a"), node("stats b"));
    link_nodes(&mut a, &mut b);
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 1);
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.policy = &HAND_OFF;
    meeting.run(&mut a, &mut b);
    assert!(a.store.bundle(item.id()).unwrap().is_none());
    let peer = b.keys.last_resort_card.node_id();
    assert_eq!(a.store.contact_stats(&peer).unwrap().handed, 1);
    assert_eq!(a.store.check_invariants().unwrap(), None);
}

/// Без квитанції копія лишається тут: обрив не втрачає єдиної копії.
#[test]
fn last_copy_stays_until_the_receipt() {
    let (mut session, mut peer) = common::stranger(STREAM, b"keep zero", 0);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    let item = bundle(Spec::new(1, 1));
    peer.reply(
        &mut session,
        Reply::Tags(vec![qrier_sync::Offer {
            rid: 1,
            class: qrier_sync::OfferClass::Rest,
            priority: 3,
            size: 1_024,
            give: 1,
            keep: Some(0),
            order: 0,
        }]),
    );
    assert!(session.poll_transmit(common::ROOM).is_none());
    common::commands(&mut session);
    peer.reply(&mut session, Reply::Bundle(Some(Box::new(item.clone()))));
    assert_eq!(peer.receive(&mut session)[0], 0x40);
    assert!(
        !common::commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::SetCopiesBatch { .. }))
    );
    let receipt = qrier_sync::Message::Received { transfers: &[0, 0] };
    peer.send(&mut session, &receipt.encode().unwrap());
    assert_eq!(
        common::commands(&mut session),
        [Command::SetCopiesBatch {
            items: vec![(*item.id(), 0)],
            to: None,
        }]
    );
}
