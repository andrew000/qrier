//! Звіряння сховищ: фільтр за `seen`, стала вага, межі, сканування на справжньому сховищі.

mod common;

use common::{
    BLE, Meeting, NOW, STREAM, STREAM_LOW, Spec, bundle, commands, events, expect_abort,
    independent_tagged, label, node, node_with, proof, stranger,
};
use qrier_store::{Incoming, Limits, Store};
use qrier_sync::{
    AbortReason, Command, EvenSpray, Event, Filter, LinkClass, Offer, OfferClass, RECONCILE_HASHES,
    Reply, execute, reconcile_capacity,
};

fn accept(store: &mut Store, seed: u64) -> qrier_bundle::Bundle {
    let item = bundle(Spec::new(seed, seed));
    store
        .accept(
            &Incoming {
                bundle: &item,
                priority: 2,
                copies: 2,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
    item
}

fn half(len: usize) -> Vec<u8> {
    let mut bits = vec![0u8; len];
    bits[..len / 2].fill(0xff);
    bits
}

fn reconcile(log2_bytes: u8, bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    out.extend_from_slice(&[5; 32]);
    out.push(log2_bytes);
    out.extend_from_slice(bits);
    out
}

/// A вже бачив X і Y, але більше їх не тримає: X доставлено, Y витіснено. B має X, Y і новий Z.
/// Фільтр будується за `seen`, тому B пропонує лише Z, а A нічого не отримає вдруге.
#[test]
fn delivered_and_evicted_bundles_are_not_offered_again() {
    // Квота чужих 8 bundle по 1 KiB на файлі 4 МіБ не дасть витіснити за одну спробу, тому межа мала.
    let limits = Limits {
        foreign_percent: 1,
        peer_divisor: 1,
        tombstone_rows: None,
    };
    let (mut a, mut b) = (node_with("rec a", limits), node("rec b"));
    let delivered = accept(&mut a.store, 1);
    let evicted = accept(&mut a.store, 2);
    assert!(a.store.apply_acks(&[proof(1)], NOW).is_ok());
    assert!(a.store.bundle(delivered.id()).unwrap().is_none());
    let mut filler = 100;
    while a.store.bundle(evicted.id()).unwrap().is_some() {
        filler += 1;
        accept(&mut a.store, filler);
        assert!(filler < 200, "витіснення не сталося");
    }
    assert!(a.store.has_seen(delivered.id()).unwrap());
    assert!(a.store.has_seen(evicted.id()).unwrap());

    // У B ті самі, але з іншими секретами доказів: докази A не мають видалити їх у B.
    let held: Vec<_> = (0..3u64)
        .map(|index| match index {
            0 => delivered.clone(),
            1 => evicted.clone(),
            _ => bundle(Spec::new(50, 50)),
        })
        .collect();
    for item in &held {
        b.store
            .accept(
                &Incoming {
                    bundle: item,
                    priority: 2,
                    copies: 2,
                    source: label(2),
                },
                NOW,
            )
            .unwrap();
    }

    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);

    // Доказ X видалив його в B ще до звіряння (С2), тому B лишились Y і Z.
    assert!(b.store.bundle(delivered.id()).unwrap().is_none());
    assert!(b.store.bundle(evicted.id()).unwrap().is_some());
    assert!(meeting.events_b.contains(&Event::RelayOffer { count: 1 }));
    // На лінку лише Z. Квота A заповнена, тому він може дістати відмову, але вибір правильний.
    assert_eq!(meeting.b.stats().transfer, 1_069);
}

/// Те, що співрозмовник уже бачив, не пропонується навіть без доказу.
#[test]
fn bundle_the_peer_has_seen_is_not_offered() {
    let (mut a, mut b) = (node("alone a"), node("alone b"));
    let seen = accept(&mut a.store, 1);
    let held = accept(&mut b.store, 1);
    assert_eq!(seen.id(), held.id());
    let fresh = accept(&mut b.store, 2);
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert!(meeting.events_b.contains(&Event::RelayOffer { count: 1 }));
    // A не має нічого, чого B ще не бачив.
    assert!(meeting.events_a.contains(&Event::RelayOffer { count: 0 }));
    assert!(a.store.bundle(fresh.id()).unwrap().is_some());
}

#[test]
fn offer_goes_both_ways() {
    let (mut a, mut b) = (node("ways a"), node("ways b"));
    let in_a = accept(&mut a.store, 1);
    let in_b = accept(&mut b.store, 2);
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.run(&mut a, &mut b);
    assert!(a.store.bundle(in_b.id()).unwrap().is_some());
    assert!(b.store.bundle(in_a.id()).unwrap().is_some());
}

/// Порожнє сховище співрозмовника нічого не надішле: фільтр лише забрав би контакт.
#[test]
fn no_filter_goes_to_a_peer_with_an_empty_store() {
    let (mut a, mut b) = (node("empty a"), node("empty b"));
    accept(&mut a.store, 1);
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert_eq!(meeting.a.stats().reconcile, 0);
    assert!(meeting.b.stats().reconcile > 0);
    assert!(meeting.events_a.contains(&Event::RelayOffer { count: 1 }));
}

/// Bundle `no_relay` ретранслятору не пропонуються, навіть якщо їх немає у фільтрі.
#[test]
fn no_relay_bundles_are_not_offered() {
    let mut b = node("no relay");
    let mut spec = Spec::new(1, 1);
    spec.no_relay = true;
    let item = bundle(spec);
    b.store
        .accept(
            &Incoming {
                bundle: &item,
                priority: 2,
                copies: 2,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
    let plain = accept(&mut b.store, 2);
    let filter = Filter::parse(&[5; 32], &half(64), RECONCILE_HASHES).unwrap();
    let hidden = b.store.relay_meta(item.id()).unwrap().unwrap().rid;
    let reply = execute(
        &mut b.store,
        Command::ScanRelay {
            filter,
            limit: 10,
            peer_is_contact: false,
            link: LinkClass::High,
        },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::RelayOffer(offers) = reply else {
        panic!("очікувано RelayOffer");
    };
    assert!(offers.iter().all(|offer| offer.rid != hidden));
    assert!(offers.len() <= 1);
    let _ = plain;
}

/// Понад межу лишаються найновіші.
#[test]
fn offer_keeps_the_newest_up_to_its_limit() {
    let mut b = node("offer limit");
    let mut items = Vec::new();
    for index in 0..4u64 {
        let mut spec = Spec::new(index + 1, index + 1);
        spec.created_at = NOW - 3_600 * (10 - index);
        let item = bundle(spec);
        b.store
            .accept(
                &Incoming {
                    bundle: &item,
                    priority: 2,
                    copies: 2,
                    source: label(1),
                },
                NOW,
            )
            .unwrap();
        items.push(item);
    }
    // Порожній фільтр зі сталою вагою: елементи можуть випадково збігтись, тому відбір рівний 4
    // лише за фільтра, що їх не містить; сіль підібрано тестом нижче.
    let mut salt = [0u8; 32];
    let filter = loop {
        let filter = Filter::parse(&salt, &half(64), RECONCILE_HASHES).unwrap();
        if items.iter().all(|item| !filter.contains(item.id())) {
            break filter;
        }
        salt[0] += 1;
    };
    let reply = execute(
        &mut b.store,
        Command::ScanRelay {
            filter,
            limit: 2,
            peer_is_contact: false,
            link: LinkClass::High,
        },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::RelayOffer(offers) = reply else {
        panic!("очікувано RelayOffer");
    };
    let rids: Vec<i64> = offers.iter().map(|offer| offer.rid).collect();
    let expected =
        [items[3].id(), items[2].id()].map(|id| b.store.relay_meta(id).unwrap().unwrap().rid);
    assert_eq!(rids, expected);
}

/// Фільтр містить `seen` від найновіших: старші за межу не входять.
#[test]
fn seen_ids_stop_at_the_limit() {
    let mut a = node("seen limit");
    for seed in 1..=5 {
        accept(&mut a.store, seed);
    }
    let reply = execute(
        &mut a.store,
        Command::SeenIds { limit: 3 },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::SeenIds(ids) = reply else {
        panic!("очікувано SeenIds");
    };
    assert_eq!(ids.len(), 3);
}

/// Довжина фільтра залежить від кількості лише степенями двійки.
#[test]
fn filter_length_follows_the_seen_count() {
    let (mut session, mut peer) = stranger(STREAM, b"length", 3);
    assert!(
        commands(&mut session).contains(&Command::AckedProofs { limit: 255 }),
        "докази йдуть першими"
    );
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    assert!(matches!(
        &commands(&mut session)[..],
        [Command::SeenIds { limit }] if *limit as usize == reconcile_capacity(15)
    ));
    let ids = vec![[1u8; 32]; reconcile_capacity(6) + 1];
    peer.reply(&mut session, Reply::SeenIds(ids));
    let plain = peer.receive(&mut session);
    assert_eq!(plain[33], 7);
    assert_eq!(plain.len(), 34 + 128);
}

#[test]
fn seen_ids_are_requested_up_to_the_class_limit() {
    let (mut session, mut peer) = stranger(STREAM_LOW, b"class", 3);
    let _ = commands(&mut session);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    assert_eq!(commands(&mut session), [Command::SeenIds { limit: 2_064 }]);
}

#[test]
fn right_weight_is_scanned() {
    let (mut session, mut peer) = stranger(STREAM, b"right", 0);
    let _ = commands(&mut session);
    peer.send(&mut session, &reconcile(6, &half(64)));
    let list = commands(&mut session);
    assert!(matches!(
        &list[..],
        [Command::ScanRelay {
            limit: 16_384,
            link: LinkClass::High,
            ..
        }]
    ));
    assert_eq!(session.violations(), 0);
}

/// Фільтр із самих одиниць робив би кожен bundle «відомим», із самих нулів віддавав би все сховище,
/// а відхилення на один біт видавало б кількість елементів. Усе це формат: `Abort(Malformed)`.
#[test]
fn every_wrong_weight_is_malformed() {
    let mut one_more = half(64);
    one_more[63] = 1;
    let mut one_less = half(64);
    one_less[0] = 0xfe;
    for bits in [vec![0xff; 64], vec![0; 64], one_more, one_less] {
        let (mut session, mut peer) = stranger(STREAM, b"weight", 0);
        let _ = commands(&mut session);
        peer.send(&mut session, &reconcile(6, &bits));
        assert_eq!(commands(&mut session), []);
        expect_abort(&mut session, &mut peer, AbortReason::Malformed);
    }
}

#[test]
fn length_limit_of_the_class_is_exact() {
    let (mut session, mut peer) = stranger(STREAM_LOW, b"low ok", 0);
    let _ = commands(&mut session);
    peer.send(&mut session, &reconcile(12, &half(4_096)));
    assert_eq!(commands(&mut session).len(), 1);

    let (mut session, mut peer) = stranger(STREAM_LOW, b"low big", 0);
    peer.send(&mut session, &reconcile(13, &half(8_192)));
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);

    let (mut session, mut peer) = stranger(STREAM, b"high", 0);
    let _ = commands(&mut session);
    peer.send(&mut session, &reconcile(15, &half(32_768)));
    assert_eq!(commands(&mut session).len(), 1);
}

#[test]
fn second_filter_is_malformed() {
    let (mut session, mut peer) = stranger(STREAM, b"second", 0);
    peer.send(&mut session, &reconcile(6, &half(64)));
    peer.send(&mut session, &reconcile(6, &half(64)));
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn offer_is_kept_and_reported() {
    let (mut session, mut peer) = stranger(STREAM, b"offer", 0);
    let offer = |rid| Offer {
        rid,
        class: OfferClass::Rest,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: Some(1),
        order: 0,
    };
    peer.reply(&mut session, Reply::RelayOffer(vec![offer(1), offer(2)]));
    assert_eq!(events(&mut session), [Event::RelayOffer { count: 2 }]);
}

#[test]
fn store_failure_closes_with_abort() {
    let (mut session, mut peer) = stranger(STREAM, b"failed", 0);
    peer.reply(&mut session, Reply::Failed);
    expect_abort(&mut session, &mut peer, AbortReason::Internal);
}

/// Фільтр із точним складом: усі перші `k − 1` індексів елемента встановлено, а останній ні.
fn missing_last_index(k: usize, bytes: usize, item: &[u8]) -> ([u8; 32], Vec<u8>) {
    let mask = bytes * 8 - 1;
    for attempt in 0u8..=255 {
        let salt = [attempt; 32];
        let mut stream =
            independent_tagged("qrier 2026-11-25 filter v1", &[&salt, item, &[0]]).to_vec();
        stream.extend_from_slice(&independent_tagged(
            "qrier 2026-11-25 filter v1",
            &[&salt, item, &[1]],
        ));
        stream.truncate(k * 4);
        let positions: Vec<usize> = stream
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word) as usize & mask)
            .collect();
        let last = positions[k - 1];
        if positions[..k - 1].contains(&last) {
            continue;
        }
        let mut bits = vec![0u8; bytes];
        for position in &positions[..k - 1] {
            bits[position / 8] |= 1 << (position % 8);
        }
        let mut ones: usize = bits.iter().map(|byte| byte.count_ones() as usize).sum();
        for position in 0..bytes * 8 {
            if ones == bytes * 4 {
                break;
            }
            if position != last && bits[position / 8] & (1 << (position % 8)) == 0 {
                bits[position / 8] |= 1 << (position % 8);
                ones += 1;
            }
        }
        return (salt, bits);
    }
    panic!("сіль не знайдено");
}

/// Звіряння справді читає 11 індексів за опублікованим визначенням: без останнього елемент не проходить.
#[test]
fn reconcile_reads_all_eleven_indices() {
    let item = [0x42u8; 32];
    let (salt, bits) = missing_last_index(11, 64, &item);
    let (mut session, mut peer) = stranger(STREAM, b"eleven", 0);
    let _ = commands(&mut session);
    let mut message = vec![0x30];
    message.extend_from_slice(&salt);
    message.push(6);
    message.extend_from_slice(&bits);
    peer.send(&mut session, &message);
    let list = commands(&mut session);
    let [Command::ScanRelay { filter, .. }] = &list[..] else {
        panic!("очікувано ScanRelay");
    };
    assert!(!filter.contains(&item));
}

/// `Hello` читає 10 індексів: без останнього тег не проходить, а всі 10 проходять.
#[test]
fn hello_filter_reads_all_ten_indices() {
    let tag = [0x42u8; 16];
    let (salt, bits) = missing_last_index(10, 2048, &tag);
    let vector = common::vector();
    let (mut session, mut peer) = common::meet_responder(&vector, b"ten");
    peer.reply(
        &mut session,
        Reply::Local(common::local_with(Vec::new(), Vec::new())),
    );
    common::rekey_responder(&mut session, &mut peer);
    let mut message = vec![0x10, 0, 0];
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&salt);
    message.extend_from_slice(&bits);
    peer.send(&mut session, &message);
    assert!(!session.peer_filter().unwrap().contains(&tag));
}

/// Сканування контакта чекає його оцінок: інакше політика рішала б без цієї зустрічі (ADR-0051).
#[test]
fn relay_scan_of_a_contact_waits_for_the_estimates() {
    let (mut session, mut peer, _) = common::revealed_contact(STREAM, b"wait", Vec::new());
    commands(&mut session);
    peer.send(&mut session, &reconcile(6, &half(64)));
    assert!(
        !commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::ScanRelay { .. }))
    );
    peer.send(&mut session, &[0x13, 0, 0]);
    assert!(events(&mut session).contains(&Event::ProphetReceived(Vec::new())));
    assert!(commands(&mut session).iter().any(|command| matches!(
        command,
        Command::ScanRelay {
            peer_is_contact: true,
            ..
        }
    )));
}

/// Оцінки вже є: чекати нічого.
#[test]
fn relay_scan_after_the_estimates_goes_at_once() {
    let (mut session, mut peer, _) = common::revealed_contact(STREAM, b"no wait", Vec::new());
    commands(&mut session);
    peer.send(&mut session, &[0x13, 0, 0]);
    peer.send(&mut session, &reconcile(6, &half(64)));
    assert!(
        commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::ScanRelay { .. }))
    );
}

/// `Done` без оцінок: їх уже не буде, тому сканування не чекає вічно.
#[test]
fn done_without_estimates_releases_the_relay_scan() {
    let (mut session, mut peer, _) = common::revealed_contact(STREAM, b"done wait", Vec::new());
    commands(&mut session);
    peer.send(&mut session, &reconcile(6, &half(64)));
    assert!(
        !commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::ScanRelay { .. }))
    );
    peer.send(&mut session, &[0x50]);
    assert!(
        commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::ScanRelay { .. }))
    );
}

/// Чужий не надсилає оцінок, тому його сканування не чекає.
/// Сканування несе клас лінка цієї сесії: політика вирішує за бюджетом контакту (ADR-0050).
#[test]
fn relay_scan_carries_the_class_of_the_session_link() {
    for caps in [STREAM, STREAM_LOW] {
        let (mut session, mut peer) = stranger(caps, b"scan class", 0);
        let _ = commands(&mut session);
        peer.send(&mut session, &reconcile(12, &half(4_096)));
        let scans = commands(&mut session);
        assert!(
            matches!(scans.as_slice(), [Command::ScanRelay { link, .. }] if *link == caps.class)
        );
    }
}

#[test]
fn relay_scan_of_a_stranger_does_not_wait() {
    let (mut session, mut peer) = stranger(STREAM, b"stranger scan", 0);
    commands(&mut session);
    peer.send(&mut session, &reconcile(6, &half(64)));
    assert!(commands(&mut session).iter().any(|command| matches!(
        command,
        Command::ScanRelay {
            peer_is_contact: false,
            ..
        }
    )));
}
