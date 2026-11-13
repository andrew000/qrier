//! Докази доставки: невідомий доказ, квоти на сесію, рух між сховищами.

mod common;

use common::{
    BLE, Meeting, NOW, STREAM, STREAM_LOW, Spec, TestRng, Text, bundle, commands,
    deliver_first_text, events, initiate, label, link_nodes, node, node_keys, proof,
    revealed_contact, seal_text, stranger,
};
use qrier_store::{AckResult, Incoming};
use qrier_sync::{
    CONTACT_PROOFS, Command, EvenSpray, Event, MAX_VIOLATIONS, Outcome, Reply, STRANGER_PROOFS,
    execute,
};

fn acks(count: usize, start: u64) -> Vec<u8> {
    let mut out = vec![0x20, u8::try_from(count).unwrap()];
    for index in 0..count as u64 {
        out.extend_from_slice(&proof(start + index).to_bytes());
    }
    out
}

fn accept(store: &mut qrier_store::Store, seed: u64) -> qrier_bundle::Bundle {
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

/// Невідомий доказ нічого не видаляє і не повідомляє про доставку. Запис `acked` з'являється, бо ця
/// властивість потрібна за ADR-0021: bundle може прийти пізніше за свій ACK, тому решта стану лишається
/// побайтово тим самим.
#[test]
fn unknown_proof_changes_nothing_except_its_own_acked_row() {
    let mut a = node("ack unknown");
    let item = accept(&mut a.store, 1);
    let before = a.store.snapshot().unwrap();

    let reply = execute(
        &mut a.store,
        Command::ApplyAcks {
            proofs: vec![proof(99)],
        },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::AcksApplied { applied, result } = reply else {
        panic!("очікувано AcksApplied");
    };
    assert_eq!(applied, 1);
    assert_eq!(result, AckResult::default());

    let mut after = a.store.snapshot().unwrap();
    assert_eq!(after.acked.len(), before.acked.len() + 1);
    after.acked.clone_from(&before.acked);
    assert_eq!(after, before);
    assert!(a.store.bundle(item.id()).unwrap().is_some());
    assert_eq!(a.store.check_invariants().unwrap(), None);
}

/// Той самий доказ сесією: подія каже, що видалено нічого, а порушення від одного доказу немає.
#[test]
fn unknown_proof_through_a_session_is_harmless() {
    let (mut session, mut peer) = stranger(STREAM, b"unknown", 0);
    let _ = commands(&mut session);
    peer.send(&mut session, &acks(1, 99));
    assert_eq!(
        commands(&mut session),
        [Command::ApplyAcks {
            proofs: vec![proof(99)]
        }]
    );
    peer.reply(
        &mut session,
        Reply::AcksApplied {
            applied: 1,
            result: AckResult::default(),
        },
    );
    assert_eq!(
        events(&mut session),
        [Event::AcksApplied {
            removed: 0,
            own_acked: Vec::new()
        }]
    );
    assert_eq!(session.violations(), 0);
}

fn applied_of(list: &[Command]) -> usize {
    list.iter()
        .map(|command| match command {
            Command::ApplyAcks { proofs } => proofs.len(),
            other => panic!("неочікувана команда {other:?}"),
        })
        .sum()
}

#[test]
fn stranger_quota_is_exact_and_excess_is_dropped_with_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"stranger quota", 0);
    let _ = commands(&mut session);
    peer.send(&mut session, &acks(255, 1_000));
    assert_eq!(applied_of(&commands(&mut session)), 255);
    assert_eq!(session.violations(), 0);

    // 256-й ще проходить, а 257-й уже ні.
    peer.send(&mut session, &acks(2, 2_000));
    assert_eq!(applied_of(&commands(&mut session)), 1);
    assert_eq!(session.violations(), 1);

    peer.send(&mut session, &acks(1, 3_000));
    assert_eq!(commands(&mut session), []);
    assert_eq!(session.violations(), 2);
    assert_eq!(STRANGER_PROOFS, 256);
}

#[test]
fn contact_quota_is_exact() {
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"contact quota", Vec::new());
    let _ = commands(&mut session);
    let mut total = 0;
    for batch in 0..16 {
        peer.send(&mut session, &acks(255, 10_000 + batch * 255));
        total += applied_of(&commands(&mut session));
    }
    assert_eq!(total, 4_080);
    assert_eq!(session.violations(), 0);
    peer.send(&mut session, &acks(17, 50_000));
    assert_eq!(applied_of(&commands(&mut session)), 16);
    assert_eq!(session.violations(), 1);
    assert_eq!(CONTACT_PROOFS, 4_096);
}

/// Чесний ретранслятор теж надсилає докази без дії, тому межа дає одне порушення на сесію, а решта
/// доказів уже не застосовується: потік вигаданих доказів не витісняє `seen` (ADR-0033).
#[test]
fn idle_proofs_cost_one_violation_and_stop_further_proofs() {
    for (contact, limit) in [(false, 64u32), (true, 1_024)] {
        let (mut session, mut peer) = if contact {
            let (session, peer, _keys) = revealed_contact(STREAM, b"idle contact", Vec::new());
            (session, peer)
        } else {
            stranger(STREAM, b"idle stranger", 0)
        };
        let _ = commands(&mut session);
        let quiet = |applied| Reply::AcksApplied {
            applied,
            result: AckResult::default(),
        };
        peer.reply(&mut session, quiet(limit as usize));
        assert_eq!(session.violations(), 0);
        peer.reply(&mut session, quiet(1));
        assert_eq!(session.violations(), 1);
        peer.reply(&mut session, quiet(100));
        assert_eq!(session.violations(), 1);
        peer.send(&mut session, &acks(1, 7));
        assert_eq!(commands(&mut session), []);
        assert_eq!(session.violations(), 1);
        assert!(!session.is_closed());
    }
}

#[test]
fn proofs_that_removed_bundles_are_not_idle() {
    let (mut session, mut peer) = stranger(STREAM, b"useful", 0);
    let _ = commands(&mut session);
    peer.reply(
        &mut session,
        Reply::AcksApplied {
            applied: 200,
            result: AckResult {
                own_acked: Vec::new(),
                removed: 200,
            },
        },
    );
    assert_eq!(session.violations(), 0);
}

/// Вісім повідомлень понад квоту означають бан, а не нескінченний потік.
#[test]
fn repeated_excess_ends_in_a_ban() {
    let (mut session, mut peer) = stranger(STREAM, b"ban", 0);
    let _ = commands(&mut session);
    peer.send(&mut session, &acks(255, 1));
    peer.send(&mut session, &acks(1, 500));
    for _ in 0..MAX_VIOLATIONS {
        if session.is_closed() {
            break;
        }
        peer.send(&mut session, &acks(1, 600));
    }
    // Докази, прийняті до бану, записуються, і лише тоді сесія закривається.
    common::FakeStore::default().serve(&mut session, &mut common::TestRng::new(b"serve"));
    let list = events(&mut session);
    assert!(list.contains(&Event::PeerBanned));
    assert!(list.contains(&Event::Closed(Outcome::Violations)));
}

/// Доказ іде між справжніми сховищами: у кур'єра зникає bundle і лишається запис, власник дізнається.
#[test]
fn proofs_travel_between_stores() {
    let (mut a, mut b) = (node("acks a"), node("acks b"));
    let item = accept(&mut b.store, 1);
    let own = bundle(Spec::new(2, 2));
    assert!(b.store.queue_own(&own, 2, NOW).unwrap());
    a.store.apply_acks(&[proof(1), proof(2)], NOW).unwrap();

    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);

    assert!(b.store.bundle(item.id()).unwrap().is_none());
    assert!(b.store.bundle(own.id()).unwrap().is_none());
    assert!(meeting.events_b.contains(&Event::AcksApplied {
        removed: 2,
        own_acked: vec![*own.id()]
    }));
    assert_eq!(b.store.snapshot().unwrap().acked.len(), 2);
    assert_eq!(meeting.b.violations(), 0);
    assert_eq!(meeting.a.violations(), 0);
}

/// Чесний вузол не перевищує чужої межі: у сховищі доказів більше, ніж можна надіслати чужому.
#[test]
fn honest_node_sends_a_stranger_no_more_than_one_message_of_proofs() {
    let (mut a, mut b) = (node("many a"), node("many b"));
    let proofs: Vec<_> = (1..=300).map(proof).collect();
    a.store.apply_acks(&proofs, NOW).unwrap();
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    let applied: u64 = (b.store.snapshot().unwrap().acked.len()) as u64;
    assert_eq!(applied, 255);
    assert_eq!(meeting.b.violations(), 1, "усі 255 без дії: одне порушення");
    assert_eq!(common::outcome(&meeting.events_b), Some(Outcome::Completed));
}

/// Контакту на широкому лінку докази йдуть кількома повідомленнями.
#[test]
fn contact_on_a_wide_link_gets_several_messages() {
    let (mut a, mut b) = (node("wide a"), node("wide b"));
    link_nodes(&mut a, &mut b);
    let proofs: Vec<_> = (1..=300).map(proof).collect();
    a.store.apply_acks(&proofs, NOW).unwrap();
    let mut meeting = Meeting::new(&a, &b, STREAM);
    meeting.run(&mut a, &mut b);
    assert!(
        b.store.snapshot().unwrap().acked.len() >= 300,
        "усі докази дійшли"
    );
    assert_eq!(meeting.b.violations(), 0);
}

/// На вузькому лінку контакту теж одне повідомлення: частку контакту обмежить розклад передачі.
#[test]
fn contact_on_a_narrow_link_gets_one_message() {
    let (mut session, _peer, _keys) = revealed_contact(STREAM_LOW, b"narrow", Vec::new());
    let list = commands(&mut session);
    assert!(list.contains(&Command::AckedProofs { limit: 255 }));
}

/// Зустріч записується під міткою лінка: квоти сховища й очищення покладаються на цей рядок.
#[test]
fn meeting_is_recorded_in_the_store_under_the_link_label() {
    let (mut a, mut b) = (node("touch a"), node("touch b"));
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    for (store, label) in [(&a.store, [1u8; 16]), (&b.store, [2u8; 16])] {
        let peers = store.snapshot().unwrap().peers;
        assert!(
            peers
                .iter()
                .any(|peer| peer.label.as_deref() == Some(&label[..])
                    && peer.last_seen == NOW as i64),
            "{peers:?}"
        );
    }
}

/// Контакти: спершу співрозмовники сесій, далі картки, кожен один раз.
#[test]
fn local_lists_session_peers_then_cards_once_each() {
    let (mut a, mut b) = (node("list a"), node("list b"));
    link_nodes(&mut a, &mut b);
    let (card_only, b_node) = (node_keys(b"card only"), b.keys.me.node_id());
    let reply = execute(
        &mut a.store,
        Command::LoadLocal { limit: 10 },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::Local(local) = reply else {
        panic!("очікувано Local");
    };
    assert_eq!(local.contacts, [b_node]);
    a.store.add_contact(&b.keys.last_resort_card, NOW).unwrap();
    a.store
        .add_contact(&card_only.last_resort_card, NOW)
        .unwrap();
    let reply = execute(
        &mut a.store,
        Command::LoadLocal { limit: 10 },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::Local(local) = reply else {
        panic!("очікувано Local");
    };
    assert_eq!(local.contacts, [b_node, card_only.me.node_id()]);
    assert_eq!(local.sessions.len(), 1);
    assert_eq!(local.sessions[0].peer, b_node);
    assert_eq!(local.now, NOW);
}

/// Сесія відкритого запиту не потрапляє до локальних даних зустрічі (рішення власника 2026-11-13,
/// ADR-0085, п. 10): ні до сесій фільтра `Hello` і розкриття, ні до контактів для обміну оцінками.
/// Прийняття запиту її вмикає.
#[test]
fn local_leaves_out_the_session_of_an_open_request() {
    let (a, mut b) = (node("open a"), node("open b"));
    let mut rng = TestRng::new(b"open request");
    let mut session = initiate(&a.keys.me, &b.keys.last_resort_card, &mut rng);
    let text = Text {
        lamport: 1,
        sent_at: NOW,
        secret: 5_000,
        body: b"hi",
    };
    let first = seal_text(&mut session, text, NOW, &mut rng);
    deliver_first_text(&mut b.store, &first, &b.keys.tag_key, NOW).unwrap();
    let a_node = a.keys.me.node_id();
    let load = |store: &mut qrier_store::Store| {
        let reply = execute(
            store,
            Command::LoadLocal { limit: 10 },
            &EvenSpray::default(),
            NOW,
        )
        .unwrap();
        let Reply::Local(local) = reply else {
            panic!("очікувано Local");
        };
        (local.sessions, local.contacts)
    };
    let (sessions, contacts) = load(&mut b.store);
    assert!(sessions.is_empty(), "сесія запиту не дає тегів");
    assert!(contacts.is_empty());
    b.store.accept_request(&a_node, NOW).unwrap();
    let (sessions, contacts) = load(&mut b.store);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].peer, a_node);
    assert_eq!(contacts, [a_node]);
}
