//! Обмін оцінками PRoPHET: лише між взаємно розкритими контактами і лише для спільних контактів.

mod common;

use common::{
    BLE, Meeting, NOW, STREAM, STREAM_LOW, commands, events, expect_abort, independent_prefix,
    link_nodes, node, node_keys, revealed_contact, stranger,
};
use qrier_crypto::NodeId;
use qrier_store::PROPHET_GAMMA_PER_HOUR;
use qrier_sync::{AbortReason, Command, Event, Message, Reply};

fn id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn prefixes(binding: &[u8], nodes: &[NodeId]) -> Vec<u8> {
    let count = u16::try_from(nodes.len()).unwrap();
    let mut out = vec![0x12];
    out.extend_from_slice(&count.to_le_bytes());
    for node in nodes {
        out.extend_from_slice(&independent_prefix(binding, node));
    }
    out
}

fn estimates(events: &[Event]) -> Vec<(NodeId, f32)> {
    events
        .iter()
        .find_map(|event| match event {
            Event::ProphetReceived(list) => Some(list.clone()),
            _ => None,
        })
        .expect("оцінок не отримано")
}

/// У кожного власні контакти, один спільний: кожен бачить оцінку іншого лише для нього.
#[test]
fn estimates_cross_only_for_common_contacts() {
    let (mut a, mut b) = (node("prophet a"), node("prophet b"));
    link_nodes(&mut a, &mut b);
    let (only_a, common, only_b, silent) = (
        node_keys(b"only a"),
        node_keys(b"common"),
        node_keys(b"only b"),
        node_keys(b"silent"),
    );
    for card in [
        &only_a.last_resort_card,
        &common.last_resort_card,
        &silent.last_resort_card,
    ] {
        a.store.add_contact(card, NOW).unwrap();
    }
    for card in [
        &only_b.last_resort_card,
        &common.last_resort_card,
        &silent.last_resort_card,
    ] {
        b.store.add_contact(card, NOW).unwrap();
    }
    a.store.set_prophet(&only_a.me.node_id(), 0.9, NOW).unwrap();
    a.store
        .set_prophet(&common.me.node_id(), 0.75, NOW)
        .unwrap();
    b.store.set_prophet(&only_b.me.node_id(), 0.5, NOW).unwrap();
    b.store
        .set_prophet(&common.me.node_id(), 0.25, NOW)
        .unwrap();
    // `silent` спільний, але оцінки ні в кого немає.

    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);

    assert!(meeting.events_a.contains(&Event::PeerRevealed {
        node: b.keys.me.node_id()
    }));
    assert!(meeting.events_b.contains(&Event::PeerRevealed {
        node: a.keys.me.node_id()
    }));
    let from_b = estimates(&meeting.events_a);
    let from_a = estimates(&meeting.events_b);
    let gamma = PROPHET_GAMMA_PER_HOUR;
    let expected_from_a = a
        .store
        .prophet(&common.me.node_id(), gamma, NOW)
        .unwrap()
        .unwrap() as f32;
    assert_eq!(from_a, [(common.me.node_id(), expected_from_a)]);
    let expected_from_b = b
        .store
        .prophet(&common.me.node_id(), gamma, NOW)
        .unwrap()
        .unwrap() as f32;
    assert_eq!(from_b, [(common.me.node_id(), expected_from_b)]);
}

/// Чужий нічого не дізнається: ні контактів, ні оцінок.
#[test]
fn strangers_exchange_neither_contacts_nor_estimates() {
    let (mut a, mut b) = (node("stranger a"), node("stranger b"));
    let shared = node_keys(b"shared");
    for store in [&mut a.store, &mut b.store] {
        store.add_contact(&shared.last_resort_card, NOW).unwrap();
        store.set_prophet(&shared.me.node_id(), 0.5, NOW).unwrap();
    }
    let mut meeting = Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    for list in [&meeting.events_a, &meeting.events_b] {
        assert!(!list.iter().any(|event| matches!(
            event,
            Event::PeerRevealed { .. } | Event::ProphetReceived(_)
        )));
    }
    assert_eq!(meeting.a.stats().contacts + meeting.b.stats().contacts, 0);
}

#[test]
fn contacts_from_a_stranger_are_malformed() {
    let (mut session, mut peer) = stranger(STREAM, b"stranger contacts", 0);
    let message = prefixes(&peer.binding, &[id(1)]);
    peer.send(&mut session, &message);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn prophet_from_a_stranger_is_malformed() {
    let (mut session, mut peer) = stranger(STREAM, b"stranger prophet", 0);
    peer.send(&mut session, &[0x13, 0, 0]);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

/// Контакт просить оцінки за випадковими префіксами й за вузлом, якого цей вузол не знає: список
/// спільних порожній, тому оцінка третьої особи не виходить навіть за її наявності в таблиці.
#[test]
fn unknown_prefixes_give_no_estimates() {
    let known = id(1);
    let (mut session, mut peer, keys) = revealed_contact(STREAM, b"unknown", vec![known]);
    let _ = commands(&mut session);
    let mut message = prefixes(&peer.binding, &[id(2), id(3)]);
    message[3] ^= 1;
    peer.send(&mut session, &message);
    assert_eq!(
        commands(&mut session),
        [Command::ProphetShared { common: Vec::new() }]
    );
    let _ = keys;
}

/// Префікс прив'язано до лінка: старий список із попередньої зустрічі нічого не дає.
#[test]
fn prefix_from_another_link_gives_no_estimates() {
    let known = id(1);
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"old link", vec![known]);
    let _ = commands(&mut session);
    let mut other = peer.binding;
    other[0] ^= 1;
    let message = prefixes(&other, &[known]);
    peer.send(&mut session, &message);
    assert_eq!(
        commands(&mut session),
        [Command::ProphetShared { common: Vec::new() }]
    );
}

/// Спільний контакт за чесним префіксом: відповідь містить лише його, під префіксом цього лінка.
#[test]
fn answer_carries_only_the_common_contact_under_this_link_prefix() {
    let (common_node, own_node) = (id(1), id(2));
    let (mut session, mut peer, _keys) =
        revealed_contact(STREAM, b"answer", vec![common_node, own_node]);
    let sent = peer.receive(&mut session);
    let Message::Contacts { prefixes: listed } = Message::decode(&sent).unwrap() else {
        panic!("очікувано Contacts");
    };
    // Сесія сама показує лише префікси, які нічого не значать без `node_id`.
    assert_eq!(listed.len(), 2 * 8);
    let _ = commands(&mut session);
    let message = prefixes(&peer.binding, &[common_node, id(9)]);
    peer.send(&mut session, &message);
    assert_eq!(
        commands(&mut session),
        [Command::ProphetShared {
            common: vec![common_node]
        }]
    );
    peer.reply(&mut session, Reply::Prophet(vec![(common_node, 0.5)]));
    let answer = peer.receive(&mut session);
    let Message::Prophet { entries } = Message::decode(&answer).unwrap() else {
        panic!("очікувано Prophet");
    };
    let mut expected = independent_prefix(&peer.binding, &common_node).to_vec();
    expected.extend_from_slice(&0.5f32.to_le_bytes());
    assert_eq!(entries, &expected[..]);
}

/// Обмеження, яке треба знати: хто вже знає чужий `node_id` і є контактом, може перевірити його
/// присутність у контактах цього вузла. Встановити спільні контакти без PSI інакше не можна.
#[test]
fn contact_that_already_knows_a_node_id_can_test_it() {
    let third = id(1);
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"probe", vec![third]);
    let _ = commands(&mut session);
    let message = prefixes(&peer.binding, &[third]);
    peer.send(&mut session, &message);
    assert_eq!(
        commands(&mut session),
        [Command::ProphetShared {
            common: vec![third]
        }]
    );
}

#[test]
fn second_contacts_is_malformed() {
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"second", Vec::new());
    peer.send(&mut session, &[0x12, 0, 0]);
    peer.send(&mut session, &[0x12, 0, 0]);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn contact_limit_is_exact_per_class() {
    for (caps, limit) in [(STREAM_LOW, 64u16), (STREAM, 512)] {
        let (mut session, mut peer, _keys) = revealed_contact(caps, b"limit", Vec::new());
        let mut message = vec![0x12];
        message.extend_from_slice(&limit.to_le_bytes());
        message.resize(3 + usize::from(limit) * 8, 7);
        peer.send(&mut session, &message);
        assert_eq!(events(&mut session), []);

        let (mut session, mut peer, _keys) = revealed_contact(caps, b"limit", Vec::new());
        let mut message = vec![0x12];
        message.extend_from_slice(&(limit + 1).to_le_bytes());
        message.resize(3 + (usize::from(limit) + 1) * 8, 7);
        peer.send(&mut session, &message);
        expect_abort(&mut session, &mut peer, AbortReason::Malformed);
    }
}

/// Сесія надсилає щонайбільше межу класу, а самого співрозмовника у списку немає.
#[test]
fn sent_list_respects_the_class_and_leaves_out_the_peer() {
    let contacts: Vec<NodeId> = (0..=100u8).map(|byte| id(byte + 1)).collect();
    let (mut session, mut peer, keys) = revealed_contact(STREAM_LOW, b"sent", {
        let mut list = vec![NodeId::from_bytes([0x70; 32])];
        list.extend_from_slice(&contacts);
        list
    });
    let sent = peer.receive(&mut session);
    let Message::Contacts { prefixes: listed } = Message::decode(&sent).unwrap() else {
        panic!("очікувано Contacts");
    };
    assert_eq!(listed.len(), 64 * 8);
    let own = independent_prefix(&peer.binding, &keys.peer);
    assert!(!listed.as_chunks::<8>().0.contains(&own));
}

fn prophet_entry(prefix: [u8; 8], p: f32) -> Vec<u8> {
    let mut out = vec![0x13, 1, 0];
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&p.to_le_bytes());
    out
}

/// Оцінка для префікса, якого цей вузол не надсилав, не приймається: так не підсунути чужий контакт.
#[test]
fn estimate_for_a_prefix_we_did_not_send_is_malformed() {
    let known = id(1);
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"foreign", vec![known]);
    let message = prophet_entry(independent_prefix(&peer.binding, &id(2)), 0.5);
    peer.send(&mut session, &message);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn estimate_for_our_prefix_reaches_the_caller_once() {
    let known = id(1);
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"once", vec![known]);
    let message = prophet_entry(independent_prefix(&peer.binding, &known), 0.5);
    peer.send(&mut session, &message);
    assert_eq!(
        events(&mut session),
        [Event::ProphetReceived(vec![(known, 0.5)])]
    );
    peer.send(&mut session, &message);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

/// Сам співрозмовник не є спільним контактом, навіть якщо є в контактах: про нього все й так відомо.
#[test]
fn the_peer_itself_is_never_a_common_contact() {
    let own = id(0x70);
    let (mut session, mut peer, keys) = revealed_contact(STREAM, b"itself", vec![own]);
    assert_eq!(keys.peer, own);
    let _ = commands(&mut session);
    let message = prefixes(&peer.binding, &[own]);
    peer.send(&mut session, &message);
    assert_eq!(
        commands(&mut session),
        [Command::ProphetShared { common: Vec::new() }]
    );
}
