//! Розкриття контакту проти незалежного співрозмовника: слот обчислено тут прямо крейтом `hmac` (HMAC-SHA-256).
//! MAC не переноситься на інший лінк, а чужий не може його підробити.

mod common;

use common::{
    Established, LABEL, ROOM, STREAM, STREAM_LOW, TestRng, clone_keys, events, expect_abort,
    independent_hmac, independent_key, independent_slot, local_with, meet_responder, mirror,
    rekey_responder, reveal_message, revealed_contact, session_keys, up_to_reveal,
    up_to_reveal_initiator, vector, window_tags,
};
use qrier_crypto::NodeId;
use qrier_crypto::kdf::derive_key;
use qrier_sync::{AbortReason, Command, Event, Input, Message, Outcome, Reply, reveal_slot};

const NODE: u8 = 0x70;

/// Сесія зі справжнім контактом: фільтр співрозмовника містить її вихідні теги.
fn contact(seed: &[u8]) -> (Established, qrier_sync::SessionKeys) {
    let mut rng = TestRng::new(seed);
    let keys = session_keys(&mut rng, NODE);
    let tags = window_tags(&keys.send_tag_key);
    let local = local_with(vec![clone_keys(&keys)], Vec::new());
    (up_to_reveal(STREAM, seed, local, &tags, 0), keys)
}

/// Слот співрозмовника: для нього `send` є нашим `recv`.
fn slot_for(binding: &[u8], keys: &qrier_sync::SessionKeys) -> [u8; 16] {
    independent_slot(
        binding,
        0,
        keys.recv_tag_key.as_bytes(),
        keys.send_tag_key.as_bytes(),
    )
}

fn assert_not_revealed(setup: &mut Established) {
    assert_eq!(events(&mut setup.session), []);
    // Обмін оцінками лишився недоступним: співрозмовник є чужим.
    assert!(matches!(
        &common::commands(&mut setup.session)[..],
        [
            Command::TouchPeer { .. },
            Command::AckedProofs { limit: 255 },
            Command::ScanTags { .. }
        ]
    ));
    setup.peer.send(&mut setup.session, &[0x12, 0, 0]);
    expect_abort(&mut setup.session, &mut setup.peer, AbortReason::Malformed);
}

#[test]
fn right_slot_reveals_the_contact_and_matches_the_public_function() {
    let (mut setup, keys) = contact(b"right");
    let slot = slot_for(&setup.peer.binding, &keys);
    let binding: [u8; 32] = setup.peer.binding;
    assert_eq!(
        slot,
        reveal_slot(
            &binding,
            qrier_sync::Role::Initiator,
            keys.recv_tag_key.as_bytes(),
            keys.send_tag_key.as_bytes()
        )
    );
    let message = reveal_message(&mut setup.peer.rng, &[slot]);
    setup.peer.send(&mut setup.session, &message);
    assert_eq!(
        events(&mut setup.session),
        [Event::PeerRevealed { node: keys.peer }]
    );
}

#[test]
fn own_reveal_carries_a_slot_of_the_session_at_any_position() {
    let (setup, keys) = contact(b"own");
    // Сесія є відповідачем, роль 1; ключі з її боку.
    let expected = independent_slot(
        &setup.peer.binding,
        1,
        keys.send_tag_key.as_bytes(),
        keys.recv_tag_key.as_bytes(),
    );
    assert!(
        setup.own_reveal[1..]
            .as_chunks::<16>()
            .0
            .contains(&expected)
    );
}

/// MAC того самого парного ключа, але з іншим `handshake_hash`: інший лінк.
#[test]
fn slot_of_another_handshake_is_refused() {
    let (mut setup, keys) = contact(b"other hash");
    let mut other_hash = setup.peer.hash.clone();
    other_hash[0] ^= 1;
    let binding = independent_key(
        "qrier 2026-11-25 link-binding v1",
        &other_hash,
        &setup.peer.ss,
    );
    let slot = slot_for(&binding, &keys);
    let message = reveal_message(&mut setup.peer.rng, &[slot]);
    setup.peer.send(&mut setup.session, &message);
    assert_not_revealed(&mut setup);
}

/// Той самий `handshake_hash`, інший гібридний секрет: квантовий посередник без ключа ML-KEM.
#[test]
fn slot_of_another_hybrid_secret_is_refused() {
    let (mut setup, keys) = contact(b"other ss");
    let mut other_ss = setup.peer.ss.clone();
    other_ss[0] ^= 1;
    let binding = independent_key(
        "qrier 2026-11-25 link-binding v1",
        &setup.peer.hash,
        &other_ss,
    );
    let slot = slot_for(&binding, &keys);
    let message = reveal_message(&mut setup.peer.rng, &[slot]);
    setup.peer.send(&mut setup.session, &message);
    assert_not_revealed(&mut setup);
}

/// Чужий знає `node_id` контакту, але не парний ключ: нічого з цього не проходить.
#[test]
fn stranger_who_knows_only_the_node_id_cannot_forge_a_slot() {
    let node = NodeId::from_bytes([NODE; 32]);
    let (mut setup, _keys) = contact(b"forged");
    let binding = setup.peer.binding;
    let forged = [
        independent_slot(&binding, 0, node.as_bytes(), node.as_bytes()),
        independent_slot(&binding, 1, node.as_bytes(), node.as_bytes()),
        independent_slot(&binding, 0, node.as_bytes(), &[0; 32]),
        independent_slot(&binding, 0, &[0; 32], node.as_bytes()),
        derive_key("qrier 2026-11-25 reveal v1", &[&binding, node.as_bytes()])[..16]
            .try_into()
            .unwrap(),
        independent_hmac(node.as_bytes(), &[&binding])[..16]
            .try_into()
            .unwrap(),
        [0; 16],
        [0xff; 16],
    ];
    let message = reveal_message(&mut setup.peer.rng, &forged);
    setup.peer.send(&mut setup.session, &message);
    assert_not_revealed(&mut setup);
}

/// Власний `Reveal`, повернутий назад: роль у слоті інша.
#[test]
fn reflected_reveal_is_refused() {
    let (mut setup, _keys) = contact(b"reflected");
    let reflected = setup.own_reveal.clone();
    setup.peer.send(&mut setup.session, &reflected);
    assert_not_revealed(&mut setup);
}

/// Посередник із двома рукостисканнями пересилає `Reveal`. Ролі збігаються, парний ключ справжній,
/// відрізняється лише лінк, і слот не проходить.
#[test]
fn slot_relayed_through_a_second_handshake_is_refused() {
    let mut rng = TestRng::new(b"mitm");
    let alice = session_keys(&mut rng, NODE);
    let bob = mirror(&alice, NODE + 1);
    // Аліса є відповідачем на одному лінку, Боб ініціатором на другому.
    let left = up_to_reveal(
        STREAM,
        b"mitm left",
        local_with(vec![clone_keys(&alice)], Vec::new()),
        &window_tags(&alice.send_tag_key),
        0,
    );
    let mut right = up_to_reveal_initiator(
        b"mitm right",
        local_with(vec![clone_keys(&bob)], Vec::new()),
        &window_tags(&bob.send_tag_key),
    );
    assert_ne!(left.peer.binding, right.peer.binding);
    let relayed = left.own_reveal.clone();
    right.peer.send(&mut right.session, &relayed);
    assert_eq!(events(&mut right.session), []);

    // Контроль: той самий слот під `binding` другого лінка проходить, тобто різниця лише в ньому.
    let mut control = up_to_reveal_initiator(
        b"mitm right",
        local_with(vec![clone_keys(&bob)], Vec::new()),
        &window_tags(&bob.send_tag_key),
    );
    let slot = independent_slot(
        &control.peer.binding,
        1,
        alice.send_tag_key.as_bytes(),
        alice.recv_tag_key.as_bytes(),
    );
    let message = reveal_message(&mut control.peer.rng, &[slot]);
    control.peer.send(&mut control.session, &message);
    assert_eq!(
        events(&mut control.session),
        [Event::PeerRevealed { node: bob.peer }]
    );
}

/// Співрозмовник довів парний ключ, а цей вузол свого слота не надіслав: не взаємно.
#[test]
fn slot_without_our_own_slot_is_not_mutual() {
    let mut rng = TestRng::new(b"not mutual");
    let keys = session_keys(&mut rng, NODE);
    // Фільтр співрозмовника не містить наших вихідних тегів.
    let local = local_with(vec![clone_keys(&keys)], Vec::new());
    let mut setup = up_to_reveal(STREAM, b"not mutual", local, &[], 0);
    let slot = slot_for(&setup.peer.binding, &keys);
    let message = reveal_message(&mut setup.peer.rng, &[slot]);
    setup.peer.send(&mut setup.session, &message);
    assert_not_revealed(&mut setup);
}

#[test]
fn only_a_session_that_passes_the_filter_gets_a_slot() {
    let mut rng = TestRng::new(b"candidates");
    let (shown, hidden) = (session_keys(&mut rng, 1), session_keys(&mut rng, 2));
    let tags = window_tags(&shown.send_tag_key);
    let local = local_with(vec![clone_keys(&shown), clone_keys(&hidden)], Vec::new());
    let setup = up_to_reveal(STREAM, b"candidates", local, &tags, 0);
    let binding = setup.peer.binding;
    let slot_of = |keys: &qrier_sync::SessionKeys| {
        independent_slot(
            &binding,
            1,
            keys.send_tag_key.as_bytes(),
            keys.recv_tag_key.as_bytes(),
        )
    };
    let slots = setup.own_reveal[1..].as_chunks::<16>().0;
    assert!(slots.contains(&slot_of(&shown)));
    assert!(!slots.contains(&slot_of(&hidden)));
}

/// Лише 4 теги з 5 у фільтрі, якого б не бракувало: кандидатом сесія не стає.
#[test]
fn four_tags_of_five_are_not_enough() {
    for missing in 0..5 {
        let mut rng = TestRng::new(b"four of five");
        let keys = session_keys(&mut rng, NODE);
        let mut tags = window_tags(&keys.send_tag_key);
        tags.remove(missing);
        let local = local_with(vec![clone_keys(&keys)], Vec::new());
        let setup = up_to_reveal(STREAM, b"four of five", local, &tags, 0);
        let expected = independent_slot(
            &setup.peer.binding,
            1,
            keys.send_tag_key.as_bytes(),
            keys.recv_tag_key.as_bytes(),
        );
        assert!(
            !setup.own_reveal[1..]
                .as_chunks::<16>()
                .0
                .contains(&expected),
            "бракує тега {missing}"
        );
    }
}

/// Понад 8 кандидатів: лишаються найсвіжіші, довжина стала.
#[test]
fn only_the_eight_freshest_candidates_get_a_slot() {
    let mut rng = TestRng::new(b"eight");
    let sessions: Vec<_> = (0..10).map(|index| session_keys(&mut rng, index)).collect();
    let tags: Vec<[u8; 16]> = sessions
        .iter()
        .flat_map(|keys| window_tags(&keys.send_tag_key))
        .collect();
    let local = local_with(sessions.iter().map(clone_keys).collect(), Vec::new());
    let setup = up_to_reveal(STREAM, b"eight", local, &tags, 0);
    let binding = setup.peer.binding;
    let found: Vec<bool> = sessions
        .iter()
        .map(|keys| {
            let expected = independent_slot(
                &binding,
                1,
                keys.send_tag_key.as_bytes(),
                keys.recv_tag_key.as_bytes(),
            );
            setup.own_reveal[1..]
                .as_chunks::<16>()
                .0
                .contains(&expected)
        })
        .collect();
    assert_eq!(
        found,
        [true, true, true, true, true, true, true, true, false, false]
    );
}

#[test]
fn second_reveal_is_malformed() {
    let (mut session, mut peer, _keys) = revealed_contact(STREAM, b"second", Vec::new());
    let message = reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &message);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn reveal_before_hello_is_malformed() {
    let vector = vector();
    let (mut session, mut peer) = meet_responder(&vector, b"early");
    let data = local_with(Vec::new(), Vec::new());
    peer.reply(&mut session, Reply::Local(data));
    rekey_responder(&mut session, &mut peer);
    let message = reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &message);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn acks_before_the_reveal_are_malformed() {
    let local = local_with(Vec::new(), Vec::new());
    let mut setup = up_to_reveal(STREAM, b"early acks", local, &[], 0);
    let mut message = vec![0x20, 1];
    message.extend_from_slice(&[9; 32]);
    setup.peer.send(&mut setup.session, &message);
    expect_abort(&mut setup.session, &mut setup.peer, AbortReason::Malformed);
}

/// Таймаут до кінця `Reveal` є збоєм, а не `Flush`: записувати ще нічого (`docs/plan-sync.md` §5).
#[test]
fn timeout_before_the_reveal_fails_exactly_on_time() {
    for (caps, limit) in [(STREAM_LOW, 3_000), (STREAM, 10_000)] {
        let local = local_with(Vec::new(), Vec::new());
        let mut setup = up_to_reveal(caps, b"reveal time", local, &[], 0);
        setup
            .session
            .handle(Input::Tick { now_ms: limit - 1 }, &mut setup.peer.rng)
            .unwrap();
        assert_eq!(events(&mut setup.session), []);
        setup
            .session
            .handle(Input::Tick { now_ms: limit }, &mut setup.peer.rng)
            .unwrap();
        assert_eq!(
            events(&mut setup.session),
            [Event::Closed(Outcome::TimedOut)]
        );
        let plain = setup.peer.receive(&mut setup.session);
        assert_eq!(
            Message::decode(&plain).unwrap(),
            Message::Abort {
                reason: AbortReason::Internal
            }
        );
    }
}

/// Простій у `Exchange` закриває сесію без збою: записане лишається чинним.
#[test]
fn idle_after_the_reveal_closes_without_abort() {
    for (caps, limit) in [(STREAM_LOW, 3_000), (STREAM, 10_000)] {
        let (mut session, mut peer) = common::stranger(caps, b"idle", 0);
        session
            .handle(Input::Tick { now_ms: limit - 1 }, &mut peer.rng)
            .unwrap();
        assert_eq!(events(&mut session), []);
        session
            .handle(Input::Tick { now_ms: limit }, &mut peer.rng)
            .unwrap();
        assert_eq!(events(&mut session), [Event::Closed(Outcome::Idle)]);
        assert_eq!(session.poll_transmit(ROOM), None);
        assert!(session.is_closed());
    }
}

#[test]
fn the_meeting_is_recorded_under_the_label_of_the_link() {
    let (mut session, _peer, _keys) = revealed_contact(STREAM, b"label", Vec::new());
    let list = common::commands(&mut session);
    assert_eq!(list[0], Command::TouchPeer { peer: LABEL });
}
