//! Сесія проти незалежного співрозмовника: `snow` напряму, ключі з опублікованого вектора cacophony
//! для `Noise_XX_25519_ChaChaPoly_BLAKE2s`, виведення ключів і шифр записано в цьому файлі окремо.
//!
//! Сам вектор цілком, із зафіксованими ефемерними ключами обох сторін, перевіряє `qrier-crypto`
//! (`noise::tests::cacophony_vectors`). Сесія бере ефемерний ключ із `getrandom`, тому побайтово з
//! вектором збігається лише сторона `snow`. Цей файл доводить, що сесія говорить саме цим набором,
//! із цим `prologue` і порожніми payload, а rekey застосовує опублікований KDF і не скидає nonce.

mod common;

use common::{
    Peer, ROOM, STREAM, SUITE, TestRng, events, expect_abort, framed, hello_with, hex_of, key_of,
    local_with, meet_initiator, meet_responder, new_session, next_message, parse_hello, reference,
    rekey_initiator, rekey_responder, session_keys, vector,
};
use qrier_crypto::HybridKemSecretKey;
use qrier_sync::{AbortReason, Event, Input, Outcome, Reply, Role, Session};

fn local(rng: &mut TestRng) -> qrier_sync::Local {
    local_with(vec![session_keys(rng, 1)], Vec::new())
}

fn peer_hello(rng: &mut TestRng) -> Vec<u8> {
    let tags: Vec<[u8; 16]> = (0..5u8).map(|index| [index; 16]).collect();
    hello_with(rng, 3, &tags)
}

#[test]
fn responder_session_meets_an_independent_initiator_up_to_hello() {
    let vector = vector();
    let (mut session, mut peer) = meet_responder(&vector, b"responder");
    let data = local(&mut peer.rng);
    session
        .handle(Input::Reply(Reply::Local(data)), &mut peer.rng)
        .unwrap();
    let plain = rekey_responder(&mut session, &mut peer);
    let hello = parse_hello(&plain);
    assert_eq!(hello.filter.len(), 2048);

    let answer = peer_hello(&mut peer.rng);
    peer.send(&mut session, &answer);
    let [Event::HelloDone(summary)] = &events(&mut session)[..] else {
        panic!("очікувано HelloDone");
    };
    assert_eq!(summary.count_log2, 3);
    assert_eq!(session.violations(), 0);
}

#[test]
fn initiator_session_meets_an_independent_responder_up_to_hello() {
    let vector = vector();
    let (mut session, mut peer) = meet_initiator(&vector, b"initiator");
    let data = local(&mut peer.rng);
    session
        .handle(Input::Reply(Reply::Local(data)), &mut peer.rng)
        .unwrap();
    let plain = rekey_initiator(&mut session, &mut peer);
    assert_eq!(parse_hello(&plain).filter.len(), 2048);

    let answer = peer_hello(&mut peer.rng);
    peer.send(&mut session, &answer);
    assert!(matches!(&events(&mut session)[..], [Event::HelloDone(_)]));
}

/// Співрозмовник після rekey читає лише під новим ключем: старий не приймається.
#[test]
fn old_key_is_rejected_after_rekey() {
    let vector = vector();
    let (mut session, mut peer) = meet_responder(&vector, b"old key");
    let data = local(&mut peer.rng);
    session
        .handle(Input::Reply(Reply::Local(data)), &mut peer.rng)
        .unwrap();
    let secret = HybridKemSecretKey::generate(&mut peer.rng);
    let mut plain = vec![0x01];
    plain.extend_from_slice(&secret.public_key().to_bytes());
    peer.send(&mut session, &plain);
    let _ = next_message(&mut session);

    // `snow` усе ще на класичному ключі.
    let answer = peer_hello(&mut peer.rng);
    peer.send(&mut session, &answer);
    assert_eq!(session.violations(), 1);
    assert_eq!(events(&mut session), []);
}

#[test]
fn every_unexpected_message_during_rekey_is_malformed() {
    let vector = vector();
    let responder_cases: [&[u8]; 4] = [&[0x50], &[0x02], &[0x7f], &[0x51]];
    for plain in responder_cases {
        let (mut session, mut peer) = meet_responder(&vector, b"rekey case");
        peer.send(&mut session, plain);
        expect_abort(&mut session, &mut peer, AbortReason::Malformed);
    }
    // `PqResp` для відповідача правильної довжини теж не на своєму місці.
    let (mut session, mut peer) = meet_responder(&vector, b"pq resp");
    let mut plain = vec![0x02];
    plain.resize(1 + 1120, 1);
    peer.send(&mut session, &plain);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn initiator_refuses_a_second_pq_init() {
    let vector = vector();
    let (mut session, mut peer) = meet_initiator(&vector, b"pq init");
    let _ = peer.read(&next_message(&mut session));
    let mut plain = vec![0x01];
    let secret = HybridKemSecretKey::generate(&mut peer.rng);
    plain.extend_from_slice(&secret.public_key().to_bytes());
    peer.send(&mut session, &plain);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

/// Збій гібридного KEM на нульовому X25519 закриває зустріч: запасного режиму немає.
#[test]
fn invalid_kem_ciphertext_is_malformed() {
    let vector = vector();
    let (mut session, mut peer) = meet_initiator(&vector, b"bad ct");
    let _ = peer.read(&next_message(&mut session));
    let mut plain = vec![0x02];
    plain.resize(1 + 1120, 0);
    peer.send(&mut session, &plain);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn invalid_kem_key_is_malformed() {
    let vector = vector();
    let (mut session, mut peer) = meet_responder(&vector, b"bad ek");
    let mut plain = vec![0x01];
    plain.resize(1 + 1216, 0xff);
    peer.send(&mut session, &plain);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

/// Зустріч після rekey: `Hello` не на місці, другий і важкий фільтри.
fn established_for_hello(seed: &[u8]) -> (Session, Peer) {
    let vector = vector();
    let (mut session, mut peer) = meet_responder(&vector, seed);
    let data = local(&mut peer.rng);
    session
        .handle(Input::Reply(Reply::Local(data)), &mut peer.rng)
        .unwrap();
    rekey_responder(&mut session, &mut peer);
    (session, peer)
}

#[test]
fn other_message_instead_of_hello_is_malformed() {
    let (mut session, mut peer) = established_for_hello(b"instead");
    peer.send(&mut session, &[0x50]);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn heavy_filter_is_malformed() {
    let (mut session, mut peer) = established_for_hello(b"heavy");
    let mut hello = peer_hello(&mut peer.rng);
    // Фільтр починається після 11 байтів полів і 32 солі. Інвертований байт міняє вагу, лише якщо
    // в ньому не рівно 4 одиниці.
    let at = 43
        + hello[43..]
            .iter()
            .position(|byte| byte.count_ones() != 4)
            .unwrap();
    hello[at] ^= 0xff;
    peer.send(&mut session, &hello);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn second_hello_is_malformed() {
    let (mut session, mut peer) = established_for_hello(b"second");
    let hello = peer_hello(&mut peer.rng);
    peer.send(&mut session, &hello);
    assert!(matches!(&events(&mut session)[..], [Event::HelloDone(_)]));
    peer.send(&mut session, &hello);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn peer_abort_closes_without_an_answer() {
    let (mut session, mut peer) = established_for_hello(b"abort");
    peer.send(&mut session, &[0x51, 0x01]);
    assert_eq!(
        events(&mut session),
        [Event::Closed(Outcome::PeerAborted(AbortReason::Violations))]
    );
    assert_eq!(session.poll_transmit(ROOM), None);
    assert!(session.is_closed());
}

/// Payload рукостискання порожні: той самий набір із payload не приймається, бо інакше одне
/// рукостискання мало б кілька кодувань і місце для метаданих до rekey.
#[test]
fn handshake_payload_is_refused() {
    let vector = vector();
    let mut rng = TestRng::new(b"payload");
    let mut session = new_session(
        Role::Responder,
        STREAM,
        &key_of(&vector, "resp_static"),
        &mut rng,
    );
    let mut peer = reference(&vector, true);
    let mut wire = [0u8; 256];
    let written = peer.write_message(b"metadata", &mut wire).unwrap();
    session
        .handle(Input::Link(&framed(&wire[..written])), &mut rng)
        .unwrap();
    assert_eq!(events(&mut session), [Event::Closed(Outcome::Malformed)]);
    assert_eq!(session.poll_transmit(ROOM), None);
}

/// Інший `prologue`, тобто інша версія протоколу, не дає рукостискання.
#[test]
fn other_protocol_version_does_not_handshake() {
    let vector = vector();
    let mut rng = TestRng::new(b"version");
    let mut session = new_session(
        Role::Initiator,
        STREAM,
        &key_of(&vector, "init_static"),
        &mut rng,
    );
    let mut peer = snow::Builder::new(SUITE.parse().unwrap())
        .local_private_key(&hex_of(&vector, "resp_static"))
        .unwrap()
        .prologue(&[2, 0, 0, 0])
        .unwrap()
        .build_responder()
        .unwrap();
    let mut wire = [0u8; 256];
    let mut payload = [0u8; 256];
    let first = next_message(&mut session);
    peer.read_message(&first, &mut payload).unwrap();
    let written = peer.write_message(&[], &mut wire).unwrap();
    session
        .handle(Input::Link(&framed(&wire[..written])), &mut rng)
        .unwrap();
    assert_eq!(events(&mut session), [Event::Closed(Outcome::Malformed)]);
}
