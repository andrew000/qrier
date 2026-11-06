//! Сесія проти незалежного співрозмовника: `snow` напряму, ключі з опублікованого вектора cacophony
//! для `Noise_XX_25519_ChaChaPoly_BLAKE2s`, виведення ключів і шифр записано в цьому файлі окремо.
//!
//! Сам вектор цілком, із зафіксованими ефемерними ключами обох сторін, перевіряє `qrier-crypto`
//! (`noise::tests::cacophony_vectors`). Сесія бере ефемерний ключ із `getrandom`, тому побайтово з
//! вектором збігається лише сторона `snow`. Цей файл доводить, що сесія говорить саме цим набором,
//! із цим `prologue` і порожніми payload, а rekey застосовує опублікований KDF і не скидає nonce.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use qrier_crypto::{HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, LinkKey, TagKey};
use qrier_sync::{
    AbortReason, Event, Filter, FilterClass, Framing, Hello, Input, LinkCaps, LinkClass, Local,
    Message, Outcome, Reply, Role, Session, Summary,
};
use serde_json::Value;

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const SUITE: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// `protocol_version = 1`, `transport_id = 0`, обидва LE.
const PROLOGUE: [u8; 4] = [1, 0, 0, 0];
const NOW: u64 = 1_800_000_000;
const CAPS: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::High,
    transport_id: 0,
};

fn vector() -> Value {
    let document: Value = serde_json::from_str(include_str!(
        "../../qrier-crypto/tests/vectors/noise-cacophony.json"
    ))
    .unwrap();
    document["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["protocol_name"] == SUITE)
        .unwrap()
        .clone()
}

fn hex_of(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

fn key_of(value: &Value, name: &str) -> [u8; 32] {
    hex_of(value, name).try_into().unwrap()
}

/// `snow` із ключами вектора, але з `prologue` протоколу зустрічі.
fn reference(vector: &Value, initiator: bool) -> snow::HandshakeState {
    let (static_key, ephemeral) = if initiator {
        (
            hex_of(vector, "init_static"),
            hex_of(vector, "init_ephemeral"),
        )
    } else {
        (
            hex_of(vector, "resp_static"),
            hex_of(vector, "resp_ephemeral"),
        )
    };
    let builder = snow::Builder::new(SUITE.parse().unwrap())
        .local_private_key(&static_key)
        .unwrap()
        .prologue(&PROLOGUE)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&ephemeral);
    if initiator {
        builder.build_initiator().unwrap()
    } else {
        builder.build_responder().unwrap()
    }
}

fn local(rng: &mut TestRng) -> Local {
    Local {
        recipient_keys: vec![TagKey::generate(rng)],
        first_contact: TagKey::generate(rng),
        summary: Summary {
            count: 0,
            oldest_created_at: None,
            newest_created_at: None,
        },
        now: NOW,
    }
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

/// Одне повідомлення сесії за опублікованим форматом потоку.
fn next_message(session: &mut Session) -> Vec<u8> {
    let wire = session
        .poll_transmit(70_000)
        .expect("сесія мала що надіслати");
    let len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
    assert_eq!(wire.len(), 2 + len);
    wire[2..].to_vec()
}

/// Незалежне виведення за специфікацією: BLAKE3 у режимі `derive_key`, вхід `handshake_hash ‖ ss`.
fn independent_key(context: &str, hash: &[u8], ss: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(context)
        .update(hash)
        .update(ss)
        .finalize()
        .as_bytes()
}

/// Незалежне шифрування транспорту Noise: nonce з 4 нульових байтів і `n` у LE, порожній AD.
fn independent_open(key: &[u8; 32], n: u64, sealed: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(nonce), sealed)
        .expect("шифротекст під виведеним ключем")
}

/// Незалежний співрозмовник після rekey.
struct Peer {
    transport: snow::TransportState,
    hash: Vec<u8>,
    /// Секрет, якщо `snow` є ініціатором rekey.
    kem: Option<HybridKemSecretKey>,
    rng: TestRng,
}

impl Peer {
    fn send(&mut self, session: &mut Session, plain: &[u8]) {
        let mut sealed = vec![0u8; plain.len() + 16];
        let written = self.transport.write_message(plain, &mut sealed).unwrap();
        session
            .handle(Input::Link(&framed(&sealed[..written])), &mut self.rng)
            .unwrap();
    }

    fn read(&mut self, sealed: &[u8]) -> Vec<u8> {
        let mut plain = vec![0u8; sealed.len()];
        let read = self.transport.read_message(sealed, &mut plain).unwrap();
        plain.truncate(read);
        plain
    }

    fn rekey(&mut self, ss: &[u8]) -> ([u8; 32], [u8; 32]) {
        let k_i = independent_key("qrier 2026-11-06 link-rekey i2r v1", &self.hash, ss);
        let k_r = independent_key("qrier 2026-11-06 link-rekey r2i v1", &self.hash, ss);
        self.transport.rekey_manually(Some(&k_i), Some(&k_r));
        (k_i, k_r)
    }
}

/// Сесія-відповідач проти `snow`-ініціатора до кінця рукостискання.
fn meet_responder(vector: &Value, seed: &[u8]) -> (Session, Peer) {
    let mut rng = TestRng::new(seed);
    let mut session = Session::new(
        Role::Responder,
        CAPS,
        &LinkKey::from_bytes(&key_of(vector, "resp_static")),
        0,
    )
    .unwrap();
    let mut peer = reference(vector, true);
    let mut wire = [0u8; 256];
    let mut payload = [0u8; 256];

    let written = peer.write_message(&[], &mut wire).unwrap();
    assert_eq!(written, 32);
    // До першого ключа Noise повідомлення є відкритим `e`: це початок першого повідомлення вектора.
    let published = hex_of(&vector["messages"][0], "ciphertext");
    assert_eq!(&wire[..32], &published[..32]);
    session
        .handle(Input::Link(&framed(&wire[..32])), &mut rng)
        .unwrap();

    let second = next_message(&mut session);
    assert_eq!(second.len(), 96);
    assert_eq!(peer.read_message(&second, &mut payload).unwrap(), 0);
    let responder_static = LinkKey::from_bytes(&key_of(vector, "resp_static"));
    assert_eq!(peer.get_remote_static().unwrap(), responder_static.public());

    let written = peer.write_message(&[], &mut wire).unwrap();
    assert_eq!(written, 64);
    session
        .handle(Input::Link(&framed(&wire[..64])), &mut rng)
        .unwrap();

    let hash = peer.get_handshake_hash().to_vec();
    (
        session,
        Peer {
            transport: peer.into_transport_mode().unwrap(),
            hash,
            kem: None,
            rng,
        },
    )
}

/// Сесія-ініціатор проти `snow`-відповідача до кінця рукостискання.
fn meet_initiator(vector: &Value, seed: &[u8]) -> (Session, Peer) {
    let rng = TestRng::new(seed);
    let mut session = Session::new(
        Role::Initiator,
        CAPS,
        &LinkKey::from_bytes(&key_of(vector, "init_static")),
        0,
    )
    .unwrap();
    let mut peer = reference(vector, false);
    let mut rng = rng;
    let mut wire = [0u8; 256];
    let mut payload = [0u8; 256];

    let first = next_message(&mut session);
    assert_eq!(first.len(), 32);
    assert_eq!(peer.read_message(&first, &mut payload).unwrap(), 0);
    let written = peer.write_message(&[], &mut wire).unwrap();
    assert_eq!(written, 96);
    session
        .handle(Input::Link(&framed(&wire[..96])), &mut rng)
        .unwrap();

    let third = next_message(&mut session);
    assert_eq!(third.len(), 64);
    assert_eq!(peer.read_message(&third, &mut payload).unwrap(), 0);
    let initiator_static = LinkKey::from_bytes(&key_of(vector, "init_static"));
    assert_eq!(peer.get_remote_static().unwrap(), initiator_static.public());

    let hash = peer.get_handshake_hash().to_vec();
    (
        session,
        Peer {
            transport: peer.into_transport_mode().unwrap(),
            hash,
            kem: None,
            rng,
        },
    )
}

/// `snow`-ініціатор надсилає `PqInit` і читає `PqResp`; повертає шифротекст наступного повідомлення
/// сесії ще до заміни ключів на боці `snow`.
fn rekey_responder(session: &mut Session, peer: &mut Peer) -> Vec<u8> {
    let secret = HybridKemSecretKey::generate(&mut peer.rng);
    let mut plain = vec![0x01];
    plain.extend_from_slice(&secret.public_key().to_bytes());
    peer.kem = Some(secret);
    peer.send(session, &plain);

    let sealed = next_message(session);
    let answer = peer.read(&sealed);
    assert_eq!(answer.len(), 1 + 1120);
    assert_eq!(answer[0], 0x02);
    let ct = HybridCiphertext::from_bytes(&answer[1..]).unwrap();
    let ss = peer.kem.take().unwrap().decapsulate(&ct).unwrap();
    let ss = ss.as_bytes().to_vec();
    let (_, k_r) = peer.rekey(&ss);

    // Локальні дані вже є, тож `Hello` іде одразу. Nonce не скинуто: `PqResp` мав `n = 0`.
    let hello = next_message(session);
    let independent = independent_open(&k_r, 1, &hello);
    assert_eq!(peer.read(&hello), independent);
    independent
}

/// `snow`-відповідач читає `PqInit`, відповідає `PqResp`, міняє ключі.
fn rekey_initiator(session: &mut Session, peer: &mut Peer) -> Vec<u8> {
    let sealed = next_message(session);
    let init = peer.read(&sealed);
    assert_eq!(init.len(), 1 + 1216);
    assert_eq!(init[0], 0x01);
    let ek = HybridKemPublicKey::from_bytes(&init[1..]).unwrap();
    let (ct, ss) = ek.encapsulate(&mut peer.rng).unwrap();
    let mut plain = vec![0x02];
    plain.extend_from_slice(&ct.to_bytes());
    peer.send(session, &plain);
    let ss = ss.as_bytes().to_vec();
    let (k_i, _) = peer.rekey(&ss);

    // Для ініціатора `PqInit` мав `n = 0`.
    let hello = next_message(session);
    let independent = independent_open(&k_i, 1, &hello);
    assert_eq!(peer.read(&hello), independent);
    independent
}

fn parse_hello(plain: &[u8]) -> Hello<'_> {
    let Message::Hello(hello) = Message::decode(plain).unwrap() else {
        panic!("очікувано Hello");
    };
    hello
}

fn peer_hello(rng: &mut TestRng) -> Vec<u8> {
    let tags: Vec<[u8; 16]> = (0..5u8).map(|index| [index; 16]).collect();
    let (filter, _) = Filter::build(
        FilterClass::K2.bytes(),
        10,
        tags.iter().map(<[u8; 16]>::as_slice),
        rng,
    )
    .unwrap();
    Message::Hello(Hello {
        count_log2: 3,
        newest_hour: 11,
        oldest_hour: 10,
        filter_salt: filter.salt(),
        filter: filter.bits(),
    })
    .encode()
    .unwrap()
}

fn events(session: &mut Session) -> Vec<Event> {
    core::iter::from_fn(|| session.poll_event()).collect()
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

fn expect_abort(session: &mut Session, peer: &mut Peer, reason: AbortReason) {
    assert_eq!(events(session), [Event::Closed(Outcome::Malformed)]);
    let sealed = next_message(session);
    let plain = peer.read(&sealed);
    assert_eq!(Message::decode(&plain).unwrap(), Message::Abort { reason });
    assert!(session.is_closed());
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
    assert_eq!(session.poll_transmit(70_000), None);
    assert!(session.is_closed());
}

/// Payload рукостискання порожні: той самий набір із payload не приймається, бо інакше одне
/// рукостискання мало б кілька кодувань і місце для метаданих до rekey.
#[test]
fn handshake_payload_is_refused() {
    let vector = vector();
    let mut rng = TestRng::new(b"payload");
    let mut session = Session::new(
        Role::Responder,
        CAPS,
        &LinkKey::from_bytes(&key_of(&vector, "resp_static")),
        0,
    )
    .unwrap();
    let mut peer = reference(&vector, true);
    let mut wire = [0u8; 256];
    let written = peer.write_message(b"metadata", &mut wire).unwrap();
    session
        .handle(Input::Link(&framed(&wire[..written])), &mut rng)
        .unwrap();
    assert_eq!(events(&mut session), [Event::Closed(Outcome::Malformed)]);
    assert_eq!(session.poll_transmit(70_000), None);
}

/// Інший `prologue`, тобто інша версія протоколу, не дає рукостискання.
#[test]
fn other_protocol_version_does_not_handshake() {
    let vector = vector();
    let mut rng = TestRng::new(b"version");
    let mut session = Session::new(
        Role::Initiator,
        CAPS,
        &LinkKey::from_bytes(&key_of(&vector, "init_static")),
        0,
    )
    .unwrap();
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
