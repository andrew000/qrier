//! Спільне для наскрізних тестів: незалежний співрозмовник на `snow` і зустріч двох сховищ.

#![allow(dead_code, unused_imports)]

use std::sync::LazyLock;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use qrier_bundle::{Bundle, BundleParams, Envelope, Flags, Kind, SizeClass, pad};
use qrier_crypto::kdf::derive_key;
use qrier_crypto::tags::DestTag;
use qrier_crypto::{
    Epoch, HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, IdentityKeys, LinkKey, NodeId,
    Session as Ratchet, TagKey,
};
use qrier_store::{Incoming, Limits, Outgoing, PeerLabel, ProfileDir, Store, StoreError};
use qrier_sync::{
    Chunk, Command, EvenSpray, Event, Filter, FilterClass, Framing, Hello, Input,
    LOW_CONTACT_BYTES, LinkCaps, LinkClass, Local, Message, Policy, Reply, Role, Session,
    SessionKeys, Summary, execute,
};
use serde_json::Value;

#[path = "../../../qrier-store/tests/common/mod.rs"]
pub mod store_common;

pub use store_common::{
    KEY_A, KEY_B, Keys, NOW, Spec, TempDir, TestRng, Text, bundle, deliver_first_text, initiate,
    label, node_keys, proof, seal_text,
};

pub const SUITE: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
/// `protocol_version = 2`, `transport_id = 0`, обидва LE.
pub const PROLOGUE: [u8; 4] = [2, 0, 0, 0];
pub const STREAM: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::High,
    transport_id: 0,
};
pub const STREAM_LOW: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::Low {
        contact_bytes: LOW_CONTACT_BYTES,
    },
    transport_id: 0,
};
pub const BLE: LinkCaps = LinkCaps {
    framing: Framing::Frames { mtu: 509 },
    class: LinkClass::Low {
        contact_bytes: LOW_CONTACT_BYTES,
    },
    transport_id: 0,
};
pub const ROOM: usize = 70_000;
pub const LABEL: PeerLabel = PeerLabel([9; 16]);

pub fn vector() -> Value {
    let document: Value = serde_json::from_str(include_str!(
        "../../../qrier-crypto/tests/vectors/noise-cacophony.json"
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

pub fn hex_of(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

pub fn key_of(value: &Value, name: &str) -> [u8; 32] {
    hex_of(value, name).try_into().unwrap()
}

/// `snow` із ключами вектора, але з `prologue` протоколу зустрічі.
pub fn reference(vector: &Value, initiator: bool) -> snow::HandshakeState {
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

pub fn session_keys(rng: &mut TestRng, peer: u8) -> SessionKeys {
    SessionKeys {
        peer: NodeId::from_bytes([peer; 32]),
        send_tag_key: TagKey::generate(rng),
        recv_tag_key: TagKey::generate(rng),
    }
}

pub fn clone_keys(keys: &SessionKeys) -> SessionKeys {
    SessionKeys {
        peer: keys.peer,
        send_tag_key: TagKey::from_bytes(keys.send_tag_key.as_bytes()),
        recv_tag_key: TagKey::from_bytes(keys.recv_tag_key.as_bytes()),
    }
}

/// Та сама розмова з іншого боку.
pub fn mirror(keys: &SessionKeys, peer: u8) -> SessionKeys {
    SessionKeys {
        peer: NodeId::from_bytes([peer; 32]),
        send_tag_key: TagKey::from_bytes(keys.recv_tag_key.as_bytes()),
        recv_tag_key: TagKey::from_bytes(keys.send_tag_key.as_bytes()),
    }
}

pub fn local_with(sessions: Vec<SessionKeys>, contacts: Vec<NodeId>) -> Local {
    Local {
        sessions,
        contacts,
        summary: Summary {
            count: 0,
            oldest_created_at: None,
            newest_created_at: None,
        },
        now: NOW,
    }
}

pub fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

/// Одне повідомлення сесії за опублікованим форматом потоку.
pub fn next_message(session: &mut Session) -> Vec<u8> {
    let wire = session
        .poll_transmit(ROOM)
        .expect("сесія мала що надіслати");
    let len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
    assert_eq!(wire.len(), 2 + len);
    wire[2..].to_vec()
}

/// Незалежне виведення за специфікацією крейтом `hkdf`: `HKDF-SHA-256(salt = handshake_hash, ikm = ss,
/// info = context)`.
pub fn independent_key(context: &str, hash: &[u8], ss: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(hash), ss)
        .expand(context.as_bytes(), &mut out)
        .unwrap();
    out
}

/// Незалежний HMAC-SHA-256 крейтом `hmac`.
pub fn independent_hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{KeyInit, Mac};
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).unwrap();
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Незалежний слот розкриття: `HMAC(binding, «reveal» ‖ role ‖ send ‖ recv)[0..16]`.
pub fn independent_slot(binding: &[u8], role: u8, send: &[u8], recv: &[u8]) -> [u8; 16] {
    independent_hmac(
        binding,
        &[b"qrier 2026-11-25 reveal v1", &[role], send, recv],
    )[..16]
        .try_into()
        .unwrap()
}

/// Незалежний префікс контакту: `HMAC(binding, «contact» ‖ node_id)[0..8]`.
pub fn independent_prefix(binding: &[u8], node: &NodeId) -> [u8; 8] {
    independent_hmac(binding, &[b"qrier 2026-11-25 contact v1", node.as_bytes()])[..8]
        .try_into()
        .unwrap()
}

/// Незалежний тегований SHA-256 у стилі BIP-340 крейтом `sha2`.
pub fn independent_tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    let tag = sha2::Sha256::digest(tag.as_bytes());
    let mut hasher = sha2::Sha256::new();
    hasher.update(tag);
    hasher.update(tag);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Незалежне шифрування транспорту Noise: nonce з 4 нульових байтів і `n` у LE, порожній AD.
pub fn independent_open(key: &[u8; 32], n: u64, sealed: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(nonce), sealed)
        .expect("шифротекст під виведеним ключем")
}

/// Незалежний співрозмовник після рукостискання.
pub struct Peer {
    pub transport: snow::TransportState,
    pub hash: Vec<u8>,
    pub ss: Vec<u8>,
    pub binding: [u8; 32],
    pub kem: Option<HybridKemSecretKey>,
    pub rng: TestRng,
}

impl Peer {
    pub fn send(&mut self, session: &mut Session, plain: &[u8]) {
        let mut sealed = vec![0u8; plain.len() + 16];
        let written = self.transport.write_message(plain, &mut sealed).unwrap();
        session
            .handle(Input::Link(&framed(&sealed[..written])), &mut self.rng)
            .unwrap();
    }

    pub fn read(&mut self, sealed: &[u8]) -> Vec<u8> {
        let mut plain = vec![0u8; sealed.len()];
        let read = self.transport.read_message(sealed, &mut plain).unwrap();
        plain.truncate(read);
        plain
    }

    /// Наступне повідомлення сесії, розшифроване.
    pub fn receive(&mut self, session: &mut Session) -> Vec<u8> {
        let sealed = next_message(session);
        self.read(&sealed)
    }

    pub fn rekey(&mut self, ss: &[u8]) -> ([u8; 32], [u8; 32]) {
        let k_i = independent_key("qrier 2026-11-25 link-i2r v1", &self.hash, ss);
        let k_r = independent_key("qrier 2026-11-25 link-r2i v1", &self.hash, ss);
        self.binding = independent_key("qrier 2026-11-25 link-binding v1", &self.hash, ss);
        self.ss = ss.to_vec();
        self.transport.rekey_manually(Some(&k_i), Some(&k_r));
        (k_i, k_r)
    }

    pub fn reply(&mut self, session: &mut Session, reply: Reply) {
        session.handle(Input::Reply(reply), &mut self.rng).unwrap();
    }
}

pub fn new_session(role: Role, caps: LinkCaps, key: &[u8; 32], rng: &mut TestRng) -> Session {
    Session::new(
        role,
        caps,
        &LinkKey::from_bytes(key),
        LABEL,
        TagKey::generate(rng),
        0,
    )
    .unwrap()
}

/// Сесія-відповідач проти `snow`-ініціатора до кінця рукостискання.
pub fn meet_responder_on(caps: LinkCaps, vector: &Value, seed: &[u8]) -> (Session, Peer) {
    let mut rng = TestRng::new(seed);
    let mut session = new_session(
        Role::Responder,
        caps,
        &key_of(vector, "resp_static"),
        &mut rng,
    );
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
            ss: Vec::new(),
            binding: [0; 32],
            kem: None,
            rng,
        },
    )
}

pub fn meet_responder(vector: &Value, seed: &[u8]) -> (Session, Peer) {
    meet_responder_on(STREAM, vector, seed)
}

/// Сесія-ініціатор проти `snow`-відповідача до кінця рукостискання.
pub fn meet_initiator(vector: &Value, seed: &[u8]) -> (Session, Peer) {
    let mut rng = TestRng::new(seed);
    let mut session = new_session(
        Role::Initiator,
        STREAM,
        &key_of(vector, "init_static"),
        &mut rng,
    );
    let mut peer = reference(vector, false);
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
            ss: Vec::new(),
            binding: [0; 32],
            kem: None,
            rng,
        },
    )
}

/// `snow`-ініціатор надсилає `PqInit`, читає `PqResp`, міняє ключі; далі перше повідомлення сесії під
/// новим ключем. Nonce не скинуто: `PqResp` мав `n = 0`.
pub fn rekey_responder(session: &mut Session, peer: &mut Peer) -> Vec<u8> {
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

    let hello = next_message(session);
    let independent = independent_open(&k_r, 1, &hello);
    assert_eq!(peer.read(&hello), independent);
    independent
}

/// `snow`-відповідач читає `PqInit`, відповідає `PqResp`, міняє ключі. Для ініціатора `PqInit` мав `n = 0`.
pub fn rekey_initiator(session: &mut Session, peer: &mut Peer) -> Vec<u8> {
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

    let hello = next_message(session);
    let independent = independent_open(&k_i, 1, &hello);
    assert_eq!(peer.read(&hello), independent);
    independent
}

pub fn parse_hello(plain: &[u8]) -> Hello<'_> {
    let Message::Hello(hello) = Message::decode(plain).unwrap() else {
        panic!("очікувано Hello");
    };
    hello
}

/// `Hello` незалежного співрозмовника: фільтр містить ці теги.
pub fn hello_with(rng: &mut TestRng, count_log2: u8, tags: &[[u8; 16]]) -> Vec<u8> {
    let (filter, _) = Filter::build(
        FilterClass::K2.bytes(),
        10,
        tags.iter().map(<[u8; 16]>::as_slice),
        rng,
    )
    .unwrap();
    Message::Hello(Hello {
        count_log2,
        newest_hour: if count_log2 == 0 { 0 } else { 11 },
        oldest_hour: if count_log2 == 0 { 0 } else { 10 },
        filter_salt: filter.salt(),
        filter: filter.bits(),
    })
    .encode()
    .unwrap()
}

pub fn window_tags(key: &TagKey) -> Vec<[u8; 16]> {
    qrier_sync::recognition_window(key, Epoch::from_unix(NOW))
        .iter()
        .map(|tag| *tag.as_bytes())
        .collect()
}

pub fn events(session: &mut Session) -> Vec<Event> {
    core::iter::from_fn(|| session.poll_event()).collect()
}

pub fn commands(session: &mut Session) -> Vec<Command> {
    core::iter::from_fn(|| session.poll_command()).collect()
}

/// Межа кроків одного циклу сесії в тестах: кадрів, команд і проходів разом.
pub const MAX_STEPS: u32 = 10_000;

/// Лічильник кроків: сесія, що не зупиняється, валить тест за секунди, а не за таймаутом.
#[derive(Debug, Default)]
pub struct Steps(u32);

impl Steps {
    /// Рахує крок. Панікує, якщо цикл перевищив [`MAX_STEPS`].
    #[track_caller]
    pub fn step(&mut self) {
        self.0 += 1;
        assert!(
            self.0 <= MAX_STEPS,
            "цикл сесії перевищив межу кроків {MAX_STEPS}"
        );
    }
}

/// Читає повідомлення сесії, поки не трапиться `Abort`, і перевіряє причину.
pub fn expect_abort(session: &mut Session, peer: &mut Peer, reason: qrier_sync::AbortReason) {
    assert!(
        events(session)
            .iter()
            .any(|event| matches!(event, Event::Closed(_))),
        "сесія мала закритися"
    );
    let mut steps = Steps::default();
    loop {
        steps.step();
        let plain = peer.receive(session);
        if let Ok(Message::Abort { reason: got }) = Message::decode(&plain) {
            assert_eq!(got, reason);
            break;
        }
    }
    assert!(session.is_closed());
}

/// Сесія-відповідач після обміну `Hello` і двох `Reveal`.
/// `slots` задає слоти співрозмовника, `tags` теги в його фільтрі.
pub struct Established {
    pub session: Session,
    pub peer: Peer,
    pub own_reveal: Vec<u8>,
}

pub fn up_to_reveal(
    caps: LinkCaps,
    seed: &[u8],
    local: Local,
    tags: &[[u8; 16]],
    count_log2: u8,
) -> Established {
    let vector = vector();
    let (mut session, mut peer) = meet_responder_on(caps, &vector, seed);
    assert!(matches!(
        session.poll_command(),
        Some(Command::LoadLocal { .. })
    ));
    peer.reply(&mut session, Reply::Local(local));
    rekey_responder(&mut session, &mut peer);
    let hello = hello_with(&mut peer.rng, count_log2, tags);
    peer.send(&mut session, &hello);
    assert!(matches!(
        &events(&mut session)[..],
        [Event::HelloDone(_)] | [Event::FilterTruncated, Event::HelloDone(_)]
    ));
    let own_reveal = peer.receive(&mut session);
    assert_eq!(own_reveal.len(), 129);
    assert_eq!(own_reveal[0], 0x11);
    Established {
        session,
        peer,
        own_reveal,
    }
}

/// Те саме для сесії-ініціатора.
pub fn up_to_reveal_initiator(seed: &[u8], local: Local, tags: &[[u8; 16]]) -> Established {
    let vector = vector();
    let (mut session, mut peer) = meet_initiator(&vector, seed);
    assert!(matches!(
        session.poll_command(),
        Some(Command::LoadLocal { .. })
    ));
    peer.reply(&mut session, Reply::Local(local));
    rekey_initiator(&mut session, &mut peer);
    let hello = hello_with(&mut peer.rng, 0, tags);
    peer.send(&mut session, &hello);
    assert!(matches!(&events(&mut session)[..], [Event::HelloDone(_)]));
    let own_reveal = peer.receive(&mut session);
    assert_eq!(own_reveal.len(), 129);
    Established {
        session,
        peer,
        own_reveal,
    }
}

/// `Reveal` незалежного співрозмовника: задані слоти, решта випадкові.
pub fn reveal_message(rng: &mut TestRng, slots: &[[u8; 16]]) -> Vec<u8> {
    let mut out = vec![0x11];
    for slot in slots {
        out.extend_from_slice(slot);
    }
    while out.len() < 129 {
        let mut slot = [0u8; 16];
        store_common::rand_fill(rng, &mut slot);
        out.extend_from_slice(&slot);
    }
    out
}

/// Відповідач, який довів співрозмовнику парний ключ `keys`, і навпаки: взаємно розкритий контакт.
/// Типова політика зустрічей у тестах.
pub static EVEN_SPRAY: LazyLock<EvenSpray> = LazyLock::new(EvenSpray::default);

pub fn revealed_contact(
    caps: LinkCaps,
    seed: &[u8],
    contacts: Vec<NodeId>,
) -> (Session, Peer, SessionKeys) {
    let mut rng = TestRng::new(seed);
    let keys = session_keys(&mut rng, 0x70);
    let local = local_with(vec![clone_keys(&keys)], contacts);
    // Співрозмовник шукає у фільтрі своїх вхідних тегів: це теги напрямку від сесії.
    let tags = window_tags(&keys.send_tag_key);
    let Established {
        mut session,
        mut peer,
        ..
    } = up_to_reveal(caps, seed, local, &tags, 0);
    // Ініціатор надсилає зі свого боку: його send є нашим recv.
    let slot = independent_slot(
        &peer.binding,
        0,
        keys.recv_tag_key.as_bytes(),
        keys.send_tag_key.as_bytes(),
    );
    let message = reveal_message(&mut peer.rng, &[slot]);
    peer.send(&mut session, &message);
    assert_eq!(
        events(&mut session),
        [Event::PeerRevealed { node: keys.peer }]
    );
    (session, peer, keys)
}

/// Відповідач після обміну `Reveal` без розкриття.
pub fn stranger(caps: LinkCaps, seed: &[u8], count_log2: u8) -> (Session, Peer) {
    let local = local_with(Vec::new(), Vec::new());
    let Established {
        mut session,
        mut peer,
        ..
    } = up_to_reveal(caps, seed, local, &[], count_log2);
    let message = reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &message);
    assert_eq!(events(&mut session), []);
    (session, peer)
}

/// Вузол зі справжнім сховищем.
pub struct Node {
    pub _temp: TempDir,
    pub store: Store,
    pub keys: Keys,
    pub name: &'static str,
}

const FILE_LEN: u64 = 4 * 1024 * 1024;

pub fn node(name: &'static str) -> Node {
    node_with(name, Limits::default())
}

pub fn node_with(name: &'static str, limits: Limits) -> Node {
    let temp = TempDir::new(name);
    let path = temp.path().join("profile");
    let mut rng = TestRng::new(name.as_bytes());
    let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
    let mut store = dir.open_store_raw(&KEY_A, limits, NOW).unwrap();
    let keys = node_keys(name.as_bytes());
    store.set_identity(&keys.me).unwrap();
    store.set_prekey_pool(&keys.pool).unwrap();
    Node {
        _temp: temp,
        store,
        keys,
        name,
    }
}

/// Створює розмову між двома вузлами: у кожного є сесія іншого, і кожен — контакт іншого. У синхронізації
/// беруть участь лише сесії контактів (ADR-0085), тож `a` має картку `b`, а `b` приймає запит `a`.
pub fn link_nodes(a: &mut Node, b: &mut Node) {
    let mut rng = TestRng::new(b"link nodes");
    let mut session = initiate(&a.keys.me, &b.keys.last_resort_card, &mut rng);
    let text = Text {
        lamport: 1,
        sent_at: NOW,
        secret: 5_000,
        body: b"hello",
    };
    let first = seal_text(&mut session, text, NOW, &mut rng);
    deliver_first_text(&mut b.store, &first, &b.keys.tag_key, NOW).unwrap();
    b.store.accept_request(&a.keys.me.node_id(), NOW).unwrap();
    a.store.create_session(&session, NOW).unwrap();
    a.store.add_contact(&b.keys.last_resort_card, NOW).unwrap();
}

/// Доставляє bundle із `Event::Mine`: спершу наявні сесії, далі перше повідомлення. Те, що
/// виконує `qrier-core`; `false` означає, що розшифрувати не вдалося.
pub fn deliver_mine(node: &mut Node, bundle: &Bundle) -> bool {
    let mut sids = Vec::new();
    for tags in node.store.recv_tag_keys(1_000).unwrap() {
        for (sid, _) in node.store.sessions_with(&tags.peer).unwrap() {
            if !sids.contains(&sid) {
                sids.push(sid);
            }
        }
    }
    for sid in sids {
        let delivered = node.store.deliver(bundle, sid, NOW, |_, plain| {
            store_common::open_text(plain, NOW, true)
        });
        if delivered.is_ok() {
            return true;
        }
    }
    let tag_key = TagKey::from_bytes(node.keys.tag_key.as_bytes());
    deliver_first_text(&mut node.store, bundle, &tag_key, NOW).is_ok()
}

/// Виконує події сесії: `Mine` іде до сховища, решта лишається тесту.
pub fn take_events(
    session: &mut Session,
    node: &mut Node,
    seen: &mut Vec<Event>,
    rng: &mut TestRng,
) {
    while let Some(event) = session.poll_event() {
        if let Event::Mine {
            transfer_id,
            bundle,
        } = &event
        {
            let reply = if deliver_mine(node, bundle) {
                Reply::Delivered {
                    transfer_id: *transfer_id,
                }
            } else {
                Reply::NotMine {
                    transfer_id: *transfer_id,
                }
            };
            session.handle(Input::Reply(reply), rng).unwrap();
        }
        seen.push(event);
    }
}

/// Дві сесії над двома сховищами: кожен крок переносить байти й виконує команди.
pub struct Meeting {
    pub a: Session,
    pub b: Session,
    pub events_a: Vec<Event>,
    pub events_b: Vec<Event>,
    pub policy: &'static dyn Policy,
    pub rng: TestRng,
    /// Кроки всієї зустрічі: кожен цикл над нею має їх лічити.
    pub steps: Steps,
}

impl Meeting {
    pub fn new(a: &Node, b: &Node, caps: LinkCaps) -> Self {
        Self::with_labels(a, b, caps, 1, 2, b"meeting")
    }

    pub fn with_labels(
        a: &Node,
        b: &Node,
        caps: LinkCaps,
        label_a: u8,
        label_b: u8,
        seed: &[u8],
    ) -> Self {
        let mut rng = TestRng::new(seed);
        let start = |role, label: u8, tag: &TagKey, rng: &mut TestRng| {
            Session::new(
                role,
                caps,
                &LinkKey::generate(rng),
                PeerLabel([label; 16]),
                TagKey::from_bytes(tag.as_bytes()),
                0,
            )
            .unwrap()
        };
        let session_a = start(Role::Initiator, label_a, &a.keys.tag_key, &mut rng);
        let session_b = start(Role::Responder, label_b, &b.keys.tag_key, &mut rng);
        Self {
            a: session_a,
            b: session_b,
            events_a: Vec::new(),
            events_b: Vec::new(),
            policy: &*EVEN_SPRAY,
            rng,
            steps: Steps::default(),
        }
    }

    /// Виконує команди й події обох сторін. `true`, якщо щось рушило.
    pub fn serve(&mut self, a: &mut Node, b: &mut Node) -> bool {
        let mut moved = false;
        while let Some(command) = self.a.poll_command() {
            self.steps.step();
            let reply = execute(&mut a.store, command, self.policy, NOW).unwrap();
            self.a.handle(Input::Reply(reply), &mut self.rng).unwrap();
            moved = true;
        }
        while let Some(command) = self.b.poll_command() {
            self.steps.step();
            let reply = execute(&mut b.store, command, self.policy, NOW).unwrap();
            self.b.handle(Input::Reply(reply), &mut self.rng).unwrap();
            moved = true;
        }
        take_events(&mut self.a, a, &mut self.events_a, &mut self.rng);
        take_events(&mut self.b, b, &mut self.events_b, &mut self.rng);
        moved
    }

    pub fn run(&mut self, a: &mut Node, b: &mut Node) {
        // Розклад лише ставить команду читання, тому один прохід без руху ще нічого не значить.
        let mut quiet = 0;
        while quiet < 2 {
            self.steps.step();
            let mut moved = self.serve(a, b);
            while let Some(bytes) = self.a.poll_transmit(ROOM) {
                self.steps.step();
                self.b.handle(Input::Link(&bytes), &mut self.rng).unwrap();
                moved = true;
            }
            while let Some(bytes) = self.b.poll_transmit(ROOM) {
                self.steps.step();
                self.a.handle(Input::Link(&bytes), &mut self.rng).unwrap();
                moved = true;
            }
            quiet = if moved { 0 } else { quiet + 1 };
        }
    }

    pub fn closed(&self) -> bool {
        self.a.is_closed() && self.b.is_closed()
    }

    pub fn lose_link(&mut self, a: &mut Node, b: &mut Node) {
        self.a.handle(Input::LinkLost, &mut self.rng).unwrap();
        self.b.handle(Input::LinkLost, &mut self.rng).unwrap();
        // Запис завершеного лишається: сховище ще працює.
        while self.serve(a, b) {
            self.steps.step();
        }
    }
}

/// Чужий bundle у сховищі вузла з заданими локальним пріоритетом і копіями.
pub fn hold(node: &mut Node, item: &Bundle, priority: u8, copies: u8) {
    let accepted = node
        .store
        .accept(
            &Incoming {
                bundle: item,
                priority,
                copies,
                source: label(77),
            },
            NOW,
        )
        .unwrap();
    assert!(matches!(accepted, qrier_store::Accepted::Stored { .. }));
}

pub fn holds(node: &Node, item: &Bundle) -> bool {
    node.store.bundle(item.id()).unwrap().is_some()
}

pub fn assert_consistent(node: &Node) {
    assert_eq!(
        node.store.check_invariants().unwrap(),
        None,
        "{}",
        node.name
    );
}

/// Значення `Closed` із подій.
pub fn outcome(seen: &[Event]) -> Option<qrier_sync::Outcome> {
    seen.iter().find_map(|event| match event {
        Event::Closed(outcome) => Some(*outcome),
        _ => None,
    })
}

/// `BLE` із заданою оцінкою контакту.
pub const fn ble(contact_bytes: u32) -> LinkCaps {
    LinkCaps {
        framing: Framing::Frames { mtu: 509 },
        class: LinkClass::Low { contact_bytes },
        transport_id: 0,
    }
}

/// `BLE` без обмежень правила великих bundle: контакт більший за будь-який поріг.
pub const WIDE_BLE: LinkCaps = ble(u32::MAX);

/// Bundle із заданим тегом адресата, класом і випадковим вмістом.
pub fn tagged_bundle(seed: u64, secret_seed: u64, tag: [u8; 16], class: SizeClass) -> Bundle {
    tagged_bundle_at(seed, secret_seed, tag, class, NOW)
}

/// Те саме з заданим часом створення.
pub fn tagged_bundle_at(
    seed: u64,
    secret_seed: u64,
    tag: [u8; 16],
    class: SizeClass,
    created_at: u64,
) -> Bundle {
    let mut rng = TestRng::new(&seed.to_le_bytes());
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(tag),
        route_hint: None,
        ack_commit: Some(store_common::secret(secret_seed).commit()),
        created_at,
        ttl: 7 * 86_400,
        priority: 3,
        size_class: class,
    }
    .prepare(&mut rng)
    .unwrap();
    let mut payload = vec![0u8; prepared.payload_capacity()];
    store_common::rand_fill(&mut rng, &mut payload);
    prepared.seal(payload, &mut rng).unwrap()
}

/// Повідомлення сесії зі справжнім тегом адресата: його впізнає фільтр отримувача.
pub fn seal_tagged(
    session: &mut Ratchet,
    text: Text<'_>,
    tag: DestTag,
    rng: &mut TestRng,
) -> Bundle {
    let mut inner = Vec::with_capacity(24 + text.body.len());
    inner.extend_from_slice(&text.lamport.to_le_bytes());
    inner.extend_from_slice(&text.sent_at.to_le_bytes());
    inner.extend_from_slice(&text.secret.to_le_bytes());
    inner.extend_from_slice(text.body);
    let envelope = Envelope::opaque(store_common::secret(text.secret), &inner)
        .to_bytes()
        .unwrap();
    let overhead = session.next_overhead();
    for class in SizeClass::ALL {
        let prepared = BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag: tag,
            route_hint: None,
            ack_commit: Some(store_common::secret(text.secret).commit()),
            created_at: NOW,
            ttl: 7 * 86_400,
            priority: 3,
            size_class: class,
        }
        .prepare(rng)
        .unwrap();
        let Some(room) = prepared.payload_capacity().checked_sub(overhead) else {
            continue;
        };
        let Ok(padded) = pad(&envelope, room) else {
            continue;
        };
        let wire = session.encrypt(&padded, &prepared.aad(), rng).unwrap();
        return prepared.seal(wire, rng).unwrap();
    }
    panic!("повідомлення не вміщується в жоден клас");
}

/// Надсилає текст через сесію зі сховища: bundle лишається власним у `node` і має справжній тег.
pub fn send_text(node: &mut Node, to: &NodeId, secret_seed: u64, rng: &mut TestRng) -> Bundle {
    let (sid, _) = node.store.sessions_with(to).unwrap().remove(0);
    let mut sent = None;
    node.store
        .send(sid, NOW, |session, lamport| {
            let tag = session.send_tag_key().dest_tag(Epoch::from_unix(NOW));
            let text = Text {
                lamport,
                sent_at: NOW,
                secret: secret_seed,
                body: b"text over the mesh",
            };
            let bundle = seal_tagged(session, text, tag, rng);
            sent = Some(bundle.clone());
            Ok::<_, StoreError>(Outgoing { bundle, copies: 4 })
        })
        .unwrap();
    sent.unwrap()
}

/// Повідомлення `Chunk`: перша частина має 1 копію.
pub fn chunk_of(transfer_id: u16, seq: u16, last: bool, data: &[u8]) -> Vec<u8> {
    Message::Chunk(Chunk {
        transfer_id,
        seq,
        last,
        copies: u8::from(seq == 0),
        data,
    })
    .encode()
    .unwrap()
}

/// Цілий bundle однією частиною.
pub fn whole(transfer_id: u16, item: &Bundle) -> Vec<u8> {
    chunk_of(transfer_id, 0, true, &item.to_bytes())
}

/// Розшифровані повідомлення, що сесія вже хоче надіслати.
pub fn drain_plain(session: &mut Session, peer: &mut Peer) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = Vec::new();
    let mut steps = Steps::default();
    while let Some(bytes) = session.poll_transmit(ROOM) {
        steps.step();
        buffer.extend_from_slice(&bytes);
        while buffer.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if buffer.len() < 2 + len {
                break;
            }
            let sealed = buffer[2..2 + len].to_vec();
            buffer.drain(..2 + len);
            out.push(peer.read(&sealed));
        }
    }
    out
}

/// Сховище, що на все відповідає порожньо. Записує команди, які отримало.
#[derive(Default)]
pub struct FakeStore {
    pub seen: Vec<Command>,
    /// Відмова на `Admit`.
    pub refusal: Option<qrier_sync::DeclineReason>,
    /// Результат доказу роботи.
    pub pow_valid: bool,
    /// Результат запису кожного bundle.
    pub accepted: Option<qrier_store::Accepted>,
}

impl FakeStore {
    pub fn serve(&mut self, session: &mut Session, rng: &mut TestRng) {
        let mut steps = Steps::default();
        while let Some(command) = session.poll_command() {
            steps.step();
            self.seen.push(command.clone());
            let reply = match command {
                Command::LoadLocal { .. } => continue,
                Command::TouchPeer { .. } => Reply::Touched,
                Command::AckedProofs { .. } => Reply::Proofs(Vec::new()),
                Command::ApplyAcks { proofs } => Reply::AcksApplied {
                    applied: proofs.len(),
                    result: qrier_store::AckResult::default(),
                },
                Command::SeenIds { .. } => Reply::SeenIds(Vec::new()),
                Command::ScanRelay { .. } => Reply::RelayOffer(Vec::new()),
                Command::ScanTags { .. } => Reply::Tags(Vec::new()),
                Command::ReadBundle { .. } => Reply::Bundle(None),
                Command::Admit { transfer_id, .. } => Reply::Admit {
                    transfer_id,
                    refusal: self.refusal,
                },
                Command::VerifyPow { transfer_id, .. } => Reply::Pow {
                    transfer_id,
                    valid: self.pow_valid,
                },
                Command::AcceptBatch { items, .. } => Reply::Accepted(
                    items
                        .iter()
                        .map(|_| {
                            self.accepted
                                .clone()
                                .unwrap_or(qrier_store::Accepted::Stored { evicted: 0 })
                        })
                        .collect(),
                ),
                Command::SetCopiesBatch { .. } => Reply::CopiesSet,
                Command::ProphetShared { .. } => Reply::Prophet(Vec::new()),
            };
            session.handle(Input::Reply(reply), rng).unwrap();
        }
    }

    pub fn count(&self, matches: impl Fn(&Command) -> bool) -> usize {
        self.seen.iter().filter(|command| matches(command)).count()
    }
}

/// Готовий профіль на диску: кожна зустріч починає з його копії.
pub struct Prepared {
    pub temp: TempDir,
    pub name: &'static str,
    pub limits: Limits,
}

/// Готує профіль і закриває сховище.
pub fn prepared(name: &'static str, limits: Limits, setup: impl FnOnce(&mut Node)) -> Prepared {
    let mut node = node_with(name, limits);
    setup(&mut node);
    let Node { _temp, store, .. } = node;
    store.close(NOW).unwrap();
    Prepared {
        temp: _temp,
        name,
        limits,
    }
}

pub fn open_at(path: &std::path::Path, name: &'static str, limits: Limits) -> Store {
    let _ = name;
    let dir = ProfileDir::open(path, &mut TestRng::new(b"open")).unwrap();
    dir.open_store_raw(&KEY_A, limits, NOW).unwrap()
}

impl Prepared {
    /// Вузол на копії профілю.
    pub fn copy(&self) -> Node {
        let temp = TempDir::new(self.name);
        let to = temp.path().join("profile");
        copy_profile(&self.temp.path().join("profile"), &to);
        let store = open_at(&to, self.name, self.limits);
        Node {
            _temp: temp,
            store,
            keys: node_keys(self.name.as_bytes()),
            name: self.name,
        }
    }
}

pub fn copy_profile(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

/// Кількість випадків `proptest`: мутаційний режим знижує її змінною середовища.
pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}
