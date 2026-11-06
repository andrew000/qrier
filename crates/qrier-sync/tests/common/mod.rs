//! Спільне для наскрізних тестів: незалежний співрозмовник на `snow` і зустріч двох сховищ.

#![allow(dead_code, unused_imports)]

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use qrier_crypto::kdf::derive_key;
use qrier_crypto::{
    Epoch, HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, IdentityKeys, LinkKey, NodeId,
    Session as Ratchet, TagKey,
};
use qrier_store::{Limits, PeerLabel, ProfileDir, Store};
use qrier_sync::{
    Command, Event, Filter, FilterClass, Framing, Hello, Input, LinkCaps, LinkClass, Local,
    Message, Reply, Role, Session, SessionKeys, Summary, execute,
};
use serde_json::Value;

#[path = "../../../qrier-store/tests/common/mod.rs"]
pub mod store_common;

pub use store_common::{
    KEY_A, KEY_B, Keys, NOW, Spec, TempDir, TestRng, Text, bundle, deliver_first_text, initiate,
    label, node_keys, proof, seal_text,
};

pub const SUITE: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// `protocol_version = 1`, `transport_id = 0`, обидва LE.
pub const PROLOGUE: [u8; 4] = [1, 0, 0, 0];
pub const STREAM: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::High,
    transport_id: 0,
};
pub const STREAM_LOW: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::Low,
    transport_id: 0,
};
pub const BLE: LinkCaps = LinkCaps {
    framing: Framing::Frames { mtu: 509 },
    class: LinkClass::Low,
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

/// Незалежне виведення за специфікацією: BLAKE3 у режимі `derive_key`, вхід `handshake_hash ‖ ss`.
pub fn independent_key(context: &str, hash: &[u8], ss: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(context)
        .update(hash)
        .update(ss)
        .finalize()
        .as_bytes()
}

/// Незалежний слот розкриття: `derive_key(binding ‖ role ‖ send ‖ recv)[0..16]`.
pub fn independent_slot(binding: &[u8], role: u8, send: &[u8], recv: &[u8]) -> [u8; 16] {
    let hash = blake3::Hasher::new_derive_key("qrier 2026-11-06 reveal v1")
        .update(binding)
        .update(&[role])
        .update(send)
        .update(recv)
        .finalize();
    hash.as_bytes()[..16].try_into().unwrap()
}

/// Незалежний префікс контакту.
pub fn independent_prefix(binding: &[u8], node: &NodeId) -> [u8; 8] {
    let hash = blake3::Hasher::new_derive_key("qrier 2026-11-06 contact v1")
        .update(binding)
        .update(node.as_bytes())
        .finalize();
    hash.as_bytes()[..8].try_into().unwrap()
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
        let k_i = independent_key("qrier 2026-11-06 link-rekey i2r v1", &self.hash, ss);
        let k_r = independent_key("qrier 2026-11-06 link-rekey r2i v1", &self.hash, ss);
        self.binding = independent_key("qrier 2026-11-06 link-binding v1", &self.hash, ss);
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
    key.window(Epoch::from_unix(NOW))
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

/// Читає повідомлення сесії, поки не трапиться `Abort`, і перевіряє причину.
pub fn expect_abort(session: &mut Session, peer: &mut Peer, reason: qrier_sync::AbortReason) {
    assert!(
        events(session)
            .iter()
            .any(|event| matches!(event, Event::Closed(_))),
        "сесія мала закритися"
    );
    loop {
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

/// Створює розмову між двома вузлами: у кожного є сесія іншого.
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
    a.store.create_session(&session, NOW).unwrap();
}

/// Дві сесії над двома сховищами: кожен крок переносить байти й виконує команди.
pub struct Meeting {
    pub a: Session,
    pub b: Session,
    pub events_a: Vec<Event>,
    pub events_b: Vec<Event>,
    rng: TestRng,
}

impl Meeting {
    pub fn new(a: &Node, b: &Node, caps: LinkCaps) -> Self {
        let mut rng = TestRng::new(b"meeting");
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
        let session_a = start(Role::Initiator, 1, &a.keys.tag_key, &mut rng);
        let session_b = start(Role::Responder, 2, &b.keys.tag_key, &mut rng);
        Self {
            a: session_a,
            b: session_b,
            events_a: Vec::new(),
            events_b: Vec::new(),
            rng,
        }
    }

    pub fn run(&mut self, a: &mut Node, b: &mut Node) {
        loop {
            let mut moved = false;
            while let Some(command) = self.a.poll_command() {
                let reply = execute(&mut a.store, command, NOW).unwrap();
                self.a.handle(Input::Reply(reply), &mut self.rng).unwrap();
                moved = true;
            }
            while let Some(command) = self.b.poll_command() {
                let reply = execute(&mut b.store, command, NOW).unwrap();
                self.b.handle(Input::Reply(reply), &mut self.rng).unwrap();
                moved = true;
            }
            while let Some(bytes) = self.a.poll_transmit(ROOM) {
                self.b.handle(Input::Link(&bytes), &mut self.rng).unwrap();
                moved = true;
            }
            while let Some(bytes) = self.b.poll_transmit(ROOM) {
                self.a.handle(Input::Link(&bytes), &mut self.rng).unwrap();
                moved = true;
            }
            self.events_a.extend(events(&mut self.a));
            self.events_b.extend(events(&mut self.b));
            if !moved {
                return;
            }
        }
    }
}
