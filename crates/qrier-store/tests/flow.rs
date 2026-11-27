//! Сесія, bundle і сховище наскрізно: pre-key, `init_id`, ACK, порядок `inbox`, дірки, PRoPHET.

mod common;

use common::{
    KEY_A, Keys, NOW, TempDir, TestRng, Text, deliver_first_text, initiate, node_keys, open_text,
    own_outgoing, proof, seal_text,
};
use qrier_bundle::{Bundle, unpad};
use qrier_crypto::{CryptoError, IdentityKeys, NodeId, PreKeyKind, PreKeyPool, Session};
use qrier_store::{
    ACK_RETENTION_SECONDS, Accepted, ContactMarks, Delivered, InboxItem, Incoming, LABEL_MAX_CHARS,
    Limits, MAX_LAMPORT, OUTBOX_PERCENT, OUTBOX_ROW_BYTES, PROPHET_GAMMA_PER_HOUR, ProfileDir,
    Store, StoreError, Usage,
};

const FILE_LEN: u64 = 4 * 1024 * 1024;

struct World {
    _temp: TempDir,
    dir: ProfileDir,
    store: Store,
    keys: Keys,
}

fn world(name: &str) -> World {
    let temp = TempDir::new(name);
    let path = temp.path().join("profile");
    let mut rng = TestRng::new(name.as_bytes());
    let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    let keys = node_keys(b"bob");
    store.set_identity(&keys.me).unwrap();
    store.set_prekey_pool(&keys.pool).unwrap();
    World {
        _temp: temp,
        dir,
        store,
        keys,
    }
}

/// Співрозмовник поза сховищем.
struct Peer {
    me: IdentityKeys,
    session: Session,
    rng: TestRng,
}

fn peer(name: &[u8], card: &qrier_crypto::PreKeyBundle) -> Peer {
    let mut rng = TestRng::new(name);
    let me = IdentityKeys::generate(&mut rng);
    let session = initiate(&me, card, &mut rng);
    Peer { me, session, rng }
}

impl Peer {
    fn node(&self) -> NodeId {
        self.me.node_id()
    }

    fn write(&mut self, lamport: u64, secret: u64, body: &[u8]) -> Bundle {
        let text = Text {
            lamport,
            sent_at: NOW + lamport,
            secret,
            body,
        };
        seal_text(&mut self.session, text, NOW, &mut self.rng)
    }
}

fn messages(store: &Store, node: &NodeId) -> Vec<String> {
    store
        .conversation(node, 1_000)
        .unwrap()
        .into_iter()
        .map(|item| match item {
            InboxItem::Message(entry) => format!("{}", entry.lamport),
            InboxItem::Waiting { first, last } => format!("?{first}-{last}"),
        })
        .collect()
}

// -----------------------------------------------------------------------------------------------
// Сесія і pre-key
// -----------------------------------------------------------------------------------------------

/// Два `FirstMessage`, створені одночасно за однією карткою: перший витрачає одноразовий ключ, а
/// другий бачить це в пулі, прочитаному всередині своєї транзакції.
#[test]
fn second_first_message_on_a_one_time_prekey_finds_it_spent() {
    let mut w = world("oneTime");
    let mut alice = peer(b"alice", &w.keys.one_time_card);
    let mut carol = peer(b"carol", &w.keys.one_time_card);
    let (from_alice, from_carol) = (alice.write(1, 1, b"a"), carol.write(1, 2, b"c"));
    let count = w.store.prekey_pool().unwrap().unwrap().one_time_count();
    assert_eq!(count, 1);

    let delivery = deliver_first_text(&mut w.store, &from_alice, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(delivery.new_session, Some(PreKeyKind::OneTime));
    assert_eq!(delivery.peer, alice.node());
    let spent = w.store.prekey_pool().unwrap().unwrap();
    assert_eq!(spent.one_time_count(), 0, "ключ не витрачено на диску");

    let before = (
        w.store.snapshot().unwrap(),
        w.store.secret_snapshot().unwrap(),
    );
    let error = deliver_first_text(&mut w.store, &from_carol, &w.keys.tag_key, NOW).unwrap_err();
    assert!(
        matches!(error, StoreError::Crypto(CryptoError::PreKeyUnknown)),
        "{error}"
    );
    assert_eq!(
        (
            w.store.snapshot().unwrap(),
            w.store.secret_snapshot().unwrap()
        ),
        before,
        "невдала доставка змінила стан"
    );

    // Перша сесія лишилася робочою, зокрема після повторного відкриття.
    w.store.close(NOW).unwrap();
    let mut store = w
        .dir
        .open_store_raw(&KEY_A, Limits::default(), NOW)
        .unwrap();
    let next = alice.write(2, 3, b"a2");
    let again = deliver_first_text(&mut store, &next, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(again.sid, delivery.sid);
    assert_eq!(again.new_session, None);
    assert_eq!(messages(&store, &alice.node()), ["1", "2"]);
}

/// Запасний ключ багаторазовий: обидва повідомлення створюють власні сесії.
#[test]
fn two_first_messages_on_the_last_resort_key_make_two_sessions() {
    let mut w = world("lastResort");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let mut carol = peer(b"carol", &w.keys.last_resort_card);
    let (first, second) = (alice.write(1, 1, b"a"), carol.write(1, 2, b"c"));
    let a = deliver_first_text(&mut w.store, &first, &w.keys.tag_key, NOW).unwrap();
    let c = deliver_first_text(&mut w.store, &second, &w.keys.tag_key, NOW).unwrap();
    assert_ne!(a.sid, c.sid);
    assert_eq!(a.new_session, Some(PreKeyKind::LastResort));
    assert_eq!(c.new_session, Some(PreKeyKind::LastResort));
    let pool = w.store.prekey_pool().unwrap().unwrap();
    assert_eq!(pool.one_time_count(), 1, "одноразовий ключ не зачеплено");
    assert!(pool.has_responded(alice.session.init_id()));
    assert!(pool.has_responded(carol.session.init_id()));
}

/// Викидає зі стану пула список `init_id`, щоб лишився лише перший рівень захисту.
fn forget_responded(pool: &mut PreKeyPool) {
    let bytes = pool.to_bytes();
    let seed = qrier_crypto::AuthKemSecretKey::SEED_LEN;
    let keys = usize::from(u16::from_le_bytes([bytes[1 + seed], bytes[2 + seed]]));
    let end = 1 + seed + 2 + keys * seed;
    let mut stripped = bytes[..end].to_vec();
    stripped.extend_from_slice(&[0, 0]);
    *pool = PreKeyPool::from_bytes(&stripped).unwrap();
}

/// Спершу пошук за `init_id`: повторний `Initiation` іде до наявної сесії, навіть якщо пул уже
/// забув цей `init_id`. Без цього запасний ключ створив би сесію заново (ADR-0007).
#[test]
fn repeated_initiation_goes_to_the_session_before_the_pool() {
    let mut w = world("repeat");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 1, b"a");
    let delivery = deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();

    w.store
        .update_prekeys(|pool| {
            forget_responded(pool);
            Ok::<_, StoreError>(())
        })
        .unwrap();
    let pool = w.store.prekey_pool().unwrap().unwrap();
    assert!(!pool.has_responded(alice.session.init_id()));

    let before = w.store.secret_snapshot().unwrap();
    // Той самий текст ratchet: сесія розпізнає повтор.
    let error = deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap_err();
    assert!(
        matches!(error, StoreError::Crypto(CryptoError::Replay)),
        "{error}"
    );
    assert_eq!(w.store.secret_snapshot().unwrap(), before);

    // Нове повідомлення з тим самим `Initiation` доходить через наявну сесію.
    let next = alice.write(2, 2, b"b");
    let again = deliver_first_text(&mut w.store, &next, &w.keys.tag_key, NOW).unwrap();
    assert_eq!((again.sid, again.new_session), (delivery.sid, None));
    assert_eq!(w.store.sessions_with(&alice.node()).unwrap().len(), 1);
}

#[test]
fn tag_keys_go_from_the_latest_move_and_cover_every_session() {
    let mut w = world("tag-keys");
    assert!(w.store.recv_tag_keys(10).unwrap().is_empty());
    let mut rng = TestRng::new(b"tag keys");
    let first = node_keys(b"first contact");
    let second = node_keys(b"second contact");
    let old = initiate(&w.keys.me, &first.last_resort_card, &mut rng);
    // Одночасний початок: дві сесії з одним співрозмовником.
    let twin = initiate(&w.keys.me, &first.one_time_card, &mut rng);
    let new = initiate(&w.keys.me, &second.last_resort_card, &mut rng);
    let old_sid = w.store.create_session(&old, NOW).unwrap();
    let twin_sid = w.store.create_session(&twin, NOW).unwrap();
    assert!(twin_sid > old_sid);
    w.store.create_session(&new, NOW + 5).unwrap();

    let all = w.store.recv_tag_keys(10).unwrap();
    assert_eq!(all.len(), 3);
    for (entry, session, time) in [
        (&all[0], &new, NOW + 5),
        (&all[1], &twin, NOW),
        (&all[2], &old, NOW),
    ] {
        assert_eq!(entry.peer, session.peer());
        assert_eq!(
            entry.send_tag_key.as_bytes(),
            session.send_tag_key().as_bytes()
        );
        assert_eq!(
            entry.recv_tag_key.as_bytes(),
            session.recv_tag_key().as_bytes()
        );
        assert_eq!(entry.updated_at, time);
    }
    assert_ne!(
        all[0].send_tag_key.as_bytes(),
        all[0].recv_tag_key.as_bytes()
    );

    let limited = w.store.recv_tag_keys(2).unwrap();
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].updated_at, NOW + 5);
    assert_eq!(
        limited[1].recv_tag_key.as_bytes(),
        twin.recv_tag_key().as_bytes()
    );
    assert!(w.store.recv_tag_keys(0).unwrap().is_empty());

    // Надсилання є рухом: найстаріша сесія стає першою.
    w.store
        .send(old_sid, NOW + 9, |session, lamport| {
            Ok::<_, StoreError>(own_outgoing(session, lamport, NOW + 9, 501, &mut rng))
        })
        .unwrap();
    let moved = w.store.recv_tag_keys(1).unwrap();
    assert_eq!(
        moved[0].recv_tag_key.as_bytes(),
        old.recv_tag_key().as_bytes()
    );
    assert_eq!(moved[0].updated_at, NOW + 9);
}

#[test]
fn tag_keys_of_a_damaged_row_are_an_error() {
    let mut w = world("tag-keys-damaged");
    let mut rng = TestRng::new(b"damaged");
    let other = node_keys(b"other");
    let session = initiate(&w.keys.me, &other.last_resort_card, &mut rng);
    w.store.create_session(&session, NOW).unwrap();

    w.store
        .execute_raw("UPDATE sessions SET updated_at = -1")
        .unwrap();
    assert!(matches!(w.store.recv_tag_keys(1), Err(StoreError::Corrupt)));
    w.store
        .execute_raw("UPDATE sessions SET updated_at = 1, state = x'00'")
        .unwrap();
    assert!(matches!(w.store.recv_tag_keys(1), Err(StoreError::Corrupt)));
}

#[test]
fn initiator_sends_through_a_stored_session_and_the_state_survives_reopening() {
    let mut w = world("initiator");
    let bob = node_keys(b"other");
    let mut rng = TestRng::new(b"init");
    let session = initiate(&w.keys.me, &bob.last_resort_card, &mut rng);
    let init_id = *session.init_id();
    let sid = w.store.create_session(&session, NOW).unwrap();
    assert!(session.awaiting_reply());

    let mut first = None;
    let sent = w
        .store
        .send(sid, NOW, |session, lamport| {
            let out = own_outgoing(session, lamport, NOW, 500, &mut rng);
            first = Some(out.bundle.clone());
            Ok::<_, StoreError>(out)
        })
        .unwrap();
    assert_eq!(sent.lamport, 1);
    w.store.close(NOW).unwrap();

    let mut store = w
        .dir
        .open_store_raw(&KEY_A, Limits::default(), NOW)
        .unwrap();
    let (found, _) = store.session_by_init_id(&init_id).unwrap().unwrap();
    assert_eq!(found, sid);
    let mut second = None;
    let sent = store
        .send(sid, NOW, |session, lamport| {
            let out = own_outgoing(session, lamport, NOW, 501, &mut rng);
            second = Some(out.bundle.clone());
            Ok::<_, StoreError>(out)
        })
        .unwrap();
    assert_eq!(sent.lamport, 2, "лічильник не зберігся");
    assert_eq!(store.copies_left(&sent.bundle_id).unwrap(), Some(4));

    // Обидва повідомлення читає інша сторона: той самий ключ повідомлення не використано двічі.
    let temp = TempDir::new("otherNode");
    let path = temp.path().join("profile");
    let other = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
    let mut peer_store = other
        .open_store_raw(&KEY_A, Limits::default(), NOW)
        .unwrap();
    peer_store.set_identity(&bob.me).unwrap();
    peer_store.set_prekey_pool(&bob.pool).unwrap();
    for bundle in [first.unwrap(), second.unwrap()] {
        deliver_first_text(&mut peer_store, &bundle, &bob.tag_key, NOW).unwrap();
    }
    assert_eq!(messages(&peer_store, &w.keys.me.node_id()), ["1", "2"]);
}

#[test]
fn failed_seal_leaves_the_session_and_the_counter_as_they_were() {
    let mut w = world("sealFails");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 1, b"a");
    let sid = deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW)
        .unwrap()
        .sid;
    let before = (
        w.store.snapshot().unwrap(),
        w.store.secret_snapshot().unwrap(),
    );
    let error = w
        .store
        .send(sid, NOW, |session, lamport| {
            let mut rng = TestRng::new(b"fails");
            drop(own_outgoing(session, lamport, NOW, 9, &mut rng));
            Err::<qrier_store::Outgoing, _>(StoreError::InvalidArgument("тест"))
        })
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("тест")));
    assert_eq!(
        (
            w.store.snapshot().unwrap(),
            w.store.secret_snapshot().unwrap()
        ),
        before
    );
}

#[test]
fn rejected_message_text_changes_nothing() {
    let mut w = world("openFails");
    let mut alice = peer(b"alice", &w.keys.one_time_card);
    let message = alice.write(1, 1, b"a");
    let first = qrier_crypto::FirstMessage::open(message.payload(), &w.keys.tag_key).unwrap();
    let before = (
        w.store.snapshot().unwrap(),
        w.store.secret_snapshot().unwrap(),
    );
    for lamport in [0, MAX_LAMPORT + 1] {
        let error = w
            .store
            .deliver_first(
                &message,
                &first,
                qrier_crypto::SessionConfig::default(),
                NOW,
                |_, plain| {
                    let mut delivered = open_text(plain, NOW, true)?;
                    delivered.lamport = lamport;
                    Ok::<Delivered, StoreError>(delivered)
                },
            )
            .unwrap_err();
        assert!(matches!(error, StoreError::InvalidArgument("lamport")));
        assert_eq!(
            (
                w.store.snapshot().unwrap(),
                w.store.secret_snapshot().unwrap()
            ),
            before,
            "lamport {lamport}"
        );
    }
    // Значення межі приймається, а наступне власне вже ні: зіпсувати можна лише свою розмову.
    let delivery = w
        .store
        .deliver_first(
            &message,
            &first,
            qrier_crypto::SessionConfig::default(),
            NOW,
            |_, plain| {
                let mut delivered = open_text(plain, NOW, true)?;
                delivered.lamport = MAX_LAMPORT;
                Ok::<Delivered, StoreError>(delivered)
            },
        )
        .unwrap();
    let error = w
        .store
        .send(delivery.sid, NOW, |session, lamport| {
            let mut rng = TestRng::new(b"limit");
            Ok::<_, StoreError>(own_outgoing(session, lamport, NOW, 8, &mut rng))
        })
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("lamport")));
}

#[test]
fn deliver_needs_an_existing_session() {
    let mut w = world("noSession");
    let mut alice = peer(b"alice", &w.keys.one_time_card);
    let message = alice.write(1, 1, b"a");
    let error = w
        .store
        .deliver(&message, 77, NOW, |_, plain| open_text(plain, NOW, true))
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("sid")));
}

#[test]
fn deliver_of_an_ordinary_message_uses_the_session_number() {
    let mut w = world("ordinary");
    let bob = node_keys(b"other");
    let mut rng = TestRng::new(b"ordinary");
    // Вузол сам почав сесію, тому відповідь іде вже без `Initiation`.
    let mine = initiate(&w.keys.me, &bob.last_resort_card, &mut rng);
    let sid = w.store.create_session(&mine, NOW).unwrap();
    let mut first = None;
    w.store
        .send(sid, NOW, |session, lamport| {
            let out = own_outgoing(session, lamport, NOW, 500, &mut rng);
            first = Some(out.bundle.clone());
            Ok::<_, StoreError>(out)
        })
        .unwrap();
    let first = first.unwrap();
    let wire = qrier_crypto::FirstMessage::open(first.payload(), &bob.tag_key).unwrap();
    let mut pool = bob.pool;
    let responded = Session::respond(
        &bob.me,
        &mut pool,
        &wire,
        |_| Some(w.keys.me.public().clone()),
        &first.aad(),
        qrier_crypto::SessionConfig::default(),
        NOW,
    )
    .unwrap();
    assert!(unpad(&responded.plaintext).is_ok());
    let mut bob_session = responded.session;
    let text = Text {
        lamport: 2,
        sent_at: NOW,
        secret: 600,
        body: b"answer",
    };
    let answer = seal_text(&mut bob_session, text, NOW, &mut rng);

    let delivery = w
        .store
        .deliver(&answer, sid, NOW, |session, plain| {
            assert!(!session.awaiting_reply(), "сесія мала отримати відповідь");
            open_text(plain, NOW, true)
        })
        .unwrap();
    assert_eq!(delivery.peer, bob.me.node_id());
    let state = w.store.sessions_with(&bob.me.node_id()).unwrap();
    assert!(!state[0].1.awaiting_reply(), "стан сесії не збережено");
    assert_eq!(messages(&w.store, &bob.me.node_id()), ["2"]);
}

// -----------------------------------------------------------------------------------------------
// Контакти, ідентичність, пул
// -----------------------------------------------------------------------------------------------

#[test]
fn sender_named_only_by_node_id_is_found_among_contacts() {
    let mut w = world("contact");
    let mut rng = TestRng::new(b"contact");
    let alice_keys = node_keys(b"alice");
    let session = Session::initiate(
        &alice_keys.me,
        &w.keys.last_resort_card.clone().verify(NOW).unwrap(),
        qrier_crypto::SessionConfig::default(),
        qrier_crypto::SenderForm::NodeIdOnly,
        &mut rng,
    )
    .unwrap();
    let mut alice = Peer {
        me: IdentityKeys::from_seed(&alice_keys.me.to_seed()),
        session,
        rng,
    };
    let message = alice.write(1, 1, b"a");
    let error = deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap_err();
    assert!(
        matches!(error, StoreError::Crypto(CryptoError::UnknownSender)),
        "{error}"
    );

    w.store
        .add_contact(&alice_keys.last_resort_card, NOW)
        .unwrap();
    let delivery = deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(delivery.peer, alice_keys.me.node_id());
    let cards = w.store.contacts().unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].to_bytes(), alice_keys.last_resort_card.to_bytes());
}

#[test]
fn expired_card_is_not_added() {
    let mut w = world("expired");
    let card = w.keys.last_resort_card.clone();
    let late = card.expires_at();
    let error = w.store.add_contact(&card, late).unwrap_err();
    assert!(matches!(
        error,
        StoreError::Crypto(CryptoError::PreKeyExpired)
    ));
    assert!(w.store.contacts().unwrap().is_empty());
}

#[test]
fn identity_and_pool_are_not_replaced_silently() {
    let mut w = world("once");
    let other = node_keys(b"other");
    assert!(matches!(
        w.store.set_identity(&other.me),
        Err(StoreError::InvalidArgument("identity"))
    ));
    assert_eq!(
        w.store.identity().unwrap().unwrap().node_id(),
        w.keys.me.node_id()
    );
    assert!(matches!(
        w.store.set_prekey_pool(&other.pool),
        Err(StoreError::InvalidArgument("prekey_pool"))
    ));
    let mut rng = TestRng::new(b"grow");
    w.store
        .update_prekeys(|pool| pool.generate_one_time(&mut rng).map_err(StoreError::Crypto))
        .unwrap();
    assert_eq!(w.store.prekey_pool().unwrap().unwrap().one_time_count(), 2);
    let error = w
        .store
        .update_prekeys(|pool| {
            pool.generate_one_time(&mut rng)
                .map_err(StoreError::Crypto)?;
            Err::<(), _>(StoreError::InvalidArgument("тест"))
        })
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("тест")));
    assert_eq!(
        w.store.prekey_pool().unwrap().unwrap().one_time_count(),
        2,
        "помилка замикання мала скасувати зміну"
    );
}

// -----------------------------------------------------------------------------------------------
// Доставка і ACK
// -----------------------------------------------------------------------------------------------

#[test]
fn delivery_moves_the_body_to_inbox_and_keeps_only_the_commit() {
    let mut w = world("deliver");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 42, b"text");
    // Варіант зі спільним зобов'язанням лежить поруч: ACK видаляє і його.
    let variant = common::bundle(common::Spec::new(900, 42));
    for item in [&message, &variant] {
        let outcome = w
            .store
            .accept(
                &Incoming {
                    bundle: item,
                    priority: 3,
                    copies: 1,
                    source: common::label(1),
                },
                NOW,
            )
            .unwrap();
        assert!(matches!(outcome, Accepted::Stored { .. }));
    }
    deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();

    assert!(
        w.store.bundle(message.id()).unwrap().is_none(),
        "тіло лишилося"
    );
    assert!(
        w.store.bundle(variant.id()).unwrap().is_none(),
        "варіант лишився"
    );
    let snapshot = w.store.snapshot().unwrap();
    let commit = message.ack_commit().as_bytes().to_vec();
    assert!(
        snapshot.acked.iter().any(|row| row.0 == commit),
        "немає запису за ack_commit"
    );
    assert!(w.store.has_seen(message.id()).unwrap());
    // Лишився лише власний bundle ACK.
    assert_eq!(snapshot.bundles.len(), 1);
    assert_eq!(snapshot.bundles[0].origin, 1);
    assert_eq!(w.store.acked_proofs(10).unwrap(), vec![proof(42)]);
    assert_eq!(messages(&w.store, &alice.node()), ["1"]);
    let entry = &w.store.inbox(10).unwrap()[0];
    assert_eq!(&entry.body[..], b"text");
    assert_eq!(entry.sent_at, NOW + 1);
    assert_eq!(entry.received_at, NOW);
    assert_eq!(
        w.store.inbox_entry(entry.mid).unwrap().as_ref(),
        Some(entry)
    );
    assert_eq!(w.store.inbox_entry(entry.mid + 1000).unwrap(), None);

    // Bundle не повертається, а зобов'язання відхиляє інші варіанти.
    let again = w
        .store
        .accept(
            &Incoming {
                bundle: &message,
                priority: 3,
                copies: 1,
                source: common::label(2),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(again, Accepted::Duplicate);
    let late_variant = common::bundle(common::Spec::new(901, 42));
    let late = w
        .store
        .accept(
            &Incoming {
                bundle: &late_variant,
                priority: 3,
                copies: 1,
                source: common::label(2),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(late, Accepted::AlreadyAcked);
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

#[test]
fn bundle_handed_directly_to_the_addressee_is_remembered() {
    let mut w = world("direct");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 1, b"text");
    assert!(!w.store.has_seen(message.id()).unwrap());
    deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();
    assert!(w.store.has_seen(message.id()).unwrap());
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

#[test]
fn delivery_without_a_proof_still_removes_the_bundle() {
    let mut w = world("noAck");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 1, b"text");
    let outcome = w
        .store
        .accept(
            &Incoming {
                bundle: &message,
                priority: 3,
                copies: 1,
                source: common::label(1),
            },
            NOW,
        )
        .unwrap();
    assert!(matches!(outcome, Accepted::Stored { .. }));
    let first = qrier_crypto::FirstMessage::open(message.payload(), &w.keys.tag_key).unwrap();
    w.store
        .deliver_first(
            &message,
            &first,
            qrier_crypto::SessionConfig::default(),
            NOW,
            |_, plain| open_text(plain, NOW, false),
        )
        .unwrap();
    let snapshot = w.store.snapshot().unwrap();
    assert!(snapshot.bundles.is_empty());
    assert!(snapshot.acked.is_empty());
    assert!(w.store.has_seen(message.id()).unwrap());
}

#[test]
fn proof_of_another_bundle_is_refused() {
    let mut w = world("wrongProof");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 1, b"text");
    let first = qrier_crypto::FirstMessage::open(message.payload(), &w.keys.tag_key).unwrap();
    let before = (
        w.store.snapshot().unwrap(),
        w.store.secret_snapshot().unwrap(),
    );
    let error = w
        .store
        .deliver_first(
            &message,
            &first,
            qrier_crypto::SessionConfig::default(),
            NOW,
            |_, plain| {
                let mut delivered = open_text(plain, NOW, true)?;
                delivered.ack.as_mut().unwrap().proof = proof(999);
                Ok::<_, StoreError>(delivered)
            },
        )
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("ack")));
    assert_eq!(
        (
            w.store.snapshot().unwrap(),
            w.store.secret_snapshot().unwrap()
        ),
        before
    );
}

#[test]
fn sender_learns_about_delivery_from_the_ack() {
    let mut w = world("senderAck");
    let bob = node_keys(b"other");
    let mut rng = TestRng::new(b"senderAck");
    let session = initiate(&w.keys.me, &bob.last_resort_card, &mut rng);
    let sid = w.store.create_session(&session, NOW).unwrap();
    let sent = w
        .store
        .send(sid, NOW, |session, lamport| {
            Ok::<_, StoreError>(own_outgoing(session, lamport, NOW, 700, &mut rng))
        })
        .unwrap();
    let result = w.store.apply_ack(&proof(700), NOW).unwrap();
    assert_eq!(result.own_acked, vec![sent.bundle_id]);
    assert!(w.store.bundle(&sent.bundle_id).unwrap().is_none());
}

// -----------------------------------------------------------------------------------------------
// Порядок inbox і дірки
// -----------------------------------------------------------------------------------------------

#[test]
fn older_message_arriving_after_a_newer_one_takes_its_place() {
    let mut w = world("order");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let written: Vec<Bundle> = (1..=5).map(|n| alice.write(n, n, b"x")).collect();
    let node = alice.node();

    deliver_first_text(&mut w.store, &written[4], &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["?1-4", "5"]);
    // Старіше після новішого: стає перед ним, а дірка ділиться.
    deliver_first_text(&mut w.store, &written[1], &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["?1-1", "2", "?3-4", "5"]);
    deliver_first_text(&mut w.store, &written[3], &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["?1-1", "2", "?3-3", "4", "5"]);
    deliver_first_text(&mut w.store, &written[0], &w.keys.tag_key, NOW).unwrap();
    deliver_first_text(&mut w.store, &written[2], &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["1", "2", "3", "4", "5"]);
    let lamports: Vec<u64> = w
        .store
        .inbox(10)
        .unwrap()
        .iter()
        .map(|e| e.lamport)
        .collect();
    assert_eq!(lamports, [1, 2, 3, 4, 5]);
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

#[test]
fn equal_counters_are_ordered_by_the_time_in_the_message() {
    let mut w = world("ties");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let later = Text {
        lamport: 1,
        sent_at: NOW + 50,
        secret: 1,
        body: b"later",
    };
    let earlier = Text {
        lamport: 1,
        sent_at: NOW + 10,
        secret: 2,
        body: b"earlier",
    };
    let first = seal_text(&mut alice.session, later, NOW, &mut alice.rng);
    let second = seal_text(&mut alice.session, earlier, NOW, &mut alice.rng);
    deliver_first_text(&mut w.store, &first, &w.keys.tag_key, NOW).unwrap();
    deliver_first_text(&mut w.store, &second, &w.keys.tag_key, NOW).unwrap();
    let bodies: Vec<Vec<u8>> = w
        .store
        .inbox(10)
        .unwrap()
        .iter()
        .map(|entry| entry.body.to_vec())
        .collect();
    assert_eq!(bodies, [b"earlier".to_vec(), b"later".to_vec()]);
}

#[test]
fn own_messages_and_taken_messages_make_no_holes() {
    let mut w = world("noHoles");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let node = alice.node();
    let one = alice.write(1, 1, b"x");
    let sid = deliver_first_text(&mut w.store, &one, &w.keys.tag_key, NOW)
        .unwrap()
        .sid;

    // Власне повідомлення має значення 2, тому відповідь зі значенням 3 дірки не дає.
    let sent = w
        .store
        .send(sid, NOW, |session, lamport| {
            let mut rng = TestRng::new(b"reply");
            Ok::<_, StoreError>(own_outgoing(session, lamport, NOW, 50, &mut rng))
        })
        .unwrap();
    assert_eq!(sent.lamport, 2);
    let three = alice.write(3, 3, b"x");
    deliver_first_text(&mut w.store, &three, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["1", "3"]);

    // Забране не повертається ні повідомленням, ні діркою.
    let mids: Vec<i64> = w.store.inbox(10).unwrap().iter().map(|e| e.mid).collect();
    assert!(w.store.take_inbox(mids[0]).unwrap());
    assert!(!w.store.take_inbox(mids[0]).unwrap());
    assert_eq!(messages(&w.store, &node), ["3"]);
    let five = alice.write(5, 5, b"x");
    deliver_first_text(&mut w.store, &five, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["3", "?4-4", "5"]);
}

#[test]
fn holes_belong_to_one_conversation_and_limit_truncates_in_order() {
    let mut w = world("twoPeers");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let mut carol = peer(b"carol", &w.keys.last_resort_card);
    let a = alice.write(3, 1, b"x");
    let c = carol.write(2, 2, b"x");
    deliver_first_text(&mut w.store, &a, &w.keys.tag_key, NOW).unwrap();
    deliver_first_text(&mut w.store, &c, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &alice.node()), ["?1-2", "3"]);
    assert_eq!(messages(&w.store, &carol.node()), ["?1-1", "2"]);
    assert_eq!(w.store.conversation(&alice.node(), 1).unwrap().len(), 1);
    assert!(matches!(
        w.store.conversation(&alice.node(), 1).unwrap()[0],
        InboxItem::Waiting { first: 1, last: 2 }
    ));
}

#[test]
fn hole_disappears_when_its_bundle_can_no_longer_arrive() {
    let mut w = world("holeAge");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let node = alice.node();
    let message = alice.write(3, 1, b"x");
    deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();
    assert_eq!(messages(&w.store, &node), ["?1-2", "3"]);

    let just_before = NOW + ACK_RETENTION_SECONDS - 1;
    w.store.sweep(just_before, 1_000).unwrap();
    assert_eq!(messages(&w.store, &node), ["?1-2", "3"]);
    let result = w.store.sweep(NOW + ACK_RETENTION_SECONDS, 1_000).unwrap();
    assert!(result.removed >= 1);
    assert_eq!(messages(&w.store, &node), ["3"]);

    // Значення лишилося відомим: повідомлення з ним уже не дає нової дірки.
    let next = alice.write(4, 2, b"x");
    deliver_first_text(
        &mut w.store,
        &next,
        &w.keys.tag_key,
        NOW + ACK_RETENTION_SECONDS,
    )
    .unwrap();
    assert_eq!(messages(&w.store, &node), ["3", "4"]);
}

#[test]
fn sweep_refreshes_idle_sessions_within_its_budget() {
    let mut w = world("idle");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    // Пропущене повідомлення лишає ключ у сесії.
    let lost = alice.write(1, 1, b"x");
    let second = alice.write(2, 2, b"x");
    deliver_first_text(&mut w.store, &second, &w.keys.tag_key, NOW).unwrap();
    let keys_of = |store: &Store| {
        store.sessions_with(&alice.me.node_id()).unwrap()[0]
            .1
            .skipped_keys()
    };
    assert_eq!(keys_of(&w.store), 1);

    let ttl = qrier_crypto::ratchet::SKIPPED_KEY_TTL_SECONDS;
    let result = w.store.sweep(NOW + ttl - 1, 1_000).unwrap();
    assert!(!result.more);
    assert_eq!(keys_of(&w.store), 1, "ключ видалено завчасно");

    let result = w.store.sweep(NOW + ttl, 0).unwrap();
    assert!(result.more, "порожній бюджет лишає сесію на потім");
    assert_eq!(keys_of(&w.store), 1);
    let result = w.store.sweep(NOW + ttl, 1_000).unwrap();
    assert!(!result.more);
    assert_eq!(keys_of(&w.store), 0, "прострочений ключ лишився");

    // Прострочений ключ більше нічого не розшифровує.
    let error = deliver_first_text(&mut w.store, &lost, &w.keys.tag_key, NOW + ttl).unwrap_err();
    assert!(
        matches!(error, StoreError::Crypto(CryptoError::Replay)),
        "{error}"
    );
}

// -----------------------------------------------------------------------------------------------
// PRoPHET
// -----------------------------------------------------------------------------------------------

fn node(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn close(left: f64, right: f64) -> bool {
    (left - right).abs() < 1e-12
}

#[test]
fn estimate_decays_with_time_and_never_grows_on_a_clock_going_back() {
    let mut w = world("decay");
    let start = NOW - NOW % 3_600;
    w.store.set_prophet(&node(1), 0.5, start).unwrap();
    let gamma = PROPHET_GAMMA_PER_HOUR;
    let read = |store: &Store, at| store.prophet(&node(1), gamma, at).unwrap().unwrap();
    assert!(close(read(&w.store, start), 0.5));
    assert!(close(read(&w.store, start + 3_600), 0.5 * 0.98));
    assert!(close(read(&w.store, start + 1_800), 0.5 * 0.98f64.sqrt()));
    assert!(close(
        read(&w.store, start + 100 * 3_600),
        0.5 * 0.98f64.powi(100)
    ));
    assert!(close(read(&w.store, start - 7_200), 0.5), "час назад");
    assert!(w.store.prophet(&node(2), gamma, start).unwrap().is_none());
    // Коефіцієнт задає викликач.
    assert!(close(
        w.store
            .prophet(&node(1), 0.5, start + 3_600)
            .unwrap()
            .unwrap(),
        0.25
    ));
    // Оновлення починає відлік заново, а час лежить вниз до години.
    w.store.set_prophet(&node(1), 0.9, start + 3_700).unwrap();
    assert!(close(read(&w.store, start + 3_600), 0.9));
    let snapshot = w.store.snapshot().unwrap();
    assert_eq!(snapshot.prophet[0].2, (start + 3_600).cast_signed());
}

#[test]
fn only_estimates_of_common_contacts_are_returned() {
    let mut w = world("shared");
    for byte in 1..=4 {
        w.store.set_prophet(&node(byte), 0.5, NOW).unwrap();
    }
    let gamma = PROPHET_GAMMA_PER_HOUR;
    let got = w
        .store
        .prophet_shared(&[node(3), node(1), node(3), node(9)], gamma, NOW)
        .unwrap();
    let ids: Vec<NodeId> = got.iter().map(|entry| entry.0).collect();
    // 2 і 4 є в таблиці, але не передані; 9 передано, але оцінки немає.
    assert_eq!(ids, [node(1), node(3)]);
    assert!(w.store.prophet_shared(&[], gamma, NOW).unwrap().is_empty());
    assert!(close(
        got[0].1,
        0.5 * 0.98f64.powf((NOW % 3_600) as f64 / 3_600.0)
    ));
    let later = w
        .store
        .prophet_shared(&[node(1)], gamma, NOW + 3_600)
        .unwrap();
    assert!(later[0].1 < got[0].1, "обмін віддає значення зі згасанням");
}

#[test]
fn invalid_estimates_and_coefficients_are_refused() {
    let mut w = world("invalid");
    for p in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
        assert!(matches!(
            w.store.set_prophet(&node(1), p, NOW),
            Err(StoreError::InvalidArgument("p"))
        ));
    }
    for bound in [0.0, 1.0] {
        w.store.set_prophet(&node(1), bound, NOW).unwrap();
    }
    for gamma in [0.0, -1.0, 1.5, f64::NAN] {
        assert!(matches!(
            w.store.prophet(&node(1), gamma, NOW),
            Err(StoreError::InvalidArgument("gamma"))
        ));
        assert!(matches!(
            w.store.prophet_shared(&[node(1)], gamma, NOW),
            Err(StoreError::InvalidArgument("gamma"))
        ));
    }
    w.store.prophet(&node(1), 1.0, NOW).unwrap();
}

#[test]
fn prophet_survives_reopening() {
    let mut w = world("prophetReopen");
    w.store.set_prophet(&node(1), 0.5, NOW).unwrap();
    w.store.close(NOW).unwrap();
    let store = w
        .dir
        .open_store_raw(&KEY_A, Limits::default(), NOW)
        .unwrap();
    assert!(store.prophet(&node(1), 1.0, NOW).unwrap().is_some());
}

// -----------------------------------------------------------------------------------------------
// Шляхи, які знайшла мутаційна перевірка
// -----------------------------------------------------------------------------------------------

#[test]
fn send_refuses_a_bundle_that_is_already_known() {
    let mut w = world("knownBundle");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let message = alice.write(1, 1, b"x");
    let sid = deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW)
        .unwrap()
        .sid;
    let before = (
        w.store.snapshot().unwrap(),
        w.store.secret_snapshot().unwrap(),
    );
    // Той самий `bundle_id` міг би лишити сесію просунутою без нового bundle.
    let error = w
        .store
        .send(sid, NOW, |session, lamport| {
            let mut rng = TestRng::new(b"known");
            drop(own_outgoing(session, lamport, NOW, 70, &mut rng));
            Ok::<_, StoreError>(qrier_store::Outgoing {
                bundle: message.clone(),
                copies: 1,
            })
        })
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("bundle")));
    assert_eq!(
        (
            w.store.snapshot().unwrap(),
            w.store.secret_snapshot().unwrap()
        ),
        before
    );
}

#[test]
fn send_also_expires_old_skipped_keys() {
    let mut w = world("sendExpires");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let _lost = alice.write(1, 1, b"x");
    let second = alice.write(2, 2, b"x");
    let sid = deliver_first_text(&mut w.store, &second, &w.keys.tag_key, NOW)
        .unwrap()
        .sid;
    let keys = |store: &Store| {
        store.sessions_with(&alice.node()).unwrap()[0]
            .1
            .skipped_keys()
    };
    assert_eq!(keys(&w.store), 1);
    let later = NOW + qrier_crypto::ratchet::SKIPPED_KEY_TTL_SECONDS;
    w.store
        .send(sid, later, |session, lamport| {
            let mut rng = TestRng::new(b"late");
            Ok::<_, StoreError>(own_outgoing(session, lamport, later, 71, &mut rng))
        })
        .unwrap();
    assert_eq!(keys(&w.store), 0, "надсилання лишило прострочений ключ");
}

#[test]
fn repeated_counter_above_a_hole_leaves_the_hole_alone() {
    let mut w = world("aboveHole");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let node = alice.node();
    // Різні тексти з тим самим лічильником: той самий текст із тим самим лічильником — уже повтор (ADR-0104).
    for (lamport, secret, body) in [(2, 1, &b"x"[..]), (3, 2, b"x"), (3, 3, b"y")] {
        let message = alice.write(lamport, secret, body);
        deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();
    }
    assert_eq!(messages(&w.store, &node), ["?1-1", "2", "3", "3"]);
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

/// Повтор того самого повідомлення (той самий відправник, лічильник і текст) іншим bundle, як після оновлення
/// картки (ADR-0104): другого запису в `inbox` немає, а доставка й `seen` — як для першого.
#[test]
fn the_same_message_again_is_one_inbox_row() {
    let mut w = world("sameAgain");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let node = alice.node();
    let first = alice.write(1, 1, b"x");
    let again = alice.write(1, 2, b"x");
    let one = deliver_first_text(&mut w.store, &first, &w.keys.tag_key, NOW).unwrap();
    let two = deliver_first_text(&mut w.store, &again, &w.keys.tag_key, NOW).unwrap();
    assert!(!one.duplicate && two.duplicate);
    assert_eq!(one.mid, two.mid);
    assert_eq!(messages(&w.store, &node), ["1"]);
    assert!(w.store.has_seen(again.id()).unwrap());
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

#[test]
fn conversation_orders_by_counter_and_time_before_applying_the_limit() {
    let mut w = world("conversationOrder");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let node = alice.node();
    let texts = [
        (2, NOW + 50, 1, &b"third"[..]),
        (1, NOW + 90, 2, b"first"),
        (2, NOW + 10, 3, b"second"),
    ];
    for (lamport, sent_at, secret, body) in texts {
        let text = Text {
            lamport,
            sent_at,
            secret,
            body,
        };
        let message = seal_text(&mut alice.session, text, NOW, &mut alice.rng);
        deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();
    }
    let bodies = |store: &Store, limit| -> Vec<Vec<u8>> {
        store
            .conversation(&node, limit)
            .unwrap()
            .into_iter()
            .map(|item| match item {
                InboxItem::Message(entry) => entry.body.to_vec(),
                InboxItem::Waiting { .. } => panic!("дірки тут немає"),
            })
            .collect()
    };
    assert_eq!(
        bodies(&w.store, 10),
        [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
    );
    // Старіше прийшло пізніше, але саме воно має потрапити в обмежену вибірку.
    assert_eq!(bodies(&w.store, 2), [b"first".to_vec(), b"second".to_vec()]);
}

#[test]
fn sweep_reports_a_hole_left_over_by_its_budget() {
    let mut w = world("holeBudget");
    let mut alice = peer(b"alice", &w.keys.last_resort_card);
    let node = alice.node();
    let message = alice.write(3, 1, b"x");
    deliver_first_text(&mut w.store, &message, &w.keys.tag_key, NOW).unwrap();

    // Сесія оновлена пізно, тому наприкінці лишається лише дірка.
    let ttl = qrier_crypto::ratchet::SKIPPED_KEY_TTL_SECONDS;
    w.store.sweep(NOW + ttl + 86_400, 1_000).unwrap();
    let end = NOW + ACK_RETENTION_SECONDS;
    // Цикл обмежено: очищення, яке ніколи не закінчується, має дати падіння, а не зависання.
    let mut finished = false;
    for _ in 0..16 {
        let result = w.store.sweep(end, 1).unwrap();
        let hole_left = messages(&w.store, &node)
            .iter()
            .any(|item| item.starts_with('?'));
        assert!(
            !hole_left || result.more,
            "дірка лишилась, а more каже, що все"
        );
        if !result.more {
            finished = true;
            break;
        }
    }
    assert!(finished, "more лишається true: очищення не закінчується");
    assert_eq!(messages(&w.store, &node), ["3"]);
}

/// Сесія з контактом `other` і надсилання через неї: власний текст пишеться в історію лише
/// `send_recorded` (ADR-0071).
fn history_world(name: &str) -> (World, i64, NodeId, TestRng) {
    let mut w = world(name);
    let other = node_keys(b"history peer");
    let mut rng = TestRng::new(name.as_bytes());
    let session = initiate(&w.keys.me, &other.last_resort_card, &mut rng);
    let sid = w.store.create_session(&session, NOW).unwrap();
    (w, sid, other.me.node_id(), rng)
}

fn send_text(w: &mut World, sid: i64, text: &[u8], record: bool, rng: &mut TestRng) -> [u8; 32] {
    let seal = |session: &mut Session, lamport| {
        Ok::<_, StoreError>(own_outgoing(session, lamport, NOW, 500, rng))
    };
    let sent = if record {
        w.store.send_recorded(sid, NOW, text, seal)
    } else {
        w.store.send(sid, NOW, seal)
    };
    sent.unwrap().bundle_id
}

#[test]
fn recorded_send_keeps_the_text_and_the_ack_marks_it_delivered() {
    let (mut w, sid, peer, mut rng) = history_world("history");
    let plain = send_text(&mut w, sid, b"not kept", false, &mut rng);
    let id = send_text(&mut w, sid, b"hello", true, &mut rng);
    let entries = w.store.outbox(&peer, 10).unwrap();
    assert_eq!(entries.len(), 1, "звичайне send історії не пише");
    assert_eq!(entries[0].bundle_id, id);
    assert_eq!(entries[0].lamport, 2);
    assert_eq!(&entries[0].body[..], b"hello");
    assert_eq!(entries[0].delivered_at, None);

    assert_eq!(
        w.store
            .mark_delivered(&[id, plain, [9; 32]], NOW + 5)
            .unwrap(),
        1
    );
    assert_eq!(
        w.store.mark_delivered(&[id], NOW + 9).unwrap(),
        0,
        "двічі не ставиться"
    );
    assert_eq!(
        w.store.outbox(&peer, 10).unwrap()[0].delivered_at,
        Some(NOW + 5)
    );
    w.store.close(NOW).unwrap();
    let store = w
        .dir
        .open_store_raw(&KEY_A, Limits::default(), NOW)
        .unwrap();
    assert_eq!(
        store.outbox(&peer, 10).unwrap().len(),
        1,
        "історія переживає перевідкриття"
    );
}

#[test]
fn history_is_trimmed_oldest_delivered_first_and_read_in_order() {
    let (mut w, sid, peer, mut rng) = history_world("history trim");
    let cap = FILE_LEN / 100 * OUTBOX_PERCENT;
    let big = vec![b'x'; usize::try_from(cap / 4).unwrap()];
    let first = send_text(&mut w, sid, &big, true, &mut rng);
    let second = send_text(&mut w, sid, &big, true, &mut rng);
    w.store.mark_delivered(&[second], NOW).unwrap();
    for _ in 0..2 {
        send_text(&mut w, sid, &big, true, &mut rng);
    }
    // Четвертий запис не вміщається: іде доставлене друге, хоча перше старше.
    let ids: Vec<_> = w
        .store
        .outbox(&peer, 100)
        .unwrap()
        .iter()
        .map(|entry| entry.bundle_id)
        .collect();
    assert_eq!(ids.len(), 3);
    assert!(!ids.contains(&second), "доставлене видаляється першим");
    assert!(ids.contains(&first), "недоставлене старше лишається");
    send_text(&mut w, sid, &big, true, &mut rng);
    let entries = w.store.outbox(&peer, 100).unwrap();
    let used: u64 = entries
        .iter()
        .map(|entry| entry.body.len() as u64 + OUTBOX_ROW_BYTES)
        .sum();
    assert!(used <= cap, "{used} > {cap}");
    assert_eq!(entries.len(), 3);
    let ids: Vec<_> = entries.iter().map(|entry| entry.bundle_id).collect();
    assert!(!ids.contains(&second), "доставлене видаляється першим");
    assert!(!ids.contains(&first), "далі — найстаріше");
    assert!(
        entries
            .windows(2)
            .all(|pair| pair[0].lamport < pair[1].lamport)
    );
    assert_eq!(
        w.store.outbox(&peer, 2).unwrap().len(),
        2,
        "межа — останні записи"
    );
    assert_eq!(
        w.store.outbox(&peer, 2).unwrap()[1].bundle_id,
        entries[2].bundle_id,
        "останні, а не перші"
    );
}

#[test]
fn contact_marks_default_to_false_and_are_replaced_whole() {
    let mut w = world("marks");
    let peer = node_keys(b"marks peer").me.node_id();
    assert_eq!(
        w.store.contact_marks(&peer).unwrap(),
        ContactMarks::default()
    );
    let marks = ContactMarks {
        mutual: true,
        verified: false,
        heard: true,
    };
    w.store.set_contact_marks(&peer, marks).unwrap();
    assert_eq!(w.store.contact_marks(&peer).unwrap(), marks);
    let verified = ContactMarks {
        verified: true,
        ..ContactMarks::default()
    };
    w.store.set_contact_marks(&peer, verified).unwrap();
    assert_eq!(w.store.contact_marks(&peer).unwrap(), verified);
}

#[test]
fn contact_label_is_trimmed_replaced_removed_and_checked() {
    let mut w = world("labels");
    let peer = node_keys(b"labels peer").me.node_id();
    let other = node_keys(b"labels other").me.node_id();
    assert_eq!(w.store.contact_label(&peer).unwrap(), None);
    w.store.set_contact_label(&peer, "  Оля  ").unwrap();
    assert_eq!(
        w.store.contact_label(&peer).unwrap().as_deref(),
        Some("Оля")
    );
    w.store.set_contact_label(&other, "Друг").unwrap();
    w.store.set_contact_label(&peer, "Оля з роботи").unwrap();
    assert_eq!(
        w.store.contact_label(&peer).unwrap().as_deref(),
        Some("Оля з роботи")
    );
    assert_eq!(
        w.store.contact_label(&other).unwrap().as_deref(),
        Some("Друг")
    );
    let longest = "я".repeat(LABEL_MAX_CHARS);
    w.store.set_contact_label(&peer, &longest).unwrap();
    assert_eq!(w.store.contact_label(&peer).unwrap(), Some(longest.clone()));
    for bad in [
        format!("{longest}я"),
        "рядок\nдругий".to_owned(),
        "a\u{202e}b".to_owned(),
        "a\u{2067}b".to_owned(),
        "a\u{200f}b".to_owned(),
    ] {
        assert!(
            matches!(
                w.store.set_contact_label(&peer, &bad),
                Err(StoreError::InvalidArgument("label"))
            ),
            "{bad:?}"
        );
    }
    assert_eq!(w.store.contact_label(&peer).unwrap(), Some(longest));
    w.store.set_contact_label(&peer, "   ").unwrap();
    assert_eq!(
        w.store.contact_label(&peer).unwrap(),
        None,
        "порожня знімає"
    );
    assert_eq!(
        w.store.contact_label(&other).unwrap().as_deref(),
        Some("Друг")
    );
}

#[test]
fn passive_mode_is_off_by_default_and_survives_reopening() {
    let mut w = world("passive");
    assert!(!w.store.passive().unwrap());
    w.store.set_passive(true).unwrap();
    assert!(w.store.passive().unwrap());
    w.store.close(NOW).unwrap();
    let mut store = w
        .dir
        .open_store_raw(&KEY_A, Limits::default(), NOW)
        .unwrap();
    assert!(store.passive().unwrap(), "переживає перевідкриття");
    store.set_passive(false).unwrap();
    assert!(!store.passive().unwrap());
}

#[test]
fn usage_counts_pages_up_to_the_file_limit() {
    let (mut w, sid, _peer, mut rng) = history_world("usage");
    let before = w.store.usage().unwrap();
    assert!(before.capacity_bytes > 0 && before.capacity_bytes <= FILE_LEN);
    assert!(before.used_bytes > 0 && before.used_bytes < before.capacity_bytes);
    assert_eq!(
        before.percent(),
        u8::try_from(before.used_bytes * 100 / before.capacity_bytes).unwrap()
    );
    let big = vec![b'x'; 200_000];
    send_text(&mut w, sid, &big, true, &mut rng);
    let after = w.store.usage().unwrap();
    assert_eq!(after.capacity_bytes, before.capacity_bytes);
    assert!(
        after.used_bytes >= before.used_bytes + 150_000,
        "{after:?} після {before:?}"
    );
    assert_eq!(
        Usage {
            used_bytes: 5,
            capacity_bytes: 0
        }
        .percent(),
        100
    );
    assert_eq!(
        Usage {
            used_bytes: 999,
            capacity_bytes: 1000
        }
        .percent(),
        99
    );
    assert_eq!(
        Usage {
            used_bytes: 2000,
            capacity_bytes: 1000
        }
        .percent(),
        100,
        "не більше 100, навіть коли 200 вміщується в u8"
    );
}

#[test]
fn undelivered_own_keeps_only_recorded_messages_without_ack() {
    let (mut w, sid, _peer, mut rng) = history_world("in flight");
    let plain = send_text(&mut w, sid, b"not kept", false, &mut rng);
    let first = send_text(&mut w, sid, b"one", true, &mut rng);
    let second = send_text(&mut w, sid, b"two", true, &mut rng);
    w.store.mark_delivered(&[second], NOW).unwrap();
    assert_eq!(
        w.store
            .undelivered_own(&[plain, second, [7; 32], first])
            .unwrap(),
        vec![first]
    );
    assert!(w.store.undelivered_own(&[]).unwrap().is_empty());
}

/// Повтор запису історії в новій сесії (ADR-0104): лише ще не доставленого й лише в сесії того самого
/// співрозмовника, з тими самими лічильником, часом і текстом. Запис переходить на новий bundle, а ACK старого
/// теж позначає його доставленим.
#[test]
fn resend_moves_an_undelivered_row_to_a_new_bundle_of_the_same_peer() {
    let (mut w, sid, peer, mut rng) = history_world("resend");
    let old = send_text(&mut w, sid, b"hello", true, &mut rng);
    let stranger = node_keys(b"resend stranger");
    let foreign = initiate(&w.keys.me, &stranger.last_resort_card, &mut rng);
    let foreign_sid = w.store.create_session(&foreign, NOW).unwrap();
    let refused = w
        .store
        .resend_recorded(foreign_sid, &old, NOW + 1, |session, lamport, _, _| {
            Ok::<_, StoreError>(own_outgoing(session, lamport, NOW + 1, 501, &mut rng))
        });
    assert!(
        matches!(refused, Err(StoreError::InvalidArgument("sid"))),
        "сесія іншого співрозмовника: {refused:?}"
    );
    let same = node_keys(b"history peer");
    let fresh = initiate(&w.keys.me, &same.last_resort_card, &mut rng);
    let fresh_sid = w.store.create_session(&fresh, NOW).unwrap();
    let sent = w
        .store
        .resend_recorded(
            fresh_sid,
            &old,
            NOW + 1,
            |session, lamport, sent_at, body| {
                assert_eq!((lamport, sent_at, body), (1, NOW, &b"hello"[..]));
                Ok::<_, StoreError>(own_outgoing(session, lamport, NOW + 1, 502, &mut rng))
            },
        )
        .unwrap();
    assert_eq!(sent.lamport, 1, "лічильник той самий");
    let entries = w.store.outbox(&peer, 10).unwrap();
    assert_eq!(entries.len(), 1, "запис один");
    assert_eq!(
        entries[0].bundle_id, sent.bundle_id,
        "запис — на новому bundle"
    );
    assert_eq!(entries[0].sent_at, NOW, "час першого надсилання");
    assert_eq!(
        w.store.mark_delivered(&[old], NOW + 2).unwrap(),
        1,
        "ACK старого bundle позначає запис"
    );
    let again = w.store.resend_recorded(
        fresh_sid,
        &sent.bundle_id,
        NOW + 3,
        |session, lamport, _, _| {
            Ok::<_, StoreError>(own_outgoing(session, lamport, NOW + 3, 503, &mut rng))
        },
    );
    assert!(
        matches!(again, Err(StoreError::InvalidArgument("outbox"))),
        "доставлений не надсилається заново: {again:?}"
    );
    assert_eq!(w.store.check_invariants().unwrap(), None);
}
