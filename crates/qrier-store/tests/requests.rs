//! Запити від незнайомих (ADR-0085): межі, прийняття, відхилення, картка, місце для контактів.

mod common;

use common::{
    KEY_A, Keys, NOW, Spec, TempDir, TestRng, Text, bundle, deliver_first_text, initiate,
    node_keys, seal_text,
};
use qrier_bundle::{Bundle, SizeClass};
use qrier_crypto::{CryptoError, IdentityKeys, NodeId, PreKeyBundle, PreKeyPool, Session, TagKey};
use qrier_store::{
    ContactMarks, DECLINED_MAX, Delivery, FINGERPRINT_BYTES, InboxItem, Limits, ProfileDir,
    REQUEST_BYTES_MAX, REQUEST_MESSAGES_MAX, REQUEST_RESERVE_PERCENT, REQUESTS_MAX, Refusal,
    Request, Store, StoreError,
};

const FILE_LEN: u64 = 4 * 1024 * 1024;

struct World {
    _temp: TempDir,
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
        store,
        keys,
    }
}

/// Незнайомий: має картку вузла, а вузол його картки не має.
struct Stranger {
    me: IdentityKeys,
    session: Session,
    rng: TestRng,
    lamport: u64,
}

fn stranger(name: &str, w: &World) -> Stranger {
    let mut rng = TestRng::new(name.as_bytes());
    let me = IdentityKeys::generate(&mut rng);
    let session = initiate(&me, &w.keys.last_resort_card, &mut rng);
    Stranger {
        me,
        session,
        rng,
        lamport: 0,
    }
}

impl Stranger {
    fn node(&self) -> NodeId {
        self.me.node_id()
    }

    /// Наступне повідомлення. Без відповіді всі вони — перші повідомлення з тим самим `init_id`.
    fn write(&mut self, body: &[u8]) -> Bundle {
        self.lamport += 1;
        let text = Text {
            lamport: self.lamport,
            sent_at: NOW,
            secret: 10_000 + self.lamport,
            body,
        };
        seal_text(&mut self.session, text, NOW, &mut self.rng)
    }

    /// Та сама ідентичність починає нову сесію: новий `init_id`.
    fn restart(&mut self, w: &World) {
        self.session = initiate(&self.me, &w.keys.last_resort_card, &mut self.rng);
        self.lamport = 0;
    }

    /// Картка цього вузла, як її передали б файлом.
    fn card(&mut self) -> PreKeyBundle {
        let pool = PreKeyPool::new(&mut self.rng);
        let tag_key = TagKey::generate(&mut self.rng);
        PreKeyBundle::create(
            &self.me,
            &pool.last_resort_public(),
            &tag_key,
            &TagKey::from_bytes(&[0x52; 32]),
            NOW + 365 * 86_400,
            &mut self.rng,
        )
        .unwrap()
    }
}

fn deliver(w: &mut World, bundle: &Bundle, now: u64) -> Result<Delivery, StoreError> {
    deliver_first_text(&mut w.store, bundle, &w.keys.tag_key, now)
}

fn send(w: &mut World, from: &mut Stranger, body: &[u8], now: u64) -> Result<Delivery, StoreError> {
    let message = from.write(body);
    deliver(w, &message, now)
}

/// Стан бази й секретів: відмова не має змінити нічого.
fn state(w: &World) -> (qrier_store::Snapshot, qrier_store::SecretSnapshot) {
    (
        w.store.snapshot().unwrap(),
        w.store.secret_snapshot().unwrap(),
    )
}

fn refused(result: Result<Delivery, StoreError>) -> Refusal {
    match result {
        Err(StoreError::Refused(reason)) => reason,
        other => panic!("очікувалася відмова, а не {other:?}"),
    }
}

fn messages(store: &Store, node: &NodeId) -> usize {
    store.conversation(node, 1_000).unwrap().len()
}

/// Лише отримані повідомлення, без «очікуємо».
fn received(store: &Store, node: &NodeId) -> usize {
    store
        .conversation(node, 1_000)
        .unwrap()
        .iter()
        .filter(|item| matches!(item, InboxItem::Message(_)))
        .count()
}

#[test]
fn a_stranger_becomes_a_request_with_counts_and_times() {
    let mut w = world("request");
    let mut alice = stranger("alice", &w);
    for (index, body) in [&b"one"[..], b"two!", b"three"].into_iter().enumerate() {
        send(&mut w, &mut alice, body, NOW + 10 * index as u64).unwrap();
    }
    assert_eq!(
        w.store.requests().unwrap(),
        [Request {
            node_id: alice.node(),
            messages: 3,
            bytes: 12,
            first_at: NOW,
            last_at: NOW + 20,
        }]
    );
    assert!(w.store.is_request(&alice.node()).unwrap());
    assert!(!w.store.is_contact(&alice.node()).unwrap());
    assert!(w.store.accepted().unwrap().is_empty());
    assert!(!w.store.is_declined(&alice.node()).unwrap());
}

#[test]
fn requests_are_ordered_by_the_latest_message() {
    let mut w = world("order");
    let (mut alice, mut carol) = (stranger("alice", &w), stranger("carol", &w));
    send(&mut w, &mut alice, b"a", NOW).unwrap();
    send(&mut w, &mut carol, b"c", NOW + 5).unwrap();
    send(&mut w, &mut alice, b"a", NOW + 9).unwrap();
    let order: Vec<NodeId> = w
        .store
        .requests()
        .unwrap()
        .into_iter()
        .map(|r| r.node_id)
        .collect();
    assert_eq!(order, [alice.node(), carol.node()]);
}

#[test]
fn accept_makes_a_contact_without_a_card_marked_heard_only() {
    let mut w = world("accept");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"hello", NOW).unwrap();
    w.store
        .set_contact_marks(
            &alice.node(),
            ContactMarks {
                mutual: true,
                verified: true,
                heard: true,
            },
        )
        .unwrap();
    w.store.accept_request(&alice.node(), NOW + 1).unwrap();

    assert!(w.store.requests().unwrap().is_empty());
    assert!(!w.store.is_request(&alice.node()).unwrap());
    assert!(w.store.is_contact(&alice.node()).unwrap());
    assert_eq!(w.store.accepted().unwrap(), [alice.node()]);
    assert!(w.store.contacts().unwrap().is_empty(), "картки немає");
    assert_eq!(
        w.store.contact_marks(&alice.node()).unwrap(),
        ContactMarks {
            mutual: false,
            verified: false,
            heard: true,
        }
    );
    assert_eq!(messages(&w.store, &alice.node()), 1, "історія лишається");
    assert_eq!(w.store.sessions_with(&alice.node()).unwrap().len(), 1);

    // Контакт не має меж запиту.
    for _ in 0..REQUEST_MESSAGES_MAX + 2 {
        send(&mut w, &mut alice, b"more", NOW + 2).unwrap();
    }
    assert_eq!(
        w.store
            .accept_request(&alice.node(), NOW + 3)
            .unwrap_err()
            .to_string(),
        StoreError::InvalidArgument("request").to_string()
    );
}

#[test]
fn accept_and_decline_need_an_open_request() {
    let mut w = world("notRequest");
    let nobody = NodeId::from_bytes([7; 32]);
    let before = state(&w);
    assert!(matches!(
        w.store.accept_request(&nobody, NOW),
        Err(StoreError::InvalidArgument("request"))
    ));
    assert!(matches!(
        w.store.decline_request(&nobody, NOW),
        Err(StoreError::InvalidArgument("request"))
    ));
    assert_eq!(state(&w), before);
}

/// Відхилення видаляє повідомлення, дірки, позначки й мітку, а сесія лишається «сплячою» (рішення власника
/// 2026-11-15, знахідка №11, ADR-0085): наступні повідомлення відкидаються без жодної зміни стану, зокрема
/// стану сесії, бо транзакція відкочується.
#[test]
fn decline_removes_the_messages_keeps_the_session_asleep_and_refuses_later_ones() {
    let mut w = world("decline");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    // Пропущене значення лічильника дає дірку: відхилення має прибрати й її.
    alice.lamport += 1;
    send(&mut w, &mut alice, b"three", NOW).unwrap();
    assert_eq!(
        messages(&w.store, &alice.node()),
        3,
        "два повідомлення й дірка"
    );
    w.store
        .set_contact_marks(
            &alice.node(),
            ContactMarks {
                heard: true,
                ..ContactMarks::default()
            },
        )
        .unwrap();
    w.store.set_contact_label(&alice.node(), "хтось").unwrap();
    w.store.decline_request(&alice.node(), NOW + 60).unwrap();

    let node = alice.node();
    assert!(w.store.requests().unwrap().is_empty());
    assert_eq!(messages(&w.store, &node), 0);
    assert_eq!(
        w.store.sessions_with(&node).unwrap().len(),
        1,
        "сесія спить"
    );
    assert_eq!(
        w.store.contact_marks(&node).unwrap(),
        ContactMarks::default()
    );
    assert_eq!(w.store.contact_label(&node).unwrap(), None);
    assert!(w.store.is_declined(&node).unwrap());
    assert_eq!(w.store.declined_at(&node).unwrap(), Some(NOW + 60));
    let snapshot = w.store.snapshot().unwrap();
    assert!(
        snapshot
            .clocks
            .iter()
            .all(|(peer, _)| peer != node.as_bytes())
    );

    // Наступне повідомлення тієї самої сесії розшифровується сплячою сесією, але не зберігається: стан
    // сесії, пулу й бази лишається тим самим.
    let before = state(&w);
    assert_eq!(
        refused(send(&mut w, &mut alice, b"four", NOW + 61)),
        Refusal::Declined
    );
    assert_eq!(state(&w), before);

    // Нова сесія тієї самої ідентичності: розшифровано, але не збережено, і pre-key не витрачено.
    alice.restart(&w);
    assert_eq!(
        refused(send(&mut w, &mut alice, b"again", NOW + 62)),
        Refusal::Declined
    );
    assert_eq!(state(&w), before);
}

#[test]
fn adding_the_card_lifts_the_decline() {
    let mut w = world("lift");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    w.store.decline_request(&alice.node(), NOW).unwrap();
    let card = alice.card();
    w.store.add_contact(&card, NOW + 1).unwrap();
    assert!(!w.store.is_declined(&alice.node()).unwrap());
    // Відправник без відповіді продовжує ту саму сесію (знахідка №11): картка будить сплячу сесію.
    send(&mut w, &mut alice, b"after the card", NOW + 2).unwrap();
    // Лічильник розмови відхилення видалило, а відправник продовжує свій: на місці видаленого першого
    // повідомлення — «очікуємо» (ADR-0085, ревізія 2026-11-15).
    assert_eq!(
        w.store.conversation(&alice.node(), 10).unwrap()[0],
        InboxItem::Waiting { first: 1, last: 1 }
    );
    assert_eq!(received(&w.store, &alice.node()), 1);
    assert_eq!(
        w.store.sessions_with(&alice.node()).unwrap().len(),
        1,
        "та сама сесія"
    );
    assert!(w.store.requests().unwrap().is_empty(), "це контакт");
}

#[test]
fn adding_the_card_of_a_request_keeps_its_history() {
    let mut w = world("cardOfRequest");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    send(&mut w, &mut alice, b"two", NOW).unwrap();
    let card = alice.card();
    w.store.add_contact(&card, NOW + 1).unwrap();
    assert!(!w.store.is_request(&alice.node()).unwrap());
    assert!(w.store.is_contact(&alice.node()).unwrap());
    assert_eq!(messages(&w.store, &alice.node()), 2);
    assert_eq!(w.store.sessions_with(&alice.node()).unwrap().len(), 1);
}

#[test]
fn the_card_of_an_accepted_request_replaces_the_cardless_entry() {
    let mut w = world("cardAfterAccept");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    w.store.accept_request(&alice.node(), NOW).unwrap();
    let card = alice.card();
    w.store.add_contact(&card, NOW + 1).unwrap();
    assert!(w.store.accepted().unwrap().is_empty());
    assert!(
        w.store.snapshot().unwrap().accepted.is_empty(),
        "рядок контакта без картки видалено"
    );
    assert_eq!(w.store.contacts().unwrap().len(), 1);
    assert!(w.store.is_contact(&alice.node()).unwrap());
}

#[test]
fn a_new_stranger_beyond_the_open_requests_is_refused() {
    let mut w = world("manyRequests");
    let mut strangers: Vec<Stranger> = (0..=REQUESTS_MAX)
        .map(|index| stranger(&format!("stranger {index}"), &w))
        .collect();
    let (last, open) = strangers.split_last_mut().unwrap();
    for one in open.iter_mut() {
        send(&mut w, one, b"hi", NOW).unwrap();
    }
    assert_eq!(w.store.requests().unwrap().len() as u64, REQUESTS_MAX);
    let before = state(&w);
    assert_eq!(
        refused(send(&mut w, last, b"hi", NOW)),
        Refusal::TooManyRequests
    );
    assert_eq!(state(&w), before);

    // Відкритий запит отримує й далі; після прийняття одного місце звільняється.
    send(&mut w, &mut open[0], b"again", NOW).unwrap();
    w.store.accept_request(&open[1].node(), NOW).unwrap();
    last.restart(&w);
    send(&mut w, last, b"hi", NOW).unwrap();
    assert_eq!(w.store.requests().unwrap().len() as u64, REQUESTS_MAX);
}

#[test]
fn messages_beyond_the_limit_of_a_request_are_refused() {
    let mut w = world("manyMessages");
    let mut alice = stranger("alice", &w);
    for _ in 0..REQUEST_MESSAGES_MAX {
        send(&mut w, &mut alice, b"x", NOW).unwrap();
    }
    let before = state(&w);
    assert_eq!(
        refused(send(&mut w, &mut alice, b"x", NOW)),
        Refusal::TooManyMessages
    );
    assert_eq!(state(&w), before);
}

#[test]
fn bytes_beyond_the_limit_of_a_request_are_refused() {
    let mut w = world("manyBytes");
    let mut alice = stranger("alice", &w);
    let long = vec![b'a'; 10 * 1024];
    for _ in 0..3 {
        send(&mut w, &mut alice, &long, NOW).unwrap();
    }
    let left = REQUEST_BYTES_MAX - 3 * long.len() as u64;
    let before = state(&w);
    let over = vec![b'b'; usize::try_from(left).unwrap() + 1];
    assert_eq!(
        refused(send(&mut w, &mut alice, &over, NOW)),
        Refusal::TooManyBytes
    );
    assert_eq!(state(&w), before);
    // Рівно до межі ще можна; refused-повідомлення вже витратило свій lamport у відправника.
    let exact = vec![b'c'; usize::try_from(left).unwrap()];
    send(&mut w, &mut alice, &exact, NOW).unwrap();
    assert_eq!(w.store.requests().unwrap()[0].bytes, REQUEST_BYTES_MAX);
}

#[test]
fn the_declined_list_keeps_the_latest_declines() {
    let mut w = world("declinedList");
    let count = DECLINED_MAX + 1;
    let mut nodes = Vec::new();
    for index in 0..count {
        let mut one = stranger(&format!("declined {index}"), &w);
        send(&mut w, &mut one, b"spam", NOW + index).unwrap();
        w.store.decline_request(&one.node(), NOW + index).unwrap();
        nodes.push(one.node());
    }
    assert!(
        !w.store.is_declined(&nodes[0]).unwrap(),
        "найдавніше витіснено"
    );
    assert!(
        w.store.sessions_with(&nodes[0]).unwrap().is_empty(),
        "разом із його сплячою сесією"
    );
    assert!(
        nodes[1..]
            .iter()
            .all(|node| w.store.sessions_with(node).unwrap().len() == 1),
        "сесії решти відхилених сплять"
    );
    assert!(
        nodes[1..]
            .iter()
            .all(|node| w.store.is_declined(node).unwrap())
    );
    assert_eq!(
        w.store.snapshot().unwrap().declined.len() as u64,
        DECLINED_MAX
    );
}

#[test]
fn requests_leave_the_last_part_of_the_file_to_contacts() {
    let mut w = world("reserve");
    let (mut alice, mut carol) = (stranger("alice", &w), stranger("carol", &w));
    send(&mut w, &mut alice, b"request", NOW).unwrap();
    send(&mut w, &mut carol, b"contact", NOW).unwrap();
    w.store.accept_request(&carol.node(), NOW).unwrap();

    // Власні bundle 64 KiB займають файл, доки до межі не лишиться менше за резерв.
    let mut seed = 1;
    while w.store.usage().unwrap().percent() < 100 - REQUEST_RESERVE_PERCENT {
        let own = bundle(Spec {
            class: SizeClass::K64,
            ..Spec::new(seed, seed)
        });
        assert!(w.store.queue_own(&own, 1, NOW).unwrap());
        seed += 1;
    }
    let before = state(&w);
    assert_eq!(
        refused(send(&mut w, &mut alice, b"more", NOW)),
        Refusal::NoRoom
    );
    assert_eq!(state(&w), before);
    send(&mut w, &mut carol, b"still fits", NOW).unwrap();
    assert_eq!(messages(&w.store, &carol.node()), 2);
}

#[test]
fn a_declined_stranger_never_reaches_the_inbox_while_contacts_do() {
    // Відхилений відправник і ліміт запитів не зачіпають контактів: перевірка іде після «контакт?».
    let mut w = world("contactsFirst");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    w.store.accept_request(&alice.node(), NOW).unwrap();
    let mut strangers: Vec<Stranger> = (0..REQUESTS_MAX)
        .map(|index| stranger(&format!("filler {index}"), &w))
        .collect();
    for one in &mut strangers {
        send(&mut w, one, b"hi", NOW).unwrap();
    }
    send(&mut w, &mut alice, b"contact still gets through", NOW).unwrap();
    assert_eq!(messages(&w.store, &alice.node()), 2);
}

/// Відкинуте перше повідомлення (ADR-0085, п. 6): лише `bundle_id` у `seen`, тіло, якщо лежало як чуже, видалено.
#[test]
fn a_refused_first_message_leaves_only_its_id_in_seen() {
    let mut w = world("refused");
    let held = bundle(Spec::new(77, 77));
    w.store
        .accept(
            &qrier_store::Incoming {
                bundle: &held,
                priority: 0,
                copies: 2,
                source: common::label(3),
            },
            NOW,
        )
        .unwrap();
    assert!(w.store.bundle(held.id()).unwrap().is_some());
    let fresh = bundle(Spec::new(78, 78));
    for one in [&held, &fresh] {
        w.store.remember_refused(one, NOW).unwrap();
        assert!(w.store.bundle(one.id()).unwrap().is_none(), "тіла немає");
        assert!(w.store.has_seen(one.id()).unwrap(), "id у seen");
    }
    assert!(w.store.inbox(10).unwrap().is_empty());
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

/// Відхилення прибирає все, що вузол міг накопичити про незнайомого: оцінку PRoPHET і статистику передач
/// (незнайомий із сесією розкривається на прямій зустрічі) і власну історію (профілі до v6).
#[test]
fn decline_removes_prophet_handoffs_stats_and_outbox_of_the_stranger() {
    let mut w = world("declineAll");
    let mut alice = stranger("alice", &w);
    send(&mut w, &mut alice, b"hi", NOW).unwrap();
    let node = alice.node();
    w.store.set_prophet(&node, 0.5, NOW).unwrap();
    let own = bundle(Spec::new(90, 90));
    assert!(w.store.queue_own(&own, 4, NOW).unwrap());
    w.store
        .hand_over_batch(&[(*own.id(), 2)], &node, NOW)
        .unwrap();
    let sid = w.store.sessions_with(&node).unwrap()[0].0;
    w.store
        .send_recorded(sid, NOW, b"old", |session, lamport| {
            let mut rng = TestRng::new(b"old outbox");
            Ok::<_, StoreError>(common::own_outgoing(session, lamport, NOW, 91, &mut rng))
        })
        .unwrap();
    let count = |w: &World, table: &str, column: &str| {
        w.store
            .query_text(&format!(
                "SELECT cast(count(*) AS TEXT) FROM {table} WHERE {column} = x'{}'",
                node.as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ))
            .unwrap()
    };
    assert_eq!(count(&w, "prophet", "contact_node_id"), "1");
    assert_eq!(count(&w, "handoffs", "contact_node_id"), "1");
    assert_eq!(count(&w, "contact_stats", "contact_node_id"), "1");
    assert_eq!(count(&w, "outbox", "peer"), "1");
    w.store
        .set_fingerprint(&node, &[5; FINGERPRINT_BYTES])
        .unwrap();
    assert_eq!(count(&w, "fingerprints", "node_id"), "1");

    w.store.decline_request(&node, NOW + 1).unwrap();
    for (table, column) in [
        ("prophet", "contact_node_id"),
        ("handoffs", "contact_node_id"),
        ("contact_stats", "contact_node_id"),
        ("outbox", "peer"),
        ("fingerprints", "node_id"),
    ] {
        assert_eq!(count(&w, table, column), "0", "{table}");
    }
    assert_eq!(w.store.check_invariants().unwrap(), None);
}

/// Синхронізація бачить лише сесії контактів (рішення власника 2026-11-13, ADR-0085). Тегів не дають
/// відкритий запит, відхилений відправник (його сесій уже немає) і сесія з вузлом без картки. Дають їх
/// контакт із карткою, навіть якщо від нього є вхідні, і прийнятий запит. Межа рахує лише ті сесії, що
/// лишилися. Доставка й далі бачить усі сесії: [`Store::recv_tag_keys`] не змінився.
#[test]
fn sync_sees_only_sessions_of_contacts() {
    let mut w = world("sync tag keys");
    let tag_key = TagKey::from_bytes(w.keys.tag_key.as_bytes());
    let deliver = |w: &mut World, who: &mut Stranger, now: u64| {
        let first = who.write(b"hi");
        deliver_first_text(&mut w.store, &first, &tag_key, now).unwrap();
    };
    let mut carded = stranger("sync carded", &w);
    deliver(&mut w, &mut carded, NOW);
    let card = carded.card();
    w.store.add_contact(&card, NOW).unwrap();
    let mut open = stranger("sync open", &w);
    deliver(&mut w, &mut open, NOW + 1);
    let mut accepted = stranger("sync accepted", &w);
    deliver(&mut w, &mut accepted, NOW + 2);
    w.store.accept_request(&accepted.node(), NOW + 2).unwrap();
    let mut declined = stranger("sync declined", &w);
    deliver(&mut w, &mut declined, NOW + 3);
    let mut rng = TestRng::new(b"sync no card");
    let cardless = node_keys(b"sync cardless");
    let ours = initiate(&w.keys.me, &cardless.last_resort_card, &mut rng);
    w.store.create_session(&ours, NOW + 4).unwrap();

    let peers = |keys: Vec<qrier_store::SessionTags>| -> Vec<NodeId> {
        keys.into_iter().map(|tags| tags.peer).collect()
    };
    assert_eq!(
        peers(w.store.recv_tag_keys(10).unwrap()),
        [
            cardless.me.node_id(),
            declined.node(),
            accepted.node(),
            open.node(),
            carded.node()
        ]
    );
    assert_eq!(
        peers(w.store.sync_tag_keys(10).unwrap()),
        [accepted.node(), carded.node()]
    );
    assert_eq!(
        peers(w.store.sync_tag_keys(1).unwrap()),
        [accepted.node()],
        "межа рахує лише сесії контактів"
    );
    assert!(w.store.sync_tag_keys(0).unwrap().is_empty());

    // Сесія відхиленого спить (ADR-0085, ревізія 2026-11-15): доставка її бачить, синхронізація — ні.
    w.store.decline_request(&declined.node(), NOW + 5).unwrap();
    assert_eq!(w.store.sessions_with(&declined.node()).unwrap().len(), 1);
    assert!(peers(w.store.recv_tag_keys(10).unwrap()).contains(&declined.node()));
    assert!(!peers(w.store.sync_tag_keys(10).unwrap()).contains(&declined.node()));
    // Прийняття вмикає сесію для синхронізації.
    w.store.accept_request(&open.node(), NOW + 6).unwrap();
    assert_eq!(
        peers(w.store.sync_tag_keys(10).unwrap()),
        [accepted.node(), open.node(), carded.node()]
    );
}

/// Картка будить сплячу сесію після `refused` відкинутих повідомлень тієї самої сесії. Відкинуті не змінили
/// стану сесії, тож наступне повідомлення має пропустити `refused` ключів ланцюга. Межа пропуску —
/// `SessionConfig::max_skip` = 1000 (`qrier-crypto`, ratchet).
fn after_the_card(refused_count: usize) -> Result<Delivery, StoreError> {
    let mut w = world(&format!("skip {refused_count}"));
    let mut alice = stranger(&format!("skip alice {refused_count}"), &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    w.store.decline_request(&alice.node(), NOW).unwrap();
    for _ in 0..refused_count {
        assert!(send(&mut w, &mut alice, b"x", NOW + 1).is_err());
    }
    let card = alice.card();
    w.store.add_contact(&card, NOW + 2).unwrap();
    send(&mut w, &mut alice, b"after the card", NOW + 3)
}

#[test]
fn a_card_wakes_the_session_up_to_the_skip_limit() {
    let limit = qrier_crypto::SessionConfig::default().max_skip as usize;
    assert_eq!(limit, 1000);
    for refused_count in [1, 20, limit] {
        assert!(
            after_the_card(refused_count).is_ok(),
            "{refused_count} відкинутих"
        );
    }
    assert!(matches!(
        after_the_card(limit + 1),
        Err(StoreError::Crypto(CryptoError::TooManySkipped))
    ));
}

/// Побічний ефект списку відповідей пулу (знахідка №11): витіснений зі списку відхилених відправник
/// втрачає сплячу сесію, а пул пам'ятає лише останні `MAX_RESPONDED_INITS` = 1024 `init_id`. Доки `init_id`
/// пам'ятається, повідомлення старої сесії відкидаються (`AlreadyResponded`); коли його забуто, те саме
/// перше повідомлення знову створює сесію, і відправник — уже не відхилений — стає запитом.
#[test]
#[ignore = "≈ 1 хв: 1024 перших повідомлень; перевірка знахідки №11, запуск із --ignored"]
fn an_evicted_and_forgotten_sender_can_become_a_request_again() {
    let mut w = world("forgotten");
    let mut alice = stranger("forgotten alice", &w);
    send(&mut w, &mut alice, b"one", NOW).unwrap();
    w.store.decline_request(&alice.node(), NOW).unwrap();
    let others = qrier_crypto::prekey::MAX_RESPONDED_INITS;
    for index in 0..others {
        let mut one = stranger(&format!("forgotten {index}"), &w);
        let at = NOW + 1 + index as u64;
        send(&mut w, &mut one, b"spam", at).unwrap();
        w.store.decline_request(&one.node(), at).unwrap();
        if index as u64 == DECLINED_MAX {
            assert!(!w.store.is_declined(&alice.node()).unwrap(), "витіснено");
            assert!(w.store.sessions_with(&alice.node()).unwrap().is_empty());
            assert!(matches!(
                send(&mut w, &mut alice, b"too early", at),
                Err(StoreError::Crypto(CryptoError::AlreadyResponded))
            ));
        }
    }
    let at = NOW + 2 + others as u64;
    send(&mut w, &mut alice, b"again", at).unwrap();
    let requests = w.store.requests().unwrap();
    assert!(
        requests
            .iter()
            .any(|request| request.node_id == alice.node())
    );
    assert_eq!(received(&w.store, &alice.node()), 1);
}

/// Відбиток зберігається за `node_id` і замінюється тим самим ключем; чужого не видно (ADR-0075).
#[test]
fn fingerprints_are_stored_by_node_id() {
    let mut w = world("fingerprints");
    let node = NodeId::from_bytes([7; 32]);
    assert_eq!(w.store.fingerprint(&node).unwrap(), None);
    w.store
        .set_fingerprint(&node, &[1; FINGERPRINT_BYTES])
        .unwrap();
    assert_eq!(
        w.store.fingerprint(&node).unwrap(),
        Some([1; FINGERPRINT_BYTES])
    );
    w.store
        .set_fingerprint(&node, &[2; FINGERPRINT_BYTES])
        .unwrap();
    assert_eq!(
        w.store.fingerprint(&node).unwrap(),
        Some([2; FINGERPRINT_BYTES])
    );
    assert_eq!(
        w.store.fingerprint(&NodeId::from_bytes([8; 32])).unwrap(),
        None
    );
}
