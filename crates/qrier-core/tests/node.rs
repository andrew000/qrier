//! `Node` на справжніх сховищах і сесіях, зустрічі без рантайму.

mod common;

use common::{
    DAY, HOUR, NOW, Party, ROOM, STREAM, befriend, configs, meet, party, party_with, rand_fill,
    store_common, talk,
};
use qrier_bundle::{
    BundleParams, Envelope, Flags, Kind, MAX_PRIORITY, SizeClass, pad, split_frames,
};
use qrier_core::node::{BAN_SECONDS, LINK_ROTATION_SECONDS};
use qrier_core::{NodeError, NodeParams};
use qrier_crypto::{Epoch, SenderForm};
use qrier_router::{Gc, Strategy, Suspicion, initial_copies, ttl_of};
use qrier_store::{Incoming, Outgoing};
use qrier_sync::{Framing, LinkCaps, LinkClass, Outcome, Stage};

const MID_DAY: u64 = NOW - NOW % DAY + 12 * HOUR;

fn message_time() -> u64 {
    MID_DAY
}

// -----------------------------------------------------------------------------------------------
// Параметри
// -----------------------------------------------------------------------------------------------

#[test]
fn default_parameters_come_from_the_router() {
    let params = NodeParams::new();
    assert_eq!(Some(params.direct_copies), initial_copies(Kind::Direct));
    assert_eq!(Some(params.ack_copies), initial_copies(Kind::Ack));
    assert_eq!(Some(params.direct_ttl), ttl_of(Kind::Direct));
    assert_eq!(Some(params.ack_ttl), ttl_of(Kind::Ack));
    assert_eq!(params.suspicion, Some(Suspicion::default()));
    assert_eq!(params.gc, Gc::default());
    assert!((params.gamma - qrier_store::PROPHET_GAMMA_PER_HOUR).abs() < f64::EPSILON);
}

#[test]
fn run_parameters_reach_the_bundles() {
    let mut params = NodeParams::new();
    params.direct_copies = 6;
    params.direct_ttl = 3 * 86_400;
    let mut a = party_with("params a", params);
    let mut acks = NodeParams::new();
    acks.ack_copies = 3;
    acks.ack_ttl = 86_400;
    let mut b = party_with("params b", acks);
    befriend(&mut a, &mut b);
    let id = a.send(&b.id(), b"x", NOW);
    assert_eq!(a.copies(&id), Some(6));
    let bundle = a.node.store().bundle(&id).unwrap().unwrap();
    assert_eq!(bundle.ttl(), 3 * 86_400);

    let before: Vec<_> = b.node.store().snapshot().unwrap().bundles;
    assert!(before.is_empty());
    meet(&mut a, &mut b, NOW);
    let rows = b.node.store().snapshot().unwrap().bundles;
    let own: Vec<_> = rows.iter().filter(|row| row.origin == 1).collect();
    assert_eq!(own.len(), 1, "ACK лежить як власний bundle адресата");
    assert_eq!(own[0].copies_left, 3);
    assert_eq!(own[0].expires_at - own[0].first_seen, 86_400);
}

// -----------------------------------------------------------------------------------------------
// Надсилання і доставка
// -----------------------------------------------------------------------------------------------

#[test]
fn first_message_reply_and_ack_go_all_the_way() {
    let (mut a, mut b) = (party("flow a"), party("flow b"));
    befriend(&mut a, &mut b);
    let first = a.send(&b.id(), "привіт".as_bytes(), NOW);

    let (report_a, report_b) = meet(&mut a, &mut b, NOW);
    assert_eq!(report_b.outcome, Some(Outcome::Completed));
    assert_eq!(report_a.outcome, Some(Outcome::Completed));
    assert_eq!(b.bodies(), ["привіт".as_bytes()]);
    assert_eq!(report_b.received.len(), 1);
    assert_eq!(report_b.received[0].bundle_id, first);
    assert_eq!(report_b.received[0].delivery.peer, a.id());
    assert!(report_b.received[0].delivery.new_session.is_some());
    assert_eq!(report_b.peer, None, "у відправника ще не було сесії з нами");
    assert_eq!(report_a.own_acked, Vec::<[u8; 32]>::new());
    assert!(a.holds(&first), "власний bundle лежить до ACK");

    // Відповідь іде вже парним тегом, а наступна зустріч приносить докази.
    let reply = b.send(&a.id(), b"reply", NOW + 60);
    let (report_a, report_b) = meet(&mut a, &mut b, NOW + 120);
    assert_eq!(report_a.peer, Some(b.id()));
    assert_eq!(report_b.peer, Some(a.id()));
    assert_eq!(a.bodies(), [b"reply".as_slice()]);
    assert_eq!(report_a.received[0].bundle_id, reply);
    assert_eq!(report_a.received[0].delivery.new_session, None);
    assert_eq!(report_a.own_acked, [first], "статус «доставлено»");
    assert!(!a.holds(&first), "ACK прибрав власний bundle");
    assert!(report_a.removed_by_acks >= 1);
}

#[test]
fn inbox_keeps_time_and_counter_of_the_message() {
    let (mut a, mut b) = (party("fields a"), party("fields b"));
    befriend(&mut a, &mut b);
    a.send(&b.id(), b"one", NOW + 5);
    a.send(&b.id(), b"two", NOW + 6);
    meet(&mut a, &mut b, NOW + 7);
    let inbox = b.node.store().inbox(10).unwrap();
    assert_eq!(inbox.len(), 2);
    assert_eq!(
        (inbox[0].lamport, inbox[0].sent_at),
        (1, NOW + 5),
        "поля тексту"
    );
    assert_eq!((inbox[1].lamport, inbox[1].sent_at), (2, NOW + 6));
    assert_eq!(inbox[0].received_at, NOW + 7);
    assert_eq!(inbox[0].peer, a.id());
}

#[test]
fn first_message_form_decides_the_class() {
    let (mut a, mut b) = (party("form a"), party("form b"));
    befriend(&mut a, &mut b);
    let full = a
        .node
        .send(&b.id(), b"x", SenderForm::FullIdentity, NOW, &mut a.rng)
        .unwrap();
    let bundle = a.node.store().bundle(&full.bundle_id).unwrap().unwrap();
    assert_eq!(bundle.size_class(), SizeClass::K16);

    let (mut c, mut d) = (party("form c"), party("form d"));
    befriend(&mut c, &mut d);
    let short = c
        .node
        .send(&d.id(), b"x", SenderForm::NodeIdOnly, NOW, &mut c.rng)
        .unwrap();
    let bundle = c.node.store().bundle(&short.bundle_id).unwrap().unwrap();
    assert_eq!(bundle.size_class(), SizeClass::K4);
    meet(&mut c, &mut d, NOW);
    assert_eq!(d.bodies(), [b"x".as_slice()], "адресат знає відправника");
}

#[test]
fn bundle_header_follows_the_architecture() {
    let (mut a, mut b) = (party("header a"), party("header b"));
    befriend(&mut a, &mut b);
    let at = NOW + 1_234;
    let id = a.send(&b.id(), b"x", at);
    let bundle = a.node.store().bundle(&id).unwrap().unwrap();
    assert_eq!(bundle.kind(), Kind::Direct);
    assert_eq!(
        bundle.created_at(),
        at - at % HOUR,
        "час заголовка вниз до години"
    );
    assert_eq!(bundle.priority(), 0);
    // Картка B, за якою пише A: тег першого контакту — з її одноразового ключа, `route_hint` — зі сталого
    // ключа вузла, однакового в усіх картках B (ADR-0102).
    let card = a.node.store().contacts().unwrap()[0]
        .clone()
        .verify(at)
        .unwrap();
    let epoch = Epoch::from_unix(at);
    assert_eq!(
        bundle.dest_tag(),
        card.first_contact_tag_key().first_contact_tag(epoch)
    );
    assert_eq!(bundle.route_hint(), card.route_hint_key().route_hint(epoch));
    let another = b.card().verify(at).unwrap();
    assert_eq!(
        another.route_hint_key().as_bytes(),
        card.route_hint_key().as_bytes()
    );
    assert_ne!(
        another.first_contact_tag_key().as_bytes(),
        card.first_contact_tag_key().as_bytes()
    );
}

#[test]
fn large_body_takes_a_larger_class_and_too_large_is_refused() {
    let (mut a, mut b) = (party("large a"), party("large b"));
    talk(&mut a, &mut b, NOW);
    let id = b.send(&a.id(), &[7; 30_000], NOW);
    let bundle = b.node.store().bundle(&id).unwrap().unwrap();
    assert_eq!(bundle.size_class(), SizeClass::K64);
    let too_large = b.node.send(
        &a.id(),
        &[7; 70_000],
        SenderForm::NodeIdOnly,
        NOW,
        &mut b.rng,
    );
    assert!(matches!(too_large, Err(NodeError::TooLarge)));
}

/// На вузькому лінку bundle 64 KiB не починається, а звіт показує статус «чекає кращого лінка».
#[test]
fn large_bundle_waits_for_a_better_link() {
    let (mut a, mut b) = (party("deferred a"), party("deferred b"));
    talk(&mut a, &mut b, NOW);
    let id = b.send(&a.id(), &[7; 30_000], NOW);
    let narrow = LinkCaps {
        framing: Framing::Stream,
        class: LinkClass::Low {
            contact_bytes: qrier_sync::LOW_CONTACT_BYTES,
        },
        transport_id: 0,
    };
    let (_, report_b) = common::meet_recorded(
        &mut a,
        &mut b,
        NOW + 60,
        narrow,
        &mut [Vec::new(), Vec::new()],
    );
    assert_eq!(report_b.large_deferred, 1);
    assert!(!a.bodies().contains(&vec![7; 30_000]));
    meet(&mut a, &mut b, NOW + 120);
    assert!(a.bodies().contains(&vec![7; 30_000]), "{id:?}");
}

#[test]
fn send_needs_a_valid_card() {
    let (mut a, mut b) = (party("card a"), party("card b"));
    let error = a
        .node
        .send(&b.id(), b"x", SenderForm::NodeIdOnly, NOW, &mut a.rng);
    assert!(matches!(error, Err(NodeError::NoContact)));

    let short_lived = b.node.card(NOW, NOW + HOUR, &mut b.rng).unwrap();
    a.node.add_contact(&short_lived, NOW).unwrap();
    assert!(
        a.node
            .send(&b.id(), b"x", SenderForm::NodeIdOnly, NOW, &mut a.rng)
            .is_ok()
    );
    // Сесія вже є, але поки відповіді немає, потрібен тег першого контакту, а картка прострочилася.
    let later = NOW + DAY;
    let error = a
        .node
        .send(&b.id(), b"y", SenderForm::NodeIdOnly, later, &mut a.rng);
    assert!(matches!(error, Err(NodeError::NoContact)));
}

#[test]
fn simultaneous_first_messages_converge_on_the_answered_session() {
    let (mut a, mut b) = (party("both a"), party("both b"));
    befriend(&mut a, &mut b);
    a.send(&b.id(), b"from a", NOW);
    b.send(&a.id(), b"from b", NOW);
    meet(&mut a, &mut b, NOW);
    assert_eq!(a.node.store().sessions_with(&b.id()).unwrap().len(), 2);

    let next = a.send(&b.id(), b"next", NOW + 60);
    let bundle = a.node.store().bundle(&next).unwrap().unwrap();
    let key = b.card().verify(NOW).unwrap().first_contact_tag_key();
    assert_ne!(
        bundle.dest_tag(),
        key.first_contact_tag(Epoch::from_unix(NOW + 60)),
        "обрано сесію, на яку вже відповіли"
    );
    meet(&mut a, &mut b, NOW + 60);
    assert!(b.bodies().contains(&b"next".to_vec()));
    assert_eq!(a.node.store().sessions_with(&b.id()).unwrap().len(), 2);

    // B відповідає своєю сесією, тож тепер відповіли на обидві сесії A: береться новіша.
    b.send(&a.id(), b"back", NOW + 120);
    meet(&mut a, &mut b, NOW + 120);
    let sessions = a.node.store().sessions_with(&b.id()).unwrap();
    assert!(
        sessions
            .iter()
            .all(|(_, session)| !session.awaiting_reply())
    );
    let at = NOW + 180;
    let last = a.send(&b.id(), b"last", at);
    let bundle = a.node.store().bundle(&last).unwrap().unwrap();
    let newest = &sessions.last().unwrap().1;
    assert_eq!(
        bundle.dest_tag(),
        newest.send_tag_key().dest_tag(Epoch::from_unix(at)),
        "серед сесій із відповіддю обрано новішу"
    );
}

// -----------------------------------------------------------------------------------------------
// Чужий вміст із моїм тегом
// -----------------------------------------------------------------------------------------------

fn random_bundle(seed: u64, tag: qrier_crypto::tags::DestTag) -> qrier_bundle::Bundle {
    let mut rng = store_common::TestRng::new(&seed.to_le_bytes());
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: tag,
        route_hint: None,
        ack_commit: Some(store_common::secret(seed).commit()),
        created_at: NOW - NOW % HOUR,
        ttl: 604_800,
        priority: 0,
        size_class: SizeClass::K1,
    }
    .prepare(&mut rng)
    .unwrap();
    let mut payload = vec![0; prepared.payload_capacity()];
    rand_fill(&mut rng, &mut payload);
    prepared.seal(payload).unwrap()
}

fn hold(party: &mut Party, bundle: &qrier_bundle::Bundle) {
    party
        .node
        .store_mut()
        .accept(
            &Incoming {
                bundle,
                priority: 3,
                copies: 4,
                source: store_common::label(9),
            },
            NOW,
        )
        .unwrap();
}

/// Тег збігся, а розшифрувати не вдалося: bundle не зберігається, а кур'єр копій не втрачає (ADR-0063). Тег
/// першого контакту — наш власний, тож такий bundle лишає свій id у `seen` і більше не забирає бюджету перших
/// повідомлень (рішення власника 2026-11-13, ADR-0085); тег сесії — ні.
#[test]
fn undecryptable_bundle_with_my_tag_is_not_stored() {
    let (mut a, mut b) = (party("foreign a"), party("foreign b"));
    talk(&mut a, &mut b, NOW);
    let epoch = Epoch::from_unix(NOW);
    let sessions = b.node.store().sessions_with(&a.id()).unwrap();
    let session_tag = sessions[0].1.recv_tag_key().dest_tag(epoch);
    let first_tag = b
        .card()
        .verify(NOW)
        .unwrap()
        .first_contact_tag_key()
        .first_contact_tag(epoch);
    let by_session = random_bundle(1, session_tag);
    let by_first = random_bundle(2, first_tag);
    hold(&mut a, &by_session);
    hold(&mut a, &by_first);

    let inbox = b.bodies();
    let (_, report_b) = meet(&mut a, &mut b, NOW + 60);
    assert_eq!(report_b.received, []);
    assert_eq!(report_b.store_failures, 0);
    assert_eq!(report_b.outcome, Some(Outcome::Completed));
    assert_eq!(b.bodies(), inbox);
    for id in [by_session.id(), by_first.id()] {
        assert!(!b.holds(id));
        assert_eq!(a.copies(id), Some(4));
    }
    assert!(!b.node.store().has_seen(by_session.id()).unwrap());
    assert!(b.node.store().has_seen(by_first.id()).unwrap());
}

/// Текст не розбирається: доставки немає, bundle не зберігається (ADR-0063), а ratchet не зсувається.
#[test]
fn malformed_text_in_a_valid_session_is_not_stored() {
    let (mut a, mut b) = (party("short a"), party("short b"));
    talk(&mut a, &mut b, NOW);
    let reply = b.send(&a.id(), b"reply", NOW);
    meet(&mut a, &mut b, NOW);
    assert!(a.bodies().contains(&b"reply".to_vec()), "{reply:?}");

    let sessions = a.node.store().sessions_with(&b.id()).unwrap();
    let sid = sessions.last().unwrap().0;
    let mut rng = store_common::TestRng::new(b"short");
    let bundle_id = a
        .node
        .store_mut()
        .send(sid, NOW, |session, _lamport| {
            let secret = store_common::secret(77);
            let commit = secret.commit();
            // Текст коротший за заголовок повідомлення.
            let envelope = Envelope::opaque(secret, b"short").to_bytes().unwrap();
            let prepared = BundleParams {
                kind: Kind::Direct,
                flags: Flags::NONE,
                dest_tag: session.send_tag_key().dest_tag(Epoch::from_unix(NOW)),
                route_hint: None,
                ack_commit: Some(commit),
                created_at: NOW - NOW % HOUR,
                ttl: 604_800,
                priority: 0,
                size_class: SizeClass::K16,
            }
            .prepare(&mut rng)
            .unwrap();
            let room = prepared.payload_capacity() - session.next_overhead();
            let padded = pad(&envelope, room).unwrap();
            let wire = session.encrypt(&padded, &prepared.aad(), &mut rng).unwrap();
            Ok::<_, qrier_store::StoreError>(Outgoing {
                bundle: prepared.seal(wire).unwrap(),
                copies: 8,
            })
        })
        .unwrap()
        .bundle_id;

    let inbox = b.bodies();
    let (_, report_b) = meet(&mut a, &mut b, NOW + 60);
    assert_eq!(report_b.received, []);
    assert_eq!(report_b.store_failures, 0);
    assert_eq!(b.bodies(), inbox);
    assert!(!b.holds(&bundle_id));
    assert!(
        a.holds(&bundle_id),
        "власний лишається у відправника до ACK"
    );

    // Стан ratchet не зсунувся: наступне справжнє повідомлення доставляється.
    a.send(&b.id(), b"after", NOW + 120);
    meet(&mut a, &mut b, NOW + 120);
    assert!(b.bodies().contains(&b"after".to_vec()));
}

// -----------------------------------------------------------------------------------------------
// Маршрутизація
// -----------------------------------------------------------------------------------------------

/// Доказ доходить до відправника лише ACK-bundle: у кур'єра немає рядка `acked` (так буває, коли його
/// витіснила межа рядків `seen` і `acked`), але є сам ACK-bundle. Відправник застосовує доказ, бачить
/// доставку й лишає лише `seen` (ADR-0063).
#[test]
fn ack_bundle_alone_confirms_delivery_and_keeps_only_seen() {
    let (mut a, mut b, mut courier) = (
        party("ack only a"),
        party("ack only b"),
        party("ack only courier"),
    );
    befriend(&mut a, &mut b);
    let id = a.send(&b.id(), b"x", NOW);
    meet(&mut a, &mut b, NOW);
    assert!(a.holds(&id), "доказ ще не дійшов");
    let mut acks = Vec::new();
    b.node
        .store()
        .for_each_relay(|entry| {
            acks.push(entry.id);
            core::ops::ControlFlow::Continue(())
        })
        .unwrap();
    let ack = acks
        .iter()
        .filter_map(|ack| b.node.store().bundle(ack).unwrap())
        .find(|bundle| bundle.kind() == Kind::Ack)
        .expect("ACK-bundle у адресата повідомлення");
    assert!(courier.node.store_mut().queue_own(&ack, 8, NOW).unwrap());

    let (report_a, _) = meet(&mut a, &mut courier, NOW + 60);
    assert_eq!(report_a.own_acked, [id]);
    assert!(report_a.removed_by_acks >= 1);
    assert!(!a.holds(&id));
    assert!(!a.holds(ack.id()));
    assert!(a.node.store().has_seen(ack.id()).unwrap());
    a.assert_consistent();
}

#[test]
fn courier_spray_carries_a_message_between_nodes_that_never_meet() {
    let (mut a, mut courier, mut c) = (party("spray a"), party("spray courier"), party("spray c"));
    befriend(&mut a, &mut c);
    let id = a.send(&c.id(), b"through", NOW);

    meet(&mut a, &mut courier, NOW);
    assert_eq!(a.copies(&id), Some(4));
    assert_eq!(courier.copies(&id), Some(4));

    let (_, report_c) = meet(&mut courier, &mut c, NOW + 60);
    assert_eq!(c.bodies(), [b"through".as_slice()]);
    assert_eq!(report_c.received[0].bundle_id, id);

    assert!(
        courier.holds(&id),
        "докази йдуть раніше за передачу, тож доказу ще немає"
    );

    // Наступна зустріч із адресатом дає кур'єру доказ, і копія зникає.
    let (report_courier, _) = meet(&mut courier, &mut c, NOW + 120);
    assert!(report_courier.removed_by_acks >= 1);
    assert!(!courier.holds(&id));

    // Той самий кур'єр несе доказ відправнику.
    let (_, report_a) = meet(&mut courier, &mut a, NOW + 180);
    assert_eq!(report_a.own_acked, [id]);
    assert!(!a.holds(&id));
    // ACK-bundle адресата не лежить у нього як чужий: лишився лише `seen` (ADR-0063).
    assert_eq!(a.node.store().summary().unwrap().count, 0);
    a.assert_consistent();
}

/// Стратегія з параметрів доходить до рішень зустрічі: «лише адресат» нічого не ретранслює, тоді як
/// обрана віддає кур'єру половину копій.
#[test]
fn strategy_from_the_params_decides_the_relay() {
    for (strategy, courier_copies) in [
        (Strategy::SprayProphet, Some(4)),
        (Strategy::AddresseeOnly, None),
    ] {
        let mut params = NodeParams::new();
        params.strategy = strategy;
        let name = format!("strategy {strategy:?}");
        let mut a = party_with(&format!("{name} a"), params);
        let (mut courier, mut c) = (
            party(&format!("{name} courier")),
            party(&format!("{name} c")),
        );
        befriend(&mut a, &mut c);
        let id = a.send(&c.id(), b"through", NOW);
        meet(&mut a, &mut courier, NOW);
        assert_eq!(courier.copies(&id), courier_copies, "{strategy:?}");
    }
}

#[test]
fn encounter_updates_the_estimate_at_most_once_an_hour() {
    let (mut a, mut b) = (party("encounter a"), party("encounter b"));
    talk(&mut a, &mut b, NOW);
    let peer = b.id();
    assert_eq!(a.estimate(&peer, NOW), None, "розкриття ще не було");

    // Час у сховищі округлюється вниз до години, тому беремо ціле значення.
    let at = NOW + HOUR;
    let (report, _) = meet(&mut a, &mut b, at);
    assert_eq!(report.peer, Some(peer));
    let first = a.estimate(&peer, at).unwrap();
    assert!((first - 0.495).abs() < 1e-9, "{first}");

    // Менше за годину: без змін, лише згасання.
    let soon = at + HOUR - 1;
    meet(&mut a, &mut b, soon);
    let same = a.estimate(&peer, soon).unwrap();
    assert!(same <= first, "{same}");

    // Рівно за годину: рівняння 1 від значення зі згасанням.
    let later = at + HOUR;
    let decayed = a.estimate(&peer, later).unwrap();
    meet(&mut a, &mut b, later);
    let grown = a.estimate(&peer, later).unwrap();
    let expected = decayed + (1.0 - 0.01 - decayed) * 0.5;
    assert!((grown - expected).abs() < 1e-9, "{grown} {expected}");
}

/// A, B і C є контактами одне одного, а A і C не зустрічаються.
fn triangle(name: &str) -> (Party, Party, Party) {
    let (mut a, mut b, mut c) = (
        party(&format!("{name} a")),
        party(&format!("{name} b")),
        party(&format!("{name} c")),
    );
    talk(&mut a, &mut b, NOW);
    talk(&mut b, &mut c, NOW);
    // Спільний контакт для обміну оцінками: A знає C, але їхня розмова не йде через зустріч.
    let (card_a, card_c) = (a.card(), c.card());
    a.node.add_contact(&card_c, NOW).unwrap();
    c.node.add_contact(&card_a, NOW).unwrap();
    let id = a.send(&c.id(), b"seed", NOW);
    let bundle = a.node.store().bundle(&id).unwrap().unwrap();
    c.node
        .store_mut()
        .accept(
            &Incoming {
                bundle: &bundle,
                priority: 3,
                copies: 1,
                source: store_common::label(3),
            },
            NOW,
        )
        .unwrap();
    (a, b, c)
}

#[test]
fn estimates_of_a_contact_spread_transitively() {
    let (mut a, mut b, c) = triangle("transitive");
    let mut c = c;
    let at = NOW + HOUR;
    meet(&mut b, &mut c, at);
    let p_bc = b.estimate(&c.id(), at).unwrap();
    assert!(p_bc > 0.0);

    meet(&mut a, &mut b, at);
    let p_ab = a.estimate(&b.id(), at).unwrap();
    let p_ac = a.estimate(&c.id(), at);
    // C лише транзитивно: P(A, B) уже нове, бо рівняння 1 іде раніше за рівняння 3.
    let expected = p_ab * p_bc * 0.9;
    match p_ac {
        Some(p_ac) => assert!((p_ac - expected).abs() < 1e-6, "{p_ac} {expected}"),
        None => panic!("оцінки не прийшли: у A і B немає спільного контакта C"),
    }
}

fn half_gamma() -> NodeParams {
    let mut params = NodeParams::new();
    params.gamma = 0.5;
    params
}

/// γ вузла діє і на значення, від якого рахує рівняння 1.
#[test]
fn gamma_of_the_node_decays_the_estimate_before_an_encounter() {
    let mut a = party_with("gamma a", half_gamma());
    let mut b = party("gamma b");
    talk(&mut a, &mut b, NOW);
    let peer = b.id();
    meet(&mut a, &mut b, NOW + HOUR);
    meet(&mut a, &mut b, NOW + 2 * HOUR);
    // 0,495 · 0,5 = 0,2475, далі 0,2475 + (0,99 − 0,2475) · 0,5.
    let p = a.estimate(&peer, NOW + 2 * HOUR).unwrap();
    assert!((p - 0.618_75).abs() < 1e-9, "{p}");
}

/// Оцінки, що вузол передає співрозмовнику, згасають за його γ.
#[test]
fn gamma_of_the_node_decays_the_estimates_it_shares() {
    let (mut a, b, mut c) = triangle("gamma shared");
    let mut b = {
        // Той самий B, але з γ = 0,5: параметри не входять до сховища.
        let store = b.node.into_store();
        let mut rng = b.rng;
        let first_contact = qrier_crypto::TagKey::generate(&mut rng);
        let node =
            qrier_core::Node::new(store, first_contact, half_gamma(), NOW, &mut rng).unwrap();
        Party {
            node,
            rng,
            temp: b.temp,
        }
    };
    let at = NOW + HOUR;
    meet(&mut b, &mut c, at);
    let later = at + 3 * HOUR;
    let p_bc = b.estimate(&c.id(), later).unwrap();
    meet(&mut a, &mut b, later);
    let p_ab = a.estimate(&b.id(), later).unwrap();
    let p_ac = a.estimate(&c.id(), later).unwrap();
    assert!(
        (p_ac - p_ab * p_bc * 0.9).abs() < 1e-6,
        "{p_ac} {p_ab} {p_bc}"
    );
}

/// Вузол із однією копією чужого bundle до контакта D зустрічає контакта, що знає D краще.
struct LastCopy {
    sender: Party,
    holder: Party,
    better: Party,
    id: [u8; 32],
}

fn last_copy(name: &str, params: NodeParams) -> LastCopy {
    let mut sender_params = NodeParams::new();
    sender_params.direct_copies = 2;
    let mut sender = party_with(&format!("{name} sender"), sender_params);
    let mut dest = party(&format!("{name} dest"));
    let mut holder = party_with(&format!("{name} holder"), params);
    let mut better = party(&format!("{name} better"));
    befriend(&mut sender, &mut dest);
    talk(&mut holder, &mut better, NOW);
    // Обидва знають адресата, а не відправника: підказка веде до контакта. Картки одноразові — кожному своя
    // (ADR-0102); `route_hint` у них той самий.
    let (card_for_holder, card_for_better) = (dest.card(), dest.card());
    holder.node.add_contact(&card_for_holder, NOW).unwrap();
    better.node.add_contact(&card_for_better, NOW).unwrap();
    let card_holder = holder.card();
    let card_better = better.card();
    dest.node.add_contact(&card_holder, NOW).unwrap();
    dest.node.add_contact(&card_better, NOW).unwrap();
    // Сесія з адресатом потрібна, щоб адресат потрапив до списку спільних контактів.
    let dest_id = dest.id();
    holder.send(&dest_id, b"h", NOW);
    better.send(&dest_id, b"b", NOW);
    meet(&mut holder, &mut dest, NOW);
    meet(&mut better, &mut dest, NOW);
    holder.send(&dest_id, b"h2", NOW + 1);
    dest.send(&better.id(), b"d", NOW + 1);
    meet(&mut better, &mut dest, NOW + HOUR);
    assert!(better.estimate(&dest_id, NOW + HOUR).unwrap() > 0.0);

    let id = sender.send(&dest_id, b"for dest", NOW + HOUR);
    meet(&mut sender, &mut holder, NOW + HOUR);
    assert_eq!(holder.copies(&id), Some(1));
    LastCopy {
        sender,
        holder,
        better,
        id,
    }
}

#[test]
fn last_copy_goes_to_the_contact_that_knows_the_destination_better() {
    let mut w = last_copy("handoff", NodeParams::new());
    let at = NOW + 2 * HOUR;
    let (report, _) = meet(&mut w.holder, &mut w.better, at);
    assert_eq!(report.peer, Some(w.better.id()));
    assert!(!w.holder.holds(&w.id), "остання копія перейшла");
    assert_eq!(w.better.copies(&w.id), Some(1));
    let stats = w.holder.node.store().contact_stats(&w.better.id()).unwrap();
    assert!(stats.handed >= 1, "передачу записано для статистики");
}

/// Видалений контакт (ADR-0105) одразу зникає з підказок маршруту: у ту саму добу вузол уже не впізнає bundle до
/// нього. Чужий bundle до контакта вузол приймає з пріоритетом свого (`priority_of`), а до видаленого — як будь-який
/// інший, найнижчим. Останньої копії він і так не віддав би: оцінок видаленого вже не обмінюють.
#[test]
fn a_deleted_contact_leaves_the_route_hints_at_once() {
    let mut w = last_copy("deleted", NodeParams::new());
    let dest = w
        .holder
        .node
        .store()
        .contacts()
        .unwrap()
        .iter()
        .map(|card| card.node_id())
        .find(|node| *node != w.better.id())
        .unwrap();
    let related = w.holder.node.store().relay_meta(&w.id).unwrap().unwrap();
    assert!(
        related.priority < MAX_PRIORITY,
        "до контакта — пріоритет свого"
    );
    w.holder.node.delete_contact(&dest).unwrap();
    let later = w.sender.send(&dest, b"after the delete", NOW + 2 * HOUR);
    meet(&mut w.sender, &mut w.holder, NOW + 2 * HOUR);
    let meta = w
        .holder
        .node
        .store()
        .relay_meta(&later)
        .unwrap()
        .expect("bundle прийнято");
    assert_eq!(meta.priority, MAX_PRIORITY, "до видаленого — як до чужого");
}

/// Вузол, що сам знає адресата краще, останньої копії не віддає: діє власна оцінка цієї зустрічі.
#[test]
fn last_copy_stays_when_the_holder_knows_the_destination_better() {
    let mut w = last_copy("keep", NodeParams::new());
    let dest = w.better.node.store().contacts().unwrap();
    let dest = dest
        .iter()
        .map(|card| card.node_id())
        .find(|node| *node != w.holder.id())
        .unwrap();
    w.holder
        .node
        .store_mut()
        .set_prophet(&dest, 0.99, NOW + 2 * HOUR)
        .unwrap();
    meet(&mut w.holder, &mut w.better, NOW + 2 * HOUR);
    assert!(w.holder.holds(&w.id), "остання копія лишилася");
}

/// Контакт уже має 20 прострочених передач без жодного підтвердження.
fn spoil_contact(party: &mut Party, contact: &qrier_crypto::NodeId) {
    let mut items = Vec::new();
    for seed in 0..20 {
        let bundle = store_common::bundle(store_common::Spec::new(9_000 + seed, 9_000 + seed));
        hold(party, &bundle);
        items.push((*bundle.id(), 2));
    }
    let store = party.node.store_mut();
    store.hand_over_batch(&items, contact, NOW).unwrap();
    store.sweep(NOW + 2 * DAY, 1_000).unwrap();
    assert_eq!(store.contact_stats(contact).unwrap().expired, 20);
}

#[test]
fn suspect_contact_does_not_get_the_last_copy() {
    let mut w = last_copy("suspect", NodeParams::new());
    let contact = w.better.id();
    spoil_contact(&mut w.holder, &contact);
    let at = NOW + 2 * HOUR;
    let (report, _) = meet(&mut w.holder, &mut w.better, at);
    assert_eq!(report.peer, Some(contact));
    assert!(w.holder.holds(&w.id), "остання копія лишилася");
    assert_eq!(w.better.copies(&w.id), None);
}

#[test]
fn without_the_rule_the_statistics_do_not_matter() {
    let mut params = NodeParams::new();
    params.suspicion = None;
    let mut w = last_copy("norule", params);
    let contact = w.better.id();
    spoil_contact(&mut w.holder, &contact);
    meet(&mut w.holder, &mut w.better, NOW + 2 * HOUR);
    assert!(!w.holder.holds(&w.id), "правило вимкнено");
}

// -----------------------------------------------------------------------------------------------
// Вікно тегів
// -----------------------------------------------------------------------------------------------

/// Знахідка зупинки К-А: адресат упізнавав лише теги вікна ±2 доби, а TTL direct становить 7 діб, тож
/// повідомлення, старше за вікно, кур'єр віз дарма. Тепер фільтр адресата має вікно від `now − 9 діб`, а
/// bundle у руках перевіряється за епохою свого `created_at` (ADR-0059).
#[test]
fn message_is_recognised_for_its_whole_ttl() {
    for days in [2, 3, 6] {
        let (mut a, mut b) = (
            party(&format!("window a {days}")),
            party(&format!("window b {days}")),
        );
        befriend(&mut a, &mut b);
        let id = a.send(&b.id(), b"old", message_time());
        let at = message_time() + days * DAY;
        a.node.maintain(at).unwrap();
        assert!(a.holds(&id), "TTL ще не вийшов, {days}");
        let (_, report) = meet(&mut a, &mut b, at);
        assert_eq!(report.received.len(), 1, "{days}");
        assert_eq!(b.bodies(), [b"old".as_slice()], "{days}");
    }
}

/// Кур'єр везе повідомлення шість діб, і адресат його впізнає: шлях через `Mine`, а не через фільтр.
#[test]
fn courier_delivers_a_message_six_days_old() {
    let (mut a, mut courier, mut c) = (party("old a"), party("old courier"), party("old c"));
    befriend(&mut a, &mut c);
    let id = a.send(&c.id(), b"late", message_time());
    meet(&mut a, &mut courier, message_time());
    assert!(courier.holds(&id));
    let (_, report) = meet(&mut courier, &mut c, message_time() + 6 * DAY);
    assert_eq!(report.received.len(), 1);
    assert_eq!(c.bodies(), [b"late".as_slice()]);
}

// -----------------------------------------------------------------------------------------------
// Життя вузла
// -----------------------------------------------------------------------------------------------

#[test]
fn sweep_runs_on_schedule_and_never_during_a_meeting() {
    let mut params = NodeParams::new();
    params.direct_ttl = 7_200;
    let mut a = party_with("gc a", params);
    let mut b = party("gc b");
    befriend(&mut a, &mut b);
    let id = a.send(&b.id(), b"x", NOW);

    // TTL ще не вийшов, очищення за планом нічого не прибирає.
    assert_eq!(
        a.node.maintain(NOW + HOUR - 1).unwrap(),
        Vec::<[u8; 32]>::new()
    );
    assert!(a.holds(&id));

    let expired_at = NOW + 2 * HOUR + 60;
    let (config, _) = configs(&mut a, &mut b, expired_at, STREAM);
    let meeting = a.node.begin_meeting(config).unwrap();
    assert_eq!(
        a.node.maintain(expired_at).unwrap(),
        Vec::<[u8; 32]>::new(),
        "під час зустрічі очищення немає"
    );
    assert!(a.holds(&id));
    let report = a.node.finish_meeting(meeting, expired_at).unwrap();
    assert_eq!(report.own_expired, [id], "очищення наприкінці зустрічі");

    // Наступне очищення знову чекає проміжку.
    a.send(&b.id(), b"y", expired_at);
    assert_eq!(
        a.node.maintain(expired_at + 1).unwrap(),
        Vec::<[u8; 32]>::new()
    );
}

#[test]
fn sweep_budget_is_a_run_parameter_and_the_rest_goes_on_the_next_call() {
    let mut params = NodeParams::new();
    params.gc = Gc {
        interval: 100,
        budget: 2,
    };
    params.direct_ttl = 3_600;
    let mut a = party_with("budget a", params);
    let mut b = party("budget b");
    befriend(&mut a, &mut b);
    for index in 0..5u8 {
        a.send(&b.id(), &[index], NOW);
    }
    let at = NOW + 2 * HOUR;
    let first = a.node.maintain(at).unwrap();
    assert_eq!(first.len(), 2);
    // Бюджет вичерпано, тому наступний виклик не чекає проміжку.
    let second = a.node.maintain(at + 1).unwrap();
    assert_eq!(second.len(), 2);
    let third = a.node.maintain(at + 2).unwrap();
    assert_eq!(third.len(), 1);
    assert_eq!(a.node.maintain(at + 3).unwrap(), Vec::<[u8; 32]>::new());
}

#[test]
fn one_meeting_at_a_time() {
    let (mut a, mut b) = (party("busy a"), party("busy b"));
    let (config, _) = configs(&mut a, &mut b, NOW, STREAM);
    let meeting = a.node.begin_meeting(config).unwrap();
    assert!(matches!(a.node.begin_meeting(config), Err(NodeError::Busy)));
    a.node.finish_meeting(meeting, NOW).unwrap();
    assert!(a.node.begin_meeting(config).is_ok());
}

#[test]
fn identity_is_rotated_on_time_and_keeps_the_link_key_until_then() {
    let mut a = party("rotate a");
    let first = a.node.ephemeral_id(NOW, &mut a.rng);
    let same = a
        .node
        .ephemeral_id(NOW + LINK_ROTATION_SECONDS - 1, &mut a.rng);
    assert_eq!(first, same);
    let next = a.node.ephemeral_id(NOW + LINK_ROTATION_SECONDS, &mut a.rng);
    assert_ne!(first, next);
}

#[test]
fn banned_peer_is_refused_for_fifteen_minutes() {
    let (mut a, mut b) = (party("ban a"), party("ban b"));
    let caps = LinkCaps {
        framing: Framing::Frames { mtu: 509 },
        class: LinkClass::High,
        transport_id: 0,
    };
    let (config, config_b) = configs(&mut a, &mut b, NOW, caps);
    let mut meeting = a.node.begin_meeting(config).unwrap();
    let mut meeting_b = b.node.begin_meeting(config_b).unwrap();
    // Порушення лічаться вже після рукостискання.
    for _ in 0..20 {
        a.node.pump(&mut meeting, &mut a.rng).unwrap();
        b.node.pump(&mut meeting_b, &mut b.rng).unwrap();
        while let Some(bytes) = meeting.poll_transmit(509) {
            meeting_b.on_link(&bytes, &mut b.rng).unwrap();
        }
        while let Some(bytes) = meeting_b.poll_transmit(509) {
            meeting.on_link(&bytes, &mut a.rng).unwrap();
        }
        if meeting.stage() != Stage::Handshake {
            break;
        }
    }
    assert_ne!(meeting.stage(), Stage::Handshake);
    // Понад два незавершені потоки кадрів: кожен наступний лічиться порушенням.
    for stream in 200..300u16 {
        if meeting.is_closed() {
            break;
        }
        let frames = split_frames(&[0; 2_000], stream, 509).unwrap();
        meeting.on_link(&frames[0], &mut a.rng).unwrap();
        a.node.pump(&mut meeting, &mut a.rng).unwrap();
        // Сесія закрита лише після того, як лінк забрав `Abort`.
        while meeting.poll_transmit(509).is_some() {}
    }
    assert!(meeting.is_closed(), "порушення не лічаться");
    let report = a.node.finish_meeting(meeting, NOW).unwrap();
    assert!(report.banned, "{:?}", report.outcome);

    assert!(matches!(
        a.node.begin_meeting(config),
        Err(NodeError::Banned)
    ));
    let mut later = config;
    later.now = NOW + BAN_SECONDS - 1;
    assert!(matches!(
        a.node.begin_meeting(later),
        Err(NodeError::Banned)
    ));
    later.now = NOW + BAN_SECONDS;
    let meeting = a.node.begin_meeting(later).unwrap();
    a.node.finish_meeting(meeting, later.now).unwrap();
    let mut other = config;
    other.peer = store_common::label(200);
    assert!(a.node.begin_meeting(other).is_ok(), "інший співрозмовник");
}

#[test]
fn lost_link_closes_the_meeting_and_keeps_the_stores_consistent() {
    let (mut a, mut b) = (party("lost a"), party("lost b"));
    befriend(&mut a, &mut b);
    let id = a.send(&b.id(), &[1; 3_000], NOW);
    let (config_a, config_b) = configs(&mut a, &mut b, NOW, STREAM);
    let mut meeting_a = a.node.begin_meeting(config_a).unwrap();
    let mut meeting_b = b.node.begin_meeting(config_b).unwrap();
    // Кілька кроків рукостискання, далі лінк зникає.
    for _ in 0..2 {
        a.node.pump(&mut meeting_a, &mut a.rng).unwrap();
        b.node.pump(&mut meeting_b, &mut b.rng).unwrap();
        while let Some(bytes) = meeting_a.poll_transmit(ROOM) {
            meeting_b.on_link(&bytes, &mut b.rng).unwrap();
        }
        while let Some(bytes) = meeting_b.poll_transmit(ROOM) {
            meeting_a.on_link(&bytes, &mut a.rng).unwrap();
        }
    }
    meeting_a.on_link_lost(&mut a.rng).unwrap();
    meeting_b.on_link_lost(&mut b.rng).unwrap();
    a.node.pump(&mut meeting_a, &mut a.rng).unwrap();
    b.node.pump(&mut meeting_b, &mut b.rng).unwrap();
    let report_a = a.node.finish_meeting(meeting_a, NOW).unwrap();
    let report_b = b.node.finish_meeting(meeting_b, NOW).unwrap();
    assert_eq!(report_a.outcome, Some(Outcome::LinkLost));
    assert_eq!(report_b.outcome, Some(Outcome::LinkLost));
    a.assert_consistent();
    b.assert_consistent();
    assert!(a.holds(&id));
    // Наступна зустріч доводить справу до кінця.
    meet(&mut a, &mut b, NOW + 60);
    assert_eq!(b.bodies().len(), 1);
}

#[test]
fn identity_is_required() {
    let temp = store_common::TempDir::new("noidentity");
    let path = temp.path().join("profile");
    let mut rng = store_common::TestRng::new(b"noidentity");
    let dir =
        qrier_store::ProfileDir::create_raw(&path, &store_common::KEY_A, 4 * 1024 * 1024, &mut rng)
            .unwrap();
    let store = dir
        .open_store_raw(&store_common::KEY_A, qrier_store::Limits::default(), NOW)
        .unwrap();
    let error = qrier_core::Node::new(
        store,
        qrier_crypto::TagKey::generate(&mut rng),
        NodeParams::new(),
        NOW,
        &mut rng,
    );
    assert!(matches!(error, Err(NodeError::NoIdentity)));
}
