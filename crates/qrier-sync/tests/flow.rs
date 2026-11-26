//! Дві сесії разом: рукостискання, rekey, `Hello`, байти кожної фази, збої та розриви.

mod common;

use common::TestRng;
use qrier_crypto::{Epoch, LinkKey, NodeId, TagKey};
use qrier_store::PeerLabel;
use qrier_sync::{
    AbortReason, Command, Event, Filter, FilterClass, Framing, Input, LOCAL_LIMIT,
    LOW_CONTACT_BYTES, LinkCaps, LinkClass, Local, MAX_VIOLATIONS, Outcome, PeerSummary,
    PhaseStats, Reply, Role, Session, SessionKeys, Summary, SyncError,
};

const NOW: u64 = 1_800_000_000;

fn caps(framing: Framing, class: LinkClass) -> LinkCaps {
    LinkCaps {
        framing,
        class,
        transport_id: 0,
    }
}

const BLE: LinkCaps = LinkCaps {
    framing: Framing::Frames { mtu: 509 },
    class: LinkClass::Low {
        contact_bytes: LOW_CONTACT_BYTES,
    },
    transport_id: 0,
};

fn local(rng: &mut TestRng, contacts: usize) -> Local {
    Local {
        sessions: (0..contacts)
            .map(|_| SessionKeys {
                peer: NodeId::from_bytes([1; 32]),
                send_tag_key: TagKey::generate(rng),
                recv_tag_key: TagKey::generate(rng),
            })
            .collect(),
        contacts: Vec::new(),
        summary: Summary {
            count: 5,
            oldest_created_at: Some(3_600 * 7),
            newest_created_at: Some(3_600 * 9),
        },
        now: NOW,
    }
}

fn start_with(role: Role, link: LinkCaps, own: TagKey, rng: &mut TestRng) -> Session {
    Session::new(
        role,
        link,
        &LinkKey::generate(rng),
        PeerLabel([7; 16]),
        own,
        0,
    )
    .unwrap()
}

fn start(role: Role, link: LinkCaps, rng: &mut TestRng) -> Session {
    let own = TagKey::generate(rng);
    start_with(role, link, own, rng)
}

fn give_local(session: &mut Session, value: Local, rng: &mut TestRng) {
    assert_eq!(
        session.poll_command(),
        Some(Command::LoadLocal { limit: LOCAL_LIMIT })
    );
    session
        .handle(Input::Reply(Reply::Local(value)), rng)
        .unwrap();
}

fn pair(link: LinkCaps, rng: &mut TestRng) -> (Session, Session) {
    let mut initiator = start(Role::Initiator, link, rng);
    let mut responder = start(Role::Responder, link, rng);
    let (a, b) = (local(rng, 3), local(rng, 3));
    give_local(&mut initiator, a, rng);
    give_local(&mut responder, b, rng);
    (initiator, responder)
}

const ROOM: usize = 65_537;

/// Переносить усе, що готове, в обидва боки, поки є що переносити.
fn pump(a: &mut Session, b: &mut Session, rng: &mut TestRng) {
    let mut steps = common::Steps::default();
    loop {
        let mut moved = false;
        while let Some(bytes) = a.poll_transmit(ROOM) {
            steps.step();
            b.handle(Input::Link(&bytes), rng).unwrap();
            moved = true;
        }
        while let Some(bytes) = b.poll_transmit(ROOM) {
            steps.step();
            a.handle(Input::Link(&bytes), rng).unwrap();
            moved = true;
        }
        if !moved {
            return;
        }
    }
}

fn events(session: &mut Session) -> Vec<Event> {
    core::iter::from_fn(|| session.poll_event()).collect()
}

const PEER_SUMMARY: PeerSummary = PeerSummary {
    count_log2: 2,
    newest_hour: 9,
    oldest_hour: 7,
};

#[test]
fn hello_completes_on_every_framing_and_class() {
    let mut rng = TestRng::new(b"every framing");
    for framing in [
        Framing::Stream,
        Framing::Frames { mtu: 64 },
        Framing::Frames { mtu: 244 },
        Framing::Frames { mtu: 509 },
        Framing::Frames { mtu: u16::MAX },
    ] {
        for class in [
            LinkClass::Low {
                contact_bytes: LOW_CONTACT_BYTES,
            },
            LinkClass::High,
        ] {
            let (mut a, mut b) = pair(caps(framing, class), &mut rng);
            pump(&mut a, &mut b, &mut rng);
            assert_eq!(
                events(&mut a),
                [Event::HelloDone(PEER_SUMMARY)],
                "{framing:?}"
            );
            assert_eq!(
                events(&mut b),
                [Event::HelloDone(PEER_SUMMARY)],
                "{framing:?}"
            );
            assert_eq!(a.violations() + b.violations(), 0);
            assert!(!a.is_closed() && !b.is_closed());
        }
    }
}

/// Побайтово таблиця плану: `wire(p) = p + 16 + 7 · ⌈(p + 16) / (mtu − 7)⌉`.
#[test]
fn every_phase_costs_exactly_the_published_bytes() {
    let mut rng = TestRng::new(b"budget");
    for (mtu, handshake, rekey, hello) in [(509, 213, 2_412, 4_284), (244, 213, 2_447, 4_340)] {
        let link = caps(
            Framing::Frames { mtu },
            LinkClass::Low {
                contact_bytes: LOW_CONTACT_BYTES,
            },
        );
        let (mut a, mut b) = pair(link, &mut rng);
        pump(&mut a, &mut b, &mut rng);
        let total = |pick: fn(&PhaseStats) -> u64| pick(a.stats()) + pick(b.stats());
        assert_eq!(total(|s| s.handshake), handshake, "mtu {mtu}");
        assert_eq!(total(|s| s.rekey), rekey, "mtu {mtu}");
        assert_eq!(total(|s| s.hello), hello, "mtu {mtu}");
        assert_eq!(total(|s| s.reveal), 304, "mtu {mtu}");
        assert_eq!(total(|s| s.other), 0, "mtu {mtu}");
    }
}

#[test]
fn large_node_sends_the_larger_filter() {
    let mut rng = TestRng::new(b"large");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let mut b = start(Role::Responder, BLE, &mut rng);
    let (small, large) = (local(&mut rng, 93), local(&mut rng, 94));
    give_local(&mut a, small, &mut rng);
    give_local(&mut b, large, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    assert_eq!(
        a.peer_filter().unwrap().bits().len(),
        FilterClass::K4.bytes()
    );
    assert_eq!(
        b.peer_filter().unwrap().bits().len(),
        FilterClass::K2.bytes()
    );
    // 4 139 байтів відкритого тексту, 9 кадрів на 509.
    assert_eq!(a.stats().hello, 2_142);
    assert_eq!(b.stats().hello, 4_218);
}

/// Кожна непогашена картка понад першу займає місце однієї сесії (ADR-0102): 92 сесії й дві картки — ще K2,
/// 93 сесії й дві картки — уже K4; теги кожної картки — у фільтрі.
#[test]
fn every_open_card_beyond_the_first_takes_a_session_slot() {
    for (sessions, class) in [(92, FilterClass::K2), (93, FilterClass::K4)] {
        let mut rng = TestRng::new(b"cards");
        let cards = [TagKey::generate(&mut rng), TagKey::generate(&mut rng)];
        let mut a = Session::with_first_contacts(
            Role::Initiator,
            BLE,
            &LinkKey::generate(&mut rng),
            PeerLabel([7; 16]),
            cards
                .iter()
                .map(|key| TagKey::from_bytes(key.as_bytes()))
                .collect(),
            0,
        )
        .unwrap();
        let mut b = start(Role::Responder, BLE, &mut rng);
        give_local(&mut a, local(&mut rng, sessions), &mut rng);
        give_local(&mut b, local(&mut rng, 0), &mut rng);
        pump(&mut a, &mut b, &mut rng);
        let filter = b.peer_filter().unwrap();
        assert_eq!(filter.bits().len(), class.bytes(), "{sessions} сесій");
        for key in &cards {
            for tag in qrier_sync::recognition_window(key, Epoch::from_unix(NOW)) {
                assert!(filter.contains(tag.as_bytes()));
            }
        }
    }
}

#[test]
fn filter_reaches_the_peer_and_holds_every_tag_of_the_window() {
    let mut rng = TestRng::new(b"tags");
    let own = TagKey::generate(&mut rng);
    let mut a = start_with(
        Role::Initiator,
        BLE,
        TagKey::from_bytes(own.as_bytes()),
        &mut rng,
    );
    let mut b = start(Role::Responder, BLE, &mut rng);
    let data = local(&mut rng, 4);
    let keys: Vec<TagKey> = data
        .sessions
        .iter()
        .map(|session| TagKey::from_bytes(session.recv_tag_key.as_bytes()))
        .collect();
    let other = local(&mut rng, 0);
    give_local(&mut a, data, &mut rng);
    give_local(&mut b, other, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    let filter: &Filter = b.peer_filter().unwrap();
    for key in keys.iter().chain([&own]) {
        for tag in qrier_sync::recognition_window(key, Epoch::from_unix(NOW)) {
            assert!(filter.contains(tag.as_bytes()));
        }
    }
    assert!(Filter::has_half_weight(filter.bits()));
}

#[test]
fn sessions_beyond_the_class_limit_are_reported_and_left_out() {
    let mut rng = TestRng::new(b"truncated");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let mut b = start(Role::Responder, BLE, &mut rng);
    let data = local(&mut rng, LOCAL_LIMIT as usize);
    let keys: Vec<TagKey> = data
        .sessions
        .iter()
        .map(|session| TagKey::from_bytes(session.recv_tag_key.as_bytes()))
        .collect();
    let other = local(&mut rng, 0);
    give_local(&mut a, data, &mut rng);
    give_local(&mut b, other, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    assert_eq!(
        events(&mut a),
        [Event::FilterTruncated, Event::HelloDone(PEER_SUMMARY)]
    );
    let filter = b.peer_filter().unwrap();
    assert_eq!(filter.bits().len(), FilterClass::K4.bytes());
    // Найсвіжіші входять, останній у списку ні.
    let now = Epoch::from_unix(NOW);
    let window = |key: &TagKey| qrier_sync::recognition_window(key, now);
    assert!(
        window(&keys[0])
            .iter()
            .all(|tag| filter.contains(tag.as_bytes()))
    );
    assert!(
        window(&keys[187])
            .iter()
            .all(|tag| filter.contains(tag.as_bytes()))
    );
    assert!(
        !window(&keys[188])
            .iter()
            .all(|tag| filter.contains(tag.as_bytes()))
    );
}

/// `Hello` чекає на локальні дані, а отримане раніше не втрачається.
#[test]
fn slow_store_only_delays_the_hello() {
    let mut rng = TestRng::new(b"slow store");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let mut b = start(Role::Responder, BLE, &mut rng);
    let data = local(&mut rng, 1);
    give_local(&mut b, data, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    assert!(a.peer_filter().is_some());
    assert_eq!(a.stats().hello, 0);
    assert_eq!(events(&mut a), []);
    assert_eq!(events(&mut b), []);

    let data = local(&mut rng, 1);
    give_local(&mut a, data, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    assert_eq!(events(&mut a), [Event::HelloDone(PEER_SUMMARY)]);
    assert_eq!(events(&mut b), [Event::HelloDone(PEER_SUMMARY)]);
}

#[test]
fn second_local_reply_is_a_caller_error() {
    let mut rng = TestRng::new(b"second reply");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let data = local(&mut rng, 0);
    give_local(&mut a, data, &mut rng);
    let again = local(&mut rng, 0);
    assert_eq!(
        a.handle(Input::Reply(Reply::Local(again)), &mut rng),
        Err(SyncError::Protocol)
    );
}

#[test]
fn stream_framing_delivers_through_a_small_window() {
    let mut rng = TestRng::new(b"small room");
    let (mut a, mut b) = pair(caps(Framing::Stream, LinkClass::High), &mut rng);
    assert_eq!(a.poll_transmit(0), None);
    let mut steps = common::Steps::default();
    loop {
        let mut moved = false;
        while let Some(bytes) = a.poll_transmit(3) {
            steps.step();
            assert!(bytes.len() <= 3);
            b.handle(Input::Link(&bytes), &mut rng).unwrap();
            moved = true;
        }
        while let Some(bytes) = b.poll_transmit(3) {
            steps.step();
            a.handle(Input::Link(&bytes), &mut rng).unwrap();
            moved = true;
        }
        if !moved {
            break;
        }
    }
    assert_eq!(events(&mut a), [Event::HelloDone(PEER_SUMMARY)]);
    assert_eq!(events(&mut b), [Event::HelloDone(PEER_SUMMARY)]);
}

#[test]
fn frame_that_does_not_fit_stays_queued() {
    let mut rng = TestRng::new(b"frame room");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    assert_eq!(a.poll_transmit(38), None);
    assert_eq!(a.poll_transmit(39).map(|bytes| bytes.len()), Some(39));
    assert_eq!(a.poll_transmit(509), None);
}

#[test]
fn transports_that_differ_do_not_meet() {
    let mut rng = TestRng::new(b"transport");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let mut other = BLE;
    other.transport_id = 1;
    let mut b = start(Role::Responder, other, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    assert_eq!(events(&mut a), [Event::Closed(Outcome::Malformed)]);
    assert!(a.is_closed());
}

#[test]
fn tampered_handshake_closes_without_abort() {
    let mut rng = TestRng::new(b"tampered");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let mut b = start(Role::Responder, BLE, &mut rng);
    let first = a.poll_transmit(ROOM).unwrap();
    b.handle(Input::Link(&first), &mut rng).unwrap();
    let mut second = b.poll_transmit(ROOM).unwrap();
    *second.last_mut().unwrap() ^= 1;
    a.handle(Input::Link(&second), &mut rng).unwrap();
    assert_eq!(events(&mut a), [Event::Closed(Outcome::Malformed)]);
    assert_eq!(a.poll_transmit(ROOM), None);
    assert!(a.is_closed());
}

/// Рукостискання і rekey разом: межа часу відлічується від початку.
#[test]
fn handshake_timeout_is_exact_per_class() {
    let mut rng = TestRng::new(b"handshake time");
    for (class, limit) in [
        (
            LinkClass::Low {
                contact_bytes: LOW_CONTACT_BYTES,
            },
            5_000,
        ),
        (LinkClass::High, 10_000),
    ] {
        let mut a = start(Role::Initiator, caps(Framing::Stream, class), &mut rng);
        a.handle(Input::Tick { now_ms: limit - 1 }, &mut rng)
            .unwrap();
        assert_eq!(events(&mut a), []);
        a.handle(Input::Tick { now_ms: limit }, &mut rng).unwrap();
        assert_eq!(events(&mut a), [Event::Closed(Outcome::TimedOut)]);
    }
}

/// Таймаут до `Hello` є збоєм, бо нічого записувати: `Flush` існує лише після обміну.
#[test]
fn idle_timeout_before_the_hello_fails_with_abort() {
    let mut rng = TestRng::new(b"idle");
    for (class, limit) in [
        (
            LinkClass::Low {
                contact_bytes: LOW_CONTACT_BYTES,
            },
            3_000,
        ),
        (LinkClass::High, 10_000),
    ] {
        let link = caps(Framing::Stream, class);
        let mut a = start(Role::Initiator, link, &mut rng);
        let mut b = start(Role::Responder, link, &mut rng);
        pump(&mut a, &mut b, &mut rng);
        a.handle(Input::Tick { now_ms: limit - 1 }, &mut rng)
            .unwrap();
        assert_eq!(events(&mut a), []);
        a.handle(Input::Tick { now_ms: limit }, &mut rng).unwrap();
        assert_eq!(events(&mut a), [Event::Closed(Outcome::TimedOut)]);
        let abort = a.poll_transmit(ROOM).unwrap();
        b.handle(Input::Link(&abort), &mut rng).unwrap();
        assert_eq!(
            events(&mut b),
            [Event::Closed(Outcome::PeerAborted(AbortReason::Internal))]
        );
        assert!(a.is_closed() && b.is_closed());
    }
}

/// Переносить кадри, поки їх є і поки не вичерпано `left`. Повертає, чи щось переносилося.
fn carry(from: &mut Session, to: &mut Session, left: &mut u32, rng: &mut TestRng) -> bool {
    let mut moved = false;
    while *left > 0 {
        let Some(bytes) = from.poll_transmit(ROOM) else {
            break;
        };
        *left -= 1;
        to.handle(Input::Link(&bytes), rng).unwrap();
        moved = true;
    }
    moved
}

/// 1 + 1 + 1 кадр рукостискання, 3 + 3 rekey, 5 + 5 hello, 1 + 1 reveal за `mtu = 509`.
const FRAMES_UP_TO_EXCHANGE: u32 = 21;

#[test]
fn link_lost_after_every_frame_closes_without_panic() {
    let mut rng = TestRng::new(b"lost");
    for stop in 0..=FRAMES_UP_TO_EXCHANGE {
        let (mut a, mut b) = pair(BLE, &mut rng);
        let mut left = stop;
        while carry(&mut a, &mut b, &mut left, &mut rng)
            | carry(&mut b, &mut a, &mut left, &mut rng)
        {}
        assert_eq!(left, 0, "зустріч закінчилася раніше за кадр {stop}");
        let finished = a.poll_transmit(ROOM).is_none() && b.poll_transmit(ROOM).is_none();
        assert_eq!(finished, stop == FRAMES_UP_TO_EXCHANGE, "кадр {stop}");

        a.handle(Input::LinkLost, &mut rng).unwrap();
        b.handle(Input::LinkLost, &mut rng).unwrap();
        for session in [&mut a, &mut b] {
            assert!(session.is_closed());
            assert_eq!(session.poll_transmit(ROOM), None);
            assert_eq!(
                events(session).last(),
                Some(&Event::Closed(Outcome::LinkLost))
            );
        }
    }
}

#[test]
fn nothing_happens_after_closing() {
    let mut rng = TestRng::new(b"closed");
    let (mut a, mut b) = pair(BLE, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    events(&mut a);
    a.handle(Input::LinkLost, &mut rng).unwrap();
    assert_eq!(events(&mut a), [Event::Closed(Outcome::LinkLost)]);
    a.handle(Input::LinkLost, &mut rng).unwrap();
    a.handle(Input::Link(&[1, 2, 3]), &mut rng).unwrap();
    a.handle(Input::Tick { now_ms: u64::MAX }, &mut rng)
        .unwrap();
    assert_eq!(events(&mut a), []);
    assert_eq!(a.violations(), 0);
}

#[test]
fn garbage_on_a_frame_link_counts_up_to_the_ban() {
    let mut rng = TestRng::new(b"garbage");
    let (mut a, mut b) = pair(BLE, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    events(&mut a);
    for count in 1..MAX_VIOLATIONS {
        a.handle(Input::Link(&[1, 2, 3]), &mut rng).unwrap();
        assert_eq!(a.violations(), count);
        assert_eq!(events(&mut a), []);
    }
    a.handle(Input::Link(&[1, 2, 3]), &mut rng).unwrap();
    assert_eq!(
        events(&mut a),
        [Event::PeerBanned, Event::Closed(Outcome::Violations)]
    );
    let abort = a.poll_transmit(ROOM).unwrap();
    b.handle(Input::Link(&abort), &mut rng).unwrap();
    assert_eq!(
        events(&mut b),
        [
            Event::HelloDone(PEER_SUMMARY),
            Event::Closed(Outcome::PeerAborted(AbortReason::Violations))
        ]
    );
}

/// Сторонній передавач пише правильний кадр із шифротекстом, який не автентифікується: сесія лічить
/// порушення, але справжнє наступне повідомлення читається, навіть із тим самим номером потоку.
#[test]
fn forged_message_neither_breaks_the_link_nor_steals_a_stream_number() {
    let mut rng = TestRng::new(b"forged");
    let mut a = start(Role::Initiator, BLE, &mut rng);
    let mut b = start(Role::Responder, BLE, &mut rng);
    let data = local(&mut rng, 1);
    give_local(&mut a, data, &mut rng);
    let data = local(&mut rng, 1);
    give_local(&mut b, data, &mut rng);

    // Рукостискання: три кадри з номерами потоків 0, 0, 1.
    let first = a.poll_transmit(ROOM).unwrap();
    b.handle(Input::Link(&first), &mut rng).unwrap();
    let second = b.poll_transmit(ROOM).unwrap();
    a.handle(Input::Link(&second), &mut rng).unwrap();
    let third = a.poll_transmit(ROOM).unwrap();
    b.handle(Input::Link(&third), &mut rng).unwrap();

    // Наступне повідомлення ініціатора `PqInit` має номер потоку 2.
    let forged = qrier_bundle::split_frames(&[0xab; 40], 2, 509).unwrap();
    b.handle(Input::Link(&forged[0]), &mut rng).unwrap();
    assert_eq!(b.violations(), 1);

    pump(&mut a, &mut b, &mut rng);
    assert_eq!(events(&mut a), [Event::HelloDone(PEER_SUMMARY)]);
    assert_eq!(events(&mut b), [Event::HelloDone(PEER_SUMMARY)]);
    assert_eq!(b.violations(), 1);
}

#[test]
fn unfinished_stream_expires_as_a_violation_per_class() {
    let mut rng = TestRng::new(b"expire");
    for (class, limit) in [
        (
            LinkClass::Low {
                contact_bytes: LOW_CONTACT_BYTES,
            },
            2_000,
        ),
        (LinkClass::High, 5_000),
    ] {
        let link = caps(Framing::Frames { mtu: 509 }, class);
        let (mut a, mut b) = pair(link, &mut rng);
        pump(&mut a, &mut b, &mut rng);
        let unfinished = qrier_bundle::split_frames(&[0xab; 1_000], 500, 509).unwrap();
        a.handle(Input::Tick { now_ms: 1_000 }, &mut rng).unwrap();
        a.handle(Input::Link(&unfinished[0]), &mut rng).unwrap();
        a.handle(
            Input::Tick {
                now_ms: 1_000 + limit - 1,
            },
            &mut rng,
        )
        .unwrap();
        assert_eq!(a.violations(), 0);
        a.handle(
            Input::Tick {
                now_ms: 1_000 + limit,
            },
            &mut rng,
        )
        .unwrap();
        assert_eq!(a.violations(), 1);
    }
}

#[test]
fn zero_length_on_a_stream_closes_the_session() {
    let mut rng = TestRng::new(b"zero");
    let link = caps(Framing::Stream, LinkClass::High);
    let (mut a, mut b) = pair(link, &mut rng);
    pump(&mut a, &mut b, &mut rng);
    events(&mut a);
    a.handle(Input::Link(&[0, 0]), &mut rng).unwrap();
    assert_eq!(events(&mut a), [Event::Closed(Outcome::Malformed)]);
}

#[test]
fn unusable_mtu_is_a_caller_error() {
    let mut rng = TestRng::new(b"mtu");
    let link = caps(
        Framing::Frames { mtu: 7 },
        LinkClass::Low {
            contact_bytes: LOW_CONTACT_BYTES,
        },
    );
    assert!(matches!(
        Session::new(
            Role::Initiator,
            link,
            &LinkKey::generate(&mut rng),
            PeerLabel([7; 16]),
            TagKey::generate(&mut rng),
            0,
        ),
        Err(SyncError::Protocol)
    ));
}

/// Читання стану: на нього спирається перевірка команд у симуляторі.
#[test]
fn stage_follows_the_meeting() {
    let mut rng = TestRng::new(b"stage");
    let key = qrier_crypto::LinkKey::generate(&mut rng);
    let tag_key = qrier_crypto::TagKey::generate(&mut rng);
    let label = qrier_store::PeerLabel([1; 16]);
    let session = qrier_sync::Session::new(
        qrier_sync::Role::Initiator,
        common::STREAM,
        &key,
        label,
        tag_key,
        0,
    )
    .unwrap();
    assert_eq!(session.stage(), qrier_sync::Stage::Handshake);

    let (mut session, _peer) = common::stranger(common::STREAM, b"stage exchange", 0);
    assert_eq!(session.stage(), qrier_sync::Stage::Exchange);
    session
        .handle(qrier_sync::Input::LinkLost, &mut rng)
        .unwrap();
    assert_ne!(session.stage(), qrier_sync::Stage::Exchange);
}
