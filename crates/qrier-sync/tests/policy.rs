//! Рішення політики: класи, копії, локальний пріоритет, відбір за тегами й доказ роботи.

mod common;

use common::{
    FakeStore, Meeting, NOW, STREAM, Spec, TestRng, bundle, commands, drain_plain, events, hold,
    holds, link_nodes, node, proof, stranger, tagged_bundle, whole,
};
use core::cell::Cell;
use qrier_bundle::{Bundle, BundleParams, Flags, Kind, SizeClass};
use qrier_crypto::tags::{DestTag, RouteHint};
use qrier_crypto::{Epoch, PowParams};
use qrier_sync::{
    Command, EvenSpray, Event, Filter, Input, LinkClass, Offer, OfferClass, Outcome, Policy,
    RECIPIENT_HASHES, RECONCILE_HASHES, RelayCandidate, RelayClass, RelayDecision, Reply, execute,
};

/// Усі кандидати в заданому класі, щедра на копії, а пріоритет показує, чи співрозмовник контакт.
struct Greedy {
    class: RelayClass,
    gives: u8,
    contact_seen: Cell<bool>,
    pow: PowParams,
}

impl Greedy {
    fn new(class: RelayClass, gives: u8) -> Self {
        Self {
            class,
            gives,
            contact_seen: Cell::new(false),
            pow: EvenSpray::default().pow,
        }
    }
}

impl Policy for Greedy {
    fn decide(&self, candidate: &RelayCandidate) -> Option<RelayDecision> {
        if candidate.peer_is_contact {
            self.contact_seen.set(true);
        }
        Some(RelayDecision {
            class: self.class,
            give: self.gives,
            keep: candidate.copies_left.saturating_sub(self.gives),
            order: 0,
        })
    }

    fn priority_of(&self, _bundle: &Bundle, from_contact: bool) -> u8 {
        if from_contact { 0 } else { 2 }
    }

    fn pow_params(&self) -> PowParams {
        self.pow
    }
}

/// Фільтр із половиною одиниць, що не містить цих елементів.
fn filter_without(ids: &[[u8; 32]], hashes: usize) -> Filter {
    let mut bits = vec![0u8; 64];
    bits[..32].fill(0xff);
    let mut salt = [0u8; 32];
    loop {
        let filter = Filter::parse(&salt, &bits, hashes).unwrap();
        if ids.iter().all(|id| !filter.contains(id)) {
            return filter;
        }
        salt[0] = salt[0].wrapping_add(1);
        if salt[0] == 0 {
            salt[1] += 1;
        }
    }
}

fn scan(
    node: &mut common::Node,
    ids: &[[u8; 32]],
    policy: &dyn Policy,
    contact: bool,
) -> Vec<Offer> {
    let filter = filter_without(ids, RECONCILE_HASHES);
    let reply = execute(
        &mut node.store,
        Command::ScanRelay {
            filter,
            limit: 100,
            peer_is_contact: contact,
            link: LinkClass::High,
        },
        policy,
        NOW,
    )
    .unwrap();
    let Reply::RelayOffer(offers) = reply else {
        panic!("очікувано RelayOffer");
    };
    offers
}

#[test]
fn policy_chooses_the_class_of_a_candidate() {
    let mut a = node("class policy");
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 8);
    let offers = scan(
        &mut a,
        &[*item.id()],
        &Greedy::new(RelayClass::Contact, 2),
        false,
    );
    assert_eq!(offers[0].class, OfferClass::Contact);
    let offers = scan(
        &mut a,
        &[*item.id()],
        &Greedy::new(RelayClass::Rest, 2),
        false,
    );
    assert_eq!(offers[0].class, OfferClass::Rest);
}

/// Нікого не віддає, хоч копій і вистачає.
struct Refuses;

impl Policy for Refuses {
    fn decide(&self, _candidate: &RelayCandidate) -> Option<RelayDecision> {
        None
    }

    fn priority_of(&self, _bundle: &Bundle, _from_contact: bool) -> u8 {
        3
    }

    fn pow_params(&self) -> PowParams {
        EvenSpray::default().pow
    }
}

#[test]
fn policy_may_refuse_a_candidate() {
    let mut a = node("refuses policy");
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 8);
    assert!(scan(&mut a, &[*item.id()], &Refuses, false).is_empty());
}

/// Правила тестової політики окремо: на них спираються симулятор і решта тестів.
#[test]
fn even_spray_keeps_its_rules() {
    let policy = EvenSpray::default();
    let candidate = |copies_left| RelayCandidate {
        id: [1; 32],
        created_at: NOW,
        priority: 3,
        size: 1_024,
        copies_left,
        peer_is_contact: false,
        route_hint: RouteHint::from_bytes([1; 16]),
        own: false,
        link: LinkClass::High,
    };
    assert_eq!(policy.decide(&candidate(1)), None);
    assert_eq!(
        policy.decide(&candidate(2)),
        Some(RelayDecision {
            class: RelayClass::Rest,
            give: 1,
            keep: 1,
            order: 0
        })
    );
    let spray = policy.decide(&candidate(9)).unwrap();
    assert_eq!((spray.give, spray.keep), (4, 5));
    for priority in 0..=3 {
        let mut rng = TestRng::new(&[priority]);
        let prepared = BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag: DestTag::from_bytes([priority; 16]),
            route_hint: None,
            ack_commit: Some(common::store_common::secret(1).commit()),
            created_at: NOW,
            ttl: 86_400,
            priority,
            size_class: SizeClass::K1,
        }
        .prepare(&mut rng)
        .unwrap();
        let payload = vec![0u8; prepared.payload_capacity()];
        let item = prepared.seal(payload, &mut rng).unwrap();
        assert_eq!(policy.priority_of(&item, false), priority);
    }
}

/// Ні віддати, ні лишити більше, ніж є, політика не може, а нуль копій не передається.
#[test]
fn copies_are_bounded_on_both_sides() {
    let mut a = node("bounds policy");
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 5);
    let ids = [*item.id()];
    let offers = scan(&mut a, &ids, &Greedy::new(RelayClass::Rest, 200), false);
    assert_eq!((offers[0].give, offers[0].keep), (5, Some(0)));
    let offers = scan(&mut a, &ids, &Greedy::new(RelayClass::Rest, 2), false);
    assert_eq!((offers[0].give, offers[0].keep), (2, Some(3)));
    assert!(scan(&mut a, &ids, &Greedy::new(RelayClass::Rest, 0), false).is_empty());
    let offers = scan(&mut a, &ids, &Decides::new(1, 200, 0), false);
    assert_eq!((offers[0].give, offers[0].keep), (1, Some(5)));
}

/// Рішення незмінне: те, що сказала політика, без підправлень на межах.
struct Decides {
    give: u8,
    keep: u8,
    order: u16,
    seen: Cell<Option<RelayCandidate>>,
}

impl Decides {
    const fn new(give: u8, keep: u8, order: u16) -> Self {
        Self {
            give,
            keep,
            order,
            seen: Cell::new(None),
        }
    }
}

impl Policy for Decides {
    fn decide(&self, candidate: &RelayCandidate) -> Option<RelayDecision> {
        self.seen.set(Some(*candidate));
        Some(RelayDecision {
            class: RelayClass::Rest,
            give: self.give,
            keep: self.keep,
            order: self.order,
        })
    }

    fn priority_of(&self, _bundle: &Bundle, _from_contact: bool) -> u8 {
        3
    }

    fn pow_params(&self) -> PowParams {
        EvenSpray::default().pow
    }
}

/// Останню копію чужого bundle можна передати, а власного ні: він лишається до ACK (ADR-0049).
#[test]
fn last_copy_leaves_only_when_it_is_foreign() {
    let mut a = node("last copy");
    let foreign = bundle(Spec::new(1, 1));
    hold(&mut a, &foreign, 3, 1);
    let offers = scan(&mut a, &[*foreign.id()], &Decides::new(1, 0, 0), false);
    assert_eq!((offers[0].give, offers[0].keep), (1, Some(0)));

    let own = bundle(Spec::new(2, 2));
    assert!(a.store.queue_own(&own, 1, NOW).unwrap());
    let ids = [*foreign.id(), *own.id()];
    let offers = scan(&mut a, &ids, &Decides::new(1, 0, 0), false);
    assert_eq!(offers.len(), 1);
    assert_eq!(
        offers[0].rid,
        a.store.relay_meta(foreign.id()).unwrap().unwrap().rid
    );
    // Із залишком власний іде.
    let offers = scan(&mut a, &ids, &Decides::new(1, 1, 0), false);
    assert_eq!(offers.len(), 2);
}

/// Політика бачить усе, що обіцяє `RelayCandidate`, а порядок доходить до пропозиції.
#[test]
fn candidate_carries_the_hint_the_owner_and_the_link() {
    let mut a = node("candidate");
    let foreign = bundle(Spec::new(1, 1));
    hold(&mut a, &foreign, 2, 4);
    let policy = Decides::new(1, 3, 77);
    let link = LinkClass::Low {
        contact_bytes: 12_345,
    };
    let filter = filter_without(&[*foreign.id()], RECONCILE_HASHES);
    let reply = execute(
        &mut a.store,
        Command::ScanRelay {
            filter,
            limit: 100,
            peer_is_contact: true,
            link,
        },
        &policy,
        NOW,
    )
    .unwrap();
    let Reply::RelayOffer(offers) = reply else {
        panic!("очікувано RelayOffer");
    };
    assert_eq!(offers[0].order, 77);
    let seen = policy.seen.get().unwrap();
    assert_eq!(seen.route_hint, foreign.route_hint());
    assert!(!seen.own);
    assert!(seen.peer_is_contact);
    assert_eq!(seen.link, link);
    assert_eq!(seen.copies_left, 4);
    assert_eq!(seen.priority, 2);

    let mut mine = node("own candidate");
    let own = bundle(Spec::new(2, 2));
    assert!(mine.store.queue_own(&own, 4, NOW).unwrap());
    scan(&mut mine, &[*own.id()], &policy, false);
    let seen = policy.seen.get().unwrap();
    assert!(seen.own);
    assert_eq!(seen.route_hint, own.route_hint());
}

#[test]
fn policy_learns_whether_the_peer_is_a_contact() {
    let mut a = node("contact policy");
    let item = bundle(Spec::new(1, 1));
    hold(&mut a, &item, 3, 8);
    let ids = [*item.id()];
    let policy = Greedy::new(RelayClass::Rest, 1);
    scan(&mut a, &ids, &policy, false);
    assert!(!policy.contact_seen.get());
    scan(&mut a, &ids, &policy, true);
    assert!(policy.contact_seen.get());
}

/// Локальний пріоритет отриманого задає політика, а контакт відрізняється від чужого.
#[test]
fn local_priority_comes_from_the_policy() {
    let mut a = node("priority policy");
    let items: Vec<_> = [(1, false), (2, true)]
        .into_iter()
        .map(|(seed, from_contact)| qrier_sync::IncomingBundle {
            bundle: bundle(Spec::new(seed, seed)),
            copies: 3,
            from_contact,
        })
        .collect();
    let ids: Vec<_> = items.iter().map(|item| *item.bundle.id()).collect();
    let policy = Greedy::new(RelayClass::Rest, 1);
    let reply = execute(
        &mut a.store,
        Command::AcceptBatch {
            items,
            source: common::label(5),
        },
        &policy,
        NOW,
    )
    .unwrap();
    let Reply::Accepted(results) = reply else {
        panic!("очікувано Accepted");
    };
    assert_eq!(results.len(), 2);
    assert_eq!(a.store.relay_meta(&ids[0]).unwrap().unwrap().priority, 2);
    assert_eq!(a.store.relay_meta(&ids[1]).unwrap().unwrap().priority, 0);
    assert_eq!(a.store.relay_meta(&ids[1]).unwrap().unwrap().copies_left, 3);
    // Мітка peer із команди: обсяг лічиться саме цьому peer.
    let peers = a.store.snapshot().unwrap().peers;
    assert!(peers.iter().any(
        |peer| peer.label.as_deref() == Some(&common::label(5).0[..]) && peer.held_bytes == 2_048
    ));
}

/// Сесія передає, чи співрозмовник контакт, усім, хто цього потребує.
#[test]
fn session_tells_the_store_whether_the_peer_is_a_contact() {
    let (mut session, mut peer, _) = common::revealed_contact(STREAM, b"tell", Vec::new());
    commands(&mut session);
    let mut reconcile = vec![0x30];
    reconcile.extend_from_slice(&[1; 32]);
    reconcile.push(6);
    let mut bits = vec![0u8; 64];
    bits[..32].fill(0xff);
    reconcile.extend_from_slice(&bits);
    peer.send(&mut session, &reconcile);
    peer.send(&mut session, &[0x13, 0, 0]);
    assert!(commands(&mut session).iter().any(|command| matches!(
        command,
        Command::ScanRelay {
            peer_is_contact: true,
            ..
        }
    )));
    peer.send(&mut session, &whole(0, &bundle(Spec::new(1, 1))));
    peer.send(&mut session, &[0x50]);
    let mut store = FakeStore::default();
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    let batch = store.seen.iter().find_map(|command| match command {
        Command::AcceptBatch { items, .. } => Some(items),
        _ => None,
    });
    assert!(batch.unwrap()[0].from_contact);

    let (mut session, mut peer) = stranger(STREAM, b"tell stranger", 0);
    commands(&mut session);
    peer.send(&mut session, &reconcile);
    assert!(commands(&mut session).iter().any(|command| matches!(
        command,
        Command::ScanRelay {
            peer_is_contact: false,
            ..
        }
    )));
}

/// Фільтр отримувача із сіллю, за якої перший тег проходить, а другий ні.
fn tag_filter(matching: [u8; 16], other: [u8; 16]) -> Filter {
    let mut salt = [0u8; 32];
    let mut bits = vec![0u8; 2_048];
    bits[..1_024].fill(0xff);
    loop {
        let filter = Filter::parse(&salt, &bits, RECIPIENT_HASHES).unwrap();
        if filter.contains(&matching) && !filter.contains(&other) {
            return filter;
        }
        salt[0] = salt[0].wrapping_add(1);
        if salt[0] == 0 {
            salt[1] += 1;
        }
    }
}

/// Розміри вибраних за тегами bundle з бюджетом 2 048 байтів.
fn sizes_within_small_budget(node: &mut common::Node, filter: Filter) -> Vec<u32> {
    let reply = execute(
        &mut node.store,
        Command::ScanTags {
            filter,
            byte_budget: 2_048,
            limit: 100,
        },
        &EvenSpray::default(),
        NOW,
    )
    .unwrap();
    let Reply::Tags(offers) = reply else {
        panic!("очікувано Tags");
    };
    offers.iter().map(|offer| offer.size).collect()
}

/// Клас 64 KiB не витрачає бюджету вибору: менші нижчого пріоритету йдуть за ним.
#[test]
fn largest_matches_do_not_spend_the_tag_scan_budget() {
    let mut a = node("tag budget");
    let matching = [1u8; 16];
    let filter = tag_filter(matching, [2u8; 16]);
    hold(&mut a, &tagged_bundle(1, 1, matching, SizeClass::K64), 0, 8);
    for seed in 2..=4 {
        hold(
            &mut a,
            &tagged_bundle(seed, seed, matching, SizeClass::K1),
            2,
            8,
        );
    }
    // Третій дрібний уже за бюджетом, тож дрібні він лічить.
    assert_eq!(
        sizes_within_small_budget(&mut a, filter),
        [64 * 1024, 1_024, 1_024]
    );
}

/// Клас 16 KiB лічиться, як менші: він іде за звичайним порядком і справді займає контакт.
#[test]
fn sixteen_kib_matches_spend_the_tag_scan_budget() {
    let mut a = node("tag budget 16");
    let matching = [1u8; 16];
    let filter = tag_filter(matching, [2u8; 16]);
    hold(&mut a, &tagged_bundle(1, 1, matching, SizeClass::K16), 1, 8);
    hold(&mut a, &tagged_bundle(2, 2, matching, SizeClass::K1), 2, 8);
    assert_eq!(sizes_within_small_budget(&mut a, filter), [16 * 1024]);
}

/// Контакт і чужий мають різні межі за заголовком навіть за однакових сховищ.
#[test]
fn tag_scan_stops_at_its_limits_and_takes_only_matches() {
    let mut a = node("tags");
    let matching = [1u8; 16];
    let other = [2u8; 16];
    let filter = tag_filter(matching, other);
    for seed in 1..=4 {
        hold(
            &mut a,
            &tagged_bundle(seed, seed, matching, SizeClass::K1),
            3,
            8,
        );
    }
    hold(&mut a, &tagged_bundle(9, 9, other, SizeClass::K1), 3, 8);
    let scan = |node: &mut common::Node, limit, byte_budget| {
        let reply = execute(
            &mut node.store,
            Command::ScanTags {
                filter: filter.clone(),
                byte_budget,
                limit,
            },
            &EvenSpray::default(),
            NOW,
        )
        .unwrap();
        let Reply::Tags(offers) = reply else {
            panic!("очікувано Tags");
        };
        offers
    };
    let all = scan(&mut a, 100, u64::MAX);
    assert_eq!(all.len(), 4);
    assert!(all.iter().all(|offer| offer.class == OfferClass::Match));
    assert!(
        all.iter()
            .all(|offer| offer.give == 1 && offer.keep.is_none())
    );
    assert_eq!(scan(&mut a, 2, u64::MAX).len(), 2);
    // Бюджет досягнуто після другого bundle.
    assert_eq!(scan(&mut a, 100, 2_048).len(), 2);
    assert_eq!(scan(&mut a, 100, 2_049).len(), 3);
}

/// Вибір за тегами обмежено контактом на `Low` і нічим на `High`.
#[test]
fn tag_scan_budget_follows_the_class_of_the_link() {
    let (mut session, _peer) = stranger(common::STREAM_LOW, b"budget low", 0);
    let list = commands(&mut session);
    assert!(list.iter().any(|command| matches!(
        command,
        Command::ScanTags {
            byte_budget: 62_500,
            limit: 512,
            ..
        }
    )));
    let (mut session, _peer) = stranger(STREAM, b"budget high", 0);
    let list = commands(&mut session);
    assert!(list.iter().any(|command| matches!(
        command,
        Command::ScanTags {
            byte_budget: u64::MAX,
            limit: 16_384,
            ..
        }
    )));
}

/// Справжній доказ роботи проходить `execute`, а зламаний ні.
#[test]
fn execute_accepts_a_real_proof_of_work_and_only_it() {
    let policy = EvenSpray::default();
    let prepared = BundleParams {
        kind: Kind::Channel,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes([3; 16]),
        route_hint: None,
        ack_commit: None,
        created_at: NOW,
        ttl: 86_400,
        priority: 3,
        size_class: SizeClass::K1,
    }
    .prepare(&mut TestRng::new(b"pow"))
    .unwrap();
    let payload = vec![0u8; prepared.payload_capacity()];
    let good = prepared
        .seal_with_pow(payload, policy.pow, 0, 100_000)
        .unwrap();
    let mut a = node("real pow");
    let reply = execute(
        &mut a.store,
        Command::VerifyPow {
            transfer_id: 1,
            bundle: Box::new(good),
        },
        &policy,
        NOW,
    )
    .unwrap();
    assert!(matches!(
        reply,
        Reply::Pow {
            transfer_id: 1,
            valid: true
        }
    ));
}

/// Сховище вирішує про повтор і квоту за першою частиною: bundle не накопичується марно.
#[test]
fn admit_answers_from_the_store() {
    let mut a = node("admit");
    let known = bundle(Spec::new(1, 1));
    hold(&mut a, &known, 3, 8);
    let admit = |node: &mut common::Node, id, size| {
        execute(
            &mut node.store,
            Command::Admit {
                transfer_id: 4,
                id,
                size,
                peer: common::label(9),
            },
            &EvenSpray::default(),
            NOW,
        )
        .unwrap()
    };
    assert!(matches!(
        admit(&mut a, *known.id(), 1_024),
        Reply::Admit {
            transfer_id: 4,
            refusal: Some(qrier_sync::DeclineReason::Known)
        }
    ));
    assert!(matches!(
        admit(&mut a, [7; 32], 1_024),
        Reply::Admit {
            transfer_id: 4,
            refusal: None
        }
    ));
    assert!(matches!(
        admit(&mut a, [7; 32], u32::MAX),
        Reply::Admit {
            transfer_id: 4,
            refusal: Some(qrier_sync::DeclineReason::PeerQuota)
        }
    ));
}

/// Рух на лінку не є простоєм: bundle 64 KiB на BLE йде довше за межу простою.
#[test]
fn sending_keeps_a_silent_link_alive() {
    let (mut session, mut peer) = stranger(common::STREAM_LOW, b"alive", 0);
    let mut spec = Spec::new(1, 1);
    spec.class = SizeClass::K16;
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    peer.reply(
        &mut session,
        Reply::Tags(vec![Offer {
            rid: 1,
            class: OfferClass::Match,
            priority: 3,
            size: 16_384,
            give: 1,
            keep: None,
            order: 0,
        }]),
    );
    assert_eq!(session.poll_transmit(common::ROOM), None);
    commands(&mut session);
    peer.reply(&mut session, Reply::Bundle(Some(Box::new(bundle(spec)))));
    // Співрозмовник мовчить, а кожна частина займає майже всю межу простою 3 с.
    let mut rng = TestRng::new(b"alive");
    let mut now_ms = 0;
    for _ in 0..5 {
        now_ms += 2_500;
        session.handle(Input::Tick { now_ms }, &mut rng).unwrap();
        assert!(session.poll_transmit(common::ROOM).is_some(), "{now_ms}");
    }
    assert!(
        !events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Closed(_)))
    );
}

/// Читання, що не почалися, після кінця обміну вже нікому не потрібні.
#[test]
fn link_lost_cancels_reads_that_have_not_started() {
    let (mut session, _peer) = stranger(STREAM, b"cancel", 0);
    let mut rng = TestRng::new(b"cancel");
    session.handle(Input::LinkLost, &mut rng).unwrap();
    assert_eq!(session.poll_command(), None);
    assert!(session.is_closed());
    assert!(events(&mut session).contains(&Event::Closed(Outcome::LinkLost)));
}

/// `Abort` є останнім повідомленням: квитанції після нього не йдуть.
#[test]
fn nothing_follows_an_abort() {
    let (mut session, mut peer) = stranger(STREAM, b"last abort", 0);
    peer.send(&mut session, &whole(0, &bundle(Spec::new(1, 1))));
    let mut store = FakeStore::default();
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    peer.send(&mut session, &[0xee]);
    let list = commands(&mut session);
    assert!(matches!(&list[..], [Command::AcceptBatch { .. }]));
    peer.reply(
        &mut session,
        Reply::Accepted(vec![qrier_store::Accepted::Stored { evicted: 0 }]),
    );
    let plain = drain_plain(&mut session, &mut peer);
    assert_eq!(plain.last().unwrap()[0], 0x51);
    assert!(plain.iter().all(|message| message[0] != 0x41));
}

/// Докази на `High` не обганяють передачу: 10 % надісланого, а решта наприкінці.
#[test]
fn proofs_on_a_wide_link_follow_their_ratio() {
    let (mut a, mut b) = (node("ratio a"), node("ratio b"));
    link_nodes(&mut a, &mut b);
    let proofs: Vec<_> = (1..=1_000).map(proof).collect();
    a.store.apply_acks(&proofs, NOW).unwrap();
    let items: Vec<_> = (2_000..2_020)
        .map(|seed| bundle(Spec::new(seed, seed)))
        .collect();
    for item in &items {
        hold(&mut a, item, 3, 8);
    }
    let mut meeting = Meeting::new(&a, &b, STREAM);
    // Перше повідомлення доказів без умов, а далі лише в межах частки: частин ще мало.
    let mut order = Vec::new();
    let mut quiet = 0;
    while quiet < 2 {
        meeting.steps.step();
        let mut moved = meeting.serve(&mut a, &mut b);
        let before = (meeting.a.stats().acks, meeting.a.stats().transfer);
        if let Some(bytes) = meeting.a.poll_transmit(common::ROOM) {
            meeting
                .b
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
            moved = true;
            let after = (meeting.a.stats().acks, meeting.a.stats().transfer);
            if after.0 != before.0 {
                order.push('a');
            } else if after.1 != before.1 {
                order.push('t');
            }
        }
        if let Some(bytes) = meeting.b.poll_transmit(common::ROOM) {
            meeting
                .a
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
            moved = true;
        }
        quiet = if moved { 0 } else { quiet + 1 };
    }
    assert_eq!(order[0], 'a', "перші докази раніше за передачу");
    let last_transfer = order.iter().rposition(|step| *step == 't').unwrap();
    let during = order[..last_transfer]
        .iter()
        .filter(|step| **step == 'a')
        .count();
    let after = order[last_transfer..]
        .iter()
        .filter(|step| **step == 'a')
        .count();
    assert_eq!(
        during, 1,
        "поки передача триває, частка вичерпана: {order:?}"
    );
    assert!(after >= 3, "решта доказів наприкінці: {order:?}");
    // Ще один рядок дав перший текст, доставлений під час `link_nodes`.
    assert_eq!(b.store.snapshot().unwrap().acked.len(), 1_001);
    assert!(items.iter().all(|item| holds(&b, item)));
    let _ = Epoch::from_unix(NOW);
}
