//! Збереження L: вимога власника. `execute` суми `give + keep` не обмежує навмисно, бо базова стратегія
//! може лишати все, тому межа копій тримається лише на цій політиці (ADR-0050).

mod common;

use common::{
    KEY_A, NOW, POW, TempDir, TestRng, bundle_with, candidate, destination, stranger_hint,
};
use proptest::prelude::*;
use qrier_bundle::{Bundle, Kind};
use qrier_crypto::NodeId;
use qrier_crypto::tags::RouteHint;
use qrier_router::{Hints, MeetingPolicy, initial_copies, split_copies};
use qrier_store::{Incoming, Limits, ProfileDir, Store};
use qrier_sync::{Command, Filter, LinkClass, Policy, RECONCILE_HASHES, Reply, execute};

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
        ..ProptestConfig::default()
    })]

    /// Будь-яке рішення зберігає копії: стільки було, стільки стало на двох.
    #[test]
    fn every_decision_keeps_the_sum(
        left in 0u8..=16,
        contact in any::<bool>(),
        own in any::<bool>(),
        mine in any::<bool>(),
        p_own in 0.0f64..=1.0,
        p_peer in 0.0f32..=1.0,
        low in any::<bool>(),
    ) {
        let dest = destination(b"sum");
        let mut policy = MeetingPolicy::new(
            dest.hints.clone(),
            [(dest.node, p_own)].into_iter().collect(),
            NOW,
            POW,
        );
        policy.set_peer_estimates(&[(dest.node, p_peer)]);
        let mut item = candidate(left, if mine { dest.hint } else { stranger_hint() });
        item.peer_is_contact = contact;
        item.own = own;
        if low {
            item.link = common::LOW;
        }
        if let Some(decision) = policy.decide(&item) {
            prop_assert_eq!(decision.give + decision.keep, left);
            prop_assert!(decision.give >= 1);
            prop_assert!(!(own && decision.keep == 0));
        }
    }

    /// Випадкові зустрічі абстрактних вузлів: сума копій весь час дорівнює L.
    #[test]
    fn copies_stay_at_l_across_meetings(
        kind in prop_oneof![Just(Kind::Direct), Just(Kind::Group)],
        meetings in proptest::collection::vec((0usize..12, 0usize..12, 0.0f64..=1.0, 0.0f32..=1.0), 0..200),
    ) {
        let dest = destination(b"tree");
        let total = initial_copies(kind).unwrap();
        let mut held = [0u8; 12];
        held[0] = total;
        for (from, to, p_own, p_peer) in meetings {
            // Той, хто вже тримає цей bundle, не приймає його вдруге: це робить фільтр і `seen`.
            if from == to || held[from] == 0 || held[to] != 0 {
                continue;
            }
            let mut policy = MeetingPolicy::new(
                dest.hints.clone(),
                [(dest.node, p_own)].into_iter().collect(),
                NOW,
                POW,
            );
            policy.set_peer_estimates(&[(dest.node, p_peer)]);
            let mut item = candidate(held[from], dest.hint);
            item.own = from == 0;
            if let Some(decision) = policy.decide(&item) {
                held[from] = decision.keep;
                held[to] = decision.give;
            }
            prop_assert_eq!(held.iter().map(|copies| u32::from(*copies)).sum::<u32>(), u32::from(total));
        }
    }
}

#[test]
fn split_is_binary_for_the_whole_range() {
    for left in 0..=16u8 {
        let (give, keep) = split_copies(left);
        assert_eq!(give, left / 2);
        assert_eq!(give + keep, left);
    }
}

fn open(name: &str) -> (TempDir, Store) {
    let temp = TempDir::new(name);
    let dir = ProfileDir::create_raw(
        temp.path(),
        &KEY_A,
        800 * 1024,
        &mut TestRng::new(name.as_bytes()),
    )
    .unwrap();
    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    (temp, store)
}

fn hold(store: &mut Store, item: &Bundle, copies: u8) {
    store
        .accept(
            &Incoming {
                bundle: item,
                priority: 3,
                copies,
                source: common::store_common::label(1),
            },
            NOW,
        )
        .unwrap();
}

/// Одна передача через `execute` так, як її виконує зустріч: сканування, запис у отримувача, квитанція.
fn pass_on(
    from: &mut Store,
    to: &mut Store,
    policy: &MeetingPolicy,
    id: &[u8; 32],
    contact: Option<NodeId>,
) {
    let mut rng = TestRng::new(b"filter");
    let (filter, _) = Filter::build(64, RECONCILE_HASHES, core::iter::empty(), &mut rng).unwrap();
    let scan = Command::ScanRelay {
        filter,
        limit: 64,
        peer_is_contact: contact.is_some(),
        link: LinkClass::High,
    };
    let Ok(Reply::RelayOffer(offers)) = execute(from, scan, policy, NOW) else {
        panic!("сканування не вдалося");
    };
    for offer in offers {
        let item = from.bundle_by_rid(offer.rid).unwrap().unwrap();
        if item.id() != id {
            continue;
        }
        hold(to, &item, offer.give);
        let command = Command::SetCopiesBatch {
            items: vec![(*id, offer.keep.unwrap())],
            to: contact,
        };
        assert!(matches!(
            execute(from, command, policy, NOW),
            Ok(Reply::CopiesSet)
        ));
    }
}

fn copies(stores: &[(TempDir, Store)], id: &[u8; 32]) -> u32 {
    stores
        .iter()
        .map(|(_, store)| store.copies_left(id).unwrap().map_or(0, u32::from))
        .sum()
}

/// Той самий закон на справжніх сховищах через `execute`, разом із передачею останньої копії.
#[test]
fn real_stores_keep_l_through_spray_and_hand_off() {
    let dest = destination(b"real");
    let item = bundle_with(1, Kind::Direct, Some(dest.hint), 3);
    let id = *item.id();
    let total = initial_copies(Kind::Direct).unwrap();
    let mut stores: Vec<_> = (0..6).map(|n| open(&format!("real-{n}"))).collect();
    hold(&mut stores[0].1, &item, total);
    let spray = MeetingPolicy::new(Hints::default(), Default::default(), NOW, POW);
    for (from, to) in [(0, 1), (0, 2), (1, 3), (0, 4)] {
        let (left, right) = stores.split_at_mut(to);
        pass_on(&mut left[from].1, &mut right[0].1, &spray, &id, None);
        assert_eq!(copies(&stores, &id), u32::from(total), "{from} -> {to}");
    }
    assert_eq!(stores[0].1.copies_left(&id).unwrap(), Some(1));
    assert_eq!(stores[4].1.copies_left(&id).unwrap(), Some(1));

    // Остання копія переходить контакту, що краще знає адресата: копій не більшає, а тут її вже немає.
    let peer = NodeId::from_bytes([7; 32]);
    let mut focus = MeetingPolicy::new(
        dest.hints.clone(),
        [(dest.node, 0.1)].into_iter().collect(),
        NOW,
        POW,
    );
    focus.set_peer_estimates(&[(dest.node, 0.6)]);
    let (left, right) = stores.split_at_mut(5);
    pass_on(&mut left[4].1, &mut right[0].1, &focus, &id, Some(peer));
    assert_eq!(copies(&stores, &id), u32::from(total));
    assert!(stores[4].1.bundle(&id).unwrap().is_none());
    assert!(stores[4].1.has_seen(&id).unwrap());
    assert_eq!(stores[5].1.copies_left(&id).unwrap(), Some(1));
    assert_eq!(stores[4].1.contact_stats(&peer).unwrap().handed, 1);
    for (_, store) in &stores {
        assert_eq!(store.check_invariants().unwrap(), None);
    }
}

/// Власний bundle лишається в джерела до ACK, навіть якщо контакт знає адресата краще.
#[test]
fn real_store_keeps_the_last_copy_of_an_own_bundle() {
    let dest = destination(b"real own");
    let item = bundle_with(2, Kind::Direct, Some(dest.hint), 3);
    let id = *item.id();
    let (_temp_a, mut a) = open("own-a");
    let (_temp_b, mut b) = open("own-b");
    a.queue_own(&item, 1, NOW).unwrap();
    let mut focus = MeetingPolicy::new(dest.hints.clone(), Default::default(), NOW, POW);
    focus.set_peer_estimates(&[(dest.node, 0.9)]);
    pass_on(
        &mut a,
        &mut b,
        &focus,
        &id,
        Some(NodeId::from_bytes([7; 32])),
    );
    assert_eq!(a.copies_left(&id).unwrap(), Some(1));
    assert_eq!(b.copies_left(&id).unwrap(), None);
}

/// `no_relay` не доходить до політики: сховище не віддає такий bundle в обхід.
#[test]
fn route_hint_of_the_store_reaches_the_policy() {
    let dest = destination(b"real hint");
    let item = bundle_with(3, Kind::Direct, Some(dest.hint), 3);
    let (_temp, mut store) = open("hint");
    hold(&mut store, &item, 1);
    let meta = store.relay_meta(item.id()).unwrap().unwrap();
    let hint: RouteHint = meta.route_hint;
    assert_eq!(hint, dest.hint);
    assert_eq!(dest.hints.contact_of(&hint, NOW), Some(dest.node));
    let policy = common::policy(dest.hints.clone());
    assert!(policy.decide(&candidate(4, hint)).is_some());
}
