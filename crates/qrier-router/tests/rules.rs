//! Правило передачі з плану (`plan-router-sim.md` §5): кожен рядок таблиці окремо.

mod common;

use common::{
    Destination, LOW, NOW, POW, bundle_with, candidate, destination, policy, stranger_hint,
};
use qrier_bundle::{Kind, MAX_PRIORITY};
use qrier_crypto::{Epoch, NodeId, PowParams, TagKey};
use qrier_router::{Estimates, Hints, MeetingPolicy, Strategy, Suspicion, order_of};
use qrier_store::ContactStats;
use qrier_sync::{LinkClass, Policy, RelayClass, RelayDecision};

/// Політика, де співрозмовник знає адресата краще за цей вузол.
fn knowing(dest: &Destination, own: f64, peer: f32) -> MeetingPolicy {
    let mut policy = MeetingPolicy::new(
        dest.hints.clone(),
        [(dest.node, own)].into_iter().collect(),
        NOW,
        POW,
    );
    policy.set_peer_estimates(&[(dest.node, peer)]);
    policy
}

fn last_copy() -> RelayDecision {
    RelayDecision {
        class: RelayClass::Contact,
        give: 1,
        keep: 0,
        order: order_of(1_024, NOW, LinkClass::High, NOW),
    }
}

#[test]
fn spray_gives_half_and_keeps_the_rest() {
    let policy = policy(Hints::default());
    for (left, give, keep) in [(16, 8, 8), (8, 4, 4), (5, 2, 3), (3, 1, 2), (2, 1, 1)] {
        let decision = policy.decide(&candidate(left, stranger_hint())).unwrap();
        assert_eq!((decision.give, decision.keep), (give, keep), "{left}");
    }
}

#[test]
fn spray_goes_to_strangers_too() {
    let policy = policy(Hints::default());
    let mut item = candidate(8, stranger_hint());
    item.peer_is_contact = false;
    assert_eq!(policy.decide(&item).unwrap().give, 4);
}

#[test]
fn class_is_contact_only_for_my_contact() {
    let dest = destination(b"class");
    let policy = policy(dest.hints.clone());
    let mine = policy.decide(&candidate(8, dest.hint)).unwrap();
    assert_eq!(mine.class, RelayClass::Contact);
    let other = policy.decide(&candidate(8, stranger_hint())).unwrap();
    assert_eq!(other.class, RelayClass::Rest);
}

#[test]
fn order_comes_from_the_link_size_and_age() {
    let dest = destination(b"order");
    let policy = policy(dest.hints.clone());
    let mut item = candidate(8, dest.hint);
    item.link = LOW;
    item.size = 4_096;
    item.created_at = NOW - 3_600;
    assert_eq!(
        policy.decide(&item).unwrap().order,
        order_of(4_096, NOW - 3_600, LOW, NOW)
    );
}

#[test]
fn last_copy_goes_to_a_contact_that_knows_better() {
    let dest = destination(b"better");
    let policy = knowing(&dest, 0.2, 0.3);
    assert_eq!(policy.decide(&candidate(1, dest.hint)), Some(last_copy()));
}

#[test]
fn last_copy_stays_when_estimates_are_equal_or_lower() {
    let dest = destination(b"equal");
    let same = knowing(&dest, 0.25, 0.25);
    assert_eq!(same.decide(&candidate(1, dest.hint)), None);
    let lower = knowing(&dest, 0.5, 0.25);
    assert_eq!(lower.decide(&candidate(1, dest.hint)), None);
}

/// Своєї оцінки немає: співрозмовник із додатною оцінкою знає краще, а з нульовою ні.
#[test]
fn missing_own_estimate_counts_as_zero() {
    let dest = destination(b"own zero");
    let mut policy = policy(dest.hints.clone());
    policy.set_peer_estimates(&[(dest.node, 0.1)]);
    assert!(policy.decide(&candidate(1, dest.hint)).is_some());
    policy.set_peer_estimates(&[(dest.node, 0.0)]);
    assert_eq!(policy.decide(&candidate(1, dest.hint)), None);
}

#[test]
fn last_copy_stays_without_the_peer_estimate() {
    let dest = destination(b"no peer");
    let policy = policy(dest.hints.clone());
    assert_eq!(policy.decide(&candidate(1, dest.hint)), None);
}

#[test]
fn last_copy_never_goes_to_a_stranger() {
    let dest = destination(b"stranger");
    let policy = knowing(&dest, 0.0, 0.9);
    let mut item = candidate(1, dest.hint);
    item.peer_is_contact = false;
    assert_eq!(policy.decide(&item), None);
}

#[test]
fn last_copy_of_an_own_bundle_stays_until_the_ack() {
    let dest = destination(b"own");
    let policy = knowing(&dest, 0.0, 0.9);
    let mut item = candidate(1, dest.hint);
    item.own = true;
    assert_eq!(policy.decide(&item), None);
}

/// Адресат не є моїм контактом: оцінок для нього немає, копія чекає адресата.
#[test]
fn last_copy_stays_when_the_hint_is_unknown() {
    let dest = destination(b"unknown");
    let policy = knowing(&dest, 0.0, 0.9);
    assert_eq!(policy.decide(&candidate(1, stranger_hint())), None);
}

#[test]
fn no_copies_means_nothing_to_give() {
    let dest = destination(b"zero");
    let policy = knowing(&dest, 0.0, 0.9);
    assert_eq!(policy.decide(&candidate(0, dest.hint)), None);
}

/// Хибна оцінка з лінка не робить контакт тим, хто знає краще.
#[test]
fn estimates_outside_the_range_are_ignored() {
    let dest = destination(b"bad");
    for bad in [f32::NAN, f32::INFINITY, 1.5, -0.5] {
        let policy = knowing(&dest, 0.0, bad);
        assert_eq!(policy.decide(&candidate(1, dest.hint)), None, "{bad}");
    }
}

#[test]
fn updated_own_estimate_is_the_one_compared() {
    let dest = destination(b"update");
    let mut policy = knowing(&dest, 0.0, 0.3);
    assert!(policy.decide(&candidate(1, dest.hint)).is_some());
    let own: Estimates = [(dest.node, 0.4)].into_iter().collect();
    policy.set_own_estimates(own);
    assert_eq!(policy.decide(&candidate(1, dest.hint)), None);
}

fn suspect() -> ContactStats {
    ContactStats {
        handed: 100,
        confirmed: 0,
        expired: 100,
    }
}

#[test]
fn suspect_contact_gets_no_last_copy_but_still_gets_spray() {
    let dest = destination(b"suspect");
    let mut policy = knowing(&dest, 0.0, 0.9);
    policy.set_peer_stats(&suspect(), Some(&Suspicion::default()));
    assert_eq!(policy.decide(&candidate(1, dest.hint)), None);
    assert_eq!(policy.decide(&candidate(8, dest.hint)).unwrap().give, 4);
}

/// Сценарій S8 порівнює обидва випадки, тому правило вимикається.
#[test]
fn suspicion_rule_can_be_switched_off() {
    let dest = destination(b"off");
    let mut policy = knowing(&dest, 0.0, 0.9);
    policy.set_peer_stats(&suspect(), None);
    assert!(policy.decide(&candidate(1, dest.hint)).is_some());
}

#[test]
fn clean_statistics_keep_the_last_copy_rule() {
    let dest = destination(b"clean");
    let mut policy = knowing(&dest, 0.0, 0.9);
    policy.set_peer_stats(
        &ContactStats {
            handed: 100,
            confirmed: 50,
            expired: 50,
        },
        Some(&Suspicion::default()),
    );
    assert!(policy.decide(&candidate(1, dest.hint)).is_some());
}

/// Підказка рахується від епохи створення bundle: будь-який вік упізнається, а чужий ключ ні (ADR-0059).
#[test]
fn hints_follow_the_creation_epoch_of_the_bundle() {
    let key = TagKey::generate(&mut common::TestRng::new(b"window"));
    let node = NodeId::from_bytes([1; 32]);
    let hints = Hints::new([(node, &key)]);
    let day = 86_400;
    for created_at in [NOW, NOW - 3 * day, NOW - 9 * day, NOW + 2 * day] {
        let hint = key.route_hint(Epoch::from_unix(created_at));
        assert_eq!(hints.contact_of(&hint, created_at), Some(node));
        // Підказка іншої епохи не відповідає цьому часу створення.
        assert_eq!(hints.contact_of(&hint, created_at + day), None);
    }
    assert_eq!(hints.contact_of(&stranger_hint(), NOW), None);
}

#[test]
fn hints_tell_contacts_apart() {
    let (one, two) = (
        TagKey::generate(&mut common::TestRng::new(b"one")),
        TagKey::generate(&mut common::TestRng::new(b"two")),
    );
    let (first, second) = (NodeId::from_bytes([1; 32]), NodeId::from_bytes([2; 32]));
    let hints = Hints::new([(first, &one), (second, &two)]);
    let epoch = Epoch::from_unix(NOW);
    assert_eq!(hints.contact_of(&one.route_hint(epoch), NOW), Some(first));
    assert_eq!(hints.contact_of(&two.route_hint(epoch), NOW), Some(second));
}

/// Справжня картка: той самий ключ, що й у відправника, веде до власника картки.
#[test]
fn verified_card_gives_the_key_of_the_route_hint() {
    let keys = common::node_keys(b"card");
    let node = keys.last_resort_card.node_id();
    let verified = keys.last_resort_card.clone().verify(NOW).unwrap();
    let key = verified.first_contact_tag_key();
    let hints = Hints::new([(node, &key)]);
    let sender = keys.tag_key.route_hint(Epoch::from_unix(NOW));
    assert_eq!(hints.contact_of(&sender, NOW), Some(node));
}

/// Таблиця пріоритетів архітектури: службове 0, direct для контактів 1, групи 2, решта 3.
#[test]
fn priority_follows_the_table() {
    let dest = destination(b"priority");
    let policy = policy(dest.hints.clone());
    let other = stranger_hint();
    assert_eq!(
        policy.priority_of(&common::store_common::ack_bundle(1, NOW), false),
        0
    );
    let table = [
        (Kind::Control, Some(other), false, 0),
        (Kind::PreKeyBundle, Some(other), false, 0),
        (Kind::Direct, Some(dest.hint), false, 1),
        (Kind::Direct, Some(other), true, 1),
        (Kind::Direct, Some(other), false, MAX_PRIORITY),
        (Kind::Group, Some(dest.hint), false, 2),
        (Kind::Group, Some(other), true, 2),
        (Kind::Group, Some(other), false, MAX_PRIORITY),
        (Kind::Channel, Some(dest.hint), true, MAX_PRIORITY),
    ];
    for (kind, hint, from_contact, expected) in table {
        let item = bundle_with(1, kind, hint, 0);
        assert_eq!(
            policy.priority_of(&item, from_contact),
            expected,
            "{kind:?} {from_contact}"
        );
    }
}

/// Заголовок дорадчий: відправник може знизити пріоритет свого bundle, а підняти ні.
#[test]
fn header_can_lower_the_priority_but_not_raise_it() {
    let dest = destination(b"header");
    let policy = policy(dest.hints.clone());
    let lowered = bundle_with(1, Kind::Direct, Some(dest.hint), 3);
    assert_eq!(policy.priority_of(&lowered, true), 3);
    let raised = bundle_with(2, Kind::Direct, Some(stranger_hint()), 0);
    assert_eq!(policy.priority_of(&raised, false), MAX_PRIORITY);
}

#[test]
fn proof_of_work_parameters_are_the_given_ones() {
    let policy = policy(Hints::default());
    let params: PowParams = policy.pow_params();
    assert_eq!(params, POW);
}

// Базові стратегії симулятора (`plan-router-sim.md` §7.5): обрана стратегія типова.

#[test]
fn chosen_strategy_is_the_default() {
    let dest = destination(b"default");
    let chosen = knowing(&dest, 0.2, 0.3).with_strategy(Strategy::SprayProphet);
    for left in [1, 2, 8] {
        let item = candidate(left, dest.hint);
        assert_eq!(
            knowing(&dest, 0.2, 0.3).decide(&item),
            chosen.decide(&item),
            "{left}"
        );
    }
}

#[test]
fn addressee_only_relays_nothing() {
    let dest = destination(b"addressee only");
    let policy = knowing(&dest, 0.0, 0.9).with_strategy(Strategy::AddresseeOnly);
    for left in [1, 2, 8, 16] {
        assert_eq!(policy.decide(&candidate(left, dest.hint)), None, "{left}");
    }
}

#[test]
fn spray_wait_keeps_the_last_copy_for_the_addressee() {
    let dest = destination(b"spray wait");
    let policy = knowing(&dest, 0.0, 0.9).with_strategy(Strategy::SprayWait);
    assert_eq!(policy.decide(&candidate(1, dest.hint)), None);
    let decision = policy.decide(&candidate(8, dest.hint)).unwrap();
    assert_eq!((decision.give, decision.keep), (4, 4));
}

#[test]
fn keep_variant_hands_the_last_copy_and_keeps_one_even_own() {
    let dest = destination(b"keep");
    let policy = knowing(&dest, 0.2, 0.3).with_strategy(Strategy::SprayProphetKeep);
    let keeping = RelayDecision {
        keep: 1,
        ..last_copy()
    };
    assert_eq!(policy.decide(&candidate(1, dest.hint)), Some(keeping));
    let mut own = candidate(1, dest.hint);
    own.own = true;
    assert_eq!(policy.decide(&own), Some(keeping));
    // Співрозмовник знає адресата не краще: копія лишається, як в обраній.
    let worse = knowing(&dest, 0.3, 0.2).with_strategy(Strategy::SprayProphetKeep);
    assert_eq!(worse.decide(&candidate(1, dest.hint)), None);
    let mut stranger = candidate(1, dest.hint);
    stranger.peer_is_contact = false;
    assert_eq!(policy.decide(&stranger), None);
}

#[test]
fn epidemic_gives_one_copy_and_keeps_all() {
    let dest = destination(b"epidemic");
    let policy = knowing(&dest, 0.3, 0.0).with_strategy(Strategy::Epidemic);
    for left in [1, 2, 8] {
        let mut item = candidate(left, stranger_hint());
        item.peer_is_contact = false;
        item.own = true;
        let decision = policy.decide(&item).unwrap();
        assert_eq!((decision.give, decision.keep), (1, left), "{left}");
        assert_eq!(decision.class, RelayClass::Rest);
    }
    assert_eq!(
        policy.decide(&candidate(1, dest.hint)).unwrap().class,
        RelayClass::Contact
    );
}
