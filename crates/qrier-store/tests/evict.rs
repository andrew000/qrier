//! Квоти, витіснення, TTL, ACK: сценарії, у яких видно кожне правило окремо. Випадкові послідовності
//! перевіряє `model.rs`.

mod common;

use core::ops::ControlFlow;

use common::{
    KEY_A, NOW, Spec, TempDir, TestRng, ack_bundle, bundle, bundle_of_kind, label, proof,
};
use qrier_bundle::{Bundle, HEADER_LEN, Kind, SizeClass};
use qrier_crypto::hash::tagged;
use qrier_store::{
    ACK_RETENTION_SECONDS, Accepted, Incoming, Limits, ProfileDir, Store, StoreError,
    TOMBSTONE_PERCENT, TOMBSTONE_ROW_BYTES,
};

const K1: u64 = 1024;
/// Кожен відсоток файлу становить рівно 8 КіБ, тому квоти рахуються в цілих bundle.
const FILE_LEN: u64 = 800 * 1024;

fn store_with(limits: Limits, label_text: &str) -> (TempDir, Store) {
    let temp = TempDir::new(label_text);
    let dir = ProfileDir::create_raw(
        temp.path(),
        &KEY_A,
        FILE_LEN,
        &mut TestRng::new(label_text.as_bytes()),
    )
    .unwrap();
    let store = dir.open_store_raw(&KEY_A, limits, NOW).unwrap();
    (temp, store)
}

/// Квота чужих на `foreign_units` і квота peer на `peer_units` bundle по 1 KiB.
fn store_quota(foreign_units: u64, peer_units: u64, name: &str) -> (TempDir, Store) {
    assert_eq!(foreign_units % 8, 0);
    assert_eq!(foreign_units % peer_units, 0);
    let limits = Limits {
        foreign_percent: u8::try_from(foreign_units / 8).unwrap(),
        peer_divisor: u32::try_from(foreign_units / peer_units).unwrap(),
        ..Limits::default()
    };
    let (temp, store) = store_with(limits, name);
    assert_eq!(store.foreign_quota(), foreign_units * K1);
    assert_eq!(store.peer_quota(), peer_units * K1);
    (temp, store)
}

fn item(seed: u64) -> Bundle {
    bundle(Spec::new(seed, seed))
}

fn push(
    store: &mut Store,
    bundle: &Bundle,
    peer: u8,
    priority: u8,
    copies: u8,
    now: u64,
) -> Accepted {
    store
        .accept(
            &Incoming {
                bundle,
                priority,
                copies,
                source: label(peer),
            },
            now,
        )
        .unwrap()
}

fn present(store: &Store, bundle: &Bundle) -> bool {
    store.bundle(bundle.id()).unwrap().is_some()
}

/// Заповнює квоту чужих точно до межі bundle на 1 KiB від `fill_peer`.
fn fill_to_quota(store: &mut Store, fill_peer: u8, start: u64) -> Vec<Bundle> {
    let mut items = Vec::new();
    let count = store.foreign_quota() / K1;
    for offset in 0..count {
        let bundle = item(start + offset);
        assert!(matches!(
            push(store, &bundle, fill_peer, 3, 8, NOW),
            Accepted::Stored { evicted: 0 }
        ));
        items.push(bundle);
    }
    items
}

#[test]
fn quota_is_a_share_of_the_file() {
    let (_temp, store) = store_with(Limits::default(), "share");
    assert_eq!(store.file_len(), FILE_LEN);
    assert_eq!(store.foreign_quota(), FILE_LEN / 100 * 50);
    assert_eq!(store.peer_quota(), FILE_LEN / 100 * 50 / 8);
}

#[test]
fn share_outside_the_range_is_refused() {
    let temp = TempDir::new("range");
    let dir =
        ProfileDir::create_raw(temp.path(), &KEY_A, FILE_LEN, &mut TestRng::new(b"range")).unwrap();
    for percent in [0, 76] {
        let limits = Limits {
            foreign_percent: percent,
            ..Limits::default()
        };
        assert!(matches!(
            dir.open_store_raw(&KEY_A, limits, NOW),
            Err(StoreError::InvalidArgument("foreign_percent"))
        ));
    }
    let limits = Limits {
        peer_divisor: 0,
        ..Limits::default()
    };
    assert!(matches!(
        dir.open_store_raw(&KEY_A, limits, NOW),
        Err(StoreError::InvalidArgument("peer_divisor"))
    ));
}

#[test]
fn inside_a_peer_the_order_is_priority_copies_size_age() {
    // Один peer володіє всім, тому порядок видно без вибору peer.
    let (_temp, mut store) = store_quota(8, 8, "order");
    let quota_units = store.foreign_quota() / K1;
    assert!(quota_units >= 8);

    // Заповнення: усі кращі за будь-якого кандидата нижче, щоб вони не заважали.
    let filler_count = quota_units - 5;
    for offset in 0..filler_count {
        let filler = item(1_000 + offset);
        assert!(matches!(
            push(&mut store, &filler, 1, 0, 16, NOW),
            Accepted::Stored { .. }
        ));
    }
    let later = NOW + 7_200;
    // Від першого до витіснення до останнього.
    let priority_3 = item(1);
    let copies_1 = item(2);
    let copies_2_older = item(3);
    let copies_2_newer = item(4);
    let priority_2 = item(5);
    push(&mut store, &priority_2, 1, 2, 2, NOW);
    push(&mut store, &copies_2_newer, 1, 1, 2, later);
    push(&mut store, &copies_2_older, 1, 1, 2, NOW);
    push(&mut store, &copies_1, 1, 1, 1, NOW);
    push(&mut store, &priority_3, 1, 3, 16, NOW);

    let expected_order = [
        &priority_3,
        &priority_2,
        &copies_1,
        &copies_2_older,
        &copies_2_newer,
    ];
    for (round, victim) in expected_order.iter().enumerate() {
        assert!(present(&store, victim), "раунд {round}: уже зник");
        let newcomer = item(2_000 + round as u64);
        let outcome = push(&mut store, &newcomer, 1, 0, 16, later);
        assert_eq!(outcome, Accepted::Stored { evicted: 1 }, "раунд {round}");
        assert!(!present(&store, victim), "раунд {round}: мав витіснитися");
    }
}

#[test]
fn larger_size_goes_first_at_equal_priority_and_copies() {
    let (_temp, mut store) = store_quota(32, 32, "size");
    let units = store.foreign_quota() / K1;
    let large = bundle(Spec {
        class: SizeClass::K4,
        ..Spec::new(1, 1)
    });
    let small = item(2);
    push(&mut store, &small, 1, 3, 2, NOW);
    push(&mut store, &large, 1, 3, 2, NOW);
    for offset in 0..(units - 5) {
        push(&mut store, &item(100 + offset), 1, 0, 16, NOW);
    }
    assert!(present(&store, &large));
    let newcomer = item(3);
    assert_eq!(
        push(&mut store, &newcomer, 1, 0, 16, NOW),
        Accepted::Stored { evicted: 1 }
    );
    assert!(!present(&store, &large));
    assert!(present(&store, &small));
}

#[test]
fn the_largest_peer_pays_even_with_better_priority() {
    let (_temp, mut store) = store_quota(8, 8, "largest");
    let units = store.foreign_quota() / K1;
    // Менший peer із гіршими значеннями порядку.
    let weak = item(1);
    push(&mut store, &weak, 2, 3, 1, NOW);
    // Більший peer із найкращими значеннями порядку: так виглядали б варіанти кур'єра.
    let mut strong = Vec::new();
    for offset in 0..(units - 1) {
        let variant = item(100 + offset);
        push(&mut store, &variant, 1, 0, 16, NOW);
        strong.push(variant);
    }
    let newcomer = item(2);
    assert_eq!(
        push(&mut store, &newcomer, 3, 3, 1, NOW),
        Accepted::Stored { evicted: 1 }
    );
    assert!(present(&store, &weak), "малий peer не мав постраждати");
    assert_eq!(
        strong.iter().filter(|b| present(&store, b)).count() as u64,
        units - 2
    );
}

#[test]
fn newcomer_ranked_first_for_eviction_is_refused_without_side_effects() {
    let (_temp, mut store) = store_quota(16, 8, "newcomer");
    let mut filled = Vec::new();
    for (peer, count, start) in [(1u8, 7u64, 100u64), (2, 7, 200), (3, 2, 300)] {
        for offset in 0..count {
            let bundle = item(start + offset);
            assert_eq!(
                push(&mut store, &bundle, peer, 3, 8, NOW),
                Accepted::Stored { evicted: 0 }
            );
            filled.push(bundle);
        }
    }
    let before = store.snapshot().unwrap();
    let newcomer = item(1);
    // Квота peer ще дозволяє, а разом із новим він найбільший, і новий гірший за всі його.
    assert_eq!(push(&mut store, &newcomer, 1, 3, 1, NOW), Accepted::NoRoom);
    let after = store.snapshot().unwrap();
    assert_eq!(after.bundles, before.bundles);
    assert_eq!(after.seen, before.seen, "відмова не лишає рядка seen");
    assert!(filled.iter().all(|b| present(&store, b)));
}

#[test]
fn peer_quota_is_enforced_and_spends_only_the_peers_own_bundles() {
    let (_temp, mut store) = store_quota(32, 4, "peer");
    let other = item(1);
    push(&mut store, &other, 2, 3, 1, NOW);
    let peer_units = store.peer_quota() / K1;
    let mut own_items = Vec::new();
    for offset in 0..peer_units {
        let bundle = item(100 + offset);
        assert_eq!(
            push(&mut store, &bundle, 1, 2, 4, NOW),
            Accepted::Stored { evicted: 0 }
        );
        own_items.push(bundle);
    }
    assert!(!store.peer_has_room(&label(1), 1024).unwrap());
    assert!(store.peer_has_room(&label(2), 1024).unwrap());
    assert!(store.peer_has_room(&label(9), 1024).unwrap());

    // Гірший за всі свої: відмова.
    let worse = item(2);
    assert_eq!(push(&mut store, &worse, 1, 3, 1, NOW), Accepted::PeerQuota);
    // Кращий за свої: витісняє свій, чужий не зачеплено.
    let better = item(3);
    assert_eq!(
        push(&mut store, &better, 1, 0, 8, NOW),
        Accepted::Stored { evicted: 1 }
    );
    assert!(present(&store, &other));
    assert!(present(&store, &better));
    assert_eq!(
        own_items.iter().filter(|b| present(&store, b)).count() as u64,
        peer_units - 1
    );
}

#[test]
fn bundle_larger_than_the_peer_quota_is_refused() {
    let (_temp, mut store) = store_quota(32, 2, "tooBig");
    let big = bundle(Spec {
        class: SizeClass::K4,
        ..Spec::new(1, 1)
    });
    assert_eq!(push(&mut store, &big, 1, 0, 16, NOW), Accepted::PeerQuota);
    assert!(!present(&store, &big));
}

#[test]
fn own_bundles_are_never_evicted() {
    let (_temp, mut store) = store_quota(8, 8, "own");
    let own = item(1);
    assert!(store.queue_own(&own, 8, NOW).unwrap());
    fill_to_quota(&mut store, 1, 100);
    for offset in 0..20 {
        let newcomer = item(200 + offset);
        push(&mut store, &newcomer, 1, 0, 16, NOW);
    }
    assert!(present(&store, &own));
    // Квота чужих не враховує власні.
    assert_eq!(store.snapshot().unwrap().peers[0].held_bytes, 0);
}

#[test]
fn own_bundle_is_not_evicted_from_the_anonymous_bucket() {
    // Власні лежать у кошику `pid = 0`, а кошик може стати найбільшим peer.
    let (_temp, mut store) = store_quota(8, 8, "ownBucket");
    let own = item(1);
    store.queue_own(&own, 1, NOW).unwrap();
    for offset in 0..8 {
        let foreign = item(100 + offset);
        push(&mut store, &foreign, 1, 0, 16, NOW);
    }
    let later = NOW + 2 * 86_400;
    store.sweep(later, 1_000).unwrap();
    assert_eq!(store.snapshot().unwrap().peers[0].held_bytes, 8 * 1024);

    let newcomer = item(2);
    assert_eq!(
        push(&mut store, &newcomer, 2, 3, 1, later),
        Accepted::Stored { evicted: 1 }
    );
    assert!(present(&store, &own), "власний bundle витіснено з кошика");
}

#[test]
fn exact_fit_evicts_nothing_even_if_something_has_expired() {
    let (_temp, mut store) = store_quota(8, 8, "exactFit");
    let short = bundle(Spec {
        ttl: 3_600,
        ..Spec::new(1, 1)
    });
    push(&mut store, &short, 1, 3, 1, NOW);
    for offset in 0..6 {
        let filler = item(100 + offset);
        push(&mut store, &filler, 1, 3, 8, NOW);
    }
    let later = NOW + 2 * 3_600;
    let last = item(2);
    assert_eq!(
        push(&mut store, &last, 1, 3, 8, later),
        Accepted::Stored { evicted: 0 }
    );
    assert!(
        present(&store, &short),
        "місця вистачало, витісняти не треба"
    );
}

#[test]
fn refusal_after_partial_eviction_restores_the_evicted() {
    let (_temp, mut store) = store_quota(32, 32, "partial");
    for offset in 0..18 {
        let bundle = item(100 + offset);
        push(&mut store, &bundle, 1, 3, 8, NOW);
    }
    for offset in 0..14 {
        let bundle = item(200 + offset);
        push(&mut store, &bundle, 3, 3, 8, NOW);
    }
    let before = store.snapshot().unwrap();
    // Спершу платить перший peer, далі найбільшим стає власний peer нового, а новий гірший за всі його.
    let newcomer = bundle(Spec {
        class: SizeClass::K4,
        ..Spec::new(1, 1)
    });
    assert_eq!(push(&mut store, &newcomer, 3, 3, 1, NOW), Accepted::NoRoom);
    assert_eq!(store.snapshot().unwrap().bundles, before.bundles);
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn ttl_ending_within_the_rounded_hour_is_too_old() {
    let (_temp, mut store) = store_quota(32, 32, "shortTtl");
    let short = bundle(Spec {
        ttl: 60,
        ..Spec::new(1, 1)
    });
    assert_eq!(NOW % 3_600, 0);
    assert_eq!(
        push(&mut store, &short, 1, 3, 1, NOW + 1_800),
        Accepted::TooOld
    );
    assert!(!store.has_seen(short.id()).unwrap());
    let fresh = bundle(Spec {
        ttl: 60,
        ..Spec::new(2, 2)
    });
    assert!(matches!(
        push(&mut store, &fresh, 1, 3, 1, NOW + 30),
        Accepted::Stored { .. }
    ));
}

#[test]
fn own_bundle_leaves_only_by_ack_or_ttl() {
    let (_temp, mut store) = store_quota(8, 8, "ownAck");
    let acked = item(1);
    let expiring = bundle(Spec {
        ttl: 3_600,
        ..Spec::new(2, 2)
    });
    store.queue_own(&acked, 1, NOW).unwrap();
    store.queue_own(&expiring, 1, NOW).unwrap();

    let result = store.apply_ack(&proof(1), NOW).unwrap();
    assert_eq!(result.own_acked, vec![*acked.id()]);
    assert!(!present(&store, &acked));

    let swept = store.sweep(NOW + 10 * 3_600, 100).unwrap();
    assert_eq!(swept.own_expired, vec![*expiring.id()]);
    assert!(!present(&store, &expiring));
}

#[test]
fn expired_bundles_go_before_any_live_one() {
    let (_temp, mut store) = store_quota(8, 8, "expired");
    let units = store.foreign_quota() / K1;
    let short = bundle(Spec {
        ttl: 3_600,
        ..Spec::new(1, 1)
    });
    // Найкращі значення порядку, але прострочиться.
    push(&mut store, &short, 1, 0, 16, NOW);
    let mut live = Vec::new();
    for offset in 0..(units - 1) {
        let bundle = item(100 + offset);
        push(&mut store, &bundle, 2, 3, 1, NOW);
        live.push(bundle);
    }
    let later = NOW + 2 * 3_600;
    let newcomer = item(2);
    assert_eq!(
        push(&mut store, &newcomer, 3, 3, 1, later),
        Accepted::Stored { evicted: 1 }
    );
    assert!(!present(&store, &short));
    assert!(live.iter().all(|b| present(&store, b)));
}

#[test]
fn ttl_counts_from_first_sight_rounded_down() {
    let (_temp, mut store) = store_quota(32, 32, "ttl");
    let old = bundle(Spec {
        created_at: NOW - 10 * 86_400,
        ttl: 86_400,
        ..Spec::new(1, 1)
    });
    let now = NOW + 123;
    assert!(matches!(
        push(&mut store, &old, 1, 3, 1, now),
        Accepted::Stored { .. }
    ));
    let row = &store.snapshot().unwrap().bundles[0];
    let floor = (now - now % 3_600).cast_signed();
    assert_eq!(row.first_seen, floor);
    assert_eq!(row.expires_at, floor + 86_400);
}

#[test]
fn bundle_past_the_ceiling_is_too_old_and_leaves_no_seen_row() {
    let (_temp, mut store) = store_quota(32, 32, "ceiling");
    let ttl: u32 = 86_400;
    let created_at = NOW - 31 * 86_400;
    let spec = Spec {
        created_at,
        ttl,
        ..Spec::new(1, 1)
    };
    let created_rounded = created_at - created_at % 3_600;
    let ceiling = created_rounded + u64::from(ttl) + qrier_store::TTL_CEILING_SECONDS;

    let (_temp2, mut edge) = store_quota(32, 32, "ceilingEdge");
    let item_at_edge = bundle(spec);
    assert!(matches!(
        push(&mut edge, &item_at_edge, 1, 3, 1, ceiling),
        Accepted::Stored { .. }
    ));

    let late = bundle(spec);
    assert_eq!(
        push(&mut store, &late, 1, 3, 1, ceiling + 1),
        Accepted::TooOld
    );
    assert!(!store.has_seen(late.id()).unwrap());
}

#[test]
fn created_at_beyond_the_column_is_invalid_not_an_error() {
    let (_temp, mut store) = store_quota(32, 32, "huge");
    let huge = bundle(Spec {
        created_at: u64::MAX,
        ..Spec::new(1, 1)
    });
    assert_eq!(push(&mut store, &huge, 1, 3, 1, NOW), Accepted::Invalid);
    assert!(matches!(
        store.queue_own(&huge, 1, NOW),
        Err(StoreError::InvalidArgument("created_at"))
    ));
}

#[test]
fn clock_going_backwards_does_not_break_anything() {
    let (_temp, mut store) = store_quota(32, 32, "clock");
    let first = item(1);
    push(&mut store, &first, 1, 3, 1, NOW);
    let second = item(2);
    assert!(matches!(
        push(&mut store, &second, 1, 3, 1, NOW - 40 * 86_400),
        Accepted::Stored { .. }
    ));
    store.sweep(NOW - 80 * 86_400, 100).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);
    assert!(present(&store, &first));
}

#[test]
fn seen_remembers_after_the_body_is_gone() {
    let (_temp, mut store) = store_quota(32, 32, "seen");
    let short = bundle(Spec {
        ttl: 3_600,
        ..Spec::new(1, 1)
    });
    push(&mut store, &short, 1, 3, 1, NOW);
    let later = NOW + 2 * 3_600;
    store.sweep(later, 100).unwrap();
    assert!(!present(&store, &short));
    assert_eq!(
        push(&mut store, &short, 2, 3, 1, later),
        Accepted::Duplicate
    );
    let forgotten_at = NOW - NOW % 3_600 + 3_600 + qrier_store::SEEN_RETENTION_SECONDS;
    store.sweep(forgotten_at - 1, 100).unwrap();
    assert!(store.has_seen(short.id()).unwrap());
    store.sweep(forgotten_at, 100).unwrap();
    assert!(!store.has_seen(short.id()).unwrap());
}

#[test]
fn ack_before_the_bundle_blocks_it_later() {
    let (_temp, mut store) = store_quota(32, 32, "ackFirst");
    let result = store.apply_ack(&proof(1), NOW).unwrap();
    assert_eq!(result.removed, 0);
    let late = item(1);
    assert_eq!(
        push(&mut store, &late, 1, 3, 1, NOW),
        Accepted::AlreadyAcked
    );
    assert!(!present(&store, &late));
}

#[test]
fn ack_removes_variants_with_the_same_commit_and_nothing_else() {
    let (_temp, mut store) = store_quota(32, 32, "variants");
    let original = bundle(Spec::new(1, 7));
    let variant = bundle(Spec::new(2, 7));
    let own_commit = bundle(Spec::new(3, 8));
    assert_ne!(original.id(), variant.id());
    assert_eq!(original.ack_commit(), variant.ack_commit());
    push(&mut store, &original, 1, 3, 1, NOW);
    push(&mut store, &variant, 2, 3, 1, NOW);
    push(&mut store, &own_commit, 2, 3, 1, NOW);

    let result = store.apply_ack(&proof(7), NOW).unwrap();
    assert_eq!(result.removed, 2);
    assert!(result.own_acked.is_empty());
    assert!(!present(&store, &original));
    assert!(!present(&store, &variant));
    assert!(present(&store, &own_commit));

    let forged = store.apply_ack(&proof(99), NOW).unwrap();
    assert_eq!(forged.removed, 0);
    assert!(present(&store, &own_commit));
}

#[test]
fn ack_bundle_applies_the_proof_and_travels_on() {
    let (_temp, mut store) = store_quota(32, 32, "ackBundle");
    let target = item(1);
    push(&mut store, &target, 1, 3, 1, NOW);
    let ack = ack_bundle(1, NOW);
    let outcome = push(&mut store, &ack, 2, 0, 1, NOW);
    let Accepted::Ack { result, stored } = outcome else {
        panic!("очікувався ACK: {outcome:?}");
    };
    assert_eq!(result.removed, 1);
    assert!(stored);
    assert!(!present(&store, &target));
    assert!(present(&store, &ack));
    // Нульове зобов'язання ACK не збігається з доказами, а сам ACK не видаляється ними.
    let again = store.apply_ack(&proof(1), NOW).unwrap();
    assert_eq!(again.removed, 0);
    assert!(present(&store, &ack));
    assert_eq!(push(&mut store, &ack, 3, 0, 1, NOW), Accepted::Duplicate);
}

/// ACK-bundle у своєму адресаті: доказ застосовано, тіла немає, лишився лише `seen`, як після
/// доставки direct (ADR-0063). Тіло, що вже лежало як чуже, видаляється; повтор нічого не ламає.
#[test]
fn own_ack_applies_the_proof_and_keeps_only_seen() {
    let (_temp, mut store) = store_quota(32, 32, "ownAck");
    let own = item(1);
    assert!(store.queue_own(&own, 8, NOW).unwrap());
    let ack = ack_bundle(1, NOW);
    let result = store.accept_own_ack(&ack, NOW).unwrap();
    assert_eq!(result.own_acked, vec![*own.id()]);
    assert!(!present(&store, &own));
    assert!(!present(&store, &ack));
    assert!(store.has_seen(ack.id()).unwrap());
    assert_eq!(push(&mut store, &ack, 2, 0, 1, NOW), Accepted::Duplicate);

    let (_temp, mut store) = store_quota(32, 32, "ownAckStored");
    let ack = ack_bundle(2, NOW);
    push(&mut store, &ack, 2, 0, 1, NOW);
    assert!(present(&store, &ack));
    let again = store.accept_own_ack(&ack, NOW).unwrap();
    assert!(again.own_acked.is_empty());
    assert!(!present(&store, &ack));
    assert!(store.has_seen(ack.id()).unwrap());
    store.accept_own_ack(&ack, NOW).unwrap();
    assert_eq!(store.check_invariants().unwrap(), None);

    assert!(matches!(
        store.accept_own_ack(&item(3), NOW),
        Err(qrier_store::StoreError::InvalidArgument(_))
    ));
    assert!(!store.has_seen(item(3).id()).unwrap());
}

/// Вид `ack` із вмістом, який не є доказом, не застосовується і не лишає слідів.
#[test]
fn ack_bundle_with_a_foreign_payload_is_invalid() {
    let (_temp, mut store) = store_quota(32, 32, "badAck");
    let target = item(1);
    push(&mut store, &target, 1, 3, 1, NOW);
    let mut bytes = ack_bundle(1, NOW).to_bytes();
    // Останній байт належить нульовому доповненню після секрету. `bundle_id` не автентифікує вміст,
    // тому кур'єр здатен перерахувати його сам (`protocol/bundle.md`).
    *bytes.last_mut().unwrap() ^= 1;
    let id = tagged(
        "qrier 2026-11-25 bundle-id v1",
        &[
            &bytes[0..1],
            &bytes[33..51],
            &bytes[67..95],
            &bytes[96..98],
            &bytes[HEADER_LEN..],
        ],
    );
    bytes[1..33].copy_from_slice(&id);
    let forged = Bundle::from_bytes(&bytes).unwrap();
    assert_eq!(push(&mut store, &forged, 2, 0, 1, NOW), Accepted::Invalid);
    assert!(present(&store, &target));
    assert!(!present(&store, &forged));
    // Жодного запису `seen`: той самий bundle знову дає Invalid, а не Duplicate.
    assert_eq!(push(&mut store, &forged, 2, 0, 1, NOW), Accepted::Invalid);
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// Кур'єр зберігає bundle будь-якого виду: значення стовпця `kind` проходить обмеження схеми.
#[test]
fn every_kind_of_bundle_is_stored() {
    let (_temp, mut store) = store_quota(32, 32, "kinds");
    for (seed, kind) in (1u64..).zip([
        Kind::Direct,
        Kind::Group,
        Kind::Channel,
        Kind::PreKeyBundle,
        Kind::Control,
    ]) {
        let item = bundle_of_kind(Spec::new(seed, seed), kind);
        assert_eq!(item.kind(), kind);
        assert_eq!(
            push(&mut store, &item, 1, 3, 1, NOW),
            Accepted::Stored { evicted: 0 },
            "{kind:?}"
        );
        assert!(present(&store, &item));
    }
}

#[test]
fn proofs_are_available_for_the_ack_exchange() {
    let (_temp, mut store) = store_quota(32, 32, "proofs");
    store.apply_ack(&proof(1), NOW).unwrap();
    store.apply_ack(&proof(2), NOW + 1).unwrap();
    let proofs = store.acked_proofs(10).unwrap();
    assert_eq!(proofs.len(), 2);
    assert_eq!(proofs[0], proof(2));
    assert_eq!(store.acked_proofs(1).unwrap().len(), 1);
}

#[test]
fn row_limits_drop_the_oldest() {
    let limits = Limits {
        tombstone_rows: Some(3),
        ..Limits::default()
    };
    let (_temp, mut store) = store_with(limits, "rows");
    for seed in 1..=5u64 {
        store.apply_ack(&proof(seed), NOW + seed).unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.acked.len(), 3);
    let mut commits: Vec<_> = [proof(3), proof(4), proof(5)]
        .iter()
        .map(|p| p.commit().as_bytes().to_vec())
        .collect();
    commits.sort();
    let kept: Vec<_> = snapshot.acked.iter().map(|row| row.0.clone()).collect();
    assert_eq!(kept, commits);
}

#[test]
fn seen_and_acked_share_one_limit_and_the_nearest_until_goes_first() {
    let limits = Limits {
        tombstone_rows: Some(4),
        ..Limits::default()
    };
    let (_temp, mut store) = store_with(limits, "shared");
    let items: Vec<Bundle> = (10..14).map(item).collect();
    for (offset, bundle) in items.iter().enumerate() {
        push(&mut store, bundle, 1, 3, 1, NOW + offset as u64 * 86_400);
    }
    assert_eq!(store.snapshot().unwrap().seen.len(), 4);

    // ACK живе довше за рядок `seen` того самого часу, тому поступається найстаріший `seen`.
    store.apply_ack(&proof(1), NOW + 4 * 86_400).unwrap();
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.seen.len(), 3);
    assert_eq!(snapshot.acked.len(), 1);
    assert!(!store.has_seen(items[0].id()).unwrap());
    assert!(store.has_seen(items[1].id()).unwrap());
    assert_eq!(store.check_invariants().unwrap(), None);
    // Рядок витіснено, але bundle лежить: це все одно дублікат.
    assert_eq!(
        push(&mut store, &items[0], 1, 3, 1, NOW),
        Accepted::Duplicate
    );
}

fn long_lived(seed: u64) -> Bundle {
    bundle(Spec {
        ttl: 30 * 86_400,
        ..Spec::new(seed, seed)
    })
}

#[test]
fn acked_row_with_the_nearest_until_goes_before_seen() {
    let limits = Limits {
        tombstone_rows: Some(2),
        ..Limits::default()
    };
    let (_temp, mut store) = store_with(limits, "ackfirst");
    store.apply_ack(&proof(1), NOW).unwrap();
    // Рядки `seen` пізнішого часу живуть довше за запис ACK.
    push(&mut store, &long_lived(20), 1, 3, 1, NOW + 86_400);
    push(&mut store, &long_lived(21), 1, 3, 1, NOW + 86_400);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.acked.len(), 0);
    assert_eq!(snapshot.seen.len(), 2);
}

#[test]
fn equal_until_gives_way_to_seen_first() {
    let limits = Limits {
        tombstone_rows: Some(2),
        ..Limits::default()
    };
    let (_temp, mut store) = store_with(limits, "tie");
    // Час кратний годині, тому `seen.until` точно дорівнює `acked.until`: 30 + 30 діб.
    let hour = NOW - NOW % 3_600;
    store.apply_ack(&proof(1), hour).unwrap();
    let first = long_lived(30);
    push(&mut store, &first, 1, 3, 1, hour);
    push(&mut store, &long_lived(31), 1, 3, 1, hour + 3_600);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.acked.len(), 1);
    assert_eq!(snapshot.seen.len(), 1);
    assert!(!store.has_seen(first.id()).unwrap());
}

#[test]
fn default_row_limit_is_a_tenth_of_the_file_and_cannot_be_raised() {
    let (_temp, store) = store_with(Limits::default(), "tenth");
    let ceiling = FILE_LEN / 100 * TOMBSTONE_PERCENT / TOMBSTONE_ROW_BYTES;
    assert_eq!(TOMBSTONE_PERCENT, 10);
    assert_eq!(store.tombstone_rows(), ceiling);
    drop(store);

    let temp = TempDir::new("over");
    let path = temp.path().join("profile");
    let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut TestRng::new(b"over")).unwrap();
    let with_rows = |rows| Limits {
        tombstone_rows: Some(rows),
        ..Limits::default()
    };
    for rows in [0, ceiling + 1] {
        assert!(matches!(
            dir.open_store_raw(&KEY_A, with_rows(rows), NOW),
            Err(StoreError::InvalidArgument("tombstone_rows"))
        ));
    }
    let store = dir.open_store_raw(&KEY_A, with_rows(ceiling), NOW).unwrap();
    assert_eq!(store.tombstone_rows(), ceiling);
    store.close(NOW).unwrap();
}

/// Вставляє `rows` рядків у кожну з таблиць `seen` і `acked` випадковими ключами.
fn tombstone_fill(until: u64, rows: u64) -> String {
    format!(
        "INSERT INTO seen (id, until) WITH RECURSIVE n(i) AS \
         (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows}) \
         SELECT randomblob(32), {until} + i FROM n; \
         INSERT INTO acked (ack_commit, ack_secret, until) WITH RECURSIVE n(i) AS \
         (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows}) \
         SELECT randomblob(16), randomblob(32), {until} + i FROM n;"
    )
}

/// Межа рядків існує заради місця: рядки на межі разом із витісненням не виходять за 10 % файлу.
///
/// Порція мала, бо справжній шлях витісняє в кожній транзакції. Порція в 10 % понад межу давала пік
/// 108–113 байтів на рядок і випадково виходила за 10 % файлу в 14 запусках із 240.
#[test]
fn rows_at_the_limit_stay_within_a_tenth_of_the_file() {
    const LEN: u64 = 16 * 1024 * 1024;
    let temp = TempDir::new("space");
    let path = temp.path().join("profile");
    let dir = ProfileDir::create_raw(&path, &KEY_A, LEN, &mut TestRng::new(b"space")).unwrap();
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    let limit = store.tombstone_rows();
    let empty = store.page_count().unwrap();
    store
        .execute_raw(&tombstone_fill(1_000_000, limit / 2))
        .unwrap();
    // Два повні оберти: кожна порція додає рядки, а справжній ACK витісняє найстаріші понад межу.
    for turn in 1..=100u64 {
        store
            .execute_raw(&tombstone_fill(2_000_000 + turn * limit, limit / 100))
            .unwrap();
        store.apply_ack(&proof(turn), NOW).unwrap();
        if turn % 10 == 0 {
            let snapshot = store.snapshot().unwrap();
            assert!((snapshot.seen.len() + snapshot.acked.len()) as u64 <= limit);
        }
    }
    let used = (store.page_count().unwrap() - empty) * qrier_store::PAGE_LEN;
    assert!(
        used <= LEN / 100 * TOMBSTONE_PERCENT,
        "рядки зайняли {used} байтів із {LEN}"
    );
    assert_eq!(store.check_invariants().unwrap(), None);
    store.close(NOW).unwrap();
}

/// Вимір для `docs/research/store-reconcile.md`, а не перевірка: найбільший обсяг на рядок за довгого
/// обороту таблиць. Триває близько пів години, запускається лише рецептом `just measure`.
#[test]
#[ignore = "вимір, запуск лише через just measure"]
fn row_bytes_under_long_churn() {
    println!(
        "# файл, МіБ|порція, частка межі на таблицю|оберт|рядків на межі|зайнято, байтів|байтів на рядок"
    );
    // Кожен режим замінює вміст межі 40 разів: оберт вставляє частку межі в кожну з двох таблиць.
    for (mib, divisor, turns) in [
        (16u64, 20u64, 400u64),
        (64, 20, 400),
        (16, 100, 2_000),
        (64, 100, 2_000),
        (16, 1_000, 20_000),
    ] {
        let len = mib * 1024 * 1024;
        let temp = TempDir::new("churn");
        let path = temp.path().join("profile");
        let dir = ProfileDir::create_raw(&path, &KEY_A, len, &mut TestRng::new(b"churn")).unwrap();
        let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
        let limit = store.tombstone_rows();
        let empty = store.page_count().unwrap();
        store
            .execute_raw(&tombstone_fill(1_000_000, limit / 2))
            .unwrap();
        for turn in 1..=turns {
            store
                .execute_raw(&tombstone_fill(2_000_000 + turn * limit, limit / divisor))
                .unwrap();
            store.apply_ack(&proof(turn), NOW).unwrap();
            if turn == 1 || turn % (turns / 20) == 0 {
                let used = (store.page_count().unwrap() - empty) * qrier_store::PAGE_LEN;
                let per_row = used as f64 / limit as f64;
                println!("{mib}|1/{divisor}|{turn}|{limit}|{used}|{per_row:.1}");
            }
        }
        store.close(NOW).unwrap();
    }
}

#[test]
fn sweep_respects_the_budget() {
    let (_temp, mut store) = store_quota(32, 32, "budget");
    for seed in 1..=4 {
        let short = bundle(Spec {
            ttl: 3_600,
            ..Spec::new(seed, seed)
        });
        push(&mut store, &short, 1, 3, 1, NOW);
    }
    let later = NOW + 2 * 3_600;
    let first = store.sweep(later, 3).unwrap();
    assert_eq!(first.removed, 3);
    assert!(first.more);
    let second = store.sweep(later, 100).unwrap();
    assert_eq!(second.removed, 1);
    assert!(!second.more);
    assert_eq!(store.summary().unwrap().count, 0);
}

#[test]
fn peer_history_is_gone_after_a_day_and_bundles_move_to_the_anonymous_bucket() {
    let (_temp, mut store) = store_quota(32, 32, "history");
    let long = item(1);
    push(&mut store, &long, 1, 3, 1, NOW);
    store.set_peer_cursor(&label(1), b"cursor").unwrap();
    assert_eq!(store.peer_cursor(&label(1)).unwrap().unwrap(), b"cursor");

    store
        .sweep(NOW + qrier_store::PEER_RETENTION_SECONDS, 100)
        .unwrap();
    assert!(store.peer_cursor(&label(1)).unwrap().is_some());

    store
        .sweep(NOW + qrier_store::PEER_RETENTION_SECONDS + 1, 100)
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.peers.len(), 1, "лишився лише анонімний кошик");
    assert_eq!(snapshot.peers[0].held_bytes, 1024);
    assert_eq!(snapshot.bundles[0].source, None);
    assert_eq!(store.peer_cursor(&label(1)).unwrap(), None);
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn anonymous_bucket_counts_as_a_peer_for_eviction() {
    let (_temp, mut store) = store_quota(8, 8, "bucket");
    let units = store.foreign_quota() / K1;
    let mut old_items = Vec::new();
    for offset in 0..(units - 1) {
        let bundle = item(100 + offset);
        push(&mut store, &bundle, 1, 0, 16, NOW);
        old_items.push(bundle);
    }
    let later = NOW + 2 * 86_400;
    store.sweep(later, 100).unwrap();
    let fresh = item(1);
    push(&mut store, &fresh, 2, 3, 1, later);
    // Новий від третього peer: кошик найбільший, тому платить він, а не `fresh`.
    let newcomer = item(2);
    assert_eq!(
        push(&mut store, &newcomer, 3, 3, 1, later),
        Accepted::Stored { evicted: 1 }
    );
    assert!(present(&store, &fresh));
    assert_eq!(
        old_items.iter().filter(|b| present(&store, b)).count() as u64,
        units - 2
    );
}

/// Той самий набір bundle на окремому сховищі: чужі, їхній варіант і власні.
fn store_for_acks(name: &str, limits: Limits) -> (TempDir, Store) {
    let (temp, mut store) = store_with(limits, name);
    for seed in [1, 2, 3] {
        push(&mut store, &item(seed), 1, 2, 2, NOW);
    }
    // Варіант другого: той самий секрет ACK, інший `bundle_id`.
    push(&mut store, &bundle(Spec::new(20, 2)), 1, 2, 2, NOW);
    for seed in [11, 12] {
        assert!(store.queue_own(&item(seed), 2, NOW).unwrap());
    }
    (temp, store)
}

#[test]
fn apply_acks_ends_in_the_same_state_as_applying_one_by_one() {
    // Невідомий доказ, повтор і порядок, за якого власні надходять за спаданням `bundle_id`.
    let (high, low) = if item(11).id() > item(12).id() {
        (11, 12)
    } else {
        (12, 11)
    };
    let proofs = [
        proof(high),
        proof(2),
        proof(99),
        proof(low),
        proof(2),
        proof(3),
    ];
    let (_one, mut one_by_one) = store_for_acks("acks-one", Limits::default());
    let (_all, mut together) = store_for_acks("acks-all", Limits::default());

    let mut removed = 0;
    let mut own = Vec::new();
    for proof in &proofs {
        let result = one_by_one.apply_ack(proof, NOW).unwrap();
        removed += result.removed;
        own.extend(result.own_acked);
    }
    own.sort_unstable();

    let result = together.apply_acks(&proofs, NOW).unwrap();
    assert_eq!(result.removed, removed);
    assert_eq!(result.removed, 5);
    assert_eq!(result.own_acked, own);
    assert!(result.own_acked.is_sorted());
    assert_eq!(result.own_acked.len(), 2);
    assert_eq!(together.snapshot().unwrap(), one_by_one.snapshot().unwrap());
    assert_eq!(together.check_invariants().unwrap(), None);
}

#[test]
fn apply_acks_keeps_the_row_limit() {
    let limits = Limits {
        tombstone_rows: Some(4),
        ..Limits::default()
    };
    let (_temp, mut store) = store_with(limits, "acks-limit");
    let proofs: Vec<_> = (1..=9).map(proof).collect();
    store.apply_acks(&proofs, NOW).unwrap();
    assert_eq!(store.snapshot().unwrap().acked.len(), 4);
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// Докази, відомі на початку пакета, йдуть коротким шляхом (лише `until`), а стан і результат ті
/// самі, що після застосування по одному: `until` відомого доказу продовжено, нові видаляють bundle.
#[test]
fn known_proofs_in_a_later_batch_end_in_the_same_state_as_one_by_one() {
    let (_one, mut one_by_one) = store_for_acks("known-one", Limits::default());
    let (_all, mut together) = store_for_acks("known-all", Limits::default());
    let first = [proof(2), proof(11)];
    for proof in &first {
        one_by_one.apply_ack(proof, NOW).unwrap();
    }
    together.apply_acks(&first, NOW).unwrap();

    let later = NOW + 50;
    let second = [proof(2), proof(3), proof(11), proof(12), proof(2)];
    let mut removed = 0;
    let mut own = Vec::new();
    for proof in &second {
        let result = one_by_one.apply_ack(proof, later).unwrap();
        removed += result.removed;
        own.extend(result.own_acked);
    }
    own.sort_unstable();
    let result = together.apply_acks(&second, later).unwrap();
    assert_eq!(result.removed, removed);
    assert_eq!(
        result.removed, 2,
        "лише нові докази 3 і 12 видаляють bundle"
    );
    assert_eq!(result.own_acked, own);
    let snapshot = together.snapshot().unwrap();
    assert_eq!(snapshot, one_by_one.snapshot().unwrap());
    assert!(
        snapshot
            .acked
            .iter()
            .all(|row| row.2 == i64::try_from(later + ACK_RETENTION_SECONDS).unwrap()),
        "`until` відомих доказів продовжено до нового часу"
    );
    assert_eq!(together.check_invariants().unwrap(), None);
}

/// Відомий на початку пакета доказ, рядок якого обрізання витіснило раніше в тому самому пакеті,
/// застосовується повністю, як і по одному: інакше він би зник з `acked`.
#[test]
fn known_proof_pushed_out_inside_the_batch_is_applied_again() {
    let limits = Limits {
        tombstone_rows: Some(3),
        ..Limits::default()
    };
    let (_one, mut one_by_one) = store_with(limits, "pushed-one");
    let (_all, mut together) = store_with(limits, "pushed-all");
    one_by_one.apply_ack(&proof(1), NOW).unwrap();
    together.apply_acks(&[proof(1)], NOW).unwrap();

    let later = NOW + 10;
    let batch = [proof(2), proof(3), proof(4), proof(1)];
    for proof in &batch {
        one_by_one.apply_ack(proof, later).unwrap();
    }
    together.apply_acks(&batch, later).unwrap();
    let snapshot = together.snapshot().unwrap();
    assert_eq!(snapshot, one_by_one.snapshot().unwrap());
    assert_eq!(snapshot.acked.len(), 3);
    assert!(
        snapshot
            .acked
            .iter()
            .any(|row| row.0 == proof(1).commit().as_bytes()[..]),
        "доказ 1 знову в `acked`"
    );
    assert_eq!(together.check_invariants().unwrap(), None);
}

#[test]
fn apply_acks_without_proofs_changes_nothing() {
    let (_temp, mut store) = store_for_acks("acks-empty", Limits::default());
    let before = store.snapshot().unwrap();
    let result = store.apply_acks(&[], NOW).unwrap();
    assert_eq!(result, qrier_store::AckResult::default());
    assert_eq!(store.snapshot().unwrap(), before);
}

#[test]
fn set_copies_batch_writes_every_item() {
    let (_temp, mut store) = store_quota(32, 32, "copies-batch");
    let (first, second, third) = (item(1), item(2), item(3));
    for bundle in [&first, &second, &third] {
        push(&mut store, bundle, 1, 3, 8, NOW);
    }
    store
        .set_copies_batch(&[
            (*first.id(), 3),
            (*second.id(), 0),
            ([9u8; 32], 5),
            (*third.id(), 7),
            (*third.id(), 200),
        ])
        .unwrap();
    assert_eq!(store.copies_left(first.id()).unwrap(), Some(3));
    assert_eq!(store.copies_left(second.id()).unwrap(), None);
    assert_eq!(store.copies_left(third.id()).unwrap(), Some(16));
    assert_eq!(store.copies_left(&[9u8; 32]).unwrap(), None);

    let before = store.snapshot().unwrap();
    store.set_copies_batch(&[]).unwrap();
    assert_eq!(store.snapshot().unwrap(), before);
}

/// Передана остання копія видаляє чужий bundle, а `seen` не дає йому повернутися (ADR-0049).
#[test]
fn zero_copies_removes_a_foreign_bundle_and_keeps_seen() {
    let (_temp, mut store) = store_quota(32, 32, "copies-zero");
    let (foreign, other) = (item(1), item(2));
    push(&mut store, &foreign, 1, 3, 1, NOW);
    push(&mut store, &other, 1, 3, 1, NOW);
    store.set_copies(foreign.id(), 0).unwrap();
    assert!(store.bundle(foreign.id()).unwrap().is_none());
    assert_eq!(store.copies_left(other.id()).unwrap(), Some(1));
    assert!(store.has_seen(foreign.id()).unwrap());
    assert_eq!(
        store
            .accept(
                &Incoming {
                    bundle: &foreign,
                    priority: 3,
                    copies: 1,
                    source: qrier_store::PeerLabel([1; 16]),
                },
                NOW,
            )
            .unwrap(),
        Accepted::Duplicate
    );
}

/// Одна копія не є передачею: чужий bundle лишається у сховищі (ADR-0049).
#[test]
fn one_copy_keeps_a_foreign_bundle() {
    let (_temp, mut store) = store_quota(32, 32, "copies-one");
    let foreign = item(1);
    push(&mut store, &foreign, 1, 3, 1, NOW);
    store.set_copies(foreign.id(), 1).unwrap();
    assert!(store.bundle(foreign.id()).unwrap().is_some());
    assert_eq!(store.copies_left(foreign.id()).unwrap(), Some(1));
}

/// Власний bundle лишається до ACK, навіть якщо викликач передав нуль копій.
#[test]
fn zero_copies_keeps_an_own_bundle_with_one_copy() {
    let (_temp, mut store) = store_quota(32, 32, "copies-zero-own");
    let own = item(1);
    assert!(store.queue_own(&own, 8, NOW).unwrap());
    store.set_copies(own.id(), 0).unwrap();
    assert_eq!(store.copies_left(own.id()).unwrap(), Some(1));
    assert!(store.bundle(own.id()).unwrap().is_some());
}

/// Bundle із заданим строком життя: `until` у `seen` дорівнює `first_seen + ttl + 30 діб`.
fn with_ttl(seed: u64, days: u32) -> Bundle {
    let mut spec = Spec::new(seed, seed);
    spec.ttl = days * 86_400;
    bundle(spec)
}

fn seen_newest(store: &Store) -> Vec<[u8; 32]> {
    let mut ids = Vec::new();
    store
        .for_each_seen_newest(|id| {
            ids.push(id);
            ControlFlow::Continue(())
        })
        .unwrap();
    ids
}

#[test]
fn seen_is_walked_from_the_latest_until() {
    let (_temp, mut store) = store_quota(32, 32, "seen-order");
    assert!(seen_newest(&store).is_empty());
    let (short, long, middle) = (with_ttl(1, 1), with_ttl(2, 9), with_ttl(3, 4));
    for bundle in [&short, &long, &middle] {
        push(&mut store, bundle, 1, 3, 1, NOW);
    }
    // Рядок переживає тіло: доставлений і видалений bundle теж входить до фільтра.
    assert_eq!(store.apply_ack(&proof(3), NOW).unwrap().removed, 1);
    assert!(store.bundle(middle.id()).unwrap().is_none());
    assert_eq!(seen_newest(&store), [*long.id(), *middle.id(), *short.id()]);
}

#[test]
fn seen_with_the_same_until_is_walked_by_descending_id() {
    let (_temp, mut store) = store_quota(32, 32, "seen-ties");
    let mut ids: Vec<[u8; 32]> = (1..=4).map(|seed| *item(seed).id()).collect();
    for seed in 1..=4 {
        push(&mut store, &item(seed), 1, 3, 1, NOW);
    }
    ids.sort_unstable();
    ids.reverse();
    assert_eq!(seen_newest(&store), ids);
}

#[test]
fn seen_walk_stops_when_asked() {
    let (_temp, mut store) = store_quota(32, 32, "seen-stop");
    for seed in 1..=4 {
        push(&mut store, &item(seed), 1, 3, 1, NOW);
    }
    let mut visited = 0;
    store
        .for_each_seen_newest(|_| {
            visited += 1;
            if visited == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
    assert_eq!(visited, 2);
}

/// Вузол зупиняє обхід на межі фільтра, тому порядок має давати індекс, а не сортування всієї таблиці.
#[test]
fn seen_walk_reads_the_index_without_sorting() {
    let (_temp, store) = store_quota(32, 32, "seen-plan");
    let plan = store.seen_newest_plan().unwrap().join("; ");
    assert!(plan.contains("COVERING INDEX seen_until"), "{plan}");
    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
}

#[test]
fn copies_are_clamped_and_priority_is_checked() {
    let (_temp, mut store) = store_quota(32, 32, "copies");
    let first = item(1);
    push(&mut store, &first, 1, 3, 200, NOW);
    assert_eq!(store.copies_left(first.id()).unwrap(), Some(16));
    let second = item(2);
    push(&mut store, &second, 1, 3, 0, NOW);
    assert_eq!(store.copies_left(second.id()).unwrap(), Some(1));
    store.set_copies(first.id(), 3).unwrap();
    assert_eq!(store.copies_left(first.id()).unwrap(), Some(3));
    store.set_copies(first.id(), 99).unwrap();
    assert_eq!(store.copies_left(first.id()).unwrap(), Some(16));
    assert_eq!(store.copies_left(&[9u8; 32]).unwrap(), None);

    let third = item(3);
    let error = store
        .accept(
            &Incoming {
                bundle: &third,
                priority: 4,
                copies: 1,
                source: label(1),
            },
            NOW,
        )
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidArgument("priority")));
}

#[test]
fn batch_keeps_accepted_items_when_one_is_refused() {
    let (_temp, mut store) = store_quota(32, 32, "batch");
    let good = item(1);
    let duplicate = good.clone();
    let also_good = item(2);
    let items = [
        Incoming {
            bundle: &good,
            priority: 3,
            copies: 1,
            source: label(1),
        },
        Incoming {
            bundle: &duplicate,
            priority: 3,
            copies: 1,
            source: label(1),
        },
        Incoming {
            bundle: &also_good,
            priority: 3,
            copies: 1,
            source: label(1),
        },
    ];
    let outcomes = store.accept_batch(&items, NOW).unwrap();
    assert_eq!(
        outcomes,
        vec![
            Accepted::Stored { evicted: 0 },
            Accepted::Duplicate,
            Accepted::Stored { evicted: 0 }
        ]
    );
    assert!(present(&store, &good));
    assert!(present(&store, &also_good));
}

#[test]
fn relay_scan_is_sorted_and_skips_no_relay() {
    let (_temp, mut store) = store_quota(32, 32, "relay");
    let newest = bundle(Spec {
        created_at: NOW,
        ..Spec::new(1, 1)
    });
    let oldest = bundle(Spec {
        created_at: NOW - 3 * 3_600,
        ..Spec::new(2, 2)
    });
    let middle = bundle(Spec {
        created_at: NOW - 3_600,
        ..Spec::new(3, 3)
    });
    let hidden = bundle(Spec {
        no_relay: true,
        ..Spec::new(4, 4)
    });
    for bundle in [&newest, &oldest, &middle, &hidden] {
        push(&mut store, bundle, 1, 3, 1, NOW);
    }
    let mut ids = Vec::new();
    store
        .for_each_relay(|entry| {
            ids.push(entry.id);
            ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(ids, vec![*oldest.id(), *middle.id(), *newest.id()]);

    let mut first_only = 0;
    store
        .for_each_relay(|_| {
            first_only += 1;
            ControlFlow::Break(())
        })
        .unwrap();
    assert_eq!(first_only, 1);

    let summary = store.summary().unwrap();
    assert_eq!(summary.count, 4);
    assert_eq!(summary.oldest_created_at, Some(oldest.created_at()));
    assert_eq!(summary.newest_created_at, Some(newest.created_at()));
}

#[test]
fn relay_meta_gives_the_local_values_of_one_bundle() {
    let (_temp, mut store) = store_quota(32, 32, "relayMeta");
    let small = bundle(Spec::new(1, 1));
    let large = bundle(Spec {
        class: SizeClass::K4,
        ..Spec::new(2, 2)
    });
    let own = bundle(Spec::new(3, 3));
    push(&mut store, &small, 1, 2, 5, NOW);
    push(&mut store, &large, 1, 0, 16, NOW);
    assert!(store.queue_own(&own, 8, NOW).unwrap());

    let meta = store.relay_meta(small.id()).unwrap().unwrap();
    assert_eq!((meta.priority, meta.size, meta.copies_left), (2, 1024, 5));
    assert_eq!(
        store.bundle_by_rid(meta.rid).unwrap().unwrap().id(),
        small.id()
    );

    let meta = store.relay_meta(large.id()).unwrap().unwrap();
    assert_eq!((meta.priority, meta.size, meta.copies_left), (0, 4096, 16));
    assert_eq!(
        store.bundle_by_rid(meta.rid).unwrap().unwrap().id(),
        large.id()
    );

    let meta = store.relay_meta(own.id()).unwrap().unwrap();
    assert_eq!(meta.copies_left, 8);
    assert_eq!(meta.size, 1024);
    assert!(meta.own);
    assert_eq!(meta.route_hint, own.route_hint());
    let foreign = store.relay_meta(small.id()).unwrap().unwrap();
    assert!(!foreign.own);
    assert_eq!(foreign.route_hint, small.route_hint());
    assert_ne!(small.route_hint(), large.route_hint());

    store.set_copies(small.id(), 2).unwrap();
    assert_eq!(
        store.relay_meta(small.id()).unwrap().unwrap().copies_left,
        2
    );
    assert_eq!(store.relay_meta(&[9; 32]).unwrap(), None);
}

#[test]
fn empty_store_summary_has_no_dates() {
    let (_temp, store) = store_quota(32, 32, "emptySummary");
    let summary = store.summary().unwrap();
    assert_eq!(summary.count, 0);
    assert_eq!(summary.oldest_created_at, None);
    assert_eq!(summary.newest_created_at, None);
}

#[test]
fn tag_scan_goes_by_priority_and_reads_the_body_by_rid() {
    let (_temp, mut store) = store_quota(32, 32, "tags");
    let low = item(1);
    let high = item(2);
    let middle = item(3);
    push(&mut store, &low, 1, 3, 1, NOW);
    push(&mut store, &high, 1, 0, 1, NOW);
    push(&mut store, &middle, 1, 1, 1, NOW);
    let mut seen = Vec::new();
    store
        .for_each_tag(|entry| {
            seen.push(entry);
            ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(
        seen.iter().map(|entry| entry.priority).collect::<Vec<_>>(),
        vec![0, 1, 3]
    );
    assert_eq!(seen[0].dest_tag, high.dest_tag());
    assert_eq!(seen[0].size, 1024);
    let read = store.bundle_by_rid(seen[0].rid).unwrap().unwrap();
    assert_eq!(read.to_bytes(), high.to_bytes());
    assert!(store.bundle_by_rid(-1).unwrap().is_none());
}

#[test]
fn cursor_needs_a_known_peer_and_a_small_value() {
    let (_temp, mut store) = store_quota(32, 32, "cursor");
    assert!(store.set_peer_cursor(&label(1), b"x").is_err());
    store.touch_peer(&label(1), NOW).unwrap();
    store.set_peer_cursor(&label(1), &[1u8; 256]).unwrap();
    assert!(matches!(
        store.set_peer_cursor(&label(1), &[1u8; 257]),
        Err(StoreError::InvalidArgument("cursor"))
    ));
}

#[test]
fn own_duplicate_is_not_stored_twice() {
    let (_temp, mut store) = store_quota(32, 32, "ownDup");
    let own = item(1);
    assert!(store.queue_own(&own, 2, NOW).unwrap());
    assert!(!store.queue_own(&own, 2, NOW).unwrap());
    assert_eq!(push(&mut store, &own, 1, 3, 1, NOW), Accepted::Duplicate);
}

/// Знахідка №26 (ADR-0106): «є що передати» — хоч один bundle, і зникає разом з останнім.
#[test]
fn holds_bundles_tells_an_empty_store_from_a_carrying_one() {
    let (_temp, mut store) = store_with(Limits::default(), "holds");
    assert!(!store.holds_bundles().unwrap());
    let carried = item(1);
    let outcome = store
        .accept(
            &Incoming {
                bundle: &carried,
                priority: 3,
                copies: 1,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
    assert!(matches!(outcome, Accepted::Stored { .. }));
    assert!(store.holds_bundles().unwrap());
    store.sweep(NOW + 400 * 86_400, 1_000).unwrap();
    assert!(
        !store.holds_bundles().unwrap(),
        "прострочений прибрано — нести нічого"
    );
}
