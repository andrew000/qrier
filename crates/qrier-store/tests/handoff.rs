//! ACK-статистика по контактах (ADR-0058): запис живе 24 години, далі лише лічильники.

mod common;

use common::{KEY_A, NOW, Spec, TempDir, TestRng, ack_bundle, bundle, label, proof};
use qrier_bundle::Bundle;
use qrier_crypto::NodeId;
use qrier_store::{
    ContactStats, HANDOFF_PERCENT, HANDOFF_RETENTION_SECONDS, HANDOFF_ROW_BYTES, Incoming, Limits,
    ProfileDir, Store,
};

const FILE_LEN: u64 = 800 * 1024;
/// Час, кратний годині: округлення не зсуває межі.
const HOUR: u64 = NOW - NOW % 3_600;
const DAY: u64 = HANDOFF_RETENTION_SECONDS;

fn contact(seed: u8) -> NodeId {
    NodeId::from_bytes([seed; 32])
}

fn store(name: &str) -> (TempDir, Store) {
    store_of(name, FILE_LEN)
}

fn store_of(name: &str, len: u64) -> (TempDir, Store) {
    let temp = TempDir::new(name);
    let dir = ProfileDir::create_raw(temp.path(), &KEY_A, len, &mut TestRng::new(name.as_bytes()))
        .unwrap();
    let store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    (temp, store)
}

fn accept(store: &mut Store, seed: u64) -> Bundle {
    let item = bundle(Spec::new(seed, seed));
    accept_item(store, &item);
    item
}

fn accept_item(store: &mut Store, item: &Bundle) {
    store
        .accept(
            &Incoming {
                bundle: item,
                priority: 2,
                copies: 8,
                source: label(1),
            },
            NOW,
        )
        .unwrap();
}

fn open_rows(store: &Store) -> u64 {
    store
        .query_text("SELECT cast(count(*) AS TEXT) FROM handoffs")
        .unwrap()
        .parse()
        .unwrap()
}

fn stats(handed: u64, confirmed: u64, expired: u64) -> ContactStats {
    ContactStats {
        handed,
        confirmed,
        expired,
    }
}

#[test]
fn stats_of_an_unknown_contact_are_zero() {
    let (_temp, store) = store("unknown");
    assert_eq!(store.contact_stats(&contact(9)).unwrap(), stats(0, 0, 0));
}

#[test]
fn hand_over_counts_per_contact_and_writes_the_copies() {
    let (_temp, mut store) = store("count");
    let (a, b) = (accept(&mut store, 1), accept(&mut store, 2));
    store
        .hand_over_batch(&[(*a.id(), 4), (*b.id(), 3)], &contact(1), HOUR)
        .unwrap();
    store
        .hand_over_batch(&[(*a.id(), 2)], &contact(2), HOUR)
        .unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(2, 0, 0));
    assert_eq!(store.contact_stats(&contact(2)).unwrap(), stats(1, 0, 0));
    assert_eq!(store.copies_left(a.id()).unwrap(), Some(2));
    assert_eq!(store.copies_left(b.id()).unwrap(), Some(3));
    assert_eq!(open_rows(&store), 3);
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn repeated_hand_over_counts_once() {
    let (_temp, mut store) = store("repeat");
    let item = accept(&mut store, 1);
    for copies in [4, 2] {
        store
            .hand_over_batch(&[(*item.id(), copies)], &contact(1), HOUR)
            .unwrap();
    }
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 0));
    assert_eq!(store.check_invariants().unwrap(), None);
}

#[test]
fn copies_without_a_contact_write_no_record() {
    let (_temp, mut store) = store("plain");
    let item = accept(&mut store, 1);
    store.set_copies_batch(&[(*item.id(), 4)]).unwrap();
    assert_eq!(open_rows(&store), 0);
}

#[test]
fn unknown_bundle_writes_no_record() {
    let (_temp, mut store) = store("absent");
    store
        .hand_over_batch(&[([7; 32], 4)], &contact(1), HOUR)
        .unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(0, 0, 0));
}

/// ACK має нульове зобов'язання: його не підтвердить ніщо, тому він не лічиться.
#[test]
fn only_direct_bundles_are_counted() {
    let (_temp, mut store) = store("kinds");
    let item = ack_bundle(5, NOW);
    accept_item(&mut store, &item);
    assert!(store.bundle(item.id()).unwrap().is_some());
    store
        .hand_over_batch(&[(*item.id(), 1)], &contact(1), HOUR)
        .unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(0, 0, 0));
    assert_eq!(open_rows(&store), 0);
}

#[test]
fn ack_confirms_every_contact_it_went_to() {
    let (_temp, mut store) = store("confirm");
    let item = accept(&mut store, 1);
    store
        .hand_over_batch(&[(*item.id(), 4)], &contact(1), HOUR)
        .unwrap();
    store
        .hand_over_batch(&[(*item.id(), 2)], &contact(2), HOUR)
        .unwrap();
    store.apply_ack(&proof(1), HOUR + 60).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 1, 0));
    assert_eq!(store.contact_stats(&contact(2)).unwrap(), stats(1, 1, 0));
    assert_eq!(open_rows(&store), 0);
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// Головний випадок: останню копію передано й bundle видалено, а ACK усе одно знаходить запис.
#[test]
fn ack_confirms_after_the_last_copy_left() {
    let (_temp, mut store) = store("last");
    let item = accept(&mut store, 1);
    store
        .hand_over_batch(&[(*item.id(), 0)], &contact(1), HOUR)
        .unwrap();
    assert!(store.bundle(item.id()).unwrap().is_none());
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 0));
    store.apply_ack(&proof(1), HOUR + 60).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 1, 0));
}

#[test]
fn ack_of_another_bundle_confirms_nothing() {
    let (_temp, mut store) = store("other");
    let item = accept(&mut store, 1);
    store
        .hand_over_batch(&[(*item.id(), 0)], &contact(1), HOUR)
        .unwrap();
    store.apply_ack(&proof(2), HOUR + 60).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 0));
    assert_eq!(open_rows(&store), 1);
}

/// Пізній ACK не зараховується, навіть якщо очищення ще не встигло закрити запис.
#[test]
fn late_ack_is_not_counted_even_before_the_sweep() {
    let (_temp, mut store) = store("late");
    let (on_time, late) = (accept(&mut store, 1), accept(&mut store, 2));
    store
        .hand_over_batch(&[(*on_time.id(), 4), (*late.id(), 4)], &contact(1), HOUR)
        .unwrap();
    store.apply_ack(&proof(1), HOUR + DAY - 1).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(2, 1, 0));
    store.apply_ack(&proof(2), HOUR + DAY).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(2, 1, 1));
    assert_eq!(open_rows(&store), 0);
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// Час запису округлено вниз: запис закривається не пізніше ніж через 24 години після передачі.
#[test]
fn record_time_is_rounded_down_to_the_hour() {
    let (_temp, mut store) = store("floor");
    let item = accept(&mut store, 1);
    store
        .hand_over_batch(&[(*item.id(), 4)], &contact(1), HOUR + 3_599)
        .unwrap();
    assert_eq!(
        store
            .query_text("SELECT cast(at AS TEXT) FROM handoffs")
            .unwrap(),
        HOUR.to_string()
    );
    store.apply_ack(&proof(1), HOUR + DAY).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 1));
}

#[test]
fn sweep_closes_a_record_exactly_at_the_limit() {
    let (_temp, mut store) = store("sweep");
    let item = accept(&mut store, 1);
    store
        .hand_over_batch(&[(*item.id(), 4)], &contact(1), HOUR)
        .unwrap();
    store.sweep(HOUR + DAY - 1, 100).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 0));
    assert_eq!(open_rows(&store), 1);
    let result = store.sweep(HOUR + DAY, 100).unwrap();
    assert!(result.removed >= 1);
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 1));
    assert_eq!(open_rows(&store), 0);
    // Після закриття той самий ACK уже нічого не змінює.
    store.apply_ack(&proof(1), HOUR + DAY + 1).unwrap();
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(1, 0, 1));
}

#[test]
fn sweep_respects_the_budget_and_reports_what_is_left() {
    let (_temp, mut store) = store("budget");
    let items: Vec<_> = (1..=3).map(|seed| accept(&mut store, seed)).collect();
    let batch: Vec<_> = items.iter().map(|item| (*item.id(), 4)).collect();
    store.hand_over_batch(&batch, &contact(1), HOUR).unwrap();
    let first = store.sweep(HOUR + DAY, 2).unwrap();
    assert_eq!(first.removed, 2);
    assert!(first.more);
    assert_eq!(open_rows(&store), 1);
    let second = store.sweep(HOUR + DAY, 2).unwrap();
    assert_eq!(second.removed, 1);
    assert!(!second.more);
    assert_eq!(store.contact_stats(&contact(1)).unwrap(), stats(3, 0, 3));
}

/// Понад межу найстаріші записи закриваються як прострочені, а лічильники лишаються точними.
#[test]
fn records_over_the_limit_expire_the_oldest_first() {
    let (_temp, mut store) = store("limit");
    let limit = FILE_LEN / 100 * HANDOFF_PERCENT / HANDOFF_ROW_BYTES;
    assert_eq!(HANDOFF_PERCENT, 1);
    let items: Vec<_> = (1..=limit + 2)
        .map(|seed| bundle(Spec::new(seed, seed)))
        .collect();
    for (offset, item) in (0u64..).zip(&items) {
        accept_item(&mut store, item);
        store
            .hand_over_batch(&[(*item.id(), 1)], &contact(1), HOUR + offset * 3_600)
            .unwrap();
    }
    assert_eq!(open_rows(&store), limit);
    assert_eq!(
        store.contact_stats(&contact(1)).unwrap(),
        stats(limit + 2, 0, 2)
    );
    // Перші два закриті, тому їхній ACK уже нічого не підтверджує, а третій іще підтверджує.
    store.apply_ack(&proof(1), HOUR + 1).unwrap();
    store.apply_ack(&proof(3), HOUR + 1).unwrap();
    assert_eq!(
        store.contact_stats(&contact(1)).unwrap(),
        stats(limit + 2, 1, 2)
    );
    assert_eq!(store.check_invariants().unwrap(), None);
}

/// Межа існує заради місця: записи на межі не виходять за свою частку файлу.
#[test]
fn handoffs_at_the_limit_stay_within_their_share_of_the_file() {
    const LEN: u64 = 16 * 1024 * 1024;
    let (_temp, store) = store_of("space", LEN);
    let limit = LEN / 100 * HANDOFF_PERCENT / HANDOFF_ROW_BYTES;
    let empty = store.page_count().unwrap();
    store
        .execute_raw(&format!(
            "INSERT INTO handoffs (ack_commit, contact_node_id, at) WITH RECURSIVE n(i) AS \
             (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {limit}) \
             SELECT randomblob(16), randomblob(32), {HOUR} + i FROM n;"
        ))
        .unwrap();
    let used = (store.page_count().unwrap() - empty) * qrier_store::PAGE_LEN;
    assert!(
        used <= LEN / 100 * HANDOFF_PERCENT,
        "{used} байтів на {limit} рядків"
    );
}
