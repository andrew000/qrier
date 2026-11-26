//! Видані власні одноразові картки (ADR-0102): номери, межа непогашених, погашення, прибирання.

mod common;

use common::{KEY_A, NOW, TempDir, TestRng, node_keys};
use qrier_crypto::NodeId;
use qrier_store::{Limits, ProfileDir, Store, StoreError};

const FILE_LEN: u64 = 4 * 1024 * 1024;
const DAY: u64 = 86_400;

fn store(name: &str) -> (TempDir, Store, TestRng) {
    let temp = TempDir::new(name);
    let path = temp.path().join("profile");
    let mut rng = TestRng::new(name.as_bytes());
    let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    let keys = node_keys(b"cards");
    store.set_identity(&keys.me).unwrap();
    store.set_prekey_pool(&keys.pool).unwrap();
    (temp, store, rng)
}

/// Видає картку з новим одноразовим pre-key; повертає номер.
fn issue(store: &mut Store, rng: &mut TestRng, now: u64, max_open: usize) -> u64 {
    store
        .issue_card(now, now + 30 * DAY, max_open, |pool| {
            pool.generate_one_time(rng).map_err(StoreError::from)
        })
        .unwrap()
        .0
}

fn one_time_count(store: &Store) -> usize {
    store.prekey_pool().unwrap().unwrap().one_time_count()
}

#[test]
fn numbers_grow_and_are_never_reused() {
    let (_temp, mut store, mut rng) = store("numbers");
    let before = one_time_count(&store);
    let first = issue(&mut store, &mut rng, NOW, 4);
    let second = issue(&mut store, &mut rng, NOW, 4);
    assert_eq!((first, second), (0, 1));
    assert_eq!(
        one_time_count(&store),
        before + 2,
        "у кожної картки свій pre-key"
    );
    // Прибрана картка номера не звільняє.
    store
        .sweep_cards(NOW + 31 * DAY)
        .expect("прибирання прострочених");
    assert_eq!(issue(&mut store, &mut rng, NOW + 31 * DAY, 4), 2);
}

#[test]
fn over_the_limit_the_oldest_open_card_goes_with_its_prekey() {
    let (_temp, mut store, mut rng) = store("limit");
    for _ in 0..3 {
        issue(&mut store, &mut rng, NOW, 3);
    }
    let before = one_time_count(&store);
    let ids: Vec<_> = store.open_cards(NOW).unwrap();
    issue(&mut store, &mut rng, NOW, 3);
    let open = store.open_cards(NOW).unwrap();
    assert_eq!(
        open.iter().map(|card| card.index).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    // Новий pre-key додано, витісненої картки — прибрано.
    assert_eq!(one_time_count(&store), before);
    let pool = store.prekey_pool().unwrap().unwrap();
    assert!(
        !pool.has_one_time(ids[0].prekey),
        "pre-key витісненої картки"
    );
    assert!(pool.has_one_time(open[0].prekey));
}

#[test]
fn a_used_card_does_not_count_and_stays_until_its_sender_moves_on() {
    let (_temp, mut store, mut rng) = store("bound");
    let used = issue(&mut store, &mut rng, NOW, 2);
    let peer = NodeId::from_bytes([7; 32]);
    store.bind_card(used, &peer, 41).unwrap();
    // Інший відправник уже не перепише погашену картку.
    store
        .bind_card(used, &NodeId::from_bytes([8; 32]), 42)
        .unwrap();
    // Дві нові непогашені — у межах 2: погашена межу не займає й не витісняється.
    issue(&mut store, &mut rng, NOW, 2);
    issue(&mut store, &mut rng, NOW, 2);
    let open = store.open_cards(NOW).unwrap();
    assert_eq!(open.len(), 3);
    assert_eq!(open[0].peer, Some(peer));
    assert_eq!(open[0].session, Some(41));
    // Повідомлення за тегами іншої сесії того самого відправника картку не знімає (ADR-0007).
    assert_eq!(store.retire_card_of_session(42, NOW + DAY).unwrap(), 0);
    // Знята картка діє ще до `until`: листи, написані до переходу, можуть бути в дорозі.
    assert_eq!(store.retire_card_of_session(41, NOW + DAY).unwrap(), 1);
    // Пізніший `until` строку не подовжує.
    store.retire_card_of_session(41, NOW + 2 * DAY).unwrap();
    assert_eq!(store.open_cards(NOW + DAY - 1).unwrap().len(), 3);
    let indices = |store: &Store, now| {
        store
            .open_cards(now)
            .unwrap()
            .iter()
            .map(|card| card.index)
            .collect::<Vec<_>>()
    };
    assert_eq!(indices(&store, NOW + DAY), [1, 2]);
    assert_eq!(store.sweep_cards(NOW + DAY).unwrap(), 1);
    assert_eq!(indices(&store, NOW), [1, 2], "прибрано з таблиці");
}

#[test]
fn expired_cards_leave_and_take_their_unused_prekeys() {
    let (_temp, mut store, mut rng) = store("expired");
    issue(&mut store, &mut rng, NOW, 4);
    let used = issue(&mut store, &mut rng, NOW, 4);
    store
        .bind_card(used, &NodeId::from_bytes([9; 32]), 43)
        .unwrap();
    let before = one_time_count(&store);
    let later = NOW + 30 * DAY;
    assert!(
        store.open_cards(later).unwrap().is_empty(),
        "строк минув — не впізнаються"
    );
    assert_eq!(store.sweep_cards(later).unwrap(), 2);
    // Невитрачений pre-key непогашеної картки прибрано; pre-key погашеної вже витратила сесія (тут — лишився
    // у пулі, бо сесії в тесті немає, і прибирання його не чіпає).
    assert_eq!(one_time_count(&store), before - 1);
}

#[test]
fn a_zero_limit_is_refused() {
    let (_temp, mut store, mut rng) = store("zero");
    assert!(matches!(
        store.issue_card(NOW, NOW + DAY, 0, |pool| pool
            .generate_one_time(&mut rng)
            .map_err(StoreError::from)),
        Err(StoreError::InvalidArgument("max_open"))
    ));
}
