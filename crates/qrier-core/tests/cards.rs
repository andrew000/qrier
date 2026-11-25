//! Одноразові картки версії 2 (ADR-0102): одна картка — один відправник, листи до першої відповіді, зняття
//! картки, межа непогашених, стара картка версії 1.

mod common;

use common::{DAY, HOUR, NOW, Party, TestRng, meet, party};
use qrier_core::MAX_OPEN_CARDS;
use qrier_crypto::{PreKeyBundle, TagKey};

/// Скільки повідомлень отримав `to` від будь-кого.
fn received(to: &Party) -> usize {
    to.bodies().len()
}

#[test]
fn a_card_admits_one_sender_only() {
    let (mut a, mut b, mut c) = (party("one a"), party("one b"), party("one c"));
    let card = b.card();
    a.node.add_contact(&card, NOW).unwrap();
    c.node.add_contact(&card, NOW).unwrap();
    a.send(&b.id(), b"from a", NOW);
    meet(&mut a, &mut b, NOW);
    assert_eq!(b.bodies(), [b"from a".to_vec()]);
    c.send(&b.id(), b"from c", NOW + 1);
    meet(&mut c, &mut b, NOW + 1);
    assert_eq!(
        received(&b),
        1,
        "другий відправник за тією самою карткою — ні"
    );
    b.assert_consistent();
}

#[test]
fn every_message_before_the_reply_arrives_and_then_the_card_retires() {
    let (mut a, mut b) = (party("retire a"), party("retire b"));
    let card = b.card();
    a.node.add_contact(&card, NOW).unwrap();
    // Обидва відсканували одне одного (телефон ↔ телефон): A для B — контакт, а не запит.
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    // До першої відповіді A пише за тегами першого контакту: картку не можна знімати після першого листа.
    a.send(&b.id(), b"1", NOW);
    meet(&mut a, &mut b, NOW);
    a.send(&b.id(), b"2", NOW + HOUR);
    meet(&mut a, &mut b, NOW + HOUR);
    assert_eq!(received(&b), 2);
    let open = b.node.store().open_cards(NOW + HOUR).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].peer, Some(a.id()), "картку погашено листом A");
    // B відповідає, A переходить на теги сесії — картку знято.
    b.send(&a.id(), b"reply", NOW + 2 * HOUR);
    meet(&mut a, &mut b, NOW + 2 * HOUR);
    a.send(&b.id(), b"3", NOW + 3 * HOUR);
    meet(&mut a, &mut b, NOW + 3 * HOUR);
    assert_eq!(received(&b), 3);
    assert!(
        b.node
            .store()
            .open_cards(NOW + 3 * HOUR)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn over_the_limit_the_oldest_card_no_longer_admits() {
    let (mut a, mut b) = (party("limit a"), party("limit b"));
    let oldest = b.card();
    for _ in 0..MAX_OPEN_CARDS {
        b.card();
    }
    assert_eq!(
        b.node.store().open_cards(NOW).unwrap().len(),
        MAX_OPEN_CARDS
    );
    a.node.add_contact(&oldest, NOW).unwrap();
    a.send(&b.id(), b"late", NOW);
    meet(&mut a, &mut b, NOW);
    assert_eq!(received(&b), 0, "найдавнішу картку витіснено");
}

#[test]
fn an_expired_card_is_swept_with_its_prekey() {
    let mut b = party("expired b");
    let card = b.node.card(NOW, NOW + DAY, &mut b.rng).unwrap();
    assert_eq!(card.version(), 2);
    let pool_before = b
        .node
        .store()
        .prekey_pool()
        .unwrap()
        .unwrap()
        .one_time_count();
    let later = NOW + 2 * DAY;
    b.node.maintain(later).unwrap();
    assert!(b.node.store().open_cards(later).unwrap().is_empty());
    assert_eq!(
        b.node
            .store()
            .prekey_pool()
            .unwrap()
            .unwrap()
            .one_time_count(),
        pool_before - 1
    );
}

/// Стара картка версії 1 розбирається й додається (підпис справжній), але писати першим за нею не можна:
/// вузол упізнає перші повідомлення лише за ключами своїх карток версії 2.
#[test]
fn a_version_1_card_is_read_but_its_first_messages_are_not_recognised() {
    let (mut a, mut b) = (party("v1 a"), party("v1 b"));
    let identity = b.node.store().identity().unwrap().unwrap();
    let pool = b.node.store().prekey_pool().unwrap().unwrap();
    let mut rng = TestRng::new(b"v1 card");
    let old = PreKeyBundle::create(
        &identity,
        &pool.last_resort_public(),
        &TagKey::generate(&mut rng),
        NOW + DAY,
        &mut rng,
    )
    .unwrap();
    assert_eq!(old.version(), 1);
    a.node.add_contact(&old, NOW).unwrap();
    a.send(&b.id(), b"old card", NOW);
    meet(&mut a, &mut b, NOW);
    assert_eq!(received(&b), 0);
}

/// Файл картки: нова картка пишеться як версія 2, стара версії 1 читається, а заголовок іншої версії, ніж
/// картка всередині, — відмова.
#[test]
fn card_files_carry_the_card_version() {
    let mut b = party("file b");
    let card = b.card();
    let file = qrier_core::card::encode(&card);
    assert_eq!(file[6], 2);
    assert_eq!(
        qrier_core::card::decode(&file).unwrap().to_bytes(),
        card.to_bytes()
    );
    let identity = b.node.store().identity().unwrap().unwrap();
    let pool = b.node.store().prekey_pool().unwrap().unwrap();
    let mut rng = TestRng::new(b"v1 file");
    let old = PreKeyBundle::create(
        &identity,
        &pool.last_resort_public(),
        &TagKey::generate(&mut rng),
        NOW + DAY,
        &mut rng,
    )
    .unwrap();
    let old_file = qrier_core::card::encode(&old);
    assert_eq!(old_file[6], 1);
    assert_eq!(qrier_core::card::decode(&old_file).unwrap().version(), 1);
    let mut forged = old_file.clone();
    forged[6] = 2;
    assert_eq!(
        qrier_core::card::decode(&forged).unwrap_err(),
        qrier_core::card::CardFileError::Card
    );
}
