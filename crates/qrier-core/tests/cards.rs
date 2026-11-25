//! Одноразові картки версії 2 (ADR-0102): одна картка — один відправник, листи до першої відповіді, зняття
//! картки, межа непогашених, стара картка версії 1.

mod common;

use common::{DAY, HOUR, NOW, POW, Party, TestRng, meet, party, party_with};
use qrier_core::{CARD_GRACE_SECONDS, MAX_OPEN_CARDS, NodeParams};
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
    // B відповідає, A переходить на теги сесії — картку знято: вона діє ще `CARD_GRACE_SECONDS` для листів,
    // написаних до відповіді, і гасне.
    b.send(&a.id(), b"reply", NOW + 2 * HOUR);
    meet(&mut a, &mut b, NOW + 2 * HOUR);
    a.send(&b.id(), b"3", NOW + 3 * HOUR);
    meet(&mut a, &mut b, NOW + 3 * HOUR);
    assert_eq!(received(&b), 3);
    let gone = NOW + 3 * HOUR + CARD_GRACE_SECONDS;
    assert_eq!(b.node.store().open_cards(gone - 1).unwrap().len(), 1);
    assert!(b.node.store().open_cards(gone).unwrap().is_empty());
}

#[test]
fn a_first_contact_letter_overtaken_by_the_reply_still_arrives() {
    // Доставка в DTN не впорядкована (S1, ADR-0102): лист за ключем першого контакту, написаний до відповіді,
    // може прийти пізніше за перший лист за тегами сесії. Картка діє й після переходу, доки такий лист живий.
    let mut params = NodeParams::new(POW);
    params.direct_copies = 2;
    let (mut a, mut b) = (party_with("overtaken a", params), party("overtaken b"));
    let (mut slow, mut back, mut fast) = (
        party("overtaken slow"),
        party("overtaken back"),
        party("overtaken fast"),
    );
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    a.send(&b.id(), b"1", NOW);
    meet(&mut a, &mut b, NOW);
    // «2» — ще до відповіді, за ключем першого контакту. Одну копію бере повільний кур'єр, остання — в A,
    // і віддати її A може лише адресату.
    let late = a.send(&b.id(), b"2", NOW + 1);
    meet(&mut a, &mut slow, NOW + 1);
    assert_eq!(a.copies(&late), Some(1));
    // Відповідь B доходить до A кур'єром, і A переходить на теги сесії.
    b.send(&a.id(), b"reply", NOW + 2);
    meet(&mut b, &mut back, NOW + 2);
    meet(&mut back, &mut a, NOW + 3);
    assert_eq!(a.bodies(), [b"reply".to_vec()]);
    // «3» за тегами сесії доходить до B раніше за «2».
    a.send(&b.id(), b"3", NOW + 4);
    meet(&mut a, &mut fast, NOW + 4);
    meet(&mut fast, &mut b, NOW + 5);
    assert_eq!(b.bodies(), [b"1".to_vec(), b"3".to_vec()]);
    // «2» приходить останнім і все одно доходить.
    meet(&mut slow, &mut b, NOW + 6);
    let mut bodies = b.bodies();
    bodies.sort();
    assert_eq!(bodies, [b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]);
    b.assert_consistent();
}

#[test]
fn crossed_sessions_keep_the_card_until_its_own_session_moves_on() {
    // Одночасний початок (ADR-0007): A і B пишуть першими кожен за карткою другого, і в обох дві сесії. Лист A,
    // написаний ще до того, як A дізнався про другу сесію, іде за ключем першого контакту картки B. Відповідь A в
    // другій сесії не означає, що в першій він уже перейшов на теги сесії: картку B не можна знімати за неї.
    let mut params = NodeParams::new(POW);
    params.direct_copies = 2;
    let (mut a, mut b) = (party_with("crossed a", params), party("crossed b"));
    let (mut slow, mut fast) = (party("crossed slow"), party("crossed fast"));
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    a.send(&b.id(), b"a1", NOW);
    b.send(&a.id(), b"b1", NOW);
    // Кур'єр забирає a1; a1b A пише ще в першій сесії, за тегами першого контакту.
    meet(&mut a, &mut slow, NOW);
    let late = a.send(&b.id(), b"a1b", NOW + 1);
    // Кур'єр доносить a1 до B (картку B погашено) і b1 до A (у A друга сесія, на яку вже є відповідь).
    meet(&mut slow, &mut b, NOW + 2);
    meet(&mut slow, &mut a, NOW + 3);
    assert_eq!(b.bodies(), [b"a1".to_vec()]);
    assert_eq!(a.bodies(), [b"b1".to_vec()]);
    assert_eq!(
        a.copies(&late),
        Some(1),
        "a1b у фазі очікування: лише адресату"
    );
    // A відповідає в другій сесії, за її тегами; лист доходить до B раніше за a1b.
    a.send(&b.id(), b"a2", NOW + 4);
    meet(&mut a, &mut fast, NOW + 4);
    meet(&mut fast, &mut b, NOW + 5);
    assert_eq!(received(&b), 2);
    assert_eq!(
        b.node.store().open_cards(NOW + 5).unwrap().len(),
        1,
        "картку B, що створила першу сесію, не знято за лист у другій"
    );
    // a1b доходить: B ще впізнає його за ключем картки.
    meet(&mut a, &mut b, NOW + 6);
    let mut bodies = b.bodies();
    bodies.sort();
    assert_eq!(bodies, [b"a1".to_vec(), b"a1b".to_vec(), b"a2".to_vec()]);
    b.assert_consistent();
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
