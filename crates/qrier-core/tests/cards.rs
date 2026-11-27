//! Одноразові картки версії 2 (ADR-0102): одна картка — один відправник, листи до першої відповіді, зняття
//! картки, межа непогашених, стара картка версії 1.

mod common;

use common::{DAY, HOUR, NOW, Party, meet, party, party_with};
use qrier_core::{CARD_GRACE_SECONDS, MAX_OPEN_CARDS, NodeParams};
use qrier_crypto::SenderForm;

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
    let mut params = NodeParams::new();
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
    let mut params = NodeParams::new();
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
    b.node.card(NOW, NOW + DAY, &mut b.rng).unwrap();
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

/// Файл картки: нова картка пишеться як версія 3 і читається; файл зі старою версією в заголовку — відмова
/// без розбору картки (рішення власника 2026-11-25: «картку не розпізнано»).
#[test]
fn card_files_carry_version_3_and_old_versions_are_refused() {
    let mut b = party("file b");
    let card = b.card();
    let file = qrier_core::card::encode(&card);
    assert_eq!(file[6], 3);
    assert_eq!(
        qrier_core::card::decode(&file).unwrap().to_bytes(),
        card.to_bytes()
    );
    for old in [1u8, 2] {
        let mut forged = file.clone();
        forged[6] = old;
        assert_eq!(
            qrier_core::card::decode(&forged).unwrap_err(),
            qrier_core::card::CardFileError::Version(old)
        );
    }
}

/// Знахідка №25 (власник, збірка `a67b356`): S21 дав ту саму картку S25 і ПК. S25 написав першим, і картку
/// погашено; лист ПК за нею не розшифрувати (ADR-0102). Потім S21 дав ПК нову картку, і ПК додав її поверх
/// контакта. Наступне надсилання ПК мусить почати нову сесію за новою карткою й дійти, а лист, що чекав у
/// старій сесії, — надіслатися заново в новій, без дублікатів.
#[test]
fn a_new_card_over_a_spent_one_starts_a_new_session() {
    let (mut s25, mut s21, mut pc) = (party("reuse s25"), party("reuse s21"), party("reuse pc"));
    let card = s21.card();
    s25.node.add_contact(&card, NOW).unwrap();
    pc.node.add_contact(&card, NOW).unwrap();
    let s21_id = s21.id();
    s25.send(&s21_id, b"from s25", NOW);
    meet(&mut s25, &mut s21, NOW);
    s21.node.accept_request(&s25.id(), NOW).unwrap();
    let send_pc = |pc: &mut Party, body: &[u8], now| {
        pc.node
            .send_recorded(&s21_id, body, SenderForm::FullIdentity, now, &mut pc.rng)
            .unwrap()
            .bundle_id
    };
    let first_try = send_pc(&mut pc, b"pc 1", NOW + 1);
    meet(&mut pc, &mut s21, NOW + 1);
    assert_eq!(received(&s21), 1, "за витраченою карткою лист не доходить");
    let fresh = s21.card();
    pc.node.add_contact(&fresh, NOW + 2).unwrap();
    send_pc(&mut pc, b"pc 2", NOW + 3);
    meet(&mut pc, &mut s21, NOW + 3);
    let mut bodies = s21.bodies();
    bodies.sort();
    assert_eq!(
        bodies,
        [b"from s25".to_vec(), b"pc 1".to_vec(), b"pc 2".to_vec()],
        "за новою карткою доходять обидва листи ПК, кожен один раз"
    );
    // Повтор несе час першого надсилання, а запис історії ПК — уже новий bundle.
    let inbox = s21.node.store().inbox(10).unwrap();
    let resent = inbox
        .iter()
        .find(|entry| entry.body[..] == b"pc 1"[..])
        .unwrap();
    assert_eq!(resent.sent_at, NOW + 1);
    let outbox = pc.node.store().outbox(&s21_id, 10).unwrap();
    assert_eq!(outbox.len(), 2);
    assert_ne!(
        outbox[0].bundle_id, first_try,
        "запис історії — на новому bundle"
    );
    assert!(pc.holds(&outbox[0].bundle_id));
    s21.assert_consistent();
    pc.assert_consistent();
}

fn recorded(from: &mut Party, to: &qrier_crypto::NodeId, body: &[u8], now: u64) -> [u8; 32] {
    from.node
        .send_recorded(to, body, SenderForm::FullIdentity, now, &mut from.rng)
        .unwrap()
        .bundle_id
}

fn sessions(of: &Party, with: &qrier_crypto::NodeId) -> usize {
    of.node.store().sessions_with(with).unwrap().len()
}

/// Перший лист не дійшов не через чужу картку, а просто ще в дорозі, а людина дала нову картку (ADR-0104). Тоді
/// дійдуть обидві копії: стара сесією за першою карткою, повтор — за новою. Адресат бачить повідомлення один раз,
/// а відправник — «доставлено».
#[test]
fn a_late_first_letter_and_its_resend_arrive_once() {
    let (mut a, mut b) = (party("late a"), party("late b"));
    let b_id = b.id();
    // Взаємні картки: ACK від контакта приходять на прямій зустрічі (від незнайомого — лише кур'єрами, ADR-0085).
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    let first = b.card();
    a.node.add_contact(&first, NOW).unwrap();
    let old_m1 = recorded(&mut a, &b_id, b"m1", NOW);
    let second = b.card();
    a.node.add_contact(&second, NOW + 1).unwrap();
    recorded(&mut a, &b_id, b"m2", NOW + 2);
    assert_eq!(sessions(&a, &b_id), 2, "нова сесія за новою карткою");
    // ACK лише першої копії теж позначає запис доставленим (`outbox_resent`).
    assert_eq!(
        a.node
            .store_mut()
            .mark_delivered(&[old_m1], NOW + 2)
            .unwrap(),
        1
    );
    let outbox = a.node.store().outbox(&b_id, 10).unwrap();
    assert!(outbox[0].delivered_at.is_some() && outbox[1].delivered_at.is_none());
    assert_ne!(outbox[0].bundle_id, old_m1);
    let (mut acked, _) = meet(&mut a, &mut b, NOW + 3);
    let mut bodies = b.bodies();
    bodies.sort();
    assert_eq!(bodies, [b"m1".to_vec(), b"m2".to_vec()], "кожне один раз");
    let (more, _) = meet(&mut a, &mut b, NOW + 4);
    acked.own_acked.extend(more.own_acked);
    // Статус «доставлено» за ACK ставить цикл ядра (`run.rs`), як тут: і за старим bundle, і за повтором.
    a.node
        .store_mut()
        .mark_delivered(&acked.own_acked, NOW + 4)
        .unwrap();
    let outbox = a.node.store().outbox(&b_id, 10).unwrap();
    assert_eq!(outbox.len(), 2, "історія відправника без дублікатів");
    assert!(
        outbox.iter().all(|entry| entry.delivered_at.is_some()),
        "{outbox:?}"
    );
    a.assert_consistent();
    b.assert_consistent();
}

/// Сповіщення про чужий лист за погашеною карткою — одне на картку (ADR-0102, ревізія 2): скільки б листів і від
/// скількох людей не прийшло. Пізній лист того, хто погасив картку, сповіщення не дає.
#[test]
fn a_spent_card_gives_one_notice_and_the_first_sender_none() {
    let (mut first, mut b, mut other, mut third) = (
        party("notice first"),
        party("notice b"),
        party("notice other"),
        party("notice third"),
    );
    let card = b.card();
    let b_id = b.id();
    for sender in [&mut first, &mut other, &mut third] {
        sender.node.add_contact(&card, NOW).unwrap();
    }
    first.send(&b_id, b"1", NOW);
    let (_, report) = meet(&mut first, &mut b, NOW);
    assert_eq!(report.spent_cards_tried, 0);
    // Пізній лист першого відправника, ще до відповіді: за init_id, без сповіщення.
    first.send(&b_id, b"2", NOW + 1);
    let (_, report) = meet(&mut first, &mut b, NOW + 1);
    assert_eq!(report.spent_cards_tried, 0);
    assert_eq!(received(&b), 2);
    other.send(&b_id, b"x", NOW + 2);
    let (_, report) = meet(&mut other, &mut b, NOW + 2);
    assert_eq!(
        report.spent_cards_tried, 1,
        "чужий лист за погашеною карткою"
    );
    other.send(&b_id, b"y", NOW + 3);
    let (_, report) = meet(&mut other, &mut b, NOW + 3);
    assert_eq!(report.spent_cards_tried, 0, "другий лист — без сповіщення");
    third.send(&b_id, b"z", NOW + 4);
    let (_, report) = meet(&mut third, &mut b, NOW + 4);
    assert_eq!(report.spent_cards_tried, 0, "і від третьої людини — ні");
    assert_eq!(received(&b), 2);
    b.assert_consistent();
}

/// Сесія з відповіддю: нова картка, додана поверх, на надсилання не впливає (ADR-0104), і та сама картка вдруге —
/// теж нічого.
#[test]
fn a_new_card_does_not_touch_an_answered_session() {
    let (mut a, mut b) = (party("answered a"), party("answered b"));
    let (a_id, b_id) = (a.id(), b.id());
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    recorded(&mut a, &b_id, b"hi", NOW);
    meet(&mut a, &mut b, NOW);
    recorded(&mut b, &a_id, b"reply", NOW + 1);
    meet(&mut a, &mut b, NOW + 1);
    a.node.add_contact(&card_b, NOW + 2).unwrap();
    recorded(&mut a, &b_id, b"same card", NOW + 3);
    let fresh = b.card();
    a.node.add_contact(&fresh, NOW + 4).unwrap();
    recorded(&mut a, &b_id, b"new card", NOW + 5);
    assert_eq!(sessions(&a, &b_id), 1, "сесія з відповіддю лишається одна");
    meet(&mut a, &mut b, NOW + 6);
    let mut bodies = b.bodies();
    bodies.sort();
    assert_eq!(
        bodies,
        [b"hi".to_vec(), b"new card".to_vec(), b"same card".to_vec()]
    );
    a.assert_consistent();
}

/// Та сама картка, додана вдруге, поки відповіді немає: нової сесії немає, повторів теж.
#[test]
fn the_same_card_added_again_changes_nothing() {
    let (mut a, mut b) = (party("same a"), party("same b"));
    let b_id = b.id();
    let card = b.card();
    a.node.add_contact(&card, NOW).unwrap();
    recorded(&mut a, &b_id, b"1", NOW);
    a.node.add_contact(&card, NOW + 1).unwrap();
    recorded(&mut a, &b_id, b"2", NOW + 2);
    assert_eq!(sessions(&a, &b_id), 1);
    assert_eq!(a.node.store().outbox(&b_id, 10).unwrap().len(), 2);
    meet(&mut a, &mut b, NOW + 3);
    assert_eq!(received(&b), 2);
}

/// Одночасний початок (ADR-0007) після оновлення картки: A пише за новою карткою B (і заново — те, що чекало за
/// витраченою), а B тим часом пише першим за карткою A. Усе доходить один раз.
#[test]
fn simultaneous_start_after_a_card_update() {
    let (mut a, mut b, mut c) = (party("cross a"), party("cross b"), party("cross c"));
    let (a_id, b_id) = (a.id(), b.id());
    let shared = b.card();
    a.node.add_contact(&shared, NOW).unwrap();
    c.node.add_contact(&shared, NOW).unwrap();
    c.send(&b_id, b"c first", NOW);
    meet(&mut c, &mut b, NOW);
    recorded(&mut a, &b_id, b"a1", NOW + 1);
    meet(&mut a, &mut b, NOW + 1);
    assert_eq!(received(&b), 1, "картку витратив C");
    let fresh = b.card();
    a.node.add_contact(&fresh, NOW + 2).unwrap();
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW + 2).unwrap();
    recorded(&mut a, &b_id, b"a2", NOW + 3);
    recorded(&mut b, &a_id, b"b1", NOW + 3);
    meet(&mut a, &mut b, NOW + 4);
    meet(&mut a, &mut b, NOW + 5);
    let mut at_b = b.bodies();
    at_b.sort();
    assert_eq!(
        at_b,
        [b"a1".to_vec(), b"a2".to_vec(), b"c first".to_vec()],
        "у B — кожне один раз"
    );
    assert_eq!(a.bodies(), [b"b1".to_vec()]);
    a.assert_consistent();
    b.assert_consistent();
}

/// A написав B за карткою, яку вже витратив C, отримав від B нову картку, а B тим часом першим почав сесію з A
/// (ADR-0104, ревізія 1). Наступний лист A іде в сесії B, і разом із ним — те, що чекало за витраченою карткою.
/// Повтор не йде вдруге з наступним листом.
#[test]
fn the_other_side_starts_first_after_a_card_update() {
    let (mut a, mut b, mut c) = (party("first a"), party("first b"), party("first c"));
    let (a_id, b_id) = (a.id(), b.id());
    let shared = b.card();
    a.node.add_contact(&shared, NOW).unwrap();
    c.node.add_contact(&shared, NOW).unwrap();
    c.send(&b_id, b"c first", NOW);
    meet(&mut c, &mut b, NOW);
    let a1 = recorded(&mut a, &b_id, b"a1", NOW + 1);
    meet(&mut a, &mut b, NOW + 1);
    assert_eq!(received(&b), 1, "картку витратив C");
    let fresh = b.card();
    a.node.add_contact(&fresh, NOW + 2).unwrap();
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW + 2).unwrap();
    recorded(&mut b, &a_id, b"b1", NOW + 3);
    meet(&mut a, &mut b, NOW + 3);
    assert_eq!(a.bodies(), [b"b1".to_vec()]);
    assert_eq!(
        sessions(&a, &b_id),
        2,
        "сесія за витраченою карткою і сесія B"
    );
    recorded(&mut a, &b_id, b"a2", NOW + 4);
    let outbox = a.node.store().outbox(&b_id, 10).unwrap();
    assert_ne!(outbox[0].bundle_id, a1, "a1 пішов заново");
    let resent = outbox[0].bundle_id;
    recorded(&mut a, &b_id, b"a3", NOW + 5);
    assert_eq!(
        a.node.store().outbox(&b_id, 10).unwrap()[0].bundle_id,
        resent,
        "уже повторене вдруге не йде"
    );
    meet(&mut a, &mut b, NOW + 6);
    let mut at_b = b.bodies();
    at_b.sort();
    assert_eq!(
        at_b,
        [
            b"a1".to_vec(),
            b"a2".to_vec(),
            b"a3".to_vec(),
            b"c first".to_vec()
        ],
        "у B — кожне один раз"
    );
    a.assert_consistent();
    b.assert_consistent();
}

/// Одночасний початок з обох боків після оновлення картки (ADR-0007, ADR-0104 ревізія 1): A повторює за новою
/// карткою те, що чекало за витраченою, а B тим часом пише першим. Далі A пише в сесії B, і повтор у сесії A за
/// поточною карткою вдруге не йде: адресат її відкриє. Усе доходить один раз в обидва боки.
#[test]
fn simultaneous_start_after_a_card_update_does_not_resend_twice() {
    let (mut a, mut b, mut c) = (party("both a"), party("both b"), party("both c"));
    let (a_id, b_id) = (a.id(), b.id());
    let shared = b.card();
    a.node.add_contact(&shared, NOW).unwrap();
    c.node.add_contact(&shared, NOW).unwrap();
    c.send(&b_id, b"c first", NOW);
    meet(&mut c, &mut b, NOW);
    recorded(&mut a, &b_id, b"a1", NOW + 1);
    meet(&mut a, &mut b, NOW + 1);
    let fresh = b.card();
    a.node.add_contact(&fresh, NOW + 2).unwrap();
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW + 2).unwrap();
    recorded(&mut a, &b_id, b"a2", NOW + 3);
    recorded(&mut b, &a_id, b"b1", NOW + 3);
    let before: Vec<[u8; 32]> = a
        .node
        .store()
        .outbox(&b_id, 10)
        .unwrap()
        .iter()
        .map(|entry| entry.bundle_id)
        .collect();
    meet(&mut a, &mut b, NOW + 4);
    recorded(&mut a, &b_id, b"a3", NOW + 5);
    recorded(&mut b, &a_id, b"b2", NOW + 5);
    let after: Vec<[u8; 32]> = a
        .node
        .store()
        .outbox(&b_id, 10)
        .unwrap()
        .iter()
        .map(|entry| entry.bundle_id)
        .take(2)
        .collect();
    assert_eq!(
        after, before,
        "a1 і a2 у сесії за поточною карткою не повторюються"
    );
    meet(&mut a, &mut b, NOW + 6);
    meet(&mut a, &mut b, NOW + 7);
    let mut at_b = b.bodies();
    at_b.sort();
    assert_eq!(
        at_b,
        [
            b"a1".to_vec(),
            b"a2".to_vec(),
            b"a3".to_vec(),
            b"c first".to_vec()
        ],
        "у B — кожне один раз"
    );
    let mut at_a = a.bodies();
    at_a.sort();
    assert_eq!(
        at_a,
        [b"b1".to_vec(), b"b2".to_vec()],
        "в A — кожне один раз"
    );
    a.assert_consistent();
    b.assert_consistent();
}

/// Видалення контакта (ADR-0105): немає ні картки, ні сесій, ні історії; старі листи не повертаються, а лист за
/// новою карткою приходить запитом.
#[test]
fn a_deleted_contact_comes_back_only_as_a_request() {
    let (mut a, mut b) = (party("delete a"), party("delete b"));
    let (a_id, b_id) = (a.id(), b.id());
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    recorded(&mut a, &b_id, b"hi", NOW);
    meet(&mut a, &mut b, NOW);
    let old = recorded(&mut a, &b_id, b"after", NOW + 1);
    let own = recorded(&mut b, &a_id, b"from b", NOW + 1);
    b.node.delete_contact(&a_id).unwrap();
    assert!(
        b.node.store().outbox(&a_id, 10).unwrap().is_empty(),
        "своя історія теж"
    );
    assert!(
        !b.holds(&own),
        "свій недоставлений bundle більше не роздається"
    );
    assert!(b.node.store().contacts().unwrap().is_empty());
    assert_eq!(sessions(&b, &a_id), 0);
    assert!(b.bodies().is_empty(), "розмова видалена");
    assert!(
        b.node.delete_contact(&a_id).is_err(),
        "вдруге — немає контакта"
    );
    // Лист у старій сесії B не впізнає й не зберігає.
    meet(&mut a, &mut b, NOW + 2);
    assert!(b.bodies().is_empty());
    assert!(!b.node.store().is_request(&a_id).unwrap());
    assert!(a.holds(&old), "без ACK лишається у відправника");
    // За новою карткою — запит від незнайомого.
    let fresh = b.card();
    let mut stranger = party("delete stranger");
    stranger.node.add_contact(&fresh, NOW + 3).unwrap();
    stranger.send(&b_id, b"again", NOW + 3);
    meet(&mut stranger, &mut b, NOW + 3);
    assert!(b.node.store().is_request(&stranger.id()).unwrap());
    b.assert_consistent();
}

/// Сесію, що лишилась без відповіді на заміненій картці, знімає очищення лише через `STALE_SESSION_SECONDS` після
/// останнього запису в ній (ADR-0104): доти відповідь на запізнілий лист ще може прийти.
#[test]
fn a_session_left_on_a_replaced_card_goes_after_its_window() {
    let (mut a, mut b) = (party("stale a"), party("stale b"));
    let b_id = b.id();
    let first = b.card();
    a.node.add_contact(&first, NOW).unwrap();
    recorded(&mut a, &b_id, b"m1", NOW);
    let second = b.card();
    a.node.add_contact(&second, NOW + 1).unwrap();
    recorded(&mut a, &b_id, b"m2", NOW + 2);
    assert_eq!(sessions(&a, &b_id), 2);
    a.node
        .maintain(NOW + qrier_core::STALE_SESSION_SECONDS - DAY)
        .unwrap();
    assert_eq!(sessions(&a, &b_id), 2, "ще у вікні");
    a.node
        .maintain(NOW + qrier_core::STALE_SESSION_SECONDS + DAY)
        .unwrap();
    assert_eq!(sessions(&a, &b_id), 1, "лишилась сесія за новою карткою");
    let left = a.node.store().sessions_with(&b_id).unwrap();
    assert_eq!(
        left[0].1.pending_prekey_id(),
        Some(second.prekey_id()),
        "знято саме стару"
    );
}

/// Підказка «Відповіді ще немає» (ADR-0104): лише після `NO_REPLY_HINT_SECONDS` без ACK і без відповіді.
#[test]
fn the_no_reply_hint_needs_four_days_without_ack_or_reply() {
    use qrier_core::NO_REPLY_HINT_SECONDS as HINT;
    let (mut a, mut b) = (party("silent a"), party("silent b"));
    let (a_id, b_id) = (a.id(), b.id());
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    assert_eq!(
        a.node.silent_since(&b_id, NOW + HINT).unwrap(),
        None,
        "листів немає"
    );
    recorded(&mut a, &b_id, b"1", NOW);
    assert_eq!(a.node.silent_since(&b_id, NOW + HINT - 1).unwrap(), None);
    assert_eq!(a.node.silent_since(&b_id, NOW + HINT).unwrap(), Some(NOW));
    // ACK доходить наступною зустріччю: у першій B лише створює його.
    meet(&mut a, &mut b, NOW + 1);
    let (report, _) = meet(&mut a, &mut b, NOW + 1);
    assert!(!report.own_acked.is_empty());
    a.node
        .store_mut()
        .mark_delivered(&report.own_acked, NOW + 1)
        .unwrap();
    assert_eq!(
        a.node.silent_since(&b_id, NOW + HINT).unwrap(),
        None,
        "лист підтверджено: картка спрацювала"
    );
    // B пише першим за карткою A: у B лише його власна сесія без відповіді й непідтверджений лист, а в A — сесія з
    // відповіддю (відповідач): підказки немає ні в кого з тих, хто вже отримав лист.
    recorded(&mut b, &a_id, b"2", NOW + 2);
    meet(&mut a, &mut b, NOW + 2);
    assert_eq!(a.node.silent_since(&b_id, NOW + 2 * HINT).unwrap(), None);
}

/// Пороги ADR-0104 записано числами, а не лише через сталі: підказка — через 4 доби, стара сесія — 16 діб
/// (2 × TTL 7 діб + 2 доби збитого годинника).
#[test]
fn the_thresholds_are_the_ones_in_the_adr() {
    assert_eq!(qrier_core::NO_REPLY_HINT_SECONDS, 4 * DAY);
    assert_eq!(qrier_core::STALE_SESSION_SECONDS, 16 * DAY);
}

/// Відповідь без ACK (B написав першим кур'єром, а лист A ще в дорозі): сесія з відповіддю є, тож підказки немає.
#[test]
fn a_reply_without_an_ack_hides_the_hint() {
    let (mut a, mut b, mut courier) = (party("reply a"), party("reply b"), party("reply courier"));
    let (a_id, b_id) = (a.id(), b.id());
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    recorded(&mut a, &b_id, b"from a", NOW);
    recorded(&mut b, &a_id, b"from b", NOW);
    meet(&mut b, &mut courier, NOW + 1);
    meet(&mut courier, &mut a, NOW + 2);
    assert_eq!(a.bodies(), [b"from b".to_vec()]);
    let outbox = a.node.store().outbox(&b_id, 10).unwrap();
    assert!(outbox[0].delivered_at.is_none(), "лист A ще без ACK");
    assert_eq!(
        a.node
            .silent_since(&b_id, NOW + qrier_core::NO_REPLY_HINT_SECONDS)
            .unwrap(),
        None
    );
}

/// Уже підтверджений лист заново не надсилається, навіть коли нова картка починає нову сесію (ADR-0104).
#[test]
fn a_delivered_letter_is_not_sent_again() {
    let (mut a, mut b) = (party("delivered a"), party("delivered b"));
    let b_id = b.id();
    let card_a = a.card();
    b.node.add_contact(&card_a, NOW).unwrap();
    let first = b.card();
    a.node.add_contact(&first, NOW).unwrap();
    recorded(&mut a, &b_id, b"m0", NOW);
    meet(&mut a, &mut b, NOW + 1);
    let (report, _) = meet(&mut a, &mut b, NOW + 1);
    a.node
        .store_mut()
        .mark_delivered(&report.own_acked, NOW + 1)
        .unwrap();
    let fresh = b.card();
    a.node.add_contact(&fresh, NOW + 2).unwrap();
    recorded(&mut a, &b_id, b"m1", NOW + 3);
    assert_eq!(sessions(&a, &b_id), 2, "нова сесія за новою карткою");
    meet(&mut a, &mut b, NOW + 4);
    let mut bodies = b.bodies();
    bodies.sort();
    assert_eq!(bodies, [b"m0".to_vec(), b"m1".to_vec()]);
    b.assert_consistent();
}

/// Відмова за непогашеною карткою (відхилений відправник пише знову, ADR-0085) — не «за вже використаною
/// карткою»: сповіщення немає.
#[test]
fn a_refused_letter_on_an_unspent_card_gives_no_notice() {
    let (mut x, mut b) = (party("refused x"), party("refused b"));
    let (x_id, b_id) = (x.id(), b.id());
    let first = b.card();
    x.node.add_contact(&first, NOW).unwrap();
    x.send(&b_id, b"1", NOW);
    meet(&mut x, &mut b, NOW);
    b.node.decline_request(&x_id, NOW + 1).unwrap();
    let fresh = b.card();
    x.node.add_contact(&fresh, NOW + 2).unwrap();
    x.send(&b_id, b"2", NOW + 2);
    let (_, report) = meet(&mut x, &mut b, NOW + 2);
    assert_eq!(report.spent_cards_tried, 0);
    assert!(b.bodies().is_empty());
}
