//! Запити від незнайомих через вузол і через API ядра (ADR-0085): перше повідомлення без взаємного обміну,
//! ACK, прийняття, відхилення, заборона надсилати запиту, коротка форма від незнайомого, профіль примусу.

mod common;

use std::time::Duration;

use common::{HOUR, NOW, Party, TempDir, TestRng, befriend, meet, party, party_with};
use qrier_core::api::{ApiError, Core};
use qrier_core::profile::{self, Size};
use qrier_core::run::{HistoryItem, RunConfig};
use qrier_core::{MeetingReport, NodeError, NodeParams, Presence};
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{Epoch, NodeId, SenderForm, SlotParams};
use qrier_keystore::insecure_file;
use qrier_store::{ContactMarks, ContactStats, StoreError};
use qrier_sync::Outcome;

/// Відправник має картку адресата, адресат його картки — ні.
fn one_way(sender: &mut Party, receiver: &mut Party) {
    let card = receiver.card();
    sender.node.add_contact(&card, NOW).unwrap();
}

fn send_form(party: &mut Party, to: &NodeId, body: &[u8], form: SenderForm, now: u64) -> [u8; 32] {
    party
        .node
        .send(to, body, form, now, &mut party.rng)
        .unwrap()
        .bundle_id
}

#[test]
fn a_first_message_from_a_stranger_is_kept_acknowledged_and_shown_as_a_request() {
    let (mut a, mut b) = (party("req a"), party("req b"));
    one_way(&mut a, &mut b);
    let id = a.send(&b.id(), b"hello stranger", NOW);
    let (_, report_b) = meet(&mut a, &mut b, NOW);
    assert_eq!(report_b.received.len(), 1);
    assert_eq!(b.bodies(), [b"hello stranger".as_slice()]);
    let requests = b.node.store().requests().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].node_id, a.id());
    assert!(!b.node.store().is_contact(&a.id()).unwrap());

    // ACK лишається: «доставлено» означає «дійшло до пристрою».
    let (report_a, _) = meet(&mut a, &mut b, NOW + 60);
    assert_eq!(report_a.own_acked, [id]);
}

/// Коротка форма від незнайомого (відправник має позначку «писав», а отримувач картки не додав): отримувач
/// не може навіть розшифрувати повідомлення, бо ключа відправника в нього немає. Нічого не зберігається й ACK
/// немає; відкинутий bundle пам'ятається в `seen` (рішення власника 2026-11-13, ADR-0085), тож і після
/// картки та сама копія вже не доставляється — лише нове повідомлення відправника. Відправник лишає всі
/// копії й бачить «у черзі», потім «строк минув».
#[test]
fn node_id_only_from_an_unknown_sender_is_refused_and_remembered() {
    let (mut a, mut b) = (party("short a"), party("short b"));
    one_way(&mut a, &mut b);
    let id = send_form(&mut a, &b.id(), b"short form", SenderForm::NodeIdOnly, NOW);
    let copies = a.copies(&id);
    for round in 0..2 {
        let (report_a, report_b) = meet(&mut a, &mut b, NOW + round * 60);
        assert_eq!(report_b.outcome, Some(Outcome::Completed));
        assert!(report_b.received.is_empty());
        assert!(report_a.own_acked.is_empty());
        assert!(b.bodies().is_empty());
        assert!(b.node.store().requests().unwrap().is_empty());
        assert!(!b.holds(&id), "не зберігається й як чужий");
        assert!(b.node.store().has_seen(&id).unwrap(), "лише id у seen");
        assert_eq!(a.copies(&id), copies, "збіг адресата не витрачає копій");
    }
    let card = a.card();
    b.node.add_contact(&card, NOW + 120).unwrap();
    let (_, report_b) = meet(&mut a, &mut b, NOW + 180);
    assert!(
        report_b.received.is_empty(),
        "відкинуту копію вже не прийнято"
    );
    let next = send_form(&mut a, &b.id(), b"again", SenderForm::NodeIdOnly, NOW + 200);
    let (_, report_b) = meet(&mut a, &mut b, NOW + 240);
    assert_eq!(report_b.received.len(), 1);
    assert_eq!(report_b.received[0].bundle_id, next);
}

/// Запиту не надсилає ні вікно, ні `qrier-cli`: обидва йдуть через `Node::send_recorded`.
#[test]
fn a_pending_request_cannot_be_answered_through_the_node() {
    let (mut a, mut b) = (party("guard a"), party("guard b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"hi", NOW);
    meet(&mut a, &mut b, NOW);
    let to = a.id();
    let refused = b
        .node
        .send_recorded(&to, b"answer", SenderForm::NodeIdOnly, NOW + 1, &mut b.rng);
    assert!(matches!(refused, Err(NodeError::PendingRequest)));
    assert!(b.node.store().outbox(&to, 10).unwrap().is_empty());
    b.node.store_mut().accept_request(&to, NOW + 2).unwrap();
    b.node
        .send_recorded(&to, b"answer", SenderForm::NodeIdOnly, NOW + 3, &mut b.rng)
        .unwrap();
}

#[test]
fn a_declined_sender_is_not_stored_and_not_acknowledged() {
    let (mut a, mut b) = (party("declined a"), party("declined b"));
    one_way(&mut a, &mut b);
    let first = a.send(&b.id(), b"first", NOW);
    meet(&mut a, &mut b, NOW);
    b.node
        .store_mut()
        .decline_request(&a.id(), NOW + 10)
        .unwrap();
    assert!(b.bodies().is_empty());

    let id = a.send(&b.id(), b"second", NOW + 20);
    let copies = a.copies(&id);
    let (report_a, report_b) = meet(&mut a, &mut b, NOW + 30);
    assert_eq!(report_b.outcome, Some(Outcome::Completed));
    assert!(report_b.received.is_empty());
    assert!(b.bodies().is_empty());
    assert!(!b.holds(&id));
    assert!(
        b.node.store().requests().unwrap().is_empty(),
        "запит не повертається"
    );
    let (report_a2, _) = meet(&mut a, &mut b, NOW + 90);
    // ACK першого повідомлення створено ще до відхилення: воно дійшло до пристрою, і це правда.
    let acked: Vec<[u8; 32]> = [report_a.own_acked, report_a2.own_acked].concat();
    assert_eq!(acked, [first]);
    assert_eq!(a.copies(&id), copies, "друге не підтверджено");
}

/// Повідомлення понад межу запиту (21-ше тієї самої сесії) відкидається посеред зустрічі, а зустріч триває
/// й закінчується штатно: відмова сховища для вузла — «не моє», а не збій.
#[test]
fn a_message_beyond_the_request_limit_is_refused_mid_meeting() {
    let (mut a, mut b) = (party("limit a"), party("limit b"));
    one_way(&mut a, &mut b);
    let count = usize::try_from(qrier_core::REQUEST_MESSAGES_MAX).unwrap() + 1;
    let ids: Vec<[u8; 32]> = (0..count)
        .map(|index| a.send(&b.id(), format!("m{index}").as_bytes(), NOW))
        .collect();
    let mut received = 0;
    for round in 0..4 {
        let (_, report_b) = meet(&mut a, &mut b, NOW + 60 * round);
        assert_eq!(report_b.outcome, Some(Outcome::Completed), "раунд {round}");
        assert_eq!(report_b.store_failures, 0, "раунд {round}");
        received += report_b.received.len();
    }
    assert_eq!(received, count - 1);
    assert_eq!(b.bodies().len(), count - 1);
    assert!(!b.holds(&ids[count - 1]), "відкинуте не лежить і як чуже");
}

/// Відмова не зриває зустрічі: у тій самій зустрічі кур'єр приносить і відхилене, і звичайне
/// повідомлення, і звичайне доставляється.
#[test]
fn a_refused_bundle_does_not_break_the_meeting() {
    let (mut a, mut b, mut c) = (
        party("mixed stranger"),
        party("mixed receiver"),
        party("mixed contact"),
    );
    befriend(&mut b, &mut c);
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"first", NOW);
    meet(&mut a, &mut b, NOW);
    b.node.store_mut().decline_request(&a.id(), NOW).unwrap();

    // C віддає копію A як кур'єру; у A лежить і власне повідомлення, і чуже для B.
    let from_c = c.send(&b.id(), b"from a contact", NOW + 60);
    meet(&mut c, &mut a, NOW + 60);
    assert!(a.holds(&from_c), "A несе копію");
    let refused = a.send(&b.id(), b"after the decline", NOW + 120);

    let (_, report_b) = meet(&mut a, &mut b, NOW + 180);
    assert_eq!(report_b.outcome, Some(Outcome::Completed));
    assert_eq!(report_b.received.len(), 1);
    assert_eq!(report_b.received[0].bundle_id, from_c);
    assert_eq!(b.bodies(), [b"from a contact".as_slice()]);
    assert!(!b.holds(&refused));
    assert_eq!(report_b.store_failures, 0);
}

fn config() -> RunConfig {
    RunConfig {
        presence: Presence::Passive,
        remeet: Duration::from_secs(900),
        min_remeet_high: Duration::from_secs(30),
        min_remeet_low: Duration::from_secs(30),
        run_for: None,
        started_unix: NOW,
    }
}

fn running(party: Party) -> (Core, TempDir) {
    let Party { node, rng, temp } = party;
    let (core, _events) = Core::spawn(node, Vec::new(), config(), rng);
    (core, temp)
}

fn texts(history: &[HistoryItem]) -> Vec<Vec<u8>> {
    history
        .iter()
        .filter_map(|item| match item {
            HistoryItem::Received { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_is_listed_read_accepted_and_then_answered() {
    let (mut a, mut b) = (party("api req a"), party("api req b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"one", NOW);
    a.send(&b.id(), b"two", NOW + 1);
    meet(&mut a, &mut b, NOW + 2);
    let (a_id, b_id) = (a.id(), b.id());
    let (core, _temp) = running(b);

    let requests = core.requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].node_id, a_id);
    // Відбиток запиту не рахується, доки людина його не відкрила (ADR-0075); відкриття рахує й записує.
    assert_eq!(requests[0].fingerprint, None);
    let opened = core.request_fingerprint(a_id).await.unwrap();
    assert_eq!(opened, Some(Core::fingerprint(a_id).await.unwrap()));
    // Чужий `node_id` (не запит і не контакт) відбитка не дістає: інакше база показувала б, чий рахували.
    let stranger = NodeId::from_bytes([0x5a; 32]);
    assert!(matches!(
        core.request_fingerprint(stranger).await,
        Err(ApiError::Node(NodeError::NoRequest))
    ));
    assert_eq!(core.requests().await.unwrap()[0].fingerprint, opened);
    assert_eq!(requests[0].messages, 2);
    assert!(requests[0].first_at <= requests[0].last_at);
    assert!(core.contacts().await.unwrap().is_empty());
    let history = core.request_conversation(a_id).await.unwrap();
    assert_eq!(texts(&history), [b"one".to_vec(), b"two".to_vec()]);

    // Надіслати запиту не можна, доки його не прийнято.
    assert!(matches!(
        core.send(a_id, b"answer".to_vec()).await,
        Err(ApiError::Node(NodeError::PendingRequest))
    ));
    assert!(matches!(
        core.request_conversation(b_id).await,
        Err(ApiError::Node(NodeError::NoRequest))
    ));

    core.accept_request(a_id).await.unwrap();
    assert!(core.requests().await.unwrap().is_empty());
    let contacts = core.contacts().await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].node_id, a_id);
    // Відбиток, порахований при відкритті запиту, переходить до контакта без повторного обчислення.
    assert_eq!(contacts[0].fingerprint, opened);
    assert_eq!(
        contacts[0].marks,
        ContactMarks {
            mutual: false,
            verified: false,
            heard: true,
        }
    );
    assert_eq!(
        texts(&core.conversation(a_id).await.unwrap()),
        [b"one".to_vec(), b"two".to_vec()]
    );
    assert!(matches!(
        core.accept_request(a_id).await,
        Err(ApiError::Node(NodeError::NoRequest))
    ));
    // Після прийняття відповідь іде наявною сесією, без картки відправника.
    core.send(a_id, b"answer".to_vec()).await.unwrap();
    core.verify(a_id).await.unwrap();

    let (node, result) = core.stop().await;
    result.unwrap();
    let mut b = Party {
        node: node.unwrap(),
        rng: TestRng::new(b"api req b again"),
        temp: _temp,
    };
    let (_, _) = meet(&mut a, &mut b, NOW + 100);
    assert_eq!(a.bodies(), [b"answer".as_slice()]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_declined_request_disappears_with_its_messages() {
    let (mut a, mut b) = (party("api decline a"), party("api decline b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"spam", NOW);
    meet(&mut a, &mut b, NOW);
    let a_id = a.id();
    let (core, _temp) = running(b);
    core.decline_request(a_id).await.unwrap();
    assert!(core.requests().await.unwrap().is_empty());
    assert!(core.contacts().await.unwrap().is_empty());
    assert!(core.conversation(a_id).await.unwrap().is_empty());
    assert!(matches!(
        core.decline_request(a_id).await,
        Err(ApiError::Node(NodeError::NoRequest))
    ));
    // Відхиленому теж не надіслати: картки немає.
    assert!(matches!(
        core.send(a_id, b"x".to_vec()).await,
        Err(ApiError::Node(NodeError::NoContact))
    ));
    let (node, result) = core.stop().await;
    result.unwrap();
    assert!(node.unwrap().store().is_declined(&a_id).unwrap());
}

const FILE_LEN: u64 = 4 * 1024 * 1024;
const FAST: SlotParams = SlotParams {
    mem_kib: MIN_MEM_KIB,
    iterations: 1,
    parallelism: 1,
};

/// Що видно про запити: в обох профілях це має бути однаково (ADR-0098).
fn observed(receiver: &mut Party, tag: &str) -> Vec<String> {
    let mut stranger = party(&format!("duress stranger {tag}"));
    one_way(&mut stranger, receiver);
    let mut seen = Vec::new();
    stranger.send(&receiver.id(), b"hi", NOW);
    meet(&mut stranger, receiver, NOW);
    let store = receiver.node.store();
    let requests = store.requests().unwrap();
    seen.push(format!(
        "запитів {}, повідомлень {}, байтів {}",
        requests.len(),
        requests[0].messages,
        requests[0].bytes
    ));
    seen.push(format!(
        "контакт {}",
        store.is_contact(&stranger.id()).unwrap()
    ));
    // Відкритий запит не контакт у синхронізації (ADR-0085): друга зустріч без розкриття й обміну.
    let (report_s, report_r) = meet(&mut stranger, receiver, NOW + 5);
    seen.push(sync_view("до прийняття", &report_s, &report_r));
    receiver
        .node
        .store_mut()
        .decline_request(&stranger.id(), NOW + 6)
        .unwrap();
    stranger.send(&receiver.id(), b"again", NOW + 10);
    let (_, report) = meet(&mut stranger, receiver, NOW + 10);
    seen.push(format!(
        "після відхилення отримано {}, запитів {}, відхилено {}",
        report.received.len(),
        receiver.node.store().requests().unwrap().len(),
        receiver.node.store().is_declined(&stranger.id()).unwrap()
    ));
    seen.push(format!(
        "версія схеми {}",
        receiver.node.store().pragma_text("user_version").unwrap()
    ));
    // Прийнятий запит розкривається з наступної зустрічі.
    let mut accepted = party(&format!("duress accepted {tag}"));
    one_way(&mut accepted, receiver);
    accepted.send(&receiver.id(), b"hello", NOW + 20);
    meet(&mut accepted, receiver, NOW + 20);
    let (report_s, report_r) = meet(&mut accepted, receiver, NOW + 30);
    seen.push(sync_view("до прийняття", &report_s, &report_r));
    receiver
        .node
        .accept_request(&accepted.id(), NOW + 40)
        .unwrap();
    let (report_s, report_r) = meet(&mut accepted, receiver, NOW + 50);
    seen.push(sync_view("після прийняття", &report_s, &report_r));
    seen
}

/// Розкриття й обмін `Contacts` на зустрічі незнайомого `s` з отримувачем `r`.
fn sync_view(when: &str, s: &MeetingReport, r: &MeetingReport) -> String {
    format!(
        "{when}: розкрито {}/{}, Contacts {}",
        s.peer.is_some(),
        r.peer.is_some(),
        s.stats.contacts > 0 && r.stats.contacts > 0
    )
}

/// Другий профіль поводиться із запитами так само, як перший: та сама схема, ті самі межі, ті самі
/// відповіді API, той самий вплив на синхронізацію (відкритий запит не розкривається, прийнятий — з
/// наступної зустрічі). Розрізнити профілі за запитами нема за чим.
#[test]
fn requests_behave_the_same_in_both_profiles() {
    let temp = TempDir::new("duress requests");
    let path = temp.path().join("profile");
    let secrets = insecure_file(&temp.path().join("secrets"));
    let mut rng = TestRng::new(b"duress requests");
    profile::create(
        &path,
        &secrets,
        Size::Test(FILE_LEN),
        FAST,
        b"111111",
        NOW,
        &mut rng,
    )
    .unwrap();
    profile::replace_other(&path, &secrets, None, b"111111", b"999999", &mut rng).unwrap();
    let mut results = Vec::new();
    for pin in [&b"111111"[..], b"999999"] {
        let opened =
            profile::open(&path, &secrets, pin, FAST, NodeParams::new(), NOW, &mut rng).unwrap();
        let mut receiver = Party {
            node: opened.node,
            rng: TestRng::new(pin),
            temp: TempDir::new("duress receiver"),
        };
        results.push(observed(&mut receiver, &String::from_utf8_lossy(pin)));
        receiver.node.into_store().close(NOW).unwrap();
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(
        results[0][2],
        "до прийняття: розкрито false/false, Contacts false"
    );
    assert_eq!(
        results[0][3],
        "після відхилення отримано 0, запитів 0, відхилено true"
    );
    assert_eq!(
        results[0][5..],
        [
            "до прийняття: розкрито false/false, Contacts false",
            "після прийняття: розкрито true/true, Contacts true"
        ]
    );
}

#[test]
fn refusal_is_a_store_error_kept_as_foreign() {
    // Тип помилки, яку вузол перетворює на «не моє»: нічого не збережено, зустріч триває.
    let error = StoreError::Refused(qrier_store::Refusal::Declined);
    assert!(error.to_string().contains("відхилено"));
}

/// Кур'єр несе 9 перших повідомлень відхиленого відправника й одне перше повідомлення контакта (рішення
/// власника 2026-11-13, ADR-0085, п. 6). Бюджет перших повідомлень за зустріч — 8 (ADR-0007), тож на першій
/// зустрічі відкинуті забирають його весь. Відкинуті пам'ятаються в `seen`, тож на другій зустрічі вони
/// відхиляються за заголовком і бюджету не беруть: повідомлення контакта доставлено. До рішення воно не
/// доходило на жодній із трьох зустрічей.
#[test]
fn refused_first_messages_are_remembered_and_free_the_budget_for_contacts() {
    let (mut a, mut b, mut c, mut k) = (
        party("budget stranger"),
        party("budget receiver"),
        party("budget contact"),
        party("budget courier"),
    );
    befriend(&mut b, &mut c);
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"first", NOW);
    meet(&mut a, &mut b, NOW);
    b.node.store_mut().decline_request(&a.id(), NOW).unwrap();
    let spam: Vec<[u8; 32]> = (0..9)
        .map(|index| a.send(&b.id(), format!("spam {index}").as_bytes(), NOW + 60))
        .collect();
    meet(&mut a, &mut k, NOW + 120);
    assert!(spam.iter().all(|id| k.holds(id)), "кур'єр несе всі 9");
    let from_c = c.send(&b.id(), b"from a contact", NOW + 180);
    meet(&mut c, &mut k, NOW + 180);
    assert!(k.holds(&from_c));

    let mut delivered = None;
    let mut started = Vec::new();
    let mut transfer = Vec::new();
    for round in 0..4u64 {
        let (report_k, report_b) = meet(&mut k, &mut b, NOW + 240 + round * 60);
        assert_eq!(report_b.outcome, Some(Outcome::Completed));
        assert_eq!(report_b.store_failures, 0);
        started.push(report_k.stats.k16_started);
        transfer.push(report_k.stats.transfer);
        if delivered.is_none() && report_b.received.iter().any(|r| r.bundle_id == from_c) {
            delivered = Some(round);
        }
    }
    eprintln!(
        "доставлено на раунді {delivered:?}; почато 16 KiB: {started:?}; байти передачі: {transfer:?}"
    );
    assert!(
        delivered.is_some_and(|round| round <= 1),
        "найпізніше на другій зустрічі"
    );
    assert!(
        spam.iter().all(|id| b.node.store().has_seen(id).unwrap()),
        "усі відкинуті — у seen"
    );
    assert!(b.bodies().is_empty() || b.bodies() == [b"from a contact".as_slice()]);
}

/// Чи дає сесія з `peer` теги синхронізації: фільтру `Hello` і розкриттю.
fn in_sync(party: &Party, peer: &NodeId) -> bool {
    party
        .node
        .store()
        .sync_tag_keys(1_000)
        .unwrap()
        .iter()
        .any(|tags| tags.peer == *peer)
}

/// Чи є сесія з `peer` взагалі: доставка бачить усі сесії.
fn has_session(party: &Party, peer: &NodeId) -> bool {
    !party.node.store().sessions_with(peer).unwrap().is_empty()
}

/// Відкритий запит не контакт у синхронізації (рішення власника 2026-11-13, ADR-0085): на двох прямих
/// зустрічах до прийняття немає ні Reveal, ні `Contacts` і `Prophet`, ні оцінки PRoPHET, хоча сесія в
/// отримувача є. Прийняття вмикає все з наступної зустрічі.
#[test]
fn an_open_request_is_not_a_contact_in_sync_until_accepted() {
    let (mut a, mut b) = (party("open a"), party("open b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"hi", NOW);
    meet(&mut a, &mut b, NOW);
    assert!(b.node.store().is_request(&a.id()).unwrap());
    assert!(has_session(&b, &a.id()) && !in_sync(&b, &a.id()));
    for at in [NOW + 4_000, NOW + 8_000] {
        let (report_a, report_b) = meet(&mut a, &mut b, at);
        for report in [&report_a, &report_b] {
            assert_eq!(report.outcome, Some(Outcome::Completed));
            assert_eq!(report.store_failures, 0);
            assert!(report.peer.is_none(), "без Reveal");
            assert_eq!(report.stats.contacts, 0, "без Contacts і Prophet");
        }
        assert!(b.estimate(&a.id(), at).is_none(), "без PRoPHET у B");
        assert!(a.estimate(&b.id(), at).is_none(), "і в A");
    }
    b.node.accept_request(&a.id(), NOW + 9_000).unwrap();
    assert!(in_sync(&b, &a.id()));
    let at = NOW + 12_000;
    let (report_a, report_b) = meet(&mut a, &mut b, at);
    assert_eq!(report_a.peer, Some(b.id()));
    assert_eq!(report_b.peer, Some(a.id()));
    assert!(report_a.stats.contacts > 0 && report_b.stats.contacts > 0);
    assert!(b.estimate(&a.id(), at).is_some() && a.estimate(&b.id(), at).is_some());
}

/// Правило останньої копії (ADR-0049) і ACK-статистика (ADR-0058) для відкритого запиту. Вузол тримає
/// останню копію чужого bundle до D, а незнайомий знає D краще. Контакту віддали б, як у
/// `last_copy_goes_to_the_contact_that_knows_the_destination_better`. Незнайомому на двох зустрічах до
/// прийняття — ні, і передач йому не записано; після прийняття копія переходить на наступній зустрічі.
#[test]
fn an_open_request_gets_no_last_copy_and_no_handoffs_until_accepted() {
    let mut sender_params = NodeParams::new();
    sender_params.direct_copies = 2;
    let mut sender = party_with("lc sender", sender_params);
    let mut dest = party("lc dest");
    let mut holder = party("lc holder");
    let mut stranger = party("lc stranger");
    befriend(&mut sender, &mut dest);
    one_way(&mut stranger, &mut holder);
    stranger.send(&holder.id(), b"hello", NOW);
    meet(&mut stranger, &mut holder, NOW);
    assert!(holder.node.store().is_request(&stranger.id()).unwrap());
    // Обидва знають адресата, а не відправника: підказка веде до контакта. Картки одноразові — кожному своя
    // (ADR-0102).
    let (card_for_holder, card_for_stranger) = (dest.card(), dest.card());
    holder.node.add_contact(&card_for_holder, NOW).unwrap();
    stranger.node.add_contact(&card_for_stranger, NOW).unwrap();
    let (card_holder, card_stranger) = (holder.card(), stranger.card());
    dest.node.add_contact(&card_holder, NOW).unwrap();
    dest.node.add_contact(&card_stranger, NOW).unwrap();
    let dest_id = dest.id();
    holder.send(&dest_id, b"h", NOW);
    stranger.send(&dest_id, b"s", NOW);
    meet(&mut holder, &mut dest, NOW);
    meet(&mut stranger, &mut dest, NOW);
    holder.send(&dest_id, b"h2", NOW + 1);
    dest.send(&stranger.id(), b"d", NOW + 1);
    meet(&mut stranger, &mut dest, NOW + HOUR);
    assert!(stranger.estimate(&dest_id, NOW + HOUR).unwrap() > 0.0);
    let id = sender.send(&dest_id, b"for dest", NOW + HOUR);
    meet(&mut sender, &mut holder, NOW + HOUR);
    assert_eq!(holder.copies(&id), Some(1));

    for at in [NOW + 2 * HOUR, NOW + 3 * HOUR] {
        let (report, _) = meet(&mut holder, &mut stranger, at);
        assert!(report.peer.is_none());
        assert_eq!(holder.copies(&id), Some(1), "остання копія лишилася");
        assert!(!stranger.holds(&id));
        assert_eq!(
            holder.node.store().contact_stats(&stranger.id()).unwrap(),
            ContactStats::default(),
            "передач незнайомому не записано"
        );
    }
    holder
        .node
        .accept_request(&stranger.id(), NOW + 3 * HOUR + 1)
        .unwrap();
    let (report, _) = meet(&mut holder, &mut stranger, NOW + 4 * HOUR);
    assert_eq!(report.peer, Some(stranger.id()));
    assert!(!holder.holds(&id), "остання копія перейшла");
    assert_eq!(stranger.copies(&id), Some(1));
    let stats = holder.node.store().contact_stats(&stranger.id()).unwrap();
    assert!(stats.handed >= 1, "передачу записано для статистики");
}

/// `dest_tag` bundle, що лежить у сховищі сторони.
fn tag_of(party: &Party, id: &[u8; 32]) -> [u8; 16] {
    *party
        .node
        .store()
        .bundle(id)
        .unwrap()
        .unwrap()
        .dest_tag()
        .as_bytes()
}

/// Поки сесія незнайомого чекає на відповідь, його повідомлення мають тег першого контакту адресата, а не
/// тег сесії (`seal` у `node.rs`). Тегів сесії відкритого запиту у фільтрі адресата немає, тож друге й
/// третє повідомлення кур'єр доставляє саме за тегом першого контакту. Після прийняття й першої відповіді
/// теги сесії з'являються у фільтрі з наступної зустрічі, і повідомлення з тегом сесії теж доходять через
/// кур'єра.
#[test]
fn request_messages_travel_by_the_first_contact_tag_and_session_tags_follow_the_accept() {
    let (mut a, mut b, mut k) = (
        party("tags stranger"),
        party("tags receiver"),
        // Мітка кур'єра підібрана так, щоб фільтр адресата кур'єра не дав хибного збігу з тегом сесії `four`
        // (тоді `a` віддав би копію з `copies = 0`, і кур'єр її не зберіг би, ADR-0063): хибний збіг — властивість
        // фільтра, а не те, що тут перевіряється.
        party("tags courier k"),
    );
    let card_b = b.card();
    a.node.add_contact(&card_b, NOW).unwrap();
    let first_contact = card_b.verify(NOW).unwrap().first_contact_tag_key();
    a.send(&b.id(), b"one", NOW);
    meet(&mut a, &mut b, NOW);
    assert!(b.node.store().is_request(&a.id()).unwrap());
    assert!(has_session(&b, &a.id()), "сесія в B є");
    assert!(!in_sync(&b, &a.id()), "але тегів у фільтрі B вона не дає");

    let at = NOW + 60;
    let ids = [a.send(&b.id(), b"two", at), a.send(&b.id(), b"three", at)];
    let epoch = Epoch::from_unix(at);
    for id in &ids {
        assert_eq!(
            tag_of(&a, id),
            *first_contact.first_contact_tag(epoch).as_bytes()
        );
    }
    meet(&mut a, &mut k, at);
    assert!(ids.iter().all(|id| k.holds(id)), "кур'єр несе обидва");
    let (report_k, report_b) = meet(&mut k, &mut b, at + 60);
    assert!(report_k.peer.is_none() && report_b.peer.is_none());
    let mut got: Vec<[u8; 32]> = report_b.received.iter().map(|r| r.bundle_id).collect();
    got.sort_unstable();
    let mut want = ids.to_vec();
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(b.node.store().requests().unwrap()[0].messages, 3);
    assert!(!in_sync(&b, &a.id()));

    // Прийняття: з наступної зустрічі сесія дає теги фільтру B.
    b.node.accept_request(&a.id(), at + 120).unwrap();
    assert!(in_sync(&b, &a.id()));
    b.send(&a.id(), b"answer", at + 180);
    meet(&mut b, &mut k, at + 180);
    meet(&mut k, &mut a, at + 240);
    assert_eq!(a.bodies(), [b"answer".as_slice()]);

    let later = at + 300;
    let four = a.send(&b.id(), b"four", later);
    let sessions = a.node.store().sessions_with(&b.id()).unwrap();
    let (_, session) = sessions
        .iter()
        .find(|(_, session)| !session.awaiting_reply())
        .unwrap();
    let epoch = Epoch::from_unix(later);
    assert_eq!(
        tag_of(&a, &four),
        *session.send_tag_key().dest_tag(epoch).as_bytes(),
        "після відповіді — тег сесії"
    );
    assert_ne!(
        tag_of(&a, &four),
        *first_contact.first_contact_tag(epoch).as_bytes()
    );
    meet(&mut a, &mut k, later);
    assert!(k.holds(&four));
    let (_, report_b) = meet(&mut k, &mut b, later + 60);
    assert_eq!(report_b.received.len(), 1);
    assert_eq!(report_b.received[0].bundle_id, four);
    assert_eq!(b.bodies().last().unwrap(), b"four");
}

/// Стан сплячої сесії відхиленого: байти стану всіх сесій з `peer`.
fn session_state(party: &Party, peer: &NodeId) -> Vec<Vec<u8>> {
    party
        .node
        .store()
        .sessions_with(peer)
        .unwrap()
        .iter()
        .map(|(_, session)| session.to_bytes().to_vec())
        .collect()
}

/// Сесія відхиленого спить (рішення власника 2026-11-15, ADR-0085, ревізія; знахідка №11): вона лишається
/// для доставки, але не дає тегів синхронізації. На двох зустрічах після відхилення немає ні `Reveal`, ні
/// `Contacts`, а нове повідомлення відхиленого відкидається без ACK, лишає id у `seen` і не змінює стану
/// сесії: транзакція доставки відкочується.
#[test]
fn a_declined_sender_s_session_sleeps() {
    let (mut a, mut b) = (party("sleeping a"), party("sleeping b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"hi", NOW);
    meet(&mut a, &mut b, NOW);
    b.node.decline_request(&a.id(), NOW + 10).unwrap();
    assert!(has_session(&b, &a.id()), "сесія спить, а не видалена");
    assert!(!in_sync(&b, &a.id()), "тегів синхронізації не дає");
    assert!(
        b.node
            .store()
            .recv_tag_keys(1_000)
            .unwrap()
            .iter()
            .any(|tags| tags.peer == a.id()),
        "доставка її бачить"
    );
    let before = session_state(&b, &a.id());
    let refused = a.send(&b.id(), b"after the decline", NOW + 20);
    for at in [NOW + 4_000, NOW + 8_000] {
        let (report_a, report_b) = meet(&mut a, &mut b, at);
        for report in [&report_a, &report_b] {
            assert_eq!(report.outcome, Some(Outcome::Completed));
            assert_eq!(report.store_failures, 0);
            assert!(report.peer.is_none(), "без Reveal");
            assert_eq!(report.stats.contacts, 0, "без Contacts і Prophet");
        }
        assert!(report_b.received.is_empty());
        assert!(!report_a.own_acked.contains(&refused), "без ACK");
        assert!(b.estimate(&a.id(), at).is_none(), "без PRoPHET");
    }
    assert!(b.node.store().has_seen(&refused).unwrap());
    assert_eq!(session_state(&b, &a.id()), before, "стан сесії не змінився");
    assert!(b.bodies().is_empty());
    assert_eq!(
        b.node.store().contact_stats(&a.id()).unwrap(),
        ContactStats::default()
    );
    // Сплячою сесією B теж не надсилає: як і до ревізії, відхиленому — `NoContact`.
    assert!(matches!(
        b.node.send(
            &a.id(),
            b"x",
            SenderForm::FullIdentity,
            NOW + 9_000,
            &mut b.rng
        ),
        Err(NodeError::NoContact)
    ));
    assert_eq!(session_state(&b, &a.id()), before);
}

/// Що спостерігає незнайомий на зустрічах із вузлом (ADR-0085, таблиця «Що бачить незнайомий»). Лише те,
/// що доходить до самого незнайомого: що надсилає вузол і що лишається в сховищі незнайомого.
#[derive(Debug, PartialEq, Eq)]
struct View {
    /// Зустріч без нових повідомлень: розкриття, обмін `Contacts` і `Prophet`, байти `Hello`, `Reveal` і
    /// службових кадрів вузла.
    quiet: String,
    /// Зустріч, на якій незнайомий пропонує нове повідомлення: розкриття, копії, службові кадри вузла
    /// (квитанція чи відмова).
    offered: String,
    /// Наступна зустріч: незнайомий пропонує те саме повідомлення ще раз (ACK міг ще не дійти), а вузол
    /// відповідає за своїм `seen`.
    again: String,
    /// Чи прийшов ACK нового повідомлення до кінця наступної зустрічі.
    ack: bool,
}

fn stranger_view(case: &str) -> View {
    let (mut s, mut r) = (
        party(&format!("view stranger {case}")),
        party(&format!("view receiver {case}")),
    );
    one_way(&mut s, &mut r);
    if case != "unknown" {
        s.send(&r.id(), b"hi", NOW);
        meet(&mut s, &mut r, NOW);
        meet(&mut s, &mut r, NOW + 60);
    }
    if case == "declined" {
        r.node.decline_request(&s.id(), NOW + 100).unwrap();
    }
    assert!(
        r.node.store().sync_tag_keys(1_000).unwrap().is_empty(),
        "{case}: фільтр вузла будується без жодної сесії"
    );
    let (report_s, report_r) = meet(&mut s, &mut r, NOW + 4_000);
    assert_eq!(report_s.outcome, Some(Outcome::Completed), "{case}");
    assert_eq!(report_s.store_failures, 0, "{case}");
    let quiet = format!(
        "розкрито {}, Contacts {}/{}, Hello вузла {}, Reveal вузла {}, службові кадри вузла {}",
        report_s.peer.is_some(),
        report_s.stats.contacts,
        report_r.stats.contacts,
        report_r.stats.hello,
        report_r.stats.reveal,
        report_r.stats.other,
    );
    let id = s.send(&r.id(), b"next", NOW + 5_000);
    let copies = s.copies(&id);
    let (report_s, report_r) = meet(&mut s, &mut r, NOW + 5_000);
    assert_eq!(report_s.outcome, Some(Outcome::Completed), "{case}");
    assert_eq!(report_s.store_failures, 0, "{case}");
    let offered = format!(
        "розкрито {}, Contacts {}, копій {:?} → {:?}, службові кадри вузла {}",
        report_s.peer.is_some(),
        report_r.stats.contacts,
        copies,
        s.copies(&id),
        report_r.stats.other,
    );
    let (report_s2, report_r2) = meet(&mut s, &mut r, NOW + 5_060);
    assert!(report_s2.peer.is_none(), "{case}");
    let again = format!(
        "службові кадри вузла {}, передача {}, отримано вузлом {}",
        report_r2.stats.other,
        report_s2.stats.transfer,
        report_r2.received.len()
    );
    let ack = [report_s.own_acked, report_s2.own_acked]
        .concat()
        .contains(&id);
    View {
        quiet,
        offered,
        again,
        ack,
    }
}

/// Незнайомий не відрізняє «запит ще не прийнято» від «вузол мене не знає» й «відхилено» ні за `Hello`, ні
/// за `Reveal`, ні за обміном контактами, ні за відповіддю на передачу: фільтр вузла в усіх трьох випадках
/// будується без жодної сесії, розкриття немає, а нерозшифроване чи відкинуте вузол теж квитує (ADR-0063).
/// Єдина відмінність — ACK (рішення власника про ACK, ADR-0085): відкритий запит і вузол, що отримав перше
/// повідомлення, підтверджують, відхилений — ні.
#[test]
fn the_stranger_cannot_tell_a_pending_request_from_an_unknown_or_declined_one() {
    let pending = stranger_view("pending");
    let unknown = stranger_view("unknown");
    let declined = stranger_view("declined");
    eprintln!("{pending:?}\n{unknown:?}\n{declined:?}");
    assert_eq!(pending.quiet, unknown.quiet);
    assert_eq!(pending.quiet, declined.quiet);
    assert!(pending.quiet.starts_with("розкрито false, Contacts 0/0"));
    assert_eq!(pending.offered, unknown.offered);
    assert_eq!(pending.offered, declined.offered);
    assert!(pending.offered.starts_with("розкрито false, Contacts 0"));
    assert_eq!(pending.again, unknown.again);
    assert_eq!(
        pending.again, declined.again,
        "id у seen в усіх трьох випадках"
    );
    assert!(pending.ack && unknown.ack && !declined.ack);
}

/// Знахідка №11 приймання (крок 10, `f5da19d`): отримувач відхилив запит, потім додав картку відправника
/// вручну. Відхилення знято (ADR-0085, п. 2), тож наступне повідомлення відправника має дійти
/// (`docs/acceptance-stage1.md`, крок 10, п. 6).
#[test]
fn a_card_after_a_decline_lets_the_next_message_through() {
    let (mut a, mut b) = (party("card after decline a"), party("card after decline b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"first", NOW);
    meet(&mut a, &mut b, NOW);
    assert_eq!(b.bodies(), [b"first".as_slice()]);
    b.node.decline_request(&a.id(), NOW + 10).unwrap();

    let refused = a.send(&b.id(), b"after the decline", NOW + 20);
    let (_, report_b) = meet(&mut a, &mut b, NOW + 30);
    assert!(report_b.received.is_empty(), "відхилений не доходить");
    assert!(b.node.store().has_seen(&refused).unwrap());

    let card = a.card();
    b.node.add_contact(&card, NOW + 40).unwrap();
    assert!(
        !b.node.store().is_declined(&a.id()).unwrap(),
        "відхилення знято"
    );

    let last = a.send(&b.id(), b"after the card", NOW + 50);
    let (_, report_b) = meet(&mut a, &mut b, NOW + 60);
    assert_eq!(report_b.store_failures, 0);
    assert!(
        report_b.received.iter().any(|r| r.bundle_id == last),
        "повідомлення після картки не доставлено: отримано {}, у seen {}",
        report_b.received.len(),
        b.node.store().has_seen(&last).unwrap()
    );
    assert_eq!(b.bodies(), [b"after the card".as_slice()]);
    // Без жодної дії B: ACK доходить до A на наступній зустрічі.
    let (report_a, _) = meet(&mut a, &mut b, NOW + 120);
    assert!(report_a.own_acked.contains(&last), "ACK після картки");
    assert!(
        !report_a.own_acked.contains(&refused),
        "відкинуте до картки — без ACK"
    );
    assert!(
        b.node.store().has_seen(&refused).unwrap(),
        "втрачене остаточно"
    );
}

/// A пише `refused_count` повідомлень, поки відхилений, і всі їх B відкидає на зустрічах; потім B додає
/// картку. Повертає, чи дійшло наступне повідомлення A, і вузли для подальших перевірок.
fn card_after_refused(
    name: &str,
    refused_count: usize,
    b_params: NodeParams,
) -> (Party, Party, bool) {
    let (mut a, mut b) = (
        party(&format!("{name} a")),
        party_with(&format!("{name} b"), b_params),
    );
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"first", NOW);
    meet(&mut a, &mut b, NOW);
    b.node.decline_request(&a.id(), NOW + 10).unwrap();
    let refused: Vec<[u8; 32]> = (0..refused_count)
        .map(|index| a.send(&b.id(), format!("refused {index}").as_bytes(), NOW + 20))
        .collect();
    // Бюджет перших повідомлень — 8 за зустріч (ADR-0007): зустрічей стільки, щоб відкинути всі.
    for round in 0..refused_count.div_ceil(8) + 1 {
        let (_, report_b) = meet(&mut a, &mut b, NOW + 60 * (round as u64 + 1));
        assert!(report_b.received.is_empty());
    }
    assert!(
        refused
            .iter()
            .all(|id| b.node.store().has_seen(id).unwrap()),
        "{name}: усі відкинуто"
    );
    let card = a.card();
    b.node.add_contact(&card, NOW + 3_000).unwrap();
    let last = a.send(&b.id(), b"after the card", NOW + 3_100);
    let (_, report_b) = meet(&mut a, &mut b, NOW + 3_200);
    let delivered = report_b.received.iter().any(|r| r.bundle_id == last);
    (a, b, delivered)
}

/// Пункт 3 рішення власника 2026-11-15: після картки наступне повідомлення розшифровується, хоч B
/// відкинув N повідомлень тієї самої сесії (їхні ключі ланцюга сесія B пропускає). N = 1 і 20 —
/// наскрізно з типовою межею пропуску 1000; сама межа — тест сховища
/// `a_card_wakes_the_session_up_to_the_skip_limit`.
#[test]
fn a_card_wakes_the_session_after_refused_messages() {
    for refused_count in [1, 20] {
        let (_, _, delivered) = card_after_refused(
            &format!("skipped {refused_count}"),
            refused_count,
            NodeParams::new(),
        );
        assert!(delivered, "{refused_count} відкинутих");
    }
}

/// За межею пропуску картка сесії не будить: A й далі пише тією самою сесією, і кожне повідомлення
/// відкидається (`TooManySkipped`) без ACK. Межу зменшено до 3 параметром сесії B, щоб не надсилати
/// 1001 повідомлення. «B пише першим» **не рятує**: відповідь B доходить до A, але A, зробивши крок
/// ratchet, указує в заголовку довжину свого попереднього ланцюга, і B мав би пропустити її ключі з тією
/// самою межею (`skip_to(header.previous)` у `qrier-crypto`). Тож A → B мовчить і далі. Записано в
/// ADR-0085 як відоме обмеження; не виправлено (рішення власника 2026-11-15).
#[test]
fn beyond_the_skip_limit_the_session_does_not_recover() {
    let mut params = NodeParams::new();
    params.session.max_skip = 3;
    let (_, _, delivered) = card_after_refused("skip limit 3", 3, params);
    assert!(delivered, "на межі");
    let (mut a, mut b, delivered) = card_after_refused("skip limit 4", 4, params);
    assert!(!delivered, "за межею");
    let again = a.send(&b.id(), b"still the old chain", NOW + 3_300);
    let (report_a, report_b) = meet(&mut a, &mut b, NOW + 3_400);
    assert!(report_b.received.is_empty());
    assert!(report_a.own_acked.is_empty());
    assert!(b.node.store().has_seen(&again).unwrap());

    let reply = b.send(&a.id(), b"b writes first", NOW + 3_500);
    meet(&mut b, &mut a, NOW + 3_600);
    assert_eq!(a.bodies(), [b"b writes first".as_slice()], "B → A доходить");
    let next = a.send(&b.id(), b"after the reply", NOW + 3_700);
    let (report_a, report_b) = meet(&mut a, &mut b, NOW + 3_800);
    assert!(
        !report_b.received.iter().any(|r| r.bundle_id == next),
        "A → B і після відповіді B не доходить"
    );
    // Тег сесії: нерозшифроване не пишеться в `seen` і не зберігається (ADR-0063), тож A пропонує його на
    // кожній зустрічі до кінця TTL.
    assert!(!b.node.store().has_seen(&next).unwrap());
    assert!(!b.holds(&next));
    assert!(!report_a.own_acked.contains(&next));
    assert!(
        report_b.own_acked.contains(&reply),
        "B бачить «доставлено» для свого"
    );
    assert!(b.bodies().is_empty());
}
