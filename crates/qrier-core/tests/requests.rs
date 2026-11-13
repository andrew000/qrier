//! Запити від незнайомих через вузол і через API ядра (ADR-0085): перше повідомлення без взаємного обміну,
//! ACK, прийняття, відхилення, заборона надсилати запиту, коротка форма від незнайомого, профіль примусу.

mod common;

use std::time::Duration;

use common::{NOW, POW, Party, TempDir, TestRng, befriend, meet, party};
use qrier_core::api::{ApiError, Core};
use qrier_core::profile::{self, Size};
use qrier_core::run::{HistoryItem, RunConfig};
use qrier_core::{NodeError, NodeParams, Presence};
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{NodeId, SenderForm, SlotKind, SlotParams};
use qrier_keystore::insecure_file;
use qrier_store::{ContactMarks, StoreError};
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
    assert_eq!(requests[0].fingerprint, Core::fingerprint(&a_id));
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

/// Що видно про запити: у справжньому профілі й у decoy це має бути однаково.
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
    receiver
        .node
        .store_mut()
        .decline_request(&stranger.id(), NOW)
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
    seen
}

/// Профіль примусу поводиться із запитами так само, як справжній: та сама схема, ті самі межі, ті самі
/// відповіді API. Розрізнити профілі за запитами нема за чим.
#[test]
fn requests_behave_the_same_in_the_decoy_profile() {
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
    profile::add_pin(
        &path,
        &secrets,
        b"111111",
        SlotKind::Duress,
        b"999999",
        &mut rng,
    )
    .unwrap();
    let mut results = Vec::new();
    for pin in [&b"111111"[..], b"999999"] {
        let opened = profile::open(
            &path,
            &secrets,
            pin,
            FAST,
            NodeParams::new(POW),
            NOW,
            &mut rng,
        )
        .unwrap();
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
        "після відхилення отримано 0, запитів 0, відхилено true"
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

/// Неприйнятий запит уже бере участь у Reveal і PRoPHET (ADR-0085, «Що бачать інші»): перше повідомлення
/// незнайомого створило в отримувача сесію, а розкриття йде за тегами сесій. Тест фіксує нинішню поведінку,
/// не бажану: рішення — за власником.
#[test]
fn an_unaccepted_request_is_revealed_on_a_direct_meeting() {
    let (mut a, mut b) = (party("reveal a"), party("reveal b"));
    one_way(&mut a, &mut b);
    a.send(&b.id(), b"hi", NOW);
    let (report_a, report_b) = meet(&mut a, &mut b, NOW);
    assert!(
        report_a.peer.is_none() && report_b.peer.is_none(),
        "до першої доставки сесії в B немає"
    );
    assert!(b.node.store().is_request(&a.id()).unwrap());
    let (report_a, report_b) = meet(&mut a, &mut b, NOW + 4_000);
    assert_eq!(report_a.peer, Some(b.id()));
    assert_eq!(report_b.peer, Some(a.id()), "B розкриває незнайомого");
    let gamma = b.node.params().gamma;
    assert!(
        b.node
            .store()
            .prophet(&a.id(), gamma, NOW + 4_000)
            .unwrap()
            .is_some(),
        "і веде для нього оцінку PRoPHET"
    );
    // Після відхилення сесії немає, тож і розкриття немає.
    b.node.decline_request(&a.id(), NOW + 5_000).unwrap();
    let (_, report_b) = meet(&mut a, &mut b, NOW + 9_000);
    assert!(report_b.peer.is_none());
    assert!(
        b.node
            .store()
            .prophet(&a.id(), gamma, NOW + 9_000)
            .unwrap()
            .is_none()
    );
}
