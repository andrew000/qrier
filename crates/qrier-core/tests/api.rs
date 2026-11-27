//! API ядра наскрізно: два `Core` у одному рантаймі, з'єднані фальшивим транспортом у пам'яті
//! (`tokio::io::duplex`). Перевіряє доставку й ACK через команди й події, історію розмови, позначку
//! «від контакта прийшло повідомлення», правило «раніше при новому повідомленні» і форму першого
//! повідомлення, а також кур'єра з двома транспортами.

mod common;

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{NOW, Party, party};
use qrier_core::api::Core;
use qrier_core::run::{CoreEvent, HistoryItem, RunConfig, SentState};
use qrier_transport::{
    Ephemeral, Framing, HandshakeSignal, LinkClass, LinkInfo, LinkIo, PeerAddr, Presence, Role,
    Transport, TransportError, TransportEvent,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;

/// Лінк у пам'яті.
struct DuplexLink {
    stream: DuplexStream,
    role: Role,
    peer: Option<Ephemeral>,
}

impl LinkIo for DuplexLink {
    fn info(&self) -> LinkInfo {
        LinkInfo {
            framing: Framing::Stream,
            class: LinkClass::High,
            transport_id: 7,
            role: self.role,
        }
    }

    fn peer(&self) -> Option<Ephemeral> {
        self.peer
    }

    fn handshake_signal(&self) -> HandshakeSignal {
        HandshakeSignal::default()
    }
}

impl AsyncRead for DuplexLink {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexLink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Транспорт пари: той, хто бачить співрозмовника, кличе; той, хто не бачить, лише приймає.
struct PairTransport {
    seen: Option<Ephemeral>,
    incoming: mpsc::UnboundedReceiver<DuplexStream>,
    outgoing: mpsc::UnboundedSender<DuplexStream>,
    connects: Arc<AtomicUsize>,
}

impl Transport for PairTransport {
    fn transport_id(&self) -> u16 {
        7
    }

    fn set_identity(&mut self, _ephemeral: Ephemeral) -> Result<(), TransportError> {
        Ok(())
    }

    fn set_presence(&mut self, _presence: Presence) -> Result<(), TransportError> {
        Ok(())
    }

    async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
        if let Some(ephemeral) = self.seen.take() {
            return Ok(TransportEvent::PeerSeen {
                addr: PeerAddr::new(7, vec![1]),
                ephemeral,
            });
        }
        // Співрозмовника зупинено: вхідних більше не буде, але транспорт не закритий.
        let Some(stream) = self.incoming.recv().await else {
            return core::future::pending().await;
        };
        Ok(TransportEvent::Incoming(Box::new(DuplexLink {
            stream,
            role: Role::Listener,
            peer: None,
        })))
    }

    async fn connect(&self, _addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        let (near, far) = tokio::io::duplex(64 * 1024);
        self.outgoing
            .send(far)
            .map_err(|_| TransportError::Closed)?;
        Ok(Box::new(DuplexLink {
            stream: near,
            role: Role::Dialer,
            peer: None,
        }))
    }
}

/// Пара транспортів: перший бачить другого й кличе (пасивний), другий лише приймає.
fn pair() -> (PairTransport, PairTransport, Arc<AtomicUsize>) {
    let (to_b, from_a) = mpsc::unbounded_channel();
    let (to_a, from_b) = mpsc::unbounded_channel();
    let connects = Arc::new(AtomicUsize::new(0));
    let a = PairTransport {
        seen: Some([0xbb; 16]),
        incoming: from_b,
        outgoing: to_b,
        connects: Arc::clone(&connects),
    };
    let b = PairTransport {
        seen: None,
        incoming: from_a,
        outgoing: to_a,
        connects: Arc::new(AtomicUsize::new(0)),
    };
    (a, b, connects)
}

fn config(presence: Presence, remeet: Duration, min_remeet: Duration) -> RunConfig {
    RunConfig {
        presence,
        remeet,
        min_remeet_high: min_remeet,
        min_remeet_low: min_remeet,
        run_for: None,
        started_unix: NOW,
    }
}

/// Чекає подію, що задовольняє `wanted`, не довше за 30 с.
async fn wait_for(
    events: &mut mpsc::UnboundedReceiver<CoreEvent>,
    wanted: impl Fn(&CoreEvent) -> bool,
) -> bool {
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(event) = events.recv().await {
            if wanted(&event) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

fn split(party: Party) -> (qrier_core::Node, common::TestRng, common::TempDir) {
    (party.node, party.rng, party.temp)
}

/// `remeet` 900 с: після першої зустрічі наступної не було б 15 хв. Повідомлення доходить лише тому, що
/// нове власне повідомлення скорочує проміжок до `min_remeet` (рішення власника 2026-11-10); ACK
/// повертається на ще одній такій зустрічі після наступного повідомлення A.
#[tokio::test(flavor = "current_thread")]
async fn a_message_sent_through_core_is_delivered_and_acknowledged() {
    let (mut alice, mut bob) = (party("api alice"), party("api bob"));
    let (card_a, card_b) = (alice.card(), bob.card());
    let (alice_id, bob_id) = (alice.id(), bob.id());
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, connects) = pair();
    let (core_a, mut events_a) = Core::spawn(
        node_a,
        vec![Box::new(transport_a)],
        config(
            Presence::Passive,
            Duration::from_secs(900),
            Duration::from_secs(1),
        ),
        rng_a,
    );
    let (core_b, mut events_b) = Core::spawn(
        node_b,
        vec![Box::new(transport_b)],
        config(
            Presence::Announce,
            Duration::from_secs(900),
            Duration::from_secs(1),
        ),
        rng_b,
    );
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    // Перша зустріч — одразу після появи співрозмовника, ще до повідомлення.
    assert!(
        wait_for(&mut events_a, |e| matches!(
            e,
            CoreEvent::MeetingFinished { .. }
        ))
        .await
    );
    assert_eq!(connects.load(Ordering::SeqCst), 1);

    let sent = core_a
        .send(bob_id, b"hello through core".to_vec())
        .await
        .unwrap();
    assert!(
        wait_for(&mut events_b, |e| matches!(
            e,
            CoreEvent::MessageReceived { from, lamport: 1, sent_at } if *from == alice_id && *sent_at >= NOW
        ))
        .await,
        "повідомлення не дійшло: правило «раніше при новому повідомленні» не спрацювало"
    );
    // ACK повертається на наступній зустрічі. B нікого не бачить і не кличе, тож її прискорює нове
    // повідомлення A.
    core_a.send(bob_id, b"second".to_vec()).await.unwrap();
    assert!(
        wait_for(&mut events_a, |e| *e
            == CoreEvent::Delivered {
                bundle_id: sent.bundle_id
            })
        .await,
        "ACK не повернувся"
    );

    let history = core_a.conversation(bob_id).await.unwrap();
    assert!(history.iter().any(|item| matches!(
        item,
        HistoryItem::Sent { text, delivered_at: Some(_), .. } if text == b"hello through core"
    )));
    let history = core_b.conversation(alice_id).await.unwrap();
    assert!(history.iter().any(|item| matches!(
        item,
        HistoryItem::Received { text, .. } if text == b"hello through core"
    )));
    let contacts = core_b.contacts().await.unwrap();
    assert!(
        contacts
            .iter()
            .any(|c| c.node_id == alice_id && c.marks.heard && c.marks.mutual)
    );
    // Відбиток для звірення: власний у A той самий, що B рахує з node_id A. Профіль тесту створено без
    // відбитка, тож перший виклик рахує й записує його, а другий бере зі сховища.
    let mine = core_a.my_fingerprint().await.unwrap();
    assert_eq!(mine, Core::fingerprint(alice_id).await.unwrap());
    assert_eq!(core_a.my_fingerprint().await.unwrap(), mine);
    assert_ne!(mine, Core::fingerprint(bob_id).await.unwrap());
    assert_eq!(core_a.node_id(), alice_id);
    core_a.verify(bob_id).await.unwrap();
    let contacts = core_a.contacts().await.unwrap();
    assert!(
        contacts
            .iter()
            .any(|c| c.node_id == bob_id && c.marks.verified)
    );
    // Відбиток контакта записано разом із карткою, список бере його зі сховища (ADR-0075).
    let bob_words = Core::fingerprint(bob_id).await.unwrap();
    assert!(
        contacts
            .iter()
            .any(|c| c.node_id == bob_id && c.fingerprint == Some(bob_words))
    );

    let (node_a, result_a) = core_a.stop().await;
    let (node_b, result_b) = core_b.stop().await;
    result_a.unwrap();
    result_b.unwrap();
    node_a.unwrap().into_store().close(NOW).unwrap();
    node_b.unwrap().into_store().close(NOW).unwrap();
}

/// Кур'єр із двома транспортами (рішення власника 2026-11-10: кілька транспортів в одному циклі). A і B
/// бачать лише C, кожен через свій транспорт; обидва транспорти C повідомляють того самого
/// `ephemeral_id`, тож C розрізняє співрозмовників лише за парою (транспорт, `ephemeral_id`). Повідомлення
/// A доходить до B, а ACK — назад до A, лише через C.
#[tokio::test(flavor = "current_thread")]
async fn a_courier_with_two_transports_carries_a_message_and_its_ack() {
    let (mut alice, mut bob, carol) = (
        party("courier alice"),
        party("courier bob"),
        party("courier carol"),
    );
    let (card_a, card_b) = (alice.card(), bob.card());
    let (alice_id, bob_id) = (alice.id(), bob.id());
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (node_c, rng_c, _temp_c) = split(carol);
    let (to_alice, at_alice, connects_alice) = pair();
    let (to_bob, at_bob, connects_bob) = pair();
    let listener = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(1),
    );
    let (core_a, mut events_a) = Core::spawn(node_a, vec![Box::new(at_alice)], listener, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(at_bob)], listener, rng_b);
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    let sent = core_a.send(bob_id, b"via carol".to_vec()).await.unwrap();
    // Статуси (ADR-0079): поки кур'єра немає — «у черзі».
    assert!(matches!(
        core_a.conversation(bob_id).await.unwrap().as_slice(),
        [HistoryItem::Sent {
            state: SentState::Queued,
            ..
        }]
    ));
    // Кур'єр зустрічається з кожним раз на секунду: так порядок перших зустрічей не важить.
    let (core_c, _events_c) = Core::spawn(
        node_c,
        vec![Box::new(to_alice), Box::new(to_bob)],
        config(
            Presence::Passive,
            Duration::from_secs(1),
            Duration::from_secs(1),
        ),
        rng_c,
    );
    assert!(
        wait_for(&mut events_b, |e| matches!(
            e,
            CoreEvent::MessageReceived { from, .. } if *from == alice_id
        ))
        .await,
        "кур'єр не доніс повідомлення"
    );
    // Копію взяв кур'єр раніше, ніж повернувся ACK.
    assert!(
        wait_for(&mut events_a, |e| matches!(
            e,
            CoreEvent::HandedOver { bundle_ids } if bundle_ids.contains(&sent.bundle_id)
        ))
        .await,
        "немає події «у кур'єрів»"
    );
    assert!(
        wait_for(&mut events_a, |e| *e
            == CoreEvent::Delivered {
                bundle_id: sent.bundle_id
            })
        .await,
        "кур'єр не доніс ACK"
    );
    assert!(matches!(
        core_a.conversation(bob_id).await.unwrap().as_slice(),
        [HistoryItem::Sent {
            state: SentState::Delivered,
            delivered_at: Some(_),
            ..
        }]
    ));
    assert!(connects_alice.load(Ordering::SeqCst) >= 1);
    assert!(connects_bob.load(Ordering::SeqCst) >= 1);

    for core in [core_a, core_b, core_c] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Форма першого повідомлення (вимога 24, ревізія ADR-0071 від 2026-11-13): `NodeIdOnly` (4 KiB) лише після
/// повідомлення від контакта (`heard`); без нього — `FullIdentity` (16 KiB), і позначка «взаємно» цього не
/// змінює.
#[tokio::test(flavor = "current_thread")]
async fn first_message_form_follows_the_heard_mark() {
    let mut sizes = Vec::new();
    for (mutual, heard) in [(false, false), (true, false), (false, true)] {
        let (mut sender, mut receiver) = (party("form sender"), party("form receiver"));
        let card = receiver.card();
        let to = receiver.id();
        if heard {
            sender.node.add_contact(&card, NOW).unwrap();
            let marks = qrier_core::ContactMarks {
                heard: true,
                ..qrier_core::ContactMarks::default()
            };
            sender
                .node
                .store_mut()
                .set_contact_marks(&to, marks)
                .unwrap();
        }
        let (node, rng, _temp) = split(sender);
        let (core, _events) = Core::spawn(
            node,
            Vec::new(),
            config(
                Presence::Passive,
                Duration::from_secs(900),
                Duration::from_secs(30),
            ),
            rng,
        );
        core.add_verified_contact(card, mutual).await.unwrap();
        let sent = core.send(to, b"first".to_vec()).await.unwrap();
        let (node, result) = core.stop().await;
        result.unwrap();
        let node = node.unwrap();
        let marks = node.store().contact_marks(&to).unwrap();
        // Додано з картки — отже, звірено, і та сама команда ставить позначку (ADR-0102).
        assert!(marks.verified);
        assert_eq!(marks.mutual, mutual);
        let meta = node.store().relay_meta(&sent.bundle_id).unwrap().unwrap();
        sizes.push(meta.size);
        node.into_store().close(NOW).unwrap();
    }
    assert_eq!(sizes[0], sizes[1], "«взаємно» форми не змінює: {sizes:?}");
    assert!(
        sizes[0] > sizes[2],
        "повна форма більша за коротку: {sizes:?}"
    );
}

/// Мітка контакта, стан вузла й пасивний режим лежать у профілі (відповіді власника 4 і 7, Я7, Я9).
#[tokio::test(flavor = "current_thread")]
async fn label_status_and_presence_are_kept_in_the_profile() {
    let (alice, mut bob) = (party("label alice"), party("label bob"));
    let (card_b, bob_id) = (bob.card(), bob.id());
    let (node, rng, _temp) = split(alice);
    assert_eq!(node.stored_presence().unwrap(), Presence::Announce);
    let (core, _events) = Core::spawn(
        node,
        Vec::new(),
        config(
            Presence::Announce,
            Duration::from_secs(900),
            Duration::from_secs(30),
        ),
        rng,
    );
    core.add_verified_contact(card_b, false).await.unwrap();
    assert_eq!(core.contacts().await.unwrap()[0].label, None);
    core.set_label(bob_id, "  Боб  ".to_owned()).await.unwrap();
    assert_eq!(
        core.contacts().await.unwrap()[0].label.as_deref(),
        Some("Боб")
    );
    assert!(
        core.set_label(bob_id, "a\u{202e}b".to_owned())
            .await
            .is_err()
    );
    assert!(
        core.set_label(bob_id, "я".repeat(qrier_core::LABEL_MAX_CHARS + 1))
            .await
            .is_err()
    );

    let status = core.status().await.unwrap();
    assert_eq!(status.presence, Presence::Announce);
    assert_eq!(status.profile_bytes, common::FILE_LEN);
    assert!(status.usage.used_bytes > 0 && status.usage.used_bytes < status.usage.capacity_bytes);
    core.set_presence(Presence::Passive).await.unwrap();
    assert_eq!(core.status().await.unwrap().presence, Presence::Passive);

    let (node, result) = core.stop().await;
    result.unwrap();
    let node = node.unwrap();
    assert_eq!(node.stored_presence().unwrap(), Presence::Passive);
    node.into_store().close(NOW).unwrap();
}

/// «Строк минув» (Я11): TTL рахується від часу надсилання, навіть якщо очищення ще не було, бо вузол
/// ні з ким не зустрічався.
#[tokio::test(flavor = "current_thread")]
async fn an_undelivered_message_expires_after_its_ttl() {
    for (later, handed, expected) in [
        (1, false, SentState::Queued),
        (1, true, SentState::WithCouriers),
        (8 * common::DAY, true, SentState::Expired),
    ] {
        let (mut alice, mut bob) = (party("expire alice"), party("expire bob"));
        let (card_b, bob_id) = (bob.card(), bob.id());
        alice.node.add_contact(&card_b, NOW).unwrap();
        let sent = alice
            .node
            .send_recorded(
                &bob_id,
                b"too late",
                qrier_crypto::SenderForm::FullIdentity,
                NOW,
                &mut alice.rng,
            )
            .unwrap();
        if handed {
            // Кур'єр узяв копію: копій менше за L.
            let left = alice.copies(&sent.bundle_id).unwrap();
            alice
                .node
                .store_mut()
                .set_copies_batch(&[(sent.bundle_id, left - 1)])
                .unwrap();
        }
        let (node, rng, _temp) = split(alice);
        let mut run = config(
            Presence::Passive,
            Duration::from_secs(900),
            Duration::from_secs(30),
        );
        run.started_unix = NOW + later;
        let (core, _events) = Core::spawn(node, Vec::new(), run, rng);
        let mut history = core.conversation(bob_id).await.unwrap();
        // Після `NO_REPLY_HINT_SECONDS` без ACK і відповіді розмова закінчується підказкою (ADR-0104).
        let hint = matches!(history.last(), Some(HistoryItem::NoReply { since }) if *since == NOW);
        assert_eq!(
            hint,
            later >= qrier_core::NO_REPLY_HINT_SECONDS,
            "{later}: {history:?}"
        );
        if hint {
            history.pop();
        }
        assert!(
            matches!(history.as_slice(), [HistoryItem::Sent { state, .. }] if *state == expected),
            "{later}: {history:?}"
        );
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Найдовший текст інтерфейсу в першому повідомленні з повною ідентичністю вміщується в клас 16 KiB, а
/// не 64 KiB, який чекав би кращого лінка.
#[tokio::test(flavor = "current_thread")]
async fn the_longest_text_fits_the_16_kib_class() {
    let (sender, mut receiver) = (party("longest sender"), party("longest receiver"));
    let (card, to) = (receiver.card(), receiver.id());
    let (node, rng, _temp) = split(sender);
    let (core, _events) = Core::spawn(
        node,
        Vec::new(),
        config(
            Presence::Passive,
            Duration::from_secs(900),
            Duration::from_secs(30),
        ),
        rng,
    );
    core.add_verified_contact(card, false).await.unwrap();
    let text = "ї".repeat(qrier_core::run::MAX_TEXT_BYTES / 2).into_bytes();
    assert_eq!(text.len(), qrier_core::run::MAX_TEXT_BYTES);
    let sent = core.send(to, text).await.unwrap();
    let (node, result) = core.stop().await;
    result.unwrap();
    let node = node.unwrap();
    let meta = node.store().relay_meta(&sent.bundle_id).unwrap().unwrap();
    assert!(meta.size <= 16 * 1024, "{}", meta.size);
    node.into_store().close(NOW).unwrap();
}

/// Попередження про заповнення (Я9) приходить раніше, ніж надсилання впирається в повний файл.
#[tokio::test(flavor = "current_thread")]
async fn the_storage_warning_comes_before_the_file_is_full() {
    let (sender, mut receiver) = (party("full sender"), party("full receiver"));
    let (card, to) = (receiver.card(), receiver.id());
    let (node, rng, _temp) = split(sender);
    let (core, mut events) = Core::spawn(
        node,
        Vec::new(),
        config(
            Presence::Passive,
            Duration::from_secs(900),
            Duration::from_secs(30),
        ),
        rng,
    );
    core.add_verified_contact(card, true).await.unwrap();
    let text = vec![b'x'; qrier_core::run::MAX_TEXT_BYTES];
    let mut warned = None;
    let mut sent = 0;
    loop {
        let result = core.send(to, text.clone()).await;
        while let Ok(event) = events.try_recv() {
            if let CoreEvent::StorageWarning { percent } = event {
                warned.get_or_insert(percent);
            }
        }
        if result.is_err() {
            break;
        }
        sent += 1;
        assert!(sent < 2_000, "файл не заповнився");
    }
    let percent = warned.expect("попередження не прийшло до відмови");
    assert!(percent >= qrier_core::run::STORAGE_WARNING_PERCENT);
    let status = core.status().await.unwrap();
    assert!(status.usage.percent() >= qrier_core::run::STORAGE_WARNING_PERCENT);
    let (node, result) = core.stop().await;
    result.unwrap();
    node.unwrap().into_store().close(NOW).unwrap();
}

/// Двоє анонсованих сусідів, що бачать одне одного: кожен знає `ephemeral_id` іншого, вхідний лінк має
/// `peer`, як у LAN-транспорті для знайденої адреси. Хто кличе за правилом, вирішує `dials_first`.
struct Neighbours {
    ids: std::sync::Mutex<[Option<Ephemeral>; 2]>,
    /// Узведений бар'єр: перший виклик чекає на другий, тож обидва вузли кличуть одне одного одночасно.
    armed: std::sync::atomic::AtomicBool,
    barrier: tokio::sync::Barrier,
    /// Наступний виклик цієї сторони не доходить: лінк співрозмовнику не передається, зустріч обривається.
    dead_call: [std::sync::atomic::AtomicBool; 2],
    /// Ця сторона не бачить співрозмовника (знахідка №26): поки прапорець стоїть, транспорт дає `PeerGone`, а
    /// після — `PeerSeen` з тим самим `ephemeral_id`, як після повернення в Wi-Fi.
    away: [std::sync::atomic::AtomicBool; 2],
}

struct NeighbourTransport {
    side: usize,
    shared: Arc<Neighbours>,
    announced: bool,
    /// Чи бачить зараз співрозмовника (`away`).
    visible: bool,
    /// Вхідний лінк без `peer`: адресу не впізнано, обмін лінками неможливий.
    hide_peer: bool,
    incoming: mpsc::UnboundedReceiver<DuplexStream>,
    outgoing: mpsc::UnboundedSender<DuplexStream>,
    dials: Arc<AtomicUsize>,
}

impl NeighbourTransport {
    fn other(&self) -> Option<Ephemeral> {
        self.shared.ids.lock().unwrap()[1 - self.side]
    }
}

impl Transport for NeighbourTransport {
    fn transport_id(&self) -> u16 {
        7
    }

    fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError> {
        self.shared.ids.lock().unwrap()[self.side] = Some(ephemeral);
        Ok(())
    }

    fn set_presence(&mut self, _presence: Presence) -> Result<(), TransportError> {
        Ok(())
    }

    async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
        loop {
            let away = self.shared.away[self.side].load(Ordering::SeqCst);
            if self.announced
                && self.visible
                && away
                && let Some(ephemeral) = self.other()
            {
                self.visible = false;
                return Ok(TransportEvent::PeerGone { ephemeral });
            }
            if !away
                && (!self.announced || !self.visible)
                && let Some(ephemeral) = self.other()
            {
                self.announced = true;
                self.visible = true;
                return Ok(TransportEvent::PeerSeen {
                    addr: PeerAddr::new(7, vec![1]),
                    ephemeral,
                });
            }
            tokio::select! {
                stream = self.incoming.recv() => {
                    let Some(stream) = stream else {
                        return core::future::pending().await;
                    };
                    return Ok(TransportEvent::Incoming(Box::new(DuplexLink {
                        stream,
                        role: Role::Listener,
                        peer: if self.hide_peer { None } else { self.other() },
                    })));
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }

    async fn connect(&self, _addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        if self.shared.dead_call[self.side].swap(false, Ordering::SeqCst) {
            let (near, _far) = tokio::io::duplex(64);
            return Ok(Box::new(DuplexLink {
                stream: near,
                role: Role::Dialer,
                peer: self.other(),
            }));
        }
        let (near, far) = tokio::io::duplex(64 * 1024);
        // Лінк іде співрозмовнику лише після бар'єра: інакше той прийняв би його, а не покликав сам.
        if self.shared.armed.load(Ordering::SeqCst) {
            let _ = tokio::time::timeout(Duration::from_secs(5), self.shared.barrier.wait()).await;
            self.shared.armed.store(false, Ordering::SeqCst);
        }
        self.outgoing
            .send(far)
            .map_err(|_| TransportError::Closed)?;
        Ok(Box::new(DuplexLink {
            stream: near,
            role: Role::Dialer,
            peer: self.other(),
        }))
    }
}

fn neighbours(hide_peer: bool) -> (NeighbourTransport, NeighbourTransport, Arc<Neighbours>) {
    let shared = Arc::new(Neighbours {
        ids: std::sync::Mutex::new([None, None]),
        armed: std::sync::atomic::AtomicBool::new(false),
        barrier: tokio::sync::Barrier::new(2),
        dead_call: [
            std::sync::atomic::AtomicBool::new(false),
            std::sync::atomic::AtomicBool::new(false),
        ],
        away: [
            std::sync::atomic::AtomicBool::new(false),
            std::sync::atomic::AtomicBool::new(false),
        ],
    });
    let (to_b, from_a) = mpsc::unbounded_channel();
    let (to_a, from_b) = mpsc::unbounded_channel();
    let side = |side, incoming, outgoing| NeighbourTransport {
        side,
        shared: Arc::clone(&shared),
        announced: false,
        visible: false,
        hide_peer,
        incoming,
        outgoing,
        dials: Arc::new(AtomicUsize::new(0)),
    };
    (
        side(0, from_b, to_b),
        side(1, from_a, to_a),
        Arc::clone(&shared),
    )
}

/// Подія за `timeout`, рахуючи час від `started`.
async fn within(
    events: &mut mpsc::UnboundedReceiver<CoreEvent>,
    limit: Duration,
    wanted: impl Fn(&CoreEvent) -> bool,
    seen: &mut Vec<CoreEvent>,
) -> bool {
    tokio::time::timeout(limit, async {
        while let Some(event) = events.recv().await {
            let hit = wanted(&event);
            seen.push(event);
            if hit {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

fn no_violations(seen: &[CoreEvent]) -> bool {
    !seen.iter().any(|event| {
        matches!(
            event,
            CoreEvent::MeetingFinished {
                outcome: Some(
                    qrier_sync::Outcome::Malformed
                        | qrier_sync::Outcome::Violations
                        | qrier_sync::Outcome::PeerAborted(_)
                ),
                ..
            }
        )
    })
}

/// ADR-0083: вузол, якому за правилом кликати не належить, з новим власним повідомленням кличе сам, а
/// адресат із новим ACK — теж. `remeet` 900 с: без цього правила повідомлення й ACK чекали б 15 хв. Перша
/// пара — повідомлення від того, хто слухає; друга — одночасні повідомлення обох (виклик назустріч).
#[tokio::test(flavor = "current_thread")]
async fn new_outgoing_calls_at_once_and_simultaneous_calls_settle() {
    let (mut alice, mut bob) = (party("urgent alice"), party("urgent bob"));
    let (card_a, card_b) = (alice.card(), bob.card());
    let (alice_id, bob_id) = (alice.id(), bob.id());
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, shared) = neighbours(false);
    let run = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(2),
    );
    let (core_a, mut events_a) = Core::spawn(node_a, vec![Box::new(transport_a)], run, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    // Перша зустріч — за правилом, щойно сусіди побачили одне одного.
    assert!(
        within(
            &mut events_a,
            Duration::from_secs(30),
            |e| matches!(e, CoreEvent::MeetingFinished { .. }),
            &mut seen_a
        )
        .await
    );
    let ids = *shared.ids.lock().unwrap();
    // Той, хто за правилом не кличе: більший `ephemeral_id`.
    let a_listens = ids[0] > ids[1];
    let (listener, listener_events, listener_seen, to, from) = if a_listens {
        (&core_a, &mut events_a, &mut seen_a, bob_id, alice_id)
    } else {
        (&core_b, &mut events_b, &mut seen_b, alice_id, bob_id)
    };
    let sent = listener
        .send(to, b"from the listening side".to_vec())
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    assert!(
        within(
            listener_events,
            Duration::from_secs(20),
            |e| *e
                == CoreEvent::Delivered {
                    bundle_id: sent.bundle_id
                },
            listener_seen
        )
        .await,
        "ACK не повернувся за 20 с: правило «нове вихідне кличе саме» не діє"
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    let _ = from;

    // Обидва надсилають одночасно: виклики назустріч розходяться, обидва повідомлення доставлено.
    let crossing = tokio::time::Instant::now();
    shared.armed.store(true, Ordering::SeqCst);
    let (one, two) = tokio::join!(
        core_a.send(bob_id, b"simultaneous a".to_vec()),
        core_b.send(alice_id, b"simultaneous b".to_vec())
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    let (got_a, got_b) = tokio::join!(
        within(
            &mut events_a,
            Duration::from_secs(40),
            |e| *e
                == CoreEvent::Delivered {
                    bundle_id: one.bundle_id
                },
            &mut seen_a
        ),
        within(
            &mut events_b,
            Duration::from_secs(40),
            |e| *e
                == CoreEvent::Delivered {
                    bundle_id: two.bundle_id
                },
            &mut seen_b
        )
    );
    assert!(
        got_a && got_b,
        "одночасні повідомлення не доставлено: {got_a} {got_b}"
    );
    // Власний лінк обірвано одразу, а не через тайм-аут рукостискання (10 с).
    assert!(
        crossing.elapsed() < Duration::from_secs(9),
        "одночасний виклик розв'язано лише за {:?}",
        crossing.elapsed()
    );
    assert!(
        no_violations(&seen_a) && no_violations(&seen_b),
        "{seen_a:?} {seen_b:?}"
    );
    // Виклики справді зустрілися: щонайменше одна зустріч скінчилася не обміном.
    assert!(
        seen_a.iter().chain(&seen_b).any(|e| matches!(
            e,
            CoreEvent::MeetingFinished { outcome: Some(o), .. } if *o != qrier_sync::Outcome::Completed
        )),
        "зіткнення не було: {seen_a:?} {seen_b:?}"
    );

    for core in [core_a, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Двоє сусідів зустрілись, потім обидва втратили одне одного (Wi-Fi одного зник, `PeerGone` з обох боків), і за
/// цей час в одного з'явилося повідомлення для іншого. Співрозмовник повертається з тим самим `ephemeral_id`
/// (знахідка №26). Зустріч має відбутися за секунди, хоч би хто з двох кликав за правилом, а не через `remeet`
/// 900 с: до виправлення ACK не повертався.
#[tokio::test(flavor = "current_thread")]
async fn a_neighbour_back_with_the_same_id_is_met_within_seconds() {
    let (mut alice, mut bob) = (party("back alice"), party("back bob"));
    let (card_a, card_b) = (alice.card(), bob.card());
    let bob_id = bob.id();
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, shared) = neighbours(false);
    let run = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(2),
    );
    let (core_a, mut events_a) = Core::spawn(node_a, vec![Box::new(transport_a)], run, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    let finished = |e: &CoreEvent| matches!(e, CoreEvent::MeetingFinished { .. });
    assert!(
        within(
            &mut events_a,
            Duration::from_secs(30),
            finished,
            &mut seen_a
        )
        .await
    );
    assert!(
        within(
            &mut events_b,
            Duration::from_secs(30),
            finished,
            &mut seen_b
        )
        .await
    );
    // Той, хто за правилом не кличе (більший `ephemeral_id`) й нічого не тримає, пояснює, чому не кличе (журнал
    // діагностики). Його `PeerSeen` може прийти й після вхідної зустрічі, тож подію чекаємо окремо.
    let ids = *shared.ids.lock().unwrap();
    let (listener_events, listener_seen) = if ids[0] > ids[1] {
        (&mut events_a, &mut seen_a)
    } else {
        (&mut events_b, &mut seen_b)
    };
    assert!(
        within(
            listener_events,
            Duration::from_secs(5),
            |e| matches!(
                e,
                CoreEvent::PeerWaiting {
                    reason: qrier_core::run::PeerWait::ByRule,
                    ..
                }
            ),
            listener_seen
        )
        .await,
        "{listener_seen:?}"
    );
    for side in &shared.away {
        side.store(true, Ordering::SeqCst);
    }
    let gone = |e: &CoreEvent| matches!(e, CoreEvent::PeerGone { .. });
    assert!(within(&mut events_a, Duration::from_secs(5), gone, &mut seen_a).await);
    assert!(within(&mut events_b, Duration::from_secs(5), gone, &mut seen_b).await);
    let sent = core_a.send(bob_id, b"while away".to_vec()).await.unwrap();
    for side in &shared.away {
        side.store(false, Ordering::SeqCst);
    }
    let started = tokio::time::Instant::now();
    assert!(
        within(
            &mut events_a,
            Duration::from_secs(30),
            |e| *e
                == CoreEvent::Delivered {
                    bundle_id: sent.bundle_id
                },
            &mut seen_a
        )
        .await,
        "після повернення сусіда зустрічі за 30 с не було: {seen_a:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(
        no_violations(&seen_a) && no_violations(&seen_b),
        "{seen_a:?} {seen_b:?}"
    );
    for core in [core_a, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Повернення бачить лише одна сторона (знахідка №26: S21 бачив S25, а S25 S21 — ні). Та, якій є що передати,
/// кличе сама й усупереч правилу, як із новим власним вихідним (ADR-0083): лист доходить за секунди.
#[tokio::test(flavor = "current_thread")]
async fn the_side_with_something_to_give_calls_a_returned_neighbour_itself() {
    let (mut alice, mut bob) = (party("one-sided alice"), party("one-sided bob"));
    let (card_a, card_b) = (alice.card(), bob.card());
    let bob_id = bob.id();
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, shared) = neighbours(false);
    let run = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(2),
    );
    let (core_a, mut events_a) = Core::spawn(node_a, vec![Box::new(transport_a)], run, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    let finished = |e: &CoreEvent| matches!(e, CoreEvent::MeetingFinished { .. });
    assert!(
        within(
            &mut events_a,
            Duration::from_secs(30),
            finished,
            &mut seen_a
        )
        .await
    );
    assert!(
        within(
            &mut events_b,
            Duration::from_secs(30),
            finished,
            &mut seen_b
        )
        .await
    );
    for side in &shared.away {
        side.store(true, Ordering::SeqCst);
    }
    let gone = |e: &CoreEvent| matches!(e, CoreEvent::PeerGone { .. });
    assert!(within(&mut events_a, Duration::from_secs(5), gone, &mut seen_a).await);
    assert!(within(&mut events_b, Duration::from_secs(5), gone, &mut seen_b).await);
    core_a.send(bob_id, b"one-sided".to_vec()).await.unwrap();
    // Повертається лише бачення A: B співрозмовника так і не бачить.
    shared.away[0].store(false, Ordering::SeqCst);
    assert!(
        within(
            &mut events_b,
            Duration::from_secs(30),
            |e| matches!(e, CoreEvent::MessageReceived { .. }),
            &mut seen_b
        )
        .await,
        "A, якому є що передати, не покликав сам: {seen_a:?} {seen_b:?}"
    );
    for core in [core_a, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Одночасні виклики, коли вхідний лінк не впізнано (`peer` невідомий) і обмін лінками неможливий: обидві
/// зустрічі не відбуваються, і вузол, що кликав усупереч правилу, поступається. Наступний виклик — лише за
/// правилом, тож вони не зіштовхуються по колу, і обидва повідомлення доходять (ADR-0083).
#[tokio::test(flavor = "current_thread")]
async fn simultaneous_calls_without_a_known_peer_do_not_loop() {
    let (mut alice, mut bob) = (party("blind alice"), party("blind bob"));
    let (card_a, card_b) = (alice.card(), bob.card());
    let (alice_id, bob_id) = (alice.id(), bob.id());
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, shared) = neighbours(true);
    let run = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(2),
    );
    let (core_a, mut events_a) = Core::spawn(node_a, vec![Box::new(transport_a)], run, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    assert!(
        within(
            &mut events_a,
            Duration::from_secs(30),
            |e| matches!(e, CoreEvent::MeetingFinished { .. }),
            &mut seen_a
        )
        .await
    );
    shared.armed.store(true, Ordering::SeqCst);
    let (one, two) = tokio::join!(
        core_a.send(bob_id, b"blind a".to_vec()),
        core_b.send(alice_id, b"blind b".to_vec())
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    let (got_a, got_b) = tokio::join!(
        within(
            &mut events_a,
            Duration::from_secs(60),
            |e| *e
                == CoreEvent::Delivered {
                    bundle_id: one.bundle_id
                },
            &mut seen_a
        ),
        within(
            &mut events_b,
            Duration::from_secs(60),
            |e| *e
                == CoreEvent::Delivered {
                    bundle_id: two.bundle_id
                },
            &mut seen_b
        )
    );
    assert!(
        got_a && got_b,
        "без впізнаного лінка повідомлення не доставлено: {got_a} {got_b}"
    );
    assert!(
        no_violations(&seen_a) && no_violations(&seen_b),
        "{seen_a:?} {seen_b:?}"
    );
    // Виклики справді зустрілися: щонайменше одна зустріч скінчилася не обміном.
    assert!(
        seen_a.iter().chain(&seen_b).any(|e| matches!(
            e,
            CoreEvent::MeetingFinished { outcome: Some(o), .. } if *o != qrier_sync::Outcome::Completed
        )),
        "зіткнення не було: {seen_a:?} {seen_b:?}"
    );
    for core in [core_a, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Той, хто кликав усупереч правилу й не зустрівся, поступається: доки не відбудеться зустріч, він більше
/// не кличе сам, а чекає виклику того, кому кликати за правилом (`Peers::yielded`, ADR-0083). Інакше
/// поспіх повторював би виклик кожні `min_remeet`. Тест вище перевіряє лише доставку, а вона настає й без
/// поступки (мутаційний прогін 3 `crypto-v2`). Тут повідомлення має лише той, хто кличе всупереч правилу, тож
/// співрозмовник сам не кличе (`remeet` 900 с), а перший виклик не доходить: за три `min_remeet` після
/// невдачі нових викликів немає.
#[tokio::test(flavor = "current_thread")]
async fn the_caller_against_the_rule_waits_to_be_called_after_a_failed_call() {
    let (mut alice, mut bob) = (party("yield alice"), party("yield bob"));
    let (card_a, card_b) = (alice.card(), bob.card());
    let (alice_id, bob_id) = (alice.id(), bob.id());
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, shared) = neighbours(true);
    let dials = [
        Arc::clone(&transport_a.dials),
        Arc::clone(&transport_b.dials),
    ];
    let min_remeet = Duration::from_secs(2);
    let run = config(Presence::Announce, Duration::from_secs(900), min_remeet);
    let (core_a, mut events_a) = Core::spawn(node_a, vec![Box::new(transport_a)], run, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    core_a.add_verified_contact(card_b, true).await.unwrap();
    core_b.add_verified_contact(card_a, true).await.unwrap();
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    let first = |e: &CoreEvent| matches!(e, CoreEvent::MeetingFinished { .. });
    let (met_a, met_b) = tokio::join!(
        within(&mut events_a, Duration::from_secs(30), first, &mut seen_a),
        within(&mut events_b, Duration::from_secs(30), first, &mut seen_b)
    );
    assert!(met_a && met_b, "перша зустріч не відбулася");
    let ids = *shared.ids.lock().unwrap();
    let (eph_a, eph_b) = (ids[0].unwrap(), ids[1].unwrap());
    // Сторона 0 — транспорт A. Кличе всупереч правилу той, кому за правилом не кликати.
    let against = usize::from(qrier_transport::dials_first(
        &eph_a,
        &eph_b,
        Presence::Announce,
    ));
    let (core, events, seen, to) = if against == 0 {
        (&core_a, &mut events_a, &mut seen_a, bob_id)
    } else {
        (&core_b, &mut events_b, &mut seen_b, alice_id)
    };
    assert!(!qrier_transport::dials_first(
        &ids[against].unwrap(),
        &ids[1 - against].unwrap(),
        Presence::Announce
    ));
    seen.clear();
    shared.dead_call[against].store(true, Ordering::SeqCst);
    let before = dials[against].load(Ordering::SeqCst);
    core.send(to, b"yield".to_vec()).await.unwrap();
    assert!(
        within(
            events,
            Duration::from_secs(30),
            |e| matches!(
                e,
                CoreEvent::MeetingFinished {
                    role: qrier_sync::Role::Initiator,
                    outcome,
                    ..
                } if *outcome != Some(qrier_sync::Outcome::Completed)
            ),
            seen
        )
        .await,
        "виклик усупереч правилу не відбувся: {seen:?}"
    );
    let failed = dials[against].load(Ordering::SeqCst);
    assert_eq!(failed, before + 1, "один виклик");
    tokio::time::sleep(min_remeet * 3).await;
    assert_eq!(
        dials[against].load(Ordering::SeqCst),
        failed,
        "після невдалого виклику всупереч правилу кличе знову, а не чекає"
    );
    for core in [core_a, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Повтор того самого листа іншою сесією (ADR-0104) інтерфейс не сповіщає вдруге: дійшли три копії (m1 за старою
/// карткою, m1 і m2 за новою), а `MessageReceived` — два.
#[tokio::test(flavor = "current_thread")]
async fn a_duplicate_letter_gives_no_second_notification() {
    let (mut alice, mut bob) = (party("dup alice"), party("dup bob"));
    let bob_id = bob.id();
    let card_a = alice.card();
    bob.node.add_contact(&card_a, NOW).unwrap();
    let first = bob.card();
    alice.node.add_contact(&first, NOW).unwrap();
    for (body, now) in [(&b"m1"[..], NOW), (b"m2", NOW + 2)] {
        if now == NOW + 2 {
            let second = bob.card();
            alice.node.add_contact(&second, NOW + 1).unwrap();
        }
        alice
            .node
            .send_recorded(
                &bob_id,
                body,
                qrier_crypto::SenderForm::FullIdentity,
                now,
                &mut alice.rng,
            )
            .unwrap();
    }
    let (node_a, rng_a, _temp_a) = split(alice);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_a, transport_b, _shared) = neighbours(false);
    let run = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(2),
    );
    let (core_a, _events_a) = Core::spawn(node_a, vec![Box::new(transport_a)], run, rng_a);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    let mut seen = Vec::new();
    let received = |e: &CoreEvent| matches!(e, CoreEvent::MessageReceived { .. });
    for _ in 0..2 {
        assert!(within(&mut events_b, Duration::from_secs(30), received, &mut seen).await);
    }
    assert!(
        !within(&mut events_b, Duration::from_secs(5), received, &mut seen).await,
        "третє сповіщення: {seen:?}"
    );
    for core in [core_a, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Чужий лист за погашеною карткою доходить до інтерфейсу подією `SpentCardTried` (ADR-0102, ревізія 2).
#[tokio::test(flavor = "current_thread")]
async fn a_letter_on_a_spent_card_reaches_the_interface() {
    let (mut first, mut bob, mut other) = (
        party("spent first"),
        party("spent bob"),
        party("spent other"),
    );
    let bob_id = bob.id();
    let card = bob.card();
    first.node.add_contact(&card, NOW).unwrap();
    other.node.add_contact(&card, NOW).unwrap();
    first.send(&bob_id, b"first", NOW);
    common::meet(&mut first, &mut bob, NOW);
    other.send(&bob_id, b"too late", NOW + 1);
    let (node_o, rng_o, _temp_o) = split(other);
    let (node_b, rng_b, _temp_b) = split(bob);
    let (transport_o, transport_b, _shared) = neighbours(false);
    let run = config(
        Presence::Announce,
        Duration::from_secs(900),
        Duration::from_secs(2),
    );
    let (core_o, _events_o) = Core::spawn(node_o, vec![Box::new(transport_o)], run, rng_o);
    let (core_b, mut events_b) = Core::spawn(node_b, vec![Box::new(transport_b)], run, rng_b);
    let mut seen = Vec::new();
    assert!(
        within(
            &mut events_b,
            Duration::from_secs(30),
            |e| *e == CoreEvent::SpentCardTried { cards: 1 },
            &mut seen
        )
        .await,
        "{seen:?}"
    );
    for core in [core_o, core_b] {
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap().into_store().close(NOW).unwrap();
    }
}

/// Повтор має власний TTL (ADR-0104): лист, надісланий за 8 діб до перегляду й повторений за 2 доби до нього,
/// ще в дорозі, а не «строк минув».
#[tokio::test(flavor = "current_thread")]
async fn a_resent_letter_counts_its_ttl_from_the_resend() {
    let (mut alice, mut bob) = (party("ttl alice"), party("ttl bob"));
    let bob_id = bob.id();
    let first = bob.card();
    alice.node.add_contact(&first, NOW).unwrap();
    let send = |alice: &mut Party, body: &[u8], now| {
        alice
            .node
            .send_recorded(
                &bob_id,
                body,
                qrier_crypto::SenderForm::FullIdentity,
                now,
                &mut alice.rng,
            )
            .unwrap();
    };
    send(&mut alice, b"old", NOW);
    let second = bob.card();
    alice
        .node
        .add_contact(&second, NOW + 6 * common::DAY)
        .unwrap();
    send(&mut alice, b"new", NOW + 6 * common::DAY);
    let (node, rng, _temp) = split(alice);
    let mut run = config(
        Presence::Passive,
        Duration::from_secs(900),
        Duration::from_secs(30),
    );
    run.started_unix = NOW + 8 * common::DAY;
    let (core, _events) = Core::spawn(node, Vec::new(), run, rng);
    let history = core.conversation(bob_id).await.unwrap();
    let states: Vec<_> = history
        .iter()
        .filter_map(|item| match item {
            HistoryItem::Sent { text, state, .. } => Some((text.clone(), *state)),
            _ => None,
        })
        .collect();
    assert_eq!(
        states,
        [
            (b"old".to_vec(), SentState::Queued),
            (b"new".to_vec(), SentState::Queued)
        ],
        "{history:?}"
    );
    let (node, result) = core.stop().await;
    result.unwrap();
    node.unwrap().into_store().close(NOW).unwrap();
}
