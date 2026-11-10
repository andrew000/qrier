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
        None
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
        min_remeet,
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
    core_a.add_contact(card_b, true).await.unwrap();
    core_b.add_contact(card_a, true).await.unwrap();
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
    // Відбиток для звірення: власний у A той самий, що B рахує з node_id A.
    assert_eq!(core_a.my_fingerprint(), Core::fingerprint(&alice_id));
    assert_ne!(core_a.my_fingerprint(), Core::fingerprint(&bob_id));
    assert_eq!(core_a.node_id(), alice_id);
    core_a.verify(bob_id).await.unwrap();
    let contacts = core_a.contacts().await.unwrap();
    assert!(
        contacts
            .iter()
            .any(|c| c.node_id == bob_id && c.marks.verified)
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
    core_a.add_contact(card_b, true).await.unwrap();
    core_b.add_contact(card_a, true).await.unwrap();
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

/// Форма першого повідомлення (вимога 24): без підстави вважати, що контакт має нашу картку, —
/// `FullIdentity` (клас 16 KiB); після взаємного обміну картками — `NodeIdOnly` (4 KiB).
#[tokio::test(flavor = "current_thread")]
async fn first_message_form_follows_the_mutual_mark() {
    let mut sizes = Vec::new();
    for mutual in [false, true] {
        let (sender, mut receiver) = (party("form sender"), party("form receiver"));
        let card = receiver.card();
        let to = receiver.id();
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
        core.add_contact(card, mutual).await.unwrap();
        let sent = core.send(to, b"first".to_vec()).await.unwrap();
        let (node, result) = core.stop().await;
        result.unwrap();
        let node = node.unwrap();
        let meta = node.store().relay_meta(&sent.bundle_id).unwrap().unwrap();
        sizes.push(meta.size);
        node.into_store().close(NOW).unwrap();
    }
    assert!(
        sizes[0] > sizes[1],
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
    core.add_contact(card_b, false).await.unwrap();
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
        let history = core.conversation(bob_id).await.unwrap();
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
    core.add_contact(card, false).await.unwrap();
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
    core.add_contact(card, true).await.unwrap();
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
