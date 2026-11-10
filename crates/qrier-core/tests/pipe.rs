//! Зустріч двох справжніх вузлів через `tokio::io::duplex` і звірка із sans-I/O прогоном тієї самої
//! зустрічі. Обидва прогони стартують з однакового стану й однакових потоків випадковості.
//!
//! **Чого звірка не може.** Шифротекст лінка побайтово різний у будь-яких двох прогонах, навіть двох
//! sans-I/O: ефемерні ключі Noise створює `snow` через `getrandom` (ADR-0014), і доступу до них немає.
//! Тому побайтово звіряється те, що не залежить від цих ключів: кількість байтів за напрямками й фазами,
//! кожен bundle у сховищі, знімки сховищ і `inbox`. Окремо побайтово звіряється сам pipe: отримане дорівнює
//! надісланому.

mod common;

use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::io;
use std::sync::{Arc, Mutex};

use common::{DAY, NOW, Party, STREAM, befriend, meet_recorded, party, store_common, talk};
use qrier_core::MeetingReport;
use qrier_core::pipe::{PipeConfig, run_meeting, run_meeting_watched};
use qrier_store::{Incoming, PeerLabel, SecretSnapshot, Snapshot};
use qrier_sync::{LinkClass, Outcome, Role};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Записує кожен байт, що пройшов через потік.
struct Tap<S> {
    inner: S,
    written: Arc<Mutex<Vec<u8>>>,
    read: Arc<Mutex<Vec<u8>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.read
                .lock()
                .unwrap()
                .extend_from_slice(&buf.filled()[before..]);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            self.written
                .lock()
                .unwrap()
                .extend_from_slice(&buf[..written]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const AT: u64 = NOW + 7_200;

/// Два контакти з розмовою, повідомленнями в обидва боки й чужими bundle. Той самий `name` дає той самий
/// стан, бо випадковість іде з потоків вузлів, а ключі Noise у сховище не потрапляють.
fn scenario(name: &str) -> (Party, Party) {
    let (mut a, mut b) = (party(&format!("{name} a")), party(&format!("{name} b")));
    talk(&mut a, &mut b, NOW);
    let (id_a, id_b) = (a.id(), b.id());
    b.send(&id_a, b"reply", NOW + 1);
    meet_recorded(
        &mut a,
        &mut b,
        NOW + 2,
        STREAM,
        &mut [Vec::new(), Vec::new()],
    );
    for index in 0..3u8 {
        a.send(&id_b, &[index; 2_000], NOW + 3);
        b.send(&id_a, &[index; 500], NOW + 3);
    }
    for seed in 0..4u64 {
        let item = store_common::bundle(store_common::Spec::new(70 + seed, 70 + seed));
        let holder = if seed % 2 == 0 { &mut a } else { &mut b };
        holder
            .node
            .store_mut()
            .accept(
                &Incoming {
                    bundle: &item,
                    priority: 3,
                    copies: 4,
                    source: store_common::label(5),
                },
                NOW + 4,
            )
            .unwrap();
    }
    (a, b)
}

struct Outcome2 {
    reports: (MeetingReport, MeetingReport),
    sizes: [usize; 2],
    state: [State; 2],
}

/// Стан вузла після зустрічі: те, що не залежить від ключів Noise.
#[derive(Debug, PartialEq)]
struct State {
    snapshot: Snapshot,
    secret: SecretSnapshot,
    bundles: Vec<Vec<u8>>,
    bodies: Vec<Vec<u8>>,
}

fn state_of(party: &Party) -> State {
    let store = party.node.store();
    let snapshot = store.snapshot().unwrap();
    let bundles = snapshot
        .bundles
        .iter()
        .map(|row| {
            let id: [u8; 32] = row.id.as_slice().try_into().unwrap();
            store.bundle(&id).unwrap().unwrap().to_bytes()
        })
        .collect();
    State {
        snapshot,
        secret: store.secret_snapshot().unwrap(),
        bundles,
        bodies: party.bodies(),
    }
}

fn run_sans_io(name: &str) -> (Outcome2, [Vec<u8>; 2]) {
    let (mut a, mut b) = scenario(name);
    let mut sent = [Vec::new(), Vec::new()];
    let reports = meet_recorded(&mut a, &mut b, AT, STREAM, &mut sent);
    (
        Outcome2 {
            reports,
            sizes: [sent[0].len(), sent[1].len()],
            state: [state_of(&a), state_of(&b)],
        },
        sent,
    )
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

fn config(role: Role, peer: PeerLabel) -> PipeConfig {
    PipeConfig {
        role,
        class: LinkClass::High,
        peer,
        now: AT,
        transport_id: 0,
    }
}

/// Та сама зустріч через pipe із заданим буфером. Кожен вузол іде окремим завданням.
fn run_pipe(name: &str, buffer: usize) -> (Outcome2, [Vec<u8>; 2]) {
    let (mut a, mut b) = scenario(name);
    let label_a = a.node.ephemeral_id(AT, &mut a.rng);
    let label_b = b.node.ephemeral_id(AT, &mut b.rng);
    let (side_a, side_b) = tokio::io::duplex(buffer);
    let logs: [Arc<Mutex<Vec<u8>>>; 4] = Default::default();
    let tap_a = Tap {
        inner: side_a,
        written: logs[0].clone(),
        read: logs[1].clone(),
    };
    let tap_b = Tap {
        inner: side_b,
        written: logs[2].clone(),
        read: logs[3].clone(),
    };
    let (a, b, report_a, report_b) = runtime().block_on(async move {
        let task_a = tokio::spawn(async move {
            let report = run_meeting(
                &mut a.node,
                tap_a,
                config(Role::Initiator, label_b),
                &mut a.rng,
            )
            .await
            .unwrap();
            (a, report)
        });
        let task_b = tokio::spawn(async move {
            let report = run_meeting(
                &mut b.node,
                tap_b,
                config(Role::Responder, label_a),
                &mut b.rng,
            )
            .await
            .unwrap();
            (b, report)
        });
        let (a, report_a) = task_a.await.unwrap();
        let (b, report_b) = task_b.await.unwrap();
        (a, b, report_a, report_b)
    });
    a.assert_consistent();
    b.assert_consistent();
    let written_a = logs[0].lock().unwrap().clone();
    let read_a = logs[1].lock().unwrap().clone();
    let written_b = logs[2].lock().unwrap().clone();
    let read_b = logs[3].lock().unwrap().clone();
    assert_eq!(written_a, read_b, "pipe змінив байти від A до B");
    assert_eq!(written_b, read_a, "pipe змінив байти від B до A");
    (
        Outcome2 {
            reports: (report_a, report_b),
            sizes: [written_a.len(), written_b.len()],
            state: [state_of(&a), state_of(&b)],
        },
        [written_a, written_b],
    )
}

/// Звіт без двох чисел, що залежать від порядку читань і записів. Квитанції `Received` сесія групує за
/// кількістю й часом (`BATCH_BUNDLES`, `BATCH_MS`), тому кількість таких повідомлень, а з нею фаза `other`
/// і загальна кількість отриманих байтів, залежить від того, коли прийшли bundle. Повертає фазу `other`.
fn batching_aside(report: &MeetingReport) -> (MeetingReport, u64) {
    let mut report = report.clone();
    let other = report.stats.other;
    report.stats.other = 0;
    report.stats.received = 0;
    (report, other)
}

/// Зустріч перенесла те саме: кожен bundle, кожне повідомлення, байти кожної фази, крім групування
/// квитанцій. Буфери від одного байта до більшого за найбільший bundle дають різний порядок читань і
/// записів.
#[test]
fn pipe_meeting_matches_the_sans_io_run_of_the_same_meeting() {
    let (expected, sans_io_bytes) = run_sans_io("compare");
    assert_eq!(expected.reports.0.outcome, Some(Outcome::Completed));
    assert_eq!(expected.reports.1.outcome, Some(Outcome::Completed));
    assert_eq!(expected.reports.0.received.len(), 3);
    assert_eq!(expected.reports.1.received.len(), 3);
    assert!(expected.reports.0.stats.transfer > 0);
    assert!(expected.reports.1.stats.transfer > 0);

    for buffer in [1, 64, 4_096, 1 << 20] {
        let (actual, pipe_bytes) = run_pipe("compare", buffer);
        assert_eq!(actual.state[0], expected.state[0], "стан A, буфер {buffer}");
        assert_eq!(actual.state[1], expected.state[1], "стан B, буфер {buffer}");
        let (report_a, other_a) = batching_aside(&actual.reports.0);
        let (report_b, other_b) = batching_aside(&actual.reports.1);
        let (expected_a, expected_other_a) = batching_aside(&expected.reports.0);
        let (expected_b, expected_other_b) = batching_aside(&expected.reports.1);
        assert_eq!(report_a, expected_a, "звіт A, буфер {buffer}");
        assert_eq!(report_b, expected_b, "звіт B, буфер {buffer}");
        // Решта байтів напрямку припадає лише на квитанції й `Done`.
        assert_eq!(
            actual.sizes[0] as u64 - other_a,
            expected.sizes[0] as u64 - expected_other_a,
            "байти A, буфер {buffer}"
        );
        assert_eq!(
            actual.sizes[1] as u64 - other_b,
            expected.sizes[1] as u64 - expected_other_b,
            "байти B, буфер {buffer}"
        );
        // Шифротекст різний, бо різні ефемерні ключі Noise: заміна на рівність означала б витік зерна.
        assert_ne!(pipe_bytes[0], sans_io_bytes[0], "буфер {buffer}");
        assert_ne!(pipe_bytes[1], sans_io_bytes[1], "буфер {buffer}");
    }
}

/// Перевірка самої звірки: початковий стан справді однаковий, і зміна сценарію її ламає.
#[test]
fn comparison_notices_a_different_meeting() {
    let (expected, _) = run_sans_io("control");
    let (mut a, mut b) = scenario("control");
    b.send(&a.id(), b"one more", NOW + 5);
    let mut sent = [Vec::new(), Vec::new()];
    let reports = meet_recorded(&mut a, &mut b, AT, STREAM, &mut sent);
    assert_ne!(reports.0, expected.reports.0);
    assert_ne!(state_of(&a), expected.state[0]);
}

#[test]
fn message_crosses_the_pipe_and_comes_back_as_a_proof() {
    let (mut a, mut b) = (party("cross a"), party("cross b"));
    befriend(&mut a, &mut b);
    let id = a.send(&b.id(), "через pipe".as_bytes(), NOW);
    let (report_a, report_b) = pipe_pair(&mut a, &mut b, NOW + 60);
    assert_eq!(report_a.outcome, Some(Outcome::Completed));
    assert_eq!(report_b.outcome, Some(Outcome::Completed));
    assert_eq!(b.bodies(), ["через pipe".as_bytes()]);
    assert_eq!(report_b.received[0].bundle_id, id);

    let (report_a, _) = pipe_pair(&mut a, &mut b, NOW + 120);
    assert_eq!(report_a.own_acked, [id]);
    assert!(!a.holds(&id));
}

/// Зустріч двох наявних вузлів без завдань: обидва майбутні опитуються по черзі.
fn pipe_pair(a: &mut Party, b: &mut Party, now: u64) -> (MeetingReport, MeetingReport) {
    let label_a = a.node.ephemeral_id(now, &mut a.rng);
    let label_b = b.node.ephemeral_id(now, &mut b.rng);
    let (side_a, side_b) = tokio::io::duplex(4_096);
    let mut config_a = config(Role::Initiator, label_b);
    config_a.now = now;
    let mut config_b = config(Role::Responder, label_a);
    config_b.now = now;
    let reports = runtime().block_on(async {
        let mut left = core::pin::pin!(run_meeting(&mut a.node, side_a, config_a, &mut a.rng));
        let mut right = core::pin::pin!(run_meeting(&mut b.node, side_b, config_b, &mut b.rng));
        let (mut done_left, mut done_right) = (None, None);
        std::future::poll_fn(|cx| {
            if done_left.is_none()
                && let Poll::Ready(report) = left.as_mut().poll(cx)
            {
                done_left = Some(report.unwrap());
            }
            if done_right.is_none()
                && let Poll::Ready(report) = right.as_mut().poll(cx)
            {
                done_right = Some(report.unwrap());
            }
            if done_left.is_some() && done_right.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        (done_left.unwrap(), done_right.unwrap())
    });
    a.assert_consistent();
    b.assert_consistent();
    reports
}

fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

/// Потік, що ламається після заданої кількості записаних байтів: обрив посеред зустрічі.
struct Cut<S> {
    inner: S,
    left: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Cut<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Cut<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.left == 0 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let len = buf.len().min(self.left);
        let result = Pin::new(&mut self.inner).poll_write(cx, &buf[..len]);
        if let Poll::Ready(Ok(written)) = result {
            self.left -= written;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Обрив на кожній фазі: від рукостискання до середини bundle. Обидва вузли бачать втрату лінка,
/// сховища цілі, а наступна зустріч доводить доставку до кінця.
#[test]
fn link_cut_at_any_point_is_a_lost_link_and_the_next_meeting_finishes() {
    for cut in [0usize, 40, 1_500, 4_000, 9_000] {
        let (mut a, mut b) = (
            party(&format!("cut a {cut}")),
            party(&format!("cut b {cut}")),
        );
        befriend(&mut a, &mut b);
        let id = b.send(&a.id(), &[1; 6_000], NOW);
        let label_a = a.node.ephemeral_id(NOW, &mut a.rng);
        let label_b = b.node.ephemeral_id(NOW, &mut b.rng);
        let (side_a, side_b) = tokio::io::duplex(4_096);
        let (a_back, b_back, report_a, report_b) = runtime().block_on(async move {
            let task_a = tokio::spawn(async move {
                let report = run_meeting(
                    &mut a.node,
                    side_a,
                    config(Role::Initiator, label_b),
                    &mut a.rng,
                )
                .await
                .unwrap();
                (a, report)
            });
            let task_b = tokio::spawn(async move {
                let stream = Cut {
                    inner: side_b,
                    left: cut,
                };
                let report = run_meeting(
                    &mut b.node,
                    stream,
                    config(Role::Responder, label_a),
                    &mut b.rng,
                )
                .await
                .unwrap();
                (b, report)
            });
            let (a, report_a) = task_a.await.unwrap();
            let (b, report_b) = task_b.await.unwrap();
            (a, b, report_a, report_b)
        });
        let (mut a, mut b) = (a_back, b_back);
        assert_eq!(report_b.outcome, Some(Outcome::LinkLost), "B, обрив {cut}");
        assert_ne!(report_a.outcome, Some(Outcome::Completed), "A, обрив {cut}");
        a.assert_consistent();
        b.assert_consistent();
        assert!(a.bodies().is_empty(), "обрив {cut}");
        assert!(b.holds(&id));

        meet_recorded(
            &mut a,
            &mut b,
            NOW + 60,
            STREAM,
            &mut [Vec::new(), Vec::new()],
        );
        assert_eq!(a.bodies(), [vec![1; 6_000]], "обрив {cut}");
    }
}

/// Співрозмовник закриває потік одразу: втрата лінка ще до рукостискання.
#[test]
fn peer_that_hangs_up_at_once_is_a_lost_link() {
    let mut a = party("hangup a");
    let report = runtime().block_on(async {
        let (side_a, side_b) = tokio::io::duplex(1 << 16);
        drop(side_b);
        run_meeting(
            &mut a.node,
            side_a,
            config(Role::Initiator, PeerLabel([1; 16])),
            &mut a.rng,
        )
        .await
        .unwrap()
    });
    assert_eq!(report.outcome, Some(Outcome::LinkLost));
    a.assert_consistent();
}

/// Співрозмовник закриває свій бік і далі читає: кінець потоку є втратою лінка, хоч запис і вдається.
#[test]
fn peer_that_closes_its_side_is_a_lost_link() {
    let mut a = party("half a");
    let report = runtime().block_on(async {
        let (side_a, mut side_b) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            side_b.shutdown().await.unwrap();
            let mut rest = Vec::new();
            let _ = side_b.read_to_end(&mut rest).await;
        });
        let report = run_meeting(
            &mut a.node,
            side_a,
            config(Role::Initiator, PeerLabel([1; 16])),
            &mut a.rng,
        )
        .await
        .unwrap();
        peer.await.unwrap();
        report
    });
    assert_eq!(report.outcome, Some(Outcome::LinkLost));
    a.assert_consistent();
}

/// Співрозмовник тримає потік відкритим і мовчить: сесія закривається за часом, а не висить.
#[test]
fn silent_peer_times_out() {
    let mut a = party("silent a");
    let report = paused_runtime().block_on(async {
        let (side_a, side_b) = tokio::io::duplex(1 << 16);
        let report = run_meeting(
            &mut a.node,
            side_a,
            config(Role::Initiator, PeerLabel([1; 16])),
            &mut a.rng,
        )
        .await
        .unwrap();
        drop(side_b);
        report
    });
    assert_eq!(report.outcome, Some(Outcome::TimedOut));
    a.assert_consistent();
}

/// Співрозмовник не читає, і буфер потоку заповнено: закрита сесія не чекає на потік без кінця.
#[test]
fn peer_that_stops_reading_does_not_hang_the_node() {
    let mut a = party("stuck a");
    let started = paused_runtime().block_on(async {
        let started = tokio::time::Instant::now();
        let (side_a, side_b) = tokio::io::duplex(1);
        let report = run_meeting(
            &mut a.node,
            side_a,
            config(Role::Initiator, PeerLabel([1; 16])),
            &mut a.rng,
        )
        .await
        .unwrap();
        assert_eq!(report.outcome, Some(Outcome::TimedOut));
        drop(side_b);
        started.elapsed()
    });
    assert!(started < Duration::from_secs(DAY), "{started:?}");
    a.assert_consistent();
}

/// Сміття замість рукостискання закриває сесію, а не валить вузол.
#[test]
fn garbage_on_the_stream_closes_the_session() {
    let mut a = party("garbage a");
    let report = runtime().block_on(async {
        let (side_a, mut side_b) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut sink = [0; 32];
            side_b.read_exact(&mut sink).await.unwrap();
            // Префікс довжини 16 і випадкові байти: Noise не прочитає таке повідомлення.
            side_b.write_all(&[0, 16]).await.unwrap();
            side_b.write_all(&[0xee; 16]).await.unwrap();
            let mut rest = Vec::new();
            let _ = side_b.read_to_end(&mut rest).await;
        });
        let report = run_meeting(
            &mut a.node,
            side_a,
            config(Role::Initiator, PeerLabel([1; 16])),
            &mut a.rng,
        )
        .await
        .unwrap();
        peer.await.unwrap();
        report
    });
    assert_eq!(report.outcome, Some(Outcome::Malformed));
    a.assert_consistent();
}

/// Зустріч двох вузлів сценарію з заданими `transport_id`; повертає звіти й скільки разів кожен бік подав
/// сигнал завершеного рукостискання.
fn watched_pair(name: &str, transport: [u16; 2]) -> ([MeetingReport; 2], [usize; 2]) {
    let (mut a, mut b) = scenario(name);
    let label_a = a.node.ephemeral_id(AT, &mut a.rng);
    let label_b = b.node.ephemeral_id(AT, &mut b.rng);
    let (side_a, side_b) = tokio::io::duplex(1 << 16);
    let with = |config: PipeConfig, transport_id| PipeConfig {
        transport_id,
        ..config
    };
    let (config_a, config_b) = (
        with(config(Role::Initiator, label_b), transport[0]),
        with(config(Role::Responder, label_a), transport[1]),
    );
    runtime().block_on(async move {
        let task_a = tokio::spawn(async move {
            let mut signals = 0;
            let report = run_meeting_watched(&mut a.node, side_a, config_a, &mut a.rng, || {
                signals += 1;
            })
            .await
            .unwrap();
            (report, signals)
        });
        let task_b = tokio::spawn(async move {
            let mut signals = 0;
            let report = run_meeting_watched(&mut b.node, side_b, config_b, &mut b.rng, || {
                signals += 1;
            })
            .await
            .unwrap();
            (report, signals)
        });
        let (report_a, signals_a) = task_a.await.unwrap();
        let (report_b, signals_b) = task_b.await.unwrap();
        ([report_a, report_b], [signals_a, signals_b])
    })
}

/// Сигнал завершеного рукостискання (ADR-0069) подається рівно один раз на кожному боці успішної
/// зустрічі.
#[test]
fn handshake_signal_is_given_once_per_side() {
    let (reports, signals) = watched_pair("signal", [1, 1]);
    assert_eq!(reports[0].outcome, Some(Outcome::Completed));
    assert_eq!(reports[1].outcome, Some(Outcome::Completed));
    assert_eq!(signals, [1, 1]);
}

/// `transport_id` входить до `prologue` Noise: сторони різних транспортів не зустрічаються, і сигналу
/// завершеного рукостискання немає.
#[test]
fn different_transport_ids_do_not_meet() {
    let (reports, signals) = watched_pair("transport id", [1, 0]);
    for report in &reports {
        assert_ne!(
            report.outcome,
            Some(Outcome::Completed),
            "{:?}",
            report.outcome
        );
        assert!(report.received.is_empty());
    }
    assert_eq!(signals, [0, 0]);
}
