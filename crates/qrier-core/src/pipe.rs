//! Зустріч через потік `tokio`. На етапі 0 єдиний транспорт є `tokio::io::duplex`; трейту транспорту тут
//! немає навмисно (`AGENTS.md` §1), а цикл приймає будь-який потік байтів.
//!
//! Читання і запис чекаються одночасно. Послідовний `write_all` тут дав би взаємне блокування: обидві
//! сторони пишуть bundle у заповнені буфери, і ніхто не читає.
//!
//! ```
//! use qrier_core::pipe::{READ_LEN, ROOM, TICK};
//!
//! assert!(ROOM <= READ_LEN);
//! assert_eq!(TICK.as_millis(), 250);
//! ```

use core::pin::{Pin, pin};
use core::task::Poll;
use core::time::Duration;
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, Ordering};

use qrier_store::PeerLabel;
use qrier_sync::{Framing, LinkCaps, LinkClass, Role, Stage};
use rand_core::CryptoRng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep_until, timeout};

use crate::error::NodeError;
use crate::node::{MeetingConfig, MeetingReport, Node};

/// Скільки байтів забирати із сесії за раз.
pub const ROOM: usize = 16 * 1024;
/// Скільки байтів читати з потоку за раз.
pub const READ_LEN: usize = 16 * 1024;
/// Як часто сесія дізнається про хід часу: межі простою становлять секунди.
pub const TICK: Duration = Duration::from_millis(250);
/// Скільки чекати, поки потік забере останні байти вже закритої сесії.
pub const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Умови зустрічі через потік. Кадрів тут немає: потік не зберігає їхніх меж.
#[derive(Clone, Copy, Debug)]
pub struct PipeConfig {
    /// Роль на лінку.
    pub role: Role,
    /// Клас лінка.
    pub class: LinkClass,
    /// Мітка співрозмовника.
    pub peer: PeerLabel,
    /// Час Unix, секунди.
    pub now: u64,
    /// Ідентифікатор транспорту для `prologue` Noise: 0 — потік у пам'яті, 1 — LAN (ADR-0069).
    pub transport_id: u16,
}

/// Що сталося на потоці.
enum Io {
    Wrote(usize),
    Read(usize),
    Closed,
    Tick,
}

/// Чекає першу подію: запис, читання або хід часу. Порядок сталий, щоб за однакової готовності
/// виконання не залежало від випадку.
async fn next_io<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    pending: &[u8],
    buffer: &mut [u8],
    deadline: Instant,
) -> Io {
    let mut sleep = pin!(sleep_until(deadline));
    poll_fn(|cx| {
        if !pending.is_empty() {
            match Pin::new(&mut *stream).poll_write(cx, pending) {
                Poll::Ready(Ok(0) | Err(_)) => return Poll::Ready(Io::Closed),
                Poll::Ready(Ok(written)) => return Poll::Ready(Io::Wrote(written)),
                Poll::Pending => {}
            }
        }
        let mut read = ReadBuf::new(buffer);
        match Pin::new(&mut *stream).poll_read(cx, &mut read) {
            Poll::Ready(Err(_)) => return Poll::Ready(Io::Closed),
            Poll::Ready(Ok(())) => {
                let filled = read.filled().len();
                return Poll::Ready(if filled == 0 {
                    Io::Closed
                } else {
                    Io::Read(filled)
                });
            }
            Poll::Pending => {}
        }
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Io::Tick),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// Веде зустріч через потік до кінця. Кінець потоку чи його помилка є для сесії втратою лінка: записане
/// лишається чинним. Команди сховища виконуються прямо тут: у вузла одна зустріч за раз, а винесення в
/// окреме завдання належить `qrier-core` (`docs/plan-core.md`, вимога 25).
///
/// # Помилки
///
/// Як [`Node::begin_meeting`] і [`Node::finish_meeting`]; [`NodeError::Sync`], лише якщо порушено порядок
/// викликів.
pub async fn run_meeting<S, R>(
    node: &mut Node,
    stream: S,
    config: PipeConfig,
    rng: &mut R,
) -> Result<MeetingReport, NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
{
    run_meeting_watched(node, stream, config, rng, || {}).await
}

/// Те саме, що [`run_meeting`], але `on_handshake` викликається один раз, щойно сесія пройшла
/// рукостискання Noise: транспорт знімає з вхідного лінка обмеження незавершеного з'єднання
/// (ADR-0069).
///
/// # Помилки
///
/// Як [`run_meeting`].
pub async fn run_meeting_watched<S, R, F>(
    node: &mut Node,
    stream: S,
    config: PipeConfig,
    rng: &mut R,
    on_handshake: F,
) -> Result<MeetingReport, NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
    F: FnMut(),
{
    run_meeting_abortable(
        node,
        stream,
        config,
        rng,
        on_handshake,
        &AtomicBool::new(false),
    )
    .await
}

/// Те саме, що [`run_meeting_watched`], але `abort` обриває лінк ззовні: щойно прапорець піднято, зустріч
/// іде шляхом втраченого лінка (`on_link_lost`), не пізніше ніж за [`TICK`]. Так цикл вузла віддає
/// власне з'єднання, коли співрозмовник подзвонив одночасно (ADR-0083): до кінця рукостискання це не
/// порушення.
///
/// # Помилки
///
/// Як [`run_meeting`].
pub async fn run_meeting_abortable<S, R, F>(
    node: &mut Node,
    mut stream: S,
    config: PipeConfig,
    rng: &mut R,
    mut on_handshake: F,
    abort: &AtomicBool,
) -> Result<MeetingReport, NodeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRng + ?Sized,
    F: FnMut(),
{
    let mut meeting = node.begin_meeting(MeetingConfig {
        role: config.role,
        caps: LinkCaps {
            framing: Framing::Stream,
            class: config.class,
            transport_id: config.transport_id,
        },
        peer: config.peer,
        now: config.now,
        now_ms: 0,
    })?;
    let started = Instant::now();
    let mut next_tick = started + TICK;
    let mut buffer = vec![0; READ_LEN];
    let mut pending: Vec<u8> = Vec::new();
    let mut offset = 0;
    let mut link_open = true;
    let mut closed_at = None;
    let mut handshake_signalled = false;

    loop {
        node.pump(&mut meeting, rng)?;
        if !handshake_signalled && !matches!(meeting.stage(), Stage::Handshake | Stage::Closed) {
            handshake_signalled = true;
            on_handshake();
        }
        if offset == pending.len() {
            pending = meeting.poll_transmit(ROOM).unwrap_or_default();
            offset = 0;
        }
        if pending.is_empty() && meeting.is_closed() {
            break;
        }
        if meeting.is_closed() {
            // Сесія вже закрита, а потік не забирає останні байти: співрозмовник міг зникнути мовчки.
            let at = *closed_at.get_or_insert_with(Instant::now);
            if at.elapsed() >= CLOSE_GRACE {
                break;
            }
        }
        if link_open && abort.load(Ordering::Relaxed) {
            link_open = false;
            pending.clear();
            offset = 0;
            meeting.on_link_lost(rng)?;
            continue;
        }
        if !link_open {
            sleep_until(next_tick).await;
            next_tick += TICK;
            meeting.on_tick(elapsed_ms(started), rng)?;
            continue;
        }
        match next_io(&mut stream, &pending[offset..], &mut buffer, next_tick).await {
            Io::Wrote(written) => offset += written,
            Io::Read(read) => meeting.on_link(&buffer[..read], rng)?,
            Io::Closed => {
                link_open = false;
                pending.clear();
                offset = 0;
                meeting.on_link_lost(rng)?;
            }
            Io::Tick => {
                next_tick = Instant::now() + TICK;
                meeting.on_tick(elapsed_ms(started), rng)?;
            }
        }
    }
    if link_open {
        // Кінець потоку каже співрозмовнику, що більше байтів не буде. Відмова тут нічого не змінює.
        let _ = timeout(CLOSE_GRACE, stream.shutdown()).await;
    }
    node.finish_meeting(meeting, config.now)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
