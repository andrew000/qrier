//! Цикл вузла над будь-яким [`Transport`]. Переїхав із `qrier-cli` разом із `Node` (`docs/plan-core.md`,
//! вимоги 25, 28, 30).
//!
//! Правила (рішення власника 2026-11-10, `docs/plan-transport-lan.md`):
//! - знайденого співрозмовника вузол кличе сам, якщо [`dials_first`]: з двох, що анонсуються, — той, у
//!   кого менший `ephemeral_id`; пасивний — завжди;
//! - повторна зустріч з тим самим `ephemeral_id` — не частіше ніж раз на `remeet` (типово 900 с, як
//!   `remeet_every_s` у симуляторі). Раніше — після нового власного повідомлення; у `qrier-cli` такого
//!   не буває, бо профіль тримає один процес, і надіслати можна лише до запуску;
//! - вхідне з'єднання приймається завжди, одна зустріч за раз;
//! - ротація ключа лінка (15 хв) дає новий `ephemeral_id`, і транспорт анонсується наново.
//!
//! ```
//! use qrier_core::run::{REMEET, link_caps};
//! use qrier_transport::{Framing, LinkClass, LinkInfo, Role};
//!
//! assert_eq!(REMEET.as_secs(), 900);
//! let info = LinkInfo { framing: Framing::Stream, class: LinkClass::High, transport_id: 1, role: Role::Dialer };
//! let (class, role) = link_caps(&info).unwrap();
//! assert_eq!(class, qrier_sync::LinkClass::High);
//! assert_eq!(role, qrier_sync::Role::Initiator);
//! ```

use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use qrier_store::PeerLabel;
use qrier_transport::{
    Ephemeral, Framing, LinkInfo, LinkIo, PeerAddr, Presence, Transport, TransportEvent,
    dials_first,
};
use rand_core::CryptoRng;
use tokio::time::{Instant, sleep};

use crate::error::NodeError;
use crate::node::{MeetingReport, Node};
use crate::pipe::{PipeConfig, run_meeting_watched};

/// Помилка циклу.
#[derive(Debug)]
pub enum RunError {
    /// Вузол.
    Node(NodeError),
    /// Транспорт закрився або не прийняв нову ідентичність.
    Transport(qrier_transport::TransportError),
    /// Запис звіту.
    Io(std::io::Error),
}

impl core::fmt::Display for RunError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Node(error) => write!(f, "{error}"),
            Self::Transport(error) => write!(f, "транспорт: {error}"),
            Self::Io(error) => write!(f, "введення або виведення: {error}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<NodeError> for RunError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<qrier_transport::TransportError> for RunError {
    fn from(error: qrier_transport::TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<std::io::Error> for RunError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Байти малими шістнадцятковими цифрами.
fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Типовий проміжок між зустрічами з тим самим співрозмовником.
pub const REMEET: Duration = Duration::from_secs(900);
/// Скільки чекати на подію транспорту, перш ніж перевірити ротацію й черговість.
const IDLE_WAIT: Duration = Duration::from_secs(1);

/// Умови циклу.
#[derive(Clone, Copy, Debug)]
pub struct LanConfig {
    /// Анонс чи пасивний режим.
    pub presence: Presence,
    /// Проміжок між зустрічами з тим самим співрозмовником.
    pub remeet: Duration,
    /// Скільки працювати; `None` — без кінця.
    pub run_for: Option<Duration>,
    /// Час Unix на початку, секунди.
    pub started_unix: u64,
}

/// Клас лінка й роль `qrier-sync` для лінка транспорту. Лінк без потоку цикл `pipe` не веде: `None`.
#[must_use]
pub fn link_caps(info: &LinkInfo) -> Option<(qrier_sync::LinkClass, qrier_sync::Role)> {
    if info.framing != Framing::Stream {
        return None;
    }
    let class = match info.class {
        qrier_transport::LinkClass::High => qrier_sync::LinkClass::High,
        qrier_transport::LinkClass::Low { contact_bytes } => {
            qrier_sync::LinkClass::Low { contact_bytes }
        }
    };
    let role = match info.role {
        qrier_transport::Role::Dialer => qrier_sync::Role::Initiator,
        qrier_transport::Role::Listener => qrier_sync::Role::Responder,
    };
    Some((class, role))
}

/// Знайдені співрозмовники і коли з кожним востаннє почато зустріч.
#[derive(Debug, Default)]
struct Peers {
    seen: BTreeMap<Ephemeral, PeerAddr>,
    met: BTreeMap<Ephemeral, Instant>,
}

impl Peers {
    /// Кого кликати зараз.
    fn due(
        &self,
        own: &Ephemeral,
        presence: Presence,
        remeet: Duration,
    ) -> Vec<(Ephemeral, PeerAddr)> {
        self.seen
            .iter()
            .filter(|(peer, _)| dials_first(own, peer, presence))
            .filter(|(peer, _)| self.met.get(*peer).is_none_or(|at| at.elapsed() >= remeet))
            .map(|(peer, addr)| (*peer, addr.clone()))
            .collect()
    }
}

/// Веде вузол на транспорті, доки не мине `run_for`. Кожну зустріч записує рядком у `out`.
///
/// # Помилки
///
/// [`RunError::Transport`], якщо транспорт закрився або не прийняв нову ідентичність; помилки вузла.
/// Невдале з'єднання з одним співрозмовником лише записується.
pub async fn serve<T, R>(
    node: &mut Node,
    transport: &mut T,
    config: LanConfig,
    out: &mut dyn Write,
    rng: &mut R,
) -> Result<(), RunError>
where
    T: Transport,
    R: CryptoRng + ?Sized,
{
    let started = Instant::now();
    let now = |at: Instant| config.started_unix + at.duration_since(started).as_secs();
    let mut own = node.ephemeral_id(now(started), rng).0;
    transport.set_presence(config.presence)?;
    transport.set_identity(own)?;
    let mut peers = Peers::default();
    loop {
        if config
            .run_for
            .is_some_and(|limit| started.elapsed() >= limit)
        {
            return Ok(());
        }
        let current = node.ephemeral_id(now(Instant::now()), rng).0;
        if current != own {
            own = current;
            transport.set_identity(own)?;
        }
        for (peer, addr) in peers.due(&own, config.presence, config.remeet) {
            peers.met.insert(peer, Instant::now());
            match transport.connect(&addr).await {
                Ok(link) => {
                    meet(node, link, Some(peer), now(Instant::now()), out, rng).await?;
                }
                Err(error) => writeln!(out, "connect {} failed: {error}", hex(&peer))?,
            }
        }
        let event = tokio::select! {
            event = transport.next_event() => Some(event?),
            () = sleep(IDLE_WAIT) => None,
        };
        match event {
            Some(TransportEvent::PeerSeen { addr, ephemeral }) => {
                if peers.seen.insert(ephemeral, addr).is_none() {
                    writeln!(out, "seen {}", hex(&ephemeral))?;
                }
            }
            Some(TransportEvent::PeerGone { ephemeral }) => {
                if peers.seen.remove(&ephemeral).is_some() {
                    writeln!(out, "gone {}", hex(&ephemeral))?;
                }
            }
            Some(TransportEvent::Incoming(link)) => {
                let peer = link.peer();
                if let Some(peer) = peer {
                    peers.met.insert(peer, Instant::now());
                }
                meet(node, link, peer, now(Instant::now()), out, rng).await?;
            }
            None => {}
        }
    }
}

/// Одна зустріч на лінку. Співрозмовник без відомого `ephemeral_id` (вхідний від пасивного вузла)
/// дістає випадкову мітку: сховище лічить квоти чужого за міткою, а зв'язувати його нема з чим.
async fn meet<R: CryptoRng + ?Sized>(
    node: &mut Node,
    link: Box<dyn LinkIo>,
    peer: Option<Ephemeral>,
    now: u64,
    out: &mut dyn Write,
    rng: &mut R,
) -> Result<(), RunError> {
    let info = link.info();
    let Some((class, role)) = link_caps(&info) else {
        writeln!(out, "link without a stream is not supported")?;
        return Ok(());
    };
    let label = PeerLabel(peer.unwrap_or_else(|| {
        let mut label = [0; 16];
        rng.fill_bytes(&mut label);
        label
    }));
    let signal = link.handshake_signal();
    let config = PipeConfig {
        role,
        class,
        peer: label,
        now,
        transport_id: info.transport_id,
    };
    let report = run_meeting_watched(node, link, config, rng, || signal.done()).await?;
    write_meeting(out, &label, role, &report)
}

fn write_meeting(
    out: &mut dyn Write,
    label: &PeerLabel,
    role: qrier_sync::Role,
    report: &MeetingReport,
) -> Result<(), RunError> {
    writeln!(
        out,
        "meeting {} {role:?} outcome {:?} received {} acked {}",
        hex(&label.0),
        report.outcome,
        report.received.len(),
        report.own_acked.len(),
    )?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(byte: u8) -> PeerAddr {
        PeerAddr::new(1, vec![byte])
    }

    #[test]
    fn due_peers_follow_the_dial_rule_and_the_remeet_interval() {
        let own = [0x50; 16];
        let mut peers = Peers::default();
        peers.seen.insert([0x60; 16], addr(1));
        peers.seen.insert([0x40; 16], addr(2));
        let due = peers.due(&own, Presence::Announce, REMEET);
        assert_eq!(
            due,
            vec![([0x60; 16], addr(1))],
            "кличе лише більший `ephemeral_id`"
        );
        assert_eq!(
            peers.due(&own, Presence::Passive, REMEET).len(),
            2,
            "пасивний кличе всіх"
        );
        peers.met.insert([0x60; 16], Instant::now());
        assert!(
            peers.due(&own, Presence::Announce, REMEET).is_empty(),
            "щойно зустрілися"
        );
        assert_eq!(
            peers.due(&own, Presence::Announce, Duration::ZERO).len(),
            1,
            "минув проміжок"
        );
    }

    #[test]
    fn frames_links_are_not_driven_by_the_stream_loop() {
        let info = LinkInfo {
            framing: Framing::Frames { mtu: 244 },
            class: qrier_transport::LinkClass::Low { contact_bytes: 100 },
            transport_id: 9,
            role: qrier_transport::Role::Listener,
        };
        assert_eq!(link_caps(&info), None);
        let stream = LinkInfo {
            framing: Framing::Stream,
            ..info
        };
        assert_eq!(
            link_caps(&stream),
            Some((
                qrier_sync::LinkClass::Low { contact_bytes: 100 },
                qrier_sync::Role::Responder
            ))
        );
        let dialed = LinkInfo {
            role: qrier_transport::Role::Dialer,
            ..stream
        };
        assert_eq!(
            link_caps(&dialed).map(|caps| caps.1),
            Some(qrier_sync::Role::Initiator)
        );
    }
}
