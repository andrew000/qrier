//! LAN-транспорт Qrier: дискавері mDNS (`_qrier._tcp.local.`) і лінки TCP (ADR-0069).
//!
//! Анонс містить лише `ephemeral_id` (ім'я екземпляра й хоста) і `v=1`. Порт TCP випадковий і новий на
//! кожну ротацію `ephemeral_id`. Вхідне з'єднання вважається незавершеним, доки цикл зустрічі не подасть
//! [`qrier_transport::HandshakeSignal`]: незавершених одночасно не більше за [`Limits::pending`], і
//! кожне закривається через [`Limits::handshake_timeout`]. TCP нічого не шифрує й не автентифікує: це
//! робить Noise усередині. Правила описано в `docs/crates/qrier-transport-lan.md` і
//! `docs/protocol/lan.md`.
//!
//! ```
//! use qrier_transport_lan::{SERVICE_TYPE, TRANSPORT_ID, full_name, parse_full_name};
//!
//! assert_eq!(SERVICE_TYPE, "_qrier._tcp.local.");
//! assert_eq!(TRANSPORT_ID, 1);
//! let ephemeral = [0xab; 16];
//! assert_eq!(parse_full_name(&full_name(&ephemeral)), Some(ephemeral));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod addr;
mod admit;
mod announce;
mod link;

use core::future::Future;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use qrier_transport::{
    Ephemeral, LinkIo, PeerAddr, Presence, Transport, TransportError, TransportEvent,
};
use tokio::net::{TcpListener, TcpStream};

pub use addr::{MAX_ADDRS, decode, encode};
use admit::{Admission, AdmitLimits};
pub use admit::{MAX_TRACKED_ADDRS, RATE_WINDOW};
pub use announce::{
    SERVICE_TYPE, VERSION, VERSION_KEY, full_name, host_name, instance_name, parse_full_name,
    version_matches,
};
use link::{PendingCount, TcpLink};

/// `transport_id` LAN у `prologue` Noise (`protocol/sync.md`).
pub const TRANSPORT_ID: u16 = 1;
/// Межа від прийняття до кінця рукостискання: та сама, що `handshake_timeout` `qrier-sync` для `High`.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Скільки вхідних з'єднань може одночасно чекати рукостискання.
pub const PENDING_LIMIT: usize = 4;
/// Скільки чекати на з'єднання з однією адресою.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Скільки вхідних лінків відкрито разом, зокрема після рукостискання.
pub const OPEN_LIMIT: usize = 8;
/// Скільки вхідних лінків відкрито з однієї IP-адреси.
pub const PER_ADDR_OPEN: usize = 1;
/// Скільки нових з'єднань з однієї IP-адреси за [`RATE_WINDOW`], разом із відхиленими.
pub const PER_ADDR_PER_MINUTE: usize = 6;

/// Межі транспорту.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Скільки вхідних з'єднань одночасно чекає рукостискання.
    pub pending: usize,
    /// Скільки чекати кінця рукостискання.
    pub handshake_timeout: Duration,
    /// Скільки чекати на з'єднання з однією адресою.
    pub connect_timeout: Duration,
    /// Скільки вхідних лінків відкрито разом.
    pub open: usize,
    /// Скільки вхідних лінків відкрито з однієї IP-адреси.
    pub per_addr_open: usize,
    /// Скільки нових з'єднань з однієї IP-адреси за [`RATE_WINDOW`], разом із відхиленими.
    pub per_addr_per_minute: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            pending: PENDING_LIMIT,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            connect_timeout: CONNECT_TIMEOUT,
            open: OPEN_LIMIT,
            per_addr_open: PER_ADDR_OPEN,
            per_addr_per_minute: PER_ADDR_PER_MINUTE,
        }
    }
}

/// LAN-транспорт.
pub struct LanTransport {
    daemon: ServiceDaemon,
    browse: mdns_sd::Receiver<ServiceEvent>,
    listener: Option<TcpListener>,
    ephemeral: Option<Ephemeral>,
    presence: Presence,
    registered: Option<String>,
    /// Адреси знайдених вузлів: вхідному лінку з такої адреси транспорт дає `peer`.
    known: BTreeMap<IpAddr, Ephemeral>,
    pending: Arc<PendingCount>,
    admission: Arc<Admission>,
    limits: Limits,
}

impl LanTransport {
    /// Запускає mDNS і перегляд служби. Анонсу й прослуховування ще немає: їх вмикає
    /// [`Transport::set_identity`] за [`Presence::Announce`].
    ///
    /// # Помилки
    ///
    /// [`TransportError::Discovery`], якщо mDNS не запустився.
    pub fn new(presence: Presence, limits: Limits) -> Result<Self, TransportError> {
        let daemon = ServiceDaemon::new().map_err(discovery)?;
        let browse = daemon.browse(SERVICE_TYPE).map_err(discovery)?;
        Ok(Self {
            daemon,
            browse,
            listener: None,
            ephemeral: None,
            presence,
            registered: None,
            known: BTreeMap::new(),
            pending: Arc::new(PendingCount::default()),
            admission: Arc::new(Admission::default()),
            limits,
        })
    }

    /// Порт прослуховування, якщо вузол анонсується.
    #[must_use]
    pub fn local_port(&self) -> Option<u16> {
        self.listener
            .as_ref()
            .and_then(|listener| listener.local_addr().ok())
            .map(|addr| addr.port())
    }

    /// Скільки вхідних з'єднань зараз чекає рукостискання.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.taken()
    }

    /// Скільки вхідних лінків зараз відкрито.
    #[must_use]
    pub fn open(&self) -> usize {
        self.admission.open()
    }

    /// Знімає анонс і закриває прослуховування.
    fn withdraw(&mut self) {
        if let Some(full) = self.registered.take() {
            // Відмова тут лише залишить запис до кінця його TTL у кеші сусідів.
            let _ = self.daemon.unregister(&full);
        }
        self.listener = None;
    }

    /// Новий порт і новий анонс для поточного `ephemeral_id`.
    fn announce(&mut self) -> Result<(), TransportError> {
        self.withdraw();
        let Some(ephemeral) = self.ephemeral else {
            return Ok(());
        };
        if self.presence == Presence::Passive {
            return Ok(());
        }
        let std_listener =
            std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        let port = listener.local_addr()?.port();
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &instance_name(&ephemeral),
            &host_name(&ephemeral),
            "",
            port,
            &[(VERSION_KEY, VERSION)][..],
        )
        .map_err(discovery)?
        .enable_addr_auto();
        self.daemon.register(info).map_err(discovery)?;
        self.registered = Some(full_name(&ephemeral));
        self.listener = Some(listener);
        Ok(())
    }

    /// Подія з анонсу, якщо він наш і чужий для цього вузла.
    fn on_service(&mut self, event: ServiceEvent) -> Option<TransportEvent> {
        match event {
            ServiceEvent::ServiceResolved(service) => self.on_resolved(&service),
            ServiceEvent::ServiceRemoved(_, full) => {
                let ephemeral = parse_full_name(&full)?;
                self.known.retain(|_, known| *known != ephemeral);
                Some(TransportEvent::PeerGone { ephemeral })
            }
            _ => None,
        }
    }

    fn on_resolved(&mut self, service: &ResolvedService) -> Option<TransportEvent> {
        let ephemeral = parse_full_name(service.get_fullname())?;
        if Some(ephemeral) == self.ephemeral
            || !version_matches(service.get_property_val_str(VERSION_KEY))
            || service.get_port() == 0
        {
            return None;
        }
        let ips: Vec<IpAddr> = service
            .get_addresses()
            .iter()
            .map(mdns_sd::ScopedIp::to_ip_addr)
            .filter(|ip| addr::usable(*ip))
            .collect();
        let sockets: Vec<SocketAddr> = service
            .get_addresses()
            .iter()
            .filter(|ip| addr::usable(ip.to_ip_addr()))
            .map(|ip| socket_of(ip, service.get_port()))
            .collect();
        if sockets.is_empty() {
            return None;
        }
        for ip in ips {
            self.known.insert(ip, ephemeral);
        }
        Some(TransportEvent::PeerSeen {
            addr: encode(&sockets),
            ephemeral,
        })
    }

    /// Вхідне з'єднання: допуск за адресою й загальною кількістю, місце незавершеного або відмова.
    /// Відмова закриває сокет одразу, до читання байтів: знищення потоку закриває сокет.
    fn on_accept(&self, stream: TcpStream, from: SocketAddr) -> Option<TransportEvent> {
        let admit = AdmitLimits {
            open: self.limits.open,
            per_addr_open: self.limits.per_addr_open,
            per_addr_per_window: self.limits.per_addr_per_minute,
        };
        let open = self
            .admission
            .admit(from.ip(), std::time::Instant::now(), admit)
            .ok()?;
        let slot = self.pending.try_take(self.limits.pending)?;
        let _ = stream.set_nodelay(true);
        let peer = self.known.get(&from.ip()).copied();
        TcpLink::accepted(stream, peer, slot, open, self.limits.handshake_timeout)
            .ok()
            .map(|link| TransportEvent::Incoming(Box::new(link)))
    }
}

impl Drop for LanTransport {
    fn drop(&mut self) {
        self.withdraw();
        let _ = self.daemon.shutdown();
    }
}

fn socket_of(ip: &mdns_sd::ScopedIp, port: u16) -> SocketAddr {
    match ip {
        mdns_sd::ScopedIp::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(
            *v6.addr(),
            port,
            0,
            v6.scope_id().index,
        )),
        other => SocketAddr::new(other.to_ip_addr(), port),
    }
}

/// Що дочекалося `next_event`.
enum Got {
    Accepted(std::io::Result<(TcpStream, SocketAddr)>),
    Service(Option<ServiceEvent>),
}

fn discovery(error: mdns_sd::Error) -> TransportError {
    TransportError::Discovery(error.to_string())
}

impl Transport for LanTransport {
    fn transport_id(&self) -> u16 {
        TRANSPORT_ID
    }

    fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError> {
        self.ephemeral = Some(ephemeral);
        self.announce()
    }

    fn set_presence(&mut self, presence: Presence) -> Result<(), TransportError> {
        if presence != self.presence {
            self.presence = presence;
            self.announce()?;
        }
        Ok(())
    }

    async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
        loop {
            let got = {
                let listener = self.listener.as_ref();
                let browse = &self.browse;
                let accepted = async {
                    match listener {
                        Some(listener) => listener.accept().await,
                        None => core::future::pending().await,
                    }
                };
                tokio::select! {
                    biased;
                    accepted = accepted => Got::Accepted(accepted),
                    event = browse.recv_async() => Got::Service(event.ok()),
                }
            };
            let event = match got {
                Got::Accepted(accepted) => {
                    let (stream, from) = accepted?;
                    self.on_accept(stream, from)
                }
                Got::Service(Some(event)) => self.on_service(event),
                Got::Service(None) => return Err(TransportError::Closed),
            };
            if let Some(event) = event {
                return Ok(event);
            }
        }
    }

    fn connect(
        &self,
        addr: &PeerAddr,
    ) -> impl Future<Output = Result<Box<dyn LinkIo>, TransportError>> + Send {
        let sockets = decode(addr);
        let known = self.known.clone();
        let wait = self.limits.connect_timeout;
        async move {
            for socket in sockets? {
                if let Ok(Ok(stream)) = tokio::time::timeout(wait, TcpStream::connect(socket)).await
                {
                    let _ = stream.set_nodelay(true);
                    let peer = known.get(&socket.ip()).copied();
                    return Ok(Box::new(TcpLink::dialed(stream, peer)) as Box<dyn LinkIo>);
                }
            }
            Err(TransportError::Unreachable)
        }
    }
}
