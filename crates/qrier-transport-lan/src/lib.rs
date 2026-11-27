//! LAN-транспорт Qrier: дискавері mDNS (`_qrier._tcp.local.`) і лінки TCP (ADR-0069).
//!
//! Анонс містить лише `ephemeral_id` (ім'я екземпляра й хоста) і `v=1`. Порт TCP випадковий і новий на
//! кожну ротацію `ephemeral_id`. Вхідне з'єднання вважається незавершеним, доки цикл зустрічі не подасть
//! [`qrier_transport::HandshakeSignal`]: незавершених одночасно не більше за [`Limits::pending`], і
//! кожне закривається через [`Limits::handshake_timeout`]. TCP нічого не шифрує й не автентифікує: це
//! робить Noise усередині. З'єднання — лише з вузлами у своїй підмережі й через link-local, з TTL 1 і hop
//! limit 1 на всіх сокетах (ADR-0088, ревізія 2). Правила описано в `docs/crates/qrier-transport-lan.md` і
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
pub mod hops;
mod link;
mod subnet;

use core::future::Future;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use qrier_transport::{
    Ephemeral, LinkIo, PeerAddr, Presence, Transport, TransportError, TransportEvent,
};
use tokio::net::{TcpListener, TcpStream};

pub use addr::{MAX_ADDRS, decode, encode, ordered, rank, usable, usable_socket};
use admit::{Admission, AdmitLimits};
pub use admit::{MAX_TRACKED_ADDRS, RATE_WINDOW};
pub use announce::{
    SERVICE_TYPE, VERSION, VERSION_KEY, full_name, host_name, instance_name, parse_full_name,
    version_matches,
};
use link::{PendingCount, TcpLink};
use subnet::Source;
pub use subnet::{OnLink, Rules, SharedNetworks, Verdict, judge, mute_plan, verdict};
#[cfg(not(target_os = "android"))]
pub use subnet::{SYSTEM_REFRESH, system_rules};

/// `transport_id` LAN у `prologue` Noise (`protocol/sync.md`).
pub const TRANSPORT_ID: u16 = 1;
/// Межа від прийняття до кінця рукостискання: та сама, що `handshake_timeout` `qrier-sync` для `High`.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Скільки вхідних з'єднань може одночасно чекати рукостискання.
pub const PENDING_LIMIT: usize = 4;
/// Скільки чекати на з'єднання з вузлом: усі його адреси по черзі ділять цей час (ADR-0083).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Скільки вхідних лінків відкрито разом, зокрема після рукостискання.
pub const OPEN_LIMIT: usize = 8;
/// Скільки вхідних лінків відкрито з однієї IP-адреси.
pub const PER_ADDR_OPEN: usize = 1;
/// Скільки нових з'єднань з однієї IP-адреси за [`RATE_WINDOW`], разом із відхиленими. 12, а не 6: вузол
/// із новим власним повідомленням чи ACK кличе сам і не частіше ніж раз на 10 с (ADR-0083), тож чесні
/// повторні зустрічі з обох боків дають до 12 з'єднань за хвилину (рішення власника 2026-11-11).
pub const PER_ADDR_PER_MINUTE: usize = 12;
/// Не частіше за цей проміжок транспорт повторює власний анонс, коли знаходить нового сусіда (знахідка №26, ADR-0106).
pub const REANNOUNCE_MIN: Duration = Duration::from_secs(5);

/// Межі транспорту.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Скільки вхідних з'єднань одночасно чекає рукостискання.
    pub pending: usize,
    /// Скільки чекати кінця рукостискання.
    pub handshake_timeout: Duration,
    /// Скільки чекати на з'єднання з вузлом, усі адреси разом.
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
    /// Слухачі на одному порту: IPv6 (за потреби подвійного стеку) і IPv4.
    listeners: Vec<TcpListener>,
    ephemeral: Option<Ephemeral>,
    presence: Presence,
    registered: Option<String>,
    /// Адреси знайдених вузлів: вхідному лінку з такої адреси транспорт дає `peer`.
    known: BTreeMap<IpAddr, Ephemeral>,
    pending: Arc<PendingCount>,
    admission: Arc<Admission>,
    limits: Limits,
    /// Чи розв'язано хоч один анонс служби Qrier, включно з власним (ADR-0084).
    heard: Arc<AtomicBool>,
    /// Петлеві адреси дозволено: лише тести цього крейта (`allow_loopback`, фіча `test-support`).
    loopback: bool,
    /// Звідки підмережі для правила «лише своя підмережа».
    networks: Arc<Source>,
    /// Адреси тунелів, на яких mDNS уже вимкнено ([`Rules::muted_addrs`], ADR-0088, ревізія 3).
    muted: Vec<IpAddr>,
    /// Поточний анонс і коли його востаннє повторено (знахідка №26): новий сусід — привід повторити анонс.
    announced: Option<(ServiceInfo, Instant)>,
    /// Скільки разів анонс повторено: для тестів крейта.
    reannounced: u32,
}

impl LanTransport {
    /// Запускає mDNS і перегляд служби. Анонсу й прослуховування ще немає: їх вмикає
    /// [`Transport::set_identity`] за [`Presence::Announce`]. Підмережі — з переліку інтерфейсів ОС; на
    /// Android такого переліку немає, і без [`LanTransport::with_networks`] дозволено лише link-local.
    ///
    /// # Помилки
    ///
    /// [`TransportError::Discovery`], якщо mDNS не запустився.
    pub fn new(presence: Presence, limits: Limits) -> Result<Self, TransportError> {
        #[cfg(not(target_os = "android"))]
        let source = Source::system();
        #[cfg(target_os = "android")]
        let source = Source::Shared(SharedNetworks::new());
        Self::build(presence, limits, source)
    }

    /// Як [`LanTransport::new`], але підмережі задає платформа: на Android — `LinkProperties` активної мережі
    /// Wi-Fi через місток. Перелік спільний і змінюється без перебудови транспорту.
    ///
    /// # Помилки
    ///
    /// [`TransportError::Discovery`], якщо mDNS не запустився.
    pub fn with_networks(
        presence: Presence,
        limits: Limits,
        networks: Arc<SharedNetworks>,
    ) -> Result<Self, TransportError> {
        Self::build(presence, limits, Source::Shared(networks))
    }

    fn build(presence: Presence, limits: Limits, networks: Source) -> Result<Self, TransportError> {
        let daemon = ServiceDaemon::new().map_err(discovery)?;
        // Тунелі вимикаються ще до перегляду й анонсу: команди демон виконує по черзі.
        let muted = networks.rules().muted_addrs;
        for ip in &muted {
            daemon
                .disable_interface(mdns_sd::IfKind::Addr(*ip))
                .map_err(discovery)?;
        }
        let browse = daemon.browse(SERVICE_TYPE).map_err(discovery)?;
        Ok(Self {
            daemon,
            browse,
            listeners: Vec::new(),
            ephemeral: None,
            presence,
            registered: None,
            known: BTreeMap::new(),
            pending: Arc::new(PendingCount::default()),
            admission: Arc::new(Admission::default()),
            limits,
            heard: Arc::new(AtomicBool::new(false)),
            loopback: false,
            networks: Arc::new(networks),
            muted,
            announced: None,
            reannounced: 0,
        })
    }

    /// Поточні підмережі, за якими транспорт вирішує, кого кликати й кого приймати.
    #[must_use]
    pub fn networks(&self) -> Vec<OnLink> {
        self.networks.networks()
    }

    /// Ознака «демон mDNS чув хоч один анонс служби Qrier, включно з власним» (ADR-0084). Якщо за кілька
    /// секунд після анонсу її немає, multicast блокує брандмауер або мережі немає: інтерфейс показує підказку.
    /// Ставиться, коли вузол обробляє події транспорту ([`Transport::next_event`]), і більше не знімається.
    #[must_use]
    pub fn heard(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.heard)
    }

    /// Замінює ознаку «чули анонс» на чужу: ворота Wi-Fi на Android (ADR-0097) будують транспорт заново на
    /// кожну нову мережу, а сесія ядра тримає одну ознаку на все розблокування. Поточне значення не
    /// переноситься: нова ознака ставиться, щойно цей транспорт почує анонс.
    pub fn set_heard(&mut self, heard: Arc<AtomicBool>) {
        self.heard = heard;
    }

    /// Скільки разів транспорт повторив власний анонс через нового сусіда (знахідка №26): лише тести крейта.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn reannounced(&self) -> u32 {
        self.reannounced
    }

    /// Дозволяє з'єднання з петлевих адрес і на них (ADR-0088): лише тести цього крейта, що з'єднуються з
    /// `127.0.0.1` чи `::1` в одному процесі. У застосунку петлеві адреси заборонено.
    #[cfg(feature = "test-support")]
    pub fn allow_loopback(&mut self) {
        self.loopback = true;
    }

    /// Чи стоїть TTL 1 і hop limit 1 на кожному слухачі: лише тести цього крейта (фіча `test-support`).
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn listeners_limited(&self) -> bool {
        !self.listeners.is_empty()
            && self.listeners.iter().all(|listener| {
                listener
                    .local_addr()
                    .is_ok_and(|addr| hops::limited(listener, addr.is_ipv6()))
            })
    }

    /// Порт прослуховування, якщо вузол анонсується.
    #[must_use]
    pub fn local_port(&self) -> Option<u16> {
        self.listeners
            .first()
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
        self.announced = None;
        if let Some(full) = self.registered.take() {
            // Відмова тут лише залишить запис до кінця його TTL у кеші сусідів.
            let _ = self.daemon.unregister(&full);
        }
        self.listeners.clear();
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
        let mut listeners = Vec::new();
        for listener in bind_listeners()? {
            // TTL 1 і hop limit 1 ще до першого SYN: інакше відповідь вузлу за маршрутизатором пройшла б.
            hops::limit(&listener, listener.local_addr()?.is_ipv6())?;
            listener.set_nonblocking(true)?;
            listeners.push(TcpListener::from_std(listener)?);
        }
        let port = listeners
            .first()
            .ok_or(TransportError::Closed)?
            .local_addr()?
            .port();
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
        self.daemon.register(info.clone()).map_err(discovery)?;
        self.announced = Some((info, Instant::now()));
        self.registered = Some(full_name(&ephemeral));
        self.listeners = listeners;
        Ok(())
    }

    /// Подія з анонсу, якщо він наш і чужий для цього вузла.
    fn on_service(&mut self, event: ServiceEvent) -> Option<TransportEvent> {
        match event {
            ServiceEvent::ServiceResolved(service) => {
                // До фільтра «свій»: власний анонс теж доводить, що multicast доходить.
                self.heard.store(true, Ordering::Relaxed);
                self.on_resolved(&service)
            }
            ServiceEvent::ServiceRemoved(_, full) => {
                let ephemeral = parse_full_name(&full)?;
                self.known.retain(|_, known| *known != ephemeral);
                Some(TransportEvent::PeerGone { ephemeral })
            }
            _ => None,
        }
    }

    /// Повторює власний анонс тим самим іменем і портом (знахідка №26), не частіше за [`REANNOUNCE_MIN`]. Новий
    /// сусід міг не почути первинного анонсу: вузол щойно повернувся в мережу, і пакети анонсу пішли до того, як
    /// інтерфейс отримав адресу, а запит сусіда mDNS повторює дедалі рідше (до години). Повторна реєстрація того
    /// самого запису в `mdns-sd` — лише нова непрохана відповідь з поточними адресами інтерфейсів, без прощання,
    /// тож сусіди, які вже бачать вузол, нічого не помічають. Помилка демона тут не зупиняє транспорт.
    fn reannounce(&mut self) {
        let Some((info, at)) = &mut self.announced else {
            return;
        };
        if at.elapsed() < REANNOUNCE_MIN {
            return;
        }
        *at = Instant::now();
        if self.daemon.register(info.clone()).is_ok() {
            self.reannounced = self.reannounced.saturating_add(1);
        }
    }

    /// Вимикає mDNS на тунелях, що з'явились, і вмикає назад там, де тунелю вже немає (ADR-0088, ревізія 3).
    /// Помилка демона тут не зупиняє транспорт: та сама команда повториться на наступному такті.
    fn mute_tunnels(&mut self) {
        let wanted = self.networks.rules().muted_addrs;
        let (disable, enable) = mute_plan(&self.muted, &wanted);
        let failed = disable.iter().any(|ip| {
            self.daemon
                .disable_interface(mdns_sd::IfKind::Addr(*ip))
                .is_err()
        }) || enable.iter().any(|ip| {
            self.daemon
                .enable_interface(mdns_sd::IfKind::Addr(*ip))
                .is_err()
        });
        if !failed {
            self.muted = wanted;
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
        // Лише своя підмережа й link-local (ADR-0088, ревізія 2): решту адрес відкинуто ще до спроби. Петлевих
        // з анонсу не беремо ніколи, навіть у тестах: петлева адреса з чужого анонсу вела б на власну машину, а
        // `127.0.0.1:порт` — до чужого локального процесу (ADR-0083).
        let rules = self.networks.rules();
        let mut outside = false;
        let sockets = ordered(
            &service
                .get_addresses()
                .iter()
                .filter(|ip| !ip.to_ip_addr().to_canonical().is_loopback())
                .map(|ip| socket_of(ip, service.get_port()))
                .filter(|socket| match judge(socket, &rules, self.loopback) {
                    Verdict::Allowed => true,
                    Verdict::Outside => {
                        outside = true;
                        false
                    }
                    Verdict::Unusable => false,
                })
                .collect::<Vec<_>>(),
        );
        if sockets.is_empty() {
            // Видно, але з'єднатися правило не дозволяє: інтерфейс скаже про це, а старі адреси забуваються.
            self.known.retain(|_, known| *known != ephemeral);
            return outside.then_some(TransportEvent::PeerOutside { ephemeral });
        }
        let fresh = !self.known.values().any(|known| *known == ephemeral);
        for socket in &sockets {
            self.known.insert(socket.ip().to_canonical(), ephemeral);
        }
        if fresh {
            self.reannounce();
        }
        Some(TransportEvent::PeerSeen {
            addr: encode(&sockets),
            ephemeral,
        })
    }

    /// Вхідне з'єднання: допуск за адресою й загальною кількістю, місце незавершеного або відмова.
    /// Відмова закриває сокет одразу, до читання байтів: знищення потоку закриває сокет.
    fn on_accept(&self, stream: TcpStream, from: SocketAddr) -> Option<TransportEvent> {
        let from = canonical(from);
        // Лише своя підмережа й link-local (ADR-0088, ревізія 2): з будь-якої іншої адреси з'єднання закривається
        // одразу, до читання. Вузол за маршрутизатором сюди й не дійде: SYN-ACK слухача має TTL 1.
        if judge(&from, &self.networks.rules(), self.loopback) != Verdict::Allowed {
            return None;
        }
        // Прийнятий сокет успадковує TTL 1 від слухача; не встановилось — з'єднання без межі не потрібне.
        if hops::limit(&stream, from.is_ipv6()).is_err() {
            return None;
        }
        let admit = AdmitLimits {
            open: self.limits.open,
            per_addr_open: self.limits.per_addr_open,
            per_addr_per_window: self.limits.per_addr_per_minute,
        };
        let open = self
            .admission
            .admit(from.ip(), Instant::now(), admit)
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

/// Слухач подвійного стеку бачить IPv4 як `::ffff:a.b.c.d`: для допуску й упізнавання — та сама адреса
/// IPv4, що й у знайдених (ADR-0083).
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |v4| SocketAddr::from((v4, v6.port()))),
        SocketAddr::V4(_) => addr,
    }
}

/// IPv6 link-local (`fe80::/10`).
fn link_local_v6(socket: &SocketAddr) -> bool {
    matches!(socket, SocketAddr::V6(v6) if v6.ip().segments()[0] & 0xffc0 == 0xfe80)
}

/// Наслідок одночасних спроб.
enum Raced {
    Connected(TcpStream, SocketAddr),
    TimedOut,
    Refused,
}

/// Одночасні спроби з'єднатися з кожною адресою; перша вдала перемагає, решта скасовуються. `TimedOut`, якщо
/// хоч одна не встигла за `left`, інакше `Refused`.
async fn race(sockets: &[SocketAddr], left: Duration) -> Raced {
    let mut attempts = tokio::task::JoinSet::new();
    for socket in sockets.iter().copied() {
        attempts.spawn(async move { (socket, tokio::time::timeout(left, dial(socket)).await) });
    }
    let mut timed_out = false;
    while let Some(done) = attempts.join_next().await {
        match done {
            Ok((socket, Ok(Ok(stream)))) => return Raced::Connected(stream, socket),
            Ok((_, Err(_))) => timed_out = true,
            Ok((_, Ok(Err(_)))) | Err(_) => {}
        }
    }
    if timed_out {
        Raced::TimedOut
    } else {
        Raced::Refused
    }
}

/// Вихідне з'єднання з TTL 1 і hop limit 1, поставленими до першого SYN.
async fn dial(socket: SocketAddr) -> std::io::Result<TcpStream> {
    let tcp = if socket.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    hops::limit(&tcp, socket.is_ipv6())?;
    tcp.connect(socket).await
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

/// Слухачі на одному випадковому порту для обох родин адрес (ADR-0083): IPv6 `[::]` і IPv4 `0.0.0.0`.
/// - Якщо IPv4 на тому самому порту зайнято, а самоз'єднання з `127.0.0.1` приймає наш слухач IPv6, —
///   це подвійний стек (Linux типово): одного слухача досить.
/// - Якщо порт зайняв хтось інший, — новий порт.
/// - Без IPv6 на машині — лише IPv4.
fn bind_listeners() -> std::io::Result<Vec<std::net::TcpListener>> {
    for _ in 0..8 {
        let Ok(v6) = std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
            return Ok(vec![std::net::TcpListener::bind((
                Ipv4Addr::UNSPECIFIED,
                0,
            ))?]);
        };
        let port = v6.local_addr()?.port();
        match std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
            Ok(v4) => return Ok(vec![v6, v4]),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                if dual_stack(&v6, port)? {
                    return Ok(vec![v6]);
                }
            }
            // IPv4 на машині немає: слухає лише IPv6.
            Err(_) => return Ok(vec![v6]),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "немає вільного порту для обох родин адрес",
    ))
}

/// Чи приймає слухач IPv6 з'єднання IPv4 на своєму порту: самоз'єднання з `127.0.0.1` має прийти саме до
/// нього, а не до чужого процесу, що тримає той самий порт IPv4.
fn dual_stack(v6: &std::net::TcpListener, port: u16) -> std::io::Result<bool> {
    let probe = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(_stream) = std::net::TcpStream::connect_timeout(&probe, Duration::from_millis(500))
    else {
        return Ok(false);
    };
    v6.set_nonblocking(true)?;
    let started = Instant::now();
    let accepted = loop {
        match v6.accept() {
            Ok(_) => break true,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if started.elapsed() > Duration::from_millis(500) {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break false,
        }
    };
    v6.set_nonblocking(false)?;
    Ok(accepted)
}

/// Що дочекалося `next_event`.
enum Got {
    Accepted(std::io::Result<(TcpStream, SocketAddr)>),
    Service(Option<ServiceEvent>),
    /// Пора перечитати інтерфейси: з'явився чи зник тунель (десктоп, раз на [`SYSTEM_REFRESH`]).
    Refresh,
}

/// Коли перечитувати інтерфейси для mDNS: на десктопі — раз на [`SYSTEM_REFRESH`]; на Android переліку
/// інтерфейсів немає (мережу дає платформа), тож ніколи — без зайвих пробуджень.
async fn refresh_due() {
    #[cfg(not(target_os = "android"))]
    tokio::time::sleep(SYSTEM_REFRESH).await;
    #[cfg(target_os = "android")]
    core::future::pending::<()>().await;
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
                let listeners = &self.listeners;
                let browse = &self.browse;
                // Перший готовий із будь-якого слухача; без слухачів (пасивний режим) — ніколи.
                let accepted = core::future::poll_fn(|cx| {
                    for listener in listeners {
                        if let core::task::Poll::Ready(result) = listener.poll_accept(cx) {
                            return core::task::Poll::Ready(result);
                        }
                    }
                    core::task::Poll::Pending
                });
                tokio::select! {
                    biased;
                    accepted = accepted => Got::Accepted(accepted),
                    event = browse.recv_async() => Got::Service(event.ok()),
                    () = refresh_due() => Got::Refresh,
                }
            };
            let event = match got {
                Got::Accepted(accepted) => {
                    let (stream, from) = accepted?;
                    self.on_accept(stream, from)
                }
                Got::Service(Some(event)) => self.on_service(event),
                Got::Service(None) => return Err(TransportError::Closed),
                Got::Refresh => {
                    self.mute_tunnels();
                    None
                }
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
        let budget = self.limits.connect_timeout;
        let loopback = self.loopback;
        // Підмережі — на момент виклику, а не анонсу: мережа могла змінитися.
        let rules = self.networks.rules();
        async move {
            // Лише своя підмережа й link-local (ADR-0088, ревізія 2): з будь-якої іншої адреси з'єднання навіть
            // не пробується. Якщо не лишилося жодної, причина — правило або непридатні адреси.
            let mut outside = false;
            let sockets: Vec<SocketAddr> = sockets?
                .into_iter()
                .filter(|socket| match judge(socket, &rules, loopback) {
                    Verdict::Allowed => true,
                    Verdict::Outside => {
                        outside = true;
                        false
                    }
                    Verdict::Unusable => false,
                })
                .collect();
            if sockets.is_empty() {
                return Err(if outside {
                    TransportError::OutsideSubnet
                } else {
                    TransportError::NoAddress
                });
            }
            let deadline = tokio::time::Instant::now() + budget;
            // IPv6 link-local — окремо й разом (знахідка №15): `mdns-sd` кладе в анонс на кожному інтерфейсі всі
            // адреси fe80 вузла (для /64 link-local усі вони «в підмережі» будь-якого інтерфейсу), а отримувач
            // чіпляє до кожної `scope_id` інтерфейсу, яким анонс прийшов. Тож більшість пар «адреса%інтерфейс»
            // нікуди не веде. По черзі вони з'їли б увесь бюджет; разом правильна відповідає за мілісекунди, а
            // хибні не доходять до жодного вузла (інший канал), тож місця в ліміті адресата не займають.
            let (link_local, routable): (Vec<SocketAddr>, Vec<SocketAddr>) =
                sockets.iter().partition(|socket| link_local_v6(socket));
            let rounds = routable.len() + usize::from(!link_local.is_empty());
            let mut timed_out = 0;
            for (index, socket) in routable.iter().copied().enumerate() {
                // Адреси по черзі, а не разом: зайве з'єднання забирало б в адресата місце в ліміті частоти.
                // Кожна дістає рівну частку решти часу, тож мертва перша адреса не з'їдає весь бюджет.
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                let share = left / u32::try_from(rounds - index).unwrap_or(u32::MAX);
                match tokio::time::timeout(share, dial(socket)).await {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        let peer = known.get(&socket.ip().to_canonical()).copied();
                        return Ok(Box::new(TcpLink::dialed(stream, peer)) as Box<dyn LinkIo>);
                    }
                    Ok(Err(_)) => {}
                    Err(_) => timed_out += 1,
                }
            }
            if !link_local.is_empty() {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                match race(&link_local, left).await {
                    Raced::Connected(stream, socket) => {
                        let _ = stream.set_nodelay(true);
                        let peer = known.get(&socket.ip().to_canonical()).copied();
                        return Ok(Box::new(TcpLink::dialed(stream, peer)) as Box<dyn LinkIo>);
                    }
                    Raced::TimedOut => timed_out += 1,
                    Raced::Refused => {}
                }
            }
            // Причина без адрес — для діагностики: усі спроби вичерпали час чи хтось відмовив.
            Err(if timed_out == rounds {
                TransportError::TimedOut
            } else {
                TransportError::Refused
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Вихідний сокет має TTL 1 (IPv4) чи hop limit 1 (IPv6) уже на з'єднанні (ADR-0088, ревізія 2).
    #[tokio::test(flavor = "current_thread")]
    async fn dialed_sockets_carry_one_hop_only() {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = dial(v4.local_addr().unwrap()).await.unwrap();
        assert!(hops::limited(&stream, false));
        if let Ok(v6) = std::net::TcpListener::bind("[::1]:0") {
            let stream = dial(v6.local_addr().unwrap()).await.unwrap();
            assert!(hops::limited(&stream, true));
        }
    }

    #[test]
    fn mapped_ipv4_sources_are_the_same_address_as_ipv4() {
        let mapped: SocketAddr = "[::ffff:192.168.1.7]:4000".parse().unwrap();
        assert_eq!(canonical(mapped), "192.168.1.7:4000".parse().unwrap());
        for same in ["192.168.1.7:4000", "[fe80::1%2]:4000", "[2001:db8::1]:4000"] {
            let addr: SocketAddr = same.parse().unwrap();
            assert_eq!(canonical(addr), addr, "{same}");
        }
    }

    /// Анонс, жодна адреса якого не проходить правило, дає `PeerOutside` (ADR-0088, ревізія 2); анонс лише з
    /// непридатними адресами не дає нічого. Інтеграційний тест `a_neighbour_with_no_address_in_our_subnets_is_reported_as_outside`
    /// цього не гарантує: де в анонсі є link-local (контейнер із fe80), сусід приходить як `PeerSeen`
    /// (мутаційний прогін 3 `crypto-v2`). Адреси лише розбираються правилом: жодного пакета нікуди.
    #[tokio::test(flavor = "current_thread")]
    async fn an_announce_with_only_outside_addresses_is_reported_as_outside() {
        let mut lan = LanTransport::with_networks(
            Presence::Passive,
            Limits::default(),
            SharedNetworks::new(),
        )
        .unwrap();
        let ephemeral = [0xe4; 16];
        let resolved = |addrs: &str| {
            ServiceInfo::new(
                SERVICE_TYPE,
                &instance_name(&ephemeral),
                &host_name(&ephemeral),
                addrs,
                4000,
                &[(VERSION_KEY, VERSION)][..],
            )
            .unwrap()
            .as_resolved_service()
        };
        assert!(matches!(
            lan.on_resolved(&resolved("192.168.77.7")),
            Some(TransportEvent::PeerOutside { ephemeral: seen }) if seen == ephemeral
        ));
        assert!(lan.on_resolved(&resolved("0.0.0.0")).is_none());
    }
}
