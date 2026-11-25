//! Правило «лише своя підмережа» (рішення власника 2026-11-19, ADR-0088, ревізія 2).
//!
//! З'єднання (вихідні й вхідні) дозволено лише з адресами, що належать до підмережі одного з наших
//! інтерфейсів (адреса й довжина префікса інтерфейсу), і з link-local: IPv4 169.254/16 і IPv6 fe80::/10 з
//! відомим інтерфейсом (`scope_id`). Діапазон адреси значення не має: 100.64/10 у своїй підмережі дозволено,
//! приватна адреса поза нею — ні. Петлеві адреси заборонено, як і раніше (ADR-0083). Власна адреса інтерфейсу
//! лежить у своїй підмережі й дозволена: так два вузли на одній машині (два профілі, `QRIER_DESKTOP_DIR`)
//! бачать один одного, як і до ревізії.
//!
//! Звідки підмережі:
//! - десктоп — перелік інтерфейсів ОС (`if-addrs`) без петлевих, point-to-point (PPP, тунелі, WireGuard,
//!   OpenVPN tun) і вимкнених, оновлюється не рідше ніж раз на [`SYSTEM_REFRESH`];
//! - Android — адреси з префіксами з `LinkProperties` активної мережі Wi-Fi, які Kotlin передає через місток
//!   на кожну зміну мережі ([`SharedNetworks`]).
//!
//! Правило лише вирішує, куди дзвонити й кого приймати. Що пакет фізично не пройде маршрутизатор, забезпечує
//! TTL 1 і hop limit 1 на сокетах (`hops`).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
#[cfg(not(target_os = "android"))]
use std::time::{Duration, Instant};

/// Як часто перечитувати перелік інтерфейсів ОС: зміна мережі під час роботи видна не пізніше.
#[cfg(not(target_os = "android"))]
pub const SYSTEM_REFRESH: Duration = Duration::from_secs(1);

/// Мережа одного нашого інтерфейсу: його адреса й довжина префікса.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OnLink {
    /// Адреса інтерфейсу.
    pub addr: IpAddr,
    /// Довжина префікса: 0–32 для IPv4, 0–128 для IPv6.
    pub prefix: u8,
}

impl OnLink {
    /// Мережа з адреси й префікса; `None` — префікс задовгий, адреса петлева, невизначена чи групова, або
    /// префікс нульовий (такий «інтерфейс» охопив би всі адреси).
    #[must_use]
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix > 0
            && prefix <= max
            && !addr.is_loopback()
            && !addr.is_unspecified()
            && !addr.is_multicast())
        .then_some(Self { addr, prefix })
    }

    /// Чи належить `ip` до цієї мережі.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                let mask = u32::MAX << (32 - u32::from(self.prefix));
                u32::from(own) & mask == u32::from(other) & mask
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                let mask = u128::MAX << (128 - u32::from(self.prefix));
                u128::from(own) & mask == u128::from(other) & mask
            }
            _ => false,
        }
    }
}

/// Рішення правила щодо однієї адреси.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// З'єднання дозволено.
    Allowed,
    /// Адреса придатна, але поза нашими підмережами або петлева: правило її відкидає.
    Outside,
    /// Адресу взагалі не можна кликати: невизначена, групова, широкомовна, IPv6 link-local без інтерфейсу.
    Unusable,
}

/// Підмережі, які задає платформа (Android: `LinkProperties` через місток). Спільні для всіх транспортів процесу
/// й переживають перебудову транспорту на нову мережу.
#[derive(Debug, Default)]
pub struct SharedNetworks {
    networks: Mutex<Vec<OnLink>>,
}

impl SharedNetworks {
    /// Порожній перелік: дозволено лише link-local.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Замінює перелік. Негодні мережі ([`OnLink::new`]) уже відкинуто; повтори прибираються.
    pub fn set(&self, networks: impl IntoIterator<Item = OnLink>) {
        let mut list: Vec<OnLink> = networks.into_iter().collect();
        list.sort();
        list.dedup();
        *self.networks.lock().unwrap_or_else(PoisonError::into_inner) = list;
    }

    /// Поточний перелік.
    #[must_use]
    pub fn get(&self) -> Vec<OnLink> {
        self.networks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Звідки транспорт бере підмережі.
#[derive(Debug)]
pub(crate) enum Source {
    /// Перелік інтерфейсів ОС із кешем на [`SYSTEM_REFRESH`].
    #[cfg(not(target_os = "android"))]
    System(Mutex<Option<(Instant, Vec<OnLink>)>>),
    /// Перелік від платформи.
    Shared(Arc<SharedNetworks>),
}

impl Source {
    /// Перелік інтерфейсів ОС.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn system() -> Self {
        Self::System(Mutex::new(None))
    }

    /// Поточні підмережі.
    pub(crate) fn networks(&self) -> Vec<OnLink> {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::System(cache) => {
                let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
                match cache.as_ref() {
                    Some((at, list)) if at.elapsed() < SYSTEM_REFRESH => list.clone(),
                    _ => {
                        let list = system_networks();
                        *cache = Some((Instant::now(), list.clone()));
                        list
                    }
                }
            }
            Self::Shared(shared) => shared.get(),
        }
    }
}

/// Підмережі інтерфейсів ОС: без петлевих, point-to-point і вимкнених. Помилка переліку — порожній перелік
/// (лишається link-local), а не відмова транспорту.
#[cfg(not(target_os = "android"))]
fn system_networks() -> Vec<OnLink> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    networks_of(interfaces.iter().map(|interface| Interface {
        addr: interface.ip(),
        prefix: match &interface.addr {
            if_addrs::IfAddr::V4(v4) => v4.prefixlen,
            if_addrs::IfAddr::V6(v6) => v6.prefixlen,
        },
        loopback: interface.is_loopback(),
        point_to_point: interface.is_p2p(),
        down: interface.oper_status == if_addrs::IfOperStatus::Down,
    }))
}

/// Адреса інтерфейсу ОС і те, що про інтерфейс відомо правилу.
#[cfg(any(not(target_os = "android"), test))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Interface {
    pub(crate) addr: IpAddr,
    pub(crate) prefix: u8,
    pub(crate) loopback: bool,
    pub(crate) point_to_point: bool,
    pub(crate) down: bool,
}

/// Підмережі інтерфейсів: без петлевих, point-to-point (PPP, тунелі, WireGuard) і вимкнених; без повторів.
#[cfg(any(not(target_os = "android"), test))]
pub(crate) fn networks_of(interfaces: impl IntoIterator<Item = Interface>) -> Vec<OnLink> {
    let mut list: Vec<OnLink> = interfaces
        .into_iter()
        .filter(|interface| !interface.loopback && !interface.point_to_point && !interface.down)
        .filter_map(|interface| OnLink::new(interface.addr, interface.prefix))
        .collect();
    list.sort();
    list.dedup();
    list
}

/// `fe80::/10`.
fn link_local_v6(ip: std::net::Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// Рішення правила для сокета. `loopback` — дозвіл тестів цього крейта (`allow_loopback`): петлеві адреси, щоб
/// два транспорти в одному процесі могли з'єднатися через `127.0.0.1` і `::1`.
#[must_use]
pub fn verdict(addr: &SocketAddr, networks: &[OnLink], loopback: bool) -> Verdict {
    let ip = addr.ip().to_canonical();
    let usable = match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    };
    if !usable {
        return Verdict::Unusable;
    }
    if ip.is_loopback() {
        return if loopback {
            Verdict::Allowed
        } else {
            Verdict::Outside
        };
    }
    match (ip, addr) {
        (IpAddr::V4(v4), _) if v4.is_link_local() => Verdict::Allowed,
        (IpAddr::V6(v6), SocketAddr::V6(socket)) if link_local_v6(v6) => {
            // Без інтерфейсу адреса link-local не має маршруту: кликати нікуди.
            if socket.scope_id() == 0 {
                Verdict::Unusable
            } else {
                Verdict::Allowed
            }
        }
        _ if networks.iter().any(|net| net.contains(ip)) => Verdict::Allowed,
        _ => Verdict::Outside,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    use super::*;

    fn net(addr: &str, prefix: u8) -> OnLink {
        OnLink::new(addr.parse().unwrap(), prefix).unwrap()
    }

    fn v4(addr: &str) -> SocketAddr {
        SocketAddr::new(addr.parse().unwrap(), 4000)
    }

    fn v6(addr: &str, scope: u32) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(addr.parse().unwrap(), 4000, 0, scope))
    }

    #[test]
    fn carrier_grade_nat_range_in_our_subnet_is_allowed() {
        // Знахідка №15: мережа 100.64.1.0/24 (RFC 6598).
        let nets = [net("100.64.1.200", 24)];
        assert_eq!(
            verdict(&v4("100.64.1.202"), &nets, false),
            Verdict::Allowed
        );
        assert_eq!(
            verdict(&v4("100.64.2.202"), &nets, false),
            Verdict::Outside
        );
    }

    #[test]
    fn private_address_outside_our_subnet_is_refused() {
        let nets = [net("192.168.1.10", 24)];
        assert_eq!(verdict(&v4("192.168.1.77"), &nets, false), Verdict::Allowed);
        // 192.168.0.77 відрізняється лише останнім бітом префікса /24: маска на біт ширша його б пустила.
        for other in ["192.168.0.77", "192.168.2.77", "10.0.0.5", "172.16.0.9"] {
            assert_eq!(
                verdict(&v4(other), &nets, false),
                Verdict::Outside,
                "{other}"
            );
        }
    }

    #[test]
    fn public_range_used_as_a_local_network_is_allowed_in_it() {
        let nets = [net("203.0.113.7", 24)];
        assert_eq!(verdict(&v4("203.0.113.9"), &nets, false), Verdict::Allowed);
        assert_eq!(verdict(&v4("8.8.8.8"), &nets, false), Verdict::Outside);
    }

    #[test]
    fn several_interfaces_and_several_addresses_on_one() {
        let nets = [
            net("192.168.1.10", 24),
            net("10.20.0.3", 16),
            net("10.99.5.1", 24), // друга адреса того самого інтерфейсу
        ];
        for allowed in ["192.168.1.1", "10.20.250.4", "10.99.5.200"] {
            assert_eq!(
                verdict(&v4(allowed), &nets, false),
                Verdict::Allowed,
                "{allowed}"
            );
        }
        assert_eq!(verdict(&v4("10.21.0.1"), &nets, false), Verdict::Outside);
    }

    #[test]
    fn slash_32_has_no_neighbours_and_slash_31_has_one() {
        let host = [net("10.8.0.2", 32)];
        assert_eq!(verdict(&v4("10.8.0.1"), &host, false), Verdict::Outside);
        let pair = [net("10.9.0.0", 31)];
        assert_eq!(verdict(&v4("10.9.0.1"), &pair, false), Verdict::Allowed);
        assert_eq!(verdict(&v4("10.9.0.2"), &pair, false), Verdict::Outside);
    }

    #[test]
    fn link_local_is_always_allowed_and_ipv6_needs_an_interface() {
        assert_eq!(verdict(&v4("169.254.7.9"), &[], false), Verdict::Allowed);
        assert_eq!(verdict(&v6("fe80::1", 3), &[], false), Verdict::Allowed);
        assert_eq!(verdict(&v6("fe80::1", 0), &[], false), Verdict::Unusable);
    }

    #[test]
    fn ipv6_neighbour_in_our_prefix_is_allowed_whatever_the_range() {
        // Інтерфейс із GUA, ULA й link-local: сусід у тому самому /64 — так, в іншому /64 — ні.
        let nets = [
            net("2001:db8:1:2::10", 64),
            net("fd00:aa:bb:1::10", 64),
            net("fe80::10", 64),
            net("192.168.1.10", 24),
        ];
        assert_eq!(
            verdict(&v6("2001:db8:1:2::77", 0), &nets, false),
            Verdict::Allowed
        );
        // Старший біт ідентифікатора інтерфейсу — ще в нашому /64; маска на біт вужча його б відкинула.
        assert_eq!(
            verdict(&v6("2001:db8:1:2:8000::77", 0), &nets, false),
            Verdict::Allowed
        );
        assert_eq!(
            verdict(&v6("fd00:aa:bb:1::77", 0), &nets, false),
            Verdict::Allowed
        );
        assert_eq!(
            verdict(&v6("2001:db8:1:3::77", 0), &nets, false),
            Verdict::Outside
        );
        assert_eq!(
            verdict(&v6("fd00:aa:bb:2::77", 0), &nets, false),
            Verdict::Outside
        );
        assert_eq!(
            verdict(&v6("2606:4700::1111", 0), &nets, false),
            Verdict::Outside
        );
    }

    #[test]
    fn loopback_is_refused_unless_tests_allow_it_and_own_addresses_are_in_the_subnet() {
        let nets = [net("192.168.1.10", 24), net("fd00::10", 64)];
        for looped in [v4("127.0.0.1"), v6("::1", 0)] {
            assert_eq!(verdict(&looped, &nets, false), Verdict::Outside, "{looped}");
            assert_eq!(verdict(&looped, &nets, true), Verdict::Allowed, "{looped}");
        }
        // Два вузли на одній машині: власна адреса — у своїй підмережі.
        for own in [v4("192.168.1.10"), v6("fd00::10", 0)] {
            assert_eq!(verdict(&own, &nets, false), Verdict::Allowed, "{own}");
        }
    }

    /// IPv4 усередині IPv6 зводиться до IPv4 і в мережі (інакше /24 стало б префіксом IPv6), і в правилі
    /// (інакше `::ffff:127.0.0.1` не впізнавалася б як петлева).
    #[test]
    fn mapped_ipv4_is_ipv4_in_networks_and_loopback_too() {
        let mapped = OnLink::new("::ffff:192.168.1.10".parse().unwrap(), 24).unwrap();
        assert!(mapped.addr.is_ipv4());
        assert!(mapped.contains("192.168.1.77".parse().unwrap()));
        let looped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            4000,
            0,
            0,
        ));
        assert_eq!(
            verdict(&looped, &[net("10.0.0.1", 8)], false),
            Verdict::Outside
        );
    }

    #[test]
    fn mapped_ipv4_is_judged_as_ipv4() {
        let nets = [net("100.64.1.200", 24)];
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(100, 64, 1, 202).to_ipv6_mapped(),
            4000,
            0,
            0,
        ));
        assert_eq!(verdict(&mapped, &nets, false), Verdict::Allowed);
    }

    #[test]
    fn unusable_addresses_are_never_tried() {
        for bad in [
            v4("0.0.0.0"),
            v4("255.255.255.255"),
            v4("224.0.0.251"),
            v6("::", 0),
            v6("ff02::fb", 2),
        ] {
            assert_eq!(verdict(&bad, &[], true), Verdict::Unusable, "{bad}");
        }
    }

    #[test]
    fn bad_networks_are_not_accepted() {
        assert_eq!(OnLink::new(Ipv4Addr::new(10, 0, 0, 1).into(), 33), None);
        assert_eq!(OnLink::new(Ipv6Addr::LOCALHOST.into(), 64), None);
        assert_eq!(OnLink::new(Ipv4Addr::LOCALHOST.into(), 8), None);
        assert_eq!(OnLink::new(Ipv4Addr::new(10, 0, 0, 1).into(), 0), None);
        assert!(OnLink::new(Ipv6Addr::LOCALHOST.into(), 129).is_none());
    }

    /// Які інтерфейси ОС дають підмережі: петлеві, point-to-point і вимкнені — ні; повтори прибрано.
    #[test]
    fn only_usable_interfaces_give_networks() {
        let interface = |addr: &str, prefix, loopback, point_to_point, down| Interface {
            addr: addr.parse().unwrap(),
            prefix,
            loopback,
            point_to_point,
            down,
        };
        let networks = networks_of([
            interface("192.168.1.10", 24, false, false, false),
            interface("192.168.1.10", 24, false, false, false),
            interface("127.0.0.1", 8, true, false, false),
            interface("10.8.0.2", 24, false, true, false),
            interface("172.16.5.5", 16, false, false, true),
            interface("fd00::10", 64, false, false, false),
        ]);
        assert_eq!(networks, vec![net("192.168.1.10", 24), net("fd00::10", 64)]);
    }

    #[test]
    fn a_network_change_takes_effect_at_once() {
        let shared = SharedNetworks::new();
        let source = Source::Shared(Arc::clone(&shared));
        assert_eq!(
            verdict(&v4("100.64.1.202"), &source.networks(), false),
            Verdict::Outside
        );
        shared.set([net("100.64.1.200", 24), net("100.64.1.200", 24)]);
        assert_eq!(source.networks().len(), 1, "повтори прибрано");
        assert_eq!(
            verdict(&v4("100.64.1.202"), &source.networks(), false),
            Verdict::Allowed
        );
        shared.set([net("192.168.43.5", 24)]); // точка доступу телефона
        assert_eq!(
            verdict(&v4("100.64.1.202"), &source.networks(), false),
            Verdict::Outside
        );
        assert_eq!(
            verdict(&v4("192.168.43.1"), &source.networks(), false),
            Verdict::Allowed
        );
    }
}
