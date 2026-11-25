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
//! - десктоп — перелік інтерфейсів ОС (`if-addrs`) без петлевих, point-to-point (за прапорцем ОС: на Linux
//!   `IFF_POINTOPOINT` — PPP, WireGuard, OpenVPN tun; на Windows — лише типи PPP і тунель, тож Wintun і TAP
//!   ним не позначені), вимкнених і тунелів з однієї-двох адрес (нижче); оновлюється не рідше ніж раз на
//!   [`SYSTEM_REFRESH`];
//! - Android — адреси з префіксами з `LinkProperties` активної мережі Wi-Fi, які Kotlin передає через місток
//!   на кожну зміну мережі ([`SharedNetworks`]).
//!
//! Правило лише вирішує, куди дзвонити й кого приймати. Що пакет фізично не пройде маршрутизатор, забезпечує
//! TTL 1 і hop limit 1 на сокетах (`hops`).
//!
//! **Тунелі з однієї-двох адрес** (рішення власника 2026-11-25, ADR-0088, ревізія 3; знахідка №22). Інтерфейс,
//! у якого є IPv4-підмережа /32 чи /31, — не локальна мережа, а тунель (віддалений доступ, VPN «точка —
//! точка»), хоч би як його позначав драйвер. Такий інтерфейс виключається цілком ([`Rules`]): його підмережі
//! не беруться, його fe80 (як `scope_id`) не дозволено ні для вихідних, ні для вхідних, а mDNS на ньому
//! вимкнено (усі його адреси — у [`Rules::muted_addrs`]). Правило не дивиться на назви й типи драйверів.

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
        // Платформа дає адреси однієї мережі (Android — `LinkProperties` Wi-Fi): якщо серед них IPv4 /32 чи
        // /31, це тунель, і вся мережа виключається, як на десктопі.
        if list.iter().any(|net| tunnel_prefix(net.addr, net.prefix)) {
            list.clear();
        }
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

/// Що правило знає про інтерфейси: підмережі, куди можна, і тунелі, які виключено цілком.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// Підмережі наших інтерфейсів (без петлевих, point-to-point, вимкнених і тунелів); без повторів.
    pub networks: Vec<OnLink>,
    /// Індекси інтерфейсів-тунелів: IPv6 link-local із таким `scope_id` не дозволено.
    pub muted_scopes: Vec<u32>,
    /// Усі адреси інтерфейсів-тунелів: на цих інтерфейсах mDNS вимкнено (не анонсує й не слухає).
    pub muted_addrs: Vec<IpAddr>,
}

/// Звідки транспорт бере підмережі.
#[derive(Debug)]
pub(crate) enum Source {
    /// Перелік інтерфейсів ОС із кешем на [`SYSTEM_REFRESH`].
    #[cfg(not(target_os = "android"))]
    System(Mutex<Option<(Instant, Rules)>>),
    /// Перелік від платформи.
    Shared(Arc<SharedNetworks>),
}

impl Source {
    /// Перелік інтерфейсів ОС.
    #[cfg(not(target_os = "android"))]
    pub(crate) fn system() -> Self {
        Self::System(Mutex::new(None))
    }

    /// Поточні правила: підмережі й виключені тунелі.
    pub(crate) fn rules(&self) -> Rules {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::System(cache) => {
                let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
                match cache.as_ref() {
                    Some((at, rules)) if at.elapsed() < SYSTEM_REFRESH => rules.clone(),
                    _ => {
                        let rules = system_rules();
                        *cache = Some((Instant::now(), rules.clone()));
                        rules
                    }
                }
            }
            // Платформа дає вже відібрані мережі (`SharedNetworks::set`); номерів інтерфейсів у них немає.
            Self::Shared(shared) => Rules {
                networks: shared.get(),
                ..Rules::default()
            },
        }
    }

    /// Поточні підмережі.
    pub(crate) fn networks(&self) -> Vec<OnLink> {
        self.rules().networks
    }
}

/// Правила з переліку інтерфейсів ОС. Помилка переліку — порожні правила (лишається link-local), а не відмова
/// транспорту.
#[cfg(not(target_os = "android"))]
pub fn system_rules() -> Rules {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Rules::default();
    };
    rules_of(interfaces.iter().map(|interface| Interface {
        name: interface.name.clone(),
        index: interface.index,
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
#[derive(Clone, Debug)]
pub(crate) struct Interface {
    /// Назва інтерфейсу: разом з `index` групує адреси одного інтерфейсу (правило на назву не дивиться).
    pub(crate) name: String,
    /// Індекс інтерфейсу ОС (`scope_id` для fe80).
    pub(crate) index: Option<u32>,
    pub(crate) addr: IpAddr,
    pub(crate) prefix: u8,
    pub(crate) loopback: bool,
    pub(crate) point_to_point: bool,
    pub(crate) down: bool,
}

/// IPv4-підмережа з однієї чи двох адрес (/32, /31) — ознака тунелю.
fn tunnel_prefix(addr: IpAddr, prefix: u8) -> bool {
    addr.to_canonical().is_ipv4() && prefix >= 31
}

/// Правила з переліку адрес інтерфейсів. Тунель — інтерфейс (за назвою й індексом), у якого є IPv4 /32 чи /31;
/// він виключається цілком. Решта — як раніше: без петлевих, point-to-point і вимкнених; без повторів.
#[cfg(any(not(target_os = "android"), test))]
pub(crate) fn rules_of(interfaces: impl IntoIterator<Item = Interface>) -> Rules {
    let interfaces: Vec<Interface> = interfaces.into_iter().collect();
    let tunnels: Vec<(&str, Option<u32>)> = interfaces
        .iter()
        .filter(|interface| !interface.loopback && tunnel_prefix(interface.addr, interface.prefix))
        .map(|interface| (interface.name.as_str(), interface.index))
        .collect();
    let tunnel =
        |interface: &Interface| tunnels.contains(&(interface.name.as_str(), interface.index));
    let mut rules = Rules::default();
    for interface in &interfaces {
        if tunnel(interface) {
            rules.muted_addrs.push(interface.addr);
            rules.muted_scopes.extend(interface.index);
        } else if !interface.loopback && !interface.point_to_point && !interface.down {
            rules
                .networks
                .extend(OnLink::new(interface.addr, interface.prefix));
        }
    }
    rules.networks.sort();
    rules.networks.dedup();
    rules.muted_scopes.sort_unstable();
    rules.muted_scopes.dedup();
    rules.muted_addrs.sort();
    rules.muted_addrs.dedup();
    rules
}

/// Рішення правила для сокета з урахуванням тунелів: fe80 з `scope_id` тунелю — поза правилом, решта — як
/// [`verdict`].
#[must_use]
pub fn judge(addr: &SocketAddr, rules: &Rules, loopback: bool) -> Verdict {
    if let SocketAddr::V6(v6) = addr
        && link_local_v6(*v6.ip())
        && rules.muted_scopes.contains(&v6.scope_id())
    {
        return Verdict::Outside;
    }
    verdict(addr, &rules.networks, loopback)
}

/// Які адреси вимкнути в mDNS і які ввімкнути назад: `applied` — уже вимкнені, `wanted` — мають бути вимкнені.
#[must_use]
pub fn mute_plan(applied: &[IpAddr], wanted: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let disable = wanted
        .iter()
        .filter(|ip| !applied.contains(ip))
        .copied()
        .collect();
    let enable = applied
        .iter()
        .filter(|ip| !wanted.contains(ip))
        .copied()
        .collect();
    (disable, enable)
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

    /// Адреса інтерфейсу для підставного переліку.
    fn on(name: &str, index: u32, addr: &str, prefix: u8) -> Interface {
        Interface {
            name: name.to_owned(),
            index: Some(index),
            addr: addr.parse().unwrap(),
            prefix,
            loopback: false,
            point_to_point: false,
            down: false,
        }
    }

    /// Які інтерфейси ОС дають підмережі: петлеві, point-to-point і вимкнені — ні; повтори прибрано.
    #[test]
    fn only_usable_interfaces_give_networks() {
        let interface = |addr: &str, prefix, loopback, point_to_point, down| Interface {
            loopback,
            point_to_point,
            down,
            ..on("if", 1, addr, prefix)
        };
        let rules = rules_of([
            interface("192.168.1.10", 24, false, false, false),
            interface("192.168.1.10", 24, false, false, false),
            interface("127.0.0.1", 8, true, false, false),
            interface("10.8.0.2", 24, false, true, false),
            interface("172.16.5.5", 16, false, false, true),
            interface("fd00::10", 64, false, false, false),
        ]);
        assert_eq!(
            rules.networks,
            vec![net("192.168.1.10", 24), net("fd00::10", 64)]
        );
        assert!(rules.muted_addrs.is_empty() && rules.muted_scopes.is_empty());
    }

    /// Перелік інтерфейсів за зразком Windows-хоста (адреси умовні): Ethernet без IPv6, VPN-адаптер з
    /// /32 і fe80, Hyper-V для WSL, петлевий (знахідка №22).
    fn windows_host() -> Vec<Interface> {
        vec![
            Interface {
                loopback: true,
                ..on("Loopback Pseudo-Interface 1", 1, "127.0.0.1", 8)
            },
            Interface {
                loopback: true,
                ..on("Loopback Pseudo-Interface 1", 1, "::1", 128)
            },
            on("VPN", 2, "10.99.0.3", 32),
            on("VPN", 2, "fe80::1111:2222:3333:4444", 64),
            on("Ethernet", 11, "192.168.0.50", 24),
            on("vEthernet (WSL (Hyper-V firewall))", 25, "172.20.0.1", 20),
            on(
                "vEthernet (WSL (Hyper-V firewall))",
                25,
                "fe80::5555:6666:7777:8888",
                64,
            ),
        ]
    }

    #[test]
    fn on_a_windows_host_the_single_address_tunnel_is_excluded_whole() {
        let rules = rules_of(windows_host());
        assert_eq!(
            rules.networks,
            vec![
                net("172.20.0.1", 20),
                net("192.168.0.50", 24),
                net("fe80::5555:6666:7777:8888", 64),
            ]
        );
        assert_eq!(rules.muted_scopes, vec![2]);
        let muted: Vec<IpAddr> = vec![
            "10.99.0.3".parse().unwrap(),
            "fe80::1111:2222:3333:4444".parse().unwrap(),
        ];
        assert_eq!(rules.muted_addrs, muted);
        // fe80 через тунель — ні; fe80 через WSL і Ethernet-сусід — так; сам тунель і його «сусіди» — ні.
        assert_eq!(
            judge(&v6("fe80::5555:6666:7777:8888", 2), &rules, false),
            Verdict::Outside
        );
        assert_eq!(
            judge(&v6("fe80::1111:2222:3333:4444", 25), &rules, false),
            Verdict::Allowed
        );
        assert_eq!(judge(&v4("192.168.0.20"), &rules, false), Verdict::Allowed);
        for tunnel in ["10.99.0.3", "10.99.0.1"] {
            assert_eq!(judge(&v4(tunnel), &rules, false), Verdict::Outside);
        }
        // mDNS: вимкнути на тунелі — і лише на ньому.
        let (disable, enable) = mute_plan(&[], &rules.muted_addrs);
        assert_eq!(disable, muted);
        assert!(enable.is_empty());
    }

    /// /31 — так само тунель; адаптер із /30 і ширше — звичайна мережа; одна IPv4 /32 виключає й усі інші
    /// адреси того самого інтерфейсу; інший інтерфейс з тим самим індексом, але іншою назвою, не зачіпається.
    #[test]
    fn slash_31_is_a_tunnel_and_slash_30_is_not() {
        let rules = rules_of([
            on("wg0", 7, "10.9.0.0", 31),
            on("wg0", 7, "fd00:9::1", 64),
            on("ppp-like", 8, "10.10.0.1", 30),
            on("ppp-like", 8, "fe80::8", 64),
            on("other", 7, "192.168.5.5", 24),
        ]);
        assert_eq!(
            rules.networks,
            vec![
                net("10.10.0.1", 30),
                net("192.168.5.5", 24),
                net("fe80::8", 64)
            ]
        );
        assert_eq!(rules.muted_scopes, vec![7]);
        assert_eq!(rules.muted_addrs.len(), 2);
    }

    /// Адаптер лише з fe80 (без IPv4) — не тунель за цим правилом: мережа без маршрутизатора й DHCP дає саме
    /// його (ADR-0088), тож він лишається.
    #[test]
    fn an_adapter_with_only_link_local_is_kept() {
        let rules = rules_of([
            on("cable", 4, "fe80::4", 64),
            on("cable", 4, "169.254.3.4", 16),
        ]);
        assert!(rules.muted_scopes.is_empty());
        assert_eq!(judge(&v6("fe80::9", 4), &rules, false), Verdict::Allowed);
    }

    #[test]
    fn mute_plan_disables_new_tunnels_and_enables_gone_ones() {
        let a: IpAddr = "10.99.0.3".parse().unwrap();
        let b: IpAddr = "10.45.0.3".parse().unwrap();
        assert_eq!(mute_plan(&[a], &[a]), (vec![], vec![]));
        assert_eq!(mute_plan(&[a], &[b]), (vec![b], vec![a]));
    }

    /// Платформа (Android) дає адреси однієї мережі: IPv4 /32 серед них — уся мережа виключена.
    #[test]
    fn a_platform_network_with_a_slash_32_is_dropped() {
        let shared = SharedNetworks::new();
        shared.set([net("10.99.0.3", 32), net("fd00::3", 64)]);
        assert!(shared.get().is_empty());
        shared.set([net("192.168.43.5", 24)]);
        assert_eq!(shared.get(), vec![net("192.168.43.5", 24)]);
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
