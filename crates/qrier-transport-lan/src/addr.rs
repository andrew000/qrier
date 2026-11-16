//! Байти [`PeerAddr`] LAN-транспорту: список адрес сокета в порядку спроб (рішення власника 2026-11-11,
//! ADR-0083).
//!
//! Запис: `4 ‖ ip (4) ‖ port (2, BE)` або `6 ‖ ip (16) ‖ port (2, BE) ‖ scope_id (4, BE)`.
//!
//! Порядок спроб: IPv4 приватні та інші → IPv6 глобальні й ULA → IPv4 link-local (169.254/16) → IPv6
//! link-local (fe80::/10) з `scope_id`. Мережа без роутера й DHCP дає вузлам лише link-local адреси, тож
//! вони не відкидаються: IPv6 link-local без `scope_id` (інтерфейсу, на якому прийшов анонс) не має
//! маршруту й не пробується.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use qrier_transport::{PeerAddr, TransportError};

use crate::TRANSPORT_ID;

/// Найбільше адрес в одній [`PeerAddr`]: більше інтерфейсів у вузла LAN не буває.
pub const MAX_ADDRS: usize = 16;

/// Скільки рангів має порядок спроб.
const RANKS: usize = 4;

/// Ранг адреси в порядку спроб; менший пробується раніше.
#[must_use]
pub fn rank(addr: &SocketAddr) -> u8 {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_link_local() => 2,
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(v6) if is_link_local_v6(v6.ip()) => 3,
        SocketAddr::V6(_) => 1,
    }
}

/// `fe80::/10`.
fn is_link_local_v6(ip: &Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// Адреси в порядку спроб, без повторів і непридатних, не більше [`MAX_ADDRS`]. Понад межу кожен ранг
/// дістає місця по черзі, тож link-local адреси не витісняє довгий список інших.
#[must_use]
pub fn ordered(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut groups: [Vec<SocketAddr>; RANKS] = Default::default();
    for addr in addrs.iter().filter(|addr| usable_socket(addr)) {
        let group = &mut groups[usize::from(rank(addr))];
        if !group.contains(addr) {
            group.push(*addr);
        }
    }
    for group in &mut groups {
        group.sort();
    }
    let mut taken = [0usize; RANKS];
    let mut count = 0;
    while count < MAX_ADDRS {
        let before = count;
        for (index, group) in groups.iter().enumerate() {
            if count < MAX_ADDRS && taken[index] < group.len() {
                taken[index] += 1;
                count += 1;
            }
        }
        if count == before {
            break;
        }
    }
    groups
        .iter()
        .zip(taken)
        .flat_map(|(group, take)| group.iter().take(take).copied())
        .collect()
}

/// Адреси сокета в [`PeerAddr`] у порядку спроб ([`ordered`]).
#[must_use]
pub fn encode(addrs: &[SocketAddr]) -> PeerAddr {
    let mut bytes = Vec::new();
    for addr in ordered(addrs) {
        match addr {
            SocketAddr::V4(v4) => {
                bytes.push(4);
                bytes.extend_from_slice(&v4.ip().octets());
                bytes.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                bytes.push(6);
                bytes.extend_from_slice(&v6.ip().octets());
                bytes.extend_from_slice(&v6.port().to_be_bytes());
                bytes.extend_from_slice(&v6.scope_id().to_be_bytes());
            }
        }
    }
    PeerAddr::new(TRANSPORT_ID, bytes)
}

/// Адреси з [`PeerAddr`] у тому самому порядку.
///
/// # Помилки
///
/// [`TransportError::BadAddr`]: адреса іншого транспорту, обірваний запис, невідомий вид, порожній
/// список, нульовий порт.
pub fn decode(addr: &PeerAddr) -> Result<Vec<SocketAddr>, TransportError> {
    if addr.transport_id() != TRANSPORT_ID {
        return Err(TransportError::BadAddr);
    }
    let mut rest = addr.bytes();
    let mut out = Vec::new();
    while let Some((&kind, tail)) = rest.split_first() {
        let (socket, used) = match kind {
            4 if tail.len() >= 6 => {
                let ip = Ipv4Addr::new(tail[0], tail[1], tail[2], tail[3]);
                let port = u16::from_be_bytes([tail[4], tail[5]]);
                (SocketAddr::V4(SocketAddrV4::new(ip, port)), 6)
            }
            6 if tail.len() >= 22 => {
                let mut octets = [0; 16];
                octets.copy_from_slice(&tail[..16]);
                let port = u16::from_be_bytes([tail[16], tail[17]]);
                let scope = u32::from_be_bytes([tail[18], tail[19], tail[20], tail[21]]);
                let ip = Ipv6Addr::from(octets);
                (SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)), 22)
            }
            _ => return Err(TransportError::BadAddr),
        };
        if socket.port() == 0 || out.len() == MAX_ADDRS {
            return Err(TransportError::BadAddr);
        }
        out.push(socket);
        rest = &tail[used..];
    }
    if out.is_empty() {
        return Err(TransportError::BadAddr);
    }
    Ok(out)
}

/// Локальна адреса (рішення власника 2026-11-15, ADR-0088): IPv4 приватні (10/8, 172.16/12, 192.168/16) і
/// link-local (169.254/16); IPv6 ULA (fc00::/7) і link-local (fe80::/10). IPv4 усередині IPv6
/// (`::ffff:a.b.c.d`) оцінюється як IPv4. Петлеві, CGNAT (100.64/10), застарілі site-local (fec0::/10) і
/// глобальні — ні. Транспорт приймає й ініціює з'єднання лише з такими адресами: у локальній мережі
/// нічого іншого не потрібно, а гарантію «без інтернету» на Android дає саме цей код, а не ОС.
#[must_use]
pub fn local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xfe00 == 0xfc00 || is_link_local_v6(&v6),
    }
}

/// Адреса, на яку можна з'єднатися: не невизначена, не широкомовна й не групова.
#[must_use]
pub fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

/// Сокет, на який можна з'єднатися: [`usable`] і, для IPv6 link-local, з відомим інтерфейсом.
#[must_use]
pub fn usable_socket(addr: &SocketAddr) -> bool {
    usable(addr.ip())
        && match addr {
            SocketAddr::V6(v6) => !is_link_local_v6(v6.ip()) || v6.scope_id() != 0,
            SocketAddr::V4(_) => true,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(text: &str, scope: u32) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(text.parse().unwrap(), 4000, 0, scope))
    }

    #[test]
    fn addresses_round_trip_in_the_order_of_attempts() {
        let link_v6 = v6("fe80::1", 3);
        let global_v6 = v6("2001:db8::7", 0);
        let ula = v6("fd00::5", 0);
        let private: SocketAddr = "192.168.1.20:4000".parse().unwrap();
        let other: SocketAddr = "10.0.0.2:4001".parse().unwrap();
        let link_v4: SocketAddr = "169.254.7.9:4000".parse().unwrap();
        let decoded = decode(&encode(&[
            link_v6, link_v4, global_v6, private, ula, other, private,
        ]))
        .unwrap();
        assert_eq!(
            decoded,
            vec![other, private, global_v6, ula, link_v4, link_v6]
        );
        let SocketAddr::V6(scoped) = decoded[5] else {
            panic!("IPv6 link-local останньою");
        };
        assert_eq!(scoped.scope_id(), 3);
    }

    #[test]
    fn link_local_ipv6_without_a_scope_is_not_tried() {
        assert!(!usable_socket(&v6("fe80::1", 0)));
        assert!(usable_socket(&v6("fe80::1", 2)));
        assert!(usable_socket(&v6("febf::1", 2)));
        assert!(
            usable_socket(&v6("fd00::1", 0)),
            "ULA не потребує інтерфейсу"
        );
        assert!(
            usable_socket(&v6("fec0::1", 0)),
            "fec0::/10 — не link-local"
        );
        let only = [v6("fe80::1", 0), "169.254.1.1:4000".parse().unwrap()];
        assert_eq!(ordered(&only), vec![only[1]]);
    }

    #[test]
    fn link_local_addresses_are_not_crowded_out() {
        let mut addrs: Vec<SocketAddr> = (0..30u8)
            .map(|i| SocketAddr::from(([10, 0, 0, i], 4000)))
            .collect();
        addrs.push("169.254.3.3:4000".parse().unwrap());
        addrs.push(v6("fe80::3", 5));
        addrs.push(v6("fd00::3", 0));
        let kept = ordered(&addrs);
        assert_eq!(kept.len(), MAX_ADDRS);
        for wanted in &addrs[30..] {
            assert!(kept.contains(wanted), "{wanted} витіснено");
        }
        assert_eq!(
            kept.iter().filter(|addr| rank(addr) == 0).count(),
            MAX_ADDRS - 3
        );
        assert!(
            kept.windows(2).all(|pair| rank(&pair[0]) <= rank(&pair[1])),
            "порядок рангів"
        );
        assert_eq!(decode(&encode(&addrs)).unwrap(), kept);
    }

    #[test]
    fn damaged_or_foreign_addresses_are_refused() {
        let good = encode(&["10.0.0.2:4001".parse().unwrap()]);
        let bytes = good.bytes().to_vec();
        for bad in [
            PeerAddr::new(0, bytes.clone()),
            PeerAddr::new(TRANSPORT_ID, Vec::new()),
            PeerAddr::new(TRANSPORT_ID, bytes[..bytes.len() - 1].to_vec()),
            PeerAddr::new(TRANSPORT_ID, [&bytes[..], &[9][..]].concat()),
            PeerAddr::new(TRANSPORT_ID, vec![4, 10, 0, 0, 2, 0, 0]),
            PeerAddr::new(TRANSPORT_ID, bytes.repeat(MAX_ADDRS + 1)),
        ] {
            assert!(
                matches!(decode(&bad), Err(TransportError::BadAddr)),
                "{bad:?}"
            );
        }
        assert_eq!(
            decode(&PeerAddr::new(TRANSPORT_ID, bytes.repeat(MAX_ADDRS)))
                .unwrap()
                .len(),
            MAX_ADDRS
        );
    }

    /// Кожен дозволений діапазон і межі поруч із ним; петлеві, CGNAT, site-local і глобальні — ні.
    #[test]
    fn only_private_link_local_and_ula_addresses_are_local() {
        for good in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "169.254.0.1",
            "169.254.255.254",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "::ffff:192.168.1.7",
            "::ffff:169.254.3.3",
        ] {
            assert!(local(good.parse().unwrap()), "{good}");
        }
        for bad in [
            "8.8.8.8",
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.255.255",
            "192.169.0.1",
            "169.253.255.255",
            "169.255.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "::1",
            "::",
            "2001:db8::1",
            "2a00:1450::1",
            "fbff::1",
            "fe00::1",
            "fec0::1",
            "ff02::fb",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
        ] {
            assert!(!local(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn only_unicast_addresses_are_usable() {
        assert!(usable("192.168.1.2".parse().unwrap()));
        assert!(usable("fe80::1".parse().unwrap()));
        for bad in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "::",
            "ff02::fb",
        ] {
            assert!(!usable(bad.parse().unwrap()), "{bad}");
        }
    }
}
