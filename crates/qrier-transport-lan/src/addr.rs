//! Байти [`PeerAddr`] LAN-транспорту: список адрес сокета. IPv4 іде першим, бо слухач — IPv4.
//!
//! Запис: `4 ‖ ip (4) ‖ port (2, BE)` або `6 ‖ ip (16) ‖ port (2, BE) ‖ scope_id (4, BE)`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use qrier_transport::{PeerAddr, TransportError};

use crate::TRANSPORT_ID;

/// Найбільше адрес в одній [`PeerAddr`]: більше інтерфейсів у вузла LAN не буває.
pub const MAX_ADDRS: usize = 16;

/// Адреси сокета в [`PeerAddr`]: спершу IPv4, далі IPv6, кожна група за зростанням.
#[must_use]
pub fn encode(addrs: &[SocketAddr]) -> PeerAddr {
    let mut sorted: Vec<SocketAddr> = addrs.to_vec();
    sorted.sort_by_key(|addr| (addr.is_ipv6(), *addr));
    sorted.dedup();
    sorted.truncate(MAX_ADDRS);
    let mut bytes = Vec::new();
    for addr in sorted {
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

/// Адреса, на яку можна з'єднатися: не невизначена, не широкомовна й не групова.
#[must_use]
pub fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_round_trip_ipv4_first() {
        let v6: SocketAddr =
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 4000, 0, 3));
        let v4: SocketAddr = "192.168.1.20:4000".parse().unwrap();
        let other: SocketAddr = "10.0.0.2:4001".parse().unwrap();
        let decoded = decode(&encode(&[v6, v4, other, v4])).unwrap();
        assert_eq!(decoded, vec![other, v4, v6]);
        let SocketAddr::V6(scoped) = decoded[2] else {
            panic!("IPv6 останньою");
        };
        assert_eq!(scoped.scope_id(), 3);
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
