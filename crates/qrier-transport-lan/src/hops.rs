//! TTL 1 (IPv4) і hop limit 1 (IPv6) на всіх сокетах транспорту (рішення власника 2026-11-19, ADR-0088,
//! ревізія 2): маршрутизатор відкидає пакет, якому лишився один крок, тож ні вихідне з'єднання, ні відповідь
//! слухача (SYN-ACK) не пройдуть за межі своєї мережі. На слухачі теж: інакше рукостискання з вузлом за
//! маршрутизатором завершилося б і лише потім з'єднання відкинуло б правило.
//!
//! Опції ставляться без особливих прав (Windows, Linux, Android), а прийнятий сокет успадковує їх від слухача;
//! для певності вони ставляться й на ньому. Якщо ОС відмовила, сокет не використовується: краще без
//! з'єднання, ніж з'єднання без цієї межі. Багатоадресних сокетів mDNS це не стосується: їх тримає `mdns-sd`
//! з TTL 255 (RFC 6762, розд. 11), а 224.0.0.251 і ff02::fb маршрутизатори й так не пересилають.

use socket2::SockRef;

/// Скільки кроків дозволено пакету: один, лише до сусіда в тій самій мережі.
pub const HOPS: u32 = 1;

/// Ставить TTL 1 і hop limit 1. Сокет IPv6 подвійного стеку несе й IPv4, тож на ньому — обидві опції;
/// на сокеті лише IPv6 опцію IPv4 ОС може не прийняти, і це не помилка.
///
/// # Помилки
///
/// Помилка ОС, якщо потрібну опцію не встановлено.
pub fn limit<'s>(socket: impl Into<SockRef<'s>>, ipv6: bool) -> std::io::Result<()> {
    let socket = socket.into();
    if ipv6 {
        socket.set_unicast_hops_v6(HOPS)?;
        if let Err(error) = socket.set_ttl_v4(HOPS)
            && !socket.only_v6().unwrap_or(false)
        {
            return Err(error);
        }
    } else {
        socket.set_ttl_v4(HOPS)?;
    }
    Ok(())
}

/// Чи стоїть межа на сокеті: TTL або hop limit дорівнює [`HOPS`].
#[must_use]
pub fn limited<'s>(socket: impl Into<SockRef<'s>>, ipv6: bool) -> bool {
    let socket = socket.into();
    if ipv6 {
        socket.unicast_hops_v6().is_ok_and(|hops| hops == HOPS)
            && (socket.only_v6().unwrap_or(false) || socket.ttl_v4().is_ok_and(|ttl| ttl == HOPS))
    } else {
        socket.ttl_v4().is_ok_and(|ttl| ttl == HOPS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_families_get_one_hop_without_special_rights() {
        assert_eq!(
            HOPS, 1,
            "рівно один крок: лише до сусіда в тій самій мережі"
        );
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(!limited(&v4, false), "типовий TTL більший за 1");
        limit(&v4, false).unwrap();
        assert!(limited(&v4, false));
        assert_eq!(SockRef::from(&v4).ttl_v4().unwrap(), 1);
        if let Ok(v6) = std::net::TcpListener::bind("[::1]:0") {
            limit(&v6, true).unwrap();
            assert!(limited(&v6, true));
        }
    }
}
