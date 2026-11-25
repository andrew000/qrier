//! Два транспорти в одному процесі: mDNS у мережі контейнера, TCP, межі незавершених з'єднань.

use std::time::Duration;

use qrier_transport::{Presence, Role, Transport, TransportEvent};
use qrier_transport_lan::{LanTransport, Limits, decode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(20);

/// Наступна подія `PeerSeen` про `ephemeral`, пропускаючи інші.
async fn seen(transport: &mut LanTransport, ephemeral: [u8; 16]) -> qrier_transport::PeerAddr {
    timeout(WAIT, async {
        loop {
            if let TransportEvent::PeerSeen { addr, ephemeral: e } =
                transport.next_event().await.unwrap()
                && e == ephemeral
            {
                return addr;
            }
        }
    })
    .await
    .expect("mDNS не знайшов співрозмовника")
}

async fn incoming(transport: &mut LanTransport) -> Box<dyn qrier_transport::LinkIo> {
    timeout(WAIT, async {
        loop {
            if let TransportEvent::Incoming(link) = transport.next_event().await.unwrap() {
                return link;
            }
        }
    })
    .await
    .expect("немає вхідного з'єднання")
}

#[tokio::test(flavor = "current_thread")]
async fn announced_node_is_found_and_bytes_flow_both_ways() {
    let (eph_a, eph_b) = ([0x0a; 16], [0x0b; 16]);
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    let mut b = LanTransport::new(Presence::Passive, Limits::default()).unwrap();
    a.set_identity(eph_a).unwrap();
    b.set_identity(eph_b).unwrap();
    assert!(a.local_port().is_some());
    assert_eq!(b.local_port(), None, "пасивний не слухає");

    let addr = seen(&mut b, eph_a).await;
    assert_eq!(
        decode(&addr).unwrap()[0].port(),
        a.local_port().unwrap(),
        "SRV несе порт прослуховування"
    );
    let addrs = decode(&addr).unwrap();
    let (dialed, accepted) = tokio::join!(
        b.connect(&addr),
        timeout(WAIT, async {
            loop {
                if let TransportEvent::Incoming(link) = a.next_event().await.unwrap() {
                    return link;
                }
            }
        })
    );
    let Ok(mut accepted) = accepted else {
        panic!(
            "немає вхідного з'єднання: адреси {addrs:?}, вихідне {:?}, відкритих {}, незавершених {}",
            dialed.as_ref().map(|link| link.info()),
            a.open(),
            a.pending()
        );
    };
    let mut dialed = dialed.unwrap();
    assert_eq!(dialed.info().role, Role::Dialer);
    assert_eq!(accepted.info().role, Role::Listener);
    assert_eq!(accepted.info().transport_id, 1);
    assert_eq!(a.pending(), 1, "вхідне чекає рукостискання");
    accepted.handshake_signal().done();
    assert_eq!(a.pending(), 0, "сигнал звільняє місце");

    dialed.write_all(b"noise?").await.unwrap();
    let mut buf = [0; 6];
    accepted.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"noise?");
    accepted.write_all(b"ok").await.unwrap();
    let mut back = [0; 2];
    dialed.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ok");
}

#[tokio::test(flavor = "current_thread")]
async fn connections_over_the_pending_limit_are_closed_at_once() {
    // Межі адреси зняті: обидва з'єднання йдуть із 127.0.0.1, а перевіряється саме ліміт незавершених.
    let limits = Limits {
        pending: 1,
        ..unbounded()
    };
    let mut a = LanTransport::new(Presence::Announce, limits).unwrap();
    a.allow_loopback();
    a.set_identity([0x1a; 16]).unwrap();
    let port = a.local_port().unwrap();
    let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _held = incoming(&mut a).await;
    let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // Друге з'єднання транспорт приймає й одразу закриває, вхідного лінка не з'являється.
    assert!(no_event(&mut a).await, "понад ліміт вхідних немає");
    let mut byte = [0; 1];
    let read = timeout(WAIT, second.read(&mut byte)).await.unwrap();
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "понад ліміт з'єднання закрито"
    );
    first.write_all(b"x").await.unwrap();
    assert_eq!(a.pending(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn unfinished_handshake_is_cut_after_the_timeout_even_unread() {
    let limits = Limits {
        handshake_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let mut a = LanTransport::new(Presence::Announce, limits).unwrap();
    a.allow_loopback();
    a.set_identity([0x2a; 16]).unwrap();
    let port = a.local_port().unwrap();
    let mut dialer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _unread = incoming(&mut a).await;
    assert_eq!(a.pending(), 1);
    let mut byte = [0; 1];
    let read = timeout(WAIT, dialer.read(&mut byte)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "сторож закрив сокет");
    assert_eq!(a.pending(), 0, "місце звільнено");
}

#[tokio::test(flavor = "current_thread")]
async fn rotation_moves_to_a_new_port_and_passive_withdraws() {
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    a.set_identity([0x3a; 16]).unwrap();
    let first = a.local_port().unwrap();
    a.set_identity([0x3b; 16]).unwrap();
    let second = a.local_port().unwrap();
    assert_ne!(first, second, "новий порт на кожну ротацію");
    assert!(
        TcpStream::connect(("127.0.0.1", first)).await.is_err(),
        "старий порт закрито"
    );
    a.set_presence(Presence::Passive).unwrap();
    assert_eq!(a.local_port(), None);
    assert!(TcpStream::connect(("127.0.0.1", second)).await.is_err());
    a.set_presence(Presence::Announce).unwrap();
    assert!(a.local_port().is_some());
}

/// Сусід бачить ротацію: старий `ephemeral_id` зникає з ефіру, новий з'являється.
#[tokio::test(flavor = "current_thread")]
async fn neighbour_sees_the_old_identity_go_and_the_new_one_come() {
    let (old, new) = ([0x5a; 16], [0x5b; 16]);
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    let mut b = LanTransport::new(Presence::Passive, Limits::default()).unwrap();
    a.set_identity(old).unwrap();
    b.set_identity([0x5c; 16]).unwrap();
    seen(&mut b, old).await;
    a.set_identity(new).unwrap();
    let (mut gone, mut came) = (false, false);
    timeout(WAIT, async {
        while !(gone && came) {
            match b.next_event().await.unwrap() {
                TransportEvent::PeerGone { ephemeral } if ephemeral == old => gone = true,
                TransportEvent::PeerSeen { ephemeral, .. } if ephemeral == new => came = true,
                _ => {}
            }
        }
    })
    .await
    .expect("старий анонс не знято або новий не з'явився");
}

#[tokio::test(flavor = "current_thread")]
async fn own_announcement_and_other_versions_are_not_reported() {
    let own = [0x4a; 16];
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    a.set_identity(own).unwrap();
    // Чужий вузол із правильним ім'ям, але іншою версією, і наш вузол версії 1.
    let daemon = mdns_sd::ServiceDaemon::new().unwrap();
    let (other_version, ours) = ([0x4b; 16], [0x4c; 16]);
    for (ephemeral, version) in [(other_version, "2"), (ours, "1")] {
        let info = mdns_sd::ServiceInfo::new(
            qrier_transport_lan::SERVICE_TYPE,
            &qrier_transport_lan::instance_name(&ephemeral),
            &qrier_transport_lan::host_name(&ephemeral),
            "",
            40_000,
            &[("v", version)][..],
        )
        .unwrap()
        .enable_addr_auto();
        daemon.register(info).unwrap();
    }
    let mut reported = Vec::new();
    let _ = timeout(Duration::from_secs(6), async {
        loop {
            if let TransportEvent::PeerSeen { ephemeral, .. } = a.next_event().await.unwrap() {
                reported.push(ephemeral);
                if ephemeral == ours {
                    // Дочекаємося ще трохи: інші події могли прийти пізніше.
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    })
    .await;
    assert!(
        reported.contains(&ours),
        "вузол версії 1 знайдено: {reported:?}"
    );
    assert!(!reported.contains(&own), "власний анонс не повідомляється");
    assert!(
        !reported.contains(&other_version),
        "інша версія не повідомляється"
    );
    let _ = daemon.shutdown();
}

/// Межі за адресою й загальна зняті: тест вмикає лише ту, яку перевіряє.
fn unbounded() -> Limits {
    Limits {
        open: usize::MAX,
        per_addr_open: usize::MAX,
        per_addr_per_minute: usize::MAX,
        ..Limits::default()
    }
}

/// Чи сокет закрито з того боку: читання дає кінець потоку або помилку.
async fn closed(stream: &mut TcpStream) -> bool {
    let mut byte = [0; 1];
    matches!(
        timeout(WAIT, stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// Вхідного лінка немає протягом пів секунди: відхилене з'єднання транспорт не показує. Анонси інших
/// тестів у тій самій мережі (`PeerSeen`, `PeerGone`) пропускаються.
async fn no_event(transport: &mut LanTransport) -> bool {
    let incoming = timeout(Duration::from_millis(500), async {
        loop {
            if let TransportEvent::Incoming(_) = transport.next_event().await.unwrap() {
                return;
            }
        }
    })
    .await;
    incoming.is_err()
}

#[tokio::test(flavor = "current_thread")]
async fn second_link_from_the_same_address_waits_until_the_first_ends() {
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    a.allow_loopback();
    a.set_identity([0x6a; 16]).unwrap();
    let port = a.local_port().unwrap();
    let _first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let link = incoming(&mut a).await;
    link.handshake_signal().done();
    let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(
        no_event(&mut a).await,
        "друге з тієї самої адреси не допущено"
    );
    assert!(closed(&mut second).await, "і закрито одразу");
    assert_eq!(a.open(), 1);
    drop(link);
    assert_eq!(a.open(), 0, "знищений лінк звільняє місце адреси");
    let _third = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _again = incoming(&mut a).await;
}

#[tokio::test(flavor = "current_thread")]
async fn total_open_limit_holds_after_the_handshake_too() {
    let limits = Limits {
        open: 1,
        ..unbounded()
    };
    let mut a = LanTransport::new(Presence::Announce, limits).unwrap();
    a.allow_loopback();
    a.set_identity([0x7a; 16]).unwrap();
    let port = a.local_port().unwrap();
    let _first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let link = incoming(&mut a).await;
    link.handshake_signal().done();
    assert_eq!(a.pending(), 0, "рукостискання завершено");
    let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(
        no_event(&mut a).await,
        "загальний ліміт діє і після рукостискання"
    );
    assert!(closed(&mut second).await);
}

#[tokio::test(flavor = "current_thread")]
async fn new_connections_from_one_address_are_rate_limited() {
    let limits = Limits {
        per_addr_per_minute: 2,
        ..unbounded()
    };
    let mut a = LanTransport::new(Presence::Announce, limits).unwrap();
    a.allow_loopback();
    a.set_identity([0x8a; 16]).unwrap();
    let port = a.local_port().unwrap();
    for _ in 0..2 {
        let _stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        drop(incoming(&mut a).await);
    }
    let mut third = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(no_event(&mut a).await, "третє за хвилину не допущено");
    assert!(closed(&mut third).await);
    assert_eq!(a.open(), 0);
}

/// Чи є на машині IPv6 (хоча б `::1`). Без нього перевірка IPv6 неможлива: тест каже це вголос.
fn ipv6_available() -> bool {
    std::net::TcpListener::bind("[::1]:0").is_ok()
}

/// Обидві родини адрес доходять до того самого порту (ADR-0083). Відтворює падіння CI: mDNS дав лише
/// адреси IPv6, а слухач був лише IPv4.
#[tokio::test(flavor = "current_thread")]
async fn both_address_families_reach_the_same_port() {
    let mut a = LanTransport::new(Presence::Announce, unbounded()).unwrap();
    let mut b = LanTransport::new(Presence::Passive, unbounded()).unwrap();
    a.allow_loopback();
    b.allow_loopback();
    a.set_identity([0x1c; 16]).unwrap();
    let port = a.local_port().unwrap();
    let mut families = vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))];
    if ipv6_available() {
        families.push(std::net::SocketAddr::from((
            std::net::Ipv6Addr::LOCALHOST,
            port,
        )));
    } else {
        eprintln!("УВАГА: IPv6 на цій машині немає — перевірено лише IPv4");
    }
    for socket in families {
        // Лише одна адреса в PeerAddr: з\'єднання мусить пройти саме нею.
        let only = qrier_transport_lan::encode(&[socket]);
        assert_eq!(decode(&only).unwrap(), vec![socket]);
        let (dialed, accepted) = tokio::join!(b.connect(&only), incoming(&mut a));
        assert!(dialed.is_ok(), "{socket}: {:?}", dialed.err());
        accepted.handshake_signal().done();
    }
}

/// Мертва перша адреса не з'їдає весь час: кожна дістає частку бюджету, і жива друга з'єднується
/// в межах `connect_timeout`.
#[tokio::test(flavor = "current_thread")]
async fn a_dead_first_address_leaves_time_for_the_next() {
    let limits = Limits {
        connect_timeout: Duration::from_secs(2),
        ..unbounded()
    };
    let mut a = LanTransport::new(Presence::Announce, limits).unwrap();
    let mut b = LanTransport::new(Presence::Passive, limits).unwrap();
    a.allow_loopback();
    b.allow_loopback();
    a.set_identity([0x1d; 16]).unwrap();
    let port = a.local_port().unwrap();
    // 10.255.255.1 — приватна адреса, якої в мережі тесту немає: відповіді не буде, а ранг IPv4 ставить її
    // першою. Публічна TEST-NET тут не годиться: правило лише локальних адрес відкидає її ще до спроби
    // (ADR-0088).
    let dead = std::net::SocketAddr::from(([10, 255, 255, 1], port));
    if ipv6_available() {
        let live = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
        let addr = qrier_transport_lan::encode(&[live, dead]);
        assert_eq!(
            decode(&addr).unwrap(),
            vec![dead, live],
            "IPv4 раніше за IPv6"
        );
        let started = std::time::Instant::now();
        let (dialed, accepted) = tokio::join!(b.connect(&addr), incoming(&mut a));
        assert!(dialed.is_ok(), "{:?}", dialed.err());
        accepted.handshake_signal().done();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    } else {
        eprintln!("УВАГА: IPv6 на цій машині немає — перевірено лише відмову мертвої адреси");
    }

    // Лише мертва адреса: відмова не пізніше за бюджет.
    let started = std::time::Instant::now();
    let refused = b.connect(&qrier_transport_lan::encode(&[dead])).await;
    assert!(refused.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

/// Анонс сусіда не несе петлевих адрес: `127.0.0.1` із чужого анонсу вела б до власної машини (ADR-0083).
/// Що вхідний лінк від знайденого вузла несе його `ephemeral_id`, тут не перевіряється: у контейнері всі
/// транспорти паралельних тестів мають ту саму IP, і впізнавання за адресою неоднозначне. Зведення адреси
/// джерела до IPv4 перевіряє модульний тест `canonical`.
#[tokio::test(flavor = "current_thread")]
async fn announcements_carry_no_loopback_addresses() {
    let (eph_a, eph_b) = ([0x9a; 16], [0x9b; 16]);
    let mut a = LanTransport::new(Presence::Announce, unbounded()).unwrap();
    let mut b = LanTransport::new(Presence::Announce, unbounded()).unwrap();
    a.set_identity(eph_a).unwrap();
    b.set_identity(eph_b).unwrap();
    let to_a = seen(&mut b, eph_a).await;
    assert!(
        decode(&to_a)
            .unwrap()
            .iter()
            .all(|socket| !socket.ip().is_loopback()),
        "петлева адреса в анонсі: {:?}",
        decode(&to_a)
    );
    let (dialed, accepted) = tokio::join!(b.connect(&to_a), incoming(&mut a));
    assert_eq!(
        dialed.unwrap().peer(),
        Some(eph_a),
        "вихідний несе мітку знайденого"
    );
    accepted.handshake_signal().done();
}

/// Типова межа частоти — 12 нових з'єднань з однієї адреси за хвилину (рішення власника 2026-11-11).
#[test]
fn default_rate_limit_is_twelve_a_minute() {
    assert_eq!(Limits::default().per_addr_per_minute, 12);
    assert_eq!(qrier_transport_lan::PER_ADDR_PER_MINUTE, 12);
}

/// Ознака «чули mDNS» для підказки про брандмауер (ADR-0084): до анонсу її немає, а власний анонс, який
/// транспорт не повідомляє як співрозмовника, її ставить.
#[tokio::test(flavor = "current_thread")]
async fn own_announcement_alone_sets_the_heard_flag() {
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    let heard = a.heard();
    assert!(
        !heard.load(std::sync::atomic::Ordering::Relaxed),
        "ще нічого не чули"
    );
    let own = [0xd1; 16];
    a.set_identity(own).unwrap();
    let found = timeout(WAIT, async {
        while !heard.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok(Ok(TransportEvent::PeerSeen { ephemeral, .. })) =
                timeout(Duration::from_millis(200), a.next_event()).await
            {
                assert_ne!(ephemeral, own, "власний анонс не повідомляється");
            }
        }
    })
    .await;
    assert!(found.is_ok(), "власний анонс не почуто за {WAIT:?}");
}

/// Чужа ознака «чули mDNS» (`set_heard`, ADR-0097): ставиться саме вона, а не та, що була в транспорті.
#[tokio::test(flavor = "current_thread")]
async fn a_shared_heard_flag_is_the_one_that_gets_set() {
    let mut a = LanTransport::new(Presence::Announce, Limits::default()).unwrap();
    let own_flag = a.heard();
    let shared = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    a.set_heard(std::sync::Arc::clone(&shared));
    assert!(std::sync::Arc::ptr_eq(&a.heard(), &shared));
    a.set_identity([0xd2; 16]).unwrap();
    let found = timeout(WAIT, async {
        while !shared.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = timeout(Duration::from_millis(200), a.next_event()).await;
        }
    })
    .await;
    assert!(found.is_ok(), "власний анонс не почуто за {WAIT:?}");
    assert!(
        !own_flag.load(std::sync::atomic::Ordering::Relaxed),
        "стара ознака не змінюється"
    );
}

/// Правило лише локальних адрес (ADR-0088): на публічну адресу транспорт навіть не пробує з'єднатися, а
/// з петлевою — ні в один бік, якщо тести її не дозволили. `PeerAddr` будується вручну, бо `encode` лише
/// форматує, а не перевіряє.
#[tokio::test(flavor = "current_thread")]
async fn public_and_loopback_addresses_are_never_dialed() {
    let b = LanTransport::new(Presence::Passive, unbounded()).unwrap();
    for socket in [
        "8.8.8.8:4000",
        "100.64.0.1:4000",
        "[2001:db8::1]:4000",
        "[2a00:1450::1]:4000",
        "127.0.0.1:4000",
        "[::1]:4000",
    ] {
        let socket: std::net::SocketAddr = socket.parse().unwrap();
        let addr = qrier_transport_lan::encode(&[socket]);
        let started = std::time::Instant::now();
        let refused = b.connect(&addr).await;
        assert!(
            matches!(refused, Err(qrier_transport::TransportError::Unreachable)),
            "{socket}: {:?}",
            refused.err()
        );
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{socket}: спроби з'єднання не було, а пройшло {:?}",
            started.elapsed()
        );
    }
}

/// З петлевої адреси (нелокальної за правилом) транспорт з'єднання не приймає: сокет закривається одразу,
/// вхідного лінка немає.
#[tokio::test(flavor = "current_thread")]
async fn connections_from_a_non_local_address_are_closed_at_once() {
    let mut a = LanTransport::new(Presence::Announce, unbounded()).unwrap();
    a.set_identity([0x1e; 16]).unwrap();
    let port = a.local_port().unwrap();
    let mut stranger = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(no_event(&mut a).await, "вхідного лінка немає");
    assert!(closed(&mut stranger).await, "і сокет закрито");
    assert_eq!(a.pending(), 0);
    assert_eq!(a.open(), 0);
}
