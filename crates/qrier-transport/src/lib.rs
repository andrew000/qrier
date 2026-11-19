//! Трейт транспорту Qrier: як вузол знаходить співрозмовників і отримує лінк — двонапрямний потік
//! байтів, у якому `qrier-sync` веде зустріч.
//!
//! Транспорт **лише дає байти й події**. Він не розбирає Noise, не знає про bundle, контакти чи
//! сховище і не вирішує, коли зустрічатися. Автентифікацію й шифрування дає сесія `qrier-sync`
//! усередині лінка (ADR-0069). Тому крейт не залежить ні від `qrier-sync`, ні від сховища: клас лінка
//! й `transport_id` він має власні, а вузол перекладає їх у `LinkCaps`. Правила описано в
//! `docs/crates/qrier-transport.md`.
//!
//! ```
//! use qrier_transport::{Presence, dials_first};
//!
//! // Обидва анонсуються: з'єднується той, у кого менший `ephemeral_id`, тож зустріч одна.
//! let (a, b) = ([1; 16], [2; 16]);
//! assert!(dials_first(&a, &b, Presence::Announce));
//! assert!(!dials_first(&b, &a, Presence::Announce));
//! // Пасивного ніхто не бачить, тому він з'єднується сам.
//! assert!(dials_first(&b, &a, Presence::Passive));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::fmt;
use core::future::Future;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

/// Довжина `ephemeral_id`, байтів.
pub const EPHEMERAL_LEN: usize = 16;

/// `ephemeral_id` вузла: випадковий, не пов'язаний з identity, змінюється разом із ключем лінка
/// (ADR-0015, ADR-0060). Той самий, яким сховище позначає peer.
pub type Ephemeral = [u8; EPHEMERAL_LEN];

/// Як лінк передає Noise-повідомлення. Значення відповідають `Framing` у `qrier-sync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// Надійний упорядкований потік байтів.
    Stream,
    /// Лінк із обмеженим повідомленням: кадри не довші за `mtu`.
    Frames {
        /// Найбільша довжина кадру разом із заголовком.
        mtu: u16,
    },
}

/// Клас лінка. Значення відповідають `LinkClass` у `qrier-sync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkClass {
    /// Вузький лінк (BLE): скільки байтів обома напрямками очікується за контакт.
    Low {
        /// Байтів за контакт.
        contact_bytes: u32,
    },
    /// Широкий лінк (LAN).
    High,
}

/// Хто відкрив лінк. Той, хто з'єднався, веде рукостискання Noise як `Initiator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Цей вузол з'єднався.
    Dialer,
    /// Цей вузол прийняв з'єднання.
    Listener,
}

/// Властивості лінка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    /// Як лінк передає повідомлення.
    pub framing: Framing,
    /// Клас.
    pub class: LinkClass,
    /// Ідентифікатор транспорту для `prologue` Noise: 0 — симулятор, 1 — LAN (`protocol/sync.md`).
    pub transport_id: u16,
    /// Хто відкрив лінк.
    pub role: Role,
}

/// Чи анонсується вузол.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// Анонс і прийом з'єднань.
    Announce,
    /// Без анонсу й без прийому: лише пошук інших і вихідні з'єднання.
    Passive,
}

/// Адреса співрозмовника всередині одного транспорту. Вміст непрозорий: його розуміє лише транспорт,
/// що її видав.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerAddr {
    transport_id: u16,
    bytes: Vec<u8>,
}

impl PeerAddr {
    /// Адреса з байтів транспорту.
    #[must_use]
    pub const fn new(transport_id: u16, bytes: Vec<u8>) -> Self {
        Self {
            transport_id,
            bytes,
        }
    }

    /// Транспорт, що видав адресу.
    #[must_use]
    pub const fn transport_id(&self) -> u16 {
        self.transport_id
    }

    /// Байти адреси.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Сигнал «рукостискання Noise завершено»: транспорт знімає з лінка обмеження незавершеного
/// з'єднання (ліміт і таймаут, ADR-0069). Повторний виклик нічого не робить.
#[derive(Clone, Default)]
pub struct HandshakeSignal(Option<Arc<dyn Fn() + Send + Sync>>);

impl HandshakeSignal {
    /// Сигнал, що викликає `on_done`.
    #[must_use]
    pub fn new(on_done: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self(Some(on_done))
    }

    /// Повідомляє транспорт, що рукостискання завершено.
    pub fn done(&self) {
        if let Some(on_done) = &self.0 {
            on_done();
        }
    }
}

impl fmt::Debug for HandshakeSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HandshakeSignal")
            .field(&self.0.is_some())
            .finish()
    }
}

/// Відкритий лінк: двонапрямний потік байтів і його властивості.
pub trait LinkIo: AsyncRead + AsyncWrite + Unpin + Send {
    /// Властивості лінка.
    fn info(&self) -> LinkInfo;

    /// `ephemeral_id` співрозмовника, якщо транспорт його знає з анонсу.
    fn peer(&self) -> Option<Ephemeral>;

    /// Сигнал завершеного рукостискання. Береться до того, як лінк віддано циклу зустрічі.
    fn handshake_signal(&self) -> HandshakeSignal;
}

/// Подія транспорту.
pub enum TransportEvent {
    /// Знайдено співрозмовника.
    PeerSeen {
        /// Куди з'єднуватися.
        addr: PeerAddr,
        /// Його `ephemeral_id` з анонсу.
        ephemeral: Ephemeral,
    },
    /// Співрозмовник зник з ефіру.
    PeerGone {
        /// Його `ephemeral_id`.
        ephemeral: Ephemeral,
    },
    /// Співрозмовника видно, але жодна його адреса не проходить правило транспорту (LAN: «лише своя
    /// підмережа», ADR-0088). Кликати його нема куди; якщо раніше був [`TransportEvent::PeerSeen`], він більше
    /// не чинний. Наступний `PeerSeen` (наприклад, після зміни мережі) знову робить співрозмовника досяжним.
    PeerOutside {
        /// Його `ephemeral_id`.
        ephemeral: Ephemeral,
    },
    /// Вхідне з'єднання.
    Incoming(Box<dyn LinkIo>),
}

impl fmt::Debug for TransportEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerSeen { addr, ephemeral } => f
                .debug_struct("PeerSeen")
                .field("addr", addr)
                .field("ephemeral", ephemeral)
                .finish(),
            Self::PeerGone { ephemeral } => f
                .debug_struct("PeerGone")
                .field("ephemeral", ephemeral)
                .finish(),
            Self::PeerOutside { ephemeral } => f
                .debug_struct("PeerOutside")
                .field("ephemeral", ephemeral)
                .finish(),
            Self::Incoming(link) => f.debug_tuple("Incoming").field(&link.info()).finish(),
        }
    }
}

/// Помилка транспорту.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// Помилка вводу-виводу.
    Io(std::io::Error),
    /// Помилка дискавері.
    Discovery(String),
    /// Адресу видав інший транспорт або вона пошкоджена.
    BadAddr,
    /// Не вдалося з'єднатися за жодною адресою, а точніша причина невідома.
    Unreachable,
    /// Транспорт закрито.
    Closed,
    /// З'єднання не встановилося вчасно за жодною адресою.
    TimedOut,
    /// Співрозмовник або мережа відмовили: скидання з'єднання, «немає маршруту» тощо.
    Refused,
    /// Адреси є, але жодна не проходить правило транспорту (LAN: «лише своя підмережа», ADR-0088), тож спроб
    /// не було.
    OutsideSubnet,
    /// Немає жодної придатної адреси (наприклад, IPv6 link-local без інтерфейсу), тож спроб не було.
    NoAddress,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "ввід-вивід: {error}"),
            Self::Discovery(text) => write!(f, "дискавері: {text}"),
            Self::BadAddr => f.write_str("адреса іншого транспорту або пошкоджена"),
            Self::Unreachable => f.write_str("жодна адреса не відповіла"),
            Self::Closed => f.write_str("транспорт закрито"),
            Self::TimedOut => f.write_str("тайм-аут з'єднання"),
            Self::Refused => f.write_str("відмова з'єднання"),
            Self::OutsideSubnet => f.write_str("жодна адреса не у своїй підмережі"),
            Self::NoAddress => f.write_str("немає придатної адреси"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TransportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Транспорт: дискавері, вхідні й вихідні лінки. Не знає, що робиться в лінку.
pub trait Transport: Send + Sync {
    /// Ідентифікатор транспорту для `prologue` Noise.
    fn transport_id(&self) -> u16;

    /// Новий `ephemeral_id` вузла: попередній анонс знімається, з'являється новий. Викликається при
    /// ротації ключа лінка (15 хв).
    ///
    /// # Помилки
    ///
    /// [`TransportError`].
    fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError>;

    /// Анонс або пасивний режим.
    ///
    /// # Помилки
    ///
    /// [`TransportError`].
    fn set_presence(&mut self, presence: Presence) -> Result<(), TransportError>;

    /// Наступна подія.
    fn next_event(&mut self)
    -> impl Future<Output = Result<TransportEvent, TransportError>> + Send;

    /// Вихідний лінк до співрозмовника.
    fn connect(
        &self,
        addr: &PeerAddr,
    ) -> impl Future<Output = Result<Box<dyn LinkIo>, TransportError>> + Send;
}

/// Майбутнє в купі: те, що повертають методи [`DynTransport`].
pub type BoxFuture<'a, T> = core::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// [`Transport`] без `impl Future` у сигнатурах, тож його можна тримати як `Box<dyn DynTransport>` і
/// мати кілька різних транспортів в одному списку (рішення власника 2026-11-10, `docs/plan-core.md`).
/// Реалізовано для кожного [`Transport`]; новий транспорт нічого окремо не реалізує.
pub trait DynTransport: Send + Sync {
    /// Як [`Transport::transport_id`].
    fn transport_id(&self) -> u16;

    /// Як [`Transport::set_identity`].
    ///
    /// # Помилки
    ///
    /// [`TransportError`].
    fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError>;

    /// Як [`Transport::set_presence`].
    ///
    /// # Помилки
    ///
    /// [`TransportError`].
    fn set_presence(&mut self, presence: Presence) -> Result<(), TransportError>;

    /// Як [`Transport::next_event`].
    fn next_event(&mut self) -> BoxFuture<'_, Result<TransportEvent, TransportError>>;

    /// Як [`Transport::connect`].
    fn connect<'a>(
        &'a self,
        addr: &'a PeerAddr,
    ) -> BoxFuture<'a, Result<Box<dyn LinkIo>, TransportError>>;
}

impl<T: Transport> DynTransport for T {
    fn transport_id(&self) -> u16 {
        Transport::transport_id(self)
    }

    fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError> {
        Transport::set_identity(self, ephemeral)
    }

    fn set_presence(&mut self, presence: Presence) -> Result<(), TransportError> {
        Transport::set_presence(self, presence)
    }

    fn next_event(&mut self) -> BoxFuture<'_, Result<TransportEvent, TransportError>> {
        Box::pin(Transport::next_event(self))
    }

    fn connect<'a>(
        &'a self,
        addr: &'a PeerAddr,
    ) -> BoxFuture<'a, Result<Box<dyn LinkIo>, TransportError>> {
        Box::pin(Transport::connect(self, addr))
    }
}

/// Чи цей вузол з'єднується першим. Коли обидва анонсуються й бачать одне одного, з'єднується той, у
/// кого менший `ephemeral_id`, і зустріч одна. Пасивного вузла ніхто не бачить, тому він з'єднується
/// завжди.
#[must_use]
pub fn dials_first(own: &Ephemeral, peer: &Ephemeral, presence: Presence) -> bool {
    match presence {
        Presence::Passive => true,
        Presence::Announce => own < peer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_one_of_two_announcing_nodes_dials() {
        let (a, b) = ([0x10; 16], [0x20; 16]);
        assert_ne!(
            dials_first(&a, &b, Presence::Announce),
            dials_first(&b, &a, Presence::Announce)
        );
        // Напрям — правило протоколу: вузли з різними правилами чекали б обидва.
        assert!(dials_first(&a, &b, Presence::Announce), "кличе менший");
        assert!(
            !dials_first(&a, &a, Presence::Announce),
            "сам до себе не дзвонить"
        );
    }

    #[test]
    fn passive_node_always_dials() {
        assert!(dials_first(&[0xff; 16], &[0; 16], Presence::Passive));
    }

    #[test]
    fn handshake_signal_calls_back_and_default_does_nothing() {
        let count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = Arc::clone(&count);
        let signal = HandshakeSignal::new(Arc::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        signal.done();
        signal.clone().done();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        HandshakeSignal::default().done();
    }

    /// Фальшивий транспорт: одна подія і з'єднання, що не вдається.
    struct Fake {
        identity: Option<Ephemeral>,
    }

    impl Transport for Fake {
        fn transport_id(&self) -> u16 {
            9
        }

        fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError> {
            self.identity = Some(ephemeral);
            Ok(())
        }

        fn set_presence(&mut self, _presence: Presence) -> Result<(), TransportError> {
            Err(TransportError::Closed)
        }

        async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
            Ok(TransportEvent::PeerGone {
                ephemeral: self.identity.unwrap_or_default(),
            })
        }

        async fn connect(&self, _addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
            Err(TransportError::Unreachable)
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn every_transport_is_a_dyn_transport() {
        let mut list: Vec<Box<dyn DynTransport>> = vec![Box::new(Fake { identity: None })];
        let transport = &mut list[0];
        assert_eq!(transport.transport_id(), 9);
        transport.set_identity([3; 16]).unwrap();
        assert!(matches!(
            transport.set_presence(Presence::Passive),
            Err(TransportError::Closed)
        ));
        assert!(matches!(
            transport.next_event().await,
            Ok(TransportEvent::PeerGone { ephemeral }) if ephemeral == [3; 16]
        ));
        let addr = PeerAddr::new(9, vec![]);
        assert!(matches!(
            transport.connect(&addr).await,
            Err(TransportError::Unreachable)
        ));
    }

    #[test]
    fn peer_addr_keeps_its_transport() {
        let addr = PeerAddr::new(1, vec![1, 2, 3]);
        assert_eq!(addr.transport_id(), 1);
        assert_eq!(addr.bytes(), &[1, 2, 3]);
    }
}
