//! Wi-Fi-транспорт телефона: LAN-транспорт (`qrier-transport-lan`, ADR-0069) за «воротами», які відчиняє й
//! зачиняє Kotlin (ADR-0097).
//!
//! Ядро отримує транспорти один раз, на розблокуванні (`Session::unlock`). На телефоні ж мережа й дозвіл
//! з'являються й зникають, поки профіль відкрито: Wi-Fi вмикають і вимикають, телефон переходить в іншу
//! мережу, дозвіл `ACCESS_LOCAL_NETWORK` дають уже після розблокування. Тому ядру дістається [`Gated`] —
//! транспорт, що сам будує й знищує справжній LAN-транспорт за станом [`Gate`]:
//! - ворота зачинено (немає Wi-Fi або дозволу) — транспорту немає, ядро нікого не бачить, профіль працює як
//!   «блокнот»; розблокування від цього не залежить;
//! - Kotlin відчиняє ворота (`QrierNode::set_network(true)`) — транспорт будується заново з поточною міткою
//!   й режимом; повторне відчинення (нова мережа) — знову заново;
//! - помилка транспорту не зупиняє вузол: транспорт знищується, журнал отримує код помилки, а ворота чекають
//!   наступної зміни.
//!
//! Співрозмовники знищеного транспорту ядру оголошуються зниклими (`PeerGone`), щоб воно не кликало їх за
//! старими адресами. Журнал — лише фіксовані слова й коди помилок, без адрес (`diagnostics`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use qrier_core::Presence;
use qrier_transport::{
    DynTransport, Ephemeral, LinkIo, PeerAddr, Transport, TransportError, TransportEvent,
};
use tokio::sync::Notify;

use crate::diagnostics::{DiagnosticEntry, DiagnosticKind, Journal};

/// Будує справжній транспорт для режиму й ознаки «чули анонс» ([`qrier_transport_lan::LanTransport::set_heard`]).
pub(crate) type Factory = Arc<
    dyn Fn(Presence, Arc<AtomicBool>) -> Result<Box<dyn DynTransport>, TransportError>
        + Send
        + Sync,
>;

/// Стан мережі від Kotlin: чи є Wi-Fi і дозвіл, і підмережі інтерфейсу Wi-Fi. Один на процес; переживає
/// блокування.
#[derive(Default)]
pub(crate) struct Gate {
    open: AtomicBool,
    /// Підмережі для правила «лише своя підмережа» (ADR-0088, ревізія 2): з `LinkProperties` Wi-Fi; спільні з
    /// кожним збудованим транспортом і змінюються без перебудови.
    pub(crate) networks: Arc<qrier_transport_lan::SharedNetworks>,
    /// Покоління: кожен виклик [`Gate::set`] його збільшує, і [`Gated`] будує транспорт заново.
    generation: AtomicU64,
    changed: Notify,
}

impl Gate {
    /// Відчиняє чи зачиняє ворота. Кожен виклик — нове покоління: `true` удруге (інша мережа) перебудовує
    /// транспорт.
    pub(crate) fn set(&self, open: bool) {
        self.open.store(open, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
}

/// Транспорт за воротами. Ідентифікатор — той самий, що в LAN-транспорта: для ядра й Noise це той самий
/// транспорт.
pub(crate) struct Gated {
    gate: Arc<Gate>,
    factory: Factory,
    journal: Arc<Journal>,
    transport_id: u16,
    inner: Option<Box<dyn DynTransport>>,
    /// Покоління воріт, для якого збудовано (чи не збудовано) поточний транспорт; `None` — ще жодного.
    built: Option<u64>,
    identity: Option<Ephemeral>,
    presence: Presence,
    /// Кого бачить поточний транспорт: зникнуть разом із ним.
    seen: BTreeSet<Ephemeral>,
    /// Зниклі через знищення транспорту: ядру — `PeerGone` по одному.
    gone: Vec<Ephemeral>,
    heard: Arc<AtomicBool>,
}

/// Що сталося, поки чекали.
enum Waited {
    Event(Result<TransportEvent, TransportError>),
    Changed,
}

impl Gated {
    pub(crate) fn new(
        gate: Arc<Gate>,
        factory: Factory,
        journal: Arc<Journal>,
        transport_id: u16,
        presence: Presence,
        heard: Arc<AtomicBool>,
    ) -> Self {
        Self {
            gate,
            factory,
            journal,
            transport_id,
            inner: None,
            built: None,
            identity: None,
            presence,
            seen: BTreeSet::new(),
            gone: Vec::new(),
            heard,
        }
    }

    fn log(&self, detail: &str) {
        self.journal.push(DiagnosticEntry {
            at: crate::node::now(),
            kind: DiagnosticKind::Wifi,
            detail: detail.to_owned(),
        });
    }

    /// Знищує транспорт; його співрозмовники стають зниклими.
    fn close(&mut self) {
        if self.inner.take().is_some() {
            self.gone.extend(core::mem::take(&mut self.seen));
            self.heard.store(false, Ordering::SeqCst);
        }
    }

    /// Збій транспорту: знищити й записати код; вузол працює далі.
    fn fail(&mut self, error: &TransportError) {
        self.close();
        self.log(&format!("збій: {}", code(error)));
    }

    /// Будує транспорт для покоління `generation`, якщо ворота відчинено.
    fn rebuild(&mut self, generation: u64) {
        let had = self.inner.is_some();
        self.close();
        self.built = Some(generation);
        if !self.gate.is_open() {
            if had {
                self.log("зупинено");
            } else {
                self.log("чекає на мережу");
            }
            return;
        }
        self.heard.store(false, Ordering::SeqCst);
        let mut inner = match (self.factory)(self.presence, Arc::clone(&self.heard)) {
            Ok(inner) => inner,
            Err(error) => {
                self.log(&format!("не запустився: {}", code(&error)));
                return;
            }
        };
        if let Some(identity) = self.identity
            && let Err(error) = inner.set_identity(identity)
        {
            self.log(&format!("не запустився: {}", code(&error)));
            return;
        }
        self.inner = Some(inner);
        self.log("запущено");
    }
}

/// Код помилки транспорту без тексту: текст `mdns-sd` і вводу-виводу може містити адреси.
fn code(error: &TransportError) -> String {
    match error {
        TransportError::Io(error) => format!("ввід-вивід {:?}", error.kind()),
        TransportError::Discovery(_) => "mDNS".to_owned(),
        TransportError::BadAddr => "адреса".to_owned(),
        TransportError::Unreachable => "недосяжно".to_owned(),
        TransportError::Closed => "закрито".to_owned(),
        TransportError::TimedOut => "тайм-аут".to_owned(),
        TransportError::Refused => "відмова".to_owned(),
        TransportError::OutsideSubnet => "поза підмережею".to_owned(),
        TransportError::NoAddress => "немає адреси".to_owned(),
        _ => "інше".to_owned(),
    }
}

impl Transport for Gated {
    fn transport_id(&self) -> u16 {
        self.transport_id
    }

    fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError> {
        self.identity = Some(ephemeral);
        if let Some(inner) = self.inner.as_mut()
            && let Err(error) = inner.set_identity(ephemeral)
        {
            self.fail(&error);
        }
        Ok(())
    }

    fn set_presence(&mut self, presence: Presence) -> Result<(), TransportError> {
        self.presence = presence;
        if let Some(inner) = self.inner.as_mut()
            && let Err(error) = inner.set_presence(presence)
        {
            self.fail(&error);
        }
        Ok(())
    }

    async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
        loop {
            if let Some(ephemeral) = self.gone.pop() {
                return Ok(TransportEvent::PeerGone { ephemeral });
            }
            let gate = Arc::clone(&self.gate);
            // Підписка раніше за перевірку покоління: зміна між ними не губиться.
            let notified = gate.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let generation = gate.generation();
            if self.built != Some(generation) {
                self.rebuild(generation);
                continue;
            }
            let waited = match self.inner.as_mut() {
                None => {
                    notified.await;
                    Waited::Changed
                }
                Some(inner) => tokio::select! {
                    event = inner.next_event() => Waited::Event(event),
                    () = &mut notified => Waited::Changed,
                },
            };
            match waited {
                Waited::Changed => {}
                Waited::Event(Ok(TransportEvent::PeerSeen { addr, ephemeral })) => {
                    self.seen.insert(ephemeral);
                    return Ok(TransportEvent::PeerSeen { addr, ephemeral });
                }
                Waited::Event(Ok(TransportEvent::PeerGone { ephemeral })) => {
                    self.seen.remove(&ephemeral);
                    return Ok(TransportEvent::PeerGone { ephemeral });
                }
                Waited::Event(Ok(TransportEvent::PeerOutside { ephemeral })) => {
                    // Видимий і поза підмережею теж зникає разом із транспортом.
                    self.seen.insert(ephemeral);
                    return Ok(TransportEvent::PeerOutside { ephemeral });
                }
                Waited::Event(Ok(event)) => return Ok(event),
                Waited::Event(Err(error)) => self.fail(&error),
            }
        }
    }

    async fn connect(&self, addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
        match self.inner.as_ref() {
            Some(inner) => inner.connect(addr).await,
            None => Err(TransportError::Unreachable),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::*;

    type Sender = mpsc::UnboundedSender<Result<TransportEvent, TransportError>>;

    /// Справжній транспорт для тесту: події з каналу, журнал викликів.
    struct Fake {
        events: mpsc::UnboundedReceiver<Result<TransportEvent, TransportError>>,
        calls: Arc<Mutex<Vec<String>>>,
        fail_identity: bool,
    }

    impl Transport for Fake {
        fn transport_id(&self) -> u16 {
            1
        }

        fn set_identity(&mut self, ephemeral: Ephemeral) -> Result<(), TransportError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("identity {}", ephemeral[0]));
            if self.fail_identity {
                return Err(TransportError::Io(io::ErrorKind::PermissionDenied.into()));
            }
            Ok(())
        }

        fn set_presence(&mut self, presence: Presence) -> Result<(), TransportError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("presence {presence:?}"));
            Ok(())
        }

        async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
            match self.events.recv().await {
                Some(event) => event,
                None => core::future::pending().await,
            }
        }

        async fn connect(&self, _addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
            Err(TransportError::BadAddr)
        }
    }

    /// Ворота, журнал і фабрика, що віддає кожному збудованому транспорту новий канал подій.
    struct Rig {
        gate: Arc<Gate>,
        journal: Arc<Journal>,
        senders: Arc<Mutex<VecDeque<Sender>>>,
        calls: Arc<Mutex<Vec<String>>>,
        builds: Arc<Mutex<Vec<Presence>>>,
        heard: Arc<AtomicBool>,
    }

    impl Rig {
        fn new() -> Self {
            Self {
                gate: Arc::default(),
                journal: Arc::new(Journal::new(std::path::Path::new("."))),
                senders: Arc::default(),
                calls: Arc::default(),
                builds: Arc::default(),
                heard: Arc::new(AtomicBool::new(false)),
            }
        }

        fn gated(
            &self,
            factory_error: Option<fn() -> TransportError>,
            fail_identity: bool,
        ) -> Gated {
            let (senders, calls, builds) = (
                Arc::clone(&self.senders),
                Arc::clone(&self.calls),
                Arc::clone(&self.builds),
            );
            let factory: Factory = Arc::new(move |presence, heard: Arc<AtomicBool>| {
                if let Some(error) = factory_error {
                    return Err(error());
                }
                builds.lock().unwrap().push(presence);
                heard.store(true, Ordering::SeqCst);
                let (sender, events) = mpsc::unbounded_channel();
                senders.lock().unwrap().push_back(sender);
                Ok(Box::new(Fake {
                    events,
                    calls: Arc::clone(&calls),
                    fail_identity,
                }) as Box<dyn DynTransport>)
            });
            Gated::new(
                Arc::clone(&self.gate),
                factory,
                Arc::clone(&self.journal),
                1,
                Presence::Announce,
                Arc::clone(&self.heard),
            )
        }

        fn sender(&self) -> Sender {
            self.senders
                .lock()
                .unwrap()
                .back()
                .cloned()
                .expect("транспорт збудовано")
        }

        fn log(&self) -> Vec<String> {
            self.journal
                .entries()
                .into_iter()
                .filter(|entry| entry.kind == DiagnosticKind::Wifi)
                .map(|entry| entry.detail)
                .collect()
        }
    }

    fn seen(ephemeral: u8) -> Result<TransportEvent, TransportError> {
        Ok(TransportEvent::PeerSeen {
            addr: PeerAddr::new(1, vec![ephemeral]),
            ephemeral: [ephemeral; 16],
        })
    }

    /// Наступна подія або `None`, якщо за 100 мс нічого.
    async fn next(gated: &mut Gated) -> Option<Result<TransportEvent, TransportError>> {
        tokio::time::timeout(Duration::from_millis(100), Transport::next_event(gated))
            .await
            .ok()
    }

    fn gone(event: Option<Result<TransportEvent, TransportError>>) -> Ephemeral {
        match event {
            Some(Ok(TransportEvent::PeerGone { ephemeral })) => ephemeral,
            other => panic!("очікувався PeerGone, а не {other:?}"),
        }
    }

    async fn unreachable(gated: &Gated) -> bool {
        matches!(
            Transport::connect(gated, &PeerAddr::new(1, vec![1])).await,
            Err(TransportError::Unreachable)
        )
    }

    #[tokio::test]
    async fn a_closed_gate_builds_nothing_and_the_node_just_waits() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, false);
        Transport::set_identity(&mut gated, [7; 16]).unwrap();
        assert!(next(&mut gated).await.is_none());
        assert!(rig.builds.lock().unwrap().is_empty());
        assert_eq!(rig.log(), ["чекає на мережу"]);
        assert!(unreachable(&gated).await);
        assert_eq!(Transport::transport_id(&gated), 1);
    }

    #[tokio::test]
    async fn opening_builds_with_the_current_identity_and_presence_and_forwards_events() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, false);
        Transport::set_identity(&mut gated, [7; 16]).unwrap();
        Transport::set_presence(&mut gated, Presence::Passive).unwrap();
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(*rig.builds.lock().unwrap(), [Presence::Passive]);
        assert_eq!(*rig.calls.lock().unwrap(), ["identity 7"]);
        assert!(rig.heard.load(Ordering::SeqCst));
        rig.sender().send(seen(3)).unwrap();
        assert!(matches!(
            next(&mut gated).await,
            Some(Ok(TransportEvent::PeerSeen { ephemeral, .. })) if ephemeral == [3; 16]
        ));
        // Нова мітка й режим ідуть і в збудований транспорт.
        Transport::set_identity(&mut gated, [8; 16]).unwrap();
        Transport::set_presence(&mut gated, Presence::Announce).unwrap();
        assert_eq!(
            *rig.calls.lock().unwrap(),
            ["identity 7", "identity 8", "presence Announce"]
        );
        // Вихідний лінк — через збудований транспорт.
        assert!(matches!(
            Transport::connect(&gated, &PeerAddr::new(1, vec![1])).await,
            Err(TransportError::BadAddr)
        ));
        assert_eq!(rig.log(), ["запущено"]);
    }

    #[tokio::test]
    async fn closing_announces_every_visible_peer_gone_and_resets_heard() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, false);
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        let sender = rig.sender();
        for peer in [3, 4, 5] {
            sender.send(seen(peer)).unwrap();
            assert!(next(&mut gated).await.is_some());
        }
        sender
            .send(Ok(TransportEvent::PeerGone { ephemeral: [4; 16] }))
            .unwrap();
        assert_eq!(gone(next(&mut gated).await), [4; 16]);
        rig.gate.set(false);
        let mut left = vec![gone(next(&mut gated).await), gone(next(&mut gated).await)];
        left.sort_unstable();
        assert_eq!(left, [[3; 16], [5; 16]]);
        assert!(next(&mut gated).await.is_none());
        assert!(!rig.heard.load(Ordering::SeqCst));
        assert_eq!(rig.log(), ["запущено", "зупинено"]);
        assert!(unreachable(&gated).await);
        // Старий транспорт знищено: його канал подій закрито.
        assert!(sender.send(seen(6)).is_err());
    }

    #[tokio::test]
    async fn opening_again_rebuilds_for_the_new_network() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, false);
        Transport::set_identity(&mut gated, [7; 16]).unwrap();
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        rig.sender().send(seen(3)).unwrap();
        assert!(next(&mut gated).await.is_some());
        rig.gate.set(true);
        assert_eq!(gone(next(&mut gated).await), [3; 16]);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(rig.builds.lock().unwrap().len(), 2);
        assert_eq!(*rig.calls.lock().unwrap(), ["identity 7", "identity 7"]);
        assert_eq!(rig.log(), ["запущено", "запущено"]);
    }

    #[tokio::test]
    async fn a_transport_error_closes_it_without_stopping_the_node() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, false);
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        rig.sender().send(seen(3)).unwrap();
        assert!(next(&mut gated).await.is_some());
        rig.sender()
            .send(Err(TransportError::Io(
                io::ErrorKind::PermissionDenied.into(),
            )))
            .unwrap();
        assert_eq!(gone(next(&mut gated).await), [3; 16]);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(rig.log(), ["запущено", "збій: ввід-вивід PermissionDenied"]);
        assert!(!rig.heard.load(Ordering::SeqCst));
        // Наступна зміна воріт пробує знову.
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(rig.builds.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_failed_start_is_logged_by_code_without_the_error_text() {
        let rig = Rig::new();
        let mut gated = rig.gated(
            Some(|| TransportError::Discovery("192.168.1.20 fe80::1 wlan0".to_owned())),
            false,
        );
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(rig.log(), ["не запустився: mDNS"]);
        assert!(unreachable(&gated).await);

        let rig = Rig::new();
        let mut gated = rig.gated(None, true);
        Transport::set_identity(&mut gated, [7; 16]).unwrap();
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(rig.log(), ["не запустився: ввід-вивід PermissionDenied"]);
        assert!(unreachable(&gated).await);
    }

    #[tokio::test]
    async fn an_identity_error_on_a_running_transport_closes_it_and_returns_ok() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, true);
        rig.gate.set(true);
        assert!(next(&mut gated).await.is_none());
        assert_eq!(rig.log(), ["запущено"]);
        assert!(Transport::set_identity(&mut gated, [9; 16]).is_ok());
        assert_eq!(rig.log(), ["запущено", "збій: ввід-вивід PermissionDenied"]);
        assert!(unreachable(&gated).await);
    }

    #[tokio::test]
    async fn a_closed_gate_while_waiting_wakes_the_transport() {
        let rig = Rig::new();
        let mut gated = rig.gated(None, false);
        assert!(next(&mut gated).await.is_none());
        let gate = Arc::clone(&rig.gate);
        let opener = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate.set(true);
        });
        // Чекання без транспорту прокидається від воріт, а не від тайм-ауту.
        assert!(next(&mut gated).await.is_none());
        opener.await.unwrap();
        assert_eq!(rig.builds.lock().unwrap().len(), 1);
    }

    #[test]
    fn error_codes_carry_no_text() {
        for (error, expected) in [
            (TransportError::Discovery("10.0.0.1".to_owned()), "mDNS"),
            (TransportError::BadAddr, "адреса"),
            (TransportError::Unreachable, "недосяжно"),
            (TransportError::Closed, "закрито"),
            (
                TransportError::Io(io::Error::other("192.168.0.1:4000")),
                "ввід-вивід Other",
            ),
        ] {
            assert_eq!(code(&error), expected);
        }
    }
}
