//! Спільне для тестів містка: фальшивий Android Keystore, запис подій, транспорт пари в пам'яті.

#![allow(dead_code)]

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qrier_ffi::{
    CreateProgress, EventSink, NodeConfig, NodeEvent, QrierError, QrierNode, SecretVault,
    VaultError, VaultLevel,
};
use qrier_transport::{
    Ephemeral, Framing, HandshakeSignal, LinkClass, LinkInfo, LinkIo, PeerAddr, Presence, Role,
    Transport, TransportError, TransportEvent,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;

/// Довжина файлу профілю в тестах.
pub const FILE_LEN: u64 = 4 * 1024 * 1024;

/// Тимчасовий каталог, що видаляється в кінці.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "qrier-ffi-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn config(&self) -> NodeConfig {
        NodeConfig {
            data_dir: self.0.to_string_lossy().into_owned(),
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Фальшивий Android Keystore: «ключ» — байт, «шифрування» — XOR. Рівень задається.
pub struct FakeVault {
    pub level: Mutex<VaultLevel>,
    key: Mutex<Option<u8>>,
    pub destroyed: AtomicBool,
    /// Що робити з розгорнутими секретами: тест затирання бачить їх тут (без купи).
    pub on_plain: Option<fn(&[u8])>,
}

impl FakeVault {
    pub fn new(level: VaultLevel) -> Arc<Self> {
        Arc::new(Self {
            level: Mutex::new(level),
            key: Mutex::new(None),
            destroyed: AtomicBool::new(false),
            on_plain: None,
        })
    }

    pub fn watching(level: VaultLevel, on_plain: fn(&[u8])) -> Arc<Self> {
        Arc::new(Self {
            level: Mutex::new(level),
            key: Mutex::new(None),
            destroyed: AtomicBool::new(false),
            on_plain: Some(on_plain),
        })
    }

    /// Ключ зник поза застосунком (наприклад, прошивка скинула Keystore).
    pub fn lose_key(&self) {
        *self.key.lock().unwrap() = None;
    }

    pub fn has_key(&self) -> bool {
        self.key.lock().unwrap().is_some()
    }
}

impl SecretVault for FakeVault {
    fn level(&self) -> VaultLevel {
        *self.level.lock().unwrap()
    }

    fn create_key(&self) -> Result<(), VaultError> {
        let mut key = self.key.lock().unwrap();
        if key.is_none() {
            *key = Some(0x5c);
        }
        self.destroyed.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn wrap_secrets(&self, mut plain: Vec<u8>) -> Result<Vec<u8>, VaultError> {
        let key = self.key.lock().unwrap().ok_or(VaultError::KeyUnavailable {
            detail: "немає ключа".to_owned(),
        })?;
        if let Some(on_plain) = self.on_plain {
            on_plain(&plain);
        }
        for byte in &mut plain {
            *byte ^= key;
        }
        Ok(plain)
    }

    fn unwrap_secrets(&self, mut wrapped: Vec<u8>) -> Result<Vec<u8>, VaultError> {
        let key = self.key.lock().unwrap().ok_or(VaultError::KeyUnavailable {
            detail: "немає ключа".to_owned(),
        })?;
        for byte in &mut wrapped {
            *byte ^= key;
        }
        Ok(wrapped)
    }

    fn destroy_key(&self) -> Result<(), VaultError> {
        *self.key.lock().unwrap() = None;
        self.destroyed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// Записує всі події.
#[derive(Default)]
pub struct Recorder {
    pub events: Mutex<Vec<NodeEvent>>,
}

impl EventSink for Recorder {
    fn on_event(&self, event: NodeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

impl Recorder {
    pub fn all(&self) -> Vec<NodeEvent> {
        self.events.lock().unwrap().clone()
    }

    /// Чекає подію не довше за `limit`.
    pub async fn wait(&self, wanted: &NodeEvent, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        while tokio::time::Instant::now() < deadline {
            if self.events.lock().unwrap().contains(wanted) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }
}

/// Поступ: останнє значення.
#[derive(Default)]
pub struct Progress {
    pub last: Mutex<Option<(u64, u64)>>,
}

impl CreateProgress for Progress {
    fn on_progress(&self, done: u64, total: u64) {
        *self.last.lock().unwrap() = Some((done, total));
    }
}

/// Вузол для тестів без транспортів.
pub fn node(temp: &TempDir, vault: Arc<FakeVault>) -> (Arc<QrierNode>, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let node = QrierNode::for_tests(temp.config(), vault, recorder.clone(), FILE_LEN).unwrap();
    (node, recorder)
}

pub fn pin(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

pub fn wrong_pin(result: Result<(), QrierError>) -> bool {
    result == Err(QrierError::WrongPin)
}

/// Лінк у пам'яті.
pub struct DuplexLink {
    stream: DuplexStream,
    role: Role,
}

impl LinkIo for DuplexLink {
    fn info(&self) -> LinkInfo {
        LinkInfo {
            framing: Framing::Stream,
            class: LinkClass::High,
            transport_id: 7,
            role: self.role,
        }
    }

    fn peer(&self) -> Option<Ephemeral> {
        None
    }

    fn handshake_signal(&self) -> HandshakeSignal {
        HandshakeSignal::default()
    }
}

impl AsyncRead for DuplexLink {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexLink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Транспорт пари: той, хто бачить співрозмовника, кличе; той, хто не бачить, лише приймає.
pub struct PairTransport {
    seen: Option<Ephemeral>,
    incoming: mpsc::UnboundedReceiver<DuplexStream>,
    outgoing: mpsc::UnboundedSender<DuplexStream>,
}

/// Ефемерна мітка, яку бачить перший вузол пари, і «адреса» сусіда: тест приватності шукає їх у подіях.
pub const PEER_EPHEMERAL: Ephemeral = [0xbb; 16];
pub const PEER_ADDR: [u8; 6] = [10, 77, 0, 9, 0xa4, 0x5f];

impl Transport for PairTransport {
    fn transport_id(&self) -> u16 {
        7
    }

    fn set_identity(&mut self, _ephemeral: Ephemeral) -> Result<(), TransportError> {
        Ok(())
    }

    fn set_presence(&mut self, _presence: Presence) -> Result<(), TransportError> {
        Ok(())
    }

    async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
        if let Some(ephemeral) = self.seen.take() {
            return Ok(TransportEvent::PeerSeen {
                addr: PeerAddr::new(7, PEER_ADDR.to_vec()),
                ephemeral,
            });
        }
        let Some(stream) = self.incoming.recv().await else {
            return core::future::pending().await;
        };
        Ok(TransportEvent::Incoming(Box::new(DuplexLink {
            stream,
            role: Role::Listener,
        })))
    }

    async fn connect(&self, _addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        self.outgoing
            .send(far)
            .map_err(|_| TransportError::Closed)?;
        Ok(Box::new(DuplexLink {
            stream: near,
            role: Role::Dialer,
        }))
    }
}

/// Пара транспортів: перший бачить другого й кличе, другий лише приймає.
pub fn pair() -> (PairTransport, PairTransport) {
    let (to_b, from_a) = mpsc::unbounded_channel();
    let (to_a, from_b) = mpsc::unbounded_channel();
    (
        PairTransport {
            seen: Some(PEER_EPHEMERAL),
            incoming: from_b,
            outgoing: to_b,
        },
        PairTransport {
            seen: None,
            incoming: from_a,
            outgoing: to_a,
        },
    )
}

/// Транспорт, що відмовляє вже на `set_identity`: цикл вузла закінчується сам.
pub struct Failing;

impl Transport for Failing {
    fn transport_id(&self) -> u16 {
        9
    }

    fn set_identity(&mut self, _ephemeral: Ephemeral) -> Result<(), TransportError> {
        Err(TransportError::Closed)
    }

    fn set_presence(&mut self, _presence: Presence) -> Result<(), TransportError> {
        Ok(())
    }

    async fn next_event(&mut self) -> Result<TransportEvent, TransportError> {
        core::future::pending().await
    }

    async fn connect(&self, _addr: &PeerAddr) -> Result<Box<dyn LinkIo>, TransportError> {
        Err(TransportError::Closed)
    }
}
