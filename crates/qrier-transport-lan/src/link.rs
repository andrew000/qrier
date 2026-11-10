//! Лінк TCP і обмеження незавершених вхідних з'єднань (ADR-0069).
//!
//! Прийняте з'єднання вважається незавершеним, доки цикл зустрічі не подасть сигнал завершеного
//! рукостискання Noise. Незавершених одночасно не більше за ліміт; кожне закривається через
//! [`crate::HANDSHAKE_TIMEOUT`] від прийняття, навіть якщо його ніхто не читає.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use qrier_transport::{Ephemeral, Framing, HandshakeSignal, LinkClass, LinkInfo, LinkIo, Role};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::TRANSPORT_ID;
use crate::admit::OpenSlot;

/// Лічильник незавершених вхідних з'єднань.
#[derive(Debug, Default)]
pub(crate) struct PendingCount(AtomicUsize);

impl PendingCount {
    /// Займає місце, якщо незавершених менше за `limit`.
    pub(crate) fn try_take(self: &Arc<Self>, limit: usize) -> Option<Arc<PendingSlot>> {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken < limit).then_some(taken + 1)
            })
            .ok()?;
        Some(Arc::new(PendingSlot {
            count: Arc::clone(self),
            released: AtomicBool::new(false),
        }))
    }

    /// Скільки незавершених зараз.
    pub(crate) fn taken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Місце незавершеного з'єднання: звільняється один раз — сигналом рукостискання, таймаутом або
/// знищенням лінка.
#[derive(Debug)]
pub(crate) struct PendingSlot {
    count: Arc<PendingCount>,
    released: AtomicBool,
}

impl PendingSlot {
    /// Звільняє місце. `true`, якщо саме цей виклик звільнив.
    pub(crate) fn release(&self) -> bool {
        let first = !self.released.swap(true, Ordering::SeqCst);
        if first {
            self.count.0.fetch_sub(1, Ordering::SeqCst);
        }
        first
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        self.release();
    }
}

/// Лінк TCP.
#[derive(Debug)]
pub(crate) struct TcpLink {
    stream: TcpStream,
    role: Role,
    peer: Option<Ephemeral>,
    slot: Option<Arc<PendingSlot>>,
    /// Місце відкритого вхідного лінка: звільняється разом із лінком.
    _open: Option<OpenSlot>,
}

impl TcpLink {
    /// Вихідний лінк: обмеження незавершених його не стосується.
    pub(crate) fn dialed(stream: TcpStream, peer: Option<Ephemeral>) -> Self {
        Self {
            stream,
            role: Role::Dialer,
            peer,
            slot: None,
            _open: None,
        }
    }

    /// Вхідний лінк із зайнятим місцем. Через `timeout` від цього моменту, якщо рукостискання ще не
    /// завершено, сокет закривається в обидва боки, а місце звільняється.
    ///
    /// # Помилки
    ///
    /// Помилка клонування сокета: тоді з'єднання не приймається.
    pub(crate) fn accepted(
        stream: TcpStream,
        peer: Option<Ephemeral>,
        slot: Arc<PendingSlot>,
        open: OpenSlot,
        timeout: Duration,
    ) -> io::Result<Self> {
        // Сторожу потрібен власний дескриптор: лінк може лежати в черзі, і його ніхто не читає.
        let std_stream = stream.into_std()?;
        let watch = std_stream.try_clone()?;
        let stream = TcpStream::from_std(std_stream)?;
        let guard = Arc::clone(&slot);
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            if guard.release() {
                let _ = watch.shutdown(Shutdown::Both);
            }
        });
        Ok(Self {
            stream,
            role: Role::Listener,
            peer,
            slot: Some(slot),
            _open: Some(open),
        })
    }
}

impl LinkIo for TcpLink {
    fn info(&self) -> LinkInfo {
        LinkInfo {
            framing: Framing::Stream,
            class: LinkClass::High,
            transport_id: TRANSPORT_ID,
            role: self.role,
        }
    }

    fn peer(&self) -> Option<Ephemeral> {
        self.peer
    }

    fn handshake_signal(&self) -> HandshakeSignal {
        match &self.slot {
            Some(slot) => {
                let slot = Arc::clone(slot);
                HandshakeSignal::new(Arc::new(move || {
                    slot.release();
                }))
            }
            None => HandshakeSignal::default(),
        }
    }
}

impl AsyncRead for TcpLink {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpLink {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_respect_the_limit_and_release_once() {
        let count = Arc::new(PendingCount::default());
        let a = count.try_take(2).unwrap();
        let b = count.try_take(2).unwrap();
        assert!(count.try_take(2).is_none(), "понад ліміт місця немає");
        assert!(a.release());
        assert!(!a.release(), "повторне звільнення нічого не робить");
        assert_eq!(count.taken(), 1);
        drop(a);
        assert_eq!(count.taken(), 1, "знищення звільненого не звільняє вдруге");
        drop(b);
        assert_eq!(count.taken(), 0, "знищення звільняє");
        assert!(count.try_take(2).is_some());
    }
}
