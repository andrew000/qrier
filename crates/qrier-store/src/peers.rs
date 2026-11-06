//! Мітки peer для квот і курсора звіряння.
//!
//! Сховище не тримає історію peer довше за 24 години: рядок видаляє `sweep`, а його bundle
//! переходять в анонімний кошик `pid = 0`. Кошик рахується у витісненні як один peer.

use rusqlite::{Connection, OptionalExtension, params};

use crate::store::to_i64;
use crate::{Store, StoreError};

/// Скільки зберігається рядок peer після останньої зустрічі.
pub const PEER_RETENTION_SECONDS: u64 = 24 * 3_600;

/// Найбільша довжина курсора звіряння.
const MAX_CURSOR_LEN: usize = 256;

/// Непрозора мітка peer, яку задає викликач, наприклад ефемерний ідентифікатор лінка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerLabel(pub [u8; 16]);

/// Створює або оновлює рядок peer і повертає його номер.
pub(crate) fn upsert(conn: &Connection, label: &PeerLabel, now: i64) -> Result<i64, StoreError> {
    Ok(conn.query_row(
        "INSERT INTO peers (ephemeral_id, last_seen) VALUES (?1, ?2) \
         ON CONFLICT (ephemeral_id) DO UPDATE SET last_seen = excluded.last_seen \
         RETURNING pid",
        params![&label.0[..], now],
        |row| row.get(0),
    )?)
}

impl Store {
    /// Записує зустріч із peer.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`].
    pub fn touch_peer(&mut self, label: &PeerLabel, now: u64) -> Result<(), StoreError> {
        upsert(&self.conn, label, to_i64(now, "now")?).map(|_| ())
    }

    /// Курсор звіряння цього peer.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn peer_cursor(&self, label: &PeerLabel) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT cursor FROM peers WHERE ephemeral_id = ?1",
                [&label.0[..]],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Зберігає курсор звіряння. Peer уже має бути записаний через [`Self::touch_peer`].
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за курсора понад 256 байтів або невідомого peer,
    /// [`StoreError::Sql`].
    pub fn set_peer_cursor(&mut self, label: &PeerLabel, cursor: &[u8]) -> Result<(), StoreError> {
        if cursor.len() > MAX_CURSOR_LEN {
            return Err(StoreError::InvalidArgument("cursor"));
        }
        let changed = self.conn.execute(
            "UPDATE peers SET cursor = ?1 WHERE ephemeral_id = ?2",
            params![cursor, &label.0[..]],
        )?;
        if changed == 0 {
            return Err(StoreError::InvalidArgument("peer"));
        }
        Ok(())
    }

    /// Чи вміщується `size` байтів у квоту peer без витіснення його власних bundle. Дешева
    /// перевірка до дорогого PoW (`plan-sync.md`).
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn peer_has_room(&self, label: &PeerLabel, size: u32) -> Result<bool, StoreError> {
        let held: i64 = self
            .conn
            .query_row(
                "SELECT held_bytes FROM peers WHERE ephemeral_id = ?1",
                [&label.0[..]],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        Ok(held + i64::from(size) <= self.limits.peer_bytes)
    }
}
