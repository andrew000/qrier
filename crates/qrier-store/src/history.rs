//! Історія власних повідомлень і позначки контакта (ADR-0071).
//!
//! Власний текст сховище в bundle не тримає (вимога 14 `docs/plan-core.md`), а інтерфейсу треба показати
//! розмову й після перезапуску. Тому `qrier-core` записує текст разом із надсиланням
//! ([`Store::send_recorded`]), а статус «доставлено» ставить за ACK ([`Store::mark_delivered`]). Історія
//! займає не більше [`OUTBOX_PERCENT`] від `S`: понад це видаляються найстаріші записи, спершу доставлені.

use qrier_crypto::NodeId;
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::store::{Resolved, to_i64};
use crate::{Store, StoreError};

/// Частка `S` для історії власних повідомлень, відсотки.
pub const OUTBOX_PERCENT: u64 = 5;

/// Місце на рядок історії понад довжину тексту: ідентифікатор, ключі, індекс.
pub const OUTBOX_ROW_BYTES: u64 = 96;

/// Власне повідомлення в історії.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    /// `bundle_id` надісланого.
    pub bundle_id: [u8; 32],
    /// Значення лічильника розмови.
    pub lamport: u64,
    /// Час надсилання.
    pub sent_at: u64,
    /// Текст.
    pub body: Zeroizing<Vec<u8>>,
    /// Коли прийшов ACK; `None` — ще не доставлено.
    pub delivered_at: Option<u64>,
}

/// Недоставлений запис історії: його bundle і сесія, у якій його надіслано востаннє.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undelivered {
    /// `bundle_id` останньої копії.
    pub bundle_id: [u8; 32],
    /// Сесія останньої копії; `None` — запис зроблено до схеми 10 (ADR-0104, ревізія 1).
    pub sid: Option<i64>,
}

/// Позначки контакта.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContactMarks {
    /// Картками обмінялися взаємно: контакт має нашу картку.
    pub mutual: bool,
    /// Користувач підтвердив збіг відбитка `node_id`.
    pub verified: bool,
    /// Від контакта вже прийшло повідомлення: отже, він має нашу картку.
    pub heard: bool,
}

/// Записує власне повідомлення в історію в уже відкритій транзакції й обрізає її до межі.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_in(
    conn: &Connection,
    limits: &Resolved,
    peer: &NodeId,
    sid: i64,
    bundle_id: &[u8; 32],
    lamport: u64,
    sent_at: i64,
    body: &[u8],
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO outbox (peer, bundle_id, lamport, sent_at, body, sid) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            &peer.as_bytes()[..],
            &bundle_id[..],
            to_i64(lamport, "lamport")?,
            sent_at,
            body,
            sid
        ],
    )?;
    let row = to_i64(OUTBOX_ROW_BYTES, "outbox_row")?;
    loop {
        let used: i64 = conn.query_row(
            "SELECT coalesce(sum(length(body)), 0) + count(*) * ?1 FROM outbox",
            [row],
            |r| r.get(0),
        )?;
        if used <= limits.outbox_bytes {
            return Ok(());
        }
        let oldest: Option<i64> = conn
            .query_row(
                "SELECT oid FROM outbox ORDER BY delivered_at IS NULL, oid LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(oid) = oldest else {
            return Ok(());
        };
        conn.execute("DELETE FROM outbox WHERE oid = ?1", [oid])?;
    }
}

impl Store {
    /// Позначає власні повідомлення доставленими: `ids` — `bundle_id` з ACK. Повертає, скільки записів
    /// історії змінилося; уже доставлені й невідомі пропускаються.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`].
    pub fn mark_delivered(&mut self, ids: &[[u8; 32]], now: u64) -> Result<u32, StoreError> {
        let at = to_i64(now, "now")?;
        let tx = self.conn.transaction()?;
        let mut changed = 0;
        for id in ids {
            changed += tx.execute(
                "UPDATE outbox SET delivered_at = ?1 WHERE bundle_id = ?2 AND delivered_at IS NULL",
                params![at, &id[..]],
            )?;
            // Запис, надісланий заново (ADR-0104): ACK попереднього bundle теж його позначає.
            changed += tx.execute(
                "UPDATE outbox SET delivered_at = ?1 WHERE delivered_at IS NULL \
                 AND oid = (SELECT oid FROM outbox_resent WHERE bundle_id = ?2)",
                params![at, &id[..]],
            )?;
        }
        tx.commit()?;
        Ok(u32::try_from(changed).unwrap_or(u32::MAX))
    }

    /// Останні `limit` власних повідомлень контакту за порядком розмови.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn outbox(&self, peer: &NodeId, limit: u32) -> Result<Vec<OutboxEntry>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT bundle_id, lamport, sent_at, body, delivered_at FROM \
             (SELECT * FROM outbox WHERE peer = ?1 ORDER BY lamport DESC, oid DESC LIMIT ?2) \
             ORDER BY lamport, oid",
        )?;
        let rows = statement.query_map(params![&peer.as_bytes()[..], limit], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, lamport, sent_at, body, delivered_at) = row?;
            out.push(OutboxEntry {
                bundle_id: id.try_into().map_err(|_| StoreError::Corrupt)?,
                lamport: u64::try_from(lamport).map_err(|_| StoreError::Corrupt)?,
                sent_at: u64::try_from(sent_at).map_err(|_| StoreError::Corrupt)?,
                body: Zeroizing::new(body),
                delivered_at: delivered_at
                    .map(|at| u64::try_from(at).map_err(|_| StoreError::Corrupt))
                    .transpose()?,
            });
        }
        Ok(out)
    }

    /// Ще не доставлені записи історії контакту за порядком розмови, кожен із сесією, у якій його надіслано
    /// востаннє. Їх `qrier-core` надсилає заново, коли картку контакта оновлено, а сесії, у яких вони пішли,
    /// лишились без відповіді на заміненій картці (знахідка №25, ADR-0104).
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn undelivered_outbox(&self, peer: &NodeId) -> Result<Vec<Undelivered>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT bundle_id, sid FROM outbox \
             WHERE peer = ?1 AND delivered_at IS NULL ORDER BY lamport, oid",
        )?;
        let rows = statement.query_map([&peer.as_bytes()[..]], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, sid) = row?;
            out.push(Undelivered {
                bundle_id: id.try_into().map_err(|_| StoreError::Corrupt)?,
                sid,
            });
        }
        Ok(out)
    }

    /// Позначки контакта; без запису — усі `false`.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn contact_marks(&self, node: &NodeId) -> Result<ContactMarks, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT mutual, verified, heard FROM contact_marks WHERE node_id = ?1",
                [&node.as_bytes()[..]],
                |row| {
                    Ok(ContactMarks {
                        mutual: row.get::<_, i64>(0)? == 1,
                        verified: row.get::<_, i64>(1)? == 1,
                        heard: row.get::<_, i64>(2)? == 1,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    /// Записує позначки контакта цілком.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn set_contact_marks(
        &mut self,
        node: &NodeId,
        marks: ContactMarks,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO contact_marks (node_id, mutual, verified, heard) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (node_id) DO UPDATE SET mutual = excluded.mutual, \
             verified = excluded.verified, heard = excluded.heard",
            params![
                &node.as_bytes()[..],
                i64::from(marks.mutual),
                i64::from(marks.verified),
                i64::from(marks.heard)
            ],
        )?;
        Ok(())
    }
}
