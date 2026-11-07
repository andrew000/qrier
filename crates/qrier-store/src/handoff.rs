//! ACK-статистика по контактах (ADR-0058): запис «передав bundle контакту» живе 24 години, далі
//! лишаються лише сумарні лічильники. Пізній ACK не зараховується: заборона зберігати історію peer
//! довше за добу не має винятків і важливіша за точність.

use qrier_crypto::NodeId;
use qrier_crypto::tags::AckCommit;
use rusqlite::{Connection, OptionalExtension, params};

use crate::peers::PEER_RETENTION_SECONDS;
use crate::store::{Resolved, to_i64};
use crate::{Store, StoreError};

/// Скільки живе запис про передачу: стільки ж, скільки дозволено тримати історію peer.
pub const HANDOFF_RETENTION_SECONDS: u64 = PEER_RETENTION_SECONDS;

/// Частка `S`, яку можуть займати записи про передачі, відсотки (ADR-0058).
pub const HANDOFF_PERCENT: u64 = 1;

/// Місце на один запис для перерахунку частки `S` у рядки. Перевіряє тест
/// `handoffs_at_the_limit_stay_within_their_share_of_the_file`.
pub const HANDOFF_ROW_BYTES: u64 = 200;

/// Найбільша кількість записів про передачі для файлу такої довжини.
pub(crate) const fn row_limit(file_len: u64) -> u64 {
    file_len / 100 * HANDOFF_PERCENT / HANDOFF_ROW_BYTES
}

/// Сумарні лічильники одного контакта.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContactStats {
    /// Передано bundle.
    pub handed: u64,
    /// Із них підтверджено ACK упродовж 24 годин.
    pub confirmed: u64,
    /// Із них закрито без підтвердження.
    pub expired: u64,
}

fn bump(conn: &Connection, contact: &[u8], column: &str) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO contact_stats (contact_node_id, handed, confirmed, expired) \
         VALUES (?1, 0, 0, 0) ON CONFLICT (contact_node_id) DO NOTHING",
        [contact],
    )?;
    conn.execute(
        &format!("UPDATE contact_stats SET {column} = {column} + 1 WHERE contact_node_id = ?1"),
        [contact],
    )?;
    Ok(())
}

/// Запис про передачу всередині відкритої транзакції, раніше за можливе видалення bundle. Лише
/// `Direct` (вид 0): bundle ACK має нульове зобов'язання, і підтвердити його нічим. Повтор тієї самої
/// передачі не лічиться вдруге.
pub(crate) fn record_in(
    conn: &Connection,
    id: &[u8; 32],
    contact: &NodeId,
    at: i64,
) -> Result<(), StoreError> {
    let contact = &contact.as_bytes()[..];
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO handoffs (ack_commit, contact_node_id, at) \
         SELECT ack_commit, ?2, ?3 FROM bundles WHERE id = ?1 AND kind = 0",
        params![&id[..], contact, at],
    )?;
    if inserted > 0 {
        bump(conn, contact, "handed")?;
    }
    Ok(())
}

/// Закриває записи понад межу як прострочені, найстаріші першими: запис не повинен спричинити
/// `StoreError::Full` посеред зустрічі.
pub(crate) fn trim_in(conn: &Connection, limits: &Resolved) -> Result<(), StoreError> {
    let open: i64 = conn.query_row(
        "SELECT coalesce(sum(handed - confirmed - expired), 0) FROM contact_stats",
        [],
        |row| row.get(0),
    )?;
    close_oldest(conn, None, open.saturating_sub(limits.handoff_rows))?;
    Ok(())
}

/// Закриває до `count` найстаріших записів, не молодших за `up_to`, якщо його задано.
fn close_oldest(conn: &Connection, up_to: Option<i64>, count: i64) -> Result<i64, StoreError> {
    if count <= 0 {
        return Ok(0);
    }
    let mut select = conn.prepare(
        "SELECT ack_commit, contact_node_id FROM handoffs WHERE at <= ?1 \
         ORDER BY at, ack_commit, contact_node_id LIMIT ?2",
    )?;
    let rows = select.query_map(params![up_to.unwrap_or(i64::MAX), count], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut closed = Vec::new();
    for row in rows {
        closed.push(row?);
    }
    drop(select);
    for (commit, contact) in &closed {
        conn.execute(
            "DELETE FROM handoffs WHERE ack_commit = ?1 AND contact_node_id = ?2",
            params![commit, contact],
        )?;
        bump(conn, contact, "expired")?;
    }
    i64::try_from(closed.len()).map_err(|_| StoreError::Corrupt)
}

/// Межа віку: записи не новіші за неї вже прострочені.
fn age_limit(now: i64) -> Result<i64, StoreError> {
    Ok(now.saturating_sub(to_i64(HANDOFF_RETENTION_SECONDS, "retention")?))
}

/// Закриває прострочені записи всередині транзакції `sweep`, не більше за `budget`.
pub(crate) fn expire_in(conn: &Connection, now: i64, budget: i64) -> Result<i64, StoreError> {
    close_oldest(conn, Some(age_limit(now)?), budget)
}

/// Чи лишились прострочені записи.
pub(crate) fn any_expired(conn: &Connection, now: i64) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM handoffs WHERE at <= ?1)",
        [age_limit(now)?],
        |row| row.get(0),
    )?)
}

/// Закриває записи цього зобов'язання всередині транзакції ACK. Запис молодший за 24 години стає
/// підтвердженим, старший ні, хай би коли спрацювало очищення. Підробити підтвердження не можна: сам
/// доказ дає `commit = H(secret)`, тобто пошук за зобов'язанням уже вимагає прообразу (ADR-0021).
pub(crate) fn confirm_in(
    conn: &Connection,
    commit: &AckCommit,
    now: i64,
) -> Result<(), StoreError> {
    let limit = age_limit(now)?;
    let mut select =
        conn.prepare("SELECT contact_node_id, at FROM handoffs WHERE ack_commit = ?1")?;
    let rows = select.query_map([&commit.as_bytes()[..]], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut open = Vec::new();
    for row in rows {
        open.push(row?);
    }
    drop(select);
    conn.execute(
        "DELETE FROM handoffs WHERE ack_commit = ?1",
        [&commit.as_bytes()[..]],
    )?;
    for (contact, at) in &open {
        bump(
            conn,
            contact,
            if *at > limit { "confirmed" } else { "expired" },
        )?;
    }
    Ok(())
}

impl Store {
    /// Сумарні лічильники контакта; без жодної передачі всі нульові.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn contact_stats(&self, contact: &NodeId) -> Result<ContactStats, StoreError> {
        let row: Option<(i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT handed, confirmed, expired FROM contact_stats WHERE contact_node_id = ?1",
                [&contact.as_bytes()[..]],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((handed, confirmed, expired)) = row else {
            return Ok(ContactStats::default());
        };
        let read = |value: i64| u64::try_from(value).map_err(|_| StoreError::Corrupt);
        Ok(ContactStats {
            handed: read(handed)?,
            confirmed: read(confirmed)?,
            expired: read(expired)?,
        })
    }
}
