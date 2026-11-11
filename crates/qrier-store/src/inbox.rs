//! Отримані повідомлення, їхній порядок і дірки.
//!
//! `Message` із полями `lamport` і часом належить `qrier-core`, тому значення передає викликач
//! (ADR-0031). Лічильник працює за правилом Лемпорта: нове значення на одиницю більше за все, що
//! вузол уже знає про цю розмову. Отже, кожне значення від 1 до найбільшого відомого хтось із двох
//! використав, а значення, якого вузол не надсилав і не отримував, належить ще не отриманому
//! повідомленню співрозмовника. Це й показує [`InboxItem::Waiting`].

use core::fmt;

use qrier_crypto::NodeId;
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::ack::ACK_RETENTION_SECONDS;
use crate::store::to_i64;
use crate::{Store, StoreError};

/// Найбільше значення лічильника. Значення задає співрозмовник, а запас робить переповнення
/// неможливим. Він може зіпсувати лише власну розмову: після межі надсилання в ній відмовляє.
pub const MAX_LAMPORT: u64 = 1 << 53;

/// Отримане повідомлення.
#[derive(Clone, PartialEq, Eq)]
pub struct InboxEntry {
    /// Номер запису для [`Store::take_inbox`].
    pub mid: i64,
    /// Співрозмовник.
    pub peer: NodeId,
    /// Значення лічильника з повідомлення.
    pub lamport: u64,
    /// Час із повідомлення. Його задає відправник, тому він лише впорядковує рівні `lamport`.
    pub sent_at: u64,
    /// Коли вузол отримав повідомлення.
    pub received_at: u64,
    /// Тіло.
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for InboxEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxEntry")
            .field("mid", &self.mid)
            .field("lamport", &self.lamport)
            .finish_non_exhaustive()
    }
}

/// Елемент розмови в порядку показу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboxItem {
    /// Отримане повідомлення.
    Message(InboxEntry),
    /// Значення від `first` до `last` включно ще не отримано: інтерфейс показує «очікуємо».
    Waiting {
        /// Перше значення проміжку.
        first: u64,
        /// Останнє значення проміжку.
        last: u64,
    },
}

fn clock(conn: &Connection, peer: &NodeId) -> Result<i64, StoreError> {
    Ok(conn
        .query_row(
            "SELECT clock FROM conversations WHERE peer = ?1",
            [&peer.as_bytes()[..]],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

fn set_clock(conn: &Connection, peer: &NodeId, value: i64) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO conversations (peer, clock) VALUES (?1, ?2) \
         ON CONFLICT (peer) DO UPDATE SET clock = excluded.clock",
        params![&peer.as_bytes()[..], value],
    )?;
    Ok(())
}

fn insert_gap(
    conn: &Connection,
    peer: &NodeId,
    first: i64,
    last: i64,
    until: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO inbox_gaps (peer, first_lamport, last_lamport, until) \
         VALUES (?1, ?2, ?3, ?4)",
        params![&peer.as_bytes()[..], first, last, until],
    )?;
    Ok(())
}

/// Значення для нового власного повідомлення.
pub(crate) fn next_lamport(conn: &Connection, peer: &NodeId) -> Result<u64, StoreError> {
    let next = u64::try_from(clock(conn, peer)? + 1).map_err(|_| StoreError::Corrupt)?;
    if next > MAX_LAMPORT {
        return Err(StoreError::InvalidArgument("lamport"));
    }
    Ok(next)
}

/// Записує власне повідомлення. Значення більше за всі відомі, тому дірки не виникає.
pub(crate) fn note_sent(conn: &Connection, peer: &NodeId, lamport: u64) -> Result<(), StoreError> {
    set_clock(conn, peer, to_i64(lamport, "lamport")?)
}

/// Оновлює лічильник і дірки за отриманим значенням.
fn note_received(
    conn: &Connection,
    peer: &NodeId,
    lamport: i64,
    now: i64,
) -> Result<(), StoreError> {
    let known = clock(conn, peer)?;
    if lamport > known {
        if lamport > known + 1 {
            // Після цього bundle із пропущеним значенням прийти вже не може (ADR-0028).
            let until = now.saturating_add(to_i64(ACK_RETENTION_SECONDS, "retention")?);
            insert_gap(conn, peer, known + 1, lamport - 1, until)?;
        }
        return set_clock(conn, peer, lamport);
    }
    let found: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT first_lamport, last_lamport, until FROM inbox_gaps \
             WHERE peer = ?1 AND first_lamport <= ?2 ORDER BY first_lamport DESC LIMIT 1",
            params![&peer.as_bytes()[..], lamport],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((first, last, until)) = found else {
        return Ok(());
    };
    if lamport > last {
        return Ok(());
    }
    conn.execute(
        "DELETE FROM inbox_gaps WHERE peer = ?1 AND first_lamport = ?2",
        params![&peer.as_bytes()[..], first],
    )?;
    if first < lamport {
        insert_gap(conn, peer, first, lamport - 1, until)?;
    }
    if lamport < last {
        insert_gap(conn, peer, lamport + 1, last, until)?;
    }
    Ok(())
}

/// Записує повідомлення разом зі зміною лічильника. Викликається всередині транзакції доставки.
pub(crate) fn insert(
    conn: &Connection,
    peer: &NodeId,
    lamport: u64,
    sent_at: u64,
    body: &[u8],
    now: i64,
) -> Result<i64, StoreError> {
    if lamport == 0 || lamport > MAX_LAMPORT {
        return Err(StoreError::InvalidArgument("lamport"));
    }
    let lamport = to_i64(lamport, "lamport")?;
    let sent_at = to_i64(sent_at, "sent_at")?;
    note_received(conn, peer, lamport, now)?;
    Ok(conn.query_row(
        "INSERT INTO inbox (peer, lamport, sent_at, received_at, body) \
         VALUES (?1, ?2, ?3, ?4, ?5) RETURNING mid",
        params![&peer.as_bytes()[..], lamport, sent_at, now, body],
        |row| row.get(0),
    )?)
}

fn node_of(bytes: Vec<u8>) -> Result<NodeId, StoreError> {
    Ok(NodeId::from_bytes(
        bytes.try_into().map_err(|_| StoreError::Corrupt)?,
    ))
}

fn to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt)
}

fn entry_of(
    mid: i64,
    peer: NodeId,
    lamport: i64,
    sent_at: i64,
    received_at: i64,
    body: Vec<u8>,
) -> Result<InboxEntry, StoreError> {
    Ok(InboxEntry {
        mid,
        peer,
        lamport: to_u64(lamport)?,
        sent_at: to_u64(sent_at)?,
        received_at: to_u64(received_at)?,
        body: Zeroizing::new(body),
    })
}

impl Store {
    /// Усі незабрані повідомлення: за співрозмовником, далі за `lamport`, часом і номером запису.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn inbox(&self, limit: u32) -> Result<Vec<InboxEntry>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT mid, peer, lamport, sent_at, received_at, body FROM inbox \
             ORDER BY peer, lamport, sent_at, mid LIMIT ?1",
        )?;
        let mut rows = statement.query([limit])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(entry_of(
                row.get(0)?,
                node_of(row.get(1)?)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            )?);
        }
        Ok(out)
    }

    /// Один незабраний запис за номером; `None`, якщо його вже забрано або немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn inbox_entry(&self, mid: i64) -> Result<Option<InboxEntry>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT mid, peer, lamport, sent_at, received_at, body FROM inbox WHERE mid = ?1",
        )?;
        let mut rows = statement.query([mid])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(entry_of(
            row.get(0)?,
            node_of(row.get(1)?)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
        )?))
    }

    /// Розмова в порядку показу: незабрані повідомлення за `lamport` і часом, а між ними дірки.
    /// Значення забраних повідомлень лишаються відомими й дірок не дають.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn conversation(&self, peer: &NodeId, limit: u32) -> Result<Vec<InboxItem>, StoreError> {
        let key = &peer.as_bytes()[..];
        let mut messages = self.conn.prepare(
            "SELECT mid, lamport, sent_at, received_at, body FROM inbox WHERE peer = ?1 \
             ORDER BY lamport, sent_at, mid LIMIT ?2",
        )?;
        let mut rows = messages.query(params![key, limit])?;
        let mut items: Vec<(u64, InboxItem)> = Vec::new();
        while let Some(row) = rows.next()? {
            let entry = entry_of(
                row.get(0)?,
                *peer,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            )?;
            items.push((entry.lamport, InboxItem::Message(entry)));
        }
        let mut gaps = self.conn.prepare(
            "SELECT first_lamport, last_lamport FROM inbox_gaps WHERE peer = ?1 \
             ORDER BY first_lamport LIMIT ?2",
        )?;
        let mut rows = gaps.query(params![key, limit])?;
        while let Some(row) = rows.next()? {
            let first = to_u64(row.get(0)?)?;
            let last = to_u64(row.get(1)?)?;
            items.push((first, InboxItem::Waiting { first, last }));
        }
        // Сортування стійке: значення в дірці не може збігатися зі значенням отриманого.
        items.sort_by_key(|item| item.0);
        items.truncate(usize::try_from(limit).map_err(|_| StoreError::Corrupt)?);
        Ok(items.into_iter().map(|item| item.1).collect())
    }

    /// Вищий рівень забрав повідомлення. Тіло видаляється, а лічильник і дірки лишаються.
    /// Повертає `false`, якщо такого запису немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn take_inbox(&mut self, mid: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("DELETE FROM inbox WHERE mid = ?1", [mid])?
            == 1)
    }
}
