//! Запити від незнайомих (рішення власника 2026-11-12, ADR-0085).
//!
//! **Запит** — відправник, від якого прийнято перше повідомлення з повною ідентичністю (`FullIdentity`), але
//! якого немає в контактах. Окремої таблиці запитів немає: запит — це співрозмовник з рядками `inbox`, якого
//! немає ні в `contacts`, ні в `accepted`.
//!
//! - [`Store::accept_request`] робить відправника контактом без картки з позначкою «від контакта прийшло
//!   повідомлення»; сесія й історія лишаються.
//! - [`Store::decline_request`] видаляє повідомлення, сесії й позначки відправника (`secure_delete`) і додає
//!   його до списку відхилених.
//! - Повідомлення від незнайомого, що перевищує межі або надійшло від відхиленого відправника, не
//!   зберігається й не підтверджується ACK: доставка відмовляє з [`StoreError::Refused`] і нічого не змінює.
//!
//! Межі:
//!
//! | Межа | Значення |
//! | --- | --- |
//! | відкритих запитів | [`REQUESTS_MAX`] |
//! | повідомлень одного запиту | [`REQUEST_MESSAGES_MAX`] |
//! | байтів тексту одного запиту | [`REQUEST_BYTES_MAX`] |
//! | відхилених відправників | [`DECLINED_MAX`] |
//! | запит не займає останні відсотки бази | [`REQUEST_RESERVE_PERCENT`] |
//!
//! ```
//! use qrier_store::{REQUEST_BYTES_MAX, REQUEST_MESSAGES_MAX, REQUESTS_MAX, DECLINED_MAX};
//!
//! // Усі відкриті запити разом займають не більше 1 МіБ тексту: 0,4 % найменшого профілю (256 МіБ).
//! assert_eq!(REQUESTS_MAX * REQUEST_BYTES_MAX, 1 << 20);
//! assert!(REQUEST_MESSAGES_MAX >= 3 && DECLINED_MAX >= REQUESTS_MAX);
//! ```

use core::fmt;

use qrier_crypto::NodeId;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::store::to_i64;
use crate::{Store, StoreError, failpoint};

/// Найбільше відкритих запитів. Повідомлення нового незнайомого понад межу відкидається без ACK.
pub const REQUESTS_MAX: u64 = 32;
/// Найбільше повідомлень в одному запиті, доки його не прийнято.
pub const REQUEST_MESSAGES_MAX: u64 = 20;
/// Найбільше байтів тексту в одному запиті: три повідомлення найбільшої довжини (10 КіБ) уміщуються.
pub const REQUEST_BYTES_MAX: u64 = 32 * 1024;
/// Найбільше відхилених відправників; понад межу витісняється найдавніше відхилення.
pub const DECLINED_MAX: u64 = 256;
/// Повідомлення запиту не приймається, коли база заповнена на `100 − REQUEST_RESERVE_PERCENT` відсотків
/// і більше: останнє місце лишається повідомленням контактів.
pub const REQUEST_RESERVE_PERCENT: u8 = 10;

/// Чому повідомлення незнайомого не прийнято.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Відправника відхилено.
    Declined,
    /// Відкритих запитів уже [`REQUESTS_MAX`].
    TooManyRequests,
    /// У запиті вже [`REQUEST_MESSAGES_MAX`] повідомлень.
    TooManyMessages,
    /// Текст перевищив би [`REQUEST_BYTES_MAX`].
    TooManyBytes,
    /// База заповнена понад `100 − REQUEST_RESERVE_PERCENT` відсотків.
    NoRoom,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Declined => "відправника відхилено",
            Self::TooManyRequests => "забагато відкритих запитів",
            Self::TooManyMessages => "забагато повідомлень у запиті",
            Self::TooManyBytes => "забагато тексту в запиті",
            Self::NoRoom => "місце в базі лишається повідомленням контактів",
        })
    }
}

/// Відкритий запит.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Відправник.
    pub node_id: NodeId,
    /// Скільки повідомлень.
    pub messages: u64,
    /// Скільки байтів тексту.
    pub bytes: u64,
    /// Коли отримано перше, секунди Unix (годинник цього вузла).
    pub first_at: u64,
    /// Коли отримано останнє.
    pub last_at: u64,
}

/// Чи це контакт: з карткою або прийнятий запит.
pub(crate) fn knows(conn: &Connection, peer: &NodeId) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM contacts WHERE node_id = ?1) \
         OR EXISTS (SELECT 1 FROM accepted WHERE node_id = ?1)",
        [&peer.as_bytes()[..]],
        |row| row.get(0),
    )?)
}

fn declined(conn: &Connection, peer: &NodeId) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM declined WHERE node_id = ?1)",
        [&peer.as_bytes()[..]],
        |row| row.get(0),
    )?)
}

fn is_open(conn: &Connection, peer: &NodeId) -> Result<bool, StoreError> {
    Ok(!knows(conn, peer)?
        && conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM inbox WHERE peer = ?1)",
            [&peer.as_bytes()[..]],
            |row| row.get(0),
        )?)
}

fn to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt)
}

/// Перевіряє повідомлення від `peer` перед записом у `inbox` у транзакції доставки. Контакт проходить без
/// умов, тож доставка контактам від запитів не залежить.
pub(crate) fn admit(conn: &Connection, peer: &NodeId, body_len: usize) -> Result<(), StoreError> {
    if knows(conn, peer)? {
        return Ok(());
    }
    let refuse = |reason| Err(StoreError::Refused(reason));
    if declined(conn, peer)? {
        return refuse(Refusal::Declined);
    }
    let (messages, bytes): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(sum(length(body)), 0) FROM inbox WHERE peer = ?1",
        [&peer.as_bytes()[..]],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (messages, bytes) = (to_u64(messages)?, to_u64(bytes)?);
    if messages == 0 {
        let open: i64 = conn.query_row(
            "SELECT count(DISTINCT peer) FROM inbox \
             WHERE peer NOT IN (SELECT node_id FROM contacts) \
             AND peer NOT IN (SELECT node_id FROM accepted)",
            [],
            |row| row.get(0),
        )?;
        if to_u64(open)? >= REQUESTS_MAX {
            return refuse(Refusal::TooManyRequests);
        }
    }
    if messages >= REQUEST_MESSAGES_MAX {
        return refuse(Refusal::TooManyMessages);
    }
    let body_len = u64::try_from(body_len).map_err(|_| StoreError::InvalidArgument("body"))?;
    if bytes.saturating_add(body_len) > REQUEST_BYTES_MAX {
        return refuse(Refusal::TooManyBytes);
    }
    if crate::settings::usage_in(conn)?.percent() >= 100 - REQUEST_RESERVE_PERCENT {
        return refuse(Refusal::NoRoom);
    }
    Ok(())
}

/// Додавання картки: відправник стає звичайним контактом, відхилення знімається.
pub(crate) fn on_card_added(conn: &Connection, peer: &NodeId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM declined WHERE node_id = ?1",
        [&peer.as_bytes()[..]],
    )?;
    conn.execute(
        "DELETE FROM accepted WHERE node_id = ?1",
        [&peer.as_bytes()[..]],
    )?;
    Ok(())
}

impl Store {
    /// Відкриті запити, спершу ті, де останнє повідомлення новіше.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn requests(&self) -> Result<Vec<Request>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT peer, count(*), coalesce(sum(length(body)), 0), min(received_at), max(received_at) \
             FROM inbox \
             WHERE peer NOT IN (SELECT node_id FROM contacts) \
             AND peer NOT IN (SELECT node_id FROM accepted) \
             GROUP BY peer ORDER BY max(received_at) DESC, peer",
        )?;
        let mut rows = statement.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let peer: Vec<u8> = row.get(0)?;
            out.push(Request {
                node_id: NodeId::from_bytes(peer.try_into().map_err(|_| StoreError::Corrupt)?),
                messages: to_u64(row.get(1)?)?,
                bytes: to_u64(row.get(2)?)?,
                first_at: to_u64(row.get(3)?)?,
                last_at: to_u64(row.get(4)?)?,
            });
        }
        Ok(out)
    }

    /// Чи `peer` — відкритий запит.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn is_request(&self, peer: &NodeId) -> Result<bool, StoreError> {
        is_open(&self.conn, peer)
    }

    /// Чи `peer` — контакт: з карткою або прийнятий запит.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn is_contact(&self, peer: &NodeId) -> Result<bool, StoreError> {
        knows(&self.conn, peer)
    }

    /// Чи `peer` у списку відхилених.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn is_declined(&self, peer: &NodeId) -> Result<bool, StoreError> {
        declined(&self.conn, peer)
    }

    /// Контакти без картки (прийняті запити) за `node_id`.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn accepted(&self) -> Result<Vec<NodeId>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT node_id FROM accepted \
             WHERE node_id NOT IN (SELECT node_id FROM contacts) ORDER BY node_id",
        )?;
        let mut rows = statement.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let node: Vec<u8> = row.get(0)?;
            out.push(NodeId::from_bytes(
                node.try_into().map_err(|_| StoreError::Corrupt)?,
            ));
        }
        Ok(out)
    }

    /// Приймає запит однією транзакцією: відправник стає контактом без картки з позначкою «від контакта
    /// прийшло повідомлення», без «звірено» і без «взаємно». Сесія й історія лишаються.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо `peer` не відкритий запит; [`StoreError::Sql`]. Тоді нічого
    /// не змінюється.
    pub fn accept_request(&mut self, peer: &NodeId, now: u64) -> Result<(), StoreError> {
        let at = to_i64(now, "now")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !is_open(&tx, peer)? {
            return Err(StoreError::InvalidArgument("request"));
        }
        let key = &peer.as_bytes()[..];
        tx.execute(
            "INSERT INTO accepted (node_id, accepted_at) VALUES (?1, ?2)",
            params![key, at],
        )?;
        failpoint::hit("request:accept");
        tx.execute(
            "INSERT INTO contact_marks (node_id, mutual, verified, heard) VALUES (?1, 0, 0, 1) \
             ON CONFLICT (node_id) DO UPDATE SET mutual = 0, verified = 0, heard = 1",
            [key],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Відхиляє запит однією транзакцією: видаляє повідомлення, дірки, лічильник розмови, позначки, мітку,
    /// відбиток, оцінку PRoPHET, статистику передач і власну історію відправника (`secure_delete` затирає сторінки) і
    /// додає його до списку відхилених.
    ///
    /// Сесії відправника лишаються «сплячими» (рішення власника 2026-11-15, ADR-0085, ревізія): вони не дають
    /// тегів синхронізації ([`Store::sync_tag_keys`] бере лише контакти), а повідомлення відхиленого
    /// відкидаються під час доставки. Картка знімає відхилення й будить сесію: відправник, що не отримав
    /// відповіді, продовжує ту саму сесію, і без неї його повідомлення не розшифрувалися б (знахідка №11).
    /// Понад [`DECLINED_MAX`] витісняється найдавніше відхилення разом із його сесіями.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо `peer` не відкритий запит; [`StoreError::Sql`]. Тоді нічого
    /// не змінюється.
    pub fn decline_request(&mut self, peer: &NodeId, now: u64) -> Result<(), StoreError> {
        let at = to_i64(now, "now")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !is_open(&tx, peer)? {
            return Err(StoreError::InvalidArgument("request"));
        }
        let key = &peer.as_bytes()[..];
        tx.execute("DELETE FROM inbox WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM inbox_gaps WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM conversations WHERE peer = ?1", [key])?;
        failpoint::hit("request:decline");
        tx.execute("DELETE FROM contact_marks WHERE node_id = ?1", [key])?;
        tx.execute("DELETE FROM contact_labels WHERE node_id = ?1", [key])?;
        // Незнайомий із сесією розкривається на прямій зустрічі, тож міг отримати оцінку PRoPHET і статистику
        // передач; власні повідомлення йому — лише в профілях до v6 (ADR-0085).
        tx.execute("DELETE FROM prophet WHERE contact_node_id = ?1", [key])?;
        tx.execute("DELETE FROM handoffs WHERE contact_node_id = ?1", [key])?;
        tx.execute(
            "DELETE FROM contact_stats WHERE contact_node_id = ?1",
            [key],
        )?;
        tx.execute("DELETE FROM outbox WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM fingerprints WHERE node_id = ?1", [key])?;
        tx.execute(
            "INSERT INTO declined (node_id, declined_at) VALUES (?1, ?2) \
             ON CONFLICT (node_id) DO UPDATE SET declined_at = excluded.declined_at",
            params![key, at],
        )?;
        let rows: i64 = tx.query_row("SELECT count(*) FROM declined", [], |row| row.get(0))?;
        let over = to_u64(rows)?.saturating_sub(DECLINED_MAX);
        if over > 0 {
            let over = to_i64(over, "over")?;
            // Витіснений більше не відхилений, тож і спати його сесіям немає чому.
            tx.execute(
                "DELETE FROM sessions WHERE peer IN \
                 (SELECT node_id FROM declined ORDER BY declined_at, node_id LIMIT ?1)",
                [over],
            )?;
            tx.execute(
                "DELETE FROM declined WHERE node_id IN \
                 (SELECT node_id FROM declined ORDER BY declined_at, node_id LIMIT ?1)",
                [over],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Запам'ятовує відкинуте перше повідомлення з тегом першого контакту цього вузла: лише `bundle_id` у
    /// `seen`, як для доставленого, без тексту й без ACK (рішення власника 2026-11-13, ADR-0085). Наступна
    /// пропозиція того самого bundle відхиляється за заголовком (`Decline(Known)`) і не забирає бюджету
    /// перших повідомлень. Тіло, якщо воно лежало як чуже, видаляється. Межа рядків `seen` і `acked` та сама
    /// (ADR-0033).
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`].
    pub fn remember_refused(
        &mut self,
        bundle: &qrier_bundle::Bundle,
        now: u64,
    ) -> Result<(), StoreError> {
        let at = to_i64(now, "now")?;
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM bundles WHERE id = ?1", [&bundle.id()[..]])?;
        crate::accept::remember_seen(&tx, &limits, bundle, at)?;
        tx.commit()?;
        Ok(())
    }

    /// Коли відправника відхилено; `None`, якщо його немає в списку.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn declined_at(&self, peer: &NodeId) -> Result<Option<u64>, StoreError> {
        self.conn
            .query_row(
                "SELECT declined_at FROM declined WHERE node_id = ?1",
                [&peer.as_bytes()[..]],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(to_u64)
            .transpose()
    }
}
