//! Очищення за часом: прострочені bundle, рядки `seen` і `acked`, peer і записи про передачі старші
//! за 24 години, дірки, після яких bundle прийти вже не може, і прострочені ключі пропущених повідомлень у сесіях без руху.

use rusqlite::{TransactionBehavior, params};

use crate::peers::PEER_RETENTION_SECONDS;
use crate::store::to_i64;
use crate::{Store, StoreError, failpoint, handoff, session};

/// Результат однієї порції очищення.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepResult {
    /// Власні bundle, що закінчили TTL без ACK: викликач показує це користувачу.
    pub own_expired: Vec<[u8; 32]>,
    /// Скільки рядків видалено.
    pub removed: u32,
    /// Чи лишилося ще: порцію обмежив `budget`.
    pub more: bool,
}

impl Store {
    /// Видаляє прострочене порцією не більшою за `budget` рядків, щоб не займати весь контакт.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`].
    pub fn sweep(&mut self, now: u64, budget: u32) -> Result<SweepResult, StoreError> {
        let now_unsigned = now;
        let now = to_i64(now, "now")?;
        let peer_limit = now.saturating_sub(to_i64(PEER_RETENTION_SECONDS, "retention")?);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut result = SweepResult::default();
        let mut left = i64::from(budget);

        {
            let mut select = tx.prepare(
                "SELECT rid, id, origin FROM bundles WHERE expires_at <= ?1 \
                 ORDER BY expires_at, rid LIMIT ?2",
            )?;
            let rows = select.query_map(params![now, left], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            let mut expired = Vec::new();
            for row in rows {
                expired.push(row?);
            }
            for (rid, id, origin) in expired {
                tx.execute("DELETE FROM bundles WHERE rid = ?1", [rid])?;
                left -= 1;
                if origin == 1 {
                    result
                        .own_expired
                        .push(id.try_into().map_err(|_| StoreError::Corrupt)?);
                }
            }
        }
        left -= i64::try_from(tx.execute(
            "DELETE FROM seen WHERE id IN \
             (SELECT id FROM seen WHERE until <= ?1 ORDER BY until, id LIMIT ?2)",
            params![now, left],
        )?)
        .map_err(|_| StoreError::Corrupt)?;
        left -= i64::try_from(tx.execute(
            "DELETE FROM acked WHERE ack_commit IN \
             (SELECT ack_commit FROM acked WHERE until <= ?1 ORDER BY until, ack_commit LIMIT ?2)",
            params![now, left],
        )?)
        .map_err(|_| StoreError::Corrupt)?;
        left -= i64::try_from(tx.execute(
            "DELETE FROM peers WHERE pid IN \
             (SELECT pid FROM peers WHERE pid != 0 AND last_seen < ?1 ORDER BY last_seen, pid LIMIT ?2)",
            params![peer_limit, left],
        )?)
        .map_err(|_| StoreError::Corrupt)?;

        left -= i64::try_from(tx.execute(
            "DELETE FROM inbox_gaps WHERE (peer, first_lamport) IN \
             (SELECT peer, first_lamport FROM inbox_gaps WHERE until <= ?1 \
              ORDER BY until, peer, first_lamport LIMIT ?2)",
            params![now, left],
        )?)
        .map_err(|_| StoreError::Corrupt)?;

        left -= handoff::expire_in(&tx, now, left)?;

        result.removed =
            u32::try_from(i64::from(budget) - left).map_err(|_| StoreError::Corrupt)?;
        // Рядків не видаляє, а лише витрачає залишок бюджету.
        session::expire_idle(&tx, now_unsigned, left)?;
        result.more = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM bundles WHERE expires_at <= ?1) \
                 OR EXISTS (SELECT 1 FROM seen WHERE until <= ?1) \
                 OR EXISTS (SELECT 1 FROM acked WHERE until <= ?1) \
                 OR EXISTS (SELECT 1 FROM peers WHERE pid != 0 AND last_seen < ?2) \
                 OR EXISTS (SELECT 1 FROM inbox_gaps WHERE until <= ?1) \
                 OR EXISTS (SELECT 1 FROM sessions WHERE updated_at <= ?3)",
            params![now, peer_limit, session::idle_cutoff(now)?],
            |row| row.get::<_, bool>(0),
        )? || handoff::any_expired(&tx, now)?;
        result.own_expired.sort_unstable();
        failpoint::hit("sweep:before_commit");
        tx.commit()?;
        failpoint::hit("sweep:after_commit");
        Ok(result)
    }
}
