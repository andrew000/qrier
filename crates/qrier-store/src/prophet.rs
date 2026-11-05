//! Оцінки PRoPHET [Ref 3], [Ref 4]: збереження і згасання.
//!
//! Сховище зберігає значення на момент оновлення, а згасання застосовує під час читання: запису на
//! кожен прохід часу немає. Формулу оновлення за зустрічі й транзитивність рахує `qrier-router`.
//! Вибірки всіх рядків немає навмисно: оцінки покидають вузол лише для переданих спільних контактів,
//! щоб не зливати соціальний граф (ADR-0032).

use std::collections::BTreeSet;

use qrier_crypto::NodeId;
use rusqlite::{Connection, OptionalExtension, params};

use crate::store::to_i64;
use crate::{Store, StoreError};

/// Типовий коефіцієнт згасання за годину з архітектури. Значення налаштує симулятор.
pub const PROPHET_GAMMA_PER_HOUR: f64 = 0.98;

const HOUR: i64 = 3_600;

/// `p · γ^годин`. Годинник, що пішов назад, не збільшує оцінку.
#[allow(clippy::cast_precision_loss)] // Секунди за межами 2^53 не мають значення для згасання.
fn decayed(p: f64, updated_at: i64, gamma: f64, now: i64) -> f64 {
    let elapsed = now.saturating_sub(updated_at).max(0);
    p * gamma.powf(elapsed as f64 / HOUR as f64)
}

fn check_gamma(gamma: f64) -> Result<(), StoreError> {
    if gamma > 0.0 && gamma <= 1.0 {
        Ok(())
    } else {
        Err(StoreError::InvalidArgument("gamma"))
    }
}

fn read(conn: &Connection, contact: &NodeId) -> Result<Option<(f64, i64)>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT p, updated_at FROM prophet WHERE contact_node_id = ?1",
            [&contact.as_bytes()[..]],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

impl Store {
    /// Оцінка контакта на момент `now`.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `gamma` поза `(0, 1]` або `now` поза межами `i64`,
    /// [`StoreError::Sql`].
    pub fn prophet(
        &self,
        contact: &NodeId,
        gamma: f64,
        now: u64,
    ) -> Result<Option<f64>, StoreError> {
        check_gamma(gamma)?;
        let now = to_i64(now, "now")?;
        Ok(read(&self.conn, contact)?.map(|(p, at)| decayed(p, at, gamma, now)))
    }

    /// Оцінки для обміну в hello: лише ті, чий контакт є у `common`, у порядку `NodeId`. Рядки
    /// поза цим списком не повертаються, а контакт без оцінки просто пропускається.
    ///
    /// # Помилки
    ///
    /// Як [`Self::prophet`].
    pub fn prophet_shared(
        &self,
        common: &[NodeId],
        gamma: f64,
        now: u64,
    ) -> Result<Vec<(NodeId, f64)>, StoreError> {
        check_gamma(gamma)?;
        let now = to_i64(now, "now")?;
        let unique: BTreeSet<[u8; 32]> = common.iter().map(|node| *node.as_bytes()).collect();
        let mut out = Vec::new();
        for bytes in unique {
            let node = NodeId::from_bytes(bytes);
            if let Some((p, at)) = read(&self.conn, &node)? {
                out.push((node, decayed(p, at, gamma, now)));
            }
        }
        Ok(out)
    }

    /// Записує оцінку, уже обчислену на момент `now`. Час зберігається вниз до години: як і для
    /// `first_seen`, час зустрічей не лишається в базі точно, а оцінка лише згасає трохи раніше.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `p` поза `[0, 1]` або `now` поза межами `i64`,
    /// [`StoreError::Sql`].
    pub fn set_prophet(&mut self, contact: &NodeId, p: f64, now: u64) -> Result<(), StoreError> {
        if !(0.0..=1.0).contains(&p) {
            return Err(StoreError::InvalidArgument("p"));
        }
        let now = to_i64(now, "now")?;
        self.conn.execute(
            "INSERT INTO prophet (contact_node_id, p, updated_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT (contact_node_id) DO UPDATE \
             SET p = excluded.p, updated_at = excluded.updated_at",
            params![&contact.as_bytes()[..], p, now - now.rem_euclid(HOUR)],
        )?;
        Ok(())
    }
}
