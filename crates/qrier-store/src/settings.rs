//! Мітки контактів, налаштування профілю, заповнення файлу й стан власних повідомлень для інтерфейсу
//! (гілка `ui`, ADR-0078, ADR-0079).
//!
//! Мітку контакта дає сам користувач, тож вона лежить лише в зашифрованій базі: decoy має власні мітки,
//! а мережа їх не бачить.

use qrier_crypto::NodeId;
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError};

/// Найбільша довжина мітки контакта, символів Unicode.
pub const LABEL_MAX_CHARS: usize = 64;

/// Заповнення файлу бази.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Зайнято сторінками бази, байтів.
    pub used_bytes: u64,
    /// Найбільший розмір бази, байтів: межа, після якої запис дає [`StoreError::Full`].
    pub capacity_bytes: u64,
}

impl Usage {
    /// Частка зайнятого, відсотки від 0 до 100.
    #[must_use]
    pub fn percent(&self) -> u8 {
        if self.capacity_bytes == 0 {
            return 100;
        }
        let percent = self.used_bytes.saturating_mul(100) / self.capacity_bytes;
        u8::try_from(percent.min(100)).unwrap_or(100)
    }
}

/// Нормалізує мітку: обрізає пробіли з країв; порожня мітка означає «без мітки».
///
/// # Помилки
///
/// [`StoreError::InvalidArgument`], якщо мітка довша за [`LABEL_MAX_CHARS`] або містить керівні
/// символи (зокрема переведення рядка й керування напрямком тексту).
pub fn normalize_label(label: &str) -> Result<Option<String>, StoreError> {
    let label = label.trim();
    if label.is_empty() {
        return Ok(None);
    }
    if label.chars().count() > LABEL_MAX_CHARS || label.chars().any(forbidden_in_label) {
        return Err(StoreError::InvalidArgument("label"));
    }
    Ok(Some(label.to_owned()))
}

/// Керівні символи й символи керування напрямком (U+200E, U+200F, U+202A–U+202E, U+2066–U+2069): у
/// мітці вони лише підмінили б сусідній текст інтерфейсу.
fn forbidden_in_label(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

impl Store {
    /// Мітка контакта; `None` — мітки немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn contact_label(&self, node: &NodeId) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT label FROM contact_labels WHERE node_id = ?1",
                [&node.as_bytes()[..]],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Ставить або знімає мітку контакта ([`normalize_label`]: порожня знімає).
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за недопустимої мітки, [`StoreError::Sql`].
    pub fn set_contact_label(&mut self, node: &NodeId, label: &str) -> Result<(), StoreError> {
        match normalize_label(label)? {
            Some(label) => self.conn.execute(
                "INSERT INTO contact_labels (node_id, label) VALUES (?1, ?2) \
                 ON CONFLICT (node_id) DO UPDATE SET label = excluded.label",
                params![&node.as_bytes()[..], label],
            )?,
            None => self.conn.execute(
                "DELETE FROM contact_labels WHERE node_id = ?1",
                [&node.as_bytes()[..]],
            )?,
        };
        Ok(())
    }

    /// Чи збережено пасивний режим; без запису — ні.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn passive(&self) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT passive FROM profile_settings WHERE id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            == Some(1))
    }

    /// Зберігає пасивний режим.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn set_passive(&mut self, passive: bool) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO profile_settings (id, passive) VALUES (1, ?1) \
             ON CONFLICT (id) DO UPDATE SET passive = excluded.passive",
            [i64::from(passive)],
        )?;
        Ok(())
    }

    /// Заповнення файлу бази: зайняті сторінки (без вільних) і межа `max_page_count`.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn usage(&self) -> Result<Usage, StoreError> {
        usage_in(&self.conn)
    }

    /// Які з `ids` — власні повідомлення з історії, ще без ACK. Невідомі й доставлені пропускаються.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn undelivered_own(&self, ids: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT 1 FROM outbox WHERE bundle_id = ?1 AND delivered_at IS NULL")?;
        let mut out = Vec::new();
        for id in ids {
            if statement.exists([&id[..]])? {
                out.push(*id);
            }
        }
        Ok(out)
    }
}

/// Заповнення бази на з'єднанні, зокрема всередині транзакції.
pub(crate) fn usage_in(conn: &rusqlite::Connection) -> Result<Usage, StoreError> {
    let pragma = |name: &str| -> Result<u64, StoreError> {
        let value: i64 = conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))?;
        u64::try_from(value).map_err(|_| StoreError::Corrupt)
    };
    let page = crate::PAGE_LEN;
    let pages = pragma("page_count")?.saturating_sub(pragma("freelist_count")?);
    Ok(Usage {
        used_bytes: pages.saturating_mul(page),
        capacity_bytes: pragma("max_page_count")?.saturating_mul(page),
    })
}
