//! Читання для `qrier-sync`: звіряння сховищ, пошук за тегами, тіла, лічильник копій.

use core::ops::ControlFlow;

use qrier_bundle::Bundle;
use qrier_crypto::NodeId;
use qrier_crypto::tags::{DestTag, RouteHint};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::accept::{MAX_COPIES, floor_hour};
use crate::store::to_i64;
use crate::{Store, StoreError, failpoint, handoff};

/// Зведення для `store_summary` у hello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreSummary {
    /// Усі bundle, чужі й власні.
    pub count: u64,
    /// Найстаріший `created_at` серед тих, що беруть участь у звірянні.
    pub oldest_created_at: Option<u64>,
    /// Найновіший `created_at` серед тих, що беруть участь у звірянні.
    pub newest_created_at: Option<u64>,
}

/// Запис для звіряння сховищ: упорядковано за `(created_at, id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayEntry {
    /// `created_at` із заголовка: він незмінний і однаковий на всіх вузлах.
    pub created_at: u64,
    /// `bundle_id`.
    pub id: [u8; 32],
}

/// Запис для пошуку за тегом адресата: упорядковано за локальним пріоритетом.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TagEntry {
    /// Внутрішній номер для [`Store::bundle_by_rid`].
    pub rid: i64,
    /// Локальний пріоритет.
    pub priority: u8,
    /// Тег адресата.
    pub dest_tag: DestTag,
    /// Байтів класу.
    pub size: u32,
}

/// Локальні значення bundle, яких немає в заголовку: потрібні для вибору передачі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayMeta {
    /// Внутрішній номер для [`Store::bundle_by_rid`].
    pub rid: i64,
    /// Локальний пріоритет.
    pub priority: u8,
    /// Байтів класу.
    pub size: u32,
    /// Лишилося копій.
    pub copies_left: u8,
    /// Підказка для контактів адресата з заголовка.
    pub route_hint: RouteHint,
    /// Чи це власний bundle вузла.
    pub own: bool,
}

/// `seen` не має rowid, тому `seen_until` містить `id`, а обхід індексу навпаки дає саме цей порядок.
const SEEN_NEWEST: &str = "SELECT id FROM seen ORDER BY until DESC, id DESC";

fn to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt)
}

impl Store {
    /// Зведення сховища.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn summary(&self) -> Result<StoreSummary, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT sum(count) FROM usage", [], |row| row.get(0))?;
        let oldest: Option<i64> = self.conn.query_row(
            "SELECT min(created_at) FROM bundles WHERE no_relay = 0",
            [],
            |row| row.get(0),
        )?;
        let newest: Option<i64> = self.conn.query_row(
            "SELECT max(created_at) FROM bundles WHERE no_relay = 0",
            [],
            |row| row.get(0),
        )?;
        Ok(StoreSummary {
            count: to_u64(count)?,
            oldest_created_at: oldest.map(to_u64).transpose()?,
            newest_created_at: newest.map(to_u64).transpose()?,
        })
    }

    /// Обходить bundle для звіряння у порядку `(created_at, id)` без файлів `no_relay`. Викликач
    /// сам вирішує, що тримати в пам'яті.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn for_each_relay(
        &self,
        mut visit: impl FnMut(RelayEntry) -> ControlFlow<()>,
    ) -> Result<(), StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT created_at, id FROM bundles WHERE no_relay = 0 ORDER BY created_at, id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let created_at = to_u64(row.get(0)?)?;
            let id = row
                .get_ref(1)?
                .as_blob()
                .map_err(|_| StoreError::Corrupt)?
                .try_into()
                .map_err(|_| StoreError::Corrupt)?;
            if visit(RelayEntry { created_at, id }).is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Обходить теги в порядку локального пріоритету: кур'єр звіряє їх із фільтром адресата і
    /// віддає збіги, спершу найцінніші.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn for_each_tag(
        &self,
        mut visit: impl FnMut(TagEntry) -> ControlFlow<()>,
    ) -> Result<(), StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT priority, dest_tag, size, rid FROM bundles ORDER BY priority")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let tag: [u8; 16] = row
                .get_ref(1)?
                .as_blob()
                .map_err(|_| StoreError::Corrupt)?
                .try_into()
                .map_err(|_| StoreError::Corrupt)?;
            let entry = TagEntry {
                rid: row.get(3)?,
                priority: u8::try_from(row.get::<_, i64>(0)?).map_err(|_| StoreError::Corrupt)?,
                dest_tag: DestTag::from_bytes(tag),
                size: u32::try_from(row.get::<_, i64>(2)?).map_err(|_| StoreError::Corrupt)?,
            };
            if visit(entry).is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Тіло bundle за `bundle_id`. Байти завжди проходять [`Bundle::from_bytes`].
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn bundle(&self, id: &[u8; 32]) -> Result<Option<Bundle>, StoreError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT d.bytes FROM bundles b JOIN bundle_bodies d ON d.rid = b.rid WHERE b.id = ?1",
                [&id[..]],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| Bundle::from_bytes(&bytes).map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    /// Тіло bundle за внутрішнім номером із [`TagEntry`].
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn bundle_by_rid(&self, rid: i64) -> Result<Option<Bundle>, StoreError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT bytes FROM bundle_bodies WHERE rid = ?1",
                [rid],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| Bundle::from_bytes(&bytes).map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    /// Чи тримає вузол хоч один bundle — власний чи чужий (знахідка №26): тоді йому є що передати сусідові, що
    /// повернувся, і він кличе сам (`qrier-core`, ADR-0106).
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn holds_bundles(&self) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT EXISTS (SELECT 1 FROM bundles)", [], |row| {
                row.get::<_, bool>(0)
            })?)
    }

    /// Чи бачив вузол цей `bundle_id`.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn has_seen(&self, id: &[u8; 32]) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM seen WHERE id = ?1)",
            [&id[..]],
            |row| row.get(0),
        )?)
    }

    /// Скільки копій лишилося.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn copies_left(&self, id: &[u8; 32]) -> Result<Option<u8>, StoreError> {
        self.conn
            .query_row(
                "SELECT copies_left FROM bundles WHERE id = ?1",
                [&id[..]],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|copies| u8::try_from(copies).map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    /// Коли bundle закінчить TTL (`first_seen + ttl`, секунди Unix), якщо він ще в сховищі. Для власного,
    /// надісланого заново (ADR-0104), TTL рахується від нового bundle, а не від часу запису історії.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn expires_at(&self, id: &[u8; 32]) -> Result<Option<u64>, StoreError> {
        self.conn
            .query_row(
                "SELECT expires_at FROM bundles WHERE id = ?1",
                [&id[..]],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|at| u64::try_from(at).map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    /// Локальні значення bundle за `bundle_id`. Обхід [`Self::for_each_relay`] читає лише покривний
    /// індекс, тому ці значення вибираються окремо й лише для bundle, яких бракує співрозмовнику.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn relay_meta(&self, id: &[u8; 32]) -> Result<Option<RelayMeta>, StoreError> {
        let row: Option<(i64, i64, i64, i64, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT rid, priority, size, copies_left, route_hint, origin FROM bundles WHERE id = ?1",
                [&id[..]],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(rid, priority, size, copies_left, route_hint, origin)| {
            Ok(RelayMeta {
                rid,
                priority: u8::try_from(priority).map_err(|_| StoreError::Corrupt)?,
                size: u32::try_from(size).map_err(|_| StoreError::Corrupt)?,
                copies_left: u8::try_from(copies_left).map_err(|_| StoreError::Corrupt)?,
                route_hint: RouteHint::from_bytes(
                    route_hint.try_into().map_err(|_| StoreError::Corrupt)?,
                ),
                own: origin != 0,
            })
        })
        .transpose()
    }

    /// Записує кількість копій після передачі кур'єру. Обмежується від 1 до [`MAX_COPIES`].
    /// Падіння до запису лише лишає копій більше, а дані не страждають.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn set_copies(&mut self, id: &[u8; 32], copies: u8) -> Result<(), StoreError> {
        self.set_copies_batch(&[(*id, copies)])
    }

    /// Те саме для кількох bundle однією транзакцією. Значення 0 означає, що останню копію передано
    /// кур'єру (ADR-0049): чужий bundle видаляється, а рядок `seen` лишається, тому він не повернеться.
    /// Власний лишається з однією копією до ACK. Один fsync на повідомлення лінка
    /// (ADR-0029). Невідомий `bundle_id` пропускається, за повтору діє останнє значення.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn set_copies_batch(&mut self, items: &[([u8; 32], u8)]) -> Result<(), StoreError> {
        self.write_copies(items, None)
    }

    /// Те саме для передачі взаємно розкритому контакту: тією самою транзакцією пише, кому передано,
    /// для ACK-статистики (ADR-0058). Запис робиться раніше за видалення останньої копії, бо лише рядок
    /// bundle знає його `ack_commit`.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`].
    pub fn hand_over_batch(
        &mut self,
        items: &[([u8; 32], u8)],
        contact: &NodeId,
        now: u64,
    ) -> Result<(), StoreError> {
        let at = floor_hour(to_i64(now, "now")?);
        self.write_copies(items, Some((contact, at)))
    }

    fn write_copies(
        &mut self,
        items: &[([u8; 32], u8)],
        to: Option<(&NodeId, i64)>,
    ) -> Result<(), StoreError> {
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, copies) in items {
            if let Some((contact, at)) = to {
                handoff::record_in(&tx, id, contact, at)?;
            }
            if *copies == 0 {
                tx.execute(
                    "DELETE FROM bundles WHERE id = ?1 AND origin = 0",
                    [&id[..]],
                )?;
            }
            tx.execute(
                "UPDATE bundles SET copies_left = ?1 WHERE id = ?2",
                params![(*copies).clamp(1, MAX_COPIES), &id[..]],
            )?;
            failpoint::hit("copies:between_items");
        }
        if to.is_some() {
            handoff::trim_in(&tx, &limits)?;
        }
        failpoint::hit("copies:before_commit");
        tx.commit()?;
        failpoint::hit("copies:after_commit");
        Ok(())
    }

    /// Обходить `seen` від найпізнішого кінця вікна дедуплікації, для фільтра звіряння. «Новий»
    /// тут означає більший `until`, тобто `expires_at + 30 діб`: часу першого бачення таблиця не
    /// зберігає. Рядки живуть довше за тіла, тому обхід бачить і вже видалені bundle. Порядок дає
    /// покривний індекс `seen_until`, тож зупинка коштує лише прочитаних рядків.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn for_each_seen_newest(
        &self,
        mut visit: impl FnMut([u8; 32]) -> ControlFlow<()>,
    ) -> Result<(), StoreError> {
        let mut statement = self.conn.prepare(SEEN_NEWEST)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let id = row
                .get_ref(0)?
                .as_blob()
                .map_err(|_| StoreError::Corrupt)?
                .try_into()
                .map_err(|_| StoreError::Corrupt)?;
            if visit(id).is_break() {
                break;
            }
        }
        Ok(())
    }

    /// План запиту [`Self::for_each_seen_newest`]: зупинка обходу дешева лише без сортування.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    #[cfg(feature = "test-support")]
    pub fn seen_newest_plan(&self) -> Result<Vec<String>, StoreError> {
        let mut statement = self
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {SEEN_NEWEST}"))?;
        let rows = statement.query_map([], |row| row.get(3))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
