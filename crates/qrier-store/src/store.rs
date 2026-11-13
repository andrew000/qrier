//! Сховище одного профілю: межі, відкриття, закриття, спільні допоміжні функції.

use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rusqlite::{Connection, OptionalExtension};

use crate::profile::SLOTS_NAME;
use crate::schema::{Migration, migrate};
use crate::{StoreError, conn, handoff};

const DAY: u64 = 86_400;

/// Скільки рядок `seen` переживає TTL bundle.
pub const SEEN_RETENTION_SECONDS: u64 = 30 * DAY;

/// Частка `S`, яку можуть займати рядки `seen` і `acked` разом, відсотки (ADR-0033).
pub const TOMBSTONE_PERCENT: u64 = 10;

/// Місце на один рядок `seen` або `acked` для перерахунку частки `S` у рядки (рішення власника,
/// ADR-0033). Виміряно 96–98 байтів після вставки й до 114 за довгого обороту таблиць великими
/// порціями (`docs/research/store-reconcile.md`).
pub const TOMBSTONE_ROW_BYTES: u64 = 115;

/// Межі сховища. Обсяги виводяться з довжини файлу `S` під час відкриття.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Частка `S` для чужих пакетів, відсотки від 1 до 75.
    pub foreign_percent: u8,
    /// Частина квоти чужих пакетів, яку може тримати один peer: `квота / peer_divisor`.
    pub peer_divisor: u32,
    /// Найбільша кількість рядків `seen` і `acked` разом. `None` означає [`TOMBSTONE_PERCENT`] від `S`;
    /// явне значення може бути лише меншим за цю межу.
    pub tombstone_rows: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            foreign_percent: 50,
            peer_divisor: 8,
            tombstone_rows: None,
        }
    }
}

/// Межі в байтах для конкретного файлу.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Resolved {
    pub(crate) foreign_bytes: i64,
    pub(crate) peer_bytes: i64,
    pub(crate) tombstone_rows: i64,
    pub(crate) handoff_rows: i64,
    pub(crate) outbox_bytes: i64,
}

impl Limits {
    fn resolve(self, file_len: u64) -> Result<Resolved, StoreError> {
        if !(1..=75).contains(&self.foreign_percent) {
            return Err(StoreError::InvalidArgument("foreign_percent"));
        }
        if self.peer_divisor == 0 {
            return Err(StoreError::InvalidArgument("peer_divisor"));
        }
        let foreign = file_len / 100 * u64::from(self.foreign_percent);
        let peer = foreign / u64::from(self.peer_divisor);
        let ceiling = file_len / 100 * TOMBSTONE_PERCENT / TOMBSTONE_ROW_BYTES;
        let tombstones = match self.tombstone_rows {
            None => ceiling,
            Some(rows) if (1..=ceiling).contains(&rows) => rows,
            Some(_) => return Err(StoreError::InvalidArgument("tombstone_rows")),
        };
        Ok(Resolved {
            foreign_bytes: to_i64(foreign, "foreign_bytes")?,
            peer_bytes: to_i64(peer, "peer_bytes")?,
            tombstone_rows: to_i64(tombstones, "tombstone_rows")?,
            handoff_rows: to_i64(handoff::row_limit(file_len), "handoff_rows")?,
            outbox_bytes: to_i64(
                file_len / 100 * crate::history::OUTBOX_PERCENT,
                "outbox_bytes",
            )?,
        })
    }
}

/// Перетворення для стовпців `INTEGER`.
pub(crate) fn to_i64(value: u64, name: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::InvalidArgument(name))
}

/// Сховище одного профілю. `Send`, але не `Sync`: доступ серіалізує викликач.
#[derive(Debug)]
pub struct Store {
    pub(crate) conn: Connection,
    pub(crate) limits: Resolved,
    path: PathBuf,
    other: Option<PathBuf>,
    file_len: u64,
    created_at: u64,
}

impl Store {
    /// `now` часу файлів не задає: їм ставиться заморожений момент створення (ADR-0077).
    pub(crate) fn open_at(
        path: &Path,
        other: Option<&Path>,
        key: &[u8; 32],
        limits: Limits,
        steps: &[Migration],
        now: u64,
    ) -> Result<Self, StoreError> {
        let _ = now;
        let metadata = fs::metadata(path)?;
        let file_len = metadata.len();
        // Час зміни до відкриття: відкриття й міграція його змінюють.
        let before = unix_seconds(metadata.modified()?);
        let limits = limits.resolve(file_len)?;
        let mut conn = conn::open_keyed(path, key, false)?;
        migrate(&mut conn, steps)?;
        conn::set_max_pages(&conn, file_len)?;
        let created_at = created_at(&conn, before)?;
        align_times(path, other, created_at)?;
        Ok(Self {
            conn,
            limits,
            path: path.to_path_buf(),
            other: other.map(Path::to_path_buf),
            file_len,
            created_at,
        })
    }

    /// Заморожений момент створення профілю, секунди Unix: його мають обидва файли профілю й файл
    /// слотів (ADR-0077).
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Довжина файлу `S`.
    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Найбільша кількість рядків `seen` і `acked` разом.
    #[must_use]
    pub const fn tombstone_rows(&self) -> u64 {
        self.limits.tombstone_rows.cast_unsigned()
    }

    /// Квота чужих пакетів у байтах.
    #[must_use]
    #[allow(clippy::cast_sign_loss)] // Значення походить із u64 і не від'ємне.
    pub const fn foreign_quota(&self) -> u64 {
        self.limits.foreign_bytes as u64
    }

    /// Квота одного peer у байтах.
    #[must_use]
    #[allow(clippy::cast_sign_loss)] // Значення походить із u64 і не від'ємне.
    pub const fn peer_quota(&self) -> u64 {
        self.limits.peer_bytes as u64
    }

    /// Закриває базу і ставить обом файлам і файлу слотів заморожений момент створення
    /// ([`Self::created_at`]); `now` на час файлів не впливає (ADR-0077). Закриття останнього
    /// з'єднання виконує контрольну точку й видаляє `-wal` [Ref 49]; це перевіряють тести.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`] або [`StoreError::Io`]; дані в такому разі лишаються цілими, а журнал
    /// буде застосовано під час наступного відкриття.
    pub fn close(self, now: u64) -> Result<(), StoreError> {
        let _ = now;
        let Self {
            conn,
            path,
            other,
            file_len,
            created_at,
            ..
        } = self;
        conn.close().map_err(|(_, error)| StoreError::from(error))?;
        if fs::metadata(&path)?.len() != file_len {
            return Err(StoreError::Corrupt);
        }
        align_times(&path, other.as_deref(), created_at)
    }
}

/// Секунди Unix; час до 1970 року — 0.
pub(crate) fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Момент створення з `profile_meta`; якщо рядка ще немає, записує `before` — час зміни файлу до
/// цього відкриття. Без таблиці (база на старішій схемі, лише в тестах міграцій) — `before`.
fn created_at(conn: &Connection, before: u64) -> Result<u64, StoreError> {
    let table: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'profile_meta'",
        [],
        |row| row.get(0),
    )?;
    if table == 0 {
        return Ok(before);
    }
    let stored: Option<i64> = conn
        .query_row(
            "SELECT created_at FROM profile_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(stored) = stored {
        return u64::try_from(stored).map_err(|_| StoreError::Corrupt);
    }
    conn.execute(
        "INSERT INTO profile_meta (id, created_at) VALUES (1, ?1)",
        [to_i64(before, "created_at")?],
    )?;
    Ok(before)
}

/// Ставить обом файлам профілю й файлу слотів поруч (якщо він є) той самий час зміни й доступу —
/// заморожений момент створення (`plan-store.md` §7.4, ADR-0077).
fn align_times(path: &Path, other: Option<&Path>, created_at: u64) -> Result<(), StoreError> {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(created_at);
    let times = FileTimes::new().set_modified(time).set_accessed(time);
    File::options().write(true).open(path)?.set_times(times)?;
    // Доданий під час роботи PIN примусу перейменовує другий файл за ключем decoy (ADR-0025), тож
    // старого імені вже немає. Перейменований файл заморожений раніше: `prepare_duress` ставить йому час
    // першого файлу до перейменування.
    if let Some(other) = other
        && other.exists()
    {
        File::options().write(true).open(other)?.set_times(times)?;
    }
    if let Some(slots) = path.parent().map(|dir| dir.join(SLOTS_NAME))
        && slots.exists()
    {
        File::options().write(true).open(slots)?.set_times(times)?;
    }
    Ok(())
}

#[cfg(feature = "test-support")]
pub use support::{BundleRow, GapRow, InboxRow, PeerRow, SecretSnapshot, Snapshot};

#[cfg(feature = "test-support")]
mod support {
    use std::path::Path;

    use rusqlite::OptionalExtension;

    use super::{Limits, Migration, Store, StoreError};
    use crate::schema::MIGRATIONS;

    /// Рядок `bundles` у знімку стану.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct BundleRow {
        /// `bundle_id`.
        pub id: Vec<u8>,
        /// 0 чужий, 1 власний.
        pub origin: i64,
        /// Локальний пріоритет.
        pub priority: i64,
        /// Лишилося копій.
        pub copies_left: i64,
        /// Байтів класу.
        pub size: i64,
        /// Перше бачення, вниз до години.
        pub first_seen: i64,
        /// Кінець TTL.
        pub expires_at: i64,
        /// Мітка peer; `None` для анонімного кошика.
        pub source: Option<Vec<u8>>,
        /// Зобов'язання ACK.
        pub ack_commit: Vec<u8>,
    }

    /// Рядок `peers` у знімку стану.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct PeerRow {
        /// Внутрішній номер.
        pub pid: i64,
        /// Мітка; `None` для анонімного кошика.
        pub label: Option<Vec<u8>>,
        /// Остання зустріч.
        pub last_seen: i64,
        /// Байтів чужих пакетів від цього peer.
        pub held_bytes: i64,
    }

    /// Повний логічний стан таблиць bundle: для порівняння з моделлю в тестах.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Snapshot {
        /// Bundle, відсортовані за `id`.
        pub bundles: Vec<BundleRow>,
        /// `seen`: `(id, until)`, відсортовано.
        pub seen: Vec<(Vec<u8>, i64)>,
        /// `acked`: `(ack_commit, ack_secret, until)`, відсортовано.
        pub acked: Vec<(Vec<u8>, Vec<u8>, i64)>,
        /// Peer, відсортовані за `pid`.
        pub peers: Vec<PeerRow>,
        /// `inbox` у порядку показу, без номера запису.
        pub inbox: Vec<InboxRow>,
        /// Дірки, відсортовані за співрозмовником і значенням.
        pub gaps: Vec<GapRow>,
        /// Лічильники розмов: `(peer, clock)`.
        pub clocks: Vec<(Vec<u8>, i64)>,
        /// `prophet`: `(контакт, біти p, час)`.
        pub prophet: Vec<(Vec<u8>, u64, i64)>,
        /// Час запису сесій, відсортовано за `init_id`: `(init_id, peer, updated_at)`.
        pub sessions: Vec<(Vec<u8>, Vec<u8>, i64)>,
        /// Контакти за `node_id`: `(node_id, added_at)`.
        pub contacts: Vec<(Vec<u8>, i64)>,
        /// Позначки контактів: `(node_id, mutual, verified, heard)`.
        pub marks: Vec<(Vec<u8>, i64, i64, i64)>,
        /// Прийняті запити: `(node_id, accepted_at)`.
        pub accepted: Vec<(Vec<u8>, i64)>,
        /// Відхилені: `(node_id, declined_at)`.
        pub declined: Vec<(Vec<u8>, i64)>,
    }

    /// Рядок `inbox` у знімку стану.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct InboxRow {
        /// Співрозмовник.
        pub peer: Vec<u8>,
        /// Лічильник.
        pub lamport: i64,
        /// Час із повідомлення.
        pub sent_at: i64,
        /// Час отримання.
        pub received_at: i64,
        /// Тіло.
        pub body: Vec<u8>,
    }

    /// Рядок `inbox_gaps` у знімку стану.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct GapRow {
        /// Співрозмовник.
        pub peer: Vec<u8>,
        /// Перше значення.
        pub first: i64,
        /// Останнє значення.
        pub last: i64,
        /// Коли дірка зникне.
        pub until: i64,
    }

    /// Секретний стан: він не передбачається моделлю, але падіння не має його змінювати.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct SecretSnapshot {
        /// Стан сесій за `init_id`.
        pub sessions: Vec<(Vec<u8>, Vec<u8>)>,
        /// Пул pre-key.
        pub pool: Option<Vec<u8>>,
    }

    impl Store {
        /// Відкриває файл сирим ключем. Лише для тестів і симулятора.
        ///
        /// # Помилки
        ///
        /// Як [`crate::ProfileDir::open_store`].
        pub fn open_file(
            path: &Path,
            other: Option<&Path>,
            key: &[u8; 32],
            limits: Limits,
            now: u64,
        ) -> Result<Self, StoreError> {
            Self::open_at(path, other, key, limits, MIGRATIONS, now)
        }

        /// Те саме із заданим списком міграцій.
        ///
        /// # Помилки
        ///
        /// Як [`crate::ProfileDir::open_store`].
        pub fn open_file_with(
            path: &Path,
            key: &[u8; 32],
            limits: Limits,
            steps: &[Migration],
            now: u64,
        ) -> Result<Self, StoreError> {
            Self::open_at(path, None, key, limits, steps, now)
        }

        /// Кількість сторінок бази, а не файлу.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn page_count(&self) -> Result<u64, StoreError> {
            let pages: i64 = self
                .conn
                .query_row("PRAGMA page_count", [], |row| row.get(0))?;
            u64::try_from(pages).map_err(|_| StoreError::Corrupt)
        }

        /// Значення довільного запиту з одним рядком. Лише для тестів.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn query_text(&self, sql: &str) -> Result<String, StoreError> {
            Ok(self.conn.query_row(sql, [], |row| row.get(0))?)
        }

        /// Значення `PRAGMA` текстом, яким би не був його тип.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn pragma_text(&self, name: &str) -> Result<String, StoreError> {
            Ok(self.conn.query_row(&format!("PRAGMA {name}"), [], |row| {
                match row.get_ref(0)? {
                    rusqlite::types::ValueRef::Integer(value) => Ok(value.to_string()),
                    rusqlite::types::ValueRef::Text(value) => {
                        Ok(String::from_utf8_lossy(value).into_owned())
                    }
                    other => Ok(format!("{other:?}")),
                }
            })?)
        }

        /// Текст усіх об'єктів схеми в порядку створення.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn schema_text(&self) -> Result<Vec<String>, StoreError> {
            let mut statement = self
                .conn
                .prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY rowid")?;
            let rows = statement.query_map([], |row| row.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        }

        /// Повний логічний стан.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn snapshot(&self) -> Result<Snapshot, StoreError> {
            let mut bundles = self.conn.prepare(
                "SELECT b.id, b.origin, b.priority, b.copies_left, b.size, b.first_seen, \
                        b.expires_at, p.ephemeral_id, b.ack_commit \
                 FROM bundles b JOIN peers p ON p.pid = b.source ORDER BY b.id",
            )?;
            let bundles = bundles
                .query_map([], |row| {
                    Ok(BundleRow {
                        id: row.get(0)?,
                        origin: row.get(1)?,
                        priority: row.get(2)?,
                        copies_left: row.get(3)?,
                        size: row.get(4)?,
                        first_seen: row.get(5)?,
                        expires_at: row.get(6)?,
                        source: row.get(7)?,
                        ack_commit: row.get(8)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            let mut seen = self
                .conn
                .prepare("SELECT id, until FROM seen ORDER BY id")?;
            let seen = seen
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;
            let mut acked = self
                .conn
                .prepare("SELECT ack_commit, ack_secret, until FROM acked ORDER BY ack_commit")?;
            let acked = acked
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<Result<_, _>>()?;
            let mut peers = self.conn.prepare(
                "SELECT pid, ephemeral_id, last_seen, held_bytes FROM peers ORDER BY pid",
            )?;
            let peers = peers
                .query_map([], |row| {
                    Ok(PeerRow {
                        pid: row.get(0)?,
                        label: row.get(1)?,
                        last_seen: row.get(2)?,
                        held_bytes: row.get(3)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            let mut inbox = self.conn.prepare(
                "SELECT peer, lamport, sent_at, received_at, body FROM inbox \
                 ORDER BY peer, lamport, sent_at, mid",
            )?;
            let inbox = inbox
                .query_map([], |row| {
                    Ok(InboxRow {
                        peer: row.get(0)?,
                        lamport: row.get(1)?,
                        sent_at: row.get(2)?,
                        received_at: row.get(3)?,
                        body: row.get(4)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            let mut gaps = self.conn.prepare(
                "SELECT peer, first_lamport, last_lamport, until FROM inbox_gaps \
                 ORDER BY peer, first_lamport",
            )?;
            let gaps = gaps
                .query_map([], |row| {
                    Ok(GapRow {
                        peer: row.get(0)?,
                        first: row.get(1)?,
                        last: row.get(2)?,
                        until: row.get(3)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            let mut clocks = self
                .conn
                .prepare("SELECT peer, clock FROM conversations ORDER BY peer")?;
            let clocks = clocks
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;
            let mut prophet = self.conn.prepare(
                "SELECT contact_node_id, p, updated_at FROM prophet ORDER BY contact_node_id",
            )?;
            let prophet = prophet
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get::<_, f64>(1)?.to_bits(), row.get(2)?))
                })?
                .collect::<Result<_, _>>()?;
            let mut sessions = self
                .conn
                .prepare("SELECT init_id, peer, updated_at FROM sessions ORDER BY init_id")?;
            let sessions = sessions
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<Result<_, _>>()?;
            let pairs = |sql: &str| -> Result<Vec<(Vec<u8>, i64)>, StoreError> {
                let mut statement = self.conn.prepare(sql)?;
                let rows = statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                Ok(rows)
            };
            let contacts = pairs("SELECT node_id, added_at FROM contacts ORDER BY node_id")?;
            let accepted = pairs("SELECT node_id, accepted_at FROM accepted ORDER BY node_id")?;
            let declined = pairs("SELECT node_id, declined_at FROM declined ORDER BY node_id")?;
            let mut marks = self.conn.prepare(
                "SELECT node_id, mutual, verified, heard FROM contact_marks ORDER BY node_id",
            )?;
            let marks = marks
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<Result<_, _>>()?;
            Ok(Snapshot {
                bundles,
                seen,
                acked,
                peers,
                inbox,
                gaps,
                clocks,
                prophet,
                sessions,
                contacts,
                marks,
                accepted,
                declined,
            })
        }

        /// Стан сесій і пул pre-key.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn secret_snapshot(&self) -> Result<SecretSnapshot, StoreError> {
            let mut sessions = self
                .conn
                .prepare("SELECT init_id, state FROM sessions ORDER BY init_id")?;
            let sessions = sessions
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;
            let pool = self
                .conn
                .query_row("SELECT state FROM prekey_pool", [], |row| row.get(0))
                .optional()?;
            Ok(SecretSnapshot { sessions, pool })
        }

        /// Виконує довільний текст SQL. Лише для бенчмарка: наповнення `seen` і `acked`.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn execute_raw(&self, sql: &str) -> Result<(), StoreError> {
            Ok(self.conn.execute_batch(sql)?)
        }

        /// Перевіряє узгодженість таблиць. Повертає опис першого порушення.
        ///
        /// # Помилки
        ///
        /// [`StoreError::Sql`].
        pub fn check_invariants(&self) -> Result<Option<String>, StoreError> {
            let text = |sql: &str| -> Result<String, StoreError> { self.query_text(sql) };
            let integer = |sql: &str| -> Result<i64, StoreError> {
                Ok(self.conn.query_row(sql, [], |row| row.get(0))?)
            };
            let integrity = text("PRAGMA integrity_check")?;
            if integrity != "ok" {
                return Ok(Some(format!("integrity_check: {integrity}")));
            }
            let checks = [
                (
                    "usage чужих не дорівнює SUM",
                    "SELECT (SELECT bytes FROM usage WHERE origin = 0) != \
                     (SELECT coalesce(sum(size), 0) FROM bundles WHERE origin = 0)",
                ),
                (
                    "usage власних не дорівнює SUM",
                    "SELECT (SELECT bytes FROM usage WHERE origin = 1) != \
                     (SELECT coalesce(sum(size), 0) FROM bundles WHERE origin = 1)",
                ),
                (
                    "count не дорівнює кількості рядків",
                    "SELECT (SELECT sum(count) FROM usage) != (SELECT count(*) FROM bundles)",
                ),
                (
                    "held_bytes не дорівнює SUM",
                    "SELECT count(*) FROM peers p WHERE p.held_bytes != (SELECT coalesce(sum(size), 0) \
                     FROM bundles b WHERE b.source = p.pid AND b.origin = 0)",
                ),
                (
                    "кількість тіл не дорівнює кількості bundle",
                    "SELECT (SELECT count(*) FROM bundle_bodies) != (SELECT count(*) FROM bundles)",
                ),
                (
                    "лічильник seen не дорівнює кількості рядків",
                    "SELECT (SELECT rows FROM tombstones WHERE id = 0) != (SELECT count(*) FROM seen)",
                ),
                (
                    "лічильник acked не дорівнює кількості рядків",
                    "SELECT (SELECT rows FROM tombstones WHERE id = 1) != (SELECT count(*) FROM acked)",
                ),
                (
                    "відкриті передачі контакта не дорівнюють лічильникам",
                    "SELECT count(*) FROM contact_stats s WHERE s.handed - s.confirmed - s.expired != \
                     (SELECT count(*) FROM handoffs h WHERE h.contact_node_id = s.contact_node_id)",
                ),
                (
                    "передача без лічильників контакта",
                    "SELECT count(*) FROM handoffs h WHERE NOT EXISTS (SELECT 1 FROM contact_stats s \
                     WHERE s.contact_node_id = h.contact_node_id)",
                ),
                (
                    "порушено зовнішній ключ",
                    "SELECT count(*) FROM pragma_foreign_key_check",
                ),
                (
                    "значення в inbox більше за лічильник розмови",
                    "SELECT count(*) FROM inbox i WHERE i.lamport > \
                     coalesce((SELECT clock FROM conversations c WHERE c.peer = i.peer), 0)",
                ),
                (
                    "дірка не лежить нижче за лічильник розмови",
                    "SELECT count(*) FROM inbox_gaps g WHERE g.last_lamport >= \
                     coalesce((SELECT clock FROM conversations c WHERE c.peer = g.peer), 0)",
                ),
                (
                    "дірки перетинаються або стикаються",
                    "SELECT count(*) FROM (SELECT first_lamport, lag(last_lamport) OVER \
                     (PARTITION BY peer ORDER BY first_lamport) AS previous FROM inbox_gaps) \
                     WHERE first_lamport <= previous + 1",
                ),
            ];
            for (message, sql) in checks {
                if integer(sql)? != 0 {
                    return Ok(Some(message.to_string()));
                }
            }
            Ok(None)
        }
    }
}
