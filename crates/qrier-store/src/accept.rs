//! Прийом чужих bundle, квоти і витіснення.
//!
//! Порядок витіснення власник задав як `(priority desc, copies_left asc, size desc, age desc)`.
//! Значення цих полів контролює кур'єр, тому порядок діє лише всередині peer: спершу обирається
//! peer із найбільшим обсягом, разом із новим bundle, якщо той належить йому (ADR-0027). `priority`
//! тут локальне значення від викликача, а не поле заголовка.

use qrier_bundle::{AckProof, Bundle, Kind};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::ack::{self, AckResult};
use crate::peers::{self, PeerLabel};
use crate::store::{Resolved, SEEN_RETENTION_SECONDS, to_i64};
use crate::{Store, StoreError, failpoint};

/// Найбільша кількість копій, яку приймає сховище: максимум spray-and-wait для груп. Значення
/// задає кур'єр, а більше число захищало б його bundle від витіснення.
pub const MAX_COPIES: u8 = 16;

/// Стеля життя bundle в меші понад його TTL: хто бачив bundle, пам'ятає його так само довго.
pub const TTL_CEILING_SECONDS: u64 = SEEN_RETENTION_SECONDS;

const HOUR: i64 = 3_600;
const MAX_PRIORITY: u8 = 3;
const ORIGIN_FOREIGN: i64 = 0;
const ORIGIN_OWN: i64 = 1;
/// Корисних байтів сторінки: 4096 мінус 80 байтів резерву SQLCipher [Ref 28].
const USABLE_PAGE: i64 = 4016;
/// Сторінок запасу для поділів індексів і для власних даних.
const FOREIGN_PAGE_MARGIN: i64 = 32;

/// Отриманий bundle із метаданими передачі.
#[derive(Clone, Copy, Debug)]
pub struct Incoming<'a> {
    /// Сам bundle.
    pub bundle: &'a Bundle,
    /// Локальний пріоритет від 0 (найвищий) до 3. Поле заголовка лише дорадче.
    pub priority: u8,
    /// Передана кількість копій. Обмежується від 1 до [`MAX_COPIES`].
    pub copies: u8,
    /// Від кого отримано.
    pub source: PeerLabel,
}

/// Результат прийому.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Accepted {
    /// Збережено; витіснено `evicted` інших bundle, зокрема прострочених.
    Stored {
        /// Скільки bundle видалено заради цього.
        evicted: u32,
    },
    /// Уже бачений.
    Duplicate,
    /// Є запис про підтвердження цього `ack_commit`.
    AlreadyAcked,
    /// Минула стеля `created_at + ttl + 30 діб` або TTL завершився ще під час прийому.
    TooOld,
    /// Формат значень не приймається сховищем.
    Invalid,
    /// Перевищено квоту peer, а новий bundle мав би витіснитися першим серед його bundle.
    PeerQuota,
    /// Немає місця, а новий bundle мав би витіснитися першим.
    NoRoom,
    /// Bundle підтвердження: доказ застосовано незалежно від того, чи вмістився сам bundle.
    Ack {
        /// Результат застосування доказу.
        result: AckResult,
        /// Чи збережено сам ACK для подальшої передачі.
        stored: bool,
    },
}

const fn kind_byte(kind: Kind) -> i64 {
    match kind {
        Kind::Direct => 0,
        Kind::Group => 1,
        Kind::Channel => 2,
        Kind::Ack => 3,
        Kind::PreKeyBundle => 4,
        Kind::Control => 5,
    }
}

/// Ранг витіснення: менший значить «витіснити раніше». Рівність вирішується на користь нового,
/// тобто витісняється старіший.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    priority_inverted: i64,
    copies_left: i64,
    size_inverted: i64,
    first_seen: i64,
}

impl Rank {
    const fn new(priority: i64, copies_left: i64, size: i64, first_seen: i64) -> Self {
        Self {
            priority_inverted: -priority,
            copies_left,
            size_inverted: -size,
            first_seen,
        }
    }
}

fn worst_of(conn: &Connection, pid: i64) -> Result<Option<(i64, Rank)>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT rid, priority, copies_left, size, first_seen FROM bundles \
             WHERE source = ?1 AND origin = 0 \
             ORDER BY priority DESC, copies_left ASC, size DESC, first_seen ASC, rid ASC LIMIT 1",
            [pid],
            |row| {
                Ok((
                    row.get(0)?,
                    Rank::new(row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?),
                ))
            },
        )
        .optional()?)
}

fn scalar(conn: &Connection, sql: &str, value: i64) -> Result<i64, StoreError> {
    Ok(conn.query_row(sql, [value], |row| row.get(0))?)
}

enum Room {
    Evicted(u32),
    PeerQuota,
    Exhausted,
}

/// Звільняє місце для нового bundle або пояснює, чому його не прийнято.
fn make_room(
    conn: &Connection,
    limits: &Resolved,
    pid: i64,
    size: i64,
    new_rank: Rank,
    now: i64,
) -> Result<Room, StoreError> {
    let mut evicted = 0u32;

    // Квота peer: його новий bundle може витіснити лише його ж bundle.
    while scalar(conn, "SELECT held_bytes FROM peers WHERE pid = ?1", pid)? + size
        > limits.peer_bytes
    {
        match worst_of(conn, pid)? {
            Some((rid, rank)) if new_rank >= rank => {
                conn.execute("DELETE FROM bundles WHERE rid = ?1", [rid])?;
                evicted += 1;
            }
            _ => return Ok(Room::PeerQuota),
        }
    }

    let used = |conn: &Connection| scalar(conn, "SELECT bytes FROM usage WHERE origin = ?1", 0);
    if used(conn)? + size <= limits.foreign_bytes {
        return Ok(Room::Evicted(evicted));
    }

    // Спочатку прострочені.
    let expired = conn.execute(
        "DELETE FROM bundles WHERE origin = 0 AND expires_at <= ?1",
        [now],
    )?;
    evicted += u32::try_from(expired).map_err(|_| StoreError::Corrupt)?;

    // Далі найбільший peer, разом із новим bundle.
    while used(conn)? + size > limits.foreign_bytes {
        let largest: i64 = conn.query_row(
            "SELECT pid FROM peers \
             ORDER BY held_bytes + CASE WHEN pid = ?1 THEN ?2 ELSE 0 END DESC, pid ASC LIMIT 1",
            params![pid, size],
            |row| row.get(0),
        )?;
        match worst_of(conn, largest)? {
            Some((rid, rank)) => {
                if largest == pid && new_rank < rank {
                    return Ok(Room::Exhausted);
                }
                conn.execute("DELETE FROM bundles WHERE rid = ?1", [rid])?;
                evicted += 1;
            }
            None => return Ok(Room::Exhausted),
        }
    }
    Ok(Room::Evicted(evicted))
}

/// Значення рядка `bundles`, які не походять із самого bundle.
#[derive(Clone, Copy)]
struct Row {
    origin: i64,
    priority: i64,
    copies: i64,
    first_seen: i64,
    expires_at: i64,
    source: i64,
    created_at: i64,
}

/// Чи вміститься чужий bundle у файл із запасом.
///
/// `SQLITE_FULL` скасовує всю транзакцію, а не лише оператор: так показав тест на повному файлі, де
/// `ROLLBACK TO` дав `no such savepoint`. Тому місце перевіряється наперед. Запас лишає останні
/// сторінки власним даним, а квоту чужих уже дотримано, тож витісняти заради цього нічого.
fn file_has_room(conn: &Connection, size: i64) -> Result<bool, StoreError> {
    let pragma = |name: &str| -> Result<i64, StoreError> {
        Ok(conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))?)
    };
    let free = pragma("max_page_count")? - pragma("page_count")? + pragma("freelist_count")?;
    Ok(free >= size / USABLE_PAGE + 1 + FOREIGN_PAGE_MARGIN)
}

/// Вставляє bundle, його тіло й рядок `seen`.
fn insert(conn: &Connection, bundle: &Bundle, row: Row) -> Result<(), StoreError> {
    let size = i64::try_from(bundle.size_class().bytes()).map_err(|_| StoreError::Corrupt)?;
    let rid: i64 = conn.query_row(
        "INSERT INTO bundles (id, origin, kind, no_relay, dest_tag, route_hint, ack_commit, \
                              created_at, first_seen, expires_at, priority, copies_left, size, source) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) RETURNING rid",
        params![
            &bundle.id()[..],
            row.origin,
            kind_byte(bundle.kind()),
            i64::from(bundle.flags().no_relay()),
            &bundle.dest_tag().as_bytes()[..],
            &bundle.route_hint().as_bytes()[..],
            &bundle.ack_commit().as_bytes()[..],
            row.created_at,
            row.first_seen,
            row.expires_at,
            row.priority,
            row.copies,
            size,
            row.source,
        ],
        |row| row.get(0),
    )?;
    conn.execute(
        "INSERT INTO bundle_bodies (rid, bytes) VALUES (?1, ?2)",
        params![rid, bundle.to_bytes()],
    )?;
    conn.execute(
        "INSERT INTO seen (id, until) VALUES (?1, ?2)",
        params![&bundle.id()[..], seen_until(row.expires_at)?],
    )?;
    Ok(())
}

fn seen_until(expires_at: i64) -> Result<i64, StoreError> {
    Ok(expires_at.saturating_add(to_i64(SEEN_RETENTION_SECONDS, "retention")?))
}

/// Пам'ятає bundle, який не проходив через прийом: кур'єр міг віддати його одразу адресату. Наявний
/// рядок не змінюється.
pub(crate) fn remember_seen(
    conn: &Connection,
    limits: &Resolved,
    bundle: &Bundle,
    now: i64,
) -> Result<(), StoreError> {
    let expires_at = floor_hour(now).saturating_add(i64::from(bundle.ttl()));
    conn.execute(
        "INSERT INTO seen (id, until) VALUES (?1, ?2) ON CONFLICT (id) DO NOTHING",
        params![&bundle.id()[..], seen_until(expires_at)?],
    )?;
    trim_tombstones(conn, limits)
}

/// Власний bundle всередині відкритої транзакції. `false`, якщо `bundle_id` уже відомий або
/// `ack_commit` уже підтверджено.
pub(crate) fn queue_own_in(
    conn: &Connection,
    limits: &Resolved,
    bundle: &Bundle,
    copies: u8,
    now: i64,
) -> Result<bool, StoreError> {
    let created_at = to_i64(bundle.created_at(), "created_at")?;
    if known(conn, bundle.id())? || is_acked(conn, bundle)? {
        return Ok(false);
    }
    let first_seen = floor_hour(now);
    let expires_at = first_seen.saturating_add(i64::from(bundle.ttl()));
    insert(
        conn,
        bundle,
        Row {
            origin: ORIGIN_OWN,
            priority: i64::from(bundle.priority()),
            copies: i64::from(copies.clamp(1, MAX_COPIES)),
            first_seen,
            expires_at,
            source: 0,
            created_at,
        },
    )?;
    trim_tombstones(conn, limits)?;
    Ok(true)
}

/// Видаляє рядки `seen` і `acked` понад спільну межу, найближчий `until` першим (ADR-0033). Голови
/// таблиць читаються за індексами: сортування обох таблиць на кожен прийом коштувало б їхнього
/// обходу. Перевищення зазвичай становить кілька рядків.
pub(crate) fn trim_tombstones(conn: &Connection, limits: &Resolved) -> Result<(), StoreError> {
    let rows: i64 = conn.query_row("SELECT sum(rows) FROM tombstones", [], |r| r.get(0))?;
    for _ in 0..rows.saturating_sub(limits.tombstone_rows) {
        let head = |table: &str, key: &str| -> Result<Option<(i64, Vec<u8>)>, StoreError> {
            Ok(conn
                .query_row(
                    &format!("SELECT until, {key} FROM {table} ORDER BY until, {key} LIMIT 1"),
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?)
        };
        match (head("seen", "id")?, head("acked", "ack_commit")?) {
            (Some(seen), Some(acked)) if acked.0 < seen.0 => {
                conn.execute("DELETE FROM acked WHERE ack_commit = ?1", [acked.1])?;
            }
            (Some(seen), _) => {
                conn.execute("DELETE FROM seen WHERE id = ?1", [seen.1])?;
            }
            (None, Some(acked)) => {
                conn.execute("DELETE FROM acked WHERE ack_commit = ?1", [acked.1])?;
            }
            (None, None) => break,
        }
    }
    Ok(())
}

fn known(conn: &Connection, id: &[u8; 32]) -> Result<bool, StoreError> {
    // Рядок `seen` міг витіснити лімітом, поки сам bundle ще лежить.
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM seen WHERE id = ?1) OR \
                EXISTS (SELECT 1 FROM bundles WHERE id = ?1)",
        [&id[..]],
        |row| row.get(0),
    )?)
}

/// Чи вже підтверджено зобов'язання цього bundle. ACK власного зобов'язання не має.
fn is_acked(conn: &Connection, bundle: &Bundle) -> Result<bool, StoreError> {
    if bundle.kind() == Kind::Ack {
        return Ok(false);
    }
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM acked WHERE ack_commit = ?1)",
        [&bundle.ack_commit().as_bytes()[..]],
        |row| row.get(0),
    )?)
}

/// Час першого бачення: вниз до години, щоб час зустрічей не лишався в базі точно.
pub(crate) const fn floor_hour(now: i64) -> i64 {
    now - now.rem_euclid(HOUR)
}

/// Прийом одного bundle всередині відкритої транзакції.
fn accept_one(
    conn: &Connection,
    limits: &Resolved,
    item: &Incoming<'_>,
    now: i64,
) -> Result<Accepted, StoreError> {
    if item.priority > MAX_PRIORITY {
        return Err(StoreError::InvalidArgument("priority"));
    }
    let bundle = item.bundle;

    // `created_at` задає кур'єр: значення понад `i64` не вміщується в стовпець.
    let Ok(created_at) = i64::try_from(bundle.created_at()) else {
        return Ok(Accepted::Invalid);
    };
    if known(conn, bundle.id())? {
        return Ok(Accepted::Duplicate);
    }
    if is_acked(conn, bundle)? {
        return Ok(Accepted::AlreadyAcked);
    }
    let is_ack = bundle.kind() == Kind::Ack;
    let ttl = i64::from(bundle.ttl());
    let ceiling = created_at
        .saturating_add(ttl)
        .saturating_add(to_i64(TTL_CEILING_SECONDS, "ceiling")?);
    let first_seen = floor_hour(now);
    let expires_at = first_seen.saturating_add(ttl);
    if now > ceiling || expires_at <= now {
        return Ok(Accepted::TooOld);
    }

    let ack_result = if is_ack {
        match AckProof::from_bundle(bundle) {
            Ok(proof) => Some(ack::apply_in(conn, limits, &proof, now)?),
            Err(_) => return Ok(Accepted::Invalid),
        }
    } else {
        None
    };

    let pid = peers::upsert(conn, &item.source, now)?;
    failpoint::hit("accept:after_peer");

    let size = i64::try_from(bundle.size_class().bytes()).map_err(|_| StoreError::Corrupt)?;
    let priority = i64::from(item.priority);
    let copies = i64::from(item.copies.clamp(1, MAX_COPIES));
    let rank = Rank::new(priority, copies, size, first_seen);

    conn.execute_batch("SAVEPOINT item;")?;
    let room = match make_room(conn, limits, pid, size, rank, now)? {
        Room::Evicted(_) if !file_has_room(conn, size)? => Room::Exhausted,
        room => room,
    };
    failpoint::hit("accept:after_evict");
    let row = Row {
        origin: ORIGIN_FOREIGN,
        priority,
        copies,
        first_seen,
        expires_at,
        source: pid,
        created_at,
    };
    let outcome = match room {
        Room::Evicted(evicted) => {
            insert(conn, bundle, row)?;
            trim_tombstones(conn, limits)?;
            conn.execute_batch("RELEASE item;")?;
            failpoint::hit("accept:after_insert");
            Accepted::Stored { evicted }
        }
        Room::PeerQuota => {
            conn.execute_batch("ROLLBACK TO item; RELEASE item;")?;
            Accepted::PeerQuota
        }
        Room::Exhausted => {
            conn.execute_batch("ROLLBACK TO item; RELEASE item;")?;
            Accepted::NoRoom
        }
    };
    Ok(match ack_result {
        Some(result) => Accepted::Ack {
            result,
            stored: matches!(outcome, Accepted::Stored { .. }),
        },
        None => outcome,
    })
}

impl Store {
    /// Приймає один чужий bundle однією транзакцією (`plan-store.md` §8, §9).
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `priority` понад 3 або `now` поза межами `i64`,
    /// [`StoreError::Full`], [`StoreError::Sql`]. Відмови за правилами є значеннями [`Accepted`].
    pub fn accept(&mut self, item: &Incoming<'_>, now: u64) -> Result<Accepted, StoreError> {
        let now = to_i64(now, "now")?;
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = accept_one(&tx, &limits, item, now)?;
        failpoint::hit("accept:before_commit");
        tx.commit()?;
        failpoint::hit("accept:after_commit");
        Ok(outcome)
    }

    /// Приймає кілька bundle однією транзакцією: один fsync замість багатьох. Відмова одного
    /// елемента інших не скасовує, а системна помилка скасовує весь пакет.
    ///
    /// # Помилки
    ///
    /// Як [`Self::accept`].
    pub fn accept_batch(
        &mut self,
        items: &[Incoming<'_>],
        now: u64,
    ) -> Result<Vec<Accepted>, StoreError> {
        let now = to_i64(now, "now")?;
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut outcomes = Vec::with_capacity(items.len());
        for item in items {
            outcomes.push(accept_one(&tx, &limits, item, now)?);
            failpoint::hit("batch:between_items");
        }
        failpoint::hit("accept:before_commit");
        tx.commit()?;
        failpoint::hit("accept:after_commit");
        Ok(outcomes)
    }

    /// Ставить власний bundle в чергу: він не витісняється до ACK або кінця TTL. Для bundle
    /// повідомлення цю операцію разом зі станом сесії виконує [`Store::send`]; окремо вона потрібна
    /// для bundle без сесії. Повертає `false`, якщо такий `bundle_id` уже відомий або `ack_commit` уже
    /// підтверджено: новий секрет збігатися не може, тож це повторне використання секрету.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Full`], якщо файл заповнено власними даними, [`StoreError::InvalidArgument`]
    /// за `now` чи `created_at` поза межами `i64`, [`StoreError::Sql`].
    pub fn queue_own(&mut self, bundle: &Bundle, copies: u8, now: u64) -> Result<bool, StoreError> {
        let now = to_i64(now, "now")?;
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !queue_own_in(&tx, &limits, bundle, copies, now)? {
            return Ok(false);
        }
        failpoint::hit("own:before_commit");
        tx.commit()?;
        failpoint::hit("own:after_commit");
        Ok(true)
    }
}
