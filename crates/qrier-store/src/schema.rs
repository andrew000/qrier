//! Схема бази і міграції.
//!
//! Версія лежить у `PRAGMA user_version`. Крок виконується однією транзакцією разом зі зміною
//! версії, а тексти наявних кроків не змінюються ніколи: це перевіряє `tests/migrate.rs` на
//! зафіксованому тексті схеми.

use rusqlite::{Connection, TransactionBehavior};

use crate::{StoreError, failpoint};

const APPLICATION_ID: i64 = 0x5152_4952;

/// Крок міграції: перехід до версії `to`.
#[cfg_attr(feature = "test-support", derive(Clone, Copy, Debug))]
pub struct Migration {
    /// Версія після кроку.
    pub to: u32,
    /// Текст кроку.
    pub sql: &'static str,
}

/// Усі кроки в порядку зростання версії.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        to: 1,
        sql: include_str!("schema_v1.sql"),
    },
    Migration {
        to: 2,
        sql: include_str!("schema_v2.sql"),
    },
    Migration {
        to: 3,
        sql: include_str!("schema_v3.sql"),
    },
    Migration {
        to: 4,
        sql: include_str!("schema_v4.sql"),
    },
    Migration {
        to: 5,
        sql: include_str!("schema_v5.sql"),
    },
    Migration {
        to: 6,
        sql: include_str!("schema_v6.sql"),
    },
    Migration {
        to: 7,
        sql: include_str!("schema_v7.sql"),
    },
];

/// Доводить базу до останньої версії списку `steps`. База новіша за нього не змінюється.
pub(crate) fn migrate(conn: &mut Connection, steps: &[Migration]) -> Result<(), StoreError> {
    let found: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let found = u32::try_from(found).map_err(|_| StoreError::Corrupt)?;
    let known = steps.last().map_or(0, |step| step.to);
    if found > known {
        return Err(StoreError::SchemaTooNew { found, known });
    }
    if found == 0 {
        let objects: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
        if objects != 0 {
            return Err(StoreError::Corrupt);
        }
    } else {
        let id: i64 = conn.query_row("PRAGMA application_id", [], |row| row.get(0))?;
        if id != APPLICATION_ID {
            return Err(StoreError::Corrupt);
        }
    }
    for step in steps.iter().filter(|step| step.to > found) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(step.sql)?;
        tx.execute_batch(&format!("PRAGMA user_version = {};", step.to))?;
        failpoint::hit("migrate:before_commit");
        tx.commit()?;
    }
    Ok(())
}
