//! Збережені відбитки (рішення власника 2026-11-25, ADR-0075).
//!
//! Відбиток із дванадцяти слів — Argon2id від `node_id` (64 МіБ, близько 0,1 с), тому рахується раз і лежить
//! тут: свій — при створенні профілю, контакта — коли картку прочитано й додано, запиту — коли людина його
//! відкрила. Сховище не знає, як він рахується: це 17 байтів (132 біти) на `node_id`. Значення — функція лише
//! `node_id`, тож повторно не перевіряється. Рядок відхиленого запиту видаляється разом із запитом.

use qrier_crypto::NodeId;
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError};

/// Довжина збереженого відбитка: 132 біти Argon2id у 17 байтах.
pub const FINGERPRINT_BYTES: usize = 17;

impl Store {
    /// Збережений відбиток `node`; `None`, якщо його ще не рахували.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn fingerprint(
        &self,
        node: &NodeId,
    ) -> Result<Option<[u8; FINGERPRINT_BYTES]>, StoreError> {
        let bits: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT bits FROM fingerprints WHERE node_id = ?1",
                [&node.as_bytes()[..]],
                |row| row.get(0),
            )
            .optional()?;
        bits.map(|bits| bits.try_into().map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    /// Записує відбиток `node`; наявний замінюється тим самим значенням.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn set_fingerprint(
        &mut self,
        node: &NodeId,
        bits: &[u8; FINGERPRINT_BYTES],
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO fingerprints (node_id, bits) VALUES (?1, ?2) \
             ON CONFLICT (node_id) DO UPDATE SET bits = excluded.bits",
            params![&node.as_bytes()[..], &bits[..]],
        )?;
        Ok(())
    }
}
