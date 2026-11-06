//! Команди до сховища й відповіді на них. Крейт не тримає `Store`: сесія видає команду, а виконавець
//! повертає відповідь через [`crate::Input::Reply`] (ADR-0036).

use qrier_crypto::TagKey;

/// Зведення сховища для `Hello`. Сесія заокруглює його перед надсиланням (ADR-0043).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Кількість bundle.
    pub count: u64,
    /// Найстаріший `created_at`.
    pub oldest_created_at: Option<u64>,
    /// Найновіший `created_at`.
    pub newest_created_at: Option<u64>,
}

/// Локальні дані зустрічі.
#[derive(Debug)]
pub struct Local {
    /// Ключі тегів вхідного напрямку всіх сесій, від останнього руху до найдавнішого.
    pub recipient_keys: Vec<TagKey>,
    /// Власний ключ тегів першого контакту.
    pub first_contact: TagKey,
    /// Зведення сховища.
    pub summary: Summary,
    /// Поточний час, секунди Unix.
    pub now: u64,
}

/// Команда до сховища.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Прочитати локальні дані зустрічі, щонайбільше `limit` сесій.
    LoadLocal {
        /// Найбільша кількість сесій.
        limit: u32,
    },
}

/// Відповідь на команду.
#[derive(Debug)]
pub enum Reply {
    /// Відповідь на [`Command::LoadLocal`].
    Local(Local),
}
