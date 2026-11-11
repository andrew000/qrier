//! Нативний інтерфейс на iced (ADR-0084): стан / повідомлення / `update` / `view`.
//!
//! - [`state`] — увесь стан і чистий `update`, що повертає [`state::Effect`]: тестується без вікна;
//! - [`view`] — відображення стану;
//! - [`theme`] — світла й темна палітри;
//! - [`format`](mod@format) — розміри, час, відбитки, порядок статусів;
//! - `run` — тонкий адаптер до iced: дії над `crate::app::App`, підписки, діалоги файлів.

pub mod format;
pub(crate) mod run;
pub mod state;
pub mod theme;
pub mod view;
