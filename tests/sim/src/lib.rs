//! Симулятор Qrier: N справжніх вузлів `qrier-cli` у процесі, справжні сховища й сесії, власний
//! календар подій замість `tokio` (`docs/plan-router-sim.md` §7, РС5).
//!
//! Прогін іде у два етапи. Спершу модель мобільності будує слід контактів, окремо від протоколу:
//! усі стратегії одного зерна бачать однакові контакти. Потім календар програє цей слід на вузлах.
//! Усі параметри задає файл сценарію TOML; ключ, якого бракує, і невідомий ключ є помилкою:
//!
//! ```
//! use qrier_sim::scenario::Scenario;
//!
//! assert!(Scenario::parse("[run]\nname = \"x\"\n").is_err());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod draw;
pub mod engine;
pub mod mobility;
pub mod report;
pub mod scenario;
pub mod trace;

/// Відтворюваний потік випадковості: той самий файл, що в тестах `qrier-crypto`.
#[path = "../../../crates/qrier-crypto/src/test_rng.rs"]
mod test_rng;
