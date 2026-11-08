//! Симулятор Qrier: N справжніх вузлів `qrier-cli` у процесі (`docs/plan-router-sim.md` §7). Поки
//! що лише сценарій прогону: усі параметри задає файл TOML; ключ, якого бракує, і невідомий ключ є
//! помилкою:
//!
//! ```
//! use qrier_sim::scenario::Scenario;
//!
//! assert!(Scenario::parse("[run]\nname = \"x\"\n").is_err());
//! assert!(Scenario::parse(include_str!("../scenarios/sa-10x1.toml")).is_ok());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod scenario;
