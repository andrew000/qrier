//! Headless-вузол Qrier: команди над `qrier-core`. Логіка вузла, зустріч через потік і цикл над
//! транспортом живуть у `qrier-core` (`docs/plan-core.md`, вимоги 25, 28, 30); тут лише розбір
//! аргументів, PIN, файл секретів і вивід.
//!
//! ```
//! use qrier_cli::app::{hex, usage};
//!
//! assert_eq!(hex(&[0x0a, 0xff]), "0aff");
//! assert!(usage().starts_with("використання:"));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
