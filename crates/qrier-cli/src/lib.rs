//! Headless-вузол Qrier. Модуль [`node`] тримає логіку застосунку без `tokio` і без лінка: сховище,
//! зустріч, маршрутизацію, надсилання і доставку. На етапі 1 цей модуль переїде в `qrier-core`
//! (`docs/plan-core.md`, вимога 25). Модуль [`pipe`] веде зустріч через потік `tokio`.
//!
//! Текст повідомлення лежить у зашифрованому `Envelope`:
//!
//! ```
//! use qrier_cli::message::{decode, encode};
//!
//! let bytes = encode(7, 1_800_000_000, b"hello");
//! assert_eq!(decode(&bytes), Some((7, 1_800_000_000, &b"hello"[..])));
//! assert_eq!(decode(&bytes[..15]), None);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod app;
mod error;
pub mod lan;
pub mod message;
pub mod node;
pub mod pipe;

#[cfg(test)]
#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

pub use error::NodeError;
pub use node::{Meeting, MeetingConfig, MeetingReport, Node, NodeParams, Received};
