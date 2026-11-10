//! Застосунок Qrier без інтерфейсу. Модуль [`node`] тримає логіку вузла без `tokio` і без лінка:
//! сховище, зустріч, маршрутизацію, надсилання і доставку. Модуль [`pipe`] веде зустріч через потік
//! `tokio`, модуль [`run`] — цикл вузла над транспортом. До етапу 1 усе це жило в `qrier-cli`
//! (`docs/plan-core.md`, вимоги 25, 28, 30).
//!
//! Текст повідомлення лежить у зашифрованому `Envelope`:
//!
//! ```
//! use qrier_core::message::{decode, encode};
//!
//! let bytes = encode(7, 1_800_000_000, b"hello");
//! assert_eq!(decode(&bytes), Some((7, 1_800_000_000, &b"hello"[..])));
//! assert_eq!(decode(&bytes[..15]), None);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod api;
pub mod card;
mod error;
pub mod fingerprint;
pub mod message;
pub mod node;
pub mod pipe;
pub mod profile;
pub mod run;

#[cfg(test)]
#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

pub use error::NodeError;
pub use node::{Meeting, MeetingConfig, MeetingReport, Node, NodeParams, Received};
