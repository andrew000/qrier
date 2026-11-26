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

// `unsafe` — лише в `crash::os` (виклики Linux і Android, ADR-0100); решта крейта без нього.
#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod api;
pub mod bench;
pub mod card;
pub mod crash;
mod error;
pub mod fingerprint;
pub mod message;
pub mod node;
pub mod pipe;
pub mod profile;
pub mod rng;
pub mod run;
pub mod session;

#[cfg(test)]
#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

pub use error::NodeError;
pub use node::{
    CARD_GRACE_SECONDS, MAX_OPEN_CARDS, Meeting, MeetingConfig, MeetingReport,
    NO_REPLY_HINT_SECONDS, Node, NodeParams, Received, STALE_SESSION_SECONDS,
};

// Типи, які бачить інтерфейс: десктоп залежить у робочому просторі лише від qrier-core і транспорту
// (відповідь власника 2 до docs/plan-ui.md, вимога Я1).
pub use qrier_crypto::{NodeId, PreKeyBundle, SlotKind, SlotParams};
pub use qrier_store::{
    ContactMarks, DECLINED_MAX, LABEL_MAX_CHARS, ProfileSize, REQUEST_BYTES_MAX,
    REQUEST_MESSAGES_MAX, REQUEST_RESERVE_PERCENT, REQUESTS_MAX, Refusal, Sent, StoreError, Usage,
    normalize_label,
};
pub use qrier_transport::{DynTransport, Presence};
pub use zeroize::Zeroizing;

/// Сховище секретів профілю: keystore ОС або явний запасний файл (ADR-0072).
pub mod keystore {
    pub use qrier_keystore::{FileStore, KeystoreError, Kind, SecretStore, insecure_file, system};
}
