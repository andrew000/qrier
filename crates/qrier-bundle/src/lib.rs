//! Формат bundle Qrier: незмінна самодостатня одиниця передачі в меші.
//!
//! Bundle є `заголовок (106 байтів) ‖ payload` і завжди має розмір одного з чотирьох класів.
//! Крейт не шифрує: payload дає `qrier-crypto`, а цей крейт дає AAD, перевіряє формат і
//! обчислює `bundle_id`. Опис формату байт-у-байт міститься в `docs/protocol/bundle.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod ack;
mod bundle;
mod class;
mod envelope;
mod error;
mod header;
mod padding;

#[cfg(test)]
#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

pub use ack::AckProof;
pub use bundle::{Bundle, BundleParams, PreparedBundle};
pub use class::SizeClass;
pub use envelope::{Body, Envelope};
pub use error::BundleError;
pub use header::{
    AAD_LEN, CREATED_AT_PRECISION, Flags, HEADER_LEN, Kind, MAX_PRIORITY, MAX_TTL_SECONDS, VERSION,
};
pub use padding::{PADDING_OVERHEAD, pad, unpad};
