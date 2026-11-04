//! Криптографічне ядро Qrier: гібридні постквантові примітиви без мережі, сховища й годинника.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod aead;
mod error;
pub mod kdf;

pub use error::CryptoError;
