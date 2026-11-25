//! Криптографічне ядро Qrier: гібридні постквантові примітиви без мережі, сховища й годинника.
//!
//! Крейт є чистою бібліотекою: час передається викликачем, випадковість надходить через
//! параметр `rng`, а збереження стану виконує викликач. Опис конструкцій міститься в
//! `docs/protocol/crypto.md`, межі й обмеження в `docs/crates/qrier-crypto.md`.
//!
//! # Приклад
//!
//! Гібридний KEM X-Wing між двома сторонами:
//!
//! ```
//! use qrier_crypto::{HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey};
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let receiver = HybridKemSecretKey::generate(&mut rng);
//! let public = HybridKemPublicKey::from_bytes(&receiver.public_key().to_bytes())?;
//!
//! let (ciphertext, sender_secret) = public.encapsulate(&mut rng)?;
//! let ciphertext = HybridCiphertext::from_bytes(&ciphertext.to_bytes())?;
//! let receiver_secret = receiver.decapsulate(&ciphertext)?;
//!
//! assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());
//! # Ok::<(), qrier_crypto::CryptoError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// Пряма залежність лише заради фічі `zeroize`: стани SHA3 в `ml-kem` і комбайнері X-Wing затираються
// (`docs/research/crypto-v2.md`, питання 6). Прямих викликів SHA3 у крейті немає.
use sha3 as _;

pub mod aead;
mod error;
pub mod fingerprint;
pub mod hash;
pub mod identity;
pub mod kdf;
pub mod kem;
pub mod noise;
pub mod pin_slots;
pub mod pow;
pub mod prekey;
pub mod ratchet;
pub mod sender_keys;
pub mod session;
pub mod sig;
pub mod tags;
pub mod xwing;

// `test_rng.rs` спільний з іншими крейтами (`#[path]`) і звертається до `qrier_crypto::hash`.
#[cfg(test)]
extern crate self as qrier_crypto;
#[cfg(test)]
mod test_rng;

pub use error::CryptoError;
pub use identity::{IdentityKeys, IdentityPublic, NodeId};
pub use kem::{AuthKemPublicKey, AuthKemSecretKey};
pub use noise::{
    InitiatorPattern, LinkKey, NoiseHandshake, NoisePrologue, NoiseTransport, ResponderPattern,
};
pub use pin_slots::{CLAIM_LEN, ProfileKey, SlotFile, SlotKind, SlotParams, Unlocked};
pub use pow::{PowParams, pow_solve, pow_verify};
pub use prekey::{
    ContactCommitment, PreKeyBundle, PreKeyId, PreKeyKind, PreKeyPool, PreKeyPublic,
    VerifiedPreKeyBundle,
};
pub use ratchet::SessionConfig;
pub use sender_keys::{SenderKeyChain, SenderKeyDistribution, SenderKeyReceiver};
pub use session::{FirstMessage, Responded, SenderForm, Session};
pub use sig::{HybridSignature, HybridVerifyingKey, SigDomain};
pub use tags::{AckCommit, AckSecret, DestTag, Epoch, RouteHint, TagKey};
pub use xwing::{HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, SharedSecret};
