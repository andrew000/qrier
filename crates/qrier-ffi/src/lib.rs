//! Місток Rust ↔ Kotlin для Android-застосунку Qrier (етап 2, гілка `ffi`, [plan-ffi.md]; ADR-0090).
//!
//! Kotlin бачить один об'єкт [`QrierNode`] на процес: життєвий цикл профілю з
//! [`qrier_core::session::Session`], команди відкритого вузла, як у десктопа, і події. Прив'язки генерує
//! UniFFI з proc-макросів (`uniffi-bindgen generate --library`). Типи ядра UniFFI не анотуються: тут власні
//! записи й перетворення, тож ядро й десктоп від UniFFI не залежать (`AGENTS.md` §2).
//!
//! Межа секретів (`docs/plan-ffi.md`, п. 6):
//! - PIN приходить байтами (`ByteArray`), одразу стає [`Zeroizing`] і назад не повертається;
//! - секрети профілю загортає й розгортає Android Keystore через [`SecretVault`] (foreign trait); ключі
//!   ратчета, сесій і ідентичності межу не перетинають ніколи;
//! - UniFFI копіює байти через буфери купи Rust і звільняє їх без затирання. Тому бібліотека ставить
//!   глобальний аллокатор [`ZeroizingAlloc`]: кожен звільнений блок купи Rust затирається, зокрема буфери
//!   UniFFI, які звільняє Kotlin;
//! - події й журнал діагностики не містять ні тексту повідомлень, ні `node_id`, ні адрес.
//!
//! [plan-ffi.md]: https://github.com/andrew000/qrier/blob/master/docs/plan-ffi.md
//! [`Zeroizing`]: qrier_core::Zeroizing

#![deny(missing_docs)]

uniffi::setup_scaffolding!();

mod alloc;
mod bench;
mod convert;
mod diagnostics;
mod error;
mod events;
mod lan;
mod nearby;
mod node;
mod types;
mod vault;

#[cfg(feature = "test-support")]
pub use alloc::zeroized_blocks;
pub use alloc::{ZeroizingAlloc, wipe};
pub use bench::{BenchProgress, BenchRow, FingerprintBench};
pub use diagnostics::{DiagnosticEntry, DiagnosticKind, PlatformEvent, RING};
pub use error::{QrierError, VaultError};
pub use events::{EventSink, NodeEvent};
#[cfg(feature = "test-support")]
pub use node::FAST;
pub use node::{NodeConfig, QrierNode};
pub use types::{
    CardPreview, Contact, HistoryEntry, Meeting, Nearby, NodeState, Peer, Phase, PinKind,
    ProfileSizeChoice, Request, Sent, SentStatus, Status, VaultInfo, VaultLevel,
};
pub use vault::{CreateProgress, SecretVault, VaultStore};

/// Кожен звільнений блок купи Rust затирається (ADR-0090). Тести з фічею `witness` ставлять замість нього
/// аллокатор-свідок, що перевіряє те саме.
#[cfg(not(feature = "witness"))]
#[global_allocator]
static ALLOC: ZeroizingAlloc = ZeroizingAlloc;
