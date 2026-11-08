//! Протокол зустрічі вузлів Qrier: стан-машина без вводу-виводу.
//!
//! Вхід є байтами й подіями, вихід є байтами, командами до сховища й подіями. Часу, потоків,
//! таймерів і `tokio` тут немає, тому транспорти й симулятор ганяють її без рантайму (ADR-0036).
//! Формат записано байт-у-байт у `docs/protocol/sync.md`.
//!
//! Реалізовано повну зустріч: рукостискання Noise, PQ-rekey, `Hello`, розкриття контакту, обмін
//! оцінками, докази, звіряння, передача bundle за розкладом (`docs/plan-sync.md` §10) і запис
//! завершеного перед закриттям.
//!
//! # Приклад
//!
//! Дві сесії в одному процесі. Викликач переносить байти й виконує команди.
//!
//! ```
//! use qrier_crypto::{LinkKey, TagKey};
//! use qrier_store::PeerLabel;
//! use qrier_sync::{
//!     Command, Event, Framing, Input, LOW_CONTACT_BYTES, LinkCaps, LinkClass, Local, Reply, Role,
//!     Session, Summary,
//! };
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let caps = LinkCaps {
//!     framing: Framing::Frames { mtu: 509 },
//!     class: LinkClass::Low { contact_bytes: LOW_CONTACT_BYTES },
//!     transport_id: 0,
//! };
//! let mut sessions = [
//!     Session::new(Role::Initiator, caps, &LinkKey::generate(&mut rng), PeerLabel([1; 16]), TagKey::generate(&mut rng), 0)?,
//!     Session::new(Role::Responder, caps, &LinkKey::generate(&mut rng), PeerLabel([2; 16]), TagKey::generate(&mut rng), 0)?,
//! ];
//! for session in &mut sessions {
//!     let Some(Command::LoadLocal { .. }) = session.poll_command() else {
//!         panic!("сесія має спершу попросити локальні дані");
//!     };
//!     let local = Local {
//!         sessions: Vec::new(),
//!         contacts: Vec::new(),
//!         summary: Summary { count: 0, oldest_created_at: None, newest_created_at: None },
//!         now: 1_800_000_000,
//!     };
//!     session.handle(Input::Reply(Reply::Local(local)), &mut rng)?;
//! }
//!
//! let [initiator, responder] = &mut sessions;
//! loop {
//!     let mut moved = false;
//!     while let Some(bytes) = initiator.poll_transmit(509) {
//!         responder.handle(Input::Link(&bytes), &mut rng)?;
//!         moved = true;
//!     }
//!     while let Some(bytes) = responder.poll_transmit(509) {
//!         initiator.handle(Input::Link(&bytes), &mut rng)?;
//!         moved = true;
//!     }
//!     if !moved {
//!         break;
//!     }
//! }
//! assert!(matches!(initiator.poll_event(), Some(Event::HelloDone(_))));
//! assert!(matches!(responder.poll_event(), Some(Event::HelloDone(_))));
//! # Ok::<(), qrier_sync::SyncError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod command;
mod error;
mod filter;
mod framing;
mod link;
mod policy;
mod quota;
mod reveal;
mod schedule;
mod session;
mod transfer;
mod wire;

#[cfg(test)]
#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

pub use command::{Command, IncomingBundle, Local, Reply, SessionKeys, Summary, execute};
pub use error::SyncError;
pub use filter::{
    CLOCK_SKEW_DAYS, Filter, FilterClass, MAX_ATTEMPTS, MAX_RECONCILE_LOG2, MIN_RECONCILE_LOG2,
    RECIPIENT_HASHES, RECOGNITION_EPOCHS, RECOGNITION_TTL_DAYS, RECONCILE_HASHES,
    recognition_window, reconcile_capacity, reconcile_log2,
};
pub use framing::Framing;
pub use link::{LinkKeys, PROTOCOL_VERSION, Role, derive_link_keys};
pub use policy::{EvenSpray, Policy, RelayCandidate, RelayClass, RelayDecision};
pub use quota::{
    CONTACT_IDLE_PROOFS, CONTACT_PROOFS, CONTACT_TAG_BUNDLES, CONTACT_VARIANTS, INITIATIONS,
    POW_CHECKS_HIGH, POW_CHECKS_LOW, STRANGER_IDLE_PROOFS, STRANGER_PROOFS, STRANGER_TAG_BUNDLES,
    STRANGER_VARIANTS,
};
pub use reveal::{contact_prefix, reveal_slot};
pub use schedule::{LARGE_BUNDLE, Offer, OfferClass};
pub use session::{
    BATCH_BUNDLES, BATCH_MS, Event, Input, LOCAL_LIMIT, LOW_CONTACT_BYTES, LinkCaps, LinkClass,
    MAX_UNWRITTEN, MAX_VIOLATIONS, Outcome, PeerSummary, PhaseStats, Session, Stage,
};
pub use wire::{
    AbortReason, CHUNK_HEADER_LEN, Chunk, DeclineReason, Hello, MAX_COPIES, MAX_PLAINTEXT, Message,
    PREFIX_LEN, PROOF_LEN, PROPHET_ENTRY_LEN, REVEAL_SLOT_LEN, REVEAL_SLOTS,
};
