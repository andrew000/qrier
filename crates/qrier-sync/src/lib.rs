//! Протокол зустрічі вузлів Qrier: стан-машина без вводу-виводу.
//!
//! Вхід є байтами й подіями, вихід є байтами, командами до сховища й подіями. Часу, потоків,
//! таймерів і `tokio` тут немає, тому транспорти й симулятор ганяють її без рантайму (ADR-0036).
//! Формат записано байт-у-байт у `docs/protocol/sync.md`.
//!
//! Зараз реалізовано рукостискання Noise, PQ-rekey, `Hello`, розкриття контакту, обмін оцінками,
//! докази і звіряння; передачу bundle додасть наступна зупинка (`docs/plan-sync.md` §17).
//!
//! # Приклад
//!
//! Дві сесії в одному процесі. Викликач переносить байти й виконує команди.
//!
//! ```
//! use qrier_crypto::{LinkKey, TagKey};
//! use qrier_store::PeerLabel;
//! use qrier_sync::{
//!     Command, Event, Framing, Input, LinkCaps, LinkClass, Local, Reply, Role, Session, Summary,
//! };
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let caps = LinkCaps {
//!     framing: Framing::Frames { mtu: 509 },
//!     class: LinkClass::Low,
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
mod quota;
mod reveal;
mod session;
mod wire;

#[cfg(test)]
#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

pub use command::{Command, Local, Reply, SessionKeys, Summary, execute};
pub use error::SyncError;
pub use filter::{
    Filter, FilterClass, MAX_ATTEMPTS, MAX_RECONCILE_LOG2, MIN_RECONCILE_LOG2, RECIPIENT_HASHES,
    RECONCILE_HASHES, reconcile_capacity, reconcile_log2,
};
pub use framing::Framing;
pub use link::{LinkKeys, PROTOCOL_VERSION, Role, derive_link_keys};
pub use quota::{CONTACT_IDLE_PROOFS, CONTACT_PROOFS, STRANGER_IDLE_PROOFS, STRANGER_PROOFS};
pub use reveal::{contact_prefix, reveal_slot};
pub use session::{
    Event, Input, LOCAL_LIMIT, LinkCaps, LinkClass, MAX_VIOLATIONS, Outcome, PeerSummary,
    PhaseStats, Session,
};
pub use wire::{
    AbortReason, CHUNK_HEADER_LEN, Chunk, DeclineReason, Hello, MAX_COPIES, MAX_PLAINTEXT, Message,
    PREFIX_LEN, PROOF_LEN, PROPHET_ENTRY_LEN, REVEAL_SLOT_LEN, REVEAL_SLOTS,
};
