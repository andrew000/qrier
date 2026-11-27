//! Сховище Qrier поверх SQLCipher: bundle, квоти, витіснення, `seen`, `acked`, таблиця PRoPHET.
//!
//! API синхронний і не залежить від tokio (`AGENTS.md` §2). Час передає викликач як `now`, а
//! випадковість як `rng`. [`Store`] є `Send`, але не `Sync`: одне з'єднання, а доступ серіалізує
//! викликач.
//!
//! Каталог профілів ([`ProfileDir`]) завжди містить рівно два файли однакової сталої довжини `S`:
//! база займає початок файлу, а решта є випадковими байтами. Файл другого профілю існує навіть
//! тоді, коли другого профілю немає (ADR-0098). Ім'я файлу виводиться з ключа, тому чужий файл ніколи не
//! відкривається: спроба чужим ключем на файлі після падіння змінила б його (ADR-0026).
//!
//! Повний опис наведено в `docs/plan-store.md` і `docs/crates/qrier-store.md`.
//!
//! # Приклад
//!
//! ```no_run
//! use qrier_crypto::SlotFile;
//! use qrier_store::{Limits, ProfileDir, ProfileSize};
//! use rand_core::CryptoRng;
//!
//! # fn example<R: CryptoRng>(
//! #     slots: &SlotFile,
//! #     session: &qrier_crypto::Unlocked,
//! #     rng: &mut R,
//! #     now: u64,
//! # ) -> Result<(), qrier_store::StoreError> {
//! let path = std::path::Path::new("profile");
//! // Обидва файли одразу мають довжину S; файл слотів записується останнім.
//! let dir = ProfileDir::create(path, session.profile_key(), ProfileSize::PHONE, slots, rng)?;
//!
//! // Ключ сам визначає файл: інший файл не відкривається.
//! let store = dir.open_store(session.profile_key(), Limits::default(), now)?;
//! assert_eq!(store.file_len(), ProfileSize::PHONE.file_len());
//! store.close(now)?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod accept;
mod ack;
mod cards;
mod conn;
mod error;
mod failpoint;
mod fingerprints;
mod handoff;
mod history;
mod inbox;
mod peers;
mod profile;
mod prophet;
mod relay;
mod requests;
mod schema;
mod session;
mod settings;
mod store;
mod sweep;
mod times;

pub use accept::{Accepted, Incoming, MAX_COPIES, TTL_CEILING_SECONDS};
pub use ack::{ACK_RETENTION_SECONDS, AckResult};
pub use cards::OwnCard;
pub use conn::PAGE_LEN;
#[cfg(feature = "test-support")]
pub use conn::set_memory_security;
pub use error::StoreError;
#[cfg(feature = "test-support")]
pub use failpoint::FAILPOINTS;
pub use failpoint::external as failpoint;
pub use fingerprints::FINGERPRINT_BYTES;
pub use handoff::{ContactStats, HANDOFF_PERCENT, HANDOFF_RETENTION_SECONDS, HANDOFF_ROW_BYTES};
pub use history::{ContactMarks, OUTBOX_PERCENT, OUTBOX_ROW_BYTES, OutboxEntry, Undelivered};
pub use inbox::{InboxEntry, InboxItem, MAX_LAMPORT};
pub use peers::{PEER_RETENTION_SECONDS, PeerLabel};
pub use profile::{ProfileDir, ProfileSize};
pub use prophet::PROPHET_GAMMA_PER_HOUR;
pub use relay::{RelayEntry, RelayMeta, StoreSummary, TagEntry};
pub use requests::{
    DECLINED_MAX, REQUEST_BYTES_MAX, REQUEST_MESSAGES_MAX, REQUEST_RESERVE_PERCENT, REQUESTS_MAX,
    Refusal, Request,
};
#[cfg(feature = "test-support")]
pub use schema::{MIGRATIONS, Migration};
pub use session::{Delivered, Delivery, Outgoing, OwnAck, Sent, SessionTags};
pub use settings::{LABEL_MAX_CHARS, Usage, normalize_label};
#[cfg(feature = "test-support")]
pub use store::{BundleRow, GapRow, InboxRow, PeerRow, SecretSnapshot, Snapshot};
pub use store::{Limits, SEEN_RETENTION_SECONDS, Store, TOMBSTONE_PERCENT, TOMBSTONE_ROW_BYTES};
pub use sweep::SweepResult;
pub use times::{freeze, frozen_time, moment, refreeze_dir};
